//! Terminal lifecycle, synchronized output, DA1/OSC 11/Kitty startup probe,
//! idempotent `ACTIVE_MODES` teardown, external `$EDITOR`/`$PAGER` handoff, and tiered clipboard.

use std::io::{self, IsTerminal, Write};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Once;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crossterm::event::EventStream;
use len_core::MAX_CONFIG_FILE_BYTES;
use ratatui::Frame;
use ratatui::Terminal;
use ratatui::backend::Backend;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, fstat, open, openat, unlinkat};
use rustix::io::Errno;

/// Bitflags tracking active terminal modes in [`ACTIVE_MODES`].
pub const MODE_RAW: u32 = 1 << 0;
pub const MODE_ALT_SCREEN: u32 = 1 << 1;
pub const MODE_BRACKETED_PASTE: u32 = 1 << 2;
pub const MODE_MOUSE: u32 = 1 << 3;
pub const MODE_KITTY_FLAG1: u32 = 1 << 4;
pub const MODE_SYNC_OUTPUT: u32 = 1 << 5;

/// Global active terminal mode mask for idempotent teardown across `Drop`, panic hook, and signals.
pub static ACTIVE_MODES: AtomicU32 = AtomicU32::new(0);

/// DEC Mode 2026 Synchronized Output start/end sequences.
pub const SYNC_OUTPUT_BEGIN: &str = "\x1b[?2026h";
pub const SYNC_OUTPUT_END: &str = "\x1b[?2026l";

/// Explicit mouse sequences (normal + button-drag + SGR coords). `?1003h` is strictly forbidden.
pub const MOUSE_ENABLE_SEQ: &str = "\x1b[?1000h\x1b[?1002h\x1b[?1006h";
pub const MOUSE_DISABLE_SEQ: &str = "\x1b[?1006l\x1b[?1002l\x1b[?1000l";

/// Kitty keyboard Flag 1 (`DISAMBIGUATE_ESCAPE_CODES`) ONLY. Flag 8 is strictly forbidden.
pub const KITTY_FLAG1_ENABLE_SEQ: &str = "\x1b[>1u";
pub const KITTY_POP_SEQ: &str = "\x1b[<u";

/// Bracketed paste and alternate screen sequences.
pub const ENTER_ALT_SCREEN_SEQ: &str = "\x1b[?1049h\x1b[?25l";
pub const LEAVE_ALT_SCREEN_SEQ: &str = "\x1b[?25h\x1b[?1049l";
pub const BRACKETED_PASTE_ENABLE_SEQ: &str = "\x1b[?2004h";
pub const BRACKETED_PASTE_DISABLE_SEQ: &str = "\x1b[?2004l";

/// Single-RTT startup probe batch: Kitty keyboard query + OSC 11 background + DA1 sentinel.
pub const STARTUP_PROBE_SEQ: &str = "\x1b[?u\x1b]11;?\x07\x1b[c";
pub const STARTUP_PROBE_TIMEOUT: Duration = Duration::from_millis(80);

/// Maximum byte size of an OSC 52 clipboard escape sequence (56 KiB).
pub const MAX_OSC52_BYTES: usize = 56 * 1024;

static PANIC_HOOK_ONCE: Once = Once::new();
static TEMP_EDIT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Terminal background polarity detected via OSC 11 probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalBackground {
    Dark,
    Light,
}

/// Result of parsing the single-RTT Kitty + OSC 11 + DA1 startup probe response.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TerminalProbeResult {
    pub kitty_keyboard: bool,
    pub background: Option<TerminalBackground>,
    pub saw_da1: bool,
}

/// Build the ordered, idempotent escape sequence required to restore terminal modes in `bits`.
#[must_use]
pub fn teardown_sequence(bits: u32) -> String {
    let mut seq = String::new();
    if (bits & MODE_SYNC_OUTPUT) != 0 {
        seq.push_str(SYNC_OUTPUT_END);
    }
    if (bits & MODE_KITTY_FLAG1) != 0 {
        seq.push_str(KITTY_POP_SEQ);
    }
    if (bits & MODE_MOUSE) != 0 {
        seq.push_str(MOUSE_DISABLE_SEQ);
    }
    if (bits & MODE_BRACKETED_PASTE) != 0 {
        seq.push_str(BRACKETED_PASTE_DISABLE_SEQ);
    }
    if (bits & MODE_ALT_SCREEN) != 0 {
        seq.push_str(LEAVE_ALT_SCREEN_SEQ);
    }
    seq
}

/// Idempotently disable every currently active terminal mode recorded in [`ACTIVE_MODES`].
/// Safe to invoke repeatedly from `Drop`, panic hooks, and termination signal handlers.
pub fn teardown_active_modes() {
    let bits = ACTIVE_MODES.swap(0, Ordering::AcqRel);
    if bits == 0 {
        return;
    }
    let seq = teardown_sequence(bits);
    if !seq.is_empty() {
        let mut out = io::stdout().lock();
        let _ = out.write_all(seq.as_bytes());
        let _ = out.flush();
    }
    if (bits & MODE_RAW) != 0 {
        let _ = crossterm::terminal::disable_raw_mode();
    }
}

/// Install a process-wide panic hook once that restores terminal modes before printing the panic.
pub fn install_panic_hook() {
    PANIC_HOOK_ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            teardown_active_modes();
            prev(info);
        }));
    });
}

/// Parse Kitty keyboard (`\x1b[?<flags>u`), OSC 11 background (`\x1b]11;rgb:...\x07`),
/// and DA1 sentinel (`\x1b[?...c`) responses from raw startup probe bytes.
#[must_use]
pub fn parse_startup_probe_response(raw: &[u8]) -> TerminalProbeResult {
    let mut result = TerminalProbeResult::default();
    let mut i = 0usize;

    while i < raw.len() {
        if raw[i] != 0x1b {
            i += 1;
            continue;
        }
        if i + 1 >= raw.len() {
            break;
        }
        match raw[i + 1] {
            b'[' => {
                // CSI sequence: look for Kitty `?digits;...u` or DA1 `?digits;...c`
                let mut j = i + 2;
                while j < raw.len() && (0x20..=0x3f).contains(&raw[j]) {
                    j += 1;
                }
                if j < raw.len() && (0x40..=0x7e).contains(&raw[j]) {
                    let params = &raw[i + 2..j];
                    let final_byte = raw[j];
                    if final_byte == b'u' && is_kitty_query_reply(params) {
                        result.kitty_keyboard = true;
                    } else if final_byte == b'c' && is_da1_reply(params) {
                        result.saw_da1 = true;
                    }
                    i = j + 1;
                } else {
                    i += 2;
                }
            }
            b']' => {
                // OSC sequence: look for `11;...` ending in BEL (`\x07`) or ST (`\x1b\\`)
                let start = i + 2;
                let mut end = start;
                let mut next_i = raw.len();
                while end < raw.len() {
                    if raw[end] == 0x07 {
                        next_i = end + 1;
                        break;
                    }
                    if raw[end] == 0x1b && end + 1 < raw.len() && raw[end + 1] == b'\\' {
                        next_i = end + 2;
                        break;
                    }
                    end += 1;
                }
                if next_i <= raw.len()
                    && end < raw.len()
                    && let Some(bg) = parse_osc11_payload(&raw[start..end])
                {
                    result.background = Some(bg);
                }
                i = next_i;
            }
            _ => {
                i += 2;
            }
        }
    }

    result
}

fn is_kitty_query_reply(params: &[u8]) -> bool {
    let Some(rest) = params.strip_prefix(b"?") else {
        return false;
    };
    !rest.is_empty() && rest.iter().all(|b| b.is_ascii_digit() || *b == b';')
}

fn is_da1_reply(params: &[u8]) -> bool {
    let rest = params.strip_prefix(b"?").unwrap_or(params);
    !rest.is_empty() && rest.iter().all(|b| b.is_ascii_digit() || *b == b';')
}

fn parse_osc11_payload(payload: &[u8]) -> Option<TerminalBackground> {
    let s = std::str::from_utf8(payload).ok()?;
    let color_spec = s.strip_prefix("11;")?.trim();
    let (r, g, b) = if let Some(rgb_part) = color_spec.strip_prefix("rgb:") {
        let mut parts = rgb_part.split('/');
        let r = parse_x11_hex_component(parts.next()?)?;
        let g = parse_x11_hex_component(parts.next()?)?;
        let b = parse_x11_hex_component(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        (r, g, b)
    } else {
        let hex = color_spec.strip_prefix('#')?;
        if hex.len() == 6 {
            let r = f64::from(u8::from_str_radix(&hex[0..2], 16).ok()?) / 255.0;
            let g = f64::from(u8::from_str_radix(&hex[2..4], 16).ok()?) / 255.0;
            let b = f64::from(u8::from_str_radix(&hex[4..6], 16).ok()?) / 255.0;
            (r, g, b)
        } else {
            return None;
        }
    };

    let luminance = 0.2126 * r + 0.7152 * g + 0.0722 * b;
    if luminance >= 0.5 {
        Some(TerminalBackground::Light)
    } else {
        Some(TerminalBackground::Dark)
    }
}

fn parse_x11_hex_component(hex: &str) -> Option<f64> {
    if hex.is_empty() || hex.len() > 4 {
        return None;
    }
    let val = u32::from_str_radix(hex, 16).ok()?;
    let max = (1u32 << (hex.len() * 4)) - 1;
    Some(f64::from(val) / f64::from(max))
}

/// Probe terminal capabilities in a single RTT bounded to [`STARTUP_PROBE_TIMEOUT`] (80ms)
/// using `rustix::event::poll` before any `EventStream` starts reading stdin.
fn probe_terminal_capabilities_io() -> TerminalProbeResult {
    let stdin = io::stdin();
    let stdout = io::stdout();
    if !stdin.is_terminal() || !stdout.is_terminal() {
        return TerminalProbeResult::default();
    }

    {
        let mut out = stdout.lock();
        if out.write_all(STARTUP_PROBE_SEQ.as_bytes()).is_err() || out.flush().is_err() {
            return TerminalProbeResult::default();
        }
    }

    let deadline = Instant::now() + STARTUP_PROBE_TIMEOUT;
    let mut collected = Vec::with_capacity(256);
    let mut scratch = [0u8; 256];

    loop {
        let now = Instant::now();
        if now >= deadline || collected.len() >= 4096 {
            break;
        }
        let rem = deadline.saturating_duration_since(now);
        let ts = Timespec {
            tv_sec: i64::try_from(rem.as_secs()).unwrap_or(0),
            tv_nsec: i64::from(rem.subsec_nanos()),
        };
        let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
        match poll(&mut fds, Some(&ts)) {
            Ok(0) => break,
            Ok(_) => {
                if !fds[0].revents().contains(PollFlags::IN) {
                    break;
                }
                match rustix::io::read(stdin.as_fd(), &mut scratch) {
                    Ok(0) => break,
                    Ok(n) => {
                        collected.extend_from_slice(&scratch[..n]);
                        let parsed = parse_startup_probe_response(&collected);
                        if parsed.saw_da1 {
                            return parsed;
                        }
                    }
                    Err(Errno::INTR | Errno::AGAIN) => continue,
                    Err(_) => break,
                }
            }
            Err(Errno::INTR) => continue,
            Err(_) => break,
        }
    }

    parse_startup_probe_response(&collected)
}

/// RAII terminal guard owning raw mode, alternate screen, bracketed paste, optional mouse
/// (`?1000h?1002h?1006h`, never `?1003h`), and optional Kitty Flag 1 (`>1u`, never Flag 8).
#[derive(Debug)]
pub struct TerminalGuard {
    mouse_enabled: bool,
    kitty_enabled: bool,
    probe: TerminalProbeResult,
    suspended: bool,
}

impl TerminalGuard {
    /// Enter raw TUI mode, probe Kitty/OSC11/DA1 in <= 80ms, and activate configured modes.
    pub fn enter(enable_mouse: bool) -> io::Result<Self> {
        install_panic_hook();
        crossterm::terminal::enable_raw_mode()?;
        ACTIVE_MODES.fetch_or(MODE_RAW, Ordering::AcqRel);

        let mut guard = Self {
            mouse_enabled: enable_mouse,
            kitty_enabled: false,
            probe: TerminalProbeResult::default(),
            suspended: false,
        };

        let init_res = (|| -> io::Result<()> {
            {
                let mut out = io::stdout().lock();
                out.write_all(ENTER_ALT_SCREEN_SEQ.as_bytes())?;
                out.write_all(BRACKETED_PASTE_ENABLE_SEQ.as_bytes())?;
                out.flush()?;
            }
            ACTIVE_MODES.fetch_or(MODE_ALT_SCREEN | MODE_BRACKETED_PASTE, Ordering::AcqRel);

            let probe = probe_terminal_capabilities_io();
            guard.kitty_enabled = probe.kitty_keyboard;
            guard.probe = probe;

            {
                let mut out = io::stdout().lock();
                if guard.kitty_enabled {
                    out.write_all(KITTY_FLAG1_ENABLE_SEQ.as_bytes())?;
                    ACTIVE_MODES.fetch_or(MODE_KITTY_FLAG1, Ordering::AcqRel);
                }
                if guard.mouse_enabled {
                    out.write_all(MOUSE_ENABLE_SEQ.as_bytes())?;
                    ACTIVE_MODES.fetch_or(MODE_MOUSE, Ordering::AcqRel);
                }
                out.flush()?;
            }
            Ok(())
        })();

        if let Err(err) = init_res {
            teardown_active_modes();
            return Err(err);
        }

        Ok(guard)
    }

    #[must_use]
    pub const fn probe_result(&self) -> TerminalProbeResult {
        self.probe
    }

    /// Dynamically toggle mouse capture (`?1000h?1002h?1006h` / disable) without `?1003h`.
    pub fn set_mouse(&mut self, enable: bool) -> io::Result<()> {
        if self.mouse_enabled == enable {
            return Ok(());
        }
        self.mouse_enabled = enable;
        if self.suspended {
            return Ok(());
        }
        let mut out = io::stdout().lock();
        if enable {
            out.write_all(MOUSE_ENABLE_SEQ.as_bytes())?;
            ACTIVE_MODES.fetch_or(MODE_MOUSE, Ordering::AcqRel);
        } else {
            out.write_all(MOUSE_DISABLE_SEQ.as_bytes())?;
            ACTIVE_MODES.fetch_and(!MODE_MOUSE, Ordering::AcqRel);
        }
        out.flush()
    }

    /// Tear down active terminal modes prior to spawning an external `$EDITOR` or `$PAGER`.
    pub fn suspend(&mut self) -> io::Result<()> {
        if self.suspended {
            return Ok(());
        }
        teardown_active_modes();
        self.suspended = true;
        Ok(())
    }

    /// Re-enter raw TUI modes cleanly after an external `$EDITOR` or `$PAGER` returns.
    pub fn resume(&mut self) -> io::Result<()> {
        if !self.suspended {
            return Ok(());
        }
        crossterm::terminal::enable_raw_mode()?;
        ACTIVE_MODES.fetch_or(MODE_RAW, Ordering::AcqRel);
        let mut bits = MODE_ALT_SCREEN | MODE_BRACKETED_PASTE;
        let mut out = io::stdout().lock();
        out.write_all(ENTER_ALT_SCREEN_SEQ.as_bytes())?;
        out.write_all(BRACKETED_PASTE_ENABLE_SEQ.as_bytes())?;
        if self.kitty_enabled {
            out.write_all(KITTY_FLAG1_ENABLE_SEQ.as_bytes())?;
            bits |= MODE_KITTY_FLAG1;
        }
        if self.mouse_enabled {
            out.write_all(MOUSE_ENABLE_SEQ.as_bytes())?;
            bits |= MODE_MOUSE;
        }
        out.flush()?;
        ACTIVE_MODES.fetch_or(bits, Ordering::AcqRel);
        self.suspended = false;
        Ok(())
    }

    /// Draw a frame wrapped in DEC Mode 2026 Synchronized Output (`\x1b[?2026h` ... `\x1b[?2026l`).
    pub fn draw_synchronized<B: Backend>(
        &self,
        terminal: &mut Terminal<B>,
        render: impl FnOnce(&mut Frame),
    ) -> io::Result<()> {
        if self.suspended {
            return Ok(());
        }
        {
            let mut out = io::stdout().lock();
            out.write_all(SYNC_OUTPUT_BEGIN.as_bytes())?;
            out.flush()?;
        }
        ACTIVE_MODES.fetch_or(MODE_SYNC_OUTPUT, Ordering::AcqRel);

        let draw_res = terminal.draw(render);

        {
            let mut out = io::stdout().lock();
            let _ = out.write_all(SYNC_OUTPUT_END.as_bytes());
            let _ = out.flush();
        }
        ACTIVE_MODES.fetch_and(!MODE_SYNC_OUTPUT, Ordering::AcqRel);

        draw_res
            .map(|_| ())
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        teardown_active_modes();
    }
}

struct TempEditFileGuard {
    dir_fd: rustix::fd::OwnedFd,
    leaf: String,
    path: PathBuf,
}

impl Drop for TempEditFileGuard {
    fn drop(&mut self) {
        let _ = unlinkat(&self.dir_fd, &self.leaf, AtFlags::empty());
    }
}

fn create_secure_edit_temp_file(initial_text: &str) -> io::Result<TempEditFileGuard> {
    let dir_path = std::env::temp_dir();
    let dir_fd = open(
        &dir_path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let pid = std::process::id();

    for _ in 0..64 {
        let seq = TEMP_EDIT_SEQ.fetch_add(1, Ordering::Relaxed);
        let leaf = format!("len-edit-{pid}-{seq}.md");
        match openat(
            &dir_fd,
            &leaf,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        ) {
            Ok(fd) => {
                let mut bytes = initial_text.as_bytes();
                while !bytes.is_empty() {
                    match rustix::io::write(&fd, bytes) {
                        Ok(n) => bytes = &bytes[n..],
                        Err(Errno::INTR | Errno::AGAIN) => continue,
                        Err(e) => {
                            let _ = unlinkat(&dir_fd, &leaf, AtFlags::empty());
                            return Err(io::Error::from(e));
                        }
                    }
                }
                let path = dir_path.join(&leaf);
                return Ok(TempEditFileGuard { dir_fd, leaf, path });
            }
            Err(Errno::EXIST) => continue,
            Err(e) => return Err(io::Error::from(e)),
        }
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to create unique temporary editor file",
    ))
}

fn read_secure_edit_temp_file(guard: &TempEditFileGuard) -> io::Result<String> {
    let fd = openat(
        &guard.dir_fd,
        &guard.leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let st = fstat(&fd).map_err(io::Error::from)?;
    if FileType::from_raw_mode(st.st_mode as _) != FileType::RegularFile {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "editor target is not a regular file",
        ));
    }
    if st.st_size > MAX_CONFIG_FILE_BYTES as i64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "edited content exceeds 1 MiB cap",
        ));
    }
    let mut out = Vec::with_capacity(usize::try_from(st.st_size.max(0)).unwrap_or(0));
    let mut chunk = [0u8; 8192];
    loop {
        match rustix::io::read(&fd, &mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len() + n > MAX_CONFIG_FILE_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "edited content exceeds 1 MiB cap",
                    ));
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(Errno::INTR | Errno::AGAIN) => continue,
            Err(e) => return Err(io::Error::from(e)),
        }
    }
    String::from_utf8(out).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn resolve_command_words(raw_cmd: &str, fallback: &[&str]) -> Vec<String> {
    let parts: Vec<String> = raw_cmd
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if parts.is_empty() {
        fallback.iter().map(|s| (*s).to_string()).collect()
    } else {
        parts
    }
}

/// Safely hand off the TTY to `$VISUAL` / `$EDITOR` / `vi`:
/// explicitly drops [`EventStream`] BEFORE tearing down raw/alt-screen modes,
/// then restores modes and recreates [`EventStream`] upon return.
pub fn open_in_external_editor(
    initial_text: &str,
    event_stream: &mut Option<EventStream>,
    guard: &mut TerminalGuard,
) -> io::Result<Option<String>> {
    let editor_raw = std::env::var("VISUAL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("EDITOR")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| "vi".to_string());
    let parts = resolve_command_words(&editor_raw, &["vi"]);
    let temp = create_secure_edit_temp_file(initial_text)?;

    // Drop EventStream FIRST so its stdin reader thread releases the terminal before $EDITOR runs.
    drop(event_stream.take());
    guard.suspend()?;

    let status_res = Command::new(&parts[0])
        .args(&parts[1..])
        .arg(&temp.path)
        .status();

    let read_res = match status_res {
        Ok(st) if st.success() => read_secure_edit_temp_file(&temp).map(Some),
        Ok(_) => Ok(None),
        Err(e) => Err(e),
    };

    let resume_res = guard.resume();
    *event_stream = Some(EventStream::new());
    resume_res?;
    let edited = read_res?;
    Ok(edited.map(|raw| len_core::composer::sanitize_text(&raw)))
}

/// Safely hand off the TTY to `$PAGER` (default `less -R`), explicitly dropping
/// [`EventStream`] before suspending terminal modes and restoring them afterward.
pub fn open_in_pager(
    content: &str,
    event_stream: &mut Option<EventStream>,
    guard: &mut TerminalGuard,
) -> io::Result<()> {
    let pager_raw = std::env::var("PAGER")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "less -R".to_string());
    let parts = resolve_command_words(&pager_raw, &["less", "-R"]);

    drop(event_stream.take());
    guard.suspend()?;

    let io_res = (|| -> io::Result<()> {
        let mut child = Command::new(&parts[0])
            .args(&parts[1..])
            .stdin(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            match stdin.write_all(content.as_bytes()) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {}
                Err(e) => return Err(e),
            }
        }
        let _ = child.wait();
        Ok(())
    })();

    let resume_res = guard.resume();
    *event_stream = Some(EventStream::new());
    resume_res?;
    io_res
}

/// Result of constructing an OSC 52 clipboard escape sequence within the 56 KiB cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Osc52Payload {
    pub sequence: String,
    pub copied_bytes: usize,
    pub truncated: bool,
}

/// Outcome of a tiered clipboard copy attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardOutcome {
    pub backend: &'static str,
    pub copied_bytes: usize,
    pub truncated: bool,
    pub osc52_sequence: Option<String>,
}

/// Encode `input` to standard base64 (RFC 4648) with zero external dependencies.
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };

        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if i + 1 < input.len() {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if i + 2 < input.len() {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
        i += 3;
    }
    out
}

/// Format a 56 KiB-capped OSC 52 sequence (`\x1b]52;c;<base64>\x07`).
/// The full OSC 52 sequence is guaranteed `<= MAX_OSC52_BYTES` (57,344 bytes).
#[must_use]
pub fn format_osc52_sequence(text: &str) -> Osc52Payload {
    const PREFIX: &str = "\x1b]52;c;";
    const SUFFIX: &str = "\x07";
    let max_b64_bytes = MAX_OSC52_BYTES.saturating_sub(PREFIX.len() + SUFFIX.len());
    let max_raw_bytes = (max_b64_bytes / 4) * 3;

    let (slice, truncated) = if text.len() <= max_raw_bytes {
        (text, false)
    } else {
        let mut end = max_raw_bytes;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        (&text[..end], true)
    };

    let b64 = encode_base64(slice.as_bytes());
    let sequence = format!("{PREFIX}{b64}{SUFFIX}");
    debug_assert!(sequence.len() <= MAX_OSC52_BYTES);

    Osc52Payload {
        sequence,
        copied_bytes: slice.len(),
        truncated,
    }
}

/// Non-blocking tiered clipboard copy:
/// 1. Attempts native clipboard (`wl-copy`, `xclip -selection clipboard`, `xsel --clipboard --input`, `pbcopy`)
///    using detached stdout/stderr and a non-blocking stdin writer thread.
/// 2. Falls back to 56 KiB-capped OSC 52 (`\x1b]52;c;<base64>\x07`).
pub fn copy_to_clipboard(text: &str, emit_osc52_to_stdout: bool) -> ClipboardOutcome {
    if let Some(tool) = try_native_clipboard(text) {
        return ClipboardOutcome {
            backend: tool,
            copied_bytes: text.len(),
            truncated: false,
            osc52_sequence: None,
        };
    }

    let osc = format_osc52_sequence(text);
    if emit_osc52_to_stdout && io::stdout().is_terminal() {
        let mut out = io::stdout().lock();
        let _ = out.write_all(osc.sequence.as_bytes());
        let _ = out.flush();
    }
    ClipboardOutcome {
        backend: "osc52",
        copied_bytes: osc.copied_bytes,
        truncated: osc.truncated,
        osc52_sequence: Some(osc.sequence),
    }
}

fn try_native_clipboard(text: &str) -> Option<&'static str> {
    let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    let has_x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());

    let mut candidates: Vec<(&'static str, &'static [&'static str])> = Vec::new();
    if has_wayland {
        candidates.push(("wl-copy", &[]));
    }
    if has_x11 {
        candidates.push(("xclip", &["-selection", "clipboard"]));
        candidates.push(("xsel", &["--clipboard", "--input"]));
    }
    if cfg!(target_os = "macos") {
        candidates.push(("pbcopy", &[]));
    }

    for (bin, args) in candidates {
        if !command_exists_in_path(bin) {
            continue;
        }
        let Ok(mut child) = Command::new(bin)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue;
        };

        let payload = text.as_bytes().to_vec();
        if let Some(mut stdin) = child.stdin.take() {
            // Write and reap off-thread so clipboard forks (e.g. wl-copy/xclip) never block the UI.
            std::thread::spawn(move || {
                let _ = stdin.write_all(&payload);
                drop(stdin);
                let _ = child.wait();
            });
        }
        return Some(bin);
    }
    None
}

fn command_exists_in_path(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = Path::new(&dir).join(bin);
        if candidate.as_os_str().as_bytes().contains(&0) {
            continue;
        }
        if let Ok(meta) = std::fs::metadata(&candidate)
            && meta.is_file()
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_modes_and_teardown_sequence_never_emit_1003h_or_kitty_flag8() {
        assert!(!MOUSE_ENABLE_SEQ.contains("1003"));
        assert!(!MOUSE_DISABLE_SEQ.contains("1003"));
        assert_eq!(MOUSE_ENABLE_SEQ, "\x1b[?1000h\x1b[?1002h\x1b[?1006h");
        assert_eq!(MOUSE_DISABLE_SEQ, "\x1b[?1006l\x1b[?1002l\x1b[?1000l");

        assert_eq!(KITTY_FLAG1_ENABLE_SEQ, "\x1b[>1u");
        assert!(!KITTY_FLAG1_ENABLE_SEQ.contains(">8u"));
        assert_eq!(STARTUP_PROBE_SEQ, "\x1b[?u\x1b]11;?\x07\x1b[c");

        let full_bits = MODE_RAW
            | MODE_ALT_SCREEN
            | MODE_BRACKETED_PASTE
            | MODE_MOUSE
            | MODE_KITTY_FLAG1
            | MODE_SYNC_OUTPUT;
        let seq = teardown_sequence(full_bits);
        assert!(seq.contains(SYNC_OUTPUT_END));
        assert!(seq.contains(KITTY_POP_SEQ));
        assert!(seq.contains(MOUSE_DISABLE_SEQ));
        assert!(seq.contains(BRACKETED_PASTE_DISABLE_SEQ));
        assert!(seq.contains(LEAVE_ALT_SCREEN_SEQ));
        assert!(!seq.contains("1003"));
        assert_eq!(teardown_sequence(0), "");
    }

    #[test]
    fn teardown_active_modes_is_idempotent() {
        ACTIVE_MODES.store(MODE_ALT_SCREEN | MODE_MOUSE, Ordering::Release);
        // First teardown clears bitmask atomically.
        let first = ACTIVE_MODES.swap(0, Ordering::AcqRel);
        assert_eq!(first, MODE_ALT_SCREEN | MODE_MOUSE);
        // Second call sees 0 (idempotent).
        assert_eq!(ACTIVE_MODES.load(Ordering::Acquire), 0);
        teardown_active_modes();
        assert_eq!(ACTIVE_MODES.load(Ordering::Acquire), 0);
    }

    #[test]
    fn startup_probe_parser_handles_kitty_osc11_dark_and_light_and_da1() {
        let dark_resp = b"\x1b[?1u\x1b]11;rgb:1e1e/1e1e/2e2e\x07\x1b[?62;22c";
        let parsed = parse_startup_probe_response(dark_resp);
        assert!(parsed.kitty_keyboard);
        assert_eq!(parsed.background, Some(TerminalBackground::Dark));
        assert!(parsed.saw_da1);

        let light_resp = b"\x1b]11;rgb:ff/fa/f0\x1b\\\x1b[?64;1c";
        let parsed_light = parse_startup_probe_response(light_resp);
        assert!(!parsed_light.kitty_keyboard);
        assert_eq!(parsed_light.background, Some(TerminalBackground::Light));
        assert!(parsed_light.saw_da1);

        // Partial garbage before DA1 never falsely detects Kitty or Light
        let garbage = b"abc\x1b[2J\x1b[?1;2c";
        let parsed_garbage = parse_startup_probe_response(garbage);
        assert!(!parsed_garbage.kitty_keyboard);
        assert_eq!(parsed_garbage.background, None);
        assert!(parsed_garbage.saw_da1);
    }

    #[test]
    fn osc52_enforces_56kib_cap_and_utf8_boundary() {
        let small = format_osc52_sequence("hello len");
        assert!(!small.truncated);
        assert_eq!(small.copied_bytes, 9);
        assert_eq!(small.sequence, "\x1b]52;c;aGVsbG8gbGVu\x07");

        // 3-byte Georgian letters repeating beyond 56 KiB
        let big = "ქ".repeat(30_000);
        let capped = format_osc52_sequence(&big);
        assert!(capped.truncated);
        assert!(capped.sequence.len() <= MAX_OSC52_BYTES);
        assert!(capped.copied_bytes < big.len());
        assert_eq!(capped.copied_bytes % 3, 0);
        assert!(capped.sequence.starts_with("\x1b]52;c;"));
        assert!(capped.sequence.ends_with('\x07'));
    }
}

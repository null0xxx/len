//! Headless pipe/prompt oneshot frontend and read-only `len doctor` environment audit.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use landlock::{ABI, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr};
use len_core::{
    ActorSandboxMode, EnginePhase, ExecutionMode, MAX_STDIN_BYTES, ProposalUserDecision,
    StreamDelta, Timings, TurnOutcome, WorkspaceState,
};
use lenrek::fs::SafeDir;
use rustix::fd::OwnedFd;
use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, fstat, open, openat, openat2};
use rustix::io::Errno;
use rustix::process::getuid;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::signal::unix::{SignalKind, signal};
use tokio_util::sync::CancellationToken;
use unicode_width::UnicodeWidthChar;

use crate::config::{ConfigError, ConfigSource, RuntimeConfig};
use crate::engine::{
    DriverConfig, EngineDriver, EngineError, ProposalView, SessionDriver, StatusSnapshot,
    UiCommand, UiEvent, provider_config_from_runtime,
};
use crate::provider::{LlmTransport, LocalHttpProvider, ProbeReport, ProviderTransportError};
use crate::store::{StoreError, open_existing_dir_checked, read_fd_bounded, verify_file_mode};
use crate::ui::cli::{
    EXIT_GATE, EXIT_OK, EXIT_RUNTIME, EXIT_SIGINT, EXIT_SIGPIPE, EXIT_SIGTERM, EXIT_USAGE,
};
use crate::ui::tui::sanitize::{
    is_bidi_control, sanitize_strip_ansi, sanitize_visible, sanitize_visible_single_line,
};
use crate::workspace::actor::expand_actor_allow_entry;
use crate::workspace::tools::open_file_ro_safe;
use crate::workspace::{
    DiffEntryPreview, ProbeOutcomePreview, WorkspaceInspection, inspect_workspace,
    normalize_file_path,
};

pub const JSON_SCHEMA_VERSION: u32 = 1;
pub const MAX_INCLUDE_FILE_BYTES: usize = 1024 * 1024;
pub const MAX_INCLUDE_TOTAL_BYTES: usize = MAX_STDIN_BYTES;
const DOCTOR_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const SIGNAL_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
const MAX_ESCAPE_HOLDBACK_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Plain,
    Json,
    StreamJson,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StdinComposeOptions {
    pub no_stdin: bool,
    pub truncate_stdin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposedPrompt {
    pub prompt: String,
    pub stdin_present: bool,
    pub stdin_truncated: bool,
    pub stdin_bytes: usize,
    pub boundary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneshotError {
    pub exit_code: u8,
    pub code: Cow<'static, str>,
    pub message: String,
    pub is_gate_error: bool,
}

impl OneshotError {
    #[must_use]
    pub fn usage(code: impl Into<Cow<'static, str>>, message: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_USAGE,
            code: code.into(),
            message: message.into(),
            is_gate_error: false,
        }
    }

    #[must_use]
    pub fn runtime(code: impl Into<Cow<'static, str>>, message: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_RUNTIME,
            code: code.into(),
            message: message.into(),
            is_gate_error: false,
        }
    }

    #[must_use]
    pub fn gate(code: impl Into<Cow<'static, str>>, message: impl Into<String>) -> Self {
        Self {
            exit_code: EXIT_GATE,
            code: code.into(),
            message: message.into(),
            is_gate_error: true,
        }
    }
}

impl fmt::Display for OneshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for OneshotError {}

/// Format `<piped_stdin boundary="...">` around piped stdin followed by `<prompt>`.
#[must_use]
pub fn compose_prompt_with_boundary(prompt: &str, stdin_text: &str, boundary: &str) -> String {
    format!(
        "<piped_stdin boundary=\"{boundary}\">\n{stdin_text}\n</piped_stdin boundary=\"{boundary}\">\n\n{prompt}"
    )
}

fn generate_random_hex_16() -> String {
    let mut bytes = [0u8; 16];
    let filled_from_urandom = open(
        "/dev/urandom",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()
    .is_some_and(|fd| {
        let mut off = 0usize;
        while off < bytes.len() {
            match rustix::io::read(&fd, &mut bytes[off..]) {
                Ok(0) => return false,
                Ok(n) => off += n,
                Err(Errno::INTR) => continue,
                Err(_) => return false,
            }
        }
        true
    });

    if !filled_from_urandom {
        bytes = ulid::Ulid::new().0.to_be_bytes();
    }

    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn generate_unique_boundary(stdin_text: &str) -> String {
    loop {
        let boundary = format!("len_{}", generate_random_hex_16());
        if !stdin_text.contains(&boundary) {
            return boundary;
        }
    }
}

fn sanitize_include_path_attr(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if c.is_control() || is_bidi_control(c) => {}
            c => out.push(c),
        }
    }
    out
}

/// Safely load `--include` files (bounded `<= 1 MiB` per file and `<= 4 MiB` total), wrap each in
/// a 32-hex nonce boundary tag, and prepend strictly to the user prompt (preserving immutable
/// `[system_prompt + tools]`).
pub fn load_and_prepend_includes(
    workspace: &Path,
    includes: &[PathBuf],
    prompt: &str,
) -> Result<String, OneshotError> {
    if includes.is_empty() {
        return Ok(prompt.to_string());
    }

    let mut total_bytes: usize = 0;
    let mut blocks = Vec::with_capacity(includes.len());

    for inc_path in includes {
        let Some(raw_str) = inc_path.to_str() else {
            return Err(OneshotError::usage(
                "invalid_include_path",
                "--include path must be valid UTF-8",
            ));
        };
        if raw_str.trim().is_empty() || raw_str.contains('\0') {
            return Err(OneshotError::usage(
                "invalid_include_path",
                format!("--include path `{raw_str}` must be non-empty and NUL-free"),
            ));
        }

        let remaining = MAX_INCLUDE_TOTAL_BYTES.saturating_sub(total_bytes);
        if remaining == 0 {
            return Err(OneshotError::usage(
                "include_too_large",
                format!("--include combined size exceeds {MAX_INCLUDE_TOTAL_BYTES} bytes limit"),
            ));
        }
        let read_cap = MAX_INCLUDE_FILE_BYTES.min(remaining);

        let bytes = if inc_path.is_absolute() {
            if inc_path
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            {
                return Err(OneshotError::usage(
                    "invalid_include_path",
                    format!("--include path `{raw_str}` must not contain `..`"),
                ));
            }
            safe_open_regular_read(inc_path, read_cap).map_err(|(exit, code, msg)| {
                let err_code = if code == "file_too_large" {
                    "include_too_large"
                } else {
                    code
                };
                OneshotError {
                    code: Cow::Borrowed(err_code),
                    message: msg,
                    exit_code: exit,
                    is_gate_error: false,
                }
            })?
        } else {
            let rel = normalize_file_path(raw_str).map_err(|err| {
                OneshotError::usage(
                    "invalid_include_path",
                    format!("invalid --include path `{raw_str}`: {err}"),
                )
            })?;
            let ws_dir = SafeDir::open_root(workspace).map_err(|err| {
                OneshotError::usage(
                    "invalid_include_workspace",
                    format!(
                        "cannot open workspace root `{}`: {err}",
                        workspace.display()
                    ),
                )
            })?;
            let (fd, _) = open_file_ro_safe(&ws_dir, &rel).map_err(|err| {
                let code = match err {
                    crate::workspace::WorkspaceError::SymlinkRefused(_) => "symlink_refused",
                    crate::workspace::WorkspaceError::NotFound(_) => "not_found",
                    crate::workspace::WorkspaceError::NotRegularFile(_) => "invalid_file_type",
                    crate::workspace::WorkspaceError::CrossDevice(_) => "cross_device",
                    _ => "invalid_include_path",
                };
                OneshotError::usage(code, format!("--include `{raw_str}` failed: {err}"))
            })?;
            read_fd_bounded(&fd, inc_path, read_cap).map_err(|err| match err {
                StoreError::FileTooLarge { .. } => OneshotError::usage(
                    "include_too_large",
                    format!("--include `{raw_str}`: {err}"),
                ),
                StoreError::Io { .. } => {
                    OneshotError::runtime("io_error", format!("--include `{raw_str}`: {err}"))
                }
                other => OneshotError::usage(
                    "invalid_file_type",
                    format!("--include `{raw_str}`: {other}"),
                ),
            })?
        };

        total_bytes = total_bytes.saturating_add(bytes.len());
        if total_bytes > MAX_INCLUDE_TOTAL_BYTES {
            return Err(OneshotError::usage(
                "include_too_large",
                format!("--include combined size exceeds {MAX_INCLUDE_TOTAL_BYTES} bytes limit"),
            ));
        }

        if bytes.contains(&0) {
            return Err(OneshotError::usage(
                "invalid_include_content",
                format!("--include `{raw_str}` contains NUL bytes"),
            ));
        }
        let content = String::from_utf8(bytes).map_err(|err| {
            OneshotError::usage(
                "invalid_include_content",
                format!("--include `{raw_str}` is not valid UTF-8: {err}"),
            )
        })?;

        let nonce = loop {
            let candidate = generate_random_hex_16();
            if !content.contains(&candidate) {
                break candidate;
            }
        };
        let sanitized_path = sanitize_include_path_attr(raw_str);
        blocks.push(format!(
            "<included_file path=\"{sanitized_path}\" boundary=\"{nonce}\">\n{content}\n</included_file boundary=\"{nonce}\">"
        ));
    }

    Ok(format!("{}\n\n{prompt}", blocks.join("\n\n")))
}

/// Read bounded piped stdin (`<= MAX_STDIN_BYTES` unless `truncate_stdin`) and compose with
/// optional `-p` / `--prompt-file` prompt.
pub fn read_and_compose_prompt<R: Read>(
    prompt: Option<&str>,
    mut reader: R,
    opts: &StdinComposeOptions,
) -> Result<ComposedPrompt, OneshotError> {
    if let Some(p) = prompt
        && p.trim().is_empty()
    {
        return Err(OneshotError::usage(
            "empty_prompt",
            "prompt must not be empty",
        ));
    }

    if opts.no_stdin {
        let Some(p) = prompt else {
            return Err(OneshotError::usage(
                "missing_prompt",
                "no prompt provided (stdin disabled with --no-stdin)",
            ));
        };
        return Ok(ComposedPrompt {
            prompt: p.to_string(),
            stdin_present: false,
            stdin_truncated: false,
            stdin_bytes: 0,
            boundary: None,
        });
    }

    let mut raw = Vec::new();
    let mut chunk = [0u8; 16_384];
    let mut hit_cap = false;
    while raw.len() <= MAX_STDIN_BYTES {
        let want = (MAX_STDIN_BYTES + 1 - raw.len()).min(chunk.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > MAX_STDIN_BYTES {
                    hit_cap = true;
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(OneshotError::runtime(
                    "stdin_io_error",
                    format!("failed to read piped stdin: {e}"),
                ));
            }
        }
    }

    if hit_cap && !opts.truncate_stdin {
        return Err(OneshotError::usage(
            "stdin_too_large",
            format!(
                "piped stdin exceeds maximum size of {MAX_STDIN_BYTES} bytes (pass --truncate-stdin to truncate)"
            ),
        ));
    }
    let stdin_truncated = hit_cap;
    let stdin_slice = if hit_cap {
        &raw[..MAX_STDIN_BYTES]
    } else {
        raw.as_slice()
    };
    if stdin_slice.contains(&0) {
        return Err(OneshotError::usage(
            "stdin_nul_byte",
            "piped stdin must not contain NUL bytes",
        ));
    }
    let stdin_text = if hit_cap {
        let valid_end = match std::str::from_utf8(stdin_slice) {
            Ok(_) => stdin_slice.len(),
            Err(e) => {
                if e.error_len().is_some() {
                    return Err(OneshotError::usage(
                        "stdin_invalid_utf8",
                        format!("piped stdin is not valid UTF-8: {e}"),
                    ));
                }
                e.valid_up_to()
            }
        };
        std::str::from_utf8(&stdin_slice[..valid_end])
            .expect("validated UTF-8 prefix")
            .to_string()
    } else {
        String::from_utf8(raw).map_err(|e| {
            OneshotError::usage(
                "stdin_invalid_utf8",
                format!("piped stdin is not valid UTF-8: {e}"),
            )
        })?
    };

    if stdin_text.is_empty() {
        let Some(p) = prompt else {
            return Err(OneshotError::usage(
                "missing_prompt",
                "no prompt provided and piped stdin is empty",
            ));
        };
        return Ok(ComposedPrompt {
            prompt: p.to_string(),
            stdin_present: false,
            stdin_truncated: false,
            stdin_bytes: 0,
            boundary: None,
        });
    }

    let stdin_bytes = stdin_text.len();
    match prompt {
        Some(p) => {
            let boundary = generate_unique_boundary(&stdin_text);
            let composed = compose_prompt_with_boundary(p, &stdin_text, &boundary);
            Ok(ComposedPrompt {
                prompt: composed,
                stdin_present: true,
                stdin_truncated,
                stdin_bytes,
                boundary: Some(boundary),
            })
        }
        None => {
            if stdin_text.trim().is_empty() {
                return Err(OneshotError::usage(
                    "empty_prompt",
                    "piped stdin prompt must not be empty",
                ));
            }
            Ok(ComposedPrompt {
                prompt: stdin_text,
                stdin_present: true,
                stdin_truncated,
                stdin_bytes,
                boundary: None,
            })
        }
    }
}

#[derive(Debug, Clone)]
pub struct OneshotRunOptions {
    pub prompt: String,
    pub execution_mode: ExecutionMode,
    pub mode_explicit: bool,
    pub output_format: OutputFormat,
    pub quiet: bool,
    pub stdin_is_tty: bool,
    pub stdout_is_tty: bool,
    pub stderr_is_tty: bool,
    pub stdin_truncated: bool,
    pub probe_on_start: bool,
    pub install_signal_handlers: bool,
}

impl OneshotRunOptions {
    #[must_use]
    pub fn effective_execution_mode(&self) -> ExecutionMode {
        if !self.mode_explicit && (!self.stdin_is_tty || !self.stdout_is_tty) {
            ExecutionMode::ReadOnly
        } else {
            self.execution_mode
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct ToolCallSummary {
    call_id: String,
    name: String,
    ok: bool,
    error_code: Option<String>,
    duration_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
struct ShadowSummary {
    proposal_id: u64,
    energy_before: u64,
    energy_after: u64,
    needs_confirm: bool,
    admissible: bool,
    admissibility_error: Option<String>,
    diff_entries: Vec<DiffEntryPreview>,
    probes: Vec<ProbeOutcomePreview>,
    diff: String,
}

#[derive(Debug, Clone, Serialize)]
struct CommitSummary {
    proposal_id: u64,
    head_hash: String,
    changed_files: usize,
    energy: Option<u64>,
}

struct OneshotState {
    session_id: String,
    model: Option<String>,
    execution_mode: ExecutionMode,
    actor_sandbox_mode: ActorSandboxMode,
    workspace_state: WorkspaceState,
    turn_id: Option<u64>,
    outcome: Option<TurnOutcome>,
    outcome_detail: Option<String>,
    content: String,
    reasoning: String,
    saw_content_delta: bool,
    tool_calls: Vec<ToolCallSummary>,
    shadow: Option<ShadowSummary>,
    committed: Option<CommitSummary>,
    pending_proposal: Option<ShadowSummary>,
    timings: Option<Timings>,
    wall_ms: u64,
    error: Option<OneshotError>,
    available_models: Vec<String>,
    tty_buf: TtySanitizeBuffer,
}

impl OneshotState {
    fn from_snapshot(snap: &StatusSnapshot) -> Self {
        Self {
            session_id: snap.session_id.clone(),
            model: snap.model.clone(),
            execution_mode: snap.execution_mode,
            actor_sandbox_mode: snap.actor_sandbox_mode,
            workspace_state: snap.workspace_state,
            turn_id: None,
            outcome: None,
            outcome_detail: None,
            content: String::new(),
            reasoning: String::new(),
            saw_content_delta: false,
            tool_calls: Vec::new(),
            shadow: None,
            committed: None,
            pending_proposal: None,
            timings: None,
            wall_ms: 0,
            error: None,
            available_models: snap.available_models.iter().map(|m| m.id.clone()).collect(),
            tty_buf: TtySanitizeBuffer::default(),
        }
    }

    fn update_snapshot(&mut self, snap: &StatusSnapshot) {
        self.session_id.clone_from(&snap.session_id);
        self.model.clone_from(&snap.model);
        self.execution_mode = snap.execution_mode;
        self.actor_sandbox_mode = snap.actor_sandbox_mode;
        self.workspace_state = snap.workspace_state;
        self.available_models = snap.available_models.iter().map(|m| m.id.clone()).collect();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum TtySanitizeState {
    #[default]
    Ground,
    Escape,
    EscapeIntermediate,
    CsiEntry,
    CsiParam,
    CsiIntermediate,
    CsiIgnore,
    OscString,
    OscEscape,
    StringPass,
    StringEscape,
}

/// Persistent streaming ECMA-48 sanitizer aligned with `crate::ui::tui::sanitize::EcmaSanitizer`.
#[derive(Default)]
struct TtySanitizeBuffer {
    state: TtySanitizeState,
    out: String,
    line_start: usize,
    col: usize,
    pending_cr: bool,
}

impl TtySanitizeBuffer {
    fn push_and_drain(&mut self, chunk: &str) -> String {
        for ch in chunk.chars() {
            self.feed_char(ch);
        }
        if self.out.is_empty() {
            return String::new();
        }
        if self.pending_cr && (self.out.len() - self.line_start) <= MAX_ESCAPE_HOLDBACK_BYTES {
            if self.line_start == 0 {
                return String::new();
            }
            let ready = self.out[..self.line_start].to_string();
            self.out.drain(..self.line_start);
            self.line_start = 0;
            return ready;
        }
        self.pending_cr = false;
        self.line_start = 0;
        std::mem::take(&mut self.out)
    }

    fn flush_remaining(&mut self) -> String {
        self.pending_cr = false;
        self.line_start = 0;
        std::mem::take(&mut self.out)
    }

    fn flush_pending_cr(&mut self) {
        if self.pending_cr {
            self.out.truncate(self.line_start);
            self.col = 0;
            self.pending_cr = false;
        }
    }

    fn push_newline(&mut self) {
        self.pending_cr = false;
        self.out.push('\n');
        self.line_start = self.out.len();
        self.col = 0;
    }

    fn push_tab(&mut self) {
        self.flush_pending_cr();
        let spaces = 4 - (self.col % 4);
        for _ in 0..spaces {
            self.out.push(' ');
        }
        self.col += spaces;
    }

    fn feed_char(&mut self, ch: char) {
        let mut cur = Some(ch);
        while let Some(c) = cur.take() {
            match self.state {
                TtySanitizeState::Ground => self.step_ground(c),
                TtySanitizeState::Escape => {
                    cur = self.step_escape(c);
                }
                TtySanitizeState::EscapeIntermediate => {
                    cur = self.step_escape_intermediate(c);
                }
                TtySanitizeState::CsiEntry => {
                    cur = self.step_csi_entry(c);
                }
                TtySanitizeState::CsiParam => {
                    cur = self.step_csi_param(c);
                }
                TtySanitizeState::CsiIntermediate => {
                    cur = self.step_csi_intermediate(c);
                }
                TtySanitizeState::CsiIgnore => {
                    cur = self.step_csi_ignore(c);
                }
                TtySanitizeState::OscString => {
                    self.step_osc_string(c);
                }
                TtySanitizeState::OscEscape => {
                    cur = self.step_string_escape(c, TtySanitizeState::OscString);
                }
                TtySanitizeState::StringPass => {
                    self.step_string_pass(c);
                }
                TtySanitizeState::StringEscape => {
                    cur = self.step_string_escape(c, TtySanitizeState::StringPass);
                }
            }
        }
    }

    fn step_ground(&mut self, ch: char) {
        if is_bidi_control(ch) {
            return;
        }
        match ch {
            '\x1b' => self.state = TtySanitizeState::Escape,
            '\u{009b}' => self.state = TtySanitizeState::CsiEntry,
            '\u{009d}' => self.state = TtySanitizeState::OscString,
            '\u{0090}' | '\u{0098}' | '\u{009e}' | '\u{009f}' => {
                self.state = TtySanitizeState::StringPass;
            }
            '\u{0080}'..='\u{009f}' => {}
            '\r' => self.pending_cr = true,
            '\n' => self.push_newline(),
            '\t' => self.push_tab(),
            c if (c as u32) < 0x20 || c == '\x7f' => {}
            c => {
                self.flush_pending_cr();
                self.out.push(c);
                self.col += UnicodeWidthChar::width(c).unwrap_or(0);
            }
        }
    }

    fn step_escape(&mut self, ch: char) -> Option<char> {
        match ch {
            '\x1b' => None,
            '\x18' | '\x1a' => {
                self.state = TtySanitizeState::Ground;
                None
            }
            '[' => {
                self.state = TtySanitizeState::CsiEntry;
                None
            }
            ']' => {
                self.state = TtySanitizeState::OscString;
                None
            }
            'P' | 'X' | '^' | '_' => {
                self.state = TtySanitizeState::StringPass;
                None
            }
            ' '..='/' => {
                self.state = TtySanitizeState::EscapeIntermediate;
                None
            }
            '0'..='~' => {
                self.state = TtySanitizeState::Ground;
                None
            }
            '\n' | '\r' | '\t' => {
                self.state = TtySanitizeState::Ground;
                Some(ch)
            }
            c if (c as u32) < 0x20 || c == '\x7f' || ('\u{0080}'..='\u{009f}').contains(&c) => {
                self.state = TtySanitizeState::Ground;
                None
            }
            c => {
                self.state = TtySanitizeState::Ground;
                Some(c)
            }
        }
    }

    fn step_escape_intermediate(&mut self, ch: char) -> Option<char> {
        match ch {
            '\x1b' => {
                self.state = TtySanitizeState::Escape;
                None
            }
            '\x18' | '\x1a' => {
                self.state = TtySanitizeState::Ground;
                None
            }
            ' '..='/' => None,
            '0'..='~' => {
                self.state = TtySanitizeState::Ground;
                None
            }
            '\n' | '\r' | '\t' => {
                self.state = TtySanitizeState::Ground;
                Some(ch)
            }
            c if (c as u32) < 0x20 || c == '\x7f' || ('\u{0080}'..='\u{009f}').contains(&c) => {
                self.state = TtySanitizeState::Ground;
                None
            }
            c => {
                self.state = TtySanitizeState::Ground;
                Some(c)
            }
        }
    }

    fn step_csi_entry(&mut self, ch: char) -> Option<char> {
        match ch {
            '\x1b' => {
                self.state = TtySanitizeState::Escape;
                None
            }
            '\x18' | '\x1a' => {
                self.state = TtySanitizeState::Ground;
                None
            }
            '0'..='?' => {
                self.state = TtySanitizeState::CsiParam;
                None
            }
            ' '..='/' => {
                self.state = TtySanitizeState::CsiIntermediate;
                None
            }
            '@'..='~' => {
                self.state = TtySanitizeState::Ground;
                None
            }
            '\n' | '\r' | '\t' => {
                self.state = TtySanitizeState::Ground;
                Some(ch)
            }
            c if (c as u32) < 0x20 || c == '\x7f' || ('\u{0080}'..='\u{009f}').contains(&c) => {
                self.state = TtySanitizeState::Ground;
                None
            }
            c => {
                self.state = TtySanitizeState::Ground;
                Some(c)
            }
        }
    }

    fn step_csi_param(&mut self, ch: char) -> Option<char> {
        match ch {
            '\x1b' => {
                self.state = TtySanitizeState::Escape;
                None
            }
            '\x18' | '\x1a' => {
                self.state = TtySanitizeState::Ground;
                None
            }
            '0'..=';' => None,
            '<'..='?' => {
                self.state = TtySanitizeState::CsiIgnore;
                None
            }
            ' '..='/' => {
                self.state = TtySanitizeState::CsiIntermediate;
                None
            }
            '@'..='~' => {
                self.state = TtySanitizeState::Ground;
                None
            }
            '\n' | '\r' | '\t' => {
                self.state = TtySanitizeState::Ground;
                Some(ch)
            }
            c if (c as u32) < 0x20 || c == '\x7f' || ('\u{0080}'..='\u{009f}').contains(&c) => {
                self.state = TtySanitizeState::Ground;
                None
            }
            c => {
                self.state = TtySanitizeState::Ground;
                Some(c)
            }
        }
    }

    fn step_csi_intermediate(&mut self, ch: char) -> Option<char> {
        match ch {
            '\x1b' => {
                self.state = TtySanitizeState::Escape;
                None
            }
            '\x18' | '\x1a' => {
                self.state = TtySanitizeState::Ground;
                None
            }
            ' '..='/' => None,
            '0'..='?' => {
                self.state = TtySanitizeState::CsiIgnore;
                None
            }
            '@'..='~' => {
                self.state = TtySanitizeState::Ground;
                None
            }
            '\n' | '\r' | '\t' => {
                self.state = TtySanitizeState::Ground;
                Some(ch)
            }
            c if (c as u32) < 0x20 || c == '\x7f' || ('\u{0080}'..='\u{009f}').contains(&c) => {
                self.state = TtySanitizeState::Ground;
                None
            }
            c => {
                self.state = TtySanitizeState::Ground;
                Some(c)
            }
        }
    }

    fn step_csi_ignore(&mut self, ch: char) -> Option<char> {
        match ch {
            '\x1b' => {
                self.state = TtySanitizeState::Escape;
                None
            }
            '\x18' | '\x1a' => {
                self.state = TtySanitizeState::Ground;
                None
            }
            '@'..='~' => {
                self.state = TtySanitizeState::Ground;
                None
            }
            '\n' | '\r' | '\t' => {
                self.state = TtySanitizeState::Ground;
                Some(ch)
            }
            ' '..='?' => None,
            c if (c as u32) < 0x20 || c == '\x7f' || ('\u{0080}'..='\u{009f}').contains(&c) => {
                self.state = TtySanitizeState::Ground;
                None
            }
            c => {
                self.state = TtySanitizeState::Ground;
                Some(c)
            }
        }
    }

    fn step_osc_string(&mut self, ch: char) {
        match ch {
            '\x07' | '\u{009c}' | '\x18' | '\x1a' => {
                self.state = TtySanitizeState::Ground;
            }
            '\x1b' => {
                self.state = TtySanitizeState::OscEscape;
            }
            _ => {}
        }
    }

    fn step_string_pass(&mut self, ch: char) {
        // DCS/SOS/PM/APC terminate ONLY on ST (ESC \ or U+009C) or CAN/SUB, never BEL (\x07).
        match ch {
            '\u{009c}' | '\x18' | '\x1a' => {
                self.state = TtySanitizeState::Ground;
            }
            '\x1b' => {
                self.state = TtySanitizeState::StringEscape;
            }
            _ => {}
        }
    }

    fn step_string_escape(&mut self, ch: char, resume_state: TtySanitizeState) -> Option<char> {
        match ch {
            '\\' => {
                self.state = TtySanitizeState::Ground;
                None
            }
            '\x1b' => None,
            '\x18' | '\x1a' => {
                self.state = TtySanitizeState::Ground;
                None
            }
            '[' => {
                self.state = TtySanitizeState::CsiEntry;
                None
            }
            ']' => {
                self.state = TtySanitizeState::OscString;
                None
            }
            'P' | 'X' | '^' | '_' => {
                self.state = TtySanitizeState::StringPass;
                None
            }
            _ => {
                self.state = resume_state;
                None
            }
        }
    }
}

fn map_startup_engine_error(err: &EngineError) -> OneshotError {
    OneshotError {
        exit_code: err.exit_code(),
        code: Cow::Borrowed(err.code()),
        message: err.to_string(),
        is_gate_error: err.is_gate_error(),
    }
}

/// Run headless oneshot mode from [`RuntimeConfig`] and [`DriverConfig`].
pub async fn run_oneshot(
    runtime: RuntimeConfig,
    mut driver_config: DriverConfig,
    mut opts: OneshotRunOptions,
) -> u8 {
    let effective_mode = opts.effective_execution_mode();
    let mut runtime = runtime;
    runtime.config.execution_mode = effective_mode;
    opts.execution_mode = effective_mode;
    driver_config.auto_probe_on_start = opts.probe_on_start;

    let driver = match EngineDriver::from_runtime(runtime, driver_config).await {
        Ok(d) => d,
        Err(err) => {
            let oerr = map_startup_engine_error(&err);
            let mut stdout = io::stdout().lock();
            let mut stderr = io::stderr().lock();
            return emit_oneshot_startup_error(&oerr, &opts, &mut stdout, &mut stderr);
        }
    };

    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_oneshot_with_driver(driver, opts, &mut stdout, &mut stderr).await
}

fn emit_oneshot_startup_error<WOut: Write, WErr: Write>(
    err: &OneshotError,
    opts: &OneshotRunOptions,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8 {
    match opts.output_format {
        OutputFormat::Json => {
            let payload = json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "ok": false,
                "exit_code": err.exit_code,
                "error": {
                    "code": err.code,
                    "message": err.message,
                    "is_gate_error": err.is_gate_error,
                },
                "stdin_truncated": opts.stdin_truncated,
            });
            if let Err(exit) = write_stdout_json_line(stdout, &payload) {
                return exit;
            }
        }
        OutputFormat::StreamJson => {
            let payload = json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "event": "error",
                "ok": false,
                "exit_code": err.exit_code,
                "code": err.code,
                "message": err.message,
                "is_gate_error": err.is_gate_error,
            });
            if let Err(exit) = write_stdout_json_line(stdout, &payload) {
                return exit;
            }
        }
        OutputFormat::Plain => {
            let code_s = sanitize_tty_line(&err.code, opts.stderr_is_tty);
            let msg = sanitize_tty_line(&err.message, opts.stderr_is_tty);
            let _ = writeln!(stderr, "error ({code_s}): {msg}");
        }
    }
    err.exit_code
}

struct SignalStreams {
    sigint: Option<tokio::signal::unix::Signal>,
    sigterm: Option<tokio::signal::unix::Signal>,
    #[cfg(test)]
    injected: Option<tokio::sync::mpsc::UnboundedReceiver<u8>>,
}

impl SignalStreams {
    fn from_opts(opts: &OneshotRunOptions) -> Self {
        Self {
            sigint: if opts.install_signal_handlers {
                signal(SignalKind::interrupt()).ok()
            } else {
                None
            },
            sigterm: if opts.install_signal_handlers {
                signal(SignalKind::terminate()).ok()
            } else {
                None
            },
            #[cfg(test)]
            injected: None,
        }
    }

    #[cfg(test)]
    fn with_injected(rx: tokio::sync::mpsc::UnboundedReceiver<u8>) -> Self {
        Self {
            sigint: None,
            sigterm: None,
            injected: Some(rx),
        }
    }

    async fn recv_signal(&mut self) -> u8 {
        #[cfg(test)]
        {
            let injected_fut = async {
                match self.injected.as_mut() {
                    Some(rx) => match rx.recv().await {
                        Some(sig) => sig,
                        None => std::future::pending::<u8>().await,
                    },
                    None => std::future::pending::<u8>().await,
                }
            };
            tokio::select! {
                biased;
                _ = recv_opt_signal(&mut self.sigterm) => EXIT_SIGTERM,
                _ = recv_opt_signal(&mut self.sigint) => EXIT_SIGINT,
                sig = injected_fut => sig,
            }
        }
        #[cfg(not(test))]
        {
            tokio::select! {
                biased;
                _ = recv_opt_signal(&mut self.sigterm) => EXIT_SIGTERM,
                _ = recv_opt_signal(&mut self.sigint) => EXIT_SIGINT,
            }
        }
    }
}

/// Execute headless oneshot prompt through [`EngineDriver`] with injectable writers.
pub async fn run_oneshot_with_driver<WOut: Write, WErr: Write>(
    driver: EngineDriver,
    opts: OneshotRunOptions,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8 {
    let signals = SignalStreams::from_opts(&opts);
    run_oneshot_with_signals(driver, opts, signals, stdout, stderr).await
}

async fn run_oneshot_with_signals<WOut: Write, WErr: Write>(
    driver: EngineDriver,
    mut opts: OneshotRunOptions,
    mut signals: SignalStreams,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8 {
    let effective_mode = opts.effective_execution_mode();
    opts.execution_mode = effective_mode;

    let initial_status = driver.status_snapshot();
    let mut state = OneshotState::from_snapshot(&initial_status);
    let mut session = driver.spawn();
    let mut signal_exit: Option<u8> = None;
    let mut sigint_count: u8 = 0;

    if opts.stdin_truncated && !opts.quiet && opts.output_format == OutputFormat::Plain {
        let _ = writeln!(
            stderr,
            "warning: piped stdin exceeded {MAX_STDIN_BYTES} bytes and was truncated on a UTF-8 boundary"
        );
    }

    if state.execution_mode != effective_mode
        && session
            .send(UiCommand::SetMode {
                mode: effective_mode,
            })
            .await
            .is_err()
    {
        state.error = Some(OneshotError::runtime(
            "driver_closed",
            "engine driver closed before mode configuration",
        ));
        return finalize_oneshot(
            session,
            state,
            &opts,
            signal_exit,
            &mut signals,
            sigint_count,
            stdout,
            stderr,
        )
        .await;
    }

    if opts.output_format == OutputFormat::StreamJson {
        let start_ev = json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "event": "session_started",
            "session_id": state.session_id,
            "model": state.model,
            "execution_mode": state.execution_mode.as_str(),
            "actor_sandbox_mode": state.actor_sandbox_mode.as_str(),
            "workspace_state": state.workspace_state.as_str(),
            "stdin_truncated": opts.stdin_truncated,
        });
        if let Err(exit) = write_stdout_json_line(stdout, &start_ev) {
            session.cancel();
            drain_until_shutdown(session).await;
            return exit;
        }
    }

    // Step 1: Probe server if auto_probe_on_start is enabled OR model is unset (to detect multi-model ambiguity)
    let needs_initial_probe = opts.probe_on_start || state.model.is_none();
    if needs_initial_probe {
        if !opts.probe_on_start && session.send(UiCommand::ProbeServer).await.is_err() {
            state.error = Some(OneshotError::runtime(
                "driver_closed",
                "engine driver closed before server probe",
            ));
            return finalize_oneshot(
                session,
                state,
                &opts,
                signal_exit,
                &mut signals,
                sigint_count,
                stdout,
                stderr,
            )
            .await;
        }

        loop {
            tokio::select! {
                biased;

                sig = signals.recv_signal() => {
                    if sig == EXIT_SIGTERM {
                        signal_exit = Some(EXIT_SIGTERM);
                        session.cancel();
                        break;
                    }
                    sigint_count = sigint_count.saturating_add(1);
                    signal_exit = Some(EXIT_SIGINT);
                    session.cancel();
                    if sigint_count >= 2 {
                        drop(session);
                        return EXIT_SIGINT;
                    }
                    break;
                }
                ev_opt = session.recv() => {
                    let Some(ev) = ev_opt else {
                        state.error = Some(OneshotError::runtime("driver_closed", "engine driver closed during startup"));
                        return finalize_oneshot(
                            session,
                            state,
                            &opts,
                            signal_exit,
                            &mut signals,
                            sigint_count,
                            stdout,
                            stderr,
                        )
                        .await;
                    };
                    match ev {
                        UiEvent::StatusUpdated(snap) => {
                            state.update_snapshot(&snap);
                        }
                        UiEvent::ServerProbeResult { online, error, status, .. } => {
                            state.update_snapshot(&status);
                            if !online {
                                let msg = error.unwrap_or_else(|| "local server is offline or unreachable".to_string());
                                state.error = Some(OneshotError::runtime("server_offline", msg));
                                return finalize_oneshot(
                                    session,
                                    state,
                                    &opts,
                                    signal_exit,
                                    &mut signals,
                                    sigint_count,
                                    stdout,
                                    stderr,
                                )
                                .await;
                            }
                            if state.model.is_none() && state.available_models.len() > 1 {
                                let list = state.available_models.join(", ");
                                state.error = Some(OneshotError::usage(
                                    "ambiguous_model",
                                    format!("multiple models available ({list}); specify --model <ID>"),
                                ));
                                return finalize_oneshot(
                                    session,
                                    state,
                                    &opts,
                                    signal_exit,
                                    &mut signals,
                                    sigint_count,
                                    stdout,
                                    stderr,
                                )
                                .await;
                            }
                            break;
                        }
                        UiEvent::Error { message, code, is_gate_error } => {
                            let exit = if is_gate_error { EXIT_GATE } else { EXIT_RUNTIME };
                            state.error = Some(OneshotError {
                                exit_code: exit,
                                code: code
                                    .filter(|c| !c.trim().is_empty())
                                    .map(Cow::Owned)
                                    .unwrap_or(Cow::Borrowed("probe_error")),
                                message,
                                is_gate_error,
                            });
                            return finalize_oneshot(
                                session,
                                state,
                                &opts,
                                signal_exit,
                                &mut signals,
                                sigint_count,
                                stdout,
                                stderr,
                            )
                            .await;
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    if signal_exit.is_some() {
        return finalize_oneshot(
            session,
            state,
            &opts,
            signal_exit,
            &mut signals,
            sigint_count,
            stdout,
            stderr,
        )
        .await;
    }

    // Step 2: Submit prompt
    if session
        .send(UiCommand::SubmitPrompt {
            prompt: opts.prompt.clone(),
        })
        .await
        .is_err()
    {
        state.error = Some(OneshotError::runtime(
            "driver_closed",
            "engine driver closed before prompt submission",
        ));
        return finalize_oneshot(
            session,
            state,
            &opts,
            signal_exit,
            &mut signals,
            sigint_count,
            stdout,
            stderr,
        )
        .await;
    }

    // Step 3: Event loop until TurnFinished (and shadow staging if --mode shadow)
    let mut shadow_staging_pending = false;
    let mut saw_shadow_governance = false;
    let mut stdout_write_exit: Option<u8> = None;
    let mut signal_grace_sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;

    loop {
        tokio::select! {
            biased;

            sig = signals.recv_signal() => {
                if sig == EXIT_SIGTERM {
                    if signal_exit.is_none() {
                        signal_exit = Some(EXIT_SIGTERM);
                        signal_grace_sleep = Some(Box::pin(tokio::time::sleep(SIGNAL_SHUTDOWN_GRACE)));
                        session.cancel();
                        if shadow_staging_pending {
                            break;
                        }
                    } else {
                        drop(session);
                        return EXIT_SIGTERM;
                    }
                } else {
                    sigint_count = sigint_count.saturating_add(1);
                    if signal_exit.is_none() {
                        signal_grace_sleep = Some(Box::pin(tokio::time::sleep(SIGNAL_SHUTDOWN_GRACE)));
                    }
                    signal_exit = Some(EXIT_SIGINT);
                    if sigint_count >= 2 {
                        drop(session);
                        return EXIT_SIGINT;
                    }
                    session.cancel();
                    if shadow_staging_pending {
                        break;
                    }
                }
            }
            _ = async {
                if let Some(sleep) = signal_grace_sleep.as_mut() {
                    sleep.as_mut().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                break;
            }
            ev_opt = session.recv() => {
                let Some(ev) = ev_opt else {
                    break;
                };
                match ev {
                    UiEvent::StatusUpdated(snap) | UiEvent::ModeChanged { status: snap, .. } => {
                        state.update_snapshot(&snap);
                        if shadow_staging_pending {
                            if !matches!(snap.phase, EnginePhase::Idle) {
                                saw_shadow_governance = true;
                            } else if state.error.is_some()
                                || signal_exit.is_some()
                                || snap.active_shadow.is_none()
                                || saw_shadow_governance
                            {
                                if state.error.is_none()
                                    && signal_exit.is_none()
                                    && snap.active_shadow.is_some()
                                {
                                    state.error = Some(OneshotError::runtime(
                                        "shadow_commit_failed",
                                        "shadow staging resolved without proposal",
                                    ));
                                }
                                break;
                            }
                        }
                    }
                    UiEvent::TurnStarted { turn_id, status, .. } => {
                        state.turn_id = Some(turn_id.as_u64());
                        state.update_snapshot(&status);
                        if opts.output_format == OutputFormat::StreamJson {
                            let ev_json = json!({
                                "schema_version": JSON_SCHEMA_VERSION,
                                "event": "turn_started",
                                "turn_id": turn_id.as_u64(),
                            });
                            if let Err(exit) = write_stdout_json_line(stdout, &ev_json) {
                                stdout_write_exit = Some(exit);
                                session.cancel();
                                break;
                            }
                        }
                    }
                    UiEvent::StreamDelta { delta, .. } => {
                        match &delta {
                            StreamDelta::Content(text) => {
                                state.saw_content_delta = true;
                                state.content.push_str(text);
                                match opts.output_format {
                                    OutputFormat::Plain => {
                                        if opts.execution_mode != ExecutionMode::Shadow {
                                            let out_text = if opts.stdout_is_tty {
                                                state.tty_buf.push_and_drain(text)
                                            } else {
                                                text.clone()
                                            };
                                            if !out_text.is_empty()
                                                && let Err(exit) = write_stdout_bytes(stdout, out_text.as_bytes())
                                            {
                                                stdout_write_exit = Some(exit);
                                                session.cancel();
                                                break;
                                            }
                                        }
                                    }
                                    OutputFormat::StreamJson => {
                                        let ev_json = json!({
                                            "schema_version": JSON_SCHEMA_VERSION,
                                            "event": "delta",
                                            "kind": "content",
                                            "text": text,
                                        });
                                        if let Err(exit) = write_stdout_json_line(stdout, &ev_json) {
                                            stdout_write_exit = Some(exit);
                                            session.cancel();
                                            break;
                                        }
                                    }
                                    OutputFormat::Json => {}
                                }
                            }
                            StreamDelta::Reasoning(r) => {
                                state.reasoning.push_str(r);
                                if opts.output_format == OutputFormat::StreamJson {
                                    let ev_json = json!({
                                        "schema_version": JSON_SCHEMA_VERSION,
                                        "event": "delta",
                                        "kind": "reasoning",
                                        "text": r,
                                    });
                                    if let Err(exit) = write_stdout_json_line(stdout, &ev_json) {
                                        stdout_write_exit = Some(exit);
                                        session.cancel();
                                        break;
                                    }
                                }
                            }
                            StreamDelta::ToolCallStarted { name } => {
                                if opts.output_format == OutputFormat::StreamJson {
                                    let ev_json = json!({
                                        "schema_version": JSON_SCHEMA_VERSION,
                                        "event": "delta",
                                        "kind": "tool_call_started",
                                        "name": name,
                                    });
                                    if let Err(exit) = write_stdout_json_line(stdout, &ev_json) {
                                        stdout_write_exit = Some(exit);
                                        session.cancel();
                                        break;
                                    }
                                }
                            }
                            StreamDelta::PromptProgress { processed, total } => {
                                if opts.output_format == OutputFormat::StreamJson {
                                    let ev_json = json!({
                                        "schema_version": JSON_SCHEMA_VERSION,
                                        "event": "delta",
                                        "kind": "prompt_progress",
                                        "processed": processed,
                                        "total": total,
                                    });
                                    if let Err(exit) = write_stdout_json_line(stdout, &ev_json) {
                                        stdout_write_exit = Some(exit);
                                        session.cancel();
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    UiEvent::ToolStarted { call_id, name, .. } => {
                        if opts.output_format == OutputFormat::StreamJson {
                            let ev_json = json!({
                                "schema_version": JSON_SCHEMA_VERSION,
                                "event": "tool_started",
                                "call_id": call_id,
                                "name": name,
                            });
                            if let Err(exit) = write_stdout_json_line(stdout, &ev_json) {
                                stdout_write_exit = Some(exit);
                                session.cancel();
                                break;
                            }
                        } else if opts.output_format == OutputFormat::Plain && !opts.quiet {
                            let clean_name = sanitize_tty_line(&name, opts.stderr_is_tty);
                            let _ = writeln!(stderr, "[tool] {clean_name}...");
                        }
                    }
                    UiEvent::ToolFinished {
                        call_id,
                        name,
                        result,
                        duration_ms,
                        status,
                        ..
                    } => {
                        state.update_snapshot(&status);
                        let summary = ToolCallSummary {
                            call_id: call_id.clone(),
                            name: name.clone(),
                            ok: result.ok,
                            error_code: result.error_code.clone(),
                            duration_ms,
                        };
                        state.tool_calls.push(summary);
                        if opts.output_format == OutputFormat::StreamJson {
                            let ev_json = json!({
                                "schema_version": JSON_SCHEMA_VERSION,
                                "event": "tool_finished",
                                "call_id": call_id,
                                "name": name,
                                "ok": result.ok,
                                "error_code": result.error_code,
                                "duration_ms": duration_ms,
                            });
                            if let Err(exit) = write_stdout_json_line(stdout, &ev_json) {
                                stdout_write_exit = Some(exit);
                                session.cancel();
                                break;
                            }
                        }
                    }
                    UiEvent::CommandApprovalRequested(req) => {
                        let subject = match &req.change {
                            Some(change) => format!(
                                "changing `{}`",
                                sanitize_visible_single_line(&change.path)
                            ),
                            None => format!(
                                "run_command `{}`",
                                sanitize_visible_single_line(&req.command)
                            ),
                        };
                        state.error = Some(OneshotError::gate(
                            "approval_required",
                            format!("{subject} requires interactive approval in ask mode"),
                        ));
                        session.cancel();
                    }
                    UiEvent::LawApprovalRequested(view) => {
                        state.error = Some(OneshotError::gate(
                            "law_authorization_required",
                            format!(
                                "law authorization required for {} (re-run with --trust-law in headless mode)",
                                sanitize_visible_single_line(&view.law_hash)
                            ),
                        ));
                        let _ = session
                            .send(UiCommand::LawApprovalDecision {
                                confirm_id: view.confirm_id,
                                approved: false,
                            })
                            .await;
                        if shadow_staging_pending {
                            break;
                        }
                    }
                    UiEvent::ProposalApprovalRequested(view) => {
                        let summary = build_shadow_summary(&view);
                        if shadow_staging_pending && opts.execution_mode == ExecutionMode::Shadow {
                            state.shadow = Some(summary.clone());
                            let _ = session
                                .send(UiCommand::ProposalDecision {
                                    confirm_id: view.confirm_id,
                                    decision: ProposalUserDecision::Defer,
                                    feedback: None,
                                })
                                .await;
                            let _ = session.send(UiCommand::DiscardShadow).await;

                            if let Err(gate_err) = check_shadow_gate_result(&summary) {
                                state.error = Some(gate_err);
                            }
                            if opts.output_format == OutputFormat::StreamJson {
                                let ev_json = json!({
                                    "schema_version": JSON_SCHEMA_VERSION,
                                    "event": "shadow_staged",
                                    "shadow": summary,
                                });
                                if let Err(exit) = write_stdout_json_line(stdout, &ev_json) {
                                    stdout_write_exit = Some(exit);
                                    session.cancel();
                                    break;
                                }
                            }
                            break;
                        }

                        // Headless ask or auto (with needs_confirm == true, e.g., Governed 0->0) fails closed.
                        let (err_code, err_msg) = if opts.execution_mode == ExecutionMode::Auto {
                            if summary.admissible && summary.energy_before == 0 && summary.energy_after == 0 {
                                (
                                    "zero_to_zero_confirmation_required",
                                    "governed 0 -> 0 transition requires explicit human confirmation (forbidden in headless --mode auto)".to_string(),
                                )
                            } else if !summary.admissible {
                                (
                                    "governance_inadmissible",
                                    summary
                                        .admissibility_error
                                        .clone()
                                        .unwrap_or_else(|| "shadow proposal failed admissibility".to_string()),
                                )
                            } else {
                                (
                                    "approval_required",
                                    "proposal requires interactive confirmation in headless mode".to_string(),
                                )
                            }
                        } else {
                            (
                                "approval_required",
                                "proposed workspace changes require interactive approval in ask mode".to_string(),
                            )
                        };
                        state.pending_proposal = Some(summary);
                        state.error = Some(OneshotError::gate(err_code, err_msg));
                        let _ = session
                            .send(UiCommand::ProposalDecision {
                                confirm_id: view.confirm_id,
                                decision: ProposalUserDecision::Reject,
                                feedback: None,
                            })
                            .await;
                    }
                    UiEvent::ProposalCommitted {
                        proposal_id,
                        outcome,
                        status,
                    } => {
                        state.update_snapshot(&status);
                        let csum = CommitSummary {
                            proposal_id: proposal_id.as_u64(),
                            head_hash: outcome.head_hash.clone(),
                            changed_files: outcome.changed_files,
                            energy: outcome.energy,
                        };
                        state.committed = Some(csum.clone());
                        if opts.output_format == OutputFormat::StreamJson {
                            let ev_json = json!({
                                "schema_version": JSON_SCHEMA_VERSION,
                                "event": "proposal_committed",
                                "commit": csum,
                            });
                            if let Err(exit) = write_stdout_json_line(stdout, &ev_json) {
                                stdout_write_exit = Some(exit);
                                session.cancel();
                                break;
                            }
                        }
                    }
                    UiEvent::Error {
                        message,
                        code,
                        is_gate_error,
                    } => {
                        if state.error.is_none() {
                            let exit_code = if is_gate_error {
                                EXIT_GATE
                            } else if code.as_deref() == Some("invalid_model") {
                                EXIT_USAGE
                            } else {
                                EXIT_RUNTIME
                            };
                            state.error = Some(OneshotError {
                                exit_code,
                                code: code
                                    .filter(|c| !c.trim().is_empty())
                                    .map(Cow::Owned)
                                    .unwrap_or(Cow::Borrowed("engine_error")),
                                message,
                                is_gate_error,
                            });
                        }
                        if shadow_staging_pending {
                            break;
                        }
                    }
                    UiEvent::Notice { message } => {
                        if shadow_staging_pending {
                            if message.contains("no shadow changes")
                                || message.contains("no active shadow changes")
                                || message == "shadow proposal committed"
                            {
                                break;
                            }
                            if state.error.is_none() && signal_exit.is_none() {
                                state.error = Some(OneshotError::runtime(
                                    "shadow_commit_failed",
                                    message,
                                ));
                            }
                            break;
                        }
                    }
                    UiEvent::TurnFinished {
                        turn_id,
                        outcome,
                        detail,
                        turn,
                        timings,
                        wall_ms,
                        status,
                    } => {
                        state.update_snapshot(&status);
                        state.turn_id = Some(turn_id.as_u64());
                        state.outcome = Some(outcome);
                        state.outcome_detail = detail.clone();
                        state.timings = timings;
                        state.wall_ms = wall_ms;

                        // If ReplayTurn::DeltasAndOutcome emitted no deltas, populate from final round content.
                        if !state.saw_content_delta
                            && let Some(ref t) = turn
                            && let Some(last_round) = t.rounds.last()
                            && !last_round.content.is_empty()
                        {
                            state.content.clone_from(&last_round.content);
                            if state.reasoning.is_empty() && !last_round.reasoning.is_empty() {
                                state.reasoning.clone_from(&last_round.reasoning);
                            }
                            match opts.output_format {
                                OutputFormat::Plain if opts.execution_mode != ExecutionMode::Shadow => {
                                    let out_text = if opts.stdout_is_tty {
                                        let mut s = state.tty_buf.push_and_drain(&last_round.content);
                                        s.push_str(&state.tty_buf.flush_remaining());
                                        s
                                    } else {
                                        last_round.content.clone()
                                    };
                                    if let Err(exit) = write_stdout_bytes(stdout, out_text.as_bytes()) {
                                        stdout_write_exit = Some(exit);
                                        session.cancel();
                                        break;
                                    }
                                }
                                OutputFormat::StreamJson => {
                                    let ev_json = json!({
                                        "schema_version": JSON_SCHEMA_VERSION,
                                        "event": "delta",
                                        "kind": "content",
                                        "text": &last_round.content,
                                    });
                                    if let Err(exit) = write_stdout_json_line(stdout, &ev_json) {
                                        stdout_write_exit = Some(exit);
                                        session.cancel();
                                        break;
                                    }
                                }
                                _ => {}
                            }
                        }

                        if !shadow_staging_pending
                            && opts.execution_mode == ExecutionMode::Shadow
                            && outcome == TurnOutcome::Completed
                            && status.active_shadow.is_some()
                            && state.error.is_none()
                            && signal_exit.is_none()
                        {
                            shadow_staging_pending = true;
                            if session
                                .send(UiCommand::CommitShadow {
                                    message: "shadow verification".to_string(),
                                })
                                .await
                                .is_err()
                            {
                                state.error = Some(OneshotError::runtime(
                                    "driver_closed",
                                    "engine driver closed before shadow staging",
                                ));
                                break;
                            }
                            continue;
                        }
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(exit) = stdout_write_exit {
        drain_until_shutdown(session).await;
        return exit;
    }

    finalize_oneshot(
        session,
        state,
        &opts,
        signal_exit,
        &mut signals,
        sigint_count,
        stdout,
        stderr,
    )
    .await
}

fn build_shadow_summary(view: &ProposalView) -> ShadowSummary {
    let diff = extract_unified_diff(view);
    let (admissible, admissibility_error, diff_entries, probes) = match &view.staged {
        Some(st) => (
            st.admissible,
            st.admissibility_error.clone(),
            st.diff_entries.clone(),
            st.probes.clone(),
        ),
        None => (true, None, Vec::new(), Vec::new()),
    };
    ShadowSummary {
        proposal_id: view.proposal_id.as_u64(),
        energy_before: view.energy_before,
        energy_after: view.energy_after,
        needs_confirm: view.needs_confirm,
        admissible,
        admissibility_error,
        diff_entries,
        probes,
        diff,
    }
}

fn extract_unified_diff(view: &ProposalView) -> String {
    let preview = view.preview.trim_end();
    if let Some((first_line, rest)) = preview.split_once('\n') {
        if (first_line.contains("changed file(s)") || first_line.contains("file(s) changed"))
            && !rest.trim().is_empty()
        {
            return format!("{rest}\n");
        }
        return format!("{preview}\n");
    }

    if let Some(st) = &view.staged
        && !st.diff_entries.is_empty()
    {
        let mut out = String::new();
        for de in &st.diff_entries {
            let prefix = match de.kind.as_str() {
                "added" => "+++",
                "deleted" => "---",
                _ => "~~~",
            };
            out.push_str(&format!("{prefix} {} ({})\n", de.path, de.kind));
        }
        return out;
    }
    String::new()
}

fn check_shadow_gate_result(summary: &ShadowSummary) -> Result<(), OneshotError> {
    if summary.energy_after > 0 || summary.probes.iter().any(|p| !p.passed) {
        return Err(OneshotError::gate(
            "probe_failed",
            format!(
                "shadow invariant probes failed (E: {} -> {})",
                summary.energy_before, summary.energy_after
            ),
        ));
    }
    if !summary.admissible {
        return Err(OneshotError::gate(
            "governance_inadmissible",
            summary
                .admissibility_error
                .clone()
                .unwrap_or_else(|| "shadow proposal failed admissibility".to_string()),
        ));
    }
    Ok(())
}

async fn drain_until_shutdown(mut session: SessionDriver) {
    let deadline = tokio::time::Instant::now() + SIGNAL_SHUTDOWN_GRACE;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, session.recv()).await {
            Ok(Some(UiEvent::TurnFinished { .. })) | Ok(None) | Err(_) => break,
            Ok(Some(_)) => {}
        }
    }
    let _ = tokio::time::timeout(SIGNAL_SHUTDOWN_GRACE, session.shutdown()).await;
}

#[allow(clippy::too_many_arguments)]
async fn finalize_oneshot<WOut: Write, WErr: Write>(
    session: SessionDriver,
    mut state: OneshotState,
    opts: &OneshotRunOptions,
    mut signal_exit: Option<u8>,
    signals: &mut SignalStreams,
    mut sigint_count: u8,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8 {
    let shutdown_res = if signal_exit.is_some() {
        let shutdown_fut = session.shutdown();
        tokio::pin!(shutdown_fut);
        let deadline = tokio::time::Instant::now() + SIGNAL_SHUTDOWN_GRACE;
        loop {
            tokio::select! {
                biased;
                sig = signals.recv_signal() => {
                    if sig == EXIT_SIGTERM && signal_exit == Some(EXIT_SIGTERM) {
                        return EXIT_SIGTERM;
                    }
                    if sig == EXIT_SIGINT {
                        sigint_count = sigint_count.saturating_add(1);
                        if sigint_count >= 2 || signal_exit == Some(EXIT_SIGINT) {
                            return EXIT_SIGINT;
                        }
                        signal_exit = Some(EXIT_SIGINT);
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    break Ok(());
                }
                res = &mut shutdown_fut => {
                    break res;
                }
            }
        }
    } else {
        session.shutdown().await
    };
    if let Err(err) = shutdown_res
        && state.error.is_none()
        && signal_exit.is_none()
    {
        state.error = Some(OneshotError {
            exit_code: err.exit_code(),
            code: Cow::Borrowed("shutdown_error"),
            message: err.to_string(),
            is_gate_error: err.is_gate_error(),
        });
    }

    let final_error = resolve_final_error(&state, signal_exit);
    let exit_code = signal_exit
        .or_else(|| final_error.as_ref().map(|e| e.exit_code))
        .unwrap_or(EXIT_OK);

    match opts.output_format {
        OutputFormat::Plain => {
            if opts.execution_mode == ExecutionMode::Shadow {
                if let Some(ref shadow) = state.shadow {
                    if !shadow.diff.is_empty() {
                        let diff_out = if opts.stdout_is_tty {
                            sanitize_visible(&shadow.diff)
                        } else {
                            shadow.diff.clone()
                        };
                        if let Err(exit) = write_stdout_bytes(stdout, diff_out.as_bytes()) {
                            return exit;
                        }
                    }
                    emit_shadow_stderr(shadow, opts.stderr_is_tty, stderr);
                } else if !state.content.is_empty() && final_error.is_none() {
                    let text = if opts.stdout_is_tty {
                        sanitize_strip_ansi(&state.content)
                    } else {
                        state.content.clone()
                    };
                    if let Err(exit) = write_stdout_bytes(stdout, text.as_bytes()) {
                        return exit;
                    }
                    if !text.ends_with('\n')
                        && let Err(exit) = write_stdout_bytes(stdout, b"\n")
                    {
                        return exit;
                    }
                }
            } else {
                if opts.stdout_is_tty {
                    let rem = state.tty_buf.flush_remaining();
                    if !rem.is_empty()
                        && let Err(exit) = write_stdout_bytes(stdout, rem.as_bytes())
                    {
                        return exit;
                    }
                }
                if !state.content.is_empty()
                    && !state.content.ends_with('\n')
                    && let Err(exit) = write_stdout_bytes(stdout, b"\n")
                {
                    return exit;
                }
            }

            if let Some(ref err) = final_error {
                let code_s = sanitize_tty_line(&err.code, opts.stderr_is_tty);
                let msg = sanitize_tty_line(&err.message, opts.stderr_is_tty);
                let _ = writeln!(stderr, "error ({code_s}): {msg}");
            }
        }
        OutputFormat::Json => {
            let outcome_str = state.outcome.map(|o| format!("{o:?}").to_lowercase());
            let timings_json = format_timings_json(state.timings.as_ref(), state.wall_ms);
            let payload = if let Some(ref err) = final_error {
                json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "ok": false,
                    "exit_code": exit_code,
                    "session_id": state.session_id,
                    "turn_id": state.turn_id,
                    "outcome": outcome_str,
                    "model": state.model,
                    "execution_mode": state.execution_mode.as_str(),
                    "actor_sandbox_mode": state.actor_sandbox_mode.as_str(),
                    "workspace_state": state.workspace_state.as_str(),
                    "content": state.content,
                    "reasoning": state.reasoning,
                    "tool_calls": state.tool_calls,
                    "shadow": state.shadow,
                    "pending_proposal": state.pending_proposal,
                    "stdin_truncated": opts.stdin_truncated,
                    "timings": timings_json,
                    "error": {
                        "code": err.code,
                        "message": err.message,
                        "is_gate_error": err.is_gate_error,
                    },
                })
            } else {
                json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "ok": true,
                    "exit_code": EXIT_OK,
                    "session_id": state.session_id,
                    "turn_id": state.turn_id,
                    "outcome": outcome_str,
                    "model": state.model,
                    "execution_mode": state.execution_mode.as_str(),
                    "actor_sandbox_mode": state.actor_sandbox_mode.as_str(),
                    "workspace_state": state.workspace_state.as_str(),
                    "content": state.content,
                    "reasoning": state.reasoning,
                    "tool_calls": state.tool_calls,
                    "shadow": state.shadow,
                    "committed": state.committed,
                    "stdin_truncated": opts.stdin_truncated,
                    "timings": timings_json,
                })
            };
            if let Err(exit) = write_stdout_json_line(stdout, &payload) {
                return exit;
            }
        }
        OutputFormat::StreamJson => {
            let timings_json = format_timings_json(state.timings.as_ref(), state.wall_ms);
            if let Some(ref err) = final_error {
                let ev_json = json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "event": "error",
                    "ok": false,
                    "exit_code": exit_code,
                    "code": err.code,
                    "message": err.message,
                    "is_gate_error": err.is_gate_error,
                    "pending_proposal": state.pending_proposal,
                });
                if let Err(exit) = write_stdout_json_line(stdout, &ev_json) {
                    return exit;
                }
            }
            let done_json = json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "event": "turn_finished",
                "ok": final_error.is_none() && exit_code == EXIT_OK,
                "exit_code": exit_code,
                "session_id": state.session_id,
                "turn_id": state.turn_id,
                "outcome": state.outcome.map(|o| format!("{o:?}").to_lowercase()),
                "actor_sandbox_mode": state.actor_sandbox_mode.as_str(),
                "timings": timings_json,
            });
            if let Err(exit) = write_stdout_json_line(stdout, &done_json) {
                return exit;
            }
        }
    }

    exit_code
}

fn format_timings_json(timings: Option<&Timings>, wall_ms: u64) -> Value {
    match timings {
        Some(t) => json!({
            "prompt_per_second": t.prompt_per_second,
            "predicted_per_second": t.predicted_per_second,
            "cache_n": t.cache_n,
            "wall_ms": wall_ms,
        }),
        None if wall_ms > 0 => json!({
            "prompt_per_second": null,
            "predicted_per_second": null,
            "cache_n": null,
            "wall_ms": wall_ms,
        }),
        None => Value::Null,
    }
}

fn emit_shadow_stderr<WErr: Write>(shadow: &ShadowSummary, stderr_is_tty: bool, stderr: &mut WErr) {
    let _ = writeln!(
        stderr,
        "shadow: {} changed file(s), E: {} -> {}, admissible={}",
        shadow.diff_entries.len(),
        shadow.energy_before,
        shadow.energy_after,
        shadow.admissible
    );
    for probe in &shadow.probes {
        let status = if probe.passed { "PASS" } else { "FAIL" };
        let clean_name = sanitize_tty_line(&probe.name, stderr_is_tty);
        let _ = writeln!(
            stderr,
            "  probe {clean_name} (weight={}): {status} (exit={})",
            probe.weight, probe.exit_code
        );
        if !probe.passed && !probe.tail.trim().is_empty() {
            let clean_tail = sanitize_visible(&probe.tail);
            let _ = writeln!(stderr, "    {clean_tail}");
        }
    }
    if let Some(ref adm_err) = shadow.admissibility_error {
        let clean_err = sanitize_tty_line(adm_err, stderr_is_tty);
        let _ = writeln!(stderr, "  governance: {clean_err}");
    }
}

fn resolve_final_error(state: &OneshotState, signal_exit: Option<u8>) -> Option<OneshotError> {
    if let Some(sig) = signal_exit {
        return Some(OneshotError {
            exit_code: sig,
            code: Cow::Borrowed(match sig {
                EXIT_SIGINT => "sigint",
                EXIT_SIGTERM => "sigterm",
                _ => "signal",
            }),
            message: format!("interrupted by signal (exit {sig})"),
            is_gate_error: false,
        });
    }
    if let Some(ref err) = state.error {
        return Some(err.clone());
    }
    match state.outcome {
        Some(TurnOutcome::Completed) | None => None,
        Some(TurnOutcome::GovernanceRejected) => Some(OneshotError::gate(
            "governance_rejected",
            state
                .outcome_detail
                .clone()
                .unwrap_or_else(|| "governance rejected".to_string()),
        )),
        Some(TurnOutcome::ContextOverflow) => Some(OneshotError::gate(
            "context_overflow",
            state
                .outcome_detail
                .clone()
                .unwrap_or_else(|| "context window exceeded".to_string()),
        )),
        Some(TurnOutcome::DoomLoop) => Some(OneshotError::gate(
            "doom_loop",
            state
                .outcome_detail
                .clone()
                .unwrap_or_else(|| "doom loop detected".to_string()),
        )),
        Some(TurnOutcome::MaxRoundsExceeded) => Some(OneshotError::gate(
            "max_rounds_exceeded",
            state
                .outcome_detail
                .clone()
                .unwrap_or_else(|| "maximum tool rounds exceeded".to_string()),
        )),
        Some(TurnOutcome::ProviderError) => Some(OneshotError::runtime(
            "provider_error",
            state
                .outcome_detail
                .clone()
                .unwrap_or_else(|| "provider request failed".to_string()),
        )),
        Some(TurnOutcome::Cancelled) => Some(OneshotError::runtime(
            "cancelled",
            state
                .outcome_detail
                .clone()
                .unwrap_or_else(|| "turn cancelled".to_string()),
        )),
    }
}

async fn recv_opt_signal(sig: &mut Option<tokio::signal::unix::Signal>) {
    match sig.as_mut() {
        Some(s) => {
            let _ = s.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

pub(crate) fn sanitize_tty_line(s: &str, is_tty: bool) -> String {
    if is_tty {
        sanitize_visible_single_line(s)
    } else {
        s.to_string()
    }
}

pub(crate) fn stdout_write_error_exit_code(err: &io::Error) -> u8 {
    if err.kind() == io::ErrorKind::BrokenPipe {
        EXIT_SIGPIPE
    } else {
        EXIT_RUNTIME
    }
}

pub(crate) fn write_all_flush<W: Write>(w: &mut W, bytes: &[u8]) -> io::Result<()> {
    w.write_all(bytes)?;
    w.flush()
}

pub(crate) fn write_json_line<W: Write>(w: &mut W, val: &Value) -> io::Result<()> {
    let line = serde_json::to_string(val).map_err(io::Error::other)?;
    w.write_all(line.as_bytes())?;
    w.write_all(b"\n")?;
    w.flush()
}

pub(crate) fn write_stdout_bytes<W: Write>(w: &mut W, bytes: &[u8]) -> Result<(), u8> {
    write_all_flush(w, bytes).map_err(|e| stdout_write_error_exit_code(&e))
}

pub(crate) fn write_stdout_json_line<W: Write>(w: &mut W, val: &Value) -> Result<(), u8> {
    write_json_line(w, val).map_err(|e| stdout_write_error_exit_code(&e))
}

// ---------------------------------------------------------------------------
// `len doctor` — Strictly Read-Only Environment Audit
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditLevel {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditCheck {
    pub name: String,
    pub status: AuditLevel,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EndpointCheck {
    pub base_url: String,
    pub network_policy: String,
    pub reachable: bool,
    pub models: Vec<String>,
    pub detail: String,
    pub policy_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct XdgPathCheck {
    pub label: String,
    pub path: PathBuf,
    pub exists: bool,
    pub expected_mode: String,
    pub actual_mode: Option<String>,
    pub status: AuditLevel,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DoctorReport {
    pub schema_version: u32,
    pub ok: bool,
    pub exit_code: u8,
    pub config_source: String,
    pub config_path: PathBuf,
    pub system_prompt_source: String,
    pub system_prompt_path: PathBuf,
    pub endpoint: EndpointCheck,
    pub sandbox: Vec<AuditCheck>,
    pub xdg_permissions: Vec<XdgPathCheck>,
    pub workspace: WorkspaceInspection,
    pub legacy_migration_hint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub output_format: OutputFormat,
    pub stdout_is_tty: bool,
    pub exe_path: Option<PathBuf>,
}

/// Probe configured endpoint connectivity strictly read-only with a short timeout.
pub async fn probe_endpoint_for_doctor(runtime: &RuntimeConfig) -> EndpointCheck {
    let base_url = runtime.config.base_url.clone();
    let policy_str = runtime.config.network_policy.as_str().to_string();
    let mut cfg = provider_config_from_runtime(runtime, "doctor-probe");
    cfg.timeouts.connect = DOCTOR_PROBE_TIMEOUT;
    cfg.timeouts.metadata_probe = DOCTOR_PROBE_TIMEOUT;
    cfg.timeouts.health_probe = Duration::from_secs(1);

    let provider = match LocalHttpProvider::new(cfg) {
        Ok(p) => p,
        Err(err) => {
            let is_policy = matches!(
                err,
                ProviderTransportError::NetworkPolicyDenied { .. }
                    | ProviderTransportError::PlaintextAuthRefused(_)
                    | ProviderTransportError::TlsFeatureDisabled(_)
                    | ProviderTransportError::InvalidEndpoint(_)
            );
            return EndpointCheck {
                base_url,
                network_policy: policy_str,
                reachable: false,
                models: Vec::new(),
                detail: err.to_string(),
                policy_error: is_policy,
            };
        }
    };

    let cancel = CancellationToken::new();
    match tokio::time::timeout(DOCTOR_PROBE_TIMEOUT, provider.probe(&cancel)).await {
        Ok(Ok(ProbeReport { models, health, .. })) => {
            let model_ids: Vec<String> = models.into_iter().map(|m| m.id).collect();
            let health_note = if health.available {
                "health=ok"
            } else {
                "health=n/a"
            };
            EndpointCheck {
                base_url,
                network_policy: policy_str,
                reachable: true,
                detail: format!("online ({} model(s), {health_note})", model_ids.len()),
                models: model_ids,
                policy_error: false,
            }
        }
        Ok(Err(err)) => {
            let is_policy = matches!(
                err,
                ProviderTransportError::NetworkPolicyDenied { .. }
                    | ProviderTransportError::PlaintextAuthRefused(_)
                    | ProviderTransportError::TlsFeatureDisabled(_)
            );
            EndpointCheck {
                base_url,
                network_policy: policy_str,
                reachable: false,
                models: Vec::new(),
                detail: format!("offline ({err})"),
                policy_error: is_policy,
            }
        }
        Err(_) => EndpointCheck {
            base_url,
            network_policy: policy_str,
            reachable: false,
            models: Vec::new(),
            detail: "offline (probe timed out)".to_string(),
            policy_error: false,
        },
    }
}

/// Perform a strictly read-only environment audit (`zero` filesystem mutations).
#[must_use]
pub fn audit_environment_readonly(
    runtime: &RuntimeConfig,
    exe_path: Option<&Path>,
    endpoint: EndpointCheck,
) -> DoctorReport {
    let mut sandbox = vec![
        probe_userns_readiness(),
        probe_openat2_readiness(&runtime.workspace),
        probe_landlock_v3_readiness(),
        probe_sandbox_mode(runtime.config.sandbox.mode),
        probe_dns_file_readonly("/etc/resolv.conf", "dns_resolv_conf"),
        probe_dns_file_readonly("/etc/hosts", "dns_hosts"),
    ];
    sandbox.extend(audit_allow_path_entries(runtime));

    let xdg_permissions = audit_xdg_permissions(runtime);
    let workspace =
        inspect_workspace(&runtime.workspace).unwrap_or_else(|err| WorkspaceInspection {
            state: WorkspaceState::LiveDiverged,
            root: runtime.workspace.clone(),
            detail: Some(err.to_string()),
            head_hash: None,
            world_hash: None,
            law_hash: None,
            energy: None,
            chain_len: None,
            active_shadow: None,
        });

    let legacy_migration_hint = detect_legacy_config_hint(exe_path, &runtime.xdg.config_file());

    let has_xdg_defect = xdg_permissions.iter().any(|c| c.status == AuditLevel::Fail);
    let has_policy_defect = endpoint.policy_error;
    let ok = !has_xdg_defect && !has_policy_defect;
    let exit_code = if has_xdg_defect || has_policy_defect {
        EXIT_GATE
    } else {
        EXIT_OK
    };

    DoctorReport {
        schema_version: JSON_SCHEMA_VERSION,
        ok,
        exit_code,
        config_source: runtime.source.as_str().to_string(),
        config_path: runtime.config_path.clone(),
        system_prompt_source: runtime.system_prompt_source.as_str().to_string(),
        system_prompt_path: runtime.system_prompt_path.clone(),
        endpoint,
        sandbox,
        xdg_permissions,
        workspace,
        legacy_migration_hint,
    }
}

/// Run `len doctor` and write the report to `stdout`.
pub async fn run_doctor<WOut: Write>(
    runtime: &RuntimeConfig,
    opts: DoctorOptions,
    stdout: &mut WOut,
) -> u8 {
    let endpoint = probe_endpoint_for_doctor(runtime).await;
    let report = audit_environment_readonly(runtime, opts.exe_path.as_deref(), endpoint);
    write_doctor_report(&report, opts.output_format, opts.stdout_is_tty, stdout)
}

pub(crate) fn write_doctor_report<WOut: Write>(
    report: &DoctorReport,
    format: OutputFormat,
    stdout_is_tty: bool,
    stdout: &mut WOut,
) -> u8 {
    match format {
        OutputFormat::Json => {
            let val = serde_json::to_value(report).unwrap_or_else(|e| {
                json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "ok": false,
                    "exit_code": EXIT_RUNTIME,
                    "error": e.to_string(),
                })
            });
            if let Err(exit) = write_stdout_json_line(stdout, &val) {
                return exit;
            }
        }
        OutputFormat::StreamJson => {
            let val = json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "event": "doctor_report",
                "report": report,
            });
            if let Err(exit) = write_stdout_json_line(stdout, &val) {
                return exit;
            }
        }
        OutputFormat::Plain => {
            let mut buf = String::new();
            buf.push_str(&format!(
                "config: {} ({})\n",
                sanitize_tty_line(&report.config_source, stdout_is_tty),
                sanitize_tty_line(&report.config_path.display().to_string(), stdout_is_tty)
            ));
            buf.push_str(&format!(
                "system_prompt: {} ({})\n",
                sanitize_tty_line(&report.system_prompt_source, stdout_is_tty),
                sanitize_tty_line(
                    &report.system_prompt_path.display().to_string(),
                    stdout_is_tty
                )
            ));
            let ep_tag = if report.endpoint.reachable {
                "ok"
            } else if report.endpoint.policy_error {
                "fail"
            } else {
                "advisory"
            };
            buf.push_str(&format!(
                "endpoint [{}]: {} (policy={}) — {}\n",
                ep_tag,
                sanitize_tty_line(&report.endpoint.base_url, stdout_is_tty),
                sanitize_tty_line(&report.endpoint.network_policy, stdout_is_tty),
                sanitize_tty_line(&report.endpoint.detail, stdout_is_tty)
            ));
            for chk in &report.sandbox {
                let lvl = match chk.status {
                    AuditLevel::Ok => "ok",
                    AuditLevel::Warn => "warn",
                    AuditLevel::Fail => "fail",
                };
                buf.push_str(&format!(
                    "sandbox.{} [{}]: {}\n",
                    chk.name,
                    lvl,
                    sanitize_tty_line(&chk.detail, stdout_is_tty)
                ));
            }
            for x in &report.xdg_permissions {
                let lvl = match x.status {
                    AuditLevel::Ok => "ok",
                    AuditLevel::Warn => "warn",
                    AuditLevel::Fail => "fail",
                };
                buf.push_str(&format!(
                    "xdg.{} [{}]: {} ({})\n",
                    x.label,
                    lvl,
                    sanitize_tty_line(&x.detail, stdout_is_tty),
                    sanitize_tty_line(&x.path.display().to_string(), stdout_is_tty)
                ));
            }
            buf.push_str(&format!(
                "workspace: {} ({})\n",
                report.workspace.state.as_str(),
                sanitize_tty_line(&report.workspace.root.display().to_string(), stdout_is_tty)
            ));
            if let Some(ref hint) = report.legacy_migration_hint {
                buf.push_str(&format!(
                    "migration_hint: {}\n",
                    sanitize_tty_line(hint, stdout_is_tty)
                ));
            }
            if let Err(exit) = write_stdout_bytes(stdout, buf.as_bytes()) {
                return exit;
            }
        }
    }
    report.exit_code
}

fn probe_sandbox_mode(mode: ActorSandboxMode) -> AuditCheck {
    match mode {
        ActorSandboxMode::Confined => AuditCheck {
            name: "sandbox_mode".to_string(),
            status: AuditLevel::Ok,
            detail: "confined (network isolated; Landlock & CLONE_NEWPID enforced)".to_string(),
        },
        ActorSandboxMode::Networked => AuditCheck {
            name: "sandbox_mode".to_string(),
            status: AuditLevel::Ok,
            detail: "networked (outbound network permitted; Landlock & CLONE_NEWPID enforced)"
                .to_string(),
        },
        ActorSandboxMode::Host => AuditCheck {
            name: "sandbox_mode".to_string(),
            status: AuditLevel::Warn,
            detail: "host (advisory: Landlock & CLONE_NEWPID are disabled)".to_string(),
        },
        ActorSandboxMode::System => AuditCheck {
            name: "sandbox_mode".to_string(),
            status: AuditLevel::Warn,
            detail: "system (advisory: commands and edits act on the live system)".to_string(),
        },
    }
}

fn probe_dns_file_readonly(path_str: &str, name: &str) -> AuditCheck {
    let meta = match std::fs::symlink_metadata(path_str) {
        Ok(m) => m,
        Err(err) => {
            return AuditCheck {
                name: name.to_string(),
                status: AuditLevel::Warn,
                detail: format!("{path_str} unavailable ({err})"),
            };
        }
    };

    let symlink_note = if meta.file_type().is_symlink() {
        match std::fs::read_link(path_str) {
            Ok(target) => format!(" (symlink -> {})", target.display()),
            Err(_) => " (symlink)".to_string(),
        }
    } else {
        String::new()
    };

    let fd = match open(
        path_str,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(err) => {
            return AuditCheck {
                name: name.to_string(),
                status: AuditLevel::Warn,
                detail: format!("{path_str} not readable{symlink_note}: {err}"),
            };
        }
    };

    match fstat(&fd) {
        Ok(st) if FileType::from_raw_mode(st.st_mode as _) == FileType::RegularFile => AuditCheck {
            name: name.to_string(),
            status: AuditLevel::Ok,
            detail: format!("{path_str} readable{symlink_note}"),
        },
        Ok(_) => AuditCheck {
            name: name.to_string(),
            status: AuditLevel::Warn,
            detail: format!("{path_str} is not a regular file{symlink_note}"),
        },
        Err(err) => AuditCheck {
            name: name.to_string(),
            status: AuditLevel::Warn,
            detail: format!("{path_str} stat failed{symlink_note}: {err}"),
        },
    }
}

fn audit_allow_path_entries(runtime: &RuntimeConfig) -> Vec<AuditCheck> {
    let home = std::env::var_os("HOME");
    audit_allow_path_entries_with_home(runtime, home.as_deref())
}

fn audit_allow_path_entries_with_home(
    runtime: &RuntimeConfig,
    home_env: Option<&OsStr>,
) -> Vec<AuditCheck> {
    let canon_ws = std::fs::canonicalize(&runtime.workspace).ok();
    let mut checks = Vec::new();

    for (name, raw) in runtime
        .config
        .effective_read_allow()
        .into_iter()
        .map(|p| ("sandbox_read_allow", p))
        .chain(
            runtime
                .config
                .sandbox
                .rw_allow
                .iter()
                .cloned()
                .map(|p| ("sandbox_rw_allow", p)),
        )
    {
        let expanded = match expand_actor_allow_entry(&raw, home_env) {
            Ok(p) => p,
            Err(reason) => {
                checks.push(AuditCheck {
                    name: name.to_string(),
                    status: AuditLevel::Warn,
                    detail: format!("{} cannot be expanded ({reason})", raw.display()),
                });
                continue;
            }
        };

        let meta = match std::fs::symlink_metadata(&expanded) {
            Ok(m) => m,
            Err(err) => {
                checks.push(AuditCheck {
                    name: name.to_string(),
                    status: AuditLevel::Warn,
                    detail: format!(
                        "{} does not exist or cannot be stat'd ({err})",
                        expanded.display()
                    ),
                });
                continue;
            }
        };

        let is_symlink = meta.file_type().is_symlink();
        let inside_ws = canon_ws.as_ref().is_some_and(|ws_root| {
            std::fs::canonicalize(&expanded)
                .ok()
                .is_some_and(|cand| &cand == ws_root || cand.starts_with(ws_root))
        });

        let (status, detail) = match (is_symlink, inside_ws) {
            (true, true) => (
                AuditLevel::Warn,
                format!(
                    "{} is a symlink and resolves inside active workspace",
                    expanded.display()
                ),
            ),
            (true, false) => (
                AuditLevel::Warn,
                format!("{} is a leaf symlink (advisory)", expanded.display()),
            ),
            (false, true) => (
                AuditLevel::Warn,
                format!(
                    "{} resolves inside active workspace ({})",
                    expanded.display(),
                    runtime.workspace.display()
                ),
            ),
            (false, false) => (AuditLevel::Ok, format!("{} exists", expanded.display())),
        };
        checks.push(AuditCheck {
            name: name.to_string(),
            status,
            detail,
        });
    }

    checks
}

fn probe_userns_readiness() -> AuditCheck {
    let ns_ok = std::fs::symlink_metadata("/proc/self/ns/user").is_ok();
    if !ns_ok {
        return AuditCheck {
            name: "userns".to_string(),
            status: AuditLevel::Warn,
            detail: "/proc/self/ns/user absent (kernel user namespaces unavailable)".to_string(),
        };
    }
    let max_userns = read_proc_u64("/proc/sys/user/max_user_namespaces");
    if max_userns == Some(0) {
        return AuditCheck {
            name: "userns".to_string(),
            status: AuditLevel::Warn,
            detail: "user.max_user_namespaces=0 (unprivileged user namespaces disabled)"
                .to_string(),
        };
    }
    let uid = getuid().as_raw();
    if uid != 0 && read_proc_u64("/proc/sys/kernel/unprivileged_userns_clone") == Some(0) {
        return AuditCheck {
            name: "userns".to_string(),
            status: AuditLevel::Warn,
            detail: "kernel.unprivileged_userns_clone=0".to_string(),
        };
    }
    if uid != 0
        && read_proc_u64("/proc/sys/kernel/apparmor_restrict_unprivileged_userns") == Some(1)
    {
        return AuditCheck {
            name: "userns".to_string(),
            status: AuditLevel::Warn,
            detail: "kernel.apparmor_restrict_unprivileged_userns=1 (sandbox may require AppArmor profile or sysctl)".to_string(),
        };
    }
    AuditCheck {
        name: "userns".to_string(),
        status: AuditLevel::Ok,
        detail: "available".to_string(),
    }
}

fn read_proc_u64(path: &str) -> Option<u64> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn probe_openat2_readiness(workspace: &Path) -> AuditCheck {
    let dir_fd = open(
        workspace,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .or_else(|_| {
        open(
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
    });
    let Ok(dir_fd) = dir_fd else {
        return AuditCheck {
            name: "openat2".to_string(),
            status: AuditLevel::Warn,
            detail: "could not open directory FD to probe openat2".to_string(),
        };
    };

    match openat2(
        &dir_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    ) {
        Ok(_) => AuditCheck {
            name: "openat2".to_string(),
            status: AuditLevel::Ok,
            detail: "supported (RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV)"
                .to_string(),
        },
        Err(Errno::NOSYS) => AuditCheck {
            name: "openat2".to_string(),
            status: AuditLevel::Warn,
            detail: "unsupported by running kernel (ENOSYS)".to_string(),
        },
        Err(err) => AuditCheck {
            name: "openat2".to_string(),
            status: AuditLevel::Warn,
            detail: format!("probe returned {err}"),
        },
    }
}

fn probe_landlock_v3_readiness() -> AuditCheck {
    // Call `Ruleset::create()` with `CompatLevel::HardRequirement` for ABI V3 without calling
    // `restrict_self()`, keeping the current process and test runner completely unrestricted.
    match Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V3))
        .and_then(|r| r.create())
    {
        Ok(_) => AuditCheck {
            name: "landlock_v3".to_string(),
            status: AuditLevel::Ok,
            detail: "ABI V3 supported (FullyEnforced-capable)".to_string(),
        },
        Err(err) => AuditCheck {
            name: "landlock_v3".to_string(),
            status: AuditLevel::Warn,
            detail: format!("ABI V3 unavailable ({err})"),
        },
    }
}

fn audit_xdg_permissions(runtime: &RuntimeConfig) -> Vec<XdgPathCheck> {
    let xdg = &runtime.xdg;
    let paths = xdg.to_store_paths();

    let mut checks = Vec::new();
    for (label, dir) in [
        ("config_dir", xdg.config_dir.as_path()),
        ("data_dir", xdg.data_dir.as_path()),
        ("sessions_dir", paths.sessions_dir().as_path()),
        ("undo_dir", paths.undo_dir().as_path()),
        ("cache_dir", xdg.cache_dir.as_path()),
        ("shadows_dir", paths.shadows_dir().as_path()),
        ("state_dir", xdg.state_dir.as_path()),
        ("logs_dir", paths.logs_dir().as_path()),
    ] {
        checks.push(check_existing_dir_0700(label, dir));
    }

    for (label, file, strict_0600) in [
        ("config_file", xdg.config_file(), false),
        ("system_prompt_file", xdg.system_prompt_file(), false),
        ("cachedir_tag", paths.cachedir_tag_path(), true),
        ("index_db", paths.index_db_path(), true),
        ("gc_lock", paths.gc_lock_path(), true),
        ("gc_stamp", paths.gc_stamp_path(), true),
    ] {
        checks.push(check_existing_file_0600(label, &file, strict_0600));
    }

    // If --config or --system-prompt pointed to non-XDG files, audit those read-only too.
    if runtime.config_path != xdg.config_file()
        && let ConfigSource::File(ref p) = runtime.source
    {
        checks.push(check_existing_file_0600("explicit_config", p, false));
    }
    if runtime.system_prompt_path != xdg.system_prompt_file()
        && let ConfigSource::File(ref p) = runtime.system_prompt_source
    {
        checks.push(check_existing_file_0600("explicit_system_prompt", p, false));
    }

    checks
}

fn check_existing_dir_0700(label: &str, dir: &Path) -> XdgPathCheck {
    match open_existing_dir_checked(dir, true) {
        Ok(None) => XdgPathCheck {
            label: label.to_string(),
            path: dir.to_path_buf(),
            exists: false,
            expected_mode: "0700".to_string(),
            actual_mode: None,
            status: AuditLevel::Ok,
            detail: "absent (not created)".to_string(),
        },
        Ok(Some(fd)) => {
            let mode = fstat(&fd)
                .ok()
                .map(|st| format!("{:04o}", st.st_mode & 0o777));
            XdgPathCheck {
                label: label.to_string(),
                path: dir.to_path_buf(),
                exists: true,
                expected_mode: "0700".to_string(),
                actual_mode: mode,
                status: AuditLevel::Ok,
                detail: "mode 0700 verified".to_string(),
            }
        }
        Err(err) => {
            let actual_mode = std::fs::symlink_metadata(dir).ok().map(|m| {
                use std::os::unix::fs::PermissionsExt;
                format!("{:04o}", m.permissions().mode() & 0o777)
            });
            XdgPathCheck {
                label: label.to_string(),
                path: dir.to_path_buf(),
                exists: actual_mode.is_some(),
                expected_mode: "0700".to_string(),
                actual_mode,
                status: AuditLevel::Fail,
                detail: err.to_string(),
            }
        }
    }
}

fn check_existing_file_0600(label: &str, file: &Path, strict_0600: bool) -> XdgPathCheck {
    let Some(parent) = file.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return XdgPathCheck {
            label: label.to_string(),
            path: file.to_path_buf(),
            exists: false,
            expected_mode: "0600".to_string(),
            actual_mode: None,
            status: AuditLevel::Fail,
            detail: "missing parent directory".to_string(),
        };
    };
    let Some(leaf) = file.file_name().and_then(|s| s.to_str()) else {
        return XdgPathCheck {
            label: label.to_string(),
            path: file.to_path_buf(),
            exists: false,
            expected_mode: "0600".to_string(),
            actual_mode: None,
            status: AuditLevel::Fail,
            detail: "invalid UTF-8 filename".to_string(),
        };
    };

    let dir_fd = match open_existing_dir_checked(parent, false) {
        Ok(Some(fd)) => fd,
        Ok(None) => {
            return XdgPathCheck {
                label: label.to_string(),
                path: file.to_path_buf(),
                exists: false,
                expected_mode: "0600".to_string(),
                actual_mode: None,
                status: AuditLevel::Ok,
                detail: "absent (not created)".to_string(),
            };
        }
        Err(err) => {
            return XdgPathCheck {
                label: label.to_string(),
                path: file.to_path_buf(),
                exists: false,
                expected_mode: "0600".to_string(),
                actual_mode: None,
                status: AuditLevel::Fail,
                detail: err.to_string(),
            };
        }
    };

    let fd = match openat(
        &dir_fd,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => {
            return XdgPathCheck {
                label: label.to_string(),
                path: file.to_path_buf(),
                exists: false,
                expected_mode: "0600".to_string(),
                actual_mode: None,
                status: AuditLevel::Ok,
                detail: "absent (not created)".to_string(),
            };
        }
        Err(Errno::LOOP) => {
            return XdgPathCheck {
                label: label.to_string(),
                path: file.to_path_buf(),
                exists: true,
                expected_mode: "0600".to_string(),
                actual_mode: None,
                status: AuditLevel::Fail,
                detail: "symbolic link refused (O_NOFOLLOW)".to_string(),
            };
        }
        Err(err) => {
            return XdgPathCheck {
                label: label.to_string(),
                path: file.to_path_buf(),
                exists: true,
                expected_mode: "0600".to_string(),
                actual_mode: None,
                status: AuditLevel::Fail,
                detail: format!("open failed: {err}"),
            };
        }
    };

    match verify_file_mode(&fd, file, strict_0600) {
        Ok(st) => {
            let bits = st.st_mode & 0o777;
            let mode_str = format!("{bits:04o}");
            if !strict_0600 && (bits & 0o022) != 0 {
                XdgPathCheck {
                    label: label.to_string(),
                    path: file.to_path_buf(),
                    exists: true,
                    expected_mode: "0600".to_string(),
                    actual_mode: Some(mode_str.clone()),
                    status: AuditLevel::Fail,
                    detail: format!("unsafe group/other write permissions ({mode_str})"),
                }
            } else if !strict_0600 && (bits & 0o077) != 0 {
                XdgPathCheck {
                    label: label.to_string(),
                    path: file.to_path_buf(),
                    exists: true,
                    expected_mode: "0600".to_string(),
                    actual_mode: Some(mode_str.clone()),
                    status: AuditLevel::Warn,
                    detail: format!("mode {mode_str} (recommended 0600)"),
                }
            } else {
                XdgPathCheck {
                    label: label.to_string(),
                    path: file.to_path_buf(),
                    exists: true,
                    expected_mode: "0600".to_string(),
                    actual_mode: Some(mode_str),
                    status: AuditLevel::Ok,
                    detail: "mode 0600 verified".to_string(),
                }
            }
        }
        Err(err) => {
            let actual_mode = fstat(&fd)
                .ok()
                .map(|st| format!("{:04o}", st.st_mode & 0o777));
            XdgPathCheck {
                label: label.to_string(),
                path: file.to_path_buf(),
                exists: true,
                expected_mode: "0600".to_string(),
                actual_mode,
                status: AuditLevel::Fail,
                detail: err.to_string(),
            }
        }
    }
}

/// Read-only check for legacy `<exe>/../config/len/config.toml` when XDG config is absent.
#[must_use]
pub fn detect_legacy_config_hint(
    exe_path: Option<&Path>,
    xdg_config_file: &Path,
) -> Option<String> {
    if xdg_config_file.symlink_metadata().is_ok() {
        return None;
    }
    let exe = exe_path?;
    let exe_dir = exe.parent()?;
    let prefix_dir = exe_dir.parent()?;
    let candidate = prefix_dir.join("config").join("len").join("config.toml");
    if candidate.symlink_metadata().is_ok() {
        Some(format!(
            "legacy configuration found at {} while XDG config {} is absent; migrate it or run `len init`",
            candidate.display(),
            xdg_config_file.display()
        ))
    } else {
        None
    }
}

pub(crate) fn config_error_exit_code(err: &ConfigError) -> u8 {
    match err {
        ConfigError::Io { .. } => EXIT_RUNTIME,
        _ => EXIT_USAGE,
    }
}

fn verify_dir_ancestor_fd(fd: &OwnedFd, path: &Path) -> Result<(), (u8, &'static str, String)> {
    let st = fstat(fd).map_err(|e| {
        (
            EXIT_USAGE,
            "invalid_path",
            format!("failed to stat directory {}: {e}", path.display()),
        )
    })?;
    if FileType::from_raw_mode(st.st_mode as _) != FileType::Directory {
        return Err((
            EXIT_USAGE,
            "invalid_path",
            format!("expected directory at {}", path.display()),
        ));
    }
    let uid = getuid().as_raw();
    if st.st_uid != uid && st.st_uid != 0 {
        return Err((
            EXIT_USAGE,
            "invalid_path",
            format!(
                "ancestor directory {} is not owned by current user or root",
                path.display()
            ),
        ));
    }
    if (st.st_mode & 0o002) != 0 && (st.st_mode & 0o1000) == 0 {
        return Err((
            EXIT_USAGE,
            "invalid_path",
            format!(
                "ancestor directory {} mode {:04o} is world-writable without sticky bit",
                path.display(),
                st.st_mode & 0o7777
            ),
        ));
    }
    Ok(())
}

fn open_dir_ancestors_checked(dir: &Path) -> Result<Option<OwnedFd>, (u8, &'static str, String)> {
    if !dir.is_absolute() || dir.as_os_str().as_encoded_bytes().contains(&0) {
        return Err((
            EXIT_USAGE,
            "invalid_path",
            format!(
                "directory '{}' must be an absolute path without NUL bytes",
                dir.display()
            ),
        ));
    }

    let mut segments: Vec<OsString> = Vec::new();
    for comp in dir.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => segments.push(seg.to_os_string()),
            Component::ParentDir => {
                return Err((
                    EXIT_USAGE,
                    "invalid_path",
                    format!(
                        "directory path '{}' must not contain '..' components",
                        dir.display()
                    ),
                ));
            }
            Component::CurDir | Component::Prefix(_) => {
                return Err((
                    EXIT_USAGE,
                    "invalid_path",
                    format!("invalid directory segment in '{}'", dir.display()),
                ));
            }
        }
    }

    let root = Path::new("/");
    let mut cur_fd = open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        (
            EXIT_USAGE,
            "invalid_path",
            format!("failed to open '/': {e}"),
        )
    })?;
    verify_dir_ancestor_fd(&cur_fd, root)?;

    let mut cur_path = PathBuf::from("/");
    for seg in segments {
        cur_path.push(&seg);
        let fd = match openat(
            &cur_fd,
            &seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) => {
                return Err((
                    EXIT_USAGE,
                    "invalid_path",
                    format!(
                        "symbolic link directory refused (O_NOFOLLOW) at {}",
                        cur_path.display()
                    ),
                ));
            }
            Err(Errno::NOTDIR) => {
                return Err((
                    EXIT_USAGE,
                    "invalid_path",
                    format!("expected directory at {}", cur_path.display()),
                ));
            }
            Err(e) => {
                return Err((
                    EXIT_USAGE,
                    "invalid_path",
                    format!("failed to open directory {}: {e}", cur_path.display()),
                ));
            }
        };
        verify_dir_ancestor_fd(&fd, &cur_path)?;
        cur_fd = fd;
    }

    Ok(Some(cur_fd))
}

pub(crate) fn safe_open_regular_read(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, (u8, &'static str, String)> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err((
            EXIT_USAGE,
            "invalid_path",
            format!("path '{}' must have a parent directory", path.display()),
        ));
    };
    let Some(leaf) = path.file_name().filter(|s| !s.is_empty()) else {
        return Err((
            EXIT_USAGE,
            "invalid_path",
            format!("path '{}' must end in a filename", path.display()),
        ));
    };
    let Some(dir_fd) = open_dir_ancestors_checked(parent)? else {
        return Err((
            EXIT_USAGE,
            "not_found",
            format!("file not found: {}", path.display()),
        ));
    };
    let fd = match openat(
        &dir_fd,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => {
            return Err((
                EXIT_USAGE,
                "not_found",
                format!("file not found: {}", path.display()),
            ));
        }
        Err(Errno::LOOP) => {
            return Err((
                EXIT_USAGE,
                "symlink_refused",
                format!("symbolic link refused at {}", path.display()),
            ));
        }
        Err(Errno::ISDIR | Errno::NXIO) => {
            return Err((
                EXIT_USAGE,
                "invalid_file_type",
                format!("expected regular file at {}", path.display()),
            ));
        }
        Err(e) => {
            return Err((
                EXIT_RUNTIME,
                "io_error",
                format!("failed to open {}: {e}", path.display()),
            ));
        }
    };
    let st = fstat(&fd).map_err(|e| {
        (
            EXIT_RUNTIME,
            "io_error",
            format!("failed to stat {}: {e}", path.display()),
        )
    })?;
    if FileType::from_raw_mode(st.st_mode as _) != FileType::RegularFile {
        return Err((
            EXIT_USAGE,
            "invalid_file_type",
            format!("expected regular file at {}", path.display()),
        ));
    }
    crate::store::read_fd_bounded(&fd, path, max_bytes).map_err(|err| match err {
        StoreError::FileTooLarge { .. } => (EXIT_USAGE, "file_too_large", err.to_string()),
        StoreError::Io { .. } => (EXIT_RUNTIME, "io_error", err.to_string()),
        other => (EXIT_USAGE, "file_read_error", other.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use len_core::{ApiFunctionCall, ApiToolCall, CompletionOutcome, CorePolicy};
    use tempfile::TempDir;

    use crate::config::ConfigLoadOptions;
    use crate::provider::{
        BoxFuture, CompletionRequest, DeltaSink, HealthInfo, ModelInfo, ProbeReport, PropsInfo,
        ReplayMockProvider, ReplayTurn, ServerCapabilities,
    };
    use crate::store::EphemeralStore;
    use crate::workspace::{
        InMemoryWorkspace, ProbeOutcomePreview, UnmanagedStorageRoots, UnmanagedWorkspace,
        WorkspaceConfig,
    };

    fn test_policy(mode: ExecutionMode, state: WorkspaceState) -> CorePolicy {
        CorePolicy {
            model: "test-model".to_string(),
            execution_mode: mode,
            workspace_state: state,
            ..CorePolicy::default()
        }
    }

    fn default_oneshot_opts(prompt: &str, mode: ExecutionMode) -> OneshotRunOptions {
        OneshotRunOptions {
            prompt: prompt.to_string(),
            execution_mode: mode,
            mode_explicit: true,
            output_format: OutputFormat::Plain,
            quiet: false,
            stdin_is_tty: false,
            stdout_is_tty: false,
            stderr_is_tty: false,
            stdin_truncated: false,
            probe_on_start: false,
            install_signal_handlers: false,
        }
    }

    fn stop_outcome(content: &str) -> CompletionOutcome {
        CompletionOutcome {
            content: content.to_string(),
            reasoning_content: String::new(),
            tool_calls: Vec::new(),
            finish_reason: "stop".to_string(),
            usage: None,
            timings: None,
            wall_ms: 0,
        }
    }

    fn tool_outcome(calls: Vec<ApiToolCall>) -> CompletionOutcome {
        CompletionOutcome {
            content: String::new(),
            reasoning_content: String::new(),
            tool_calls: calls,
            finish_reason: "tool_calls".to_string(),
            usage: None,
            timings: None,
            wall_ms: 0,
        }
    }

    #[test]
    fn stdin_composition_enforces_4mib_cap_truncation_nul_utf8_empty_no_stdin_and_nonce() {
        // 1. > 4 MiB fails closed with exit 2 unless --truncate-stdin
        let oversized = vec![b'a'; MAX_STDIN_BYTES + 1];
        let err = read_and_compose_prompt(
            Some("summarize"),
            Cursor::new(oversized.clone()),
            &StdinComposeOptions {
                no_stdin: false,
                truncate_stdin: false,
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code, EXIT_USAGE);
        assert_eq!(err.code, "stdin_too_large");

        // 2. --truncate-stdin truncates cleanly on a UTF-8 char boundary (4-byte emoji straddling 4 MiB)
        let mut straddle = vec![b'a'; MAX_STDIN_BYTES - 2];
        straddle.extend_from_slice("🦀tail".as_bytes()); // '🦀' starts at MAX_STDIN_BYTES-2 (4 bytes)
        let trunc = read_and_compose_prompt(
            Some("summarize"),
            Cursor::new(straddle),
            &StdinComposeOptions {
                no_stdin: false,
                truncate_stdin: true,
            },
        )
        .unwrap();
        assert!(trunc.stdin_truncated);
        assert_eq!(trunc.stdin_bytes, MAX_STDIN_BYTES - 2);
        assert!(trunc.prompt.contains("summarize"));

        // 3. NUL byte rejection
        let err_nul = read_and_compose_prompt(
            Some("hi"),
            Cursor::new(b"abc\x00def".to_vec()),
            &StdinComposeOptions::default(),
        )
        .unwrap_err();
        assert_eq!(err_nul.exit_code, EXIT_USAGE);
        assert_eq!(err_nul.code, "stdin_nul_byte");

        // 4. Invalid UTF-8 rejection
        let err_utf8 = read_and_compose_prompt(
            Some("hi"),
            Cursor::new(vec![0xff, 0xfe, 0x80]),
            &StdinComposeOptions::default(),
        )
        .unwrap_err();
        assert_eq!(err_utf8.exit_code, EXIT_USAGE);
        assert_eq!(err_utf8.code, "stdin_invalid_utf8");

        // 5. 0-byte /dev/null tolerance when -p is provided; failure when -p is absent
        let zero_with_p = read_and_compose_prompt(
            Some("only flag"),
            Cursor::new(Vec::<u8>::new()),
            &StdinComposeOptions::default(),
        )
        .unwrap();
        assert_eq!(zero_with_p.prompt, "only flag");
        assert!(!zero_with_p.stdin_present);

        let zero_without_p = read_and_compose_prompt(
            None,
            Cursor::new(Vec::<u8>::new()),
            &StdinComposeOptions::default(),
        )
        .unwrap_err();
        assert_eq!(zero_without_p.exit_code, EXIT_USAGE);

        // 6. --no-stdin ignores piped stdin completely (even NUL / oversized)
        let ignored = read_and_compose_prompt(
            Some("ignore pipe"),
            Cursor::new(vec![0x00, 0xff]),
            &StdinComposeOptions {
                no_stdin: true,
                truncate_stdin: false,
            },
        )
        .unwrap();
        assert_eq!(ignored.prompt, "ignore pipe");
        assert!(!ignored.stdin_present);

        // 7. Both piped stdin and -p wrap in unique non-colliding random nonce boundary
        let c1 = read_and_compose_prompt(
            Some("explain"),
            Cursor::new(b"line1\nline2".to_vec()),
            &StdinComposeOptions::default(),
        )
        .unwrap();
        let c2 = read_and_compose_prompt(
            Some("explain"),
            Cursor::new(b"line1\nline2".to_vec()),
            &StdinComposeOptions::default(),
        )
        .unwrap();
        let b1 = c1.boundary.as_ref().unwrap();
        let b2 = c2.boundary.as_ref().unwrap();
        assert!(b1.starts_with("len_"));
        assert_ne!(b1, b2, "each invocation must use a fresh random nonce");
        assert_eq!(
            c1.prompt,
            format!(
                "<piped_stdin boundary=\"{b1}\">\nline1\nline2\n</piped_stdin boundary=\"{b1}\">\n\nexplain"
            )
        );
    }

    #[test]
    fn non_tty_defaults_to_read_only_unless_mode_explicitly_passed() {
        let mut opts = default_oneshot_opts("hi", ExecutionMode::Ask);
        opts.mode_explicit = false;
        opts.stdin_is_tty = false;
        assert_eq!(opts.effective_execution_mode(), ExecutionMode::ReadOnly);

        opts.mode_explicit = true;
        assert_eq!(opts.effective_execution_mode(), ExecutionMode::Ask);
    }

    struct BrokenPipeWriter;
    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }
    }

    struct EpipeCancelTestProvider {
        session_id: Mutex<String>,
        requests: Mutex<Vec<CompletionRequest>>,
        cancelled: AtomicBool,
        cancel_notify: tokio::sync::Notify,
    }

    impl EpipeCancelTestProvider {
        fn new(session_id: &str) -> Self {
            Self {
                session_id: Mutex::new(session_id.to_string()),
                requests: Mutex::new(Vec::new()),
                cancelled: AtomicBool::new(false),
                cancel_notify: tokio::sync::Notify::new(),
            }
        }

        fn request_count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }

        fn was_cancelled(&self) -> bool {
            self.cancelled.load(Ordering::SeqCst)
        }
    }

    impl LlmTransport for EpipeCancelTestProvider {
        fn probe<'a>(
            &'a self,
            _cancel: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<ProbeReport, ProviderTransportError>> {
            Box::pin(async move {
                Ok(ProbeReport {
                    models: vec![ModelInfo {
                        id: "test-model".to_string(),
                        ..ModelInfo::default()
                    }],
                    selected_model: Some("test-model".to_string()),
                    capabilities: self.capabilities(),
                    ..ProbeReport::default()
                })
            })
        }

        fn probe_props_if_ready<'a>(
            &'a self,
            _cancel: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<Option<PropsInfo>, ProviderTransportError>> {
            Box::pin(async move { Ok(None) })
        }

        fn chat_completion<'a>(
            &'a self,
            request: CompletionRequest,
            on_delta: DeltaSink<'a>,
            cancel: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<CompletionOutcome, ProviderTransportError>> {
            Box::pin(async move {
                self.requests.lock().unwrap().push(request);
                on_delta(StreamDelta::Content("part1 ".to_string()));
                let _ = tokio::time::timeout(Duration::from_secs(5), cancel.cancelled()).await;
                if cancel.is_cancelled() {
                    self.cancelled.store(true, Ordering::SeqCst);
                    self.cancel_notify.notify_waiters();
                    return Err(ProviderTransportError::Cancelled);
                }
                Ok(stop_outcome("unexpected completion without cancel"))
            })
        }

        fn capabilities(&self) -> ServerCapabilities {
            ServerCapabilities {
                context_length: Some(8192),
                ..ServerCapabilities::default()
            }
        }

        fn session_id(&self) -> String {
            self.session_id.lock().unwrap().clone()
        }

        fn set_session_id(&self, session_id: String) {
            *self.session_id.lock().unwrap() = session_id;
        }
    }

    #[tokio::test]
    async fn epipe_on_stdout_cancels_active_op_and_returns_141() {
        let provider = Arc::new(EpipeCancelTestProvider::new("sess-epipe"));
        let ws = Box::new(InMemoryWorkspace::new(
            WorkspaceState::Unmanaged,
            ExecutionMode::ReadOnly,
        ));
        let driver = EngineDriver::with_adapters(
            test_policy(ExecutionMode::ReadOnly, WorkspaceState::Unmanaged),
            Arc::clone(&provider) as Arc<dyn LlmTransport>,
            ws,
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig::default(),
        )
        .await
        .unwrap();

        let mut stdout = BrokenPipeWriter;
        let mut stderr = Vec::new();
        let exit = run_oneshot_with_driver(
            driver,
            default_oneshot_opts("stream", ExecutionMode::ReadOnly),
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(exit, EXIT_SIGPIPE);
        if !provider.was_cancelled() {
            let _ = tokio::time::timeout(Duration::from_secs(2), provider.cancel_notify.notified())
                .await;
        }
        assert!(
            provider.was_cancelled(),
            "active completion CancellationToken must be fired after stdout EPIPE"
        );
        assert_eq!(
            provider.request_count(),
            1,
            "second round must not be requested after EPIPE cancel"
        );
    }

    #[tokio::test]
    async fn multimodel_ambiguity_fails_closed_exit_2_listing_models() {
        let provider = Arc::new(
            ReplayMockProvider::new("sess-ambig").with_probe(ProbeReport {
                models: vec![
                    ModelInfo {
                        id: "model-alpha".to_string(),
                        ..ModelInfo::default()
                    },
                    ModelInfo {
                        id: "model-beta".to_string(),
                        ..ModelInfo::default()
                    },
                ],
                selected_model: None,
                auto_selected: false,
                selected_model_loaded: false,
                context_length: Some(8192),
                health: HealthInfo::default(),
                props: None,
                capabilities: ServerCapabilities::default(),
            }),
        );
        let ws = Box::new(InMemoryWorkspace::new(
            WorkspaceState::Unmanaged,
            ExecutionMode::ReadOnly,
        ));
        let policy = CorePolicy {
            model: String::new(),
            execution_mode: ExecutionMode::ReadOnly,
            workspace_state: WorkspaceState::Unmanaged,
            ..CorePolicy::default()
        };
        let driver = EngineDriver::with_adapters(
            policy,
            provider,
            ws,
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig {
                auto_probe_on_start: true,
                ..DriverConfig::default()
            },
        )
        .await
        .unwrap();

        let mut opts = default_oneshot_opts("hi", ExecutionMode::ReadOnly);
        opts.probe_on_start = true;
        opts.output_format = OutputFormat::Json;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_oneshot_with_driver(driver, opts, &mut stdout, &mut stderr).await;
        assert_eq!(exit, EXIT_USAGE);
        let parsed: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["error"]["code"], "ambiguous_model");
        let msg = parsed["error"]["message"].as_str().unwrap();
        assert!(msg.contains("model-alpha") && msg.contains("model-beta"));
    }

    #[tokio::test]
    async fn headless_ask_mode_fails_closed_exit_3_on_command_and_proposal_approval() {
        // Case 1: CommandApprovalRequested in Ask mode -> exit 3
        let provider_cmd = Arc::new(ReplayMockProvider::new("sess-ask-cmd").push_turn(
            ReplayTurn::DeltasAndOutcome {
                deltas: Vec::new(),
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc1".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "run_command".to_string(),
                        arguments: "{\"command\":\"echo hi\"}".to_string(),
                    },
                }]),
            },
        ));
        let ws_cmd = Box::new(InMemoryWorkspace::new(
            WorkspaceState::Unmanaged,
            ExecutionMode::Ask,
        ));
        let drv_cmd = EngineDriver::with_adapters(
            test_policy(ExecutionMode::Ask, WorkspaceState::Unmanaged),
            provider_cmd,
            ws_cmd,
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig::default(),
        )
        .await
        .unwrap();
        let mut out_cmd = Vec::new();
        let mut err_cmd = Vec::new();
        let exit_cmd = run_oneshot_with_driver(
            drv_cmd,
            default_oneshot_opts("run", ExecutionMode::Ask),
            &mut out_cmd,
            &mut err_cmd,
        )
        .await;
        assert_eq!(exit_cmd, EXIT_GATE);
        assert!(String::from_utf8_lossy(&err_cmd).contains("approval_required"));

        // Case 2: ProposalApprovalRequested in Ask mode -> exit 3
        let provider_prop = Arc::new(
            ReplayMockProvider::new("sess-ask-prop")
                .push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: Vec::new(),
                    outcome: tool_outcome(vec![ApiToolCall {
                        id: "tc1".to_string(),
                        kind: "function".to_string(),
                        function: ApiFunctionCall {
                            name: "write_file".to_string(),
                            arguments: json!({"path":"a.txt","content":"v1\n"}).to_string(),
                        },
                    }]),
                })
                .push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: vec![StreamDelta::Content("edited".to_string())],
                    outcome: stop_outcome("edited"),
                }),
        );
        let ws_prop = Box::new(InMemoryWorkspace::new(
            WorkspaceState::Unmanaged,
            ExecutionMode::Ask,
        ));
        let drv_prop = EngineDriver::with_adapters(
            test_policy(ExecutionMode::Ask, WorkspaceState::Unmanaged),
            provider_prop,
            ws_prop,
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig::default(),
        )
        .await
        .unwrap();
        let mut opts_prop = default_oneshot_opts("write", ExecutionMode::Ask);
        opts_prop.output_format = OutputFormat::Json;
        let mut out_prop = Vec::new();
        let mut err_prop = Vec::new();
        let exit_prop =
            run_oneshot_with_driver(drv_prop, opts_prop, &mut out_prop, &mut err_prop).await;
        assert_eq!(exit_prop, EXIT_GATE);
        let parsed: Value = serde_json::from_slice(&out_prop).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["error"]["code"], "approval_required");
        assert!(parsed["pending_proposal"].is_object());
    }

    #[tokio::test]
    async fn headless_auto_mode_governed_zero_to_zero_fails_closed_exit_3() {
        let provider = Arc::new(
            ReplayMockProvider::new("sess-auto-0to0")
                .push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: Vec::new(),
                    outcome: tool_outcome(vec![ApiToolCall {
                        id: "tc1".to_string(),
                        kind: "function".to_string(),
                        function: ApiFunctionCall {
                            name: "write_file".to_string(),
                            arguments: json!({"path":"a.txt","content":"new\n"}).to_string(),
                        },
                    }]),
                })
                .push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: vec![StreamDelta::Content("updated".to_string())],
                    outcome: stop_outcome("updated"),
                }),
        );
        let mut ws = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Auto);
        ws.set_trust_law(true);
        ws.set_energy(0);
        ws.set_probe_handler(|_| Ok((0, Vec::new())));

        let driver = EngineDriver::with_adapters(
            test_policy(ExecutionMode::Auto, WorkspaceState::Governed),
            provider,
            Box::new(ws),
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig {
                trust_law: true,
                ..DriverConfig::default()
            },
        )
        .await
        .unwrap();

        let opts = default_oneshot_opts("update a.txt", ExecutionMode::Auto);
        let mut opts = opts;
        opts.output_format = OutputFormat::Json;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_oneshot_with_driver(driver, opts, &mut stdout, &mut stderr).await;
        assert_eq!(exit, EXIT_GATE);
        let parsed: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["ok"], false);
        assert_eq!(
            parsed["error"]["code"],
            "zero_to_zero_confirmation_required"
        );
    }

    #[tokio::test]
    async fn shadow_mode_prints_unified_diff_to_stdout_probe_to_stderr_and_exits_3_on_nonzero_energy()
     {
        // 1. Real UnmanagedWorkspace shadow prints full unified diff without touching live disk
        use std::os::unix::fs::DirBuilderExt;
        let tmp = crate::private_tempdir();
        let ws_root = tmp.path().join("ws");
        let cache_home = tmp.path().join("cache");
        let data_home = tmp.path().join("data");
        std::fs::create_dir_all(&ws_root).unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&cache_home)
            .unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&data_home)
            .unwrap();
        std::fs::write(ws_root.join("hello.txt"), "before\n").unwrap();

        let ws_cfg = WorkspaceConfig {
            execution_mode: ExecutionMode::Shadow,
            unmanaged_roots: Some(UnmanagedStorageRoots {
                xdg_cache_home: Some(cache_home),
                xdg_data_home: Some(data_home),
                home: None,
                var_tmp_root: None,
            }),
            ..WorkspaceConfig::default()
        };
        let ws = Box::new(UnmanagedWorkspace::open(&ws_root, ws_cfg).unwrap());
        let provider = Arc::new(
            ReplayMockProvider::new("sess-shadow-real")
                .push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: Vec::new(),
                    outcome: tool_outcome(vec![ApiToolCall {
                        id: "tc1".to_string(),
                        kind: "function".to_string(),
                        function: ApiFunctionCall {
                            name: "write_file".to_string(),
                            arguments: json!({"path":"hello.txt","content":"after\n"}).to_string(),
                        },
                    }]),
                })
                .push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: vec![StreamDelta::Content("edited in shadow".to_string())],
                    outcome: stop_outcome("edited in shadow"),
                }),
        );
        let driver = EngineDriver::with_adapters(
            test_policy(ExecutionMode::Shadow, WorkspaceState::Unmanaged),
            provider,
            ws,
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig::default(),
        )
        .await
        .unwrap();

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_oneshot_with_driver(
            driver,
            default_oneshot_opts("edit hello.txt", ExecutionMode::Shadow),
            &mut stdout,
            &mut stderr,
        )
        .await;
        assert_eq!(exit, EXIT_OK);
        let out_s = String::from_utf8(stdout).unwrap();
        assert!(out_s.contains("--- a/hello.txt"), "stdout={out_s}");
        assert!(out_s.contains("+++ b/hello.txt"), "stdout={out_s}");
        assert!(out_s.contains("-before"), "stdout={out_s}");
        assert!(out_s.contains("+after"), "stdout={out_s}");
        assert!(!out_s.contains("edited in shadow"));
        assert_eq!(
            std::fs::read_to_string(ws_root.join("hello.txt")).unwrap(),
            "before\n",
            "live workspace must remain untouched in shadow mode"
        );
        let err_s = String::from_utf8(stderr).unwrap();
        assert!(
            err_s.contains("shadow: 1 changed file(s)"),
            "stderr={err_s}"
        );

        // 2. Governed InMemoryWorkspace with failing probe (energy_after > 0) exits 3
        let provider_fail = Arc::new(
            ReplayMockProvider::new("sess-shadow-fail")
                .push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: Vec::new(),
                    outcome: tool_outcome(vec![ApiToolCall {
                        id: "tc1".to_string(),
                        kind: "function".to_string(),
                        function: ApiFunctionCall {
                            name: "write_file".to_string(),
                            arguments: json!({"path":"hello.txt","content":"broken\n"}).to_string(),
                        },
                    }]),
                })
                .push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: vec![StreamDelta::Content("done".to_string())],
                    outcome: stop_outcome("done"),
                }),
        );
        let mut mem_ws = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Shadow);
        mem_ws.set_trust_law(true);
        mem_ws.set_energy(0);
        mem_ws.set_probe_handler(|_| {
            Ok((
                10,
                vec![ProbeOutcomePreview {
                    name: "unit-check".to_string(),
                    weight: 10,
                    passed: false,
                    exit_code: 1,
                    tail: "assertion failed".to_string(),
                }],
            ))
        });
        let drv_fail = EngineDriver::with_adapters(
            test_policy(ExecutionMode::Shadow, WorkspaceState::Governed),
            provider_fail,
            Box::new(mem_ws),
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig {
                trust_law: true,
                ..DriverConfig::default()
            },
        )
        .await
        .unwrap();

        let opts_fail = default_oneshot_opts("break it", ExecutionMode::Shadow);
        let mut out_fail = Vec::new();
        let mut err_fail = Vec::new();
        let exit_fail =
            run_oneshot_with_driver(drv_fail, opts_fail, &mut out_fail, &mut err_fail).await;
        assert_eq!(exit_fail, EXIT_GATE);
        let err_fail_s = String::from_utf8(err_fail).unwrap();
        assert!(
            err_fail_s.contains("probe unit-check (weight=10): FAIL"),
            "stderr={err_fail_s}"
        );
        assert!(err_fail_s.contains("E: 0 -> 10"), "stderr={err_fail_s}");
    }

    #[tokio::test]
    async fn json_and_stream_json_emit_valid_schema_version_1_on_success_and_error() {
        // 1. --json success
        let p_ok = Arc::new(ReplayMockProvider::new("sess-json-ok").push_turn(
            ReplayTurn::DeltasAndOutcome {
                deltas: vec![StreamDelta::Content("hello json".to_string())],
                outcome: stop_outcome("hello json"),
            },
        ));
        let drv_ok = EngineDriver::with_adapters(
            test_policy(ExecutionMode::ReadOnly, WorkspaceState::Unmanaged),
            p_ok,
            Box::new(InMemoryWorkspace::new(
                WorkspaceState::Unmanaged,
                ExecutionMode::ReadOnly,
            )),
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig::default(),
        )
        .await
        .unwrap();
        let mut opts_ok = default_oneshot_opts("hi", ExecutionMode::ReadOnly);
        opts_ok.output_format = OutputFormat::Json;
        let mut out_ok = Vec::new();
        let mut err_ok = Vec::new();
        assert_eq!(
            run_oneshot_with_driver(drv_ok, opts_ok, &mut out_ok, &mut err_ok).await,
            EXIT_OK
        );
        let val_ok: Value = serde_json::from_slice(&out_ok).unwrap();
        assert_eq!(val_ok["schema_version"], 1);
        assert_eq!(val_ok["ok"], true);
        assert_eq!(val_ok["content"], "hello json");

        // 2. --stream-json success
        let p_stream = Arc::new(ReplayMockProvider::new("sess-ndjson-ok").push_turn(
            ReplayTurn::DeltasAndOutcome {
                deltas: vec![
                    StreamDelta::Content("a".to_string()),
                    StreamDelta::Content("b".to_string()),
                ],
                outcome: stop_outcome("ab"),
            },
        ));
        let drv_stream = EngineDriver::with_adapters(
            test_policy(ExecutionMode::ReadOnly, WorkspaceState::Unmanaged),
            p_stream,
            Box::new(InMemoryWorkspace::new(
                WorkspaceState::Unmanaged,
                ExecutionMode::ReadOnly,
            )),
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig::default(),
        )
        .await
        .unwrap();
        let mut opts_stream = default_oneshot_opts("hi", ExecutionMode::ReadOnly);
        opts_stream.output_format = OutputFormat::StreamJson;
        let mut out_stream = Vec::new();
        let mut err_stream = Vec::new();
        assert_eq!(
            run_oneshot_with_driver(drv_stream, opts_stream, &mut out_stream, &mut err_stream)
                .await,
            EXIT_OK
        );
        let lines: Vec<Value> = String::from_utf8(out_stream)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(lines.len() >= 4);
        for line in &lines {
            assert_eq!(line["schema_version"], 1);
        }
        assert!(
            lines
                .iter()
                .any(|l| l["event"] == "turn_finished" && l["ok"] == true)
        );

        // 3. --stream-json provider error
        let p_err = Arc::new(ReplayMockProvider::new("sess-ndjson-err").push_turn(
            ReplayTurn::Error(ProviderTransportError::Transport(
                "connection refused".to_string(),
            )),
        ));
        let drv_err = EngineDriver::with_adapters(
            test_policy(ExecutionMode::ReadOnly, WorkspaceState::Unmanaged),
            p_err,
            Box::new(InMemoryWorkspace::new(
                WorkspaceState::Unmanaged,
                ExecutionMode::ReadOnly,
            )),
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig::default(),
        )
        .await
        .unwrap();
        let mut opts_err = default_oneshot_opts("hi", ExecutionMode::ReadOnly);
        opts_err.output_format = OutputFormat::StreamJson;
        let mut out_err = Vec::new();
        let mut err_err = Vec::new();
        assert_eq!(
            run_oneshot_with_driver(drv_err, opts_err, &mut out_err, &mut err_err).await,
            EXIT_RUNTIME
        );
        let err_lines: Vec<Value> = String::from_utf8(out_err)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        for line in &err_lines {
            assert_eq!(line["schema_version"], 1);
        }
        assert!(
            err_lines
                .iter()
                .any(|l| l["event"] == "error" && l["ok"] == false)
        );
    }

    #[tokio::test]
    async fn tty_stdout_sanitizes_osc52_csi_and_bidi_including_split_sequences() {
        let provider = Arc::new(ReplayMockProvider::new("sess-tty-san").push_turn(
            ReplayTurn::DeltasAndOutcome {
                deltas: vec![
                    StreamDelta::Content("ok \x1b".to_string()),
                    StreamDelta::Content("]52;c;dGVzdA==\x07\x1b[31m\u{202e}clean".to_string()),
                ],
                outcome: stop_outcome("ok \x1b]52;c;dGVzdA==\x07\x1b[31m\u{202e}clean"),
            },
        ));
        let driver = EngineDriver::with_adapters(
            test_policy(ExecutionMode::ReadOnly, WorkspaceState::Unmanaged),
            provider,
            Box::new(InMemoryWorkspace::new(
                WorkspaceState::Unmanaged,
                ExecutionMode::ReadOnly,
            )),
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig::default(),
        )
        .await
        .unwrap();

        let mut opts = default_oneshot_opts("hi", ExecutionMode::ReadOnly);
        opts.stdout_is_tty = true;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let exit = run_oneshot_with_driver(driver, opts, &mut stdout, &mut stderr).await;
        assert_eq!(exit, EXIT_OK);
        let out_s = String::from_utf8(stdout).unwrap();
        assert_eq!(out_s, "ok clean\n");
        assert!(!out_s.contains('\x1b'));
        assert!(!out_s.contains('\x07'));
        assert!(!out_s.contains('\u{202e}'));
    }

    #[test]
    fn run_doctor_is_strictly_readonly_and_emits_valid_schema_version_1_json() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let ws = tmp.path().join("workspace");
        let fake_prefix = tmp.path().join("prefix");
        let fake_exe = fake_prefix.join("bin").join("len");
        let legacy_cfg = fake_prefix.join("config").join("len").join("config.toml");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(fake_exe.parent().unwrap()).unwrap();
        std::fs::create_dir_all(legacy_cfg.parent().unwrap()).unwrap();
        std::fs::write(&legacy_cfg, "schema_version = 1\n").unwrap();

        let mut env = BTreeMap::new();
        env.insert("HOME".to_string(), home.display().to_string());
        let load_opts = ConfigLoadOptions {
            workspace: Some(ws.clone()),
            ..ConfigLoadOptions::default()
        };
        let runtime = RuntimeConfig::load_with_env(&load_opts, |k| env.get(k).cloned()).unwrap();

        let report = audit_environment_readonly(
            &runtime,
            Some(&fake_exe),
            EndpointCheck {
                base_url: runtime.config.base_url.clone(),
                network_policy: "loopback".to_string(),
                reachable: false,
                models: Vec::new(),
                detail: "offline (connection refused)".to_string(),
                policy_error: false,
            },
        );

        let mut json_out = Vec::new();
        let exit = write_doctor_report(&report, OutputFormat::Json, false, &mut json_out);
        assert_eq!(exit, EXIT_OK);

        let parsed: Value = serde_json::from_slice(&json_out).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["endpoint"]["reachable"], false);
        assert!(
            parsed["legacy_migration_hint"]
                .as_str()
                .unwrap()
                .contains("config.toml")
        );

        // Strictly zero dotfiles or XDG directories created
        assert!(!ws.join(".len").exists());
        assert!(!ws.join(".lenrek").exists());
        assert!(!runtime.xdg.config_dir.exists());
        assert!(!runtime.xdg.data_dir.exists());
        assert!(!runtime.xdg.cache_dir.exists());
        assert!(!runtime.xdg.state_dir.exists());

        // Unsafe XDG directory permission (0755) must fail doctor audit cleanly with exit 3
        std::fs::create_dir_all(&runtime.xdg.data_dir).unwrap();
        std::fs::set_permissions(
            &runtime.xdg.data_dir,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let bad_report = audit_environment_readonly(
            &runtime,
            Some(&fake_exe),
            EndpointCheck {
                base_url: runtime.config.base_url.clone(),
                network_policy: "loopback".to_string(),
                reachable: false,
                models: Vec::new(),
                detail: "offline".to_string(),
                policy_error: false,
            },
        );
        assert!(!bad_report.ok);
        assert_eq!(bad_report.exit_code, EXIT_GATE);
    }

    #[tokio::test]
    async fn run_doctor_end_to_end_offline_endpoint_succeeds_and_stays_readonly() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let ws = tmp.path().join("workspace");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&ws).unwrap();

        // Reserve a loopback port without listening, so the probe fails immediately
        // as an offline endpoint and no parallel test can take the port.
        let reserved = tokio::net::TcpSocket::new_v4().unwrap();
        reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = reserved.local_addr().unwrap().port();

        let mut env = BTreeMap::new();
        env.insert("HOME".to_string(), home.display().to_string());
        let load_opts = ConfigLoadOptions {
            workspace: Some(ws.clone()),
            base_url: Some(format!("http://127.0.0.1:{port}")),
            ..ConfigLoadOptions::default()
        };
        let runtime = RuntimeConfig::load_with_env(&load_opts, |k| env.get(k).cloned()).unwrap();

        let mut stdout = Vec::new();
        let exit = run_doctor(
            &runtime,
            DoctorOptions {
                output_format: OutputFormat::Json,
                stdout_is_tty: false,
                exe_path: None,
            },
            &mut stdout,
        )
        .await;

        assert_eq!(exit, EXIT_OK);
        let parsed: Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["endpoint"]["reachable"], false);
        assert!(!ws.join(".len").exists());
        assert!(!ws.join(".lenrek").exists());
        assert!(!runtime.xdg.config_dir.exists());
        assert!(!runtime.xdg.data_dir.exists());
    }

    #[tokio::test]
    async fn shadow_mode_breaks_without_hang_on_law_auth_decline_and_commit_shadow_error() {
        // 1. Governed --mode shadow with trust_law=false declines LawAuth and exits 3 immediately.
        let p_law = Arc::new(
            ReplayMockProvider::new("sess-shadow-law")
                .push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: Vec::new(),
                    outcome: tool_outcome(vec![ApiToolCall {
                        id: "tc1".to_string(),
                        kind: "function".to_string(),
                        function: ApiFunctionCall {
                            name: "write_file".to_string(),
                            arguments: json!({"path":"a.txt","content":"v2\n"}).to_string(),
                        },
                    }]),
                })
                .push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: vec![StreamDelta::Content("edited".to_string())],
                    outcome: stop_outcome("edited"),
                }),
        );
        let mut ws_law = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Shadow);
        ws_law.set_trust_law(false);
        let drv_law = EngineDriver::with_adapters(
            test_policy(ExecutionMode::Shadow, WorkspaceState::Governed),
            p_law,
            Box::new(ws_law),
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig {
                trust_law: false,
                ..DriverConfig::default()
            },
        )
        .await
        .unwrap();

        let mut opts_law = default_oneshot_opts("edit a.txt", ExecutionMode::Shadow);
        opts_law.output_format = OutputFormat::Json;
        let mut out_law = Vec::new();
        let mut err_law = Vec::new();
        let exit_law = tokio::time::timeout(
            Duration::from_secs(5),
            run_oneshot_with_driver(drv_law, opts_law, &mut out_law, &mut err_law),
        )
        .await
        .expect("governed shadow mode with trust_law=false must not hang");
        assert_eq!(exit_law, EXIT_GATE);
        let parsed_law: Value = serde_json::from_slice(&out_law).unwrap();
        assert_eq!(parsed_law["schema_version"], 1);
        assert_eq!(parsed_law["ok"], false);
        assert_eq!(parsed_law["exit_code"], EXIT_GATE);
        assert_eq!(parsed_law["error"]["code"], "law_authorization_required");
        assert_eq!(parsed_law["error"]["is_gate_error"], true);

        // 2. CommitShadow returning UiEvent::Error breaks immediately without hanging and preserves code.
        let p_err = Arc::new(
            ReplayMockProvider::new("sess-shadow-err")
                .push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: Vec::new(),
                    outcome: tool_outcome(vec![ApiToolCall {
                        id: "tc1".to_string(),
                        kind: "function".to_string(),
                        function: ApiFunctionCall {
                            name: "write_file".to_string(),
                            arguments: json!({"path":"a.txt","content":"v2\n"}).to_string(),
                        },
                    }]),
                })
                .push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: vec![StreamDelta::Content("edited".to_string())],
                    outcome: stop_outcome("edited"),
                }),
        );
        let mut ws_err = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Shadow);
        ws_err.set_trust_law(true);
        ws_err.set_probe_handler(|_| Err("sandbox probe crashed".to_string()));
        let drv_err = EngineDriver::with_adapters(
            test_policy(ExecutionMode::Shadow, WorkspaceState::Governed),
            p_err,
            Box::new(ws_err),
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig {
                trust_law: true,
                ..DriverConfig::default()
            },
        )
        .await
        .unwrap();

        let mut opts_err = default_oneshot_opts("edit a.txt", ExecutionMode::Shadow);
        opts_err.output_format = OutputFormat::Json;
        let mut out_err = Vec::new();
        let mut err_err = Vec::new();
        let exit_err = tokio::time::timeout(
            Duration::from_secs(5),
            run_oneshot_with_driver(drv_err, opts_err, &mut out_err, &mut err_err),
        )
        .await
        .expect("CommitShadow error must not hang");
        assert_eq!(exit_err, EXIT_RUNTIME);
        let parsed_err: Value = serde_json::from_slice(&out_err).unwrap();
        assert_eq!(parsed_err["schema_version"], 1);
        assert_eq!(parsed_err["ok"], false);
        assert_eq!(parsed_err["error"]["code"], "sandbox_error");
    }

    struct SlowProbeTestProvider {
        session_id: Mutex<String>,
        probe_entered: Arc<tokio::sync::Notify>,
        ignore_cancel_on_probe: bool,
        unblock_probe: Arc<tokio::sync::Notify>,
    }

    impl LlmTransport for SlowProbeTestProvider {
        fn probe<'a>(
            &'a self,
            cancel: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<ProbeReport, ProviderTransportError>> {
            Box::pin(async move {
                self.probe_entered.notify_waiters();
                if self.ignore_cancel_on_probe {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(10),
                        self.unblock_probe.notified(),
                    )
                    .await;
                    return Err(ProviderTransportError::Cancelled);
                }
                cancel.cancelled().await;
                Err(ProviderTransportError::Cancelled)
            })
        }

        fn probe_props_if_ready<'a>(
            &'a self,
            _cancel: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<Option<PropsInfo>, ProviderTransportError>> {
            Box::pin(async move { Ok(None) })
        }

        fn chat_completion<'a>(
            &'a self,
            _request: CompletionRequest,
            _on_delta: DeltaSink<'a>,
            _cancel: &'a CancellationToken,
        ) -> BoxFuture<'a, Result<CompletionOutcome, ProviderTransportError>> {
            Box::pin(async move { Ok(stop_outcome("unused")) })
        }

        fn capabilities(&self) -> ServerCapabilities {
            ServerCapabilities::default()
        }

        fn session_id(&self) -> String {
            self.session_id.lock().unwrap().clone()
        }

        fn set_session_id(&self, session_id: String) {
            *self.session_id.lock().unwrap() = session_id;
        }
    }

    #[tokio::test]
    async fn step1_probe_signals_emit_valid_schema_version_1_json_and_2nd_sigint_force_exits() {
        // 1. 1st SIGINT during Step 1 probe under --json emits valid schema_version: 1 error JSON and returns 130
        let entered1 = Arc::new(tokio::sync::Notify::new());
        let p1 = Arc::new(SlowProbeTestProvider {
            session_id: Mutex::new("sess-sigint-p1".to_string()),
            probe_entered: Arc::clone(&entered1),
            ignore_cancel_on_probe: false,
            unblock_probe: Arc::new(tokio::sync::Notify::new()),
        });
        let drv1 = EngineDriver::with_adapters(
            test_policy(ExecutionMode::ReadOnly, WorkspaceState::Unmanaged),
            p1,
            Box::new(InMemoryWorkspace::new(
                WorkspaceState::Unmanaged,
                ExecutionMode::ReadOnly,
            )),
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig {
                auto_probe_on_start: true,
                ..DriverConfig::default()
            },
        )
        .await
        .unwrap();

        let (sig_tx1, sig_rx1) = tokio::sync::mpsc::unbounded_channel();
        let entered1_clone = Arc::clone(&entered1);
        tokio::spawn(async move {
            entered1_clone.notified().await;
            let _ = sig_tx1.send(EXIT_SIGINT);
        });
        let mut opts1 = default_oneshot_opts("hi", ExecutionMode::ReadOnly);
        opts1.probe_on_start = true;
        opts1.output_format = OutputFormat::Json;
        let mut out1 = Vec::new();
        let mut err1 = Vec::new();
        let exit1 = tokio::time::timeout(
            Duration::from_secs(5),
            run_oneshot_with_signals(
                drv1,
                opts1,
                SignalStreams::with_injected(sig_rx1),
                &mut out1,
                &mut err1,
            ),
        )
        .await
        .expect("Step 1 SIGINT must not hang");
        assert_eq!(exit1, EXIT_SIGINT);
        let parsed1: Value = serde_json::from_slice(&out1).expect("must emit valid JSON on stdout");
        assert_eq!(parsed1["schema_version"], 1);
        assert_eq!(parsed1["ok"], false);
        assert_eq!(parsed1["exit_code"], EXIT_SIGINT);
        assert_eq!(parsed1["error"]["code"], "sigint");

        // 2. 1st SIGTERM during Step 1 probe under --stream-json emits valid NDJSON error + turn_finished and returns 143
        let entered2 = Arc::new(tokio::sync::Notify::new());
        let p2 = Arc::new(SlowProbeTestProvider {
            session_id: Mutex::new("sess-sigterm-p1".to_string()),
            probe_entered: Arc::clone(&entered2),
            ignore_cancel_on_probe: false,
            unblock_probe: Arc::new(tokio::sync::Notify::new()),
        });
        let drv2 = EngineDriver::with_adapters(
            test_policy(ExecutionMode::ReadOnly, WorkspaceState::Unmanaged),
            p2,
            Box::new(InMemoryWorkspace::new(
                WorkspaceState::Unmanaged,
                ExecutionMode::ReadOnly,
            )),
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig {
                auto_probe_on_start: true,
                ..DriverConfig::default()
            },
        )
        .await
        .unwrap();
        let (sig_tx2, sig_rx2) = tokio::sync::mpsc::unbounded_channel();
        let entered2_clone = Arc::clone(&entered2);
        tokio::spawn(async move {
            entered2_clone.notified().await;
            let _ = sig_tx2.send(EXIT_SIGTERM);
        });
        let mut opts2 = default_oneshot_opts("hi", ExecutionMode::ReadOnly);
        opts2.probe_on_start = true;
        opts2.output_format = OutputFormat::StreamJson;
        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        let exit2 = tokio::time::timeout(
            Duration::from_secs(5),
            run_oneshot_with_signals(
                drv2,
                opts2,
                SignalStreams::with_injected(sig_rx2),
                &mut out2,
                &mut err2,
            ),
        )
        .await
        .expect("Step 1 SIGTERM must not hang");
        assert_eq!(exit2, EXIT_SIGTERM);
        let lines2: Vec<Value> = String::from_utf8(out2)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(lines2.iter().all(|v| v["schema_version"] == 1));
        assert!(
            lines2
                .iter()
                .any(|v| v["event"] == "error" && v["code"] == "sigterm" && v["exit_code"] == 143)
        );
        assert!(
            lines2.iter().any(|v| v["event"] == "turn_finished"
                && v["ok"] == false
                && v["exit_code"] == 143)
        );

        // 3. 2nd SIGINT force-exits 130 immediately even if probe task ignores cancel
        let entered3 = Arc::new(tokio::sync::Notify::new());
        let unblock3 = Arc::new(tokio::sync::Notify::new());
        let p3 = Arc::new(SlowProbeTestProvider {
            session_id: Mutex::new("sess-sigint-force".to_string()),
            probe_entered: Arc::clone(&entered3),
            ignore_cancel_on_probe: true,
            unblock_probe: Arc::clone(&unblock3),
        });
        let drv3 = EngineDriver::with_adapters(
            test_policy(ExecutionMode::ReadOnly, WorkspaceState::Unmanaged),
            p3,
            Box::new(InMemoryWorkspace::new(
                WorkspaceState::Unmanaged,
                ExecutionMode::ReadOnly,
            )),
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig {
                auto_probe_on_start: true,
                ..DriverConfig::default()
            },
        )
        .await
        .unwrap();
        let (sig_tx3, sig_rx3) = tokio::sync::mpsc::unbounded_channel();
        let entered3_clone = Arc::clone(&entered3);
        tokio::spawn(async move {
            entered3_clone.notified().await;
            let _ = sig_tx3.send(EXIT_SIGINT);
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = sig_tx3.send(EXIT_SIGINT);
        });
        let mut opts3 = default_oneshot_opts("hi", ExecutionMode::ReadOnly);
        opts3.probe_on_start = true;
        opts3.output_format = OutputFormat::Plain;
        let mut out3 = Vec::new();
        let mut err3 = Vec::new();
        let exit3 = tokio::time::timeout(
            Duration::from_secs(1),
            run_oneshot_with_signals(
                drv3,
                opts3,
                SignalStreams::with_injected(sig_rx3),
                &mut out3,
                &mut err3,
            ),
        )
        .await
        .expect("2nd SIGINT must force-exit immediately without waiting 5s grace");
        assert_eq!(exit3, EXIT_SIGINT);
        unblock3.notify_waiters();
    }

    #[test]
    fn safe_open_regular_read_allows_tmp_sticky_root_dir_and_rejects_symlinks_and_unsafe_dirs() {
        use std::os::unix::fs::symlink;

        // 1. Regular file directly inside /tmp (root-owned sticky directory) succeeds
        let mut tmp_file = tempfile::Builder::new()
            .prefix("len_c4_regular_")
            .tempfile_in("/tmp")
            .unwrap();
        tmp_file.write_all(b"hello from /tmp").unwrap();
        tmp_file.flush().unwrap();
        let read_bytes = safe_open_regular_read(tmp_file.path(), 4096).unwrap();
        assert_eq!(read_bytes, b"hello from /tmp");

        // 2. Symlink directly inside /tmp is still refused (O_NOFOLLOW)
        let link_path = PathBuf::from(format!("/tmp/len_c4_symlink_{}", ulid::Ulid::new()));
        struct UnlinkGuard(PathBuf);
        impl Drop for UnlinkGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        symlink(tmp_file.path(), &link_path).unwrap();
        let _guard = UnlinkGuard(link_path.clone());
        let (_exit, code, _) = safe_open_regular_read(&link_path, 4096).unwrap_err();
        assert_eq!(code, "symlink_refused");

        // 3. World-writable non-sticky directory (0o777) in parent chain is rejected
        let tmp = TempDir::new().unwrap();
        let unsafe_dir = tmp.path().join("world_writable");
        std::fs::create_dir(&unsafe_dir).unwrap();
        std::fs::set_permissions(&unsafe_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let target_in_unsafe = unsafe_dir.join("p.txt");
        std::fs::write(&target_in_unsafe, "nope").unwrap();
        let (exit_u, code_u, msg_u) = safe_open_regular_read(&target_in_unsafe, 4096).unwrap_err();
        assert_eq!(exit_u, EXIT_USAGE);
        assert_eq!(code_u, "invalid_path");
        assert!(msg_u.contains("sticky"), "unexpected msg: {msg_u}");
        std::fs::set_permissions(&unsafe_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        // 4. Symlink in parent directory is refused
        let real_sub = tmp.path().join("real_sub");
        std::fs::create_dir(&real_sub).unwrap();
        std::fs::write(real_sub.join("f.txt"), "ok").unwrap();
        let link_sub = tmp.path().join("link_sub");
        symlink(&real_sub, &link_sub).unwrap();
        let (_exit_l, code_l, _) =
            safe_open_regular_read(&link_sub.join("f.txt"), 4096).unwrap_err();
        assert_eq!(code_l, "invalid_path");

        // 5. File exceeding max_bytes fails with dedicated `file_too_large` code
        let (exit_big, code_big, _) = safe_open_regular_read(tmp_file.path(), 4).unwrap_err();
        assert_eq!(exit_big, EXIT_USAGE);
        assert_eq!(code_big, "file_too_large");
    }

    #[test]
    fn tty_sanitize_buffer_dcs_sos_pm_apc_ignore_bel_and_keep_state_past_holdback_cap() {
        // 1. Exact split-chunk attack from C6: DCS with embedded BEL must NOT leak "secret"
        let mut buf = TtySanitizeBuffer::default();
        assert_eq!(buf.push_and_drain("\x1bPfoo\x07"), "");
        assert_eq!(buf.push_and_drain("secret\x1b\\ok"), "ok");
        assert_eq!(buf.flush_remaining(), "");

        // 2. SOS, PM, APC and C1 variants with BEL and payload > MAX_ESCAPE_HOLDBACK_BYTES
        for prefix in [
            "\x1bX", "\x1b^", "\x1b_", "\u{0090}", "\u{0098}", "\u{009e}", "\u{009f}",
        ] {
            let mut b = TtySanitizeBuffer::default();
            assert_eq!(b.push_and_drain(prefix), "");
            let giant = "A".repeat(MAX_ESCAPE_HOLDBACK_BYTES + 1024);
            assert_eq!(b.push_and_drain(&giant), "");
            assert_eq!(b.push_and_drain("\x07still_secret\x1b\\clean"), "clean");
            assert_eq!(b.flush_remaining(), "");
        }

        // 3. OSC DOES terminate on BEL (\x07) and ST (\x1b\\)
        let mut osc = TtySanitizeBuffer::default();
        assert_eq!(osc.push_and_drain("\x1b]52;c;dGVzdA=="), "");
        assert_eq!(osc.push_and_drain("\x07after_osc"), "after_osc");
        assert_eq!(osc.flush_remaining(), "");

        // 4. Split CR line overwrite resolves cleanly across chunks
        let mut cr = TtySanitizeBuffer::default();
        assert_eq!(cr.push_and_drain("old\r"), "");
        assert_eq!(cr.push_and_drain("new\n"), "new\n");
        assert_eq!(cr.flush_remaining(), "");
    }

    #[tokio::test]
    async fn oneshot_error_preserves_structured_workspace_codes_like_baseline_drifted_and_stale_file_read()
     {
        use crate::workspace::{
            AmendStageOutput, CommitOutcome, RevertCommitOutcome, RevertStageOutput,
            StageGovernanceOutcome, StagedProposal, ToolContext, ToolResult, Workspace,
            WorkspaceError,
        };
        use len_core::{GovernanceKind, ProposalId, ShadowId, TurnId};
        use std::os::fd::BorrowedFd;

        struct StageErrorWorkspace {
            inner: InMemoryWorkspace,
            stage_err: WorkspaceError,
        }

        impl Workspace for StageErrorWorkspace {
            fn state(&self) -> WorkspaceState {
                self.inner.state()
            }
            fn inspection(&self) -> WorkspaceInspection {
                self.inner.inspection()
            }
            fn execution_mode(&self) -> ExecutionMode {
                self.inner.execution_mode()
            }
            fn set_execution_mode(&mut self, mode: ExecutionMode) {
                self.inner.set_execution_mode(mode);
            }
            fn active_shadow_id(&self) -> Option<ShadowId> {
                self.inner.active_shadow_id()
            }
            fn dirty_file_count(&self) -> usize {
                self.inner.dirty_file_count()
            }
            fn is_amend_mode(&self) -> bool {
                self.inner.is_amend_mode()
            }
            fn execute_tool(
                &mut self,
                name: &str,
                raw_arguments: &str,
                ctx: &ToolContext<'_>,
            ) -> ToolResult {
                self.inner.execute_tool(name, raw_arguments, ctx)
            }
            fn rollback_turn(&mut self, turn_id: TurnId) -> Result<(), WorkspaceError> {
                self.inner.rollback_turn(turn_id)
            }
            fn stage_governance(
                &mut self,
                _kind: GovernanceKind,
            ) -> Result<StageGovernanceOutcome, WorkspaceError> {
                Err(self.stage_err.clone())
            }
            fn authorize_and_stage(
                &mut self,
                approved: bool,
                cancel_fd: Option<BorrowedFd<'_>>,
            ) -> Result<StagedProposal, WorkspaceError> {
                self.inner.authorize_and_stage(approved, cancel_fd)
            }
            fn commit_proposal(
                &mut self,
                proposal_id: ProposalId,
                message: &str,
            ) -> Result<CommitOutcome, WorkspaceError> {
                self.inner.commit_proposal(proposal_id, message)
            }
            fn reject_proposal(&mut self, proposal_id: ProposalId) -> Result<(), WorkspaceError> {
                self.inner.reject_proposal(proposal_id)
            }
            fn discard_proposal(&mut self, proposal_id: ProposalId) -> Result<(), WorkspaceError> {
                self.inner.discard_proposal(proposal_id)
            }
            fn discard_shadow(&mut self, shadow_id: ShadowId) -> Result<(), WorkspaceError> {
                self.inner.discard_shadow(shadow_id)
            }
            fn enter_amend_mode(&mut self) -> Result<(), WorkspaceError> {
                self.inner.enter_amend_mode()
            }
            fn exit_amend_mode(&mut self) -> Result<(), WorkspaceError> {
                self.inner.exit_amend_mode()
            }
            fn stage_amend(&mut self) -> Result<AmendStageOutput, WorkspaceError> {
                self.inner.stage_amend()
            }
            fn commit_amend(
                &mut self,
                proposal_id: ProposalId,
                approved: bool,
                message: &str,
                cancel_fd: Option<BorrowedFd<'_>>,
            ) -> Result<CommitOutcome, WorkspaceError> {
                self.inner
                    .commit_amend(proposal_id, approved, message, cancel_fd)
            }
            fn stage_revert(&mut self) -> Result<RevertStageOutput, WorkspaceError> {
                self.inner.stage_revert()
            }
            fn commit_revert(
                &mut self,
                expected_head: &str,
                force: bool,
            ) -> Result<RevertCommitOutcome, WorkspaceError> {
                self.inner.commit_revert(expected_head, force)
            }
        }

        async fn run_stage_err(err: WorkspaceError, format: OutputFormat) -> (u8, Vec<u8>) {
            let provider = Arc::new(
                ReplayMockProvider::new("sess-ws-err")
                    .push_turn(ReplayTurn::DeltasAndOutcome {
                        deltas: Vec::new(),
                        outcome: tool_outcome(vec![ApiToolCall {
                            id: "tc1".to_string(),
                            kind: "function".to_string(),
                            function: ApiFunctionCall {
                                name: "write_file".to_string(),
                                arguments: json!({"path":"target.txt","content":"shadow\n"})
                                    .to_string(),
                            },
                        }]),
                    })
                    .push_turn(ReplayTurn::DeltasAndOutcome {
                        deltas: vec![StreamDelta::Content("done".to_string())],
                        outcome: stop_outcome("done"),
                    }),
            );
            let ws = Box::new(StageErrorWorkspace {
                inner: InMemoryWorkspace::new(WorkspaceState::Unmanaged, ExecutionMode::Shadow),
                stage_err: err,
            });
            let drv = EngineDriver::with_adapters(
                test_policy(ExecutionMode::Shadow, WorkspaceState::Unmanaged),
                provider,
                ws,
                Arc::new(EphemeralStore::new()),
                None,
                DriverConfig::default(),
            )
            .await
            .unwrap();
            let mut opts = default_oneshot_opts("edit target.txt", ExecutionMode::Shadow);
            opts.output_format = format;
            let mut out = Vec::new();
            let mut err_buf = Vec::new();
            let exit = tokio::time::timeout(
                Duration::from_secs(5),
                run_oneshot_with_driver(drv, opts, &mut out, &mut err_buf),
            )
            .await
            .expect("stage_governance error in shadow mode must not hang");
            (exit, out)
        }

        // 1. baseline_drifted in --json preserves structured code verbatim and exits 3
        let (exit_bd, out_bd) = run_stage_err(
            WorkspaceError::BaselineDrifted("live baseline changed".to_string()),
            OutputFormat::Json,
        )
        .await;
        assert_eq!(exit_bd, EXIT_GATE);
        let parsed_bd: Value = serde_json::from_slice(&out_bd).unwrap();
        assert_eq!(parsed_bd["schema_version"], 1);
        assert_eq!(parsed_bd["ok"], false);
        assert_eq!(parsed_bd["error"]["code"], "baseline_drifted");
        assert_eq!(parsed_bd["error"]["is_gate_error"], true);

        // 2. stale_file_read in --stream-json preserves structured code verbatim and exits 3
        let (exit_sf, out_sf) = run_stage_err(
            WorkspaceError::StaleFileRead {
                path: "target.txt".to_string(),
                reason: "modified on disk".to_string(),
            },
            OutputFormat::StreamJson,
        )
        .await;
        assert_eq!(exit_sf, EXIT_GATE);
        let lines_sf: Vec<Value> = String::from_utf8(out_sf)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(
            lines_sf
                .iter()
                .any(|v| v["event"] == "error" && v["code"] == "stale_file_read"),
            "missing stale_file_read event in {lines_sf:?}"
        );
    }

    #[tokio::test]
    async fn run_oneshot_startup_error_maps_provider_and_store_exit_codes_and_gate_flags() {
        use crate::config::{ConfigSource, RuntimeConfig, XdgDirs};
        use crate::store::{SessionStore, XdgJsonlStore, jsonl::SessionMeta};

        // 1. Direct mapping assertions across ProviderTransportError and StoreError
        let err_plaintext = EngineError::Provider(ProviderTransportError::PlaintextAuthRefused(
            "refused plaintext API key over non-loopback HTTP".to_string(),
        ));
        let mapped_plaintext = map_startup_engine_error(&err_plaintext);
        assert_eq!(mapped_plaintext.exit_code, EXIT_GATE);
        assert!(mapped_plaintext.is_gate_error);
        assert_eq!(mapped_plaintext.code, "plaintext_auth_refused");

        let mut json_buf = Vec::new();
        let mut err_buf = Vec::new();
        let mut json_opts = default_oneshot_opts("hi", ExecutionMode::ReadOnly);
        json_opts.output_format = OutputFormat::Json;
        let emit_code =
            emit_oneshot_startup_error(&mapped_plaintext, &json_opts, &mut json_buf, &mut err_buf);
        assert_eq!(emit_code, EXIT_GATE);
        let parsed_plaintext: Value = serde_json::from_slice(&json_buf).unwrap();
        assert_eq!(parsed_plaintext["ok"], false);
        assert_eq!(parsed_plaintext["exit_code"], EXIT_GATE);
        assert_eq!(parsed_plaintext["error"]["code"], "plaintext_auth_refused");
        assert_eq!(parsed_plaintext["error"]["is_gate_error"], true);

        let mapped_net = map_startup_engine_error(&EngineError::Provider(
            ProviderTransportError::NetworkPolicyDenied {
                host: "10.0.0.5".to_string(),
                detail: "loopback only".to_string(),
            },
        ));
        assert_eq!(mapped_net.exit_code, EXIT_GATE);
        assert!(mapped_net.is_gate_error);
        assert_eq!(mapped_net.code, "network_policy_denied");

        let mapped_tls = map_startup_engine_error(&EngineError::Provider(
            ProviderTransportError::TlsFeatureDisabled("https disabled".to_string()),
        ));
        assert_eq!(mapped_tls.exit_code, EXIT_GATE);
        assert!(mapped_tls.is_gate_error);
        assert_eq!(mapped_tls.code, "tls_feature_disabled");

        let mapped_ep = map_startup_engine_error(&EngineError::Provider(
            ProviderTransportError::InvalidEndpoint("bad url".to_string()),
        ));
        assert_eq!(mapped_ep.exit_code, EXIT_USAGE);
        assert!(!mapped_ep.is_gate_error);
        assert_eq!(mapped_ep.code, "invalid_endpoint");

        let mapped_invalid_sid =
            map_startup_engine_error(&EngineError::Store(StoreError::InvalidPath {
                path: PathBuf::from("../bad"),
                detail: "invalid session id".to_string(),
            }));
        assert_eq!(mapped_invalid_sid.exit_code, EXIT_USAGE);
        assert!(!mapped_invalid_sid.is_gate_error);
        assert_eq!(mapped_invalid_sid.code, "invalid_session_arg");

        let mapped_not_found =
            map_startup_engine_error(&EngineError::Store(StoreError::SessionNotFound {
                session_id: "01JMISSING".to_string(),
            }));
        assert_eq!(mapped_not_found.exit_code, EXIT_USAGE);
        assert!(!mapped_not_found.is_gate_error);
        assert_eq!(mapped_not_found.code, "session_not_found");

        let mapped_path_not_found =
            map_startup_engine_error(&EngineError::Store(StoreError::NotFound {
                path: PathBuf::from("/tmp/missing.jsonl"),
            }));
        assert_eq!(mapped_path_not_found.exit_code, EXIT_USAGE);
        assert!(!mapped_path_not_found.is_gate_error);

        let mapped_locked =
            map_startup_engine_error(&EngineError::Store(StoreError::SessionLocked {
                session_id: "01JLOCKED".to_string(),
            }));
        assert_eq!(mapped_locked.exit_code, EXIT_GATE);
        assert!(mapped_locked.is_gate_error);
        assert_eq!(mapped_locked.code, "session_locked");

        let mapped_perm =
            map_startup_engine_error(&EngineError::Store(StoreError::PermissionError {
                path: PathBuf::from("/tmp/sess.jsonl"),
                detail: "mode 0644".to_string(),
            }));
        assert_eq!(mapped_perm.exit_code, EXIT_GATE);
        assert!(mapped_perm.is_gate_error);

        let mapped_ftype =
            map_startup_engine_error(&EngineError::Store(StoreError::InvalidFileType {
                path: PathBuf::from("/tmp/sess.jsonl"),
                detail: "symlink".to_string(),
            }));
        assert_eq!(mapped_ftype.exit_code, EXIT_GATE);
        assert!(mapped_ftype.is_gate_error);

        // 2. End-to-end run_oneshot startup errors with isolated XdgDirs
        let tmp = TempDir::new().unwrap();
        let ws_dir = tmp.path().join("ws");
        std::fs::create_dir_all(&ws_dir).unwrap();
        let xdg = XdgDirs {
            config_dir: tmp.path().join("cfg"),
            data_dir: tmp.path().join("data"),
            cache_dir: tmp.path().join("cache"),
            state_dir: tmp.path().join("state"),
        };
        let base_rt = RuntimeConfig {
            config: crate::config::AppConfig {
                execution_mode: ExecutionMode::ReadOnly,
                ..crate::config::AppConfig::default()
            },
            source: ConfigSource::BuiltIn,
            config_path: xdg.config_file(),
            system_prompt_source: ConfigSource::BuiltIn,
            system_prompt_path: xdg.system_prompt_file(),
            system_prompt: "test".to_string(),
            xdg: xdg.clone(),
            workspace: ws_dir,
        };

        // Invalid session ID in --resume -> EXIT_USAGE (2)
        let exit_bad_sid = run_oneshot(
            base_rt.clone(),
            DriverConfig {
                resume_session_id: Some("../bad".to_string()),
                ..DriverConfig::default()
            },
            default_oneshot_opts("hi", ExecutionMode::ReadOnly),
        )
        .await;
        assert_eq!(exit_bad_sid, EXIT_USAGE);

        // Locked session in --resume -> EXIT_GATE (3)
        let store = XdgJsonlStore::new(xdg.to_store_paths());
        let handle = store
            .create_session(SessionMeta {
                workspace_root: None,
                model: None,
                system_prompt: String::new(),
                forked_from: None,
            })
            .unwrap();
        let locked_sid = handle.session_id().to_string();
        let exit_locked = run_oneshot(
            base_rt.clone(),
            DriverConfig {
                resume_session_id: Some(locked_sid),
                ..DriverConfig::default()
            },
            default_oneshot_opts("hi", ExecutionMode::ReadOnly),
        )
        .await;
        assert_eq!(exit_locked, EXIT_GATE);
        drop(handle);

        // Invalid endpoint -> EXIT_USAGE (2)
        let mut invalid_ep_rt = base_rt;
        invalid_ep_rt.config.base_url = "not-a-url".to_string();
        let exit_invalid_ep = run_oneshot(
            invalid_ep_rt,
            DriverConfig {
                ephemeral: true,
                ..DriverConfig::default()
            },
            default_oneshot_opts("hi", ExecutionMode::ReadOnly),
        )
        .await;
        assert_eq!(exit_invalid_ep, EXIT_USAGE);
    }

    struct FailingWriter {
        kind: io::ErrorKind,
    }

    impl FailingWriter {
        fn new(kind: io::ErrorKind) -> Self {
            Self { kind }
        }
    }

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(self.kind, "simulated write failure"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::new(self.kind, "simulated flush failure"))
        }
    }

    #[tokio::test]
    async fn non_broken_pipe_stdout_write_errors_return_exit_runtime_never_ok_or_sigpipe() {
        let mut stderr = Vec::new();
        let gate_err = OneshotError::gate("plaintext_auth_refused", "refused");

        // 1. emit_oneshot_startup_error: non-BrokenPipe must return EXIT_RUNTIME (1), never 141
        for fmt in [OutputFormat::Json, OutputFormat::StreamJson] {
            let mut opts = default_oneshot_opts("hi", ExecutionMode::ReadOnly);
            opts.output_format = fmt;
            let mut fail_writer = FailingWriter::new(io::ErrorKind::StorageFull);
            assert_eq!(
                emit_oneshot_startup_error(&gate_err, &opts, &mut fail_writer, &mut stderr),
                EXIT_RUNTIME,
                "non-BrokenPipe startup error write failure must return EXIT_RUNTIME for {fmt:?}"
            );
            let mut pipe_writer = BrokenPipeWriter;
            assert_eq!(
                emit_oneshot_startup_error(&gate_err, &opts, &mut pipe_writer, &mut stderr),
                EXIT_SIGPIPE,
                "BrokenPipe startup error write failure must still return EXIT_SIGPIPE for {fmt:?}"
            );
        }

        // 2. run_oneshot_with_driver: non-BrokenPipe in Json, StreamJson, and Plain must return EXIT_RUNTIME (1)
        for fmt in [
            OutputFormat::Json,
            OutputFormat::StreamJson,
            OutputFormat::Plain,
        ] {
            let provider = Arc::new(ReplayMockProvider::new("sess-io-fail").push_turn(
                ReplayTurn::DeltasAndOutcome {
                    deltas: vec![StreamDelta::Content("hello".to_string())],
                    outcome: stop_outcome("hello"),
                },
            ));
            let ws = Box::new(InMemoryWorkspace::new(
                WorkspaceState::Unmanaged,
                ExecutionMode::ReadOnly,
            ));
            let driver = EngineDriver::with_adapters(
                test_policy(ExecutionMode::ReadOnly, WorkspaceState::Unmanaged),
                provider,
                ws,
                Arc::new(EphemeralStore::new()),
                None,
                DriverConfig::default(),
            )
            .await
            .unwrap();

            let mut opts = default_oneshot_opts("hi", ExecutionMode::ReadOnly);
            opts.output_format = fmt;
            let mut fail_writer = FailingWriter::new(io::ErrorKind::Other);
            let mut err_buf = Vec::new();
            let exit = run_oneshot_with_driver(driver, opts, &mut fail_writer, &mut err_buf).await;
            assert_eq!(
                exit, EXIT_RUNTIME,
                "non-BrokenPipe write failure in oneshot {fmt:?} must return EXIT_RUNTIME, never 0 or 141"
            );
        }

        // 3. write_doctor_report: non-BrokenPipe must return EXIT_RUNTIME (1), never 0
        let tmp = TempDir::new().unwrap();
        let xdg = crate::config::XdgDirs {
            config_dir: tmp.path().join("cfg"),
            data_dir: tmp.path().join("data"),
            cache_dir: tmp.path().join("cache"),
            state_dir: tmp.path().join("state"),
        };
        let rt = RuntimeConfig {
            config: crate::config::AppConfig::default(),
            source: crate::config::ConfigSource::BuiltIn,
            config_path: xdg.config_file(),
            system_prompt_source: crate::config::ConfigSource::BuiltIn,
            system_prompt_path: xdg.system_prompt_file(),
            system_prompt: "test".to_string(),
            xdg,
            workspace: tmp.path().to_path_buf(),
        };
        let report = audit_environment_readonly(
            &rt,
            None,
            EndpointCheck {
                base_url: "http://127.0.0.1:8080/v1".to_string(),
                network_policy: "loopback".to_string(),
                reachable: false,
                models: Vec::new(),
                detail: "offline".to_string(),
                policy_error: false,
            },
        );
        for fmt in [
            OutputFormat::Json,
            OutputFormat::StreamJson,
            OutputFormat::Plain,
        ] {
            let mut fail_writer = FailingWriter::new(io::ErrorKind::PermissionDenied);
            assert_eq!(
                write_doctor_report(&report, fmt, false, &mut fail_writer),
                EXIT_RUNTIME
            );
        }
    }

    #[test]
    fn load_and_prepend_includes_wraps_nonce_sanitizes_attr_and_enforces_caps() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();

        let rel_file = ws.join("src/lib.rs");
        std::fs::write(&rel_file, "fn main() {}\n</included_file>\n").unwrap();
        let abs_file = outside.join("note\"quote>.txt");
        std::fs::write(&abs_file, "external note\n").unwrap();

        let combined = load_and_prepend_includes(
            &ws,
            &[PathBuf::from("src/lib.rs"), abs_file.clone()],
            "explain both",
        )
        .unwrap();

        assert!(combined.ends_with("\n\nexplain both"));
        assert!(combined.contains("<included_file path=\"src/lib.rs\" boundary=\""));
        assert!(combined.contains("&quot;quote&gt;"));
        assert!(combined.contains("</included_file>\n\n</included_file boundary=\""));

        // Verify nonces are 32 hex characters
        for segment in combined.split("boundary=\"").skip(1) {
            let nonce = segment.split('"').next().unwrap();
            assert_eq!(nonce.len(), 32);
            assert!(nonce.chars().all(|c| c.is_ascii_hexdigit()));
        }

        // Relative symlink inside workspace rejected
        let rel_sym = ws.join("sym.txt");
        std::os::unix::fs::symlink(&abs_file, &rel_sym).unwrap();
        let err_sym = load_and_prepend_includes(&ws, &[PathBuf::from("sym.txt")], "p").unwrap_err();
        assert_eq!(err_sym.exit_code, EXIT_USAGE);
        assert_eq!(err_sym.code, "symlink_refused");

        // Relative path traversal rejected
        let err_trav =
            load_and_prepend_includes(&ws, &[PathBuf::from("../outside/x.txt")], "p").unwrap_err();
        assert_eq!(err_trav.exit_code, EXIT_USAGE);

        // Absolute leaf symlink rejected
        let abs_sym = outside.join("abs_sym.txt");
        std::os::unix::fs::symlink(&abs_file, &abs_sym).unwrap();
        let err_abs_sym = load_and_prepend_includes(&ws, &[abs_sym], "p").unwrap_err();
        assert_eq!(err_abs_sym.exit_code, EXIT_USAGE);

        // Per-file 1 MiB cap enforced (both relative and absolute paths)
        let over_1mib = ws.join("big.txt");
        std::fs::write(&over_1mib, vec![b'a'; MAX_INCLUDE_FILE_BYTES + 1]).unwrap();
        let err_file_cap =
            load_and_prepend_includes(&ws, &[PathBuf::from("big.txt")], "p").unwrap_err();
        assert_eq!(err_file_cap.exit_code, EXIT_USAGE);
        assert_eq!(err_file_cap.code, "include_too_large");

        let abs_over_1mib = outside.join("abs_big.txt");
        std::fs::write(&abs_over_1mib, vec![b'a'; MAX_INCLUDE_FILE_BYTES + 1]).unwrap();
        let err_abs_file_cap = load_and_prepend_includes(&ws, &[abs_over_1mib], "p").unwrap_err();
        assert_eq!(err_abs_file_cap.exit_code, EXIT_USAGE);
        assert_eq!(err_abs_file_cap.code, "include_too_large");

        // Combined 4 MiB cap across multiple <= 1 MiB files enforced via remaining-budget cap
        let mut many_paths = Vec::new();
        for i in 0..5 {
            let name = format!("chunk_{i}.txt");
            std::fs::write(ws.join(&name), vec![b'b'; 900 * 1024]).unwrap();
            many_paths.push(PathBuf::from(name));
        }
        let err_total_cap = load_and_prepend_includes(&ws, &many_paths, "p").unwrap_err();
        assert_eq!(err_total_cap.exit_code, EXIT_USAGE);
        assert_eq!(err_total_cap.code, "include_too_large");

        // Combined 4 MiB cap with absolute paths exceeding remaining budget and hitting remaining == 0
        let mut abs_exact = Vec::new();
        for i in 0..4 {
            let p = outside.join(format!("exact_{i}.txt"));
            std::fs::write(&p, vec![b'c'; MAX_INCLUDE_FILE_BYTES]).unwrap();
            abs_exact.push(p);
        }
        let abs_extra_1b = outside.join("extra_1b.txt");
        std::fs::write(&abs_extra_1b, b"x").unwrap();
        abs_exact.push(abs_extra_1b);
        let err_abs_zero_rem = load_and_prepend_includes(&ws, &abs_exact, "p").unwrap_err();
        assert_eq!(err_abs_zero_rem.exit_code, EXIT_USAGE);
        assert_eq!(err_abs_zero_rem.code, "include_too_large");

        let mut abs_over_rem = Vec::new();
        for i in 0..5 {
            let p = outside.join(format!("abs_chunk_{i}.txt"));
            std::fs::write(&p, vec![b'd'; 900 * 1024]).unwrap();
            abs_over_rem.push(p);
        }
        let err_abs_rem = load_and_prepend_includes(&ws, &abs_over_rem, "p").unwrap_err();
        assert_eq!(err_abs_rem.exit_code, EXIT_USAGE);
        assert_eq!(err_abs_rem.code, "include_too_large");
    }

    #[tokio::test]
    async fn oneshot_json_and_stream_json_emit_actor_sandbox_mode_and_timings() {
        let timings = Timings {
            cache_n: Some(42),
            prompt_n: Some(100),
            prompt_ms: Some(50.0),
            prompt_per_second: Some(2000.0),
            predicted_n: Some(25),
            predicted_ms: Some(500.0),
            predicted_per_second: Some(50.0),
        };
        let make_driver = |timings_opt: Option<Timings>, wall_ms: u64| async move {
            let provider = Arc::new(ReplayMockProvider::new("sess-t").push_turn(
                ReplayTurn::DeltasAndOutcome {
                    deltas: vec![],
                    outcome: CompletionOutcome {
                        content: "ok".to_string(),
                        reasoning_content: String::new(),
                        tool_calls: Vec::new(),
                        finish_reason: "stop".to_string(),
                        usage: None,
                        timings: timings_opt,
                        wall_ms,
                    },
                },
            ));
            let ws = Box::new(InMemoryWorkspace::new(
                WorkspaceState::Governed,
                ExecutionMode::ReadOnly,
            ));
            let mut policy = test_policy(ExecutionMode::ReadOnly, WorkspaceState::Governed);
            policy.actor_sandbox_mode = ActorSandboxMode::Networked;
            EngineDriver::with_adapters(
                policy,
                provider,
                ws,
                Arc::new(EphemeralStore::new()),
                None,
                DriverConfig::default(),
            )
            .await
            .unwrap()
        };

        // --json with Some(timings)
        let mut out_json = Vec::new();
        let mut err_json = Vec::new();
        let mut opts_json = default_oneshot_opts("hi", ExecutionMode::ReadOnly);
        opts_json.output_format = OutputFormat::Json;
        let exit = run_oneshot_with_driver(
            make_driver(Some(timings.clone()), 123).await,
            opts_json,
            &mut out_json,
            &mut err_json,
        )
        .await;
        assert_eq!(exit, EXIT_OK);
        let parsed: Value = serde_json::from_slice(&out_json).unwrap();
        assert_eq!(parsed["actor_sandbox_mode"], "networked");
        assert_eq!(parsed["timings"]["prompt_per_second"], 2000.0);
        assert_eq!(parsed["timings"]["predicted_per_second"], 50.0);
        assert_eq!(parsed["timings"]["cache_n"], 42);
        assert_eq!(parsed["timings"]["wall_ms"], 123);

        // --stream-json with None timings
        let mut out_stream = Vec::new();
        let mut err_stream = Vec::new();
        let mut opts_stream = default_oneshot_opts("hi", ExecutionMode::ReadOnly);
        opts_stream.output_format = OutputFormat::StreamJson;
        let exit_s = run_oneshot_with_driver(
            make_driver(None, 0).await,
            opts_stream,
            &mut out_stream,
            &mut err_stream,
        )
        .await;
        assert_eq!(exit_s, EXIT_OK);
        let lines: Vec<Value> = String::from_utf8(out_stream)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let done = lines
            .iter()
            .find(|v| v["event"] == "turn_finished")
            .expect("turn_finished event");
        assert_eq!(done["actor_sandbox_mode"], "networked");
        assert!(done["timings"].is_null());
    }

    #[test]
    fn doctor_audit_readonly_reports_sandbox_mode_dns_and_allow_paths_without_disk_writes() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(ws.join("inside")).unwrap();
        let external_real = tmp.path().join("external_real");
        std::fs::create_dir_all(&external_real).unwrap();
        let sym_allow = tmp.path().join("sym_allow");
        std::os::unix::fs::symlink(&external_real, &sym_allow).unwrap();
        let missing = tmp.path().join("missing_allow");

        let xdg = crate::config::XdgDirs {
            config_dir: tmp.path().join("cfg_nonexistent"),
            data_dir: tmp.path().join("data_nonexistent"),
            cache_dir: tmp.path().join("cache_nonexistent"),
            state_dir: tmp.path().join("state_nonexistent"),
        };
        let mut cfg = crate::config::AppConfig::default();
        cfg.sandbox.mode = ActorSandboxMode::Host;
        cfg.actor_read_allow = vec![ws.join("inside")];
        cfg.sandbox.read_allow = vec![sym_allow, external_real.clone()];
        cfg.sandbox.rw_allow = vec![missing];

        let rt = RuntimeConfig {
            config: cfg,
            source: crate::config::ConfigSource::BuiltIn,
            config_path: xdg.config_file(),
            system_prompt_source: crate::config::ConfigSource::BuiltIn,
            system_prompt_path: xdg.system_prompt_file(),
            system_prompt: "test".to_string(),
            xdg: xdg.clone(),
            workspace: ws,
        };
        let report = audit_environment_readonly(
            &rt,
            None,
            EndpointCheck {
                base_url: "http://127.0.0.1:8080/v1".to_string(),
                network_policy: "loopback".to_string(),
                reachable: false,
                models: Vec::new(),
                detail: "offline".to_string(),
                policy_error: false,
            },
        );

        // Zero filesystem writes performed by doctor
        assert!(!xdg.config_dir.exists());
        assert!(!xdg.data_dir.exists());

        let mode_chk = report
            .sandbox
            .iter()
            .find(|c| c.name == "sandbox_mode")
            .unwrap();
        assert_eq!(mode_chk.status, AuditLevel::Warn);
        assert!(mode_chk.detail.contains("Landlock"));
        assert!(report.sandbox.iter().any(|c| c.name == "dns_resolv_conf"));
        assert!(report.sandbox.iter().any(|c| c.name == "dns_hosts"));
        assert!(
            report
                .sandbox
                .iter()
                .any(|c| c.status == AuditLevel::Warn && c.detail.contains("symlink"))
        );
        assert!(
            report
                .sandbox
                .iter()
                .any(|c| c.status == AuditLevel::Warn
                    && c.detail.contains("inside active workspace"))
        );
        assert!(
            report
                .sandbox
                .iter()
                .any(|c| c.status == AuditLevel::Warn && c.detail.contains("does not exist"))
        );
        assert!(report.sandbox.iter().any(|c| c.status == AuditLevel::Ok
            && c.detail.contains(&external_real.display().to_string())));
    }

    #[test]
    fn format_timings_json_preserves_wall_ms_when_timings_absent_and_null_when_zero() {
        assert_eq!(format_timings_json(None, 0), Value::Null);
        assert_eq!(
            format_timings_json(None, 123),
            json!({
                "prompt_per_second": null,
                "predicted_per_second": null,
                "cache_n": null,
                "wall_ms": 123,
            })
        );
    }

    #[test]
    fn doctor_audit_allow_entries_rejects_invalid_home_consistently_with_actor() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let home_dir = tmp.path().join("home");
        std::fs::create_dir_all(home_dir.join(".cargo")).unwrap();
        let xdg = crate::config::XdgDirs {
            config_dir: tmp.path().join("cfg"),
            data_dir: tmp.path().join("data"),
            cache_dir: tmp.path().join("cache"),
            state_dir: tmp.path().join("state"),
        };
        let mut cfg = crate::config::AppConfig::default();
        cfg.sandbox.read_allow = vec![PathBuf::from("~/.cargo")];
        let rt = RuntimeConfig {
            config: cfg,
            source: crate::config::ConfigSource::BuiltIn,
            config_path: xdg.config_file(),
            system_prompt_source: crate::config::ConfigSource::BuiltIn,
            system_prompt_path: xdg.system_prompt_file(),
            system_prompt: "test".to_string(),
            xdg,
            workspace: ws,
        };

        for bad_home in [
            None,
            Some(""),
            Some("relative/home"),
            Some("/"),
            Some("/home/../evil"),
        ] {
            let checks = audit_allow_path_entries_with_home(&rt, bad_home.map(OsStr::new));
            assert_eq!(checks.len(), 1);
            assert_eq!(checks[0].status, AuditLevel::Warn);
            assert!(
                checks[0].detail.contains("cannot be expanded"),
                "expected expansion rejection for HOME={bad_home:?}, got: {}",
                checks[0].detail
            );
        }

        let valid_checks = audit_allow_path_entries_with_home(&rt, Some(home_dir.as_os_str()));
        assert_eq!(valid_checks.len(), 1);
        assert_eq!(valid_checks[0].status, AuditLevel::Ok);
        assert!(valid_checks[0].detail.contains("exists"));
    }
}

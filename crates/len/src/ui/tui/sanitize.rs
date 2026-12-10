//! Zero-bypass ECMA-48 terminal output sanitizer and safe SGR parser.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use unicode_width::UnicodeWidthChar;

const MAX_CSI_PARAM_BYTES: usize = 256;
const MAX_CSI_INTERMEDIATE_BYTES: usize = 16;

/// Sanitization strategy for untrusted text rendered to the TUI or TTY stdout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SanitizeMode {
    /// Renders all control/escape bytes as visible glyphs (`^[` / `\x..`), strips BiDi overrides,
    /// and expands `\t` to 4-column stops. Used for diffs, modals, filenames, and Law previews.
    VisibleEscape,
    /// Strips all CSI/OSC/DCS/SOS/PM/APC/C1/BiDi controls, expands `\t` to 4-column stops,
    /// and resolves `\r` line overwrites while preserving `\n`.
    StripAnsi,
    /// Strips every non-SGR escape sequence and BiDi control, preserves only safe SGR styling,
    /// expands `\t` to 4-column stops, and resolves `\r` line overwrites.
    SafeSgrOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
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

/// Returns `true` if `ch` is a Unicode bidirectional override or directional isolate/mark
/// capable of Trojan Source visual reordering attacks.
#[must_use]
pub const fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
    )
}

/// Sanitize untrusted UTF-8 text according to `mode`.
#[must_use]
pub fn sanitize(input: &str, mode: SanitizeMode) -> String {
    match mode {
        SanitizeMode::VisibleEscape => sanitize_visible(input),
        SanitizeMode::StripAnsi => sanitize_ecma48(input, false),
        SanitizeMode::SafeSgrOnly => sanitize_ecma48(input, true),
    }
}

/// Sanitize raw bytes (lossy UTF-8) according to `mode`.
#[must_use]
pub fn sanitize_bytes(bytes: &[u8], mode: SanitizeMode) -> String {
    let text = String::from_utf8_lossy(bytes);
    sanitize(&text, mode)
}

/// Sanitize text in `VisibleEscape` mode:
/// - `ESC` (`0x1b`) -> `^[`
/// - Other C0 controls (`0x00..=0x1f` except `\n`, `\t`, `\x1b`), DEL (`0x7f`), and C1 (`U+0080..=U+009F`) -> `\x..`
/// - BiDi overrides -> stripped
/// - `\t` -> expanded to 4-column stops
/// - `\n` -> preserved
#[must_use]
pub fn sanitize_visible(input: &str) -> String {
    sanitize_visible_impl(input, false)
}

/// Like [`sanitize_visible`], but also escapes `\n` as `\x0a` for single-line UI fields
/// (filenames, window titles, command headers).
#[must_use]
pub fn sanitize_visible_single_line(input: &str) -> String {
    sanitize_visible_impl(input, true)
}

fn sanitize_visible_impl(input: &str, escape_newlines: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut col = 0usize;

    for ch in input.chars() {
        if is_bidi_control(ch) {
            continue;
        }
        match ch {
            '\n' if !escape_newlines => {
                out.push('\n');
                col = 0;
            }
            '\t' => {
                let spaces = 4 - (col % 4);
                for _ in 0..spaces {
                    out.push(' ');
                }
                col += spaces;
            }
            '\x1b' => {
                out.push_str("^[");
                col += 2;
            }
            c if (c as u32) < 0x20
                || (c as u32) == 0x7f
                || ('\u{0080}'..='\u{009f}').contains(&c) =>
            {
                let code = c as u32;
                let hex = format!("\\x{code:02x}");
                col += hex.len();
                out.push_str(&hex);
            }
            c => {
                out.push(c);
                col += UnicodeWidthChar::width(c).unwrap_or(0);
            }
        }
    }

    out
}

/// Strip all ANSI/ECMA-48 control sequences, C1 controls, and BiDi overrides, expand `\t`
/// to 4-column stops, and resolve `\r` line overwrites while preserving `\n`.
#[must_use]
pub fn sanitize_strip_ansi(input: &str) -> String {
    sanitize_ecma48(input, false)
}

/// Strip every non-SGR escape sequence and BiDi control, preserving only safe SGR styling,
/// expanding `\t` to 4-column stops, and resolving `\r` line overwrites.
#[must_use]
pub fn sanitize_safe_sgr(input: &str) -> String {
    sanitize_ecma48(input, true)
}

struct EcmaSanitizer {
    allow_safe_sgr: bool,
    state: State,
    out: String,
    line_start: usize,
    col: usize,
    pending_cr: bool,
    pending_sgr_after_cr: String,
    csi_params: String,
    csi_intermediates: String,
}

impl EcmaSanitizer {
    fn new(cap: usize, allow_safe_sgr: bool) -> Self {
        Self {
            allow_safe_sgr,
            state: State::Ground,
            out: String::with_capacity(cap),
            line_start: 0,
            col: 0,
            pending_cr: false,
            pending_sgr_after_cr: String::new(),
            csi_params: String::new(),
            csi_intermediates: String::new(),
        }
    }

    fn flush_pending_cr(&mut self) {
        if self.pending_cr {
            self.out.truncate(self.line_start);
            self.col = 0;
            self.pending_cr = false;
            if !self.pending_sgr_after_cr.is_empty() {
                self.out.push_str(&self.pending_sgr_after_cr);
                self.pending_sgr_after_cr.clear();
            }
        }
    }

    fn push_newline(&mut self) {
        self.pending_cr = false;
        if !self.pending_sgr_after_cr.is_empty() {
            self.out.push_str(&self.pending_sgr_after_cr);
            self.pending_sgr_after_cr.clear();
        }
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

    fn push_safe_sgr(&mut self, seq: &str) {
        if self.pending_cr {
            self.pending_sgr_after_cr.push_str(seq);
        } else {
            self.out.push_str(seq);
        }
    }

    fn reset_csi(&mut self) {
        self.csi_params.clear();
        self.csi_intermediates.clear();
    }

    fn feed_char(&mut self, ch: char) {
        let mut cur = Some(ch);
        while let Some(c) = cur.take() {
            match self.state {
                State::Ground => self.step_ground(c),
                State::Escape => {
                    cur = self.step_escape(c);
                }
                State::EscapeIntermediate => {
                    cur = self.step_escape_intermediate(c);
                }
                State::CsiEntry => {
                    cur = self.step_csi_entry(c);
                }
                State::CsiParam => {
                    cur = self.step_csi_param(c);
                }
                State::CsiIntermediate => {
                    cur = self.step_csi_intermediate(c);
                }
                State::CsiIgnore => {
                    cur = self.step_csi_ignore(c);
                }
                State::OscString => {
                    self.step_osc_string(c);
                }
                State::OscEscape => {
                    cur = self.step_string_escape(c, State::OscString);
                }
                State::StringPass => {
                    self.step_string_pass(c);
                }
                State::StringEscape => {
                    cur = self.step_string_escape(c, State::StringPass);
                }
            }
        }
    }

    fn step_ground(&mut self, ch: char) {
        if is_bidi_control(ch) {
            return;
        }
        match ch {
            '\x1b' => {
                self.reset_csi();
                self.state = State::Escape;
            }
            '\u{009b}' => {
                self.reset_csi();
                self.state = State::CsiEntry;
            }
            '\u{009d}' => {
                self.state = State::OscString;
            }
            '\u{0090}' | '\u{0098}' | '\u{009e}' | '\u{009f}' => {
                self.state = State::StringPass;
            }
            '\u{0080}'..='\u{009f}' => {}
            '\r' => {
                self.pending_cr = true;
            }
            '\n' => {
                self.push_newline();
            }
            '\t' => {
                self.push_tab();
            }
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
            '\x1b' => {
                self.reset_csi();
                None
            }
            '\x18' | '\x1a' => {
                self.state = State::Ground;
                None
            }
            '[' => {
                self.reset_csi();
                self.state = State::CsiEntry;
                None
            }
            ']' => {
                self.state = State::OscString;
                None
            }
            'P' | 'X' | '^' | '_' => {
                self.state = State::StringPass;
                None
            }
            ' '..='/' => {
                self.state = State::EscapeIntermediate;
                None
            }
            '0'..='~' => {
                self.state = State::Ground;
                None
            }
            '\n' | '\r' | '\t' => {
                self.state = State::Ground;
                Some(ch)
            }
            c if (c as u32) < 0x20 || c == '\x7f' || ('\u{0080}'..='\u{009f}').contains(&c) => {
                self.state = State::Ground;
                None
            }
            c => {
                self.state = State::Ground;
                Some(c)
            }
        }
    }

    fn step_escape_intermediate(&mut self, ch: char) -> Option<char> {
        match ch {
            '\x1b' => {
                self.reset_csi();
                self.state = State::Escape;
                None
            }
            '\x18' | '\x1a' => {
                self.state = State::Ground;
                None
            }
            ' '..='/' => None,
            '0'..='~' => {
                self.state = State::Ground;
                None
            }
            '\n' | '\r' | '\t' => {
                self.state = State::Ground;
                Some(ch)
            }
            c if (c as u32) < 0x20 || c == '\x7f' || ('\u{0080}'..='\u{009f}').contains(&c) => {
                self.state = State::Ground;
                None
            }
            c => {
                self.state = State::Ground;
                Some(c)
            }
        }
    }

    fn step_csi_entry(&mut self, ch: char) -> Option<char> {
        match ch {
            '\x1b' => {
                self.reset_csi();
                self.state = State::Escape;
                None
            }
            '\x18' | '\x1a' => {
                self.reset_csi();
                self.state = State::Ground;
                None
            }
            '0'..='?' => {
                self.push_csi_param(ch);
                self.state = State::CsiParam;
                None
            }
            ' '..='/' => {
                self.push_csi_intermediate(ch);
                self.state = State::CsiIntermediate;
                None
            }
            '@'..='~' => {
                self.finish_csi(ch);
                self.state = State::Ground;
                None
            }
            '\n' | '\r' | '\t' => {
                self.reset_csi();
                self.state = State::Ground;
                Some(ch)
            }
            c if (c as u32) < 0x20 || c == '\x7f' || ('\u{0080}'..='\u{009f}').contains(&c) => {
                self.reset_csi();
                self.state = State::Ground;
                None
            }
            c => {
                self.reset_csi();
                self.state = State::Ground;
                Some(c)
            }
        }
    }

    fn step_csi_param(&mut self, ch: char) -> Option<char> {
        match ch {
            '\x1b' => {
                self.reset_csi();
                self.state = State::Escape;
                None
            }
            '\x18' | '\x1a' => {
                self.reset_csi();
                self.state = State::Ground;
                None
            }
            '0'..=';' => {
                self.push_csi_param(ch);
                None
            }
            '<'..='?' => {
                self.state = State::CsiIgnore;
                None
            }
            ' '..='/' => {
                self.push_csi_intermediate(ch);
                self.state = State::CsiIntermediate;
                None
            }
            '@'..='~' => {
                self.finish_csi(ch);
                self.state = State::Ground;
                None
            }
            '\n' | '\r' | '\t' => {
                self.reset_csi();
                self.state = State::Ground;
                Some(ch)
            }
            c if (c as u32) < 0x20 || c == '\x7f' || ('\u{0080}'..='\u{009f}').contains(&c) => {
                self.reset_csi();
                self.state = State::Ground;
                None
            }
            c => {
                self.reset_csi();
                self.state = State::Ground;
                Some(c)
            }
        }
    }

    fn step_csi_intermediate(&mut self, ch: char) -> Option<char> {
        match ch {
            '\x1b' => {
                self.reset_csi();
                self.state = State::Escape;
                None
            }
            '\x18' | '\x1a' => {
                self.reset_csi();
                self.state = State::Ground;
                None
            }
            ' '..='/' => {
                self.push_csi_intermediate(ch);
                None
            }
            '0'..='?' => {
                self.state = State::CsiIgnore;
                None
            }
            '@'..='~' => {
                self.finish_csi(ch);
                self.state = State::Ground;
                None
            }
            '\n' | '\r' | '\t' => {
                self.reset_csi();
                self.state = State::Ground;
                Some(ch)
            }
            c if (c as u32) < 0x20 || c == '\x7f' || ('\u{0080}'..='\u{009f}').contains(&c) => {
                self.reset_csi();
                self.state = State::Ground;
                None
            }
            c => {
                self.reset_csi();
                self.state = State::Ground;
                Some(c)
            }
        }
    }

    fn step_csi_ignore(&mut self, ch: char) -> Option<char> {
        match ch {
            '\x1b' => {
                self.reset_csi();
                self.state = State::Escape;
                None
            }
            '\x18' | '\x1a' => {
                self.reset_csi();
                self.state = State::Ground;
                None
            }
            '@'..='~' => {
                self.reset_csi();
                self.state = State::Ground;
                None
            }
            '\n' | '\r' | '\t' => {
                self.reset_csi();
                self.state = State::Ground;
                Some(ch)
            }
            ' '..='?' => None,
            c if (c as u32) < 0x20 || c == '\x7f' || ('\u{0080}'..='\u{009f}').contains(&c) => {
                self.reset_csi();
                self.state = State::Ground;
                None
            }
            c => {
                self.reset_csi();
                self.state = State::Ground;
                Some(c)
            }
        }
    }

    fn step_osc_string(&mut self, ch: char) {
        match ch {
            '\x07' | '\u{009c}' | '\x18' | '\x1a' => {
                self.state = State::Ground;
            }
            '\x1b' => {
                self.state = State::OscEscape;
            }
            _ => {}
        }
    }

    fn step_string_pass(&mut self, ch: char) {
        match ch {
            '\u{009c}' | '\x18' | '\x1a' => {
                self.state = State::Ground;
            }
            '\x1b' => {
                self.state = State::StringEscape;
            }
            _ => {}
        }
    }

    fn step_string_escape(&mut self, ch: char, resume_state: State) -> Option<char> {
        match ch {
            '\\' => {
                self.state = State::Ground;
                None
            }
            '\x1b' => None,
            '\x18' | '\x1a' => {
                self.state = State::Ground;
                None
            }
            '[' => {
                self.reset_csi();
                self.state = State::CsiEntry;
                None
            }
            ']' => {
                self.state = State::OscString;
                None
            }
            'P' | 'X' | '^' | '_' => {
                self.state = State::StringPass;
                None
            }
            _ => {
                self.state = resume_state;
                None
            }
        }
    }

    fn push_csi_param(&mut self, ch: char) {
        if self.csi_params.len() < MAX_CSI_PARAM_BYTES {
            self.csi_params.push(ch);
        }
    }

    fn push_csi_intermediate(&mut self, ch: char) {
        if self.csi_intermediates.len() < MAX_CSI_INTERMEDIATE_BYTES {
            self.csi_intermediates.push(ch);
        }
    }

    fn finish_csi(&mut self, final_ch: char) {
        if self.allow_safe_sgr
            && final_ch == 'm'
            && self.csi_intermediates.is_empty()
            && self
                .csi_params
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b';' || b == b':')
            && let Some(safe) = filter_safe_sgr_params(&self.csi_params)
        {
            self.push_safe_sgr(&safe);
        }
        self.reset_csi();
    }
}

fn sanitize_ecma48(input: &str, allow_safe_sgr: bool) -> String {
    let mut san = EcmaSanitizer::new(input.len(), allow_safe_sgr);
    for ch in input.chars() {
        san.feed_char(ch);
    }
    san.out
}

fn filter_safe_sgr_params(params: &str) -> Option<String> {
    if params.is_empty() {
        return Some("\x1b[m".to_string());
    }

    let raw_parts: Vec<&str> = params.split(';').collect();
    let mut kept: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < raw_parts.len() {
        let part = raw_parts[i];
        if part.contains(':') {
            let sub: Vec<&str> = part.split(':').collect();
            if let Some(norm) = parse_colon_sgr(&sub) {
                kept.push(norm);
            }
            i += 1;
            continue;
        }
        let code: u16 = if part.is_empty() {
            0
        } else if let Ok(v) = part.parse::<u16>() {
            v
        } else {
            i += 1;
            continue;
        };

        if (code == 38 || code == 48) && i + 1 < raw_parts.len() {
            let mode = raw_parts[i + 1].parse::<u16>().ok();
            match mode {
                Some(5) if i + 2 < raw_parts.len() => {
                    if let Ok(idx) = raw_parts[i + 2].parse::<u8>() {
                        kept.push(format!("{code};5;{idx}"));
                        i += 3;
                        continue;
                    }
                }
                Some(2) if i + 4 < raw_parts.len() => {
                    if let (Ok(r), Ok(g), Ok(b)) = (
                        raw_parts[i + 2].parse::<u8>(),
                        raw_parts[i + 3].parse::<u8>(),
                        raw_parts[i + 4].parse::<u8>(),
                    ) {
                        kept.push(format!("{code};2;{r};{g};{b}"));
                        i += 5;
                        continue;
                    }
                }
                _ => {}
            }
            i += 1;
            continue;
        }

        if is_safe_single_sgr(code) {
            kept.push(part.to_string());
        }
        i += 1;
    }

    if kept.is_empty() {
        None
    } else {
        Some(format!("\x1b[{}m", kept.join(";")))
    }
}

fn parse_colon_sgr(sub: &[&str]) -> Option<String> {
    let head = sub.first()?.parse::<u16>().ok()?;
    if head != 38 && head != 48 {
        return None;
    }
    let kind = sub.get(1)?.parse::<u16>().ok()?;
    match kind {
        5 => {
            let idx = sub.get(2)?.parse::<u8>().ok()?;
            Some(format!("{head};5;{idx}"))
        }
        2 => {
            // Supports both 38:2:R:G:B and 38:2:CS:R:G:B
            let offset = if sub.len() >= 6 { 3 } else { 2 };
            let r = sub.get(offset)?.parse::<u8>().ok()?;
            let g = sub.get(offset + 1)?.parse::<u8>().ok()?;
            let b = sub.get(offset + 2)?.parse::<u8>().ok()?;
            Some(format!("{head};2;{r};{g};{b}"))
        }
        _ => None,
    }
}

const fn is_safe_single_sgr(code: u16) -> bool {
    matches!(
        code,
        0..=4 | 7 | 9 | 21..=24 | 27 | 29 | 30..=37 | 39 | 40..=47 | 49 | 90..=97 | 100..=107
    )
}

/// Convert untrusted text into Ratatui `Line`s preserving only safe SGR colors/attributes
/// after passing through `sanitize_safe_sgr`.
#[must_use]
pub fn sgr_to_ratatui_lines(input: &str, base_style: Style) -> Vec<Line<'static>> {
    let cleaned = sanitize_safe_sgr(input);
    let mut lines = Vec::new();
    let mut style = base_style;

    for raw_line in cleaned.split('\n') {
        let mut spans: Vec<Span<'static>> = Vec::new();
        let mut rest = raw_line;
        while let Some(esc_idx) = rest.find('\x1b') {
            let prefix = &rest[..esc_idx];
            if !prefix.is_empty() {
                spans.push(Span::styled(prefix.to_string(), style));
            }
            let after_esc = &rest[esc_idx + 1..];
            if let Some(after_bracket) = after_esc.strip_prefix('[')
                && let Some(m_idx) = after_bracket.find('m')
            {
                let params = &after_bracket[..m_idx];
                apply_safe_sgr_to_style(params, base_style, &mut style);
                rest = &after_bracket[m_idx + 1..];
            } else {
                rest = after_esc;
            }
        }
        if !rest.is_empty() {
            spans.push(Span::styled(rest.to_string(), style));
        }
        lines.push(Line::from(spans));
    }

    if lines.is_empty() {
        lines.push(Line::default());
    }
    lines
}

fn apply_safe_sgr_to_style(params: &str, base: Style, style: &mut Style) {
    if params.is_empty() {
        *style = base;
        return;
    }
    let parts: Vec<&str> = params.split(';').collect();
    let mut i = 0usize;
    while i < parts.len() {
        let code: u16 = if parts[i].is_empty() {
            0
        } else if let Ok(v) = parts[i].parse::<u16>() {
            v
        } else {
            i += 1;
            continue;
        };
        match code {
            0 => *style = base,
            1 => *style = style.add_modifier(Modifier::BOLD),
            2 => *style = style.add_modifier(Modifier::DIM),
            3 => *style = style.add_modifier(Modifier::ITALIC),
            4 => *style = style.add_modifier(Modifier::UNDERLINED),
            7 => *style = style.add_modifier(Modifier::REVERSED),
            9 => *style = style.add_modifier(Modifier::CROSSED_OUT),
            21 | 22 => *style = style.remove_modifier(Modifier::BOLD | Modifier::DIM),
            23 => *style = style.remove_modifier(Modifier::ITALIC),
            24 => *style = style.remove_modifier(Modifier::UNDERLINED),
            27 => *style = style.remove_modifier(Modifier::REVERSED),
            29 => *style = style.remove_modifier(Modifier::CROSSED_OUT),
            30..=37 => *style = style.fg(ansi_basic_color(code - 30, false)),
            39 => style.fg = base.fg,
            40..=47 => *style = style.bg(ansi_basic_color(code - 40, false)),
            49 => style.bg = base.bg,
            90..=97 => *style = style.fg(ansi_basic_color(code - 90, true)),
            100..=107 => *style = style.bg(ansi_basic_color(code - 100, true)),
            38 | 48 if i + 1 < parts.len() => {
                let is_fg = code == 38;
                match parts[i + 1].parse::<u16>().ok() {
                    Some(5) if i + 2 < parts.len() => {
                        if let Ok(idx) = parts[i + 2].parse::<u8>() {
                            let c = Color::Indexed(idx);
                            *style = if is_fg { style.fg(c) } else { style.bg(c) };
                            i += 3;
                            continue;
                        }
                    }
                    Some(2) if i + 4 < parts.len() => {
                        if let (Ok(r), Ok(g), Ok(b)) = (
                            parts[i + 2].parse::<u8>(),
                            parts[i + 3].parse::<u8>(),
                            parts[i + 4].parse::<u8>(),
                        ) {
                            let c = Color::Rgb(r, g, b);
                            *style = if is_fg { style.fg(c) } else { style.bg(c) };
                            i += 5;
                            continue;
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        i += 1;
    }
}

const fn ansi_basic_color(idx: u16, bright: bool) -> Color {
    match (idx, bright) {
        (0, false) => Color::Black,
        (1, false) => Color::Red,
        (2, false) => Color::Green,
        (3, false) => Color::Yellow,
        (4, false) => Color::Blue,
        (5, false) => Color::Magenta,
        (6, false) => Color::Cyan,
        (7, false) => Color::Gray,
        (0, true) => Color::DarkGray,
        (1, true) => Color::LightRed,
        (2, true) => Color::LightGreen,
        (3, true) => Color::LightYellow,
        (4, true) => Color::LightBlue,
        (5, true) => Color::LightMagenta,
        (6, true) => Color::LightCyan,
        (7, true) => Color::White,
        _ => Color::Reset,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visible_escape_renders_controls_strips_bidi_and_expands_tabs_at_4_col_stops() {
        let input = "a\t\u{202e}b\x1b[31m\x07\r\u{009b}c\n\td";
        let out = sanitize_visible(input);
        assert_eq!(out, "a   b^[[31m\\x07\\x0d\\x9bc\n    d");
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\u{202e}'));
        assert!(!out.contains('\t'));
    }

    #[test]
    fn strip_ansi_defeats_osc52_osc8_dcs_apc_pm_sos_csi_and_c1() {
        let payload = concat!(
            "\x1b]52;c;c2VjcmV0\x07",
            "\x1b]8;;https://evil.example\x1b\\click\x1b]8;;\x1b\\",
            "\x1bP1$q\nmulti\x1b\\",
            "\x1b_apc-hidden\x1b\\",
            "\x1b^pm-hidden\u{009c}",
            "\x1bXsos-hidden\x1b\\",
            "\x1b[2J\x1b[1;1H\x1b[31mhi",
            "\u{009b}2K",
            "\u{009d}0;title\u{009c}",
            "\u{0090}dcs\u{009c}",
            "\u{0085}!",
        );
        assert_eq!(sanitize_strip_ansi(payload), "clickhi!");
    }

    #[test]
    fn strip_ansi_strips_trojan_bidi_and_preserves_georgian_cjk_emoji_and_zwj() {
        let text = "ქართული\u{202e} 日本語\u{2066} 中文\u{200f} 🚀 👨‍👩‍👧‍👦\u{061c}";
        assert_eq!(sanitize_strip_ansi(text), "ქართული 日本語 中文 🚀 👨‍👩‍👧‍👦");
    }

    #[test]
    fn strip_ansi_handles_cr_progress_overwrite_and_crlf_and_tab_stops() {
        assert_eq!(
            sanitize_strip_ansi("10%\r50%\rDone!\nnext\r\nend"),
            "Done!\nnext\nend"
        );
        assert_eq!(sanitize_strip_ansi("x\ty\n\tz"), "x   y\n    z");
    }

    #[test]
    fn safe_sgr_only_keeps_colors_drops_conceal_blink_osc_and_cursor_hijacks() {
        let input = "\x1b[32mok\x1b[8msecret\x1b[5m\x1b[2J\x1b]52;c;xx\x07\x1b[0m\r\x1b[1;38;2;10;20;30mnew\x1b[0m\n";
        let out = sanitize_safe_sgr(input);
        assert_eq!(out, "\x1b[1;38;2;10;20;30mnew\x1b[0m\n");
    }

    #[test]
    fn safe_sgr_preserves_line_before_sgr_reset_on_crlf() {
        let input = "alpha\x1b[0m\r\nbeta\n";
        assert_eq!(sanitize_safe_sgr(input), "alpha\x1b[0m\nbeta\n");

        let input2 = "alpha\r\x1b[0m\nbeta\n";
        assert_eq!(sanitize_safe_sgr(input2), "alpha\x1b[0m\nbeta\n");
    }

    #[test]
    fn sgr_to_ratatui_lines_parses_styled_spans_safely() {
        let lines = sgr_to_ratatui_lines("\x1b[1;31merr\x1b[0m plain\x1b]52;c;x\x07", Style::new());
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].spans.len(), 2);
        assert_eq!(lines[0].spans[0].content, "err");
        assert_eq!(lines[0].spans[0].style.fg, Some(Color::Red));
        assert!(
            lines[0].spans[0]
                .style
                .add_modifier
                .contains(Modifier::BOLD)
        );
        assert_eq!(lines[0].spans[1].content, " plain");
    }

    #[test]
    fn malformed_or_chained_escape_sequences_cannot_bypass() {
        // OSC aborted by new CSI must still strip the CSI
        assert_eq!(sanitize_strip_ansi("\x1b]52;c;abc\x1b[31mhi"), "hi");
        // CSI with private prefix '?' before 'm' is NOT SGR
        assert_eq!(sanitize_safe_sgr("\x1b[?4mhi"), "hi");
        // Colon SGR extended color works cleanly
        assert_eq!(
            sanitize_safe_sgr("\x1b[38:2::255:128:0mhi\x1b[0m"),
            "\x1b[38;2;255;128;0mhi\x1b[0m"
        );
    }
}

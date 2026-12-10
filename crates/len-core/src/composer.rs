use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::mem;

use serde::{Deserialize, Serialize};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use crate::policy::MAX_PASTE_BYTES;

pub const MAX_UNDO_ENTRIES: usize = 64;
pub const MAX_HISTORY_ENTRIES: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComposerError {
    PasteTooLarge { bytes: usize, limit: usize },
}

impl fmt::Display for ComposerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PasteTooLarge { bytes, limit } => write!(
                f,
                "paste size ({bytes} bytes) exceeds maximum allowed ({limit} bytes)"
            ),
        }
    }
}

impl core::error::Error for ComposerError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EditSnapshot {
    lines: Vec<String>,
    row: usize,
    col: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoalesceKind {
    InsertWord,
    InsertSpace,
    Backspace,
}

/// Grapheme-aware pure `#![no_std]` multi-line text composer.
///
/// Handles multi-byte scripts (including Georgian `ქართული`), emoji, and CJK cleanly
/// without ever slicing on non-character or mid-grapheme boundaries.
#[derive(Debug, Clone)]
pub struct Composer {
    lines: Vec<String>,
    row: usize,
    /// Cursor position in grapheme clusters within `lines[row]`.
    col: usize,
    history: Vec<String>,
    history_idx: Option<usize>,
    draft_backup: Option<String>,
    undo_stack: Vec<EditSnapshot>,
    redo_stack: Vec<EditSnapshot>,
    last_coalesce: Option<CoalesceKind>,
    preferred_visual_x: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedComposer {
    pub visual_lines: Vec<String>,
    pub cursor_row: usize,
    pub cursor_col: usize,
}

struct VisualSegment {
    text: String,
    logical_row: usize,
    /// `(grapheme_idx_in_logical_line, visual_x)`
    positions: Vec<(usize, usize)>,
}

struct VisualLayout {
    segments: Vec<VisualSegment>,
    cursor_visual_row: usize,
    cursor_visual_x: usize,
}

impl Default for Composer {
    fn default() -> Self {
        Self::new()
    }
}

impl Composer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            lines: vec![String::new()],
            row: 0,
            col: 0,
            history: Vec::new(),
            history_idx: None,
            draft_backup: None,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            last_coalesce: None,
            preferred_visual_x: None,
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lines.len() == 1 && self.lines[0].is_empty()
    }

    #[must_use]
    pub fn text(&self) -> String {
        self.lines.join("\n")
    }

    #[must_use]
    pub fn cursor(&self) -> (usize, usize) {
        (self.row, self.col)
    }

    #[must_use]
    pub fn undo_len(&self) -> usize {
        self.undo_stack.len()
    }

    #[must_use]
    pub fn redo_len(&self) -> usize {
        self.redo_stack.len()
    }

    pub fn clear(&mut self) {
        self.lines = vec![String::new()];
        self.row = 0;
        self.col = 0;
        self.history_idx = None;
        self.draft_backup = None;
        self.undo_stack.clear();
        self.redo_stack.clear();
        self.last_coalesce = None;
        self.preferred_visual_x = None;
    }

    pub fn take_and_record_history(&mut self) -> String {
        let content = self.text();
        let trimmed = content.trim().to_string();
        if !trimmed.is_empty() && self.history.last().map(String::as_str) != Some(trimmed.as_str())
        {
            self.history.push(trimmed);
            if self.history.len() > MAX_HISTORY_ENTRIES {
                self.history.remove(0);
            }
        }
        self.clear();
        content
    }

    pub fn set_text(&mut self, text: &str) {
        self.push_undo_snapshot(None);
        self.set_text_internal(text);
    }

    fn set_text_internal(&mut self, text: &str) {
        let sanitized = sanitize_text(text);
        let mut lines: Vec<String> = sanitized.split('\n').map(String::from).collect();
        if lines.is_empty() {
            lines.push(String::new());
        }
        self.row = lines.len() - 1;
        self.col = grapheme_count(&lines[self.row]);
        self.lines = lines;
        self.last_coalesce = None;
        self.preferred_visual_x = None;
    }

    pub fn insert_char(&mut self, ch: char) {
        if ch == '\n' {
            self.insert_newline();
            return;
        }
        if ch == '\r' {
            return;
        }
        if ch == '\t' {
            self.push_undo_snapshot(Some(CoalesceKind::InsertSpace));
            self.splice_sanitized_no_undo("    ");
            return;
        }
        if is_stripped_control_or_bidi(ch) {
            return;
        }
        let kind = if ch.is_whitespace() {
            CoalesceKind::InsertSpace
        } else {
            CoalesceKind::InsertWord
        };
        self.push_undo_snapshot(Some(kind));
        let mut buf = [0u8; 4];
        let s = ch.encode_utf8(&mut buf);
        self.splice_sanitized_no_undo(s);
    }

    /// Insert a string using linear `lines.splice`, sanitizing control/BiDi chars and expanding tabs.
    /// Inputs exceeding `MAX_PASTE_BYTES` are bounded to `MAX_PASTE_BYTES` on a UTF-8 boundary.
    pub fn insert_str(&mut self, raw: &str) {
        if raw.is_empty() {
            return;
        }
        let bounded = if raw.len() <= MAX_PASTE_BYTES {
            raw
        } else {
            let mut end = MAX_PASTE_BYTES;
            while end > 0 && !raw.is_char_boundary(end) {
                end -= 1;
            }
            &raw[..end]
        };
        self.push_undo_snapshot(None);
        let sanitized = sanitize_text(bounded);
        self.splice_sanitized_no_undo(&sanitized);
    }

    /// Fail-closed paste entry point enforcing `MAX_PASTE_BYTES` (128 KiB),
    /// BiDi/control-char stripping, tab expansion (`\t` -> 4 spaces), and linear `lines.splice`.
    pub fn paste(&mut self, raw: &str) -> Result<(), ComposerError> {
        if raw.len() > MAX_PASTE_BYTES {
            return Err(ComposerError::PasteTooLarge {
                bytes: raw.len(),
                limit: MAX_PASTE_BYTES,
            });
        }
        if raw.is_empty() {
            return Ok(());
        }
        self.push_undo_snapshot(None);
        let sanitized = sanitize_text(raw);
        self.splice_sanitized_no_undo(&sanitized);
        Ok(())
    }

    fn splice_sanitized_no_undo(&mut self, sanitized: &str) {
        if sanitized.is_empty() {
            return;
        }
        self.history_idx = None;
        self.preferred_visual_x = None;

        let parts: Vec<&str> = sanitized.split('\n').collect();
        if parts.len() == 1 {
            let line = &mut self.lines[self.row];
            let byte_idx = grapheme_to_byte(line, self.col);
            let old_tail_graphemes = grapheme_count(&line[byte_idx..]);
            line.insert_str(byte_idx, parts[0]);
            self.col = grapheme_count(line).saturating_sub(old_tail_graphemes);
            return;
        }

        let byte_idx = grapheme_to_byte(&self.lines[self.row], self.col);
        let tail = self.lines[self.row].split_off(byte_idx);
        let old_tail_graphemes = grapheme_count(&tail);
        self.lines[self.row].push_str(parts[0]);

        let insert_pos = self.row + 1;
        let tail_part_idx = parts.len() - 1;
        let mut new_rows = Vec::with_capacity(parts.len() - 1);
        for (i, part) in parts[1..].iter().enumerate() {
            if i + 1 == tail_part_idx {
                let mut last = String::with_capacity(part.len() + tail.len());
                last.push_str(part);
                last.push_str(&tail);
                new_rows.push(last);
            } else {
                new_rows.push((*part).to_string());
            }
        }

        self.lines.splice(insert_pos..insert_pos, new_rows);
        self.row += parts.len() - 1;
        self.col = grapheme_count(&self.lines[self.row]).saturating_sub(old_tail_graphemes);
    }

    pub fn insert_newline(&mut self) {
        self.push_undo_snapshot(None);
        self.history_idx = None;
        self.preferred_visual_x = None;
        let byte_idx = grapheme_to_byte(&self.lines[self.row], self.col);
        let tail = self.lines[self.row].split_off(byte_idx);
        self.row += 1;
        self.lines.insert(self.row, tail);
        self.col = 0;
    }

    pub fn backspace(&mut self) {
        if self.row == 0 && self.col == 0 {
            return;
        }
        self.push_undo_snapshot(Some(CoalesceKind::Backspace));
        self.history_idx = None;
        self.preferred_visual_x = None;
        if self.col > 0 {
            let line = &mut self.lines[self.row];
            let cur_col = self.col.min(grapheme_count(line));
            if cur_col > 0 {
                let start = grapheme_to_byte(line, cur_col - 1);
                let end = grapheme_to_byte(line, cur_col);
                line.drain(start..end);
                self.col = (cur_col - 1).min(grapheme_count(line));
            } else {
                self.col = 0;
            }
        } else if self.row > 0 {
            let current = self.lines.remove(self.row);
            self.row -= 1;
            let prefix_len = grapheme_count(&self.lines[self.row]);
            self.lines[self.row].push_str(&current);
            self.col = prefix_len.min(grapheme_count(&self.lines[self.row]));
        }
    }

    pub fn delete_forward(&mut self) {
        let len = grapheme_count(&self.lines[self.row]);
        if self.col >= len && self.row + 1 >= self.lines.len() {
            return;
        }
        self.push_undo_snapshot(None);
        self.history_idx = None;
        self.preferred_visual_x = None;
        if self.col < len {
            let line = &mut self.lines[self.row];
            let start = grapheme_to_byte(line, self.col);
            let end = grapheme_to_byte(line, self.col + 1);
            line.drain(start..end);
            self.col = self.col.min(grapheme_count(line));
        } else {
            let next = self.lines.remove(self.row + 1);
            self.lines[self.row].push_str(&next);
            self.col = self.col.min(grapheme_count(&self.lines[self.row]));
        }
    }

    pub fn delete_word_backward(&mut self) {
        if self.row == 0 && self.col == 0 {
            return;
        }
        if self.col == 0 {
            self.backspace();
            return;
        }
        self.push_undo_snapshot(None);
        self.history_idx = None;
        self.preferred_visual_x = None;
        let graphemes: Vec<&str> = self.lines[self.row].graphemes(true).collect();
        let clamped_col = self.col.min(graphemes.len());
        let mut target = clamped_col;
        while target > 0 && graphemes[target - 1].chars().all(char::is_whitespace) {
            target -= 1;
        }
        while target > 0 && !graphemes[target - 1].chars().all(char::is_whitespace) {
            target -= 1;
        }
        let start = grapheme_to_byte(&self.lines[self.row], target);
        let end = grapheme_to_byte(&self.lines[self.row], clamped_col);
        self.lines[self.row].drain(start..end);
        self.col = target.min(grapheme_count(&self.lines[self.row]));
    }

    pub fn kill_to_end(&mut self) {
        let byte_idx = grapheme_to_byte(&self.lines[self.row], self.col);
        if byte_idx >= self.lines[self.row].len() {
            return;
        }
        self.push_undo_snapshot(None);
        self.history_idx = None;
        self.preferred_visual_x = None;
        self.lines[self.row].truncate(byte_idx);
    }

    pub fn kill_to_start(&mut self) {
        if self.col == 0 {
            return;
        }
        self.push_undo_snapshot(None);
        self.history_idx = None;
        self.preferred_visual_x = None;
        let byte_idx = grapheme_to_byte(&self.lines[self.row], self.col);
        self.lines[self.row].drain(..byte_idx);
        self.col = 0;
    }

    pub fn undo(&mut self) -> bool {
        let Some(prev) = self.undo_stack.pop() else {
            return false;
        };
        let current = self.current_snapshot();
        push_capped(&mut self.redo_stack, current, MAX_UNDO_ENTRIES);
        self.restore_snapshot(prev);
        true
    }

    pub fn redo(&mut self) -> bool {
        let Some(next) = self.redo_stack.pop() else {
            return false;
        };
        let current = self.current_snapshot();
        push_capped(&mut self.undo_stack, current, MAX_UNDO_ENTRIES);
        self.restore_snapshot(next);
        true
    }

    pub fn move_left(&mut self) {
        self.last_coalesce = None;
        self.preferred_visual_x = None;
        if self.col > 0 {
            self.col -= 1;
        } else if self.row > 0 {
            self.row -= 1;
            self.col = grapheme_count(&self.lines[self.row]);
        }
    }

    pub fn move_right(&mut self) {
        self.last_coalesce = None;
        self.preferred_visual_x = None;
        let len = grapheme_count(&self.lines[self.row]);
        if self.col < len {
            self.col += 1;
        } else if self.row + 1 < self.lines.len() {
            self.row += 1;
            self.col = 0;
        }
    }

    pub fn move_home(&mut self) {
        self.last_coalesce = None;
        self.preferred_visual_x = None;
        self.col = 0;
    }

    pub fn move_end(&mut self) {
        self.last_coalesce = None;
        self.preferred_visual_x = None;
        self.col = grapheme_count(&self.lines[self.row]);
    }

    /// Move cursor up one wrapped visual row if possible; otherwise navigate prompt history.
    pub fn move_up_or_history_wrapped(&mut self, max_width: usize) {
        self.last_coalesce = None;
        let layout = self.compute_visual_layout(max_width);
        if layout.cursor_visual_row > 0 {
            let target_x = self.preferred_visual_x.unwrap_or(layout.cursor_visual_x);
            self.preferred_visual_x = Some(target_x);
            let seg = &layout.segments[layout.cursor_visual_row - 1];
            let (new_col, _) = closest_position_in_segment(seg, target_x);
            self.row = seg.logical_row;
            self.col = new_col;
            return;
        }
        self.navigate_history_up();
    }

    /// Move cursor down one wrapped visual row if possible; otherwise navigate prompt history.
    pub fn move_down_or_history_wrapped(&mut self, max_width: usize) {
        self.last_coalesce = None;
        let layout = self.compute_visual_layout(max_width);
        if layout.cursor_visual_row + 1 < layout.segments.len() {
            let target_x = self.preferred_visual_x.unwrap_or(layout.cursor_visual_x);
            self.preferred_visual_x = Some(target_x);
            let seg = &layout.segments[layout.cursor_visual_row + 1];
            let (new_col, _) = closest_position_in_segment(seg, target_x);
            self.row = seg.logical_row;
            self.col = new_col;
            return;
        }
        self.navigate_history_down();
    }

    pub fn move_up_or_history(&mut self) {
        self.move_up_or_history_wrapped(usize::MAX / 2);
    }

    pub fn move_down_or_history(&mut self) {
        self.move_down_or_history_wrapped(usize::MAX / 2);
    }

    fn navigate_history_up(&mut self) {
        if self.history.is_empty() {
            return;
        }
        match self.history_idx {
            None => {
                self.draft_backup = Some(self.text());
                let idx = self.history.len() - 1;
                self.history_idx = Some(idx);
                let item = self.history[idx].clone();
                self.set_text_internal(&item);
            }
            Some(idx) if idx > 0 => {
                let next = idx - 1;
                self.history_idx = Some(next);
                let item = self.history[next].clone();
                self.set_text_internal(&item);
            }
            Some(_) => {}
        }
    }

    fn navigate_history_down(&mut self) {
        if let Some(idx) = self.history_idx {
            if idx + 1 < self.history.len() {
                let next = idx + 1;
                self.history_idx = Some(next);
                let item = self.history[next].clone();
                self.set_text_internal(&item);
            } else {
                self.history_idx = None;
                let draft = self.draft_backup.take().unwrap_or_default();
                self.set_text_internal(&draft);
            }
        }
    }

    /// Wrap all logical lines to `max_width` display cells and compute exact visual cursor position.
    #[must_use]
    pub fn layout(&self, max_width: usize) -> RenderedComposer {
        let layout = self.compute_visual_layout(max_width);
        RenderedComposer {
            visual_lines: layout.segments.into_iter().map(|s| s.text).collect(),
            cursor_row: layout.cursor_visual_row,
            cursor_col: layout.cursor_visual_x,
        }
    }

    fn compute_visual_layout(&self, max_width: usize) -> VisualLayout {
        let width = max_width.max(4);
        let mut segments: Vec<VisualSegment> = Vec::new();
        let mut cursor_visual_row = 0usize;
        let mut cursor_visual_x = 0usize;

        for (logical_row, line) in self.lines.iter().enumerate() {
            let graphemes: Vec<&str> = line.graphemes(true).collect();
            if graphemes.is_empty() {
                if logical_row == self.row {
                    cursor_visual_row = segments.len();
                    cursor_visual_x = 0;
                }
                segments.push(VisualSegment {
                    text: String::new(),
                    logical_row,
                    positions: vec![(0, 0)],
                });
                continue;
            }

            let mut cur_line = String::new();
            let mut cur_width = 0usize;
            let mut cur_positions: Vec<(usize, usize)> = Vec::new();

            for (g_idx, g) in graphemes.iter().enumerate() {
                let gw = UnicodeWidthStr::width(*g).max(usize::from(!g.is_empty()));
                if cur_width > 0 && cur_width + gw > width {
                    segments.push(VisualSegment {
                        text: mem::take(&mut cur_line),
                        logical_row,
                        positions: mem::take(&mut cur_positions),
                    });
                    cur_width = 0;
                }
                if logical_row == self.row && g_idx == self.col {
                    cursor_visual_row = segments.len();
                    cursor_visual_x = cur_width;
                }
                cur_positions.push((g_idx, cur_width));
                cur_line.push_str(g);
                cur_width += gw;
            }

            if logical_row == self.row && self.col >= graphemes.len() {
                if cur_width >= width {
                    segments.push(VisualSegment {
                        text: mem::take(&mut cur_line),
                        logical_row,
                        positions: mem::take(&mut cur_positions),
                    });
                    cursor_visual_row = segments.len();
                    cursor_visual_x = 0;
                    segments.push(VisualSegment {
                        text: String::new(),
                        logical_row,
                        positions: vec![(graphemes.len(), 0)],
                    });
                    continue;
                }
                cursor_visual_row = segments.len();
                cursor_visual_x = cur_width;
            }

            cur_positions.push((graphemes.len(), cur_width));
            segments.push(VisualSegment {
                text: cur_line,
                logical_row,
                positions: cur_positions,
            });
        }

        if segments.is_empty() {
            segments.push(VisualSegment {
                text: String::new(),
                logical_row: 0,
                positions: vec![(0, 0)],
            });
        }

        VisualLayout {
            segments,
            cursor_visual_row,
            cursor_visual_x,
        }
    }

    fn current_snapshot(&self) -> EditSnapshot {
        EditSnapshot {
            lines: self.lines.clone(),
            row: self.row,
            col: self.col,
        }
    }

    fn restore_snapshot(&mut self, snap: EditSnapshot) {
        self.lines = snap.lines;
        self.row = snap.row.min(self.lines.len().saturating_sub(1));
        self.col = snap.col.min(grapheme_count(&self.lines[self.row]));
        self.last_coalesce = None;
        self.preferred_visual_x = None;
    }

    fn push_undo_snapshot(&mut self, coalesce: Option<CoalesceKind>) {
        self.redo_stack.clear();
        if let (Some(kind), Some(prev_kind)) = (coalesce, self.last_coalesce)
            && kind == prev_kind
            && !self.undo_stack.is_empty()
        {
            return;
        }
        let snap = self.current_snapshot();
        push_capped(&mut self.undo_stack, snap, MAX_UNDO_ENTRIES);
        self.last_coalesce = coalesce;
    }
}

fn push_capped<T>(stack: &mut Vec<T>, item: T, cap: usize) {
    stack.push(item);
    if stack.len() > cap {
        stack.remove(0);
    }
}

fn closest_position_in_segment(seg: &VisualSegment, target_x: usize) -> (usize, usize) {
    let mut best = seg.positions.first().copied().unwrap_or((0, 0));
    let mut best_dist = best.1.abs_diff(target_x);
    for &(g_idx, vx) in &seg.positions {
        let dist = vx.abs_diff(target_x);
        if dist < best_dist || (dist == best_dist && vx <= target_x) {
            best = (g_idx, vx);
            best_dist = dist;
        }
    }
    best
}

#[must_use]
pub fn sanitize_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\n');
            }
            '\n' => out.push('\n'),
            '\t' => out.push_str("    "),
            c if is_stripped_control_or_bidi(c) => {}
            c => out.push(c),
        }
    }
    out
}

#[must_use]
const fn is_stripped_control_or_bidi(ch: char) -> bool {
    matches!(
        ch,
        '\x00'..='\x08'
            | '\x0b'..='\x0c'
            | '\x0e'..='\x1f'
            | '\x7f'
            | '\u{0080}'..='\u{009f}'
            | '\u{061c}'
            | '\u{200e}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn grapheme_count(s: &str) -> usize {
    s.graphemes(true).count()
}

fn grapheme_to_byte(s: &str, grapheme_idx: usize) -> usize {
    s.grapheme_indices(true)
        .nth(grapheme_idx)
        .map_or(s.len(), |(byte_idx, _)| byte_idx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn georgian_text_editing_and_cursor_layout() {
        let mut c = Composer::new();
        c.insert_str("ქართული NVMe");
        assert_eq!(c.text(), "ქართული NVMe");
        for _ in 0..5 {
            c.move_left();
        }
        c.insert_str(" ენა");
        assert_eq!(c.text(), "ქართული ენა NVMe");

        c.backspace();
        assert_eq!(c.text(), "ქართული ენ NVMe");

        c.delete_forward();
        assert_eq!(c.text(), "ქართული ენNVMe");

        let laid = c.layout(10);
        assert!(laid.visual_lines.len() >= 2);
        assert!(laid.cursor_row < laid.visual_lines.len());
        assert!(laid.cursor_col <= 10);
    }

    #[test]
    fn paste_enforces_cap_strips_bidi_and_controls_and_expands_tabs() {
        let mut c = Composer::new();
        let payload = "a\t\u{202e}evil\u{2066}\x07\x1b[31m\r\nb\u{200f}";
        c.paste(payload).expect("small paste should succeed");
        assert_eq!(c.text(), "a    evil[31m\nb");

        let too_big = "x".repeat(MAX_PASTE_BYTES + 1);
        let err = c.paste(&too_big).unwrap_err();
        assert_eq!(
            err,
            ComposerError::PasteTooLarge {
                bytes: MAX_PASTE_BYTES + 1,
                limit: MAX_PASTE_BYTES
            }
        );
        // Buffer unchanged after rejected paste
        assert_eq!(c.text(), "a    evil[31m\nb");
    }

    #[test]
    fn large_multiline_paste_is_linear_and_preserves_cursor() {
        let mut c = Composer::new();
        c.insert_str("head tail");
        for _ in 0..4 {
            c.move_left();
        }
        let mut big_lines = String::new();
        for i in 0..2000 {
            if i > 0 {
                big_lines.push('\n');
            }
            big_lines.push_str("line");
        }
        c.paste(&big_lines).expect("2000 lines under 128KiB");
        assert_eq!(c.lines.len(), 2000);
        assert_eq!(c.cursor(), (1999, 4));
        assert!(c.lines[0].starts_with("head line"));
        assert!(c.lines[1999].ends_with("tail"));
    }

    #[test]
    fn visual_line_up_down_respects_wrapped_display_width() {
        let mut c = Composer::new();
        // Width 8: "abcdefghij" wraps into "abcdefgh" (row 0) and "ij" (row 1)
        c.insert_str("abcdefghij");
        assert_eq!(c.cursor(), (0, 10));
        let laid = c.layout(8);
        assert_eq!(laid.visual_lines, vec!["abcdefgh", "ij"]);
        assert_eq!((laid.cursor_row, laid.cursor_col), (1, 2));

        // Move up visually inside the same logical line -> col 2 of row 0
        c.move_up_or_history_wrapped(8);
        assert_eq!(c.cursor(), (0, 2));

        // Move down visually -> back to col 10 (visual x = 2 on row 1)
        c.move_down_or_history_wrapped(8);
        assert_eq!(c.cursor(), (0, 10));

        // CJK double-width cells ("日本語abc" -> widths 2,2,2,1,1,1 = 9 cells -> wraps at width 6)
        let mut cjk = Composer::new();
        cjk.insert_str("日本語abc");
        let l2 = cjk.layout(6);
        assert_eq!(l2.visual_lines, vec!["日本語", "abc"]);
        assert_eq!((l2.cursor_row, l2.cursor_col), (1, 3));
        cjk.move_up_or_history_wrapped(6);
        // "日本語" has x offsets [0, 2, 4, 6]; closest to 3 <= 3 is x=2 (col 1) or x=4 (dist 1)
        let l3 = cjk.layout(6);
        assert_eq!(l3.cursor_row, 0);
    }

    #[test]
    fn coalesced_undo_redo_and_64_entry_cap() {
        let mut c = Composer::new();
        for ch in "hello".chars() {
            c.insert_char(ch);
        }
        c.insert_char(' ');
        for ch in "world".chars() {
            c.insert_char(ch);
        }
        assert_eq!(c.text(), "hello world");
        assert_eq!(c.undo_len(), 3); // "hello", " ", "world"

        assert!(c.undo());
        assert_eq!(c.text(), "hello ");
        assert!(c.undo());
        assert_eq!(c.text(), "hello");
        assert!(c.undo());
        assert_eq!(c.text(), "");
        assert!(!c.undo());

        assert!(c.redo());
        assert_eq!(c.text(), "hello");
        assert!(c.redo());
        assert_eq!(c.text(), "hello ");

        // Verify 64-entry cap across 80 distinct paste/undoable operations
        c.clear();
        for i in 0..80 {
            c.paste(if i % 2 == 0 { "a" } else { "b" }).unwrap();
        }
        assert_eq!(c.undo_len(), MAX_UNDO_ENTRIES);
        let mut steps = 0usize;
        while c.undo() {
            steps += 1;
        }
        assert_eq!(steps, MAX_UNDO_ENTRIES);
    }

    #[test]
    fn zwj_emoji_word_kill_and_wrapped_history_navigation() {
        let mut c = Composer::new();
        c.insert_str("hi 👨‍👩‍👧 world");
        assert_eq!(c.cursor(), (0, 10));
        c.delete_word_backward(); // deletes "world"
        assert_eq!(c.text(), "hi 👨‍👩‍👧 ");
        c.backspace(); // deletes space
        c.backspace(); // deletes whole ZWJ emoji as 1 grapheme cluster
        assert_eq!(c.text(), "hi ");

        c.insert_str("one two");
        c.move_home();
        c.move_right();
        c.kill_to_end();
        assert_eq!(c.text(), "h");
        c.insert_str("ello");
        c.kill_to_start();
        assert_eq!(c.text(), "");

        // History roundtrip with wrapped lines
        c.insert_str("previous command");
        let sent = c.take_and_record_history();
        assert_eq!(sent, "previous command");

        // 16 chars at width 8 fills row 0 ("draft li"), row 1 ("ne 12345"), and places cursor at row 2 col 0
        c.insert_str("draft line 12345");
        assert_eq!(c.layout(8).cursor_row, 2);
        c.move_up_or_history_wrapped(8);
        assert_eq!(c.text(), "draft line 12345");
        assert_eq!(c.layout(8).cursor_row, 1);
        c.move_up_or_history_wrapped(8);
        assert_eq!(c.text(), "draft line 12345");
        assert_eq!(c.layout(8).cursor_row, 0);

        // Up from visual row 0 recalls history
        c.move_up_or_history_wrapped(8);
        assert_eq!(c.text(), "previous command");

        // Down from bottom visual row of history restores draft
        c.move_down_or_history_wrapped(8);
        assert_eq!(c.text(), "draft line 12345");
    }

    #[test]
    fn grapheme_merging_combining_marks_and_zwj_keep_cursor_valid() {
        // Combining acute accent merges with preceding 'e' without cursor drift or OOB panic.
        let mut c = Composer::new();
        c.insert_char('e');
        assert_eq!(c.cursor(), (0, 1));
        c.insert_char('\u{0301}');
        assert_eq!(c.text(), "e\u{0301}");
        assert_eq!(c.cursor(), (0, 1));
        c.delete_word_backward();
        assert_eq!(c.text(), "");
        assert_eq!(c.cursor(), (0, 0));

        // Mid-line combining mark before tail + backspace deletes whole combined grapheme.
        c.insert_str("caf tail");
        for _ in 0..5 {
            c.move_left();
        }
        c.insert_str("e\u{0301}");
        assert_eq!(c.text(), "cafe\u{0301} tail");
        assert_eq!(c.cursor(), (0, 4));
        c.backspace();
        assert_eq!(c.text(), "caf tail");
        assert_eq!(c.cursor(), (0, 3));

        // Incremental ZWJ merge: 👩 + \u{200d}👧 merges into 1 grapheme cluster.
        c.clear();
        c.insert_str("hi 👩");
        assert_eq!(c.cursor(), (0, 4));
        c.insert_str("\u{200d}👧");
        assert_eq!(c.text(), "hi 👩‍👧");
        assert_eq!(c.cursor(), (0, 4));
        c.delete_word_backward();
        assert_eq!(c.text(), "hi ");
        assert_eq!(c.cursor(), (0, 3));

        // Regional indicator pair merge + backspace removes full flag grapheme.
        c.clear();
        c.insert_str("🇺");
        c.insert_str("🇸");
        assert_eq!(c.text(), "🇺🇸");
        assert_eq!(c.cursor(), (0, 1));
        c.backspace();
        assert_eq!(c.text(), "");
        assert_eq!(c.cursor(), (0, 0));

        // Multi-line splice where final inserted line sits before tail keeps tail count accurate.
        c.clear();
        c.insert_str("ab");
        c.move_left();
        c.paste("x\ne\u{0301}").unwrap();
        assert_eq!(c.text(), "ax\ne\u{0301}b");
        assert_eq!(c.cursor(), (1, 1));
        c.backspace();
        assert_eq!(c.text(), "ax\nb");
        assert_eq!(c.cursor(), (1, 0));
    }
}

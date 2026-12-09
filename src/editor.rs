use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

/// Grapheme-aware UTF-8 multi-line text composer.
/// Handles multi-byte scripts (including Georgian `ქართული`), emoji, and CJK cleanly
/// without ever slicing on non-character byte boundaries.
#[derive(Debug, Clone)]
pub struct Composer {
    lines: Vec<String>,
    row: usize,
    /// Cursor position in grapheme clusters within `lines[row]`.
    col: usize,
    history: Vec<String>,
    history_idx: Option<usize>,
    draft_backup: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RenderedComposer {
    pub visual_lines: Vec<String>,
    pub cursor_row: usize,
    pub cursor_col: usize,
}

impl Default for Composer {
    fn default() -> Self {
        Self::new()
    }
}

impl Composer {
    pub fn new() -> Self {
        Self {
            lines: vec![String::new()],
            row: 0,
            col: 0,
            history: Vec::new(),
            history_idx: None,
            draft_backup: None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.lines.len() == 1 && self.lines[0].is_empty()
    }

    pub fn text(&self) -> String {
        self.lines.join("\n")
    }

    pub fn clear(&mut self) {
        self.lines = vec![String::new()];
        self.row = 0;
        self.col = 0;
        self.history_idx = None;
        self.draft_backup = None;
    }

    pub fn take_and_record_history(&mut self) -> String {
        let content = self.text();
        let trimmed = content.trim().to_string();
        if !trimmed.is_empty() && self.history.last().map(String::as_str) != Some(trimmed.as_str())
        {
            self.history.push(trimmed);
            if self.history.len() > 100 {
                self.history.remove(0);
            }
        }
        self.clear();
        content
    }

    pub fn set_text(&mut self, text: &str) {
        let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
        let mut lines: Vec<String> = normalized.split('\n').map(String::from).collect();
        if lines.is_empty() {
            lines.push(String::new());
        }
        self.row = lines.len() - 1;
        self.col = grapheme_count(&lines[self.row]);
        self.lines = lines;
    }

    pub fn insert_char(&mut self, ch: char) {
        if ch == '\n' {
            self.insert_newline();
            return;
        }
        if ch == '\r' || ch.is_control() && ch != '\t' {
            return;
        }
        let s = if ch == '\t' {
            "    ".to_string()
        } else {
            ch.to_string()
        };
        self.insert_str(&s);
    }

    pub fn insert_str(&mut self, raw: &str) {
        if raw.is_empty() {
            return;
        }
        self.history_idx = None;
        let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
        let parts: Vec<&str> = normalized.split('\n').collect();
        if parts.len() == 1 {
            let line = &mut self.lines[self.row];
            let byte_idx = grapheme_to_byte(line, self.col);
            line.insert_str(byte_idx, parts[0]);
            self.col += grapheme_count(parts[0]);
            return;
        }

        let line = &mut self.lines[self.row];
        let byte_idx = grapheme_to_byte(line, self.col);
        let tail = line.split_off(byte_idx);
        line.push_str(parts[0]);

        for mid in &parts[1..parts.len() - 1] {
            self.row += 1;
            self.lines.insert(self.row, (*mid).to_string());
        }

        let last_part = parts[parts.len() - 1];
        self.row += 1;
        let mut new_last = last_part.to_string();
        new_last.push_str(&tail);
        self.lines.insert(self.row, new_last);
        self.col = grapheme_count(last_part);
    }

    pub fn insert_newline(&mut self) {
        self.history_idx = None;
        let byte_idx = grapheme_to_byte(&self.lines[self.row], self.col);
        let tail = self.lines[self.row].split_off(byte_idx);
        self.row += 1;
        self.lines.insert(self.row, tail);
        self.col = 0;
    }

    pub fn backspace(&mut self) {
        self.history_idx = None;
        if self.col > 0 {
            let line = &mut self.lines[self.row];
            let start = grapheme_to_byte(line, self.col - 1);
            let end = grapheme_to_byte(line, self.col);
            line.drain(start..end);
            self.col -= 1;
        } else if self.row > 0 {
            let current = self.lines.remove(self.row);
            self.row -= 1;
            self.col = grapheme_count(&self.lines[self.row]);
            self.lines[self.row].push_str(&current);
        }
    }

    pub fn delete_forward(&mut self) {
        self.history_idx = None;
        let len = grapheme_count(&self.lines[self.row]);
        if self.col < len {
            let line = &mut self.lines[self.row];
            let start = grapheme_to_byte(line, self.col);
            let end = grapheme_to_byte(line, self.col + 1);
            line.drain(start..end);
        } else if self.row + 1 < self.lines.len() {
            let next = self.lines.remove(self.row + 1);
            self.lines[self.row].push_str(&next);
        }
    }

    pub fn delete_word_backward(&mut self) {
        self.history_idx = None;
        if self.col == 0 {
            self.backspace();
            return;
        }
        let graphemes: Vec<&str> = self.lines[self.row].graphemes(true).collect();
        let mut target = self.col;
        while target > 0 && graphemes[target - 1].chars().all(char::is_whitespace) {
            target -= 1;
        }
        while target > 0 && !graphemes[target - 1].chars().all(char::is_whitespace) {
            target -= 1;
        }
        let start = grapheme_to_byte(&self.lines[self.row], target);
        let end = grapheme_to_byte(&self.lines[self.row], self.col);
        self.lines[self.row].drain(start..end);
        self.col = target;
    }

    pub fn kill_to_end(&mut self) {
        self.history_idx = None;
        let byte_idx = grapheme_to_byte(&self.lines[self.row], self.col);
        self.lines[self.row].truncate(byte_idx);
    }

    pub fn kill_to_start(&mut self) {
        self.history_idx = None;
        let byte_idx = grapheme_to_byte(&self.lines[self.row], self.col);
        self.lines[self.row].drain(..byte_idx);
        self.col = 0;
    }

    pub fn move_left(&mut self) {
        if self.col > 0 {
            self.col -= 1;
        } else if self.row > 0 {
            self.row -= 1;
            self.col = grapheme_count(&self.lines[self.row]);
        }
    }

    pub fn move_right(&mut self) {
        let len = grapheme_count(&self.lines[self.row]);
        if self.col < len {
            self.col += 1;
        } else if self.row + 1 < self.lines.len() {
            self.row += 1;
            self.col = 0;
        }
    }

    pub fn move_home(&mut self) {
        self.col = 0;
    }

    pub fn move_end(&mut self) {
        self.col = grapheme_count(&self.lines[self.row]);
    }

    pub fn move_up_or_history(&mut self) {
        if self.row > 0 {
            self.row -= 1;
            let len = grapheme_count(&self.lines[self.row]);
            self.col = self.col.min(len);
            return;
        }
        if self.history.is_empty() {
            return;
        }
        match self.history_idx {
            None => {
                self.draft_backup = Some(self.text());
                let idx = self.history.len() - 1;
                self.history_idx = Some(idx);
                let item = self.history[idx].clone();
                self.set_text(&item);
            }
            Some(idx) if idx > 0 => {
                let next = idx - 1;
                self.history_idx = Some(next);
                let item = self.history[next].clone();
                self.set_text(&item);
            }
            Some(_) => {}
        }
    }

    pub fn move_down_or_history(&mut self) {
        if self.row + 1 < self.lines.len() {
            self.row += 1;
            let len = grapheme_count(&self.lines[self.row]);
            self.col = self.col.min(len);
            return;
        }
        if let Some(idx) = self.history_idx {
            if idx + 1 < self.history.len() {
                let next = idx + 1;
                self.history_idx = Some(next);
                let item = self.history[next].clone();
                self.set_text(&item);
            } else {
                self.history_idx = None;
                let draft = self.draft_backup.take().unwrap_or_default();
                self.set_text(&draft);
            }
        }
    }

    /// Wrap all logical lines to `max_width` display cells and compute exact visual cursor position.
    pub fn layout(&self, max_width: usize) -> RenderedComposer {
        let width = max_width.max(4);
        let mut visual_lines = Vec::new();
        let mut cursor_row = 0usize;
        let mut cursor_col = 0usize;

        for (logical_row, line) in self.lines.iter().enumerate() {
            let graphemes: Vec<&str> = line.graphemes(true).collect();
            let mut cur_line = String::new();
            let mut cur_width = 0usize;

            if graphemes.is_empty() {
                if logical_row == self.row {
                    cursor_row = visual_lines.len();
                    cursor_col = 0;
                }
                visual_lines.push(String::new());
                continue;
            }

            for (g_idx, g) in graphemes.iter().enumerate() {
                let gw = UnicodeWidthStr::width(*g).max(usize::from(!g.is_empty()));
                if cur_width > 0 && cur_width + gw > width {
                    visual_lines.push(std::mem::take(&mut cur_line));
                    cur_width = 0;
                }
                if logical_row == self.row && g_idx == self.col {
                    cursor_row = visual_lines.len();
                    cursor_col = cur_width;
                }
                cur_line.push_str(g);
                cur_width += gw;
            }

            if logical_row == self.row && self.col >= graphemes.len() {
                if cur_width >= width {
                    visual_lines.push(std::mem::take(&mut cur_line));
                    cursor_row = visual_lines.len();
                    cursor_col = 0;
                    visual_lines.push(String::new());
                    continue;
                }
                cursor_row = visual_lines.len();
                cursor_col = cur_width;
            }
            visual_lines.push(cur_line);
        }

        if visual_lines.is_empty() {
            visual_lines.push(String::new());
        }

        RenderedComposer {
            visual_lines,
            cursor_row,
            cursor_col,
        }
    }
}

fn grapheme_count(s: &str) -> usize {
    s.graphemes(true).count()
}

fn grapheme_to_byte(s: &str, grapheme_idx: usize) -> usize {
    s.grapheme_indices(true)
        .nth(grapheme_idx)
        .map(|(byte_idx, _)| byte_idx)
        .unwrap_or(s.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn georgian_text_editing_and_cursor_layout() {
        let mut c = Composer::new();
        c.insert_str("ქართული NVMe");
        assert_eq!(c.text(), "ქართული NVMe");
        // Move left 5 graphemes (past " NVMe") and insert " ენა"
        for _ in 0..5 {
            c.move_left();
        }
        c.insert_str(" ენა");
        assert_eq!(c.text(), "ქართული ენა NVMe");

        // Backspace removes one Georgian grapheme cleanly
        c.backspace();
        assert_eq!(c.text(), "ქართული ენ NVMe");

        // Delete forward removes the space
        c.delete_forward();
        assert_eq!(c.text(), "ქართული ენNVMe");

        // Wrapping narrow width never panics and places cursor accurately
        let laid = c.layout(10);
        assert!(laid.visual_lines.len() >= 2);
        assert!(laid.cursor_row < laid.visual_lines.len());
        assert!(laid.cursor_col <= 10);
    }

    #[test]
    fn multiline_and_history_roundtrip() {
        let mut c = Composer::new();
        c.insert_str("პირველი ხაზი");
        c.insert_newline();
        c.insert_str("მეორე ხაზი");
        let sent = c.take_and_record_history();
        assert_eq!(sent, "პირველი ხაზი\nმეორე ხაზი");
        assert!(c.is_empty());

        c.move_up_or_history();
        assert_eq!(c.text(), "პირველი ხაზი\nმეორე ხაზი");
    }
}

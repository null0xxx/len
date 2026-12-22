//! Read-only navigation. Keep a source position across width changes.
use super::*;
use unicode_width::UnicodeWidthStr;

#[derive(Default)]
pub(super) struct Reader {
    pub(super) detail: bool,
    filter: Option<String>,
    top: usize,
    page: usize,
    anchors: Vec<(usize, usize)>,
}

impl Reader {
    pub(super) fn back(&mut self) -> bool {
        if self.detail || self.filter.is_some() {
            *self = Self::default();
            return true;
        }
        false
    }
    pub(super) fn input(&mut self, key: KeyCode, help: bool) -> bool {
        match key {
            KeyCode::Home => {
                self.top = 0;
                self.anchors.clear();
            }
            KeyCode::End => self.top = usize::MAX,
            KeyCode::Up => self.top = self.top.saturating_sub(1),
            KeyCode::Down => self.top = self.top.saturating_add(1),
            KeyCode::PageUp => self.top = self.top.saturating_sub(self.page),
            KeyCode::PageDown => self.top = self.top.saturating_add(self.page),
            KeyCode::Backspace if let Some(s) = &mut self.filter => {
                s.pop();
                self.top = 0;
                self.anchors.clear();
            }
            KeyCode::Char(c) if let Some(s) = &mut self.filter => {
                if s.len() < 128 {
                    s.push(c);
                }
                self.top = 0;
                self.anchors.clear();
            }
            KeyCode::Char('/') if help => {
                self.filter = Some(String::new());
                self.top = 0;
                self.anchors.clear();
            }
            KeyCode::Char('k') => self.top = self.top.saturating_sub(1),
            KeyCode::Char('j') => self.top = self.top.saturating_add(1),
            KeyCode::Left | KeyCode::Char('q') => return true,
            _ => {}
        }
        false
    }
    fn draw(
        &mut self,
        f: &mut Frame,
        inner: Rect,
        lines: Vec<Line<'_>>,
        theme: &Theme,
        hint: &str,
    ) {
        let mut rows = Vec::new();
        let mut anchors = Vec::new();
        let query = self.filter.as_deref().unwrap_or("").to_lowercase();
        for (i, l) in lines.into_iter().enumerate() {
            let text = l.to_string();
            if !query.is_empty() && !text.to_lowercase().contains(&query) {
                continue;
            }
            let style = l.spans.first().map_or(l.style, |s| l.style.patch(s.style));
            let mut start = 0;
            let mut cells = 0;
            let mut boundary = 0;
            for (at, g) in text.grapheme_indices(true) {
                let w = g.width();
                if cells + w > usize::from(inner.width) && at > start {
                    let end = if boundary > start { boundary } else { at };
                    rows.push(Line::styled(text[start..end].to_string(), style));
                    anchors.push((i, start));
                    start = end;
                    cells = text[start..at].width();
                }
                cells += w;
                if g == " " {
                    boundary = at + 1;
                }
            }
            rows.push(Line::styled(text[start..].to_string(), style));
            anchors.push((i, start));
        }
        if rows.is_empty() {
            rows.push(Line::from("No matches"));
        }
        self.page = usize::from(inner.height - 1);
        if let Some(anchor) = self.anchors.get(self.top) {
            self.top = anchors.partition_point(|a| a <= anchor).saturating_sub(1);
        }
        self.anchors = anchors;
        self.top = self.top.min(rows.len().saturating_sub(self.page));
        let hint = self.filter.as_ref().map_or_else(
            || hint.to_string(),
            |s| format!("/{} · Esc clear", sanitize_visible_single_line(s)),
        );
        let count = format!(
            "{}-{}/{}",
            self.top + 1,
            rows.len().min(self.top + self.page),
            rows.len()
        );
        let mut visible: Vec<_> = rows.into_iter().skip(self.top).take(self.page).collect();
        visible.resize(self.page, Line::default());
        visible.push(Line::styled(format!("{count} {hint}"), theme.tool_header));
        f.render_widget(Paragraph::new(visible), inner);
    }
}

impl TuiApp {
    pub(super) fn render_inspection(&mut self, f: &mut Frame, area: Rect) {
        let Some(overlay) = &self.overlay else { return };
        let popup = if area.width < 60 || area.height < 18 {
            area
        } else {
            centered_modal_rect(area, 94, 94)
        };
        f.render_widget(Clear, popup);
        if popup.width < 12 || popup.height < 6 {
            f.render_widget(Paragraph::new("Resize · Esc"), popup);
            return;
        }
        let title = match overlay {
            Overlay::Help => " Help · commands & keys ",
            Overlay::Context => " Context & Token Breakdown ",
            Overlay::Sessions(_) => " Sessions ",
            Overlay::ModelPicker(_) => " Select Model ",
        };
        let b = Block::default()
            .borders(Borders::ALL)
            .border_style(self.theme.modal_border)
            .style(self.theme.modal_bg)
            .title(title);
        let inner = b.inner(popup);
        f.render_widget(b, popup);
        let (lines, hint) =
            match overlay {
                Overlay::Help => {
                    let mut lines: Vec<_> = SLASH_COMMANDS
                        .iter()
                        .map(|d| {
                            Line::styled(
                                format!("{}  {}", d.usage, d.description),
                                self.theme.tool_header,
                            )
                        })
                        .collect();
                    lines.extend([
            "Keys · Enter send / execute",
            "Ctrl+J / Alt+Enter / Shift+Enter / backslash + Enter  newline",
            "Ctrl+E editor · Ctrl+P transcript pager",
            "Ctrl+T tools · Ctrl+O thinking",
            "Ctrl+R reconnect offline · Alt+M mouse",
            "PgUp/PgDn scroll · Ctrl+End latest",
            "Esc dismiss · clear selection · cancel",
            "Gov Governed · Init! uninitialized · Drift live diverged · Free Unmanaged",
            "RO read-only · Net networked · Box confined · Cmd:S session command grant",
            "SYSTEM live system, no sandbox · Edit:S session edit grant",
            ].map(Line::from));
                    (lines, "PgUp/Dn / find Esc close")
                }
                Overlay::Context => (self.context_lines(), "PgUp/Dn Esc close"),
                Overlay::Sessions(so) => {
                    if !self.reader.detail {
                        return self.render_sessions_overlay(f, inner, so);
                    }
                    (
                        vec![Line::from(sanitize_visible_single_line(
                            so.sid().unwrap_or("Selection changed"),
                        ))],
                        "PgUp/Dn Esc back",
                    )
                }
                Overlay::ModelPicker(mp) => {
                    if !self.reader.detail {
                        return self.render_model_overlay(f, inner, mp);
                    }
                    (
                        vec![Line::from(
                            self.status.available_models.get(mp.selected).map_or_else(
                                || "Selection changed".to_owned(),
                                |m| sanitize_visible_single_line(&m.id),
                            ),
                        )],
                        "PgUp/Dn Esc back",
                    )
                }
            };
        self.reader.draw(f, inner, lines, &self.theme, hint);
    }
}
impl SessionsOverlay {
    pub(super) fn sid(&self) -> Option<&str> {
        if self.loading {
            return None;
        }
        if self.search_active {
            self.search_hits
                .get(self.selected)
                .map(|h| h.session_id.as_str())
        } else {
            self.sessions
                .get(self.selected)
                .map(|s| s.session_id.as_str())
        }
    }
}

// Preserve the first differing grapheme even for matching prefixes and suffixes.
pub(super) fn distinguish(id: &str, prefix: usize, width: usize) -> String {
    let clean = sanitize_visible_single_line(id);
    if clean.width() <= width {
        return clean;
    }
    let start = prefix.saturating_sub(3);
    let mut out = if start > 0 {
        "…".to_owned()
    } else {
        String::new()
    };
    let mut cells = out.width();
    for g in clean.graphemes(true).skip(start) {
        cells += g.width();
        if cells >= width {
            out.push('…');
            break;
        }
        out.push_str(g);
    }
    out
}

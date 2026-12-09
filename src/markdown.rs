use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

#[derive(Debug, Clone, Copy)]
pub struct MarkdownTheme {
    pub text: Style,
    pub bold: Style,
    pub italic: Style,
    pub inline_code: Style,
    pub heading: Style,
    pub subheading: Style,
    pub quote_bar: Style,
    pub quote_text: Style,
    pub list_marker: Style,
    pub code_border: Style,
    pub code_text: Style,
    pub rule: Style,
}

impl Default for MarkdownTheme {
    fn default() -> Self {
        Self {
            text: Style::default().fg(Color::Reset),
            bold: Style::default().add_modifier(Modifier::BOLD),
            italic: Style::default().add_modifier(Modifier::ITALIC),
            inline_code: Style::default()
                .fg(Color::Rgb(224, 159, 62))
                .bg(Color::Rgb(34, 38, 46)),
            heading: Style::default()
                .fg(Color::Rgb(224, 159, 62))
                .add_modifier(Modifier::BOLD),
            subheading: Style::default()
                .fg(Color::Rgb(110, 178, 184))
                .add_modifier(Modifier::BOLD),
            quote_bar: Style::default().fg(Color::Rgb(110, 178, 184)),
            quote_text: Style::default()
                .fg(Color::Rgb(156, 165, 178))
                .add_modifier(Modifier::ITALIC),
            list_marker: Style::default().fg(Color::Rgb(224, 159, 62)),
            code_border: Style::default().fg(Color::Rgb(86, 95, 109)),
            code_text: Style::default().fg(Color::Rgb(196, 208, 224)),
            rule: Style::default().fg(Color::Rgb(78, 86, 98)),
        }
    }
}

/// Render Markdown text into Unicode-width-wrapped Ratatui lines.
/// Tolerates partial/streaming syntax (such as unclosed code fences or bold markers).
pub fn render_markdown(input: &str, max_width: usize, theme: &MarkdownTheme) -> Vec<Line<'static>> {
    let width = max_width.max(12);
    let mut out: Vec<Line<'static>> = Vec::new();
    let mut in_code_block = false;

    for raw_line in input.split('\n') {
        let trimmed_end = raw_line.trim_end_matches('\r');
        let trimmed = trimmed_end.trim_start();

        if let Some(rest) = trimmed.strip_prefix("```") {
            if !in_code_block {
                in_code_block = true;
                let lang = rest.trim();
                let header = if lang.is_empty() {
                    "┌─ code".to_string()
                } else {
                    format!("┌─ {lang}")
                };
                out.push(Line::from(Span::styled(header, theme.code_border)));
            } else {
                in_code_block = false;
                out.push(Line::from(Span::styled("└─", theme.code_border)));
            }
            continue;
        }

        if in_code_block {
            let code_w = width.saturating_sub(2).max(8);
            for chunk in wrap_plain_text(trimmed_end, code_w) {
                out.push(Line::from(vec![
                    Span::styled("│ ", theme.code_border),
                    Span::styled(chunk, theme.code_text),
                ]));
            }
            continue;
        }

        if trimmed.is_empty() {
            out.push(Line::from(""));
            continue;
        }

        if is_horizontal_rule(trimmed) {
            let bar = "─".repeat(width.min(48));
            out.push(Line::from(Span::styled(bar, theme.rule)));
            continue;
        }

        if let Some(h) = trimmed.strip_prefix("### ") {
            for wrapped in wrap_plain_text(h.trim(), width) {
                out.push(Line::from(Span::styled(wrapped, theme.subheading)));
            }
            continue;
        }
        if let Some(h) = trimmed.strip_prefix("## ") {
            for wrapped in wrap_plain_text(h.trim(), width) {
                out.push(Line::from(Span::styled(wrapped, theme.heading)));
            }
            continue;
        }
        if let Some(h) = trimmed.strip_prefix("# ") {
            for wrapped in wrap_plain_text(h.trim(), width) {
                out.push(Line::from(Span::styled(wrapped, theme.heading)));
            }
            continue;
        }

        if let Some(q) = trimmed.strip_prefix("> ") {
            let inner_w = width.saturating_sub(2).max(8);
            let spans = parse_inline(q, theme.quote_text, theme);
            for line_spans in wrap_styled_spans(spans, inner_w) {
                let mut row = Vec::with_capacity(line_spans.len() + 1);
                row.push(Span::styled("│ ", theme.quote_bar));
                row.extend(line_spans);
                out.push(Line::from(row));
            }
            continue;
        }

        // Unordered bullet
        if let Some(body) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
            .or_else(|| trimmed.strip_prefix("• "))
        {
            let indent = trimmed_end.len() - trimmed.len();
            let pad = " ".repeat((indent / 2).min(4) * 2);
            let prefix_first = format!("{pad}• ");
            let prefix_cont = format!("{pad}  ");
            let inner_w = width
                .saturating_sub(UnicodeWidthStr::width(prefix_first.as_str()))
                .max(8);
            let spans = parse_inline(body, theme.text, theme);
            for (idx, line_spans) in wrap_styled_spans(spans, inner_w).into_iter().enumerate() {
                let mut row = Vec::with_capacity(line_spans.len() + 1);
                if idx == 0 {
                    row.push(Span::styled(prefix_first.clone(), theme.list_marker));
                } else {
                    row.push(Span::raw(prefix_cont.clone()));
                }
                row.extend(line_spans);
                out.push(Line::from(row));
            }
            continue;
        }

        // Ordered list (e.g. "1. item")
        if let Some((num_prefix, body)) = split_ordered_list(trimmed) {
            let prefix_first = format!("{num_prefix} ");
            let pw = UnicodeWidthStr::width(prefix_first.as_str());
            let prefix_cont = " ".repeat(pw);
            let inner_w = width.saturating_sub(pw).max(8);
            let spans = parse_inline(body, theme.text, theme);
            for (idx, line_spans) in wrap_styled_spans(spans, inner_w).into_iter().enumerate() {
                let mut row = Vec::with_capacity(line_spans.len() + 1);
                if idx == 0 {
                    row.push(Span::styled(prefix_first.clone(), theme.list_marker));
                } else {
                    row.push(Span::raw(prefix_cont.clone()));
                }
                row.extend(line_spans);
                out.push(Line::from(row));
            }
            continue;
        }

        // Standard paragraph line with inline bold/code/italic
        let spans = parse_inline(trimmed_end, theme.text, theme);
        for line_spans in wrap_styled_spans(spans, width) {
            out.push(Line::from(line_spans));
        }
    }

    if out.is_empty() {
        out.push(Line::from(""));
    }
    out
}

/// Wrap plain Unicode text cleanly to `max_width` display cells (respecting spaces and Georgian/multibyte width).
pub fn wrap_plain_text(text: &str, max_width: usize) -> Vec<String> {
    let width = max_width.max(4);
    if text.is_empty() {
        return vec![String::new()];
    }

    let mut lines = Vec::new();
    let mut current = String::new();
    let mut cur_w = 0usize;

    for token in split_keep_spaces(text) {
        let tw = UnicodeWidthStr::width(token);
        if cur_w == 0 {
            if tw <= width {
                current.push_str(token);
                cur_w = tw;
            } else {
                push_hard_wrapped(&mut lines, &mut current, &mut cur_w, token, width);
            }
        } else if cur_w + tw <= width {
            current.push_str(token);
            cur_w += tw;
        } else if token.chars().all(char::is_whitespace) {
            lines.push(std::mem::take(&mut current));
            cur_w = 0;
        } else {
            lines.push(std::mem::take(&mut current));
            cur_w = 0;
            if tw <= width {
                current.push_str(token);
                cur_w = tw;
            } else {
                push_hard_wrapped(&mut lines, &mut current, &mut cur_w, token, width);
            }
        }
    }

    if !current.is_empty() || lines.is_empty() {
        lines.push(current);
    }
    lines
}

fn push_hard_wrapped(
    lines: &mut Vec<String>,
    current: &mut String,
    cur_w: &mut usize,
    token: &str,
    width: usize,
) {
    for g in token.graphemes(true) {
        let gw = UnicodeWidthStr::width(g).max(usize::from(!g.is_empty()));
        if *cur_w > 0 && *cur_w + gw > width {
            lines.push(std::mem::take(current));
            *cur_w = 0;
        }
        current.push_str(g);
        *cur_w += gw;
    }
}

fn wrap_styled_spans(spans: Vec<Span<'static>>, max_width: usize) -> Vec<Vec<Span<'static>>> {
    let width = max_width.max(4);
    let mut rows: Vec<Vec<Span<'static>>> = Vec::new();
    let mut cur_row: Vec<Span<'static>> = Vec::new();
    let mut cur_w = 0usize;

    for span in spans {
        let style = span.style;
        let text = span.content.into_owned();
        for token in split_keep_spaces(&text) {
            let tw = UnicodeWidthStr::width(token);
            if cur_w == 0 && token.chars().all(char::is_whitespace) && !rows.is_empty() {
                continue;
            }
            if cur_w > 0 && cur_w + tw > width {
                if token.chars().all(char::is_whitespace) {
                    rows.push(std::mem::take(&mut cur_row));
                    cur_w = 0;
                    continue;
                }
                rows.push(std::mem::take(&mut cur_row));
                cur_w = 0;
            }
            if tw <= width {
                push_span(&mut cur_row, token, style);
                cur_w += tw;
            } else {
                for g in token.graphemes(true) {
                    let gw = UnicodeWidthStr::width(g).max(usize::from(!g.is_empty()));
                    if cur_w > 0 && cur_w + gw > width {
                        rows.push(std::mem::take(&mut cur_row));
                        cur_w = 0;
                    }
                    push_span(&mut cur_row, g, style);
                    cur_w += gw;
                }
            }
        }
    }

    if !cur_row.is_empty() || rows.is_empty() {
        rows.push(cur_row);
    }
    rows
}

fn push_span(row: &mut Vec<Span<'static>>, text: &str, style: Style) {
    if text.is_empty() {
        return;
    }
    if let Some(last) = row.last_mut() {
        if last.style == style {
            last.content.to_mut().push_str(text);
            return;
        }
    }
    row.push(Span::styled(text.to_string(), style));
}

fn split_keep_spaces(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut prev_ws: Option<bool> = None;
    for (idx, ch) in s.char_indices() {
        let ws = ch.is_whitespace();
        if let Some(p) = prev_ws {
            if p != ws {
                out.push(&s[start..idx]);
                start = idx;
            }
        }
        prev_ws = Some(ws);
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

fn parse_inline(text: &str, base: Style, theme: &MarkdownTheme) -> Vec<Span<'static>> {
    let mut spans = Vec::new();
    let mut rest = text;

    while !rest.is_empty() {
        // Inline code: `...`
        if let Some(after_tick) = rest.strip_prefix('`') {
            if let Some(end) = after_tick.find('`') {
                let code = &after_tick[..end];
                if !code.is_empty() {
                    spans.push(Span::styled(code.to_string(), theme.inline_code));
                    rest = &after_tick[end + 1..];
                    continue;
                }
            }
        }
        // Bold: **...**
        if let Some(after_bold) = rest.strip_prefix("**") {
            if let Some(end) = after_bold.find("**") {
                let bold_text = &after_bold[..end];
                if !bold_text.is_empty() {
                    spans.push(Span::styled(bold_text.to_string(), base.patch(theme.bold)));
                    rest = &after_bold[end + 2..];
                    continue;
                }
            }
        }
        // Italic: *...* (single star, not double)
        if rest.starts_with('*') && !rest.starts_with("**") {
            let after_star = &rest[1..];
            if let Some(end) = after_star.find('*') {
                let italic_text = &after_star[..end];
                if !italic_text.is_empty() && !italic_text.starts_with(' ') {
                    spans.push(Span::styled(
                        italic_text.to_string(),
                        base.patch(theme.italic),
                    ));
                    rest = &after_star[end + 1..];
                    continue;
                }
            }
        }

        // Advance to next potential delimiter safely by char boundary
        let next_pos = rest
            .char_indices()
            .skip(1)
            .find(|(_, c)| *c == '`' || *c == '*')
            .map(|(i, _)| i)
            .unwrap_or(rest.len());
        push_span(&mut spans, &rest[..next_pos], base);
        rest = &rest[next_pos..];
    }

    if spans.is_empty() {
        spans.push(Span::styled(String::new(), base));
    }
    spans
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    if trimmed.len() < 3 {
        return false;
    }
    let chars: Vec<char> = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    chars.len() >= 3 && (chars.iter().all(|&c| c == '-') || chars.iter().all(|&c| c == '*'))
}

fn split_ordered_list(trimmed: &str) -> Option<(&str, &str)> {
    let dot = trimmed.find(". ")?;
    let num = &trimmed[..dot];
    if num.is_empty() || num.len() > 3 || !num.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((&trimmed[..=dot], &trimmed[dot + 2..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_georgian_markdown_within_narrow_width() {
        let theme = MarkdownTheme::default();
        let md =
            "**NVMe SSD** გამოიყენება მონაცემების სწრაფი შენახვისა და წაკითხვისთვის `PCIe` არხით.";
        let lines = render_markdown(md, 28, &theme);
        assert!(lines.len() >= 3);
        for line in &lines {
            let line_w: usize = line
                .spans
                .iter()
                .map(|s| UnicodeWidthStr::width(s.content.as_ref()))
                .sum();
            assert!(
                line_w <= 28,
                "line exceeded width 28: {line:?} (w={line_w})"
            );
        }
    }

    #[test]
    fn renders_streaming_unclosed_code_fence_cleanly() {
        let theme = MarkdownTheme::default();
        let md = "```rust\nfn main() {}\n";
        let lines = render_markdown(md, 40, &theme);
        assert!(lines.len() >= 2);
    }
}

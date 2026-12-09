use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph};
use unicode_width::UnicodeWidthStr;

use crate::markdown::{MarkdownTheme, render_markdown, wrap_plain_text};
use crate::tui::state::{
    Activity, AppState, HealthStatus, NoticeKind, Overlay, ToolCard, TranscriptEntry,
};

const AMBER: Color = Color::Rgb(224, 159, 62);
const TEAL: Color = Color::Rgb(110, 178, 184);
const SAGE: Color = Color::Rgb(129, 188, 126);
const OCHRE: Color = Color::Rgb(229, 192, 123);
const CORAL: Color = Color::Rgb(224, 108, 117);
const MUTED: Color = Color::Rgb(132, 141, 152);
const DIM_BORDER: Color = Color::Rgb(78, 86, 98);
const SOFT_INK: Color = Color::Rgb(186, 194, 206);

const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub fn draw(frame: &mut Frame, state: &mut AppState) {
    let area = frame.area();
    if area.width < 20 || area.height < 8 {
        let tiny = Paragraph::new("len: resize terminal larger").style(Style::default().fg(AMBER));
        frame.render_widget(tiny, area);
        return;
    }

    let inner_composer_w = area.width.saturating_sub(6).max(8) as usize;
    let laid_composer = state.composer.layout(inner_composer_w);
    let max_editor_rows = if area.height < 18 { 2 } else { 5 };
    let desired_editor_rows = laid_composer.visual_lines.len().clamp(1, max_editor_rows);
    let composer_height = (desired_editor_rows + 2) as u16;
    let show_divider = area.height >= 14;

    let constraints = if show_divider {
        vec![
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(4),
            Constraint::Length(composer_height),
            Constraint::Length(1),
        ]
    } else {
        vec![
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(composer_height),
            Constraint::Length(1),
        ]
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    let (masthead_area, divider_area, transcript_area, composer_area, footer_area) = if show_divider
    {
        (chunks[0], Some(chunks[1]), chunks[2], chunks[3], chunks[4])
    } else {
        (chunks[0], None, chunks[1], chunks[2], chunks[3])
    };

    render_masthead(frame, masthead_area, state);
    if let Some(div) = divider_area {
        let rule = "─".repeat(div.width as usize);
        frame.render_widget(
            Paragraph::new(rule).style(Style::default().fg(DIM_BORDER)),
            div,
        );
    }
    render_transcript(frame, transcript_area, state);
    render_composer(
        frame,
        composer_area,
        state,
        &laid_composer,
        desired_editor_rows,
    );
    render_footer(frame, footer_area, state);

    match state.overlay {
        Overlay::None => {}
        Overlay::Help => render_help_overlay(frame, area),
        Overlay::Settings => render_settings_overlay(frame, area, state),
    }
}

fn render_masthead(frame: &mut Frame, area: Rect, state: &AppState) {
    let w = area.width as usize;

    let (dot, dot_style, status_suffix) = match &state.health {
        HealthStatus::Checking => ("◌", Style::default().fg(MUTED), "probing"),
        HealthStatus::Ready { .. } => ("●", Style::default().fg(SAGE), ""),
        HealthStatus::Loading { .. } => ("◐", Style::default().fg(OCHRE), "loading"),
        HealthStatus::Offline { .. } => ("○", Style::default().fg(CORAL), "offline"),
    };

    let model_text = if w < 58 {
        shorten_model(&state.runtime.config.model)
    } else {
        state.runtime.config.model.clone()
    };

    let mut left_spans = vec![
        Span::styled(
            " ◆ len ",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        ),
        Span::styled(dot, dot_style),
        Span::raw(" "),
        Span::styled(model_text, Style::default().add_modifier(Modifier::BOLD)),
    ];
    if !status_suffix.is_empty() && w >= 48 {
        left_spans.push(Span::styled(format!(" ({status_suffix})"), dot_style));
    }

    let pct = if state.max_context > 0 {
        (state.last_prompt_tokens as f64 / state.max_context as f64) * 100.0
    } else {
        0.0
    };
    let ctx_color = if pct >= 85.0 {
        CORAL
    } else if pct >= 65.0 {
        OCHRE
    } else {
        MUTED
    };

    let ctx_str = format!(
        "{}/{} ({:.0}%)",
        fmt_compact_k(state.last_prompt_tokens),
        fmt_compact_k(state.max_context),
        pct
    );

    let effort = state.reasoning_label();
    let ws_name = workspace_tail(&state.runtime.workspace.display().to_string(), 24);
    let tools_flag = if state.runtime.config.tools.enabled {
        "tools:on"
    } else {
        "tools:off"
    };

    let right_spans: Vec<Span<'static>> = if w >= 102 {
        vec![
            Span::styled(ws_name, Style::default().fg(MUTED)),
            Span::styled(" · ", Style::default().fg(DIM_BORDER)),
            Span::styled(ctx_str, Style::default().fg(ctx_color)),
            Span::styled(" · ", Style::default().fg(DIM_BORDER)),
            Span::styled(format!("think:{effort}"), Style::default().fg(TEAL)),
            Span::styled(" · ", Style::default().fg(DIM_BORDER)),
            Span::styled(tools_flag, Style::default().fg(MUTED)),
            Span::raw(" "),
        ]
    } else if w >= 72 {
        vec![
            Span::styled(ctx_str, Style::default().fg(ctx_color)),
            Span::styled(" · ", Style::default().fg(DIM_BORDER)),
            Span::styled(format!("think:{effort}"), Style::default().fg(TEAL)),
            Span::raw(" "),
        ]
    } else if w >= 46 {
        vec![
            Span::styled(format!("{pct:.0}%"), Style::default().fg(ctx_color)),
            Span::styled(format!(" · {effort}"), Style::default().fg(TEAL)),
            Span::raw(" "),
        ]
    } else {
        vec![Span::styled(
            format!("{pct:.0}% "),
            Style::default().fg(ctx_color),
        )]
    };

    let left_w: usize = left_spans
        .iter()
        .map(|s| UnicodeWidthStr::width(s.content.as_ref()))
        .sum();
    let right_w: usize = right_spans
        .iter()
        .map(|s| UnicodeWidthStr::width(s.content.as_ref()))
        .sum();

    let mut all = left_spans;
    if left_w + right_w < w {
        all.push(Span::raw(" ".repeat(w - left_w - right_w)));
        all.extend(right_spans);
    } else if left_w + 1 < w {
        all.push(Span::raw(" "));
        all.extend(right_spans);
    }

    frame.render_widget(Paragraph::new(Line::from(all)), area);
}

fn render_transcript(frame: &mut Frame, area: Rect, state: &mut AppState) {
    let pad_x = if area.width >= 60 { 2usize } else { 1usize };
    let content_w = (area.width as usize).saturating_sub(pad_x * 2).max(16);
    let viewport_h = area.height as usize;

    let lines = if state.transcript.is_empty() {
        build_welcome_lines(state, content_w, pad_x)
    } else {
        build_transcript_lines(state, content_w, pad_x)
    };

    let total_lines = lines.len();
    state.last_rendered_total_lines = total_lines;
    state.last_viewport_height = viewport_h;

    let max_scroll = total_lines.saturating_sub(viewport_h);
    if state.scroll_from_bottom > max_scroll {
        state.scroll_from_bottom = max_scroll;
    }

    let start = max_scroll.saturating_sub(state.scroll_from_bottom);
    let end = (start + viewport_h).min(total_lines);
    let visible: Vec<Line<'static>> = lines[start..end].to_vec();

    frame.render_widget(Paragraph::new(visible), area);

    if state.scroll_from_bottom > 0 && area.width >= 26 && area.height >= 2 {
        let badge = format!(" ↑ +{} · End to follow ", state.scroll_from_bottom);
        let bw = UnicodeWidthStr::width(badge.as_str()) as u16;
        if bw < area.width {
            let badge_rect = Rect {
                x: area.x + area.width - bw - 1,
                y: area.y + area.height - 1,
                width: bw,
                height: 1,
            };
            frame.render_widget(
                Paragraph::new(badge).style(
                    Style::default()
                        .fg(Color::Rgb(24, 27, 32))
                        .bg(AMBER)
                        .add_modifier(Modifier::BOLD),
                ),
                badge_rect,
            );
        }
    }
}

fn build_welcome_lines(state: &AppState, width: usize, pad_x: usize) -> Vec<Line<'static>> {
    let pad = " ".repeat(pad_x);
    let mut lines = Vec::new();
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::raw(pad.clone()),
        Span::styled(
            "◆ len",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "  local Basalt terminal client",
            Style::default().fg(SOFT_INK),
        ),
    ]));
    lines.push(Line::from(vec![
        Span::raw(pad.clone()),
        Span::styled("─".repeat(width.min(54)), Style::default().fg(DIM_BORDER)),
    ]));

    let health_line = match &state.health {
        HealthStatus::Checking => (
            "Checking local Basalt server…".to_string(),
            Style::default().fg(MUTED),
        ),
        HealthStatus::Ready { model, max_context } => (
            format!(
                "Ready · {model} ({} context) @ {}",
                fmt_compact_k(*max_context),
                state.runtime.config.base_url
            ),
            Style::default().fg(SAGE),
        ),
        HealthStatus::Loading { percent } => (
            match percent {
                Some(p) => format!("Basalt loading model ({p}%)…"),
                None => "Basalt loading model…".to_string(),
            },
            Style::default().fg(OCHRE),
        ),
        HealthStatus::Offline { reason } => (
            format!("Basalt offline: {reason}"),
            Style::default().fg(CORAL),
        ),
    };

    for row in wrap_plain_text(&health_line.0, width.saturating_sub(2)) {
        lines.push(Line::from(vec![
            Span::raw(pad.clone()),
            Span::styled(row, health_line.1),
        ]));
    }

    lines.push(Line::from(""));

    let meta_rows = [
        ("Workspace", state.runtime.workspace.display().to_string()),
        (
            "Tools    ",
            if state.runtime.config.tools.enabled {
                "list_dir, read_file, search_text (workspace-scoped)".to_string()
            } else {
                "disabled (--no-tools)".to_string()
            },
        ),
        ("Config   ", state.runtime.config_path.display().to_string()),
        (
            "Prompt   ",
            state.runtime.system_prompt_path.display().to_string(),
        ),
    ];

    for (label, value) in meta_rows {
        let label_prefix = format!("{label}  ");
        let val_w = width.saturating_sub(label_prefix.len()).max(12);
        for (i, chunk) in wrap_plain_text(&value, val_w).into_iter().enumerate() {
            if i == 0 {
                lines.push(Line::from(vec![
                    Span::raw(pad.clone()),
                    Span::styled(label_prefix.clone(), Style::default().fg(MUTED)),
                    Span::styled(chunk, Style::default().fg(SOFT_INK)),
                ]));
            } else {
                lines.push(Line::from(vec![
                    Span::raw(pad.clone()),
                    Span::raw(" ".repeat(label_prefix.len())),
                    Span::styled(chunk, Style::default().fg(SOFT_INK)),
                ]));
            }
        }
    }

    lines.push(Line::from(""));
    for chunk in wrap_plain_text(
        "Type a message below (Georgian / English / UTF-8). Use /settings to inspect paths & prompt, /new to reload edits, or /help for shortcuts.",
        width,
    ) {
        lines.push(Line::from(vec![
            Span::raw(pad.clone()),
            Span::styled(chunk, Style::default().fg(MUTED)),
        ]));
    }

    lines
}

fn build_transcript_lines(state: &AppState, width: usize, pad_x: usize) -> Vec<Line<'static>> {
    let pad = " ".repeat(pad_x);
    let md_theme = MarkdownTheme::default();
    let body_w = width.saturating_sub(3).max(12);
    let mut out: Vec<Line<'static>> = Vec::new();
    out.push(Line::from(""));

    for entry in &state.transcript {
        match entry {
            TranscriptEntry::User { text } => {
                out.push(Line::from(vec![
                    Span::raw(pad.clone()),
                    Span::styled("▎ ", Style::default().fg(AMBER)),
                    Span::styled(
                        "You",
                        Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
                    ),
                ]));
                for raw_line in text.split('\n') {
                    for wrapped in wrap_plain_text(raw_line, body_w) {
                        out.push(Line::from(vec![
                            Span::raw(pad.clone()),
                            Span::styled("▎ ", Style::default().fg(AMBER)),
                            Span::raw(wrapped),
                        ]));
                    }
                }
                out.push(Line::from(""));
            }
            TranscriptEntry::Assistant {
                reasoning,
                content,
                tools,
                metrics,
                streaming,
                cancelled,
            } => {
                let mut header = vec![
                    Span::raw(pad.clone()),
                    Span::styled("▎ ", Style::default().fg(TEAL)),
                    Span::styled(
                        "len",
                        Style::default().fg(TEAL).add_modifier(Modifier::BOLD),
                    ),
                ];
                if *streaming {
                    let spin = SPINNER[state.spinner_tick % SPINNER.len()];
                    header.push(Span::styled(
                        format!("  {spin} {:.1}s", state.activity.elapsed_secs()),
                        Style::default().fg(MUTED),
                    ));
                } else if *cancelled {
                    header.push(Span::styled("  [cancelled]", Style::default().fg(OCHRE)));
                }
                out.push(Line::from(header));

                // Reasoning block (collapsible via Ctrl+T)
                if !reasoning.trim().is_empty() {
                    let chars = reasoning.chars().count();
                    if state.show_thinking {
                        out.push(Line::from(vec![
                            Span::raw(pad.clone()),
                            Span::styled("┆ ", Style::default().fg(DIM_BORDER)),
                            Span::styled(
                                format!("Reasoning ({chars} chars · Ctrl+T to fold)"),
                                Style::default().fg(MUTED).add_modifier(Modifier::ITALIC),
                            ),
                        ]));
                        for raw_line in reasoning.trim().split('\n') {
                            for wrapped in wrap_plain_text(raw_line, body_w) {
                                out.push(Line::from(vec![
                                    Span::raw(pad.clone()),
                                    Span::styled("┆ ", Style::default().fg(DIM_BORDER)),
                                    Span::styled(
                                        wrapped,
                                        Style::default().fg(MUTED).add_modifier(Modifier::ITALIC),
                                    ),
                                ]));
                            }
                        }
                    } else {
                        out.push(Line::from(vec![
                            Span::raw(pad.clone()),
                            Span::styled("┆ ", Style::default().fg(DIM_BORDER)),
                            Span::styled(
                                format!("▸ Reasoning folded ({chars} chars · Ctrl+T to show)"),
                                Style::default().fg(MUTED),
                            ),
                        ]));
                    }
                }

                // Tool call cards
                for card in tools {
                    append_tool_card(
                        &mut out,
                        card,
                        &pad,
                        body_w,
                        state.expand_tools,
                        state.spinner_tick,
                    );
                }

                // Assistant markdown prose
                if !content.is_empty() {
                    let mut md_lines = render_markdown(content, body_w, &md_theme);
                    if *streaming {
                        if let Some(last) = md_lines.last_mut() {
                            last.spans
                                .push(Span::styled("▍", Style::default().fg(TEAL)));
                        }
                    }
                    for line in md_lines {
                        let mut row = Vec::with_capacity(line.spans.len() + 2);
                        row.push(Span::raw(pad.clone()));
                        row.push(Span::styled("▎ ", Style::default().fg(TEAL)));
                        row.extend(line.spans);
                        out.push(Line::from(row));
                    }
                } else if *streaming && tools.is_empty() && reasoning.is_empty() {
                    let spin = SPINNER[state.spinner_tick % SPINNER.len()];
                    let label = match &state.activity {
                        Activity::WaitingModel {
                            percent: Some(p), ..
                        } => {
                            format!("{spin} Waiting for Basalt model load ({p:.0}%)…")
                        }
                        Activity::WaitingModel { percent: None, .. } => {
                            format!("{spin} Waiting for Basalt model load…")
                        }
                        Activity::Prefilling {
                            processed, total, ..
                        } => {
                            format!("{spin} Reading prompt {processed}/{total} tokens…")
                        }
                        _ => format!("{spin} Thinking…"),
                    };
                    out.push(Line::from(vec![
                        Span::raw(pad.clone()),
                        Span::styled("▎ ", Style::default().fg(TEAL)),
                        Span::styled(label, Style::default().fg(MUTED)),
                    ]));
                }

                // Per-turn usage & timing line
                if let Some(m) = metrics {
                    let speed = m
                        .tok_per_sec
                        .map(|t| format!(" · {t:.1} tok/s"))
                        .unwrap_or_default();
                    let rounds = if m.rounds > 1 {
                        format!(" · {} rounds", m.rounds)
                    } else {
                        String::new()
                    };
                    let summary = format!(
                        "in {} (cached {}) · out {}{} · {:.2}s{}",
                        m.prompt_tokens,
                        m.cached_tokens,
                        m.completion_tokens,
                        speed,
                        (m.wall_ms as f64) / 1000.0,
                        rounds
                    );
                    for row in wrap_plain_text(&summary, body_w) {
                        out.push(Line::from(vec![
                            Span::raw(pad.clone()),
                            Span::styled("  ", Style::default()),
                            Span::styled(row, Style::default().fg(MUTED)),
                        ]));
                    }
                }

                out.push(Line::from(""));
            }
            TranscriptEntry::Notice { kind, title, body } => {
                let (accent, glyph) = match kind {
                    NoticeKind::Info => (TEAL, "ℹ"),
                    NoticeKind::Warning => (OCHRE, "▲"),
                    NoticeKind::Error => (CORAL, "✗"),
                };
                out.push(Line::from(vec![
                    Span::raw(pad.clone()),
                    Span::styled("▎ ", Style::default().fg(accent)),
                    Span::styled(
                        format!("{glyph} {title}"),
                        Style::default().fg(accent).add_modifier(Modifier::BOLD),
                    ),
                ]));
                for raw_line in body.split('\n') {
                    for wrapped in wrap_plain_text(raw_line, body_w) {
                        out.push(Line::from(vec![
                            Span::raw(pad.clone()),
                            Span::styled("▎ ", Style::default().fg(accent)),
                            Span::styled(wrapped, Style::default().fg(SOFT_INK)),
                        ]));
                    }
                }
                out.push(Line::from(""));
            }
        }
    }

    out
}

fn append_tool_card(
    out: &mut Vec<Line<'static>>,
    card: &ToolCard,
    pad: &str,
    body_w: usize,
    expanded: bool,
    tick: usize,
) {
    let (badge, badge_color) = if !card.finished {
        (SPINNER[tick % SPINNER.len()], OCHRE)
    } else if card.ok {
        ("✓", SAGE)
    } else {
        ("✗", CORAL)
    };

    let status_tail = if !card.finished {
        "running…".to_string()
    } else if card.ok {
        format!("ok · {}ms", card.duration_ms)
    } else {
        format!("error · {}ms", card.duration_ms)
    };

    let call_sig = if card.args_summary.is_empty() {
        format!("{}()", card.name)
    } else {
        format!("{}({})", card.name, card.args_summary)
    };

    let header_text = format!("{badge} {call_sig}  [{status_tail}]");
    for (i, row) in wrap_plain_text(&header_text, body_w.saturating_sub(3))
        .into_iter()
        .enumerate()
    {
        let prefix = if i == 0 { "┌─ " } else { "│  " };
        out.push(Line::from(vec![
            Span::raw(pad.to_string()),
            Span::styled(prefix, Style::default().fg(DIM_BORDER)),
            Span::styled(
                row,
                Style::default().fg(badge_color).add_modifier(if i == 0 {
                    Modifier::BOLD
                } else {
                    Modifier::empty()
                }),
            ),
        ]));
    }

    if card.finished && !card.preview.is_empty() {
        let preview_color = if card.ok { SOFT_INK } else { CORAL };
        for row in wrap_plain_text(&card.preview, body_w.saturating_sub(3)) {
            out.push(Line::from(vec![
                Span::raw(pad.to_string()),
                Span::styled("│  ", Style::default().fg(DIM_BORDER)),
                Span::styled(row, Style::default().fg(preview_color)),
            ]));
        }
    }

    if expanded && card.finished && !card.raw_output.is_empty() {
        let detail = pretty_or_raw(&card.raw_output);
        let detail_lines: Vec<&str> = detail.lines().take(12).collect();
        for dl in detail_lines {
            for row in wrap_plain_text(dl, body_w.saturating_sub(3)) {
                out.push(Line::from(vec![
                    Span::raw(pad.to_string()),
                    Span::styled("│  ", Style::default().fg(DIM_BORDER)),
                    Span::styled(row, Style::default().fg(MUTED)),
                ]));
            }
        }
        if detail.lines().count() > 12 {
            out.push(Line::from(vec![
                Span::raw(pad.to_string()),
                Span::styled("│  ", Style::default().fg(DIM_BORDER)),
                Span::styled(
                    "… (truncated · Ctrl+E to collapse)",
                    Style::default().fg(MUTED),
                ),
            ]));
        }
    }

    out.push(Line::from(vec![
        Span::raw(pad.to_string()),
        Span::styled("└─", Style::default().fg(DIM_BORDER)),
    ]));
}

fn render_composer(
    frame: &mut Frame,
    area: Rect,
    state: &AppState,
    laid: &crate::editor::RenderedComposer,
    visible_rows: usize,
) {
    let border_color = if state.activity.is_busy() {
        TEAL
    } else {
        AMBER
    };

    let title_left = match &state.activity {
        Activity::Idle => {
            if let Some(hint) = state.active_hint() {
                format!(" {hint} ")
            } else {
                " Message ".to_string()
            }
        }
        Activity::WaitingModel {
            percent: Some(p), ..
        } => {
            format!(
                " {} Loading model ({p:.0}%) · Esc stop ",
                SPINNER[state.spinner_tick % SPINNER.len()]
            )
        }
        Activity::WaitingModel { percent: None, .. } => {
            format!(
                " {} Loading model… · Esc stop ",
                SPINNER[state.spinner_tick % SPINNER.len()]
            )
        }
        Activity::Prefilling {
            processed, total, ..
        } => {
            format!(
                " {} Prefill {processed}/{total} · Esc stop ",
                SPINNER[state.spinner_tick % SPINNER.len()]
            )
        }
        Activity::Streaming { .. } => {
            format!(
                " {} Streaming ({:.1}s) · Esc stop ",
                SPINNER[state.spinner_tick % SPINNER.len()],
                state.activity.elapsed_secs()
            )
        }
        Activity::RunningTool { name, .. } => {
            format!(" ⚙ Running {name} · Esc stop ")
        }
    };

    let title_right = if area.width >= 68 {
        " Enter send · Shift+Enter newline "
    } else if area.width >= 44 {
        " ↵ send "
    } else {
        ""
    };

    let mut block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
        .title(Span::styled(
            title_left,
            Style::default()
                .fg(border_color)
                .add_modifier(Modifier::BOLD),
        ));
    if !title_right.is_empty() {
        block = block.title_top(
            Line::from(Span::styled(title_right, Style::default().fg(MUTED))).right_aligned(),
        );
    }

    let raw_inner = block.inner(area);
    frame.render_widget(block, area);
    let inner = if raw_inner.width >= 6 {
        Rect {
            x: raw_inner.x + 1,
            y: raw_inner.y,
            width: raw_inner.width - 2,
            height: raw_inner.height,
        }
    } else {
        raw_inner
    };

    let scroll_row = laid
        .cursor_row
        .saturating_sub(visible_rows.saturating_sub(1));
    let end_row = (scroll_row + visible_rows).min(laid.visual_lines.len());

    let lines: Vec<Line<'static>> = if state.composer.is_empty() {
        let placeholder = if state.activity.is_busy() {
            "Generation in progress… press Esc to cancel or type your next prompt"
        } else {
            "Ask qwen4-uncensored anything, or type /help"
        };
        let clipped: String = placeholder
            .chars()
            .take(inner.width.saturating_sub(1) as usize)
            .collect();
        vec![Line::from(Span::styled(
            clipped,
            Style::default().fg(MUTED),
        ))]
    } else {
        laid.visual_lines[scroll_row..end_row]
            .iter()
            .map(|l| Line::from(l.clone()))
            .collect()
    };

    frame.render_widget(Paragraph::new(lines), inner);

    // Position hardware terminal cursor accurately for UTF-8 / Georgian editing when no modal is open
    if state.overlay == Overlay::None && inner.width > 0 && inner.height > 0 {
        let cy = laid.cursor_row.saturating_sub(scroll_row) as u16;
        let cx = (laid.cursor_col as u16).min(inner.width.saturating_sub(1));
        if cy < inner.height {
            frame.set_cursor_position((inner.x + cx, inner.y + cy));
        }
    }
}

fn render_footer(frame: &mut Frame, area: Rect, state: &AppState) {
    let w = area.width as usize;

    let left = if w >= 118 {
        " /help · /settings · /new · Ctrl+T think · Ctrl+E tools · Ctrl+R effort · Ctrl+C/D exit"
    } else if w >= 88 {
        " /help · /settings · /new · Ctrl+T · Ctrl+R · Ctrl+C/D exit"
    } else if w >= 62 {
        " /help · /new · Ctrl+T · Ctrl+R · Ctrl+C exit"
    } else {
        " /help · Ctrl+C exit"
    };

    let total_toks = state.total_prompt_tokens + state.total_completion_tokens;
    let right = if let Some(tps) = state.last_tok_per_sec {
        if w >= 66 {
            format!(
                "session {} tok · {tps:.1} t/s ",
                fmt_compact_k(total_toks as u32)
            )
        } else {
            format!("{tps:.0}t/s ")
        }
    } else if total_toks > 0 {
        format!("{} tok ", fmt_compact_k(total_toks as u32))
    } else {
        "local only ".to_string()
    };

    let lw = UnicodeWidthStr::width(left);
    let rw = UnicodeWidthStr::width(right.as_str());
    let mut spans = vec![Span::styled(left, Style::default().fg(MUTED))];
    if lw + rw < w {
        spans.push(Span::raw(" ".repeat(w - lw - rw)));
        spans.push(Span::styled(right, Style::default().fg(SOFT_INK)));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_help_overlay(frame: &mut Frame, area: Rect) {
    let popup = centered_rect(area, 72, 22);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(AMBER))
        .title(Span::styled(
            " Help & Shortcuts ",
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        ))
        .title_bottom(
            Line::from(Span::styled(
                " Esc / q to close ",
                Style::default().fg(MUTED),
            ))
            .right_aligned(),
        );
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let rows = vec![
        ("Enter", "Send prompt or run slash command"),
        ("Shift+Enter / Ctrl+J", "Insert newline in composer"),
        ("Esc", "Cancel active stream/tool or close modal"),
        ("Ctrl+C", "Cancel stream · clear input · exit if empty"),
        ("Ctrl+D", "Exit when idle with empty composer"),
        ("Ctrl+T", "Fold / unfold model reasoning"),
        ("Ctrl+E / Ctrl+O", "Expand / collapse tool JSON results"),
        ("Ctrl+R", "Cycle reasoning effort (off/low/medium/xhigh)"),
        ("Ctrl+L", "New conversation (reloads config & system.md)"),
        (
            "PgUp / PgDn / Wheel",
            "Scroll transcript (End jumps to bottom)",
        ),
        ("", ""),
        (
            "/settings  /config",
            "Show NVMe config, system prompt & sampling",
        ),
        ("/new  /clear", "Start fresh conversation & reload files"),
        ("/health", "Probe live Basalt server status"),
        ("/tools", "Toggle local workspace tools on/off"),
        (
            "/reasoning <level>",
            "Set off | low | medium | high | xhigh",
        ),
        ("/quit  /exit", "Exit len"),
    ];

    let mut lines = Vec::new();
    for (k, desc) in rows {
        if k.is_empty() {
            lines.push(Line::from(""));
            continue;
        }
        lines.push(Line::from(vec![
            Span::styled(format!(" {:<21}", k), Style::default().fg(AMBER)),
            Span::styled(desc, Style::default().fg(SOFT_INK)),
        ]));
    }
    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_settings_overlay(frame: &mut Frame, area: Rect, state: &AppState) {
    let popup = centered_rect(area, 78, 24);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(TEAL))
        .title(Span::styled(
            " Settings & NVMe Paths ",
            Style::default().fg(TEAL).add_modifier(Modifier::BOLD),
        ))
        .title_bottom(
            Line::from(Span::styled(
                " Edit files on disk then run /new · Esc to close ",
                Style::default().fg(MUTED),
            ))
            .right_aligned(),
        );
    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let cfg = &state.runtime.config;
    let g = &cfg.generation;
    let w = inner.width.saturating_sub(2) as usize;
    let mut lines = Vec::new();

    let kv = [
        ("Endpoint     ", cfg.base_url.clone()),
        ("Model        ", cfg.model.clone()),
        (
            "Workspace    ",
            state.runtime.workspace.display().to_string(),
        ),
        (
            "Config TOML  ",
            state.runtime.config_path.display().to_string(),
        ),
        (
            "System MD    ",
            state.runtime.system_prompt_path.display().to_string(),
        ),
        (
            "Streaming    ",
            format!("{}  |  reasoning: {}", cfg.stream, state.reasoning_label()),
        ),
        (
            "Generation   ",
            format!(
                "max_tokens={}  temp={}  top_p={}  top_k={}",
                opt_fmt(g.max_tokens),
                opt_fmt(g.temperature),
                opt_fmt(g.top_p),
                opt_fmt(g.top_k),
            ),
        ),
        (
            "Context      ",
            format!(
                "max={}  reserve={}  policy={}",
                state.max_context,
                cfg.context.reserve_tokens,
                cfg.context.policy.as_str()
            ),
        ),
        (
            "Tools        ",
            format!(
                "enabled={}  max_rounds={}  [list_dir, read_file, search_text]",
                cfg.tools.enabled, cfg.tools.max_rounds
            ),
        ),
    ];

    for (k, v) in kv {
        let vw = w.saturating_sub(k.len() + 2).max(12);
        for (i, chunk) in wrap_plain_text(&v, vw).into_iter().enumerate() {
            if i == 0 {
                lines.push(Line::from(vec![
                    Span::styled(format!(" {k} "), Style::default().fg(AMBER)),
                    Span::styled(chunk, Style::default().fg(SOFT_INK)),
                ]));
            } else {
                lines.push(Line::from(vec![
                    Span::raw(" ".repeat(k.len() + 2)),
                    Span::styled(chunk, Style::default().fg(SOFT_INK)),
                ]));
            }
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        " Active System Prompt:",
        Style::default().fg(TEAL).add_modifier(Modifier::BOLD),
    )));
    let prompt_preview = if state.runtime.system_prompt.is_empty() {
        "(empty)".to_string()
    } else {
        state.runtime.system_prompt.clone()
    };
    for raw in prompt_preview.lines().take(5) {
        for chunk in wrap_plain_text(raw, w.saturating_sub(2)) {
            lines.push(Line::from(vec![
                Span::raw("  "),
                Span::styled(chunk, Style::default().fg(MUTED)),
            ]));
        }
    }

    frame.render_widget(Paragraph::new(lines), inner);
}

fn centered_rect(area: Rect, max_w: u16, max_h: u16) -> Rect {
    let w = area.width.saturating_sub(4).min(max_w).max(24);
    let h = area.height.saturating_sub(4).min(max_h).max(10);
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    Rect {
        x,
        y,
        width: w,
        height: h,
    }
}

fn fmt_compact_k(n: u32) -> String {
    if n >= 1000 {
        format!("{:.1}k", (n as f64) / 1000.0)
    } else {
        n.to_string()
    }
}

fn shorten_model(model: &str) -> String {
    if model.len() <= 16 {
        model.to_string()
    } else {
        format!("{}…", &model[..15])
    }
}

fn workspace_tail(path: &str, max_chars: usize) -> String {
    let count = path.chars().count();
    if count <= max_chars {
        path.to_string()
    } else {
        let tail: String = path
            .chars()
            .skip(count.saturating_sub(max_chars.saturating_sub(1)))
            .collect();
        format!("…{tail}")
    }
}

fn opt_fmt<T: std::fmt::Display>(v: Option<T>) -> String {
    match v {
        Some(x) => x.to_string(),
        None => "default".to_string(),
    }
}

fn pretty_or_raw(raw: &str) -> String {
    serde_json::from_str::<serde_json::Value>(raw)
        .and_then(|v| serde_json::to_string_pretty(&v))
        .unwrap_or_else(|_| raw.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use crate::config::{Config, ReloadOverrides, RuntimeConfig};
    use crate::session::TurnMetrics;
    use crate::tools::ToolExecution;

    fn sample_state() -> AppState {
        let rt = RuntimeConfig {
            config: Config::default(),
            config_path: PathBuf::from("/var/lib/basalt/config/len/config.toml"),
            system_prompt_path: PathBuf::from("/var/lib/basalt/config/len/system.md"),
            system_prompt: "Be concise.".to_string(),
            workspace: PathBuf::from("/var/lib/basalt/len"),
        };
        let mut s = AppState::new(rt, ReloadOverrides::default());
        s.health = HealthStatus::Ready {
            model: "qwen4-uncensored".to_string(),
            max_context: 131_072,
        };
        s.composer.insert_str("ქართული კითხვა NVMe SSD-ზე");
        s.begin_assistant_entry("ქართულად ახსენი NVMe SSD".to_string());
        s.append_reasoning("ვამოწმებ ფაილს workspace-ში.");
        s.on_tool_started(
            "call_1".to_string(),
            "read_file".to_string(),
            r#"path="manifest.txt""#.to_string(),
        );
        s.on_tool_finished(ToolExecution {
            call_id: "call_1".to_string(),
            name: "read_file".to_string(),
            args_summary: r#"path="manifest.txt""#.to_string(),
            ok: true,
            output_for_api: r#"{"ok":true,"content":"PRIMARY=ALAZANI"}"#.to_string(),
            preview: r#"1 line · "PRIMARY=ALAZANI""#.to_string(),
            duration_ms: 2,
        });
        s.append_content("**NVMe SSD** სწრაფია `PCIe` არხის გამო.");
        s.finish_assistant_ok(TurnMetrics {
            rounds: 2,
            prompt_tokens: 340,
            cached_tokens: 180,
            completion_tokens: 42,
            total_prompt_tokens_all_rounds: 620,
            total_cached_tokens_all_rounds: 180,
            total_completion_tokens_all_rounds: 60,
            tok_per_sec: Some(82.4),
            wall_ms: 910,
            max_context: 131_072,
        });
        s
    }

    #[test]
    fn renders_cleanly_across_wide_narrow_and_tiny_terminals() {
        for (w, h) in [(120u16, 36u16), (80, 24), (52, 18), (36, 12), (20, 8)] {
            let mut state = sample_state();
            let backend = TestBackend::new(w, h);
            let mut term = Terminal::new(backend).unwrap();
            term.draw(|f| draw(f, &mut state)).unwrap();
            if w >= 52 {
                let buf = term.backend().buffer();
                let mut text = String::new();
                for y in 0..h {
                    for x in 0..w {
                        text.push_str(buf[(x, y)].symbol());
                    }
                }
                assert!(text.contains("len"), "masthead should render at {w}x{h}");
                assert!(
                    text.contains("NVMe"),
                    "Georgian/NVMe content should render at {w}x{h}"
                );
            }
        }
    }

    #[test]
    fn renders_help_and_settings_overlays_without_overflow() {
        for overlay in [Overlay::Help, Overlay::Settings] {
            for (w, h) in [(100u16, 30u16), (54, 18)] {
                let mut state = sample_state();
                state.overlay = overlay;
                let backend = TestBackend::new(w, h);
                let mut term = Terminal::new(backend).unwrap();
                term.draw(|f| draw(f, &mut state)).unwrap();
            }
        }
    }
}

//! Virtualized O(log B + H) direct-to-buffer transcript renderer, stable `ScrollAnchor`,
//! logical gutter-free drag selection, and split-urgency redraw scheduling.

use std::time::{Duration, Instant};

use len_core::{ToolStatus, Turn, TurnId, TurnOutcome};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use super::markdown::{
    CodeBlockExtract, IncrementalMarkdownCache, PlainWrapStyle, RenderedMdLine, wrap_plain_text,
};
use super::sanitize::{
    sanitize_safe_sgr, sanitize_strip_ansi, sanitize_visible_single_line, sgr_to_ratatui_lines,
};
use super::theme::Theme;

/// Maximum `UiEvent` items drained in a single `try_recv` batch.
pub const MAX_EVENT_BATCH: usize = 256;

/// Throttled streaming/spinner frame interval (20ms ≈ 50 FPS).
pub const THROTTLED_REDRAW_INTERVAL: Duration = Duration::from_millis(20);

const LAZY_REWRAP_BUDGET: usize = 48;

/// Scroll anchor preserving reading position across streaming growth and terminal resize.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScrollAnchor {
    #[default]
    Bottom,
    Pinned {
        block_id: u64,
        byte_offset: usize,
        screen_row: u16,
    },
}

/// Logical coordinate inside the unwrapped-gutter transcript text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TextCoord {
    pub block_idx: usize,
    pub line_idx: usize,
    pub col: usize,
}

/// Active mouse drag selection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectionState {
    pub anchor: TextCoord,
    pub head: TextCoord,
    pub dragging: bool,
}

impl SelectionState {
    #[must_use]
    pub fn normalized(&self) -> (TextCoord, TextCoord) {
        if self.anchor <= self.head {
            (self.anchor, self.head)
        } else {
            (self.head, self.anchor)
        }
    }
}

/// Logical block payload in the virtualized transcript.
#[derive(Debug, Clone)]
pub enum BlockPayload {
    UserPrompt {
        turn_id: TurnId,
        text: String,
    },
    Reasoning {
        expanded: bool,
        turn_id: TurnId,
        text: String,
    },
    AssistantMarkdown {
        turn_id: TurnId,
        raw: String,
        finalized: bool,
        cache: IncrementalMarkdownCache,
        code_base: usize,
    },
    ToolCall {
        round_index: usize,
        turn_id: TurnId,
        call_id: String,
        name: String,
        args_summary: String,
        status: ToolStatus,
        preview: Option<String>,
        body: Option<String>,
        duration_ms: Option<u64>,
        expanded: bool,
    },
    SystemNotice {
        is_error: bool,
        text: String,
    },
    CompactionBanner {
        dropped_turns: usize,
        stubbed_tool_outputs: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exploration {
    Separate,
    Heading(usize),
    Hidden(usize),
}

#[derive(Debug, Clone)]
pub struct TranscriptBlock {
    pub id: u64,
    pub payload: BlockPayload,
    exploration: Exploration,
    cached_width: u16,
    cached_lines: Vec<RenderedMdLine>,
    estimated_lines: usize,
    dirty: bool,
}

impl TranscriptBlock {
    fn new(id: u64, payload: BlockPayload) -> Self {
        let est = estimate_payload_lines(&payload, 80);
        Self {
            id,
            payload,
            exploration: Exploration::Separate,
            cached_width: 0,
            cached_lines: Vec::new(),
            estimated_lines: est,
            dirty: true,
        }
    }

    #[must_use]
    pub fn line_count(&self) -> usize {
        if self.dirty {
            match self.exploration {
                Exploration::Heading(_) => 1,
                Exploration::Hidden(_) => 0,
                Exploration::Separate => self.estimated_lines,
            }
        } else {
            self.cached_lines.len()
        }
    }

    fn ensure_wrapped(&mut self, width: u16, theme: &Theme, show_thinking: bool) {
        if !self.dirty && self.cached_width == width {
            return;
        }
        let lines = match self.exploration {
            Exploration::Separate => render_payload(&mut self.payload, width, theme, show_thinking),
            Exploration::Hidden(_) => Vec::new(),
            Exploration::Heading(n) => {
                let text = format!("Explored · {n} reads · Ctrl+T");
                let mut row = blank_line(0);
                row.line = Line::styled(format!("✓ {text}"), theme.tool_success);
                row.copyable_text = text;
                row.gutter_cols = 2;
                vec![row]
            }
        };
        self.cached_lines = lines;
        self.cached_width = width;
        self.estimated_lines = self.cached_lines.len();
        self.dirty = false;
    }
}

fn estimate_payload_lines(payload: &BlockPayload, width: u16) -> usize {
    let w = usize::from(width.max(16));
    let count_text = |s: &str| -> usize {
        if s.is_empty() {
            return 1;
        }
        s.lines()
            .map(|l| l.len().div_ceil(w).max(1))
            .sum::<usize>()
            .max(1)
    };
    match payload {
        BlockPayload::UserPrompt { text, .. } => count_text(text) + 1,
        BlockPayload::Reasoning { text, expanded, .. } => {
            if *expanded {
                count_text(text) + 2
            } else {
                1
            }
        }
        BlockPayload::AssistantMarkdown { raw, .. } => count_text(raw) + 1,
        BlockPayload::ToolCall {
            preview,
            body,
            expanded,
            ..
        } => {
            if *expanded {
                1 + body.as_deref().map_or(0, count_text)
            } else {
                1 + usize::from(preview.is_some())
            }
        }
        BlockPayload::SystemNotice { text, .. } => count_text(text),
        BlockPayload::CompactionBanner { .. } => 1,
    }
}

fn render_payload(
    payload: &mut BlockPayload,
    width: u16,
    theme: &Theme,
    show_thinking: bool,
) -> Vec<RenderedMdLine> {
    let w = usize::from(width.max(12));
    let mut lines = match payload {
        BlockPayload::UserPrompt { text, .. } => {
            let clean = sanitize_strip_ansi(text);
            let mut lines = wrap_plain_text(
                &clean,
                w,
                PlainWrapStyle {
                    first_prefix: "› ",
                    cont_prefix: "  ",
                    prefix_style: theme.user_prefix,
                    body_style: theme.user_body,
                    gutter_cols: 2,
                    byte_offset: 0,
                },
            );
            let end_off = lines.last().map_or(clean.len(), |l| l.byte_offset);
            lines.push(blank_line(end_off));
            lines
        }
        BlockPayload::Reasoning { text, expanded, .. } => {
            if !show_thinking || text.trim().is_empty() {
                return Vec::new();
            }
            let clean = sanitize_strip_ansi(text);
            if clean.trim().is_empty() {
                return Vec::new();
            }
            let label = if *expanded {
                "┆ thinking · Ctrl+O fold"
            } else {
                "┆ thinking · Ctrl+O show"
            };
            let mut lines = vec![RenderedMdLine {
                line: Line::from(Span::styled(label, theme.reasoning_prefix)),
                copyable_text: String::new(),
                gutter_cols: label.width() as u16,
                hard_break: true,
                byte_offset: 0,
                copy_badge: None,
            }];
            if !*expanded {
                return lines;
            }
            lines.extend(wrap_plain_text(
                &clean,
                w,
                PlainWrapStyle {
                    first_prefix: "┆ ",
                    cont_prefix: "┆ ",
                    prefix_style: theme.reasoning_prefix,
                    body_style: theme.reasoning_body,
                    gutter_cols: 2,
                    byte_offset: 1,
                },
            ));
            let end_off = lines.last().map_or(clean.len(), |l| l.byte_offset);
            lines.push(blank_line(end_off));
            lines
        }
        BlockPayload::AssistantMarkdown {
            raw,
            finalized,
            cache,
            code_base,
            ..
        } => {
            if raw.trim().is_empty() {
                return Vec::new();
            }
            cache.update(raw, *finalized);
            let mut lines = cache.render_with_base(width, theme, *code_base);
            let end_off = lines.last().map_or(raw.len(), |l| l.byte_offset);
            lines.push(blank_line(end_off));
            lines
        }
        BlockPayload::ToolCall {
            name,
            args_summary,
            status,
            preview,
            body,
            duration_ms,
            expanded,
            ..
        } => {
            let show_body = *expanded;
            let (badge, badge_style) = match status {
                ToolStatus::Pending => ("○ queued", theme.tool_header),
                ToolStatus::Running => ("◐ running", theme.tool_header),
                ToolStatus::Succeeded => ("✓", theme.tool_success),
                ToolStatus::Failed => ("✗ failed", theme.tool_error),
                ToolStatus::Rejected => ("✗ denied", theme.tool_error),
                ToolStatus::Cancelled => ("⊘ cancelled", theme.tool_cancelled),
            };
            let clean_name = sanitize_visible_single_line(name);
            let clean_args = sanitize_visible_single_line(args_summary);
            let dur_str = duration_ms.map_or_else(String::new, |ms| format!(" ({ms}ms)"));
            let header_copy = if clean_args.is_empty() {
                format!("{clean_name}{dur_str}")
            } else {
                format!("{clean_name} {clean_args}{dur_str}")
            };
            let gutter_cols = UnicodeWidthStr::width(badge) + 1;
            let fixed = gutter_cols + UnicodeWidthStr::width(clean_name.as_str()) + dur_str.len();
            let truncated_args = truncate_cols(&clean_args, w.saturating_sub(fixed + 1));
            let mut lines = vec![RenderedMdLine {
                line: Line::from(vec![
                    Span::styled(format!("{badge} "), badge_style),
                    Span::styled(clean_name, theme.tool_header),
                    if truncated_args.is_empty() {
                        Span::raw("")
                    } else {
                        Span::styled(format!(" {truncated_args}"), theme.tool_args)
                    },
                    if dur_str.is_empty() {
                        Span::raw("")
                    } else {
                        Span::styled(dur_str, theme.muted)
                    },
                ]),
                copyable_text: header_copy,
                gutter_cols: gutter_cols as u16,
                hard_break: true,
                byte_offset: 0,
                copy_badge: None,
            }];

            if name == "check_invariants" && *status == ToolStatus::Succeeded {
                let report = body
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
                let outcomes = report
                    .as_ref()
                    .filter(|r| r["ok"] == true)
                    .and_then(|r| r["outcomes"].as_array());
                let (label, style) = match outcomes {
                    Some(rows) if rows.iter().any(|r| r["passed"] == false) => {
                        ("✗ invariants failed", theme.tool_error)
                    }
                    Some(rows) if !rows.is_empty() && rows.iter().all(|r| r["passed"] == true) => {
                        ("✓ invariants passed", theme.tool_success)
                    }
                    _ => ("? invariants unknown", theme.notice),
                };
                let mut row = blank_line(1);
                row.line = Line::styled(label, style);
                row.copyable_text = label.to_string();
                lines.push(row);
            }
            if show_body {
                if let Some(full) = body
                    && !full.trim().is_empty()
                {
                    let sgr_lines = sgr_to_ratatui_lines(full, theme.assistant_body);
                    let truncated = sgr_lines.len() > 200;
                    let mut offset = lines.len();
                    for l in sgr_lines.into_iter().take(200) {
                        let copy_t: String = l.spans.iter().map(|s| s.content.as_ref()).collect();
                        let start = offset;
                        offset += copy_t.len() + 1;
                        if l.width() + 4 > w {
                            lines.extend(wrap_plain_text(
                                &copy_t,
                                w,
                                PlainWrapStyle {
                                    first_prefix: "  │ ",
                                    cont_prefix: "  │ ",
                                    prefix_style: theme.md_code_border,
                                    body_style: theme.assistant_body,
                                    gutter_cols: 4,
                                    byte_offset: start,
                                },
                            ));
                            continue;
                        }
                        let mut spans =
                            vec![Span::styled("  │ ".to_string(), theme.md_code_border)];
                        spans.extend(l.spans);
                        lines.push(RenderedMdLine {
                            line: Line::from(spans),
                            copyable_text: copy_t,
                            gutter_cols: 4,
                            hard_break: true,
                            byte_offset: start,
                            copy_badge: None,
                        });
                    }
                    if truncated {
                        let mut hint = blank_line(offset);
                        hint.line = Line::styled("  … Ctrl+P for full transcript", theme.notice);
                        lines.push(hint);
                    }
                } else if let Some(prev) = preview {
                    let clean_prev = sanitize_strip_ansi(prev);
                    lines.extend(wrap_plain_text(
                        &clean_prev,
                        w,
                        PlainWrapStyle {
                            first_prefix: "  └ ",
                            cont_prefix: "    ",
                            prefix_style: theme.muted,
                            body_style: badge_style,
                            gutter_cols: 4,
                            byte_offset: 1,
                        },
                    ));
                }
            } else if let Some(prev) = preview
                && *status != ToolStatus::Succeeded
                && !prev.trim().is_empty()
            {
                let clean_prev = sanitize_visible_single_line(prev);
                let short = truncate_cols(&clean_prev, w.saturating_sub(6));
                lines.push(RenderedMdLine {
                    line: Line::from(vec![
                        Span::styled("  └ ".to_string(), theme.muted),
                        Span::styled(short.clone(), badge_style),
                    ]),
                    copyable_text: clean_prev,
                    gutter_cols: 4,
                    hard_break: true,
                    byte_offset: 1,
                    copy_badge: None,
                });
            }
            lines
        }
        BlockPayload::SystemNotice { is_error, text } => {
            let clean = sanitize_strip_ansi(text);
            let style = if *is_error { theme.error } else { theme.notice };
            let prefix = if *is_error { "! " } else { "• " };
            let mut lines = wrap_plain_text(
                &clean,
                w,
                PlainWrapStyle {
                    first_prefix: prefix,
                    cont_prefix: "  ",
                    prefix_style: style,
                    body_style: style,
                    gutter_cols: 2,
                    byte_offset: 0,
                },
            );
            let end_off = lines.last().map_or(clean.len(), |l| l.byte_offset);
            lines.push(blank_line(end_off));
            lines
        }
        BlockPayload::CompactionBanner {
            dropped_turns,
            stubbed_tool_outputs,
        } => {
            let msg = format!(
                "── context compacted ({dropped_turns} turn(s) archived, {stubbed_tool_outputs} tool output(s) stubbed) ──"
            );
            vec![
                RenderedMdLine {
                    line: Line::from(Span::styled(msg.clone(), theme.muted)),
                    copyable_text: msg,
                    gutter_cols: 0,
                    hard_break: true,
                    byte_offset: 0,
                    copy_badge: None,
                },
                blank_line(0),
            ]
        }
    };
    let mut prev_off = 0usize;
    for line in &mut lines {
        if line.byte_offset < prev_off {
            line.byte_offset = prev_off;
        }
        prev_off = line.byte_offset;
    }
    lines
}

fn blank_line(byte_offset: usize) -> RenderedMdLine {
    RenderedMdLine {
        line: Line::default(),
        copyable_text: String::new(),
        gutter_cols: 0,
        hard_break: true,
        byte_offset,
        copy_badge: None,
    }
}

pub(super) fn truncate_cols(s: &str, max_cols: usize) -> String {
    if max_cols == 0 {
        return String::new();
    }
    if UnicodeWidthStr::width(s) <= max_cols {
        return s.to_string();
    }
    let mut out = String::new();
    let mut w = 0usize;
    let limit = max_cols.saturating_sub(1);
    for g in s.graphemes(true) {
        let gw = UnicodeWidthStr::width(g);
        if w + gw > limit {
            break;
        }
        out.push_str(g);
        w += gw;
    }
    out.push('…');
    out
}

/// Virtualized transcript state with prefix-sum line offsets, `ScrollAnchor`, and drag selection.
#[derive(Debug)]
pub struct TranscriptState {
    blocks: Vec<TranscriptBlock>,
    block_line_offsets: Vec<usize>,
    next_block_id: u64,
    last_width: u16,
    show_thinking: bool,
    expand_tools: bool,
    total_code_blocks: usize,
    pub scroll_anchor: ScrollAnchor,
    pub selection: Option<SelectionState>,
    last_render_area: Rect,
    last_scroll_top: usize,
}

impl TranscriptState {
    #[must_use]
    pub fn new(show_thinking: bool, expand_tools: bool) -> Self {
        Self {
            blocks: Vec::new(),
            block_line_offsets: vec![0],
            next_block_id: 1,
            last_width: 0,
            show_thinking,
            expand_tools,
            total_code_blocks: 0,
            scroll_anchor: ScrollAnchor::Bottom,
            selection: None,
            last_render_area: Rect::ZERO,
            last_scroll_top: 0,
        }
    }

    pub fn clear(&mut self) {
        self.blocks.clear();
        self.block_line_offsets = vec![0];
        self.total_code_blocks = 0;
        self.scroll_anchor = ScrollAnchor::Bottom;
        self.selection = None;
        self.last_scroll_top = 0;
        self.last_render_area = Rect::ZERO;
    }

    #[must_use]
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    #[must_use]
    pub fn total_lines(&self) -> usize {
        *self.block_line_offsets.last().unwrap_or(&0)
    }

    #[must_use]
    pub fn block_line_offsets(&self) -> &[usize] {
        &self.block_line_offsets
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_block_id;
        self.next_block_id += 1;
        id
    }

    fn push_block(&mut self, payload: BlockPayload) -> usize {
        let id = self.alloc_id();
        let block = TranscriptBlock::new(id, payload);
        let prev = *self.block_line_offsets.last().unwrap_or(&0);
        let next = prev + block.line_count();
        self.blocks.push(block);
        self.block_line_offsets.push(next);
        self.blocks.len() - 1
    }

    pub fn push_user_prompt(&mut self, turn_id: TurnId, prompt: &str) {
        self.push_block(BlockPayload::UserPrompt {
            turn_id,
            text: prompt.to_string(),
        });
    }

    pub fn append_reasoning_delta(&mut self, turn_id: TurnId, delta: &str) {
        if delta.is_empty() {
            return;
        }
        if let Some(last) = self.blocks.last_mut()
            && let BlockPayload::Reasoning {
                turn_id: tid, text, ..
            } = &mut last.payload
            && *tid == turn_id
        {
            text.push_str(delta);
            last.dirty = true;
            last.estimated_lines = estimate_payload_lines(&last.payload, self.last_width.max(80));
            return;
        }
        let expanded = self
            .blocks
            .iter()
            .rev()
            .find_map(|b| match b.payload {
                BlockPayload::Reasoning {
                    turn_id: tid,
                    expanded,
                    ..
                } if tid == turn_id => Some(expanded),
                BlockPayload::UserPrompt { .. } => Some(false),
                _ => None,
            })
            .unwrap_or(false);
        self.push_block(BlockPayload::Reasoning {
            expanded,
            turn_id,
            text: delta.to_string(),
        });
    }

    pub fn append_content_delta(&mut self, turn_id: TurnId, delta: &str) {
        if delta.is_empty() {
            return;
        }
        if let Some(last) = self.blocks.last_mut()
            && let BlockPayload::AssistantMarkdown {
                turn_id: tid,
                raw,
                finalized,
                ..
            } = &mut last.payload
            && *tid == turn_id
            && !*finalized
        {
            raw.push_str(delta);
            last.dirty = true;
            last.estimated_lines = estimate_payload_lines(&last.payload, self.last_width.max(80));
            return;
        }
        self.push_block(BlockPayload::AssistantMarkdown {
            turn_id,
            raw: delta.to_string(),
            finalized: false,
            cache: IncrementalMarkdownCache::new(),
            code_base: self.total_code_blocks,
        });
    }

    pub fn toggle_thinking(&mut self) {
        if self.show_thinking {
            self.toggle_detail(true);
        }
    }

    /// Toggle only the tool group being read. Keep the wire transcript, scroll
    /// anchor and the initial preference for future turns untouched.
    pub fn toggle_tools(&mut self) {
        self.toggle_detail(false);
    }

    fn toggle_detail(&mut self, thinking: bool) {
        let anchor = match self.scroll_anchor {
            ScrollAnchor::Pinned { block_id, .. } => {
                self.blocks.partition_point(|b| b.id < block_id)
            }
            ScrollAnchor::Bottom => self.blocks.len().saturating_sub(1),
        };
        // A turn's answer can be visible while its thinking is above the viewport.
        let height = usize::from(self.last_render_area.height);
        let mut visible_turns = Vec::new();
        if thinking && height > 0 {
            let top = self.resolved_scroll_top(height);
            let first = self
                .block_line_offsets
                .partition_point(|&y| y <= top)
                .saturating_sub(1);
            let end = self
                .block_line_offsets
                .partition_point(|&y| y < top + height)
                .min(self.blocks.len());
            for b in &self.blocks[first..end] {
                match b.payload {
                    BlockPayload::UserPrompt { turn_id, .. }
                    | BlockPayload::AssistantMarkdown { turn_id, .. }
                    | BlockPayload::Reasoning { turn_id, .. }
                    | BlockPayload::ToolCall { turn_id, .. } => visible_turns.push(turn_id),
                    _ => {}
                }
            }
            visible_turns.dedup();
        }
        let detail = |b: &TranscriptBlock| match &b.payload {
            BlockPayload::ToolCall {
                turn_id, expanded, ..
            } if !thinking => Some((*turn_id, *expanded)),
            BlockPayload::Reasoning {
                turn_id,
                expanded,
                text,
            } if thinking && !text.trim().is_empty() => Some((*turn_id, *expanded)),
            _ => None,
        };
        let Some((_, target, open)) = self
            .blocks
            .iter()
            .enumerate()
            .filter_map(|(idx, b)| {
                let (id, expanded) = detail(b)?;
                if thinking && height > 0 && !visible_turns.contains(&id) {
                    return None;
                }
                Some((idx.abs_diff(anchor), id, !expanded))
            })
            .min_by_key(|v| v.0)
        else {
            return;
        };
        if let Some(sel) = self.selection {
            let (start, end) = sel.normalized();
            if self.blocks.iter().enumerate().any(|(i, b)| {
                (start.block_idx..=end.block_idx).contains(&i)
                    && detail(b).is_some_and(|(id, _)| id == target)
            }) {
                return;
            }
        }
        let mut start = self.blocks.len();
        let mut end = 0;
        for (i, block) in self.blocks.iter_mut().enumerate() {
            if detail(block).is_some_and(|(id, _)| id == target) {
                start = start.min(i);
                end = i + 1;
                match &mut block.payload {
                    BlockPayload::Reasoning { expanded, .. }
                    | BlockPayload::ToolCall { expanded, .. } => *expanded = open,
                    _ => unreachable!(),
                }
                block.dirty = true;
            }
        }
        if !thinking {
            self.regroup(start, end);
        }
    }

    // Keep canonical calls in place, including their IDs and all available output.
    fn regroup(&mut self, mut start: usize, limit: usize) {
        let key = |b: &TranscriptBlock| match &b.payload {
            BlockPayload::ToolCall {
                turn_id,
                round_index,
                status: ToolStatus::Succeeded,
                expanded: false,
                name,
                ..
            } if matches!(name.as_str(), "list_dir" | "glob" | "grep" | "read_file") => {
                Some((*turn_id, *round_index))
            }
            _ => None,
        };
        while start < limit {
            let mut end = start + 1;
            if let Some(group) = key(&self.blocks[start]) {
                while end < limit && key(&self.blocks[end]) == Some(group) {
                    end += 1;
                }
            }
            let selected = self.selection.is_some_and(|s| {
                let (a, b) = s.normalized();
                a.block_idx < end && b.block_idx >= start
            });
            for (offset, block) in self.blocks[start..end].iter_mut().enumerate() {
                if selected {
                    continue;
                }
                let view = if end - start == 1 {
                    Exploration::Separate
                } else if offset == 0 {
                    Exploration::Heading(end - start)
                } else {
                    Exploration::Hidden(start)
                };
                if block.exploration != view {
                    block.exploration = view;
                    block.dirty = true;
                }
            }
            start = end;
        }
    }

    pub fn push_tool_started(
        &mut self,
        turn_id: TurnId,
        call_id: &str,
        name: &str,
        raw_arguments: &str,
    ) {
        self.push_round_tool(turn_id, 1, call_id, name, raw_arguments);
    }

    pub(super) fn push_round_tool(
        &mut self,
        turn_id: TurnId,
        round_index: usize,
        call_id: &str,
        name: &str,
        raw_arguments: &str,
    ) {
        // Seal any open assistant markdown block before tool output.
        self.finalize_turn_markdown(turn_id);
        let summary = summarize_tool_args(raw_arguments);
        let expanded = self
            .blocks
            .iter()
            .rev()
            .find_map(|block| match block.payload {
                BlockPayload::ToolCall {
                    turn_id: tid,
                    expanded,
                    ..
                } if tid == turn_id => Some(expanded),
                BlockPayload::UserPrompt { .. } => Some(self.expand_tools),
                _ => None,
            })
            .unwrap_or(self.expand_tools);
        self.push_block(BlockPayload::ToolCall {
            round_index,
            turn_id,
            call_id: call_id.to_string(),
            name: name.to_string(),
            args_summary: summary,
            status: ToolStatus::Running,
            preview: None,
            body: None,
            duration_ms: None,
            expanded,
        });
    }

    pub fn finish_tool_call(
        &mut self,
        turn_id: TurnId,
        call_id: &str,
        outcome: ToolStatus,
        preview: Option<String>,
        body: Option<String>,
        duration_ms: u64,
    ) {
        for (i, block) in self.blocks.iter_mut().enumerate().rev() {
            if let BlockPayload::ToolCall {
                turn_id: tid,
                call_id: cid,
                status,
                preview: prev_slot,
                body: body_slot,
                duration_ms: dur_slot,
                ..
            } = &mut block.payload
                && *tid == turn_id
                && cid == call_id
            {
                *status = outcome;
                *prev_slot = preview;
                *body_slot = body;
                *dur_slot = Some(duration_ms);
                block.dirty = true;
                block.estimated_lines =
                    estimate_payload_lines(&block.payload, self.last_width.max(80));
                let same_turn = |b: &TranscriptBlock| matches!(b.payload,BlockPayload::ToolCall {turn_id:tid,..} if tid==turn_id);
                let mut start = i;
                let mut end = i + 1;
                while start > 0 && same_turn(&self.blocks[start - 1]) {
                    start -= 1;
                }
                while end < self.blocks.len() && same_turn(&self.blocks[end]) {
                    end += 1;
                }
                self.regroup(start, end);
                return;
            }
        }
    }

    pub fn finalize_turn_markdown(&mut self, turn_id: TurnId) {
        let mut added_codes = 0usize;
        for block in self.blocks.iter_mut().rev() {
            if let BlockPayload::AssistantMarkdown {
                turn_id: tid,
                raw,
                finalized,
                cache,
                code_base,
            } = &mut block.payload
            {
                if *tid != turn_id {
                    break;
                }
                if !*finalized {
                    *finalized = true;
                    *code_base = self.total_code_blocks + added_codes;
                    cache.update(raw, true);
                    let cnt = cache.code_count();
                    added_codes += cnt;
                    block.dirty = true;
                }
            }
        }
        self.total_code_blocks += added_codes;
    }

    pub fn finish_turn(
        &mut self,
        turn_id: TurnId,
        outcome: TurnOutcome,
        detail: Option<&str>,
        retained_turn: Option<&Turn>,
    ) {
        if let Some(turn) = retained_turn {
            self.finalize_turn_markdown(turn_id);
            for block in &mut self.blocks {
                if let BlockPayload::ToolCall {
                    turn_id: tid,
                    call_id,
                    status,
                    preview,
                    body,
                    duration_ms,
                    ..
                } = &mut block.payload
                    && *tid == turn_id
                    && !status.is_terminal()
                {
                    if let Some(rec) = turn
                        .rounds
                        .iter()
                        .flat_map(|r| r.tools.iter())
                        .find(|rec| rec.invocation.call_id == *call_id)
                    {
                        *status = if rec.status.is_terminal() {
                            rec.status
                        } else if outcome == TurnOutcome::Cancelled {
                            ToolStatus::Cancelled
                        } else {
                            rec.status
                        };
                        if preview.is_none() {
                            *preview = rec.preview.clone();
                        }
                        if body.is_none() {
                            *body = rec.output_for_api.clone();
                        }
                        if duration_ms.is_none() {
                            *duration_ms = rec.duration_ms;
                        }
                        block.dirty = true;
                        block.estimated_lines =
                            estimate_payload_lines(&block.payload, self.last_width.max(80));
                    } else if outcome == TurnOutcome::Cancelled {
                        *status = ToolStatus::Cancelled;
                        block.dirty = true;
                        block.estimated_lines =
                            estimate_payload_lines(&block.payload, self.last_width.max(80));
                    }
                }
            }
            self.regroup(0, self.blocks.len());
            self.rebuild_offsets_only();
        } else {
            // Round-1 abort rolled back this turn cleanly.
            self.blocks.retain(|b| match &b.payload {
                BlockPayload::UserPrompt { turn_id: tid, .. }
                | BlockPayload::Reasoning { turn_id: tid, .. }
                | BlockPayload::AssistantMarkdown { turn_id: tid, .. }
                | BlockPayload::ToolCall { turn_id: tid, .. } => *tid != turn_id,
                _ => true,
            });
            self.recompute_code_bases();
            self.rebuild_offsets_only();
        }
        if let Some(msg) = detail
            && !msg.trim().is_empty()
        {
            let is_err = matches!(
                outcome,
                TurnOutcome::ProviderError | TurnOutcome::ContextOverflow
            );
            self.push_notice(msg, is_err);
        }
    }

    pub fn push_notice(&mut self, text: &str, is_error: bool) {
        self.push_block(BlockPayload::SystemNotice {
            is_error,
            text: text.to_string(),
        });
    }

    pub fn push_compaction_banner(&mut self, dropped_turns: usize, stubbed_tool_outputs: usize) {
        self.push_block(BlockPayload::CompactionBanner {
            dropped_turns,
            stubbed_tool_outputs,
        });
    }

    /// Hydrate full transcript state from persisted `Turn`s (on `--resume` or `/sessions` open).
    pub fn hydrate_turns(&mut self, turns: &[Turn], compacted_summary: Option<&str>) {
        self.clear();
        if let Some(summary) = compacted_summary
            && !summary.trim().is_empty()
        {
            self.push_notice(&format!("[Compacted history]\n{summary}"), false);
        }
        for turn in turns {
            self.push_user_prompt(turn.id, &turn.user_prompt);
            for round in &turn.rounds {
                if !round.reasoning.trim().is_empty() {
                    self.push_block(BlockPayload::Reasoning {
                        expanded: false,
                        turn_id: turn.id,
                        text: round.reasoning.clone(),
                    });
                }
                if !round.content.trim().is_empty() {
                    let mut cache = IncrementalMarkdownCache::new();
                    cache.update(&round.content, true);
                    let cnt = cache.code_count();
                    let code_base = self.total_code_blocks;
                    self.total_code_blocks += cnt;
                    self.push_block(BlockPayload::AssistantMarkdown {
                        turn_id: turn.id,
                        raw: round.content.clone(),
                        finalized: true,
                        cache,
                        code_base,
                    });
                }
                for rec in &round.tools {
                    self.push_block(BlockPayload::ToolCall {
                        round_index: round.round_index,
                        turn_id: turn.id,
                        call_id: rec.invocation.call_id.clone(),
                        name: rec.invocation.name.clone(),
                        args_summary: rec.args_summary.clone(),
                        status: if rec.error_code.as_deref() == Some("approval_denied") {
                            ToolStatus::Rejected
                        } else {
                            rec.status
                        },
                        preview: rec.preview.clone(),
                        body: rec.output_for_api.clone(),
                        duration_ms: rec.duration_ms,
                        expanded: self.expand_tools,
                    });
                }
            }
            if let Some(detail) = &turn.outcome_detail
                && !detail.trim().is_empty()
            {
                let is_err = matches!(
                    turn.outcome,
                    Some(TurnOutcome::ProviderError | TurnOutcome::ContextOverflow)
                );
                self.push_notice(detail, is_err);
            }
        }
        self.regroup(0, self.blocks.len());
        self.scroll_anchor = ScrollAnchor::Bottom;
    }

    fn recompute_code_bases(&mut self) {
        let mut base = 0usize;
        for b in &mut self.blocks {
            if let BlockPayload::AssistantMarkdown {
                cache,
                code_base,
                raw,
                finalized,
                ..
            } = &mut b.payload
            {
                *code_base = base;
                if *finalized {
                    cache.update(raw, true);
                }
                let cnt = cache.code_count();
                base += cnt;
                b.dirty = true;
            }
        }
        self.total_code_blocks = base;
    }

    fn rebuild_offsets_only(&mut self) {
        self.block_line_offsets.clear();
        self.block_line_offsets.push(0);
        let mut acc = 0usize;
        for b in &self.blocks {
            acc += b.line_count();
            self.block_line_offsets.push(acc);
        }
    }

    /// Re-wrap visible + anchor blocks at `width` and lazily refresh up to `LAZY_REWRAP_BUDGET`
    /// off-screen dirty blocks so resize stays responsive even on huge transcripts.
    pub fn ensure_wrapped_for_viewport(&mut self, width: u16, viewport_h: usize, theme: &Theme) {
        let width = width.max(12);
        // Selection coordinates are visual rows. Project endpoints through
        // the text's display columns before replacing the old wrapped lines.
        if self.last_width != width
            && let Some(sel) = &mut self.selection
        {
            let offsets = [sel.anchor, sel.head].map(|coord| {
                self.blocks.get(coord.block_idx).map(|block| {
                    coord.col
                        + block
                            .cached_lines
                            .iter()
                            .take(coord.line_idx)
                            .map(|l| {
                                UnicodeWidthStr::width(l.copyable_text.as_str())
                                    + usize::from(l.hard_break)
                            })
                            .sum::<usize>()
                })
            });
            for (coord, offset) in [&mut sel.anchor, &mut sel.head].into_iter().zip(offsets) {
                let Some(mut remaining) = offset else {
                    continue;
                };
                let block = &mut self.blocks[coord.block_idx];
                block.ensure_wrapped(width, theme, self.show_thinking);
                for (idx, line) in block.cached_lines.iter().enumerate() {
                    let cols = UnicodeWidthStr::width(line.copyable_text.as_str());
                    coord.line_idx = idx;
                    coord.col = remaining.min(cols);
                    if remaining <= cols {
                        break;
                    }
                    remaining -= cols + usize::from(line.hard_break);
                }
            }
        }
        if self.last_width != width {
            self.last_width = width;
            for b in &mut self.blocks {
                b.dirty = true;
                b.estimated_lines = estimate_payload_lines(&b.payload, width);
            }
            self.rebuild_offsets_only();
        }

        if self.blocks.is_empty() {
            self.block_line_offsets = vec![0];
            return;
        }

        // First wrap anchor neighborhood
        let anchor_block_idx = match self.scroll_anchor {
            ScrollAnchor::Bottom => self.blocks.len().saturating_sub(1),
            ScrollAnchor::Pinned { block_id, .. } => {
                let idx = self.blocks.partition_point(|b| b.id < block_id);
                idx.min(self.blocks.len().saturating_sub(1))
            }
        };

        let anchor_block_idx = match self.blocks[anchor_block_idx].exploration {
            Exploration::Hidden(start) => start,
            _ => anchor_block_idx,
        };
        // Ensure anchor block and surrounding window covering ~3 viewports are wrapped.
        let win_blocks = viewport_h.max(16);
        let start = anchor_block_idx.saturating_sub(win_blocks);
        let end = (anchor_block_idx + win_blocks + 1).min(self.blocks.len());
        for b in &mut self.blocks[start..end] {
            b.ensure_wrapped(width, theme, self.show_thinking);
        }

        // Lazily wrap a bounded batch of any remaining off-screen dirty blocks.
        let mut lazy_done = 0usize;
        for b in &mut self.blocks {
            if b.dirty {
                b.ensure_wrapped(width, theme, self.show_thinking);
                lazy_done += 1;
                if lazy_done >= LAZY_REWRAP_BUDGET {
                    break;
                }
            }
        }

        // Recompute global code block numbering across any streaming/updated markdown blocks.
        let mut running_code_base = 0usize;
        for b in &mut self.blocks {
            let needs_rewrap = match &mut b.payload {
                BlockPayload::AssistantMarkdown { code_base, .. }
                    if *code_base != running_code_base =>
                {
                    *code_base = running_code_base;
                    b.dirty = true;
                    true
                }
                _ => false,
            };
            if needs_rewrap {
                b.ensure_wrapped(width, theme, self.show_thinking);
            }
            if let BlockPayload::AssistantMarkdown { cache, .. } = &b.payload {
                running_code_base += cache.code_count();
            }
        }
        self.total_code_blocks = running_code_base;
        self.rebuild_offsets_only();

        // Ensure the actual visible slice for the resolved scroll_top is 100% wrapped cleanly.
        let scroll_top = self.resolved_scroll_top(viewport_h);
        let vis_start = self
            .block_line_offsets
            .partition_point(|&off| off <= scroll_top)
            .saturating_sub(1);
        let mut covered = 0usize;
        let mut i = vis_start;
        while i < self.blocks.len() && covered < viewport_h + 4 {
            if self.blocks[i].dirty {
                self.blocks[i].ensure_wrapped(width, theme, self.show_thinking);
            }
            covered += self.blocks[i].line_count();
            i += 1;
        }
        self.rebuild_offsets_only();
    }

    #[must_use]
    pub fn resolved_scroll_top(&self, viewport_h: usize) -> usize {
        let total = self.total_lines();
        let max_scroll = total.saturating_sub(viewport_h);
        match self.scroll_anchor {
            ScrollAnchor::Bottom => max_scroll,
            ScrollAnchor::Pinned {
                block_id,
                byte_offset,
                screen_row,
            } => {
                if self.blocks.is_empty() {
                    return 0;
                }
                let b_idx = self
                    .blocks
                    .partition_point(|b| b.id < block_id)
                    .min(self.blocks.len() - 1);
                let b_idx = match self.blocks[b_idx].exploration {
                    Exploration::Hidden(start) => start,
                    _ => b_idx,
                };
                let block = &self.blocks[b_idx];
                let local_line = if !block.dirty && !block.cached_lines.is_empty() {
                    let pos = block
                        .cached_lines
                        .partition_point(|l| l.byte_offset < byte_offset);
                    if block
                        .cached_lines
                        .get(pos)
                        .is_some_and(|l| l.byte_offset == byte_offset)
                    {
                        pos
                    } else {
                        pos.saturating_sub(1)
                    }
                } else {
                    0
                };
                let global = self.block_line_offsets[b_idx] + local_line;
                global.saturating_sub(screen_row as usize).min(max_scroll)
            }
        }
    }

    /// Scroll by `delta` lines (`< 0` up, `> 0` down), maintaining [`ScrollAnchor`].
    pub fn scroll_lines(&mut self, delta: isize, area: Rect, theme: &Theme) {
        let viewport_h = usize::from(area.height.max(1));
        self.ensure_wrapped_for_viewport(area.width, viewport_h, theme);
        let total = self.total_lines();
        let max_scroll = total.saturating_sub(viewport_h);
        let cur = self.resolved_scroll_top(viewport_h);

        let next = if delta < 0 {
            cur.saturating_sub(delta.unsigned_abs())
        } else {
            cur.saturating_add(delta as usize).min(max_scroll)
        };

        if next >= max_scroll || self.blocks.is_empty() {
            self.scroll_anchor = ScrollAnchor::Bottom;
            return;
        }

        let width = area.width.max(12);
        let mut target = next;
        let mut b_idx;
        loop {
            let max_after = self.total_lines().saturating_sub(viewport_h);
            if target >= max_after {
                self.scroll_anchor = ScrollAnchor::Bottom;
                return;
            }
            b_idx = self
                .block_line_offsets
                .partition_point(|&off| off <= target)
                .saturating_sub(1)
                .min(self.blocks.len() - 1);
            if !self.blocks[b_idx].dirty {
                break;
            }
            self.blocks[b_idx].ensure_wrapped(width, theme, self.show_thinking);
            self.rebuild_offsets_only();
            target = target.min(self.total_lines().saturating_sub(viewport_h));
        }

        let l_idx = target.saturating_sub(self.block_line_offsets[b_idx]);
        let byte_offset = self.blocks[b_idx]
            .cached_lines
            .get(l_idx)
            .map_or(0, |l| l.byte_offset);
        self.scroll_anchor = ScrollAnchor::Pinned {
            block_id: self.blocks[b_idx].id,
            byte_offset,
            screen_row: 0,
        };
    }

    pub fn scroll_to_top(&mut self, area: Rect, theme: &Theme) {
        let viewport_h = usize::from(area.height.max(1));
        self.ensure_wrapped_for_viewport(area.width, viewport_h, theme);
        if let Some(first) = self.blocks.first() {
            self.scroll_anchor = ScrollAnchor::Pinned {
                block_id: first.id,
                byte_offset: 0,
                screen_row: 0,
            };
        }
    }

    pub fn scroll_to_bottom(&mut self) {
        self.scroll_anchor = ScrollAnchor::Bottom;
    }

    /// Virtualized O(log B + viewport_h) direct-to-buffer renderer (`buf.set_line(...)`).
    pub fn render_to_buffer(&mut self, area: Rect, buf: &mut Buffer, theme: &Theme) {
        if area.width == 0 || area.height == 0 {
            return;
        }
        let viewport_h = usize::from(area.height);
        self.ensure_wrapped_for_viewport(area.width, viewport_h, theme);
        let scroll_top = self.resolved_scroll_top(viewport_h);
        self.last_render_area = area;
        self.last_scroll_top = scroll_top;

        if self.blocks.is_empty() {
            let empty_msg = Line::from(Span::styled(
                "Type a prompt below, @path for files, or /help for commands.",
                theme.muted,
            ));
            buf.set_line(area.x, area.y, &empty_msg, area.width);
            return;
        }

        let mut b_idx = self
            .block_line_offsets
            .partition_point(|&off| off <= scroll_top)
            .saturating_sub(1);
        let mut l_idx = scroll_top.saturating_sub(self.block_line_offsets[b_idx]);
        let mut y = area.y;

        let sel_norm = self.selection.map(|s| s.normalized());

        while y < area.bottom() && b_idx < self.blocks.len() {
            let block = &self.blocks[b_idx];
            if l_idx >= block.cached_lines.len() {
                b_idx += 1;
                l_idx = 0;
                continue;
            }
            let rline = &block.cached_lines[l_idx];
            buf.set_line(area.x, y, &rline.line, area.width);

            if let Some((sel_start, sel_end)) = sel_norm {
                let coord_line = TextCoord {
                    block_idx: b_idx,
                    line_idx: l_idx,
                    col: 0,
                };
                let coord_line_end = TextCoord {
                    block_idx: b_idx,
                    line_idx: l_idx,
                    col: usize::MAX,
                };
                if !(sel_end < coord_line || sel_start > coord_line_end) {
                    let gutter = usize::from(rline.gutter_cols);
                    let text_cols = UnicodeWidthStr::width(rline.copyable_text.as_str());
                    let c_start = if (b_idx, l_idx) == (sel_start.block_idx, sel_start.line_idx) {
                        sel_start.col.min(text_cols)
                    } else {
                        0
                    };
                    let c_end = if (b_idx, l_idx) == (sel_end.block_idx, sel_end.line_idx) {
                        sel_end.col.min(text_cols)
                    } else {
                        text_cols
                    };
                    let (lo, hi) = if c_start <= c_end {
                        (c_start, c_end)
                    } else {
                        (c_end, c_start)
                    };
                    for rel_col in lo..hi {
                        let screen_x = area.x.saturating_add((gutter + rel_col) as u16);
                        if screen_x < area.right()
                            && let Some(cell) = buf.cell_mut((screen_x, y))
                        {
                            cell.set_style(theme.selection);
                        }
                    }
                }
            }

            y += 1;
            l_idx += 1;
        }
    }

    /// Map a terminal screen `(x, y)` click/drag inside `area` to a gutter-free [`TextCoord`].
    #[must_use]
    pub fn screen_to_coord(&self, area: Rect, screen_x: u16, screen_y: u16) -> Option<TextCoord> {
        if !area.contains(ratatui::layout::Position {
            x: screen_x,
            y: screen_y,
        }) || self.blocks.is_empty()
        {
            return None;
        }
        let global_line = self.last_scroll_top + usize::from(screen_y - area.y);
        if global_line >= self.total_lines() {
            let b_idx = self.blocks.len().saturating_sub(1);
            let l_idx = self.blocks[b_idx].cached_lines.len().saturating_sub(1);
            let col = self.blocks[b_idx]
                .cached_lines
                .get(l_idx)
                .map_or(0, |l| UnicodeWidthStr::width(l.copyable_text.as_str()));
            return Some(TextCoord {
                block_idx: b_idx,
                line_idx: l_idx,
                col,
            });
        }

        let b_idx = self
            .block_line_offsets
            .partition_point(|&off| off <= global_line)
            .saturating_sub(1)
            .min(self.blocks.len() - 1);
        let l_idx = global_line.saturating_sub(self.block_line_offsets[b_idx]);
        let rline = self.blocks[b_idx].cached_lines.get(l_idx)?;
        let rel_x = screen_x.saturating_sub(area.x);
        let text_col = usize::from(rel_x.saturating_sub(rline.gutter_cols));
        let max_cols = UnicodeWidthStr::width(rline.copyable_text.as_str());
        Some(TextCoord {
            block_idx: b_idx,
            line_idx: l_idx,
            col: text_col.min(max_cols),
        })
    }

    pub fn start_selection(&mut self, area: Rect, x: u16, y: u16) {
        if let Some(coord) = self.screen_to_coord(area, x, y) {
            self.selection = Some(SelectionState {
                anchor: coord,
                head: coord,
                dragging: true,
            });
        }
    }

    pub fn update_selection(&mut self, area: Rect, x: u16, y: u16) {
        if self.selection.as_ref().is_some_and(|s| s.dragging)
            && let Some(coord) = self.screen_to_coord(area, x, y)
            && let Some(sel) = &mut self.selection
        {
            sel.head = coord;
        }
    }

    pub fn finish_selection(&mut self) -> Option<String> {
        let sel = self.selection.as_mut()?;
        if !sel.dragging {
            return None;
        }
        sel.dragging = false;
        let text = self.selected_text();
        if text.as_ref().is_none_or(|s| s.is_empty()) {
            self.selection = None;
            return None;
        }
        text
    }

    pub fn clear_selection(&mut self) {
        self.selection = None;
    }

    #[must_use]
    pub fn has_selection(&self) -> bool {
        self.selection.is_some()
    }

    /// Extract clean gutter-free selected text across soft/hard line breaks.
    #[must_use]
    pub fn selected_text(&self) -> Option<String> {
        let sel = self.selection?;
        let (start, end) = sel.normalized();
        if start == end || self.blocks.is_empty() {
            return None;
        }

        let mut out = String::new();
        let b_end = end.block_idx.min(self.blocks.len() - 1);
        for (b_idx, block) in self
            .blocks
            .iter()
            .enumerate()
            .take(b_end + 1)
            .skip(start.block_idx)
        {
            if block.cached_lines.is_empty() {
                continue;
            }
            let l_start = if b_idx == start.block_idx {
                start.line_idx
            } else {
                0
            };
            let l_end = if b_idx == end.block_idx {
                end.line_idx.min(block.cached_lines.len() - 1)
            } else {
                block.cached_lines.len() - 1
            };
            for (l_idx, line) in block
                .cached_lines
                .iter()
                .enumerate()
                .take(l_end + 1)
                .skip(l_start)
            {
                let c_start = if (b_idx, l_idx) == (start.block_idx, start.line_idx) {
                    start.col
                } else {
                    0
                };
                let c_end = if (b_idx, l_idx) == (end.block_idx, end.line_idx) {
                    end.col
                } else {
                    usize::MAX
                };
                let sliced = slice_by_display_cols(&line.copyable_text, c_start, c_end);
                out.push_str(&sliced);
                if (b_idx, l_idx) != (end.block_idx, end.line_idx) && line.hard_break {
                    out.push('\n');
                }
            }
        }
        (!out.is_empty()).then_some(out)
    }

    /// Check if a mouse click at `(x, y)` inside `area` hit a `[copy]` code block badge.
    #[must_use]
    pub fn code_at_click(&self, area: Rect, x: u16, y: u16) -> Option<CodeBlockExtract> {
        if !area.contains(ratatui::layout::Position { x, y }) || self.blocks.is_empty() {
            return None;
        }
        let global_line = self.last_scroll_top + usize::from(y - area.y);
        if global_line >= self.total_lines() {
            return None;
        }
        let b_idx = self
            .block_line_offsets
            .partition_point(|&off| off <= global_line)
            .saturating_sub(1)
            .min(self.blocks.len() - 1);
        let l_idx = global_line.saturating_sub(self.block_line_offsets[b_idx]);
        let rline = self.blocks[b_idx].cached_lines.get(l_idx)?;
        let badge = rline.copy_badge.as_ref()?;
        let rel_x = x.saturating_sub(area.x);
        if badge.col_range.contains(&rel_x) {
            return self.copy_code_block(Some(badge.block_index));
        }
        None
    }

    /// Extract the last non-empty assistant response (sanitized plain text) for `/copy`.
    #[must_use]
    pub fn last_assistant_response(&self) -> Option<String> {
        for block in self.blocks.iter().rev() {
            if let BlockPayload::AssistantMarkdown { raw, .. } = &block.payload
                && !raw.trim().is_empty()
            {
                return Some(sanitize_strip_ansi(raw));
            }
        }
        None
    }

    /// Extract a 1-based code block (`N`) or the latest code block (`None`) for `/copy code [N]`.
    #[must_use]
    pub fn copy_code_block(&self, index: Option<usize>) -> Option<CodeBlockExtract> {
        let mut all = Vec::new();
        for block in &self.blocks {
            if let BlockPayload::AssistantMarkdown {
                cache, code_base, ..
            } = &block.payload
            {
                for mut cb in cache.code_blocks() {
                    cb.index += *code_base;
                    all.push(cb);
                }
            }
        }
        match index {
            Some(n) => all.into_iter().find(|c| c.index == n),
            None => all.into_iter().last(),
        }
    }

    /// Produce sanitized plain-text transcript dump for `Ctrl+P` pager or `ui.dump_on_exit`.
    #[must_use]
    pub fn plain_transcript_dump(&self) -> String {
        let mut out = String::new();
        for block in &self.blocks {
            match &block.payload {
                BlockPayload::UserPrompt { text, .. } => {
                    out.push_str("> ");
                    out.push_str(&sanitize_strip_ansi(text));
                    out.push_str("\n\n");
                }
                BlockPayload::Reasoning { text, .. } if self.show_thinking => {
                    out.push_str("[thinking]\n");
                    out.push_str(&sanitize_strip_ansi(text));
                    out.push_str("\n\n");
                }
                BlockPayload::AssistantMarkdown { raw, .. } => {
                    out.push_str(&sanitize_strip_ansi(raw));
                    out.push_str("\n\n");
                }
                BlockPayload::ToolCall {
                    name,
                    args_summary,
                    status,
                    preview,
                    body,
                    ..
                } => {
                    out.push_str(&format!(
                        "[tool:{} {} {:?}]\n",
                        sanitize_visible_single_line(name),
                        sanitize_visible_single_line(args_summary),
                        status
                    ));
                    if let Some(b) = body {
                        out.push_str(&sanitize_safe_sgr(b));
                        out.push('\n');
                    } else if let Some(p) = preview {
                        out.push_str(&sanitize_strip_ansi(p));
                        out.push('\n');
                    }
                    out.push('\n');
                }
                BlockPayload::SystemNotice { text, .. } => {
                    out.push_str(&sanitize_strip_ansi(text));
                    out.push_str("\n\n");
                }
                BlockPayload::CompactionBanner {
                    dropped_turns,
                    stubbed_tool_outputs,
                } => {
                    out.push_str(&format!(
                        "[compacted: dropped_turns={dropped_turns}, stubbed_tool_outputs={stubbed_tool_outputs}]\n\n"
                    ));
                }
                BlockPayload::Reasoning { .. } => {}
            }
        }
        out
    }
}

fn slice_by_display_cols(s: &str, col_start: usize, col_end: usize) -> String {
    if col_start >= col_end || s.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    let mut col = 0usize;
    for g in s.graphemes(true) {
        let gw = UnicodeWidthStr::width(g).max(1);
        let next_col = col + gw;
        if next_col > col_start && col < col_end {
            out.push_str(g);
        }
        col = next_col;
        if col >= col_end {
            break;
        }
    }
    out
}

fn summarize_tool_args(raw_arguments: &str) -> String {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_arguments) else {
        return raw_arguments.chars().take(60).collect();
    };
    let Some(obj) = val.as_object() else {
        return raw_arguments.chars().take(60).collect();
    };
    for key in ["path", "command", "pattern", "query"] {
        if let Some(v) = obj.get(key).and_then(|v| v.as_str()) {
            return format!("{key}={v}");
        }
    }
    obj.iter()
        .take(2)
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Split-urgency redraw scheduler: urgent keys/clicks/modals draw immediately (`<2ms`),
/// while streaming token deltas and spinner ticks coalesce at `16-33ms` (`20ms`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum RedrawUrgency {
    #[default]
    None,
    Throttled,
    Immediate,
}

#[derive(Debug)]
pub struct RedrawScheduler {
    pending: RedrawUrgency,
    last_draw: Instant,
    interval: Duration,
}

impl Default for RedrawScheduler {
    fn default() -> Self {
        Self::new(THROTTLED_REDRAW_INTERVAL)
    }
}

impl RedrawScheduler {
    #[must_use]
    pub fn new(interval: Duration) -> Self {
        Self {
            pending: RedrawUrgency::None,
            last_draw: Instant::now() - interval,
            interval,
        }
    }

    pub fn request(&mut self, urgency: RedrawUrgency) {
        if urgency > self.pending {
            self.pending = urgency;
        }
    }

    #[must_use]
    pub fn should_draw_now(&self, now: Instant) -> bool {
        match self.pending {
            RedrawUrgency::None => false,
            RedrawUrgency::Immediate => true,
            RedrawUrgency::Throttled => {
                now.saturating_duration_since(self.last_draw) >= self.interval
            }
        }
    }

    #[must_use]
    pub fn next_deadline(&self, now: Instant) -> Option<Duration> {
        match self.pending {
            RedrawUrgency::None => None,
            RedrawUrgency::Immediate => Some(Duration::ZERO),
            RedrawUrgency::Throttled => {
                let elapsed = now.saturating_duration_since(self.last_draw);
                Some(self.interval.saturating_sub(elapsed))
            }
        }
    }

    pub fn mark_drawn(&mut self, now: Instant) {
        self.pending = RedrawUrgency::None;
        self.last_draw = now;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::tui::theme::{ColorDepth, ThemePolarity};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    #[test]
    fn virtualized_renderer_uses_prefix_sum_and_renders_to_test_backend() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let mut ts = TranscriptState::new(true, false);

        for i in 1..=200 {
            let tid = TurnId::new(i);
            ts.push_user_prompt(tid, &format!("Prompt {i}"));
            ts.append_content_delta(
                tid,
                &format!("Response body for turn {i}\n\n```rust\nlet v = {i};\n```"),
            );
            ts.finalize_turn_markdown(tid);
        }

        let backend = TestBackend::new(80, 20);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|frame| {
                let area = frame.area();
                ts.render_to_buffer(area, frame.buffer_mut(), &theme);
            })
            .unwrap();

        assert_eq!(ts.block_count(), 400);
        assert_eq!(ts.block_line_offsets().len(), 401);
        assert!(ts.total_lines() > 400);

        let buf = terminal.backend().buffer();
        let screen_text: String = (0..20)
            .map(|y| (0..80).map(|x| buf[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(screen_text.contains("Response body for turn 200"));
        assert!(!screen_text.contains("Prompt 1\n"));
    }

    #[test]
    fn scroll_anchor_pinned_preserves_reading_position_across_streaming_and_resize() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let mut ts = TranscriptState::new(true, false);
        for i in 1..=30 {
            let tid = TurnId::new(i);
            ts.push_user_prompt(tid, &format!("Prompt {i}"));
            ts.append_content_delta(
                tid,
                &format!("Answer {i} with enough words to wrap cleanly when width narrows."),
            );
            ts.finalize_turn_markdown(tid);
        }

        let area_wide = Rect::new(0, 0, 80, 12);
        ts.scroll_lines(-20, area_wide, &theme);
        assert!(matches!(ts.scroll_anchor, ScrollAnchor::Pinned { .. }));
        let pinned_id = match ts.scroll_anchor {
            ScrollAnchor::Pinned { block_id, .. } => block_id,
            ScrollAnchor::Bottom => unreachable!(),
        };

        // Append more streaming text at bottom -> pinned block stays anchored, doesn't jump to bottom!
        let tid_new = TurnId::new(31);
        ts.push_user_prompt(tid_new, "New prompt");
        ts.append_content_delta(
            tid_new,
            "Streaming line 1\nStreaming line 2\nStreaming line 3",
        );
        let mut buf = Buffer::empty(area_wide);
        ts.render_to_buffer(area_wide, &mut buf, &theme);
        assert!(matches!(
            ts.scroll_anchor,
            ScrollAnchor::Pinned { block_id, .. } if block_id == pinned_id
        ));

        // Resize narrower -> pinned anchor stays valid without jumping to Bottom
        let area_narrow = Rect::new(0, 0, 40, 12);
        let mut buf2 = Buffer::empty(area_narrow);
        ts.render_to_buffer(area_narrow, &mut buf2, &theme);
        assert!(matches!(
            ts.scroll_anchor,
            ScrollAnchor::Pinned { block_id, .. } if block_id == pinned_id
        ));
    }

    #[test]
    fn gutter_free_drag_selection_excludes_left_gutters_and_extracts_clean_text() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let mut ts = TranscriptState::new(true, false);
        let tid = TurnId::new(1);
        ts.push_user_prompt(tid, "hello world");
        ts.append_content_delta(tid, "```rust\nlet x = 42;\nlet y = 99;\n```");
        ts.finalize_turn_markdown(tid);

        let area = Rect::new(0, 0, 60, 15);
        let mut buf = Buffer::empty(area);
        ts.render_to_buffer(area, &mut buf, &theme);

        // Find the line containing "let x = 42;"
        let row_x = (0..15)
            .find(|&y| {
                let row: String = (0..60).map(|x| buf[(x, y)].symbol()).collect();
                row.contains("let x = 42;")
            })
            .expect("code line rendered");

        // Drag starting inside the left gutter (col 0) across two code lines!
        ts.start_selection(area, 0, row_x);
        ts.update_selection(area, 15, row_x + 1);
        let selected = ts
            .finish_selection()
            .expect("selection should extract text");
        assert!(selected.contains("let x = 42;"));
        assert!(!selected.contains('│'));
        assert!(!selected.contains('›'));
    }

    #[test]
    fn copy_code_block_and_click_badge_work_across_multiple_turns() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let mut ts = TranscriptState::new(true, false);

        let t1 = TurnId::new(1);
        ts.push_user_prompt(t1, "first");
        ts.append_content_delta(t1, "```python\nprint(1)\n```");
        ts.finalize_turn_markdown(t1);

        let t2 = TurnId::new(2);
        ts.push_user_prompt(t2, "second");
        ts.append_content_delta(t2, "```rust\nfn two() {}\n```");
        ts.finalize_turn_markdown(t2);

        let c1 = ts.copy_code_block(Some(1)).unwrap();
        assert_eq!(c1.language, "python");
        assert_eq!(c1.code, "print(1)\n");

        let c_last = ts.copy_code_block(None).unwrap();
        assert_eq!(c_last.index, 2);
        assert_eq!(c_last.language, "rust");
        assert_eq!(c_last.code, "fn two() {}\n");

        let area = Rect::new(0, 0, 70, 20);
        let mut buf = Buffer::empty(area);
        ts.render_to_buffer(area, &mut buf, &theme);

        let badge_pos = (0..20)
            .find_map(|y| {
                let row: String = (0..70).map(|x| buf[(x, y)].symbol()).collect();
                row.find("[copy]")
                    .map(|byte_idx| (UnicodeWidthStr::width(&row[..byte_idx]) as u16, y))
            })
            .expect("[copy] badge visible");
        let clicked = ts.code_at_click(area, badge_pos.0, badge_pos.1).unwrap();
        assert_eq!(clicked.index, 1);
        assert_eq!(clicked.code, "print(1)\n");
    }

    #[test]
    fn redraw_scheduler_prioritizes_immediate_over_throttled() {
        let mut sched = RedrawScheduler::new(Duration::from_millis(25));
        let t0 = Instant::now();
        sched.mark_drawn(t0);

        sched.request(RedrawUrgency::Throttled);
        assert!(!sched.should_draw_now(t0 + Duration::from_millis(5)));
        assert!(sched.should_draw_now(t0 + Duration::from_millis(26)));

        sched.request(RedrawUrgency::Immediate);
        assert!(sched.should_draw_now(t0 + Duration::from_millis(5)));
    }

    #[test]
    fn plain_transcript_dump_sanitizes_tool_name() {
        let mut ts = TranscriptState::new(true, false);
        let tid = TurnId::new(1);
        ts.push_tool_started(tid, "call_1", "bad\x1b]52;c;evil\x07\u{202e}tool", "{}");
        let dump = ts.plain_transcript_dump();
        assert!(!dump.contains('\x1b'));
        assert!(!dump.contains('\x07'));
        assert!(!dump.contains('\u{202e}'));
        assert!(dump.contains("^[]52;c;evil\\x07"));
    }

    #[test]
    fn finish_turn_reconciles_interrupted_tool_calls_to_cancelled() {
        use len_core::{AssistantRound, ToolCallRecord, ToolInvocation};

        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let mut ts = TranscriptState::new(true, false);
        let tid = TurnId::new(1);
        ts.push_user_prompt(tid, "run it");
        ts.push_tool_started(tid, "call_done", "read_file", "{\"path\":\"a.rs\"}");
        ts.finish_tool_call(
            tid,
            "call_done",
            ToolStatus::Succeeded,
            Some("ok".to_string()),
            None,
            5,
        );
        ts.push_tool_started(
            tid,
            "call_cancelled",
            "run_command",
            "{\"command\":\"sleep 5\"}",
        );
        ts.push_tool_started(tid, "call_orphan", "write_file", "{\"path\":\"b.rs\"}");

        let retained = Turn {
            id: tid,
            rev: 1,
            user_prompt: "run it".to_string(),
            rounds: vec![AssistantRound {
                round_index: 1,
                content: String::new(),
                reasoning: String::new(),
                tools: vec![ToolCallRecord {
                    invocation: ToolInvocation {
                        call_id: "call_cancelled".to_string(),
                        name: "run_command".to_string(),
                        raw_arguments: "{}".to_string(),
                        wire_arguments: "{}".to_string(),
                        valid_json_args: true,
                    },
                    status: ToolStatus::Cancelled,
                    args_summary: "command=sleep 5".to_string(),
                    output_for_api: Some("cancelled".to_string()),
                    stubbed_original_bytes: None,
                    preview: Some("interrupted by user".to_string()),
                    error_code: None,
                    duration_ms: Some(12),
                }],
                finish_reason: None,
                usage: None,
                nudge: None,
            }],
            outcome: Some(TurnOutcome::Cancelled),
            outcome_detail: Some("cancelled".to_string()),
            started_at_ms: 1,
            finished_at_ms: Some(2),
        };

        ts.finish_turn(
            tid,
            TurnOutcome::Cancelled,
            Some("cancelled"),
            Some(&retained),
        );

        let dump = ts.plain_transcript_dump();
        assert!(!dump.contains("Running"), "stale Running in dump: {dump}");
        assert!(dump.contains("Cancelled"));

        let area = Rect::new(0, 0, 80, 20);
        let mut buf = Buffer::empty(area);
        ts.render_to_buffer(area, &mut buf, &theme);
        let screen: String = (0..20)
            .map(|y| (0..80).map(|x| buf[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !screen.contains('◐'),
            "stale spinner glyph rendered: {screen}"
        );
        assert!(screen.contains('⊘'));
    }

    #[test]
    fn scroll_anchor_pinned_on_tight_list_and_code_block_never_jumps() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let mut ts = TranscriptState::new(true, false);

        let tid = TurnId::new(1);
        ts.push_user_prompt(tid, "list and code");
        ts.append_content_delta(
            tid,
            concat!(
                "Intro line.\n\n",
                "- item alpha\n",
                "- item beta\n",
                "- item gamma\n\n",
                "```rust\n",
                "let line_one = 1;\n",
                "let line_two = 2;\n",
                "let line_three = 3;\n",
                "```\n\n",
                "Tail one\n\nTail two\n\nTail three\n\nTail four\n",
            ),
        );
        ts.finalize_turn_markdown(tid);

        let area = Rect::new(0, 0, 50, 6);
        let mut buf = Buffer::empty(area);
        ts.render_to_buffer(area, &mut buf, &theme);

        // Pin on "item gamma" (inside tight list) and confirm resolved_scroll_top stays there
        let gamma_idx = ts.blocks[1]
            .cached_lines
            .iter()
            .position(|l| l.copyable_text.contains("item gamma"))
            .expect("gamma line");
        let gamma_off = ts.blocks[1].cached_lines[gamma_idx].byte_offset;
        assert!(gamma_off > 0);
        ts.scroll_anchor = ScrollAnchor::Pinned {
            block_id: ts.blocks[1].id,
            byte_offset: gamma_off,
            screen_row: 0,
        };
        let top_before = ts.resolved_scroll_top(6);
        assert_eq!(top_before, ts.block_line_offsets()[1] + gamma_idx);

        // Pin on "let line_two = 2;" inside code block, then append more turns and confirm stability
        let code_idx = ts.blocks[1]
            .cached_lines
            .iter()
            .position(|l| l.copyable_text.contains("let line_two = 2;"))
            .expect("code line 2");
        let code_off = ts.blocks[1].cached_lines[code_idx].byte_offset;
        ts.scroll_anchor = ScrollAnchor::Pinned {
            block_id: ts.blocks[1].id,
            byte_offset: code_off,
            screen_row: 0,
        };
        let expected_top = ts.block_line_offsets()[1] + code_idx;
        assert_eq!(ts.resolved_scroll_top(6), expected_top);

        let tid2 = TurnId::new(2);
        ts.push_user_prompt(tid2, "more text");
        ts.append_content_delta(tid2, "extra line 1\nextra line 2");
        ts.render_to_buffer(area, &mut buf, &theme);
        assert_eq!(ts.resolved_scroll_top(6), expected_top);
    }

    #[test]
    fn scroll_lines_wraps_dirty_blocks_and_selected_text_survives_dirty_resize() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let mut ts = TranscriptState::new(true, false);
        for i in 1..=80 {
            let tid = TurnId::new(i);
            ts.push_user_prompt(tid, &format!("Prompt {i}"));
            ts.append_content_delta(
                tid,
                &format!("Line one of {i}\n\nLine two of {i}\n\nLine three of {i}"),
            );
            ts.finalize_turn_markdown(tid);
        }

        // Render at bottom (leaving early blocks beyond LAZY_REWRAP_BUDGET dirty)
        let area = Rect::new(0, 0, 60, 10);
        let mut buf = Buffer::empty(area);
        ts.render_to_buffer(area, &mut buf, &theme);
        // Mark block 0 explicitly dirty again to guarantee worst-case jump
        ts.blocks[0].dirty = true;
        ts.blocks[0].cached_lines.clear();

        // Jump all the way up into block 0
        let total = ts.total_lines() as isize;
        ts.scroll_lines(-total, area, &theme);
        assert!(!ts.blocks[0].dirty);
        assert!(!ts.blocks[0].cached_lines.is_empty());

        // Select text on screen, then dirty the block via resize/update without re-rendering yet
        ts.render_to_buffer(area, &mut buf, &theme);
        ts.start_selection(area, 2, 0);
        ts.update_selection(area, 12, 0);
        ts.blocks[0].dirty = true;
        let selected = ts
            .selected_text()
            .expect("selected_text must read cached_lines even when dirty");
        assert!(selected.contains("Prompt 1"));
    }

    #[test]
    fn finish_turn_round1_rollback_appends_error_notice_for_nonempty_detail() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let mut ts = TranscriptState::new(true, false);

        let tid = TurnId::new(1);
        ts.push_user_prompt(tid, "failing prompt");
        ts.append_content_delta(tid, "partial response");
        ts.finish_turn(
            tid,
            TurnOutcome::ProviderError,
            Some("connection refused"),
            None,
        );

        assert_eq!(ts.block_count(), 1);
        assert!(matches!(
            &ts.blocks[0].payload,
            BlockPayload::SystemNotice {
                is_error: true,
                text,
            } if text == "connection refused"
        ));

        let area = Rect::new(0, 0, 60, 8);
        let mut buf = Buffer::empty(area);
        ts.render_to_buffer(area, &mut buf, &theme);
        let screen: String = (0..8)
            .map(|y| (0..60).map(|x| buf[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(screen.contains("! connection refused"));
        assert!(!screen.contains("failing prompt"));
        assert!(!screen.contains("partial response"));

        let dump = ts.plain_transcript_dump();
        assert!(dump.contains("connection refused"));

        // Blank/whitespace detail must not push an empty notice, while non-error Cancelled pushes non-error notice.
        let tid2 = TurnId::new(2);
        ts.push_user_prompt(tid2, "blank cancel");
        ts.finish_turn(tid2, TurnOutcome::Cancelled, Some("   "), None);
        assert_eq!(ts.block_count(), 1);

        let tid3 = TurnId::new(3);
        ts.push_user_prompt(tid3, "cancelled prompt");
        ts.finish_turn(tid3, TurnOutcome::Cancelled, Some("cancelled"), None);
        assert_eq!(ts.block_count(), 2);
        assert!(matches!(
            &ts.blocks[1].payload,
            BlockPayload::SystemNotice {
                is_error: false,
                text,
            } if text == "cancelled"
        ));
    }

    #[test]
    fn scroll_lines_advances_across_single_400_char_prompt_and_code_block() {
        let mut ts = TranscriptState::new(false, false);
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let area = Rect::new(0, 0, 32, 6);

        ts.push_user_prompt(TurnId::new(1), &"p".repeat(400));
        ts.append_content_delta(TurnId::new(1), &format!("```txt\n{}\n```", "c".repeat(400)));
        let turn1 = Turn {
            id: TurnId::new(1),
            rev: 1,
            user_prompt: "p".repeat(400),
            rounds: Vec::new(),
            outcome: Some(TurnOutcome::Completed),
            outcome_detail: None,
            started_at_ms: 0,
            finished_at_ms: Some(1),
        };
        ts.finish_turn(TurnId::new(1), TurnOutcome::Completed, None, Some(&turn1));

        ts.ensure_wrapped_for_viewport(area.width, usize::from(area.height), &theme);
        assert!(
            ts.total_lines() > 20,
            "expected wrapped lines, got {}",
            ts.total_lines()
        );
        ts.scroll_lines(-1000, area, &theme);
        let top0 = ts.resolved_scroll_top(usize::from(area.height));
        assert_eq!(top0, 0);

        ts.scroll_lines(3, area, &theme);
        let top1 = ts.resolved_scroll_top(usize::from(area.height));
        assert_eq!(top1, 3, "scroll_lines must not snap back to line 0");

        ts.scroll_lines(3, area, &theme);
        let top2 = ts.resolved_scroll_top(usize::from(area.height));
        assert_eq!(top2, 6, "subsequent scroll must advance monotonically");

        // Advance deep into the wrapped 400-char fenced code block line.
        ts.scroll_lines(10, area, &theme);
        let top3 = ts.resolved_scroll_top(usize::from(area.height));
        assert_eq!(top3, 16, "scroll inside wrapped code line must advance");
    }

    #[test]
    fn finish_selection_returns_none_when_not_dragging() {
        let mut ts = TranscriptState::new(false, false);
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let area = Rect::new(0, 0, 60, 10);
        ts.push_user_prompt(TurnId::new(1), "copyable line of text");
        ts.ensure_wrapped_for_viewport(area.width, usize::from(area.height), &theme);

        ts.start_selection(area, 2, 0);
        ts.update_selection(area, 12, 0);
        assert_eq!(ts.finish_selection().as_deref(), Some("copyable l"));

        // Calling finish_selection again without active drag must return None.
        assert_eq!(ts.finish_selection(), None);
        ts.clear_selection();
        assert!(!ts.has_selection());
        assert_eq!(ts.finish_selection(), None);
    }

    fn screen(ts: &mut TranscriptState, width: u16, height: u16) -> String {
        let rect = Rect::new(0, 0, width, height);
        let mut buf = Buffer::empty(rect);
        ts.render_to_buffer(
            rect,
            &mut buf,
            &Theme::build(ColorDepth::None, ThemePolarity::Light),
        );
        buf.content
            .chunks(width as usize)
            .map(|row| row.iter().map(|c| c.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn adjacent_reads_keep_round_boundaries_selected_output_and_source_anchor() {
        let mut ts = TranscriptState::new(true, false);
        let tid = TurnId::new(1);
        for (round, call, name) in [
            (1, "a", "read_file"),
            (1, "b", "grep"),
            (2, "c", "glob"),
            (2, "d", "run_command"),
            (2, "e", "list_dir"),
        ] {
            ts.push_round_tool(tid, round, call, name, "{}");
            ts.finish_tool_call(
                tid,
                call,
                ToolStatus::Succeeded,
                None,
                Some(format!("body-{call}")),
                1,
            );
        }
        ts.push_round_tool(tid, 2, "f", "read_file", "{}");
        let dump = ts.plain_transcript_dump();
        let folded = screen(&mut ts, 60, 12);
        for label in [
            "2 reads",
            "glob",
            "run_command",
            "list_dir",
            "running read_file",
        ] {
            assert!(folded.contains(label), "{folded}");
        }
        assert_eq!(folded.matches("reads").count(), 1);
        ts.toggle_tools();
        ts.scroll_anchor = ScrollAnchor::Pinned {
            block_id: ts.blocks[1].id,
            byte_offset: 1,
            screen_row: 0,
        };
        assert!(screen(&mut ts, 60, 3).starts_with("  │ body-b"));
        let area = Rect::new(0, 0, 60, 3);
        ts.start_selection(area, 4, 0);
        ts.update_selection(area, 10, 0);
        assert_eq!(ts.finish_selection().as_deref(), Some("body-b"));
        ts.toggle_tools();
        assert!(screen(&mut ts, 40, 3).contains("body-b"));
        assert_eq!(ts.selected_text().as_deref(), Some("body-b"));
        ts.clear_selection();
        ts.toggle_tools();
        assert!(screen(&mut ts, 40, 3).starts_with("✓ Explored"));
        ts.toggle_tools();
        assert!(screen(&mut ts, 40, 3).starts_with("  │ body-b"));
        assert_eq!(ts.plain_transcript_dump(), dump);
    }

    #[test]
    fn successful_check_uses_structured_outcomes_and_never_the_preview() {
        let mut ts = TranscriptState::new(false, false);
        let tid = TurnId::new(7);
        for (id, body) in [
            (
                "1",
                Some(r#"{"ok":true,"outcomes":[{"passed":true},{"passed":false}]}"#),
            ),
            ("2", None),
            ("3", Some(r#"{"ok":true,"outcomes":[{"passed":true}]}"#)),
        ] {
            ts.push_tool_started(tid, id, "check_invariants", "{}");
            ts.finish_tool_call(
                tid,
                id,
                ToolStatus::Succeeded,
                Some("passed".into()),
                body.map(str::to_owned),
                0,
            );
        }
        let text = screen(&mut ts, 40, 12);
        assert_eq!(text.matches("✓ check_invariants").count(), 3);
        for label in [
            "✗ invariants failed",
            "? invariants unknown",
            "✓ invariants passed",
        ] {
            assert!(text.contains(label), "{text}");
        }
    }

    #[test]
    fn thinking_is_a_local_display_choice_for_stream_and_restore() {
        use crate::ui::tui::tests::make_app;
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        use len_core::{AssistantRound, ReasoningHistoryPolicy};
        let tid = TurnId::new(1);
        let turn = Turn {
            id: tid,
            rev: 1,
            user_prompt: "ask".into(),
            rounds: vec![AssistantRound {
                round_index: 1,
                content: "answer\n\n```rs\nlet x = 1;\n```".into(),
                reasoning: "private\u{202e}\x1b[31m note".into(),
                tools: vec![],
                finish_reason: None,
                usage: None,
                nudge: None,
            }],
            outcome: Some(TurnOutcome::Completed),
            outcome_detail: None,
            started_at_ms: 0,
            finished_at_ms: Some(1),
        };
        let wire = turn.project_wire_messages(ReasoningHistoryPolicy::PreserveAll);
        let key = KeyEvent::new(KeyCode::Char('o'), KeyModifiers::CONTROL);
        for enabled in [true, false] {
            let mut app = make_app(true);
            app.composer.set_text("draft");
            app.transcript = TranscriptState::new(enabled, false);
            app.transcript.push_user_prompt(tid, "ask");
            app.transcript.append_reasoning_delta(tid, "private");
            assert!(app.handle_key(key, (80, 24)).is_empty());
            app.transcript
                .append_reasoning_delta(tid, "\u{202e}\x1b[31m note");
            for part in ["answer\n\n``", "`rs\nlet x = 1;\n`", "``"] {
                app.transcript.append_content_delta(tid, part);
            }
            let live = screen(&mut app.transcript, 80, 20);
            assert_eq!(live.contains("private note"), enabled);
            let dump = app.transcript.plain_transcript_dump();
            assert_eq!(dump.contains("private note"), enabled);
            app.transcript
                .hydrate_turns(std::slice::from_ref(&turn), None);
            let restored = screen(&mut app.transcript, 80, 20);
            assert!(!restored.contains("private"));
            assert_eq!(restored.contains("thinking"), enabled);
            assert_eq!(app.transcript.plain_transcript_dump(), dump);
            assert!(app.handle_key(key, (80, 24)).is_empty());
            assert_eq!(screen(&mut app.transcript, 80, 20), live);
            assert_eq!(
                app.transcript.copy_code_block(Some(1)).unwrap().code,
                "let x = 1;\n"
            );
            assert_eq!(app.composer.text(), "draft");
            let rect = Rect::new(0, 0, 80, 20);
            app.transcript.start_selection(rect, 0, 0);
            app.transcript.update_selection(rect, 79, 19);
            assert_eq!(
                app.transcript
                    .finish_selection()
                    .unwrap()
                    .contains("private"),
                enabled
            );
            assert_eq!(
                turn.project_wire_messages(ReasoningHistoryPolicy::PreserveAll),
                wire
            );
        }
    }

    #[test]
    fn thinking_toggle_ignores_an_offscreen_turn() {
        let mut ts = TranscriptState::new(true, false);
        ts.append_reasoning_delta(TurnId::new(1), "earlier");
        ts.push_user_prompt(TurnId::new(2), "current");
        ts.append_content_delta(TurnId::new(2), &"word ".repeat(200));
        screen(&mut ts, 40, 6);
        ts.toggle_thinking();
        ts.scroll_to_top(
            Rect::new(0, 0, 40, 6),
            &Theme::build(ColorDepth::None, ThemePolarity::Light),
        );
        assert!(!screen(&mut ts, 40, 6).contains("earlier"));
        ts.toggle_thinking();
        assert!(screen(&mut ts, 40, 6).contains("earlier"));
    }

    #[test]
    fn wide_streamed_code_preserves_the_source_row_and_selection_on_reflow() {
        let mut ts = TranscriptState::new(true, false);
        let tid = TurnId::new(1);
        for part in [
            "``",
            "`txt\n",
            &"界".repeat(150),
            "\nselected text\n",
            &"tail\n".repeat(20),
            "\n`",
            "``",
        ] {
            ts.append_content_delta(tid, part);
            screen(&mut ts, 40, 6);
        }
        let idx = ts.blocks[0]
            .cached_lines
            .iter()
            .position(|r| r.copyable_text == "selected text")
            .unwrap();
        let area = Rect::new(0, 0, 40, 6);
        let theme = Theme::build(ColorDepth::None, ThemePolarity::Light);
        ts.scroll_to_top(area, &theme);
        ts.scroll_lines(idx as isize, area, &theme);
        screen(&mut ts, 40, 6);
        ts.start_selection(area, 2, 0);
        ts.update_selection(area, 15, 0);
        assert_eq!(ts.finish_selection().as_deref(), Some("selected text"));
        let code = ts.copy_code_block(Some(1)).unwrap().code;
        for width in [80, 120, 39, 40] {
            ts.append_content_delta(tid, "\n\nmore");
            assert!(screen(&mut ts, width, 6).starts_with("│ selected text"));
            assert_eq!(ts.selected_text().as_deref(), Some("selected text"));
            assert_eq!(ts.copy_code_block(Some(1)).unwrap().code, code);
        }
    }
}

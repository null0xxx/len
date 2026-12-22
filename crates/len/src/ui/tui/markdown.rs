//! Incremental `pulldown-cmark` Markdown cache, GFM table/list/blockquote layout,
//! Unicode-width wrapping, syntax-highlighted code blocks, and clickable `[copy]` badges.

use std::ops::Range;

use pulldown_cmark::{Alignment, CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use super::highlight::{HighlightLineState, Language, highlight_line};
use super::sanitize::{sanitize_strip_ansi, sanitize_visible_single_line};
use super::theme::Theme;

/// Clickable `[copy]` badge coordinate on a rendered code block header line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyBadgeHitbox {
    /// 1-based code block index within the block/message.
    pub block_index: usize,
    /// Half-open screen/content column range relative to the rendered line start.
    pub col_range: Range<u16>,
}

/// Extracted fenced/indented code block payload for `/copy code [N]` and `[copy]` clicks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeBlockExtract {
    pub index: usize,
    pub language: String,
    pub code: String,
}

/// A single wrapped visual line emitted by [`IncrementalMarkdownCache::render`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedMdLine {
    pub line: Line<'static>,
    pub copyable_text: String,
    pub gutter_cols: u16,
    pub hard_break: bool,
    pub byte_offset: usize,
    pub copy_badge: Option<CopyBadgeHitbox>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InlineModifiers {
    bold: bool,
    italic: bool,
    strike: bool,
    code: bool,
    link: bool,
}

impl InlineModifiers {
    const fn empty() -> Self {
        Self {
            bold: false,
            italic: false,
            strike: false,
            code: false,
            link: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InlineRun {
    text: String,
    mods: InlineModifiers,
}

#[derive(Debug, Clone, PartialEq)]
enum MdBlock {
    Heading {
        level: u8,
        runs: Vec<InlineRun>,
        byte_offset: usize,
    },
    Paragraph {
        runs: Vec<InlineRun>,
        byte_offset: usize,
    },
    CodeBlock {
        info: String,
        code: String,
        byte_offset: usize,
    },
    BlockQuote {
        kind_label: Option<&'static str>,
        blocks: Vec<MdBlock>,
        byte_offset: usize,
    },
    List {
        start: Option<u64>,
        items: Vec<ListItem>,
        byte_offset: usize,
    },
    Table {
        alignments: Vec<Alignment>,
        head: Vec<Vec<InlineRun>>,
        rows: Vec<Vec<Vec<InlineRun>>>,
        byte_offset: usize,
    },
    Rule {
        byte_offset: usize,
    },
}

#[derive(Debug, Clone, PartialEq)]
struct ListItem {
    task: Option<bool>,
    blocks: Vec<MdBlock>,
    byte_offset: usize,
}

#[derive(Debug, Clone)]
struct ParsedTopBlock {
    block: MdBlock,
    range: Range<usize>,
}

/// Incremental Markdown AST cache storing finalized blocks in `committed_blocks` and only
/// re-parsing `&sanitized[committed_bytes..]` while streaming.
#[derive(Debug, Clone, Default)]
pub struct IncrementalMarkdownCache {
    sanitized: String,
    committed_bytes: usize,
    committed_crc: u32,
    committed_blocks: Vec<MdBlock>,
    active_blocks: Vec<MdBlock>,
    finalized: bool,
}

impl IncrementalMarkdownCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn committed_bytes(&self) -> usize {
        self.committed_bytes
    }

    #[must_use]
    pub fn sanitized_text(&self) -> &str {
        &self.sanitized
    }

    #[must_use]
    pub fn committed_block_count(&self) -> usize {
        self.committed_blocks.len()
    }

    #[must_use]
    pub fn active_block_count(&self) -> usize {
        self.active_blocks.len()
    }

    /// Update the cache from raw untrusted Markdown text.
    /// When `finalized` is `true`, commits 100% of bytes so no future re-parse occurs.
    pub fn update(&mut self, raw: &str, finalized: bool) {
        let cleaned = sanitize_strip_ansi(raw);
        let prefix_valid = cleaned.len() >= self.committed_bytes
            && crc32fast::hash(&cleaned.as_bytes()[..self.committed_bytes]) == self.committed_crc;

        if !prefix_valid {
            self.committed_bytes = 0;
            self.committed_crc = 0;
            self.committed_blocks.clear();
            self.active_blocks.clear();
            self.finalized = false;
        } else if cleaned == self.sanitized && self.finalized == finalized {
            return;
        }

        self.sanitized = cleaned;
        self.finalized = finalized;

        if self.committed_bytes >= self.sanitized.len() {
            self.active_blocks.clear();
            return;
        }

        let base_offset = self.committed_bytes;
        let tail = &self.sanitized[base_offset..];
        let parsed = parse_top_level_blocks(tail, base_offset);

        if finalized {
            for item in parsed {
                self.committed_blocks.push(item.block);
            }
            self.committed_bytes = self.sanitized.len();
            self.committed_crc = crc32fast::hash(self.sanitized.as_bytes());
            self.active_blocks.clear();
            return;
        }

        let commit_count = committable_prefix_len(tail, &parsed);
        if commit_count > 0 {
            let next_rel_start = parsed[commit_count].range.start;
            let safe_rel_cut = line_start_at_or_before(tail, next_rel_start)
                .max(parsed[commit_count - 1].range.end);
            for item in parsed.iter().take(commit_count) {
                self.committed_blocks.push(item.block.clone());
            }
            self.committed_bytes += safe_rel_cut;
            self.committed_crc =
                crc32fast::hash(&self.sanitized.as_bytes()[..self.committed_bytes]);
            self.active_blocks = parsed[commit_count..]
                .iter()
                .map(|p| p.block.clone())
                .collect();
        } else {
            self.active_blocks = parsed.into_iter().map(|p| p.block).collect();
        }
    }

    pub(super) fn code_count(&self) -> usize {
        fn count(block: &MdBlock) -> usize {
            match block {
                MdBlock::CodeBlock { .. } => 1,
                MdBlock::BlockQuote { blocks, .. } => blocks.iter().map(count).sum(),
                MdBlock::List { items, .. } => {
                    items.iter().flat_map(|i| &i.blocks).map(count).sum()
                }
                _ => 0,
            }
        }
        self.committed_blocks
            .iter()
            .chain(&self.active_blocks)
            .map(count)
            .sum()
    }

    /// Extract all code blocks in document order with 1-based indices.
    #[must_use]
    pub fn code_blocks(&self) -> Vec<CodeBlockExtract> {
        let mut out = Vec::new();
        for block in self
            .committed_blocks
            .iter()
            .chain(self.active_blocks.iter())
        {
            collect_code_blocks(block, &mut out);
        }
        out
    }

    /// Render the cached Markdown blocks wrapped cleanly to `width` cells.
    #[must_use]
    pub fn render(&self, width: u16, theme: &Theme) -> Vec<RenderedMdLine> {
        self.render_with_base(width, theme, 0)
    }

    /// Render the cached Markdown blocks wrapped cleanly to `width` cells, numbering code blocks
    /// starting at `code_base + 1`.
    #[must_use]
    pub fn render_with_base(
        &self,
        width: u16,
        theme: &Theme,
        code_base: usize,
    ) -> Vec<RenderedMdLine> {
        let max_w = width.max(8) as usize;
        let mut out = Vec::new();
        let mut code_idx = code_base;
        let total = self.committed_blocks.len() + self.active_blocks.len();

        for (i, block) in self
            .committed_blocks
            .iter()
            .chain(self.active_blocks.iter())
            .enumerate()
        {
            render_block(
                block,
                max_w,
                "",
                0,
                theme.assistant_body,
                theme,
                &mut code_idx,
                &mut out,
            );
            if i + 1 < total {
                let sep_off = out.last().map_or(block.byte_offset(), |l| l.byte_offset);
                out.push(RenderedMdLine {
                    line: Line::default(),
                    copyable_text: String::new(),
                    gutter_cols: 0,
                    hard_break: true,
                    byte_offset: sep_off,
                    copy_badge: None,
                });
            }
        }

        // One logical byte stream for scrolling and copying. Soft wraps
        // consume no bytes and gutters never participate in the offset.
        let mut offset = 0;
        for line in &mut out {
            line.byte_offset = offset;
            offset += line.copyable_text.len() + usize::from(line.hard_break);
        }
        out
    }
}

impl MdBlock {
    const fn byte_offset(&self) -> usize {
        match self {
            Self::Heading { byte_offset, .. }
            | Self::Paragraph { byte_offset, .. }
            | Self::CodeBlock { byte_offset, .. }
            | Self::BlockQuote { byte_offset, .. }
            | Self::List { byte_offset, .. }
            | Self::Table { byte_offset, .. }
            | Self::Rule { byte_offset } => *byte_offset,
        }
    }
}

fn collect_code_blocks(block: &MdBlock, out: &mut Vec<CodeBlockExtract>) {
    match block {
        MdBlock::CodeBlock { info, code, .. } => {
            let idx = out.len() + 1;
            out.push(CodeBlockExtract {
                index: idx,
                language: info.clone(),
                code: code.clone(),
            });
        }
        MdBlock::BlockQuote { blocks, .. } => {
            for b in blocks {
                collect_code_blocks(b, out);
            }
        }
        MdBlock::List { items, .. } => {
            for item in items {
                for b in &item.blocks {
                    collect_code_blocks(b, out);
                }
            }
        }
        MdBlock::Heading { .. }
        | MdBlock::Paragraph { .. }
        | MdBlock::Table { .. }
        | MdBlock::Rule { .. } => {}
    }
}

fn committable_prefix_len(tail: &str, parsed: &[ParsedTopBlock]) -> usize {
    if parsed.len() < 2 {
        return 0;
    }
    let last_start = parsed[parsed.len() - 1].range.start;
    let mut commit = 0usize;
    for i in 0..parsed.len() - 1 {
        let end = parsed[i].range.end;
        let next_start = parsed[i + 1].range.start;
        let span_start = tail.floor_char_boundary(end.saturating_sub(1).min(last_start));
        if end <= next_start
            && next_start <= last_start
            && (tail[span_start..last_start].contains("\n\n")
                || matches!(
                    parsed[i].block,
                    MdBlock::Heading { .. }
                        | MdBlock::CodeBlock { .. }
                        | MdBlock::Rule { .. }
                        | MdBlock::Table { .. }
                ))
        {
            commit = i + 1;
        }
    }
    commit
}

fn line_start_at_or_before(s: &str, offset: usize) -> usize {
    let clamped = offset.min(s.len());
    s[..clamped].rfind('\n').map_or(0, |nl| nl + 1)
}

fn md_options() -> Options {
    Options::ENABLE_TABLES
        | Options::ENABLE_STRIKETHROUGH
        | Options::ENABLE_TASKLISTS
        | Options::ENABLE_GFM
}

enum ContainerBuilder {
    Heading {
        level: u8,
        runs: Vec<InlineRun>,
        byte_offset: usize,
    },
    Paragraph {
        runs: Vec<InlineRun>,
        byte_offset: usize,
    },
    CodeBlock {
        info: String,
        code: String,
        byte_offset: usize,
    },
    BlockQuote {
        kind_label: Option<&'static str>,
        blocks: Vec<MdBlock>,
        byte_offset: usize,
    },
    List {
        start: Option<u64>,
        items: Vec<ListItem>,
        byte_offset: usize,
    },
    Item {
        task: Option<bool>,
        blocks: Vec<MdBlock>,
        byte_offset: usize,
    },
    HtmlBlock {
        runs: Vec<InlineRun>,
        byte_offset: usize,
    },
    Table {
        alignments: Vec<Alignment>,
        head: Vec<Vec<InlineRun>>,
        rows: Vec<Vec<Vec<InlineRun>>>,
        in_head: bool,
        current_row: Vec<Vec<InlineRun>>,
        byte_offset: usize,
    },
    TableCell {
        runs: Vec<InlineRun>,
    },
}

fn parse_top_level_blocks(input: &str, base_offset: usize) -> Vec<ParsedTopBlock> {
    let mut top_blocks = Vec::new();
    let mut stack: Vec<ContainerBuilder> = Vec::new();
    let mut mods = InlineModifiers::empty();
    let mut link_urls: Vec<String> = Vec::new();
    let mut top_start = 0usize;
    let mut pending_text = String::new();
    let mut pending_text_start = base_offset;

    for (ev, range) in Parser::new_ext(input, md_options()).into_offset_iter() {
        let abs_start = base_offset + range.start;
        if let Event::Text(text) = ev {
            if pending_text.is_empty() {
                pending_text_start = abs_start;
            }
            pending_text.push_str(&text);
            continue;
        }
        flush_pending_text(&mut pending_text, pending_text_start, &mut stack, mods);

        match ev {
            Event::Start(tag) => {
                if stack.is_empty() {
                    top_start = range.start;
                }
                match tag {
                    Tag::Heading { level, .. } => stack.push(ContainerBuilder::Heading {
                        level: heading_to_u8(level),
                        runs: Vec::new(),
                        byte_offset: abs_start,
                    }),
                    Tag::Paragraph => stack.push(ContainerBuilder::Paragraph {
                        runs: Vec::new(),
                        byte_offset: abs_start,
                    }),
                    Tag::HtmlBlock => stack.push(ContainerBuilder::HtmlBlock {
                        runs: Vec::new(),
                        byte_offset: abs_start,
                    }),
                    Tag::CodeBlock(kind) => {
                        let info = match kind {
                            CodeBlockKind::Indented => String::new(),
                            CodeBlockKind::Fenced(s) => sanitize_visible_single_line(&s),
                        };
                        stack.push(ContainerBuilder::CodeBlock {
                            info,
                            code: String::new(),
                            byte_offset: abs_start,
                        });
                    }
                    Tag::BlockQuote(kind) => {
                        let label = kind.map(|k| match k {
                            pulldown_cmark::BlockQuoteKind::Note => "NOTE",
                            pulldown_cmark::BlockQuoteKind::Tip => "TIP",
                            pulldown_cmark::BlockQuoteKind::Important => "IMPORTANT",
                            pulldown_cmark::BlockQuoteKind::Warning => "WARNING",
                            pulldown_cmark::BlockQuoteKind::Caution => "CAUTION",
                        });
                        stack.push(ContainerBuilder::BlockQuote {
                            kind_label: label,
                            blocks: Vec::new(),
                            byte_offset: abs_start,
                        });
                    }
                    Tag::List(start) => stack.push(ContainerBuilder::List {
                        start,
                        items: Vec::new(),
                        byte_offset: abs_start,
                    }),
                    Tag::Item => stack.push(ContainerBuilder::Item {
                        task: None,
                        blocks: Vec::new(),
                        byte_offset: abs_start,
                    }),
                    Tag::Table(alignments) => stack.push(ContainerBuilder::Table {
                        alignments,
                        head: Vec::new(),
                        rows: Vec::new(),
                        in_head: false,
                        current_row: Vec::new(),
                        byte_offset: abs_start,
                    }),
                    Tag::TableHead => {
                        if let Some(ContainerBuilder::Table {
                            in_head,
                            current_row,
                            ..
                        }) = stack.last_mut()
                        {
                            *in_head = true;
                            current_row.clear();
                        }
                    }
                    Tag::TableRow => {
                        if let Some(ContainerBuilder::Table { current_row, .. }) = stack.last_mut()
                        {
                            current_row.clear();
                        }
                    }
                    Tag::TableCell => stack.push(ContainerBuilder::TableCell { runs: Vec::new() }),
                    Tag::Strong => mods.bold = true,
                    Tag::Emphasis => mods.italic = true,
                    Tag::Strikethrough => mods.strike = true,
                    Tag::Link { dest_url, .. } | Tag::Image { dest_url, .. } => {
                        mods.link = true;
                        link_urls.push(sanitize_strip_ansi(&dest_url));
                    }
                    Tag::FootnoteDefinition(_)
                    | Tag::DefinitionList
                    | Tag::DefinitionListTitle
                    | Tag::DefinitionListDefinition
                    | Tag::Superscript
                    | Tag::Subscript
                    | Tag::MetadataBlock(_) => {}
                }
            }
            Event::End(tag_end) => match tag_end {
                TagEnd::Strong => mods.bold = false,
                TagEnd::Emphasis => mods.italic = false,
                TagEnd::Strikethrough => mods.strike = false,
                TagEnd::Link | TagEnd::Image => {
                    if let Some(url) = link_urls.pop()
                        && !url.is_empty()
                    {
                        push_inline_run(
                            &mut stack,
                            format!(" ({url})"),
                            InlineModifiers {
                                link: false,
                                ..InlineModifiers::empty()
                            },
                            abs_start,
                        );
                    }
                    mods.link = !link_urls.is_empty();
                }
                TagEnd::TableHead => {
                    if let Some(ContainerBuilder::Table {
                        head,
                        in_head,
                        current_row,
                        ..
                    }) = stack.last_mut()
                    {
                        *head = std::mem::take(current_row);
                        *in_head = false;
                    }
                }
                TagEnd::TableRow => {
                    if let Some(ContainerBuilder::Table {
                        rows,
                        in_head,
                        current_row,
                        ..
                    }) = stack.last_mut()
                        && !*in_head
                    {
                        rows.push(std::mem::take(current_row));
                    }
                }
                TagEnd::TableCell => {
                    if let Some(ContainerBuilder::TableCell { runs }) = stack.pop()
                        && let Some(ContainerBuilder::Table { current_row, .. }) = stack.last_mut()
                    {
                        current_row.push(runs);
                    }
                }
                TagEnd::Item => {
                    if let Some(ContainerBuilder::Item {
                        task,
                        blocks,
                        byte_offset,
                    }) = stack.pop()
                        && let Some(ContainerBuilder::List { items, .. }) = stack.last_mut()
                    {
                        items.push(ListItem {
                            task,
                            blocks,
                            byte_offset,
                        });
                    }
                }
                TagEnd::Heading(_)
                | TagEnd::Paragraph
                | TagEnd::HtmlBlock
                | TagEnd::CodeBlock
                | TagEnd::BlockQuote(_)
                | TagEnd::List(_)
                | TagEnd::Table => {
                    let Some(done) = stack.pop() else {
                        continue;
                    };
                    if let Some(block) = finish_block(done) {
                        attach_or_emit_top(
                            block,
                            top_start..range.end,
                            &mut stack,
                            &mut top_blocks,
                        );
                    }
                }
                TagEnd::FootnoteDefinition
                | TagEnd::DefinitionList
                | TagEnd::DefinitionListTitle
                | TagEnd::DefinitionListDefinition
                | TagEnd::Superscript
                | TagEnd::Subscript
                | TagEnd::MetadataBlock(_) => {}
            },
            Event::Text(_) => unreachable!("handled prior to flush_pending_text"),
            Event::Code(code) => {
                let clean = sanitize_strip_ansi(&code);
                let mut code_mods = mods;
                code_mods.code = true;
                push_inline_run(&mut stack, clean, code_mods, abs_start);
            }
            Event::InlineMath(math) | Event::DisplayMath(math) => {
                push_inline_run(&mut stack, sanitize_strip_ansi(&math), mods, abs_start);
            }
            Event::Html(html) | Event::InlineHtml(html) => {
                push_inline_run(&mut stack, sanitize_strip_ansi(&html), mods, abs_start);
            }
            Event::FootnoteReference(label) => {
                let clean = sanitize_strip_ansi(&label);
                if !clean.is_empty() {
                    push_inline_run(&mut stack, format!("[^{clean}]"), mods, abs_start);
                }
            }
            Event::SoftBreak => {
                push_inline_run(&mut stack, " ".to_string(), mods, abs_start);
            }
            Event::HardBreak => {
                push_inline_run(&mut stack, "\n".to_string(), mods, abs_start);
            }
            Event::Rule => {
                attach_or_emit_top(
                    MdBlock::Rule {
                        byte_offset: abs_start,
                    },
                    range,
                    &mut stack,
                    &mut top_blocks,
                );
            }
            Event::TaskListMarker(checked) => {
                if let Some(ContainerBuilder::Item { task, .. }) = stack
                    .iter_mut()
                    .rev()
                    .find(|c| matches!(c, ContainerBuilder::Item { .. }))
                {
                    *task = Some(checked);
                }
            }
        }
    }

    flush_pending_text(&mut pending_text, pending_text_start, &mut stack, mods);

    // Flush any still-open containers (e.g. unclosed streaming paragraph or code block)
    while let Some(open) = stack.pop() {
        match open {
            ContainerBuilder::TableCell { runs } => {
                if let Some(ContainerBuilder::Table { current_row, .. }) = stack.last_mut() {
                    current_row.push(runs);
                }
            }
            ContainerBuilder::Item {
                task,
                blocks,
                byte_offset,
            } => {
                if let Some(ContainerBuilder::List { items, .. }) = stack.last_mut() {
                    items.push(ListItem {
                        task,
                        blocks,
                        byte_offset,
                    });
                }
            }
            other => {
                if let Some(block) = finish_block(other) {
                    attach_or_emit_top(block, top_start..input.len(), &mut stack, &mut top_blocks);
                }
            }
        }
    }

    top_blocks
}

fn flush_pending_text(
    pending_text: &mut String,
    byte_offset: usize,
    stack: &mut [ContainerBuilder],
    mods: InlineModifiers,
) {
    if pending_text.is_empty() {
        return;
    }
    let clean = sanitize_strip_ansi(pending_text);
    pending_text.clear();
    if clean.is_empty() {
        return;
    }
    if let Some(ContainerBuilder::CodeBlock { code, .. }) = stack.last_mut() {
        code.push_str(&clean);
    } else {
        push_inline_run(stack, clean, mods, byte_offset);
    }
}

fn finish_block(builder: ContainerBuilder) -> Option<MdBlock> {
    match builder {
        ContainerBuilder::Heading {
            level,
            runs,
            byte_offset,
        } => Some(MdBlock::Heading {
            level,
            runs,
            byte_offset,
        }),
        ContainerBuilder::Paragraph { runs, byte_offset } => {
            Some(MdBlock::Paragraph { runs, byte_offset })
        }
        ContainerBuilder::HtmlBlock { runs, byte_offset } => {
            if runs.iter().all(|r| r.text.trim().is_empty()) {
                None
            } else {
                Some(MdBlock::Paragraph { runs, byte_offset })
            }
        }
        ContainerBuilder::CodeBlock {
            info,
            code,
            byte_offset,
        } => Some(MdBlock::CodeBlock {
            info,
            code,
            byte_offset,
        }),
        ContainerBuilder::BlockQuote {
            kind_label,
            blocks,
            byte_offset,
        } => Some(MdBlock::BlockQuote {
            kind_label,
            blocks,
            byte_offset,
        }),
        ContainerBuilder::List {
            start,
            items,
            byte_offset,
        } => Some(MdBlock::List {
            start,
            items,
            byte_offset,
        }),
        ContainerBuilder::Table {
            alignments,
            head,
            mut rows,
            in_head,
            current_row,
            byte_offset,
        } => {
            if !current_row.is_empty() && !in_head {
                rows.push(current_row);
            }
            Some(MdBlock::Table {
                alignments,
                head,
                rows,
                byte_offset,
            })
        }
        ContainerBuilder::Item { .. } | ContainerBuilder::TableCell { .. } => None,
    }
}

fn attach_or_emit_top(
    block: MdBlock,
    range: Range<usize>,
    stack: &mut [ContainerBuilder],
    top_blocks: &mut Vec<ParsedTopBlock>,
) {
    if let Some(
        ContainerBuilder::BlockQuote { blocks, .. } | ContainerBuilder::Item { blocks, .. },
    ) = stack.last_mut()
    {
        blocks.push(block);
        return;
    }
    top_blocks.push(ParsedTopBlock { block, range });
}

fn push_inline_run(
    stack: &mut [ContainerBuilder],
    text: String,
    mods: InlineModifiers,
    byte_offset: usize,
) {
    if text.is_empty() {
        return;
    }
    if let Some(runs) = stack.iter_mut().rev().find_map(|c| match c {
        ContainerBuilder::Heading { runs, .. }
        | ContainerBuilder::Paragraph { runs, .. }
        | ContainerBuilder::HtmlBlock { runs, .. }
        | ContainerBuilder::TableCell { runs } => Some(runs),
        _ => None,
    }) {
        if let Some(last) = runs.last_mut()
            && last.mods == mods
        {
            last.text.push_str(&text);
        } else {
            runs.push(InlineRun { text, mods });
        }
        return;
    }

    // Bare text inside an item (tight list) -> synthesize a paragraph container or append
    if let Some(ContainerBuilder::Item {
        blocks,
        byte_offset: item_offset,
        ..
    }) = stack.last_mut()
    {
        if let Some(MdBlock::Paragraph { runs, .. }) = blocks.last_mut() {
            if let Some(last) = runs.last_mut()
                && last.mods == mods
            {
                last.text.push_str(&text);
            } else {
                runs.push(InlineRun { text, mods });
            }
        } else {
            blocks.push(MdBlock::Paragraph {
                runs: vec![InlineRun { text, mods }],
                byte_offset: byte_offset.max(*item_offset),
            });
        }
    }
}

const fn heading_to_u8(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

#[allow(clippy::too_many_arguments)]
fn render_block(
    block: &MdBlock,
    width: usize,
    prefix: &str,
    prefix_gutter_cols: u16,
    body_style: Style,
    theme: &Theme,
    code_idx: &mut usize,
    out: &mut Vec<RenderedMdLine>,
) {
    match block {
        MdBlock::Heading {
            level,
            runs,
            byte_offset,
        } => {
            let base = match level {
                1 => theme.md_h1,
                2 => theme.md_h2,
                _ => theme.md_h3,
            };
            let marker = format!("{} ", "#".repeat((*level).into()));
            let mut full_runs = vec![(marker, base)];
            for r in runs {
                full_runs.push((r.text.clone(), resolve_inline_style(base, r.mods, theme)));
            }
            wrap_styled_runs(
                &full_runs,
                width,
                prefix,
                theme.md_blockquote_bar,
                prefix_gutter_cols,
                *byte_offset,
                out,
            );
        }
        MdBlock::Paragraph { runs, byte_offset } => {
            let styled: Vec<(String, Style)> = runs
                .iter()
                .map(|r| {
                    (
                        r.text.clone(),
                        resolve_inline_style(body_style, r.mods, theme),
                    )
                })
                .collect();
            wrap_styled_runs(
                &styled,
                width,
                prefix,
                theme.md_blockquote_bar,
                prefix_gutter_cols,
                *byte_offset,
                out,
            );
        }
        MdBlock::BlockQuote {
            kind_label,
            blocks,
            byte_offset,
        } => {
            let quote_prefix = format!("{prefix}│ ");
            let quote_gutter = prefix_gutter_cols.saturating_add(2);
            if let Some(label) = kind_label {
                let spans = vec![
                    Span::styled(quote_prefix.clone(), theme.md_blockquote_bar),
                    Span::styled(format!("[{label}]"), theme.md_h3),
                ];
                out.push(RenderedMdLine {
                    line: Line::from(spans),
                    copyable_text: format!("[{label}]"),
                    gutter_cols: quote_gutter,
                    hard_break: true,
                    byte_offset: *byte_offset,
                    copy_badge: None,
                });
            }
            for (i, b) in blocks.iter().enumerate() {
                render_block(
                    b,
                    width,
                    &quote_prefix,
                    quote_gutter,
                    theme.md_blockquote_text,
                    theme,
                    code_idx,
                    out,
                );
                if i + 1 < blocks.len() {
                    let sep_off = out.last().map_or(b.byte_offset(), |l| l.byte_offset);
                    out.push(RenderedMdLine {
                        line: Line::from(Span::styled(
                            quote_prefix.clone(),
                            theme.md_blockquote_bar,
                        )),
                        copyable_text: String::new(),
                        gutter_cols: quote_gutter,
                        hard_break: true,
                        byte_offset: sep_off,
                        copy_badge: None,
                    });
                }
            }
        }
        MdBlock::List { start, items, .. } => {
            for (idx, item) in items.iter().enumerate() {
                let marker = match item.task {
                    Some(true) => "☑ ".to_string(),
                    Some(false) => "☐ ".to_string(),
                    None => match start {
                        Some(n) => format!("{}. ", n + idx as u64),
                        None => "• ".to_string(),
                    },
                };
                let marker_cols = UnicodeWidthStr::width(marker.as_str()) as u16;
                let first_prefix = format!("{prefix}{marker}");
                let cont_prefix = format!("{prefix}{}", " ".repeat(marker_cols as usize));
                let first_gutter = prefix_gutter_cols.saturating_add(marker_cols);

                if item.blocks.is_empty() {
                    out.push(RenderedMdLine {
                        line: Line::from(Span::styled(first_prefix, theme.muted)),
                        copyable_text: String::new(),
                        gutter_cols: first_gutter,
                        hard_break: true,
                        byte_offset: item.byte_offset,
                        copy_badge: None,
                    });
                    continue;
                }

                for (bi, b) in item.blocks.iter().enumerate() {
                    if bi == 0 {
                        let start_len = out.len();
                        render_block(
                            b,
                            width,
                            &cont_prefix,
                            first_gutter,
                            body_style,
                            theme,
                            code_idx,
                            out,
                        );
                        if let Some(first_line) = out.get_mut(start_len) {
                            // Replace first continuation spaces with the bullet/number marker,
                            // preserving any nested inner prefix suffix (e.g. `│ ` or `• `).
                            let mut rest_spans: Vec<Span<'static>> =
                                first_line.line.spans.drain(1..).collect();
                            let retained_inner = first_line.line.spans.first().and_then(|s| {
                                s.content
                                    .strip_prefix(cont_prefix.as_str())
                                    .filter(|rem| !rem.is_empty())
                                    .map(|rem| Span::styled(rem.to_string(), s.style))
                            });
                            first_line.line.spans.clear();
                            first_line
                                .line
                                .spans
                                .push(Span::styled(first_prefix.clone(), theme.md_h3));
                            if let Some(inner_span) = retained_inner {
                                first_line.line.spans.push(inner_span);
                            }
                            first_line.line.spans.append(&mut rest_spans);
                        }
                    } else {
                        render_block(
                            b,
                            width,
                            &cont_prefix,
                            first_gutter,
                            body_style,
                            theme,
                            code_idx,
                            out,
                        );
                    }
                }
            }
        }
        MdBlock::CodeBlock {
            info,
            code,
            byte_offset,
        } => {
            *code_idx += 1;
            let this_idx = *code_idx;
            render_code_block(
                this_idx,
                info,
                code,
                width,
                prefix,
                prefix_gutter_cols,
                *byte_offset,
                theme,
                out,
            );
        }
        MdBlock::Table {
            alignments,
            head,
            rows,
            byte_offset,
        } => {
            render_table(
                alignments,
                head,
                rows,
                width,
                prefix,
                prefix_gutter_cols,
                *byte_offset,
                theme,
                out,
            );
        }
        MdBlock::Rule { byte_offset } => {
            let pref_w = UnicodeWidthStr::width(prefix);
            let rule_w = width.saturating_sub(pref_w).clamp(4, 72);
            let rule_str = "─".repeat(rule_w);
            out.push(RenderedMdLine {
                line: Line::from(vec![
                    Span::styled(prefix.to_string(), theme.md_blockquote_bar),
                    Span::styled(rule_str, theme.muted),
                ]),
                copyable_text: "---".to_string(),
                gutter_cols: prefix_gutter_cols,
                hard_break: true,
                byte_offset: *byte_offset,
                copy_badge: None,
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_code_block(
    block_index: usize,
    info: &str,
    code: &str,
    width: usize,
    prefix: &str,
    prefix_gutter_cols: u16,
    byte_offset: usize,
    theme: &Theme,
    out: &mut Vec<RenderedMdLine>,
) {
    let lang = Language::from_fence_info(info);
    let label = if info.trim().is_empty() {
        format!("code #{block_index}")
    } else {
        format!("{} #{block_index}", info.trim())
    };
    let badge_text = "[copy]";
    let pref_w = UnicodeWidthStr::width(prefix);
    let inner_w = width.saturating_sub(pref_w + 2).max(4);
    let lead = format!("┌─ {label} ");
    let lead_w = UnicodeWidthStr::width(lead.as_str());
    let badge_w = UnicodeWidthStr::width(badge_text);
    let dash_fill = inner_w.saturating_sub(lead_w + badge_w).max(1);
    let badge_start_col = (pref_w + lead_w + dash_fill) as u16;
    let badge_end_col = badge_start_col.saturating_add(badge_w as u16);

    out.push(RenderedMdLine {
        line: Line::from(vec![
            Span::styled(prefix.to_string(), theme.md_blockquote_bar),
            Span::styled(
                format!("{lead}{}", "─".repeat(dash_fill)),
                theme.md_code_border,
            ),
            Span::styled(badge_text.to_string(), theme.md_code_copy_badge),
            Span::styled("─".to_string(), theme.md_code_border),
        ]),
        copyable_text: String::new(),
        gutter_cols: prefix_gutter_cols + (lead_w + dash_fill + badge_w + 1) as u16,
        hard_break: true,
        byte_offset,
        copy_badge: Some(CopyBadgeHitbox {
            block_index,
            col_range: badge_start_col..badge_end_col,
        }),
    });

    let code_prefix = format!("{prefix}│ ");
    let code_gutter = prefix_gutter_cols.saturating_add(2);
    let code_avail = width.saturating_sub(pref_w + 2).max(4);
    let mut hl_state = HighlightLineState::Normal;

    let trimmed_code = code.strip_suffix('\n').unwrap_or(code);
    let mut next_byte_off = byte_offset.saturating_add(1);
    for raw_line in trimmed_code.split('\n') {
        let (spans, next_state) = highlight_line(raw_line, lang, hl_state, theme);
        hl_state = next_state;
        if spans.is_empty() {
            out.push(RenderedMdLine {
                line: Line::from(Span::styled(code_prefix.clone(), theme.md_code_border)),
                copyable_text: String::new(),
                gutter_cols: code_gutter,
                hard_break: true,
                byte_offset: next_byte_off,
                copy_badge: None,
            });
            next_byte_off = next_byte_off.saturating_add(1);
            continue;
        }
        let runs: Vec<(String, Style)> = spans
            .into_iter()
            .map(|s| (s.content.into_owned(), s.style))
            .collect();
        wrap_code_runs(
            &runs,
            code_avail,
            &code_prefix,
            theme.md_code_border,
            code_gutter,
            &mut next_byte_off,
            out,
        );
    }

    let foot_w = width.saturating_sub(pref_w + 1).clamp(4, 60);
    let foot_off = out
        .last()
        .map_or(byte_offset, |l| l.byte_offset.saturating_add(1));
    out.push(RenderedMdLine {
        line: Line::from(vec![
            Span::styled(prefix.to_string(), theme.md_blockquote_bar),
            Span::styled(format!("└{}", "─".repeat(foot_w)), theme.md_code_border),
        ]),
        copyable_text: String::new(),
        gutter_cols: prefix_gutter_cols + (foot_w as u16) + 1,
        hard_break: true,
        byte_offset: foot_off,
        copy_badge: None,
    });
}

#[allow(clippy::too_many_arguments)]
fn render_table(
    alignments: &[Alignment],
    head: &[Vec<InlineRun>],
    rows: &[Vec<Vec<InlineRun>>],
    width: usize,
    prefix: &str,
    prefix_gutter_cols: u16,
    byte_offset: usize,
    theme: &Theme,
    out: &mut Vec<RenderedMdLine>,
) {
    let cols = head
        .len()
        .max(rows.iter().map(Vec::len).max().unwrap_or(0))
        .max(alignments.len());
    if cols == 0 {
        return;
    }

    let cell_text = |runs: &[InlineRun]| -> String {
        runs.iter()
            .map(|r| r.text.as_str())
            .collect::<String>()
            .replace('\n', " ")
    };

    let mut col_widths = vec![3usize; cols];
    for (c, cell) in head.iter().enumerate() {
        col_widths[c] = col_widths[c].max(UnicodeWidthStr::width(cell_text(cell).as_str()));
    }
    for row in rows {
        for (c, cell) in row.iter().enumerate() {
            col_widths[c] = col_widths[c].max(UnicodeWidthStr::width(cell_text(cell).as_str()));
        }
    }

    let pref_w = UnicodeWidthStr::width(prefix);
    let overhead = cols * 3 + 1;
    let max_content = width.saturating_sub(pref_w + overhead).max(cols * 2);
    let total_content: usize = col_widths.iter().sum();
    if total_content > max_content {
        for w in &mut col_widths {
            *w = ((*w * max_content) / total_content.max(1)).max(2);
        }
    }

    let border_line = |left: &str, mid: &str, right: &str| -> String {
        let mut s = String::from(left);
        for (i, &w) in col_widths.iter().enumerate() {
            if i > 0 {
                s.push_str(mid);
            }
            s.push_str(&"─".repeat(w + 2));
        }
        s.push_str(right);
        s
    };

    out.push(RenderedMdLine {
        line: Line::from(vec![
            Span::styled(prefix.to_string(), theme.md_blockquote_bar),
            Span::styled(border_line("┌", "┬", "┐"), theme.md_table_border),
        ]),
        copyable_text: String::new(),
        gutter_cols: prefix_gutter_cols,
        hard_break: true,
        byte_offset,
        copy_badge: None,
    });

    let push_row = |cells: &[Vec<InlineRun>], is_header: bool, out: &mut Vec<RenderedMdLine>| {
        let mut spans = vec![Span::styled(prefix.to_string(), theme.md_blockquote_bar)];
        let mut copy_row = Vec::new();
        for (c, &w) in col_widths.iter().enumerate() {
            spans.push(Span::styled("│ ".to_string(), theme.md_table_border));
            let raw = cells.get(c).map_or_else(String::new, |r| cell_text(r));
            let fitted = truncate_to_width(&raw, w);
            let align = alignments.get(c).copied().unwrap_or(Alignment::None);
            let padded = pad_to_width(&fitted, w, align);
            copy_row.push(fitted);
            let style = if is_header {
                theme.md_table_header
            } else {
                theme.assistant_body
            };
            spans.push(Span::styled(padded, style));
            spans.push(Span::styled(" ".to_string(), theme.md_table_border));
        }
        spans.push(Span::styled("│".to_string(), theme.md_table_border));
        out.push(RenderedMdLine {
            line: Line::from(spans),
            copyable_text: copy_row.join(" | "),
            gutter_cols: prefix_gutter_cols,
            hard_break: true,
            byte_offset,
            copy_badge: None,
        });
    };

    if !head.is_empty() {
        push_row(head, true, out);
        out.push(RenderedMdLine {
            line: Line::from(vec![
                Span::styled(prefix.to_string(), theme.md_blockquote_bar),
                Span::styled(border_line("├", "┼", "┤"), theme.md_table_border),
            ]),
            copyable_text: String::new(),
            gutter_cols: prefix_gutter_cols,
            hard_break: true,
            byte_offset,
            copy_badge: None,
        });
    }
    for row in rows {
        push_row(row, false, out);
    }

    out.push(RenderedMdLine {
        line: Line::from(vec![
            Span::styled(prefix.to_string(), theme.md_blockquote_bar),
            Span::styled(border_line("└", "┴", "┘"), theme.md_table_border),
        ]),
        copyable_text: String::new(),
        gutter_cols: prefix_gutter_cols,
        hard_break: true,
        byte_offset,
        copy_badge: None,
    });
}

fn truncate_to_width(text: &str, max_w: usize) -> String {
    if UnicodeWidthStr::width(text) <= max_w {
        return text.to_string();
    }
    let mut out = String::new();
    let mut w = 0usize;
    let target = max_w.saturating_sub(1);
    for g in text.graphemes(true) {
        let gw = UnicodeWidthStr::width(g);
        if w + gw > target {
            break;
        }
        out.push_str(g);
        w += gw;
    }
    if max_w >= 1 {
        out.push('…');
    }
    out
}

fn pad_to_width(text: &str, width: usize, align: Alignment) -> String {
    let cur = UnicodeWidthStr::width(text);
    if cur >= width {
        return text.to_string();
    }
    let pad = width - cur;
    match align {
        Alignment::Right => format!("{}{}", " ".repeat(pad), text),
        Alignment::Center => {
            let left = pad / 2;
            let right = pad - left;
            format!("{}{}{}", " ".repeat(left), text, " ".repeat(right))
        }
        Alignment::Left | Alignment::None => format!("{}{}", text, " ".repeat(pad)),
    }
}

fn resolve_inline_style(base: Style, mods: InlineModifiers, theme: &Theme) -> Style {
    if mods.code {
        return theme.md_inline_code;
    }
    let mut style = if mods.link { theme.md_link } else { base };
    if mods.bold {
        style = style.add_modifier(Modifier::BOLD);
    }
    if mods.italic {
        style = style.add_modifier(Modifier::ITALIC);
    }
    if mods.strike {
        style = style.add_modifier(Modifier::CROSSED_OUT);
    }
    style
}

/// Word/grapheme wrap styled runs to `width` cells, preserving prefix gutter and hard vs soft breaks.
fn wrap_styled_runs(
    runs: &[(String, Style)],
    total_width: usize,
    prefix: &str,
    prefix_style: Style,
    gutter_cols: u16,
    byte_offset: usize,
    out: &mut Vec<RenderedMdLine>,
) {
    let pref_w = UnicodeWidthStr::width(prefix);
    let content_width = total_width.saturating_sub(pref_w).max(4);

    let mut cur_spans: Vec<Span<'static>> = Vec::new();
    let mut cur_copy = String::new();
    let mut cur_w = 0usize;
    let mut line_seq = 0usize;

    let flush_line = |spans: &mut Vec<Span<'static>>,
                      copy: &mut String,
                      w: &mut usize,
                      hard_break: bool,
                      seq: &mut usize,
                      out: &mut Vec<RenderedMdLine>| {
        let mut line_spans = Vec::with_capacity(spans.len() + 1);
        if !prefix.is_empty() {
            line_spans.push(Span::styled(prefix.to_string(), prefix_style));
        }
        line_spans.append(spans);
        out.push(RenderedMdLine {
            line: Line::from(line_spans),
            copyable_text: std::mem::take(copy),
            gutter_cols,
            hard_break,
            byte_offset: byte_offset.saturating_add(*seq),
            copy_badge: None,
        });
        *w = 0;
        *seq += 1;
    };

    for (text, style) in runs {
        let mut segments = text.split('\n').peekable();
        while let Some(segment) = segments.next() {
            for token in split_wrap_tokens(segment) {
                let tw = UnicodeWidthStr::width(token);
                if cur_w > 0 && cur_w + tw > content_width {
                    flush_line(
                        &mut cur_spans,
                        &mut cur_copy,
                        &mut cur_w,
                        false,
                        &mut line_seq,
                        out,
                    );
                    if token.chars().all(char::is_whitespace) {
                        // Preserve the source separator for copy and reflow.
                        out.last_mut().unwrap().copyable_text.push_str(token);
                        continue;
                    }
                }
                if tw > content_width {
                    for g in token.graphemes(true) {
                        let gw = UnicodeWidthStr::width(g).max(usize::from(!g.is_empty()));
                        if cur_w > 0 && cur_w + gw > content_width {
                            flush_line(
                                &mut cur_spans,
                                &mut cur_copy,
                                &mut cur_w,
                                false,
                                &mut line_seq,
                                out,
                            );
                        }
                        push_styled_text(&mut cur_spans, g, *style);
                        cur_copy.push_str(g);
                        cur_w += gw;
                    }
                } else {
                    push_styled_text(&mut cur_spans, token, *style);
                    cur_copy.push_str(token);
                    cur_w += tw;
                }
            }
            if segments.peek().is_some() {
                flush_line(
                    &mut cur_spans,
                    &mut cur_copy,
                    &mut cur_w,
                    true,
                    &mut line_seq,
                    out,
                );
            }
        }
    }

    if !cur_spans.is_empty() || line_seq == 0 {
        flush_line(
            &mut cur_spans,
            &mut cur_copy,
            &mut cur_w,
            true,
            &mut line_seq,
            out,
        );
    }
}

fn wrap_code_runs(
    runs: &[(String, Style)],
    code_width: usize,
    prefix: &str,
    prefix_style: Style,
    gutter_cols: u16,
    byte_offset: &mut usize,
    out: &mut Vec<RenderedMdLine>,
) {
    let mut cur_spans: Vec<Span<'static>> = Vec::new();
    let mut cur_copy = String::new();
    let mut cur_w = 0usize;

    for (text, style) in runs {
        for g in text.graphemes(true) {
            let gw = UnicodeWidthStr::width(g).max(usize::from(!g.is_empty()));
            if cur_w > 0 && cur_w + gw > code_width {
                let mut line_spans = vec![Span::styled(prefix.to_string(), prefix_style)];
                line_spans.append(&mut cur_spans);
                out.push(RenderedMdLine {
                    line: Line::from(line_spans),
                    copyable_text: std::mem::take(&mut cur_copy),
                    gutter_cols,
                    hard_break: false,
                    byte_offset: *byte_offset,
                    copy_badge: None,
                });
                *byte_offset = byte_offset.saturating_add(1);
                cur_w = 0;
            }
            push_styled_text(&mut cur_spans, g, *style);
            cur_copy.push_str(g);
            cur_w += gw;
        }
    }

    let mut line_spans = vec![Span::styled(prefix.to_string(), prefix_style)];
    line_spans.append(&mut cur_spans);
    out.push(RenderedMdLine {
        line: Line::from(line_spans),
        copyable_text: cur_copy,
        gutter_cols,
        hard_break: true,
        byte_offset: *byte_offset,
        copy_badge: None,
    });
    *byte_offset = byte_offset.saturating_add(1);
}

fn push_styled_text(spans: &mut Vec<Span<'static>>, text: &str, style: Style) {
    if text.is_empty() {
        return;
    }
    if let Some(last) = spans.last_mut()
        && last.style == style
    {
        let mut s = last.content.to_string();
        s.push_str(text);
        last.content = s.into();
        return;
    }
    spans.push(Span::styled(text.to_string(), style));
}

fn split_wrap_tokens(segment: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut start = 0usize;
    let mut in_ws = false;
    for (idx, ch) in segment.char_indices() {
        let is_ws = ch.is_whitespace();
        if idx == 0 {
            in_ws = is_ws;
            continue;
        }
        if is_ws != in_ws {
            tokens.push(&segment[start..idx]);
            start = idx;
            in_ws = is_ws;
        }
    }
    if start < segment.len() {
        tokens.push(&segment[start..]);
    }
    tokens
}

/// Styling and prefix configuration for [`wrap_plain_text`].
#[derive(Debug, Clone, Copy)]
pub struct PlainWrapStyle<'a> {
    pub first_prefix: &'a str,
    pub cont_prefix: &'a str,
    pub prefix_style: Style,
    pub body_style: Style,
    pub gutter_cols: u16,
    pub byte_offset: usize,
}

/// Helper to wrap plain pre-sanitized single lines for non-markdown blocks (e.g., user prompts).
#[must_use]
pub fn wrap_plain_text(
    text: &str,
    total_width: usize,
    opts: PlainWrapStyle<'_>,
) -> Vec<RenderedMdLine> {
    let PlainWrapStyle {
        first_prefix,
        cont_prefix,
        prefix_style,
        body_style,
        gutter_cols,
        byte_offset,
    } = opts;
    let pref_w = UnicodeWidthStr::width(first_prefix).max(UnicodeWidthStr::width(cont_prefix));
    let content_w = total_width.saturating_sub(pref_w).max(4);
    let mut out = Vec::new();
    let mut line_idx = 0usize;

    for raw_line in text.split('\n') {
        let mut cur_text = String::new();
        let mut cur_w = 0usize;
        if raw_line.is_empty() {
            let p = if line_idx == 0 {
                first_prefix
            } else {
                cont_prefix
            };
            out.push(RenderedMdLine {
                line: Line::from(Span::styled(p.to_string(), prefix_style)),
                copyable_text: String::new(),
                gutter_cols,
                hard_break: true,
                byte_offset: byte_offset.saturating_add(line_idx),
                copy_badge: None,
            });
            line_idx += 1;
            continue;
        }
        for g in raw_line.graphemes(true) {
            let gw = UnicodeWidthStr::width(g).max(1);
            if cur_w > 0 && cur_w + gw > content_w {
                let p = if line_idx == 0 {
                    first_prefix
                } else {
                    cont_prefix
                };
                out.push(RenderedMdLine {
                    line: Line::from(vec![
                        Span::styled(p.to_string(), prefix_style),
                        Span::styled(std::mem::take(&mut cur_text), body_style),
                    ]),
                    copyable_text: String::new(),
                    gutter_cols,
                    hard_break: false,
                    byte_offset: byte_offset.saturating_add(line_idx),
                    copy_badge: None,
                });
                cur_w = 0;
                line_idx += 1;
            }
            cur_text.push_str(g);
            cur_w += gw;
        }
        let p = if line_idx == 0 {
            first_prefix
        } else {
            cont_prefix
        };
        let copy = cur_text.clone();
        out.push(RenderedMdLine {
            line: Line::from(vec![
                Span::styled(p.to_string(), prefix_style),
                Span::styled(cur_text, body_style),
            ]),
            copyable_text: copy,
            gutter_cols,
            hard_break: true,
            byte_offset: byte_offset.saturating_add(line_idx),
            copy_badge: None,
        });
        line_idx += 1;
    }

    // Ensure copyable_text is populated on wrapped lines too
    let mut offset = byte_offset;
    for line in &mut out {
        if line.copyable_text.is_empty() && line.line.spans.len() > 1 {
            line.copyable_text = line.line.spans[1..]
                .iter()
                .map(|s| s.content.as_ref())
                .collect();
        }
        line.byte_offset = offset;
        offset = offset.saturating_add(line.copyable_text.len() + usize::from(line.hard_break));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::tui::theme::{ColorDepth, ThemePolarity};

    #[test]
    fn incremental_committed_bytes_advances_monotonically_during_streaming() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let mut cache = IncrementalMarkdownCache::new();

        // Single streaming paragraph: not yet committed
        cache.update("First paragraph streaming", false);
        assert_eq!(cache.committed_bytes(), 0);
        assert_eq!(cache.committed_block_count(), 0);
        assert_eq!(cache.active_block_count(), 1);

        // Second paragraph starts after blank line -> first paragraph commits permanently
        let chunk2 = "First paragraph streaming.\n\nSecond paragraph ";
        cache.update(chunk2, false);
        let committed_after_p1 = cache.committed_bytes();
        assert!(committed_after_p1 > 0);
        assert_eq!(cache.committed_block_count(), 1);
        assert_eq!(cache.active_block_count(), 1);

        // Streaming more into second paragraph keeps committed_bytes stable
        let chunk3 = "First paragraph streaming.\n\nSecond paragraph continues with **bold** text.";
        cache.update(chunk3, false);
        assert_eq!(cache.committed_bytes(), committed_after_p1);

        // Finalize commits everything
        cache.update(chunk3, true);
        assert_eq!(cache.committed_bytes(), cache.sanitized_text().len());
        assert_eq!(cache.committed_block_count(), 2);
        assert_eq!(cache.active_block_count(), 0);

        let lines = cache.render(60, &theme);
        assert!(!lines.is_empty());
    }

    #[test]
    fn code_blocks_and_tables_and_copy_badges_render_and_strip_osc_escapes() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let md = concat!(
            "# Heading\n\n",
            "| ColA | ColB |\n|---|---:|\n| x | 42 |\n\n",
            "```rust\nfn main() {}\n```\n\n",
            "\x1b]52;c;evil\x07[click](https://example.com)",
        );
        let mut cache = IncrementalMarkdownCache::new();
        cache.update(md, true);

        let codes = cache.code_blocks();
        assert_eq!(codes.len(), 1);
        assert_eq!(codes[0].index, 1);
        assert_eq!(codes[0].language, "rust");
        assert_eq!(codes[0].code, "fn main() {}\n");

        let rendered = cache.render(80, &theme);
        let badges: Vec<&CopyBadgeHitbox> = rendered
            .iter()
            .filter_map(|l| l.copy_badge.as_ref())
            .collect();
        assert_eq!(badges.len(), 1);
        assert_eq!(badges[0].block_index, 1);
        assert!(!badges[0].col_range.is_empty());

        let joined: String = rendered
            .iter()
            .map(|l| {
                l.line
                    .spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("ColA"));
        assert!(joined.contains("┌─ rust #1"));
        assert!(joined.contains("[copy]"));
        assert!(joined.contains("click (https://example.com)"));
        assert!(!joined.contains("evil"));
    }

    #[test]
    fn html_entities_and_html_blocks_are_sanitized_without_esc_c1_bel_or_bidi() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let md = concat!(
            "Prefix &#x1b;]52;c;AAAA&#x07; middle &#x202e;evil &Tab; &#x9b;2J\n\n",
            "before&#x0d;after\n\n",
            "`code&#x1b;&#x07;`\n\n",
            "[x](&#x1b;]8;;http://evil&#x07;) ![img](&#x1b;]52;c;BB&#x07;)\n\n",
            "<span>&#x202e;inline-html</span>\n\n",
            "```&#x1b;[31mrust\nlet a = 1;\n```\n\n",
            "<div>top-html</div>\n\n",
            "> <div>quoted-html</div>\n",
        );
        let mut cache = IncrementalMarkdownCache::new();
        cache.update(md, true);
        let rendered = cache.render(80, &theme);
        assert!(!rendered.is_empty());

        let has_forbidden = |s: &str| {
            s.chars().any(|c| {
                c == '\x1b'
                    || c == '\x07'
                    || c == '\r'
                    || c == '\t'
                    || ('\u{0080}'..='\u{009f}').contains(&c)
                    || crate::ui::tui::sanitize::is_bidi_control(c)
            })
        };

        let mut all_text = String::new();
        for rl in &rendered {
            assert!(
                !has_forbidden(&rl.copyable_text),
                "bad copyable_text: {:?}",
                rl.copyable_text
            );
            all_text.push_str(&rl.copyable_text);
            all_text.push('\n');
            for sp in &rl.line.spans {
                assert!(
                    !has_forbidden(sp.content.as_ref()),
                    "bad span: {:?}",
                    sp.content
                );
            }
        }
        assert!(all_text.contains("top-html"));
        assert!(all_text.contains("quoted-html"));
        assert!(all_text.contains("inline-html"));
        assert!(all_text.contains("evil"));
        assert!(all_text.contains("after"));
        assert!(!all_text.contains("before"));

        let codes = cache.code_blocks();
        assert_eq!(codes.len(), 1);
        assert!(!has_forbidden(&codes[0].language));
        assert!(codes[0].language.contains("^[[31mrust"));
    }

    #[test]
    fn rendered_byte_offsets_are_monotonically_non_decreasing_across_lists_and_code_blocks() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let md = concat!(
            "Intro paragraph.\n\n",
            "- first tight item\n",
            "- second tight item\n",
            "- third tight item\n\n",
            "```rust\n",
            "let a = 1;\n",
            "let b = 2;\n",
            "let c = 3;\n",
            "```\n\n",
            "> Quote line 1\n>\n> Quote line 2\n\n",
            "Outro paragraph.\n",
        );
        let mut cache = IncrementalMarkdownCache::new();
        cache.update(md, true);
        let rendered = cache.render(50, &theme);
        assert!(rendered.len() >= 10);
        for pair in rendered.windows(2) {
            assert!(
                pair[0].byte_offset <= pair[1].byte_offset,
                "non-monotonic byte_offset: {} -> {} ({:?} -> {:?})",
                pair[0].byte_offset,
                pair[1].byte_offset,
                pair[0].copyable_text,
                pair[1].copyable_text
            );
        }
        let second_item = rendered
            .iter()
            .find(|l| l.copyable_text.contains("second tight item"))
            .expect("second tight item rendered");
        assert!(second_item.byte_offset > 0);
    }

    #[test]
    fn wrap_plain_text_and_code_block_emit_strictly_increasing_byte_offsets() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let plain = wrap_plain_text(
            &"w".repeat(120),
            20,
            PlainWrapStyle {
                first_prefix: "  ",
                cont_prefix: "  ",
                prefix_style: Style::default(),
                body_style: Style::default(),
                gutter_cols: 2,
                byte_offset: 10,
            },
        );
        assert!(plain.len() >= 5);
        for pair in plain.windows(2) {
            assert!(pair[0].byte_offset < pair[1].byte_offset);
        }

        let mut md = IncrementalMarkdownCache::new();
        md.update(&format!("```rs\n{}\n```", "x".repeat(120)), true);
        let code_lines = md.render(24, &theme);
        assert!(code_lines.len() >= 5);
        for pair in code_lines.windows(2) {
            assert!(pair[0].byte_offset < pair[1].byte_offset);
        }
    }

    #[test]
    fn nested_list_preserves_blockquote_and_sublist_prefixes() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let mut md = IncrementalMarkdownCache::new();
        md.update("- > quoted item\n- - nested bullet\n", true);
        let rendered = md.render(60, &theme);
        let lines_text: Vec<String> = rendered
            .iter()
            .map(|l| {
                l.line
                    .spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect();
        assert!(
            lines_text
                .iter()
                .any(|s| s.contains('•') && s.contains("│ ") && s.contains("quoted item")),
            "lines={lines_text:?}"
        );
        assert!(
            lines_text
                .iter()
                .any(|s| s.matches('•').count() >= 2 && s.contains("nested bullet")),
            "lines={lines_text:?}"
        );
    }
}

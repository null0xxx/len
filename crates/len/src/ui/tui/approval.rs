//! Full-canvas adaptive Approval Workspace (`W ⊥ L` prioritization, off-thread `-U3` diffs,
//! Reject-with-Feedback, extra confirmation guardrails) and governance modals
//! (Law Authorization, Ask-mode `run_command`, `/amend` pre-probe confirmation, `/revert`).

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use len_core::{ActorSandboxMode, Composer, ConfirmId, OpId, ProposalId, ProposalUserDecision};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use crate::engine::{CommandApprovalRequest, LawAuthView, ProposalView, RevertView};
use crate::workspace::{AmendStageOutput, LawAuthPreview};

use super::highlight::diff_line_style;
use super::sanitize::{sanitize_visible, sanitize_visible_single_line};
use super::theme::Theme;
use super::transcript::TranscriptState;
use super::{ActiveModal, ExecutionMode, WorkspaceState};
use crate::engine::StatusSnapshot;

/// Minimum width for wide 2-column split Approval Workspace; `< 110` switches to tabbed layout.
pub const WIDE_APPROVAL_MIN_WIDTH: u16 = 110;

/// Active tab in narrow (`width < 110`) Approval Workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApprovalTab {
    #[default]
    Files = 0,
    Diff = 1,
    Probes = 2,
    Transcript = 3,
}

impl ApprovalTab {
    #[must_use]
    pub const fn all() -> [Self; 4] {
        [Self::Files, Self::Diff, Self::Probes, Self::Transcript]
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Files => "1:Files",
            Self::Diff => "2:Diff",
            Self::Probes => "3:Probes",
            Self::Transcript => "4:Transcript",
        }
    }

    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Files => Self::Diff,
            Self::Diff => Self::Probes,
            Self::Probes => Self::Transcript,
            Self::Transcript => Self::Files,
        }
    }
}

/// Focus pane in wide split view (`width >= 110`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WideFocus {
    Files,
    #[default]
    Diff,
    Probes,
}

/// `W ⊥ L` layer classification ordered strictly `[LAW] < [PROTECTED] < [WORLD]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GovernanceLayer {
    Law = 0,
    Protected = 1,
    World = 2,
}

impl GovernanceLayer {
    #[must_use]
    pub fn from_str_label(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "law" => Self::Law,
            "protected" => Self::Protected,
            _ => Self::World,
        }
    }

    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Law => "[LAW]",
            Self::Protected => "[PROTECTED]",
            Self::World => "[WORLD]",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffFileEntry {
    pub path: String,
    pub kind: String,
    pub layer: GovernanceLayer,
    pub lines: Vec<String>,
    pub hunk_rows: Vec<usize>,
}

/// Precomputed off-thread diff bundle for Approval Workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedDiffBundle {
    pub entries: Vec<DiffFileEntry>,
    pub full_sanitized_diff: String,
}

/// Action emitted by [`ApprovalWorkspace`] or modals back to `TuiApp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalAction {
    None,
    ProposalDecision {
        confirm_id: ConfirmId,
        decision: ProposalUserDecision,
        feedback: Option<String>,
    },
    OpenDiffInPager(String),
    LawDecision {
        confirm_id: ConfirmId,
        approved: bool,
    },
    CommandDecision {
        op_id: OpId,
        approved: bool,
        approve_for_session: bool,
    },
    AmendCommitDecision {
        proposal_id: ProposalId,
        approved: bool,
        message: String,
    },
    RevertDecision {
        confirm_id: ConfirmId,
        approved: bool,
        force: bool,
    },
}

/// Parse and sort [`ProposalView`] diffs off-thread inside `tokio::task::spawn_blocking`.
pub async fn prepare_proposal_diffs_off_thread(proposal: ProposalView) -> PreparedDiffBundle {
    tokio::task::spawn_blocking(move || build_prepared_diff_bundle(&proposal))
        .await
        .unwrap_or_else(|_| PreparedDiffBundle {
            entries: Vec::new(),
            full_sanitized_diff: String::new(),
        })
}

/// Build `W ⊥ L`-ordered file diff entries from a [`ProposalView`] with `VisibleEscape` sanitization.
#[must_use]
pub fn build_prepared_diff_bundle(proposal: &ProposalView) -> PreparedDiffBundle {
    let full_sanitized_diff = sanitize_visible(&proposal.preview);
    let parsed_sections = parse_unified_diff_sections(&full_sanitized_diff);

    let mut entries: Vec<DiffFileEntry> = if let Some(staged) = &proposal.staged
        && !staged.diff_entries.is_empty()
    {
        staged
            .diff_entries
            .iter()
            .map(|de| {
                let clean_path = sanitize_visible_single_line(&de.path);
                let lines = parsed_sections
                    .iter()
                    .find(|(p, _)| *p == clean_path)
                    .map(|(_, ls)| ls.clone())
                    .unwrap_or_else(|| vec![format!("{} ({})", clean_path, de.kind)]);
                let hunk_rows = find_hunk_rows(&lines);
                DiffFileEntry {
                    path: clean_path,
                    kind: sanitize_visible_single_line(&de.kind),
                    layer: GovernanceLayer::from_str_label(&de.layer),
                    lines,
                    hunk_rows,
                }
            })
            .collect()
    } else {
        parsed_sections
            .into_iter()
            .map(|(path, lines)| {
                let hunk_rows = find_hunk_rows(&lines);
                let layer = if path == "lenrek.toml" {
                    GovernanceLayer::Law
                } else {
                    GovernanceLayer::World
                };
                let kind = if lines.first().is_some_and(|l| l.starts_with("+++ "))
                    || lines
                        .iter()
                        .take(5)
                        .any(|l| l == "--- /dev/null" || l.starts_with("new file mode "))
                {
                    "added"
                } else if lines.first().is_some_and(|l| l.starts_with("--- "))
                    || lines
                        .iter()
                        .take(5)
                        .any(|l| l == "+++ /dev/null" || l.starts_with("deleted file mode "))
                {
                    "deleted"
                } else {
                    "modified"
                }
                .to_string();
                DiffFileEntry {
                    path,
                    kind,
                    layer,
                    lines,
                    hunk_rows,
                }
            })
            .collect()
    };

    // Enforce strict W ⊥ L priority order: [LAW] -> [PROTECTED] -> [WORLD], then path.
    entries.sort_by(|a, b| a.layer.cmp(&b.layer).then_with(|| a.path.cmp(&b.path)));

    PreparedDiffBundle {
        entries,
        full_sanitized_diff,
    }
}

fn parse_unified_diff_sections(sanitized_diff: &str) -> Vec<(String, Vec<String>)> {
    let lines: Vec<&str> = sanitized_diff.lines().collect();
    let mut sections: Vec<(String, Vec<String>)> = Vec::new();
    let mut cur_path: Option<String> = None;
    let mut cur_lines: Vec<String> = Vec::new();
    let mut old_rem: usize = 0;
    let mut new_rem: usize = 0;
    let mut expect_udiff_minus = false;
    let mut expect_udiff_plus = false;
    let mut in_git_header = false;

    let flush = |cur_path: &mut Option<String>,
                 cur_lines: &mut Vec<String>,
                 sections: &mut Vec<(String, Vec<String>)>| {
        if let Some(prev_p) = cur_path.take() {
            sections.push((prev_p, std::mem::take(cur_lines)));
        }
    };

    for (i, &line) in lines.iter().enumerate() {
        if old_rem > 0 || new_rem > 0 {
            if line.starts_with(' ') || line.is_empty() {
                old_rem = old_rem.saturating_sub(1);
                new_rem = new_rem.saturating_sub(1);
                cur_lines.push(line.to_string());
                continue;
            }
            if line.starts_with('-') {
                old_rem = old_rem.saturating_sub(1);
                cur_lines.push(line.to_string());
                continue;
            }
            if line.starts_with('+') {
                new_rem = new_rem.saturating_sub(1);
                cur_lines.push(line.to_string());
                continue;
            }
            if line.starts_with('\\') {
                cur_lines.push(line.to_string());
                continue;
            }
            // Unexpected non-hunk line ended the hunk early.
            old_rem = 0;
            new_rem = 0;
        }

        if let Some((o, n)) = parse_hunk_counts(line) {
            old_rem = o;
            new_rem = n;
            expect_udiff_minus = false;
            expect_udiff_plus = false;
            in_git_header = false;
            if cur_path.is_some() {
                cur_lines.push(line.to_string());
            }
            continue;
        }

        if line.starts_with("diff --git ") {
            flush(&mut cur_path, &mut cur_lines, &mut sections);
            cur_path = Some(parse_git_diff_path(line));
            cur_lines.push(line.to_string());
            in_git_header = true;
            expect_udiff_minus = true;
            expect_udiff_plus = false;
            continue;
        }

        if in_git_header
            && (line.starts_with("index ")
                || line.starts_with("new file mode ")
                || line.starts_with("deleted file mode ")
                || line.starts_with("old mode ")
                || line.starts_with("new mode ")
                || line.starts_with("similarity index ")
                || line.starts_with("rename from ")
                || line.starts_with("rename to "))
        {
            cur_lines.push(line.to_string());
            continue;
        }

        if let Some(raw_p) = line.strip_prefix("~~~ ") {
            flush(&mut cur_path, &mut cur_lines, &mut sections);
            cur_path = Some(raw_p.trim().to_string());
            cur_lines.push(line.to_string());
            expect_udiff_minus = true;
            expect_udiff_plus = false;
            in_git_header = false;
            continue;
        }

        if let Some(raw_p) = line.strip_prefix("--- ") {
            let is_udiff_header = in_git_header
                || raw_p.trim() == "/dev/null"
                || (lines.get(i + 1).is_some_and(|n| n.starts_with("+++ "))
                    && lines.get(i + 2).is_some_and(|n| n.starts_with("@@"))
                    && (!cur_lines.iter().any(|l| l.starts_with("+++ "))
                        || cur_path.as_deref().is_some_and(|cp| {
                            let stripped = raw_p.trim();
                            stripped.strip_prefix("a/").unwrap_or(stripped) == cp
                        })));
            if expect_udiff_minus && is_udiff_header {
                cur_lines.push(line.to_string());
                expect_udiff_minus = false;
                expect_udiff_plus = true;
                if in_git_header
                    && cur_path.as_deref().is_some_and(str::is_empty)
                    && raw_p.trim() != "/dev/null"
                {
                    let p = raw_p.trim();
                    cur_path = Some(p.strip_prefix("a/").unwrap_or(p).to_string());
                }
                continue;
            }
            flush(&mut cur_path, &mut cur_lines, &mut sections);
            let is_raw_udiff_pair = lines.get(i + 1).is_some_and(|n| n.starts_with("+++ "))
                && lines.get(i + 2).is_some_and(|n| n.starts_with("@@"));
            if is_raw_udiff_pair {
                let plus_p = lines[i + 1].strip_prefix("+++ ").unwrap_or("").trim();
                let minus_p = raw_p.trim();
                let derived = if plus_p != "/dev/null" && !plus_p.is_empty() {
                    plus_p.strip_prefix("b/").unwrap_or(plus_p).to_string()
                } else {
                    minus_p.strip_prefix("a/").unwrap_or(minus_p).to_string()
                };
                cur_path = Some(derived);
                cur_lines.push(line.to_string());
                expect_udiff_minus = false;
                expect_udiff_plus = true;
                in_git_header = false;
            } else {
                cur_path = Some(raw_p.trim().to_string());
                cur_lines.push(line.to_string());
                expect_udiff_minus = true;
                expect_udiff_plus = false;
                in_git_header = false;
            }
            continue;
        }

        if let Some(raw_p) = line.strip_prefix("+++ ") {
            if expect_udiff_plus {
                cur_lines.push(line.to_string());
                expect_udiff_plus = false;
                if in_git_header && raw_p.trim() != "/dev/null" {
                    let p = raw_p.trim();
                    if let Some(stripped) = p.strip_prefix("b/") {
                        cur_path = Some(stripped.to_string());
                    }
                }
                in_git_header = false;
                continue;
            }
            flush(&mut cur_path, &mut cur_lines, &mut sections);
            cur_path = Some(raw_p.trim().to_string());
            cur_lines.push(line.to_string());
            expect_udiff_minus = true;
            expect_udiff_plus = false;
            in_git_header = false;
            continue;
        }

        expect_udiff_minus = false;
        expect_udiff_plus = false;
        in_git_header = false;
        if cur_path.is_some() {
            cur_lines.push(line.to_string());
        }
    }

    flush(&mut cur_path, &mut cur_lines, &mut sections);
    sections
}

fn parse_hunk_counts(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let space_idx = rest.find(' ')?;
    let old_part = &rest[..space_idx];
    let after_old = rest[space_idx + 1..].strip_prefix('+')?;
    let new_end = after_old.find(' ')?;
    let new_part = &after_old[..new_end];
    let old_count = parse_hunk_range_len(old_part)?;
    let new_count = parse_hunk_range_len(new_part)?;
    Some((old_count, new_count))
}

fn parse_hunk_range_len(part: &str) -> Option<usize> {
    if let Some((_, count)) = part.split_once(',') {
        count.parse::<usize>().ok()
    } else {
        part.parse::<usize>().ok().map(|_| 1)
    }
}

fn parse_git_diff_path(line: &str) -> String {
    let rest = line.strip_prefix("diff --git ").unwrap_or("").trim();
    if let Some(idx) = rest.find(" b/") {
        return rest[idx + 3..].trim().to_string();
    }
    rest.split_whitespace()
        .last()
        .map(|s| s.strip_prefix("b/").unwrap_or(s))
        .unwrap_or("")
        .to_string()
}

fn find_hunk_rows(lines: &[String]) -> Vec<usize> {
    lines
        .iter()
        .enumerate()
        .filter_map(|(idx, l)| l.starts_with("@@").then_some(idx))
        .collect()
}

/// Interactive full-canvas adaptive Approval Workspace.
#[derive(Debug, Clone)]
pub struct ApprovalWorkspace {
    pub proposal: ProposalView,
    pub files: Vec<DiffFileEntry>,
    pub full_sanitized_diff: String,
    pub selected_file: usize,
    pub diff_v_scroll: usize,
    pub diff_h_scroll: usize,
    probe_scroll: ReviewScroll,
    pub governed: bool,
    inspect_only: bool,
    pub wide_focus: WideFocus,
    pub active_tab: ApprovalTab,
    pub confirm_arm: Option<String>,
    pub rejection_input: Option<Composer>,
}

impl ApprovalWorkspace {
    #[must_use]
    pub fn new(proposal: ProposalView) -> Self {
        let bundle = build_prepared_diff_bundle(&proposal);
        Self {
            proposal,
            files: bundle.entries,
            full_sanitized_diff: bundle.full_sanitized_diff,
            selected_file: 0,
            diff_v_scroll: 0,
            diff_h_scroll: 0,
            probe_scroll: ReviewScroll::default(),
            governed: true,
            inspect_only: false,
            wide_focus: WideFocus::Diff,
            active_tab: ApprovalTab::Files,
            confirm_arm: None,
            rejection_input: None,
        }
    }

    pub fn apply_prepared_diff(&mut self, bundle: PreparedDiffBundle) {
        self.files = bundle.entries;
        self.full_sanitized_diff = bundle.full_sanitized_diff;
        if self.selected_file >= self.files.len() {
            self.selected_file = self.files.len().saturating_sub(1);
        }
    }

    #[must_use]
    pub fn is_rejection_input_open(&self) -> bool {
        self.rejection_input.is_some()
    }

    pub fn close_rejection_input(&mut self) {
        self.rejection_input = None;
    }

    /// Returns `Some(reason)` when `[LAW]`, `[PROTECTED]`, `energy_after > 0`, or `0 -> 0`
    /// confirmation mandates a two-step explicit confirmation guardrail.
    #[must_use]
    pub fn extra_confirm_reason(&self) -> Option<String> {
        if self.files.iter().any(|f| f.layer == GovernanceLayer::Law) {
            return Some("touches [LAW] (lenrek.toml)".to_string());
        }
        if self
            .files
            .iter()
            .any(|f| f.layer == GovernanceLayer::Protected)
        {
            return Some("touches [PROTECTED] file(s)".to_string());
        }
        if self.proposal.energy_after > 0 {
            return Some(format!("energy > 0 (E={})", self.proposal.energy_after));
        }
        if self.governed
            && self.proposal.energy_before == 0
            && self.proposal.energy_after == 0
            && self.proposal.needs_confirm
        {
            return Some("0 → 0 needs human confirmation".to_string());
        }
        None
    }

    #[must_use]
    pub fn is_dry_run(&self) -> bool {
        self.proposal
            .staged
            .as_ref()
            .is_some_and(|s| s.dry_run_only)
    }

    #[must_use]
    pub fn is_admissible(&self) -> bool {
        !self.inspect_only
            && self.proposal.staged.as_ref().is_some_and(|s| {
                s.admissible
                    && s.proposal_id == self.proposal.proposal_id
                    && s.energy_before == self.proposal.energy_before
                    && s.energy_after == self.proposal.energy_after
                    && s.needs_confirm == self.proposal.needs_confirm
            })
    }

    fn current_diff_lines(&self) -> &[String] {
        self.files
            .get(self.selected_file)
            .map_or(&[], |f| f.lines.as_slice())
    }

    fn current_diff_line_count(&self) -> usize {
        let raw = self.current_diff_lines();
        if raw.is_empty() {
            sanitize_visible(&self.proposal.preview).lines().count()
        } else {
            raw.len()
        }
    }

    pub fn jump_next_hunk(&mut self) {
        let Some(entry) = self.files.get(self.selected_file) else {
            return;
        };
        if let Some(&next_row) = entry.hunk_rows.iter().find(|&&r| r > self.diff_v_scroll) {
            self.diff_v_scroll = next_row;
        }
    }

    pub fn jump_prev_hunk(&mut self) {
        let Some(entry) = self.files.get(self.selected_file) else {
            return;
        };
        if let Some(&prev_row) = entry
            .hunk_rows
            .iter()
            .rev()
            .find(|&&r| r < self.diff_v_scroll)
        {
            self.diff_v_scroll = prev_row;
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent, is_wide: bool) -> ApprovalAction {
        if let Some(composer) = &mut self.rejection_input {
            return handle_rejection_composer_key(composer, key, self.proposal.confirm_id)
                .unwrap_or_else(|| {
                    self.rejection_input = None;
                    ApprovalAction::None
                });
        }

        if self.confirm_arm.is_some() {
            match key.code {
                KeyCode::Char('y' | 'a') | KeyCode::Enter
                    if self.is_admissible() && !self.is_dry_run() =>
                {
                    self.confirm_arm = None;
                    return ApprovalAction::ProposalDecision {
                        confirm_id: self.proposal.confirm_id,
                        decision: ProposalUserDecision::Approve,
                        feedback: None,
                    };
                }
                KeyCode::Esc | KeyCode::Char('n') => {
                    self.confirm_arm = None;
                    return ApprovalAction::None;
                }
                _ => {
                    self.confirm_arm = None;
                }
            }
        }

        if ((is_wide && self.wide_focus == WideFocus::Probes)
            || (!is_wide && self.active_tab == ApprovalTab::Probes))
            && self.probe_scroll.navigate(key.code)
        {
            return ApprovalAction::None;
        }
        match key.code {
            KeyCode::Char('1') => {
                self.active_tab = ApprovalTab::Files;
                self.wide_focus = WideFocus::Files;
            }
            KeyCode::Char('2') => {
                self.active_tab = ApprovalTab::Diff;
                self.wide_focus = WideFocus::Diff;
            }
            KeyCode::Char('3') => {
                self.active_tab = ApprovalTab::Probes;
                self.wide_focus = WideFocus::Probes;
            }
            KeyCode::Char('4') => {
                self.active_tab = ApprovalTab::Transcript;
            }
            KeyCode::Tab => {
                if is_wide {
                    self.wide_focus = match self.wide_focus {
                        WideFocus::Files => WideFocus::Diff,
                        WideFocus::Diff => WideFocus::Probes,
                        WideFocus::Probes => WideFocus::Files,
                    };
                    self.active_tab = match self.wide_focus {
                        WideFocus::Files => ApprovalTab::Files,
                        WideFocus::Diff => ApprovalTab::Diff,
                        WideFocus::Probes => ApprovalTab::Probes,
                    };
                } else {
                    self.active_tab = self.active_tab.next();
                    self.wide_focus = match self.active_tab {
                        ApprovalTab::Files => WideFocus::Files,
                        ApprovalTab::Probes => WideFocus::Probes,
                        _ => WideFocus::Diff,
                    };
                }
            }
            KeyCode::Char('a' | 'y') => {
                if self.is_dry_run() || !self.is_admissible() {
                    return ApprovalAction::None;
                }
                if let Some(reason) = self.extra_confirm_reason() {
                    self.confirm_arm = Some(reason);
                    return ApprovalAction::None;
                }
                return ApprovalAction::ProposalDecision {
                    confirm_id: self.proposal.confirm_id,
                    decision: ProposalUserDecision::Approve,
                    feedback: None,
                };
            }
            KeyCode::Char('d') | KeyCode::Esc => {
                return ApprovalAction::ProposalDecision {
                    confirm_id: self.proposal.confirm_id,
                    decision: ProposalUserDecision::Defer,
                    feedback: None,
                };
            }
            KeyCode::Char('r') => {
                self.rejection_input = Some(Composer::new());
            }
            KeyCode::Char('v') => {
                return ApprovalAction::OpenDiffInPager(self.full_sanitized_diff.clone());
            }
            KeyCode::Char('h') | KeyCode::Left => {
                self.diff_h_scroll = self.diff_h_scroll.saturating_sub(4);
            }
            KeyCode::Char('l') | KeyCode::Right => {
                self.diff_h_scroll = self.diff_h_scroll.saturating_add(4);
            }
            KeyCode::Char('{') => self.jump_prev_hunk(),
            KeyCode::Char('}') => self.jump_next_hunk(),
            KeyCode::Char('j') | KeyCode::Down => {
                let step_files = (is_wide && self.wide_focus == WideFocus::Files)
                    || (!is_wide && self.active_tab == ApprovalTab::Files);
                if step_files {
                    if self.selected_file + 1 < self.files.len() {
                        self.selected_file += 1;
                        self.diff_v_scroll = 0;
                        self.diff_h_scroll = 0;
                    }
                } else {
                    let max_v = self.current_diff_line_count().saturating_sub(1);
                    self.diff_v_scroll = (self.diff_v_scroll + 1).min(max_v);
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                let step_files = (is_wide && self.wide_focus == WideFocus::Files)
                    || (!is_wide && self.active_tab == ApprovalTab::Files);
                if step_files {
                    if self.selected_file > 0 {
                        self.selected_file -= 1;
                        self.diff_v_scroll = 0;
                        self.diff_h_scroll = 0;
                    }
                } else {
                    self.diff_v_scroll = self.diff_v_scroll.saturating_sub(1);
                }
            }
            KeyCode::PageDown => {
                let max_v = self.current_diff_line_count().saturating_sub(1);
                self.diff_v_scroll = (self.diff_v_scroll + 10).min(max_v);
            }
            KeyCode::PageUp => {
                self.diff_v_scroll = self.diff_v_scroll.saturating_sub(10);
            }
            _ => {}
        }
        ApprovalAction::None
    }

    pub fn render(
        &self,
        frame: &mut Frame,
        area: Rect,
        theme: &Theme,
        transcript: &mut TranscriptState,
    ) {
        if area.width < 4 || area.height < 4 {
            return;
        }
        frame.render_widget(Clear, area);

        let footer_h = if self.rejection_input.is_some() { 4 } else { 2 };
        let banner_h = u16::from(self.confirm_arm.is_some());
        let outer = Layout::vertical([
            Constraint::Length(2),
            Constraint::Length(banner_h),
            Constraint::Min(3),
            Constraint::Length(footer_h),
        ])
        .split(area);

        self.render_header(frame, outer[0], theme);
        if self.confirm_arm.is_some() {
            frame.render_widget(
                Paragraph::new(" Confirm live change · Esc to disarm").style(theme.danger_badge),
                outer[1],
            );
        }

        if area.width >= WIDE_APPROVAL_MIN_WIDTH {
            self.render_wide(frame, outer[2], theme);
        } else {
            self.render_narrow(frame, outer[2], theme, transcript);
        }

        self.render_footer(frame, outer[3], theme);
    }

    fn render_header(&self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let scope = if !self.is_admissible() {
            "INADMISSIBLE · inspect only"
        } else if self.is_dry_run() {
            "SHADOW DRY-RUN · inspect only"
        } else {
            "Apply W′ to live files?"
        };
        let mut heading = Vec::new();
        if area.width >= 70 {
            heading.push(Span::styled(" Approval Workspace  ", theme.header_title));
        }
        heading.push(Span::styled(
            scope,
            if self.is_admissible() {
                theme.notice
            } else {
                theme.danger_badge
            },
        ));
        heading.push(Span::styled(
            format!(
                "  {} file{}",
                self.files.len(),
                if self.files.len() == 1 { "" } else { "s" }
            ),
            theme.assistant_body,
        ));
        let detail = if let Some(err) = self
            .proposal
            .staged
            .as_ref()
            .and_then(|s| s.admissibility_error.as_ref())
        {
            Line::styled(sanitize_visible_single_line(err), theme.error)
        } else if let Some(reason) = self.extra_confirm_reason() {
            Line::styled(reason, theme.protected_badge)
        } else if self.governed {
            Line::styled(
                format!(
                    "Energy {} → {} · [3] checks",
                    self.proposal.energy_before, self.proposal.energy_after
                ),
                theme.assistant_body,
            )
        } else {
            Line::styled("Unmanaged · local undo", theme.assistant_body)
        };
        let lines = vec![Line::from(heading), detail];
        frame.render_widget(Paragraph::new(lines).style(theme.header_bg), area);
    }

    fn render_wide(&self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let cols = Layout::horizontal([Constraint::Length(38), Constraint::Min(40)]).split(area);
        let right = Layout::vertical([
            Constraint::Min(3),
            Constraint::Length((area.height / 2).min(8)),
        ])
        .split(cols[1]);

        let rail_border = if self.wide_focus == WideFocus::Files {
            theme.composer_focused
        } else {
            theme.modal_border
        };
        let diff_border = if self.wide_focus == WideFocus::Diff {
            theme.composer_focused
        } else {
            theme.modal_border
        };

        self.render_file_rail(frame, cols[0], theme, rail_border);
        self.render_diff_pane(frame, right[0], theme, diff_border);
        self.render_probes_pane(frame, right[1], theme);
    }

    fn render_narrow(
        &self,
        frame: &mut Frame,
        area: Rect,
        theme: &Theme,
        transcript: &mut TranscriptState,
    ) {
        let rows = Layout::vertical([Constraint::Length(1), Constraint::Min(2)]).split(area);
        let mut tab_spans = Vec::new();
        for tab in ApprovalTab::all() {
            let style = if tab == self.active_tab {
                theme.selected_row
            } else {
                theme.muted
            };
            tab_spans.push(Span::styled(
                format!(
                    "{}{} ",
                    if tab == self.active_tab { ">" } else { "" },
                    tab.label()
                ),
                style,
            ));
        }
        frame.render_widget(Paragraph::new(Line::from(tab_spans)), rows[0]);

        match self.active_tab {
            ApprovalTab::Files => self.render_file_rail(frame, rows[1], theme, theme.modal_border),
            ApprovalTab::Diff => self.render_diff_pane(frame, rows[1], theme, theme.modal_border),
            ApprovalTab::Probes => self.render_probes_pane(frame, rows[1], theme),
            ApprovalTab::Transcript => {
                let block = Block::default()
                    .borders(Borders::ALL)
                    .border_style(theme.modal_border)
                    .title(" Transcript ");
                let inner = block.inner(rows[1]);
                frame.render_widget(block, rows[1]);
                transcript.render_to_buffer(inner, frame.buffer_mut(), theme);
            }
        }
    }

    fn render_file_rail(&self, frame: &mut Frame, area: Rect, theme: &Theme, border_style: Style) {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(border_style)
            .title(" W ⊥ L Files ");
        let inner = block.inner(area);
        frame.render_widget(block, area);
        if inner.height == 0 || inner.width == 0 {
            return;
        }

        let lines: Vec<Line<'static>> = if self.files.is_empty() {
            vec![Line::from(Span::styled("(no file entries)", theme.muted))]
        } else {
            self.files
                .iter()
                .enumerate()
                .map(|(idx, f)| {
                    let layer_style = match f.layer {
                        GovernanceLayer::Law => theme.law_badge,
                        GovernanceLayer::Protected => theme.protected_badge,
                        GovernanceLayer::World => theme.world_badge,
                    };
                    let kind_sym = match f.kind.as_str() {
                        "added" => "+",
                        "deleted" => "-",
                        _ => "~",
                    };
                    let row_style = if idx == self.selected_file {
                        theme.selected_row
                    } else {
                        theme.assistant_body
                    };
                    Line::from(vec![
                        Span::styled(format!("{} ", f.layer.badge()), layer_style),
                        Span::styled(format!("{kind_sym} {}", f.path), row_style),
                    ])
                })
                .collect()
        };
        let scroll =
            self.selected_file
                .saturating_sub(usize::from(inner.height.saturating_sub(1))) as u16;
        frame.render_widget(Paragraph::new(lines).scroll((scroll, 0)), inner);
    }

    fn render_diff_pane(&self, frame: &mut Frame, area: Rect, theme: &Theme, border_style: Style) {
        let title = self.files.get(self.selected_file).map_or_else(
            || " Bounded preview ".to_string(),
            |f| {
                format!(
                    " Bounded preview {} {} (h={}) ",
                    f.layer.badge(),
                    f.path,
                    self.diff_h_scroll
                )
            },
        );
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(border_style)
            .title(title);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        if inner.height == 0 || inner.width == 0 {
            return;
        }

        let raw_lines = self.current_diff_lines();
        let vis_lines = if raw_lines.is_empty() {
            let preview_clean = sanitize_visible(&self.proposal.preview);
            styled_diff_lines(
                preview_clean.lines(),
                self.diff_v_scroll,
                self.diff_h_scroll,
                usize::from(inner.height),
                theme,
            )
        } else {
            styled_diff_lines(
                raw_lines.iter().map(String::as_str),
                self.diff_v_scroll,
                self.diff_h_scroll,
                usize::from(inner.height),
                theme,
            )
        };
        frame.render_widget(Paragraph::new(vis_lines), inner);
    }

    fn render_probes_pane(&self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(if self.wide_focus == WideFocus::Probes {
                theme.composer_focused
            } else {
                theme.modal_border
            })
            .title(" Probes ");
        let inner = block.inner(area);
        frame.render_widget(block, area);
        if inner.height == 0 || inner.width == 0 {
            return;
        }

        let mut lines = Vec::new();
        if let Some(staged) = &self.proposal.staged {
            if let Some(err) = &staged.admissibility_error {
                lines.push(Line::styled(sanitize_visible_single_line(err), theme.error));
            }
            if staged.probes.is_empty() {
                lines.push(Line::from(Span::styled(
                    "No governed probes recorded (unmanaged or dry-run).",
                    theme.muted,
                )));
            } else {
                for p in &staged.probes {
                    let badge = if p.passed { "PASS" } else { "FAIL" };
                    let b_style = if p.passed {
                        theme.tool_success
                    } else {
                        theme.tool_error
                    };
                    lines.push(Line::from(vec![
                        Span::styled(format!("[{badge}] "), b_style),
                        Span::styled(
                            format!(
                                "{} (w={}, exit={})",
                                sanitize_visible_single_line(&p.name),
                                p.weight,
                                p.exit_code
                            ),
                            theme.assistant_body,
                        ),
                    ]));
                    if !p.tail.trim().is_empty() {
                        for tl in sanitize_visible(&p.tail).lines() {
                            lines.push(Line::from(Span::styled(format!("  {tl}"), theme.muted)));
                        }
                    }
                }
            }
        } else {
            lines.push(Line::from(Span::styled(
                format!(
                    "Energy: {} -> {}",
                    self.proposal.energy_before, self.proposal.energy_after
                ),
                theme.assistant_body,
            )));
        }

        self.probe_scroll.draw(frame, inner, lines);
    }

    fn render_footer(&self, frame: &mut Frame, area: Rect, theme: &Theme) {
        if let Some(composer) = &self.rejection_input {
            let block = Block::default()
                .borders(Borders::ALL)
                .border_style(theme.composer_focused)
                .title(" Reject · Enter send · Esc back ");
            let inner = block.inner(area);
            frame.render_widget(block, area);
            let laid = composer.layout(usize::from(inner.width.max(4)));
            let lines: Vec<Line<'static>> = laid
                .visual_lines
                .iter()
                .map(|l| Line::from(Span::styled(l.clone(), theme.composer_text)))
                .collect();
            frame.render_widget(Paragraph::new(lines), inner);
            if inner.width > 0 && inner.height > 0 {
                let cx = inner.x + (laid.cursor_col as u16).min(inner.width.saturating_sub(1));
                let cy = inner.y + (laid.cursor_row as u16).min(inner.height.saturating_sub(1));
                frame.set_cursor_position((cx, cy));
            }
            return;
        }

        let action = if self.confirm_arm.is_some() {
            "[a/y/Enter] Apply now  [n/Esc] Back"
        } else if self.is_dry_run() || !self.is_admissible() {
            "d/Esc Defer · r Reject"
        } else {
            "a/y Apply · d/Esc Defer · r Reject"
        };
        let navigation = if area.width < 70 {
            "Defer/reject keep W′ · Tab pane · v view"
        } else {
            "Defer/reject keep W′ · Tab pane · j/k scroll · h/l pan · v pager"
        };
        frame.render_widget(
            Paragraph::new(vec![
                Line::styled(navigation, theme.footer_hint),
                Line::styled(action, theme.notice),
            ]),
            area,
        );
    }
}

fn handle_rejection_composer_key(
    composer: &mut Composer,
    key: KeyEvent,
    confirm_id: ConfirmId,
) -> Option<ApprovalAction> {
    match key.code {
        KeyCode::Esc => None,
        KeyCode::Enter => {
            let raw = composer.text();
            let trimmed = raw.trim().to_string();
            let feedback = if trimmed.is_empty() {
                "User rejected proposed changes".to_string()
            } else {
                trimmed
            };
            Some(ApprovalAction::ProposalDecision {
                confirm_id,
                decision: ProposalUserDecision::Reject,
                feedback: Some(feedback),
            })
        }
        KeyCode::Backspace => {
            composer.backspace();
            Some(ApprovalAction::None)
        }
        KeyCode::Delete => {
            composer.delete_forward();
            Some(ApprovalAction::None)
        }
        KeyCode::Left => {
            composer.move_left();
            Some(ApprovalAction::None)
        }
        KeyCode::Right => {
            composer.move_right();
            Some(ApprovalAction::None)
        }
        KeyCode::Home => {
            composer.move_home();
            Some(ApprovalAction::None)
        }
        KeyCode::End => {
            composer.move_end();
            Some(ApprovalAction::None)
        }
        KeyCode::Char('w') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            composer.delete_word_backward();
            Some(ApprovalAction::None)
        }
        KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
            composer.insert_char(ch);
            Some(ApprovalAction::None)
        }
        _ => Some(ApprovalAction::None),
    }
}

// A decision body can exceed u16::MAX wrapped rows. Keep the position
// in source bytes, so a resize can find the same text and never crop a
// long argument or discard spaces. Only materialize the visible rows.
#[derive(Debug, Clone, Default)]
struct ReviewScroll {
    anchor: std::cell::Cell<usize>,
    step: std::cell::Cell<isize>,
}

impl ReviewScroll {
    fn navigate(&mut self, key: KeyCode) -> bool {
        match key {
            KeyCode::Home => {
                self.anchor.set(0);
                self.step.set(0);
            }
            KeyCode::End => {
                self.anchor.set(usize::MAX);
                self.step.set(0);
            }
            KeyCode::Down | KeyCode::Char('j') => self.step.set(self.step.get().saturating_add(1)),
            KeyCode::Up | KeyCode::Char('k') => self.step.set(self.step.get().saturating_sub(1)),
            KeyCode::PageDown => self.step.set(self.step.get().saturating_add(4)),
            KeyCode::PageUp => self.step.set(self.step.get().saturating_sub(4)),
            _ => return false,
        }
        true
    }
    /// Whenever text continues below, the last row says so.
    fn draw(&self, frame: &mut Frame, area: Rect, lines: Vec<Line<'_>>) {
        let width = usize::from(area.width);
        let mut starts = vec![0];
        let mut pos = 0;
        for line in &lines {
            let mut col = 0;
            for span in &line.spans {
                for g in span.content.graphemes(true) {
                    let w = UnicodeWidthStr::width(g);
                    if col + w > width {
                        starts.push(pos);
                        col = 0;
                    }
                    pos += g.len();
                    col += w;
                }
            }
            pos += 1;
            starts.push(pos);
        }
        let top = starts
            .partition_point(|p| *p <= self.anchor.get())
            .saturating_sub(1)
            .saturating_add_signed(self.step.get())
            .min(starts.len().saturating_sub(2));
        // Keep the original source offset while rewrapping. Replacing it with
        // the start of each new visual row would creep upwards on every resize.
        if self.step.replace(0) != 0 || self.anchor.get() == usize::MAX {
            self.anchor.set(starts[top]);
        }
        let total = starts.len() - 1;
        let mut visible = usize::from(area.height);
        if top + visible < total && visible > 1 {
            visible -= 1;
        }
        let mut rows = vec![Line::default(); visible];
        let mut row = top;
        let mut pos = 0;
        for line in &lines {
            for span in &line.spans {
                let mut text = span.content.as_ref();
                if pos < starts[top] {
                    let skip = (starts[top] - pos).min(text.len());
                    text = &text[skip..];
                    pos += skip;
                }
                while !text.is_empty() && row - top < rows.len() && row + 1 < starts.len() {
                    if pos >= starts[row + 1] {
                        row += 1;
                        continue;
                    }
                    let (head, tail) = text.split_at((starts[row + 1] - pos).min(text.len()));
                    rows[row - top].push_span(Span::styled(head, span.style));
                    pos += head.len();
                    text = tail;
                }
            }
            pos += 1;
            if row - top >= rows.len() {
                break;
            }
        }
        if top + visible < total {
            rows.push(Line::from(format!(
                "▼ {} more · j/k",
                total - top - visible
            )));
        }
        frame.render_widget(Paragraph::new(rows), area);
    }
}

fn decision_rect(area: Rect) -> Rect {
    if area.width < 60 || area.height < 16 {
        area
    } else {
        centered_modal_rect(area, 86, 80)
    }
}

/// Modal prompting strictly per-invocation human Law Authorization before running governed probes.
#[derive(Debug, Clone)]
pub struct LawAuthModal {
    pub view: LawAuthView,
    allowed: bool,
    scroll: ReviewScroll,
}

impl LawAuthModal {
    #[must_use]
    pub fn new(view: LawAuthView) -> Self {
        Self {
            allowed: view
                .detail
                .as_ref()
                .is_some_and(|d| !d.law_hash.is_empty() && d.law_hash == view.law_hash),
            view,
            scroll: ReviewScroll::default(),
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> ApprovalAction {
        if self.scroll.navigate(key.code) {
            return ApprovalAction::None;
        }
        match key.code {
            KeyCode::Char('y') | KeyCode::Enter if self.allowed => ApprovalAction::LawDecision {
                confirm_id: self.view.confirm_id,
                approved: true,
            },
            KeyCode::Char('n') | KeyCode::Esc => ApprovalAction::LawDecision {
                confirm_id: self.view.confirm_id,
                approved: false,
            },
            _ => ApprovalAction::None,
        }
    }

    pub fn render(&self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let popup = decision_rect(area);
        if popup.width < 10 || popup.height < 6 {
            return;
        }
        frame.render_widget(Clear, popup);
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(theme.modal_border)
            .style(theme.modal_bg)
            .title(" Law Authorization Required (Per-Invocation) ");
        let inner = block.inner(popup);
        frame.render_widget(block, popup);

        let rows = Layout::vertical([Constraint::Min(3), Constraint::Length(2)]).split(inner);
        let lines = build_law_preview_lines(
            &self.view.law_hash,
            self.view.detail.as_ref(),
            &self.view.formatted_summary,
            theme,
        );
        self.scroll.draw(frame, rows[0], lines);
        frame.render_widget(
            Paragraph::new(vec![
                Line::styled("This law · this run · no publication", theme.notice),
                Line::styled(
                    if self.allowed {
                        "y/Enter checks · n/Esc deny · j/k read"
                    } else {
                        "Invalid scope · n/Esc deny"
                    },
                    theme.footer_hint,
                ),
            ]),
            rows[1],
        );
    }
}

fn build_law_preview_lines(
    law_hash: &str,
    detail: Option<&LawAuthPreview>,
    formatted_summary: &str,
    theme: &Theme,
) -> Vec<Line<'static>> {
    let mut lines = vec![Line::from(vec![
        Span::styled("law_hash: ", theme.muted),
        Span::styled(sanitize_visible_single_line(law_hash), theme.law_badge),
    ])];
    if let Some(detail) = detail {
        lines.push(Line::from(vec![
            Span::styled("world_hash: ", theme.muted),
            Span::styled(
                sanitize_visible_single_line(&detail.world_hash),
                theme.assistant_body,
            ),
        ]));
        if let Some(head) = &detail.head_hash {
            lines.push(Line::from(vec![
                Span::styled("head: ", theme.muted),
                Span::styled(sanitize_visible_single_line(head), theme.assistant_body),
            ]));
        }
        lines.push(Line::from(vec![
            Span::styled("read_allow: ", theme.muted),
            Span::styled(
                format!(
                    "{:?}",
                    detail
                        .read_allow
                        .iter()
                        .map(|s| sanitize_visible_single_line(s))
                        .collect::<Vec<_>>()
                ),
                theme.assistant_body,
            ),
        ]));
        if detail.rw_allow.is_empty() {
            lines.push(Line::from(vec![
                Span::styled("rw_allow: ", theme.muted),
                Span::styled("[] (none)", theme.tool_success),
            ]));
        } else {
            lines.push(Line::from(vec![
                Span::styled(" DANGER rw_allow ", theme.danger_badge),
                Span::styled(
                    format!(
                        " {:?}",
                        detail
                            .rw_allow
                            .iter()
                            .map(|s| sanitize_visible_single_line(s))
                            .collect::<Vec<_>>()
                    ),
                    theme.error,
                ),
            ]));
        }
        lines.push(Line::from(vec![
            Span::styled("env_allow: ", theme.muted),
            Span::styled(
                format!(
                    "{:?}",
                    detail
                        .env_allow
                        .iter()
                        .map(|s| sanitize_visible_single_line(s))
                        .collect::<Vec<_>>()
                ),
                theme.assistant_body,
            ),
        ]));
        lines.push(Line::default());
        lines.push(Line::from(Span::styled(
            "Invariants ([[invariant]]):",
            theme.md_h3,
        )));
        for inv in &detail.invariants {
            let cmd_str = inv
                .cmd
                .iter()
                .map(|c| sanitize_visible_single_line(c))
                .collect::<Vec<_>>()
                .join(" ");
            lines.push(Line::from(vec![
                Span::styled(
                    format!(
                        " • {} (w={}): ",
                        sanitize_visible_single_line(&inv.name),
                        inv.weight
                    ),
                    theme.tool_header,
                ),
                Span::styled(cmd_str, theme.assistant_body),
            ]));
        }
    } else {
        for raw_line in sanitize_visible(formatted_summary).lines() {
            let style = if raw_line.contains("rw_allow") {
                theme.danger_badge
            } else {
                theme.assistant_body
            };
            lines.push(Line::from(Span::styled(raw_line.to_string(), style)));
        }
    }
    lines
}

/// Ask-mode `run_command` execution approval modal.
#[derive(Debug, Clone)]
pub struct CommandApprovalModal {
    pub req: CommandApprovalRequest,
    allowed: bool,
    scroll: ReviewScroll,
}

impl CommandApprovalModal {
    #[must_use]
    pub fn new(req: CommandApprovalRequest) -> Self {
        Self {
            req,
            allowed: true,
            scroll: ReviewScroll::default(),
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> ApprovalAction {
        if self.scroll.navigate(key.code) {
            return ApprovalAction::None;
        }
        match key.code {
            KeyCode::Char('y') | KeyCode::Enter if self.allowed => {
                ApprovalAction::CommandDecision {
                    op_id: self.req.op_id,
                    approved: true,
                    approve_for_session: false,
                }
            }
            KeyCode::Char('a') if self.allowed => ApprovalAction::CommandDecision {
                op_id: self.req.op_id,
                approved: true,
                approve_for_session: true,
            },
            KeyCode::Char('n') | KeyCode::Esc => ApprovalAction::CommandDecision {
                op_id: self.req.op_id,
                approved: false,
                approve_for_session: false,
            },
            _ => ApprovalAction::None,
        }
    }

    pub fn render(&self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let popup = decision_rect(area);
        if popup.width < 10 || popup.height < 6 {
            return;
        }
        frame.render_widget(Clear, popup);
        let title = match self.req.actor_sandbox_mode {
            ActorSandboxMode::Confined => " Confirm Confined Command ",
            ActorSandboxMode::Networked => " Confirm Networked Command ",
            ActorSandboxMode::Host => " Confirm HOST Command ",
            ActorSandboxMode::System if self.req.change.is_some() => " Confirm File Change ",
            ActorSandboxMode::System => " Confirm SYSTEM Command ",
        };
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(theme.modal_border)
            .style(theme.modal_bg)
            .title(title);
        let inner = block.inner(popup);
        frame.render_widget(block, popup);

        let timeout_label = self
            .req
            .timeout_secs
            .map_or_else(|| "default".to_string(), |s| format!("{s}s"));
        let sandbox_span = match self.req.actor_sandbox_mode {
            ActorSandboxMode::Confined => Span::styled(
                "confined (namespaces + Landlock ABI V3, no network)",
                theme.muted,
            ),
            ActorSandboxMode::Networked => Span::styled(
                "networked (namespaces + Landlock ABI V3, network enabled)",
                theme.notice,
            ),
            ActorSandboxMode::Host => Span::styled(" HOST (no Landlock) ", theme.danger_badge),
            ActorSandboxMode::System => Span::styled(" SYSTEM (no sandbox) ", theme.danger_badge),
        };
        let mut lines = vec![
            Line::from(vec![
                Span::styled("call_id: ", theme.muted),
                Span::styled(
                    sanitize_visible_single_line(&self.req.call_id),
                    theme.assistant_body,
                ),
                Span::styled(format!("  timeout: {timeout_label}"), theme.muted),
            ]),
            Line::from(vec![Span::styled("Sandbox: ", theme.muted), sandbox_span]),
        ];
        if let Some(ref cwd) = self.req.cwd {
            lines.push(Line::from(vec![
                Span::styled("cwd: ", theme.muted),
                Span::styled(sanitize_visible_single_line(cwd), theme.assistant_body),
            ]));
        }
        let mut subject = vec![Line::styled(
            match (&self.req.change, self.req.actor_sandbox_mode) {
                (Some(_), _) => "Changes this live file · /revert undoes it",
                (None, ActorSandboxMode::System) => {
                    "Runs on your live system · /revert cannot undo it"
                }
                (None, ActorSandboxMode::Host) => "HOST access · /permissions revoke",
                (None, _) => "Command in W′ · /permissions revoke",
            },
            theme.tool_header,
        )];
        match &self.req.change {
            Some(change) => {
                subject.push(Line::styled(
                    sanitize_visible_single_line(&change.path),
                    theme.notice,
                ));
                subject.extend(
                    sanitize_visible(&change.diff)
                        .lines()
                        .map(|line| Line::styled(line.to_owned(), diff_line_style(line, theme))),
                );
            }
            None => subject.extend(
                sanitize_visible(&self.req.command)
                    .split('\n')
                    .map(|line| Line::styled(line.to_owned(), theme.notice)),
            ),
        }
        subject.append(&mut lines);
        let rows = Layout::vertical([Constraint::Min(3), Constraint::Length(2)]).split(inner);
        self.scroll.draw(frame, rows[0], subject);
        frame.render_widget(
            Paragraph::new(vec![
                Line::styled(
                    if self.allowed {
                        match self.req.change {
                            Some(_) => "[y/Enter] Apply this change  [n/Esc] Deny",
                            None => "[y/Enter] Run once  [n/Esc] Deny",
                        }
                    } else {
                        "Scope changed · [n/Esc] Deny"
                    },
                    theme.footer_hint,
                ),
                Line::styled(
                    match (self.allowed, &self.req.change) {
                        (true, Some(_)) => "[a] Allow edits this session  j/k read",
                        (true, None) => "[a] Approve for session  j/k read",
                        (false, _) => "j/k read",
                    },
                    theme.notice,
                ),
            ]),
            rows[1],
        );
    }
}

/// `/amend` pre-probe human confirmation modal displaying full sanitized `lenrek.toml`
/// + protected diff strictly BEFORE `CommitAmend { approved: true, .. }`.
#[derive(Debug, Clone)]
pub struct AmendConfirmModal {
    pub staged: AmendStageOutput,
    pub message: Composer,
    pub editing_message: bool,
    scroll: ReviewScroll,
    page: usize,
    anchors: std::collections::BTreeMap<usize, usize>,
    allowed: bool,
    range: Result<String, String>,
}

impl AmendConfirmModal {
    #[must_use]
    pub fn new(staged: AmendStageOutput) -> Self {
        let mut message = Composer::new();
        message.insert_str("amend law");
        Self {
            message,
            editing_message: false,
            scroll: ReviewScroll::default(),
            page: 0,
            anchors: Default::default(),
            allowed: staged
                .review
                .as_ref()
                .is_some_and(|review| review.pages() > 0)
                && !staged.law_preview.law_hash.is_empty(),
            staged,
            range: Ok(String::new()),
        }
    }

    fn review_ready(&self) -> bool {
        self.allowed
            && self.range.is_ok()
            && self
                .staged
                .review
                .as_ref()
                .is_some_and(|review| review.check().is_ok())
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> ApprovalAction {
        if self.editing_message {
            match key.code {
                KeyCode::Esc => {
                    self.editing_message = false;
                    return ApprovalAction::None;
                }
                KeyCode::Enter => {
                    self.editing_message = false;
                    return ApprovalAction::None;
                }
                KeyCode::Backspace => {
                    self.message.backspace();
                    return ApprovalAction::None;
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    self.message.insert_char(c);
                    return ApprovalAction::None;
                }
                _ => return ApprovalAction::None,
            }
        }

        match key.code {
            KeyCode::PageDown
            | KeyCode::Tab
            | KeyCode::BackTab
            | KeyCode::Right
            | KeyCode::PageUp
            | KeyCode::Left
            | KeyCode::Home
            | KeyCode::End => {
                if let Some(review) = &self.staged.review
                    && self.range.is_ok()
                {
                    self.anchors.insert(self.page, self.scroll.anchor.get());
                    self.page = match key.code {
                        KeyCode::Home => 0,
                        KeyCode::Tab | KeyCode::BackTab => {
                            review.adjacent_side(self.page, key.code == KeyCode::Tab)
                        }
                        KeyCode::End => review.pages(),
                        KeyCode::PageUp | KeyCode::Left => self.page.saturating_sub(1),
                        _ => (self.page + 1).min(review.pages()),
                    };
                    self.scroll = ReviewScroll::default();
                    self.scroll
                        .anchor
                        .set(*self.anchors.get(&self.page).unwrap_or(&0));
                    self.range = if self.page == 0 {
                        Ok(String::new())
                    } else {
                        review
                            .page(self.page - 1)
                            .map(|text| sanitize_visible(&text))
                            .map_err(|e| e.to_string())
                    };
                }
                ApprovalAction::None
            }
            KeyCode::Char('y') | KeyCode::Enter if self.review_ready() => {
                let msg = self.message.text().trim().to_string();
                let final_msg = if msg.is_empty() {
                    "amend law".to_string()
                } else {
                    msg
                };
                ApprovalAction::AmendCommitDecision {
                    proposal_id: self.staged.proposal_id,
                    approved: true,
                    message: final_msg,
                }
            }
            KeyCode::Char('n') | KeyCode::Esc => ApprovalAction::AmendCommitDecision {
                proposal_id: self.staged.proposal_id,
                approved: false,
                message: String::new(),
            },
            KeyCode::Char('m') => {
                self.editing_message = true;
                ApprovalAction::None
            }
            _ => {
                self.scroll.navigate(key.code);
                ApprovalAction::None
            }
        }
    }

    pub fn render(&self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let popup = if area.width < 60 || area.height < 16 {
            area
        } else {
            centered_modal_rect(area, 92, 88)
        };
        if popup.width < 10 || popup.height < 6 {
            return;
        }
        frame.render_widget(Clear, popup);
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(theme.law_badge)
            .style(theme.modal_bg)
            .title(" /amend Pre-Probe Confirmation (LawStep) ");
        let inner = block.inner(popup);
        frame.render_widget(block, popup);

        let rows = Layout::vertical([Constraint::Min(3), Constraint::Length(3)]).split(inner);

        if self.page == 0 {
            let mut lines = vec![
                Line::from(vec![
                    Span::styled(" [LAW STEP] ", theme.danger_badge),
                    Span::styled(
                        format!(
                            " {} delta entry(ies), new law_hash={}",
                            self.staged.delta_count,
                            sanitize_visible_single_line(&self.staged.law_preview.law_hash)
                        ),
                        theme.law_badge,
                    ),
                ]),
                Line::default(),
                Line::from(Span::styled("Law Execution Preview:", theme.md_h3)),
            ];
            lines.extend(build_law_preview_lines(
                &self.staged.law_preview.law_hash,
                Some(&self.staged.law_preview),
                &self.staged.law_preview.formatted_summary,
                theme,
            ));
            if self.staged.review.is_none() {
                lines.push(Line::default());
                lines.push(Line::from(Span::styled(
                    "Candidate lenrek.toml:",
                    theme.md_h3,
                )));
                for l in sanitize_visible(&self.staged.law_toml_content).lines() {
                    lines.push(Line::from(Span::styled(
                        l.to_string(),
                        theme.assistant_body,
                    )));
                }
            }
            lines.push(Line::default());
            lines.push(Line::from(Span::styled(
                "Full protected review · ←→ old/new",
                theme.md_h3,
            )));
            for l in sanitize_visible(&self.staged.protected_diff_preview).lines() {
                lines.push(Line::from(Span::styled(
                    l.to_string(),
                    diff_line_style(l, theme),
                )));
            }

            self.scroll.draw(frame, rows[0], lines);
        } else {
            match &self.range {
                Ok(text) => {
                    self.scroll
                        .draw(frame, rows[0], text.lines().map(Line::from).collect());
                }
                Err(e) => frame.render_widget(
                    Paragraph::new(sanitize_visible(e))
                        .style(theme.error)
                        .wrap(Wrap { trim: false }),
                    rows[0],
                ),
            }
        }
        let msg_label = if self.editing_message {
            format!("Commit message (editing): {}_ ", self.message.text())
        } else {
            format!(
                "{} / {} · [m] {}",
                self.page,
                self.staged.review.as_ref().map_or(0, |r| r.pages()),
                self.message.text()
            )
        };
        let footer = vec![
            Line::from(Span::styled(
                sanitize_visible_single_line(&msg_label),
                theme.assistant_body,
            )),
            Line::from("←→ page · Tab side · Home/End · j/k"),
            Line::from(Span::styled(
                if self.editing_message {
                    "Enter/Esc finish editing"
                } else if !self.review_ready() {
                    "Stale review · Esc cancel and restage"
                } else {
                    "y/Enter probe & apply law · n/Esc stop"
                },
                theme.footer_hint,
            )),
        ];
        frame.render_widget(Paragraph::new(footer), rows[1]);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RevertChoice {
    Blocked,
    Parent,
    Undo,
    Overwrite,
}

impl RevertChoice {
    fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::Blocked => ("Invalid or stale plan · inspect again", "[n/Esc] Cancel"),
            Self::Parent => (
                "Restore immediate parent on disk",
                "[y/Enter] Revert  [n/Esc] Cancel",
            ),
            Self::Undo => (
                "Undo last live change on disk",
                "[y/Enter] Undo  [n/Esc] Cancel",
            ),
            Self::Overwrite => (
                "Overwrite changed live files on disk",
                "[f] OVERWRITE DRIFT  [n/Esc] Cancel",
            ),
        }
    }
}
/// `/revert` confirmation modal showing target head, diff preview, and CAS drift warnings.
#[derive(Debug, Clone)]
pub struct RevertConfirmModal {
    pub view: RevertView,
    workspace: WorkspaceState,
    head: Option<String>,
    scroll: ReviewScroll,
}

impl RevertConfirmModal {
    #[must_use]
    pub fn new(view: RevertView, workspace: WorkspaceState, head: Option<String>) -> Self {
        Self {
            workspace,
            head,
            view,
            scroll: ReviewScroll::default(),
        }
    }

    fn choice(&self) -> RevertChoice {
        use RevertChoice::*;
        let Some(plan) = &self.view.detail else {
            return Blocked;
        };
        if plan.expected_head.is_empty()
            || plan.expected_head != self.view.expected_head
            || plan.preview != self.view.preview
            || self.head.as_ref().is_some_and(|h| h != &plan.expected_head)
            || plan
                .parent_head
                .as_ref()
                .is_some_and(|p| p.is_empty() || p == &plan.expected_head)
        {
            return Blocked;
        }
        let clean = plan.cas_drifted_paths.is_empty();
        match (self.workspace, plan.step_kind.as_str()) {
            (WorkspaceState::Governed, "world" | "law")
                if clean && plan.parent_head.is_some() && self.head.is_some() =>
            {
                Parent
            }
            // An Unmanaged workspace reopened in a new process may have no cached undo ID.
            (WorkspaceState::Unmanaged, "unmanaged") if clean => Undo,
            (WorkspaceState::Unmanaged, "unmanaged")
                if plan.cas_drifted_paths.iter().all(|p| !p.is_empty()) =>
            {
                Overwrite
            }
            _ => Blocked,
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> ApprovalAction {
        if self.scroll.navigate(key.code) {
            return ApprovalAction::None;
        }
        let (approved, force) = match (self.choice(), key.code) {
            (RevertChoice::Parent | RevertChoice::Undo, KeyCode::Char('y') | KeyCode::Enter) => {
                (true, false)
            }
            (RevertChoice::Overwrite, KeyCode::Char('f')) => (true, true),
            (_, KeyCode::Char('n') | KeyCode::Esc) => (false, false),
            _ => return ApprovalAction::None,
        };
        ApprovalAction::RevertDecision {
            confirm_id: self.view.confirm_id,
            approved,
            force,
        }
    }

    pub fn render(&self, frame: &mut Frame, area: Rect, theme: &Theme) {
        let popup = decision_rect(area);
        if popup.width < 10 || popup.height < 6 {
            return;
        }
        frame.render_widget(Clear, popup);
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(theme.modal_border)
            .style(theme.modal_bg)
            .title(" Confirm /revert · j/k read ");
        let inner = block.inner(popup);
        frame.render_widget(block, popup);

        let rows = Layout::vertical([Constraint::Min(3), Constraint::Length(2)]).split(inner);
        let mut lines = Vec::new();
        if self.choice() == RevertChoice::Parent
            && let Some(parent) = self
                .view
                .detail
                .as_ref()
                .and_then(|d| d.parent_head.as_ref())
        {
            lines.push(Line::styled(
                format!(
                    "Immediate parent {}",
                    sanitize_visible_single_line(parent)
                        .chars()
                        .take(12)
                        .collect::<String>()
                ),
                theme.notice,
            ));
        }
        if let Some(summary) = self.view.preview.lines().next() {
            lines.push(Line::styled(
                sanitize_visible_single_line(summary).replace("(1 files)", "(1 file)"),
                theme.tool_header,
            ));
        }
        lines.push(Line::from(vec![
            Span::styled("current HEAD: ", theme.muted),
            Span::styled(
                sanitize_visible_single_line(&self.view.expected_head),
                theme.assistant_body,
            ),
        ]));
        if let Some(detail) = &self.view.detail {
            if let Some(parent) = &detail.parent_head {
                lines.push(Line::from(vec![
                    Span::styled("parent HEAD: ", theme.muted),
                    Span::styled(sanitize_visible_single_line(parent), theme.assistant_body),
                ]));
            }
            lines.push(Line::from(vec![
                Span::styled("step kind: ", theme.muted),
                Span::styled(
                    sanitize_visible_single_line(&detail.step_kind),
                    theme.tool_header,
                ),
            ]));
            if !detail.cas_drifted_paths.is_empty() {
                lines.push(Line::default());
                lines.push(Line::from(Span::styled(
                    " ⚠ CAS DRIFT DETECTED (live files changed outside len): ",
                    theme.danger_badge,
                )));
                for p in &detail.cas_drifted_paths {
                    lines.push(Line::from(Span::styled(
                        format!("  • {}", sanitize_visible_single_line(p)),
                        theme.error,
                    )));
                }
            }
        }
        lines.push(Line::default());
        lines.push(Line::from(Span::styled("Revert Preview:", theme.md_h3)));
        for l in sanitize_visible(&self.view.preview).lines().skip(1) {
            lines.push(Line::from(Span::styled(l.to_string(), theme.diff_context)));
        }

        self.scroll.draw(frame, rows[0], lines);

        let (scope, hint) = self.choice().labels();
        frame.render_widget(
            Paragraph::new(vec![
                Line::styled(scope, theme.notice),
                Line::styled(hint, theme.danger_badge),
            ]),
            rows[1],
        );
    }
}

/// Compute a centered modal rectangle constrained safely to `area`.
#[must_use]
pub fn centered_modal_rect(area: Rect, pct_w: u16, pct_h: u16) -> Rect {
    let w = ((u32::from(area.width) * u32::from(pct_w)) / 100)
        .max(u32::from(area.width.min(36)))
        .min(u32::from(area.width)) as u16;
    let h = ((u32::from(area.height) * u32::from(pct_h)) / 100)
        .max(u32::from(area.height.min(10)))
        .min(u32::from(area.height)) as u16;
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}

fn styled_diff_lines<'a>(
    lines: impl Iterator<Item = &'a str>,
    v_scroll: usize,
    h_scroll: usize,
    height: usize,
    theme: &Theme,
) -> Vec<Line<'static>> {
    lines
        .skip(v_scroll)
        .take(height)
        .map(|l| {
            let h_slice = skip_display_cols(l, h_scroll);
            Line::from(Span::styled(h_slice, diff_line_style(l, theme)))
        })
        .collect()
}

fn skip_display_cols(s: &str, skip_cols: usize) -> String {
    if skip_cols == 0 {
        return s.to_string();
    }
    let mut skipped = 0usize;
    for (idx, ch) in s.grapheme_indices(true) {
        if skipped >= skip_cols {
            return s[idx..].to_string();
        }
        skipped += UnicodeWidthStr::width(ch).max(1);
    }
    String::new()
}

/// Only a complete paint can issue this receipt. Identity and policy must still
/// match when a key arrives, even when the next question fits the same frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Receipt {
    size: (u16, u16),
    state: DecisionState,
    workspace: WorkspaceState,
    mode: ExecutionMode,
    sandbox: ActorSandboxMode,
    head: Option<String>,
    law: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DecisionState {
    /// The same operation asks again if the file changed, hence the digest.
    Command(OpId, Option<String>),
    Law(ConfirmId, OpId),
    Revert(ConfirmId, OpId, RevertChoice),
    Proposal(ConfirmId, ProposalId, bool, bool),
    Amendment(ProposalId, usize, bool),
}

impl ActiveModal {
    pub(super) fn is_editing_text(&self) -> bool {
        match self {
            Self::Approval(m) => m.rejection_input.is_some(),
            Self::AmendConfirm(m) => m.editing_message,
            Self::CommandApproval(_) | Self::LawAuth(_) | Self::RevertConfirm(_) => false,
        }
    }

    pub(super) fn receipt(&self, size: (u16, u16), status: &StatusSnapshot) -> Receipt {
        let state = match self {
            Self::CommandApproval(m) => DecisionState::Command(
                m.req.op_id,
                m.req.change.as_ref().map(|change| change.digest.clone()),
            ),
            Self::LawAuth(m) => DecisionState::Law(m.view.confirm_id, m.view.op_id),
            Self::RevertConfirm(m) => {
                DecisionState::Revert(m.view.confirm_id, m.view.op_id, m.choice())
            }
            Self::Approval(m) => DecisionState::Proposal(
                m.proposal.confirm_id,
                m.proposal.proposal_id,
                m.confirm_arm.is_some(),
                m.rejection_input.is_some(),
            ),
            Self::AmendConfirm(m) => {
                DecisionState::Amendment(m.staged.proposal_id, m.page, m.editing_message)
            }
        };
        Receipt {
            size,
            state,
            workspace: status.workspace_state,
            mode: status.execution_mode,
            sandbox: status.actor_sandbox_mode,
            head: status.head_hash.clone(),
            law: status.law_hash.clone(),
        }
    }
    pub(super) fn restrict_to(&mut self, status: &StatusSnapshot) {
        let publish = matches!(
            status.execution_mode,
            ExecutionMode::Ask | ExecutionMode::Auto
        );
        match self {
            Self::CommandApproval(m) => {
                m.allowed &= status.execution_mode == ExecutionMode::Ask
                    && status.actor_sandbox_mode == m.req.actor_sandbox_mode
                    && !m.req.call_id.is_empty()
                    && match &m.req.change {
                        Some(change) => !change.path.is_empty() && !change.diff.is_empty(),
                        None => !m.req.command.trim().is_empty(),
                    }
            }
            Self::LawAuth(m) => {
                m.allowed &= status.workspace_state == WorkspaceState::Governed
                    && status.execution_mode != ExecutionMode::ReadOnly
                    && status.law_hash.as_ref() == Some(&m.view.law_hash)
            }
            Self::RevertConfirm(m) => {
                m.workspace = status.workspace_state;
                m.head.clone_from(&status.head_hash);
            }
            Self::Approval(m) => {
                m.inspect_only |= !publish
                    || !matches!(
                        status.workspace_state,
                        WorkspaceState::Governed | WorkspaceState::Unmanaged
                    )
                    || m.governed != status.workspace_state.is_governed();
                if !m.is_admissible() || m.is_dry_run() {
                    m.confirm_arm = None;
                }
            }
            Self::AmendConfirm(m) => {
                m.allowed &= publish
                    && status.workspace_state == WorkspaceState::Governed
                    && m.staged.law_preview.head_hash == status.head_hash
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::tui::theme::{ColorDepth, ThemePolarity};
    use crate::workspace::{
        DiffEntryPreview, InvariantPreview, LawAuthPreview, ProbeOutcomePreview, RevertStageOutput,
        StagedProposal,
    };
    use len_core::ShadowId;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn sample_proposal(
        entries: Vec<DiffEntryPreview>,
        energy_before: u64,
        energy_after: u64,
        needs_confirm: bool,
    ) -> ProposalView {
        ProposalView {
            confirm_id: ConfirmId::new(1),
            proposal_id: ProposalId::new(1),
            shadow_id: ShadowId::new(1),
            preview: "~~~ src/main.rs\n--- a/src/main.rs\n+++ b/src/main.rs\n@@ -1,2 +1,2 @@\n-old\n+new\n"
                .to_string(),
            energy_before,
            energy_after,
            needs_confirm,
            staged: Some(StagedProposal {
                proposal_id: ProposalId::new(1),
                preview: String::new(),
                diff_entries: entries,
                energy_before,
                energy_after,
                needs_confirm,
                dry_run_only: false,
                admissible: true,
                admissibility_error: None,
                probes: vec![ProbeOutcomePreview {
                    name: "cargo-test".to_string(),
                    weight: 10,
                    passed: energy_after == 0,
                    exit_code: if energy_after == 0 { 0 } else { 1 },
                    tail: "ok".to_string(),
                }],
            }),
        }
    }

    #[test]
    fn wl_priority_orders_law_before_protected_before_world() {
        let proposal = sample_proposal(
            vec![
                DiffEntryPreview {
                    path: "src/lib.rs".to_string(),
                    kind: "modified".to_string(),
                    layer: "world".to_string(),
                },
                DiffEntryPreview {
                    path: "tests/spec.rs".to_string(),
                    kind: "modified".to_string(),
                    layer: "protected".to_string(),
                },
                DiffEntryPreview {
                    path: "lenrek.toml".to_string(),
                    kind: "modified".to_string(),
                    layer: "law".to_string(),
                },
            ],
            10,
            0,
            true,
        );
        let ws = ApprovalWorkspace::new(proposal);
        assert_eq!(ws.files[0].layer, GovernanceLayer::Law);
        assert_eq!(ws.files[0].path, "lenrek.toml");
        assert_eq!(ws.files[1].layer, GovernanceLayer::Protected);
        assert_eq!(ws.files[1].path, "tests/spec.rs");
        assert_eq!(ws.files[2].layer, GovernanceLayer::World);
        assert_eq!(ws.files[2].path, "src/lib.rs");
    }

    #[test]
    fn extra_confirm_guardrail_triggers_on_law_or_energy_gt_zero_and_reject_feedback_works() {
        // World-only with energy 10 -> 0 requires single approve press
        let easy = sample_proposal(
            vec![DiffEntryPreview {
                path: "src/a.rs".to_string(),
                kind: "modified".to_string(),
                layer: "world".to_string(),
            }],
            10,
            0,
            true,
        );
        let mut ws_easy = ApprovalWorkspace::new(easy);
        assert_eq!(ws_easy.extra_confirm_reason(), None);
        let act = ws_easy.handle_key(KeyEvent::from(KeyCode::Char('a')), true);
        assert_eq!(
            act,
            ApprovalAction::ProposalDecision {
                confirm_id: ConfirmId::new(1),
                decision: ProposalUserDecision::Approve,
                feedback: None,
            }
        );

        // Energy > 0 requires double-confirm guardrail!
        let risky = sample_proposal(
            vec![DiffEntryPreview {
                path: "src/a.rs".to_string(),
                kind: "modified".to_string(),
                layer: "world".to_string(),
            }],
            10,
            5,
            true,
        );
        let mut ws_risky = ApprovalWorkspace::new(risky);
        assert!(ws_risky.extra_confirm_reason().is_some());
        assert_eq!(
            ws_risky.handle_key(KeyEvent::from(KeyCode::Char('a')), true),
            ApprovalAction::None
        );
        assert!(ws_risky.confirm_arm.is_some());
        assert_eq!(
            ws_risky.handle_key(KeyEvent::from(KeyCode::Char('y')), true),
            ApprovalAction::ProposalDecision {
                confirm_id: ConfirmId::new(1),
                decision: ProposalUserDecision::Approve,
                feedback: None,
            }
        );

        // Reject with feedback flow
        assert_eq!(
            ws_risky.handle_key(KeyEvent::from(KeyCode::Char('r')), true),
            ApprovalAction::None
        );
        assert!(ws_risky.is_rejection_input_open());
        for ch in "fix tests".chars() {
            ws_risky.handle_key(KeyEvent::from(KeyCode::Char(ch)), true);
        }
        assert_eq!(
            ws_risky.handle_key(KeyEvent::from(KeyCode::Enter), true),
            ApprovalAction::ProposalDecision {
                confirm_id: ConfirmId::new(1),
                decision: ProposalUserDecision::Reject,
                feedback: Some("fix tests".to_string()),
            }
        );
    }

    #[test]
    fn renders_wide_narrow_and_tiny_without_panic_and_sanitizes_law_and_amend_modals() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let proposal = sample_proposal(
            vec![DiffEntryPreview {
                path: "src/x\x1b[31m.rs".to_string(),
                kind: "modified".to_string(),
                layer: "world".to_string(),
            }],
            10,
            0,
            true,
        );
        let ws = ApprovalWorkspace::new(proposal);
        let mut ts = TranscriptState::new(true, false);

        for (w, h) in [(120, 35), (80, 24), (40, 12)] {
            let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
            terminal
                .draw(|f| ws.render(f, f.area(), &theme, &mut ts))
                .unwrap();
        }

        let law_modal = LawAuthModal::new(LawAuthView {
            confirm_id: ConfirmId::new(2),
            op_id: OpId::new(3),
            shadow_id: ShadowId::new(1),
            law_hash: "deadbeef\x1b]52;c;xx\x07".to_string(),
            formatted_summary: String::new(),
            detail: Some(LawAuthPreview {
                law_hash: "deadbeef".to_string(),
                world_hash: "cafebabe".to_string(),
                head_hash: Some("head1234".to_string()),
                read_allow: vec!["/usr".to_string()],
                rw_allow: vec!["/tmp/danger\x1b[2J".to_string()],
                env_allow: vec!["PATH".to_string()],
                invariants: vec![InvariantPreview {
                    name: "fmt".to_string(),
                    cmd: vec!["cargo".to_string(), "fmt".to_string()],
                    weight: 10,
                }],
                formatted_summary: String::new(),
            }),
        });
        let mut t_law = Terminal::new(TestBackend::new(80, 24)).unwrap();
        t_law
            .draw(|f| law_modal.render(f, f.area(), &theme))
            .unwrap();
        let law_text: String = t_law
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(law_text.contains("DANGER rw_allow"));
        assert!(law_text.contains("^[[2J"));

        let rev_modal = RevertConfirmModal::new(
            RevertView {
                confirm_id: ConfirmId::new(9),
                op_id: OpId::new(10),
                expected_head: "abc".to_string(),
                preview: "revert".to_string(),
                detail: Some(RevertStageOutput {
                    expected_head: "abc".to_string(),
                    parent_head: Some("000".to_string()),
                    preview: "revert".to_string(),
                    step_kind: "world".to_string(),
                    cas_drifted_paths: vec!["src/drifted.rs".to_string()],
                }),
            },
            WorkspaceState::Governed,
            Some("abc".into()),
        );
        let mut rev_mut = rev_modal;
        assert_eq!(
            rev_mut.handle_key(KeyEvent::from(KeyCode::Char('f'))),
            ApprovalAction::None
        );
        rev_mut.workspace = WorkspaceState::Unmanaged;
        assert_eq!(
            rev_mut.handle_key(KeyEvent::from(KeyCode::Char('f'))),
            ApprovalAction::None
        );
        rev_mut.view.detail.as_mut().unwrap().step_kind = "unmanaged".into();
        assert_eq!(
            rev_mut.handle_key(KeyEvent::from(KeyCode::Char('y'))),
            ApprovalAction::None
        );
        assert_eq!(
            rev_mut.handle_key(KeyEvent::from(KeyCode::Char('f'))),
            ApprovalAction::RevertDecision {
                confirm_id: ConfirmId::new(9),
                approved: true,
                force: true,
            }
        );
    }

    #[test]
    fn parse_unified_diff_sections_handles_triple_dash_plus_hunk_lines_and_a_b_dirs() {
        let preview = concat!(
            "--- a/foo.rs\n",
            "--- a/a/foo.rs\n",
            "+++ b/a/foo.rs\n",
            "@@ -1,2 +1,1 @@\n",
            "--- comment\n",
            " keep\n",
            "+++ b/bar.rs\n",
            "--- a/b/bar.rs\n",
            "+++ b/b/bar.rs\n",
            "@@ -0,0 +1,2 @@\n",
            "+++ item\n",
            "+second\n",
            "--- a/empty.txt\n",
            "+++ b/next.rs\n",
            "--- a/b/next.rs\n",
            "+++ b/b/next.rs\n",
            "@@ -0,0 +1,1 @@\n",
            "+ok\n",
        );
        let sections = parse_unified_diff_sections(preview);
        assert_eq!(sections.len(), 4);
        assert_eq!(sections[0].0, "a/foo.rs");
        assert!(sections[0].1.iter().any(|l| l == "--- comment"));
        assert_eq!(sections[0].1.len(), 6);

        assert_eq!(sections[1].0, "b/bar.rs");
        assert!(sections[1].1.iter().any(|l| l == "+++ item"));
        assert_eq!(sections[1].1.len(), 6);

        assert_eq!(sections[2].0, "a/empty.txt");
        assert_eq!(sections[2].1, vec!["--- a/empty.txt"]);

        assert_eq!(sections[3].0, "b/next.rs");
        assert_eq!(sections[3].1.len(), 5);

        let proposal = ProposalView {
            confirm_id: ConfirmId::new(1),
            proposal_id: ProposalId::new(1),
            shadow_id: ShadowId::new(1),
            preview: preview.to_string(),
            energy_before: 1,
            energy_after: 0,
            needs_confirm: true,
            staged: Some(StagedProposal {
                proposal_id: ProposalId::new(1),
                preview: preview.to_string(),
                diff_entries: vec![
                    DiffEntryPreview {
                        path: "a/foo.rs".to_string(),
                        kind: "modified".to_string(),
                        layer: "world".to_string(),
                    },
                    DiffEntryPreview {
                        path: "b/bar.rs".to_string(),
                        kind: "added".to_string(),
                        layer: "world".to_string(),
                    },
                ],
                energy_before: 1,
                energy_after: 0,
                needs_confirm: true,
                dry_run_only: false,
                admissible: true,
                admissibility_error: None,
                probes: Vec::new(),
            }),
        };
        let bundle = build_prepared_diff_bundle(&proposal);
        assert_eq!(bundle.entries.len(), 2);
        assert_eq!(bundle.entries[0].path, "a/foo.rs");
        assert!(bundle.entries[0].lines.iter().any(|l| l == "--- comment"));
        assert_eq!(bundle.entries[1].path, "b/bar.rs");
        assert!(bundle.entries[1].lines.iter().any(|l| l == "+++ item"));
    }

    #[test]
    fn render_diff_pane_splits_preview_lines_with_style_and_scroll_when_raw_lines_empty() {
        let theme = Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark);
        let proposal = ProposalView {
            confirm_id: ConfirmId::new(42),
            proposal_id: ProposalId::new(42),
            shadow_id: ShadowId::new(1),
            preview: " header_0\n+added_line_1\n-deleted_line_2\n tail_context_3\n".to_string(),
            energy_before: 1,
            energy_after: 0,
            needs_confirm: true,
            staged: None,
        };
        let mut ws = ApprovalWorkspace::new(proposal);
        assert!(ws.current_diff_lines().is_empty());

        // Render wide view at initial scroll (0, 0) -> each preview line appears on its own row with diff styling
        let mut terminal = Terminal::new(TestBackend::new(120, 24)).unwrap();
        let mut ts = TranscriptState::new(true, false);
        terminal
            .draw(|f| ws.render(f, f.area(), &theme, &mut ts))
            .unwrap();
        let buf = terminal.backend().buffer();
        let find_row = |needle: &str| -> Option<u16> {
            (0..24).find(|&y| {
                let row: String = (0..120).map(|x| buf[(x, y)].symbol()).collect();
                row.contains(needle)
            })
        };
        let r0 = find_row("header_0").expect("header_0 visible");
        let r1 = find_row("+added_line_1").expect("+added_line_1 visible");
        let r2 = find_row("-deleted_line_2").expect("-deleted_line_2 visible");
        let r3 = find_row("tail_context_3").expect("tail_context_3 visible");
        assert_eq!(r1, r0 + 1);
        assert_eq!(r2, r0 + 2);
        assert_eq!(r3, r0 + 3);

        // Verify per-line diff_line_style colors (not monolithic theme.diff_context)
        let add_col = (0..120)
            .find(|&x| buf[(x, r1)].symbol() == "+")
            .expect("+ col");
        let del_col = (0..120)
            .find(|&x| buf[(x, r2)].symbol() == "-")
            .expect("- col");
        assert_eq!(buf[(add_col, r1)].fg, theme.diff_add.fg.unwrap());
        assert_eq!(buf[(del_col, r2)].fg, theme.diff_del.fg.unwrap());

        // Vertical scroll via 'j' + horizontal scroll via 'l' work even when raw_lines is empty
        ws.handle_key(KeyEvent::from(KeyCode::Char('j')), true);
        ws.handle_key(KeyEvent::from(KeyCode::Char('l')), true);
        assert_eq!(ws.diff_v_scroll, 1);
        assert_eq!(ws.diff_h_scroll, 4);

        terminal
            .draw(|f| ws.render(f, f.area(), &theme, &mut ts))
            .unwrap();
        let buf2 = terminal.backend().buffer();
        let screen2: String = (0..24)
            .map(|y| (0..120).map(|x| buf2[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !screen2.contains("header_0"),
            "v_scroll=1 should skip row 0"
        );
        assert!(
            screen2.contains("ed_line_1"),
            "h_scroll=4 should slice '+add'"
        );
        assert!(
            screen2.contains("eted_line_2"),
            "h_scroll=4 should slice '-del'"
        );

        let add_row2 = (0..24)
            .find(|&y| {
                let row: String = (0..120).map(|x| buf2[(x, y)].symbol()).collect();
                row.contains("ed_line_1")
            })
            .expect("ed_line_1 row");
        let ed_col = (0..120)
            .find(|&x| {
                buf2[(x, add_row2)].symbol() == "e" && buf2[(x + 1, add_row2)].symbol() == "d"
            })
            .expect("ed_line_1 col");
        assert_eq!(
            buf2[(ed_col, add_row2)].fg,
            theme.diff_add.fg.unwrap(),
            "diff_line_style must still reflect un-scrolled '+' prefix"
        );
    }

    #[test]
    fn parse_unified_diff_separates_empty_added_file_followed_by_deleted_file() {
        let diff = "+++ empty.txt\n--- gone.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-old line\n";
        let sections = parse_unified_diff_sections(diff);
        assert_eq!(sections.len(), 2, "sections={sections:?}");
        assert_eq!(sections[0].0, "empty.txt");
        assert_eq!(sections[1].0, "gone.txt");
    }
    use crate::ui::tui::{TuiAction, UiCommand, UiEvent, render_app_to_string, tests::make_app};

    #[test]
    fn unmanaged_two_live_steps_reinspect_after_late_drift() {
        use crate::workspace::{
            StageGovernanceOutcome, ToolContext, UnmanagedStorageRoots, UnmanagedWorkspace,
            Workspace, WorkspaceConfig, WorkspaceError,
        };
        use std::fs;
        let tmp = crate::private_tempdir();
        let root = tmp.path().join("project");
        fs::create_dir(&root).unwrap();
        let file = root.join("value");
        fs::write(&file, "initial").unwrap();
        let mut ws = UnmanagedWorkspace::open(
            &root,
            WorkspaceConfig {
                execution_mode: ExecutionMode::Ask,
                unmanaged_roots: Some(UnmanagedStorageRoots {
                    xdg_cache_home: Some(tmp.path().join("cache")),
                    xdg_data_home: Some(tmp.path().join("data")),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .unwrap();
        let mut app = make_app(true);
        app.status.workspace_state = WorkspaceState::Unmanaged;
        let request = |plan: RevertStageOutput| {
            UiEvent::RevertApprovalRequested(RevertView {
                confirm_id: ConfirmId::new(8),
                op_id: OpId::new(22),
                preview: plan.preview.clone(),
                expected_head: plan.expected_head.clone(),
                detail: Some(plan),
            })
        };
        for (i, value) in ["one", "two"].into_iter().enumerate() {
            let args = serde_json::json!({"path":"value","content":value});
            assert!(
                ws.execute_tool(
                    "write_file",
                    &args.to_string(),
                    &ToolContext {
                        turn_id: len_core::TurnId::new(i as u64 + 1),
                        ..Default::default()
                    }
                )
                .ok
            );
            let StageGovernanceOutcome::ProposalStaged(proposal) = ws
                .stage_governance(len_core::GovernanceKind::TurnEnd)
                .unwrap()
            else {
                panic!("no proposal")
            };
            let head = ws
                .commit_proposal(proposal.proposal_id, "edit")
                .unwrap()
                .head_hash;
            let plan = ws.stage_revert().unwrap();
            assert_eq!(plan.parent_head.is_some(), i == 1);
            app.status.head_hash = Some(head.clone());
            app.handle_ui_event(request(plan));
            let screen = render_app_to_string(&mut app, 40, 10);
            assert!(
                screen.contains("Undo last live change") && !screen.contains("[f]"),
                "{screen}"
            );
            assert!(
                app.handle_key(KeyCode::Char('f').into(), (40, 10))
                    .is_empty()
            );
            assert!(matches!(
                app.handle_key(KeyCode::Char('y').into(), (40, 10))
                    .as_slice(),
                [TuiAction::SendCommand(UiCommand::RevertDecision {
                    approved: true,
                    force: false,
                    ..
                })]
            ));
            if i == 1 {
                fs::write(&file, "late drift").unwrap();
                assert!(matches!(
                    ws.commit_revert(&head, false),
                    Err(WorkspaceError::CasConflict(_))
                ));
                assert_eq!(fs::read_to_string(&file).unwrap(), "late drift");
                app.handle_ui_event(request(ws.stage_revert().unwrap()));
                let screen = render_app_to_string(&mut app, 120, 35);
                assert!(
                    screen.contains("[f] OVERWRITE DRIFT") && screen.contains("value"),
                    "{screen}"
                );
                assert!(app.handle_key(KeyCode::Enter.into(), (120, 35)).is_empty());
                assert!(matches!(
                    app.handle_key(KeyCode::Char('f').into(), (120, 35))
                        .as_slice(),
                    [TuiAction::SendCommand(UiCommand::RevertDecision {
                        approved: true,
                        force: true,
                        ..
                    })]
                ));
                ws.commit_revert(&head, true).unwrap();
                assert_eq!(fs::read_to_string(&file).unwrap(), "one");
            }
        }
        let prior = ws.stage_revert().unwrap();
        ws.commit_revert(&prior.expected_head, false).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "initial");
    }

    #[test]
    fn governed_revert_requires_matching_step_workspace_head_and_visible_choice() {
        for kind in ["law", "world"] {
            let mut app = make_app(true);
            let view = RevertView {
                confirm_id: ConfirmId::new(3),
                op_id: OpId::new(8),
                expected_head: "abcdef123456".into(),
                preview: "1 file".into(),
                detail: Some(RevertStageOutput {
                    expected_head: "abcdef123456".into(),
                    parent_head: Some("1234567890abcdef".into()),
                    preview: "1 file".into(),
                    step_kind: kind.into(),
                    cas_drifted_paths: vec![],
                }),
            };
            for size in [(40, 10), (120, 35)] {
                app.handle_ui_event(UiEvent::RevertApprovalRequested(view.clone()));
                let screen = render_app_to_string(&mut app, size.0, size.1);
                assert!(
                    screen.contains("1234567890ab")
                        && screen.contains("1 file")
                        && !screen.contains("[f]"),
                    "{screen}"
                );
                assert!(app.handle_key(KeyCode::Char('f').into(), size).is_empty());
                app.status.head_hash = Some("other".into());
                assert!(app.handle_key(KeyCode::Enter.into(), size).is_empty());
                assert!(!render_app_to_string(&mut app, size.0, size.1).contains("[y/Enter]"));
                assert!(app.handle_key(KeyCode::Enter.into(), size).is_empty());
                app.status.head_hash = Some(view.expected_head.clone());
                app.handle_ui_event(UiEvent::RevertApprovalRequested(view.clone()));
                assert!(app.handle_key(KeyCode::Enter.into(), size).is_empty());
                render_app_to_string(&mut app, size.0, size.1);
                assert!(matches!(
                    app.handle_key(KeyCode::Enter.into(), size).as_slice(),
                    [TuiAction::SendCommand(UiCommand::RevertDecision {
                        approved: true,
                        force: false,
                        ..
                    })]
                ));
            }
            app.handle_ui_event(UiEvent::RevertApprovalRequested(RevertView {
                detail: None,
                ..view
            }));
            render_app_to_string(&mut app, 40, 10);
            for key in ['y', 'f'] {
                assert!(
                    app.handle_key(KeyCode::Char(key).into(), (40, 10))
                        .is_empty()
                );
            }
        }
    }

    #[test]
    fn crossing_review_threshold_preserves_focus_and_requires_fresh_armed_press() {
        let mut app = make_app(true);
        let mut proposal = sample_proposal(
            ["a", "b"]
                .map(|path| DiffEntryPreview {
                    path: path.into(),
                    kind: "modified".into(),
                    layer: "world".into(),
                })
                .to_vec(),
            0,
            0,
            true,
        );
        proposal.staged.as_mut().unwrap().probes[0].tail =
            format!("{}\nfinal check", "line\n".repeat(100));
        app.handle_ui_event(UiEvent::ProposalApprovalRequested(proposal.clone()));
        render_app_to_string(&mut app, 109, 24);
        for code in [
            KeyCode::Down,
            KeyCode::Char('2'),
            KeyCode::Right,
            KeyCode::Char('3'),
            KeyCode::End,
        ] {
            assert!(app.handle_key(code.into(), (109, 24)).is_empty());
        }
        for width in [109, 110, 109] {
            let screen = render_app_to_string(&mut app, width, 24);
            assert!(screen.contains("final check"), "{screen}");
            let Some(ActiveModal::Approval(ws)) = &app.active_modal else {
                panic!()
            };
            assert_eq!((ws.selected_file, ws.diff_h_scroll), (1, 4));
        }
        let yes = KeyEvent::from(KeyCode::Char('y'));
        assert!(app.handle_key(yes, (109, 24)).is_empty());
        assert!(app.handle_key(yes, (109, 24)).is_empty());
        assert!(render_app_to_string(&mut app, 40, 10).contains("Apply now"));
        assert!(app.handle_paste("y").is_empty());
        assert!(
            app.handle_key(
                KeyEvent {
                    kind: crossterm::event::KeyEventKind::Repeat,
                    ..yes
                },
                (40, 10)
            )
            .is_empty()
        );
        assert!(matches!(
            app.handle_key(yes, (40, 10)).as_slice(),
            [TuiAction::SendCommand(UiCommand::ProposalDecision {
                decision: ProposalUserDecision::Approve,
                ..
            })]
        ));
        for mode in [ExecutionMode::ReadOnly, ExecutionMode::Shadow] {
            app.status.execution_mode = mode;
            app.handle_ui_event(UiEvent::ProposalApprovalRequested(proposal.clone()));
            assert!(!render_app_to_string(&mut app, 40, 10).contains("Apply"));
            assert!(app.handle_key(yes, (40, 10)).is_empty());
        }
    }

    #[test]
    fn current_law_requires_visible_matching_scope_and_no_command_grant() {
        let mut app = make_app(true);
        app.status.session_commands_approved = true;
        let hash = app.status.law_hash.clone().unwrap();
        let view = LawAuthView {
            confirm_id: ConfirmId::new(34),
            op_id: OpId::new(11),
            shadow_id: ShadowId::new(1),
            law_hash: hash.clone(),
            formatted_summary: String::new(),
            detail: Some(LawAuthPreview {
                law_hash: hash,
                world_hash: "world".into(),
                head_hash: app.status.head_hash.clone(),
                read_allow: vec!["input".into()],
                rw_allow: vec!["output".into()],
                env_allow: vec!["PATH".into()],
                invariants: vec![InvariantPreview {
                    name: "check".into(),
                    weight: 1,
                    cmd: vec![
                        "run".into(),
                        "界".repeat(200),
                        "\x1b[31m\u{202e}SENTINEL".into(),
                    ],
                }],
                formatted_summary: String::new(),
            }),
        };
        let yes = KeyEvent::from(KeyCode::Char('y'));
        for detail in [
            None,
            view.detail.clone().map(|mut d| {
                d.law_hash = "other".into();
                d
            }),
        ] {
            app.handle_ui_event(UiEvent::LawApprovalRequested(LawAuthView {
                detail,
                ..view.clone()
            }));
            let screen = render_app_to_string(&mut app, 40, 10);
            assert!(screen.contains("Invalid scope"), "{screen}");
            assert!(app.handle_key(yes, (40, 10)).is_empty());
        }
        app.handle_ui_event(UiEvent::LawApprovalRequested(view.clone()));
        let screen = render_app_to_string(&mut app, 40, 10);
        assert!(
            screen.contains("no publication") && screen.contains("y/Enter checks"),
            "{screen}"
        );
        app.handle_key(KeyCode::End.into(), (40, 10));
        let tail = render_app_to_string(&mut app, 40, 10);
        assert!(
            tail.contains("SENTINEL") && !tail.contains(['\x1b', '\u{202e}']),
            "{tail}"
        );
        app.handle_ui_event(UiEvent::LawApprovalRequested(LawAuthView {
            confirm_id: ConfirmId::new(35),
            ..view
        }));
        assert!(app.handle_key(yes, (40, 10)).is_empty());
        render_app_to_string(&mut app, 40, 10);
        assert!(
            app.handle_key(KeyCode::Char('a').into(), (40, 10))
                .is_empty()
        );
        assert_eq!(
            app.handle_key(yes, (40, 10)),
            vec![TuiAction::SendCommand(UiCommand::LawApprovalDecision {
                confirm_id: ConfirmId::new(35),
                approved: true
            })]
        );
    }

    #[test]
    fn command_disallows_sandbox_mismatch_and_stale_operation() {
        let mut app = make_app(true);
        let req = CommandApprovalRequest {
            op_id: OpId::new(9),
            call_id: "call".into(),
            command: "echo ok".into(),
            cwd: None,
            timeout_secs: None,
            actor_sandbox_mode: ActorSandboxMode::Host,
            raw_arguments: String::new(),
            change: None,
        };
        app.handle_ui_event(UiEvent::CommandApprovalRequested(req.clone()));
        assert!(!render_app_to_string(&mut app, 40, 10).contains("Run once"));
        for key in ['a', 'y'] {
            assert!(
                app.handle_key(KeyCode::Char(key).into(), (40, 10))
                    .is_empty()
            );
        }
        app.status.actor_sandbox_mode = ActorSandboxMode::Host;
        app.handle_ui_event(UiEvent::CommandApprovalRequested(req));
        render_app_to_string(&mut app, 40, 10);
        let Some(ActiveModal::CommandApproval(m)) = &mut app.active_modal else {
            panic!()
        };
        m.req.op_id = OpId::new(10);
        assert!(app.handle_key(KeyCode::Enter.into(), (40, 10)).is_empty());
        render_app_to_string(&mut app, 40, 10);
        assert_eq!(
            app.handle_key(KeyCode::Enter.into(), (40, 10)),
            vec![TuiAction::SendCommand(UiCommand::CommandApprovalDecision {
                op_id: OpId::new(10),
                approved: true,
                approve_for_session: false
            })]
        );
    }
}

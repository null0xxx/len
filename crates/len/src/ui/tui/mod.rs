//! Interactive Ratatui 0.30 TUI frontend (`TuiApp` state + `run_tui` async driver loop).

pub mod approval;
pub mod highlight;
pub mod markdown;
pub mod sanitize;
pub mod terminal;
pub mod theme;
pub mod transcript;

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use crossterm::event::{
    Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent,
    MouseEventKind,
};
use futures_util::StreamExt;
use ignore::WalkBuilder;
use len_core::{
    ActorSandboxMode, Composer, EnginePhase, ExecutionMode, ProposalUserDecision, StreamDelta,
    Timings, WorkspaceState,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use unicode_segmentation::UnicodeSegmentation;

use crate::config::RuntimeConfig;
use crate::engine::{DriverConfig, EngineDriver, EngineError, StatusSnapshot, UiCommand, UiEvent};
use crate::provider::ModelLoadStatus;
use crate::store::index::{SearchHit, SessionSummary};
use crate::store::jsonl::ForkTarget;

use approval::{
    AmendConfirmModal, ApprovalAction, ApprovalWorkspace, CommandApprovalModal, LawAuthModal,
    PreparedDiffBundle, RevertConfirmModal, centered_modal_rect, prepare_proposal_diffs_off_thread,
};
use sanitize::{sanitize_strip_ansi, sanitize_visible, sanitize_visible_single_line};
use terminal::{TerminalGuard, copy_to_clipboard, open_in_external_editor, open_in_pager};
use theme::Theme;
use transcript::{MAX_EVENT_BATCH, RedrawScheduler, RedrawUrgency, TranscriptState};

const MAX_AT_SCAN_VISITED: usize = 5000;
const MAX_AT_COMPLETION_RESULTS: usize = 40;
const SPINNER_FRAMES: [&str; 8] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧"];

#[derive(Debug, Clone, Copy)]
struct SlashDef {
    name: &'static str,
    usage: &'static str,
    description: &'static str,
}

const SLASH_COMMANDS: &[SlashDef] = &[
    SlashDef {
        name: "/help",
        usage: "/help",
        description: "Show keybindings and slash commands",
    },
    SlashDef {
        name: "/commit",
        usage: "/commit [msg]",
        description: "Stage and commit active shadow changes",
    },
    SlashDef {
        name: "/discard",
        usage: "/discard",
        description: "Discard active shadow changes without mutating disk",
    },
    SlashDef {
        name: "/amend",
        usage: "/amend [enter|stage|exit]",
        description: "Enter, stage, or exit Law amendment mode",
    },
    SlashDef {
        name: "/revert",
        usage: "/revert",
        description: "Revert last committed step (CAS-checked)",
    },
    SlashDef {
        name: "/compact",
        usage: "/compact",
        description: "Compact conversation context and pin workspace state",
    },
    SlashDef {
        name: "/sessions",
        usage: "/sessions [query]",
        description: "Browse, search, open, or fork saved sessions",
    },
    SlashDef {
        name: "/model",
        usage: "/model [name]",
        description: "Inspect or switch active local model",
    },
    SlashDef {
        name: "/mode",
        usage: "/mode <read-only|shadow|ask|auto>",
        description: "Switch workspace execution mode",
    },
    SlashDef {
        name: "/permissions",
        usage: "/permissions [revoke]",
        description: "Inspect or revoke session command approval",
    },
    SlashDef {
        name: "/sandbox",
        usage: "/sandbox [confined|networked|host]",
        description: "Inspect or switch actor command sandbox tier",
    },
    SlashDef {
        name: "/context",
        usage: "/context",
        description: "Show token budget, calibration, and context breakdown",
    },
    SlashDef {
        name: "/copy",
        usage: "/copy [all | code [N]]",
        description: "Copy selection, response, transcript, or code block",
    },
    SlashDef {
        name: "/mouse",
        usage: "/mouse [on|off]",
        description: "Toggle mouse capture (also Alt+M)",
    },
    SlashDef {
        name: "/reconnect",
        usage: "/reconnect",
        description: "Probe local server connection and models",
    },
    SlashDef {
        name: "/new",
        usage: "/new",
        description: "Start a fresh session",
    },
    SlashDef {
        name: "/quit",
        usage: "/quit",
        description: "Exit len cleanly",
    },
];

/// Side-effect actions emitted by [`TuiApp`] for [`run_tui`] to execute against the driver/TTY.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuiAction {
    SendCommand(UiCommand),
    CancelTurn,
    CopyToClipboard(String),
    OpenExternalEditor(String),
    OpenPager(String),
    ToggleMouse(bool),
    ScanAtFiles { prefix: String, seq: u64 },
    Quit,
}

/// Active blocking governance modal or workspace.
#[derive(Debug, Clone)]
pub enum ActiveModal {
    Approval(Box<ApprovalWorkspace>),
    LawAuth(Box<LawAuthModal>),
    CommandApproval(Box<CommandApprovalModal>),
    AmendConfirm(Box<AmendConfirmModal>),
    RevertConfirm(Box<RevertConfirmModal>),
}

/// Non-governance inspectable overlay popup.
#[derive(Debug, Clone)]
pub enum Overlay {
    Help,
    Context,
    Sessions(Box<SessionsOverlay>),
    ModelPicker(ModelPickerOverlay),
}

#[derive(Debug, Clone, Default)]
pub struct SessionsOverlay {
    pub query: Composer,
    pub search_focused: bool,
    pub search_active: bool,
    pub sessions: Vec<SessionSummary>,
    pub search_hits: Vec<SearchHit>,
    pub selected: usize,
    pub loading: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ModelPickerOverlay {
    pub selected: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletionKind {
    Slash,
    AtFile { replace_start_byte: usize, seq: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionItem {
    pub insert_text: String,
    pub display: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionPopup {
    pub kind: CompletionKind,
    pub items: Vec<CompletionItem>,
    pub selected: usize,
}

enum BackgroundMsg {
    AtFilesScanned {
        seq: u64,
        prefix: String,
        paths: Vec<String>,
    },
    DiffPrepared {
        confirm_id: len_core::ConfirmId,
        bundle: PreparedDiffBundle,
    },
}

/// Testable, pure TUI application state driving layout, input, modals, overlays, and transcript.
pub struct TuiApp {
    pub status: StatusSnapshot,
    pub theme: Theme,
    pub transcript: TranscriptState,
    pub composer: Composer,
    pub active_modal: Option<ActiveModal>,
    visible_decision: Option<(u16, u16)>,
    pub overlay: Option<Overlay>,
    pub completion: Option<CompletionPopup>,
    pub mouse_enabled: bool,
    pub spinner_tick: usize,
    pub last_status_flash: Option<(String, Instant)>,
    pub last_timings: Option<Timings>,
    pub last_wall_ms: u64,
    pub at_scan_seq: u64,
    pub last_transcript_area: Rect,
    pub composer_area: Rect,
    pub ctrl_c_armed_at: Option<Instant>,
    pub pinned_state_preview: Option<String>,
    pub sigint_cancel_dispatched: bool,
}

impl TuiApp {
    #[must_use]
    pub fn new(
        status: StatusSnapshot,
        theme: Theme,
        show_thinking: bool,
        expand_tools: bool,
        mouse_enabled: bool,
    ) -> Self {
        Self {
            status,
            theme,
            transcript: TranscriptState::new(show_thinking, expand_tools),
            composer: Composer::new(),
            active_modal: None,
            visible_decision: None,
            overlay: None,
            completion: None,
            mouse_enabled,
            spinner_tick: 0,
            last_status_flash: None,
            last_timings: None,
            last_wall_ms: 0,
            at_scan_seq: 0,
            last_transcript_area: Rect::ZERO,
            composer_area: Rect::ZERO,
            ctrl_c_armed_at: None,
            pinned_state_preview: None,
            sigint_cancel_dispatched: false,
        }
    }

    #[must_use]
    pub fn is_busy(&self) -> bool {
        !matches!(self.status.phase, EnginePhase::Idle) || self.status.amend_committing
    }

    fn has_cancellable_modal(&self) -> bool {
        matches!(
            self.active_modal,
            Some(
                ActiveModal::CommandApproval(_)
                    | ActiveModal::LawAuth(_)
                    | ActiveModal::Approval(_)
                    | ActiveModal::RevertConfirm(_)
            )
        )
    }

    fn clear_cancellable_modal(&mut self) {
        if self.has_cancellable_modal() {
            self.active_modal = None;
        }
    }

    /// Handle an OS `SIGINT`: cancel the active busy phase once, then exit `130` on a second `SIGINT`.
    #[must_use]
    pub fn handle_sigint(&mut self) -> TuiAction {
        if !self.sigint_cancel_dispatched
            && !matches!(self.status.phase, EnginePhase::Cancelling { .. })
            && (self.is_busy() || self.has_cancellable_modal())
        {
            self.sigint_cancel_dispatched = true;
            self.clear_cancellable_modal();
            TuiAction::CancelTurn
        } else {
            TuiAction::Quit
        }
    }

    pub fn flash_notice(&mut self, msg: impl Into<String>) {
        self.last_status_flash = Some((msg.into(), Instant::now()));
    }

    /// Process a [`UiEvent`] from [`EngineDriver`] and return desired redraw urgency and side-effect actions.
    pub fn handle_ui_event(&mut self, ev: UiEvent) -> (RedrawUrgency, Vec<TuiAction>) {
        let out = match ev {
            UiEvent::StatusUpdated(st) => {
                self.status = st;
                if matches!(self.status.phase, EnginePhase::Idle) {
                    self.clear_cancellable_modal();
                }
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::ServerProbeResult {
                online,
                report,
                error,
                status,
            } => {
                self.status = status;
                let mut actions = Vec::new();
                if !online {
                    let detail = error
                        .map(|e| format!("Server offline ({e}). Use /reconnect to retry."))
                        .unwrap_or_else(|| "Server offline. Use /reconnect to retry.".to_string());
                    self.flash_notice(detail);
                } else {
                    self.flash_notice("Connected to local inference server");
                    if self.status.model.is_none()
                        && let Some(rep) = report.as_ref()
                        && rep.models.len() > 1
                    {
                        if let Some(loaded) = rep.first_loaded_model() {
                            actions.push(TuiAction::SendCommand(UiCommand::SetModel {
                                model: loaded.id.clone(),
                            }));
                        } else if self.overlay.is_none()
                            || matches!(self.overlay, Some(Overlay::ModelPicker(_)))
                        {
                            self.overlay =
                                Some(Overlay::ModelPicker(ModelPickerOverlay::default()));
                        }
                    }
                }
                (RedrawUrgency::Immediate, actions)
            }
            UiEvent::TurnStarted {
                turn_id,
                user_prompt,
                status,
            } => {
                self.status = status;
                self.sigint_cancel_dispatched = false;
                self.transcript.push_user_prompt(turn_id, &user_prompt);
                self.transcript.scroll_to_bottom();
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::StreamDelta { turn_id, delta } => {
                match delta {
                    StreamDelta::Reasoning(r) => {
                        self.transcript.append_reasoning_delta(turn_id, &r);
                    }
                    StreamDelta::Content(c) => {
                        self.transcript.append_content_delta(turn_id, &c);
                    }
                    StreamDelta::PromptProgress { processed, total } => {
                        self.flash_notice(format!("Prompt processing: {processed}/{total}"));
                    }
                    StreamDelta::ToolCallStarted { name } => {
                        self.flash_notice(format!("Preparing tool: {name}"));
                    }
                }
                (RedrawUrgency::Throttled, Vec::new())
            }
            UiEvent::ToolStarted {
                turn_id,
                call_id,
                name,
                raw_arguments,
                ..
            } => {
                self.transcript
                    .push_tool_started(turn_id, &call_id, &name, &raw_arguments);
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::CommandApprovalRequested(req) => {
                self.visible_decision = None;
                self.active_modal = Some(ActiveModal::CommandApproval(Box::new(
                    CommandApprovalModal::new(req),
                )));
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::ToolFinished {
                turn_id,
                call_id,
                result,
                duration_ms,
                status,
                ..
            } => {
                self.status = status;
                self.transcript.finish_tool_call(
                    turn_id,
                    &call_id,
                    if result.ok {
                        len_core::ToolStatus::Succeeded
                    } else if result.error_code.as_deref() == Some("approval_denied") {
                        len_core::ToolStatus::Rejected
                    } else {
                        len_core::ToolStatus::Failed
                    },
                    result.preview,
                    Some(result.output_for_api),
                    duration_ms,
                );
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::LawApprovalRequested(view) => {
                self.visible_decision = None;
                self.active_modal = Some(ActiveModal::LawAuth(Box::new(LawAuthModal::new(view))));
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::ProposalApprovalRequested(view) => {
                self.visible_decision = None;
                let mut ws = ApprovalWorkspace::new(view);
                ws.governed = self.status.workspace_state.is_governed();
                self.active_modal = Some(ActiveModal::Approval(Box::new(ws)));
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::ProposalCommitted {
                outcome, status, ..
            } => {
                self.status = status;
                let head_short = &outcome.head_hash[..12.min(outcome.head_hash.len())];
                let e_str = outcome
                    .energy
                    .map_or_else(String::new, |e| format!(", E={e}"));
                self.transcript.push_notice(
                    &format!(
                        "Committed {} file(s) (HEAD={head_short}{e_str})",
                        outcome.changed_files
                    ),
                    false,
                );
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::ShadowDiscarded { status, .. } => {
                self.status = status;
                self.transcript.push_notice("Shadow discarded.", false);
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::AmendModeChanged { active, status } => {
                self.status = status;
                let msg = if active {
                    "Entered /amend mode (LawStep): only lenrek.toml and protected paths are writable."
                } else {
                    "Exited /amend mode."
                };
                self.transcript.push_notice(msg, false);
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::AmendStaged(staged) => {
                self.visible_decision = None;
                self.active_modal = Some(ActiveModal::AmendConfirm(Box::new(
                    AmendConfirmModal::new(staged),
                )));
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::AmendCommitted {
                outcome, status, ..
            } => {
                self.status = status;
                let head_short = &outcome.head_hash[..12.min(outcome.head_hash.len())];
                self.transcript
                    .push_notice(&format!("Law /amend committed (HEAD={head_short})"), false);
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::RevertApprovalRequested(view) => {
                self.visible_decision = None;
                self.active_modal = Some(ActiveModal::RevertConfirm(Box::new(
                    RevertConfirmModal::new(view),
                )));
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::RevertCommitted { outcome, status } => {
                self.status = status;
                self.transcript.push_notice(
                    &format!(
                        "Reverted {} ({} file(s) restored)",
                        &outcome.reverted_head[..12.min(outcome.reverted_head.len())],
                        outcome.changed_files
                    ),
                    false,
                );
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::ContextCompacted {
                dropped_turns,
                stubbed_tool_outputs,
                status,
            } => {
                self.status = status;
                self.transcript
                    .push_compaction_banner(dropped_turns, stubbed_tool_outputs);
                (RedrawUrgency::Immediate, Vec::new())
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
                self.status = status;
                self.last_timings = timings;
                self.last_wall_ms = wall_ms;
                self.active_modal = None;
                self.transcript
                    .finish_turn(turn_id, outcome, detail.as_deref(), turn.as_ref());
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::SessionReset { status, .. } => {
                self.status = status;
                self.last_timings = None;
                self.last_wall_ms = 0;
                self.transcript.clear();
                self.active_modal = None;
                self.overlay = None;
                self.pinned_state_preview = None;
                self.transcript.push_notice("Started new session.", false);
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::ModelChanged { model, status } => {
                self.status = status;
                self.flash_notice(format!("Switched model to {model}"));
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::ModeChanged { mode, status } => {
                self.status = status;
                self.flash_notice(format!("Execution mode: {}", mode.as_str()));
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::SessionsListed { sessions } => {
                if let Some(Overlay::Sessions(ov)) = &mut self.overlay {
                    ov.sessions = sessions;
                    ov.search_hits.clear();
                    ov.search_active = false;
                    ov.loading = false;
                    ov.selected = 0;
                }
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::SessionSearchResults { hits, .. } => {
                if let Some(Overlay::Sessions(ov)) = &mut self.overlay {
                    ov.search_hits = hits;
                    ov.search_active = true;
                    ov.loading = false;
                    ov.selected = 0;
                }
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::SessionOpened {
                session_id,
                turns,
                compacted_summary,
                pinned_state_block,
                status,
            }
            | UiEvent::SessionRewound {
                session_id,
                turns,
                compacted_summary,
                pinned_state_block,
                status,
                ..
            } => {
                self.status = status;
                self.last_timings = None;
                self.last_wall_ms = 0;
                self.pinned_state_preview = pinned_state_block;
                self.transcript
                    .hydrate_turns(&turns, compacted_summary.as_deref());
                self.overlay = None;
                self.active_modal = None;
                self.flash_notice(format!("Loaded session {session_id}"));
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::SessionForked {
                result,
                opened,
                status,
            } => {
                self.status = status;
                if !opened {
                    self.flash_notice(format!("Forked session -> {}", result.session_id));
                }
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::GcCompleted { report } => {
                self.flash_notice(format!("GC reclaimed {} bytes", report.bytes_reclaimed));
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::Notice { message } => {
                self.transcript.push_notice(&message, false);
                (RedrawUrgency::Immediate, Vec::new())
            }
            UiEvent::Error { message, .. } => {
                self.transcript.push_notice(&message, true);
                (RedrawUrgency::Immediate, Vec::new())
            }
        };
        if !self.is_busy() && !self.has_cancellable_modal() {
            self.sigint_cancel_dispatched = false;
        }
        out
    }

    pub fn apply_at_scan_results(&mut self, seq: u64, prefix: &str, paths: Vec<String>) {
        if seq != self.at_scan_seq {
            return;
        }
        if let Some(popup) = &mut self.completion
            && let CompletionKind::AtFile { seq: p_seq, .. } = popup.kind
            && p_seq == seq
        {
            popup.items = paths
                .into_iter()
                .map(|p| CompletionItem {
                    insert_text: format!("@{p} "),
                    display: sanitize_visible_single_line(&p),
                    detail: if prefix.is_empty() {
                        "file".to_string()
                    } else {
                        format!("@{prefix}")
                    },
                })
                .collect();
            popup.selected = 0;
            if popup.items.is_empty() {
                self.completion = None;
            }
        }
    }

    /// Strict `Esc` precedence:
    /// `CompletionPopup` -> `RejectionInput` -> `Overlay/Modal` -> `ClearSelection` -> `CancelActiveTurn`.
    pub fn handle_escape(&mut self) -> Vec<TuiAction> {
        if self.completion.is_some() {
            self.completion = None;
            return Vec::new();
        }
        if let Some(ActiveModal::Approval(ws)) = &mut self.active_modal
            && ws.is_rejection_input_open()
        {
            ws.close_rejection_input();
            return Vec::new();
        }
        if let Some(ActiveModal::AmendConfirm(m)) = &mut self.active_modal
            && m.editing_message
        {
            m.editing_message = false;
            return Vec::new();
        }
        if self.overlay.is_some() {
            self.overlay = None;
            return Vec::new();
        }
        if let Some(modal) = &mut self.active_modal {
            if let ActiveModal::Approval(ws) = modal
                && ws.confirm_arm.is_some()
            {
                ws.confirm_arm = None;
                return Vec::new();
            }
            let taken = self.active_modal.take().expect("modal present");
            return match taken {
                ActiveModal::Approval(ws) => {
                    vec![TuiAction::SendCommand(UiCommand::ProposalDecision {
                        confirm_id: ws.proposal.confirm_id,
                        decision: ProposalUserDecision::Defer,
                        feedback: None,
                    })]
                }
                ActiveModal::LawAuth(m) => {
                    vec![TuiAction::SendCommand(UiCommand::LawApprovalDecision {
                        confirm_id: m.view.confirm_id,
                        approved: false,
                    })]
                }
                ActiveModal::CommandApproval(m) => {
                    vec![TuiAction::SendCommand(UiCommand::CommandApprovalDecision {
                        op_id: m.req.op_id,
                        approved: false,
                        approve_for_session: false,
                    })]
                }
                ActiveModal::AmendConfirm(m) => {
                    vec![TuiAction::SendCommand(UiCommand::CommitAmend {
                        proposal_id: m.staged.proposal_id,
                        approved: false,
                        message: String::new(),
                    })]
                }
                ActiveModal::RevertConfirm(m) => {
                    vec![TuiAction::SendCommand(UiCommand::RevertDecision {
                        confirm_id: m.view.confirm_id,
                        approved: false,
                        force: false,
                    })]
                }
            };
        }
        if self.transcript.has_selection() {
            self.transcript.clear_selection();
            return Vec::new();
        }
        if self.is_busy() {
            return vec![TuiAction::CancelTurn];
        }
        Vec::new()
    }

    /// Handle a terminal key event and return side-effect actions.
    pub fn handle_key(&mut self, key: KeyEvent, term_size: (u16, u16)) -> Vec<TuiAction> {
        if key.kind == KeyEventKind::Release {
            return Vec::new();
        }

        // Strict `Esc` precedence comes before everything else
        if key.code == KeyCode::Esc {
            return self.handle_escape();
        }

        // Global Alt+M mouse toggle
        if key.modifiers.contains(KeyModifiers::ALT) && matches!(key.code, KeyCode::Char('m' | 'M'))
        {
            self.mouse_enabled = !self.mouse_enabled;
            self.flash_notice(if self.mouse_enabled {
                "Mouse capture enabled"
            } else {
                "Mouse capture disabled"
            });
            return vec![TuiAction::ToggleMouse(self.mouse_enabled)];
        }

        // Global Ctrl+C handling: copy active selection -> cancel busy turn -> double-Ctrl+C quit
        if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c')) {
            if let Some(sel) = self.transcript.selected_text() {
                self.transcript.clear_selection();
                self.flash_notice(format!("Copied {} bytes", sel.len()));
                return vec![TuiAction::CopyToClipboard(sel)];
            }
            if self.is_busy() || self.has_cancellable_modal() {
                self.clear_cancellable_modal();
                return vec![TuiAction::CancelTurn];
            }
            let now = Instant::now();
            if self
                .ctrl_c_armed_at
                .is_some_and(|t| now.saturating_duration_since(t) <= Duration::from_secs(2))
            {
                return vec![TuiAction::Quit];
            }
            self.ctrl_c_armed_at = Some(now);
            self.flash_notice("Press Ctrl+C again or /quit to exit");
            return Vec::new();
        }
        self.ctrl_c_armed_at = None;

        // Global Ctrl+P transcript pager handoff
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('p'))
            && self.active_modal.is_none()
            && self.overlay.is_none()
        {
            return vec![TuiAction::OpenPager(
                self.transcript.plain_transcript_dump(),
            )];
        }

        // Active modal gets priority after global escape/ctrl+c
        if let Some(modal) = &mut self.active_modal {
            // A resize, a new question or a second confirmation must be painted
            // before a fresh key can accept it. Esc and Ctrl+C remain available.
            if term_size.0 < 40 || term_size.1 < 10 || self.visible_decision != Some(term_size) {
                self.visible_decision = None;
                return Vec::new();
            }
            if key.kind != KeyEventKind::Press
                && !matches!(
                    key.code,
                    KeyCode::Down
                        | KeyCode::Up
                        | KeyCode::PageDown
                        | KeyCode::PageUp
                        | KeyCode::Char('j' | 'k')
                )
            {
                return Vec::new();
            }
            let action = match modal {
                ActiveModal::Approval(ws) => {
                    let armed = ws.confirm_arm.is_some();
                    let action =
                        ws.handle_key(key, term_size.0 >= approval::WIDE_APPROVAL_MIN_WIDTH);
                    if armed != ws.confirm_arm.is_some() {
                        self.visible_decision = None;
                    }
                    action
                }
                ActiveModal::LawAuth(m) => m.handle_key(key),
                ActiveModal::CommandApproval(m) => m.handle_key(key),
                ActiveModal::AmendConfirm(m) => {
                    let editing = m.editing_message;
                    let action = m.handle_key(key);
                    if editing != m.editing_message {
                        self.visible_decision = None;
                    }
                    action
                }
                ActiveModal::RevertConfirm(m) => m.handle_key(key),
            };
            return self.translate_modal_action(action);
        }

        // Active overlay
        if self.overlay.is_some() {
            return self.handle_overlay_key(key);
        }

        // Completion popup intercept
        if self.completion.is_some() {
            match key.code {
                KeyCode::Up => {
                    if let Some(p) = &mut self.completion {
                        p.selected = p.selected.saturating_sub(1);
                    }
                    return Vec::new();
                }
                KeyCode::Down => {
                    if let Some(p) = &mut self.completion
                        && p.selected + 1 < p.items.len()
                    {
                        p.selected += 1;
                    }
                    return Vec::new();
                }
                KeyCode::Tab => {
                    self.accept_completion();
                    return Vec::new();
                }
                KeyCode::Enter => {
                    if let Some(p) = &self.completion {
                        let is_exact_slash = matches!(p.kind, CompletionKind::Slash)
                            && SLASH_COMMANDS
                                .iter()
                                .any(|c| c.name == self.composer.text().trim());
                        if !is_exact_slash {
                            self.accept_completion();
                            return Vec::new();
                        }
                    }
                    self.completion = None;
                }
                _ => {}
            }
        }

        // Transcript scrolling keys
        let scroll_area = if self.last_transcript_area.height > 0 {
            self.last_transcript_area
        } else {
            Rect::new(
                0,
                2,
                term_size.0.max(20),
                term_size.1.saturating_sub(6).max(5),
            )
        };
        let page_step = isize::try_from(scroll_area.height.saturating_sub(2).max(1)).unwrap_or(10);
        match key.code {
            KeyCode::Char('t') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.transcript.toggle_tools();
                return Vec::new();
            }
            KeyCode::PageUp => {
                self.transcript
                    .scroll_lines(-page_step, scroll_area, &self.theme);
                return Vec::new();
            }
            KeyCode::PageDown => {
                self.transcript
                    .scroll_lines(page_step, scroll_area, &self.theme);
                return Vec::new();
            }
            KeyCode::Home if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.transcript.scroll_to_top(scroll_area, &self.theme);
                return Vec::new();
            }
            KeyCode::End if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.transcript.scroll_to_bottom();
                return Vec::new();
            }
            _ => {}
        }

        // Composer shortcuts & editing
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('j') => {
                    self.composer.insert_newline();
                    return self.refresh_completions();
                }
                KeyCode::Char('e') => {
                    return vec![TuiAction::OpenExternalEditor(self.composer.text())];
                }
                KeyCode::Char('z') => {
                    self.composer.undo();
                    return self.refresh_completions();
                }
                KeyCode::Char('y') => {
                    self.composer.redo();
                    return self.refresh_completions();
                }
                KeyCode::Char('w') => {
                    self.composer.delete_word_backward();
                    return self.refresh_completions();
                }
                KeyCode::Char('k') => {
                    self.composer.kill_to_end();
                    return self.refresh_completions();
                }
                KeyCode::Char('u') => {
                    self.composer.kill_to_start();
                    return self.refresh_completions();
                }
                KeyCode::Char('a') => {
                    self.composer.move_home();
                    if self.completion.is_some() {
                        return self.refresh_completions();
                    }
                    return Vec::new();
                }
                KeyCode::Char('d') if self.composer.is_empty() && !self.is_busy() => {
                    return vec![TuiAction::Quit];
                }
                _ => {}
            }
        }

        // Alt+Enter or Shift+Enter (Kitty Flag 1) -> newline
        if key.code == KeyCode::Enter
            && (key.modifiers.contains(KeyModifiers::ALT)
                || key.modifiers.contains(KeyModifiers::SHIFT))
        {
            self.composer.insert_newline();
            return self.refresh_completions();
        }

        match key.code {
            KeyCode::Enter => {
                // Check universal `\` + Enter newline continuation fallback
                if self.ends_current_line_with_backslash_at_cursor() {
                    self.composer.backspace();
                    self.composer.insert_newline();
                    return self.refresh_completions();
                }
                self.submit_composer()
            }
            KeyCode::Backspace => {
                self.composer.backspace();
                self.refresh_completions()
            }
            KeyCode::Delete => {
                self.composer.delete_forward();
                self.refresh_completions()
            }
            KeyCode::Left => {
                self.composer.move_left();
                if self.completion.is_some() {
                    return self.refresh_completions();
                }
                Vec::new()
            }
            KeyCode::Right => {
                self.composer.move_right();
                if self.completion.is_some() {
                    return self.refresh_completions();
                }
                Vec::new()
            }
            KeyCode::Home => {
                self.composer.move_home();
                if self.completion.is_some() {
                    return self.refresh_completions();
                }
                Vec::new()
            }
            KeyCode::End => {
                self.composer.move_end();
                if self.completion.is_some() {
                    return self.refresh_completions();
                }
                Vec::new()
            }
            KeyCode::Up => {
                let w = usize::from(self.composer_area.width.saturating_sub(2).max(16));
                self.composer.move_up_or_history_wrapped(w);
                Vec::new()
            }
            KeyCode::Down => {
                let w = usize::from(self.composer_area.width.saturating_sub(2).max(16));
                self.composer.move_down_or_history_wrapped(w);
                Vec::new()
            }
            KeyCode::Tab => {
                self.composer.insert_char('\t');
                self.refresh_completions()
            }
            KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.composer.insert_char(ch);
                self.refresh_completions()
            }
            _ => Vec::new(),
        }
    }

    fn ends_current_line_with_backslash_at_cursor(&self) -> bool {
        let (row, col) = self.composer.cursor();
        let text = self.composer.text();
        let Some(line) = text.split('\n').nth(row) else {
            return false;
        };
        let grapheme_count = line.graphemes(true).count();
        col > 0 && col == grapheme_count && line.graphemes(true).next_back() == Some("\\")
    }

    fn dispatch_sessions_search(so: &mut SessionsOverlay) -> Vec<TuiAction> {
        let q = so.query.text().trim().to_string();
        so.loading = true;
        if q.is_empty() {
            so.search_active = false;
            so.search_hits.clear();
            return vec![TuiAction::SendCommand(UiCommand::ListSessions {
                limit: 50,
            })];
        }
        so.search_active = true;
        vec![TuiAction::SendCommand(UiCommand::SearchSessions {
            query: q,
            limit: 50,
        })]
    }

    pub fn handle_paste(&mut self, raw: &str) -> Vec<TuiAction> {
        if let Some(modal) = &mut self.active_modal {
            match modal {
                ActiveModal::Approval(ws) => {
                    if let Some(inp) = ws.rejection_input.as_mut()
                        && let Err(err) = inp.paste(raw)
                    {
                        self.flash_notice(err.to_string());
                    }
                }
                ActiveModal::AmendConfirm(m) if m.editing_message => {
                    if let Err(err) = m.message.paste(raw) {
                        self.flash_notice(err.to_string());
                    }
                }
                _ => {}
            }
            return Vec::new();
        }
        if let Some(overlay) = &mut self.overlay {
            if let Overlay::Sessions(so) = overlay
                && so.search_focused
            {
                if let Err(err) = so.query.paste(raw) {
                    self.flash_notice(err.to_string());
                    return Vec::new();
                }
                return Self::dispatch_sessions_search(so);
            }
            return Vec::new();
        }
        if let Err(err) = self.composer.paste(raw) {
            self.flash_notice(err.to_string());
            return Vec::new();
        }
        self.refresh_completions()
    }

    pub fn handle_mouse(&mut self, ev: MouseEvent, _term_size: (u16, u16)) -> Vec<TuiAction> {
        if !self.mouse_enabled || self.active_modal.is_some() || self.overlay.is_some() {
            return Vec::new();
        }
        let area = self.last_transcript_area;
        match ev.kind {
            MouseEventKind::ScrollUp => {
                self.transcript.scroll_lines(-3, area, &self.theme);
                Vec::new()
            }
            MouseEventKind::ScrollDown => {
                self.transcript.scroll_lines(3, area, &self.theme);
                Vec::new()
            }
            MouseEventKind::Down(MouseButton::Left) => {
                if let Some(code) = self.transcript.code_at_click(area, ev.column, ev.row) {
                    self.transcript.clear_selection();
                    self.flash_notice(format!(
                        "Copied code block #{} ({} bytes)",
                        code.index,
                        code.code.len()
                    ));
                    return vec![TuiAction::CopyToClipboard(code.code)];
                }
                self.transcript.start_selection(area, ev.column, ev.row);
                Vec::new()
            }
            MouseEventKind::Drag(MouseButton::Left) => {
                self.transcript.update_selection(area, ev.column, ev.row);
                Vec::new()
            }
            MouseEventKind::Up(MouseButton::Left) => {
                if let Some(text) = self.transcript.finish_selection() {
                    self.flash_notice(format!("Copied {} bytes", text.len()));
                    return vec![TuiAction::CopyToClipboard(text)];
                }
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn translate_modal_action(&mut self, action: ApprovalAction) -> Vec<TuiAction> {
        match action {
            ApprovalAction::None => Vec::new(),
            ApprovalAction::ProposalDecision {
                confirm_id,
                decision,
                feedback,
            } => {
                self.active_modal = None;
                vec![TuiAction::SendCommand(UiCommand::ProposalDecision {
                    confirm_id,
                    decision,
                    feedback,
                })]
            }
            ApprovalAction::OpenDiffInPager(diff) => vec![TuiAction::OpenPager(diff)],
            ApprovalAction::LawDecision {
                confirm_id,
                approved,
            } => {
                self.active_modal = None;
                vec![TuiAction::SendCommand(UiCommand::LawApprovalDecision {
                    confirm_id,
                    approved,
                })]
            }
            ApprovalAction::CommandDecision {
                op_id,
                approved,
                approve_for_session,
            } => {
                self.active_modal = None;
                vec![TuiAction::SendCommand(UiCommand::CommandApprovalDecision {
                    op_id,
                    approved,
                    approve_for_session,
                })]
            }
            ApprovalAction::AmendCommitDecision {
                proposal_id,
                approved,
                message,
            } => {
                self.active_modal = None;
                vec![TuiAction::SendCommand(UiCommand::CommitAmend {
                    proposal_id,
                    approved,
                    message,
                })]
            }
            ApprovalAction::RevertDecision {
                confirm_id,
                approved,
                force,
            } => {
                self.active_modal = None;
                vec![TuiAction::SendCommand(UiCommand::RevertDecision {
                    confirm_id,
                    approved,
                    force,
                })]
            }
        }
    }

    fn handle_overlay_key(&mut self, key: KeyEvent) -> Vec<TuiAction> {
        let Some(ov) = &mut self.overlay else {
            return Vec::new();
        };
        match ov {
            Overlay::Help | Overlay::Context => {
                if matches!(key.code, KeyCode::Enter | KeyCode::Char('q')) {
                    self.overlay = None;
                }
                Vec::new()
            }
            Overlay::ModelPicker(mp) => {
                let len = self.status.available_models.len();
                match key.code {
                    KeyCode::Char('q') => {
                        self.overlay = None;
                        Vec::new()
                    }
                    KeyCode::Char('r') => vec![TuiAction::SendCommand(UiCommand::ProbeServer)],
                    KeyCode::Up | KeyCode::Char('k') => {
                        mp.selected = mp.selected.saturating_sub(1);
                        Vec::new()
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        if mp.selected + 1 < len {
                            mp.selected += 1;
                        }
                        Vec::new()
                    }
                    KeyCode::Enter => {
                        if let Some(m) = self.status.available_models.get(mp.selected) {
                            let id = m.id.clone();
                            self.overlay = None;
                            return vec![TuiAction::SendCommand(UiCommand::SetModel { model: id })];
                        }
                        Vec::new()
                    }
                    _ => Vec::new(),
                }
            }
            Overlay::Sessions(so) => {
                let search_mode = so.search_active || !so.query.text().trim().is_empty();
                let row_count = if search_mode {
                    so.search_hits.len()
                } else {
                    so.sessions.len()
                };
                if key.code == KeyCode::Tab {
                    so.search_focused = !so.search_focused;
                    return Vec::new();
                }
                if key.code == KeyCode::Up {
                    so.selected = so.selected.saturating_sub(1);
                    return Vec::new();
                }
                if key.code == KeyCode::Down {
                    if so.selected + 1 < row_count {
                        so.selected += 1;
                    }
                    return Vec::new();
                }
                let selected_sid = if search_mode {
                    so.search_hits
                        .get(so.selected)
                        .map(|h| h.session_id.clone())
                } else {
                    so.sessions.get(so.selected).map(|s| s.session_id.clone())
                };
                if key.code == KeyCode::Enter {
                    if let Some(sid) = selected_sid {
                        self.overlay = None;
                        return vec![TuiAction::SendCommand(UiCommand::OpenSession {
                            session_id: sid,
                        })];
                    }
                    return Vec::new();
                }
                if (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('f'))
                    || (!so.search_focused && key.code == KeyCode::Char('f'))
                {
                    if let Some(sid) = selected_sid {
                        self.overlay = None;
                        return vec![TuiAction::SendCommand(UiCommand::ForkSession {
                            source_session_id: Some(sid),
                            target: ForkTarget::Latest,
                            open_forked: true,
                        })];
                    }
                    return Vec::new();
                }
                if so.search_focused {
                    match key.code {
                        KeyCode::Backspace => so.query.backspace(),
                        KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                            so.query.insert_char(c);
                        }
                        _ => return Vec::new(),
                    }
                    return Self::dispatch_sessions_search(so);
                }
                if key.code == KeyCode::Char('/') {
                    so.search_focused = true;
                } else if key.code == KeyCode::Char('q') {
                    self.overlay = None;
                }
                Vec::new()
            }
        }
    }

    fn refresh_completions(&mut self) -> Vec<TuiAction> {
        let text = self.composer.text();
        let trimmed = text.trim_start();
        if text.starts_with('/') && !trimmed.contains([' ', '\n', '\t']) {
            let matches: Vec<CompletionItem> = SLASH_COMMANDS
                .iter()
                .filter(|c| c.name.starts_with(trimmed))
                .map(|c| CompletionItem {
                    insert_text: if matches!(
                        c.name,
                        "/commit" | "/mode" | "/model" | "/sandbox" | "/sessions" | "/copy"
                    ) {
                        format!("{} ", c.name)
                    } else {
                        c.name.to_string()
                    },
                    display: c.usage.to_string(),
                    detail: c.description.to_string(),
                })
                .collect();
            self.completion = if matches.is_empty() {
                None
            } else {
                Some(CompletionPopup {
                    kind: CompletionKind::Slash,
                    items: matches,
                    selected: 0,
                })
            };
            return Vec::new();
        }

        if let Some(arg_prefix) = trimmed.strip_prefix("/sandbox ")
            && !arg_prefix.contains([' ', '\n', '\t'])
        {
            let arg_lower = arg_prefix.to_ascii_lowercase();
            let modes = [
                ("confined", "Isolated network + Landlock ABI V3"),
                ("networked", "Outbound network + Landlock ABI V3"),
                ("host", "HOST mode (no Landlock / PID ns)"),
            ];
            let matches: Vec<CompletionItem> = modes
                .iter()
                .filter(|(m, _)| m.starts_with(&arg_lower))
                .map(|(m, desc)| CompletionItem {
                    insert_text: format!("/sandbox {m}"),
                    display: (*m).to_string(),
                    detail: (*desc).to_string(),
                })
                .collect();
            self.completion = if matches.is_empty() {
                None
            } else {
                Some(CompletionPopup {
                    kind: CompletionKind::Slash,
                    items: matches,
                    selected: 0,
                })
            };
            return Vec::new();
        }

        // Detect `@prefix` token right before cursor (using grapheme clusters matching Composer::cursor)
        let (row, col) = self.composer.cursor();
        let lines: Vec<&str> = text.split('\n').collect();
        let cur_line = lines.get(row).copied().unwrap_or("");
        let graphemes: Vec<(usize, &str)> = cur_line.grapheme_indices(true).collect();
        let clamped_col = col.min(graphemes.len());
        let mut token_start = clamped_col;
        while token_start > 0
            && !graphemes[token_start - 1]
                .1
                .chars()
                .all(char::is_whitespace)
        {
            token_start -= 1;
        }
        if token_start < clamped_col && graphemes[token_start].1 == "@" {
            let prefix_start_byte = graphemes[token_start].0 + graphemes[token_start].1.len();
            let cursor_byte = if clamped_col < graphemes.len() {
                graphemes[clamped_col].0
            } else {
                cur_line.len()
            };
            let prefix = cur_line[prefix_start_byte..cursor_byte].to_string();
            let line_byte_offset: usize = lines[..row].iter().map(|l| l.len() + 1).sum();
            self.at_scan_seq = self.at_scan_seq.saturating_add(1);
            let seq = self.at_scan_seq;
            self.completion = Some(CompletionPopup {
                kind: CompletionKind::AtFile {
                    replace_start_byte: line_byte_offset + graphemes[token_start].0,
                    seq,
                },
                items: Vec::new(),
                selected: 0,
            });
            return vec![TuiAction::ScanAtFiles { prefix, seq }];
        }

        self.completion = None;
        Vec::new()
    }

    fn accept_completion(&mut self) {
        let Some(popup) = self.completion.take() else {
            return;
        };
        let Some(item) = popup.items.get(popup.selected) else {
            return;
        };
        match popup.kind {
            CompletionKind::Slash => {
                self.composer.set_text(&item.insert_text);
            }
            CompletionKind::AtFile {
                replace_start_byte, ..
            } => {
                let text = self.composer.text();
                let (row, col) = self.composer.cursor();
                let mut end_byte = text.len();
                let mut line_byte_offset = 0usize;
                for (r_idx, l) in text.split('\n').enumerate() {
                    if r_idx < row {
                        line_byte_offset += l.len() + 1;
                    } else {
                        let line_end = l
                            .grapheme_indices(true)
                            .nth(col)
                            .map_or(l.len(), |(b, _)| b);
                        end_byte = line_byte_offset + line_end;
                        break;
                    }
                }
                if replace_start_byte <= end_byte && end_byte <= text.len() {
                    let mut updated = String::with_capacity(text.len() + item.insert_text.len());
                    updated.push_str(&text[..replace_start_byte]);
                    updated.push_str(&item.insert_text);
                    updated.push_str(&text[end_byte..]);
                    let after_insert_byte = replace_start_byte + item.insert_text.len();
                    let before_cursor = &updated[..after_insert_byte];
                    let target_row = before_cursor.bytes().filter(|&b| b == b'\n').count();
                    let target_col = before_cursor
                        .rsplit('\n')
                        .next()
                        .unwrap_or("")
                        .graphemes(true)
                        .count();
                    self.composer.set_text(&updated);
                    while self.composer.cursor() > (target_row, target_col) {
                        self.composer.move_left();
                    }
                }
            }
        }
    }

    /// Submit composer text (handles slash commands or sends `UiCommand::SubmitPrompt`).
    pub fn submit_composer(&mut self) -> Vec<TuiAction> {
        self.completion = None;
        let raw = self.composer.take_and_record_history();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        if let Some(rest) = trimmed.strip_prefix('/') {
            return self.execute_slash_command(rest);
        }
        vec![TuiAction::SendCommand(UiCommand::SubmitPrompt {
            prompt: trimmed.to_string(),
        })]
    }

    fn execute_slash_command(&mut self, raw_cmd: &str) -> Vec<TuiAction> {
        let mut parts = raw_cmd.splitn(2, char::is_whitespace);
        let cmd = parts.next().unwrap_or("").trim();
        let arg = parts.next().unwrap_or("").trim();

        match cmd {
            "help" | "?" => {
                self.overlay = Some(Overlay::Help);
                Vec::new()
            }
            "quit" | "exit" | "q" => vec![TuiAction::Quit],
            "new" => vec![TuiAction::SendCommand(UiCommand::NewSession)],
            "reconnect" | "probe" => vec![TuiAction::SendCommand(UiCommand::ProbeServer)],
            "compact" => vec![TuiAction::SendCommand(UiCommand::Compact)],
            "discard" => vec![TuiAction::SendCommand(UiCommand::DiscardShadow)],
            "revert" => vec![TuiAction::SendCommand(UiCommand::RequestRevert)],
            "commit" => {
                let message = if arg.is_empty() {
                    "len session commit".to_string()
                } else {
                    arg.to_string()
                };
                vec![TuiAction::SendCommand(UiCommand::CommitShadow { message })]
            }
            "amend" => match arg {
                "" => {
                    if !self.status.amend_mode {
                        vec![TuiAction::SendCommand(UiCommand::EnterAmend)]
                    } else if self
                        .status
                        .active_shadow
                        .as_ref()
                        .is_some_and(|s| s.changed_files > 0)
                    {
                        vec![TuiAction::SendCommand(UiCommand::StageAmend)]
                    } else {
                        vec![TuiAction::SendCommand(UiCommand::ExitAmend)]
                    }
                }
                "enter" => vec![TuiAction::SendCommand(UiCommand::EnterAmend)],
                "stage" => vec![TuiAction::SendCommand(UiCommand::StageAmend)],
                "exit" => vec![TuiAction::SendCommand(UiCommand::ExitAmend)],
                other => {
                    self.transcript.push_notice(
                        &format!(
                            "Unknown /amend subcommand '{other}'. Use: enter, stage, or exit."
                        ),
                        true,
                    );
                    Vec::new()
                }
            },
            "permissions" => {
                let notice = match (self.status.execution_mode, arg) {
                    (_, other) if !matches!(other, "" | "revoke") => "Use /permissions [revoke]".to_string(),
                    (ExecutionMode::Ask, "revoke") if self.is_busy() => "Wait until idle to revoke command approval.".to_string(),
                    (ExecutionMode::Ask, "revoke") => return vec![TuiAction::SendCommand(UiCommand::RevokeCommandApproval)],
                    (ExecutionMode::Ask, _) if self.status.session_commands_approved => "Commands allowed this session. /permissions revoke restores prompts. Project checks and live changes need separate approval.".to_string(),
                    (ExecutionMode::Ask, _) => "Ask prompts for commands. No session approval.".to_string(),
                    (ExecutionMode::ReadOnly, _) => "Read-only disables commands. Use /mode ask for prompts.".to_string(),
                    (mode, _) => format!("{} runs commands automatically. Use /mode ask for prompts.",mode.as_str()),
                };
                self.transcript.push_notice(&notice, false);
                Vec::new()
            }
            "sessions" => {
                let mut ov = SessionsOverlay {
                    loading: true,
                    search_focused: false,
                    ..Default::default()
                };
                if arg.is_empty() {
                    self.overlay = Some(Overlay::Sessions(Box::new(ov)));
                    vec![TuiAction::SendCommand(UiCommand::ListSessions {
                        limit: 50,
                    })]
                } else {
                    ov.query.set_text(arg);
                    ov.search_active = true;
                    self.overlay = Some(Overlay::Sessions(Box::new(ov)));
                    vec![TuiAction::SendCommand(UiCommand::SearchSessions {
                        query: arg.to_string(),
                        limit: 50,
                    })]
                }
            }
            "model" => {
                if arg.is_empty() {
                    self.overlay = Some(Overlay::ModelPicker(ModelPickerOverlay::default()));
                    Vec::new()
                } else {
                    vec![TuiAction::SendCommand(UiCommand::SetModel {
                        model: arg.to_string(),
                    })]
                }
            }
            "mode" => {
                let parsed = match arg.to_ascii_lowercase().as_str() {
                    "read-only" | "readonly" | "ro" => Some(ExecutionMode::ReadOnly),
                    "shadow" => Some(ExecutionMode::Shadow),
                    "ask" => Some(ExecutionMode::Ask),
                    "auto" => Some(ExecutionMode::Auto),
                    _ => None,
                };
                if let Some(mode) = parsed {
                    vec![TuiAction::SendCommand(UiCommand::SetMode { mode })]
                } else {
                    self.transcript
                        .push_notice("Usage: /mode <read-only|shadow|ask|auto>", true);
                    Vec::new()
                }
            }
            "sandbox" => match arg.to_ascii_lowercase().as_str() {
                "" => {
                    let mode = self.status.actor_sandbox_mode.as_str();
                    self.flash_notice(format!("Actor sandbox mode: {mode}"));
                    self.transcript.push_notice(
                        &format!(
                            "Actor sandbox mode: {mode} (use /sandbox <confined|networked|host>)"
                        ),
                        false,
                    );
                    Vec::new()
                }
                "confined" => vec![TuiAction::SendCommand(UiCommand::SetActorSandboxMode(
                    ActorSandboxMode::Confined,
                ))],
                "networked" => vec![TuiAction::SendCommand(UiCommand::SetActorSandboxMode(
                    ActorSandboxMode::Networked,
                ))],
                "host" => vec![TuiAction::SendCommand(UiCommand::SetActorSandboxMode(
                    ActorSandboxMode::Host,
                ))],
                _ => {
                    self.transcript
                        .push_notice("Usage: /sandbox [confined|networked|host]", true);
                    Vec::new()
                }
            },
            "context" => {
                self.overlay = Some(Overlay::Context);
                Vec::new()
            }
            "mouse" => {
                let next = match arg.to_ascii_lowercase().as_str() {
                    "on" | "true" | "1" => true,
                    "off" | "false" | "0" => false,
                    "" => !self.mouse_enabled,
                    _ => {
                        self.transcript.push_notice("Usage: /mouse [on|off]", true);
                        return Vec::new();
                    }
                };
                self.mouse_enabled = next;
                self.flash_notice(if next {
                    "Mouse capture enabled"
                } else {
                    "Mouse capture disabled"
                });
                vec![TuiAction::ToggleMouse(next)]
            }
            "copy" => self.handle_copy_command(arg),
            other => {
                self.transcript.push_notice(
                    &format!("Unknown command '/{other}'. Type /help for available commands."),
                    true,
                );
                Vec::new()
            }
        }
    }

    fn handle_copy_command(&mut self, arg: &str) -> Vec<TuiAction> {
        let mut tokens = arg.split_whitespace();
        match tokens.next() {
            None => {
                if let Some(sel) = self.transcript.selected_text() {
                    self.flash_notice(format!("Copied selection ({} bytes)", sel.len()));
                    return vec![TuiAction::CopyToClipboard(sel)];
                }
                if let Some(resp) = self.transcript.last_assistant_response() {
                    self.flash_notice(format!("Copied last response ({} bytes)", resp.len()));
                    return vec![TuiAction::CopyToClipboard(resp)];
                }
                self.flash_notice("Nothing to copy yet");
                Vec::new()
            }
            Some("all") => {
                let dump = sanitize_strip_ansi(&self.transcript.plain_transcript_dump());
                self.flash_notice(format!("Copied full transcript ({} bytes)", dump.len()));
                vec![TuiAction::CopyToClipboard(dump)]
            }
            Some("code") => {
                let index = match tokens.next() {
                    Some(raw_n) => match raw_n.parse::<usize>() {
                        Ok(n) if n >= 1 => Some(n),
                        _ => {
                            self.transcript
                                .push_notice("Usage: /copy code [N] (1-based index)", true);
                            return Vec::new();
                        }
                    },
                    None => None,
                };
                if let Some(cb) = self.transcript.copy_code_block(index) {
                    self.flash_notice(format!(
                        "Copied code block #{} ({} bytes)",
                        cb.index,
                        cb.code.len()
                    ));
                    vec![TuiAction::CopyToClipboard(cb.code)]
                } else {
                    self.flash_notice("Requested code block not found");
                    Vec::new()
                }
            }
            Some(_) => {
                self.transcript
                    .push_notice("Usage: /copy [all | code [N]]", true);
                Vec::new()
            }
        }
    }

    /// Render complete TUI frame (adaptive down to `40x12`, full approval canvas when active).
    pub fn render(&mut self, frame: &mut Frame) {
        let area = frame.area();
        self.visible_decision = None;
        if self.active_modal.is_some() {
            if area.width < 40 || area.height < 10 {
                frame.render_widget(
                    Paragraph::new("Resize to 40×10 for review. Esc cancels.")
                        .wrap(Wrap { trim: true })
                        .style(self.theme.notice),
                    area,
                );
                return;
            }
            self.visible_decision = Some((area.width, area.height));
        }
        if area.width < 10 || area.height < 5 {
            return;
        }

        // Leave policy visible above every decision whenever there is room.
        let mut decision_area = area;
        if self.active_modal.is_some() && area.height > 10 {
            decision_area.y += 1;
            decision_area.height -= 1;
        }
        if let Some(ActiveModal::Approval(ws)) = &self.active_modal {
            self.render_masthead(frame, Rect::new(area.x, area.y, area.width, 1));
            ws.render(frame, decision_area, &self.theme, &mut self.transcript);
            return;
        }

        let composer_layout = self
            .composer
            .layout(usize::from(area.width.saturating_sub(4).max(16)));
        let max_composer_lines = if area.height <= 14 { 2 } else { 6 };
        let composer_inner_h = composer_layout
            .visual_lines
            .len()
            .clamp(1, max_composer_lines) as u16;
        let composer_h = composer_inner_h + 2;
        let header_h = if area.height <= 12 { 1 } else { 2 };
        let footer_h = if area.height < 10 { 1 } else { 2 };

        let chunks = Layout::vertical([
            Constraint::Length(header_h),
            Constraint::Min(3),
            Constraint::Length(composer_h),
            Constraint::Length(footer_h),
        ])
        .split(area);

        self.last_transcript_area = chunks[1];
        self.composer_area = chunks[2];

        self.render_masthead(frame, chunks[0]);
        self.transcript
            .render_to_buffer(chunks[1], frame.buffer_mut(), &self.theme);
        self.render_composer(frame, chunks[2], &composer_layout);
        self.render_footer(frame, chunks[3]);

        // Render non-blocking completion popup above composer
        if let Some(popup) = &self.completion {
            self.render_completion_popup(frame, chunks[1], popup);
        }

        // Render overlays
        if let Some(ov) = &self.overlay {
            match ov {
                Overlay::Help => self.render_help_overlay(frame, area),
                Overlay::Context => self.render_context_overlay(frame, area),
                Overlay::Sessions(so) => self.render_sessions_overlay(frame, area, so),
                Overlay::ModelPicker(mp) => self.render_model_overlay(frame, area, mp),
            }
        }

        // Render modal dialogs
        if let Some(modal) = &self.active_modal {
            match modal {
                ActiveModal::Approval(_) => {}
                ActiveModal::LawAuth(m) => m.render(frame, decision_area, &self.theme),
                ActiveModal::CommandApproval(m) => m.render(frame, decision_area, &self.theme),
                ActiveModal::AmendConfirm(m) => m.render(frame, decision_area, &self.theme),
                ActiveModal::RevertConfirm(m) => m.render(frame, decision_area, &self.theme),
            }
        }
    }

    fn render_masthead(&self, frame: &mut Frame, area: Rect) {
        let ws_name = self
            .status
            .workspace_root
            .file_name()
            .map(|n| sanitize_visible_single_line(&n.to_string_lossy()))
            .unwrap_or_else(|| {
                sanitize_visible_single_line(&self.status.workspace_root.display().to_string())
            });

        let (ws_badge, ws_style) = match self.status.workspace_state {
            WorkspaceState::Governed => (
                if area.width < 60 {
                    self.status
                        .energy
                        .map_or_else(|| "Gov".to_string(), |e| format!("Gov E={e}"))
                } else {
                    self.status
                        .energy
                        .map_or_else(|| "Governed".to_string(), |e| format!("Governed E={e}"))
                },
                self.theme.badge_governed,
            ),
            WorkspaceState::GovernedUninitialized => (
                if area.width < 60 {
                    "Gov(uninit)".to_string()
                } else {
                    "Governed(uninit)".to_string()
                },
                self.theme.badge_diverged,
            ),
            WorkspaceState::LiveDiverged => ("LiveDiverged".to_string(), self.theme.badge_diverged),
            WorkspaceState::Unmanaged => (
                if area.width < 60 {
                    "Unmgd".to_string()
                } else {
                    "Unmanaged".to_string()
                },
                self.theme.badge_unmanaged,
            ),
        };

        let mode_style = match self.status.execution_mode {
            ExecutionMode::ReadOnly => self.theme.mode_readonly,
            ExecutionMode::Shadow => self.theme.mode_shadow,
            ExecutionMode::Ask => self.theme.mode_ask,
            ExecutionMode::Auto => self.theme.mode_auto,
        };

        let sandbox_span = match self.status.actor_sandbox_mode {
            ActorSandboxMode::Confined => Span::styled(" [confined]", self.theme.assistant_body),
            ActorSandboxMode::Networked => Span::styled(" [networked]", self.theme.notice),
            ActorSandboxMode::Host => Span::styled(" [HOST]", self.theme.danger_badge),
        };
        let mut row1 = vec![
            Span::styled(" len ", self.theme.header_title),
            Span::styled(
                format!("[{}]", self.status.execution_mode.as_str()),
                mode_style,
            ),
            sandbox_span,
        ];
        if self.status.amend_mode {
            row1.push(Span::styled(" [AMEND]", self.theme.badge_amend));
        }
        if (area.height >= 2 || self.active_modal.is_some()) && area.width >= 60 {
            if !self.status.server_online {
                row1.push(Span::styled(" Offline", self.theme.badge_offline));
            }
            row1.push(Span::styled(format!("  {ws_badge}"), ws_style));
            let remaining =
                usize::from(area.width).saturating_sub(row1.iter().map(Span::width).sum());
            if remaining > 6 {
                let model = self.status.server_online.then(|| {
                    sanitize_visible_single_line(self.status.model.as_deref().unwrap_or("auto"))
                });
                let name_width = if model.is_some() {
                    remaining / 2
                } else {
                    remaining
                };
                row1.push(Span::styled(
                    format!("  {}", transcript::truncate_cols(&ws_name, name_width - 2)),
                    self.theme.header_meta,
                ));
                if let Some(model) = model {
                    let free =
                        usize::from(area.width).saturating_sub(row1.iter().map(Span::width).sum());
                    row1.push(Span::styled(
                        format!(
                            " · {}",
                            transcript::truncate_cols(&model, free.saturating_sub(3))
                        ),
                        self.theme.badge_online,
                    ));
                }
            }
        }

        let mut lines = vec![Line::from(row1)];
        if area.height >= 2 {
            let phase_str =
                if self.status.amend_committing && matches!(self.status.phase, EnginePhase::Idle) {
                    format!(
                        "{} committing /amend",
                        SPINNER_FRAMES[self.spinner_tick % SPINNER_FRAMES.len()]
                    )
                } else {
                    match &self.status.phase {
                        EnginePhase::Idle => "idle".to_string(),
                        EnginePhase::Streaming { round, .. } => format!(
                            "{} streaming (round {round})",
                            SPINNER_FRAMES[self.spinner_tick % SPINNER_FRAMES.len()]
                        ),
                        EnginePhase::ExecutingTools { round, .. } => format!(
                            "{} executing tools (round {round})",
                            SPINNER_FRAMES[self.spinner_tick % SPINNER_FRAMES.len()]
                        ),
                        EnginePhase::AwaitingGovernance { .. } => "awaiting governance".to_string(),
                        EnginePhase::Compacting { .. } => "compacting context".to_string(),
                        EnginePhase::Cancelling { .. } => "cancelling...".to_string(),
                    }
                };
            let pct = if self.status.effective_budget > 0 {
                (u64::from(self.status.estimated_prompt_tokens) * 100)
                    / u64::from(self.status.effective_budget)
            } else {
                0
            };
            let row2 = if area.width < 60 {
                format!(" {phase_str} · ctx {pct}%")
            } else if !self.status.server_online {
                format!(
                    " {phase_str} · ctx {}/{} ({pct}%) · offline: start local server or /reconnect",
                    self.status.estimated_prompt_tokens, self.status.effective_budget
                )
            } else {
                format!(
                    " {phase_str} · ctx {}/{} ({pct}%) · session {}",
                    self.status.estimated_prompt_tokens,
                    self.status.effective_budget,
                    short_sanitized_session_id(&self.status.session_id, 8)
                )
            };
            lines.push(Line::from(Span::styled(row2, self.theme.header_meta)));
        }

        frame.render_widget(Paragraph::new(lines).style(self.theme.header_bg), area);
    }

    fn render_composer(&self, frame: &mut Frame, area: Rect, laid: &len_core::RenderedComposer) {
        let title = if self.status.amend_mode {
            " Prompt [AMEND] "
        } else {
            " Prompt "
        };
        let border_style = if self.active_modal.is_none() && self.overlay.is_none() {
            self.theme.composer_focused
        } else {
            self.theme.composer_border
        };
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(border_style)
            .title(title);
        let inner = block.inner(area);
        frame.render_widget(block, area);
        if inner.width == 0 || inner.height == 0 {
            return;
        }

        let total_vis = laid.visual_lines.len();
        let vis_h = usize::from(inner.height);
        let scroll_y = if laid.cursor_row >= vis_h {
            laid.cursor_row + 1 - vis_h
        } else {
            0
        };

        let lines: Vec<Line<'static>> = if self.composer.is_empty() {
            vec![Line::from(Span::styled(
                "Ask anything, @file, or /help...",
                self.theme.muted,
            ))]
        } else {
            laid.visual_lines
                .iter()
                .skip(scroll_y)
                .take(vis_h)
                .map(|l| Line::from(Span::styled(l.clone(), self.theme.composer_text)))
                .collect()
        };
        frame.render_widget(Paragraph::new(lines), inner);

        if self.active_modal.is_none() && self.overlay.is_none() && total_vis > 0 {
            let cx = inner.x + (laid.cursor_col as u16).min(inner.width.saturating_sub(1));
            let cy = inner.y
                + (laid.cursor_row.saturating_sub(scroll_y) as u16)
                    .min(inner.height.saturating_sub(1));
            frame.set_cursor_position((cx, cy));
        }
    }

    fn render_footer(&self, frame: &mut Frame, area: Rect) {
        let compact = area.width < 60 || frame.area().height <= 12;
        let mut lines = Vec::new();
        let mut state = Vec::new();
        if compact {
            if !self.status.server_online {
                state.push(Span::styled(" Offline", self.theme.badge_offline));
            }
            state.push(Span::styled(
                match self.status.workspace_state {
                    WorkspaceState::GovernedUninitialized => " Gov(uninit)".to_string(),
                    state => format!(" {}", state.as_str()),
                },
                self.theme.assistant_body,
            ));
        }
        if let Some(sh) = &self.status.active_shadow
            && sh.changed_files > 0
        {
            state.push(Span::styled(
                format!(" W′ {}", sh.changed_files),
                self.theme.badge_shadow,
            ));
        }
        if self.status.session_commands_approved {
            state.push(Span::styled(
                if compact {
                    " Cmd:session"
                } else {
                    " Commands allowed this session · /permissions revoke"
                },
                self.theme.notice,
            ));
        }
        if !state.is_empty() {
            lines.push(Line::from(state));
        }
        let hint = if self.transcript.scroll_anchor != transcript::ScrollAnchor::Bottom {
            " Ctrl+End latest · Ctrl+T tool output".to_string()
        } else if let Some((msg, ts)) = &self.last_status_flash
            && ts.elapsed() < Duration::from_secs(6)
        {
            format!(" {}", sanitize_visible_single_line(msg))
        } else if compact {
            format!(
                " {} · Ctrl+T tools · Esc cancel",
                if self.is_busy() {
                    "Working"
                } else {
                    "Enter send"
                }
            )
        } else {
            format!(
                " Enter send · Ctrl+T tools · Ctrl+J newline · Esc cancel · /help · Alt+M mouse:{}",
                if self.mouse_enabled { "on" } else { "off" }
            )
        };
        lines.push(Line::from(Span::styled(hint, self.theme.footer_hint)));
        if area.height >= 2 && lines.len() < 2 {
            let mut timing_parts = Vec::new();
            if let Some(ref t) = self.last_timings {
                if let Some(tps) = t.predicted_per_second {
                    timing_parts.push(format!("{tps:.1} tok/s"));
                }
                if let Some(cache_n) = t.cache_n {
                    timing_parts.push(format!("cache_n {cache_n}"));
                }
            }
            if self.last_wall_ms > 0 {
                timing_parts.push(format!("{}ms", self.last_wall_ms));
            }
            let row2_text = if timing_parts.is_empty() {
                " /help · /commit · /discard · /amend · /revert · /sessions · /model · /mode · /sandbox · /context · /copy".to_string()
            } else {
                format!(
                    " {} · /help · /sandbox · /mode · /model · /context",
                    timing_parts.join(" · ")
                )
            };
            lines.push(Line::from(Span::styled(row2_text, self.theme.footer_hint)));
        }
        frame.render_widget(Paragraph::new(lines), area);
    }

    fn render_completion_popup(
        &self,
        frame: &mut Frame,
        transcript_area: Rect,
        popup: &CompletionPopup,
    ) {
        if transcript_area.height < 3 || transcript_area.width < 12 {
            return;
        }
        let item_count = popup.items.len().clamp(1, 8) as u16;
        let box_h = (item_count + 2).min(transcript_area.height);
        let box_w = transcript_area.width.min(72);
        let rect = Rect::new(
            transcript_area.x,
            transcript_area.bottom().saturating_sub(box_h),
            box_w,
            box_h,
        );
        frame.render_widget(Clear, rect);
        let title = match &popup.kind {
            CompletionKind::Slash => " Commands (Tab/Enter) ",
            CompletionKind::AtFile { .. } => " Files @ (Tab/Enter) ",
        };
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(self.theme.modal_border)
            .style(self.theme.modal_bg)
            .title(title);
        let inner = block.inner(rect);
        frame.render_widget(block, rect);

        let lines: Vec<Line<'static>> = if popup.items.is_empty() {
            vec![Line::from(Span::styled("Searching...", self.theme.muted))]
        } else {
            let start = popup
                .selected
                .saturating_sub(usize::from(inner.height.saturating_sub(1)));
            popup
                .items
                .iter()
                .enumerate()
                .skip(start)
                .take(usize::from(inner.height))
                .map(|(idx, it)| {
                    let style = if idx == popup.selected {
                        self.theme.selected_row
                    } else {
                        self.theme.assistant_body
                    };
                    Line::from(vec![
                        Span::styled(format!("{:<24} ", it.display), style),
                        Span::styled(it.detail.clone(), self.theme.muted),
                    ])
                })
                .collect()
        };
        frame.render_widget(Paragraph::new(lines), inner);
    }

    fn render_help_overlay(&self, frame: &mut Frame, area: Rect) {
        let popup = centered_modal_rect(area, 82, 82);
        if popup.width < 12 || popup.height < 6 {
            return;
        }
        frame.render_widget(Clear, popup);
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(self.theme.modal_border)
            .style(self.theme.modal_bg)
            .title(" Help & Keybindings (Esc to close) ");
        let inner = block.inner(popup);
        frame.render_widget(block, popup);

        let mut lines = vec![
            Line::from(Span::styled("Keybindings:", self.theme.md_h3)),
            Line::from(" Enter               Send prompt / execute command"),
            Line::from(" Ctrl+J / Alt+Enter  Insert newline (also Shift+Enter or \\+Enter)"),
            Line::from(" Ctrl+E / Ctrl+P     Open $EDITOR on draft / $PAGER on transcript"),
            Line::from(" Alt+M               Toggle mouse capture (never ?1003h)"),
            Line::from(" Ctrl+T              Toggle tool output"),
            Line::from(" PageUp / PageDown   Scroll transcript · Ctrl+End latest"),
            Line::from(
                " Esc                 Dismiss popup -> input -> overlay/modal -> selection -> cancel",
            ),
            Line::default(),
            Line::from(Span::styled("Slash Commands:", self.theme.md_h3)),
        ];
        for def in SLASH_COMMANDS {
            lines.push(Line::from(vec![
                Span::styled(format!(" {:<28} ", def.usage), self.theme.tool_header),
                Span::styled(def.description, self.theme.assistant_body),
            ]));
        }
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
    }

    fn render_context_overlay(&self, frame: &mut Frame, area: Rect) {
        let popup = centered_modal_rect(area, 80, 78);
        if popup.width < 12 || popup.height < 6 {
            return;
        }
        frame.render_widget(Clear, popup);
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(self.theme.modal_border)
            .style(self.theme.modal_bg)
            .title(" Context & Token Breakdown (Esc to close) ");
        let inner = block.inner(popup);
        frame.render_widget(block, popup);

        let cal = &self.status.calibration;
        let pct = if self.status.effective_budget > 0 {
            (u64::from(self.status.estimated_prompt_tokens) * 100)
                / u64::from(self.status.effective_budget)
        } else {
            0
        };
        let mut lines = vec![
            Line::from(format!(
                "Session: {} (seq={})",
                sanitize_visible_single_line(&self.status.session_id),
                self.status.session_seq
            )),
            Line::from(format!(
                "Workspace: {} ({:?})",
                sanitize_visible_single_line(&self.status.workspace_root.display().to_string()),
                self.status.workspace_state
            )),
            Line::from(format!(
                "Mode: {} · Amend: {}",
                self.status.execution_mode.as_str(),
                self.status.amend_mode
            )),
            Line::default(),
            Line::from(Span::styled("Context Budget:", self.theme.md_h3)),
            Line::from(format!("  max_context:       {}", self.status.max_context)),
            Line::from(format!(
                "  effective_budget:  {}",
                self.status.effective_budget
            )),
            Line::from(format!(
                "  estimated_prompt:  {} ({pct}%)",
                self.status.estimated_prompt_tokens
            )),
            Line::from(format!(
                "  turns (active/all): {}/{} (cursor={})",
                self.status.active_turn_count,
                self.status.turn_count,
                self.status.first_active_turn
            )),
            Line::default(),
            Line::from(Span::styled("Calibration & Usage:", self.theme.md_h3)),
            Line::from(format!(
                "  calibrated: {} (last_prompt={}, anchored_prompt={})",
                cal.valid, cal.last_prompt_tokens, cal.calibrated_prompt_tokens
            )),
            Line::from(format!(
                "  cumulative prompt/cached/completion: {} / {} / {}",
                cal.cumulative_prompt_tokens,
                cal.cumulative_cached_tokens,
                cal.cumulative_completion_tokens
            )),
        ];
        if !self.status.disabled_fields.is_empty() {
            lines.push(Line::from(format!(
                "  disabled_fields: {:?}",
                self.status.disabled_fields
            )));
        }
        if let Some(pin) = &self.pinned_state_preview {
            lines.push(Line::default());
            lines.push(Line::from(Span::styled("Pinned State:", self.theme.md_h3)));
            for l in sanitize_visible(pin).lines().take(4) {
                lines.push(Line::from(format!("  {l}")));
            }
        }
        frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
    }

    fn render_sessions_overlay(&self, frame: &mut Frame, area: Rect, so: &SessionsOverlay) {
        let popup = centered_modal_rect(area, 88, 82);
        if popup.width < 12 || popup.height < 8 {
            return;
        }
        frame.render_widget(Clear, popup);
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(self.theme.modal_border)
            .style(self.theme.modal_bg)
            .title(" Sessions (Enter open · Ctrl+F/f fork · Tab search · Esc close) ");
        let inner = block.inner(popup);
        frame.render_widget(block, popup);

        let rows = Layout::vertical([Constraint::Length(2), Constraint::Min(3)]).split(inner);
        let search_line = Line::from(vec![
            Span::styled(
                if so.search_focused {
                    "Search (typing): "
                } else {
                    "Search [/ to filter]: "
                },
                self.theme.tool_header,
            ),
            Span::styled(so.query.text(), self.theme.assistant_body),
        ]);
        frame.render_widget(Paragraph::new(search_line), rows[0]);

        let search_mode = so.search_active || !so.query.text().trim().is_empty();
        let lines: Vec<Line<'static>> = if so.loading {
            vec![Line::from(Span::styled(
                "Loading sessions...",
                self.theme.muted,
            ))]
        } else if search_mode {
            if so.search_hits.is_empty() {
                vec![Line::from(Span::styled(
                    "No matching sessions found.",
                    self.theme.muted,
                ))]
            } else {
                so.search_hits
                    .iter()
                    .enumerate()
                    .map(|(idx, hit)| {
                        let style = if idx == so.selected {
                            self.theme.selected_row
                        } else {
                            self.theme.assistant_body
                        };
                        Line::from(Span::styled(
                            format!(
                                "[{}] {} #{} ({}) {}",
                                short_sanitized_session_id(&hit.session_id, 8),
                                sanitize_visible_single_line(&hit.title),
                                hit.seq,
                                hit.role,
                                sanitize_visible_single_line(&hit.snippet)
                            ),
                            style,
                        ))
                    })
                    .collect()
            }
        } else if so.sessions.is_empty() {
            vec![Line::from(Span::styled(
                "No saved sessions found.",
                self.theme.muted,
            ))]
        } else {
            so.sessions
                .iter()
                .enumerate()
                .map(|(idx, s)| {
                    let style = if idx == so.selected {
                        self.theme.selected_row
                    } else {
                        self.theme.assistant_body
                    };
                    let title = if s.title.is_empty() {
                        "(untitled)".to_string()
                    } else {
                        sanitize_visible_single_line(&s.title)
                    };
                    let model = s
                        .model
                        .as_deref()
                        .map(sanitize_visible_single_line)
                        .unwrap_or_else(|| "-".to_string());
                    Line::from(Span::styled(
                        format!(
                            "{} | turns={} | {} | {}",
                            short_sanitized_session_id(&s.session_id, 12),
                            s.turn_count,
                            model,
                            title
                        ),
                        style,
                    ))
                })
                .collect()
        };
        let scroll =
            so.selected
                .saturating_sub(usize::from(rows[1].height.saturating_sub(1))) as u16;
        frame.render_widget(Paragraph::new(lines).scroll((scroll, 0)), rows[1]);
    }

    fn render_model_overlay(&self, frame: &mut Frame, area: Rect, mp: &ModelPickerOverlay) {
        let popup = centered_modal_rect(area, 76, 70);
        if popup.width < 12 || popup.height < 6 {
            return;
        }
        frame.render_widget(Clear, popup);
        let block = Block::default()
            .borders(Borders::ALL)
            .border_style(self.theme.modal_border)
            .style(self.theme.modal_bg)
            .title(" Select Model (Enter switch · r refresh · Esc close) ");
        let inner = block.inner(popup);
        frame.render_widget(block, popup);

        let lines: Vec<Line<'static>> = if self.status.available_models.is_empty() {
            vec![Line::from(Span::styled(
                "No models discovered yet. Press 'r' to probe server or run /model <name>.",
                self.theme.muted,
            ))]
        } else {
            self.status
                .available_models
                .iter()
                .enumerate()
                .map(|(idx, m)| {
                    let active = self.status.model.as_deref() == Some(m.id.as_str());
                    let marker = if active { "*" } else { " " };
                    let load_tag = match m.status {
                        ModelLoadStatus::Loaded => "loaded",
                        ModelLoadStatus::Loading => "loading",
                        ModelLoadStatus::Unloaded => "unloaded",
                        ModelLoadStatus::Unknown => "unknown",
                    };
                    let ctx_tag = m
                        .context_length
                        .map_or_else(String::new, |c| format!(" ctx={c}"));
                    let style = if idx == mp.selected {
                        self.theme.selected_row
                    } else if active {
                        self.theme.badge_online
                    } else {
                        self.theme.assistant_body
                    };
                    Line::from(Span::styled(
                        format!(
                            "{marker} {} [{load_tag}{ctx_tag}]",
                            sanitize_visible_single_line(&m.id)
                        ),
                        style,
                    ))
                })
                .collect()
        };
        let scroll =
            mp.selected
                .min(self.status.available_models.len().saturating_sub(1))
                .saturating_sub(usize::from(inner.height.saturating_sub(1))) as u16;
        frame.render_widget(Paragraph::new(lines).scroll((scroll, 0)), inner);
    }
}

fn short_sanitized_session_id(raw: &str, max_chars: usize) -> String {
    sanitize_visible_single_line(raw)
        .chars()
        .take(max_chars)
        .collect()
}

/// Bounded `.gitignore`-aware workspace file scan using `ignore::WalkBuilder` inside `spawn_blocking`.
fn scan_workspace_at_files(root: &Path, prefix: &str) -> Vec<String> {
    let prefix_lower = prefix.to_ascii_lowercase();
    let mut prefix_hits = Vec::new();
    let mut substr_hits = Vec::new();

    let walker = WalkBuilder::new(root)
        .hidden(false)
        .follow_links(false)
        .same_file_system(true)
        .max_depth(Some(12))
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            name != ".git" && name != ".lenrek"
        })
        .build();

    for (visited, entry) in walker.flatten().enumerate() {
        if visited >= MAX_AT_SCAN_VISITED {
            break;
        }
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            continue;
        };
        let Some(rel_str) = rel.to_str() else {
            continue;
        };
        if prefix_lower.is_empty() {
            prefix_hits.push(rel_str.to_string());
        } else {
            let low = rel_str.to_ascii_lowercase();
            if low.starts_with(&prefix_lower) {
                prefix_hits.push(rel_str.to_string());
            } else if low.contains(&prefix_lower) {
                substr_hits.push(rel_str.to_string());
            }
        }
        if prefix_hits.len() >= MAX_AT_COMPLETION_RESULTS {
            break;
        }
    }

    prefix_hits.sort();
    substr_hits.sort();
    prefix_hits.extend(substr_hits);
    prefix_hits.truncate(MAX_AT_COMPLETION_RESULTS);
    prefix_hits
}

/// Primary interactive Ratatui TUI entrypoint.
pub async fn run_tui(
    runtime: RuntimeConfig,
    mut driver_config: DriverConfig,
) -> Result<ExitCode, EngineError> {
    driver_config.auto_probe_on_start = true;
    let ui_cfg = runtime.config.ui.clone();
    let ws_root = runtime.workspace.clone();

    let driver = EngineDriver::from_runtime(runtime, driver_config).await?;
    let initial_status = driver.status_snapshot();
    let mut session = driver.spawn();

    let mut guard = TerminalGuard::enter(ui_cfg.mouse)
        .map_err(|e| EngineError::Io(format!("enter TUI terminal: {e}")))?;
    let theme = Theme::from_env(ui_cfg.theme.as_deref(), guard.probe_result().background);
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)
        .map_err(|e| EngineError::Io(format!("create Ratatui terminal: {e}")))?;

    let mut app = TuiApp::new(
        initial_status,
        theme,
        ui_cfg.show_thinking,
        ui_cfg.expand_tools,
        ui_cfg.mouse,
    );
    let mut scheduler = RedrawScheduler::default();
    scheduler.request(RedrawUrgency::Immediate);

    let mut event_stream = Some(EventStream::new());
    let (bg_tx, mut bg_rx) = mpsc::unbounded_channel::<BackgroundMsg>();

    let mut sigterm = signal(SignalKind::terminate())
        .map_err(|e| EngineError::Io(format!("install SIGTERM handler: {e}")))?;
    let mut sighup = signal(SignalKind::hangup())
        .map_err(|e| EngineError::Io(format!("install SIGHUP handler: {e}")))?;
    let mut sigquit = signal(SignalKind::quit())
        .map_err(|e| EngineError::Io(format!("install SIGQUIT handler: {e}")))?;
    let mut sigint = signal(SignalKind::interrupt())
        .map_err(|e| EngineError::Io(format!("install SIGINT handler: {e}")))?;

    let mut exit_code = ExitCode::SUCCESS;
    let mut driver_channel_closed = false;

    loop {
        let now = Instant::now();
        if scheduler.should_draw_now(now) {
            guard
                .draw_synchronized(&mut terminal, |frame| app.render(frame))
                .map_err(|e| EngineError::Io(format!("TUI draw failed: {e}")))?;
            scheduler.mark_drawn(Instant::now());
        }

        let sleep_dur = scheduler.next_deadline(Instant::now()).unwrap_or_else(|| {
            if app.is_busy() {
                Duration::from_millis(90)
            } else {
                Duration::from_millis(500)
            }
        });

        tokio::select! {
            biased;

            _ = sigterm.recv() => {
                exit_code = ExitCode::from(143);
                break;
            }
            _ = sighup.recv() => {
                exit_code = ExitCode::from(1);
                break;
            }
            _ = sigquit.recv() => {
                exit_code = ExitCode::from(1);
                break;
            }
            _ = sigint.recv() => {
                match app.handle_sigint() {
                    TuiAction::CancelTurn => {
                        session.cancel();
                        scheduler.request(RedrawUrgency::Immediate);
                    }
                    TuiAction::Quit => {
                        exit_code = ExitCode::from(130);
                        break;
                    }
                    _ => {}
                }
            }

            ev_opt = poll_next_event(&mut event_stream) => {
                let Some(ev_res) = ev_opt else {
                    break;
                };
                match ev_res {
                    Ok(ev) => {
                        let size = terminal
                            .size()
                            .map(|s| (s.width, s.height))
                            .unwrap_or((0, 0));
                        let mut pending_actions = dispatch_term_event(&mut app, ev, size);
                        scheduler.request(RedrawUrgency::Immediate);

                        if execute_tui_actions(
                            &mut app,
                            &session,
                            &mut guard,
                            &mut terminal,
                            &mut event_stream,
                            &bg_tx,
                            &ws_root,
                            pending_actions.drain(..),
                        ).await? {
                            break;
                        }
                    }
                    Err(err) => {
                        app.flash_notice(format!("Terminal input error: {err}"));
                        scheduler.request(RedrawUrgency::Immediate);
                    }
                }
            }

            ui_opt = session.recv() => {
                let Some(first_ev) = ui_opt else {
                    driver_channel_closed = true;
                    break;
                };
                let (mut max_urg, mut pending_actions) =
                    handle_driver_event_with_diff(&mut app, first_ev, &bg_tx);
                for _ in 1..MAX_EVENT_BATCH {
                    match session.events.try_recv() {
                        Ok(ev) => {
                            let (u, acts) = handle_driver_event_with_diff(&mut app, ev, &bg_tx);
                            if u > max_urg {
                                max_urg = u;
                            }
                            pending_actions.extend(acts);
                        }
                        Err(_) => break,
                    }
                }
                if !pending_actions.is_empty()
                    && execute_tui_actions(
                        &mut app,
                        &session,
                        &mut guard,
                        &mut terminal,
                        &mut event_stream,
                        &bg_tx,
                        &ws_root,
                        pending_actions.drain(..),
                    ).await?
                {
                    break;
                }
                scheduler.request(max_urg);
            }

            bg_opt = bg_rx.recv() => {
                if let Some(msg) = bg_opt {
                    match msg {
                        BackgroundMsg::AtFilesScanned { seq, prefix, paths } => {
                            app.apply_at_scan_results(seq, &prefix, paths);
                        }
                        BackgroundMsg::DiffPrepared { confirm_id, bundle } => {
                            if let Some(ActiveModal::Approval(ws)) = &mut app.active_modal
                                && ws.proposal.confirm_id == confirm_id
                            {
                                ws.apply_prepared_diff(bundle);
                            }
                        }
                    }
                    scheduler.request(RedrawUrgency::Immediate);
                }
            }

            _ = tokio::time::sleep(sleep_dur) => {
                if app.is_busy() {
                    app.spinner_tick = app.spinner_tick.wrapping_add(1);
                    scheduler.request(RedrawUrgency::Throttled);
                }
            }
        }
    }

    drop(event_stream.take());
    let shutdown_res = session.shutdown().await;
    let dump_text = if ui_cfg.dump_on_exit {
        Some(sanitize_strip_ansi(&app.transcript.plain_transcript_dump()))
    } else {
        None
    };
    drop(guard);

    if driver_channel_closed {
        shutdown_res?;
    }

    if let Some(text) = dump_text
        && !text.trim().is_empty()
    {
        let mut out = io::stdout().lock();
        let _ = out.write_all(text.as_bytes());
        if !text.ends_with('\n') {
            let _ = out.write_all(b"\n");
        }
        let _ = out.flush();
    }

    Ok(exit_code)
}

async fn poll_next_event(stream: &mut Option<EventStream>) -> Option<io::Result<Event>> {
    match stream.as_mut() {
        Some(s) => s.next().await,
        None => std::future::pending().await,
    }
}

fn dispatch_term_event(app: &mut TuiApp, ev: Event, size: (u16, u16)) -> Vec<TuiAction> {
    match ev {
        Event::Key(key) => app.handle_key(key, size),
        Event::Mouse(mouse) => app.handle_mouse(mouse, size),
        Event::Paste(raw) => app.handle_paste(&raw),
        Event::Resize(_, _) => {
            app.visible_decision = None;
            Vec::new()
        }
        Event::FocusGained | Event::FocusLost => Vec::new(),
    }
}

fn handle_driver_event_with_diff(
    app: &mut TuiApp,
    ev: UiEvent,
    bg_tx: &mpsc::UnboundedSender<BackgroundMsg>,
) -> (RedrawUrgency, Vec<TuiAction>) {
    if let UiEvent::ProposalApprovalRequested(ref view) = ev {
        let confirm_id = view.confirm_id;
        let cloned = view.clone();
        let tx = bg_tx.clone();
        tokio::spawn(async move {
            let bundle = prepare_proposal_diffs_off_thread(cloned).await;
            let _ = tx.send(BackgroundMsg::DiffPrepared { confirm_id, bundle });
        });
    }
    app.handle_ui_event(ev)
}

#[allow(clippy::too_many_arguments)]
async fn execute_tui_actions(
    app: &mut TuiApp,
    session: &crate::engine::SessionDriver,
    guard: &mut TerminalGuard,
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    event_stream: &mut Option<EventStream>,
    bg_tx: &mpsc::UnboundedSender<BackgroundMsg>,
    ws_root: &Path,
    actions: impl Iterator<Item = TuiAction>,
) -> Result<bool, EngineError> {
    for action in actions {
        match action {
            TuiAction::Quit => return Ok(true),
            TuiAction::CancelTurn => {
                session.cancel();
            }
            TuiAction::SendCommand(cmd) => {
                session.send(cmd).await?;
            }
            TuiAction::CopyToClipboard(text) => {
                let outcome = copy_to_clipboard(&text, true);
                let trunc_note = if outcome.truncated {
                    " (56 KiB cap)"
                } else {
                    ""
                };
                app.flash_notice(format!(
                    "Copied {} bytes via {}{trunc_note}",
                    outcome.copied_bytes, outcome.backend
                ));
            }
            TuiAction::ToggleMouse(enable) => {
                if let Err(err) = guard.set_mouse(enable) {
                    app.flash_notice(format!("Mouse toggle failed: {err}"));
                }
            }
            TuiAction::OpenExternalEditor(initial) => {
                match open_in_external_editor(&initial, event_stream, guard) {
                    Ok(Some(edited)) => {
                        app.composer.set_text(&edited);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        app.flash_notice(format!("$EDITOR error: {err}"));
                    }
                }
                let _ = terminal.clear();
            }
            TuiAction::OpenPager(content) => {
                if let Err(err) = open_in_pager(&content, event_stream, guard) {
                    app.flash_notice(format!("$PAGER error: {err}"));
                }
                let _ = terminal.clear();
            }
            TuiAction::ScanAtFiles { prefix, seq } => {
                let root: PathBuf = ws_root.to_path_buf();
                let tx = bg_tx.clone();
                tokio::task::spawn_blocking(move || {
                    let paths = scan_workspace_at_files(&root, &prefix);
                    let _ = tx.send(BackgroundMsg::AtFilesScanned { seq, prefix, paths });
                });
            }
        }
    }
    Ok(false)
}

/// Test helper rendering a [`TuiApp`] into a [`TestBackend`] buffer string.
#[cfg(test)]
pub(crate) fn render_app_to_string(app: &mut TuiApp, width: u16, height: u16) -> String {
    use ratatui::backend::TestBackend;

    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|f| app.render(f)).unwrap();
    let buf = terminal.backend().buffer();
    (0..height)
        .map(|y| (0..width).map(|x| buf[(x, y)].symbol()).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod phase_two_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{CommandApprovalRequest, LawAuthView, ProposalView, RevertView};
    use crate::ui::tui::theme::{ColorDepth, ThemePolarity};
    use crate::workspace::{DiffEntryPreview, LawAuthPreview, StagedProposal};
    use len_core::{ConfirmId, OpId, ProposalId, ShadowId, TokenCalibration, TurnId};
    use std::collections::BTreeSet;

    fn sample_status(online: bool) -> StatusSnapshot {
        StatusSnapshot {
            session_commands_approved: false,
            session_id: "01JTESTSESSION000000000001".to_string(),
            session_seq: 1,
            phase: EnginePhase::Idle,
            execution_mode: ExecutionMode::Ask,
            actor_sandbox_mode: ActorSandboxMode::Confined,
            workspace_state: WorkspaceState::Governed,
            workspace_root: PathBuf::from("/tmp/sample-ws"),
            head_hash: Some("abcdef123456".to_string()),
            world_hash: Some("111111222222".to_string()),
            law_hash: Some("333333444444".to_string()),
            energy: Some(0),
            active_shadow: None,
            amend_mode: false,
            amend_committing: false,
            model: Some("local-model-v1".to_string()),
            available_models: Vec::new(),
            server_online: online,
            server_health: None,
            max_context: 32768,
            estimated_prompt_tokens: 512,
            effective_budget: 28672,
            turn_count: 1,
            active_turn_count: 1,
            first_active_turn: 0,
            calibration: TokenCalibration::default(),
            disabled_fields: BTreeSet::new(),
        }
    }

    pub(super) fn make_app(online: bool) -> TuiApp {
        TuiApp::new(
            sample_status(online),
            Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark),
            true,
            false,
            true,
        )
    }

    #[test]
    fn renders_at_120x35_80x24_and_40x12_with_offline_resilience_and_zero_branding() {
        let mut app = make_app(false);
        app.handle_ui_event(UiEvent::ServerProbeResult {
            online: false,
            report: None,
            error: Some("connection refused".to_string()),
            status: sample_status(false),
        });

        let legacy_vendor = String::from_utf8(vec![98, 97, 115, 97, 108, 116]).unwrap();
        let legacy_model = String::from_utf8(vec![
            113, 119, 101, 110, 52, 45, 117, 110, 99, 101, 110, 115, 111, 114, 101, 100,
        ])
        .unwrap();
        for (w, h) in [(120, 35), (80, 24), (40, 12)] {
            let rendered = render_app_to_string(&mut app, w, h);
            assert!(rendered.contains("Offline"));
            let lower = rendered.to_ascii_lowercase();
            assert!(!lower.contains(&legacy_vendor));
            assert!(!lower.contains(&legacy_model));
        }
    }

    #[test]
    fn strict_esc_precedence_unwinds_completion_rejection_overlay_modal_selection_then_cancel() {
        let mut app = make_app(true);
        app.status.phase = EnginePhase::Streaming {
            op_id: OpId::new(1),
            round: 1,
        };
        app.transcript
            .push_user_prompt(TurnId::new(1), "hello world");
        let _ = render_app_to_string(&mut app, 80, 24);
        app.transcript
            .start_selection(app.last_transcript_area, 2, app.last_transcript_area.y);
        app.transcript
            .update_selection(app.last_transcript_area, 8, app.last_transcript_area.y);
        assert!(app.transcript.finish_selection().is_some());

        let prop = ProposalView {
            confirm_id: ConfirmId::new(5),
            proposal_id: ProposalId::new(5),
            shadow_id: ShadowId::new(1),
            preview: "~~~ a.rs\n--- a/a.rs\n+++ b/a.rs\n@@ -1 +1 @@\n-a\n+b\n".to_string(),
            energy_before: 1,
            energy_after: 0,
            needs_confirm: true,
            staged: Some(StagedProposal {
                proposal_id: ProposalId::new(5),
                preview: String::new(),
                diff_entries: vec![DiffEntryPreview {
                    path: "a.rs".to_string(),
                    kind: "modified".to_string(),
                    layer: "world".to_string(),
                }],
                energy_before: 1,
                energy_after: 0,
                needs_confirm: true,
                dry_run_only: false,
                admissible: true,
                admissibility_error: None,
                probes: Vec::new(),
            }),
        };
        let mut ws = ApprovalWorkspace::new(prop);
        ws.rejection_input = Some(Composer::new());
        app.active_modal = Some(ActiveModal::Approval(Box::new(ws)));
        app.overlay = Some(Overlay::Help);
        app.completion = Some(CompletionPopup {
            kind: CompletionKind::Slash,
            items: vec![CompletionItem {
                insert_text: "/help".to_string(),
                display: "/help".to_string(),
                detail: "help".to_string(),
            }],
            selected: 0,
        });

        // 1. CompletionPopup closes first
        assert!(
            app.handle_key(KeyEvent::from(KeyCode::Esc), (80, 24))
                .is_empty()
        );
        assert!(app.completion.is_none());
        assert!(matches!(
            app.active_modal,
            Some(ActiveModal::Approval(ref w)) if w.is_rejection_input_open()
        ));

        // 2. RejectionInput closes second
        assert!(
            app.handle_key(KeyEvent::from(KeyCode::Esc), (80, 24))
                .is_empty()
        );
        assert!(matches!(
            app.active_modal,
            Some(ActiveModal::Approval(ref w)) if !w.is_rejection_input_open()
        ));
        assert!(app.overlay.is_some());

        // 3. Overlay closes third
        assert!(
            app.handle_key(KeyEvent::from(KeyCode::Esc), (80, 24))
                .is_empty()
        );
        assert!(app.overlay.is_none());
        assert!(app.active_modal.is_some());

        // 4. Modal closes (deferring proposal) fourth
        let act_modal = app.handle_key(KeyEvent::from(KeyCode::Esc), (80, 24));
        assert_eq!(
            act_modal,
            vec![TuiAction::SendCommand(UiCommand::ProposalDecision {
                confirm_id: ConfirmId::new(5),
                decision: ProposalUserDecision::Defer,
                feedback: None,
            })]
        );
        assert!(app.active_modal.is_none());
        assert!(app.transcript.has_selection());

        // 5. ClearSelection fifth
        assert!(
            app.handle_key(KeyEvent::from(KeyCode::Esc), (80, 24))
                .is_empty()
        );
        assert!(!app.transcript.has_selection());

        // 6. CancelActiveTurn sixth
        assert_eq!(
            app.handle_key(KeyEvent::from(KeyCode::Esc), (80, 24)),
            vec![TuiAction::CancelTurn]
        );
    }

    #[test]
    fn slash_commands_at_completion_and_newline_fallbacks_work() {
        let mut app = make_app(true);

        // Slash completion & execution
        app.composer.insert_str("/mo");
        app.refresh_completions();
        assert!(matches!(
            app.completion,
            Some(CompletionPopup {
                kind: CompletionKind::Slash,
                ..
            })
        ));
        app.composer.set_text("/mode shadow");
        let acts = app.submit_composer();
        assert_eq!(
            acts,
            vec![TuiAction::SendCommand(UiCommand::SetMode {
                mode: ExecutionMode::Shadow
            })]
        );

        // @file completion scan trigger + result application
        app.composer.set_text("inspect @src/");
        let scan_acts = app.refresh_completions();
        assert_eq!(scan_acts.len(), 1);
        let seq = match &scan_acts[0] {
            TuiAction::ScanAtFiles { prefix, seq } => {
                assert_eq!(prefix, "src/");
                *seq
            }
            _ => panic!("expected ScanAtFiles"),
        };
        app.apply_at_scan_results(seq, "src/", vec!["src/lib.rs".to_string()]);
        app.accept_completion();
        assert_eq!(app.composer.text(), "inspect @src/lib.rs ");

        // `\` + Enter newline fallback & Ctrl+J newline fallback
        app.composer.clear();
        app.composer.insert_str("line1\\");
        assert!(
            app.handle_key(KeyEvent::from(KeyCode::Enter), (80, 24))
                .is_empty()
        );
        assert_eq!(app.composer.text(), "line1\n");
        app.handle_key(
            KeyEvent::new(KeyCode::Char('j'), KeyModifiers::CONTROL),
            (80, 24),
        );
        assert_eq!(app.composer.text(), "line1\n\n");

        // Alt+M toggles mouse without emitting ?1003h
        let m_acts = app.handle_key(
            KeyEvent::new(KeyCode::Char('m'), KeyModifiers::ALT),
            (80, 24),
        );
        assert_eq!(m_acts, vec![TuiAction::ToggleMouse(false)]);
    }

    #[test]
    fn amend_pre_probe_modal_law_modal_and_command_modal_render_and_dispatch() {
        let mut app = make_app(true);
        app.handle_ui_event(UiEvent::AmendStaged(crate::workspace::AmendStageOutput {
            review: None,
            proposal_id: ProposalId::new(7),
            law_toml_content: "[law]\nprotect = [\"LAW.md\"]\n".to_string(),
            protected_diff_preview: "+new line\n".to_string(),
            law_preview: LawAuthPreview {
                law_hash: "law777".to_string(),
                world_hash: "world111".to_string(),
                head_hash: Some("head000".to_string()),
                read_allow: vec![],
                rw_allow: vec!["/tmp/elevated".to_string()],
                env_allow: vec!["PATH".to_string()],
                invariants: vec![],
                formatted_summary: String::new(),
            },
            delta_count: 1,
        }));
        let screen = render_app_to_string(&mut app, 100, 30);
        assert!(screen.contains("/amend Pre-Probe Confirmation"));
        assert!(screen.contains("DANGER rw_allow"));
        assert!(screen.contains("protect = [\"LAW.md\"]"));

        let acts = app.handle_key(KeyEvent::from(KeyCode::Char('y')), (100, 30));
        assert_eq!(
            acts,
            vec![TuiAction::SendCommand(UiCommand::CommitAmend {
                proposal_id: ProposalId::new(7),
                approved: true,
                message: "amend law".to_string(),
            })]
        );

        app.handle_ui_event(UiEvent::CommandApprovalRequested(CommandApprovalRequest {
            op_id: OpId::new(9),
            call_id: "call_1".to_string(),
            command: "cargo test\x1b]52;c;xx\x07".to_string(),
            cwd: None,
            timeout_secs: Some(30),
            actor_sandbox_mode: ActorSandboxMode::Confined,
            raw_arguments: "{}".to_string(),
        }));
        let cmd_screen = render_app_to_string(&mut app, 90, 24);
        assert!(cmd_screen.contains("Confirm Confined Command"));
        assert!(cmd_screen.contains("^[]52;c;xx\\x07"));
        assert_eq!(
            app.handle_key(KeyEvent::from(KeyCode::Char('y')), (90, 24)),
            vec![TuiAction::SendCommand(UiCommand::CommandApprovalDecision {
                op_id: OpId::new(9),
                approved: true,
                approve_for_session: false,
            })]
        );

        app.handle_ui_event(UiEvent::LawApprovalRequested(LawAuthView {
            confirm_id: ConfirmId::new(3),
            op_id: OpId::new(4),
            shadow_id: ShadowId::new(1),
            law_hash: "abc".to_string(),
            formatted_summary: "summary".to_string(),
            detail: None,
        }));
        render_app_to_string(&mut app, 90, 24);
        assert_eq!(
            app.handle_key(KeyEvent::from(KeyCode::Char('n')), (90, 24)),
            vec![TuiAction::SendCommand(UiCommand::LawApprovalDecision {
                confirm_id: ConfirmId::new(3),
                approved: false,
            })]
        );

        app.handle_ui_event(UiEvent::RevertApprovalRequested(RevertView {
            confirm_id: ConfirmId::new(8),
            op_id: OpId::new(12),
            expected_head: "head123".to_string(),
            preview: "revert".to_string(),
            detail: None,
        }));
        render_app_to_string(&mut app, 90, 24);
        assert_eq!(
            app.handle_key(KeyEvent::from(KeyCode::Char('y')), (90, 24)),
            vec![TuiAction::SendCommand(UiCommand::RevertDecision {
                confirm_id: ConfirmId::new(8),
                approved: true,
                force: false,
            })]
        );
    }

    #[test]
    fn multimodel_probe_result_autoselects_loaded_or_opens_model_picker() {
        use crate::provider::{HealthInfo, ModelInfo, ProbeReport, ServerCapabilities};

        // Case 1: multiple models, one loaded -> emits UiCommand::SetModel
        let mut app = make_app(false);
        app.status.model = None;
        let mut st_no_model = sample_status(true);
        st_no_model.model = None;
        st_no_model.available_models = vec![
            ModelInfo {
                id: "m-unloaded".to_string(),
                status: ModelLoadStatus::Unloaded,
                loaded: Some(false),
                ..ModelInfo::default()
            },
            ModelInfo {
                id: "m-loaded".to_string(),
                status: ModelLoadStatus::Loaded,
                loaded: Some(true),
                ..ModelInfo::default()
            },
        ];
        let rep_loaded = ProbeReport {
            models: st_no_model.available_models.clone(),
            selected_model: None,
            auto_selected: false,
            selected_model_loaded: false,
            context_length: Some(32768),
            health: HealthInfo::default(),
            props: None,
            capabilities: ServerCapabilities::default(),
        };
        let (_, acts) = app.handle_ui_event(UiEvent::ServerProbeResult {
            online: true,
            report: Some(rep_loaded),
            error: None,
            status: st_no_model.clone(),
        });
        assert_eq!(
            acts,
            vec![TuiAction::SendCommand(UiCommand::SetModel {
                model: "m-loaded".to_string()
            })]
        );
        assert!(app.overlay.is_none());

        // Case 2: multiple models, none loaded -> opens Overlay::ModelPicker
        let mut app2 = make_app(false);
        app2.status.model = None;
        st_no_model.available_models[1].loaded = Some(false);
        st_no_model.available_models[1].status = ModelLoadStatus::Unloaded;
        let rep_none = ProbeReport {
            models: st_no_model.available_models.clone(),
            selected_model: None,
            auto_selected: false,
            selected_model_loaded: false,
            context_length: Some(32768),
            health: HealthInfo::default(),
            props: None,
            capabilities: ServerCapabilities::default(),
        };
        let (_, acts2) = app2.handle_ui_event(UiEvent::ServerProbeResult {
            online: true,
            report: Some(rep_none),
            error: None,
            status: st_no_model,
        });
        assert!(acts2.is_empty());
        assert!(matches!(app2.overlay, Some(Overlay::ModelPicker(_))));
    }

    #[test]
    fn sessions_overlay_zero_hit_search_shows_empty_and_blocks_open_or_fork() {
        let mut app = make_app(true);
        app.composer.set_text("/sessions missing");
        let acts = app.submit_composer();
        assert_eq!(
            acts,
            vec![TuiAction::SendCommand(UiCommand::SearchSessions {
                query: "missing".to_string(),
                limit: 50,
            })]
        );
        if let Some(Overlay::Sessions(ov)) = &mut app.overlay {
            ov.sessions = vec![SessionSummary {
                session_id: "01JSESSION_SHOULD_NOT_APPEAR".to_string(),
                title: "unrelated session".to_string(),
                workspace_root: None,
                model: None,
                created_ts: "2026-01-01T00:00:00Z".to_string(),
                updated_ts: "2026-01-01T00:00:01Z".to_string(),
                turn_count: 3,
                forked_from: None,
            }];
        }
        app.handle_ui_event(UiEvent::SessionSearchResults {
            query: "missing".to_string(),
            hits: Vec::new(),
        });

        let rendered = render_app_to_string(&mut app, 100, 28);
        assert!(rendered.contains("No matching sessions found."));
        assert!(!rendered.contains("unrelated session"));

        assert!(
            app.handle_key(KeyEvent::from(KeyCode::Enter), (100, 28))
                .is_empty()
        );
        assert!(
            app.handle_key(KeyEvent::from(KeyCode::Char('f')), (100, 28))
                .is_empty()
        );
        assert!(
            app.handle_key(
                KeyEvent::new(KeyCode::Char('f'), KeyModifiers::CONTROL),
                (100, 28)
            )
            .is_empty()
        );
        assert!(matches!(app.overlay, Some(Overlay::Sessions(_))));
    }

    #[test]
    fn grapheme_indexing_handles_zwj_and_combining_marks_in_at_completion_and_backslash_enter() {
        let mut app = make_app(true);

        // ZWJ emoji + combining mark before @token, plus trailing text after cursor
        app.composer.set_text("👨‍👩‍👧 e\u{0301} @src/ tail");
        for _ in 0..5 {
            app.composer.move_left();
        }
        let cursor_before = app.composer.cursor();
        let scan_acts = app.refresh_completions();
        assert_eq!(scan_acts.len(), 1);
        let seq = match &scan_acts[0] {
            TuiAction::ScanAtFiles { prefix, seq } => {
                assert_eq!(prefix, "src/");
                *seq
            }
            other => panic!("expected ScanAtFiles, got {other:?}"),
        };
        app.apply_at_scan_results(seq, "src/", vec!["src/main.rs".to_string()]);
        app.accept_completion();
        assert_eq!(app.composer.text(), "👨‍👩‍👧 e\u{0301} @src/main.rs  tail");
        // Cursor must sit right after "@src/main.rs ", preserving position before " tail"
        assert_eq!(
            app.composer.cursor(),
            (0, cursor_before.1 + "main.rs ".len())
        );

        // Combining mark + ZWJ emoji before `\` + Enter
        app.composer.clear();
        app.composer.insert_str("e\u{0301} 👨‍👩‍👧\\");
        assert!(
            app.handle_key(KeyEvent::from(KeyCode::Enter), (80, 24))
                .is_empty()
        );
        assert_eq!(app.composer.text(), "e\u{0301} 👨‍👩‍👧\n");
    }

    #[test]
    fn copy_all_strips_sgr_and_sanitizes_tool_names_and_context_overlay_multiline_pin() {
        let mut app = make_app(true);
        let tid = TurnId::new(1);
        app.transcript.push_tool_started(
            tid,
            "call_1",
            "tool\x1b]52;c;xx\x07",
            "{\"path\":\"a.rs\"}",
        );
        app.transcript.finish_tool_call(
            tid,
            "call_1",
            len_core::ToolStatus::Succeeded,
            Some("ok".to_string()),
            Some("\x1b[32mgreen-out\x1b[0m".to_string()),
            4,
        );
        app.composer.set_text("/copy all");
        let acts = app.submit_composer();
        assert_eq!(acts.len(), 1);
        let TuiAction::CopyToClipboard(copied) = &acts[0] else {
            panic!("expected CopyToClipboard");
        };
        assert!(!copied.contains('\x1b'));
        assert!(!copied.contains('\x07'));
        assert!(copied.contains("green-out"));
        assert!(copied.contains("^[]52;c;xx\\x07"));

        app.pinned_state_preview = Some("pin line 1\npin line 2\npin line 3".to_string());
        app.overlay = Some(Overlay::Context);
        let ctx_screen = render_app_to_string(&mut app, 80, 30);
        assert!(ctx_screen.contains("pin line 1"));
        assert!(ctx_screen.contains("pin line 2"));
        assert!(ctx_screen.contains("pin line 3"));
    }

    #[test]
    fn ctrl_c_and_turn_finished_clear_stale_active_modals() {
        let mut app = make_app(true);
        app.status.phase = EnginePhase::AwaitingGovernance {
            op_id: OpId::new(1),
            stage: len_core::GovernanceStage::AwaitingRevertDecision {
                confirm_id: ConfirmId::new(1),
                expected_head: "abc".to_string(),
            },
        };
        app.handle_ui_event(UiEvent::RevertApprovalRequested(RevertView {
            confirm_id: ConfirmId::new(1),
            op_id: OpId::new(1),
            expected_head: "abc".to_string(),
            preview: "revert".to_string(),
            detail: None,
        }));
        assert!(matches!(
            app.active_modal,
            Some(ActiveModal::RevertConfirm(_))
        ));
        let acts = app.handle_key(
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
            (80, 24),
        );
        assert_eq!(acts, vec![TuiAction::CancelTurn]);
        assert!(app.active_modal.is_none());

        app.handle_ui_event(UiEvent::CommandApprovalRequested(CommandApprovalRequest {
            op_id: OpId::new(2),
            call_id: "c1".to_string(),
            command: "echo hi".to_string(),
            cwd: None,
            timeout_secs: None,
            actor_sandbox_mode: ActorSandboxMode::Confined,
            raw_arguments: "{}".to_string(),
        }));
        assert!(app.active_modal.is_some());
        app.handle_ui_event(UiEvent::TurnFinished {
            turn_id: TurnId::new(1),
            outcome: len_core::TurnOutcome::Cancelled,
            detail: Some("cancelled".to_string()),
            turn: None,
            timings: None,
            wall_ms: 0,
            status: sample_status(true),
        });
        assert!(app.active_modal.is_none());
    }

    #[tokio::test]
    async fn engine_driver_with_tui_app_cancel_clears_modal_and_reconciles_tool_status() {
        use crate::provider::{
            HealthInfo, ModelInfo, ProbeReport, ReplayMockProvider, ReplayTurn, ServerCapabilities,
        };
        use crate::store::EphemeralStore;
        use crate::workspace::InMemoryWorkspace;
        use len_core::{ApiFunctionCall, ApiToolCall, CompletionOutcome, CorePolicy};
        use std::sync::Arc;

        // Round 1 succeeds with read_file; Round 2 requests run_command approval in Ask mode -> Cancel
        let mut ws = InMemoryWorkspace::new(WorkspaceState::Unmanaged, ExecutionMode::Ask);
        ws.seed_live_file("a.txt", b"hello\n", false);
        let provider = Arc::new(
            ReplayMockProvider::new("tui-cancel-test")
                .with_probe(ProbeReport {
                    models: vec![
                        ModelInfo {
                            id: "m1".to_string(),
                            loaded: Some(false),
                            ..ModelInfo::default()
                        },
                        ModelInfo {
                            id: "m2".to_string(),
                            loaded: Some(true),
                            status: ModelLoadStatus::Loaded,
                            ..ModelInfo::default()
                        },
                    ],
                    selected_model: None,
                    auto_selected: false,
                    selected_model_loaded: false,
                    context_length: Some(16_384),
                    health: HealthInfo::default(),
                    props: None,
                    capabilities: ServerCapabilities::default(),
                })
                .push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: Vec::new(),
                    outcome: CompletionOutcome {
                        content: String::new(),
                        reasoning_content: String::new(),
                        tool_calls: vec![ApiToolCall {
                            id: "call_read".to_string(),
                            kind: "function".to_string(),
                            function: ApiFunctionCall {
                                name: "read_file".to_string(),
                                arguments: "{\"path\":\"a.txt\"}".to_string(),
                            },
                        }],
                        finish_reason: "tool_calls".to_string(),
                        usage: None,
                        timings: None,
                        wall_ms: 0,
                    },
                })
                .push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: Vec::new(),
                    outcome: CompletionOutcome {
                        content: String::new(),
                        reasoning_content: String::new(),
                        tool_calls: vec![ApiToolCall {
                            id: "call_cmd".to_string(),
                            kind: "function".to_string(),
                            function: ApiFunctionCall {
                                name: "run_command".to_string(),
                                arguments: "{\"command\":\"echo hi\"}".to_string(),
                            },
                        }],
                        finish_reason: "tool_calls".to_string(),
                        usage: None,
                        timings: None,
                        wall_ms: 0,
                    },
                }),
        );

        let policy = CorePolicy {
            execution_mode: ExecutionMode::Ask,
            workspace_state: WorkspaceState::Unmanaged,
            ..CorePolicy::default()
        };
        let driver = EngineDriver::with_adapters(
            policy,
            provider,
            Box::new(ws),
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig {
                auto_probe_on_start: true,
                ..DriverConfig::default()
            },
        )
        .await
        .unwrap();

        let mut app = TuiApp::new(
            driver.status_snapshot(),
            Theme::build(ColorDepth::TrueColor, ThemePolarity::Dark),
            true,
            false,
            true,
        );
        let mut session = driver.spawn();

        // Pump initial probe -> should emit SetModel("m2")
        let mut saw_set_model = false;
        for _ in 0..10 {
            let ev = tokio::time::timeout(Duration::from_secs(2), session.recv())
                .await
                .unwrap()
                .unwrap();
            let (_, acts) = app.handle_ui_event(ev);
            for a in acts {
                if let TuiAction::SendCommand(UiCommand::SetModel { model }) = a {
                    assert_eq!(model, "m2");
                    saw_set_model = true;
                    session.send(UiCommand::SetModel { model }).await.unwrap();
                }
            }
            if app.status.model.as_deref() == Some("m2") {
                break;
            }
        }
        assert!(saw_set_model);
        assert_eq!(app.status.model.as_deref(), Some("m2"));

        // Submit prompt and pump until CommandApprovalModal opens
        session
            .send(UiCommand::SubmitPrompt {
                prompt: "read then run".to_string(),
            })
            .await
            .unwrap();
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), session.recv())
                .await
                .unwrap()
                .unwrap();
            let _ = app.handle_ui_event(ev);
            if matches!(app.active_modal, Some(ActiveModal::CommandApproval(_))) {
                break;
            }
        }

        // Ctrl+C cancels and clears active_modal immediately, then TurnFinished reconciles tool status
        let ctrl_c_acts = app.handle_key(
            KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
            (80, 24),
        );
        assert_eq!(ctrl_c_acts, vec![TuiAction::CancelTurn]);
        assert!(app.active_modal.is_none());
        session.cancel();

        loop {
            let ev = tokio::time::timeout(Duration::from_secs(2), session.recv())
                .await
                .unwrap()
                .unwrap();
            let is_done = matches!(ev, UiEvent::TurnFinished { .. });
            let _ = app.handle_ui_event(ev);
            if is_done {
                break;
            }
        }

        assert!(app.active_modal.is_none());
        assert_eq!(app.status.phase, EnginePhase::Idle);
        let dump = app.transcript.plain_transcript_dump();
        assert!(
            !dump.contains("Running"),
            "stale Running tool in dump: {dump}"
        );
        assert!(dump.contains("Cancelled"));

        session.shutdown().await.unwrap();
    }

    #[test]
    fn amend_confirm_modal_m_then_esc_exits_editing_without_cancelling_modal() {
        let mut app = make_app(true);
        app.handle_ui_event(UiEvent::AmendStaged(crate::workspace::AmendStageOutput {
            review: None,
            proposal_id: ProposalId::new(11),
            law_toml_content: "[law]\nprotect = [\"LAW.md\"]\n".to_string(),
            protected_diff_preview: "+x\n".to_string(),
            law_preview: LawAuthPreview {
                law_hash: "law11".to_string(),
                world_hash: "world11".to_string(),
                head_hash: None,
                read_allow: vec![],
                rw_allow: vec![],
                env_allow: vec![],
                invariants: vec![],
                formatted_summary: String::new(),
            },
            delta_count: 1,
        }));

        render_app_to_string(&mut app, 100, 30);
        // Enter commit-message edit mode with 'm' and append text
        assert!(
            app.handle_key(KeyEvent::from(KeyCode::Char('m')), (100, 30))
                .is_empty()
        );
        assert!(matches!(
            app.active_modal,
            Some(ActiveModal::AmendConfirm(ref m)) if m.editing_message
        ));
        render_app_to_string(&mut app, 100, 30);
        assert!(
            app.handle_key(KeyEvent::from(KeyCode::Char('!')), (100, 30))
                .is_empty()
        );

        // First Esc exits editing_message without dismissing the modal
        assert!(
            app.handle_key(KeyEvent::from(KeyCode::Esc), (100, 30))
                .is_empty()
        );
        assert!(matches!(
            app.active_modal,
            Some(ActiveModal::AmendConfirm(ref m)) if !m.editing_message && m.message.text() == "amend law!"
        ));

        // Second Esc cancels the /amend modal cleanly
        let cancel_acts = app.handle_key(KeyEvent::from(KeyCode::Esc), (100, 30));
        assert_eq!(
            cancel_acts,
            vec![TuiAction::SendCommand(UiCommand::CommitAmend {
                proposal_id: ProposalId::new(11),
                approved: false,
                message: String::new(),
            })]
        );
        assert!(app.active_modal.is_none());
    }

    #[test]
    fn model_picker_overlay_scrolls_to_keep_selected_model_visible() {
        use crate::provider::ModelInfo;

        let mut app = make_app(true);
        app.status.available_models = (0..25)
            .map(|i| ModelInfo {
                id: format!("local-model-{i:02}"),
                status: ModelLoadStatus::Unloaded,
                loaded: Some(false),
                ..ModelInfo::default()
            })
            .collect();
        app.overlay = Some(Overlay::ModelPicker(ModelPickerOverlay::default()));

        for _ in 0..20 {
            app.handle_key(KeyEvent::from(KeyCode::Down), (80, 24));
        }

        let screen = render_app_to_string(&mut app, 80, 24);
        assert!(
            screen.contains("local-model-20"),
            "selected model should scroll into view: {screen}"
        );
        assert!(
            !screen.contains("local-model-00"),
            "top model should scroll off screen: {screen}"
        );
    }

    #[test]
    fn handle_sigint_cancels_once_then_exits_130_and_resets_across_turns() {
        let mut app = make_app(true);

        // Idle -> exits immediately
        assert_eq!(app.handle_sigint(), TuiAction::Quit);

        // Busy (AwaitingGovernance + CommandApproval modal) -> 1st SIGINT cancels + clears modal; 2nd SIGINT exits even before phase changes
        app.status.phase = EnginePhase::AwaitingGovernance {
            op_id: OpId::new(1),
            stage: len_core::GovernanceStage::AwaitingRevertDecision {
                confirm_id: ConfirmId::new(1),
                expected_head: "abc".to_string(),
            },
        };
        app.handle_ui_event(UiEvent::CommandApprovalRequested(CommandApprovalRequest {
            op_id: OpId::new(1),
            call_id: "c1".to_string(),
            command: "echo test".to_string(),
            cwd: None,
            timeout_secs: None,
            actor_sandbox_mode: ActorSandboxMode::Confined,
            raw_arguments: "{}".to_string(),
        }));
        assert_eq!(app.handle_sigint(), TuiAction::CancelTurn);
        assert!(app.active_modal.is_none());
        assert_eq!(app.handle_sigint(), TuiAction::Quit);

        // Returning to Idle and starting a new turn resets SIGINT dispatch tracking
        app.handle_ui_event(UiEvent::TurnFinished {
            turn_id: TurnId::new(1),
            outcome: len_core::TurnOutcome::Cancelled,
            detail: Some("cancelled".to_string()),
            turn: None,
            timings: None,
            wall_ms: 0,
            status: sample_status(true),
        });
        let mut streaming_status = sample_status(true);
        streaming_status.phase = EnginePhase::Streaming {
            op_id: OpId::new(2),
            round: 1,
        };
        app.handle_ui_event(UiEvent::TurnStarted {
            turn_id: TurnId::new(2),
            user_prompt: "next turn".to_string(),
            status: streaming_status,
        });
        assert_eq!(app.handle_sigint(), TuiAction::CancelTurn);

        // Already in EnginePhase::Cancelling -> immediate Quit on SIGINT
        let mut cancelling_app = make_app(true);
        cancelling_app.status.phase = EnginePhase::Cancelling {
            pending_reap: BTreeSet::new(),
        };
        assert_eq!(cancelling_app.handle_sigint(), TuiAction::Quit);
    }

    #[test]
    fn amend_committing_marks_busy_masthead_and_cancels_before_quit() {
        let mut app = make_app(true);
        let mut committing = sample_status(true);
        committing.amend_committing = true;
        app.handle_ui_event(UiEvent::StatusUpdated(committing));

        assert!(app.is_busy());
        let rendered = render_app_to_string(&mut app, 100, 24);
        assert!(rendered.contains("committing /amend"), "screen={rendered}");

        assert_eq!(
            app.handle_key(KeyEvent::from(KeyCode::Esc), (100, 24)),
            vec![TuiAction::CancelTurn]
        );
        assert_eq!(app.handle_sigint(), TuiAction::CancelTurn);

        app.handle_ui_event(UiEvent::StatusUpdated(sample_status(true)));
        assert!(!app.is_busy());
    }

    #[test]
    fn mouse_copy_badge_clears_selection_so_up_does_not_overwrite_clipboard() {
        let mut app = make_app(true);
        app.transcript
            .push_user_prompt(TurnId::new(1), "previous prompt text");
        app.transcript
            .append_content_delta(TurnId::new(1), "```rs\nlet badge_code = 42;\n```");
        let turn1 = len_core::Turn {
            id: TurnId::new(1),
            rev: 1,
            user_prompt: "previous prompt text".to_string(),
            rounds: Vec::new(),
            outcome: Some(len_core::TurnOutcome::Completed),
            outcome_detail: None,
            started_at_ms: 0,
            finished_at_ms: Some(1),
        };
        app.transcript.finish_turn(
            TurnId::new(1),
            len_core::TurnOutcome::Completed,
            None,
            Some(&turn1),
        );
        let _ = render_app_to_string(&mut app, 80, 24);
        let area = app.last_transcript_area;

        // First establish an active drag selection on the prompt line.
        app.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: area.x + 2,
                row: area.y,
                modifiers: KeyModifiers::NONE,
            },
            (80, 24),
        );
        app.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::Drag(MouseButton::Left),
                column: area.x + 12,
                row: area.y,
                modifiers: KeyModifiers::NONE,
            },
            (80, 24),
        );
        assert!(app.transcript.has_selection());

        // Locate a row/col on the [copy] badge and click Down + Up there.
        let copy_pos = (area.y..area.y + area.height)
            .find_map(|y| {
                (area.x..area.x + area.width)
                    .find(|&x| app.transcript.code_at_click(area, x, y).is_some())
                    .map(|x| (x, y))
            })
            .expect("rendered code copy badge coordinates");

        let down_actions = app.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: copy_pos.0,
                row: copy_pos.1,
                modifiers: KeyModifiers::NONE,
            },
            (80, 24),
        );
        assert_eq!(
            down_actions,
            vec![TuiAction::CopyToClipboard(
                "let badge_code = 42;\n".to_string()
            )]
        );
        assert!(!app.transcript.has_selection());

        let up_actions = app.handle_mouse(
            MouseEvent {
                kind: MouseEventKind::Up(MouseButton::Left),
                column: copy_pos.0,
                row: copy_pos.1,
                modifiers: KeyModifiers::NONE,
            },
            (80, 24),
        );
        assert!(
            up_actions.is_empty(),
            "Up after [copy] click must not copy stale selection"
        );
    }

    #[test]
    fn event_paste_routes_to_active_modal_overlay_or_main_composer() {
        let mut app = make_app(true);

        // 1. Approval modal with open rejection input receives paste; main composer stays clean.
        let mut ws = ApprovalWorkspace::new(crate::engine::ProposalView {
            confirm_id: ConfirmId::new(1),
            proposal_id: ProposalId::new(1),
            shadow_id: ShadowId::new(1),
            preview: String::new(),
            energy_before: 0,
            energy_after: 0,
            needs_confirm: false,
            staged: None,
        });
        ws.rejection_input = Some(Composer::new());
        app.active_modal = Some(ActiveModal::Approval(Box::new(ws)));
        let acts = dispatch_term_event(&mut app, Event::Paste("fix foo".to_string()), (80, 24));
        assert!(acts.is_empty());
        assert!(app.composer.is_empty());
        if let Some(ActiveModal::Approval(ws)) = &app.active_modal {
            assert_eq!(ws.rejection_input.as_ref().unwrap().text(), "fix foo");
        } else {
            panic!("expected Approval modal");
        }

        // Non-editable modal ignores paste.
        if let Some(ActiveModal::Approval(ws)) = &mut app.active_modal {
            ws.rejection_input = None;
        }
        assert!(app.handle_paste("ignored").is_empty());
        assert!(app.composer.is_empty());

        // 2. AmendConfirm edits message only when editing_message == true.
        let mut am = AmendConfirmModal::new(crate::workspace::AmendStageOutput {
            review: None,
            proposal_id: ProposalId::new(2),
            law_toml_content: String::new(),
            protected_diff_preview: String::new(),
            law_preview: LawAuthPreview {
                law_hash: "law0".to_string(),
                world_hash: "world0".to_string(),
                head_hash: None,
                read_allow: vec![],
                rw_allow: vec![],
                env_allow: vec![],
                invariants: vec![],
                formatted_summary: String::new(),
            },
            delta_count: 0,
        });
        am.editing_message = true;
        app.active_modal = Some(ActiveModal::AmendConfirm(Box::new(am)));
        app.handle_paste(": refine");
        if let Some(ActiveModal::AmendConfirm(am)) = &app.active_modal {
            assert!(am.message.text().ends_with(": refine"));
        }
        app.active_modal = None;

        // 3. Sessions overlay focused search routes paste and emits SearchSessions; non-focused ignores.
        let so = SessionsOverlay {
            search_focused: true,
            ..Default::default()
        };
        app.overlay = Some(Overlay::Sessions(Box::new(so)));
        let search_acts =
            dispatch_term_event(&mut app, Event::Paste("my-topic".to_string()), (80, 24));
        assert_eq!(
            search_acts,
            vec![TuiAction::SendCommand(UiCommand::SearchSessions {
                query: "my-topic".to_string(),
                limit: 50,
            })]
        );
        app.overlay = Some(Overlay::Help);
        assert!(app.handle_paste("ignored in help").is_empty());
        assert!(app.composer.is_empty());
        app.overlay = None;

        // 4. Main composer paste refreshes completions when pasting `/`.
        let comp_acts = dispatch_term_event(&mut app, Event::Paste("/m".to_string()), (80, 24));
        assert!(comp_acts.is_empty());
        assert_eq!(app.composer.text(), "/m");
        assert!(matches!(
            app.completion.as_ref().map(|c| &c.kind),
            Some(CompletionKind::Slash)
        ));
    }

    #[test]
    fn cursor_movement_refreshes_and_dismisses_at_file_completion_popup() {
        let mut app = make_app(true);
        app.handle_key(KeyEvent::from(KeyCode::Char('@')), (80, 24));
        app.handle_key(KeyEvent::from(KeyCode::Char('f')), (80, 24));
        assert!(app.completion.is_some());

        // Move left before `@f`: moving cursor away from `@` clears completion popup.
        app.handle_key(KeyEvent::from(KeyCode::Left), (80, 24));
        app.handle_key(KeyEvent::from(KeyCode::Home), (80, 24));
        assert!(app.completion.is_none());

        app.handle_key(KeyEvent::from(KeyCode::End), (80, 24));
        app.handle_key(KeyEvent::from(KeyCode::Char(' ')), (80, 24));
        app.handle_key(KeyEvent::from(KeyCode::Char('@')), (80, 24));
        assert!(app.completion.is_some());
        app.handle_key(
            KeyEvent::new(KeyCode::Char('a'), KeyModifiers::CONTROL),
            (80, 24),
        );
        assert!(app.completion.is_none());
    }

    #[test]
    fn sandbox_slash_command_completions_masthead_host_badge_footer_timings_and_modal() {
        use ratatui::backend::TestBackend;

        let mut app = make_app(true);

        // 1. `/san` completes to `/sandbox ` and `/sandbox ` offers confined/networked/host
        for ch in ['/', 's', 'a', 'n'] {
            app.handle_key(KeyEvent::from(KeyCode::Char(ch)), (90, 24));
        }
        let popup = app.completion.as_ref().expect("slash completion");
        assert!(popup.items.iter().any(|it| it.insert_text == "/sandbox "));
        app.handle_key(KeyEvent::from(KeyCode::Tab), (90, 24));
        assert_eq!(app.composer.text(), "/sandbox ");

        app.handle_key(KeyEvent::from(KeyCode::Char('h')), (90, 24));
        let sub_popup = app.completion.as_ref().expect("sandbox arg completion");
        assert_eq!(sub_popup.items.len(), 1);
        assert_eq!(sub_popup.items[0].insert_text, "/sandbox host");
        app.handle_key(KeyEvent::from(KeyCode::Tab), (90, 24));
        assert_eq!(app.composer.text(), "/sandbox host");

        // Submitting `/sandbox host` dispatches SetActorSandboxMode(Host)
        let acts = app.handle_key(KeyEvent::from(KeyCode::Enter), (90, 24));
        assert_eq!(
            acts,
            vec![TuiAction::SendCommand(UiCommand::SetActorSandboxMode(
                ActorSandboxMode::Host
            ))]
        );

        // Bare `/sandbox` with no args displays current sandbox mode notice without command
        app.composer.set_text("/sandbox");
        let empty_acts = app.handle_key(KeyEvent::from(KeyCode::Enter), (90, 24));
        assert!(empty_acts.is_empty());
        assert!(
            app.last_status_flash
                .as_ref()
                .is_some_and(|(m, _)| m.contains("confined"))
        );

        // 2. Host mode renders [HOST] badge in masthead with danger_badge style
        let mut host_status = sample_status(true);
        host_status.actor_sandbox_mode = ActorSandboxMode::Host;
        app.handle_ui_event(UiEvent::StatusUpdated(host_status.clone()));
        let mut terminal = Terminal::new(TestBackend::new(100, 24)).unwrap();
        terminal.draw(|f| app.render(f)).unwrap();
        let buf = terminal.backend().buffer();
        let row0: String = (0..100).map(|x| buf[(x, 0)].symbol()).collect();
        let host_col = row0.find("[HOST]").expect("[HOST] badge in masthead");
        assert_eq!(
            buf[(host_col as u16, 0)].style().fg,
            app.theme.danger_badge.fg
        );

        // 3. Footer displays tok/s and cache_n on TurnFinished, clears on SessionReset
        app.handle_ui_event(UiEvent::TurnFinished {
            turn_id: TurnId::new(1),
            outcome: len_core::TurnOutcome::Completed,
            detail: None,
            turn: None,
            timings: Some(Timings {
                cache_n: Some(256),
                prompt_n: Some(100),
                prompt_ms: Some(10.0),
                prompt_per_second: Some(1000.0),
                predicted_n: Some(50),
                predicted_ms: Some(1000.0),
                predicted_per_second: Some(42.5),
            }),
            wall_ms: 1010,
            status: host_status.clone(),
        });
        let with_timings = render_app_to_string(&mut app, 100, 24);
        assert!(with_timings.contains("42.5 tok/s"));
        assert!(with_timings.contains("cache_n 256"));
        assert!(with_timings.contains("1010ms"));

        // Footer displays wall_ms even when timings is None
        app.handle_ui_event(UiEvent::TurnFinished {
            turn_id: TurnId::new(2),
            outcome: len_core::TurnOutcome::Completed,
            detail: None,
            turn: None,
            timings: None,
            wall_ms: 420,
            status: host_status.clone(),
        });
        let with_wall_only = render_app_to_string(&mut app, 100, 24);
        assert!(with_wall_only.contains("420ms"));

        app.handle_ui_event(UiEvent::SessionReset {
            session_id: "01NEW".to_string(),
            session_seq: 2,
            status: sample_status(true),
        });
        assert!(app.last_timings.is_none());
        assert_eq!(app.last_wall_ms, 0);
        let after_reset = render_app_to_string(&mut app, 100, 24);
        assert!(!after_reset.contains("420ms"));

        // 4. CommandApprovalModal shows sanitized cwd, HOST (no Landlock) danger highlight, and [a] approve_for_session
        app.handle_ui_event(UiEvent::CommandApprovalRequested(CommandApprovalRequest {
            op_id: OpId::new(19),
            call_id: "call_host\x1b[31m".to_string(),
            command: "cargo test".to_string(),
            cwd: Some("crates/sub\x1b]52;c;xx\x07".to_string()),
            timeout_secs: Some(90),
            actor_sandbox_mode: ActorSandboxMode::Host,
            raw_arguments: "{}".to_string(),
        }));
        let mut modal_term = Terminal::new(TestBackend::new(100, 24)).unwrap();
        modal_term.draw(|f| app.render(f)).unwrap();
        let mbuf = modal_term.backend().buffer();
        let full_modal: String = (0..24)
            .map(|y| (0..100).map(|x| mbuf[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(full_modal.contains("HOST (no Landlock)"));
        assert!(full_modal.contains("[a] Approve for session"));
        assert!(full_modal.contains("crates/sub"));
        assert!(!full_modal.contains("\x1b[31m"));
        assert!(!full_modal.contains("\x1b]52"));
        // Verify danger_badge fg on "HOST (no Landlock)" row
        let mut found_danger_cell = false;
        for y in 0..24 {
            let line: String = (0..100).map(|x| mbuf[(x, y)].symbol()).collect();
            if let Some(pos) = line.find("HOST (no Landlock)") {
                found_danger_cell = mbuf[(pos as u16, y)].style().fg == app.theme.danger_badge.fg;
                break;
            }
        }
        assert!(
            found_danger_cell,
            "HOST (no Landlock) must use theme.danger_badge style"
        );

        assert_eq!(
            app.handle_key(KeyEvent::from(KeyCode::Char('a')), (100, 24)),
            vec![TuiAction::SendCommand(UiCommand::CommandApprovalDecision {
                op_id: OpId::new(19),
                approved: true,
                approve_for_session: true,
            })]
        );
    }

    #[test]
    fn session_id_sanitization_and_char_truncation_in_masthead_context_and_sessions_overlays() {
        let mut app = make_app(true);
        // Multi-byte UTF-8 crossing byte offsets 8 and 12 + ESC CSI + BiDi controls
        let hostile_sid = "a\u{202e}🔥\x1b[31mb🔥cdef\u{2066}🔥tail";
        assert_eq!(short_sanitized_session_id(hostile_sid, 8), "a🔥^[[31m");
        assert_eq!(
            short_sanitized_session_id(hostile_sid, 12),
            "a🔥^[[31mb🔥cd"
        );
        // Boundary directly inside multi-byte scalar without preceding escapes
        assert_eq!(
            short_sanitized_session_id("1234567🔥901🔥tail", 8),
            "1234567🔥"
        );

        app.status.session_id = hostile_sid.to_string();

        // 1. Masthead renders sanitized char-truncated session_id without panic or raw ESC/BiDi
        // (`ratatui` places a trailing space cell after double-width glyphs like `🔥`).
        let masthead_screen = render_app_to_string(&mut app, 120, 24);
        assert!(masthead_screen.contains("session a🔥 ^[[31m"));
        assert!(!masthead_screen.contains('\x1b'));
        assert!(!masthead_screen.chars().any(sanitize::is_bidi_control));

        // Width-1 multi-byte + boundary emoji on byte index 8 also renders cleanly
        app.status.session_id = "1234567🔥\x1b[31m\u{202e}tail".to_string();
        let masthead_boundary = render_app_to_string(&mut app, 120, 24);
        assert!(masthead_boundary.contains("session 1234567🔥"));
        assert!(!masthead_boundary.contains('\x1b'));
        assert!(!masthead_boundary.chars().any(sanitize::is_bidi_control));

        // 2. Context overlay renders sanitized full session_id without raw ESC/BiDi
        app.status.session_id = hostile_sid.to_string();
        app.overlay = Some(Overlay::Context);
        let context_screen = render_app_to_string(&mut app, 120, 28);
        assert!(context_screen.contains("Session: a🔥 ^[[31mb🔥 cdef🔥 tail"));
        assert!(!context_screen.contains('\x1b'));
        assert!(!context_screen.chars().any(sanitize::is_bidi_control));

        // 3. Sessions overlay (session list mode) renders sanitized 12-char session_id
        let mut so = SessionsOverlay {
            sessions: vec![SessionSummary {
                session_id: hostile_sid.to_string(),
                workspace_root: None,
                model: Some("local".to_string()),
                created_ts: "2026-01-01T00:00:00Z".to_string(),
                updated_ts: "2026-01-01T00:00:01Z".to_string(),
                turn_count: 2,
                title: "session row".to_string(),
                forked_from: None,
            }],
            ..Default::default()
        };
        app.overlay = Some(Overlay::Sessions(Box::new(so.clone())));
        let sessions_list_screen = render_app_to_string(&mut app, 120, 28);
        assert!(sessions_list_screen.contains("a🔥 ^[[31mb🔥 cd"));
        assert!(!sessions_list_screen.contains('\x1b'));
        assert!(!sessions_list_screen.chars().any(sanitize::is_bidi_control));

        // 4. Sessions overlay (search hit mode) renders sanitized 8-char session_id
        so.search_active = true;
        so.search_hits = vec![SearchHit {
            session_id: "xy\u{202e}🔥\x1b[32mz🔥tail".to_string(),
            seq: 1,
            role: "assistant".to_string(),
            snippet: "match".to_string(),
            title: "hit title".to_string(),
            model: None,
            updated_ts: "2026-01-01T00:00:01Z".to_string(),
        }];
        app.overlay = Some(Overlay::Sessions(Box::new(so)));
        let sessions_search_screen = render_app_to_string(&mut app, 120, 28);
        assert!(sessions_search_screen.contains("[xy🔥 ^[[32]"));
        assert!(!sessions_search_screen.contains('\x1b'));
        assert!(
            !sessions_search_screen
                .chars()
                .any(sanitize::is_bidi_control)
        );
    }
}

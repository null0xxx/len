use std::time::Instant;

use crate::api::HealthInfo;
use crate::config::{ReloadOverrides, RuntimeConfig};
use crate::editor::Composer;
use crate::session::{Session, TurnMetrics};
use crate::tools::ToolExecution;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthStatus {
    Checking,
    Ready { model: String, max_context: u32 },
    Loading { percent: Option<u8> },
    Offline { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overlay {
    None,
    Help,
    Settings,
}

#[derive(Debug, Clone)]
pub struct ToolCard {
    pub call_id: String,
    pub name: String,
    pub args_summary: String,
    pub finished: bool,
    pub ok: bool,
    pub preview: String,
    pub raw_output: String,
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
pub enum TranscriptEntry {
    User {
        text: String,
    },
    Assistant {
        reasoning: String,
        content: String,
        tools: Vec<ToolCard>,
        metrics: Option<TurnMetrics>,
        streaming: bool,
        cancelled: bool,
    },
    Notice {
        kind: NoticeKind,
        title: String,
        body: String,
    },
}

#[derive(Debug, Clone)]
pub enum Activity {
    Idle,
    WaitingModel {
        percent: Option<f64>,
        started: Instant,
    },
    Prefilling {
        processed: u32,
        total: u32,
        started: Instant,
    },
    Streaming {
        started: Instant,
    },
    RunningTool {
        name: String,
        started: Instant,
    },
}

impl Activity {
    pub fn is_busy(&self) -> bool {
        !matches!(self, Self::Idle)
    }

    pub fn elapsed_secs(&self) -> f64 {
        match self {
            Self::Idle => 0.0,
            Self::WaitingModel { started, .. }
            | Self::Prefilling { started, .. }
            | Self::Streaming { started }
            | Self::RunningTool { started, .. } => started.elapsed().as_secs_f64(),
        }
    }
}

pub struct AppState {
    pub runtime: RuntimeConfig,
    pub reload_overrides: ReloadOverrides,
    pub session: Option<Session>,
    pub health: HealthStatus,
    pub transcript: Vec<TranscriptEntry>,
    pub composer: Composer,
    pub activity: Activity,
    pub spinner_tick: usize,
    pub show_thinking: bool,
    pub expand_tools: bool,
    pub overlay: Overlay,
    /// Number of visual lines scrolled UP from the bottom (0 = pinned to bottom).
    pub scroll_from_bottom: usize,
    pub last_rendered_total_lines: usize,
    pub last_viewport_height: usize,
    pub transient_hint: Option<(String, Instant)>,
    pub last_prompt_tokens: u32,
    pub max_context: u32,
    pub total_prompt_tokens: u64,
    pub total_cached_tokens: u64,
    pub total_completion_tokens: u64,
    pub last_tok_per_sec: Option<f64>,
    pub should_quit: bool,
}

impl AppState {
    pub fn new(runtime: RuntimeConfig, reload_overrides: ReloadOverrides) -> Self {
        let max_ctx = runtime.config.context.fallback_max_context;
        let show_thinking = runtime.config.ui.show_thinking;
        let expand_tools = runtime.config.ui.expand_tools;
        let session = Session::new(runtime.system_prompt.clone(), max_ctx);
        Self {
            runtime,
            reload_overrides,
            session: Some(session),
            health: HealthStatus::Checking,
            transcript: Vec::new(),
            composer: Composer::new(),
            activity: Activity::Idle,
            spinner_tick: 0,
            show_thinking,
            expand_tools,
            overlay: Overlay::None,
            scroll_from_bottom: 0,
            last_rendered_total_lines: 0,
            last_viewport_height: 16,
            transient_hint: None,
            last_prompt_tokens: 0,
            max_context: max_ctx,
            total_prompt_tokens: 0,
            total_cached_tokens: 0,
            total_completion_tokens: 0,
            last_tok_per_sec: None,
            should_quit: false,
        }
    }

    pub fn set_hint(&mut self, msg: impl Into<String>) {
        self.transient_hint = Some((msg.into(), Instant::now()));
    }

    pub fn active_hint(&self) -> Option<&str> {
        self.transient_hint.as_ref().and_then(|(msg, ts)| {
            if ts.elapsed().as_secs() < 5 {
                Some(msg.as_str())
            } else {
                None
            }
        })
    }

    pub fn apply_health_ok(&mut self, info: HealthInfo) {
        if let Some(mc) = info.max_context {
            if mc >= 1024 {
                self.max_context = mc;
                if let Some(sess) = &mut self.session {
                    sess.update_max_context(mc);
                }
            }
        }
        if info.loading && !info.loaded {
            self.health = HealthStatus::Loading {
                percent: info.percent.map(|p| p.clamp(0.0, 100.0) as u8),
            };
        } else {
            self.health = HealthStatus::Ready {
                model: info
                    .model
                    .unwrap_or_else(|| self.runtime.config.model.clone()),
                max_context: self.max_context,
            };
        }
    }

    pub fn apply_health_err(&mut self, reason: String) {
        self.health = HealthStatus::Offline { reason };
    }

    pub fn push_notice(
        &mut self,
        kind: NoticeKind,
        title: impl Into<String>,
        body: impl Into<String>,
    ) {
        self.transcript.push(TranscriptEntry::Notice {
            kind,
            title: title.into(),
            body: body.into(),
        });
        self.scroll_from_bottom = 0;
    }

    pub fn begin_assistant_entry(&mut self, user_text: String) {
        self.transcript
            .push(TranscriptEntry::User { text: user_text });
        self.transcript.push(TranscriptEntry::Assistant {
            reasoning: String::new(),
            content: String::new(),
            tools: Vec::new(),
            metrics: None,
            streaming: true,
            cancelled: false,
        });
        self.activity = Activity::Streaming {
            started: Instant::now(),
        };
        self.scroll_from_bottom = 0;
    }

    pub fn append_reasoning(&mut self, delta: &str) {
        if let Some(TranscriptEntry::Assistant { reasoning, .. }) = self.transcript.last_mut() {
            reasoning.push_str(delta);
        }
    }

    pub fn append_content(&mut self, delta: &str) {
        if let Some(TranscriptEntry::Assistant { content, .. }) = self.transcript.last_mut() {
            content.push_str(delta);
        }
    }

    pub fn on_tool_started(&mut self, call_id: String, name: String, args_summary: String) {
        let started = match self.activity {
            Activity::Idle => Instant::now(),
            Activity::WaitingModel { started, .. }
            | Activity::Prefilling { started, .. }
            | Activity::Streaming { started }
            | Activity::RunningTool { started, .. } => started,
        };
        self.activity = Activity::RunningTool {
            name: name.clone(),
            started,
        };
        if let Some(TranscriptEntry::Assistant { tools, .. }) = self.transcript.last_mut() {
            tools.push(ToolCard {
                call_id,
                name,
                args_summary,
                finished: false,
                ok: false,
                preview: String::new(),
                raw_output: String::new(),
                duration_ms: 0,
            });
        }
    }

    pub fn on_tool_finished(&mut self, exec: ToolExecution) {
        let started = match self.activity {
            Activity::Idle => Instant::now(),
            Activity::WaitingModel { started, .. }
            | Activity::Prefilling { started, .. }
            | Activity::Streaming { started }
            | Activity::RunningTool { started, .. } => started,
        };
        self.activity = Activity::Streaming { started };
        if let Some(TranscriptEntry::Assistant { tools, .. }) = self.transcript.last_mut() {
            if let Some(card) = tools
                .iter_mut()
                .rev()
                .find(|t| t.call_id == exec.call_id && !t.finished)
            {
                card.finished = true;
                card.ok = exec.ok;
                card.args_summary = exec.args_summary;
                card.preview = exec.preview;
                card.raw_output = exec.output_for_api;
                card.duration_ms = exec.duration_ms;
            } else {
                tools.push(ToolCard {
                    call_id: exec.call_id,
                    name: exec.name,
                    args_summary: exec.args_summary,
                    finished: true,
                    ok: exec.ok,
                    preview: exec.preview,
                    raw_output: exec.output_for_api,
                    duration_ms: exec.duration_ms,
                });
            }
        }
    }

    pub fn finish_assistant_ok(&mut self, metrics: TurnMetrics) {
        self.last_prompt_tokens = metrics.prompt_tokens;
        self.max_context = metrics.max_context;
        self.total_prompt_tokens += metrics.total_prompt_tokens_all_rounds as u64;
        self.total_cached_tokens += metrics.total_cached_tokens_all_rounds as u64;
        self.total_completion_tokens += metrics.total_completion_tokens_all_rounds as u64;
        self.last_tok_per_sec = metrics.tok_per_sec;
        if let Some(TranscriptEntry::Assistant {
            streaming,
            metrics: slot,
            ..
        }) = self.transcript.last_mut()
        {
            *streaming = false;
            *slot = Some(metrics);
        }
        self.activity = Activity::Idle;
    }

    pub fn finish_assistant_cancelled(&mut self) {
        if let Some(TranscriptEntry::Assistant {
            streaming,
            cancelled,
            ..
        }) = self.transcript.last_mut()
        {
            *streaming = false;
            *cancelled = true;
        }
        self.activity = Activity::Idle;
    }

    pub fn finish_assistant_error(&mut self, err_msg: String) {
        // Remove empty placeholder assistant bubble if nothing streamed yet
        let remove_empty = matches!(
            self.transcript.last(),
            Some(TranscriptEntry::Assistant {
                content,
                reasoning,
                tools,
                ..
            }) if content.is_empty() && reasoning.is_empty() && tools.is_empty()
        );
        if remove_empty {
            self.transcript.pop();
        } else if let Some(TranscriptEntry::Assistant { streaming, .. }) =
            self.transcript.last_mut()
        {
            *streaming = false;
        }
        self.activity = Activity::Idle;
        self.push_notice(NoticeKind::Error, "Request failed", err_msg);
    }

    pub fn scroll_up(&mut self, delta: usize) {
        let max_scroll = self
            .last_rendered_total_lines
            .saturating_sub(self.last_viewport_height);
        self.scroll_from_bottom = (self.scroll_from_bottom + delta).min(max_scroll);
    }

    pub fn scroll_down(&mut self, delta: usize) {
        self.scroll_from_bottom = self.scroll_from_bottom.saturating_sub(delta);
    }

    pub fn scroll_to_bottom(&mut self) {
        self.scroll_from_bottom = 0;
    }

    pub fn reasoning_label(&self) -> String {
        self.runtime
            .config
            .generation
            .reasoning_effort
            .as_deref()
            .unwrap_or("xhigh")
            .to_string()
    }

    pub fn cycle_reasoning(&mut self) -> String {
        let next = match self.reasoning_label().as_str() {
            "off" => "low",
            "low" => "medium",
            "medium" => "xhigh",
            _ => "off",
        };
        self.runtime.config.generation.reasoning_effort = Some(next.to_string());
        next.to_string()
    }
}

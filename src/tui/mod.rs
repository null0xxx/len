pub mod render;
pub mod state;

use std::io::{self, Stdout};
use std::time::{Duration, Instant};

use crossterm::event::{
    DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture, Event,
    EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use futures_util::StreamExt;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use tokio::sync::{mpsc, watch};

use crate::api::{ApiError, BasaltClient, HealthInfo};
use crate::config::{ReloadOverrides, RuntimeConfig};
use crate::session::{Session, SessionError, TurnEvent, TurnResult};
use crate::tools::ToolRegistry;
use crate::tui::state::{Activity, AppState, NoticeKind, Overlay};

enum BgEvent {
    HealthOk {
        info: HealthInfo,
        announce: bool,
    },
    HealthErr {
        reason: String,
        announce: bool,
    },
    TurnEvent(TurnEvent),
    TurnFinished {
        session: Session,
        result: Result<TurnResult, SessionError>,
    },
}

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn enter() -> Result<Self, String> {
        enable_raw_mode().map_err(|e| format!("failed to enable raw terminal mode: {e}"))?;
        let mut stdout = io::stdout();
        execute!(
            stdout,
            EnterAlternateScreen,
            EnableBracketedPaste,
            EnableMouseCapture
        )
        .map_err(|e| {
            let _ = disable_raw_mode();
            format!("failed to enter alternate screen: {e}")
        })?;
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend).map_err(|e| {
            let _ = disable_raw_mode();
            format!("failed to initialize Ratatui terminal: {e}")
        })?;
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(
            self.terminal.backend_mut(),
            LeaveAlternateScreen,
            DisableBracketedPaste,
            DisableMouseCapture
        );
        let _ = self.terminal.show_cursor();
    }
}

pub async fn run_tui(runtime: RuntimeConfig, reload_overrides: ReloadOverrides) -> i32 {
    // Install panic hook to always restore terminal state cleanly
    let orig_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let mut out = io::stdout();
        let _ = execute!(
            out,
            LeaveAlternateScreen,
            DisableBracketedPaste,
            DisableMouseCapture
        );
        orig_hook(info);
    }));

    let mut guard = match TerminalGuard::enter() {
        Ok(g) => g,
        Err(e) => {
            eprintln!("len: {e}");
            return 1;
        }
    };

    let mut state = AppState::new(runtime, reload_overrides);
    let (bg_tx, mut bg_rx) = mpsc::unbounded_channel::<BgEvent>();
    let mut active_cancel: Option<watch::Sender<bool>> = None;

    // Kick off non-blocking startup health probe
    spawn_health_probe(state.runtime.config.base_url.clone(), bg_tx.clone(), false);

    let mut events = EventStream::new();
    let mut ticker = tokio::time::interval(Duration::from_millis(100));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut needs_redraw = true;

    loop {
        if needs_redraw {
            if let Err(e) = guard.terminal.draw(|f| render::draw(f, &mut state)) {
                drop(guard);
                eprintln!("len: render error: {e}");
                return 1;
            }
            needs_redraw = false;
        }

        if state.should_quit {
            if let Some(cancel) = active_cancel.take() {
                let _ = cancel.send(true);
            }
            break;
        }

        tokio::select! {
            _ = ticker.tick() => {
                if state.activity.is_busy() {
                    state.spinner_tick = state.spinner_tick.wrapping_add(1);
                    needs_redraw = true;
                } else if state.transient_hint.is_some() && state.active_hint().is_none() {
                    state.transient_hint = None;
                    needs_redraw = true;
                }
            }
            Some(bg) = bg_rx.recv() => {
                handle_bg_event(&mut state, bg, &mut active_cancel);
                needs_redraw = true;
            }
            maybe_ev = events.next() => {
                match maybe_ev {
                    Some(Ok(ev)) => {
                        handle_term_event(&mut state, ev, &bg_tx, &mut active_cancel);
                        needs_redraw = true;
                    }
                    Some(Err(_)) | None => {
                        state.should_quit = true;
                    }
                }
            }
        }
    }

    0
}

fn spawn_health_probe(base_url: String, tx: mpsc::UnboundedSender<BgEvent>, announce: bool) {
    tokio::spawn(async move {
        match BasaltClient::new(&base_url) {
            Ok(client) => match client.check_health().await {
                Ok(info) => {
                    let _ = tx.send(BgEvent::HealthOk { info, announce });
                }
                Err(err) => {
                    let _ = tx.send(BgEvent::HealthErr {
                        reason: err.to_string(),
                        announce,
                    });
                }
            },
            Err(err) => {
                let _ = tx.send(BgEvent::HealthErr {
                    reason: err,
                    announce,
                });
            }
        }
    });
}

fn handle_bg_event(
    state: &mut AppState,
    bg: BgEvent,
    active_cancel: &mut Option<watch::Sender<bool>>,
) {
    match bg {
        BgEvent::HealthOk { info, announce } => {
            let summary = format!(
                "status={} · model={} · loaded={} · max_context={}",
                info.status,
                info.model.as_deref().unwrap_or(&state.runtime.config.model),
                info.loaded,
                info.max_context.unwrap_or(state.max_context)
            );
            state.apply_health_ok(info);
            if announce {
                state.push_notice(NoticeKind::Info, "Basalt health", summary);
            }
        }
        BgEvent::HealthErr { reason, announce } => {
            state.apply_health_err(reason.clone());
            if announce {
                state.push_notice(NoticeKind::Error, "Basalt health check failed", reason);
            }
        }
        BgEvent::TurnEvent(ev) => match ev {
            TurnEvent::ModelLoading { percent } => {
                let started = match state.activity {
                    Activity::Idle => Instant::now(),
                    Activity::WaitingModel { started, .. }
                    | Activity::Prefilling { started, .. }
                    | Activity::Streaming { started }
                    | Activity::RunningTool { started, .. } => started,
                };
                state.activity = Activity::WaitingModel { percent, started };
            }
            TurnEvent::PromptProgress { processed, total } => {
                let started = match state.activity {
                    Activity::Idle => Instant::now(),
                    Activity::WaitingModel { started, .. }
                    | Activity::Prefilling { started, .. }
                    | Activity::Streaming { started }
                    | Activity::RunningTool { started, .. } => started,
                };
                state.activity = Activity::Prefilling {
                    processed,
                    total,
                    started,
                };
            }
            TurnEvent::ReasoningDelta(chunk) => {
                if !matches!(state.activity, Activity::Streaming { .. }) {
                    state.activity = Activity::Streaming {
                        started: Instant::now(),
                    };
                }
                state.append_reasoning(&chunk);
            }
            TurnEvent::ContentDelta(chunk) => {
                if !matches!(state.activity, Activity::Streaming { .. }) {
                    state.activity = Activity::Streaming {
                        started: Instant::now(),
                    };
                }
                state.append_content(&chunk);
            }
            TurnEvent::ToolCallStreaming { name } => {
                let started = match state.activity {
                    Activity::Idle => Instant::now(),
                    Activity::WaitingModel { started, .. }
                    | Activity::Prefilling { started, .. }
                    | Activity::Streaming { started }
                    | Activity::RunningTool { started, .. } => started,
                };
                state.activity = Activity::RunningTool { name, started };
            }
            TurnEvent::ToolStarted {
                call_id,
                name,
                args_summary,
            } => {
                state.on_tool_started(call_id, name, args_summary);
            }
            TurnEvent::ToolFinished(exec) => {
                state.on_tool_finished(exec);
            }
            TurnEvent::ContextTrimmed {
                dropped_turns,
                dropped_messages,
            } => {
                state.set_hint(format!(
                    "Trimmed {dropped_turns} older turn(s) ({dropped_messages} msgs) for context headroom"
                ));
            }
            TurnEvent::RoundNotice(msg) => {
                state.set_hint(msg);
            }
        },
        BgEvent::TurnFinished { session, result } => {
            *active_cancel = None;
            state.session = Some(session);
            match result {
                Ok(turn) => {
                    state.finish_assistant_ok(turn.metrics);
                    // Refresh ready state if previously offline
                    state.health = state::HealthStatus::Ready {
                        model: state.runtime.config.model.clone(),
                        max_context: state.max_context,
                    };
                }
                Err(SessionError::Api(ApiError::Cancelled)) => {
                    state.finish_assistant_cancelled();
                    state.set_hint("Cancelled generation");
                }
                Err(err) => {
                    if matches!(err, SessionError::Api(ApiError::Unreachable { .. })) {
                        state.apply_health_err(err.to_string());
                    }
                    state.finish_assistant_error(err.to_string());
                }
            }
        }
    }
}

fn handle_term_event(
    state: &mut AppState,
    ev: Event,
    bg_tx: &mpsc::UnboundedSender<BgEvent>,
    active_cancel: &mut Option<watch::Sender<bool>>,
) {
    match ev {
        Event::Resize(_, _) => {}
        Event::Paste(text) => {
            if state.overlay == Overlay::None {
                state.composer.insert_str(&text);
            }
        }
        Event::Mouse(m) => match m.kind {
            MouseEventKind::ScrollUp => state.scroll_up(3),
            MouseEventKind::ScrollDown => state.scroll_down(3),
            _ => {}
        },
        Event::Key(key) if key.kind == KeyEventKind::Press || key.kind == KeyEventKind::Repeat => {
            handle_key(state, key, bg_tx, active_cancel);
        }
        _ => {}
    }
}

fn handle_key(
    state: &mut AppState,
    key: KeyEvent,
    bg_tx: &mpsc::UnboundedSender<BgEvent>,
    active_cancel: &mut Option<watch::Sender<bool>>,
) {
    // Modal overlay keys take precedence
    if state.overlay != Overlay::None {
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter | KeyCode::F(1) => {
                state.overlay = Overlay::None;
            }
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                state.overlay = Overlay::None;
            }
            _ => {}
        }
        return;
    }

    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let alt = key.modifiers.contains(KeyModifiers::ALT);
    let shift = key.modifiers.contains(KeyModifiers::SHIFT);

    match key.code {
        KeyCode::Esc => {
            if let Some(cancel) = active_cancel.as_ref() {
                let _ = cancel.send(true);
                state.set_hint("Stopping generation…");
            }
        }
        KeyCode::Char('c') if ctrl => {
            if let Some(cancel) = active_cancel.as_ref() {
                let _ = cancel.send(true);
                state.set_hint("Cancelling…");
            } else if !state.composer.is_empty() {
                state.composer.clear();
                state.set_hint("Cleared input (Ctrl+C or Ctrl+D again to exit)");
            } else {
                state.should_quit = true;
            }
        }
        KeyCode::Char('d') if ctrl => {
            if !state.activity.is_busy() && state.composer.is_empty() {
                state.should_quit = true;
            } else if !state.composer.is_empty() {
                state.composer.delete_forward();
            }
        }
        KeyCode::Char('t') if ctrl => {
            state.show_thinking = !state.show_thinking;
            state.set_hint(if state.show_thinking {
                "Reasoning display: shown"
            } else {
                "Reasoning display: folded"
            });
        }
        KeyCode::Char('e') if ctrl && state.composer.is_empty() => {
            state.expand_tools = !state.expand_tools;
            state.set_hint(if state.expand_tools {
                "Tool details: expanded"
            } else {
                "Tool details: compact"
            });
        }
        KeyCode::Char('o') if ctrl => {
            state.expand_tools = !state.expand_tools;
            state.set_hint(if state.expand_tools {
                "Tool details: expanded"
            } else {
                "Tool details: compact"
            });
        }
        KeyCode::Char('r') if ctrl => {
            let level = state.cycle_reasoning();
            state.set_hint(format!("Reasoning effort -> {level}"));
        }
        KeyCode::Char('l') if ctrl => {
            start_new_conversation(state, bg_tx);
        }
        KeyCode::F(1) => {
            state.overlay = Overlay::Help;
        }
        KeyCode::PageUp => state.scroll_up(state.last_viewport_height.saturating_sub(2).max(4)),
        KeyCode::PageDown => state.scroll_down(state.last_viewport_height.saturating_sub(2).max(4)),
        KeyCode::Up if alt => state.scroll_up(2),
        KeyCode::Down if alt => state.scroll_down(2),
        KeyCode::End if ctrl || state.composer.is_empty() => state.scroll_to_bottom(),
        KeyCode::Enter if shift || alt => state.composer.insert_newline(),
        KeyCode::Char('j') if ctrl => state.composer.insert_newline(),
        KeyCode::Enter => {
            let text = state.composer.take_and_record_history();
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return;
            }
            if trimmed.starts_with('/') {
                run_slash_command(state, trimmed, bg_tx);
                return;
            }
            if state.activity.is_busy() {
                // Restore text if a turn is already running
                state.composer.set_text(&text);
                state.set_hint("Wait for current reply or press Esc to stop");
                return;
            }
            dispatch_prompt(state, trimmed.to_string(), bg_tx, active_cancel);
        }
        KeyCode::Backspace => state.composer.backspace(),
        KeyCode::Delete => state.composer.delete_forward(),
        KeyCode::Left => state.composer.move_left(),
        KeyCode::Right => state.composer.move_right(),
        KeyCode::Home => state.composer.move_home(),
        KeyCode::End => state.composer.move_end(),
        KeyCode::Up => state.composer.move_up_or_history(),
        KeyCode::Down => state.composer.move_down_or_history(),
        KeyCode::Char('a') if ctrl => state.composer.move_home(),
        KeyCode::Char('e') if ctrl => state.composer.move_end(),
        KeyCode::Char('k') if ctrl => state.composer.kill_to_end(),
        KeyCode::Char('u') if ctrl => state.composer.kill_to_start(),
        KeyCode::Char('w') if ctrl => state.composer.delete_word_backward(),
        KeyCode::Char(ch) if !ctrl && !alt => state.composer.insert_char(ch),
        _ => {}
    }
}

fn dispatch_prompt(
    state: &mut AppState,
    prompt: String,
    bg_tx: &mpsc::UnboundedSender<BgEvent>,
    active_cancel: &mut Option<watch::Sender<bool>>,
) {
    let Some(mut session) = state.session.take() else {
        state.set_hint("Session busy");
        return;
    };
    let client = match BasaltClient::new(&state.runtime.config.base_url) {
        Ok(c) => c,
        Err(e) => {
            state.session = Some(session);
            state.push_notice(NoticeKind::Error, "Invalid endpoint", e);
            return;
        }
    };

    state.begin_assistant_entry(prompt.clone());
    let cfg = state.runtime.config.clone();
    let tools = ToolRegistry::new(state.runtime.workspace.clone(), cfg.tools.clone());
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    *active_cancel = Some(cancel_tx);
    let tx = bg_tx.clone();

    tokio::spawn(async move {
        let ev_tx = tx.clone();
        let result = session
            .run_turn(
                &client,
                &cfg,
                &tools,
                prompt,
                |ev| {
                    let _ = ev_tx.send(BgEvent::TurnEvent(ev));
                },
                &mut cancel_rx,
            )
            .await;
        let _ = tx.send(BgEvent::TurnFinished { session, result });
    });
}

fn run_slash_command(state: &mut AppState, cmd_line: &str, bg_tx: &mpsc::UnboundedSender<BgEvent>) {
    let mut parts = cmd_line.split_whitespace();
    let cmd = parts.next().unwrap_or("");
    let arg = parts.next();

    match cmd {
        "/help" | "/?" => {
            state.overlay = Overlay::Help;
        }
        "/settings" | "/config" => {
            state.overlay = Overlay::Settings;
        }
        "/new" | "/clear" => {
            start_new_conversation(state, bg_tx);
        }
        "/health" => {
            state.set_hint("Probing local Basalt /health…");
            spawn_health_probe(state.runtime.config.base_url.clone(), bg_tx.clone(), true);
        }
        "/thinking" => {
            state.show_thinking = !state.show_thinking;
            state.set_hint(if state.show_thinking {
                "Reasoning display: shown"
            } else {
                "Reasoning display: folded"
            });
        }
        "/tools" => {
            if state.activity.is_busy() {
                state.set_hint("Cannot toggle tools while streaming");
                return;
            }
            state.runtime.config.tools.enabled = !state.runtime.config.tools.enabled;
            let status = if state.runtime.config.tools.enabled {
                "enabled (list_dir, read_file, search_text)"
            } else {
                "disabled"
            };
            state.push_notice(
                NoticeKind::Info,
                "Workspace tools",
                format!("Tools {status}."),
            );
        }
        "/reasoning" => match arg {
            Some(level) => {
                let lower = level.to_ascii_lowercase();
                if matches!(lower.as_str(), "off" | "low" | "medium" | "high" | "xhigh") {
                    state.runtime.config.generation.reasoning_effort = Some(lower.clone());
                    state.set_hint(format!("Reasoning effort set to {lower}"));
                } else {
                    state.push_notice(
                        NoticeKind::Warning,
                        "Invalid reasoning level",
                        format!("Use one of: off, low, medium, high, xhigh (got '{level}')."),
                    );
                }
            }
            None => {
                let level = state.cycle_reasoning();
                state.set_hint(format!("Reasoning effort -> {level}"));
            }
        },
        "/quit" | "/exit" => {
            state.should_quit = true;
        }
        other => {
            state.push_notice(
                NoticeKind::Warning,
                "Unknown command",
                format!(
                    "Unrecognized command '{other}'. Available: /help, /settings, /new, /health, /thinking, /tools, /reasoning, /quit"
                ),
            );
        }
    }
}

fn start_new_conversation(state: &mut AppState, bg_tx: &mpsc::UnboundedSender<BgEvent>) {
    if state.activity.is_busy() {
        state.set_hint("Press Esc to cancel active turn before starting /new");
        return;
    }
    match state
        .runtime
        .reload_for_new_conversation(&state.reload_overrides)
    {
        Ok(reloaded) => {
            let max_ctx = state
                .max_context
                .max(reloaded.config.context.fallback_max_context);
            state.show_thinking = reloaded.config.ui.show_thinking;
            state.expand_tools = reloaded.config.ui.expand_tools;
            if let Some(sess) = &mut state.session {
                sess.reset(reloaded.system_prompt.clone(), max_ctx);
            }
            state.runtime = reloaded;
            state.transcript.clear();
            state.scroll_from_bottom = 0;
            state.last_prompt_tokens = 0;
            state.set_hint("Started fresh conversation (reloaded config.toml & system.md)");
            spawn_health_probe(state.runtime.config.base_url.clone(), bg_tx.clone(), false);
        }
        Err(err) => {
            state.push_notice(
                NoticeKind::Error,
                "Config reload failed",
                format!("{err}\nPrevious settings remain active."),
            );
        }
    }
}

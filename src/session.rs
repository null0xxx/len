use std::fmt;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::api::{ApiError, ApiMessage, BasaltClient, StreamDelta, Timings, UsageStats};
use crate::config::{Config, ContextPolicy};
use crate::tools::{ToolExecution, ToolRegistry};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TurnMetrics {
    pub rounds: usize,
    pub prompt_tokens: u32,
    pub cached_tokens: u32,
    pub completion_tokens: u32,
    pub total_prompt_tokens_all_rounds: u32,
    pub total_cached_tokens_all_rounds: u32,
    pub total_completion_tokens_all_rounds: u32,
    pub tok_per_sec: Option<f64>,
    pub wall_ms: u64,
    pub max_context: u32,
}

#[derive(Debug, Clone)]
pub struct TurnResult {
    pub reply: String,
    pub reasoning: String,
    pub finish_reason: String,
    pub tool_executions: Vec<ToolExecution>,
    pub metrics: TurnMetrics,
    pub trimmed_turns: usize,
}

#[derive(Debug, Clone)]
pub enum TurnEvent {
    ModelLoading {
        percent: Option<f64>,
    },
    ContextTrimmed {
        dropped_turns: usize,
        dropped_messages: usize,
    },
    PromptProgress {
        processed: u32,
        total: u32,
    },
    ReasoningDelta(String),
    ContentDelta(String),
    ToolCallStreaming {
        name: String,
    },
    ToolStarted {
        call_id: String,
        name: String,
        args_summary: String,
    },
    ToolFinished(ToolExecution),
    RoundNotice(String),
}

#[derive(Debug, Clone)]
pub enum SessionError {
    Api(ApiError),
    ContextLimitExceeded {
        estimated_tokens: u32,
        max_context: u32,
        reserve_tokens: u32,
    },
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api(e) => write!(f, "{e}"),
            Self::ContextLimitExceeded {
                estimated_tokens,
                max_context,
                reserve_tokens,
            } => write!(
                f,
                "context limit exceeded (estimated ~{estimated_tokens} prompt tokens + {reserve_tokens} reserve > {max_context} max_context). Start a fresh session with /new or switch context.policy = \"trim\"."
            ),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<ApiError> for SessionError {
    fn from(value: ApiError) -> Self {
        Self::Api(value)
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub system_prompt: String,
    pub messages: Vec<ApiMessage>,
    pub max_context: u32,
    pub last_prompt_tokens: u32,
    pub cumulative_prompt_tokens: u64,
    pub cumulative_cached_tokens: u64,
    pub cumulative_completion_tokens: u64,
    pub last_tok_per_sec: Option<f64>,
    calibrated_msg_count: usize,
    calibrated_prompt_tokens: u32,
}

impl Session {
    pub fn new(system_prompt: String, fallback_max_context: u32) -> Self {
        Self {
            system_prompt,
            messages: Vec::new(),
            max_context: fallback_max_context,
            last_prompt_tokens: 0,
            cumulative_prompt_tokens: 0,
            cumulative_cached_tokens: 0,
            cumulative_completion_tokens: 0,
            last_tok_per_sec: None,
            calibrated_msg_count: 0,
            calibrated_prompt_tokens: 0,
        }
    }

    pub fn reset(&mut self, system_prompt: String, max_context: u32) {
        self.system_prompt = system_prompt;
        self.messages.clear();
        self.max_context = max_context;
        self.last_prompt_tokens = 0;
        self.cumulative_prompt_tokens = 0;
        self.cumulative_cached_tokens = 0;
        self.cumulative_completion_tokens = 0;
        self.last_tok_per_sec = None;
        self.calibrated_msg_count = 0;
        self.calibrated_prompt_tokens = 0;
    }

    pub fn update_max_context(&mut self, max_context: u32) {
        if max_context >= 1024 {
            self.max_context = max_context;
        }
    }

    /// Estimate current prompt tokens using the latest exact API count plus any messages added since.
    pub fn estimate_prompt_tokens(&self, tools_enabled: bool) -> u32 {
        let base_overhead: u32 = if tools_enabled { 320 } else { 32 };
        if self.calibrated_msg_count > 0 && self.calibrated_msg_count <= self.messages.len() {
            let delta: u32 = self.messages[self.calibrated_msg_count..]
                .iter()
                .map(estimate_message_tokens)
                .sum();
            self.calibrated_prompt_tokens.saturating_add(delta)
        } else {
            let sys = estimate_text_tokens(&self.system_prompt);
            let body: u32 = self.messages.iter().map(estimate_message_tokens).sum();
            base_overhead.saturating_add(sys).saturating_add(body)
        }
    }

    /// Enforce bounded context retention without ever splitting an assistant tool_call
    /// from its corresponding `role=tool` results or dropping the latest user turn.
    pub fn enforce_context_budget(
        &mut self,
        policy: ContextPolicy,
        reserve_tokens: u32,
        tools_enabled: bool,
    ) -> Result<(usize, usize), SessionError> {
        let reserve = reserve_tokens.min(self.max_context / 2);
        let budget = self.max_context.saturating_sub(reserve);
        let est = self.estimate_prompt_tokens(tools_enabled);
        if est <= budget {
            return Ok((0, 0));
        }

        if policy == ContextPolicy::Error {
            return Err(SessionError::ContextLimitExceeded {
                estimated_tokens: est,
                max_context: self.max_context,
                reserve_tokens: reserve,
            });
        }

        let mut dropped_turns = 0usize;
        let mut dropped_messages = 0usize;

        while self.estimate_prompt_tokens(tools_enabled) > budget {
            let groups = turn_group_ranges(&self.messages);
            // Keep at least the latest turn group intact.
            if groups.len() <= 1 {
                let remaining = self.estimate_prompt_tokens(tools_enabled);
                return Err(SessionError::ContextLimitExceeded {
                    estimated_tokens: remaining,
                    max_context: self.max_context,
                    reserve_tokens: reserve,
                });
            }
            let (start, end) = groups[0];
            let count = end - start;
            self.messages.drain(start..end);
            dropped_turns += 1;
            dropped_messages += count;
            // Reset calibration since prefix changed
            self.calibrated_msg_count = 0;
            self.calibrated_prompt_tokens = 0;
        }

        Ok((dropped_turns, dropped_messages))
    }

    fn build_wire_messages(&self) -> Vec<ApiMessage> {
        let mut wire = Vec::with_capacity(self.messages.len() + 1);
        if !self.system_prompt.trim().is_empty() {
            wire.push(ApiMessage::system(self.system_prompt.clone()));
        }
        wire.extend(self.messages.iter().cloned());
        wire
    }

    pub async fn run_turn<F>(
        &mut self,
        client: &BasaltClient,
        cfg: &Config,
        tools: &ToolRegistry,
        user_input: String,
        mut on_event: F,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<TurnResult, SessionError>
    where
        F: FnMut(TurnEvent),
    {
        let turn_started = Instant::now();

        // Probe health / wait gracefully if Basalt is performing first load
        let health = client
            .ensure_ready(
                |percent| on_event(TurnEvent::ModelLoading { percent }),
                cancel_rx,
            )
            .await?;
        if let Some(mc) = health.max_context {
            self.update_max_context(mc);
        }

        // Snapshot message length so cancellation/error before completion leaves history strictly valid
        let checkpoint_len = self.messages.len();
        self.messages.push(ApiMessage::user(user_input));

        let mut total_trimmed_turns = 0usize;
        let mut all_tool_execs = Vec::new();
        let mut aggregated_reasoning = String::new();
        let mut final_reply = String::new();
        let mut final_finish_reason = "stop".to_string();

        let mut metrics = TurnMetrics {
            max_context: self.max_context,
            ..Default::default()
        };

        let tool_schemas = if cfg.tools.enabled {
            Some(tools.openai_schemas())
        } else {
            None
        };

        let max_rounds = cfg.tools.max_rounds.max(1);
        let mut last_round_timings: Option<Timings> = None;
        let mut last_round_usage = UsageStats::default();

        for round in 1..=max_rounds {
            let (dt, dm) = match self.enforce_context_budget(
                cfg.context.policy,
                cfg.context.reserve_tokens,
                tool_schemas.is_some(),
            ) {
                Ok(v) => v,
                Err(e) => {
                    self.messages
                        .truncate(checkpoint_len.min(self.messages.len()));
                    return Err(e);
                }
            };
            if dt > 0 {
                total_trimmed_turns += dt;
                on_event(TurnEvent::ContextTrimmed {
                    dropped_turns: dt,
                    dropped_messages: dm,
                });
            }

            let wire_messages = self.build_wire_messages();
            let outcome = match client
                .chat_completion(
                    cfg,
                    &wire_messages,
                    tool_schemas.as_deref(),
                    |delta| match delta {
                        StreamDelta::PromptProgress { processed, total } => {
                            on_event(TurnEvent::PromptProgress { processed, total });
                        }
                        StreamDelta::Reasoning(s) => on_event(TurnEvent::ReasoningDelta(s)),
                        StreamDelta::Content(s) => on_event(TurnEvent::ContentDelta(s)),
                        StreamDelta::ToolCallStarted { name } => {
                            on_event(TurnEvent::ToolCallStreaming { name });
                        }
                    },
                    cancel_rx,
                )
                .await
            {
                Ok(o) => o,
                Err(err) => {
                    // Roll back incomplete turn if no valid assistant final message was committed
                    self.messages
                        .truncate(checkpoint_len.min(self.messages.len()));
                    return Err(SessionError::Api(err));
                }
            };

            metrics.rounds = round;
            last_round_usage = outcome.usage.clone();
            last_round_timings = outcome.timings.clone();
            metrics.total_prompt_tokens_all_rounds = metrics
                .total_prompt_tokens_all_rounds
                .saturating_add(outcome.usage.prompt_tokens);
            metrics.total_cached_tokens_all_rounds = metrics
                .total_cached_tokens_all_rounds
                .saturating_add(outcome.usage.cached_tokens);
            metrics.total_completion_tokens_all_rounds = metrics
                .total_completion_tokens_all_rounds
                .saturating_add(outcome.usage.completion_tokens);

            self.last_prompt_tokens = outcome.usage.prompt_tokens;
            self.calibrated_msg_count = self.messages.len();
            self.calibrated_prompt_tokens = outcome.usage.prompt_tokens;
            self.cumulative_prompt_tokens += outcome.usage.prompt_tokens as u64;
            self.cumulative_cached_tokens += outcome.usage.cached_tokens as u64;
            self.cumulative_completion_tokens += outcome.usage.completion_tokens as u64;

            if !outcome.reasoning_content.is_empty() {
                if !aggregated_reasoning.is_empty() {
                    aggregated_reasoning.push_str("\n\n");
                }
                aggregated_reasoning.push_str(&outcome.reasoning_content);
            }

            if !outcome.tool_calls.is_empty() && cfg.tools.enabled {
                let assistant_content = if outcome.content.is_empty() {
                    None
                } else {
                    Some(outcome.content.clone())
                };
                self.messages.push(ApiMessage::assistant(
                    assistant_content,
                    if outcome.reasoning_content.is_empty() {
                        None
                    } else {
                        Some(outcome.reasoning_content.clone())
                    },
                    Some(outcome.tool_calls.clone()),
                ));

                for tc in &outcome.tool_calls {
                    if *cancel_rx.borrow() {
                        self.messages
                            .truncate(checkpoint_len.min(self.messages.len()));
                        return Err(SessionError::Api(ApiError::Cancelled));
                    }
                    let preview_args: String = tc.function.arguments.chars().take(64).collect();
                    on_event(TurnEvent::ToolStarted {
                        call_id: tc.id.clone(),
                        name: tc.function.name.clone(),
                        args_summary: preview_args,
                    });

                    let exec = tools.execute(&tc.id, &tc.function.name, &tc.function.arguments);
                    self.messages.push(ApiMessage::tool_result(
                        exec.call_id.clone(),
                        exec.name.clone(),
                        exec.output_for_api.clone(),
                    ));
                    on_event(TurnEvent::ToolFinished(exec.clone()));
                    all_tool_execs.push(exec);
                }

                if round == max_rounds {
                    // Conclude once without tools so the user still gets a clean summary
                    on_event(TurnEvent::RoundNotice(format!(
                        "Reached tool round limit ({max_rounds}); requesting final answer."
                    )));
                    let wire_final = self.build_wire_messages();
                    let final_out = client
                        .chat_completion(
                            cfg,
                            &wire_final,
                            None,
                            |delta| match delta {
                                StreamDelta::Reasoning(s) => on_event(TurnEvent::ReasoningDelta(s)),
                                StreamDelta::Content(s) => on_event(TurnEvent::ContentDelta(s)),
                                _ => {}
                            },
                            cancel_rx,
                        )
                        .await?;
                    metrics.rounds = round + 1;
                    last_round_usage = final_out.usage.clone();
                    last_round_timings = final_out.timings.clone();
                    metrics.total_prompt_tokens_all_rounds += final_out.usage.prompt_tokens;
                    metrics.total_cached_tokens_all_rounds += final_out.usage.cached_tokens;
                    metrics.total_completion_tokens_all_rounds += final_out.usage.completion_tokens;
                    self.last_prompt_tokens = final_out.usage.prompt_tokens;
                    self.cumulative_prompt_tokens += final_out.usage.prompt_tokens as u64;
                    self.cumulative_cached_tokens += final_out.usage.cached_tokens as u64;
                    self.cumulative_completion_tokens += final_out.usage.completion_tokens as u64;
                    final_reply = final_out.content.clone();
                    final_finish_reason = final_out.finish_reason.clone();
                    self.messages
                        .push(ApiMessage::assistant(Some(final_out.content), None, None));
                    break;
                }
                continue;
            }

            final_reply = outcome.content.clone();
            final_finish_reason = outcome.finish_reason.clone();
            self.messages
                .push(ApiMessage::assistant(Some(outcome.content), None, None));
            break;
        }

        let wall_ms = turn_started.elapsed().as_millis() as u64;
        let tok_per_sec = last_round_timings
            .as_ref()
            .and_then(|t| t.predicted_per_second)
            .or_else(|| {
                if wall_ms > 0 && last_round_usage.completion_tokens > 0 {
                    Some((last_round_usage.completion_tokens as f64) / ((wall_ms as f64) / 1000.0))
                } else {
                    None
                }
            });

        self.last_tok_per_sec = tok_per_sec;

        metrics.prompt_tokens = last_round_usage.prompt_tokens;
        metrics.cached_tokens = last_round_usage.cached_tokens;
        metrics.completion_tokens = last_round_usage.completion_tokens;
        metrics.tok_per_sec = tok_per_sec;
        metrics.wall_ms = wall_ms;

        Ok(TurnResult {
            reply: final_reply,
            reasoning: aggregated_reasoning,
            finish_reason: final_finish_reason,
            tool_executions: all_tool_execs,
            metrics,
            trimmed_turns: total_trimmed_turns,
        })
    }
}

/// Partition conversation messages into atomic turn groups (each beginning at a `user` message)
/// so trimming never separates an assistant tool_call from its tool result messages.
fn turn_group_ranges(messages: &[ApiMessage]) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut start: Option<usize> = None;
    for (idx, msg) in messages.iter().enumerate() {
        if msg.role == "user" {
            if let Some(s) = start {
                ranges.push((s, idx));
            }
            start = Some(idx);
        } else if start.is_none() {
            start = Some(idx);
        }
    }
    if let Some(s) = start {
        ranges.push((s, messages.len()));
    }
    ranges
}

fn estimate_text_tokens(text: &str) -> u32 {
    if text.is_empty() {
        return 0;
    }
    // Conservative estimate that accounts for multi-byte UTF-8 (e.g., Georgian takes ~1-2 tokens/char)
    let bytes = text.len() as u32;
    let chars = text.chars().count() as u32;
    (bytes / 3).max(chars / 2).max(1)
}

fn estimate_message_tokens(msg: &ApiMessage) -> u32 {
    let mut total = 8u32;
    if let Some(c) = &msg.content {
        total = total.saturating_add(estimate_text_tokens(c));
    }
    if let Some(r) = &msg.reasoning_content {
        total = total.saturating_add(estimate_text_tokens(r));
    }
    if let Some(tcs) = &msg.tool_calls {
        for tc in tcs {
            total = total.saturating_add(16);
            total = total.saturating_add(estimate_text_tokens(&tc.function.name));
            total = total.saturating_add(estimate_text_tokens(&tc.function.arguments));
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{ApiFunctionCall, ApiToolCall};

    #[test]
    fn context_trimming_drops_complete_tool_turn_groups_atomically() {
        let mut session = Session::new("sys".to_string(), 1024);
        // Turn 1 with a tool call + tool result + final assistant answer
        session.messages.push(ApiMessage::user("a".repeat(900)));
        session.messages.push(ApiMessage::assistant(
            None,
            None,
            Some(vec![ApiToolCall {
                id: "call_1".to_string(),
                kind: "function".to_string(),
                function: ApiFunctionCall {
                    name: "read_file".to_string(),
                    arguments: r#"{"path":"x.txt"}"#.to_string(),
                },
            }]),
        ));
        session.messages.push(ApiMessage::tool_result(
            "call_1",
            "read_file",
            "b".repeat(900),
        ));
        session
            .messages
            .push(ApiMessage::assistant(Some("done".to_string()), None, None));

        // Turn 2 (active small prompt)
        session.messages.push(ApiMessage::user("short question"));

        let (dropped_turns, dropped_msgs) = session
            .enforce_context_budget(ContextPolicy::Trim, 256, true)
            .expect("trimming should succeed");
        assert_eq!(dropped_turns, 1);
        assert_eq!(dropped_msgs, 4);
        assert_eq!(session.messages.len(), 1);
        assert_eq!(session.messages[0].role, "user");
        assert_eq!(
            session.messages[0].content.as_deref(),
            Some("short question")
        );
    }

    #[test]
    fn context_error_policy_refuses_overflow() {
        let mut session = Session::new("sys".to_string(), 1024);
        session.messages.push(ApiMessage::user("x".repeat(4000)));
        let res = session.enforce_context_budget(ContextPolicy::Error, 256, false);
        assert!(matches!(
            res,
            Err(SessionError::ContextLimitExceeded { .. })
        ));
    }

    #[tokio::test]
    async fn end_to_end_two_step_streamed_tool_calls_with_mock_basalt() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = std::env::temp_dir().join(format!("len-session-mock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("deep")).unwrap();
        std::fs::write(
            dir.join("index.txt"),
            "STEP1=KAZBEGI-101\nNEXT=deep/secret.txt\n",
        )
        .unwrap();
        std::fs::write(dir.join("deep/secret.txt"), "STEP2=SVANETI-202\n").unwrap();
        let canonical = std::fs::canonicalize(&dir).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let chat_turn = Arc::new(AtomicUsize::new(0));
        let health_calls = Arc::new(AtomicUsize::new(0));
        let captured_bodies = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));

        let server_turn = chat_turn.clone();
        let server_health = health_calls.clone();
        let server_bodies = captured_bodies.clone();

        let server = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 65536];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = req.lines().next().unwrap_or("");

                if first_line.starts_with("GET /health") {
                    let hc = server_health.fetch_add(1, Ordering::SeqCst);
                    let body = if hc == 0 {
                        r#"{"status":"loading","loaded":false,"loading":true,"percent":55.0,"max_context":131072,"model":"qwen4-uncensored"}"#
                    } else {
                        r#"{"status":"ok","loaded":true,"loading":false,"percent":null,"max_context":131072,"model":"qwen4-uncensored"}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if first_line.starts_with("POST /v1/chat/completions") {
                    if let Some((_, body)) = req.split_once("\r\n\r\n") {
                        server_bodies.lock().await.push(body.to_string());
                    }
                    let step = server_turn.fetch_add(1, Ordering::SeqCst);
                    let sse = match step {
                        0 => concat!(
                            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_step_1\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"\"}}]},\"finish_reason\":null}]}\n\n",
                            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"path\\\":\\\"index\"}}]},\"finish_reason\":null}]}\n\n",
                            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\".txt\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
                            "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"timings\":{\"predicted_per_second\":80.0}}\n\n",
                            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":210,\"completion_tokens\":14,\"total_tokens\":224,\"prompt_tokens_details\":{\"cached_tokens\":0}}}\n\n",
                            "data: [DONE]\n\n"
                        ),
                        1 => concat!(
                            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_step_2\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"deep/secret.txt\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
                            "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"timings\":{\"predicted_per_second\":85.0}}\n\n",
                            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":260,\"completion_tokens\":16,\"total_tokens\":276,\"prompt_tokens_details\":{\"cached_tokens\":200}}}\n\n",
                            "data: [DONE]\n\n"
                        ),
                        _ => concat!(
                            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"KAZBEGI-101 და SVANETI-202\"},\"finish_reason\":null}]}\n\n",
                            "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"timings\":{\"predicted_per_second\":90.0}}\n\n",
                            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":310,\"completion_tokens\":12,\"total_tokens\":322,\"prompt_tokens_details\":{\"cached_tokens\":250}}}\n\n",
                            "data: [DONE]\n\n"
                        ),
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        sse.len(),
                        sse
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    if step >= 2 {
                        break;
                    }
                }
            }
        });

        let mut cfg = Config::default();
        cfg.base_url = format!("http://{addr}/v1");
        let client = BasaltClient::new(&cfg.base_url).unwrap();
        let tools = ToolRegistry::new(canonical, cfg.tools.clone());
        let mut session = Session::new("Custom system prompt.".to_string(), 131_072);
        let (_tx, mut cancel_rx) = watch::channel(false);

        let mut saw_loading = false;
        let result = session
            .run_turn(
                &client,
                &cfg,
                &tools,
                "Read index.txt then follow NEXT.".to_string(),
                |ev| {
                    if matches!(ev, TurnEvent::ModelLoading { .. }) {
                        saw_loading = true;
                    }
                },
                &mut cancel_rx,
            )
            .await
            .expect("two-step tool loop should succeed");

        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(saw_loading, "first-load polling should emit ModelLoading");
        assert_eq!(result.tool_executions.len(), 2);
        assert_eq!(result.tool_executions[0].call_id, "call_step_1");
        assert!(result.tool_executions[0].ok);
        assert_eq!(result.tool_executions[1].call_id, "call_step_2");
        assert!(result.tool_executions[1].ok);
        assert_eq!(result.reply, "KAZBEGI-101 და SVANETI-202");
        assert_eq!(result.metrics.rounds, 3);
        assert_eq!(result.metrics.prompt_tokens, 310);
        assert_eq!(result.metrics.cached_tokens, 250);

        // Verify wire messages retained exact tool_call_ids and role=tool results
        let bodies = captured_bodies.lock().await;
        assert_eq!(bodies.len(), 3);
        assert!(bodies[1].contains("call_step_1"));
        assert!(bodies[1].contains("KAZBEGI-101"));
        assert!(bodies[2].contains("call_step_2"));
        assert!(bodies[2].contains("SVANETI-202"));
    }

    #[tokio::test]
    async fn unreachable_server_returns_clear_error() {
        let mut cfg = Config::default();
        cfg.base_url = "http://127.0.0.1:19997/v1".to_string();
        let client = BasaltClient::new(&cfg.base_url).unwrap();
        let tools = ToolRegistry::new(std::env::temp_dir(), cfg.tools.clone());
        let mut session = Session::new("sys".to_string(), 131_072);
        let (_tx, mut cancel_rx) = watch::channel(false);

        let err = session
            .run_turn(
                &client,
                &cfg,
                &tools,
                "hi".to_string(),
                |_| {},
                &mut cancel_rx,
            )
            .await
            .expect_err("closed loopback port should fail");
        assert!(matches!(
            err,
            SessionError::Api(ApiError::Unreachable { .. })
        ));
        assert!(err.to_string().contains("127.0.0.1:19997"));
    }
}

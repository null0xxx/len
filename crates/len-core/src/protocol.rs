use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::policy::{
    MAX_COMPLETION_BYTES, MAX_SSE_LINE_BYTES, MAX_TOOL_ARGS_BYTES, MAX_TOOL_CALLS_PER_ROUND,
    ThinkMode,
};
use crate::tools::canonicalize_tool_args;
use crate::transcript::UsageStats;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiFunctionCall {
    pub name: String,
    pub arguments: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiToolCall {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub function: ApiFunctionCall,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiMessage {
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<ApiToolCall>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl ApiMessage {
    #[must_use]
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: "system".to_string(),
            content: Some(content.into()),
            reasoning_content: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
        }
    }

    #[must_use]
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".to_string(),
            content: Some(content.into()),
            reasoning_content: None,
            tool_calls: None,
            tool_call_id: None,
            name: None,
        }
    }

    #[must_use]
    pub fn assistant(
        content: Option<String>,
        reasoning_content: Option<String>,
        tool_calls: Option<Vec<ApiToolCall>>,
    ) -> Self {
        Self {
            role: "assistant".to_string(),
            content,
            reasoning_content: reasoning_content.filter(|s| !s.is_empty()),
            tool_calls: tool_calls.filter(|v| !v.is_empty()),
            tool_call_id: None,
            name: None,
        }
    }

    #[must_use]
    pub fn tool_result(
        tool_call_id: impl Into<String>,
        name: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            role: "tool".to_string(),
            content: Some(content.into()),
            reasoning_content: None,
            tool_calls: None,
            tool_call_id: Some(tool_call_id.into()),
            name: Some(name.into()),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Timings {
    pub cache_n: Option<u32>,
    pub prompt_n: Option<u32>,
    pub prompt_ms: Option<f64>,
    pub prompt_per_second: Option<f64>,
    pub predicted_n: Option<u32>,
    pub predicted_ms: Option<f64>,
    pub predicted_per_second: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamDelta {
    PromptProgress { processed: u32, total: u32 },
    Reasoning(String),
    Content(String),
    ToolCallStarted { name: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompletionOutcome {
    pub content: String,
    pub reasoning_content: String,
    pub tool_calls: Vec<ApiToolCall>,
    pub finish_reason: String,
    pub usage: Option<UsageStats>,
    pub timings: Option<Timings>,
    pub wall_ms: u64,
}

impl CompletionOutcome {
    /// Law I.4: tool calls accumulated under `finish_reason == "length"` are NEVER executed.
    #[must_use]
    pub fn executable_tool_calls(&self) -> &[ApiToolCall] {
        if self.finish_reason == "length" {
            &[]
        } else {
            &self.tool_calls
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProviderError {
    LineTooLong {
        limit: usize,
    },
    CompletionTooLarge {
        bytes: usize,
        limit: usize,
    },
    PrematureEof,
    StreamError(String),
    DecodeError(String),
    ToolCallLimitExceeded {
        limit: usize,
    },
    ToolArgsTooLarge {
        limit: usize,
    },
    HttpStatus {
        status: u16,
        message: String,
        body: String,
    },
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LineTooLong { limit } => {
                write!(f, "SSE line exceeded maximum cap ({limit} bytes)")
            }
            Self::CompletionTooLarge { bytes, limit } => {
                write!(
                    f,
                    "completion payload ({bytes} bytes) exceeded maximum cap ({limit} bytes)"
                )
            }
            Self::PrematureEof => {
                write!(f, "stream ended prematurely without [DONE] terminator")
            }
            Self::StreamError(msg) => write!(f, "provider stream error: {msg}"),
            Self::DecodeError(msg) => write!(f, "failed to decode provider payload: {msg}"),
            Self::ToolCallLimitExceeded { limit } => {
                write!(f, "tool calls in round exceeded limit ({limit})")
            }
            Self::ToolArgsTooLarge { limit } => {
                write!(f, "tool call arguments exceeded limit ({limit} bytes)")
            }
            Self::HttpStatus {
                status, message, ..
            } => write!(f, "HTTP {status}: {message}"),
        }
    }
}

impl core::error::Error for ProviderError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Http400Kind {
    ContextOverflow {
        prompt_tokens: Option<u32>,
        max_context: Option<u32>,
        room: Option<u32>,
    },
    UnsupportedField {
        field: Option<String>,
        message: String,
    },
    BadRequest {
        message: String,
    },
}

/// Byte-buffered SSE line decoder enforcing `MAX_SSE_LINE_BYTES` (4 MiB) and
/// `MAX_COMPLETION_BYTES` (16 MiB), with lossy UTF-8 decoding after line assembly so
/// split multi-byte characters (e.g., 3-byte Georgian letters) decode accurately.
#[derive(Debug, Default)]
pub struct SseLineDecoder {
    buf: Vec<u8>,
    total_bytes: usize,
    max_line_bytes: usize,
    max_completion_bytes: usize,
}

impl SseLineDecoder {
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(MAX_SSE_LINE_BYTES, MAX_COMPLETION_BYTES)
    }

    #[must_use]
    pub fn with_limits(max_line_bytes: usize, max_completion_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            total_bytes: 0,
            max_line_bytes,
            max_completion_bytes,
        }
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<Vec<String>, ProviderError> {
        let next_total = self.total_bytes.saturating_add(bytes.len());
        if next_total > self.max_completion_bytes {
            return Err(ProviderError::CompletionTooLarge {
                bytes: next_total,
                limit: self.max_completion_bytes,
            });
        }
        self.total_bytes = next_total;

        let mut out = Vec::new();
        let mut cursor = 0usize;

        while let Some(rel_nl) = bytes[cursor..].iter().position(|&b| b == b'\n') {
            let segment = &bytes[cursor..cursor + rel_nl];
            let line_len = self.buf.len().saturating_add(segment.len());
            if line_len > self.max_line_bytes {
                return Err(ProviderError::LineTooLong {
                    limit: self.max_line_bytes,
                });
            }

            let mut raw_line = if self.buf.is_empty() {
                segment.to_vec()
            } else {
                let mut combined = core::mem::take(&mut self.buf);
                combined.extend_from_slice(segment);
                combined
            };
            if raw_line.ends_with(b"\r") {
                raw_line.pop();
            }
            let decoded = String::from_utf8_lossy(&raw_line).into_owned();
            out.push(decoded);
            cursor += rel_nl + 1;
        }

        let tail = &bytes[cursor..];
        if !tail.is_empty() {
            let pending_len = self.buf.len().saturating_add(tail.len());
            if pending_len > self.max_line_bytes {
                return Err(ProviderError::LineTooLong {
                    limit: self.max_line_bytes,
                });
            }
            self.buf.extend_from_slice(tail);
        }

        Ok(out)
    }

    pub fn finish(&mut self) -> Result<Vec<String>, ProviderError> {
        if self.buf.is_empty() {
            return Ok(Vec::new());
        }
        let mut rest = core::mem::take(&mut self.buf);
        if rest.ends_with(b"\r") {
            rest.pop();
        }
        Ok(vec![String::from_utf8_lossy(&rest).into_owned()])
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReasoningChannel {
    Unset,
    ReasoningContent,
    Reasoning,
    InlineThink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThinkState {
    AtStart,
    InThink,
    LatchedContent,
}

#[derive(Debug, Clone)]
pub struct ThinkOutput {
    pub reasoning: String,
    pub content: String,
}

/// Anchored `<think>` state machine:
/// - `Tagged`: opens ONLY at stream position 0 before visible content, holding back at most
///   `tag.len() - 1` bytes so split `<think>` / `</think>` tokens never leak.
/// - Ignores `</think>` inside fenced code blocks (`` ``` ``) or quoted strings (`"`, `'`, `` ` ``).
/// - Permanently latches to `Content` after real `</think>`.
#[derive(Debug, Clone)]
pub struct ThinkStateMachine {
    mode: ThinkMode,
    state: ThinkState,
    leading_ws: String,
    tag_prefix: String,
    think_buf: String,
    at_line_start: bool,
    leading_spaces: usize,
    in_fence: Option<usize>,
    in_inline_code: Option<usize>,
    in_double_quote: bool,
    in_single_quote: bool,
    escaped: bool,
    prev_alnum: bool,
    prev_newline: bool,
}

impl ThinkStateMachine {
    #[must_use]
    pub fn new(mode: ThinkMode) -> Self {
        let state = match mode {
            ThinkMode::Tagged => ThinkState::AtStart,
            ThinkMode::Prefilled => ThinkState::InThink,
            ThinkMode::Off => ThinkState::LatchedContent,
        };
        Self {
            mode,
            state,
            leading_ws: String::new(),
            tag_prefix: String::new(),
            think_buf: String::new(),
            at_line_start: true,
            leading_spaces: 0,
            in_fence: None,
            in_inline_code: None,
            in_double_quote: false,
            in_single_quote: false,
            escaped: false,
            prev_alnum: false,
            prev_newline: false,
        }
    }

    #[must_use]
    pub fn mode(&self) -> ThinkMode {
        self.mode
    }

    /// Disarm inline `<think>` parsing when a structured reasoning channel locks first.
    pub fn disarm(&mut self) -> ThinkOutput {
        let mut out = ThinkOutput {
            reasoning: String::new(),
            content: String::new(),
        };
        match self.state {
            ThinkState::AtStart => {
                if !self.leading_ws.is_empty() {
                    out.content.push_str(&core::mem::take(&mut self.leading_ws));
                }
                if !self.tag_prefix.is_empty() {
                    out.content.push_str(&core::mem::take(&mut self.tag_prefix));
                }
            }
            ThinkState::InThink => {
                if !self.think_buf.is_empty() {
                    out.reasoning
                        .push_str(&core::mem::take(&mut self.think_buf));
                }
            }
            ThinkState::LatchedContent => {}
        }
        self.state = ThinkState::LatchedContent;
        out
    }

    pub fn push(&mut self, chunk: &str) -> ThinkOutput {
        let mut out = ThinkOutput {
            reasoning: String::new(),
            content: String::new(),
        };
        if chunk.is_empty() {
            return out;
        }
        self.feed_slice(chunk, &mut out);
        out
    }

    pub fn finish(&mut self) -> ThinkOutput {
        let mut out = ThinkOutput {
            reasoning: String::new(),
            content: String::new(),
        };
        match self.state {
            ThinkState::AtStart => {
                out.content.push_str(&core::mem::take(&mut self.leading_ws));
                out.content.push_str(&core::mem::take(&mut self.tag_prefix));
                self.state = ThinkState::LatchedContent;
            }
            ThinkState::InThink => {
                if !self.think_buf.is_empty() {
                    let rem = core::mem::take(&mut self.think_buf);
                    if !self.in_fence.is_some()
                        && !self.in_double_quote
                        && !self.in_single_quote
                        && self.in_inline_code.is_none()
                        && rem == "</think>"
                    {
                        self.state = ThinkState::LatchedContent;
                    } else {
                        out.reasoning.push_str(&rem);
                    }
                }
            }
            ThinkState::LatchedContent => {}
        }
        out
    }

    fn feed_slice(&mut self, slice: &str, out: &mut ThinkOutput) {
        match self.state {
            ThinkState::LatchedContent => {
                out.content.push_str(slice);
            }
            ThinkState::AtStart => {
                let mut rest_offset = 0usize;
                for (idx, ch) in slice.char_indices() {
                    if self.tag_prefix.is_empty() {
                        if ch == '<' {
                            self.tag_prefix.push('<');
                        } else if ch.is_ascii_whitespace() && self.leading_ws.len() < 32 {
                            self.leading_ws.push(ch);
                        } else {
                            out.content.push_str(&core::mem::take(&mut self.leading_ws));
                            out.content.push_str(&slice[idx..]);
                            self.state = ThinkState::LatchedContent;
                            return;
                        }
                    } else {
                        self.tag_prefix.push(ch);
                        if self.tag_prefix == "<think>" {
                            self.leading_ws.clear();
                            self.tag_prefix.clear();
                            self.state = ThinkState::InThink;
                            rest_offset = idx + ch.len_utf8();
                            break;
                        } else if !"<think>".starts_with(&self.tag_prefix) {
                            out.content.push_str(&core::mem::take(&mut self.leading_ws));
                            out.content.push_str(&core::mem::take(&mut self.tag_prefix));
                            out.content.push_str(&slice[idx + ch.len_utf8()..]);
                            self.state = ThinkState::LatchedContent;
                            return;
                        }
                    }
                }
                if self.state == ThinkState::InThink && rest_offset < slice.len() {
                    self.feed_in_think(&slice[rest_offset..], out);
                }
            }
            ThinkState::InThink => {
                self.feed_in_think(slice, out);
            }
        }
    }

    fn feed_in_think(&mut self, slice: &str, out: &mut ThinkOutput) {
        const CLOSE_TAG: &str = "</think>";

        self.think_buf.push_str(slice);
        let buf = core::mem::take(&mut self.think_buf);
        let mut i = 0usize;

        while i < buf.len() {
            let tail = &buf[i..];

            if !self.escaped && tail.starts_with(CLOSE_TAG) {
                let protected = self.in_fence.is_some()
                    || self.in_double_quote
                    || self.in_single_quote
                    || self.in_inline_code.is_some();
                if !protected {
                    out.reasoning.push_str(&buf[..i]);
                    self.state = ThinkState::LatchedContent;
                    let after = &buf[i + CLOSE_TAG.len()..];
                    out.content.push_str(after);
                    return;
                }
                for ch in CLOSE_TAG.chars() {
                    self.advance_syntax_state(ch);
                }
                i += CLOSE_TAG.len();
                continue;
            }

            if !self.escaped && CLOSE_TAG.starts_with(tail) {
                // Hold back prefix of `</think>` (<= tag.len() - 1 = 7 bytes).
                out.reasoning.push_str(&buf[..i]);
                self.think_buf = tail.to_string();
                return;
            }

            // Hold back trailing backticks (up to 16) at end of buffer so split ``` fences or inline code runs are evaluated atomically.
            if tail.bytes().all(|b| b == b'`') && tail.len() < 16 {
                out.reasoning.push_str(&buf[..i]);
                self.think_buf = tail.to_string();
                return;
            }

            // Hold back a single trailing backslash inside quotes so \" or \' split across chunks stays escaped.
            if (self.in_double_quote || self.in_single_quote) && tail == "\\" {
                out.reasoning.push_str(&buf[..i]);
                self.think_buf = tail.to_string();
                return;
            }

            let Some(ch) = tail.chars().next() else {
                break;
            };

            if ch == '`' && !self.escaped && !self.in_double_quote && !self.in_single_quote {
                let run = tail.bytes().take_while(|&b| b == b'`').count();
                if self.in_fence.is_none()
                    && self.in_inline_code.is_none()
                    && self.at_line_start
                    && self.leading_spaces <= 3
                    && run >= 3
                {
                    self.in_fence = Some(run);
                    self.at_line_start = false;
                    self.prev_alnum = false;
                    self.prev_newline = false;
                    i += run;
                    continue;
                }
                if let Some(fence_ticks) = self.in_fence {
                    if self.at_line_start && self.leading_spaces <= 3 && run >= fence_ticks {
                        self.in_fence = None;
                        self.at_line_start = false;
                        self.prev_alnum = false;
                        self.prev_newline = false;
                        i += run;
                        continue;
                    }
                } else if let Some(inline_ticks) = self.in_inline_code {
                    if run == inline_ticks {
                        self.in_inline_code = None;
                    }
                    self.at_line_start = false;
                    self.prev_alnum = false;
                    self.prev_newline = false;
                    i += run;
                    continue;
                } else {
                    self.in_inline_code = Some(run);
                    self.at_line_start = false;
                    self.prev_alnum = false;
                    self.prev_newline = false;
                    i += run;
                    continue;
                }
            }

            self.advance_syntax_state(ch);
            i += ch.len_utf8();
        }

        out.reasoning.push_str(&buf[..i]);
    }

    fn advance_syntax_state(&mut self, ch: char) {
        if ch == '\n' {
            if self.prev_newline {
                // Blank line resets unclosed inline quotes / inline code spans.
                self.in_double_quote = false;
                self.in_inline_code = None;
            }
            self.in_single_quote = false;
            self.escaped = false;
            self.at_line_start = true;
            self.leading_spaces = 0;
            self.prev_newline = true;
            self.prev_alnum = false;
            return;
        }

        self.prev_newline = false;
        if self.at_line_start && ch == ' ' && self.leading_spaces < 4 {
            self.leading_spaces += 1;
        } else if ch != '\r' {
            self.at_line_start = false;
        }

        if self.in_fence.is_some() || self.in_inline_code.is_some() {
            self.prev_alnum = ch.is_alphanumeric();
            return;
        }

        if self.in_double_quote {
            if self.escaped {
                self.escaped = false;
            } else if ch == '\\' {
                self.escaped = true;
            } else if ch == '"' {
                self.in_double_quote = false;
            }
            self.prev_alnum = ch.is_alphanumeric();
            return;
        }

        if self.in_single_quote {
            if self.escaped {
                self.escaped = false;
            } else if ch == '\\' {
                self.escaped = true;
            } else if ch == '\'' {
                self.in_single_quote = false;
            }
            self.prev_alnum = ch.is_alphanumeric();
            return;
        }

        if ch == '"' {
            self.in_double_quote = true;
        } else if ch == '\'' && !self.prev_alnum {
            self.in_single_quote = true;
        }
        self.prev_alnum = ch.is_alphanumeric();
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct JsonDepthTracker {
    started: bool,
    depth: usize,
    in_string: bool,
    escaped: bool,
    closed: bool,
    trailing_non_ws: bool,
}

impl JsonDepthTracker {
    fn reset(&mut self) {
        *self = Self::default();
    }

    fn feed_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.in_string {
                if self.escaped {
                    self.escaped = false;
                } else if b == b'\\' {
                    self.escaped = true;
                } else if b == b'"' {
                    self.in_string = false;
                }
                continue;
            }

            if !self.started {
                if b.is_ascii_whitespace() {
                    continue;
                }
                self.started = true;
                if b == b'{' || b == b'[' {
                    self.depth = 1;
                } else {
                    self.trailing_non_ws = true;
                }
                continue;
            }

            if self.closed {
                if !b.is_ascii_whitespace() {
                    self.trailing_non_ws = true;
                }
                continue;
            }

            if self.depth > 0 {
                match b {
                    b'"' => self.in_string = true,
                    b'{' | b'[' => self.depth = self.depth.saturating_add(1),
                    b'}' | b']' => {
                        self.depth -= 1;
                        if self.depth == 0 {
                            self.closed = true;
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    const fn is_complete(self) -> bool {
        self.closed && !self.trailing_non_ws
    }
}

#[derive(Debug, Default)]
struct PartialToolCall {
    id: Option<String>,
    kind: String,
    name: String,
    arguments: String,
    announced: bool,
}

#[derive(Debug)]
pub struct StreamAccumulator {
    session_seq: u64,
    max_tool_calls: usize,
    max_tool_args_bytes: usize,
    max_pending_sse_bytes: usize,
    max_completion_bytes: usize,
    total_sse_bytes: usize,
    content: String,
    reasoning: String,
    reasoning_channel: ReasoningChannel,
    think: ThinkStateMachine,
    tool_calls: BTreeMap<usize, PartialToolCall>,
    last_tool_index: Option<usize>,
    pending_sse_data: String,
    json_tracker: JsonDepthTracker,
    finish_reason: Option<String>,
    usage: Option<UsageStats>,
    timings: Option<Timings>,
    pub done: bool,
}

impl Default for StreamAccumulator {
    fn default() -> Self {
        Self::new(0, ThinkMode::Tagged)
    }
}

impl StreamAccumulator {
    /// Create a stream accumulator using a monotonic per-request/session `session_seq`
    /// (e.g., `op_id.as_u64()`) so synthesized tool call IDs do not collide across requests.
    #[must_use]
    pub fn new(session_seq: u64, think_mode: ThinkMode) -> Self {
        Self::with_limits(
            session_seq,
            think_mode,
            MAX_TOOL_CALLS_PER_ROUND,
            MAX_TOOL_ARGS_BYTES,
        )
    }

    #[must_use]
    pub fn with_limits(
        session_seq: u64,
        think_mode: ThinkMode,
        max_tool_calls: usize,
        max_tool_args_bytes: usize,
    ) -> Self {
        Self {
            session_seq,
            max_tool_calls,
            max_tool_args_bytes,
            max_pending_sse_bytes: MAX_SSE_LINE_BYTES,
            max_completion_bytes: MAX_COMPLETION_BYTES,
            total_sse_bytes: 0,
            content: String::new(),
            reasoning: String::new(),
            reasoning_channel: ReasoningChannel::Unset,
            think: ThinkStateMachine::new(think_mode),
            tool_calls: BTreeMap::new(),
            last_tool_index: None,
            pending_sse_data: String::new(),
            json_tracker: JsonDepthTracker::default(),
            finish_reason: None,
            usage: None,
            timings: None,
            done: false,
        }
    }

    #[must_use]
    pub fn with_sse_byte_limits(
        mut self,
        max_pending_sse_bytes: usize,
        max_completion_bytes: usize,
    ) -> Self {
        self.max_pending_sse_bytes = max_pending_sse_bytes;
        self.max_completion_bytes = max_completion_bytes;
        self
    }

    fn take_pending_sse_data(&mut self) -> String {
        self.json_tracker.reset();
        core::mem::take(&mut self.pending_sse_data)
    }

    /// Feed a single decoded SSE line.
    ///
    /// Supports both standard blank-line-delimited multi-line `data:` events and single-line
    /// `data:` lines without blank separators, ignores `:` keep-alive comments, enforces
    /// `max_pending_sse_bytes` / `max_completion_bytes`, and terminates strictly on `data: [DONE]`.
    pub fn feed_sse_line<F>(&mut self, line: &str, on_delta: &mut F) -> Result<bool, ProviderError>
    where
        F: FnMut(StreamDelta),
    {
        let next_total = self.total_sse_bytes.saturating_add(line.len());
        if next_total > self.max_completion_bytes {
            return Err(ProviderError::CompletionTooLarge {
                bytes: next_total,
                limit: self.max_completion_bytes,
            });
        }
        self.total_sse_bytes = next_total;

        let trimmed_end = line.trim_end_matches('\r');
        let trimmed = trimmed_end.trim();

        if trimmed.is_empty() {
            if !self.pending_sse_data.is_empty() {
                let payload = self.take_pending_sse_data();
                return self.process_sse_data(&payload, on_delta);
            }
            return Ok(false);
        }

        if trimmed.starts_with(':') {
            return Ok(false);
        }

        if let Some(after_colon) = trimmed.strip_prefix("data:") {
            let value = after_colon
                .strip_prefix(' ')
                .unwrap_or(after_colon)
                .trim_start();
            if value == "[DONE]" {
                if !self.pending_sse_data.is_empty() {
                    let payload = self.take_pending_sse_data();
                    self.process_sse_data(&payload, on_delta)?;
                }
                self.done = true;
                return Ok(true);
            }

            let sep_len = usize::from(!self.pending_sse_data.is_empty());
            let next_pending_len = self
                .pending_sse_data
                .len()
                .saturating_add(sep_len)
                .saturating_add(value.len());
            if next_pending_len > self.max_pending_sse_bytes {
                return Err(ProviderError::LineTooLong {
                    limit: self.max_pending_sse_bytes,
                });
            }

            if !self.pending_sse_data.is_empty() {
                self.pending_sse_data.push('\n');
                self.json_tracker.feed_bytes(b"\n");
            }
            self.pending_sse_data.push_str(value);
            self.json_tracker.feed_bytes(value.as_bytes());

            if self.json_tracker.is_complete() {
                let payload = self.take_pending_sse_data();
                return self.process_sse_data(&payload, on_delta);
            }
            return Ok(false);
        }

        // Ignore other standard SSE metadata fields (`event:`, `id:`, `retry:`).
        Ok(false)
    }

    /// Flush any buffered trailing SSE `data:` event and verify `[DONE]` was received.
    pub fn finish<F>(
        mut self,
        wall_ms: u64,
        on_delta: &mut F,
    ) -> Result<CompletionOutcome, ProviderError>
    where
        F: FnMut(StreamDelta),
    {
        if !self.pending_sse_data.is_empty() {
            let payload = self.take_pending_sse_data();
            self.process_sse_data(&payload, on_delta)?;
        }
        if !self.done {
            return Err(ProviderError::PrematureEof);
        }
        let tail = self.think.finish();
        self.emit_think_output(tail, on_delta);
        Ok(self.build_outcome(wall_ms))
    }

    /// Convenience conversion for callers that already observed `done == true` and want
    /// `Err(ProviderError::PrematureEof)` when `[DONE]` is missing.
    pub fn into_outcome(self, wall_ms: u64) -> Result<CompletionOutcome, ProviderError> {
        self.finish(wall_ms, &mut |_| {})
    }

    fn process_sse_data<F>(&mut self, data: &str, on_delta: &mut F) -> Result<bool, ProviderError>
    where
        F: FnMut(StreamDelta),
    {
        let trimmed = data.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        if trimmed == "[DONE]" {
            self.done = true;
            return Ok(true);
        }

        let v: Value = serde_json::from_str(trimmed)
            .map_err(|e| ProviderError::DecodeError(format!("malformed SSE JSON chunk: {e}")))?;

        if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
            return Err(ProviderError::StreamError(extract_error_value(err)));
        }

        if let Some(progress) = v.get("prompt_progress") {
            let processed = progress
                .get("processed")
                .and_then(Value::as_u64)
                .map_or(0, saturating_u32);
            let total = progress
                .get("total")
                .and_then(Value::as_u64)
                .map_or(0, saturating_u32);
            if total > 0 {
                on_delta(StreamDelta::PromptProgress { processed, total });
            }
        }

        if let Some(u) = parse_usage(v.get("usage")) {
            self.usage = Some(u);
        }
        if let Some(t) = parse_timings(v.get("timings")) {
            self.timings = Some(t);
        }

        if let Some(choice) = v
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
        {
            if let Some(fr) = choice.get("finish_reason").and_then(Value::as_str) {
                self.finish_reason = Some(fr.to_string());
            }
            if let Some(delta) = choice.get("delta") {
                self.process_delta(delta, on_delta)?;
            }
        }

        Ok(false)
    }

    fn push_structured_reasoning<F>(
        &mut self,
        text: &str,
        channel: ReasoningChannel,
        on_delta: &mut F,
    ) where
        F: FnMut(StreamDelta),
    {
        match self.reasoning_channel {
            ReasoningChannel::Unset => {
                self.reasoning_channel = channel;
                let flushed = self.think.disarm();
                self.emit_think_output(flushed, on_delta);
                self.reasoning.push_str(text);
                on_delta(StreamDelta::Reasoning(text.to_string()));
            }
            current if current == channel => {
                self.reasoning.push_str(text);
                on_delta(StreamDelta::Reasoning(text.to_string()));
            }
            _ => {}
        }
    }

    fn process_delta<F>(&mut self, delta: &Value, on_delta: &mut F) -> Result<(), ProviderError>
    where
        F: FnMut(StreamDelta),
    {
        if let Some(rc) = delta
            .get("reasoning_content")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            self.push_structured_reasoning(rc, ReasoningChannel::ReasoningContent, on_delta);
        }

        if let Some(r) = delta
            .get("reasoning")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            self.push_structured_reasoning(r, ReasoningChannel::Reasoning, on_delta);
        }

        if let Some(c) = delta
            .get("content")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            match self.reasoning_channel {
                ReasoningChannel::ReasoningContent | ReasoningChannel::Reasoning => {
                    self.content.push_str(c);
                    on_delta(StreamDelta::Content(c.to_string()));
                }
                ReasoningChannel::Unset | ReasoningChannel::InlineThink => {
                    let think_out = self.think.push(c);
                    if !think_out.reasoning.is_empty() {
                        self.reasoning_channel = ReasoningChannel::InlineThink;
                    }
                    self.emit_think_output(think_out, on_delta);
                }
            }
        }

        if let Some(tcs) = delta.get("tool_calls").and_then(Value::as_array) {
            for tc in tcs {
                let incoming_id = tc
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());

                let idx = if let Some(index_val) = tc.get("index").filter(|v| !v.is_null()) {
                    let raw = index_val.as_u64().ok_or_else(|| {
                        ProviderError::DecodeError("invalid tool call index".to_string())
                    })?;
                    usize::try_from(raw).map_err(|_| {
                        ProviderError::DecodeError("tool call index out of usize range".to_string())
                    })?
                } else if let Some(last_idx) = self.last_tool_index {
                    let last_id = self.tool_calls.get(&last_idx).and_then(|e| e.id.as_deref());
                    if let (Some(new_id), Some(prev_id)) = (incoming_id, last_id) {
                        if new_id != prev_id {
                            self.next_free_tool_index()
                        } else {
                            last_idx
                        }
                    } else {
                        last_idx
                    }
                } else {
                    self.next_free_tool_index()
                };

                if !self.tool_calls.contains_key(&idx)
                    && self.tool_calls.len() >= self.max_tool_calls
                {
                    return Err(ProviderError::ToolCallLimitExceeded {
                        limit: self.max_tool_calls,
                    });
                }

                self.last_tool_index = Some(idx);
                let entry = self
                    .tool_calls
                    .entry(idx)
                    .or_insert_with(|| PartialToolCall {
                        id: None,
                        kind: "function".to_string(),
                        name: String::new(),
                        arguments: String::new(),
                        announced: false,
                    });

                if let Some(id) = incoming_id {
                    entry.id = Some(id.to_string());
                }
                if let Some(kind) = tc
                    .get("type")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    entry.kind = kind.to_string();
                }
                if let Some(func) = tc.get("function") {
                    if let Some(name) = func.get("name").and_then(Value::as_str) {
                        entry.name.push_str(name);
                    }
                    if let Some(args_val) = func.get("arguments") {
                        let args_chunk = extract_tool_args_chunk(args_val);
                        if !args_chunk.is_empty() {
                            let next_len = entry.arguments.len().saturating_add(args_chunk.len());
                            if next_len > self.max_tool_args_bytes {
                                return Err(ProviderError::ToolArgsTooLarge {
                                    limit: self.max_tool_args_bytes,
                                });
                            }
                            entry.arguments.push_str(&args_chunk);
                        }
                    }
                }
                if !entry.announced && !entry.name.is_empty() {
                    entry.announced = true;
                    on_delta(StreamDelta::ToolCallStarted {
                        name: entry.name.clone(),
                    });
                }
            }
        }

        Ok(())
    }

    fn next_free_tool_index(&self) -> usize {
        let mut candidate = 0usize;
        while self.tool_calls.contains_key(&candidate) {
            candidate = candidate.saturating_add(1);
        }
        candidate
    }

    fn emit_think_output<F>(&mut self, out: ThinkOutput, on_delta: &mut F)
    where
        F: FnMut(StreamDelta),
    {
        if !out.reasoning.is_empty() {
            self.reasoning.push_str(&out.reasoning);
            on_delta(StreamDelta::Reasoning(out.reasoning));
        }
        if !out.content.is_empty() {
            self.content.push_str(&out.content);
            on_delta(StreamDelta::Content(out.content));
        }
    }

    fn build_outcome(self, wall_ms: u64) -> CompletionOutcome {
        let mut used_ids = BTreeSet::new();
        let mut tool_calls = Vec::new();
        for (idx, tc) in self.tool_calls {
            if tc.name.trim().is_empty() {
                continue;
            }
            let base_id = tc
                .id
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("call_s{}_{}", self.session_seq, idx));
            let unique_id = deduplicate_call_id(&base_id, self.session_seq, idx, &mut used_ids);
            tool_calls.push(ApiToolCall {
                id: unique_id,
                kind: tc.kind,
                function: ApiFunctionCall {
                    name: tc.name,
                    arguments: tc.arguments,
                },
            });
        }

        let finish_reason = self.finish_reason.unwrap_or_else(|| {
            if !tool_calls.is_empty() {
                "tool_calls".to_string()
            } else {
                "stop".to_string()
            }
        });

        CompletionOutcome {
            content: self.content,
            reasoning_content: self.reasoning,
            tool_calls,
            finish_reason,
            usage: self.usage,
            timings: self.timings,
            wall_ms,
        }
    }
}

/// Parse a non-streaming OpenAI completion JSON payload.
///
/// Callers should pass a monotonic per-request/session `session_seq` (e.g., `op_id.as_u64()`)
/// so synthesized tool call IDs remain unique across requests.
pub fn parse_non_streaming_response(
    body: &str,
    session_seq: u64,
    think_mode: ThinkMode,
) -> Result<CompletionOutcome, ProviderError> {
    if body.len() > MAX_COMPLETION_BYTES {
        return Err(ProviderError::CompletionTooLarge {
            bytes: body.len(),
            limit: MAX_COMPLETION_BYTES,
        });
    }
    let v: Value =
        serde_json::from_str(body).map_err(|e| ProviderError::DecodeError(e.to_string()))?;
    if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
        return Err(ProviderError::StreamError(extract_error_value(err)));
    }

    let choice = v
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .ok_or_else(|| ProviderError::DecodeError("response missing choices[0]".to_string()))?;
    let msg = choice.get("message").ok_or_else(|| {
        ProviderError::DecodeError("response missing choices[0].message".to_string())
    })?;

    let raw_content = msg
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let structured_reasoning = msg
        .get("reasoning_content")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            msg.get("reasoning")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        });

    let (content, reasoning_content) = if let Some(sr) = structured_reasoning {
        (raw_content, sr.to_string())
    } else {
        let mut sm = ThinkStateMachine::new(think_mode);
        let first = sm.push(&raw_content);
        let tail = sm.finish();
        let mut c = first.content;
        c.push_str(&tail.content);
        let mut r = first.reasoning;
        r.push_str(&tail.reasoning);
        (c, r)
    };

    let finish_reason = choice
        .get("finish_reason")
        .and_then(Value::as_str)
        .unwrap_or("stop")
        .to_string();

    let mut tool_calls = Vec::new();
    let mut used_ids = BTreeSet::new();
    if let Some(tcs) = msg.get("tool_calls").and_then(Value::as_array) {
        if tcs.len() > MAX_TOOL_CALLS_PER_ROUND {
            return Err(ProviderError::ToolCallLimitExceeded {
                limit: MAX_TOOL_CALLS_PER_ROUND,
            });
        }
        for (i, tc) in tcs.iter().enumerate() {
            let func = tc.get("function").unwrap_or(&Value::Null);
            let name = func
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if name.trim().is_empty() {
                continue;
            }
            let raw_args = func
                .get("arguments")
                .map(extract_tool_args_chunk)
                .unwrap_or_else(|| "{}".to_string());
            if raw_args.len() > MAX_TOOL_ARGS_BYTES {
                return Err(ProviderError::ToolArgsTooLarge {
                    limit: MAX_TOOL_ARGS_BYTES,
                });
            }
            let base_id = tc
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(String::from)
                .unwrap_or_else(|| format!("call_s{session_seq}_{i}"));
            let id = deduplicate_call_id(&base_id, session_seq, i, &mut used_ids);
            let kind = tc
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("function")
                .to_string();
            tool_calls.push(ApiToolCall {
                id,
                kind,
                function: ApiFunctionCall {
                    name,
                    arguments: raw_args,
                },
            });
        }
    }

    Ok(CompletionOutcome {
        content,
        reasoning_content,
        tool_calls,
        finish_reason,
        usage: parse_usage(v.get("usage")),
        timings: parse_timings(v.get("timings")),
        wall_ms: 0,
    })
}

/// Normalize a raw tool call into canonical wire form (`{"_invalid_json": "<truncated>"}` for malformed JSON).
#[must_use]
pub fn canonical_wire_arguments(raw_args: &str) -> (String, bool) {
    let canonical = canonicalize_tool_args(raw_args);
    (canonical.canonical_json, canonical.valid_object)
}

fn saturating_u32(n: u64) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[must_use]
pub fn classify_http_400(status: u16, body: &str) -> Http400Kind {
    let parsed_json = serde_json::from_str::<Value>(body).ok();
    let message = extract_error_message(body, parsed_json.as_ref());
    let lower = message.to_ascii_lowercase();

    let err_obj = parsed_json
        .as_ref()
        .and_then(|v| v.get("error"))
        .and_then(Value::as_object);
    let err_type = err_obj
        .and_then(|o| o.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let err_code = err_obj
        .and_then(|o| o.get("code"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();

    let is_context_overflow = err_type.contains("context")
        || err_code.contains("context_length")
        || lower.contains("exceeds the available context")
        || lower.contains("maximum context length")
        || lower.contains("context_length_exceeded")
        || lower.contains("context window")
        || lower.contains("prompt is too long")
        || lower.contains("too many tokens")
        || (lower.contains("n_ctx") && lower.contains("exceed"));

    if is_context_overflow {
        let prompt_tokens = err_obj
            .and_then(|o| {
                o.get("n_prompt_tokens")
                    .or_else(|| o.get("prompt_tokens"))
                    .and_then(Value::as_u64)
            })
            .map(saturating_u32)
            .or_else(|| {
                extract_token_count_from_message(&lower, &["request (", "resulted in ", "prompt ("])
            });

        let max_context = err_obj
            .and_then(|o| {
                o.get("n_ctx")
                    .or_else(|| o.get("max_context"))
                    .or_else(|| o.get("max_model_len"))
                    .and_then(Value::as_u64)
            })
            .map(saturating_u32)
            .or_else(|| {
                extract_token_count_from_message(
                    &lower,
                    &[
                        "context size (",
                        "maximum context length is ",
                        "max_context=",
                    ],
                )
            });

        let room = match (max_context, prompt_tokens) {
            (Some(max_ctx), Some(prompt)) => Some(max_ctx.saturating_sub(prompt)),
            _ => None,
        };

        return Http400Kind::ContextOverflow {
            prompt_tokens,
            max_context,
            room,
        };
    }

    let is_unsupported_field = (status == 400 || status == 422)
        && (lower.contains("unknown field")
            || lower.contains("unrecognized field")
            || lower.contains("extra_forbidden")
            || lower.contains("extra inputs are not permitted")
            || lower.contains("unsupported parameter")
            || lower.contains("unexpected keyword")
            || lower.contains("additional properties are not allowed"));

    if is_unsupported_field {
        const KNOWN_OPTIONAL_FIELDS: [&str; 9] = [
            "stream_options",
            "reasoning_content",
            "reasoning_effort",
            "reasoning",
            "enable_thinking",
            "return_progress",
            "min_p",
            "top_k",
            "repetition_penalty",
        ];
        let field = KNOWN_OPTIONAL_FIELDS
            .iter()
            .find(|f| lower.contains(*f))
            .map(|f| (*f).to_string());
        return Http400Kind::UnsupportedField { field, message };
    }

    Http400Kind::BadRequest { message }
}

fn extract_token_count_from_message(lower: &str, prefixes: &[&str]) -> Option<u32> {
    for prefix in prefixes {
        if let Some(pos) = lower.find(prefix) {
            let after = &lower[pos + prefix.len()..];
            let digits: String = after
                .chars()
                .skip_while(|c| c.is_ascii_whitespace())
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(val) = digits.parse::<u64>() {
                return Some(saturating_u32(val));
            }
        }
    }
    None
}

fn extract_error_value(err: &Value) -> String {
    if let Some(s) = err.as_str() {
        return s.to_string();
    }
    if let Some(msg) = err.get("message").and_then(Value::as_str) {
        return msg.to_string();
    }
    err.to_string()
}

fn extract_error_message(body: &str, parsed: Option<&Value>) -> String {
    if let Some(v) = parsed {
        if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
            return extract_error_value(err);
        }
        if let Some(msg) = v.get("message").and_then(Value::as_str) {
            return msg.to_string();
        }
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        "empty error body".to_string()
    } else {
        trimmed.chars().take(240).collect()
    }
}

fn extract_tool_args_chunk(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

pub(crate) fn deduplicate_call_id(
    base_id: &str,
    session_seq: u64,
    idx: usize,
    used_ids: &mut BTreeSet<String>,
) -> String {
    if used_ids.insert(base_id.to_string()) {
        return base_id.to_string();
    }
    let mut attempt = 1usize;
    loop {
        let candidate = format!("{base_id}_s{session_seq}_{idx}_{attempt}");
        if used_ids.insert(candidate.clone()) {
            return candidate;
        }
        attempt += 1;
    }
}

fn parse_usage(v: Option<&Value>) -> Option<UsageStats> {
    let obj = v?.as_object()?;
    let prompt_tokens = obj
        .get("prompt_tokens")
        .and_then(Value::as_u64)
        .map_or(0, saturating_u32);
    let completion_tokens = obj
        .get("completion_tokens")
        .and_then(Value::as_u64)
        .map_or(0, saturating_u32);
    let total_tokens = obj
        .get("total_tokens")
        .and_then(Value::as_u64)
        .map(saturating_u32)
        .unwrap_or_else(|| prompt_tokens.saturating_add(completion_tokens));
    let cached_tokens = obj
        .get("prompt_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .and_then(Value::as_u64)
        .map_or(0, saturating_u32);
    Some(UsageStats {
        prompt_tokens,
        cached_tokens,
        completion_tokens,
        total_tokens,
    })
}

fn parse_timings(v: Option<&Value>) -> Option<Timings> {
    let obj = v?.as_object()?;
    Some(Timings {
        cache_n: obj
            .get("cache_n")
            .and_then(Value::as_u64)
            .map(saturating_u32),
        prompt_n: obj
            .get("prompt_n")
            .and_then(Value::as_u64)
            .map(saturating_u32),
        prompt_ms: obj.get("prompt_ms").and_then(Value::as_f64),
        prompt_per_second: obj.get("prompt_per_second").and_then(Value::as_f64),
        predicted_n: obj
            .get("predicted_n")
            .and_then(Value::as_u64)
            .map(saturating_u32),
        predicted_ms: obj.get("predicted_ms").and_then(Value::as_f64),
        predicted_per_second: obj.get("predicted_per_second").and_then(Value::as_f64),
    })
}

/// Unicode-aware token estimator:
/// - ASCII: `ceil(n / 3)`
/// - Non-ASCII Latin / Cyrillic / Greek: `ceil(n * 1.0)`
/// - Georgian / Armenian / Indic / CJK / Emoji / other: `ceil(n * 2.2)`
#[must_use]
pub fn estimate_text_tokens(text: &str) -> u32 {
    if text.is_empty() {
        return 0;
    }
    let mut ascii_chars = 0u64;
    let mut latin_cyrillic_chars = 0u64;
    let mut dense_chars = 0u64;

    for ch in text.chars() {
        if ch.is_ascii() {
            ascii_chars += 1;
        } else if is_latin_cyrillic_or_greek(ch) {
            latin_cyrillic_chars += 1;
        } else {
            dense_chars += 1;
        }
    }

    let ascii_toks = ascii_chars.div_ceil(3);
    let mid_toks = latin_cyrillic_chars;
    let dense_toks = (dense_chars * 22).div_ceil(10);
    let total = ascii_toks
        .saturating_add(mid_toks)
        .saturating_add(dense_toks);
    saturating_u32(total.max(1))
}

const fn is_latin_cyrillic_or_greek(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x0080..=0x024F
            | 0x0370..=0x03FF
            | 0x0400..=0x052F
            | 0x1E00..=0x1EFF
    )
}

#[must_use]
pub fn estimate_message_tokens(msg: &ApiMessage) -> u32 {
    let mut total = 6u32;
    if let Some(c) = &msg.content {
        total = total.saturating_add(estimate_text_tokens(c));
    }
    if let Some(r) = &msg.reasoning_content {
        total = total.saturating_add(estimate_text_tokens(r));
    }
    if let Some(tcs) = &msg.tool_calls {
        for tc in tcs {
            total = total.saturating_add(12);
            total = total.saturating_add(estimate_text_tokens(&tc.function.name));
            total = total.saturating_add(estimate_text_tokens(&tc.function.arguments));
        }
    }
    total
}

#[must_use]
pub fn estimate_tool_schemas_tokens(tools: &[Value]) -> u32 {
    if tools.is_empty() {
        return 0;
    }
    match serde_json::to_string(tools) {
        Ok(serialized) => estimate_text_tokens(&serialized).saturating_add(8),
        Err(_) => 320,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_decoder_splits_georgian_utf8_and_enforces_4mib_cap() {
        let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"ქართული NVMe\"},\"finish_reason\":null}]}\r\n\r\ndata: [DONE]\r\n";
        let bytes = sse.as_bytes();
        // Split every single byte (including inside 3-byte Georgian characters)
        let mut dec = SseLineDecoder::new();
        let mut lines = Vec::new();
        for byte in bytes {
            lines.extend(dec.push_bytes(&[*byte]).unwrap());
        }
        lines.extend(dec.finish().unwrap());
        assert!(lines[0].contains("ქართული NVMe"));
        assert_eq!(lines[2], "data: [DONE]");

        // Invalid UTF-8 inside a line decodes lossily without crashing
        let mut lossy_dec = SseLineDecoder::new();
        let bad_lines = lossy_dec.push_bytes(b"data: \xff\xfe\n").unwrap();
        assert_eq!(bad_lines.len(), 1);
        assert!(bad_lines[0].contains('\u{FFFD}'));

        // 4 MiB line cap triggers error on overflow before unbounded growth
        let mut small_dec = SseLineDecoder::with_limits(16, 1024);
        let err = small_dec.push_bytes(b"0123456789abcdefX").unwrap_err();
        assert_eq!(err, ProviderError::LineTooLong { limit: 16 });
    }

    #[test]
    fn stream_accumulator_handles_multiline_data_errors_and_premature_eof() {
        let mut acc = StreamAccumulator::new(1, ThinkMode::Tagged);
        let mut events = Vec::new();
        let lines = [
            ": keep-alive",
            "data: {\"choices\":[{\"delta\":",
            "data: {\"content\":\"Hello\"}}]}",
            "",
        ];
        for l in lines {
            acc.feed_sse_line(l, &mut |d| events.push(d)).unwrap();
        }
        // Premature EOF without `data: [DONE]`
        let err = acc.into_outcome(10).unwrap_err();
        assert_eq!(err, ProviderError::PrematureEof);

        // Object and string error detection
        let mut err_obj = StreamAccumulator::new(1, ThinkMode::Tagged);
        let e1 = err_obj
            .feed_sse_line(r#"data: {"error":{"message":"bad model"}}"#, &mut |_| {})
            .unwrap_err();
        assert_eq!(e1, ProviderError::StreamError("bad model".to_string()));

        let mut err_str = StreamAccumulator::new(1, ThinkMode::Tagged);
        let e2 = err_str
            .feed_sse_line(r#"data: {"error":"engine overloaded"}"#, &mut |_| {})
            .unwrap_err();
        assert_eq!(
            e2,
            ProviderError::StreamError("engine overloaded".to_string())
        );
    }

    #[test]
    fn think_state_machine_anchors_at_zero_splits_tags_and_ignores_fences_and_quotes() {
        // Split <think> and </think> byte-by-byte, with fences, quotes, apostrophes, and trailing <think>
        let full = concat!(
            "<think>",
            "Don't stop on `</think>` or \"</think>\" or '</think>'.\n",
            "```xml\n",
            "</think>\n",
            "```\n",
            "Real reasoning ends now.",
            "</think>",
            "Visible answer <think>stays literal</think>."
        );
        let mut sm = ThinkStateMachine::new(ThinkMode::Tagged);
        let mut reasoning = String::new();
        let mut content = String::new();
        for ch in full.chars() {
            let mut b = [0u8; 4];
            let s = ch.encode_utf8(&mut b);
            let o = sm.push(s);
            reasoning.push_str(&o.reasoning);
            content.push_str(&o.content);
        }
        let end = sm.finish();
        reasoning.push_str(&end.reasoning);
        content.push_str(&end.content);

        assert!(reasoning.contains("Don't stop on `</think>`"));
        assert!(reasoning.contains("```xml\n</think>\n```"));
        assert!(reasoning.ends_with("Real reasoning ends now."));
        assert_eq!(content, "Visible answer <think>stays literal</think>.");

        // Non-zero position <think> is never opened
        let mut non_zero = ThinkStateMachine::new(ThinkMode::Tagged);
        let o1 = non_zero.push("Hello <think>not thinking</think>");
        let o2 = non_zero.finish();
        assert!(o1.reasoning.is_empty() && o2.reasoning.is_empty());
        assert_eq!(
            o1.content + &o2.content,
            "Hello <think>not thinking</think>"
        );

        // Prefilled mode starts inside thinking
        let mut pre = ThinkStateMachine::new(ThinkMode::Prefilled);
        let p1 = pre.push("step 1</thi");
        let p2 = pre.push("nk>answer");
        let p3 = pre.finish();
        assert_eq!(p1.reasoning + &p2.reasoning + &p3.reasoning, "step 1");
        assert_eq!(p1.content + &p2.content + &p3.content, "answer");

        // Off mode treats all content literally
        let mut off = ThinkStateMachine::new(ThinkMode::Off);
        let f1 = off.push("<think>abc</think>xyz");
        assert!(f1.reasoning.is_empty());
        assert_eq!(f1.content, "<think>abc</think>xyz");
    }

    #[test]
    fn single_channel_reasoning_lock_disarms_inline_think() {
        let mut acc = StreamAccumulator::new(2, ThinkMode::Tagged);
        let lines = [
            r#"data: {"choices":[{"delta":{"reasoning_content":"structured","reasoning":"mirror"}}]}"#,
            r#"data: {"choices":[{"delta":{"content":"<think>literal</think>hi"}}]}"#,
            r#"data: [DONE]"#,
        ];
        for l in lines {
            acc.feed_sse_line(l, &mut |_| {}).unwrap();
        }
        let out = acc.into_outcome(10).unwrap();
        assert_eq!(out.reasoning_content, "structured");
        assert_eq!(out.content, "<think>literal</think>hi");
    }

    #[test]
    fn tool_call_accumulator_handles_object_args_missing_index_dedup_and_length_guard() {
        let mut acc = StreamAccumulator::new(7, ThinkMode::Tagged);
        let lines = [
            r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"dup_id","function":{"name":"read_file","arguments":""}}]}}]}"#,
            r#"data: {"choices":[{"delta":{"tool_calls":[{"function":{"arguments":"{\"path\":\"a.rs\"}"}}]}}]}"#,
            r#"data: {"choices":[{"delta":{"tool_calls":[{"index":1,"id":"dup_id","function":{"name":"list_dir","arguments":{"path":"."}}}]}}]}"#,
            r#"data: {"choices":[{"delta":{},"finish_reason":"length"}]}"#,
            r#"data: [DONE]"#,
        ];
        for l in lines {
            acc.feed_sse_line(l, &mut |_| {}).unwrap();
        }
        let out = acc.into_outcome(5).unwrap();
        assert_eq!(out.tool_calls.len(), 2);
        assert_ne!(out.tool_calls[0].id, out.tool_calls[1].id);
        assert_eq!(out.tool_calls[0].function.arguments, r#"{"path":"a.rs"}"#);
        assert_eq!(out.tool_calls[1].function.arguments, r#"{"path":"."}"#);
        // `finish_reason == "length"` blocks execution
        assert!(out.executable_tool_calls().is_empty());

        // Missing IDs synthesize `call_s{seq}_{idx}`
        let mut acc2 = StreamAccumulator::new(42, ThinkMode::Tagged);
        acc2.feed_sse_line(
            r#"data: {"choices":[{"delta":{"tool_calls":[{"index":3,"function":{"name":"glob","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}"#,
            &mut |_| {},
        )
        .unwrap();
        acc2.feed_sse_line("data: [DONE]", &mut |_| {}).unwrap();
        let out2 = acc2.into_outcome(1).unwrap();
        assert_eq!(out2.tool_calls[0].id, "call_s42_3");
        assert_eq!(out2.executable_tool_calls().len(), 1);
    }

    #[test]
    fn http_400_classifier_and_token_estimator() {
        let overflow = r#"{"error":{"message":"request (9000 tokens) exceeds the available context size (8192 tokens)","type":"exceed_context_size_error","n_prompt_tokens":9000,"n_ctx":8192}}"#;
        assert_eq!(
            classify_http_400(400, overflow),
            Http400Kind::ContextOverflow {
                prompt_tokens: Some(9000),
                max_context: Some(8192),
                room: Some(0),
            }
        );

        let room_overflow = r#"{"error":{"message":"This model's maximum context length is 8192 tokens. However, your messages resulted in 7500 tokens"}}"#;
        assert_eq!(
            classify_http_400(400, room_overflow),
            Http400Kind::ContextOverflow {
                prompt_tokens: Some(7500),
                max_context: Some(8192),
                room: Some(692),
            }
        );

        let unsupported =
            r#"{"error":{"message":"Extra inputs are not permitted: reasoning_content"}}"#;
        assert_eq!(
            classify_http_400(422, unsupported),
            Http400Kind::UnsupportedField {
                field: Some("reasoning_content".to_string()),
                message: "Extra inputs are not permitted: reasoning_content".to_string(),
            }
        );

        let bad = r#"{"error":{"message":"invalid model name"}}"#;
        assert!(matches!(
            classify_http_400(400, bad),
            Http400Kind::BadRequest { .. }
        ));

        // Token estimator rates: ASCII ceil(n/3), Georgian ceil(n*2.2)
        assert_eq!(estimate_text_tokens("abcdef"), 2);
        assert_eq!(estimate_text_tokens("ქართული"), 16); // 7 * 2.2 = 15.4 -> 16
        assert_eq!(estimate_text_tokens("Привет"), 6); // 6 * 1.0 = 6
    }

    #[test]
    fn default_4mib_sse_line_cap_and_tool_limits_are_enforced() {
        let mut dec = SseLineDecoder::new();
        let ok_chunk = vec![b'a'; MAX_SSE_LINE_BYTES];
        assert!(dec.push_bytes(&ok_chunk).unwrap().is_empty());
        let overflow = dec.push_bytes(b"b").unwrap_err();
        assert_eq!(
            overflow,
            ProviderError::LineTooLong {
                limit: MAX_SSE_LINE_BYTES
            }
        );

        // Reasoning key single-channel lock disarms inline <think>
        let mut acc_r = StreamAccumulator::new(3, ThinkMode::Tagged);
        acc_r
            .feed_sse_line(
                r#"data: {"choices":[{"delta":{"reasoning":"r1"}}]}"#,
                &mut |_| {},
            )
            .unwrap();
        acc_r
            .feed_sse_line(
                r#"data: {"choices":[{"delta":{"reasoning":"r2","reasoning_content":"dup","content":"<think>raw</think>"}}]}"#,
                &mut |_| {},
            )
            .unwrap();
        acc_r.feed_sse_line("data: [DONE]", &mut |_| {}).unwrap();
        let out_r = acc_r.into_outcome(1).unwrap();
        assert_eq!(out_r.reasoning_content, "r1r2");
        assert_eq!(out_r.content, "<think>raw</think>");

        // Leading whitespace before <think>, <table> false prefix at pos 0, and truncated <thi at EOF
        let mut sm_ws = ThinkStateMachine::new(ThinkMode::Tagged);
        let o_ws = sm_ws.push("\n  <think>plan</think>ok");
        assert_eq!(o_ws.reasoning, "plan");
        assert_eq!(o_ws.content, "ok");

        let mut sm_html = ThinkStateMachine::new(ThinkMode::Tagged);
        let p1 = sm_html.push("<t");
        assert!(p1.content.is_empty());
        let p2 = sm_html.push("able><think>x</think>");
        assert_eq!(p2.content, "<table><think>x</think>");
        assert!(p2.reasoning.is_empty());

        let mut sm_eof = ThinkStateMachine::new(ThinkMode::Tagged);
        assert!(sm_eof.push("<thi").content.is_empty());
        assert_eq!(sm_eof.finish().content, "<thi");

        // Tool call count cap per round (17th call rejected) and tool args size cap
        let mut acc_cap = StreamAccumulator::with_limits(1, ThinkMode::Off, 2, 16);
        acc_cap
            .feed_sse_line(
                r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"a","arguments":"{}"}},{"index":1,"function":{"name":"b","arguments":"{}"}}]}}]}"#,
                &mut |_| {},
            )
            .unwrap();
        let cap_err = acc_cap
            .feed_sse_line(
                r#"data: {"choices":[{"delta":{"tool_calls":[{"index":2,"function":{"name":"c","arguments":"{}"}}]}}]}"#,
                &mut |_| {},
            )
            .unwrap_err();
        assert_eq!(cap_err, ProviderError::ToolCallLimitExceeded { limit: 2 });

        let mut acc_args = StreamAccumulator::with_limits(1, ThinkMode::Off, 2, 8);
        let args_err = acc_args
            .feed_sse_line(
                r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"a","arguments":"012345678"}}]}}]}"#,
                &mut |_| {},
            )
            .unwrap_err();
        assert_eq!(args_err, ProviderError::ToolArgsTooLarge { limit: 8 });
    }

    #[test]
    fn non_streaming_response_handles_object_args_and_inline_think() {
        let body = r#"{
            "choices": [{
                "message": {
                    "content": "<think>check</think>result",
                    "tool_calls": [{
                        "type": "function",
                        "function": { "name": "read_file", "arguments": {"path": "Cargo.toml"} }
                    }]
                },
                "finish_reason": "tool_calls"
            }],
            "usage": {"prompt_tokens": 90, "completion_tokens": 12, "total_tokens": 102}
        }"#;
        let out = parse_non_streaming_response(body, 9, ThinkMode::Tagged).unwrap();
        assert_eq!(out.reasoning_content, "check");
        assert_eq!(out.content, "result");
        assert_eq!(out.tool_calls[0].id, "call_s9_0");
        assert_eq!(
            out.tool_calls[0].function.arguments,
            r#"{"path":"Cargo.toml"}"#
        );
        assert_eq!(out.usage.unwrap().prompt_tokens, 90);
    }

    #[test]
    fn multiline_split_json_with_braces_in_strings_and_caps_work_in_linear_time() {
        // Multi-line JSON split across thousands of `data:` lines, including `}` / `]` / `\"` inside strings
        let mut acc = StreamAccumulator::new(1, ThinkMode::Off);
        acc.feed_sse_line("data: {", &mut |_| {}).unwrap();
        for i in 0..2000 {
            let line = format!("data: \"extra_{i}\": {i},");
            acc.feed_sse_line(&line, &mut |_| {}).unwrap();
        }
        acc.feed_sse_line(
            r#"data: "choices":[{"delta":{"content":"prefix \"}]\" \\\" } suffix"}}]}"#,
            &mut |_| {},
        )
        .unwrap();
        acc.feed_sse_line("data: [DONE]", &mut |_| {}).unwrap();
        let out = acc.into_outcome(5).unwrap();
        assert_eq!(out.content, r#"prefix "}]" \" } suffix"#);

        // Explicit pending_sse_data cap inside StreamAccumulator itself (even without SseLineDecoder)
        let mut capped = StreamAccumulator::new(1, ThinkMode::Off).with_sse_byte_limits(32, 128);
        capped
            .feed_sse_line(r#"data: {"choices":[{"delta":"#, &mut |_| {})
            .unwrap();
        let err = capped
            .feed_sse_line(r#"data: {"content":"0123456789"}}]}"#, &mut |_| {})
            .unwrap_err();
        assert_eq!(err, ProviderError::LineTooLong { limit: 32 });

        // Default MAX_SSE_LINE_BYTES cap enforced on StreamAccumulator::new
        let mut default_capped = StreamAccumulator::new(1, ThinkMode::Off);
        let chunk_8k = format!("data: {}", "a".repeat(8192));
        default_capped
            .feed_sse_line(r#"data: {"choices":[{"delta":{"content":""#, &mut |_| {})
            .unwrap();
        let mut saw_cap = false;
        for _ in 0..600 {
            match default_capped.feed_sse_line(&chunk_8k, &mut |_| {}) {
                Ok(_) => {}
                Err(ProviderError::LineTooLong { limit }) => {
                    assert_eq!(limit, MAX_SSE_LINE_BYTES);
                    saw_cap = true;
                    break;
                }
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }
        assert!(saw_cap, "expected MAX_SSE_LINE_BYTES cap to trigger");

        // Total streamed completion cap inside StreamAccumulator
        let mut total_capped =
            StreamAccumulator::new(1, ThinkMode::Off).with_sse_byte_limits(100, 80);
        total_capped
            .feed_sse_line(
                r#"data: {"choices":[{"delta":{"content":"0123456789"}}]}"#,
                &mut |_| {},
            )
            .unwrap();
        let comp_err = total_capped
            .feed_sse_line(
                r#"data: {"choices":[{"delta":{"content":"01234567890123456789"}}]}"#,
                &mut |_| {},
            )
            .unwrap_err();
        assert!(matches!(
            comp_err,
            ProviderError::CompletionTooLarge { limit: 80, .. }
        ));
    }

    #[test]
    fn large_u64_values_saturate_to_u32_max_instead_of_truncating() {
        let overflow = r#"{"error":{"message":"exceeds the available context","n_prompt_tokens":4294967297,"n_ctx":18446744073709551615}}"#;
        assert_eq!(
            classify_http_400(400, overflow),
            Http400Kind::ContextOverflow {
                prompt_tokens: Some(u32::MAX),
                max_context: Some(u32::MAX),
                room: Some(0),
            }
        );

        let mut acc = StreamAccumulator::new(1, ThinkMode::Off);
        let mut deltas = Vec::new();
        acc.feed_sse_line(
            r#"data: {"prompt_progress":{"processed":4294967297,"total":4294967298},"usage":{"prompt_tokens":4294967297,"completion_tokens":4294967299,"total_tokens":8589934596,"prompt_tokens_details":{"cached_tokens":4294967300}},"timings":{"cache_n":4294967297,"prompt_n":4294967298,"predicted_n":4294967299},"choices":[{"delta":{"content":"ok"}}]}"#,
            &mut |d| deltas.push(d),
        )
        .unwrap();
        acc.feed_sse_line("data: [DONE]", &mut |_| {}).unwrap();
        assert!(deltas.iter().any(|d| matches!(
            d,
            StreamDelta::PromptProgress {
                processed: u32::MAX,
                total: u32::MAX
            }
        )));
        let out = acc.into_outcome(1).unwrap();
        let usage = out.usage.unwrap();
        assert_eq!(usage.prompt_tokens, u32::MAX);
        assert_eq!(usage.completion_tokens, u32::MAX);
        assert_eq!(usage.total_tokens, u32::MAX);
        assert_eq!(usage.cached_tokens, u32::MAX);
        let timings = out.timings.unwrap();
        assert_eq!(timings.cache_n, Some(u32::MAX));
        assert_eq!(timings.prompt_n, Some(u32::MAX));
        assert_eq!(timings.predicted_n, Some(u32::MAX));

        let non_stream = r#"{
            "choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],
            "usage":{"prompt_tokens":4294967296,"completion_tokens":4294967297,"total_tokens":4294967298,"prompt_tokens_details":{"cached_tokens":4294967299}},
            "timings":{"cache_n":4294967296,"prompt_n":4294967297,"predicted_n":4294967298}
        }"#;
        let ns = parse_non_streaming_response(non_stream, 1, ThinkMode::Off).unwrap();
        assert_eq!(ns.usage.unwrap().prompt_tokens, u32::MAX);
        assert_eq!(ns.timings.unwrap().cache_n, Some(u32::MAX));
    }

    #[test]
    fn tool_call_index_u64_max_does_not_collide_or_bypass_cap_and_rejects_invalid_index() {
        // index: u64::MAX followed by index-less delta with new id must allocate index 0 (not collide!)
        let mut acc = StreamAccumulator::with_limits(1, ThinkMode::Off, 2, 1024);
        acc.feed_sse_line(
            r#"data: {"choices":[{"delta":{"tool_calls":[{"index":18446744073709551615,"id":"id_max","function":{"name":"read_file","arguments":"{}"}}]}}]}"#,
            &mut |_| {},
        )
        .unwrap();
        acc.feed_sse_line(
            r#"data: {"choices":[{"delta":{"tool_calls":[{"id":"id_next","function":{"name":"list_dir","arguments":"{}"}}]}}]}"#,
            &mut |_| {},
        )
        .unwrap();
        acc.feed_sse_line("data: [DONE]", &mut |_| {}).unwrap();
        let out = acc.into_outcome(1).unwrap();
        assert_eq!(out.tool_calls.len(), 2);
        assert_eq!(out.tool_calls[0].id, "id_next");
        assert_eq!(out.tool_calls[1].id, "id_max");

        // With max_tool_calls == 1, index-less delta with new id after u64::MAX must NOT bypass cap!
        let mut acc_cap = StreamAccumulator::with_limits(1, ThinkMode::Off, 1, 1024);
        acc_cap
            .feed_sse_line(
                r#"data: {"choices":[{"delta":{"tool_calls":[{"index":18446744073709551615,"id":"id_max","function":{"name":"read_file","arguments":"{}"}}]}}]}"#,
                &mut |_| {},
            )
            .unwrap();
        let cap_err = acc_cap
            .feed_sse_line(
                r#"data: {"choices":[{"delta":{"tool_calls":[{"id":"id_overflow","function":{"name":"list_dir","arguments":"{}"}}]}}]}"#,
                &mut |_| {},
            )
            .unwrap_err();
        assert_eq!(cap_err, ProviderError::ToolCallLimitExceeded { limit: 1 });

        // Negative or non-integer index is rejected as DecodeError
        let mut acc_neg = StreamAccumulator::new(1, ThinkMode::Off);
        let neg_err = acc_neg
            .feed_sse_line(
                r#"data: {"choices":[{"delta":{"tool_calls":[{"index":-1,"function":{"name":"read_file","arguments":"{}"}}]}}]}"#,
                &mut |_| {},
            )
            .unwrap_err();
        assert!(matches!(neg_err, ProviderError::DecodeError(_)));
    }
}

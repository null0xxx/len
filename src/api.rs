use std::collections::BTreeMap;
use std::fmt;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::watch;

use crate::config::{Config, chat_completions_url, health_url, models_url, validate_loopback_url};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiFunctionCall {
    pub name: String,
    pub arguments: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiToolCall {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub function: ApiFunctionCall,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsageStats {
    pub prompt_tokens: u32,
    pub cached_tokens: u32,
    pub completion_tokens: u32,
    pub total_tokens: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Timings {
    pub cache_n: Option<u32>,
    pub prompt_n: Option<u32>,
    pub prompt_ms: Option<f64>,
    pub prompt_per_second: Option<f64>,
    pub predicted_n: Option<u32>,
    pub predicted_ms: Option<f64>,
    pub predicted_per_second: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct HealthInfo {
    pub status: String,
    pub model: Option<String>,
    pub max_context: Option<u32>,
    pub loaded: bool,
    pub loading: bool,
    pub percent: Option<f64>,
    pub service: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ModelEntry {
    pub id: String,
    pub n_ctx: Option<u32>,
    pub status: Option<String>,
}

#[derive(Debug, Clone)]
pub enum StreamDelta {
    PromptProgress { processed: u32, total: u32 },
    Reasoning(String),
    Content(String),
    ToolCallStarted { name: String },
}

#[derive(Debug, Clone)]
pub struct CompletionOutcome {
    pub content: String,
    pub reasoning_content: String,
    pub tool_calls: Vec<ApiToolCall>,
    pub finish_reason: String,
    pub usage: UsageStats,
    pub timings: Option<Timings>,
    pub wall_ms: u64,
}

#[derive(Debug, Clone)]
pub enum ApiError {
    Unreachable { url: String, detail: String },
    HttpStatus { status: u16, message: String },
    StreamError(String),
    DecodeError(String),
    Cancelled,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable { url, detail } => write!(
                f,
                "local Basalt server unreachable at {url} ({detail}). Ensure basalt-serve is running on loopback."
            ),
            Self::HttpStatus { status, message } => {
                write!(f, "Basalt HTTP {status}: {message}")
            }
            Self::StreamError(msg) => write!(f, "Basalt stream error: {msg}"),
            Self::DecodeError(msg) => write!(f, "failed to decode Basalt response: {msg}"),
            Self::Cancelled => write!(f, "request cancelled"),
        }
    }
}

impl std::error::Error for ApiError {}

#[derive(Debug, Clone)]
pub struct BasaltClient {
    http: Client,
    base_url: String,
}

impl BasaltClient {
    pub fn new(base_url: &str) -> Result<Self, String> {
        validate_loopback_url(base_url)?;
        let http = Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| format!("failed to initialize local HTTP client: {e}"))?;
        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
        })
    }

    pub async fn check_health(&self) -> Result<HealthInfo, ApiError> {
        let url = health_url(&self.base_url);
        let resp = self
            .http
            .get(&url)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|e| ApiError::Unreachable {
                url: url.clone(),
                detail: clean_reqwest_err(&e),
            })?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| ApiError::DecodeError(e.to_string()))?;

        if !status.is_success() {
            return Err(ApiError::HttpStatus {
                status: status.as_u16(),
                message: extract_error_message(&body),
            });
        }

        let v: Value =
            serde_json::from_str(&body).map_err(|e| ApiError::DecodeError(e.to_string()))?;
        Ok(HealthInfo {
            status: v
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string(),
            model: v.get("model").and_then(Value::as_str).map(String::from),
            max_context: v
                .get("max_context")
                .and_then(Value::as_u64)
                .map(|n| n as u32),
            loaded: v.get("loaded").and_then(Value::as_bool).unwrap_or(false),
            loading: v.get("loading").and_then(Value::as_bool).unwrap_or(false),
            percent: v.get("percent").and_then(Value::as_f64),
            service: v.get("service").and_then(Value::as_str).map(String::from),
        })
    }

    pub async fn list_models(&self) -> Result<Vec<ModelEntry>, ApiError> {
        let url = models_url(&self.base_url);
        let resp = self
            .http
            .get(&url)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|e| ApiError::Unreachable {
                url: url.clone(),
                detail: clean_reqwest_err(&e),
            })?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| ApiError::DecodeError(e.to_string()))?;
        if !status.is_success() {
            return Err(ApiError::HttpStatus {
                status: status.as_u16(),
                message: extract_error_message(&body),
            });
        }

        let v: Value =
            serde_json::from_str(&body).map_err(|e| ApiError::DecodeError(e.to_string()))?;
        let mut models = Vec::new();
        if let Some(arr) = v.get("data").and_then(Value::as_array) {
            for item in arr {
                if let Some(id) = item.get("id").and_then(Value::as_str) {
                    let n_ctx = item
                        .get("meta")
                        .and_then(|m| m.get("n_ctx"))
                        .and_then(Value::as_u64)
                        .map(|n| n as u32);
                    let status = item
                        .get("status")
                        .and_then(|s| s.get("value"))
                        .and_then(Value::as_str)
                        .map(String::from);
                    models.push(ModelEntry {
                        id: id.to_string(),
                        n_ctx,
                        status,
                    });
                }
            }
        }
        Ok(models)
    }

    /// Wait gracefully if Basalt is currently performing first model load (`loading: true`),
    /// aborting immediately if cancelled.
    pub async fn ensure_ready<F>(
        &self,
        mut on_loading: F,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<HealthInfo, ApiError>
    where
        F: FnMut(Option<f64>),
    {
        loop {
            if *cancel_rx.borrow() {
                return Err(ApiError::Cancelled);
            }
            let health = tokio::select! {
                biased;
                _ = wait_cancelled(cancel_rx) => return Err(ApiError::Cancelled),
                res = self.check_health() => res?,
            };
            if health.loaded || !health.loading {
                return Ok(health);
            }
            on_loading(health.percent);
            tokio::select! {
                biased;
                _ = wait_cancelled(cancel_rx) => return Err(ApiError::Cancelled),
                _ = tokio::time::sleep(Duration::from_millis(450)) => {}
            }
        }
    }

    pub async fn chat_completion<F>(
        &self,
        cfg: &Config,
        messages: &[ApiMessage],
        tools: Option<&[Value]>,
        mut on_delta: F,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<CompletionOutcome, ApiError>
    where
        F: FnMut(StreamDelta),
    {
        if *cancel_rx.borrow() {
            return Err(ApiError::Cancelled);
        }

        let started = Instant::now();
        let url = chat_completions_url(&self.base_url);
        let payload = build_request_body(cfg, messages, tools);

        let response = tokio::select! {
            biased;
            _ = wait_cancelled(cancel_rx) => return Err(ApiError::Cancelled),
            res = self.http.post(&url).json(&payload).send() => {
                res.map_err(|e| ApiError::Unreachable {
                    url: url.clone(),
                    detail: clean_reqwest_err(&e),
                })?
            }
        };

        let status = response.status();
        if !status.is_success() {
            let body = tokio::select! {
                biased;
                _ = wait_cancelled(cancel_rx) => return Err(ApiError::Cancelled),
                res = response.text() => res.unwrap_or_default(),
            };
            return Err(ApiError::HttpStatus {
                status: status.as_u16(),
                message: extract_error_message(&body),
            });
        }

        if !cfg.stream {
            let body = tokio::select! {
                biased;
                _ = wait_cancelled(cancel_rx) => return Err(ApiError::Cancelled),
                res = response.text() => res.map_err(|e| ApiError::DecodeError(e.to_string()))?,
            };
            let mut outcome = parse_non_streaming_response(&body)?;
            outcome.wall_ms = started.elapsed().as_millis() as u64;
            if !outcome.reasoning_content.is_empty() {
                on_delta(StreamDelta::Reasoning(outcome.reasoning_content.clone()));
            }
            if !outcome.content.is_empty() {
                on_delta(StreamDelta::Content(outcome.content.clone()));
            }
            return Ok(outcome);
        }

        let mut stream = response.bytes_stream();
        let mut decoder = SseLineDecoder::new();
        let mut acc = StreamAccumulator::new();

        loop {
            let next_chunk = tokio::select! {
                biased;
                _ = wait_cancelled(cancel_rx) => {
                    // Dropping `stream` closes the loopback TCP socket so Basalt stops generation immediately.
                    return Err(ApiError::Cancelled);
                }
                chunk = stream.next() => chunk,
            };

            let Some(chunk_res) = next_chunk else {
                break;
            };
            let bytes = chunk_res.map_err(|e| ApiError::StreamError(e.to_string()))?;
            let lines = decoder.push_bytes(&bytes)?;
            for line in lines {
                if acc.feed_sse_line(&line, &mut on_delta)? {
                    break;
                }
            }
            if acc.done {
                break;
            }
        }

        for line in decoder.finish()? {
            if !acc.done {
                acc.feed_sse_line(&line, &mut on_delta)?;
            }
        }

        Ok(acc.into_outcome(started.elapsed().as_millis() as u64))
    }
}

pub fn build_request_body(cfg: &Config, messages: &[ApiMessage], tools: Option<&[Value]>) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("model".to_string(), Value::String(cfg.model.clone()));
    map.insert(
        "messages".to_string(),
        serde_json::to_value(messages).unwrap_or(Value::Array(Vec::new())),
    );
    map.insert("stream".to_string(), Value::Bool(cfg.stream));
    if cfg.stream {
        map.insert(
            "stream_options".to_string(),
            serde_json::json!({ "include_usage": true }),
        );
        map.insert("return_progress".to_string(), Value::Bool(true));
    }

    if let Some(tool_list) = tools {
        if !tool_list.is_empty() {
            map.insert("tools".to_string(), Value::Array(tool_list.to_vec()));
        }
    }

    let g = &cfg.generation;
    if let Some(max_tokens) = g.max_tokens {
        if max_tokens > 0 {
            map.insert("max_tokens".to_string(), Value::from(max_tokens));
        }
    }
    if let Some(v) = g.temperature {
        map.insert("temperature".to_string(), Value::from(v));
    }
    if let Some(v) = g.top_p {
        map.insert("top_p".to_string(), Value::from(v));
    }
    if let Some(v) = g.top_k {
        map.insert("top_k".to_string(), Value::from(v));
    }
    if let Some(v) = g.min_p {
        map.insert("min_p".to_string(), Value::from(v));
    }
    if let Some(v) = g.presence_penalty {
        map.insert("presence_penalty".to_string(), Value::from(v));
    }
    if let Some(v) = g.frequency_penalty {
        map.insert("frequency_penalty".to_string(), Value::from(v));
    }
    if let Some(v) = g.repetition_penalty {
        map.insert("repetition_penalty".to_string(), Value::from(v));
    }
    if let Some(v) = g.seed {
        map.insert("seed".to_string(), Value::from(v));
    }
    if let Some(eff) = &g.reasoning_effort {
        let lower = eff.trim().to_ascii_lowercase();
        if lower == "off" {
            map.insert("enable_thinking".to_string(), Value::Bool(false));
        } else if !lower.is_empty() {
            map.insert("reasoning_effort".to_string(), Value::String(lower));
        }
    }

    Value::Object(map)
}

async fn wait_cancelled(cancel_rx: &mut watch::Receiver<bool>) {
    if *cancel_rx.borrow() {
        return;
    }
    while cancel_rx.changed().await.is_ok() {
        if *cancel_rx.borrow() {
            return;
        }
    }
    // Sender dropped -> never resolves
    std::future::pending::<()>().await;
}

fn clean_reqwest_err(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "connection timed out".to_string()
    } else if e.is_connect() {
        "connection refused".to_string()
    } else {
        e.to_string()
    }
}

fn extract_error_message(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        if let Some(msg) = v
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
        {
            return msg.to_string();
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

/// Byte-buffered SSE line decoder so multi-byte UTF-8 sequences (such as Georgian)
/// split across TCP packets never corrupt or fail decoding.
#[derive(Debug, Default)]
pub struct SseLineDecoder {
    buf: Vec<u8>,
}

impl SseLineDecoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<Vec<String>, ApiError> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let mut line_bytes = self.buf.drain(..=pos).collect::<Vec<u8>>();
            if line_bytes.ends_with(b"\n") {
                line_bytes.pop();
            }
            if line_bytes.ends_with(b"\r") {
                line_bytes.pop();
            }
            let line = String::from_utf8(line_bytes)
                .map_err(|e| ApiError::DecodeError(format!("invalid UTF-8 in SSE stream: {e}")))?;
            out.push(line);
        }
        Ok(out)
    }

    pub fn finish(&mut self) -> Result<Vec<String>, ApiError> {
        if self.buf.is_empty() {
            return Ok(Vec::new());
        }
        let mut rest = std::mem::take(&mut self.buf);
        if rest.ends_with(b"\r") {
            rest.pop();
        }
        let line = String::from_utf8(rest)
            .map_err(|e| ApiError::DecodeError(format!("invalid trailing UTF-8 in stream: {e}")))?;
        Ok(vec![line])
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

#[derive(Debug, Default)]
pub struct StreamAccumulator {
    content: String,
    reasoning: String,
    tool_calls: BTreeMap<usize, PartialToolCall>,
    finish_reason: Option<String>,
    usage: UsageStats,
    timings: Option<Timings>,
    pub done: bool,
}

impl StreamAccumulator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a single decoded SSE line. Returns `Ok(true)` when `[DONE]` is reached.
    pub fn feed_sse_line<F>(&mut self, line: &str, on_delta: &mut F) -> Result<bool, ApiError>
    where
        F: FnMut(StreamDelta),
    {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(':') {
            return Ok(false);
        }
        let Some(data) = trimmed.strip_prefix("data:").map(str::trim_start) else {
            return Ok(false);
        };
        if data == "[DONE]" {
            self.done = true;
            return Ok(true);
        }

        let v: Value = serde_json::from_str(data)
            .map_err(|e| ApiError::DecodeError(format!("malformed SSE JSON chunk: {e}")))?;

        if let Some(err) = v.get("error") {
            let msg = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("server reported stream error");
            return Err(ApiError::StreamError(msg.to_string()));
        }

        if let Some(progress) = v.get("prompt_progress") {
            let processed = progress
                .get("processed")
                .and_then(Value::as_u64)
                .unwrap_or(0) as u32;
            let total = progress.get("total").and_then(Value::as_u64).unwrap_or(0) as u32;
            if total > 0 {
                on_delta(StreamDelta::PromptProgress { processed, total });
            }
        }

        if let Some(u) = parse_usage(v.get("usage")) {
            self.usage = u;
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
                if let Some(rc) = delta.get("reasoning_content").and_then(Value::as_str) {
                    if !rc.is_empty() {
                        self.reasoning.push_str(rc);
                        on_delta(StreamDelta::Reasoning(rc.to_string()));
                    }
                }
                if let Some(c) = delta.get("content").and_then(Value::as_str) {
                    if !c.is_empty() {
                        self.content.push_str(c);
                        on_delta(StreamDelta::Content(c.to_string()));
                    }
                }
                if let Some(tcs) = delta.get("tool_calls").and_then(Value::as_array) {
                    for tc in tcs {
                        let idx = tc
                            .get("index")
                            .and_then(Value::as_u64)
                            .map(|n| n as usize)
                            .unwrap_or(self.tool_calls.len());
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
                        if let Some(id) = tc.get("id").and_then(Value::as_str) {
                            if !id.is_empty() {
                                entry.id = Some(id.to_string());
                            }
                        }
                        if let Some(kind) = tc.get("type").and_then(Value::as_str) {
                            if !kind.is_empty() {
                                entry.kind = kind.to_string();
                            }
                        }
                        if let Some(func) = tc.get("function") {
                            if let Some(name) = func.get("name").and_then(Value::as_str) {
                                entry.name.push_str(name);
                            }
                            if let Some(args) = func.get("arguments").and_then(Value::as_str) {
                                entry.arguments.push_str(args);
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
            }
        }

        Ok(false)
    }

    pub fn into_outcome(self, wall_ms: u64) -> CompletionOutcome {
        let tool_calls: Vec<ApiToolCall> = self
            .tool_calls
            .into_values()
            .enumerate()
            .filter(|(_, tc)| !tc.name.trim().is_empty())
            .map(|(n, tc)| ApiToolCall {
                id: tc.id.unwrap_or_else(|| format!("call_{}", n + 1)),
                kind: tc.kind,
                function: ApiFunctionCall {
                    name: tc.name,
                    arguments: tc.arguments,
                },
            })
            .collect();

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

pub fn parse_non_streaming_response(body: &str) -> Result<CompletionOutcome, ApiError> {
    let v: Value = serde_json::from_str(body).map_err(|e| ApiError::DecodeError(e.to_string()))?;
    if let Some(err) = v.get("error") {
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("server returned error");
        return Err(ApiError::StreamError(msg.to_string()));
    }
    let choice = v
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .ok_or_else(|| ApiError::DecodeError("response missing choices[0]".to_string()))?;

    let msg = choice
        .get("message")
        .ok_or_else(|| ApiError::DecodeError("response missing choices[0].message".to_string()))?;

    let content = msg
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let reasoning_content = msg
        .get("reasoning_content")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let finish_reason = choice
        .get("finish_reason")
        .and_then(Value::as_str)
        .unwrap_or("stop")
        .to_string();

    let mut tool_calls = Vec::new();
    if let Some(tcs) = msg.get("tool_calls").and_then(Value::as_array) {
        for (i, tc) in tcs.iter().enumerate() {
            let id = tc
                .get("id")
                .and_then(Value::as_str)
                .map(String::from)
                .unwrap_or_else(|| format!("call_{}", i + 1));
            let kind = tc
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("function")
                .to_string();
            let func = tc.get("function").unwrap_or(&Value::Null);
            let name = func
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let arguments = match func.get("arguments") {
                Some(Value::String(s)) => s.clone(),
                Some(other) if !other.is_null() => other.to_string(),
                _ => "{}".to_string(),
            };
            if !name.trim().is_empty() {
                tool_calls.push(ApiToolCall {
                    id,
                    kind,
                    function: ApiFunctionCall { name, arguments },
                });
            }
        }
    }

    let usage = parse_usage(v.get("usage")).unwrap_or_default();
    let timings = parse_timings(v.get("timings"));

    Ok(CompletionOutcome {
        content,
        reasoning_content,
        tool_calls,
        finish_reason,
        usage,
        timings,
        wall_ms: 0,
    })
}

fn parse_usage(v: Option<&Value>) -> Option<UsageStats> {
    let obj = v?.as_object()?;
    let prompt_tokens = obj
        .get("prompt_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let completion_tokens = obj
        .get("completion_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
    let total_tokens = obj
        .get("total_tokens")
        .and_then(Value::as_u64)
        .map(|n| n as u32)
        .unwrap_or(prompt_tokens + completion_tokens);
    let cached_tokens = obj
        .get("prompt_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as u32;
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
        cache_n: obj.get("cache_n").and_then(Value::as_u64).map(|n| n as u32),
        prompt_n: obj
            .get("prompt_n")
            .and_then(Value::as_u64)
            .map(|n| n as u32),
        prompt_ms: obj.get("prompt_ms").and_then(Value::as_f64),
        prompt_per_second: obj.get("prompt_per_second").and_then(Value::as_f64),
        predicted_n: obj
            .get("predicted_n")
            .and_then(Value::as_u64)
            .map(|n| n as u32),
        predicted_ms: obj.get("predicted_ms").and_then(Value::as_f64),
        predicted_per_second: obj.get("predicted_per_second").and_then(Value::as_f64),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_decoder_handles_split_georgian_utf8_across_chunks() {
        let sse = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ქართული NVMe\"},\"finish_reason\":null}]}\n\n";
        let bytes = sse.as_bytes();
        // Split right in the middle of a 3-byte Georgian UTF-8 character
        let split_at = sse.find('ქ').unwrap() + 1;
        let mut dec = SseLineDecoder::new();
        assert!(dec.push_bytes(&bytes[..split_at]).unwrap().is_empty());
        let lines = dec.push_bytes(&bytes[split_at..]).unwrap();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("ქართული NVMe"));
    }

    #[test]
    fn stream_accumulator_merges_fragmented_tool_calls_usage_and_timings() {
        let sse_lines = vec![
            r#": keep-alive"#,
            r#"data: {"choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}]}"#,
            r#"data: {"choices":[{"index":0,"delta":{"reasoning_content":"Checking manifest"},"finish_reason":null}]}"#,
            r#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_abc","type":"function","function":{"name":"read_file","arguments":""}}]},"finish_reason":null}]}"#,
            r#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"path\":"}}]},"finish_reason":null}]}"#,
            r#"data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"manifest.txt\"}"}}]},"finish_reason":null}]}"#,
            r#"data: {"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":null,"timings":{"predicted_per_second":84.5,"prompt_per_second":612.0,"cache_n":120}}"#,
            r#"data: {"choices":[],"usage":{"prompt_tokens":340,"completion_tokens":28,"total_tokens":368,"prompt_tokens_details":{"cached_tokens":120}}}"#,
            r#"data: [DONE]"#,
        ];

        let mut acc = StreamAccumulator::new();
        let mut started_tools = Vec::new();
        for line in sse_lines {
            let done = acc
                .feed_sse_line(line, &mut |ev| {
                    if let StreamDelta::ToolCallStarted { name } = ev {
                        started_tools.push(name);
                    }
                })
                .unwrap();
            if done {
                break;
            }
        }

        let outcome = acc.into_outcome(420);
        assert_eq!(started_tools, vec!["read_file"]);
        assert_eq!(outcome.reasoning_content, "Checking manifest");
        assert_eq!(outcome.finish_reason, "tool_calls");
        assert_eq!(outcome.tool_calls.len(), 1);
        assert_eq!(outcome.tool_calls[0].id, "call_abc");
        assert_eq!(outcome.tool_calls[0].function.name, "read_file");
        assert_eq!(
            outcome.tool_calls[0].function.arguments,
            r#"{"path":"manifest.txt"}"#
        );
        assert_eq!(outcome.usage.prompt_tokens, 340);
        assert_eq!(outcome.usage.cached_tokens, 120);
        assert_eq!(outcome.usage.completion_tokens, 28);
        assert_eq!(
            outcome
                .timings
                .as_ref()
                .and_then(|t| t.predicted_per_second),
            Some(84.5)
        );
    }

    #[test]
    fn request_body_sets_only_verified_basalt_fields() {
        let mut cfg = Config::default();
        cfg.generation.reasoning_effort = Some("off".to_string());
        cfg.generation.temperature = Some(0.3);
        let body = build_request_body(&cfg, &[ApiMessage::user("hi")], None);
        assert_eq!(body["model"], "qwen4-uncensored");
        assert_eq!(body["enable_thinking"], Value::Bool(false));
        assert!(body.get("reasoning_effort").is_none());
        assert_eq!(body["temperature"], 0.3);
        assert_eq!(body["stream_options"]["include_usage"], Value::Bool(true));
        assert!(body.get("tools").is_none());
    }
}

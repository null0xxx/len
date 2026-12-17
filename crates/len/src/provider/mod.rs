//! Local LLM transport seam and adapters (Wave 2).

pub mod http;
pub mod network;
pub mod replay;
pub mod wire;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use len_core::{
    ApiMessage, CompletionOutcome, MAX_COMPLETION_BYTES, MAX_METADATA_BODY_BYTES,
    MAX_SSE_LINE_BYTES, MAX_TOOL_ARGS_BYTES, MAX_TOOL_CALLS_PER_ROUND, NetworkPolicy,
    ProviderError, ReasoningHistoryPolicy, StreamDelta, ThinkMode,
};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

pub use http::LocalHttpProvider;
pub use network::{PolicyDnsResolver, ResolvedEndpoint, is_ip_allowed, validate_endpoint};
pub use replay::{ReplayMockProvider, ReplayTurn};
pub use wire::{build_chat_completion_payload, parse_retry_after_header};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type DeltaSink<'a> = &'a mut (dyn FnMut(StreamDelta) + Send + 'a);

/// Redacted API key wrapper — never prints raw secret material in `Debug` or `Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretKey(String);

impl SecretKey {
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

impl fmt::Display for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Read optional `LEN_API_KEY` from process environment, treating empty/whitespace values as unset.
#[must_use]
pub fn api_key_from_env() -> Option<SecretKey> {
    std::env::var("LEN_API_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(SecretKey::new)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeoutConfig {
    pub connect: Duration,
    pub first_event: Duration,
    pub stream_idle: Duration,
    pub health_probe: Duration,
    pub metadata_probe: Duration,
    pub retry_after_min: Duration,
    pub retry_after_max: Duration,
    pub retry_total_wait: Duration,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            first_event: Duration::from_secs(300),
            stream_idle: Duration::from_secs(90),
            health_probe: Duration::from_secs(2),
            metadata_probe: Duration::from_secs(10),
            retry_after_min: Duration::from_millis(250),
            retry_after_max: Duration::from_secs(30),
            retry_total_wait: Duration::from_secs(120),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SamplingConfig {
    pub temperature: Option<f64>,
    pub top_p: Option<f64>,
    pub top_k: Option<i32>,
    pub min_p: Option<f64>,
    pub repetition_penalty: Option<f64>,
    pub presence_penalty: Option<f64>,
    pub frequency_penalty: Option<f64>,
    pub seed: Option<i64>,
    pub reasoning_effort: Option<String>,
    pub enable_thinking: Option<bool>,
    pub return_progress: Option<bool>,
    pub stream_options_include_usage: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireByteCaps {
    pub max_metadata_body_bytes: usize,
    pub max_completion_bytes: usize,
    pub max_sse_line_bytes: usize,
    pub max_tool_calls_per_round: usize,
    pub max_tool_args_bytes: usize,
}

impl Default for WireByteCaps {
    fn default() -> Self {
        Self {
            max_metadata_body_bytes: MAX_METADATA_BODY_BYTES,
            max_completion_bytes: MAX_COMPLETION_BYTES,
            max_sse_line_bytes: MAX_SSE_LINE_BYTES,
            max_tool_calls_per_round: MAX_TOOL_CALLS_PER_ROUND,
            max_tool_args_bytes: MAX_TOOL_ARGS_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ProviderConfig {
    pub base_url: String,
    pub unix_socket: Option<PathBuf>,
    pub model: Option<String>,
    pub network_policy: NetworkPolicy,
    pub api_key: Option<SecretKey>,
    pub allow_plaintext_auth: bool,
    pub think_mode: ThinkMode,
    pub reasoning_history_policy: ReasoningHistoryPolicy,
    pub session_id: String,
    pub stream: bool,
    pub max_tokens: Option<u32>,
    pub timeouts: TimeoutConfig,
    pub sampling: SamplingConfig,
    pub caps: WireByteCaps,
    pub tls_ca_cert_pem: Option<Vec<u8>>,
    pub extra_body: BTreeMap<String, Value>,
}

impl Default for ProviderConfig {
    fn default() -> Self {
        Self {
            base_url: "http://127.0.0.1:8080/v1".to_string(),
            unix_socket: None,
            model: None,
            network_policy: NetworkPolicy::Loopback,
            api_key: None,
            allow_plaintext_auth: false,
            think_mode: ThinkMode::Tagged,
            reasoning_history_policy: ReasoningHistoryPolicy::CurrentTurn,
            session_id: String::new(),
            stream: true,
            max_tokens: None,
            timeouts: TimeoutConfig::default(),
            sampling: SamplingConfig::default(),
            caps: WireByteCaps::default(),
            tls_ca_cert_pem: None,
            extra_body: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ModelLoadStatus {
    Loaded,
    Loading,
    Unloaded,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModelInfo {
    pub id: String,
    pub context_length: Option<u32>,
    pub status: ModelLoadStatus,
    pub loaded: Option<bool>,
    pub supports_tools: Option<bool>,
    pub supports_reasoning: Option<bool>,
    pub preserve_thinking: Option<bool>,
    pub supports_return_progress: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HealthInfo {
    pub available: bool,
    pub supported: bool,
    pub loading: bool,
    pub status_text: Option<String>,
    pub slots_idle: Option<u32>,
    pub slots_processing: Option<u32>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PropsInfo {
    pub context_length: Option<u32>,
    pub total_slots: Option<u32>,
    pub preserve_thinking: Option<bool>,
    pub supports_tools: Option<bool>,
    pub supports_return_progress: Option<bool>,
    pub supports_enable_thinking: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerCapabilities {
    pub context_length: Option<u32>,
    pub model_loaded: Option<bool>,
    pub preserve_thinking: bool,
    pub supports_tools: Option<bool>,
    pub supports_return_progress: bool,
    pub supports_enable_thinking: bool,
    pub effective_reasoning_history: ReasoningHistoryPolicy,
    pub disabled_fields: BTreeSet<String>,
    pub props_probed: bool,
}

impl ServerCapabilities {
    pub fn apply_props(&mut self, props: &PropsInfo) {
        if let Some(ctx) = props.context_length {
            self.context_length = Some(ctx);
        }
        if props.preserve_thinking == Some(true) {
            self.promote_preserve_thinking();
        }
        if let Some(st) = props.supports_tools {
            self.supports_tools = Some(st);
        }
        if props.supports_return_progress == Some(true) {
            self.supports_return_progress = true;
        }
        if props.supports_enable_thinking == Some(true) {
            self.supports_enable_thinking = true;
        }
        self.props_probed = true;
    }

    pub fn apply_model(&mut self, model: &ModelInfo) {
        self.context_length = model.context_length;
        self.model_loaded = model.loaded;
        if let Some(st) = model.supports_tools {
            self.supports_tools = Some(st);
        }
        if model.preserve_thinking == Some(true) {
            self.promote_preserve_thinking();
        }
        if model.supports_return_progress == Some(true) {
            self.supports_return_progress = true;
        }
    }

    fn promote_preserve_thinking(&mut self) {
        self.preserve_thinking = true;
        if self.effective_reasoning_history == ReasoningHistoryPolicy::CurrentTurn
            && !self.disabled_fields.contains("reasoning_content")
            && !self.disabled_fields.contains("reasoning")
        {
            self.effective_reasoning_history = ReasoningHistoryPolicy::PreserveAll;
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeReport {
    pub models: Vec<ModelInfo>,
    pub selected_model: Option<String>,
    pub auto_selected: bool,
    pub selected_model_loaded: bool,
    pub context_length: Option<u32>,
    pub health: HealthInfo,
    pub props: Option<PropsInfo>,
    pub capabilities: ServerCapabilities,
}

impl ProbeReport {
    #[must_use]
    pub fn first_loaded_model(&self) -> Option<&ModelInfo> {
        self.models.iter().find(|m| m.loaded == Some(true))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CompletionRequest {
    pub messages: Vec<ApiMessage>,
    pub tools: Vec<Value>,
    pub model: Option<String>,
    pub max_tokens: Option<u32>,
    pub session_id: Option<String>,
    pub reasoning_history_policy: Option<ReasoningHistoryPolicy>,
    pub disabled_fields: BTreeSet<String>,
    pub stream: Option<bool>,
    pub request_seq: u64,
}

impl Default for CompletionRequest {
    fn default() -> Self {
        Self {
            messages: Vec::new(),
            tools: Vec::new(),
            model: None,
            max_tokens: None,
            session_id: None,
            reasoning_history_policy: None,
            disabled_fields: BTreeSet::new(),
            stream: None,
            request_seq: 1,
        }
    }
}

impl CompletionRequest {
    #[must_use]
    pub fn new(messages: Vec<ApiMessage>, tools: Vec<Value>) -> Self {
        Self {
            messages,
            tools,
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderTransportError {
    Protocol(ProviderError),
    InvalidEndpoint(String),
    NetworkPolicyDenied { host: String, detail: String },
    PlaintextAuthRefused(String),
    TlsFeatureDisabled(String),
    MetadataTooLarge { bytes: usize, limit: usize },
    FirstEventTimeout,
    StreamIdleTimeout,
    Cancelled,
    Transport(String),
    ReplayExhausted,
}

impl ProviderTransportError {
    #[must_use]
    pub fn http_status_and_body(&self) -> (Option<u16>, &str) {
        match self {
            Self::Protocol(ProviderError::HttpStatus { status, body, .. }) => {
                (Some(*status), body.as_str())
            }
            _ => (None, ""),
        }
    }

    #[must_use]
    pub fn into_provider_error(&self) -> ProviderError {
        match self {
            Self::Protocol(err) => err.clone(),
            other => ProviderError::StreamError(other.to_string()),
        }
    }
}

impl fmt::Display for ProviderTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(err) => err.fmt(f),
            Self::InvalidEndpoint(msg) => write!(f, "invalid provider endpoint: {msg}"),
            Self::NetworkPolicyDenied { host, detail } => {
                write!(f, "network policy denied host '{host}': {detail}")
            }
            Self::PlaintextAuthRefused(msg) => write!(f, "{msg}"),
            Self::TlsFeatureDisabled(msg) => write!(f, "{msg}"),
            Self::MetadataTooLarge { bytes, limit } => write!(
                f,
                "metadata response ({bytes} bytes) exceeded maximum cap ({limit} bytes)"
            ),
            Self::FirstEventTimeout => {
                write!(f, "timed out waiting for first stream event from provider")
            }
            Self::StreamIdleTimeout => {
                write!(f, "stream went idle before completing [DONE]")
            }
            Self::Cancelled => write!(f, "provider operation cancelled"),
            Self::Transport(msg) => write!(f, "provider transport error: {msg}"),
            Self::ReplayExhausted => {
                write!(f, "replay mock provider has no remaining scripted turns")
            }
        }
    }
}

impl std::error::Error for ProviderTransportError {}

impl From<ProviderError> for ProviderTransportError {
    fn from(err: ProviderError) -> Self {
        Self::Protocol(err)
    }
}

pub trait LlmTransport: Send + Sync {
    fn probe<'a>(
        &'a self,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<ProbeReport, ProviderTransportError>>;

    fn probe_props_if_ready<'a>(
        &'a self,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<Option<PropsInfo>, ProviderTransportError>>;

    fn chat_completion<'a>(
        &'a self,
        request: CompletionRequest,
        on_delta: DeltaSink<'a>,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<CompletionOutcome, ProviderTransportError>>;

    fn capabilities(&self) -> ServerCapabilities;

    fn session_id(&self) -> String;

    fn set_session_id(&self, session_id: String);
}

#[cfg(test)]
mod tests;

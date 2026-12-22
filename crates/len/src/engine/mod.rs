//! Unified Tokio engine driver coordinating `len-core` with provider, workspace, and store adapters.

mod cancel;
mod driver;
mod hydrate;

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use len_core::{
    ActorSandboxMode, ConfirmId, EnginePhase, ExecutionMode, OpId, ProposalId,
    ProposalUserDecision, ShadowId, StreamDelta, Timings, TokenCalibration, Turn, TurnId,
    TurnOutcome, WorkspaceState,
};

use crate::config::{AppConfig, ConfigError, RuntimeConfig, XdgDirs};
use crate::provider::{
    HealthInfo, ModelInfo, ProbeReport, ProviderConfig, ProviderTransportError, SamplingConfig,
    SecretKey, TimeoutConfig, WireByteCaps, api_key_from_env,
};
use crate::store::flight::FlightConfig;
use crate::store::gc::{GcPolicy, GcReport};
use crate::store::index::{SearchHit, SessionSummary};
use crate::store::jsonl::{ForkResult, ForkTarget};
use crate::store::{StoreError, StorePaths};
use crate::workspace::{
    AmendStageOutput, ChangePreview, CommitOutcome, LawAuthPreview, RevertCommitOutcome,
    RevertStageOutput, SandboxExecPaths, ShadowStatus, StagedProposal, ToolResult,
    UnmanagedStorageRoots, WorkspaceConfig, WorkspaceError,
};

pub use cancel::EngineHandle;
pub use driver::{EngineDriver, SessionDriver};

/// Configuration options controlling `EngineDriver` startup and runtime behavior.
#[derive(Debug, Clone)]
pub struct DriverConfig {
    pub approve_commands: bool,
    pub trust_law: bool,
    pub ephemeral: bool,
    pub resume_session_id: Option<String>,
    pub actor_cargo_home: Option<PathBuf>,
    pub sandbox_exec: SandboxExecPaths,
    pub default_command_timeout_secs: Option<u64>,
    pub flight: Option<FlightConfig>,
    pub event_channel_capacity: usize,
    pub command_channel_capacity: usize,
    pub auto_probe_on_start: bool,
}

impl Default for DriverConfig {
    fn default() -> Self {
        Self {
            approve_commands: false,
            trust_law: false,
            ephemeral: false,
            resume_session_id: None,
            actor_cargo_home: None,
            sandbox_exec: SandboxExecPaths::default(),
            default_command_timeout_secs: None,
            flight: None,
            event_channel_capacity: 512,
            command_channel_capacity: 64,
            auto_probe_on_start: false,
        }
    }
}

/// Cohesive error type across engine driver initialization, execution, and persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    Config(ConfigError),
    Provider(ProviderTransportError),
    Workspace(WorkspaceError),
    Store(StoreError),
    InvalidState(String),
    ChannelClosed,
    Io(String),
}

impl EngineError {
    /// Machine-readable error code aligned with CLI / JSON / oneshot error contracts (`LAW.md` Law IV.3).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "config_error",
            Self::Workspace(err) => err.code(),
            Self::Provider(err) => match err {
                ProviderTransportError::PlaintextAuthRefused(_) => "plaintext_auth_refused",
                ProviderTransportError::NetworkPolicyDenied { .. } => "network_policy_denied",
                ProviderTransportError::TlsFeatureDisabled(_) => "tls_feature_disabled",
                ProviderTransportError::InvalidEndpoint(_) => "invalid_endpoint",
                ProviderTransportError::Cancelled => "cancelled",
                _ => "provider_error",
            },
            Self::Store(err) => match err {
                StoreError::SessionLocked { .. } => "session_locked",
                StoreError::PermissionError { .. } | StoreError::InvalidFileType { .. } => {
                    "unsafe_session_file"
                }
                StoreError::InvalidPath { .. } | StoreError::ForkTargetNotFound { .. } => {
                    "invalid_session_arg"
                }
                StoreError::SessionNotFound { .. } | StoreError::NotFound { .. } => {
                    "session_not_found"
                }
                StoreError::Corruption { .. } => "session_corrupt",
                _ => "store_error",
            },
            Self::InvalidState(_) | Self::ChannelClosed | Self::Io(_) => "engine_error",
        }
    }

    /// Whether this error corresponds to a policy, approval, CAS, probe, or context gate failure.
    #[must_use]
    pub const fn is_gate_error(&self) -> bool {
        match self {
            Self::Workspace(err) => err.is_gate_error(),
            Self::Provider(err) => matches!(
                err,
                ProviderTransportError::PlaintextAuthRefused(_)
                    | ProviderTransportError::NetworkPolicyDenied { .. }
                    | ProviderTransportError::TlsFeatureDisabled(_)
            ),
            Self::Store(err) => matches!(
                err,
                StoreError::SessionLocked { .. }
                    | StoreError::PermissionError { .. }
                    | StoreError::InvalidFileType { .. }
            ),
            _ => false,
        }
    }

    /// Map engine failure into frozen CLI exit codes (`LAW.md` Law IV.3).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Config(_) => 2,
            Self::Workspace(err) if err.is_gate_error() => 3,
            Self::Provider(err) => match err {
                ProviderTransportError::PlaintextAuthRefused(_)
                | ProviderTransportError::NetworkPolicyDenied { .. }
                | ProviderTransportError::TlsFeatureDisabled(_) => 3,
                ProviderTransportError::InvalidEndpoint(_) => 2,
                ProviderTransportError::Cancelled => 130,
                _ => 1,
            },
            Self::Store(err) => match err {
                StoreError::SessionLocked { .. }
                | StoreError::PermissionError { .. }
                | StoreError::InvalidFileType { .. } => 3,
                StoreError::InvalidPath { .. }
                | StoreError::ForkTargetNotFound { .. }
                | StoreError::SessionNotFound { .. }
                | StoreError::NotFound { .. } => 2,
                _ => 1,
            },
            _ => 1,
        }
    }
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(err) => err.fmt(f),
            Self::Provider(err) => err.fmt(f),
            Self::Workspace(err) => err.fmt(f),
            Self::Store(err) => err.fmt(f),
            Self::InvalidState(msg) => write!(f, "invalid engine state: {msg}"),
            Self::ChannelClosed => write!(f, "engine command or event channel closed"),
            Self::Io(msg) => write!(f, "engine I/O error: {msg}"),
        }
    }
}

impl std::error::Error for EngineError {}

impl From<ConfigError> for EngineError {
    fn from(value: ConfigError) -> Self {
        Self::Config(value)
    }
}

impl From<ProviderTransportError> for EngineError {
    fn from(value: ProviderTransportError) -> Self {
        Self::Provider(value)
    }
}

impl From<WorkspaceError> for EngineError {
    fn from(value: WorkspaceError) -> Self {
        Self::Workspace(value)
    }
}

impl From<StoreError> for EngineError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}

/// Project an [`AppConfig`] and explicit optional API key into a [`ProviderConfig`].
#[must_use]
pub fn provider_config_from_app(
    app: &AppConfig,
    session_id: impl Into<String>,
    api_key: Option<SecretKey>,
) -> ProviderConfig {
    ProviderConfig {
        base_url: app.base_url.clone(),
        unix_socket: None,
        model: app.model.clone(),
        network_policy: app.network_policy,
        api_key,
        allow_plaintext_auth: app.allow_plaintext_auth,
        think_mode: app.generation.think_mode,
        reasoning_history_policy: app.generation.reasoning_history,
        session_id: session_id.into(),
        stream: app.stream,
        max_tokens: app.generation.max_tokens,
        timeouts: TimeoutConfig {
            connect: Duration::from_secs(app.provider.connect_timeout_secs),
            first_event: Duration::from_secs(app.provider.first_event_timeout_secs),
            stream_idle: Duration::from_secs(app.provider.stream_idle_timeout_secs),
            ..TimeoutConfig::default()
        },
        sampling: SamplingConfig {
            temperature: app.generation.temperature,
            top_p: app.generation.top_p,
            top_k: app.generation.top_k,
            min_p: app.generation.min_p,
            repetition_penalty: app.generation.repetition_penalty,
            presence_penalty: app.generation.presence_penalty,
            frequency_penalty: app.generation.frequency_penalty,
            seed: app.generation.seed,
            reasoning_effort: app.generation.reasoning_effort.clone(),
            enable_thinking: app.generation.enable_thinking,
            return_progress: None,
            stream_options_include_usage: None,
        },
        caps: WireByteCaps::default(),
        tls_ca_cert_pem: None,
        extra_body: app.generation.validated_extra_body().unwrap_or_default(),
    }
}

/// Project a [`RuntimeConfig`] into a [`ProviderConfig`], reading `LEN_API_KEY` via
/// [`api_key_from_env`].
#[must_use]
pub fn provider_config_from_runtime(
    runtime: &RuntimeConfig,
    session_id: impl Into<String>,
) -> ProviderConfig {
    provider_config_from_app(&runtime.config, session_id, api_key_from_env())
}

/// Project [`XdgDirs`] into parent-directory [`UnmanagedStorageRoots`] so unmanaged shadow and undo
/// trees align with `len`'s XDG hierarchy without reading process environment variables.
#[must_use]
pub fn unmanaged_roots_from_xdg(xdg: &XdgDirs) -> UnmanagedStorageRoots {
    UnmanagedStorageRoots {
        xdg_cache_home: xdg.cache_dir.parent().map(Path::to_path_buf),
        xdg_data_home: xdg.data_dir.parent().map(Path::to_path_buf),
        home: None,
        var_tmp_root: None,
    }
}

/// Project a [`RuntimeConfig`] and [`DriverConfig`] into a [`WorkspaceConfig`].
#[must_use]
pub fn workspace_config_from_runtime(
    runtime: &RuntimeConfig,
    session_id: impl Into<String>,
    driver: &DriverConfig,
) -> WorkspaceConfig {
    let mut actor_sandbox = runtime.effective_actor_sandbox_policy();
    actor_sandbox.cargo_home = driver.actor_cargo_home.clone();
    WorkspaceConfig {
        execution_mode: runtime.config.execution_mode,
        trust_law: driver.trust_law,
        actor_sandbox,
        actor_read_allow: Vec::new(),
        actor_cargo_home: None,
        max_read_bytes: runtime.config.tools.max_read_bytes,
        max_dir_entries: runtime.config.tools.max_dir_entries,
        max_search_matches: runtime.config.tools.max_search_matches,
        default_command_timeout_secs: driver
            .default_command_timeout_secs
            .unwrap_or(runtime.config.tools.default_command_timeout_secs),
        session_id: session_id.into(),
        unmanaged_roots: Some(unmanaged_roots_from_xdg(&runtime.xdg)),
        sandbox_exec: driver.sandbox_exec.clone(),
        protected_dirs: vec![
            runtime.xdg.config_dir.clone(),
            runtime.xdg.data_dir.clone(),
            runtime.xdg.cache_dir.clone(),
            runtime.xdg.state_dir.clone(),
        ],
    }
}

/// Derive XDG [`StorePaths`] from a [`RuntimeConfig`].
#[must_use]
pub fn store_paths_from_runtime(runtime: &RuntimeConfig) -> StorePaths {
    runtime.xdg.to_store_paths()
}

/// Frontend snapshot of current engine, provider, context, and workspace governance status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusSnapshot {
    pub session_commands_approved: bool,
    pub session_edits_approved: bool,
    pub session_id: String,
    pub session_seq: u64,
    pub phase: EnginePhase,
    pub execution_mode: ExecutionMode,
    pub actor_sandbox_mode: ActorSandboxMode,
    pub workspace_state: WorkspaceState,
    pub workspace_root: PathBuf,
    pub head_hash: Option<String>,
    pub world_hash: Option<String>,
    pub law_hash: Option<String>,
    pub energy: Option<u64>,
    pub active_shadow: Option<ShadowStatus>,
    pub amend_mode: bool,
    pub amend_committing: bool,
    pub model: Option<String>,
    pub available_models: Vec<ModelInfo>,
    pub server_online: bool,
    pub server_health: Option<HealthInfo>,
    pub max_context: u32,
    pub estimated_prompt_tokens: u32,
    pub effective_budget: u32,
    pub turn_count: usize,
    pub active_turn_count: usize,
    pub first_active_turn: usize,
    pub calibration: TokenCalibration,
    pub disabled_fields: BTreeSet<String>,
}

/// Law Authorization modal payload surfaced prior to running governed probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LawAuthView {
    pub confirm_id: ConfirmId,
    pub op_id: OpId,
    pub shadow_id: ShadowId,
    pub law_hash: String,
    pub formatted_summary: String,
    pub detail: Option<LawAuthPreview>,
}

/// Staged shadow proposal payload surfaced to the Approval Workspace or headless gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalView {
    pub confirm_id: ConfirmId,
    pub proposal_id: ProposalId,
    pub shadow_id: ShadowId,
    pub preview: String,
    pub energy_before: u64,
    pub energy_after: u64,
    pub needs_confirm: bool,
    pub staged: Option<StagedProposal>,
}

/// Staged revert confirmation payload surfaced prior to committing `/revert`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevertView {
    pub confirm_id: ConfirmId,
    pub op_id: OpId,
    pub expected_head: String,
    pub preview: String,
    pub detail: Option<RevertStageOutput>,
}

/// Ask-mode `run_command` execution approval request surfaced to the frontend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandApprovalRequest {
    pub op_id: OpId,
    pub call_id: String,
    pub command: String,
    pub cwd: Option<String>,
    pub timeout_secs: Option<u64>,
    pub actor_sandbox_mode: ActorSandboxMode,
    pub raw_arguments: String,
    /// Set if the question is about changing a live file. `command` is then empty.
    pub change: Option<ChangePreview>,
}

/// Commands accepted by [`EngineDriver`] from TUI and headless CLI frontends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiCommand {
    RevokeCommandApproval,
    SubmitPrompt {
        prompt: String,
    },
    CommandApprovalDecision {
        op_id: OpId,
        approved: bool,
        approve_for_session: bool,
    },
    LawApprovalDecision {
        confirm_id: ConfirmId,
        approved: bool,
    },
    ProposalDecision {
        confirm_id: ConfirmId,
        decision: ProposalUserDecision,
        feedback: Option<String>,
    },
    CommitShadow {
        message: String,
    },
    DiscardShadow,
    EnterAmend,
    ExitAmend,
    StageAmend,
    CommitAmend {
        proposal_id: ProposalId,
        approved: bool,
        message: String,
    },
    RequestRevert,
    RevertDecision {
        confirm_id: ConfirmId,
        approved: bool,
        force: bool,
    },
    Compact,
    NewSession,
    SetModel {
        model: String,
    },
    SetMode {
        mode: ExecutionMode,
    },
    SetActorSandboxMode(ActorSandboxMode),
    ProbeServer,
    RefreshStatus,
    ListSessions {
        limit: usize,
    },
    SearchSessions {
        query: String,
        limit: usize,
    },
    OpenSession {
        session_id: String,
    },
    ForkSession {
        source_session_id: Option<String>,
        target: ForkTarget,
        open_forked: bool,
    },
    RewindSession {
        target_id: String,
        reason: Option<String>,
    },
    RunGc {
        policy: Option<GcPolicy>,
    },
    Cancel,
    Shutdown,
}

/// Events emitted by [`EngineDriver`] to TUI and headless CLI frontends.
#[derive(Debug, Clone, PartialEq)]
pub enum UiEvent {
    StatusUpdated(StatusSnapshot),
    ServerProbeResult {
        online: bool,
        report: Option<ProbeReport>,
        error: Option<String>,
        status: StatusSnapshot,
    },
    TurnStarted {
        turn_id: TurnId,
        user_prompt: String,
        status: StatusSnapshot,
    },
    StreamDelta {
        turn_id: TurnId,
        delta: StreamDelta,
    },
    ToolStarted {
        round_index: usize,
        op_id: OpId,
        turn_id: TurnId,
        call_id: String,
        name: String,
        raw_arguments: String,
    },
    CommandApprovalRequested(CommandApprovalRequest),
    ToolFinished {
        op_id: OpId,
        turn_id: TurnId,
        call_id: String,
        name: String,
        result: ToolResult,
        duration_ms: u64,
        status: StatusSnapshot,
    },
    LawApprovalRequested(LawAuthView),
    ProposalApprovalRequested(ProposalView),
    ProposalCommitted {
        proposal_id: ProposalId,
        outcome: CommitOutcome,
        status: StatusSnapshot,
    },
    ShadowDiscarded {
        shadow_id: ShadowId,
        status: StatusSnapshot,
    },
    AmendModeChanged {
        active: bool,
        status: StatusSnapshot,
    },
    AmendStaged(AmendStageOutput),
    AmendCommitted {
        proposal_id: ProposalId,
        outcome: CommitOutcome,
        status: StatusSnapshot,
    },
    RevertApprovalRequested(RevertView),
    RevertCommitted {
        outcome: RevertCommitOutcome,
        status: StatusSnapshot,
    },
    ContextCompacted {
        dropped_turns: usize,
        stubbed_tool_outputs: usize,
        status: StatusSnapshot,
    },
    TurnFinished {
        turn_id: TurnId,
        outcome: TurnOutcome,
        detail: Option<String>,
        turn: Option<Turn>,
        timings: Option<Timings>,
        wall_ms: u64,
        status: StatusSnapshot,
    },
    SessionReset {
        session_id: String,
        session_seq: u64,
        status: StatusSnapshot,
    },
    ModelChanged {
        model: String,
        status: StatusSnapshot,
    },
    ModeChanged {
        mode: ExecutionMode,
        status: StatusSnapshot,
    },
    SessionsListed {
        sessions: Vec<SessionSummary>,
    },
    SessionSearchResults {
        query: String,
        hits: Vec<SearchHit>,
    },
    SessionOpened {
        session_id: String,
        turns: Vec<Turn>,
        compacted_summary: Option<String>,
        pinned_state_block: Option<String>,
        status: StatusSnapshot,
    },
    SessionForked {
        result: ForkResult,
        opened: bool,
        status: StatusSnapshot,
    },
    SessionRewound {
        session_id: String,
        target_id: String,
        turns: Vec<Turn>,
        compacted_summary: Option<String>,
        pinned_state_block: Option<String>,
        status: StatusSnapshot,
    },
    GcCompleted {
        report: GcReport,
    },
    Notice {
        message: String,
    },
    Error {
        message: String,
        code: Option<String>,
        is_gate_error: bool,
    },
}

#[cfg(test)]
mod tests;

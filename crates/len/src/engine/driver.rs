use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use len_core::{
    ActorSandboxMode, ConfirmId, CoreEffect, CoreInput, CorePolicy, Engine, EnginePhase,
    ExecutionMode, GovernanceKind, GovernanceStage, OpId, ProposalId, ProposalUserDecision,
    ShadowId, Timings, Turn, TurnId, is_tool_permitted, session_tool_schemas,
};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::RuntimeConfig;
use crate::provider::{
    CompletionRequest, HealthInfo, LlmTransport, LocalHttpProvider, ModelInfo, ProbeReport,
    PropsInfo, ProviderTransportError,
};
use crate::store::flight::{FlightEvent, FlightRecorder};
use crate::store::gc::{GcPolicy, GcReport, run_gc};
use crate::store::index::SessionIndex;
use crate::store::jsonl::{ForkTarget, RecordKind, SessionMeta};
use crate::store::{EphemeralStore, SessionHandle, SessionStore, StorePaths, XdgJsonlStore};
use crate::workspace::{
    ChangePreview, CommitOutcome, LawAuthPreview, RevertCommitOutcome, RevertStageOutput,
    StageGovernanceOutcome, StagedProposal, ToolContext, ToolResult, Workspace, WorkspaceError,
    WorkspaceInspection, open_workspace,
};

use super::cancel::{ActiveCancelRegistry, CancelSignal, EngineHandle};
use super::hydrate::{
    CompactionPersistCursor, ReplayItem, SessionHydration, hydrate_engine_from_items_with_seq,
    hydrate_engine_from_records, list_sessions_from_store, search_sessions_in_store,
};
use super::{
    CommandApprovalRequest, DriverConfig, EngineError, LawAuthView, ProposalView, RevertView,
    StatusSnapshot, UiCommand, UiEvent, provider_config_from_runtime, store_paths_from_runtime,
    workspace_config_from_runtime,
};

const NOOP_PROPOSAL_ID: u64 = u64::MAX;

struct DriverBootstrap {
    session_handle: Box<dyn SessionHandle>,
    workspace: Box<dyn Workspace>,
    inspection: WorkspaceInspection,
    flight: Option<FlightRecorder>,
}

/// Convenience session bundle pairing [`EngineHandle`], bounded [`UiEvent`] stream, and driver task.
pub struct SessionDriver {
    pub handle: EngineHandle,
    pub events: mpsc::Receiver<UiEvent>,
    pub task: JoinHandle<Result<(), EngineError>>,
}

impl SessionDriver {
    /// Start an [`EngineDriver`] on Tokio with its configured bounded channels.
    #[must_use]
    pub fn start(driver: EngineDriver) -> Self {
        driver.spawn()
    }

    /// Send a [`UiCommand`] to the running engine driver.
    pub async fn send(&self, cmd: UiCommand) -> Result<(), EngineError> {
        self.handle.send(cmd).await
    }

    /// Receive the next [`UiEvent`] from the bounded frontend channel.
    pub async fn recv(&mut self) -> Option<UiEvent> {
        self.events.recv().await
    }

    /// Trigger immediate cancellation across all active operations.
    pub fn cancel(&self) {
        self.handle.cancel();
    }

    /// Shut down the driver cleanly, reaping all in-flight tasks and child namespaces.
    pub async fn shutdown(self) -> Result<(), EngineError> {
        drop(self.events);
        let _ = self.handle.shutdown().await;
        self.task
            .await
            .map_err(|e| EngineError::Io(format!("engine driver task join error: {e}")))?
    }
}

enum FlightMsg {
    Event(FlightEvent),
    Flush(oneshot::Sender<()>),
}

struct FlightHandle {
    tx: mpsc::UnboundedSender<FlightMsg>,
    worker: JoinHandle<()>,
}

impl FlightHandle {
    fn spawn(mut recorder: FlightRecorder) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<FlightMsg>();
        let worker = tokio::task::spawn_blocking(move || {
            while let Some(msg) = rx.blocking_recv() {
                match msg {
                    FlightMsg::Event(ev) => {
                        let _ = recorder.record(&ev);
                    }
                    FlightMsg::Flush(ack) => {
                        let _ = ack.send(());
                    }
                }
            }
        });
        Self { tx, worker }
    }

    fn record(&self, event: FlightEvent) {
        let _ = self.tx.send(FlightMsg::Event(event));
    }

    async fn flush(&self) {
        let (ack_tx, ack_rx) = oneshot::channel();
        if self.tx.send(FlightMsg::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.await;
        }
    }

    async fn finish(self) {
        drop(self.tx);
        let _ = self.worker.await;
    }
}

enum TaskEvent {
    CompletionDelta {
        op_id: OpId,
        delta: len_core::StreamDelta,
    },
    CompletionFinished {
        op_id: OpId,
        outcome: len_core::CompletionOutcome,
    },
    CompletionFailed {
        op_id: OpId,
        err: ProviderTransportError,
    },
    CompactSummaryFinished {
        op_id: OpId,
        summary: String,
    },
    CompactSummaryFailed {
        op_id: OpId,
        err: ProviderTransportError,
    },
    ToolExecuted {
        op_id: OpId,
        call_id: String,
        name: String,
        raw_arguments: String,
        turn_id: TurnId,
        already_approved: bool,
        law_preview: Option<Box<LawAuthPreview>>,
        change: Option<ChangePreview>,
        ws: Box<dyn Workspace>,
        inspection: WorkspaceInspection,
        result: ToolResult,
        duration_ms: u64,
    },
    GovernanceStaged {
        op_id: OpId,
        kind: GovernanceKind,
        ws: Box<dyn Workspace>,
        inspection: WorkspaceInspection,
        result: Result<StageGovernanceOutcome, WorkspaceError>,
    },
    AuthorizeAndStageFinished {
        op_id: OpId,
        ws: Box<dyn Workspace>,
        inspection: WorkspaceInspection,
        result: Result<StagedProposal, WorkspaceError>,
    },
    ProposalCommitted {
        op_id: OpId,
        proposal_id: ProposalId,
        ws: Box<dyn Workspace>,
        inspection: WorkspaceInspection,
        result: Result<CommitOutcome, WorkspaceError>,
    },
    RevertStaged {
        op_id: OpId,
        ws: Box<dyn Workspace>,
        inspection: WorkspaceInspection,
        result: Result<RevertStageOutput, WorkspaceError>,
    },
    RevertCommitted {
        op_id: OpId,
        ws: Box<dyn Workspace>,
        inspection: WorkspaceInspection,
        result: Result<RevertCommitOutcome, WorkspaceError>,
    },
    AmendCommitted {
        proposal_id: ProposalId,
        ws: Box<dyn Workspace>,
        inspection: WorkspaceInspection,
        result: Result<CommitOutcome, WorkspaceError>,
    },
    ServerProbed {
        result: Result<ProbeReport, ProviderTransportError>,
    },
    PropsProbed {
        result: Result<Option<PropsInfo>, ProviderTransportError>,
    },
}

const MAX_COMPACT_SUMMARY_TOKENS: u32 = 4096;

/// Compaction replaces history, so accept only a complete summary. The core still treats
/// an empty one as a bare boundary, which hydration needs for stored sessions.
fn usable_summary(outcome: len_core::CompletionOutcome) -> Result<String, ProviderTransportError> {
    let reason = if outcome.finish_reason == "length" {
        "the summary was cut off at its token limit"
    } else if outcome.content.trim().is_empty() {
        "the model returned an empty summary"
    } else {
        return Ok(outcome.content);
    };
    Err(ProviderTransportError::Transport(reason.to_string()))
}

struct InFlightOp {
    cancel: CancelSignal,
    join: JoinHandle<()>,
}

enum ToolGrant {
    Ordinary,
    Command,
    /// The digest of one reviewed change to a live file.
    Change(String),
    Probe(Box<LawAuthPreview>),
}

struct PendingTool {
    op_id: OpId,
    call_id: String,
    name: String,
    raw_arguments: String,
    turn_id: TurnId,
    /// Set if consent concerns a change to a live file instead of a command.
    change: Option<ChangePreview>,
}

#[derive(Debug, Clone, Copy)]
enum NoopGovernance {
    AmendDefer {
        proposal_id: ProposalId,
    },
    NoChanges {
        proposal_id: ProposalId,
        kind: GovernanceKind,
    },
}

impl NoopGovernance {
    fn proposal_id(self) -> ProposalId {
        match self {
            Self::AmendDefer { proposal_id } | Self::NoChanges { proposal_id, .. } => proposal_id,
        }
    }
}

enum PostReapAction {
    DiscardProposal(ProposalId),
    DiscardShadow(ShadowId),
}

struct PreparedChannels {
    cmd_tx: mpsc::Sender<UiCommand>,
    cmd_rx: mpsc::Receiver<UiCommand>,
    event_tx: mpsc::Sender<UiEvent>,
    event_rx: Option<mpsc::Receiver<UiEvent>>,
}

/// Async Tokio driver orchestrating `len_core::Engine` against [`LlmTransport`], [`Workspace`],
/// and [`SessionStore`].
pub struct EngineDriver {
    driver_config: DriverConfig,
    base_policy: CorePolicy,
    current_execution_mode: ExecutionMode,
    current_actor_sandbox_mode: ActorSandboxMode,
    session_commands_approved: bool,
    session_edits_approved: bool,
    last_turn_timings: Option<Timings>,
    last_turn_wall_ms: u64,
    engine: Engine,
    provider: Arc<dyn LlmTransport>,
    workspace: Option<Box<dyn Workspace>>,
    inspection: WorkspaceInspection,
    store: Arc<dyn SessionStore>,
    store_paths: Option<StorePaths>,
    session_handle: Option<Box<dyn SessionHandle>>,
    session_id: String,
    active_model: Option<String>,
    available_models: Vec<ModelInfo>,
    server_online: bool,
    server_health: Option<HealthInfo>,
    props_probed_once: bool,
    amend_mode: bool,
    last_now_ms: u64,
    request_seq: u64,
    replay_seq: u64,
    flight_recorder: Option<FlightRecorder>,
    flight_handle: Option<FlightHandle>,
    driver_token: CancellationToken,
    cancel_requested: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
    cancel_registry: Arc<Mutex<ActiveCancelRegistry>>,
    in_flight_ops: BTreeMap<OpId, InFlightOp>,
    active_amend_op: Option<(CancelSignal, JoinHandle<()>)>,
    active_probe_op: Option<(CancelSignal, JoinHandle<()>)>,
    active_props_op: Option<JoinHandle<()>>,
    pending_command_approval: Option<PendingTool>,
    pending_check: Option<(ConfirmId, PendingTool, Box<LawAuthPreview>)>,
    next_check_id: u64,
    pending_law_preview: Option<LawAuthPreview>,
    pending_staged_proposal: Option<StagedProposal>,
    pending_revert: Option<RevertStageOutput>,
    pending_revert_force: bool,
    noop_governance: Option<NoopGovernance>,
    post_reap_actions: Vec<PostReapAction>,
    pending_new_session: bool,
    last_compaction: CompactionPersistCursor,
    initial_resumed_turns: Option<(Vec<Turn>, Option<String>, Option<String>)>,
    task_tx: mpsc::UnboundedSender<TaskEvent>,
    task_rx: mpsc::UnboundedReceiver<TaskEvent>,
    channels: Option<PreparedChannels>,
}

impl Drop for EngineDriver {
    fn drop(&mut self) {
        self.driver_token.cancel();
        if let Ok(mut reg) = self.cancel_registry.lock() {
            reg.fire_all();
            reg.clear_all();
        }
    }
}

impl EngineDriver {
    /// Construct an [`EngineDriver`] wired from [`RuntimeConfig`] and [`DriverConfig`].
    ///
    /// Executes all workspace, store, and flight-recorder filesystem operations inside
    /// `tokio::task::spawn_blocking`.
    pub async fn from_runtime(
        runtime: RuntimeConfig,
        driver_config: DriverConfig,
    ) -> Result<Self, EngineError> {
        Self::from_runtime_inner(runtime, driver_config, true).await
    }

    /// Construct an offline [`EngineDriver`] from [`RuntimeConfig`] without constructing an
    /// outbound HTTP provider (used by offline workspace commands such as `len revert`).
    pub async fn from_runtime_offline(
        runtime: RuntimeConfig,
        driver_config: DriverConfig,
    ) -> Result<Self, EngineError> {
        Self::from_runtime_inner(runtime, driver_config, false).await
    }

    async fn from_runtime_inner(
        runtime: RuntimeConfig,
        driver_config: DriverConfig,
        connect_provider: bool,
    ) -> Result<Self, EngineError> {
        let store_paths = if driver_config.ephemeral {
            None
        } else {
            Some(store_paths_from_runtime(&runtime))
        };
        let store: Arc<dyn SessionStore> = match &store_paths {
            Some(paths) => Arc::new(XdgJsonlStore::new(paths.clone())),
            None => Arc::new(EphemeralStore::new()),
        };

        let resume_id = driver_config.resume_session_id.clone();
        let initial_model = runtime.config.model.clone();
        let system_prompt = runtime.system_prompt.clone();
        let ws_root = runtime.workspace.clone();
        let flight_cfg = driver_config.flight.clone();
        let store_for_open = Arc::clone(&store);
        let runtime_for_ws = runtime.clone();
        let driver_cfg_for_ws = driver_config.clone();

        let boot = tokio::task::spawn_blocking(move || -> Result<DriverBootstrap, EngineError> {
            let session_handle = match resume_id {
                Some(sid) => store_for_open.open_session(&sid)?,
                None => store_for_open.create_session(SessionMeta {
                    workspace_root: Some(ws_root.display().to_string()),
                    model: initial_model,
                    system_prompt,
                    forked_from: None,
                })?,
            };
            let ws_cfg = workspace_config_from_runtime(
                &runtime_for_ws,
                session_handle.session_id(),
                &driver_cfg_for_ws,
            );
            let workspace = open_workspace(&ws_root, ws_cfg)?;
            let inspection = workspace.inspection();
            let flight = match flight_cfg {
                Some(cfg) => Some(FlightRecorder::open(cfg)?),
                None => None,
            };
            Ok(DriverBootstrap {
                session_handle,
                workspace,
                inspection,
                flight,
            })
        })
        .await
        .map_err(|e| EngineError::Io(format!("startup spawn_blocking panicked: {e}")))??;

        let provider: Arc<dyn LlmTransport> = if connect_provider {
            let provider_cfg =
                provider_config_from_runtime(&runtime, boot.session_handle.session_id());
            Arc::new(LocalHttpProvider::new(provider_cfg)?)
        } else {
            Arc::new(crate::provider::ReplayMockProvider::new(
                runtime.config.model.clone().unwrap_or_default(),
            ))
        };
        let policy = runtime.to_core_policy(boot.inspection.state);

        Self::assemble(
            policy,
            provider,
            boot.workspace,
            boot.inspection,
            store,
            store_paths,
            boot.session_handle,
            boot.flight,
            driver_config,
        )
    }

    /// Construct an [`EngineDriver`] from explicit adapters (e.g. `ReplayMockProvider`,
    /// `InMemoryWorkspace`, and `EphemeralStore`).
    pub async fn with_adapters(
        policy: CorePolicy,
        provider: Arc<dyn LlmTransport>,
        workspace: Box<dyn Workspace>,
        store: Arc<dyn SessionStore>,
        store_paths: Option<StorePaths>,
        driver_config: DriverConfig,
    ) -> Result<Self, EngineError> {
        let resume_id = driver_config.resume_session_id.clone();
        let initial_model = (!policy.model.trim().is_empty()).then(|| policy.model.clone());
        let system_prompt = policy.system_prompt.clone();
        let flight_cfg = driver_config.flight.clone();
        let store_for_open = Arc::clone(&store);

        let boot = tokio::task::spawn_blocking(move || -> Result<DriverBootstrap, EngineError> {
            let inspection = workspace.inspection();
            let session_handle = match resume_id {
                Some(sid) => store_for_open.open_session(&sid)?,
                None => store_for_open.create_session(SessionMeta {
                    workspace_root: Some(inspection.root.display().to_string()),
                    model: initial_model,
                    system_prompt,
                    forked_from: None,
                })?,
            };
            let flight = match flight_cfg {
                Some(cfg) => Some(FlightRecorder::open(cfg)?),
                None => None,
            };
            Ok(DriverBootstrap {
                session_handle,
                workspace,
                inspection,
                flight,
            })
        })
        .await
        .map_err(|e| EngineError::Io(format!("adapter startup spawn_blocking failed: {e}")))??;

        provider.set_session_id(boot.session_handle.session_id().to_string());

        Self::assemble(
            policy,
            provider,
            boot.workspace,
            boot.inspection,
            store,
            store_paths,
            boot.session_handle,
            boot.flight,
            driver_config,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn assemble(
        mut policy: CorePolicy,
        provider: Arc<dyn LlmTransport>,
        mut workspace: Box<dyn Workspace>,
        inspection: WorkspaceInspection,
        store: Arc<dyn SessionStore>,
        store_paths: Option<StorePaths>,
        session_handle: Box<dyn SessionHandle>,
        flight_recorder: Option<FlightRecorder>,
        driver_config: DriverConfig,
    ) -> Result<Self, EngineError> {
        let session_id = session_handle.session_id().to_string();
        policy.workspace_state = inspection.state;
        let current_execution_mode = workspace.execution_mode();
        policy.execution_mode = current_execution_mode;
        let current_actor_sandbox_mode =
            if workspace.actor_sandbox_mode() != ActorSandboxMode::Confined {
                workspace.actor_sandbox_mode()
            } else {
                policy.actor_sandbox_mode
            };
        policy.actor_sandbox_mode = current_actor_sandbox_mode;
        if workspace.actor_sandbox_mode() != current_actor_sandbox_mode {
            workspace.set_actor_sandbox_mode(current_actor_sandbox_mode);
        }

        let active_model = (!policy.model.trim().is_empty()).then(|| policy.model.clone());
        let (engine, resolved_model, last_now_ms, last_compaction, initial_resumed_turns) =
            if driver_config.resume_session_id.is_some() {
                let hydrated = hydrate_engine_from_records(&policy, session_handle.records());
                let resumed = (
                    hydrated.turns,
                    hydrated.compacted_summary,
                    hydrated.pinned_state_block,
                );
                (
                    hydrated.engine,
                    hydrated.active_model.or(active_model),
                    hydrated.last_now_ms,
                    hydrated.last_compaction,
                    Some(resumed),
                )
            } else {
                (
                    Engine::new(policy.clone()),
                    active_model,
                    0,
                    CompactionPersistCursor::default(),
                    None,
                )
            };

        let (task_tx, task_rx) = mpsc::unbounded_channel();
        let cmd_cap = driver_config.command_channel_capacity.max(1);
        let ev_cap = driver_config.event_channel_capacity.max(1);
        let (cmd_tx, cmd_rx) = mpsc::channel(cmd_cap);
        let (event_tx, event_rx) = mpsc::channel(ev_cap);

        let session_commands_approved = driver_config.approve_commands
            && current_execution_mode == ExecutionMode::Ask
            && current_actor_sandbox_mode == ActorSandboxMode::Confined
            && policy.tools_enabled
            && driver_config.resume_session_id.is_none();
        Ok(Self {
            driver_config,
            base_policy: policy,
            current_execution_mode,
            current_actor_sandbox_mode,
            session_commands_approved,
            session_edits_approved: false,
            last_turn_timings: None,
            last_turn_wall_ms: 0,
            engine,
            provider,
            workspace: Some(workspace),
            inspection,
            store,
            store_paths,
            session_handle: Some(session_handle),
            session_id,
            active_model: resolved_model,
            available_models: Vec::new(),
            server_online: false,
            server_health: None,
            props_probed_once: false,
            amend_mode: false,
            last_now_ms,
            request_seq: 0,
            replay_seq: 1,
            flight_recorder,
            flight_handle: None,
            driver_token: CancellationToken::new(),
            cancel_requested: Arc::new(AtomicBool::new(false)),
            cancel_notify: Arc::new(Notify::new()),
            cancel_registry: Arc::new(Mutex::new(ActiveCancelRegistry::default())),
            in_flight_ops: BTreeMap::new(),
            active_amend_op: None,
            active_probe_op: None,
            active_props_op: None,
            pending_command_approval: None,
            pending_check: None,
            next_check_id: u64::MAX,
            pending_law_preview: None,
            pending_staged_proposal: None,
            pending_revert: None,
            pending_revert_force: false,
            noop_governance: None,
            post_reap_actions: Vec::new(),
            pending_new_session: false,
            last_compaction,
            initial_resumed_turns,
            task_tx,
            task_rx,
            channels: Some(PreparedChannels {
                cmd_tx,
                cmd_rx,
                event_tx,
                event_rx: Some(event_rx),
            }),
        })
    }

    fn make_handle(&self, cmd_tx: &mpsc::Sender<UiCommand>) -> EngineHandle {
        EngineHandle::new(
            cmd_tx.clone(),
            Arc::clone(&self.cancel_requested),
            Arc::clone(&self.cancel_notify),
            Arc::clone(&self.cancel_registry),
        )
    }

    /// Extract a cloneable [`EngineHandle`] and bounded [`UiEvent`] receiver so callers can drive
    /// [`EngineDriver::run`] manually or in a custom task.
    pub fn split_channels(
        &mut self,
    ) -> Result<(EngineHandle, mpsc::Receiver<UiEvent>), EngineError> {
        let Some(ch) = self.channels.as_mut() else {
            return Err(EngineError::InvalidState(
                "driver channels were already consumed".to_string(),
            ));
        };
        let Some(event_rx) = ch.event_rx.take() else {
            return Err(EngineError::InvalidState(
                "driver event receiver was already extracted".to_string(),
            ));
        };
        let cmd_tx = ch.cmd_tx.clone();
        Ok((self.make_handle(&cmd_tx), event_rx))
    }

    /// Spawn the driver loop onto Tokio and return a [`SessionDriver`] handle.
    #[must_use]
    pub fn spawn(mut self) -> SessionDriver {
        let mut ch = self
            .channels
            .take()
            .expect("EngineDriver channels present on spawn");
        let event_rx = ch
            .event_rx
            .take()
            .expect("EngineDriver event_rx present on spawn");
        let handle = self.make_handle(&ch.cmd_tx);
        self.channels = Some(ch);
        let task = tokio::spawn(async move { self.run().await });
        SessionDriver {
            handle,
            events: event_rx,
            task,
        }
    }

    #[cfg(test)]
    pub(super) fn register_test_probe_cancel(&self) -> CancellationToken {
        let sig = CancelSignal::new(&self.driver_token).expect("create test cancel signal");
        let token = sig.token().clone();
        self.cancel_registry.lock().unwrap().set_probe(sig);
        token
    }

    /// Effective active policy derived from `self.base_policy` synced with live execution mode,
    /// workspace state, and engine-learned runtime fields (`max_context`, `reasoning_history`,
    /// `disabled_fields`). Used at every boundary so hydration-escalated `Engine` policies can
    /// never leak into live execution.
    fn effective_policy(&self) -> CorePolicy {
        let mut policy = self.base_policy.clone();
        policy.execution_mode = self.current_execution_mode;
        policy.actor_sandbox_mode = self.current_actor_sandbox_mode;
        policy.workspace_state = self.inspection.state;
        policy.max_context = self.engine.policy().max_context;
        policy.reasoning_history = self.engine.policy().reasoning_history;
        policy.disabled_fields = self.engine.disabled_fields().clone();
        policy
    }

    /// Inspect current immutable driver status snapshot (without blocking on workspace I/O).
    #[must_use]
    pub fn status_snapshot(&self) -> StatusSnapshot {
        StatusSnapshot {
            session_commands_approved: self.session_commands_approved,
            session_edits_approved: self.session_edits_approved,
            session_id: self.session_id.clone(),
            session_seq: self.engine.session_seq(),
            phase: self.engine.phase().clone(),
            execution_mode: self.current_execution_mode,
            actor_sandbox_mode: self.current_actor_sandbox_mode,
            workspace_state: self.inspection.state,
            workspace_root: self.inspection.root.clone(),
            head_hash: self.inspection.head_hash.clone(),
            world_hash: self.inspection.world_hash.clone(),
            law_hash: self.inspection.law_hash.clone(),
            energy: self.inspection.energy,
            active_shadow: self.inspection.active_shadow.clone(),
            amend_mode: self.amend_mode,
            amend_committing: self.active_amend_op.is_some(),
            model: self.active_model.clone(),
            available_models: self.available_models.clone(),
            server_online: self.server_online,
            server_health: self.server_health.clone(),
            max_context: self.engine.policy().max_context,
            estimated_prompt_tokens: self.engine.estimate_prompt_tokens(),
            effective_budget: self.engine.policy().effective_budget(),
            turn_count: self.engine.turns().len(),
            active_turn_count: self.engine.window().active_turns().len(),
            first_active_turn: self.engine.window().first_active_turn,
            calibration: *self.engine.calibration(),
            disabled_fields: self.engine.disabled_fields().clone(),
        }
    }

    /// Run the unified driver event loop until `UiCommand::Shutdown` or channel closure.
    pub async fn run(mut self) -> Result<(), EngineError> {
        let Some(ch) = self.channels.take() else {
            self.shutdown_and_reap().await;
            return Err(EngineError::InvalidState(
                "EngineDriver channels already consumed".to_string(),
            ));
        };
        let res = self.run_loop(ch.cmd_rx, ch.event_tx).await;
        self.shutdown_and_reap().await;
        res
    }

    async fn run_loop(
        &mut self,
        mut cmd_rx: mpsc::Receiver<UiCommand>,
        event_tx: mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        if let Some(rec) = self.flight_recorder.take() {
            self.flight_handle = Some(FlightHandle::spawn(rec));
        }

        if let Some((turns, compacted_summary, pinned_state_block)) =
            self.initial_resumed_turns.take()
        {
            let status = self.status_snapshot();
            self.emit_event(
                &event_tx,
                UiEvent::SessionOpened {
                    session_id: self.session_id.clone(),
                    turns,
                    compacted_summary,
                    pinned_state_block,
                    status,
                },
            )
            .await;
        } else {
            self.emit_event(&event_tx, UiEvent::StatusUpdated(self.status_snapshot()))
                .await;
        }

        if self.driver_config.auto_probe_on_start {
            self.start_server_probe();
        }

        loop {
            if self.cancel_requested.swap(false, Ordering::AcqRel) {
                self.trigger_cancel(&event_tx).await?;
            }

            tokio::select! {
                biased;

                _ = self.cancel_notify.notified() => {
                    if self.cancel_requested.swap(false, Ordering::AcqRel) {
                        self.trigger_cancel(&event_tx).await?;
                    }
                }

                cmd_opt = cmd_rx.recv() => {
                    let Some(cmd) = cmd_opt else {
                        break;
                    };
                    if matches!(cmd, UiCommand::Shutdown) {
                        break;
                    }
                    self.handle_command(cmd, &event_tx).await?;
                }

                task_opt = self.task_rx.recv() => {
                    let Some(ev) = task_opt else {
                        break;
                    };
                    if self.cancel_requested.swap(false, Ordering::AcqRel) {
                        self.trigger_cancel(&event_tx).await?;
                    }
                    self.handle_task_event(ev, &event_tx).await?;
                }
            }
        }

        Ok(())
    }

    async fn shutdown_and_reap(&mut self) {
        self.driver_token.cancel();
        if let Ok(reg) = self.cancel_registry.lock() {
            reg.fire_all();
        }
        self.pending_command_approval = None;

        let ops: Vec<(OpId, InFlightOp)> = std::mem::take(&mut self.in_flight_ops)
            .into_iter()
            .collect();
        for (_, op) in ops {
            op.cancel.fire();
            let _ = op.join.await;
        }
        if let Some((sig, join)) = self.active_amend_op.take() {
            sig.fire();
            let _ = join.await;
        }
        if let Some((sig, join)) = self.active_probe_op.take() {
            sig.fire();
            let _ = join.await;
        }
        if let Some(join) = self.active_props_op.take() {
            let _ = join.await;
        }
        while let Ok(ev) = self.task_rx.try_recv() {
            match ev {
                TaskEvent::ToolExecuted { ws, .. }
                | TaskEvent::GovernanceStaged { ws, .. }
                | TaskEvent::AuthorizeAndStageFinished { ws, .. }
                | TaskEvent::ProposalCommitted { ws, .. }
                | TaskEvent::RevertStaged { ws, .. }
                | TaskEvent::RevertCommitted { ws, .. }
                | TaskEvent::AmendCommitted { ws, .. } => {
                    self.workspace = Some(ws);
                }
                _ => {}
            }
        }
        if let Ok(mut reg) = self.cancel_registry.lock() {
            reg.clear_all();
        }
        if let Some(fh) = self.flight_handle.take() {
            fh.finish().await;
        }
    }

    fn monotonic_now_ms(&mut self) -> u64 {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| u64::try_from(d.as_millis()).ok())
            .unwrap_or(0);
        let next = wall.max(self.last_now_ms);
        self.last_now_ms = next;
        next
    }

    fn record_diagnostic(
        &self,
        category: &str,
        message: impl Into<String>,
        meta: serde_json::Value,
    ) {
        if let Some(fh) = &self.flight_handle {
            fh.record(FlightEvent::Diagnostic {
                category: category.to_string(),
                message: message.into(),
                meta,
            });
        }
    }

    fn record_replay_input(&mut self, input: &CoreInput) {
        if let Some(fh) = &self.flight_handle
            && let Ok(payload) = serde_json::to_value(input)
        {
            let seq = self.replay_seq;
            self.replay_seq = self.replay_seq.saturating_add(1);
            fh.record(FlightEvent::ReplayInput { seq, payload });
        }
    }

    fn record_replay_effect(&mut self, effect: &CoreEffect) {
        if let Some(fh) = &self.flight_handle
            && let Ok(payload) = serde_json::to_value(effect)
        {
            let seq = self.replay_seq;
            self.replay_seq = self.replay_seq.saturating_add(1);
            fh.record(FlightEvent::ReplayEffect { seq, payload });
        }
    }

    async fn emit_event(&mut self, event_tx: &mpsc::Sender<UiEvent>, event: UiEvent) {
        tokio::select! {
            biased;
            _ = self.driver_token.cancelled() => {}
            _ = event_tx.send(event) => {}
        }
    }

    async fn emit_notice(&mut self, event_tx: &mpsc::Sender<UiEvent>, message: impl Into<String>) {
        self.emit_event(
            event_tx,
            UiEvent::Notice {
                message: message.into(),
            },
        )
        .await;
    }

    async fn emit_error(
        &mut self,
        event_tx: &mpsc::Sender<UiEvent>,
        message: impl Into<String>,
        code: Option<String>,
        is_gate_error: bool,
    ) {
        let msg = message.into();
        self.record_diagnostic(
            "error",
            msg.clone(),
            serde_json::json!({
                "code": code,
                "is_gate_error": is_gate_error,
            }),
        );
        self.emit_event(
            event_tx,
            UiEvent::Error {
                message: msg,
                code,
                is_gate_error,
            },
        )
        .await;
    }

    async fn emit_workspace_error(
        &mut self,
        event_tx: &mpsc::Sender<UiEvent>,
        err: &WorkspaceError,
    ) {
        self.emit_error(
            event_tx,
            err.to_string(),
            Some(err.code().to_string()),
            err.is_gate_error(),
        )
        .await;
    }

    async fn require_idle(&mut self, message: &str, event_tx: &mpsc::Sender<UiEvent>) -> bool {
        if self.engine.phase() != &EnginePhase::Idle
            || self.active_amend_op.is_some()
            || self.workspace.is_none()
        {
            self.emit_notice(event_tx, message).await;
            return false;
        }
        true
    }

    async fn ensure_workspace_ready(
        &mut self,
        message: &str,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> bool {
        if self.active_amend_op.is_some() || self.workspace.is_none() {
            self.emit_notice(event_tx, message).await;
            return false;
        }
        true
    }

    const fn revoke_session_grants(&mut self) {
        self.session_commands_approved = false;
        self.session_edits_approved = false;
    }

    fn clear_pending_state(&mut self) {
        self.pending_command_approval = None;
        self.pending_check = None;
        if let Some(ws) = self.workspace.as_mut() {
            ws.clear_law_authorization();
        }
        self.pending_law_preview = None;
        self.pending_staged_proposal = None;
        self.pending_revert = None;
        self.pending_revert_force = false;
        self.noop_governance = None;
        self.pending_new_session = false;
        self.revoke_session_grants();
        self.last_turn_timings = None;
        self.last_turn_wall_ms = 0;
    }

    async fn clear_transient_state_and_workspace(&mut self) {
        let was_amend = self.amend_mode;
        if self.workspace.is_some() {
            let _ = self
                .run_ws_blocking(move |ws| {
                    if was_amend || ws.is_amend_mode() {
                        let _ = ws.exit_amend_mode();
                    }
                    if let Some(sid) = ws.active_shadow_id() {
                        let _ = ws.discard_shadow(sid);
                    }
                    Ok(())
                })
                .await;
        }
        self.amend_mode = false;
        self.clear_pending_state();
    }

    fn apply_hydration(
        &mut self,
        hydrated: SessionHydration,
    ) -> (Vec<Turn>, Option<String>, Option<String>) {
        self.engine = hydrated.engine;
        self.last_now_ms = self.last_now_ms.max(hydrated.last_now_ms);
        self.last_compaction = hydrated.last_compaction;
        self.active_model = hydrated.active_model.or_else(|| {
            (!self.base_policy.model.trim().is_empty()).then(|| self.base_policy.model.clone())
        });
        (
            hydrated.turns,
            hydrated.compacted_summary,
            hydrated.pinned_state_block,
        )
    }

    async fn trigger_cancel(
        &mut self,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        if let Some((sig, _)) = &self.active_amend_op {
            sig.fire();
        }
        if let Some((sig, _)) = &self.active_probe_op {
            sig.fire();
        }
        self.drive_core_input(CoreInput::Cancel, event_tx).await
    }

    async fn handle_command(
        &mut self,
        cmd: UiCommand,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        match cmd {
            UiCommand::SubmitPrompt { prompt } => {
                if self.active_amend_op.is_some()
                    || (self.engine.phase() == &EnginePhase::Idle && self.workspace.is_none())
                {
                    self.emit_notice(event_tx, "amend commit in progress; wait or cancel first")
                        .await;
                    return Ok(());
                }
                self.drive_core_input(CoreInput::SubmitUserPrompt { prompt }, event_tx)
                    .await?;
            }
            UiCommand::RevokeCommandApproval => {
                if self
                    .require_idle("cannot revoke while an operation is active", event_tx)
                    .await
                {
                    if self.current_execution_mode == ExecutionMode::Ask {
                        self.revoke_session_grants();
                        self.emit_event(event_tx, UiEvent::StatusUpdated(self.status_snapshot()))
                            .await;
                        self.emit_notice(
                            event_tx,
                            "Session approval revoked. The next command or live edit will ask.",
                        )
                        .await;
                    } else {
                        self.emit_notice(event_tx, "Use /mode ask to request command approval.")
                            .await;
                    }
                }
            }
            UiCommand::CommandApprovalDecision {
                op_id,
                approved,
                approve_for_session,
            } => {
                self.handle_command_approval_decision(
                    op_id,
                    approved,
                    approve_for_session,
                    event_tx,
                )
                .await?;
            }
            UiCommand::LawApprovalDecision {
                confirm_id,
                approved,
            } => {
                if !self
                    .ensure_workspace_ready("cannot decide law approval while busy", event_tx)
                    .await
                {
                    return Ok(());
                }
                if let Some((expected, _, _)) = &self.pending_check {
                    if *expected != confirm_id {
                        return Ok(());
                    }
                    let (_, pending, preview) = self.pending_check.take().expect("checked above");
                    if !matches!(self.engine.phase(),EnginePhase::ExecutingTools{active_op:Some(id),..} if *id==pending.op_id)
                    {
                        return Ok(());
                    }
                    if approved
                        && is_tool_permitted(&self.effective_policy(), &pending.name).is_ok()
                    {
                        self.spawn_execute_tool(
                            pending.op_id,
                            pending.call_id,
                            pending.name,
                            pending.raw_arguments,
                            pending.turn_id,
                            ToolGrant::Probe(preview),
                        )?;
                    } else {
                        let result = ToolResult::from_error(
                            &WorkspaceError::LawAuthDeclined("project checks declined".into()),
                            self.engine.active_shadow(),
                        );
                        let input = self
                            .emit_synthetic_tool_result(
                                pending.op_id,
                                pending.turn_id,
                                pending.call_id,
                                pending.name,
                                result,
                                event_tx,
                            )
                            .await;
                        self.drive_core_input(input, event_tx).await?;
                    }
                    return Ok(());
                }
                self.pending_law_preview = None;
                self.drive_core_input(
                    CoreInput::LawApprovalDecision {
                        confirm_id,
                        approved,
                    },
                    event_tx,
                )
                .await?;
            }
            UiCommand::ProposalDecision {
                confirm_id,
                decision,
                feedback,
            } => {
                if !self
                    .ensure_workspace_ready("cannot decide proposal while busy", event_tx)
                    .await
                {
                    return Ok(());
                }
                self.pending_staged_proposal = None;
                self.drive_core_input(
                    CoreInput::ProposalDecision {
                        confirm_id,
                        decision,
                        feedback,
                    },
                    event_tx,
                )
                .await?;
            }
            UiCommand::CommitShadow { message } => {
                if self.current_execution_mode == ExecutionMode::ReadOnly {
                    self.emit_notice(event_tx, "cannot commit shadow changes in read-only mode")
                        .await;
                    return Ok(());
                }
                if !self
                    .ensure_workspace_ready(
                        "cannot commit while another operation is active",
                        event_tx,
                    )
                    .await
                {
                    return Ok(());
                }
                self.drive_core_input(CoreInput::RequestCommit { message }, event_tx)
                    .await?;
            }
            UiCommand::DiscardShadow => {
                if !self
                    .ensure_workspace_ready(
                        "cannot discard shadow while another operation is active",
                        event_tx,
                    )
                    .await
                {
                    return Ok(());
                }
                if self.amend_mode && self.engine.phase() == &EnginePhase::Idle {
                    self.handle_exit_amend(event_tx).await?;
                } else {
                    self.drive_core_input(CoreInput::RequestDiscard, event_tx)
                        .await?;
                }
            }
            UiCommand::EnterAmend => {
                self.handle_enter_amend(event_tx).await?;
            }
            UiCommand::ExitAmend => {
                self.handle_exit_amend(event_tx).await?;
            }
            UiCommand::StageAmend => {
                self.handle_stage_amend(event_tx).await?;
            }
            UiCommand::CommitAmend {
                proposal_id,
                approved,
                message,
            } => {
                self.handle_commit_amend(proposal_id, approved, message, event_tx)
                    .await?;
            }
            UiCommand::RequestRevert => {
                if !self
                    .ensure_workspace_ready(
                        "cannot revert while another operation is active",
                        event_tx,
                    )
                    .await
                {
                    return Ok(());
                }
                self.drive_core_input(CoreInput::RequestRevert, event_tx)
                    .await?;
            }
            UiCommand::RevertDecision {
                confirm_id,
                approved,
                force,
            } => {
                if !self
                    .ensure_workspace_ready("cannot decide revert while busy", event_tx)
                    .await
                {
                    return Ok(());
                }
                self.pending_revert = None;
                self.pending_revert_force = force;
                self.drive_core_input(
                    CoreInput::RevertDecision {
                        confirm_id,
                        approved,
                    },
                    event_tx,
                )
                .await?;
            }
            UiCommand::Compact => {
                if !self
                    .ensure_workspace_ready(
                        "cannot compact while another operation is active",
                        event_tx,
                    )
                    .await
                {
                    return Ok(());
                }
                let pinned = self.build_pinned_state_block();
                self.drive_core_input(
                    CoreInput::RequestCompact {
                        pinned_state_block: pinned,
                    },
                    event_tx,
                )
                .await?;
            }
            UiCommand::NewSession => {
                if self.active_amend_op.is_some()
                    || (self.engine.active_ops().is_empty() && self.workspace.is_none())
                {
                    if self.active_amend_op.is_some() {
                        self.pending_new_session = true;
                    }
                    self.emit_notice(
                        event_tx,
                        "amend commit in progress; deferring new session until workspace is idle",
                    )
                    .await;
                    return Ok(());
                }
                if !self.engine.active_ops().is_empty() || self.pending_command_approval.is_some() {
                    self.pending_new_session = true;
                }
                self.drive_core_input(CoreInput::NewSession, event_tx)
                    .await?;
                self.maybe_finish_pending_new_session(event_tx).await?;
            }
            UiCommand::SetModel { model } => {
                self.handle_set_model(model, event_tx).await?;
            }
            UiCommand::SetMode { mode } => {
                self.handle_set_mode(mode, event_tx).await?;
            }
            UiCommand::SetActorSandboxMode(mode) => {
                self.handle_set_actor_sandbox_mode(mode, event_tx).await?;
            }
            UiCommand::ProbeServer => {
                self.start_server_probe();
            }
            UiCommand::RefreshStatus => {
                self.refresh_workspace_inspection().await?;
                self.emit_event(event_tx, UiEvent::StatusUpdated(self.status_snapshot()))
                    .await;
            }
            UiCommand::ListSessions { limit } => {
                self.handle_list_sessions(limit, event_tx).await?;
            }
            UiCommand::SearchSessions { query, limit } => {
                self.handle_search_sessions(query, limit, event_tx).await?;
            }
            UiCommand::OpenSession { session_id } => {
                self.handle_open_session(session_id, event_tx).await?;
            }
            UiCommand::ForkSession {
                source_session_id,
                target,
                open_forked,
            } => {
                self.handle_fork_session(source_session_id, target, open_forked, event_tx)
                    .await?;
            }
            UiCommand::RewindSession { target_id, reason } => {
                self.handle_rewind_session(target_id, reason, event_tx)
                    .await?;
            }
            UiCommand::RunGc { policy } => {
                self.handle_run_gc(policy, event_tx).await?;
            }
            UiCommand::Cancel => {
                self.trigger_cancel(event_tx).await?;
            }
            UiCommand::Shutdown => {}
        }
        Ok(())
    }

    async fn reclaim_workspace_op(
        &mut self,
        op_id: OpId,
        ws: Box<dyn Workspace>,
        inspection: WorkspaceInspection,
    ) {
        self.workspace = Some(ws);
        self.inspection = inspection;
        self.base_policy.workspace_state = self.inspection.state;
        self.reap_in_flight_op(op_id).await;
        self.flush_post_reap_actions().await;
    }

    async fn finish_cancelling_op(
        &mut self,
        op_id: OpId,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        let mut emitted_status = false;
        if self.engine.active_ops().contains(&op_id) {
            let phase_before = self.engine.phase().clone();
            self.drive_core_input(CoreInput::OpReaped { op_id }, event_tx)
                .await?;
            if self.engine.phase() != &phase_before {
                emitted_status = true;
            }
        }
        if self.reconcile_engine_shadow(event_tx).await? {
            emitted_status = false;
        }
        if !emitted_status {
            self.emit_event(event_tx, UiEvent::StatusUpdated(self.status_snapshot()))
                .await;
        }
        self.maybe_finish_pending_new_session(event_tx).await
    }

    async fn handle_task_event(
        &mut self,
        ev: TaskEvent,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        match ev {
            TaskEvent::CompletionDelta { op_id, delta } => {
                if !self.engine.active_ops().contains(&op_id)
                    || !matches!(
                        self.engine.phase(),
                        EnginePhase::Streaming { op_id: expected, .. } if *expected == op_id
                    )
                {
                    return Ok(());
                }
                self.drive_core_input(CoreInput::CompletionDelta { op_id, delta }, event_tx)
                    .await?;
            }
            TaskEvent::CompletionFinished { op_id, outcome } => {
                self.reap_in_flight_op(op_id).await;
                if !self.engine.active_ops().contains(&op_id) {
                    return Ok(());
                }
                if matches!(self.engine.phase(), EnginePhase::Cancelling { .. }) {
                    self.finish_cancelling_op(op_id, event_tx).await?;
                    return Ok(());
                }
                if !matches!(
                    self.engine.phase(),
                    EnginePhase::Streaming { op_id: expected, .. } if *expected == op_id
                ) {
                    return Ok(());
                }
                self.server_online = true;
                self.last_turn_wall_ms = self.last_turn_wall_ms.saturating_add(outcome.wall_ms);
                if let Some(ref timings) = outcome.timings {
                    self.last_turn_timings = Some(timings.clone());
                }
                self.drive_core_input(CoreInput::CompletionFinished { op_id, outcome }, event_tx)
                    .await?;
                self.maybe_probe_props_if_ready();
            }
            TaskEvent::CompletionFailed { op_id, err } => {
                self.reap_in_flight_op(op_id).await;
                if !self.engine.active_ops().contains(&op_id) {
                    return Ok(());
                }
                if matches!(self.engine.phase(), EnginePhase::Cancelling { .. }) {
                    self.finish_cancelling_op(op_id, event_tx).await?;
                    return Ok(());
                }
                if !matches!(
                    self.engine.phase(),
                    EnginePhase::Streaming { op_id: expected, .. } if *expected == op_id
                ) {
                    return Ok(());
                }
                if matches!(err, ProviderTransportError::Transport(_)) {
                    self.server_online = false;
                }
                let (status, body) = err.http_status_and_body();
                let body = body.to_string();
                let provider_err = err.into_provider_error();
                self.drive_core_input(
                    CoreInput::CompletionFailed {
                        op_id,
                        status,
                        body,
                        error: provider_err,
                    },
                    event_tx,
                )
                .await?;
            }
            TaskEvent::CompactSummaryFinished { op_id, summary } => {
                self.reap_in_flight_op(op_id).await;
                if !self.engine.active_ops().contains(&op_id) {
                    return Ok(());
                }
                if matches!(self.engine.phase(), EnginePhase::Cancelling { .. }) {
                    self.finish_cancelling_op(op_id, event_tx).await?;
                    return Ok(());
                }
                if !matches!(
                    self.engine.phase(),
                    EnginePhase::Compacting { op_id: expected } if *expected == op_id
                ) {
                    return Ok(());
                }
                self.server_online = true;
                self.drive_core_input(
                    CoreInput::CompactSummaryFinished { op_id, summary },
                    event_tx,
                )
                .await?;
            }
            TaskEvent::CompactSummaryFailed { op_id, err } => {
                self.reap_in_flight_op(op_id).await;
                if !self.engine.active_ops().contains(&op_id) {
                    return Ok(());
                }
                if matches!(self.engine.phase(), EnginePhase::Cancelling { .. }) {
                    self.finish_cancelling_op(op_id, event_tx).await?;
                    return Ok(());
                }
                if !matches!(
                    self.engine.phase(),
                    EnginePhase::Compacting { op_id: expected } if *expected == op_id
                ) {
                    return Ok(());
                }
                if matches!(err, ProviderTransportError::Transport(_)) {
                    self.server_online = false;
                }
                self.drive_core_input(
                    CoreInput::CompactSummaryFailed {
                        op_id,
                        error: err.to_string(),
                    },
                    event_tx,
                )
                .await?;
            }
            TaskEvent::ToolExecuted {
                op_id,
                call_id,
                name,
                raw_arguments,
                turn_id,
                already_approved,
                law_preview,
                change,
                ws,
                inspection,
                result,
                duration_ms,
            } => {
                self.reclaim_workspace_op(op_id, ws, inspection).await;
                if !self.engine.active_ops().contains(&op_id) {
                    return Ok(());
                }
                if matches!(self.engine.phase(), EnginePhase::Cancelling { .. }) {
                    self.finish_cancelling_op(op_id, event_tx).await?;
                    return Ok(());
                }
                if !matches!(
                    self.engine.phase(),
                    EnginePhase::ExecutingTools {
                        active_op: Some(expected),
                        ..
                    } if *expected == op_id
                ) {
                    return Ok(());
                }

                if let Some(preview) = law_preview {
                    let confirm_id = ConfirmId::new(self.next_check_id);
                    self.next_check_id = self.next_check_id.checked_sub(1).ok_or_else(|| {
                        EngineError::InvalidState("check identifier exhausted".into())
                    })?;
                    let view = LawAuthView {
                        confirm_id,
                        op_id,
                        shadow_id: self.engine.active_shadow().unwrap_or_default(),
                        law_hash: preview.law_hash.clone(),
                        formatted_summary: preview.formatted_summary.clone(),
                        detail: Some((*preview).clone()),
                    };
                    self.pending_check = Some((
                        confirm_id,
                        PendingTool {
                            op_id,
                            call_id,
                            name,
                            raw_arguments,
                            turn_id,
                            change: None,
                        },
                        preview,
                    ));
                    self.emit_event(event_tx, UiEvent::LawApprovalRequested(view))
                        .await;
                    return Ok(());
                }
                // A reviewed change is asked about again if the file changed in the meantime.
                if (change.is_some() || !already_approved && name == "run_command")
                    && !result.ok
                    && result.error_code.as_deref() == Some("approval_required")
                {
                    let (command, cwd, timeout_secs) =
                        parse_command_approval_fields(&raw_arguments);
                    self.pending_command_approval = Some(PendingTool {
                        op_id,
                        call_id: call_id.clone(),
                        name,
                        raw_arguments: raw_arguments.clone(),
                        turn_id,
                        change: change.clone(),
                    });
                    self.emit_event(
                        event_tx,
                        UiEvent::CommandApprovalRequested(CommandApprovalRequest {
                            op_id,
                            call_id,
                            command,
                            cwd,
                            timeout_secs,
                            actor_sandbox_mode: self.current_actor_sandbox_mode,
                            raw_arguments,
                            change,
                        }),
                    )
                    .await;
                    return Ok(());
                }

                let status = self.status_snapshot();
                self.emit_event(
                    event_tx,
                    UiEvent::ToolFinished {
                        op_id,
                        turn_id,
                        call_id: call_id.clone(),
                        name,
                        result: result.clone(),
                        duration_ms,
                        status,
                    },
                )
                .await;
                self.drive_core_input(
                    CoreInput::ToolFinished {
                        op_id,
                        call_id,
                        ok: result.ok,
                        output_for_api: result.output_for_api,
                        preview: result.preview,
                        error_code: result.error_code,
                        duration_ms,
                        shadow_id: result.shadow_id,
                        mutation_applied: result.mutation_applied,
                        workspace_fingerprint: result.workspace_fingerprint,
                    },
                    event_tx,
                )
                .await?;
            }
            TaskEvent::GovernanceStaged {
                op_id,
                kind,
                ws,
                inspection,
                result,
            } => {
                self.reclaim_workspace_op(op_id, ws, inspection).await;
                if !self.engine.active_ops().contains(&op_id) {
                    return Ok(());
                }
                if matches!(self.engine.phase(), EnginePhase::Cancelling { .. }) {
                    self.finish_cancelling_op(op_id, event_tx).await?;
                    return Ok(());
                }
                if !matches!(
                    self.engine.phase(),
                    EnginePhase::AwaitingGovernance {
                        op_id: expected,
                        stage: GovernanceStage::Staging,
                    } if *expected == op_id
                ) {
                    return Ok(());
                }

                match result {
                    Ok(StageGovernanceOutcome::RejectedProposalUnchanged) => {
                        self.drive_core_input(
                            CoreInput::RejectedProposalUnchanged { op_id },
                            event_tx,
                        )
                        .await?;
                    }
                    Ok(StageGovernanceOutcome::NoChanges) => {
                        let input = self.prepare_noop_changes(op_id, kind);
                        self.drive_core_input(input, event_tx).await?;
                    }
                    Ok(StageGovernanceOutcome::LawAuthNeeded { law_hash, preview }) => {
                        let summary = preview.formatted_summary.clone();
                        self.pending_law_preview = Some(*preview);
                        self.drive_core_input(
                            CoreInput::LawAuthNeeded {
                                op_id,
                                law_hash,
                                preview: summary,
                            },
                            event_tx,
                        )
                        .await?;
                    }
                    Ok(StageGovernanceOutcome::ProposalStaged(staged)) => {
                        self.forward_staged_proposal(op_id, staged, event_tx)
                            .await?;
                    }
                    Err(err) => {
                        self.fail_governance(op_id, &err, event_tx).await?;
                    }
                }
            }
            TaskEvent::AuthorizeAndStageFinished {
                op_id,
                ws,
                inspection,
                result,
            } => {
                self.reclaim_workspace_op(op_id, ws, inspection).await;
                if !self.engine.active_ops().contains(&op_id) {
                    return Ok(());
                }
                if matches!(self.engine.phase(), EnginePhase::Cancelling { .. }) {
                    self.finish_cancelling_op(op_id, event_tx).await?;
                    return Ok(());
                }
                if !matches!(
                    self.engine.phase(),
                    EnginePhase::AwaitingGovernance {
                        op_id: expected,
                        stage: GovernanceStage::Probing,
                    } if *expected == op_id
                ) {
                    return Ok(());
                }

                match result {
                    Ok(staged) => {
                        self.forward_staged_proposal(op_id, staged, event_tx)
                            .await?;
                    }
                    Err(err) => {
                        self.fail_governance(op_id, &err, event_tx).await?;
                    }
                }
            }
            TaskEvent::ProposalCommitted {
                op_id,
                proposal_id,
                ws,
                inspection,
                result,
            } => {
                self.reclaim_workspace_op(op_id, ws, inspection).await;
                if !self.engine.active_ops().contains(&op_id) {
                    return Ok(());
                }
                if matches!(self.engine.phase(), EnginePhase::Cancelling { .. }) {
                    if let Ok(outcome) = result {
                        let status = self.status_snapshot();
                        self.emit_event(
                            event_tx,
                            UiEvent::ProposalCommitted {
                                proposal_id,
                                outcome,
                                status,
                            },
                        )
                        .await;
                    }
                    self.finish_cancelling_op(op_id, event_tx).await?;
                    return Ok(());
                }
                if !matches!(
                    self.engine.phase(),
                    EnginePhase::AwaitingGovernance {
                        op_id: expected,
                        stage: GovernanceStage::CommittingProposal { proposal_id: pid },
                    } if *expected == op_id && *pid == proposal_id
                ) {
                    return Ok(());
                }

                match result {
                    Ok(outcome) => {
                        let status = self.status_snapshot();
                        self.emit_event(
                            event_tx,
                            UiEvent::ProposalCommitted {
                                proposal_id,
                                outcome,
                                status,
                            },
                        )
                        .await;
                        self.drive_core_input(
                            CoreInput::ProposalCommitted { op_id, proposal_id },
                            event_tx,
                        )
                        .await?;
                    }
                    Err(err) => {
                        self.fail_governance(op_id, &err, event_tx).await?;
                    }
                }
            }
            TaskEvent::RevertStaged {
                op_id,
                ws,
                inspection,
                result,
            } => {
                self.reclaim_workspace_op(op_id, ws, inspection).await;
                if !self.engine.active_ops().contains(&op_id) {
                    return Ok(());
                }
                if matches!(self.engine.phase(), EnginePhase::Cancelling { .. }) {
                    self.finish_cancelling_op(op_id, event_tx).await?;
                    return Ok(());
                }
                if !matches!(
                    self.engine.phase(),
                    EnginePhase::AwaitingGovernance {
                        op_id: expected,
                        stage: GovernanceStage::StagingRevert,
                    } if *expected == op_id
                ) {
                    return Ok(());
                }

                match result {
                    Ok(out) => {
                        let expected_head = out.expected_head.clone();
                        let preview = out.preview.clone();
                        self.pending_revert = Some(out);
                        self.drive_core_input(
                            CoreInput::RevertStaged {
                                op_id,
                                expected_head,
                                preview,
                            },
                            event_tx,
                        )
                        .await?;
                    }
                    Err(err) => {
                        self.fail_governance(op_id, &err, event_tx).await?;
                    }
                }
            }
            TaskEvent::RevertCommitted {
                op_id,
                ws,
                inspection,
                result,
            } => {
                self.reclaim_workspace_op(op_id, ws, inspection).await;
                if !self.engine.active_ops().contains(&op_id) {
                    return Ok(());
                }
                if matches!(self.engine.phase(), EnginePhase::Cancelling { .. }) {
                    self.pending_revert_force = false;
                    if let Ok(outcome) = result {
                        self.amend_mode = false;
                        let status = self.status_snapshot();
                        self.emit_event(event_tx, UiEvent::RevertCommitted { outcome, status })
                            .await;
                    }
                    self.finish_cancelling_op(op_id, event_tx).await?;
                    return Ok(());
                }
                if !matches!(
                    self.engine.phase(),
                    EnginePhase::AwaitingGovernance {
                        op_id: expected,
                        stage: GovernanceStage::CommittingRevert,
                    } if *expected == op_id
                ) {
                    return Ok(());
                }
                self.pending_revert_force = false;

                match result {
                    Ok(outcome) => {
                        self.amend_mode = false;
                        self.drive_core_input(CoreInput::RevertCommitted { op_id }, event_tx)
                            .await?;
                        let status = self.status_snapshot();
                        self.emit_event(event_tx, UiEvent::RevertCommitted { outcome, status })
                            .await;
                    }
                    Err(err) => {
                        self.fail_governance(op_id, &err, event_tx).await?;
                    }
                }
            }
            TaskEvent::AmendCommitted {
                proposal_id,
                ws,
                inspection,
                result,
            } => {
                self.workspace = Some(ws);
                self.inspection = inspection;
                if let Some((_, join)) = self.active_amend_op.take() {
                    let _ = join.await;
                }
                if let Ok(mut reg) = self.cancel_registry.lock() {
                    reg.clear_amend();
                }

                match result {
                    Ok(outcome) => {
                        self.amend_mode = false;
                        self.reconcile_engine_shadow(event_tx).await?;
                        let status = self.status_snapshot();
                        self.emit_event(
                            event_tx,
                            UiEvent::AmendCommitted {
                                proposal_id,
                                outcome,
                                status,
                            },
                        )
                        .await;
                    }
                    Err(WorkspaceError::LawAuthDeclined(msg)) => {
                        self.emit_notice(event_tx, msg).await;
                        self.emit_event(event_tx, UiEvent::StatusUpdated(self.status_snapshot()))
                            .await;
                    }
                    Err(err) => {
                        self.emit_workspace_error(event_tx, &err).await;
                        self.emit_event(event_tx, UiEvent::StatusUpdated(self.status_snapshot()))
                            .await;
                    }
                }
                self.maybe_finish_pending_new_session(event_tx).await?;
            }
            TaskEvent::ServerProbed { result } => {
                if let Some((_, join)) = self.active_probe_op.take() {
                    let _ = join.await;
                }
                if let Ok(mut reg) = self.cancel_registry.lock() {
                    reg.clear_probe();
                }
                match result {
                    Ok(report) => {
                        self.apply_probe_report(&report);
                        let status = self.status_snapshot();
                        self.emit_event(
                            event_tx,
                            UiEvent::ServerProbeResult {
                                online: true,
                                report: Some(report),
                                error: None,
                                status,
                            },
                        )
                        .await;
                    }
                    Err(ProviderTransportError::Cancelled) => {
                        self.emit_notice(event_tx, "server probe cancelled").await;
                    }
                    Err(err) => {
                        self.server_online = false;
                        self.server_health = None;
                        let status = self.status_snapshot();
                        self.emit_event(
                            event_tx,
                            UiEvent::ServerProbeResult {
                                online: false,
                                report: None,
                                error: Some(err.to_string()),
                                status,
                            },
                        )
                        .await;
                    }
                }
            }
            TaskEvent::PropsProbed { result } => {
                if let Some(join) = self.active_props_op.take() {
                    let _ = join.await;
                }
                if let Ok(Some(props)) = result
                    && let Some(ctx) = props.context_length
                {
                    self.engine.update_max_context(ctx);
                    self.base_policy.max_context = self.engine.policy().max_context;
                    self.emit_event(event_tx, UiEvent::StatusUpdated(self.status_snapshot()))
                        .await;
                }
            }
        }
        Ok(())
    }

    async fn fail_governance(
        &mut self,
        op_id: OpId,
        err: &WorkspaceError,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        self.emit_workspace_error(event_tx, err).await;
        self.drive_core_input(
            CoreInput::GovernanceFailed {
                op_id,
                reason: err.to_string(),
            },
            event_tx,
        )
        .await
    }

    async fn forward_staged_proposal(
        &mut self,
        op_id: OpId,
        staged: StagedProposal,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        let pid = staged.proposal_id;
        let preview = staged.preview.clone();
        let energy_before = staged.energy_before;
        let energy_after = staged.energy_after;
        let inspect_only = staged.dry_run_only || !staged.admissible;
        let needs_confirm = staged.needs_confirm;
        self.pending_staged_proposal = Some(staged);
        self.drive_core_input(
            CoreInput::ProposalStaged {
                inspect_only,
                op_id,
                proposal_id: pid,
                preview,
                energy_before,
                energy_after,
                needs_confirm,
            },
            event_tx,
        )
        .await
    }

    async fn reap_in_flight_op(&mut self, op_id: OpId) {
        if let Ok(mut reg) = self.cancel_registry.lock() {
            reg.remove_op(op_id);
        }
        if let Some(op) = self.in_flight_ops.remove(&op_id) {
            let _ = op.join.await;
        }
    }

    async fn flush_post_reap_actions(&mut self) {
        let actions = std::mem::take(&mut self.post_reap_actions);
        for action in actions {
            match action {
                PostReapAction::DiscardProposal(pid) => {
                    let _ = self
                        .run_ws_blocking(move |ws| ws.discard_proposal(pid))
                        .await;
                }
                PostReapAction::DiscardShadow(sid) => {
                    if self.inspection.active_shadow.as_ref().map(|s| s.shadow_id) == Some(sid) {
                        let _ = self.run_ws_blocking(move |ws| ws.discard_shadow(sid)).await;
                    }
                }
            }
        }
    }

    async fn maybe_finish_pending_new_session(
        &mut self,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        if self.pending_new_session
            && self.engine.phase() == &EnginePhase::Idle
            && self.active_amend_op.is_none()
            && self.workspace.is_some()
        {
            self.pending_new_session = false;
            self.drive_core_input(CoreInput::NewSession, event_tx)
                .await?;
        }
        Ok(())
    }

    async fn drive_core_input(
        &mut self,
        input: CoreInput,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        let initial_phase = self.engine.phase().clone();
        let mut queue = VecDeque::new();
        queue.push_back(input);

        while let Some(next_input) = queue.pop_front() {
            let now_ms = self.monotonic_now_ms();
            let prompt_for_started = match &next_input {
                CoreInput::SubmitUserPrompt { prompt }
                    if self.engine.phase() == &EnginePhase::Idle =>
                {
                    Some(prompt.clone())
                }
                _ => None,
            };
            self.record_replay_input(&next_input);
            let effects = self.engine.step(now_ms, next_input);

            if let Some(user_prompt) = prompt_for_started {
                self.last_turn_timings = None;
                self.last_turn_wall_ms = 0;
                let turn_id = effects
                    .iter()
                    .find_map(|eff| match eff {
                        CoreEffect::TurnFinished { turn_id, .. } => Some(*turn_id),
                        _ => None,
                    })
                    .or_else(|| self.engine.turns().last().map(|t| t.id))
                    .unwrap_or(TurnId::new(1));
                self.emit_event(
                    event_tx,
                    UiEvent::TurnStarted {
                        turn_id,
                        user_prompt,
                        status: self.status_snapshot(),
                    },
                )
                .await;
            }

            for eff in effects {
                self.record_replay_effect(&eff);
                self.handle_core_effect(eff, event_tx, &mut queue).await?;
            }
        }
        if self.engine.phase() != &initial_phase {
            self.emit_event(event_tx, UiEvent::StatusUpdated(self.status_snapshot()))
                .await;
        }
        Ok(())
    }

    async fn handle_core_effect(
        &mut self,
        effect: CoreEffect,
        event_tx: &mpsc::Sender<UiEvent>,
        followups: &mut VecDeque<CoreInput>,
    ) -> Result<(), EngineError> {
        // Enforce effective `base_policy` at every boundary (`StartCompletion`, `ExecuteTool`,
        // `StageGovernance`, `ProbeAndStage`, `CommitProposal`, `SessionReset`) so replay-escalated
        // permissions or pre-ReadOnly shadows cannot widen live execution.
        match effect {
            CoreEffect::StartCompletion {
                op_id,
                round: _,
                messages,
                tools,
                max_tokens_override,
            } => {
                self.spawn_completion(op_id, messages, tools, max_tokens_override, false);
            }
            CoreEffect::ExecuteTool {
                op_id,
                call_id,
                name,
                raw_arguments,
                shadow_id: _,
            } => {
                let turn_id = self.engine.turns().last().map_or(TurnId::new(1), |t| t.id);
                self.emit_event(
                    event_tx,
                    UiEvent::ToolStarted {
                        round_index: self
                            .engine
                            .turns()
                            .last()
                            .and_then(|turn| turn.rounds.last())
                            .map_or(0, |round| round.round_index),
                        op_id,
                        turn_id,
                        call_id: call_id.clone(),
                        name: name.clone(),
                        raw_arguments: raw_arguments.clone(),
                    },
                )
                .await;
                let effective_policy = self.effective_policy();
                let allowed = is_tool_permitted(&effective_policy, &name).and_then(|kind| {
                    if self
                        .engine
                        .active_tool_schemas()
                        .iter()
                        .any(|s| s["function"]["name"].as_str() == Some(name.as_str()))
                    {
                        Ok(kind)
                    } else {
                        Err("tool_not_in_session")
                    }
                });
                if let Err(err_code) = allowed {
                    let result = blocked_tool_result(&name, err_code);
                    let input = self
                        .emit_synthetic_tool_result(op_id, turn_id, call_id, name, result, event_tx)
                        .await;
                    followups.push_back(input);
                    return Ok(());
                }
                let approved = self.current_execution_mode == ExecutionMode::Auto
                    || (name == "run_command" && self.session_commands_approved);
                let grant = if approved && name == "run_command" {
                    ToolGrant::Command
                } else {
                    ToolGrant::Ordinary
                };
                self.spawn_execute_tool(op_id, call_id, name, raw_arguments, turn_id, grant)?;
            }
            CoreEffect::StageGovernance {
                op_id,
                shadow_id: _,
                kind,
            } => {
                if self.current_execution_mode == ExecutionMode::ReadOnly {
                    self.reject_readonly_governance(
                        op_id,
                        "read-only mode forbids staging or committing shadow changes",
                        event_tx,
                        followups,
                    )
                    .await;
                    return Ok(());
                }
                if self.amend_mode && kind == GovernanceKind::TurnEnd {
                    let input = self.prepare_noop_amend_defer(op_id);
                    followups.push_back(input);
                } else {
                    self.spawn_stage_governance(op_id, kind)?;
                }
            }
            CoreEffect::RequestLawApproval {
                confirm_id,
                op_id,
                shadow_id,
                law_hash,
                preview,
            } => {
                let detail = self.pending_law_preview.take();
                self.emit_event(
                    event_tx,
                    UiEvent::LawApprovalRequested(LawAuthView {
                        confirm_id,
                        op_id,
                        shadow_id,
                        law_hash,
                        formatted_summary: preview,
                        detail,
                    }),
                )
                .await;
            }
            CoreEffect::ProbeAndStage {
                op_id,
                shadow_id: _,
                law_authorized,
            } => {
                if self.current_execution_mode == ExecutionMode::ReadOnly {
                    self.reject_readonly_governance(
                        op_id,
                        "read-only mode forbids probing or staging shadow changes",
                        event_tx,
                        followups,
                    )
                    .await;
                    return Ok(());
                }
                self.spawn_authorize_and_stage(op_id, law_authorized)?;
            }
            CoreEffect::RequestProposalApproval {
                confirm_id,
                proposal_id,
                shadow_id,
                preview,
                energy_before,
                energy_after,
                needs_confirm,
            } => {
                if let Some(noop) = self.noop_governance
                    && noop.proposal_id() == proposal_id
                {
                    let decision = match noop {
                        NoopGovernance::AmendDefer { .. } => ProposalUserDecision::Defer,
                        NoopGovernance::NoChanges { .. } => ProposalUserDecision::Approve,
                    };
                    followups.push_back(CoreInput::ProposalDecision {
                        confirm_id,
                        decision,
                        feedback: None,
                    });
                    return Ok(());
                }

                let staged = self.pending_staged_proposal.take();
                self.emit_event(
                    event_tx,
                    UiEvent::ProposalApprovalRequested(ProposalView {
                        confirm_id,
                        proposal_id,
                        shadow_id,
                        preview,
                        energy_before,
                        energy_after,
                        needs_confirm,
                        staged,
                    }),
                )
                .await;
            }
            CoreEffect::CommitProposal {
                op_id,
                proposal_id,
                message,
            } => {
                if self.current_execution_mode == ExecutionMode::ReadOnly {
                    self.reject_readonly_governance(
                        op_id,
                        "read-only mode forbids committing shadow proposals",
                        event_tx,
                        followups,
                    )
                    .await;
                    return Ok(());
                }
                if let Some(NoopGovernance::NoChanges {
                    proposal_id: pid,
                    kind,
                }) = self.noop_governance
                    && pid == proposal_id
                {
                    if kind == GovernanceKind::TurnEnd {
                        self.noop_governance = None;
                    }
                    followups.push_back(CoreInput::ProposalCommitted { op_id, proposal_id });
                    return Ok(());
                }
                self.spawn_commit_proposal(op_id, proposal_id, message)?;
            }
            CoreEffect::StageRevert { op_id } => {
                self.spawn_stage_revert(op_id)?;
            }
            CoreEffect::RequestRevertApproval {
                confirm_id,
                op_id,
                expected_head,
                preview,
            } => {
                let detail = self.pending_revert.take();
                self.emit_event(
                    event_tx,
                    UiEvent::RevertApprovalRequested(RevertView {
                        confirm_id,
                        op_id,
                        expected_head,
                        preview,
                        detail,
                    }),
                )
                .await;
            }
            CoreEffect::CommitRevert {
                op_id,
                expected_head,
            } => {
                let force = self.pending_revert_force;
                self.spawn_commit_revert(op_id, expected_head, force)?;
            }
            CoreEffect::RejectProposal { proposal_id } => {
                // Finish recording the decision before dispatching the feedback round.
                self.run_ws_blocking(move |ws| ws.reject_proposal(proposal_id))
                    .await?;
            }
            CoreEffect::DiscardProposal { proposal_id } => {
                if let Some(noop) = self.noop_governance
                    && noop.proposal_id() == proposal_id
                {
                    self.noop_governance = None;
                    return Ok(());
                }
                if self.workspace.is_some() {
                    if let Err(err) = self
                        .run_ws_blocking(move |ws| ws.discard_proposal(proposal_id))
                        .await
                    {
                        self.emit_workspace_error(event_tx, &err).await;
                    }
                } else {
                    self.post_reap_actions
                        .push(PostReapAction::DiscardProposal(proposal_id));
                }
            }
            CoreEffect::DiscardShadow { shadow_id } => {
                if self.workspace.is_some() {
                    if self.inspection.active_shadow.as_ref().map(|s| s.shadow_id)
                        == Some(shadow_id)
                    {
                        match self
                            .run_ws_blocking(move |ws| ws.discard_shadow(shadow_id))
                            .await
                        {
                            Ok(()) => {
                                self.amend_mode = false;
                                self.emit_event(
                                    event_tx,
                                    UiEvent::ShadowDiscarded {
                                        shadow_id,
                                        status: self.status_snapshot(),
                                    },
                                )
                                .await;
                            }
                            Err(WorkspaceError::ShadowNotFound(_)) => {}
                            Err(err) => {
                                self.emit_workspace_error(event_tx, &err).await;
                            }
                        }
                    }
                } else {
                    self.post_reap_actions
                        .push(PostReapAction::DiscardShadow(shadow_id));
                }
            }
            CoreEffect::RunCompactSummary { op_id, messages } => {
                // Leave room for models that reason before they summarize.
                let limit = self
                    .engine
                    .policy()
                    .reserve_tokens
                    .clamp(1024, MAX_COMPACT_SUMMARY_TOKENS);
                self.spawn_completion(op_id, messages, Vec::new(), Some(limit), true);
            }
            CoreEffect::CancelOp { op_id } => {
                if self
                    .pending_check
                    .as_ref()
                    .is_some_and(|(_, tool, _)| tool.op_id == op_id)
                {
                    self.pending_check = None;
                    followups.push_back(CoreInput::OpReaped { op_id });
                    return Ok(());
                }
                if let Some(pending) = self.pending_command_approval.take()
                    && pending.op_id == op_id
                {
                    followups.push_back(CoreInput::OpReaped { op_id });
                    return Ok(());
                }
                if let Some(op) = self.in_flight_ops.get(&op_id) {
                    op.cancel.fire();
                } else {
                    // Op was not active asynchronously; reap immediately so Cancelling cannot wedge.
                    followups.push_back(CoreInput::OpReaped { op_id });
                }
            }
            CoreEffect::EmitDelta { turn_id, delta } => {
                self.emit_event(event_tx, UiEvent::StreamDelta { turn_id, delta })
                    .await;
            }
            CoreEffect::EmitNotice { message } => {
                let effective_msg = if let Some(NoopGovernance::NoChanges {
                    kind: GovernanceKind::ManualCommit,
                    ..
                }) = self.noop_governance.take()
                {
                    "no shadow changes to commit".to_string()
                } else {
                    message
                };
                self.emit_notice(event_tx, effective_msg).await;
            }
            CoreEffect::ContextCompacted {
                dropped_turns,
                stubbed_tool_outputs,
            } => {
                if matches!(
                    self.engine.phase(),
                    EnginePhase::Idle | EnginePhase::Compacting { .. }
                ) {
                    self.persist_compaction_if_changed(dropped_turns, stubbed_tool_outputs)
                        .await?;
                }
                self.emit_event(
                    event_tx,
                    UiEvent::ContextCompacted {
                        dropped_turns,
                        stubbed_tool_outputs,
                        status: self.status_snapshot(),
                    },
                )
                .await;
            }
            CoreEffect::TurnFinished {
                turn_id,
                outcome,
                detail,
            } => {
                self.noop_governance = None;

                let retained_turn = self
                    .engine
                    .turns()
                    .iter()
                    .find(|t| t.id == turn_id)
                    .cloned();

                if retained_turn.is_none() {
                    if self.inspection.active_shadow.is_some() {
                        let _ = self
                            .run_ws_blocking(move |ws| ws.rollback_turn(turn_id))
                            .await;
                    }
                } else {
                    self.persist_compaction_if_changed(0, 0).await?;
                    if let Some(ref turn) = retained_turn {
                        self.append_session_record(RecordKind::Turn { turn: turn.clone() })
                            .await?;
                    }
                }

                if let Some(fh) = &self.flight_handle {
                    fh.flush().await;
                }

                let timings = self.last_turn_timings.take();
                let wall_ms = std::mem::take(&mut self.last_turn_wall_ms);
                let status = self.status_snapshot();
                self.emit_event(
                    event_tx,
                    UiEvent::TurnFinished {
                        turn_id,
                        outcome,
                        detail,
                        turn: retained_turn,
                        timings,
                        wall_ms,
                        status,
                    },
                )
                .await;
            }
            CoreEffect::SessionReset { session_seq } => {
                if self.amend_mode {
                    let _ = self.run_ws_blocking(|ws| ws.exit_amend_mode()).await;
                    self.amend_mode = false;
                }
                self.clear_pending_state();
                self.last_compaction = CompactionPersistCursor::default();
                self.base_policy.execution_mode = self.current_execution_mode;
                self.base_policy.actor_sandbox_mode = self.current_actor_sandbox_mode;
                self.base_policy.workspace_state = self.inspection.state;
                self.base_policy.max_context = self.engine.policy().max_context;
                let reset_policy = self.effective_policy();
                if self.engine.policy() != &reset_policy {
                    let mut synced_engine = Engine::new(reset_policy);
                    while synced_engine.session_seq() < session_seq {
                        let _ = synced_engine.step(0, CoreInput::NewSession);
                    }
                    self.engine = synced_engine;
                }
                self.create_fresh_session_handle().await?;
                self.provider.set_session_id(self.session_id.clone());
                self.emit_event(
                    event_tx,
                    UiEvent::SessionReset {
                        session_id: self.session_id.clone(),
                        session_seq,
                        status: self.status_snapshot(),
                    },
                )
                .await;
            }
        }
        Ok(())
    }

    async fn emit_synthetic_tool_result(
        &mut self,
        op_id: OpId,
        turn_id: TurnId,
        call_id: String,
        name: String,
        result: ToolResult,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> CoreInput {
        let status = self.status_snapshot();
        self.emit_event(
            event_tx,
            UiEvent::ToolFinished {
                op_id,
                turn_id,
                call_id: call_id.clone(),
                name,
                result: result.clone(),
                duration_ms: 0,
                status,
            },
        )
        .await;
        CoreInput::ToolFinished {
            op_id,
            call_id,
            ok: result.ok,
            output_for_api: result.output_for_api,
            preview: result.preview,
            error_code: result.error_code,
            duration_ms: 0,
            shadow_id: result.shadow_id,
            mutation_applied: result.mutation_applied,
            workspace_fingerprint: result.workspace_fingerprint,
        }
    }

    async fn reject_readonly_governance(
        &mut self,
        op_id: OpId,
        reason: &str,
        event_tx: &mpsc::Sender<UiEvent>,
        followups: &mut VecDeque<CoreInput>,
    ) {
        let reason = reason.to_string();
        self.emit_error(
            event_tx,
            reason.clone(),
            Some("read_only_mode".to_string()),
            true,
        )
        .await;
        followups.push_back(CoreInput::GovernanceFailed { op_id, reason });
    }

    fn prepare_noop_amend_defer(&mut self, op_id: OpId) -> CoreInput {
        let pid = ProposalId::new(NOOP_PROPOSAL_ID);
        self.noop_governance = Some(NoopGovernance::AmendDefer { proposal_id: pid });
        CoreInput::ProposalStaged {
            inspect_only: false,
            op_id,
            proposal_id: pid,
            preview: String::new(),
            energy_before: 0,
            energy_after: 0,
            needs_confirm: true,
        }
    }

    fn prepare_noop_changes(&mut self, op_id: OpId, kind: GovernanceKind) -> CoreInput {
        let pid = ProposalId::new(NOOP_PROPOSAL_ID);
        self.noop_governance = Some(NoopGovernance::NoChanges {
            proposal_id: pid,
            kind,
        });
        CoreInput::ProposalStaged {
            inspect_only: false,
            op_id,
            proposal_id: pid,
            preview: String::new(),
            energy_before: 1,
            energy_after: 0,
            needs_confirm: false,
        }
    }

    /// Adopt the workspace's view of W′. Results of cancelled work never reach the engine.
    async fn reconcile_engine_shadow(
        &mut self,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<bool, EngineError> {
        let shadow_id = self.inspection.active_shadow.as_ref().map(|s| s.shadow_id);
        if self.engine.phase() != &EnginePhase::Idle || self.engine.active_shadow() == shadow_id {
            return Ok(false);
        }
        self.drive_core_input(CoreInput::ShadowReconciled { shadow_id }, event_tx)
            .await?;
        Ok(true)
    }

    fn spawn_completion(
        &mut self,
        op_id: OpId,
        messages: Vec<len_core::ApiMessage>,
        tools: Vec<serde_json::Value>,
        max_tokens_override: Option<u32>,
        is_compact: bool,
    ) {
        self.request_seq = self.request_seq.saturating_add(1);
        let max_tokens = if is_compact {
            max_tokens_override
        } else if let Some(over) = max_tokens_override {
            Some(over)
        } else if let Some(desired) = self.engine.policy().desired_max_tokens {
            let room = self
                .engine
                .policy()
                .max_context
                .saturating_sub(self.engine.estimate_prompt_tokens())
                .saturating_sub(64);
            if room >= 64 && room < desired {
                Some(room)
            } else {
                Some(desired)
            }
        } else {
            None
        };

        let request = CompletionRequest {
            messages,
            tools,
            model: self.active_model.clone(),
            max_tokens,
            session_id: Some(self.session_id.clone()),
            reasoning_history_policy: Some(self.engine.policy().reasoning_history),
            disabled_fields: self.engine.disabled_fields().clone(),
            stream: None,
            request_seq: self.request_seq,
        };

        let Ok(cancel) = CancelSignal::new(&self.driver_token) else {
            let _ = self.task_tx.send(TaskEvent::CompletionFailed {
                op_id,
                err: ProviderTransportError::Transport("failed to create cancel fd".to_string()),
            });
            return;
        };
        if let Ok(mut reg) = self.cancel_registry.lock() {
            reg.insert_op(op_id, cancel.clone());
        }

        let provider = Arc::clone(&self.provider);
        let task_tx = self.task_tx.clone();
        let token = cancel.token().clone();

        let join = tokio::spawn(async move {
            let mut on_delta = |delta: len_core::StreamDelta| {
                if !is_compact {
                    let _ = task_tx.send(TaskEvent::CompletionDelta { op_id, delta });
                }
            };
            let res = provider
                .chat_completion(request, &mut on_delta, &token)
                .await;
            let event = match (is_compact, res) {
                (false, Ok(outcome)) => TaskEvent::CompletionFinished { op_id, outcome },
                (false, Err(err)) => TaskEvent::CompletionFailed { op_id, err },
                (true, Ok(outcome)) => match usable_summary(outcome) {
                    Ok(summary) => TaskEvent::CompactSummaryFinished { op_id, summary },
                    Err(err) => TaskEvent::CompactSummaryFailed { op_id, err },
                },
                (true, Err(err)) => TaskEvent::CompactSummaryFailed { op_id, err },
            };
            let _ = task_tx.send(event);
        });

        self.in_flight_ops
            .insert(op_id, InFlightOp { cancel, join });
    }

    fn spawn_workspace_op<F>(&mut self, op_id: OpId, f: F) -> Result<(), EngineError>
    where
        F: FnOnce(Box<dyn Workspace>, &CancelSignal) -> TaskEvent + Send + 'static,
    {
        if self.workspace.is_none() {
            return Err(EngineError::InvalidState(
                "workspace is busy with another operation".to_string(),
            ));
        }
        let cancel = CancelSignal::new(&self.driver_token)?;
        let ws = self.workspace.take().ok_or_else(|| {
            EngineError::InvalidState("workspace is busy with another operation".to_string())
        })?;
        if let Ok(mut reg) = self.cancel_registry.lock() {
            reg.insert_op(op_id, cancel.clone());
        }
        let task_tx = self.task_tx.clone();
        let cancel_clone = cancel.clone();
        let join = tokio::task::spawn_blocking(move || {
            let event = f(ws, &cancel_clone);
            let _ = task_tx.send(event);
        });
        self.in_flight_ops
            .insert(op_id, InFlightOp { cancel, join });
        Ok(())
    }

    fn spawn_execute_tool(
        &mut self,
        op_id: OpId,
        call_id: String,
        name: String,
        raw_arguments: String,
        turn_id: TurnId,
        grant: ToolGrant,
    ) -> Result<(), EngineError> {
        let edits_approved = self.session_edits_approved;
        self.spawn_workspace_op(op_id, move |mut ws, cancel| {
            let started = Instant::now();
            let command_approved = matches!(grant, ToolGrant::Command);
            let ctx = ToolContext {
                turn_id,
                command_approved,
                edits_approved,
                approved_change: match &grant {
                    ToolGrant::Change(digest) => Some(digest),
                    _ => None,
                },
                cancel_fd: Some(cancel.borrowed_fd()),
            };
            let mut law_preview = None;
            let result = if name == "check_invariants" {
                let consent = match &grant {
                    ToolGrant::Probe(preview) => Some(preview.as_ref()),
                    _ => None,
                };
                match ws.check_invariants(&raw_arguments, &ctx, consent) {
                    Ok(result) => result,
                    Err(err) => {
                        let result = ToolResult::from_error(&err, ws.active_shadow_id());
                        if let WorkspaceError::LawAuthorizationRequired { preview, .. } = err
                            && consent.is_none()
                        {
                            law_preview = Some(preview);
                        }
                        result
                    }
                }
            } else {
                ws.execute_tool(&name, &raw_arguments, &ctx)
            };
            let change = ws.take_change_preview();
            let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let inspection = ws.inspection();
            TaskEvent::ToolExecuted {
                op_id,
                call_id,
                name,
                raw_arguments,
                turn_id,
                already_approved: command_approved,
                law_preview,
                change,
                ws,
                inspection,
                result,
                duration_ms,
            }
        })
    }

    async fn handle_command_approval_decision(
        &mut self,
        op_id: OpId,
        approved: bool,
        approve_for_session: bool,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        if self.active_amend_op.is_some() || (approved && self.workspace.is_none()) {
            self.emit_notice(
                event_tx,
                "cannot execute command while workspace is busy with another operation",
            )
            .await;
            return Ok(());
        }
        let Some(pending) = self.pending_command_approval.take() else {
            self.emit_notice(event_tx, format!("no pending command approval for {op_id}"))
                .await;
            return Ok(());
        };
        if pending.op_id != op_id {
            self.pending_command_approval = Some(pending);
            self.emit_notice(event_tx, format!("command approval mismatch for {op_id}"))
                .await;
            return Ok(());
        }

        if approved {
            if approve_for_session {
                match pending.change {
                    Some(_) => self.session_edits_approved = true,
                    None => self.session_commands_approved = true,
                }
            }
            let effective_policy = self.effective_policy();
            if let Err(err_code) = is_tool_permitted(&effective_policy, &pending.name) {
                let result = blocked_tool_result(&pending.name, err_code);
                let input = self
                    .emit_synthetic_tool_result(
                        pending.op_id,
                        pending.turn_id,
                        pending.call_id,
                        pending.name,
                        result,
                        event_tx,
                    )
                    .await;
                self.drive_core_input(input, event_tx).await?;
            } else {
                self.spawn_execute_tool(
                    pending.op_id,
                    pending.call_id,
                    pending.name,
                    pending.raw_arguments,
                    pending.turn_id,
                    pending.change.map_or(ToolGrant::Command, |change| {
                        ToolGrant::Change(change.digest)
                    }),
                )?;
            }
        } else {
            let what = if pending.change.is_some() {
                "change"
            } else {
                "command"
            };
            let result = ToolResult {
                ok: false,
                output_for_api: serde_json::json!({
                    "ok": false,
                    "error": "approval_denied",
                    "message": format!("user denied {}", pending.name),
                })
                .to_string(),
                preview: Some(format!("{what} denied by user")),
                error_code: Some("approval_denied".to_string()),
                shadow_id: self.inspection.active_shadow.as_ref().map(|s| s.shadow_id),
                mutation_applied: false,
                workspace_fingerprint: None,
            };
            let input = self
                .emit_synthetic_tool_result(
                    pending.op_id,
                    pending.turn_id,
                    pending.call_id,
                    pending.name,
                    result,
                    event_tx,
                )
                .await;
            self.drive_core_input(input, event_tx).await?;
        }
        Ok(())
    }

    fn spawn_stage_governance(
        &mut self,
        op_id: OpId,
        kind: GovernanceKind,
    ) -> Result<(), EngineError> {
        self.spawn_workspace_op(op_id, move |mut ws, _cancel| {
            let result = ws.stage_governance(kind);
            let inspection = ws.inspection();
            TaskEvent::GovernanceStaged {
                op_id,
                kind,
                ws,
                inspection,
                result,
            }
        })
    }

    fn spawn_authorize_and_stage(
        &mut self,
        op_id: OpId,
        approved: bool,
    ) -> Result<(), EngineError> {
        self.spawn_workspace_op(op_id, move |mut ws, cancel| {
            let result = ws.authorize_and_stage(approved, Some(cancel.borrowed_fd()));
            let inspection = ws.inspection();
            TaskEvent::AuthorizeAndStageFinished {
                op_id,
                ws,
                inspection,
                result,
            }
        })
    }

    fn spawn_commit_proposal(
        &mut self,
        op_id: OpId,
        proposal_id: ProposalId,
        message: String,
    ) -> Result<(), EngineError> {
        self.spawn_workspace_op(op_id, move |mut ws, _cancel| {
            let result = ws.commit_proposal(proposal_id, &message);
            let inspection = ws.inspection();
            TaskEvent::ProposalCommitted {
                op_id,
                proposal_id,
                ws,
                inspection,
                result,
            }
        })
    }

    fn spawn_stage_revert(&mut self, op_id: OpId) -> Result<(), EngineError> {
        self.spawn_workspace_op(op_id, move |mut ws, _cancel| {
            let result = ws.stage_revert();
            let inspection = ws.inspection();
            TaskEvent::RevertStaged {
                op_id,
                ws,
                inspection,
                result,
            }
        })
    }

    fn spawn_commit_revert(
        &mut self,
        op_id: OpId,
        expected_head: String,
        force: bool,
    ) -> Result<(), EngineError> {
        self.spawn_workspace_op(op_id, move |mut ws, _cancel| {
            let result = ws.commit_revert(&expected_head, force);
            let inspection = ws.inspection();
            TaskEvent::RevertCommitted {
                op_id,
                ws,
                inspection,
                result,
            }
        })
    }

    async fn run_ws_blocking<T, F>(&mut self, f: F) -> Result<T, WorkspaceError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Box<dyn Workspace>) -> Result<T, WorkspaceError> + Send + 'static,
    {
        let mut ws = self
            .workspace
            .take()
            .ok_or_else(|| WorkspaceError::Rejected("workspace is currently busy".to_string()))?;
        let (ws_back, inspection, res) = tokio::task::spawn_blocking(move || {
            let res = f(&mut ws);
            let inspection = ws.inspection();
            (ws, inspection, res)
        })
        .await
        .map_err(|e| WorkspaceError::Io(format!("workspace blocking task failed: {e}")))?;
        self.workspace = Some(ws_back);
        self.inspection = inspection;
        self.base_policy.workspace_state = self.inspection.state;
        res
    }

    async fn refresh_workspace_inspection(&mut self) -> Result<(), EngineError> {
        if self.workspace.is_some() {
            let _ = self.run_ws_blocking(|_| Ok(())).await;
        }
        Ok(())
    }

    async fn handle_enter_amend(
        &mut self,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        if !self
            .require_idle(
                "cannot enter /amend while another operation is active",
                event_tx,
            )
            .await
        {
            return Ok(());
        }
        match self.run_ws_blocking(|ws| ws.enter_amend_mode()).await {
            Ok(()) => {
                self.amend_mode = true;
                self.emit_event(
                    event_tx,
                    UiEvent::AmendModeChanged {
                        active: true,
                        status: self.status_snapshot(),
                    },
                )
                .await;
            }
            Err(err) => {
                self.emit_workspace_error(event_tx, &err).await;
            }
        }
        Ok(())
    }

    async fn handle_exit_amend(
        &mut self,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        if !self
            .require_idle(
                "cannot exit /amend while another operation is active",
                event_tx,
            )
            .await
        {
            return Ok(());
        }
        match self.run_ws_blocking(|ws| ws.exit_amend_mode()).await {
            Ok(()) => {
                self.amend_mode = false;
                self.reconcile_engine_shadow(event_tx).await?;
                self.emit_event(
                    event_tx,
                    UiEvent::AmendModeChanged {
                        active: false,
                        status: self.status_snapshot(),
                    },
                )
                .await;
            }
            Err(err) => {
                self.emit_workspace_error(event_tx, &err).await;
            }
        }
        Ok(())
    }

    async fn handle_stage_amend(
        &mut self,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        if !self
            .require_idle(
                "cannot stage /amend while another operation is active",
                event_tx,
            )
            .await
        {
            return Ok(());
        }
        match self.run_ws_blocking(|ws| ws.stage_amend()).await {
            Ok(out) => {
                self.emit_event(event_tx, UiEvent::AmendStaged(out)).await;
            }
            Err(err) => {
                self.emit_workspace_error(event_tx, &err).await;
            }
        }
        Ok(())
    }

    async fn handle_commit_amend(
        &mut self,
        proposal_id: ProposalId,
        approved: bool,
        message: String,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        if !self
            .require_idle(
                "cannot commit /amend while another operation is active",
                event_tx,
            )
            .await
        {
            return Ok(());
        }
        if self.workspace.is_none() {
            return Err(EngineError::InvalidState(
                "workspace is busy with another operation".to_string(),
            ));
        }
        let cancel = match CancelSignal::new(&self.driver_token) {
            Ok(c) => c,
            Err(err) => {
                self.emit_error(event_tx, err.to_string(), None, false)
                    .await;
                return Ok(());
            }
        };
        let Some(mut ws) = self.workspace.take() else {
            return Err(EngineError::InvalidState(
                "workspace is busy with another operation".to_string(),
            ));
        };
        if let Ok(mut reg) = self.cancel_registry.lock() {
            reg.set_amend(cancel.clone());
        }
        let cancel_clone = cancel.clone();
        let task_tx = self.task_tx.clone();
        let join = tokio::task::spawn_blocking(move || {
            let result = ws.commit_amend(
                proposal_id,
                approved,
                &message,
                Some(cancel_clone.borrowed_fd()),
            );
            let inspection = ws.inspection();
            let _ = task_tx.send(TaskEvent::AmendCommitted {
                proposal_id,
                ws,
                inspection,
                result,
            });
        });
        self.active_amend_op = Some((cancel, join));
        self.emit_event(event_tx, UiEvent::StatusUpdated(self.status_snapshot()))
            .await;
        Ok(())
    }

    async fn handle_set_model(
        &mut self,
        model: String,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        let trimmed = model.trim().to_string();
        if trimmed.is_empty() {
            self.emit_error(
                event_tx,
                "model name must not be empty",
                Some("invalid_model".to_string()),
                false,
            )
            .await;
            return Ok(());
        }
        if let Err(err) = self
            .append_session_record(RecordKind::MetaUpdate {
                model: Some(trimmed.clone()),
                workspace_root: None,
            })
            .await
        {
            self.emit_error(event_tx, err.to_string(), None, err.is_gate_error())
                .await;
            return Ok(());
        }
        self.active_model = Some(trimmed.clone());
        let status = self.status_snapshot();
        self.emit_event(
            event_tx,
            UiEvent::ModelChanged {
                model: trimmed,
                status,
            },
        )
        .await;
        Ok(())
    }

    async fn handle_set_mode(
        &mut self,
        mode: ExecutionMode,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        if !self
            .require_idle(
                "cannot change execution mode while operation is active",
                event_tx,
            )
            .await
        {
            return Ok(());
        }
        if let Err(err) = self
            .run_ws_blocking(move |ws| {
                ws.set_execution_mode(mode);
                Ok(())
            })
            .await
        {
            self.emit_workspace_error(event_tx, &err).await;
            return Ok(());
        }
        self.current_execution_mode = mode;
        self.base_policy.execution_mode = mode;

        if mode != ExecutionMode::Ask {
            self.revoke_session_grants();
        }
        // With deferred work, ReadOnly is enforced before dispatch by the host.
        // Retain the original tool records for the explicit rejection and rollback.
        if mode != ExecutionMode::ReadOnly || self.engine.active_shadow().is_none() {
            self.engine.set_policy_while_idle(self.effective_policy());
        }
        if mode != ExecutionMode::ReadOnly
            && self.engine.active_tool_schemas() != session_tool_schemas(&self.effective_policy())
        {
            self.emit_notice(
                event_tx,
                "Start /new to use additional tools. This session keeps its original tool list.",
            )
            .await;
        }

        let status = self.status_snapshot();
        self.emit_event(event_tx, UiEvent::ModeChanged { mode, status })
            .await;
        Ok(())
    }

    async fn handle_set_actor_sandbox_mode(
        &mut self,
        new_mode: ActorSandboxMode,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        if !self
            .require_idle(
                "cannot change actor sandbox mode while operation is active",
                event_tx,
            )
            .await
        {
            return Ok(());
        }
        if let Err(err) = self
            .run_ws_blocking(move |ws| {
                let current = ws.actor_sandbox_mode();
                if (current == ActorSandboxMode::System) == (new_mode == ActorSandboxMode::System) {
                    ws.set_actor_sandbox_mode(new_mode);
                } else if ws.active_shadow_id().is_some() || ws.is_amend_mode() {
                    return Err(WorkspaceError::Rejected(
                        "changes are pending in W′. Commit or discard them before switching to or \
                         from system access."
                            .to_string(),
                    ));
                } else {
                    *ws = ws.reopen_with_tier(new_mode)?;
                }
                Ok(())
            })
            .await
        {
            self.emit_workspace_error(event_tx, &err).await;
            return Ok(());
        }
        let old_mode = self.current_actor_sandbox_mode;
        self.current_actor_sandbox_mode = new_mode;
        self.base_policy.actor_sandbox_mode = new_mode;
        let updated_policy = self.effective_policy();
        self.engine.set_policy_while_idle(updated_policy);

        // Consent to act on the live system says nothing about any other tier.
        if new_mode.is_more_permissive_than(old_mode)
            || (old_mode == ActorSandboxMode::System && new_mode != old_mode)
        {
            self.revoke_session_grants();
        }

        let status = self.status_snapshot();
        self.emit_event(event_tx, UiEvent::StatusUpdated(status))
            .await;
        Ok(())
    }

    fn rebuild_engine_preserving_history(&mut self, updated_policy: &CorePolicy) {
        let turns = self.engine.turns().to_vec();
        let first_active_turn = self.engine.window().first_active_turn;
        let compacted_summary = self.engine.window().compacted_summary.clone();
        let pinned_state_block = self.engine.window().pinned_state_block.clone();
        let has_compaction =
            first_active_turn > 0 || compacted_summary.is_some() || pinned_state_block.is_some();

        let mut items = Vec::with_capacity(turns.len() + usize::from(has_compaction));
        if turns.is_empty() {
            if has_compaction {
                items.push(ReplayItem::Compaction {
                    first_active_turn,
                    compacted_summary,
                    pinned_state_block,
                });
            }
        } else {
            let insert_idx = first_active_turn.min(turns.len().saturating_sub(1));
            for (idx, t) in turns.into_iter().enumerate() {
                items.push(ReplayItem::Turn(t));
                if has_compaction && idx == insert_idx {
                    items.push(ReplayItem::Compaction {
                        first_active_turn,
                        compacted_summary: compacted_summary.clone(),
                        pinned_state_block: pinned_state_block.clone(),
                    });
                }
            }
        }

        let (mut rebuilt, _) =
            hydrate_engine_from_items_with_seq(updated_policy, &items, self.engine.session_seq());
        rebuilt.update_max_context(updated_policy.max_context);
        self.engine = rebuilt;
    }

    fn start_server_probe(&mut self) {
        if self.active_probe_op.is_some() {
            return;
        }
        let Ok(cancel) = CancelSignal::new(&self.driver_token) else {
            return;
        };
        if let Ok(mut reg) = self.cancel_registry.lock() {
            reg.set_probe(cancel.clone());
        }
        let provider = Arc::clone(&self.provider);
        let task_tx = self.task_tx.clone();
        let token = cancel.token().clone();
        let join = tokio::spawn(async move {
            let result = provider.probe(&token).await;
            let _ = task_tx.send(TaskEvent::ServerProbed { result });
        });
        self.active_probe_op = Some((cancel, join));
    }

    fn maybe_probe_props_if_ready(&mut self) {
        if self.props_probed_once
            || self.active_props_op.is_some()
            || self.provider.capabilities().props_probed
        {
            return;
        }
        self.props_probed_once = true;
        let provider = Arc::clone(&self.provider);
        let task_tx = self.task_tx.clone();
        let token = self.driver_token.child_token();
        let join = tokio::spawn(async move {
            let result = provider.probe_props_if_ready(&token).await;
            let _ = task_tx.send(TaskEvent::PropsProbed { result });
        });
        self.active_props_op = Some(join);
    }

    fn apply_probe_report(&mut self, report: &ProbeReport) {
        self.server_online = true;
        self.available_models = report.models.clone();
        self.server_health = Some(report.health.clone());
        if let Some(ctx) = report.context_length.or(report.capabilities.context_length) {
            self.engine.update_max_context(ctx);
            self.base_policy.max_context = self.engine.policy().max_context;
        }
        if self.active_model.is_none()
            && let Some(selected) = report.selected_model.clone()
        {
            self.active_model = Some(selected);
        }
        if self.engine.turns().is_empty()
            && self.engine.phase() == &EnginePhase::Idle
            && report.capabilities.effective_reasoning_history
                != self.engine.policy().reasoning_history
        {
            self.base_policy.reasoning_history = report.capabilities.effective_reasoning_history;
            let updated = self.effective_policy();
            self.rebuild_engine_preserving_history(&updated);
        }
    }

    async fn handle_list_sessions(
        &mut self,
        limit: usize,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        let res = run_store_query(
            Arc::clone(&self.store),
            self.store_paths.clone(),
            "list sessions",
            move |idx| Ok(idx.list_sessions(limit)?),
            move |store| list_sessions_from_store(store, limit),
        )
        .await?;

        match res {
            Ok(sessions) => {
                self.emit_event(event_tx, UiEvent::SessionsListed { sessions })
                    .await;
            }
            Err(err) => {
                self.emit_error(event_tx, err.to_string(), None, false)
                    .await;
            }
        }
        Ok(())
    }

    async fn handle_search_sessions(
        &mut self,
        query: String,
        limit: usize,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        let q = query.clone();
        let q2 = query.clone();
        let res = run_store_query(
            Arc::clone(&self.store),
            self.store_paths.clone(),
            "search sessions",
            move |idx| Ok(idx.search(&q, limit)?),
            move |store| search_sessions_in_store(store, &q2, limit),
        )
        .await?;

        match res {
            Ok(hits) => {
                self.emit_event(event_tx, UiEvent::SessionSearchResults { query, hits })
                    .await;
            }
            Err(err) => {
                self.emit_error(event_tx, err.to_string(), None, false)
                    .await;
            }
        }
        Ok(())
    }

    async fn handle_open_session(
        &mut self,
        session_id: String,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        if !self
            .require_idle(
                "cannot open another session while operation is active",
                event_tx,
            )
            .await
        {
            return Ok(());
        }

        if session_id == self.session_id && self.session_handle.is_some() {
            self.clear_transient_state_and_workspace().await;
            let records = self
                .session_handle
                .as_ref()
                .map(|h| h.records().to_vec())
                .unwrap_or_default();
            let policy = self.effective_policy();
            let hydrated = hydrate_engine_from_records(&policy, &records);
            let (turns, compacted_summary, pinned_state_block) = self.apply_hydration(hydrated);
            let status = self.status_snapshot();
            self.emit_event(
                event_tx,
                UiEvent::SessionOpened {
                    session_id,
                    turns,
                    compacted_summary,
                    pinned_state_block,
                    status,
                },
            )
            .await;
            return Ok(());
        }

        let store = Arc::clone(&self.store);
        let target_sid = session_id.clone();
        let new_res = tokio::task::spawn_blocking(move || store.open_session(&target_sid))
            .await
            .map_err(|e| EngineError::Io(format!("open session blocking task failed: {e}")))?;

        match new_res {
            Ok(handle) => {
                if let Some(old_handle) = self.session_handle.take() {
                    let _ = tokio::task::spawn_blocking(move || drop(old_handle)).await;
                }
                self.clear_transient_state_and_workspace().await;
                let policy = self.effective_policy();
                let hydrated = hydrate_engine_from_records(&policy, handle.records());
                let resolved_sid = if hydrated.session_id.is_empty() {
                    handle.session_id().to_string()
                } else {
                    hydrated.session_id.clone()
                };
                self.session_id = resolved_sid;
                self.session_handle = Some(handle);
                let (turns, compacted_summary, pinned_state_block) = self.apply_hydration(hydrated);
                self.provider.set_session_id(self.session_id.clone());
                let status = self.status_snapshot();
                self.emit_event(
                    event_tx,
                    UiEvent::SessionOpened {
                        session_id: self.session_id.clone(),
                        turns,
                        compacted_summary,
                        pinned_state_block,
                        status,
                    },
                )
                .await;
            }
            Err(err) => {
                self.emit_error(event_tx, err.to_string(), None, false)
                    .await;
            }
        }
        Ok(())
    }

    async fn handle_fork_session(
        &mut self,
        source_session_id: Option<String>,
        target: ForkTarget,
        open_forked: bool,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        let src_sid = source_session_id.unwrap_or_else(|| self.session_id.clone());
        let store = Arc::clone(&self.store);
        let res = tokio::task::spawn_blocking(move || store.fork_session(&src_sid, target))
            .await
            .map_err(|e| EngineError::Io(format!("fork session blocking task failed: {e}")))?;

        match res {
            Ok(fork_res) => {
                let forked_id = fork_res.session_id.clone();
                if open_forked
                    && self
                        .require_idle(
                            "cannot open forked session while operation is active",
                            event_tx,
                        )
                        .await
                {
                    self.handle_open_session(forked_id.clone(), event_tx)
                        .await?;
                }
                let opened = open_forked && self.session_id == forked_id;
                let status = self.status_snapshot();
                self.emit_event(
                    event_tx,
                    UiEvent::SessionForked {
                        result: fork_res,
                        opened,
                        status,
                    },
                )
                .await;
            }
            Err(err) => {
                self.emit_error(event_tx, err.to_string(), None, false)
                    .await;
            }
        }
        Ok(())
    }

    async fn handle_rewind_session(
        &mut self,
        target_id: String,
        reason: Option<String>,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        if !self
            .require_idle("cannot rewind session while operation is active", event_tx)
            .await
        {
            return Ok(());
        }
        let Some(mut handle) = self.session_handle.take() else {
            self.emit_error(event_tx, "no open session handle", None, false)
                .await;
            return Ok(());
        };
        let target_clone = target_id.clone();
        let (handle_back, res) = tokio::task::spawn_blocking(move || {
            let res = handle.rewind_to(&target_clone, reason);
            (handle, res)
        })
        .await
        .map_err(|e| EngineError::Io(format!("rewind session blocking task failed: {e}")))?;
        self.session_handle = Some(handle_back);

        match res {
            Ok(_) => {
                self.clear_transient_state_and_workspace().await;
                let records = self
                    .session_handle
                    .as_ref()
                    .map(|h| h.records().to_vec())
                    .unwrap_or_default();
                let policy = self.effective_policy();
                let hydrated = hydrate_engine_from_records(&policy, &records);
                let (turns, compacted_summary, pinned_state_block) = self.apply_hydration(hydrated);
                let status = self.status_snapshot();
                self.emit_event(
                    event_tx,
                    UiEvent::SessionRewound {
                        session_id: self.session_id.clone(),
                        target_id,
                        turns,
                        compacted_summary,
                        pinned_state_block,
                        status,
                    },
                )
                .await;
            }
            Err(err) => {
                self.emit_error(event_tx, err.to_string(), None, false)
                    .await;
            }
        }
        Ok(())
    }

    async fn handle_run_gc(
        &mut self,
        policy: Option<GcPolicy>,
        event_tx: &mpsc::Sender<UiEvent>,
    ) -> Result<(), EngineError> {
        let Some(paths) = self.store_paths.clone() else {
            self.emit_event(
                event_tx,
                UiEvent::GcCompleted {
                    report: GcReport::default(),
                },
            )
            .await;
            return Ok(());
        };
        let gc_policy = policy.unwrap_or_default();
        let res = tokio::task::spawn_blocking(move || run_gc(&paths, &gc_policy))
            .await
            .map_err(|e| EngineError::Io(format!("gc blocking task failed: {e}")))?;

        match res {
            Ok(report) => {
                self.emit_event(event_tx, UiEvent::GcCompleted { report })
                    .await;
            }
            Err(err) => {
                self.emit_error(event_tx, err.to_string(), None, false)
                    .await;
            }
        }
        Ok(())
    }

    async fn append_session_record(&mut self, kind: RecordKind) -> Result<(), EngineError> {
        let Some(mut handle) = self.session_handle.take() else {
            return Ok(());
        };
        let (handle_back, res) = tokio::task::spawn_blocking(move || {
            let res = handle.append(kind);
            (handle, res)
        })
        .await
        .map_err(|e| EngineError::Io(format!("append session record blocking task failed: {e}")))?;
        self.session_handle = Some(handle_back);
        res?;
        Ok(())
    }

    async fn persist_compaction_if_changed(
        &mut self,
        dropped_turns: usize,
        stubbed_tool_outputs: usize,
    ) -> Result<(), EngineError> {
        let cur = CompactionPersistCursor {
            first_active_turn: self.engine.window().first_active_turn,
            compacted_summary: self.engine.window().compacted_summary.clone(),
            pinned_state_block: self.engine.window().pinned_state_block.clone(),
        };
        if cur == self.last_compaction && dropped_turns == 0 && stubbed_tool_outputs == 0 {
            return Ok(());
        }
        self.last_compaction = cur.clone();
        self.append_session_record(RecordKind::Compaction {
            first_active_turn: cur.first_active_turn,
            compacted_summary: cur.compacted_summary,
            pinned_state_block: cur.pinned_state_block,
            dropped_turns,
            stubbed_tool_outputs,
        })
        .await
    }

    async fn create_fresh_session_handle(&mut self) -> Result<(), EngineError> {
        let store = Arc::clone(&self.store);
        let old_handle = self.session_handle.take();
        let meta = SessionMeta {
            workspace_root: Some(self.inspection.root.display().to_string()),
            model: self.active_model.clone(),
            system_prompt: self.base_policy.system_prompt.clone(),
            forked_from: None,
        };
        let new_handle = tokio::task::spawn_blocking(move || {
            drop(old_handle);
            store.create_session(meta)
        })
        .await
        .map_err(|e| EngineError::Io(format!("create session blocking task failed: {e}")))??;
        self.session_id = new_handle.session_id().to_string();
        self.session_handle = Some(new_handle);
        Ok(())
    }

    fn build_pinned_state_block(&self) -> String {
        let shadow_desc = match &self.inspection.active_shadow {
            Some(s) => format!(
                "{} ({} changed files, amend={})",
                s.shadow_id, s.changed_files, s.amend_mode
            ),
            None => "none".to_string(),
        };
        format!(
            "[Pinned Workspace State]\nworkspace: {}\nstate: {}\nexecution_mode: {}\nhead_hash: {}\nactive_shadow: {}\namend_mode: {}",
            self.inspection.root.display(),
            self.inspection.state.as_str(),
            self.current_execution_mode.as_str(),
            self.inspection.head_hash.as_deref().unwrap_or("none"),
            shadow_desc,
            self.amend_mode
        )
    }
}

async fn run_store_query<T, F, G>(
    store: Arc<dyn SessionStore>,
    store_paths: Option<StorePaths>,
    label: &str,
    with_index: F,
    with_store: G,
) -> Result<Result<T, EngineError>, EngineError>
where
    T: Send + 'static,
    F: FnOnce(&SessionIndex) -> Result<T, EngineError> + Send + 'static,
    G: FnOnce(&dyn SessionStore) -> Result<T, EngineError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || -> Result<T, EngineError> {
        if let Some(paths) = store_paths {
            let idx = SessionIndex::open_and_sync(&paths)?;
            with_index(&idx)
        } else {
            with_store(store.as_ref())
        }
    })
    .await
    .map_err(|e| EngineError::Io(format!("{label} blocking task failed: {e}")))
}

fn blocked_tool_result(name: &str, err_code: &str) -> ToolResult {
    ToolResult {
        ok: false,
        output_for_api: serde_json::json!({
            "ok": false,
            "error": err_code,
            "message": format!("tool '{name}' is not permitted in current policy"),
        })
        .to_string(),
        preview: Some(format!("blocked '{name}': {err_code}")),
        error_code: Some(err_code.to_string()),
        shadow_id: None,
        mutation_applied: false,
        workspace_fingerprint: None,
    }
}

fn parse_command_approval_fields(raw_arguments: &str) -> (String, Option<String>, Option<u64>) {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_arguments) {
        let cmd = val
            .get("command")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        let cwd = val
            .get("cwd")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let timeout_secs = val.get("timeout_secs").and_then(serde_json::Value::as_u64);
        (cmd, cwd, timeout_secs)
    } else {
        (String::new(), None, None)
    }
}

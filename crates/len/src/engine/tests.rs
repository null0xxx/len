use super::*;

use std::collections::BTreeMap;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use len_core::engine::EnginePhase;
use len_core::ids::{ProposalId, ShadowId, TurnId};
use len_core::policy::{
    ActorSandboxMode, CorePolicy, ExecutionMode, NetworkPolicy, ThinkMode, WorkspaceState,
};
use len_core::protocol::{ApiFunctionCall, ApiToolCall, CompletionOutcome, StreamDelta, Timings};
use len_core::transcript::TurnOutcome;
use len_core::{GovernanceKind, ProposalUserDecision};
use serde_json::json;

use crate::config::{AppConfig, ConfigLoadOptions, RuntimeConfig};
use crate::provider::{
    HealthInfo, ModelInfo, ProbeReport, PropsInfo, ProviderTransportError, ReplayMockProvider,
    ReplayTurn, SecretKey, ServerCapabilities,
};
use crate::store::flight::{FlightConfig, FlightMode};
use crate::store::gc::GcPolicy;
use crate::store::jsonl::ForkTarget;
use crate::store::{EphemeralStore, StorePaths, XdgJsonlStore};
use crate::workspace::{
    AmendStageOutput, CommitOutcome, InMemoryWorkspace, RevertCommitOutcome, RevertStageOutput,
    StageGovernanceOutcome, StagedProposal, ToolContext, ToolResult, Workspace, WorkspaceError,
    WorkspaceInspection,
};

async fn recv_until_labeled<F>(
    session: &mut SessionDriver,
    label: &str,
    mut pred: F,
) -> Vec<UiEvent>
where
    F: FnMut(&UiEvent) -> bool,
{
    let mut events = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = match tokio::time::timeout(remaining, session.recv()).await {
            Ok(Some(ev)) => ev,
            Ok(None) => panic!("UiEvent channel closed prematurely at {label}; events={events:?}"),
            Err(_) => panic!("timed out waiting for {label}; received={events:?}"),
        };
        let matched = pred(&ev);
        events.push(ev);
        if matched {
            return events;
        }
    }
}

async fn recv_until<F>(session: &mut SessionDriver, pred: F) -> Vec<UiEvent>
where
    F: FnMut(&UiEvent) -> bool,
{
    recv_until_labeled(session, "UiEvent", pred).await
}

async fn fetch_status(session: &mut SessionDriver) -> StatusSnapshot {
    session.send(UiCommand::RefreshStatus).await.unwrap();
    let evs = recv_until(session, |ev| matches!(ev, UiEvent::StatusUpdated(_))).await;
    evs.into_iter()
        .find_map(|ev| match ev {
            UiEvent::StatusUpdated(s) => Some(s),
            _ => None,
        })
        .unwrap()
}

fn test_policy(mode: ExecutionMode, state: WorkspaceState) -> CorePolicy {
    CorePolicy {
        execution_mode: mode,
        workspace_state: state,
        ..CorePolicy::default()
    }
}

fn stop_outcome(content: &str) -> CompletionOutcome {
    CompletionOutcome {
        content: content.to_string(),
        reasoning_content: String::new(),
        tool_calls: Vec::new(),
        finish_reason: "stop".to_string(),
        usage: None,
        timings: None,
        wall_ms: 0,
    }
}

fn tool_outcome(calls: Vec<ApiToolCall>) -> CompletionOutcome {
    CompletionOutcome {
        content: String::new(),
        reasoning_content: String::new(),
        tool_calls: calls,
        finish_reason: "tool_calls".to_string(),
        usage: None,
        timings: None,
        wall_ms: 0,
    }
}

fn ready_probe_report() -> ProbeReport {
    ProbeReport {
        health: HealthInfo::default(),
        models: vec![ModelInfo {
            id: "test-model".to_string(),
            ..ModelInfo::default()
        }],
        props: Some(PropsInfo {
            total_slots: Some(1),
            context_length: Some(16_384),
            preserve_thinking: Some(false),
            supports_tools: Some(true),
            supports_return_progress: Some(false),
            supports_enable_thinking: Some(false),
        }),
        selected_model: Some("test-model".to_string()),
        selected_model_loaded: true,
        auto_selected: false,
        context_length: Some(16_384),
        capabilities: ServerCapabilities::default(),
    }
}

#[test]
fn config_wiring_forwards_all_provider_workspace_and_store_fields() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let config_home = root.join("cfg");
    let cache_home = root.join("cache");
    let data_home = root.join("data");
    let state_home = root.join("state");
    std::fs::create_dir_all(&config_home).unwrap();
    std::fs::create_dir_all(&cache_home).unwrap();
    std::fs::create_dir_all(&data_home).unwrap();
    std::fs::create_dir_all(&state_home).unwrap();

    let toml_text = r#"
base_url = "http://10.0.0.5:8080/v1"
model = "custom-model"
network_policy = "private"
allow_plaintext_auth = true
stream = false
execution_mode = "auto"
actor_read_allow = ["~/shared/public.txt"]

[sandbox]
mode = "networked"
read_allow = ["/opt/toolchains"]
rw_allow = ["~/.cache/cargo"]
env_allow = ["RUSTFLAGS"]
ro_workspace_mounts = [".git", "target"]
max_command_timeout_secs = 900

[provider]
connect_timeout_secs = 12
first_event_timeout_secs = 600
stream_idle_timeout_secs = 180

[context]
fallback_max_context = 32768

[generation]
max_tokens = 512
temperature = 0.25
top_p = 0.9
top_k = -1
min_p = 0.08
repetition_penalty = 1.15
presence_penalty = 0.3
frequency_penalty = 0.4
seed = 42
think_mode = "off"
reasoning_effort = "low"
enable_thinking = false

[generation.extra_body]
mirostat = 2
custom_flags = { strict = true }

[tools]
max_read_bytes = 65536
max_dir_entries = 128
max_search_matches = 64
default_command_timeout_secs = 45
"#;

    let global_cfg = config_home.join("len").join("config.toml");
    std::fs::create_dir_all(global_cfg.parent().unwrap()).unwrap();
    std::fs::write(&global_cfg, toml_text).unwrap();

    let mut env = BTreeMap::new();
    env.insert(
        "XDG_CONFIG_HOME".to_string(),
        config_home.to_string_lossy().into_owned(),
    );
    env.insert(
        "XDG_CACHE_HOME".to_string(),
        cache_home.to_string_lossy().into_owned(),
    );
    env.insert(
        "XDG_DATA_HOME".to_string(),
        data_home.to_string_lossy().into_owned(),
    );
    env.insert(
        "XDG_STATE_HOME".to_string(),
        state_home.to_string_lossy().into_owned(),
    );

    let opts = ConfigLoadOptions {
        workspace: Some(root.to_path_buf()),
        config_path: Some(global_cfg),
        ..ConfigLoadOptions::default()
    };
    let runtime =
        RuntimeConfig::load_with_env(&opts, |k| env.get(k).cloned()).expect("load runtime config");

    let provider_cfg = provider_config_from_runtime(&runtime, "sid-1");
    assert_eq!(provider_cfg.base_url, "http://10.0.0.5:8080/v1");
    assert_eq!(provider_cfg.model.as_deref(), Some("custom-model"));
    assert_eq!(provider_cfg.network_policy, NetworkPolicy::Private);
    assert!(provider_cfg.allow_plaintext_auth);
    assert_eq!(provider_cfg.max_tokens, Some(512));
    assert!(!provider_cfg.stream);
    assert_eq!(provider_cfg.think_mode, ThinkMode::Off);
    assert_eq!(
        provider_cfg.reasoning_history_policy,
        runtime.config.generation.reasoning_history
    );
    assert_eq!(provider_cfg.sampling.top_k, Some(-1));
    assert_eq!(provider_cfg.sampling.presence_penalty, Some(0.3));
    assert_eq!(provider_cfg.sampling.frequency_penalty, Some(0.4));
    assert_eq!(provider_cfg.sampling.seed, Some(42));
    assert_eq!(provider_cfg.sampling.min_p, Some(0.08));
    assert_eq!(provider_cfg.sampling.repetition_penalty, Some(1.15));
    assert_eq!(provider_cfg.sampling.temperature, Some(0.25));
    assert_eq!(provider_cfg.sampling.top_p, Some(0.9));
    assert_eq!(
        provider_cfg.sampling.reasoning_effort.as_deref(),
        Some("low")
    );
    assert_eq!(provider_cfg.sampling.enable_thinking, Some(false));
    assert_eq!(provider_cfg.timeouts.connect, Duration::from_secs(12));
    assert_eq!(provider_cfg.timeouts.first_event, Duration::from_secs(600));
    assert_eq!(provider_cfg.timeouts.stream_idle, Duration::from_secs(180));
    assert_eq!(provider_cfg.extra_body.get("mirostat"), Some(&json!(2)));
    assert_eq!(
        provider_cfg.extra_body.get("custom_flags"),
        Some(&json!({ "strict": true }))
    );

    let app_only = provider_config_from_app(
        &AppConfig::default(),
        "sid-app",
        Some(SecretKey::new("app-key")),
    );
    assert_eq!(app_only.session_id, "sid-app");
    assert!(app_only.api_key.is_some());

    let cargo_home = root.join("cargo_home");
    let driver_cfg = DriverConfig {
        trust_law: true,
        actor_cargo_home: Some(cargo_home.clone()),
        ..DriverConfig::default()
    };
    let ws_cfg = workspace_config_from_runtime(&runtime, "sid-1", &driver_cfg);
    assert_eq!(ws_cfg.max_read_bytes, 65_536);
    assert_eq!(ws_cfg.max_dir_entries, 128);
    assert_eq!(ws_cfg.max_search_matches, 64);
    assert_eq!(ws_cfg.default_command_timeout_secs, 45);
    assert!(ws_cfg.actor_read_allow.is_empty());
    assert!(ws_cfg.actor_cargo_home.is_none());
    assert_eq!(ws_cfg.actor_sandbox.mode, ActorSandboxMode::Networked);
    assert_eq!(
        ws_cfg.actor_sandbox.read_allow,
        vec![
            std::path::PathBuf::from("/opt/toolchains"),
            std::path::PathBuf::from("~/shared/public.txt"),
        ]
    );
    assert_eq!(
        ws_cfg.actor_sandbox.rw_allow,
        vec![std::path::PathBuf::from("~/.cache/cargo")]
    );
    assert_eq!(
        ws_cfg.actor_sandbox.env_allow,
        vec!["RUSTFLAGS".to_string()]
    );
    assert_eq!(
        ws_cfg.actor_sandbox.ro_workspace_mounts,
        vec![".git".to_string(), "target".to_string()]
    );
    assert_eq!(ws_cfg.actor_sandbox.max_command_timeout_secs, 900);
    assert_eq!(ws_cfg.actor_sandbox.cargo_home, Some(cargo_home));
    assert_eq!(ws_cfg.execution_mode, ExecutionMode::Auto);
    assert!(ws_cfg.trust_law);

    // unmanaged_roots appends "/len" internally in workspace::unmanaged, so parent dirs must be passed.
    let roots = unmanaged_roots_from_xdg(&runtime.xdg);
    assert_eq!(roots.xdg_cache_home, Some(cache_home.clone()));
    assert_eq!(roots.xdg_data_home, Some(data_home.clone()));

    let store_paths = store_paths_from_runtime(&runtime);
    assert_eq!(store_paths.data_dir, data_home.join("len"));
    assert_eq!(store_paths.state_dir, state_home.join("len"));
}

#[tokio::test]
async fn turn_with_no_changes_completes_cleanly_in_ask_and_auto_modes() {
    for mode in [ExecutionMode::Ask, ExecutionMode::Auto] {
        let provider = Arc::new(
            ReplayMockProvider::new("sess-noop")
                .with_props(PropsInfo {
                    total_slots: Some(1),
                    context_length: Some(8192),
                    preserve_thinking: Some(false),
                    supports_tools: Some(true),
                    supports_return_progress: Some(false),
                    supports_enable_thinking: Some(false),
                })
                .push_turn(ReplayTurn::DeltasAndOutcome {
                    deltas: vec![StreamDelta::Content("All clean.".to_string())],
                    outcome: stop_outcome("All clean."),
                }),
        );
        let ws = Box::new(InMemoryWorkspace::new(WorkspaceState::Governed, mode));
        let store = Arc::new(EphemeralStore::new());

        let driver = EngineDriver::with_adapters(
            test_policy(mode, WorkspaceState::Governed),
            provider,
            ws,
            store,
            None,
            DriverConfig::default(),
        )
        .await
        .expect("create driver");
        let mut session = SessionDriver::start(driver);

        session
            .send(UiCommand::SubmitPrompt {
                prompt: "Say hi without editing files".to_string(),
            })
            .await
            .unwrap();

        let events = recv_until(&mut session, |ev| {
            matches!(ev, UiEvent::TurnFinished { .. })
        })
        .await;
        let finished = events.iter().find_map(|ev| match ev {
            UiEvent::TurnFinished { outcome, .. } => Some(*outcome),
            _ => None,
        });
        assert_eq!(finished, Some(TurnOutcome::Completed));
        if !events
            .iter()
            .any(|ev| matches!(ev, UiEvent::StatusUpdated(s) if s.max_context == 8192))
        {
            recv_until(
                &mut session,
                |ev| matches!(ev, UiEvent::StatusUpdated(s) if s.max_context == 8192),
            )
            .await;
        }

        // CompletionFinished triggers probe_props_if_ready and updates max_context to 8192.
        let snap = fetch_status(&mut session).await;
        assert_eq!(snap.phase, EnginePhase::Idle);
        assert!(snap.active_shadow.is_none());
        assert_eq!(snap.max_context, 8192);

        session.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn full_governance_reject_defer_commit_and_revert_flows() {
    let provider = Arc::new(
        ReplayMockProvider::new("sess-gov")
            // Turn 1: write foo.txt -> reject with feedback -> model follows up
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc1".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "write_file".to_string(),
                        arguments: json!({"path": "foo.txt", "content": "v1\n"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![StreamDelta::Content("Done v1".to_string())],
                outcome: stop_outcome("Done v1"),
            })
            // Turn 2 after rejection: writes v2
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc2".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "write_file".to_string(),
                        arguments: json!({"path": "foo.txt", "content": "v2\n"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![StreamDelta::Content("Done v2".to_string())],
                outcome: stop_outcome("Done v2"),
            }),
    );

    let mut ws_raw = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Ask);
    ws_raw.set_trust_law(false);
    let store = Arc::new(EphemeralStore::new());

    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Ask, WorkspaceState::Governed),
        provider,
        Box::new(ws_raw),
        store,
        None,
        DriverConfig::default(),
    )
    .await
    .expect("driver");
    let mut session = SessionDriver::start(driver);

    session
        .send(UiCommand::SubmitPrompt {
            prompt: "Create foo.txt".to_string(),
        })
        .await
        .unwrap();

    let evs = recv_until_labeled(&mut session, "law1", |ev| {
        matches!(ev, UiEvent::LawApprovalRequested(_))
    })
    .await;
    let confirm_id = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::LawApprovalRequested(v) => Some(v.confirm_id),
            _ => None,
        })
        .unwrap();

    session
        .send(UiCommand::LawApprovalDecision {
            confirm_id,
            approved: true,
        })
        .await
        .unwrap();

    let evs = recv_until_labeled(&mut session, "prop1", |ev| {
        matches!(ev, UiEvent::ProposalApprovalRequested(_))
    })
    .await;
    let prop_confirm = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::ProposalApprovalRequested(v) => Some(v.confirm_id),
            _ => None,
        })
        .unwrap();

    // Reject with feedback so model runs a follow-up turn.
    session
        .send(UiCommand::ProposalDecision {
            confirm_id: prop_confirm,
            decision: ProposalUserDecision::Reject,
            feedback: Some("Use v2 instead".to_string()),
        })
        .await
        .unwrap();

    // Wait for LawApprovalRequested or ProposalApprovalRequested on second proposal.
    let evs = recv_until_labeled(&mut session, "law_or_prop2", |ev| {
        matches!(
            ev,
            UiEvent::LawApprovalRequested(_) | UiEvent::ProposalApprovalRequested(_)
        )
    })
    .await;
    let prop_confirm2 = if let Some(c2) = evs.iter().find_map(|ev| match ev {
        UiEvent::LawApprovalRequested(v) => Some(v.confirm_id),
        _ => None,
    }) {
        session
            .send(UiCommand::LawApprovalDecision {
                confirm_id: c2,
                approved: true,
            })
            .await
            .unwrap();
        let evs2 = recv_until_labeled(&mut session, "prop2", |ev| {
            matches!(ev, UiEvent::ProposalApprovalRequested(_))
        })
        .await;
        evs2.iter()
            .find_map(|ev| match ev {
                UiEvent::ProposalApprovalRequested(v) => Some(v.confirm_id),
                _ => None,
            })
            .unwrap()
    } else {
        evs.iter()
            .find_map(|ev| match ev {
                UiEvent::ProposalApprovalRequested(v) => Some(v.confirm_id),
                _ => None,
            })
            .unwrap()
    };

    // Defer, then explicitly /commit.
    session
        .send(UiCommand::ProposalDecision {
            confirm_id: prop_confirm2,
            decision: ProposalUserDecision::Defer,
            feedback: None,
        })
        .await
        .unwrap();
    recv_until_labeled(&mut session, "turn_finished_after_defer", |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;

    let snap = fetch_status(&mut session).await;
    assert!(snap.active_shadow.is_some());

    session
        .send(UiCommand::CommitShadow {
            message: "commit deferred foo.txt".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until_labeled(&mut session, "law_or_prop3", |ev| {
        matches!(
            ev,
            UiEvent::LawApprovalRequested(_) | UiEvent::ProposalApprovalRequested(_)
        )
    })
    .await;
    let prop_confirm3 = if let Some(c3) = evs.iter().find_map(|ev| match ev {
        UiEvent::LawApprovalRequested(v) => Some(v.confirm_id),
        _ => None,
    }) {
        session
            .send(UiCommand::LawApprovalDecision {
                confirm_id: c3,
                approved: true,
            })
            .await
            .unwrap();
        let evs3 = recv_until_labeled(&mut session, "prop3", |ev| {
            matches!(ev, UiEvent::ProposalApprovalRequested(_))
        })
        .await;
        evs3.iter()
            .find_map(|ev| match ev {
                UiEvent::ProposalApprovalRequested(v) => Some(v.confirm_id),
                _ => None,
            })
            .unwrap()
    } else {
        evs.iter()
            .find_map(|ev| match ev {
                UiEvent::ProposalApprovalRequested(v) => Some(v.confirm_id),
                _ => None,
            })
            .unwrap()
    };
    session
        .send(UiCommand::ProposalDecision {
            confirm_id: prop_confirm3,
            decision: ProposalUserDecision::Approve,
            feedback: None,
        })
        .await
        .unwrap();
    let evs = recv_until_labeled(&mut session, "proposal_committed", |ev| {
        matches!(ev, UiEvent::ProposalCommitted { .. })
    })
    .await;
    assert!(
        evs.iter()
            .any(|ev| matches!(ev, UiEvent::ProposalCommitted { .. }))
    );

    // Revert the committed turn.
    session.send(UiCommand::RequestRevert).await.unwrap();
    let evs = recv_until_labeled(&mut session, "revert_staged", |ev| {
        matches!(ev, UiEvent::RevertApprovalRequested(_))
    })
    .await;
    let revert_confirm = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::RevertApprovalRequested(v) => Some(v.confirm_id),
            _ => None,
        })
        .unwrap();
    session
        .send(UiCommand::RevertDecision {
            confirm_id: revert_confirm,
            approved: true,
            force: false,
        })
        .await
        .unwrap();
    recv_until_labeled(&mut session, "revert_committed", |ev| {
        matches!(ev, UiEvent::RevertCommitted { .. })
    })
    .await;

    let snap = fetch_status(&mut session).await;
    assert_eq!(snap.phase, EnginePhase::Idle);
    assert!(snap.active_shadow.is_none());

    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn ask_mode_run_command_approval_denial_and_cancellation() {
    let seen_cmd = Arc::new(AtomicBool::new(false));
    let seen_cmd_clone = Arc::clone(&seen_cmd);
    let mut ws = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Ask);
    ws.set_command_handler(move |cmd, _shadow| {
        seen_cmd_clone.store(true, Ordering::SeqCst);
        Ok((0, format!("ran: {cmd}")))
    });

    let provider = Arc::new(
        ReplayMockProvider::new("sess-ask-cmd")
            // Turn 1: run_command approved
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "cmd1".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "run_command".to_string(),
                        arguments: json!({"command": "echo ok"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("approved done"),
            })
            // Turn 2: run_command denied
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "cmd2".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "run_command".to_string(),
                        arguments: json!({"command": "echo bad"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("denied handled"),
            })
            // Turn 3: run_command cancelled while awaiting CommandApprovalDecision
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "cmd3".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "run_command".to_string(),
                        arguments: json!({"command": "echo cancel"}).to_string(),
                    },
                }]),
            }),
    );

    let store = Arc::new(EphemeralStore::new());
    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Ask, WorkspaceState::Governed),
        provider,
        Box::new(ws),
        store,
        None,
        DriverConfig::default(),
    )
    .await
    .expect("driver");
    let mut session = SessionDriver::start(driver);

    // Approve first command
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "Run echo ok".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::CommandApprovalRequested(_))
    })
    .await;
    let req = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::CommandApprovalRequested(r) => Some(r.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(req.command, "echo ok");

    session
        .send(UiCommand::CommandApprovalDecision {
            op_id: req.op_id,
            approved: true,
            approve_for_session: false,
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(seen_cmd.load(Ordering::SeqCst));

    // Deny second command
    seen_cmd.store(false, Ordering::SeqCst);
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "Run echo bad".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::CommandApprovalRequested(_))
    })
    .await;
    let req2 = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::CommandApprovalRequested(r) => Some(r.clone()),
            _ => None,
        })
        .unwrap();
    session
        .send(UiCommand::CommandApprovalDecision {
            op_id: req2.op_id,
            approved: false,
            approve_for_session: false,
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(!seen_cmd.load(Ordering::SeqCst));

    // Cancel third command while pending CommandApprovalRequested
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "Run echo cancel".to_string(),
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::CommandApprovalRequested(_))
    })
    .await;
    session.cancel();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(evs.iter().any(|ev| matches!(
        ev,
        UiEvent::TurnFinished {
            outcome: TurnOutcome::Cancelled,
            ..
        }
    )));
    assert!(!seen_cmd.load(Ordering::SeqCst));

    session.shutdown().await.unwrap();
}

struct BlockingCancelWorkspace {
    inner: InMemoryWorkspace,
    entered: Arc<tokio::sync::Notify>,
    saw_cancel_fd: Arc<AtomicBool>,
}

impl Workspace for BlockingCancelWorkspace {
    fn state(&self) -> WorkspaceState {
        self.inner.state()
    }
    fn execution_mode(&self) -> ExecutionMode {
        self.inner.execution_mode()
    }
    fn set_execution_mode(&mut self, mode: ExecutionMode) {
        self.inner.set_execution_mode(mode);
    }
    fn inspection(&self) -> WorkspaceInspection {
        self.inner.inspection()
    }
    fn active_shadow_id(&self) -> Option<ShadowId> {
        self.inner.active_shadow_id()
    }
    fn dirty_file_count(&self) -> usize {
        self.inner.dirty_file_count()
    }
    fn is_amend_mode(&self) -> bool {
        self.inner.is_amend_mode()
    }
    fn execute_tool(
        &mut self,
        name: &str,
        raw_arguments: &str,
        ctx: &ToolContext<'_>,
    ) -> ToolResult {
        if name == "run_command" {
            let fd = ctx.cancel_fd.expect("EngineDriver must supply cancel_fd");
            self.entered.notify_one();
            let timeout = rustix::event::Timespec {
                tv_sec: 0,
                tv_nsec: 10_000_000,
            };
            for _ in 0..500 {
                let mut pfd = [rustix::event::PollFd::new(
                    &fd,
                    rustix::event::PollFlags::IN,
                )];
                if let Ok(ready) = rustix::event::poll(&mut pfd, Some(&timeout))
                    && ready > 0
                    && !pfd[0].revents().is_empty()
                {
                    self.saw_cancel_fd.store(true, Ordering::SeqCst);
                    break;
                }
            }
            return ToolResult {
                ok: false,
                output_for_api: "cancelled by cancel_fd".to_string(),
                preview: Some("cancelled by cancel_fd".to_string()),
                error_code: Some("cancelled_by_fd".to_string()),
                shadow_id: None,
                mutation_applied: false,
                workspace_fingerprint: None,
            };
        }
        self.inner.execute_tool(name, raw_arguments, ctx)
    }
    fn rollback_turn(&mut self, turn_id: TurnId) -> Result<(), WorkspaceError> {
        self.inner.rollback_turn(turn_id)
    }
    fn stage_governance(
        &mut self,
        kind: GovernanceKind,
    ) -> Result<StageGovernanceOutcome, WorkspaceError> {
        self.inner.stage_governance(kind)
    }
    fn authorize_and_stage(
        &mut self,
        approved: bool,
        cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<StagedProposal, WorkspaceError> {
        self.inner.authorize_and_stage(approved, cancel_fd)
    }
    fn commit_proposal(
        &mut self,
        proposal_id: ProposalId,
        message: &str,
    ) -> Result<CommitOutcome, WorkspaceError> {
        self.inner.commit_proposal(proposal_id, message)
    }
    fn reject_proposal(&mut self, proposal_id: ProposalId) -> Result<(), WorkspaceError> {
        self.inner.reject_proposal(proposal_id)
    }
    fn discard_proposal(&mut self, proposal_id: ProposalId) -> Result<(), WorkspaceError> {
        self.inner.discard_proposal(proposal_id)
    }
    fn discard_shadow(&mut self, shadow_id: ShadowId) -> Result<(), WorkspaceError> {
        self.inner.discard_shadow(shadow_id)
    }
    fn enter_amend_mode(&mut self) -> Result<(), WorkspaceError> {
        self.inner.enter_amend_mode()
    }
    fn exit_amend_mode(&mut self) -> Result<(), WorkspaceError> {
        self.inner.exit_amend_mode()
    }
    fn stage_amend(&mut self) -> Result<AmendStageOutput, WorkspaceError> {
        self.inner.stage_amend()
    }
    fn commit_amend(
        &mut self,
        proposal_id: ProposalId,
        approved: bool,
        message: &str,
        cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<CommitOutcome, WorkspaceError> {
        self.inner
            .commit_amend(proposal_id, approved, message, cancel_fd)
    }
    fn stage_revert(&mut self) -> Result<RevertStageOutput, WorkspaceError> {
        self.inner.stage_revert()
    }
    fn commit_revert(
        &mut self,
        expected_head: &str,
        force: bool,
    ) -> Result<RevertCommitOutcome, WorkspaceError> {
        self.inner.commit_revert(expected_head, force)
    }
}

#[tokio::test]
async fn cancel_blocked_spawn_blocking_tool_via_cancel_fd_and_reap_before_idle() {
    let observed_cancel_fd = Arc::new(AtomicBool::new(false));
    let entered_tool = Arc::new(tokio::sync::Notify::new());

    let ws_blocking = BlockingCancelWorkspace {
        inner: InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Auto),
        entered: Arc::clone(&entered_tool),
        saw_cancel_fd: Arc::clone(&observed_cancel_fd),
    };

    let provider = Arc::new(
        ReplayMockProvider::new("sess-cancel")
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc_block".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "run_command".to_string(),
                        arguments: json!({"command": "sleep 10"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![StreamDelta::Content("Recovered".to_string())],
                outcome: stop_outcome("Recovered"),
            }),
    );

    let store = Arc::new(EphemeralStore::new());
    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Auto, WorkspaceState::Governed),
        provider,
        Box::new(ws_blocking),
        store,
        None,
        DriverConfig::default(),
    )
    .await
    .expect("driver");
    let mut session = SessionDriver::start(driver);

    session
        .send(UiCommand::SubmitPrompt {
            prompt: "Start blocking command".to_string(),
        })
        .await
        .unwrap();

    entered_tool.notified().await;
    session.cancel();

    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(observed_cancel_fd.load(Ordering::SeqCst));
    assert!(evs.iter().any(|ev| matches!(
        ev,
        UiEvent::TurnFinished {
            outcome: TurnOutcome::Cancelled,
            ..
        }
    )));

    let snap = fetch_status(&mut session).await;
    assert_eq!(snap.phase, EnginePhase::Idle);

    session
        .send(UiCommand::SubmitPrompt {
            prompt: "Recover".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(evs.iter().any(|ev| matches!(
        ev,
        UiEvent::TurnFinished {
            outcome: TurnOutcome::Completed,
            ..
        }
    )));

    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn amend_compact_mode_model_probe_and_session_lifecycle() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let store_paths = StorePaths {
        data_dir: dir.path().join("data"),
        cache_dir: dir.path().join("cache"),
        state_dir: dir.path().join("state"),
    };
    for p in [
        &store_paths.data_dir,
        &store_paths.cache_dir,
        &store_paths.state_dir,
    ] {
        std::fs::create_dir_all(p).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let store = Arc::new(XdgJsonlStore::new(store_paths.clone()));

    let provider = Arc::new(
        ReplayMockProvider::new("sess-1")
            .with_probe(ready_probe_report())
            .with_props(PropsInfo {
                total_slots: Some(1),
                context_length: Some(8192),
                preserve_thinking: Some(false),
                supports_tools: Some(true),
                supports_return_progress: Some(false),
                supports_enable_thinking: Some(false),
            })
            // Turn 1
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![StreamDelta::Content("First reply".to_string())],
                outcome: stop_outcome("First reply"),
            })
            // Turn 2 in /amend mode (edits protected path, TurnEnd defers cleanly)
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc_amend".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "write_file".to_string(),
                        arguments: json!({"path": "LAW.md", "content": "amended law\n"})
                            .to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![StreamDelta::Content("Amended LAW.md".to_string())],
                outcome: stop_outcome("Amended LAW.md"),
            })
            // Compact turn
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("Summary of conversation"),
            }),
    );

    let mut ws_raw = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Auto);
    ws_raw.set_protected_prefixes(vec!["LAW.md".to_string()]);
    ws_raw.set_probe_handler(|_shadow| Ok((0, Vec::new())));

    let flight_log = dir.path().join("flight.jsonl");
    let mut flight_cfg = FlightConfig::new(flight_log.clone());
    flight_cfg.mode = FlightMode::Diagnostic;
    let driver_cfg = DriverConfig {
        flight: Some(flight_cfg),
        ..DriverConfig::default()
    };

    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Auto, WorkspaceState::Governed),
        provider.clone(),
        Box::new(ws_raw),
        store.clone(),
        Some(store_paths.clone()),
        driver_cfg,
    )
    .await
    .expect("driver");
    let mut session = SessionDriver::start(driver);

    // Probe updates max_context from probe report + props (8192).
    session.send(UiCommand::ProbeServer).await.unwrap();
    let evs = recv_until_labeled(&mut session, "probe_result", |ev| {
        matches!(ev, UiEvent::ServerProbeResult { .. })
    })
    .await;
    let probe_snap = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::ServerProbeResult {
                online: true,
                status,
                ..
            } => Some(status.clone()),
            _ => None,
        })
        .expect("online ServerProbeResult");
    assert_eq!(probe_snap.max_context, 8192);

    // Run turn 1
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "Hello".to_string(),
        })
        .await
        .unwrap();
    recv_until_labeled(&mut session, "turn1_finished", |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    let first_sid = fetch_status(&mut session).await.session_id;

    // Enter /amend, edit LAW.md, stage and commit amend
    session.send(UiCommand::EnterAmend).await.unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::AmendModeChanged { active: true, .. })
    })
    .await;

    session
        .send(UiCommand::SubmitPrompt {
            prompt: "Update LAW.md".to_string(),
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;

    session.send(UiCommand::StageAmend).await.unwrap();
    let evs = recv_until(&mut session, |ev| matches!(ev, UiEvent::AmendStaged(_))).await;
    let amend_pid = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::AmendStaged(v) => Some(v.proposal_id),
            _ => None,
        })
        .unwrap();

    session
        .send(UiCommand::CommitAmend {
            proposal_id: amend_pid,
            approved: true,
            message: "amend law".to_string(),
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::AmendCommitted { .. })
    })
    .await;

    // Compact
    session.send(UiCommand::Compact).await.unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::ContextCompacted { .. })
    })
    .await;

    // Switch model & execution mode
    session
        .send(UiCommand::SetModel {
            model: "next-model".to_string(),
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::ModelChanged { .. })
    })
    .await;
    session
        .send(UiCommand::SetMode {
            mode: ExecutionMode::ReadOnly,
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| matches!(ev, UiEvent::ModeChanged { .. })).await;

    // New session & error path on opening missing session & reopen first session for hydration
    session.send(UiCommand::NewSession).await.unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::SessionReset { .. })
    })
    .await;
    let second_sid = fetch_status(&mut session).await.session_id;
    assert_ne!(first_sid, second_sid);

    session
        .send(UiCommand::OpenSession {
            session_id: "nonexistent-session-id".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| matches!(ev, UiEvent::Error { .. })).await;
    assert!(evs.iter().any(|ev| matches!(ev, UiEvent::Error { .. })));
    assert_eq!(fetch_status(&mut session).await.session_id, second_sid);

    session
        .send(UiCommand::OpenSession {
            session_id: first_sid.clone(),
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::SessionOpened { .. })
    })
    .await;
    let hydrated_turns = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::SessionOpened { turns, .. } => Some(turns.clone()),
            _ => None,
        })
        .unwrap();
    assert!(!hydrated_turns.is_empty());

    // Fork & list/search sessions & GC
    session
        .send(UiCommand::ForkSession {
            source_session_id: None,
            target: ForkTarget::Latest,
            open_forked: false,
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::SessionForked { .. })
    })
    .await;

    session
        .send(UiCommand::ListSessions { limit: 10 })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::SessionsListed { .. })
    })
    .await;
    let listed = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::SessionsListed { sessions } => Some(sessions.clone()),
            _ => None,
        })
        .unwrap();
    assert!(!listed.is_empty());

    session
        .send(UiCommand::SearchSessions {
            query: "Hello".to_string(),
            limit: 10,
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::SessionSearchResults { .. })
    })
    .await;
    let hits = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::SessionSearchResults { hits, .. } => Some(hits.clone()),
            _ => None,
        })
        .unwrap();
    assert!(!hits.is_empty());

    // Read the first record id from first_sid before EngineDriver holds it open again (or from disk JSONL).
    assert!(!hydrated_turns.is_empty());
    let jsonl_path = store_paths
        .data_dir
        .join("sessions")
        .join(format!("{first_sid}.jsonl"));
    let first_line = std::fs::read_to_string(&jsonl_path)
        .expect("read persisted session jsonl")
        .lines()
        .next()
        .expect("first jsonl record")
        .to_string();
    let first_rec_val: serde_json::Value = serde_json::from_str(&first_line).unwrap();
    let first_record_id = first_rec_val["id"].as_str().unwrap().to_string();

    session
        .send(UiCommand::RewindSession {
            target_id: first_record_id.clone(),
            reason: Some("test rewind".to_string()),
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::SessionRewound { .. })
    })
    .await;
    assert!(evs.iter().any(|ev| matches!(
        ev,
        UiEvent::SessionRewound { target_id, .. } if target_id == &first_record_id
    )));

    // Run GC
    session
        .send(UiCommand::RunGc {
            policy: Some(GcPolicy::default()),
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| matches!(ev, UiEvent::GcCompleted { .. })).await;

    session.shutdown().await.unwrap();
    let flight_contents = std::fs::read_to_string(&flight_log).expect("flight log written");
    assert!(
        !flight_contents.trim().is_empty(),
        "expected Diagnostic flight log lines"
    );
    for line in flight_contents.lines() {
        let parsed: serde_json::Value =
            serde_json::from_str(line).expect("valid JSONL flight event");
        assert!(parsed.is_object());
    }

    // Verify offline transport error surfaces cleanly as ProviderError without panicking.
    let offline_provider = Arc::new(ReplayMockProvider::new("sess-offline").push_turn(
        ReplayTurn::Error(ProviderTransportError::Transport(
            "connection refused".to_string(),
        )),
    ));
    let offline_driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Ask, WorkspaceState::Governed),
        offline_provider,
        Box::new(InMemoryWorkspace::new(
            WorkspaceState::Governed,
            ExecutionMode::Ask,
        )),
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut off_session = SessionDriver::start(offline_driver);
    off_session
        .send(UiCommand::SubmitPrompt {
            prompt: "ping".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until(&mut off_session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(evs.iter().any(|ev| matches!(
        ev,
        UiEvent::TurnFinished {
            outcome: TurnOutcome::ProviderError,
            ..
        }
    )));
    off_session.shutdown().await.unwrap();
}

#[tokio::test]
async fn decline_law_discard_shadow_amend_decline_and_error_paths() {
    // Verify EngineError CLI exit code mappings (Law IV.3).
    let bad_dir = tempfile::tempdir().unwrap();
    let bad_cfg_path = bad_dir.path().join("bad.toml");
    std::fs::write(&bad_cfg_path, "unknown_key = true\n").unwrap();
    let bad_opts = ConfigLoadOptions {
        config_path: Some(bad_cfg_path),
        workspace: Some(bad_dir.path().to_path_buf()),
        ..ConfigLoadOptions::default()
    };
    let cfg_err = EngineError::Config(
        RuntimeConfig::load_with_env(&bad_opts, |_| None)
            .expect_err("invalid config must return ConfigError"),
    );
    assert_eq!(cfg_err.exit_code(), 2);
    assert!(!cfg_err.is_gate_error());

    let gate_err = EngineError::Workspace(WorkspaceError::CasConflict("head moved".to_string()));
    assert_eq!(gate_err.exit_code(), 3);
    assert!(gate_err.is_gate_error());

    let generic_err = EngineError::InvalidState("busy".to_string());
    assert_eq!(generic_err.exit_code(), 1);

    let mut ws = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Ask);
    ws.set_trust_law(false);
    ws.set_protected_prefixes(vec!["LAW.md".to_string()]);
    ws.set_probe_handler(|_s| Ok((0, Vec::new())));

    let provider = Arc::new(
        ReplayMockProvider::new("sess-decline")
            // Turn 1: writes bar.txt, then declines Law Auth -> turn still finishes cleanly with shadow intact or declined
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc_w".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "write_file".to_string(),
                        arguments: json!({"path": "bar.txt", "content": "hi\n"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("wrote bar.txt"),
            })
            // Turn 2: /amend writes LAW.md
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc_a".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "write_file".to_string(),
                        arguments: json!({"path": "LAW.md", "content": "nope\n"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("wrote LAW.md"),
            }),
    );

    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Ask, WorkspaceState::Governed),
        provider,
        Box::new(ws),
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    session
        .send(UiCommand::SubmitPrompt {
            prompt: "Write bar.txt".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until_labeled(&mut session, "law_decline_req", |ev| {
        matches!(ev, UiEvent::LawApprovalRequested(_))
    })
    .await;
    let confirm_id = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::LawApprovalRequested(v) => Some(v.confirm_id),
            _ => None,
        })
        .unwrap();

    // Decline law authorization: engine should abort governance without wedging.
    session
        .send(UiCommand::LawApprovalDecision {
            confirm_id,
            approved: false,
        })
        .await
        .unwrap();
    let evs = recv_until_labeled(&mut session, "after_law_decline", |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(
        evs.iter().any(|ev| matches!(
            ev,
            UiEvent::TurnFinished {
                outcome: TurnOutcome::GovernanceRejected,
                ..
            }
        )),
        "expected GovernanceRejected after declining law auth, got {evs:?}"
    );

    let snap = fetch_status(&mut session).await;
    assert_eq!(snap.phase, EnginePhase::Idle);
    assert!(snap.active_shadow.is_some());

    // Explicit DiscardShadow cleans up the deferred/uncommitted shadow.
    session.send(UiCommand::DiscardShadow).await.unwrap();
    recv_until_labeled(&mut session, "shadow_discarded", |ev| {
        matches!(ev, UiEvent::ShadowDiscarded { .. })
    })
    .await;
    assert!(fetch_status(&mut session).await.active_shadow.is_none());

    // Enter /amend, stage amend, decline CommitAmend { approved: false }, then ExitAmend.
    session.send(UiCommand::EnterAmend).await.unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::AmendModeChanged { active: true, .. })
    })
    .await;
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "Attempt LAW.md".to_string(),
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    session.send(UiCommand::StageAmend).await.unwrap();
    let evs = recv_until(&mut session, |ev| matches!(ev, UiEvent::AmendStaged(_))).await;
    let pid = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::AmendStaged(v) => Some(v.proposal_id),
            _ => None,
        })
        .unwrap();
    session
        .send(UiCommand::CommitAmend {
            proposal_id: pid,
            approved: false,
            message: "declined".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until_labeled(&mut session, "amend_declined", |ev| {
        matches!(ev, UiEvent::Notice { .. })
    })
    .await;
    assert!(evs.iter().any(|ev| matches!(ev, UiEvent::Notice { .. })));
    session.send(UiCommand::ExitAmend).await.unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::AmendModeChanged { active: false, .. })
    })
    .await;

    // RequestRevert when there are no committed turns must emit Error without wedging Idle.
    session.send(UiCommand::RequestRevert).await.unwrap();
    let evs = recv_until(&mut session, |ev| matches!(ev, UiEvent::Error { .. })).await;
    assert!(evs.iter().any(|ev| matches!(ev, UiEvent::Error { .. })));
    assert_eq!(fetch_status(&mut session).await.phase, EnginePhase::Idle);

    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn new_session_during_active_op_reaps_before_reset() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let saw_fd = Arc::new(AtomicBool::new(false));

    let ws = BlockingCancelWorkspace {
        inner: InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Auto),
        entered: Arc::clone(&entered),
        saw_cancel_fd: Arc::clone(&saw_fd),
    };
    let provider = Arc::new(ReplayMockProvider::new("sess-new-active").push_turn(
        ReplayTurn::DeltasAndOutcome {
            deltas: vec![],
            outcome: tool_outcome(vec![ApiToolCall {
                id: "tc_new".to_string(),
                kind: "function".to_string(),
                function: ApiFunctionCall {
                    name: "run_command".to_string(),
                    arguments: json!({"command": "sleep 5"}).to_string(),
                },
            }]),
        },
    ));

    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Auto, WorkspaceState::Governed),
        provider,
        Box::new(ws),
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    session
        .send(UiCommand::SubmitPrompt {
            prompt: "Run cmd".to_string(),
        })
        .await
        .unwrap();
    entered.notified().await;

    // Request NewSession while tool op is blocked in spawn_blocking: must reap first, then reset.
    session.send(UiCommand::NewSession).await.unwrap();
    let evs = recv_until_labeled(&mut session, "session_reset_after_reap", |ev| {
        matches!(ev, UiEvent::SessionReset { .. })
    })
    .await;
    assert!(saw_fd.load(Ordering::SeqCst));
    assert!(evs.iter().any(|ev| matches!(
        ev,
        UiEvent::TurnFinished {
            outcome: TurnOutcome::Cancelled,
            ..
        }
    )));
    let snap = fetch_status(&mut session).await;
    assert_eq!(snap.phase, EnginePhase::Idle);
    assert_eq!(snap.turn_count, 0);

    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn from_runtime_unmanaged_workspace_wires_and_creates_no_dotfiles() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let ws_root = dir.path().join("unmanaged_ws");
    let config_home = dir.path().join("cfg");
    let cache_home = dir.path().join("cache");
    let data_home = dir.path().join("data");
    let state_home = dir.path().join("state");
    for p in [&ws_root, &config_home, &cache_home, &data_home, &state_home] {
        std::fs::create_dir_all(p).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    let mut env = BTreeMap::new();
    env.insert(
        "XDG_CONFIG_HOME".to_string(),
        config_home.to_string_lossy().into_owned(),
    );
    env.insert(
        "XDG_CACHE_HOME".to_string(),
        cache_home.to_string_lossy().into_owned(),
    );
    env.insert(
        "XDG_DATA_HOME".to_string(),
        data_home.to_string_lossy().into_owned(),
    );
    env.insert(
        "XDG_STATE_HOME".to_string(),
        state_home.to_string_lossy().into_owned(),
    );

    let opts = ConfigLoadOptions {
        workspace: Some(ws_root.clone()),
        ..ConfigLoadOptions::default()
    };
    let runtime = RuntimeConfig::load_with_env(&opts, |k| env.get(k).cloned()).unwrap();

    let driver = EngineDriver::from_runtime(runtime, DriverConfig::default())
        .await
        .expect("EngineDriver::from_runtime in unmanaged workspace");
    let mut session = SessionDriver::start(driver);

    let snap = fetch_status(&mut session).await;
    assert_eq!(snap.workspace_state, WorkspaceState::Unmanaged);
    assert_eq!(snap.execution_mode, ExecutionMode::Ask);
    assert_eq!(snap.phase, EnginePhase::Idle);

    session.shutdown().await.unwrap();
    assert!(!ws_root.join(".len").exists());
    assert!(!ws_root.join(".lenrek").exists());
}

struct StreamingCancelProvider {
    session_id: std::sync::Mutex<String>,
    stream_entered: Arc<tokio::sync::Notify>,
    saw_cancel_token: Arc<AtomicBool>,
    fallback: ReplayMockProvider,
    cancel_first_call: AtomicBool,
}

impl crate::provider::LlmTransport for StreamingCancelProvider {
    fn probe<'a>(
        &'a self,
        cancel: &'a tokio_util::sync::CancellationToken,
    ) -> crate::provider::BoxFuture<'a, Result<ProbeReport, ProviderTransportError>> {
        self.fallback.probe(cancel)
    }

    fn probe_props_if_ready<'a>(
        &'a self,
        cancel: &'a tokio_util::sync::CancellationToken,
    ) -> crate::provider::BoxFuture<'a, Result<Option<PropsInfo>, ProviderTransportError>> {
        self.fallback.probe_props_if_ready(cancel)
    }

    fn chat_completion<'a>(
        &'a self,
        request: crate::provider::CompletionRequest,
        on_delta: crate::provider::DeltaSink<'a>,
        cancel: &'a tokio_util::sync::CancellationToken,
    ) -> crate::provider::BoxFuture<'a, Result<CompletionOutcome, ProviderTransportError>> {
        if self.cancel_first_call.swap(false, Ordering::SeqCst) {
            Box::pin(async move {
                on_delta(StreamDelta::Content("partial ".to_string()));
                self.stream_entered.notify_one();
                cancel.cancelled().await;
                self.saw_cancel_token.store(true, Ordering::SeqCst);
                Err(ProviderTransportError::Cancelled)
            })
        } else {
            self.fallback.chat_completion(request, on_delta, cancel)
        }
    }

    fn capabilities(&self) -> ServerCapabilities {
        self.fallback.capabilities()
    }

    fn session_id(&self) -> String {
        self.session_id.lock().unwrap().clone()
    }

    fn set_session_id(&self, session_id: String) {
        *self.session_id.lock().unwrap() = session_id;
    }
}

#[tokio::test]
async fn mid_stream_start_completion_cancellation_via_handle_cancel() {
    let stream_entered = Arc::new(tokio::sync::Notify::new());
    let saw_cancel_token = Arc::new(AtomicBool::new(false));
    let provider = Arc::new(StreamingCancelProvider {
        session_id: std::sync::Mutex::new("sess-stream-cancel".to_string()),
        stream_entered: Arc::clone(&stream_entered),
        saw_cancel_token: Arc::clone(&saw_cancel_token),
        fallback: ReplayMockProvider::new("sess-stream-cancel").push_turn(
            ReplayTurn::DeltasAndOutcome {
                deltas: vec![StreamDelta::Content("Recovered".to_string())],
                outcome: stop_outcome("Recovered"),
            },
        ),
        cancel_first_call: AtomicBool::new(true),
    });

    let ws = Box::new(InMemoryWorkspace::new(
        WorkspaceState::Governed,
        ExecutionMode::Ask,
    ));
    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Ask, WorkspaceState::Governed),
        provider,
        ws,
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    session
        .send(UiCommand::SubmitPrompt {
            prompt: "Stream something long".to_string(),
        })
        .await
        .unwrap();

    stream_entered.notified().await;
    recv_until_labeled(&mut session, "stream_delta", |ev| {
        matches!(ev, UiEvent::StreamDelta { .. })
    })
    .await;

    session.handle.cancel();
    let evs = recv_until_labeled(&mut session, "stream_cancelled", |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(saw_cancel_token.load(Ordering::SeqCst));
    assert!(evs.iter().any(|ev| matches!(
        ev,
        UiEvent::TurnFinished {
            outcome: TurnOutcome::Cancelled,
            ..
        }
    )));
    assert_eq!(fetch_status(&mut session).await.phase, EnginePhase::Idle);

    // Next turn succeeds after mid-stream cancel.
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "Follow up".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(evs.iter().any(|ev| matches!(
        ev,
        UiEvent::TurnFinished {
            outcome: TurnOutcome::Completed,
            ..
        }
    )));

    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn immediate_context_overflow_emits_turn_started_before_turn_finished_with_new_turn_id() {
    let provider = Arc::new(ReplayMockProvider::new("sess-overflow").push_turn(
        ReplayTurn::DeltasAndOutcome {
            deltas: vec![StreamDelta::Content("ok".to_string())],
            outcome: stop_outcome("ok"),
        },
    ));
    let mut policy = test_policy(ExecutionMode::Ask, WorkspaceState::Governed);
    policy.max_context = 512;
    policy.reserve_tokens = 128;
    policy.auto_compact = false;
    policy.tools_enabled = false;

    let driver = EngineDriver::with_adapters(
        policy,
        provider,
        Box::new(InMemoryWorkspace::new(
            WorkspaceState::Governed,
            ExecutionMode::Ask,
        )),
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    // Turn 1 completes cleanly (TurnId(1)).
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "short".to_string(),
        })
        .await
        .unwrap();
    let evs1 = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(evs1.iter().any(|ev| matches!(
        ev,
        UiEvent::TurnFinished {
            turn_id,
            outcome: TurnOutcome::Completed,
            ..
        } if *turn_id == TurnId::new(1)
    )));

    // Turn 2 overflows immediately during SubmitPrompt (TurnId(2) is rolled back).
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "x".repeat(4000),
        })
        .await
        .unwrap();
    let evs2 = recv_until_labeled(&mut session, "immediate_overflow", |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;

    let started_idx = evs2
        .iter()
        .position(|ev| matches!(ev, UiEvent::TurnStarted { .. }))
        .expect("TurnStarted must be emitted on immediate ContextOverflow");
    let finished_idx = evs2
        .iter()
        .position(|ev| matches!(ev, UiEvent::TurnFinished { .. }))
        .expect("TurnFinished must be emitted");
    assert!(
        started_idx < finished_idx,
        "TurnStarted must precede TurnFinished: {evs2:?}"
    );
    match &evs2[started_idx] {
        UiEvent::TurnStarted { turn_id, .. } => assert_eq!(*turn_id, TurnId::new(2)),
        other => panic!("unexpected event: {other:?}"),
    }
    match &evs2[finished_idx] {
        UiEvent::TurnFinished {
            turn_id,
            outcome,
            turn,
            ..
        } => {
            assert_eq!(*turn_id, TurnId::new(2));
            assert_eq!(*outcome, TurnOutcome::ContextOverflow);
            assert!(turn.is_none());
        }
        other => panic!("unexpected event: {other:?}"),
    }

    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn new_session_during_pending_command_approval_resets_synchronously() {
    let provider = Arc::new(
        ReplayMockProvider::new("sess-new-cmd-approval")
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc_cmd_pending".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "run_command".to_string(),
                        arguments: json!({"command": "echo pending"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![StreamDelta::Content("fresh session".to_string())],
                outcome: stop_outcome("fresh session"),
            }),
    );

    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Ask, WorkspaceState::Governed),
        provider,
        Box::new(InMemoryWorkspace::new(
            WorkspaceState::Governed,
            ExecutionMode::Ask,
        )),
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    session
        .send(UiCommand::SubmitPrompt {
            prompt: "Run command".to_string(),
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::CommandApprovalRequested(_))
    })
    .await;

    let first_sid = fetch_status(&mut session).await.session_id;
    session.send(UiCommand::NewSession).await.unwrap();
    let evs = recv_until_labeled(&mut session, "reset_on_pending_cmd_approval", |ev| {
        matches!(ev, UiEvent::SessionReset { .. })
    })
    .await;
    assert!(evs.iter().any(|ev| matches!(
        ev,
        UiEvent::TurnFinished {
            outcome: TurnOutcome::Cancelled,
            ..
        }
    )));
    let snap = fetch_status(&mut session).await;
    assert_eq!(snap.phase, EnginePhase::Idle);
    assert_ne!(snap.session_id, first_sid);
    assert_eq!(snap.turn_count, 0);

    // Subsequent prompt works cleanly without lingering pending approval.
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "After reset".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(evs.iter().any(|ev| matches!(
        ev,
        UiEvent::TurnFinished {
            outcome: TurnOutcome::Completed,
            ..
        }
    )));

    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn open_session_clears_shadow_amend_pending_and_set_mode_readonly_syncs_new_session() {
    let mut ws_raw = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Auto);
    ws_raw.set_protected_prefixes(vec!["LAW.md".to_string()]);

    let provider = Arc::new(
        ReplayMockProvider::new("sess-open-clean")
            // Session A turn 1
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("session A"),
            })
            // Session B turn 1 in /amend mode modifying LAW.md (leaves shadow + amend_mode active)
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc_amend_open".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "write_file".to_string(),
                        arguments: json!({"path": "LAW.md", "content": "dirty\n"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("amended"),
            })
            // Session C turn after SetMode(ReadOnly) + NewSession
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("read only reply"),
            }),
    );

    let mut policy = test_policy(ExecutionMode::Auto, WorkspaceState::Governed);
    policy.model = "base-model".to_string();
    let driver = EngineDriver::with_adapters(
        policy,
        Arc::clone(&provider) as Arc<dyn crate::provider::LlmTransport>,
        Box::new(ws_raw),
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    session
        .send(UiCommand::SubmitPrompt {
            prompt: "hi A".to_string(),
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    let session_a_id = fetch_status(&mut session).await.session_id;

    // Start Session B, switch model, enter /amend and dirty LAW.md.
    session.send(UiCommand::NewSession).await.unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::SessionReset { .. })
    })
    .await;
    session
        .send(UiCommand::SetModel {
            model: "session-b-model".to_string(),
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::ModelChanged { .. })
    })
    .await;
    session.send(UiCommand::EnterAmend).await.unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::AmendModeChanged { active: true, .. })
    })
    .await;
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "dirty LAW.md".to_string(),
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    let dirty_snap = fetch_status(&mut session).await;
    assert!(dirty_snap.amend_mode);
    assert!(dirty_snap.active_shadow.is_some());
    assert_eq!(dirty_snap.model.as_deref(), Some("session-b-model"));

    // Open Session A while shadow and /amend mode are active: must discard shadow, exit amend, reset model.
    session
        .send(UiCommand::OpenSession {
            session_id: session_a_id.clone(),
        })
        .await
        .unwrap();
    let evs = recv_until_labeled(&mut session, "opened_a_cleanly", |ev| {
        matches!(ev, UiEvent::SessionOpened { .. })
    })
    .await;
    let opened_snap = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::SessionOpened { status, .. } => Some(status.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(opened_snap.session_id, session_a_id);
    assert!(!opened_snap.amend_mode);
    assert!(opened_snap.active_shadow.is_none());
    assert_eq!(opened_snap.model.as_deref(), Some("base-model"));

    // Verify workspace itself left amend mode cleanly (entering amend succeeds without shadow-conflict).
    session.send(UiCommand::EnterAmend).await.unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::AmendModeChanged { active: true, .. })
    })
    .await;
    session.send(UiCommand::ExitAmend).await.unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::AmendModeChanged { active: false, .. })
    })
    .await;

    // SetMode(ReadOnly) mid-session (with turns > 0), then NewSession -> tools must sync to ReadOnly!
    session
        .send(UiCommand::SetMode {
            mode: ExecutionMode::ReadOnly,
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| matches!(ev, UiEvent::ModeChanged { .. })).await;
    session.send(UiCommand::NewSession).await.unwrap();
    let reset_evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::SessionReset { .. })
    })
    .await;
    let reset_status = reset_evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::SessionReset { status, .. } => Some(status.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(reset_status.execution_mode, ExecutionMode::ReadOnly);

    session
        .send(UiCommand::SubmitPrompt {
            prompt: "readonly turn".to_string(),
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    let reqs = provider.recorded_requests();
    let last_req = reqs.last().expect("recorded request");
    let tool_names: Vec<&str> = last_req
        .tools
        .iter()
        .filter_map(|t| t["function"]["name"].as_str())
        .collect();
    assert!(
        !tool_names.contains(&"write_file")
            && !tool_names.contains(&"edit_file")
            && !tool_names.contains(&"run_command"),
        "ReadOnly tools after NewSession must exclude mutating tools: {tool_names:?}"
    );
    assert!(tool_names.contains(&"read_file"));

    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn hydration_tier1_auto_compaction_post_compaction_turns_and_rebuild_preserving_history() {
    use crate::store::SessionStore;
    use crate::store::jsonl::{RecordKind, SessionMeta};
    use len_core::{AssistantRound, ToolCallRecord, ToolInvocation, ToolStatus, Turn};

    let store = Arc::new(EphemeralStore::new());
    let mut handle = store
        .create_session(SessionMeta {
            workspace_root: None,
            model: Some("test-m".to_string()),
            system_prompt: "sys".to_string(),
            forked_from: None,
        })
        .unwrap();
    let sid = handle.session_id().to_string();

    let make_turn = |id: u64, prompt: &str, reply: &str| Turn {
        id: TurnId::new(id),
        rev: 1,
        user_prompt: prompt.to_string(),
        rounds: vec![AssistantRound {
            round_index: 1,
            content: reply.to_string(),
            reasoning: String::new(),
            tools: Vec::new(),
            finish_reason: Some("stop".to_string()),
            usage: None,
            nudge: None,
        }],
        outcome: Some(TurnOutcome::Completed),
        outcome_detail: None,
        started_at_ms: id * 100,
        finished_at_ms: Some(id * 100 + 10),
    };

    // 4 turns, Tier-1 auto-compaction (summary=None, pin=None, first_active_turn=2) after turn 2,
    // plus a mutating turn and a GovernanceRejected turn!
    handle
        .append(RecordKind::Turn {
            turn: make_turn(1, "t1", "r1"),
        })
        .unwrap();
    handle
        .append(RecordKind::Turn {
            turn: make_turn(2, "t2", "r2"),
        })
        .unwrap();
    handle
        .append(RecordKind::Compaction {
            first_active_turn: 2,
            compacted_summary: None,
            pinned_state_block: None,
            dropped_turns: 2,
            stubbed_tool_outputs: 0,
        })
        .unwrap();
    handle
        .append(RecordKind::Turn {
            turn: Turn {
                id: TurnId::new(3),
                rev: 1,
                user_prompt: "t3 write".to_string(),
                rounds: vec![
                    AssistantRound {
                        round_index: 1,
                        content: String::new(),
                        reasoning: String::new(),
                        tools: vec![ToolCallRecord {
                            invocation: ToolInvocation {
                                call_id: "c_write".to_string(),
                                name: "write_file".to_string(),
                                raw_arguments: r#"{"path":"a.txt","content":"hi"}"#.to_string(),
                                wire_arguments: r#"{"content":"hi","path":"a.txt"}"#.to_string(),
                                valid_json_args: true,
                            },
                            status: ToolStatus::Succeeded,
                            args_summary: "a.txt".to_string(),
                            output_for_api: Some(
                                r#"{"ok":true,"mutation_applied":true}"#.to_string(),
                            ),
                            stubbed_original_bytes: None,
                            preview: Some("wrote a.txt".to_string()),
                            error_code: None,
                            duration_ms: Some(5),
                        }],
                        finish_reason: Some("tool_calls".to_string()),
                        usage: None,
                        nudge: None,
                    },
                    AssistantRound {
                        round_index: 2,
                        content: "done".to_string(),
                        reasoning: String::new(),
                        tools: Vec::new(),
                        finish_reason: Some("stop".to_string()),
                        usage: None,
                        nudge: None,
                    },
                ],
                outcome: Some(TurnOutcome::Completed),
                outcome_detail: None,
                started_at_ms: 300,
                finished_at_ms: Some(310),
            },
        })
        .unwrap();
    handle
        .append(RecordKind::Turn {
            turn: Turn {
                id: TurnId::new(4),
                rev: 1,
                user_prompt: "t4 gov reject".to_string(),
                rounds: vec![
                    AssistantRound {
                        round_index: 1,
                        content: String::new(),
                        reasoning: String::new(),
                        tools: vec![ToolCallRecord {
                            invocation: ToolInvocation {
                                call_id: "c_reject".to_string(),
                                name: "write_file".to_string(),
                                raw_arguments: r#"{"path":"b.txt","content":"no"}"#.to_string(),
                                wire_arguments: r#"{"content":"no","path":"b.txt"}"#.to_string(),
                                valid_json_args: true,
                            },
                            status: ToolStatus::Succeeded,
                            args_summary: "b.txt".to_string(),
                            output_for_api: Some(
                                r#"{"ok":true,"mutation_applied":true}"#.to_string(),
                            ),
                            stubbed_original_bytes: None,
                            preview: Some("wrote b.txt".to_string()),
                            error_code: None,
                            duration_ms: Some(4),
                        }],
                        finish_reason: Some("tool_calls".to_string()),
                        usage: None,
                        nudge: None,
                    },
                    AssistantRound {
                        round_index: 2,
                        content: "try b.txt".to_string(),
                        reasoning: String::new(),
                        tools: Vec::new(),
                        finish_reason: Some("stop".to_string()),
                        usage: None,
                        nudge: None,
                    },
                ],
                outcome: Some(TurnOutcome::GovernanceRejected),
                outcome_detail: Some("law authorization rejected by user".to_string()),
                started_at_ms: 400,
                finished_at_ms: Some(410),
            },
        })
        .unwrap();

    // Hydrate directly under ReadOnly mode: must restore first_active_turn=2, all 4 turns,
    // uncorrupted write_file outputs, and TurnOutcome::GovernanceRejected!
    let ro_policy = test_policy(ExecutionMode::ReadOnly, WorkspaceState::Governed);
    let hydrated = hydrate::hydrate_engine_from_records(&ro_policy, handle.records());
    assert_eq!(hydrated.engine.turns().len(), 4);
    assert_eq!(hydrated.engine.window().first_active_turn, 2);
    assert_eq!(hydrated.engine.window().active_turns().len(), 2);
    assert!(hydrated.engine.window().compacted_summary.is_none());
    assert!(hydrated.engine.window().pinned_state_block.is_none());
    assert_eq!(
        hydrated.engine.turns()[2].rounds[0].tools[0].status,
        ToolStatus::Succeeded
    );
    assert_eq!(
        hydrated.engine.turns()[2].rounds[0].tools[0].error_code,
        None
    );
    assert_eq!(
        hydrated.engine.turns()[3].outcome,
        Some(TurnOutcome::GovernanceRejected)
    );
    assert!(hydrated.engine.active_shadow().is_none());

    // Drop lock so EngineDriver can resume it, then switch ReadOnly -> Ask (calls rebuild_engine_preserving_history).
    drop(handle);
    let ws = Box::new(InMemoryWorkspace::new(
        WorkspaceState::Governed,
        ExecutionMode::ReadOnly,
    ));
    let driver = EngineDriver::with_adapters(
        ro_policy,
        Arc::new(ReplayMockProvider::new("sess-resume-compacted")),
        ws,
        store,
        None,
        DriverConfig {
            resume_session_id: Some(sid),
            ..DriverConfig::default()
        },
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    let initial = fetch_status(&mut session).await;
    assert_eq!(initial.turn_count, 4);
    assert_eq!(initial.first_active_turn, 2);
    assert_eq!(initial.active_turn_count, 2);

    session
        .send(UiCommand::SetMode {
            mode: ExecutionMode::Ask,
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| matches!(ev, UiEvent::ModeChanged { .. })).await;
    let after_rebuild = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::ModeChanged { status, .. } => Some(status.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(after_rebuild.turn_count, 4);
    assert_eq!(after_rebuild.first_active_turn, 2);
    assert_eq!(after_rebuild.active_turn_count, 2);

    session.shutdown().await.unwrap();
}

struct BlockingCommitAmendWorkspace {
    inner: InMemoryWorkspace,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl Workspace for BlockingCommitAmendWorkspace {
    fn state(&self) -> WorkspaceState {
        self.inner.state()
    }
    fn execution_mode(&self) -> ExecutionMode {
        self.inner.execution_mode()
    }
    fn set_execution_mode(&mut self, mode: ExecutionMode) {
        self.inner.set_execution_mode(mode);
    }
    fn inspection(&self) -> WorkspaceInspection {
        self.inner.inspection()
    }
    fn active_shadow_id(&self) -> Option<ShadowId> {
        self.inner.active_shadow_id()
    }
    fn dirty_file_count(&self) -> usize {
        self.inner.dirty_file_count()
    }
    fn is_amend_mode(&self) -> bool {
        self.inner.is_amend_mode()
    }
    fn execute_tool(
        &mut self,
        name: &str,
        raw_arguments: &str,
        ctx: &ToolContext<'_>,
    ) -> ToolResult {
        self.inner.execute_tool(name, raw_arguments, ctx)
    }
    fn rollback_turn(&mut self, turn_id: TurnId) -> Result<(), WorkspaceError> {
        self.inner.rollback_turn(turn_id)
    }
    fn stage_governance(
        &mut self,
        kind: GovernanceKind,
    ) -> Result<StageGovernanceOutcome, WorkspaceError> {
        self.inner.stage_governance(kind)
    }
    fn authorize_and_stage(
        &mut self,
        approved: bool,
        cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<StagedProposal, WorkspaceError> {
        self.inner.authorize_and_stage(approved, cancel_fd)
    }
    fn commit_proposal(
        &mut self,
        proposal_id: ProposalId,
        message: &str,
    ) -> Result<CommitOutcome, WorkspaceError> {
        self.inner.commit_proposal(proposal_id, message)
    }
    fn reject_proposal(&mut self, proposal_id: ProposalId) -> Result<(), WorkspaceError> {
        self.inner.reject_proposal(proposal_id)
    }
    fn discard_proposal(&mut self, proposal_id: ProposalId) -> Result<(), WorkspaceError> {
        self.inner.discard_proposal(proposal_id)
    }
    fn discard_shadow(&mut self, shadow_id: ShadowId) -> Result<(), WorkspaceError> {
        self.inner.discard_shadow(shadow_id)
    }
    fn enter_amend_mode(&mut self) -> Result<(), WorkspaceError> {
        self.inner.enter_amend_mode()
    }
    fn exit_amend_mode(&mut self) -> Result<(), WorkspaceError> {
        self.inner.exit_amend_mode()
    }
    fn stage_amend(&mut self) -> Result<AmendStageOutput, WorkspaceError> {
        self.inner.stage_amend()
    }
    fn commit_amend(
        &mut self,
        proposal_id: ProposalId,
        approved: bool,
        message: &str,
        cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<CommitOutcome, WorkspaceError> {
        self.entered.notify_one();
        let rt = tokio::runtime::Handle::current();
        rt.block_on(self.release.notified());
        self.inner
            .commit_amend(proposal_id, approved, message, cancel_fd)
    }
    fn stage_revert(&mut self) -> Result<RevertStageOutput, WorkspaceError> {
        self.inner.stage_revert()
    }
    fn commit_revert(
        &mut self,
        expected_head: &str,
        force: bool,
    ) -> Result<RevertCommitOutcome, WorkspaceError> {
        self.inner.commit_revert(expected_head, force)
    }
}

#[tokio::test]
async fn commands_during_in_flight_commit_amend_emit_notice_and_defer_new_session() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());

    let mut inner = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Auto);
    inner.set_protected_prefixes(vec!["LAW.md".to_string()]);
    inner.set_probe_handler(|_| Ok((0, Vec::new())));

    let ws = BlockingCommitAmendWorkspace {
        inner,
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    };

    let provider = Arc::new(
        ReplayMockProvider::new("sess-amend-inflight")
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc_amend_law".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "write_file".to_string(),
                        arguments: json!({"path": "LAW.md", "content": "amended\n"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("staged"),
            }),
    );

    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Auto, WorkspaceState::Governed),
        provider,
        Box::new(ws),
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    session.send(UiCommand::EnterAmend).await.unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::AmendModeChanged { active: true, .. })
    })
    .await;
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "edit LAW.md".to_string(),
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    session.send(UiCommand::StageAmend).await.unwrap();
    let evs = recv_until(&mut session, |ev| matches!(ev, UiEvent::AmendStaged(_))).await;
    let pid = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::AmendStaged(v) => Some(v.proposal_id),
            _ => None,
        })
        .unwrap();

    session
        .send(UiCommand::CommitAmend {
            proposal_id: pid,
            approved: true,
            message: "commit law".to_string(),
        })
        .await
        .unwrap();
    entered.notified().await;
    assert!(fetch_status(&mut session).await.amend_committing);

    // Every guarded command while CommitAmend is in-flight must emit Notice without crashing run().
    for cmd in [
        UiCommand::RequestRevert,
        UiCommand::CommitShadow {
            message: "nope".to_string(),
        },
        UiCommand::DiscardShadow,
        UiCommand::Compact,
        UiCommand::NewSession,
    ] {
        session.send(cmd).await.unwrap();
        let evs = recv_until_labeled(&mut session, "notice_during_amend", |ev| {
            matches!(ev, UiEvent::Notice { .. })
        })
        .await;
        assert!(evs.iter().any(|ev| matches!(ev, UiEvent::Notice { .. })));
    }

    // Release CommitAmend: AmendCommitted fires, followed by deferred NewSession -> SessionReset!
    release.notify_one();
    let evs = recv_until_labeled(&mut session, "session_reset_after_amend", |ev| {
        matches!(ev, UiEvent::SessionReset { .. })
    })
    .await;
    assert!(
        evs.iter()
            .any(|ev| matches!(ev, UiEvent::AmendCommitted { .. }))
    );
    assert!(session.handle.cancel_registry_is_empty());

    let snap = fetch_status(&mut session).await;
    assert_eq!(snap.phase, EnginePhase::Idle);
    assert!(!snap.amend_mode);
    assert!(snap.active_shadow.is_none());

    let handle_check = session.handle.clone();
    session.shutdown().await.unwrap();
    assert!(handle_check.cancel_registry_is_empty());
}

#[tokio::test]
async fn split_channels_called_twice_returns_invalid_state_and_drop_fires_signals() {
    let mut driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Ask, WorkspaceState::Governed),
        Arc::new(ReplayMockProvider::new("sess-split")),
        Box::new(InMemoryWorkspace::new(
            WorkspaceState::Governed,
            ExecutionMode::Ask,
        )),
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();

    let (handle, mut rx) = driver
        .split_channels()
        .expect("first split_channels succeeds");
    let second_err = driver
        .split_channels()
        .expect_err("second split_channels must return InvalidState");
    assert!(matches!(second_err, EngineError::InvalidState(_)));

    let task = tokio::spawn(async move { driver.run().await });
    let first_ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(first_ev, UiEvent::StatusUpdated(_)));

    handle.shutdown().await.unwrap();
    task.await.unwrap().unwrap();
    assert!(handle.cancel_registry_is_empty());

    // Dropping an un-run EngineDriver fires registered cancel signals and clears the registry.
    let mut dropped_driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Ask, WorkspaceState::Governed),
        Arc::new(ReplayMockProvider::new("sess-drop")),
        Box::new(InMemoryWorkspace::new(
            WorkspaceState::Governed,
            ExecutionMode::Ask,
        )),
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let (dropped_handle, _rx2) = dropped_driver.split_channels().unwrap();
    let probe_tok = dropped_driver.register_test_probe_cancel();
    assert!(!probe_tok.is_cancelled());
    drop(dropped_driver);
    assert!(probe_tok.is_cancelled());
    assert!(dropped_handle.cancel_registry_is_empty());
}

#[tokio::test]
async fn compaction_pre_prune_persists_when_summary_fails_and_cancel_registry_slots_isolate() {
    use crate::store::SessionStore;

    let store = Arc::new(EphemeralStore::new());
    let mut reg = cancel::ActiveCancelRegistry::default();
    let parent = tokio_util::sync::CancellationToken::new();
    let sig_amend = cancel::CancelSignal::new(&parent).unwrap();
    let sig_probe = cancel::CancelSignal::new(&parent).unwrap();
    reg.set_amend(sig_amend.clone());
    reg.set_probe(sig_probe.clone());
    reg.clear_probe();
    assert!(reg.has_amend());
    assert!(!reg.has_probe());
    reg.fire_all();
    assert!(sig_amend.token().is_cancelled());
    assert!(!sig_probe.token().is_cancelled());

    // Compact pre_prune_above_pct persistence when CompactSummaryFailed occurs (C9).
    let mut provider_builder = ReplayMockProvider::new("sess-compact-fail");
    for i in 1..=4 {
        provider_builder = provider_builder.push_turn(ReplayTurn::DeltasAndOutcome {
            deltas: vec![],
            outcome: stop_outcome(&format!("reply-{i} {}", "r".repeat(150))),
        });
    }
    let provider = Arc::new(provider_builder.push_turn(ReplayTurn::Error(
        ProviderTransportError::Transport("summary offline".to_string()),
    )));
    let mut policy = test_policy(ExecutionMode::Ask, WorkspaceState::Governed);
    policy.max_context = 600;
    policy.reserve_tokens = 100; // effective_budget = 500, 75% = 375, low = 275
    policy.auto_compact = false;
    policy.tools_enabled = false;

    let driver = EngineDriver::with_adapters(
        policy.clone(),
        provider,
        Box::new(InMemoryWorkspace::new(
            WorkspaceState::Governed,
            ExecutionMode::Ask,
        )),
        Arc::clone(&store) as Arc<dyn SessionStore>,
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    for i in 1..=4 {
        let prompt = format!("prompt-{i} {}", "p".repeat(150));
        session
            .send(UiCommand::SubmitPrompt { prompt })
            .await
            .unwrap();
        let evs = recv_until(&mut session, |ev| {
            matches!(ev, UiEvent::TurnFinished { .. })
        })
        .await;
        assert!(evs.iter().any(|ev| matches!(
            ev,
            UiEvent::TurnFinished {
                outcome: TurnOutcome::Completed,
                ..
            }
        )));
    }
    let sid = fetch_status(&mut session).await.session_id;

    session.send(UiCommand::Compact).await.unwrap();
    recv_until_labeled(&mut session, "pre_prune_notice", |ev| {
        matches!(ev, UiEvent::Notice { .. })
    })
    .await;
    let snap = fetch_status(&mut session).await;
    assert!(
        snap.first_active_turn > 0,
        "expected pre_prune to advance first_active_turn"
    );
    let expected_first = snap.first_active_turn;

    session.shutdown().await.unwrap();

    // Hydrate persisted records: pre_prune boundary must be preserved even though summary failed!
    let parsed = store.load_readonly(&sid).unwrap();
    let hydrated = hydrate::hydrate_engine_from_records(&policy, &parsed.records);
    assert_eq!(hydrated.engine.window().first_active_turn, expected_first);
}

#[tokio::test]
async fn compaction_without_a_complete_summary_keeps_the_whole_context() {
    let mut cut_off = stop_outcome("The user wanted to");
    cut_off.finish_reason = "length".to_string();
    let mut provider = ReplayMockProvider::new("sess-compact-cut");
    let mut only_reasoning = stop_outcome("");
    only_reasoning.reasoning_content = "Let me think".to_string();
    for outcome in [
        stop_outcome("one"),
        stop_outcome("two"),
        cut_off,
        only_reasoning,
    ] {
        provider = provider.push_turn(ReplayTurn::DeltasAndOutcome {
            deltas: vec![],
            outcome,
        });
    }
    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Ask, WorkspaceState::Unmanaged),
        Arc::new(provider),
        Box::new(InMemoryWorkspace::new(
            WorkspaceState::Unmanaged,
            ExecutionMode::Ask,
        )),
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);
    for prompt in ["first", "second"] {
        session
            .send(UiCommand::SubmitPrompt {
                prompt: prompt.to_string(),
            })
            .await
            .unwrap();
        recv_until(&mut session, |ev| {
            matches!(ev, UiEvent::TurnFinished { .. })
        })
        .await;
    }
    for expected in ["cut off", "empty summary"] {
        session.send(UiCommand::Compact).await.unwrap();
        recv_until_labeled(
            &mut session,
            expected,
            |ev| matches!(ev, UiEvent::Notice { message } if message.contains(expected)),
        )
        .await;
        let status = fetch_status(&mut session).await;
        assert_eq!((status.first_active_turn, status.active_turn_count), (0, 2));
    }
}

/// A command that has already written into W′ when the user cancels it.
#[tokio::test]
async fn cancelled_command_leaves_a_shadow_the_user_can_discard_or_leave_behind() {
    for leave_by_new_session in [false, true] {
        let entered = Arc::new(tokio::sync::Notify::new());
        let (release, gate) = std::sync::mpsc::channel::<()>();
        let mut inner = InMemoryWorkspace::new(WorkspaceState::Unmanaged, ExecutionMode::Auto);
        inner.seed_live_file("notes.txt", "live\n", false);
        let signal = Arc::clone(&entered);
        inner.set_command_handler(move |_, tree| {
            tree.insert(
                "partial.txt".to_string(),
                crate::workspace::InMemoryFile {
                    bytes: b"half written".to_vec(),
                    exec: false,
                    mtime_ns: 2_000_000,
                },
            );
            signal.notify_one();
            let _ = gate.recv_timeout(std::time::Duration::from_secs(5));
            Ok((130, String::new()))
        });
        let call = |id: &str, name: &str, args: serde_json::Value| ApiToolCall {
            id: id.to_string(),
            kind: "function".to_string(),
            function: ApiFunctionCall {
                name: name.to_string(),
                arguments: args.to_string(),
            },
        };
        let driver = EngineDriver::with_adapters(
            test_policy(ExecutionMode::Auto, WorkspaceState::Unmanaged),
            Arc::new(ReplayMockProvider::new("sess-orphan").push_turn(
                ReplayTurn::DeltasAndOutcome {
                    deltas: vec![],
                    outcome: tool_outcome(vec![
                        call("read", "read_file", json!({"path": "notes.txt"})),
                        call("run", "run_command", json!({"command": "build"})),
                    ]),
                },
            )),
            Box::new(inner),
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig::default(),
        )
        .await
        .unwrap();
        let mut session = SessionDriver::start(driver);
        session
            .send(UiCommand::SubmitPrompt {
                prompt: "build it".to_string(),
            })
            .await
            .unwrap();
        entered.notified().await;
        session.cancel();
        release.send(()).unwrap();
        recv_until(&mut session, |ev| {
            matches!(ev, UiEvent::TurnFinished { .. })
        })
        .await;
        assert!(fetch_status(&mut session).await.active_shadow.is_some());

        let leave = if leave_by_new_session {
            UiCommand::NewSession
        } else {
            UiCommand::DiscardShadow
        };
        session.send(leave).await.unwrap();
        recv_until_labeled(&mut session, "W′ removed", |ev| {
            matches!(ev, UiEvent::ShadowDiscarded { .. })
        })
        .await;
        assert!(fetch_status(&mut session).await.active_shadow.is_none());
        session.shutdown().await.unwrap();
    }
}

struct BlockingCommitProposalWorkspace {
    inner: InMemoryWorkspace,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl Workspace for BlockingCommitProposalWorkspace {
    fn state(&self) -> WorkspaceState {
        self.inner.state()
    }
    fn execution_mode(&self) -> ExecutionMode {
        self.inner.execution_mode()
    }
    fn set_execution_mode(&mut self, mode: ExecutionMode) {
        self.inner.set_execution_mode(mode);
    }
    fn inspection(&self) -> WorkspaceInspection {
        self.inner.inspection()
    }
    fn active_shadow_id(&self) -> Option<ShadowId> {
        self.inner.active_shadow_id()
    }
    fn dirty_file_count(&self) -> usize {
        self.inner.dirty_file_count()
    }
    fn is_amend_mode(&self) -> bool {
        self.inner.is_amend_mode()
    }
    fn execute_tool(
        &mut self,
        name: &str,
        raw_arguments: &str,
        ctx: &ToolContext<'_>,
    ) -> ToolResult {
        self.inner.execute_tool(name, raw_arguments, ctx)
    }
    fn rollback_turn(&mut self, turn_id: TurnId) -> Result<(), WorkspaceError> {
        self.inner.rollback_turn(turn_id)
    }
    fn stage_governance(
        &mut self,
        kind: GovernanceKind,
    ) -> Result<StageGovernanceOutcome, WorkspaceError> {
        self.inner.stage_governance(kind)
    }
    fn authorize_and_stage(
        &mut self,
        approved: bool,
        cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<StagedProposal, WorkspaceError> {
        self.inner.authorize_and_stage(approved, cancel_fd)
    }
    fn commit_proposal(
        &mut self,
        proposal_id: ProposalId,
        message: &str,
    ) -> Result<CommitOutcome, WorkspaceError> {
        self.entered.notify_one();
        let rt = tokio::runtime::Handle::current();
        rt.block_on(self.release.notified());
        self.inner.commit_proposal(proposal_id, message)
    }
    fn reject_proposal(&mut self, proposal_id: ProposalId) -> Result<(), WorkspaceError> {
        self.inner.reject_proposal(proposal_id)
    }
    fn discard_proposal(&mut self, proposal_id: ProposalId) -> Result<(), WorkspaceError> {
        self.inner.discard_proposal(proposal_id)
    }
    fn discard_shadow(&mut self, shadow_id: ShadowId) -> Result<(), WorkspaceError> {
        self.inner.discard_shadow(shadow_id)
    }
    fn enter_amend_mode(&mut self) -> Result<(), WorkspaceError> {
        self.inner.enter_amend_mode()
    }
    fn exit_amend_mode(&mut self) -> Result<(), WorkspaceError> {
        self.inner.exit_amend_mode()
    }
    fn stage_amend(&mut self) -> Result<AmendStageOutput, WorkspaceError> {
        self.inner.stage_amend()
    }
    fn commit_amend(
        &mut self,
        proposal_id: ProposalId,
        approved: bool,
        message: &str,
        cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<CommitOutcome, WorkspaceError> {
        self.inner
            .commit_amend(proposal_id, approved, message, cancel_fd)
    }
    fn stage_revert(&mut self) -> Result<RevertStageOutput, WorkspaceError> {
        self.inner.stage_revert()
    }
    fn commit_revert(
        &mut self,
        expected_head: &str,
        force: bool,
    ) -> Result<RevertCommitOutcome, WorkspaceError> {
        self.inner.commit_revert(expected_head, force)
    }
}

#[tokio::test]
async fn proposal_committed_during_cancelling_emits_committed_and_clears_stale_engine_shadow() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());

    let mut inner = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Ask);
    inner.set_trust_law(true);
    let ws = BlockingCommitProposalWorkspace {
        inner,
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    };

    let provider = Arc::new(
        ReplayMockProvider::new("sess-commit-cancel")
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc_w".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "write_file".to_string(),
                        arguments: json!({"path": "c.txt", "content": "hi\n"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("done"),
            }),
    );

    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Ask, WorkspaceState::Governed),
        provider,
        Box::new(ws),
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    session
        .send(UiCommand::SubmitPrompt {
            prompt: "Write c.txt".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::ProposalApprovalRequested(_))
    })
    .await;
    let confirm_id = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::ProposalApprovalRequested(v) => Some(v.confirm_id),
            _ => None,
        })
        .unwrap();

    session
        .send(UiCommand::ProposalDecision {
            confirm_id,
            decision: ProposalUserDecision::Approve,
            feedback: None,
        })
        .await
        .unwrap();
    entered.notified().await;

    // Cancel while commit_proposal is in-flight, then allow commit_proposal to finish Ok.
    session.cancel();
    tokio::task::yield_now().await;
    release.notify_one();

    let evs = recv_until_labeled(&mut session, "turn_cancelled_after_commit", |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(
        evs.iter()
            .any(|ev| matches!(ev, UiEvent::ProposalCommitted { .. })),
        "ProposalCommitted must be emitted when commit succeeded during Cancelling: {evs:?}"
    );
    assert!(
        !evs.iter()
            .any(|ev| matches!(ev, UiEvent::ShadowDiscarded { .. })),
        "must not emit bogus ShadowDiscarded after ProposalCommitted: {evs:?}"
    );

    // Ensure Engine's internal active_shadow was cleared (CommitShadow must report no shadow, not crash).
    session
        .send(UiCommand::CommitShadow {
            message: "stale".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| matches!(ev, UiEvent::Notice { .. })).await;
    assert!(evs.iter().any(|ev| matches!(
        ev,
        UiEvent::Notice { message } if message.contains("no active shadow")
    )));

    session.shutdown().await.unwrap();
}

struct FailingAppendStore {
    inner: EphemeralStore,
    fail_append: Arc<AtomicBool>,
}

#[derive(Debug)]
struct FailingAppendHandle {
    inner: Box<dyn crate::store::SessionHandle>,
    fail_append: Arc<AtomicBool>,
}

impl crate::store::SessionHandle for FailingAppendHandle {
    fn session_id(&self) -> &str {
        self.inner.session_id()
    }
    fn records(&self) -> &[crate::store::jsonl::RecordEnvelope] {
        self.inner.records()
    }
    fn append(
        &mut self,
        kind: crate::store::jsonl::RecordKind,
    ) -> crate::store::StoreResult<crate::store::jsonl::RecordEnvelope> {
        if self.fail_append.load(Ordering::SeqCst) {
            return Err(crate::store::StoreError::Io {
                path: None,
                detail: "simulated append failure".to_string(),
            });
        }
        self.inner.append(kind)
    }
    fn rewind_to(
        &mut self,
        target_id: &str,
        reason: Option<String>,
    ) -> crate::store::StoreResult<crate::store::jsonl::RecordEnvelope> {
        self.inner.rewind_to(target_id, reason)
    }
}

impl crate::store::SessionStore for FailingAppendStore {
    fn create_session(
        &self,
        meta: crate::store::jsonl::SessionMeta,
    ) -> crate::store::StoreResult<Box<dyn crate::store::SessionHandle>> {
        let h = self.inner.create_session(meta)?;
        Ok(Box::new(FailingAppendHandle {
            inner: h,
            fail_append: Arc::clone(&self.fail_append),
        }))
    }
    fn open_session(
        &self,
        session_id: &str,
    ) -> crate::store::StoreResult<Box<dyn crate::store::SessionHandle>> {
        let h = self.inner.open_session(session_id)?;
        Ok(Box::new(FailingAppendHandle {
            inner: h,
            fail_append: Arc::clone(&self.fail_append),
        }))
    }
    fn load_readonly(
        &self,
        session_id: &str,
    ) -> crate::store::StoreResult<crate::store::jsonl::ParsedSession> {
        self.inner.load_readonly(session_id)
    }
    fn fork_session(
        &self,
        source_session_id: &str,
        target: ForkTarget,
    ) -> crate::store::StoreResult<crate::store::jsonl::ForkResult> {
        self.inner.fork_session(source_session_id, target)
    }
    fn list_session_ids(&self) -> crate::store::StoreResult<Vec<String>> {
        self.inner.list_session_ids()
    }
}

#[tokio::test]
async fn set_model_store_error_emits_error_without_terminating_driver_and_rewind_resets_amend() {
    use crate::store::SessionStore;

    let fail_append = Arc::new(AtomicBool::new(false));
    let store = Arc::new(FailingAppendStore {
        inner: EphemeralStore::new(),
        fail_append: Arc::clone(&fail_append),
    });
    let mut ws = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Auto);
    ws.set_protected_prefixes(vec!["LAW.md".to_string()]);

    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Auto, WorkspaceState::Governed),
        Arc::new(ReplayMockProvider::new("sess-set-model-err")),
        Box::new(ws),
        Arc::clone(&store) as Arc<dyn SessionStore>,
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);
    let sid = fetch_status(&mut session).await.session_id;
    let first_id = store.load_readonly(&sid).unwrap().records[0].id.clone();

    // SetModel failure must emit UiEvent::Error and leave driver alive.
    fail_append.store(true, Ordering::SeqCst);
    session
        .send(UiCommand::SetModel {
            model: "broken-model".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| matches!(ev, UiEvent::Error { .. })).await;
    assert!(evs.iter().any(|ev| matches!(ev, UiEvent::Error { .. })));
    fail_append.store(false, Ordering::SeqCst);

    // Enter /amend without creating a shadow (active_shadow == None), then RewindSession.
    session.send(UiCommand::EnterAmend).await.unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::AmendModeChanged { active: true, .. })
    })
    .await;
    session
        .send(UiCommand::RewindSession {
            target_id: first_id,
            reason: None,
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::SessionRewound { .. })
    })
    .await;
    let rewound_status = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::SessionRewound { status, .. } => Some(status.clone()),
            _ => None,
        })
        .unwrap();
    assert!(!rewound_status.amend_mode);

    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn fork_session_during_in_flight_amend_commit_sets_opened_false() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());

    let mut inner = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Auto);
    inner.set_protected_prefixes(vec!["LAW.md".to_string()]);
    inner.set_probe_handler(|_| Ok((0, Vec::new())));

    let ws = BlockingCommitAmendWorkspace {
        inner,
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    };

    let provider = Arc::new(
        ReplayMockProvider::new("sess-fork-amend")
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc_amend_fork".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "write_file".to_string(),
                        arguments: json!({"path": "LAW.md", "content": "x\n"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("ok"),
            }),
    );

    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Auto, WorkspaceState::Governed),
        provider,
        Box::new(ws),
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    session.send(UiCommand::EnterAmend).await.unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::AmendModeChanged { active: true, .. })
    })
    .await;
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "edit LAW.md".to_string(),
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    session.send(UiCommand::StageAmend).await.unwrap();
    let evs = recv_until(&mut session, |ev| matches!(ev, UiEvent::AmendStaged(_))).await;
    let pid = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::AmendStaged(v) => Some(v.proposal_id),
            _ => None,
        })
        .unwrap();

    session
        .send(UiCommand::CommitAmend {
            proposal_id: pid,
            approved: true,
            message: "commit".to_string(),
        })
        .await
        .unwrap();
    entered.notified().await;

    session
        .send(UiCommand::ForkSession {
            source_session_id: None,
            target: ForkTarget::Latest,
            open_forked: true,
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::SessionForked { .. })
    })
    .await;
    assert!(
        evs.iter()
            .any(|ev| matches!(ev, UiEvent::SessionForked { opened: false, .. }))
    );

    release.notify_one();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::AmendCommitted { .. })
    })
    .await;
    session.shutdown().await.unwrap();
}

struct SpyWorkspace {
    inner: InMemoryWorkspace,
    executed_tools: Arc<Mutex<Vec<String>>>,
    stage_governance_calls: Arc<AtomicUsize>,
    authorize_and_stage_calls: Arc<AtomicUsize>,
    commit_proposal_calls: Arc<AtomicUsize>,
}

impl SpyWorkspace {
    fn new(inner: InMemoryWorkspace) -> Self {
        Self {
            inner,
            executed_tools: Arc::new(Mutex::new(Vec::new())),
            stage_governance_calls: Arc::new(AtomicUsize::new(0)),
            authorize_and_stage_calls: Arc::new(AtomicUsize::new(0)),
            commit_proposal_calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl Workspace for SpyWorkspace {
    fn state(&self) -> WorkspaceState {
        self.inner.state()
    }
    fn execution_mode(&self) -> ExecutionMode {
        self.inner.execution_mode()
    }
    fn set_execution_mode(&mut self, mode: ExecutionMode) {
        self.inner.set_execution_mode(mode);
    }
    fn inspection(&self) -> WorkspaceInspection {
        self.inner.inspection()
    }
    fn active_shadow_id(&self) -> Option<ShadowId> {
        self.inner.active_shadow_id()
    }
    fn dirty_file_count(&self) -> usize {
        self.inner.dirty_file_count()
    }
    fn is_amend_mode(&self) -> bool {
        self.inner.is_amend_mode()
    }
    fn execute_tool(
        &mut self,
        name: &str,
        raw_arguments: &str,
        ctx: &ToolContext<'_>,
    ) -> ToolResult {
        self.executed_tools.lock().unwrap().push(name.to_string());
        self.inner.execute_tool(name, raw_arguments, ctx)
    }
    fn rollback_turn(&mut self, turn_id: TurnId) -> Result<(), WorkspaceError> {
        self.inner.rollback_turn(turn_id)
    }
    fn stage_governance(
        &mut self,
        kind: GovernanceKind,
    ) -> Result<StageGovernanceOutcome, WorkspaceError> {
        self.stage_governance_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.stage_governance(kind)
    }
    fn authorize_and_stage(
        &mut self,
        approved: bool,
        cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<StagedProposal, WorkspaceError> {
        self.authorize_and_stage_calls
            .fetch_add(1, Ordering::SeqCst);
        self.inner.authorize_and_stage(approved, cancel_fd)
    }
    fn commit_proposal(
        &mut self,
        proposal_id: ProposalId,
        message: &str,
    ) -> Result<CommitOutcome, WorkspaceError> {
        self.commit_proposal_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.commit_proposal(proposal_id, message)
    }
    fn reject_proposal(&mut self, proposal_id: ProposalId) -> Result<(), WorkspaceError> {
        self.inner.reject_proposal(proposal_id)
    }
    fn discard_proposal(&mut self, proposal_id: ProposalId) -> Result<(), WorkspaceError> {
        self.inner.discard_proposal(proposal_id)
    }
    fn discard_shadow(&mut self, shadow_id: ShadowId) -> Result<(), WorkspaceError> {
        self.inner.discard_shadow(shadow_id)
    }
    fn enter_amend_mode(&mut self) -> Result<(), WorkspaceError> {
        self.inner.enter_amend_mode()
    }
    fn exit_amend_mode(&mut self) -> Result<(), WorkspaceError> {
        self.inner.exit_amend_mode()
    }
    fn stage_amend(&mut self) -> Result<AmendStageOutput, WorkspaceError> {
        self.inner.stage_amend()
    }
    fn commit_amend(
        &mut self,
        proposal_id: ProposalId,
        approved: bool,
        message: &str,
        cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<CommitOutcome, WorkspaceError> {
        self.inner
            .commit_amend(proposal_id, approved, message, cancel_fd)
    }
    fn stage_revert(&mut self) -> Result<RevertStageOutput, WorkspaceError> {
        self.inner.stage_revert()
    }
    fn commit_revert(
        &mut self,
        expected_head: &str,
        force: bool,
    ) -> Result<RevertCommitOutcome, WorkspaceError> {
        self.inner.commit_revert(expected_head, force)
    }
}

#[tokio::test]
async fn hydration_context_overflow_multi_round_preserves_window_and_allows_prompt() {
    use crate::store::SessionStore;
    use crate::store::jsonl::{RecordKind, SessionMeta};
    use len_core::{AssistantRound, ToolCallRecord, ToolInvocation, ToolStatus, Turn};

    let store = Arc::new(EphemeralStore::new());
    let mut handle = store
        .create_session(SessionMeta {
            workspace_root: None,
            model: Some("test-m".to_string()),
            system_prompt: "sys".to_string(),
            forked_from: None,
        })
        .unwrap();
    let sid = handle.session_id().to_string();

    let large_output = json!({
        "ok": true,
        "content": "x".repeat(256),
    })
    .to_string();

    // Turn 1: completed prior turn (must NOT be dropped by reactive compaction during replay).
    handle
        .append(RecordKind::Turn {
            turn: Turn {
                id: TurnId::new(1),
                rev: 1,
                user_prompt: "turn 1".to_string(),
                rounds: vec![AssistantRound {
                    round_index: 1,
                    content: "reply 1".to_string(),
                    reasoning: String::new(),
                    tools: Vec::new(),
                    finish_reason: Some("stop".to_string()),
                    usage: None,
                    nudge: None,
                }],
                outcome: Some(TurnOutcome::Completed),
                outcome_detail: None,
                started_at_ms: 100,
                finished_at_ms: Some(110),
            },
        })
        .unwrap();

    // Turn 2: multi-round turn ending mid-turn (Round 2) in TurnOutcome::ContextOverflow.
    handle
        .append(RecordKind::Turn {
            turn: Turn {
                id: TurnId::new(2),
                rev: 2,
                user_prompt: "turn 2 overflow".to_string(),
                rounds: vec![AssistantRound {
                    round_index: 1,
                    content: String::new(),
                    reasoning: String::new(),
                    tools: vec![ToolCallRecord {
                        invocation: ToolInvocation {
                            call_id: "c_read_1".to_string(),
                            name: "read_file".to_string(),
                            raw_arguments: r#"{"path":"big.txt"}"#.to_string(),
                            wire_arguments: r#"{"path":"big.txt"}"#.to_string(),
                            valid_json_args: true,
                        },
                        status: ToolStatus::Succeeded,
                        args_summary: "big.txt".to_string(),
                        output_for_api: Some(large_output.clone()),
                        stubbed_original_bytes: None,
                        preview: Some("read big.txt".to_string()),
                        error_code: None,
                        duration_ms: Some(3),
                    }],
                    finish_reason: Some("tool_calls".to_string()),
                    usage: None,
                    nudge: None,
                }],
                outcome: Some(TurnOutcome::ContextOverflow),
                outcome_detail: Some("maximum context length exceeded".to_string()),
                started_at_ms: 200,
                finished_at_ms: Some(220),
            },
        })
        .unwrap();

    // Turn 3: subsequent completed turn (must NOT be skipped due to Engine stuck in Streaming).
    handle
        .append(RecordKind::Turn {
            turn: Turn {
                id: TurnId::new(3),
                rev: 1,
                user_prompt: "turn 3".to_string(),
                rounds: vec![AssistantRound {
                    round_index: 1,
                    content: "reply 3".to_string(),
                    reasoning: String::new(),
                    tools: Vec::new(),
                    finish_reason: Some("stop".to_string()),
                    usage: None,
                    nudge: None,
                }],
                outcome: Some(TurnOutcome::Completed),
                outcome_detail: None,
                started_at_ms: 300,
                finished_at_ms: Some(310),
            },
        })
        .unwrap();

    let policy = test_policy(ExecutionMode::Ask, WorkspaceState::Governed);
    let hydrated = hydrate::hydrate_engine_from_records(&policy, handle.records());
    assert_eq!(*hydrated.engine.phase(), EnginePhase::Idle);
    assert_eq!(hydrated.engine.window().first_active_turn, 0);
    assert_eq!(hydrated.engine.turns().len(), 3);
    assert_eq!(hydrated.engine.turns()[1].rounds.len(), 1);
    assert_eq!(
        hydrated.engine.turns()[1].rounds[0].tools[0]
            .output_for_api
            .as_deref(),
        Some(large_output.as_str())
    );
    assert!(
        hydrated.engine.turns()[1].rounds[0].tools[0]
            .stubbed_original_bytes
            .is_none()
    );
    assert_eq!(hydrated.engine.turns()[2].user_prompt, "turn 3");
    drop(handle);

    // Resume live EngineDriver and submit a new prompt cleanly without deadlocking.
    let provider = Arc::new(ReplayMockProvider::new("sess-overflow-resume").push_turn(
        ReplayTurn::DeltasAndOutcome {
            deltas: vec![],
            outcome: stop_outcome("recovered after overflow"),
        },
    ));
    let driver = EngineDriver::with_adapters(
        policy,
        provider,
        Box::new(InMemoryWorkspace::new(
            WorkspaceState::Governed,
            ExecutionMode::Ask,
        )),
        store,
        None,
        DriverConfig {
            resume_session_id: Some(sid),
            ..DriverConfig::default()
        },
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    let opened = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::SessionOpened { .. })
    })
    .await;
    let opened_status = opened
        .iter()
        .find_map(|ev| match ev {
            UiEvent::SessionOpened { status, .. } => Some(status.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(opened_status.phase, EnginePhase::Idle);
    assert_eq!(opened_status.turn_count, 3);
    assert_eq!(opened_status.first_active_turn, 0);

    session
        .send(UiCommand::SubmitPrompt {
            prompt: "follow up".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until_labeled(&mut session, "post_overflow_turn", |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    let (outcome, turn, status) = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::TurnFinished {
                outcome,
                turn,
                status,
                ..
            } => Some((*outcome, turn.clone(), status.clone())),
            _ => None,
        })
        .unwrap();
    assert_eq!(outcome, TurnOutcome::Completed);
    assert_eq!(turn.unwrap().rounds[0].content, "recovered after overflow");
    assert_eq!(status.phase, EnginePhase::Idle);
    assert_eq!(status.turn_count, 4);
    assert_eq!(status.first_active_turn, 0);

    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn resumed_and_opened_tool_session_enforces_no_tools_and_readonly_across_new_session() {
    use crate::store::SessionStore;
    use crate::store::jsonl::{RecordKind, SessionMeta};
    use len_core::{AssistantRound, ToolCallRecord, ToolInvocation, ToolStatus, Turn};

    let store = Arc::new(EphemeralStore::new());
    let mut handle = store
        .create_session(SessionMeta {
            workspace_root: None,
            model: Some("test-m".to_string()),
            system_prompt: "sys".to_string(),
            forked_from: None,
        })
        .unwrap();
    let tool_sid = handle.session_id().to_string();

    handle
        .append(RecordKind::Turn {
            turn: Turn {
                id: TurnId::new(1),
                rev: 1,
                user_prompt: "edit a.txt".to_string(),
                rounds: vec![
                    AssistantRound {
                        round_index: 1,
                        content: String::new(),
                        reasoning: String::new(),
                        tools: vec![
                            ToolCallRecord {
                                invocation: ToolInvocation {
                                    call_id: "c_hist_read".to_string(),
                                    name: "read_file".to_string(),
                                    raw_arguments: r#"{"path":"a.txt"}"#.to_string(),
                                    wire_arguments: r#"{"path":"a.txt"}"#.to_string(),
                                    valid_json_args: true,
                                },
                                status: ToolStatus::Succeeded,
                                args_summary: "a.txt".to_string(),
                                output_for_api: Some(r#"{"ok":true}"#.to_string()),
                                stubbed_original_bytes: None,
                                preview: Some("read a.txt".to_string()),
                                error_code: None,
                                duration_ms: Some(1),
                            },
                            ToolCallRecord {
                                invocation: ToolInvocation {
                                    call_id: "c_hist_write".to_string(),
                                    name: "write_file".to_string(),
                                    raw_arguments: r#"{"path":"a.txt","content":"hi"}"#.to_string(),
                                    wire_arguments: r#"{"content":"hi","path":"a.txt"}"#
                                        .to_string(),
                                    valid_json_args: true,
                                },
                                status: ToolStatus::Succeeded,
                                args_summary: "a.txt".to_string(),
                                output_for_api: Some(
                                    r#"{"ok":true,"mutation_applied":true}"#.to_string(),
                                ),
                                stubbed_original_bytes: None,
                                preview: Some("wrote a.txt".to_string()),
                                error_code: None,
                                duration_ms: Some(2),
                            },
                        ],
                        finish_reason: Some("tool_calls".to_string()),
                        usage: None,
                        nudge: None,
                    },
                    AssistantRound {
                        round_index: 2,
                        content: "done".to_string(),
                        reasoning: String::new(),
                        tools: Vec::new(),
                        finish_reason: Some("stop".to_string()),
                        usage: None,
                        nudge: None,
                    },
                ],
                outcome: Some(TurnOutcome::Completed),
                outcome_detail: None,
                started_at_ms: 100,
                finished_at_ms: Some(120),
            },
        })
        .unwrap();
    drop(handle);

    // 1. Resume under tools_enabled = false (--no-tools).
    let no_tools_provider = Arc::new(
        ReplayMockProvider::new("sess-no-tools")
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc_forbid_read".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "read_file".to_string(),
                        arguments: json!({"path": "a.txt"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("answered without tools"),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc_new_sess_read".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "read_file".to_string(),
                        arguments: json!({"path": "a.txt"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("new session still no tools"),
            }),
    );
    let spy_no_tools = SpyWorkspace::new(InMemoryWorkspace::new(
        WorkspaceState::Governed,
        ExecutionMode::Ask,
    ));
    let executed_no_tools = Arc::clone(&spy_no_tools.executed_tools);

    let mut no_tools_policy = test_policy(ExecutionMode::Ask, WorkspaceState::Governed);
    no_tools_policy.tools_enabled = false;

    let driver = EngineDriver::with_adapters(
        no_tools_policy.clone(),
        Arc::clone(&no_tools_provider) as Arc<dyn crate::provider::LlmTransport>,
        Box::new(spy_no_tools),
        Arc::clone(&store) as Arc<dyn SessionStore>,
        None,
        DriverConfig {
            resume_session_id: Some(tool_sid.clone()),
            ..DriverConfig::default()
        },
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::SessionOpened { .. })
    })
    .await;

    session
        .send(UiCommand::SubmitPrompt {
            prompt: "try read".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until_labeled(&mut session, "no_tools_turn", |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    let t1_turn = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::TurnFinished { turn, .. } => turn.clone(),
            _ => None,
        })
        .unwrap();
    let blocked_in_event = evs.iter().any(|ev| {
        matches!(
            ev,
            UiEvent::ToolFinished { result, .. }
                if !result.ok && result.error_code.as_deref() == Some("tools_disabled")
        )
    });
    let blocked_in_core =
        t1_turn.rounds[0].tools[0].error_code.as_deref() == Some("tools_disabled");
    assert!(blocked_in_event || blocked_in_core);
    assert!(executed_no_tools.lock().unwrap().is_empty());

    // NewSession afterwards must stay under tools_enabled = false.
    session.send(UiCommand::NewSession).await.unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::SessionReset { .. })
    })
    .await;
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "after new session".to_string(),
        })
        .await
        .unwrap();
    let evs2 = recv_until_labeled(&mut session, "no_tools_after_new", |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    let new_sess_turn = evs2
        .iter()
        .find_map(|ev| match ev {
            UiEvent::TurnFinished { turn, .. } => turn.clone(),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        new_sess_turn.rounds[0].tools[0].error_code.as_deref(),
        Some("tools_disabled")
    );
    assert!(executed_no_tools.lock().unwrap().is_empty());

    let reqs = no_tools_provider.recorded_requests();
    assert_eq!(reqs.len(), 4);
    assert!(reqs[3].messages.iter().any(|m| {
        m.role == "tool"
            && m.tool_call_id.as_deref() == Some("tc_new_sess_read")
            && m.content
                .as_deref()
                .is_some_and(|c| c.contains("tools_disabled"))
    }));
    for (idx, req) in reqs.iter().enumerate() {
        assert!(
            req.tools.is_empty(),
            "request {idx} must have empty tools under tools_enabled=false, got {:?}",
            req.tools
        );
    }
    session.shutdown().await.unwrap();

    // Also verify UiCommand::OpenSession on the tool-using session under tools_enabled = false.
    let open_provider = Arc::new(
        ReplayMockProvider::new("sess-open-no-tools")
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc_open_read".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "read_file".to_string(),
                        arguments: json!({"path": "a.txt"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("open blocked read"),
            }),
    );
    let spy_open = SpyWorkspace::new(InMemoryWorkspace::new(
        WorkspaceState::Governed,
        ExecutionMode::Ask,
    ));
    let executed_open = Arc::clone(&spy_open.executed_tools);
    let open_driver = EngineDriver::with_adapters(
        no_tools_policy,
        Arc::clone(&open_provider) as Arc<dyn crate::provider::LlmTransport>,
        Box::new(spy_open),
        Arc::clone(&store) as Arc<dyn SessionStore>,
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut open_session = SessionDriver::start(open_driver);
    open_session
        .send(UiCommand::OpenSession {
            session_id: tool_sid.clone(),
        })
        .await
        .unwrap();
    recv_until(&mut open_session, |ev| {
        matches!(ev, UiEvent::SessionOpened { .. })
    })
    .await;
    open_session
        .send(UiCommand::SubmitPrompt {
            prompt: "opened try".to_string(),
        })
        .await
        .unwrap();
    let open_evs = recv_until_labeled(&mut open_session, "open_no_tools_turn", |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    let open_turn = open_evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::TurnFinished { turn, .. } => turn.clone(),
            _ => None,
        })
        .unwrap();
    let open_blocked_in_event = open_evs.iter().any(|ev| {
        matches!(
            ev,
            UiEvent::ToolFinished { result, .. }
                if !result.ok && result.error_code.as_deref() == Some("tools_disabled")
        )
    });
    let open_blocked_in_core =
        open_turn.rounds[0].tools[0].error_code.as_deref() == Some("tools_disabled");
    assert!(open_blocked_in_event || open_blocked_in_core);
    assert!(executed_open.lock().unwrap().is_empty());
    assert!(open_provider.recorded_requests()[0].tools.is_empty());
    open_session.shutdown().await.unwrap();

    // 2. Resume under ExecutionMode::ReadOnly.
    let ro_provider = Arc::new(
        ReplayMockProvider::new("sess-readonly-resume")
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![
                    ApiToolCall {
                        id: "tc_ro_write".to_string(),
                        kind: "function".to_string(),
                        function: ApiFunctionCall {
                            name: "write_file".to_string(),
                            arguments: json!({"path": "x.txt", "content": "nope"}).to_string(),
                        },
                    },
                    ApiToolCall {
                        id: "tc_ro_cmd".to_string(),
                        kind: "function".to_string(),
                        function: ApiFunctionCall {
                            name: "run_command".to_string(),
                            arguments: json!({"command": "echo hi"}).to_string(),
                        },
                    },
                ]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("readonly blocked mutations"),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc_ro_new_write".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "write_file".to_string(),
                        arguments: json!({"path": "y.txt", "content": "nope"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("new session still readonly"),
            }),
    );
    let spy_ro = SpyWorkspace::new(InMemoryWorkspace::new(
        WorkspaceState::Governed,
        ExecutionMode::ReadOnly,
    ));
    let executed_ro = Arc::clone(&spy_ro.executed_tools);

    let ro_driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::ReadOnly, WorkspaceState::Governed),
        Arc::clone(&ro_provider) as Arc<dyn crate::provider::LlmTransport>,
        Box::new(spy_ro),
        store,
        None,
        DriverConfig {
            resume_session_id: Some(tool_sid),
            ..DriverConfig::default()
        },
    )
    .await
    .unwrap();
    let mut ro_session = SessionDriver::start(ro_driver);
    recv_until(&mut ro_session, |ev| {
        matches!(ev, UiEvent::SessionOpened { .. })
    })
    .await;

    ro_session
        .send(UiCommand::SubmitPrompt {
            prompt: "try write and command".to_string(),
        })
        .await
        .unwrap();
    let ro_evs = recv_until_labeled(&mut ro_session, "readonly_turn", |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    let ro_turn = ro_evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::TurnFinished { turn, .. } => turn.clone(),
            _ => None,
        })
        .unwrap();
    let blocked_codes: Vec<(String, Option<String>)> = if ro_evs
        .iter()
        .any(|ev| matches!(ev, UiEvent::ToolFinished { .. }))
    {
        ro_evs
            .iter()
            .filter_map(|ev| match ev {
                UiEvent::ToolFinished { name, result, .. } => {
                    assert!(!result.ok);
                    Some((name.clone(), result.error_code.clone()))
                }
                _ => None,
            })
            .collect()
    } else {
        ro_turn.rounds[0]
            .tools
            .iter()
            .map(|rec| (rec.invocation.name.clone(), rec.error_code.clone()))
            .collect()
    };
    assert_eq!(
        blocked_codes,
        vec![
            ("write_file".to_string(), Some("read_only_mode".to_string())),
            (
                "run_command".to_string(),
                Some("read_only_mode".to_string())
            ),
        ]
    );
    assert!(executed_ro.lock().unwrap().is_empty());

    // NewSession afterwards must remain ReadOnly.
    ro_session.send(UiCommand::NewSession).await.unwrap();
    let reset_evs = recv_until(&mut ro_session, |ev| {
        matches!(ev, UiEvent::SessionReset { .. })
    })
    .await;
    let reset_mode = reset_evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::SessionReset { status, .. } => Some(status.execution_mode),
            _ => None,
        })
        .unwrap();
    assert_eq!(reset_mode, ExecutionMode::ReadOnly);

    ro_session
        .send(UiCommand::SubmitPrompt {
            prompt: "try write in new session".to_string(),
        })
        .await
        .unwrap();
    let ro_evs2 = recv_until_labeled(&mut ro_session, "readonly_after_new", |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    let ro_new_turn = ro_evs2
        .iter()
        .find_map(|ev| match ev {
            UiEvent::TurnFinished { turn, .. } => turn.clone(),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        ro_new_turn.rounds[0].tools[0].error_code.as_deref(),
        Some("read_only_mode")
    );
    assert!(executed_ro.lock().unwrap().is_empty());

    let ro_reqs = ro_provider.recorded_requests();
    assert_eq!(ro_reqs.len(), 4);
    assert!(ro_reqs[3].messages.iter().any(|m| {
        m.role == "tool"
            && m.tool_call_id.as_deref() == Some("tc_ro_new_write")
            && m.content
                .as_deref()
                .is_some_and(|c| c.contains("read_only_mode"))
    }));
    for (idx, req) in ro_reqs.iter().enumerate() {
        let names: Vec<&str> = req
            .tools
            .iter()
            .filter_map(|t| t["function"]["name"].as_str())
            .collect();
        assert!(
            names.contains(&"read_file")
                && !names.contains(&"write_file")
                && !names.contains(&"edit_file")
                && !names.contains(&"delete_file")
                && !names.contains(&"run_command")
                && !names.contains(&"check_invariants"),
            "request {idx} must expose ONLY read-only tools: {names:?}"
        );
    }

    ro_session.shutdown().await.unwrap();
}

#[tokio::test]
async fn set_mode_readonly_with_active_shadow_blocks_commit_and_probes_and_preserves_seq() {
    let probe_called = Arc::new(AtomicBool::new(false));
    let probe_flag = Arc::clone(&probe_called);

    let mut inner = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Ask);
    inner.set_trust_law(true);
    inner.set_probe_handler(move |_| {
        probe_flag.store(true, Ordering::SeqCst);
        Ok((0, Vec::new()))
    });

    let spy = SpyWorkspace::new(inner);
    let executed_tools = Arc::clone(&spy.executed_tools);
    let stage_calls = Arc::clone(&spy.stage_governance_calls);
    let authorize_calls = Arc::clone(&spy.authorize_and_stage_calls);
    let commit_calls = Arc::clone(&spy.commit_proposal_calls);

    let provider = Arc::new(
        ReplayMockProvider::new("sess-ro-shadow")
            // Turn 1 (Ask): write a file into shadow and defer.
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc_draft".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "write_file".to_string(),
                        arguments: json!({"path": "draft.txt", "content": "wip\n"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("draft staged"),
            })
            // Turn 2 (after SetMode(ReadOnly) with uncommitted shadow):
            // model attempts write_file, then stops.
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "tc_blocked_mut".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "write_file".to_string(),
                        arguments: json!({"path": "bad.txt", "content": "x\n"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("cannot mutate in readonly"),
            }),
    );

    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Ask, WorkspaceState::Governed),
        Arc::clone(&provider) as Arc<dyn crate::provider::LlmTransport>,
        Box::new(spy),
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    // Advance session_seq to 2 and verify empty-session SetMode preserves session_seq=2.
    session.send(UiCommand::NewSession).await.unwrap();
    let reset_evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::SessionReset { .. })
    })
    .await;
    assert!(
        reset_evs
            .iter()
            .any(|ev| matches!(ev, UiEvent::SessionReset { session_seq: 2, .. }))
    );

    session
        .send(UiCommand::SetMode {
            mode: ExecutionMode::ReadOnly,
        })
        .await
        .unwrap();
    let mode_evs1 = recv_until(&mut session, |ev| matches!(ev, UiEvent::ModeChanged { .. })).await;
    assert!(mode_evs1.iter().any(|ev| matches!(
        ev,
        UiEvent::ModeChanged {
            mode: ExecutionMode::ReadOnly,
            status,
        } if status.session_seq == 2
    )));

    session
        .send(UiCommand::SetMode {
            mode: ExecutionMode::Ask,
        })
        .await
        .unwrap();
    let mode_evs2 = recv_until(&mut session, |ev| matches!(ev, UiEvent::ModeChanged { .. })).await;
    assert!(mode_evs2.iter().any(|ev| matches!(
        ev,
        UiEvent::ModeChanged {
            mode: ExecutionMode::Ask,
            status,
        } if status.session_seq == 2
    )));

    // Create an uncommitted shadow in Ask mode by deferring the proposal.
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "write draft".to_string(),
        })
        .await
        .unwrap();
    let prop_evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::ProposalApprovalRequested(_))
    })
    .await;
    let confirm_id = prop_evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::ProposalApprovalRequested(v) => Some(v.confirm_id),
            _ => None,
        })
        .unwrap();
    session
        .send(UiCommand::ProposalDecision {
            confirm_id,
            decision: ProposalUserDecision::Defer,
            feedback: None,
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;

    // Reset spy counters before switching to ReadOnly with active shadow.
    probe_called.store(false, Ordering::SeqCst);
    stage_calls.store(0, Ordering::SeqCst);
    authorize_calls.store(0, Ordering::SeqCst);
    commit_calls.store(0, Ordering::SeqCst);
    executed_tools.lock().unwrap().clear();

    session
        .send(UiCommand::SetMode {
            mode: ExecutionMode::ReadOnly,
        })
        .await
        .unwrap();
    let ro_mode_evs =
        recv_until(&mut session, |ev| matches!(ev, UiEvent::ModeChanged { .. })).await;
    let ro_status = ro_mode_evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::ModeChanged { status, .. } => Some(status.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(ro_status.execution_mode, ExecutionMode::ReadOnly);
    assert_eq!(ro_status.session_seq, 2);
    assert!(ro_status.active_shadow.is_some());

    // CommitShadow in ReadOnly must emit Notice and never call stage/probe/commit.
    session
        .send(UiCommand::CommitShadow {
            message: "blocked commit".to_string(),
        })
        .await
        .unwrap();
    let notice_evs = recv_until(&mut session, |ev| matches!(ev, UiEvent::Notice { .. })).await;
    assert!(notice_evs.iter().any(|ev| matches!(
        ev,
        UiEvent::Notice { message } if message.contains("read-only")
    )));
    assert!(!probe_called.load(Ordering::SeqCst));
    assert_eq!(stage_calls.load(Ordering::SeqCst), 0);
    assert_eq!(authorize_calls.load(Ordering::SeqCst), 0);
    assert_eq!(commit_calls.load(Ordering::SeqCst), 0);

    // Submitting a prompt while the uncommitted shadow exists in ReadOnly must block mutating
    // tools AND fail closed on TurnEnd StageGovernance without running probes.
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "attempt mutation in readonly".to_string(),
        })
        .await
        .unwrap();
    let turn2_evs = recv_until_labeled(&mut session, "readonly_with_shadow_turn", |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(turn2_evs.iter().any(|ev| matches!(
        ev,
        UiEvent::ToolFinished { name, result, .. }
            if name == "write_file"
                && !result.ok
                && result.error_code.as_deref() == Some("read_only_mode")
    )));
    assert!(turn2_evs.iter().any(|ev| matches!(
        ev,
        UiEvent::TurnFinished {
            outcome: TurnOutcome::GovernanceRejected,
            ..
        }
    )));
    assert!(executed_tools.lock().unwrap().is_empty());
    assert!(!probe_called.load(Ordering::SeqCst));
    assert_eq!(stage_calls.load(Ordering::SeqCst), 0);
    assert_eq!(authorize_calls.load(Ordering::SeqCst), 0);
    assert_eq!(commit_calls.load(Ordering::SeqCst), 0);

    // DiscardShadow still works cleanly in ReadOnly, and switching back preserves session_seq=2.
    session.send(UiCommand::DiscardShadow).await.unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::ShadowDiscarded { .. })
    })
    .await;
    session
        .send(UiCommand::SetMode {
            mode: ExecutionMode::Ask,
        })
        .await
        .unwrap();
    let ask_evs = recv_until(&mut session, |ev| matches!(ev, UiEvent::ModeChanged { .. })).await;
    assert!(ask_evs.iter().any(|ev| matches!(
        ev,
        UiEvent::ModeChanged {
            mode: ExecutionMode::Ask,
            status,
        } if status.session_seq == 2
    )));

    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn revert_during_amend_clears_amend_mode_and_restores_turn_end_staging() {
    let ws = Box::new(InMemoryWorkspace::new(
        WorkspaceState::Governed,
        ExecutionMode::Ask,
    ));
    let seed = ReplayMockProvider::new("sess-revert-amend")
        .push_turn(ReplayTurn::DeltasAndOutcome {
            deltas: vec![],
            outcome: tool_outcome(vec![ApiToolCall {
                id: "w1".to_string(),
                kind: "function".to_string(),
                function: ApiFunctionCall {
                    name: "write_file".to_string(),
                    arguments: json!({"path": "first.txt", "content": "one"}).to_string(),
                },
            }]),
        })
        .push_turn(ReplayTurn::DeltasAndOutcome {
            deltas: vec![],
            outcome: stop_outcome("wrote first"),
        })
        .push_turn(ReplayTurn::DeltasAndOutcome {
            deltas: vec![],
            outcome: tool_outcome(vec![ApiToolCall {
                id: "w2".to_string(),
                kind: "function".to_string(),
                function: ApiFunctionCall {
                    name: "write_file".to_string(),
                    arguments: json!({"path": "second.txt", "content": "two"}).to_string(),
                },
            }]),
        })
        .push_turn(ReplayTurn::DeltasAndOutcome {
            deltas: vec![],
            outcome: stop_outcome("wrote second"),
        })
        .push_turn(ReplayTurn::DeltasAndOutcome {
            deltas: vec![],
            outcome: tool_outcome(vec![ApiToolCall {
                id: "w3".to_string(),
                kind: "function".to_string(),
                function: ApiFunctionCall {
                    name: "write_file".to_string(),
                    arguments: json!({"path": "third.txt", "content": "three"}).to_string(),
                },
            }]),
        })
        .push_turn(ReplayTurn::DeltasAndOutcome {
            deltas: vec![],
            outcome: stop_outcome("wrote third"),
        });

    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Ask, WorkspaceState::Governed),
        Arc::new(seed),
        ws,
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    // Turn 1: create, authorize Law, and approve commit so revert has a parent step.
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "turn 1".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until_labeled(&mut session, "t1_law_or_prop", |ev| {
        matches!(
            ev,
            UiEvent::LawApprovalRequested(_) | UiEvent::ProposalApprovalRequested(_)
        )
    })
    .await;
    let cid1 = if let Some(law_cid) = evs.iter().find_map(|ev| match ev {
        UiEvent::LawApprovalRequested(v) => Some(v.confirm_id),
        _ => None,
    }) {
        session
            .send(UiCommand::LawApprovalDecision {
                confirm_id: law_cid,
                approved: true,
            })
            .await
            .unwrap();
        let evs2 = recv_until_labeled(&mut session, "t1_prop", |ev| {
            matches!(ev, UiEvent::ProposalApprovalRequested(_))
        })
        .await;
        evs2.iter()
            .find_map(|ev| match ev {
                UiEvent::ProposalApprovalRequested(v) => Some(v.confirm_id),
                _ => None,
            })
            .unwrap()
    } else {
        evs.iter()
            .find_map(|ev| match ev {
                UiEvent::ProposalApprovalRequested(v) => Some(v.confirm_id),
                _ => None,
            })
            .unwrap()
    };
    session
        .send(UiCommand::ProposalDecision {
            confirm_id: cid1,
            decision: ProposalUserDecision::Approve,
            feedback: None,
        })
        .await
        .unwrap();
    recv_until_labeled(&mut session, "t1_done", |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;

    // Enter /amend, mutate Turn 2 (auto-deferred at TurnEnd), then RequestRevert.
    session.send(UiCommand::EnterAmend).await.unwrap();
    recv_until_labeled(&mut session, "amend_on", |ev| {
        matches!(ev, UiEvent::AmendModeChanged { active: true, .. })
    })
    .await;
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "turn 2 in amend".to_string(),
        })
        .await
        .unwrap();
    recv_until_labeled(&mut session, "t2_done", |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(fetch_status(&mut session).await.amend_mode);

    session.send(UiCommand::RequestRevert).await.unwrap();
    let rev_req = recv_until_labeled(&mut session, "rev_req", |ev| {
        matches!(ev, UiEvent::RevertApprovalRequested(_))
    })
    .await;
    let rev_cid = rev_req
        .iter()
        .find_map(|ev| match ev {
            UiEvent::RevertApprovalRequested(v) => Some(v.confirm_id),
            _ => None,
        })
        .unwrap();
    session
        .send(UiCommand::RevertDecision {
            confirm_id: rev_cid,
            approved: true,
            force: false,
        })
        .await
        .unwrap();
    let rev_evs = recv_until_labeled(&mut session, "rev_committed", |ev| {
        matches!(ev, UiEvent::RevertCommitted { .. })
    })
    .await;
    let rev_status = rev_evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::RevertCommitted { status, .. } => Some(status),
            _ => None,
        })
        .unwrap();
    assert_eq!(rev_status.phase, EnginePhase::Idle);
    assert!(!rev_status.amend_mode);

    let snap = fetch_status(&mut session).await;
    assert_eq!(snap.phase, EnginePhase::Idle);
    assert!(!snap.amend_mode);

    // Subsequent mutating turn must stage TurnEnd governance normally instead of auto-deferring as /amend.
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "turn 3 normal".to_string(),
        })
        .await
        .unwrap();
    let t3_evs = recv_until_labeled(&mut session, "t3_stages_proposal", |ev| {
        matches!(ev, UiEvent::ProposalApprovalRequested(_))
    })
    .await;
    let cid3 = t3_evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::ProposalApprovalRequested(v) => Some(v.confirm_id),
            _ => None,
        })
        .unwrap();
    session
        .send(UiCommand::ProposalDecision {
            confirm_id: cid3,
            decision: ProposalUserDecision::Approve,
            feedback: None,
        })
        .await
        .unwrap();
    recv_until_labeled(&mut session, "t3_done", |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    session.shutdown().await.unwrap();
}

#[test]
fn hydration_preserves_deferred_shadow_across_readonly_followup_turn_rejection() {
    use crate::store::SessionStore;
    use crate::store::jsonl::{RecordKind, SessionMeta};
    use len_core::{AssistantRound, ToolCallRecord, ToolInvocation, ToolStatus, Turn};

    let store = EphemeralStore::new();
    let mut handle = store
        .create_session(SessionMeta {
            workspace_root: None,
            model: Some("m".to_string()),
            system_prompt: "sys".to_string(),
            forked_from: None,
        })
        .unwrap();

    // Turn 1: write_file followed by Defer.
    handle
        .append(RecordKind::Turn {
            turn: Turn {
                id: TurnId::new(1),
                rev: 1,
                user_prompt: "turn 1 write".to_string(),
                rounds: vec![
                    AssistantRound {
                        round_index: 1,
                        content: String::new(),
                        reasoning: String::new(),
                        tools: vec![ToolCallRecord {
                            invocation: ToolInvocation {
                                call_id: "c1".to_string(),
                                name: "write_file".to_string(),
                                raw_arguments: r#"{"path":"a.txt","content":"v1"}"#.to_string(),
                                wire_arguments: r#"{"content":"v1","path":"a.txt"}"#.to_string(),
                                valid_json_args: true,
                            },
                            status: ToolStatus::Succeeded,
                            args_summary: "a.txt".to_string(),
                            output_for_api: Some(
                                r#"{"ok":true,"mutation_applied":true}"#.to_string(),
                            ),
                            stubbed_original_bytes: None,
                            preview: None,
                            error_code: None,
                            duration_ms: Some(1),
                        }],
                        finish_reason: Some("tool_calls".to_string()),
                        usage: None,
                        nudge: None,
                    },
                    AssistantRound {
                        round_index: 2,
                        content: "deferred reply".to_string(),
                        reasoning: String::new(),
                        tools: Vec::new(),
                        finish_reason: Some("stop".to_string()),
                        usage: None,
                        nudge: None,
                    },
                ],
                outcome: Some(TurnOutcome::Completed),
                outcome_detail: Some("changes deferred in shadow workspace".to_string()),
                started_at_ms: 100,
                finished_at_ms: Some(110),
            },
        })
        .unwrap();

    // Turn 2: Round 1 is read_file-only, rejected with feedback -> Round 2 writes v2 and commits.
    handle
        .append(RecordKind::Turn {
            turn: Turn {
                id: TurnId::new(2),
                rev: 1,
                user_prompt: "turn 2 inspect and adjust".to_string(),
                rounds: vec![
                    AssistantRound {
                        round_index: 1,
                        content: String::new(),
                        reasoning: String::new(),
                        tools: vec![ToolCallRecord {
                            invocation: ToolInvocation {
                                call_id: "c2".to_string(),
                                name: "read_file".to_string(),
                                raw_arguments: r#"{"path":"a.txt"}"#.to_string(),
                                wire_arguments: r#"{"path":"a.txt"}"#.to_string(),
                                valid_json_args: true,
                            },
                            status: ToolStatus::Succeeded,
                            args_summary: "a.txt".to_string(),
                            output_for_api: Some(r#"{"ok":true,"content":"v1"}"#.to_string()),
                            stubbed_original_bytes: None,
                            preview: None,
                            error_code: None,
                            duration_ms: Some(1),
                        }],
                        finish_reason: Some("tool_calls".to_string()),
                        usage: None,
                        nudge: None,
                    },
                    AssistantRound {
                        round_index: 2,
                        content: "looks ok?".to_string(),
                        reasoning: String::new(),
                        tools: Vec::new(),
                        finish_reason: Some("stop".to_string()),
                        usage: None,
                        nudge: Some(
                            "User rejected changes with feedback: update to v2".to_string(),
                        ),
                    },
                    AssistantRound {
                        round_index: 3,
                        content: String::new(),
                        reasoning: String::new(),
                        tools: vec![ToolCallRecord {
                            invocation: ToolInvocation {
                                call_id: "c3".to_string(),
                                name: "write_file".to_string(),
                                raw_arguments: r#"{"path":"a.txt","content":"v2"}"#.to_string(),
                                wire_arguments: r#"{"content":"v2","path":"a.txt"}"#.to_string(),
                                valid_json_args: true,
                            },
                            status: ToolStatus::Succeeded,
                            args_summary: "a.txt".to_string(),
                            output_for_api: Some(
                                r#"{"ok":true,"mutation_applied":true}"#.to_string(),
                            ),
                            stubbed_original_bytes: None,
                            preview: None,
                            error_code: None,
                            duration_ms: Some(1),
                        }],
                        finish_reason: Some("tool_calls".to_string()),
                        usage: None,
                        nudge: None,
                    },
                    AssistantRound {
                        round_index: 4,
                        content: "updated to v2".to_string(),
                        reasoning: String::new(),
                        tools: Vec::new(),
                        finish_reason: Some("stop".to_string()),
                        usage: None,
                        nudge: None,
                    },
                ],
                outcome: Some(TurnOutcome::Completed),
                outcome_detail: None,
                started_at_ms: 200,
                finished_at_ms: Some(220),
            },
        })
        .unwrap();

    let policy = test_policy(ExecutionMode::Ask, WorkspaceState::Governed);
    let hydrated = hydrate::hydrate_engine_from_records(&policy, handle.records());
    assert_eq!(hydrated.engine.turns().len(), 2);
    assert_eq!(hydrated.engine.turns()[1].rounds.len(), 4);
    assert_eq!(
        hydrated.engine.turns()[1].rounds[1].nudge.as_deref(),
        Some("User rejected changes with feedback: update to v2")
    );
    assert_eq!(
        hydrated.engine.turns()[1].outcome,
        Some(TurnOutcome::Completed)
    );
    assert!(hydrated.engine.active_shadow().is_none());
}

#[test]
fn hydration_enforces_no_tools_and_readonly_doom_isolation_and_relaxes_replay_limits() {
    use crate::store::SessionStore;
    use crate::store::jsonl::{RecordKind, SessionMeta};
    use len_core::{AssistantRound, ToolCallRecord, ToolInvocation, ToolStatus, Turn};

    let store = EphemeralStore::new();
    let mut handle = store
        .create_session(SessionMeta {
            workspace_root: None,
            model: Some("m".to_string()),
            system_prompt: "sys".to_string(),
            forked_from: None,
        })
        .unwrap();

    // Turn 1: two identical write_file calls that historically failed with read_only_mode.
    let blocked_call = |id: &str| ToolCallRecord {
        invocation: ToolInvocation {
            call_id: id.to_string(),
            name: "write_file".to_string(),
            raw_arguments: r#"{"path":"blocked.txt","content":"x"}"#.to_string(),
            wire_arguments: r#"{"content":"x","path":"blocked.txt"}"#.to_string(),
            valid_json_args: true,
        },
        status: ToolStatus::Failed,
        args_summary: "blocked.txt".to_string(),
        output_for_api: Some(r#"{"ok":false,"error":"read_only_mode"}"#.to_string()),
        stubbed_original_bytes: None,
        preview: None,
        error_code: Some("read_only_mode".to_string()),
        duration_ms: Some(0),
    };
    handle
        .append(RecordKind::Turn {
            turn: Turn {
                id: TurnId::new(1),
                rev: 1,
                user_prompt: "blocked turn".to_string(),
                rounds: vec![
                    AssistantRound {
                        round_index: 1,
                        content: String::new(),
                        reasoning: String::new(),
                        tools: vec![blocked_call("b1"), blocked_call("b2")],
                        finish_reason: Some("tool_calls".to_string()),
                        usage: None,
                        nudge: None,
                    },
                    AssistantRound {
                        round_index: 2,
                        content: "blocked".to_string(),
                        reasoning: String::new(),
                        tools: Vec::new(),
                        finish_reason: Some("stop".to_string()),
                        usage: None,
                        nudge: None,
                    },
                ],
                outcome: Some(TurnOutcome::Completed),
                outcome_detail: None,
                started_at_ms: 100,
                finished_at_ms: Some(110),
            },
        })
        .unwrap();

    // Turn 2: permitted 6-round / 4-tool-per-round session using distinct read_file paths.
    let mut long_rounds = Vec::new();
    for r in 1..=5 {
        let mut tools = Vec::new();
        for t in 0..4 {
            let p = format!("f_{r}_{t}.txt");
            tools.push(ToolCallRecord {
                invocation: ToolInvocation {
                    call_id: format!("c_{r}_{t}"),
                    name: "read_file".to_string(),
                    raw_arguments: json!({"path": p}).to_string(),
                    wire_arguments: json!({"path": p}).to_string(),
                    valid_json_args: true,
                },
                status: ToolStatus::Succeeded,
                args_summary: p.clone(),
                output_for_api: Some(r#"{"ok":true,"content":"ok"}"#.to_string()),
                stubbed_original_bytes: None,
                preview: None,
                error_code: None,
                duration_ms: Some(1),
            });
        }
        long_rounds.push(AssistantRound {
            round_index: r,
            content: String::new(),
            reasoning: String::new(),
            tools,
            finish_reason: Some("tool_calls".to_string()),
            usage: None,
            nudge: None,
        });
    }
    long_rounds.push(AssistantRound {
        round_index: 6,
        content: "all 6 rounds done".to_string(),
        reasoning: String::new(),
        tools: Vec::new(),
        finish_reason: Some("stop".to_string()),
        usage: None,
        nudge: None,
    });
    handle
        .append(RecordKind::Turn {
            turn: Turn {
                id: TurnId::new(2),
                rev: 1,
                user_prompt: "long turn".to_string(),
                rounds: long_rounds,
                outcome: Some(TurnOutcome::Completed),
                outcome_detail: None,
                started_at_ms: 200,
                finished_at_ms: Some(250),
            },
        })
        .unwrap();

    // Hydrate under strict --no-tools + ReadOnly + tight limits (max_rounds=2, max_tool_calls_per_round=1).
    let mut strict_policy = test_policy(ExecutionMode::ReadOnly, WorkspaceState::Governed);
    strict_policy.tools_enabled = false;
    strict_policy.max_context = 2048;
    strict_policy.max_rounds = 2;
    strict_policy.max_tool_calls_per_round = 1;
    strict_policy.max_tool_calls_per_turn = 2;

    let hydrated = hydrate::hydrate_engine_from_records(&strict_policy, handle.records());
    // Must not trigger DoomLoop or doom_loop_warning on Turn 1's blocked calls.
    assert_eq!(
        hydrated.engine.turns()[0].outcome,
        Some(TurnOutcome::Completed)
    );
    assert!(hydrated.engine.turns()[0].rounds[0].nudge.is_none());
    // Must preserve all 6 rounds and 4 tools/round of Turn 2 despite tight base_policy bounds.
    assert_eq!(hydrated.engine.turns()[1].rounds.len(), 6);
    assert_eq!(hydrated.engine.turns()[1].rounds[0].tools.len(), 4);
    assert_eq!(
        hydrated.engine.turns()[1].outcome,
        Some(TurnOutcome::Completed)
    );
    // Live policy on hydrated Engine must match strict_policy (0 tools, ReadOnly, tight bounds).
    assert!(hydrated.engine.active_tool_schemas().is_empty());
    assert!(!hydrated.engine.policy().tools_enabled);
    assert_eq!(
        hydrated.engine.policy().execution_mode,
        ExecutionMode::ReadOnly
    );
    assert_eq!(hydrated.engine.policy().max_rounds, 2);
    assert_eq!(hydrated.engine.policy().max_tool_calls_per_round, 1);

    let zero_tool_baseline = len_core::Engine::new(strict_policy).estimate_prompt_tokens();
    assert!(hydrated.engine.estimate_prompt_tokens() >= zero_tool_baseline);
    let with_tools_policy = test_policy(ExecutionMode::Ask, WorkspaceState::Governed);
    let ten_tool_empty = len_core::Engine::new(with_tools_policy).estimate_prompt_tokens();
    assert!(hydrated.engine.estimate_prompt_tokens() < ten_tool_empty);
}

#[tokio::test]
async fn set_actor_sandbox_mode_updates_snapshot_and_is_rejected_while_busy() {
    let mut ws = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Ask);
    ws.set_command_handler(|cmd, _| Ok((0, format!("ran: {cmd}"))));

    let provider = Arc::new(
        ReplayMockProvider::new("sess-sandbox-mode")
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: "c1".to_string(),
                    kind: "function".to_string(),
                    function: ApiFunctionCall {
                        name: "run_command".to_string(),
                        arguments: json!({"command": "echo hi", "cwd": "sub"}).to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("done"),
            }),
    );

    let store = Arc::new(EphemeralStore::new());
    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Ask, WorkspaceState::Governed),
        provider,
        Box::new(ws),
        store,
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    assert_eq!(
        fetch_status(&mut session).await.actor_sandbox_mode,
        ActorSandboxMode::Confined
    );

    session
        .send(UiCommand::SetActorSandboxMode(ActorSandboxMode::Networked))
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::StatusUpdated(s) if s.actor_sandbox_mode == ActorSandboxMode::Networked)
    })
    .await;
    let snap = evs
        .iter()
        .rev()
        .find_map(|ev| match ev {
            UiEvent::StatusUpdated(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(snap.actor_sandbox_mode, ActorSandboxMode::Networked);

    // Trigger run_command in Ask mode -> request carries updated mode and cwd
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "run".to_string(),
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::CommandApprovalRequested(_))
    })
    .await;
    let req = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::CommandApprovalRequested(r) => Some(r.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(req.actor_sandbox_mode, ActorSandboxMode::Networked);
    assert_eq!(req.cwd.as_deref(), Some("sub"));

    // Attempting to change sandbox mode while busy must emit a Notice and keep Networked
    session
        .send(UiCommand::SetActorSandboxMode(ActorSandboxMode::Host))
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| matches!(ev, UiEvent::Notice { .. })).await;
    assert!(evs.iter().any(|ev| matches!(
        ev,
        UiEvent::Notice { message } if message.contains("active")
    )));
    assert_eq!(
        fetch_status(&mut session).await.actor_sandbox_mode,
        ActorSandboxMode::Networked
    );

    session
        .send(UiCommand::CommandApprovalDecision {
            op_id: req.op_id,
            approved: false,
            approve_for_session: false,
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
}

#[tokio::test]
async fn session_command_approval_auto_approves_until_escalation_or_new_session() {
    let seen_cmds = Arc::new(AtomicUsize::new(0));
    let seen_cmds_clone = Arc::clone(&seen_cmds);
    let mut ws = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Ask);
    ws.set_command_handler(move |cmd, _| {
        seen_cmds_clone.fetch_add(1, Ordering::SeqCst);
        Ok((0, format!("ran: {cmd}")))
    });

    let cmd_turn = |id: &str| ReplayTurn::DeltasAndOutcome {
        deltas: vec![],
        outcome: tool_outcome(vec![ApiToolCall {
            id: id.to_string(),
            kind: "function".to_string(),
            function: ApiFunctionCall {
                name: "run_command".to_string(),
                arguments: json!({"command": format!("echo {id}")}).to_string(),
            },
        }]),
    };

    let provider = Arc::new(
        ReplayMockProvider::new("sess-session-approval")
            // 1. Prompt A: asks, approved for session
            .push_turn(cmd_turn("t1"))
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("d1"),
            })
            // 2. Prompt B (same mode Confined): auto-approved, NO prompt
            .push_turn(cmd_turn("t2"))
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("d2"),
            })
            // 3. After Confined -> Networked escalation: asks again, re-approve for session
            .push_turn(cmd_turn("t3"))
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("d3"),
            })
            // 4. After Networked -> Confined narrowing: preserved, NO prompt
            .push_turn(cmd_turn("t4"))
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("d4"),
            })
            // 5. After Confined -> Host escalation: asks again, re-approve for session
            .push_turn(cmd_turn("t5"))
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("d5"),
            })
            // 6. After Host -> Networked narrowing: preserved, NO prompt
            .push_turn(cmd_turn("t6"))
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("d6"),
            })
            // 7. After /new (NewSession): asks again!
            .push_turn(cmd_turn("t7"))
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("d7"),
            }),
    );

    let store = Arc::new(EphemeralStore::new());
    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Ask, WorkspaceState::Governed),
        provider,
        Box::new(ws),
        store,
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    // 1. Prompt A -> asks -> approve for session
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "p1".into(),
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::CommandApprovalRequested(_))
    })
    .await;
    let req1 = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::CommandApprovalRequested(r) => Some(r.clone()),
            _ => None,
        })
        .unwrap();
    session
        .send(UiCommand::CommandApprovalDecision {
            op_id: req1.op_id,
            approved: true,
            approve_for_session: true,
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert_eq!(seen_cmds.load(Ordering::SeqCst), 1);

    // 2. Prompt B -> auto-approved without modal
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "p2".into(),
        })
        .await
        .unwrap();
    let evs2 = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(
        !evs2
            .iter()
            .any(|ev| matches!(ev, UiEvent::CommandApprovalRequested(_)))
    );
    assert_eq!(seen_cmds.load(Ordering::SeqCst), 2);

    // 3. Escalate Confined -> Networked -> session approval cleared, asks again
    session
        .send(UiCommand::SetActorSandboxMode(ActorSandboxMode::Networked))
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::StatusUpdated(s) if s.actor_sandbox_mode == ActorSandboxMode::Networked)
    })
    .await;
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "p3".into(),
        })
        .await
        .unwrap();
    let evs3 = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::CommandApprovalRequested(_))
    })
    .await;
    let req3 = evs3
        .iter()
        .find_map(|ev| match ev {
            UiEvent::CommandApprovalRequested(r) => Some(r.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(req3.actor_sandbox_mode, ActorSandboxMode::Networked);
    session
        .send(UiCommand::CommandApprovalDecision {
            op_id: req3.op_id,
            approved: true,
            approve_for_session: true,
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert_eq!(seen_cmds.load(Ordering::SeqCst), 3);

    // 4. Narrow Networked -> Confined -> preserved!
    session
        .send(UiCommand::SetActorSandboxMode(ActorSandboxMode::Confined))
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::StatusUpdated(s) if s.actor_sandbox_mode == ActorSandboxMode::Confined)
    })
    .await;
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "p4".into(),
        })
        .await
        .unwrap();
    let evs4 = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(
        !evs4
            .iter()
            .any(|ev| matches!(ev, UiEvent::CommandApprovalRequested(_)))
    );
    assert_eq!(seen_cmds.load(Ordering::SeqCst), 4);

    // 5. Escalate Confined -> Host -> cleared, asks again!
    session
        .send(UiCommand::SetActorSandboxMode(ActorSandboxMode::Host))
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::StatusUpdated(s) if s.actor_sandbox_mode == ActorSandboxMode::Host)
    })
    .await;
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "p5".into(),
        })
        .await
        .unwrap();
    let evs5 = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::CommandApprovalRequested(_))
    })
    .await;
    let req5 = evs5
        .iter()
        .find_map(|ev| match ev {
            UiEvent::CommandApprovalRequested(r) => Some(r.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(req5.actor_sandbox_mode, ActorSandboxMode::Host);
    session
        .send(UiCommand::CommandApprovalDecision {
            op_id: req5.op_id,
            approved: true,
            approve_for_session: true,
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert_eq!(seen_cmds.load(Ordering::SeqCst), 5);

    // 6. Narrow Host -> Networked -> preserved!
    session
        .send(UiCommand::SetActorSandboxMode(ActorSandboxMode::Networked))
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::StatusUpdated(s) if s.actor_sandbox_mode == ActorSandboxMode::Networked)
    })
    .await;
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "p6".into(),
        })
        .await
        .unwrap();
    let evs6 = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert!(
        !evs6
            .iter()
            .any(|ev| matches!(ev, UiEvent::CommandApprovalRequested(_)))
    );
    assert_eq!(seen_cmds.load(Ordering::SeqCst), 6);

    // 7. /new resets session approval -> asks again!
    session.send(UiCommand::NewSession).await.unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::SessionReset { .. })
    })
    .await;
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "p7".into(),
        })
        .await
        .unwrap();
    let evs7 = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::CommandApprovalRequested(_))
    })
    .await;
    let req7 = evs7
        .iter()
        .find_map(|ev| match ev {
            UiEvent::CommandApprovalRequested(r) => Some(r.clone()),
            _ => None,
        })
        .unwrap();
    session
        .send(UiCommand::CommandApprovalDecision {
            op_id: req7.op_id,
            approved: false,
            approve_for_session: false,
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    assert_eq!(seen_cmds.load(Ordering::SeqCst), 6);
}

#[tokio::test]
async fn turn_finished_propagates_latest_timings_and_accumulated_wall_ms() {
    let mut ws = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Auto);
    ws.set_command_handler(|_, _| Ok((0, "ok".to_string())));

    let round1_timings = Timings {
        cache_n: Some(12),
        prompt_n: Some(50),
        prompt_ms: Some(100.0),
        prompt_per_second: Some(500.0),
        predicted_n: Some(10),
        predicted_ms: Some(200.0),
        predicted_per_second: Some(50.0),
    };
    let round2_timings = Timings {
        cache_n: Some(64),
        prompt_n: Some(80),
        prompt_ms: Some(80.0),
        prompt_per_second: Some(1000.0),
        predicted_n: Some(20),
        predicted_ms: Some(250.0),
        predicted_per_second: Some(80.0),
    };

    let mut round1_outcome = tool_outcome(vec![ApiToolCall {
        id: "r1".to_string(),
        kind: "function".to_string(),
        function: ApiFunctionCall {
            name: "run_command".to_string(),
            arguments: json!({"command": "echo r1"}).to_string(),
        },
    }]);
    round1_outcome.timings = Some(round1_timings);
    round1_outcome.wall_ms = 25;

    let mut round2_outcome = stop_outcome("final");
    round2_outcome.timings = Some(round2_timings.clone());
    round2_outcome.wall_ms = 40;

    let provider = Arc::new(
        ReplayMockProvider::new("sess-timings")
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: round1_outcome,
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: round2_outcome,
            }),
    );

    let store = Arc::new(EphemeralStore::new());
    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Auto, WorkspaceState::Governed),
        provider,
        Box::new(ws),
        store,
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);

    session
        .send(UiCommand::SubmitPrompt {
            prompt: "go".into(),
        })
        .await
        .unwrap();
    let evs = recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::TurnFinished { .. })
    })
    .await;
    let (timings, wall_ms) = evs
        .iter()
        .find_map(|ev| match ev {
            UiEvent::TurnFinished {
                timings, wall_ms, ..
            } => Some((timings.clone(), *wall_ms)),
            _ => None,
        })
        .unwrap();
    assert_eq!(wall_ms, 65);
    assert_eq!(timings, Some(round2_timings));
}

fn scripted_tool_turns(calls: &[(&str, serde_json::Value)]) -> Arc<ReplayMockProvider> {
    let mut provider = ReplayMockProvider::new("interactive-policy");
    for (id, (tool, args)) in calls.iter().enumerate() {
        provider = provider
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: tool_outcome(vec![ApiToolCall {
                    id: format!("tool_{id}"),
                    kind: "function".into(),
                    function: ApiFunctionCall {
                        name: tool.to_string(),
                        arguments: args.to_string(),
                    },
                }]),
            })
            .push_turn(ReplayTurn::DeltasAndOutcome {
                deltas: vec![],
                outcome: stop_outcome("done"),
            });
    }
    Arc::new(provider)
}

#[tokio::test]
async fn pending_shadow_switches_to_auto_without_changing_wire_prefix() {
    let provider = scripted_tool_turns(&[
        ("write_file", json!({"path":"one","content":"first"})),
        ("write_file", json!({"path":"two","content":"second"})),
        ("list_dir", json!({})),
    ]);
    let ws = SpyWorkspace::new(InMemoryWorkspace::new(
        WorkspaceState::Unmanaged,
        ExecutionMode::Shadow,
    ));
    let commits = ws.commit_proposal_calls.clone();
    let stages = ws.stage_governance_calls.clone();
    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Shadow, WorkspaceState::Unmanaged),
        provider.clone(),
        Box::new(ws),
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);
    for (i, mode) in [
        ExecutionMode::Shadow,
        ExecutionMode::Auto,
        ExecutionMode::ReadOnly,
    ]
    .into_iter()
    .enumerate()
    {
        session.send(UiCommand::SetMode { mode }).await.unwrap();
        recv_until(&mut session, |ev| matches!(ev, UiEvent::ModeChanged { .. })).await;
        if i == 1 {
            assert_eq!(commits.load(Ordering::SeqCst), 0);
        }
        session
            .send(UiCommand::SubmitPrompt {
                prompt: format!("turn {i}"),
            })
            .await
            .unwrap();
        let ev = recv_until(&mut session, |e| matches!(e, UiEvent::TurnFinished { .. })).await;
        assert!(
            ev.iter()
                .any(|e| matches!(e,UiEvent::ToolFinished{result,..} if result.ok)),
            "{ev:?}"
        );
        assert_eq!(stages.load(Ordering::SeqCst), usize::from(i > 0));
        assert_eq!(commits.load(Ordering::SeqCst), usize::from(i > 0));
    }
    let reqs = provider.recorded_requests();
    assert_eq!(reqs.len(), 6);
    assert!(!reqs[0].tools.is_empty());
    for req in &reqs[1..] {
        assert_eq!(req.tools, reqs[0].tools);
        assert_eq!(req.messages.first(), reqs[0].messages.first());
    }
    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn command_grant_and_direct_probe_consent_have_distinct_lifetimes() {
    let calls = Arc::new(AtomicUsize::new(0));
    let probes = calls.clone();
    let mut ws = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Ask);
    ws.set_trust_law(false);
    ws.set_probe_handler(move |_| {
        probes.fetch_add(1, Ordering::SeqCst);
        Ok((0, vec![]))
    });
    let provider = scripted_tool_turns(&[
        ("check_invariants", json!({})),
        ("check_invariants", json!({})),
        ("check_invariants", json!({})),
        ("run_command", json!({"command":"true"})),
    ]);
    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Ask, WorkspaceState::Governed),
        provider,
        Box::new(ws),
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig {
            approve_commands: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);
    assert!(fetch_status(&mut session).await.session_commands_approved);
    let mut declined = None;
    for i in 0..3 {
        session
            .send(UiCommand::SubmitPrompt {
                prompt: format!("check {i}"),
            })
            .await
            .unwrap();
        if i < 2 {
            let events = recv_until(&mut session, |ev| {
                matches!(ev, UiEvent::LawApprovalRequested(_))
            })
            .await;
            let Some(UiEvent::LawApprovalRequested(view)) = events.last() else {
                unreachable!()
            };
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            if let Some(stale) = declined {
                assert_ne!(view.confirm_id, stale);
                session
                    .send(UiCommand::LawApprovalDecision {
                        confirm_id: stale,
                        approved: true,
                    })
                    .await
                    .unwrap();
                fetch_status(&mut session).await;
                assert_eq!(calls.load(Ordering::SeqCst), 0);
            }
            declined = Some(view.confirm_id);
            session
                .send(UiCommand::LawApprovalDecision {
                    confirm_id: view.confirm_id,
                    approved: i == 1,
                })
                .await
                .unwrap();
        }
        let ev = recv_until(&mut session, |ev| {
            matches!(ev, UiEvent::TurnFinished { .. })
        })
        .await;
        assert!(!ev.iter().any(|ev| matches!(
            ev,
            UiEvent::ProposalApprovalRequested(_) | UiEvent::LawApprovalRequested(_)
        )));
        assert_eq!(calls.load(Ordering::SeqCst), i);
    }
    session
        .send(UiCommand::RevokeCommandApproval)
        .await
        .unwrap();
    recv_until(
        &mut session,
        |ev| matches!(ev,UiEvent::StatusUpdated(snapshot) if !snapshot.session_commands_approved),
    )
    .await;
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "run".into(),
        })
        .await
        .unwrap();
    recv_until(&mut session, |ev| {
        matches!(ev, UiEvent::CommandApprovalRequested(_))
    })
    .await;
    session.cancel();
    session.shutdown().await.unwrap();
}

#[tokio::test]
async fn deferred_work_survives_mode_switch_and_reverts_as_one_step() {
    use crate::workspace::{UnmanagedStorageRoots, open_workspace};
    use lenrek::store::load_verified_snapshot;
    use std::fs;
    for baseline in [None, Some(10), Some(0)] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("project");
        fs::create_dir(&root).unwrap();
        if let Some(energy) = baseline {
            let cmd = if energy == 0 {
                r#"["true"]"#
            } else {
                r#"["sh","-c","test -f first && test -f second"]"#
            };
            fs::write(
                root.join("lenrek.toml"),
                format!("[law]\n[[invariant]]\nname='both'\nweight=10\ncmd={cmd}\n"),
            )
            .unwrap();
            let (dir, tree, law) = lenrek::store::scan_workspace(&root).unwrap();
            let auth = lenrek::kernel::authorize_law_amend(&law, true).unwrap();
            let metrics = lenrek::kernel::Metrics {
                energy,
                passed: if energy == 0 {
                    vec!["both".into()]
                } else {
                    vec![]
                },
            };
            let genesis = lenrek::kernel::admit_genesis(&tree, &auth, metrics, None).unwrap();
            lenrek::store::commit_admitted(&root, &dir, &genesis, None).unwrap();
        }
        let mut config = WorkspaceConfig {
            unmanaged_roots: Some(UnmanagedStorageRoots {
                xdg_cache_home: Some(tmp.path().join("cache")),
                xdg_data_home: Some(tmp.path().join("data")),
                home: Some(tmp.path().to_owned()),
                var_tmp_root: None,
            }),
            execution_mode: ExecutionMode::Shadow,
            trust_law: true,
            ..Default::default()
        };
        config.sandbox_exec.helper_exe = Some("lenrek".into());
        config.sandbox_exec.exec_arg = "__exec".into();
        config.sandbox_exec.init_arg = "__exec-init".into();
        let ws = open_workspace(&root, config.clone()).unwrap();
        let model = scripted_tool_turns(&[
            ("write_file", json!({"path":"first","content":"first"})),
            ("write_file", json!({"path":"second","content":"second"})),
        ]);
        let driver = EngineDriver::with_adapters(
            CorePolicy::default(),
            model,
            ws,
            Arc::new(EphemeralStore::new()),
            None,
            DriverConfig::default(),
        )
        .await
        .unwrap();
        let mut session = SessionDriver::start(driver);
        let mut approvals = 0;
        for step in ["first", "second"] {
            if step == "second" {
                session
                    .send(UiCommand::SetMode {
                        mode: ExecutionMode::Auto,
                    })
                    .await
                    .unwrap();
                loop {
                    let event = tokio::time::timeout(Duration::from_secs(10), session.recv())
                        .await
                        .unwrap()
                        .unwrap();
                    if let UiEvent::ModeChanged { mode, status } = event {
                        assert_eq!(mode, ExecutionMode::Auto);
                        assert!(status.active_shadow.is_some());
                        break;
                    }
                }
            }
            assert!(!root.join("first").exists());
            session
                .send(UiCommand::SubmitPrompt {
                    prompt: step.into(),
                })
                .await
                .unwrap();
            loop {
                let event = tokio::time::timeout(Duration::from_secs(10), session.recv())
                    .await
                    .unwrap()
                    .unwrap();
                match event {
                    UiEvent::ProposalApprovalRequested(v) => {
                        assert_eq!(baseline, Some(0));
                        assert_eq!(step, "second");
                        assert!(!root.join("first").exists() && !root.join("second").exists());
                        approvals += 1;
                        session
                            .send(UiCommand::ProposalDecision {
                                confirm_id: v.confirm_id,
                                decision: len_core::ProposalUserDecision::Approve,
                                feedback: None,
                            })
                            .await
                            .unwrap();
                    }
                    UiEvent::ToolFinished { result, .. } => assert!(result.ok, "{result:?}"),
                    UiEvent::TurnFinished {
                        outcome, detail, ..
                    } => {
                        assert_eq!(outcome, TurnOutcome::Completed, "{detail:?}");
                        break;
                    }
                    _ => {}
                }
            }
        }
        session.shutdown().await.unwrap();
        assert_eq!(approvals, usize::from(baseline == Some(0)));
        for path in ["first", "second"] {
            assert_eq!(fs::read_to_string(root.join(path)).unwrap(), path);
        }
        if baseline.is_some() {
            let (_, _, _, chain, _) = load_verified_snapshot(&root).unwrap();
            assert_eq!(chain.len(), 2);
            assert_eq!(chain[1].delta.len(), 2);
            assert_eq!(
                chain[1].confirmation == lenrek::kernel::Confirmation::ZeroToZero,
                baseline == Some(0)
            );
        }
        config.execution_mode = ExecutionMode::Ask;
        let mut live = open_workspace(&root, config).unwrap();
        let plan = live.stage_revert().unwrap();
        live.commit_revert(&plan.expected_head, false).unwrap();
        assert!(!root.join("first").exists() && !root.join("second").exists());
        if baseline.is_some() {
            assert_eq!(load_verified_snapshot(&root).unwrap().3.len(), 1);
        } else {
            assert!(!root.join(".lenrek").exists());
        }
    }
    eprintln!("LEN_EVIDENCE switched_modes");
}

#[tokio::test]
async fn unchanged_rejection_ends_feedback_without_reprobe_or_automatic_review() {
    let reply = || ReplayTurn::DeltasAndOutcome {
        deltas: vec![],
        outcome: stop_outcome("Stopped"),
    };
    let provider = ReplayMockProvider::new("unchanged")
        .push_turn(ReplayTurn::DeltasAndOutcome {
            deltas: vec![],
            outcome: tool_outcome(vec![ApiToolCall {
                id: "write".into(),
                kind: "function".into(),
                function: ApiFunctionCall {
                    name: "write_file".into(),
                    arguments: json!({"path":"note.txt","content":"one"}).to_string(),
                },
            }]),
        })
        .push_turn(reply())
        .push_turn(reply())
        .push_turn(reply());
    let mut ws = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Ask);
    ws.set_trust_law(true);
    let probes = Arc::new(AtomicUsize::new(0));
    let count = probes.clone();
    ws.set_probe_handler(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        Ok((0, vec![]))
    });
    let driver = EngineDriver::with_adapters(
        test_policy(ExecutionMode::Ask, WorkspaceState::Governed),
        Arc::new(provider),
        Box::new(ws),
        Arc::new(EphemeralStore::new()),
        None,
        DriverConfig::default(),
    )
    .await
    .unwrap();
    let mut session = SessionDriver::start(driver);
    session
        .send(UiCommand::SubmitPrompt {
            prompt: "Write note".into(),
        })
        .await
        .unwrap();
    let review = |ev: &UiEvent| matches!(ev, UiEvent::ProposalApprovalRequested(_));
    let events = recv_until(&mut session, review).await;
    let Some(UiEvent::ProposalApprovalRequested(view)) = events.last() else {
        unreachable!()
    };
    session
        .send(UiCommand::ProposalDecision {
            confirm_id: view.confirm_id,
            decision: ProposalUserDecision::Reject,
            feedback: Some("Stop".into()),
        })
        .await
        .unwrap();
    for next in [false, true] {
        if next {
            session
                .send(UiCommand::SubmitPrompt {
                    prompt: "Just explain".into(),
                })
                .await
                .unwrap();
        }
        let events = recv_until(&mut session, |e| {
            review(e) || matches!(e, UiEvent::TurnFinished { .. })
        })
        .await;
        assert!(!events.iter().any(review), "unchanged proposal returned");
        let Some(UiEvent::TurnFinished {
            turn: Some(turn), ..
        }) = events.last()
        else {
            panic!("missing completed turn")
        };
        assert_eq!(turn.outcome, Some(TurnOutcome::Completed));
        assert_eq!(
            turn.outcome_detail.as_deref(),
            Some(len_core::engine::UNCHANGED_REJECTION)
        );
        if !next {
            let mut replay =
                len_core::Engine::new(test_policy(ExecutionMode::Ask, WorkspaceState::Governed));
            super::hydrate::replay_single_turn(&mut replay, turn);
            assert_eq!(replay.phase(), &EnginePhase::Idle);
            assert_eq!(replay.turns()[0].outcome_detail, turn.outcome_detail);
            assert!(replay.active_shadow().is_none());
        }
        assert_eq!(probes.load(Ordering::SeqCst), 1);
        assert!(fetch_status(&mut session).await.active_shadow.is_some());
    }
    session
        .send(UiCommand::CommitShadow {
            message: "reconsider".into(),
        })
        .await
        .unwrap();
    let events = recv_until(&mut session, review).await;
    let Some(UiEvent::ProposalApprovalRequested(next)) = events.last() else {
        unreachable!()
    };
    assert_ne!(view.confirm_id, next.confirm_id);
    assert_eq!(probes.load(Ordering::SeqCst), 2);
    session.shutdown().await.unwrap();
}

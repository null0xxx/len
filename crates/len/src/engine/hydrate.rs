use std::collections::BTreeMap;

use len_core::{
    ApiFunctionCall, ApiToolCall, CompletionOutcome, CoreEffect, CoreInput, CorePolicy, Engine,
    EnginePhase, ExecutionMode, OpId, ProposalId, ProposalUserDecision, ProviderError, ShadowId,
    ToolStatus, Turn, TurnOutcome, WorkspaceState, is_tool_permitted,
};

use crate::store::SessionStore;
use crate::store::index::{SearchHit, SessionSummary};
use crate::store::jsonl::{ParsedSession, RecordEnvelope, RecordKind};

use super::EngineError;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct CompactionPersistCursor {
    pub first_active_turn: usize,
    pub compacted_summary: Option<String>,
    pub pinned_state_block: Option<String>,
}

#[derive(Debug, Clone)]
pub(super) enum ReplayItem {
    Turn(Turn),
    Compaction {
        first_active_turn: usize,
        compacted_summary: Option<String>,
        pinned_state_block: Option<String>,
    },
}

pub(super) struct SessionHydration {
    pub engine: Engine,
    pub session_id: String,
    pub turns: Vec<Turn>,
    pub compacted_summary: Option<String>,
    pub pinned_state_block: Option<String>,
    pub active_model: Option<String>,
    pub last_now_ms: u64,
    pub last_compaction: CompactionPersistCursor,
}

pub(super) fn hydrate_engine_from_records(
    base_policy: &CorePolicy,
    records: &[RecordEnvelope],
) -> SessionHydration {
    let parsed = ParsedSession {
        records: records.to_vec(),
        valid_end_offset: 0,
        torn_tail: None,
    };
    let active = parsed.active_branch();

    let mut session_id = String::new();
    let mut active_model: Option<String> = None;
    let mut last_now_ms: u64 = 0;
    let mut items = Vec::new();
    let mut turns = Vec::new();

    for env in active {
        match &env.kind {
            RecordKind::SessionStart {
                session_id: sid,
                model,
                ..
            } => {
                session_id = sid.clone();
                if model.is_some() {
                    active_model = model.clone();
                }
            }
            RecordKind::MetaUpdate { model, .. } => {
                if model.is_some() {
                    active_model = model.clone();
                }
            }
            RecordKind::Turn { turn } => {
                last_now_ms = last_now_ms
                    .max(turn.started_at_ms)
                    .max(turn.finished_at_ms.unwrap_or(0));
                turns.push(turn.clone());
                items.push(ReplayItem::Turn(turn.clone()));
            }
            RecordKind::Compaction {
                first_active_turn,
                compacted_summary,
                pinned_state_block,
                ..
            } => {
                items.push(ReplayItem::Compaction {
                    first_active_turn: *first_active_turn,
                    compacted_summary: compacted_summary.clone(),
                    pinned_state_block: pinned_state_block.clone(),
                });
            }
            RecordKind::Head { .. } | RecordKind::Recovery { .. } | RecordKind::Fork { .. } => {}
        }
    }

    let (engine, last_compaction) = hydrate_engine_from_items(base_policy, &items);
    let compacted_summary = engine.window().compacted_summary.clone();
    let pinned_state_block = engine.window().pinned_state_block.clone();

    SessionHydration {
        engine,
        session_id,
        turns,
        compacted_summary,
        pinned_state_block,
        active_model,
        last_now_ms,
        last_compaction,
    }
}

pub(super) fn hydrate_engine_from_items(
    base_policy: &CorePolicy,
    items: &[ReplayItem],
) -> (Engine, CompactionPersistCursor) {
    hydrate_engine_from_items_with_seq(base_policy, items, 1)
}

pub(super) fn hydrate_engine_from_items_with_seq(
    base_policy: &CorePolicy,
    items: &[ReplayItem],
    min_session_seq: u64,
) -> (Engine, CompactionPersistCursor) {
    let mut engine = Engine::new(base_policy.clone());
    if items.iter().any(|it| matches!(it, ReplayItem::Turn(_))) {
        // Prevent premature auto-compaction during replay; real max_context is restored at the end.
        engine.update_max_context(u32::MAX / 2);
    }
    while engine.session_seq() < min_session_seq {
        let _ = engine.step(0, CoreInput::NewSession);
    }

    struct CompactionReplayEntry {
        first_active_turn: usize,
        summary: Option<String>,
        pin: Option<String>,
    }

    let total_turns = items
        .iter()
        .filter(|it| matches!(it, ReplayItem::Turn(_)))
        .count();
    let mut compactions_by_turn_count: BTreeMap<usize, Vec<CompactionReplayEntry>> =
        BTreeMap::new();
    let mut seen_turns = 0usize;
    for item in items {
        match item {
            ReplayItem::Turn(_) => {
                seen_turns += 1;
            }
            ReplayItem::Compaction {
                first_active_turn,
                compacted_summary,
                pinned_state_block,
            } => {
                let apply_at = if seen_turns == 0 && *first_active_turn == 0 {
                    0
                } else {
                    first_active_turn.saturating_add(1).min(total_turns)
                };
                compactions_by_turn_count.entry(apply_at).or_default().push(
                    CompactionReplayEntry {
                        first_active_turn: *first_active_turn,
                        summary: compacted_summary.clone(),
                        pin: pinned_state_block.clone(),
                    },
                );
            }
        }
    }

    let mut last_compaction = CompactionPersistCursor::default();
    let mut last_ts = 0u64;
    let mut replayed_turns = 0usize;

    if let Some(entries) = compactions_by_turn_count.remove(&0) {
        for entry in entries {
            apply_compaction_step(
                &mut engine,
                last_ts,
                entry.first_active_turn,
                entry.summary,
                entry.pin,
                &mut last_compaction,
            );
        }
    }

    for item in items {
        if let ReplayItem::Turn(turn) = item {
            last_ts = last_ts
                .max(turn.started_at_ms)
                .max(turn.finished_at_ms.unwrap_or(0));
            engine.set_policy_while_idle(replay_policy_for_turn(base_policy, turn));
            replay_single_turn(&mut engine, turn);
            replayed_turns += 1;
            if let Some(entries) = compactions_by_turn_count.remove(&replayed_turns) {
                for entry in entries {
                    apply_compaction_step(
                        &mut engine,
                        last_ts,
                        entry.first_active_turn,
                        entry.summary,
                        entry.pin,
                        &mut last_compaction,
                    );
                }
            }
        }
    }

    if engine.active_shadow().is_some() {
        let _ = engine.step(last_ts, CoreInput::RequestDiscard);
    }
    engine.set_policy_while_idle(base_policy.clone());
    (engine, last_compaction)
}

fn replay_policy_for_turn(base_policy: &CorePolicy, turn: &Turn) -> CorePolicy {
    let mut policy = base_policy.clone();
    policy.max_context = u32::MAX / 2;

    let max_round_tools = turn.rounds.iter().map(|r| r.tools.len()).max().unwrap_or(0);
    let total_turn_tools: usize = turn.rounds.iter().map(|r| r.tools.len()).sum();
    policy.max_rounds = policy.max_rounds.max(turn.rounds.len()).max(1);
    policy.max_tool_calls_per_round = policy.max_tool_calls_per_round.max(max_round_tools).max(1);
    policy.max_tool_calls_per_turn = policy.max_tool_calls_per_turn.max(total_turn_tools).max(1);

    for round in &turn.rounds {
        if round.finish_reason.as_deref() == Some("length") {
            continue;
        }
        for rec in &round.tools {
            if rec.error_code.as_deref() == Some("tool_turn_limit") {
                continue;
            }
            while let Err(code) = is_tool_permitted(&policy, &rec.invocation.name) {
                if rec.error_code.as_deref() == Some(code) {
                    break;
                }
                match code {
                    "read_only_mode" => {
                        policy.execution_mode = ExecutionMode::Ask;
                    }
                    "tools_disabled" => {
                        policy.tools_enabled = true;
                    }
                    "governed_uninitialized"
                    | "live_diverged"
                    | "workspace_read_only"
                    | "governed_workspace_required" => {
                        policy.workspace_state = WorkspaceState::Governed;
                    }
                    _ => break,
                }
            }
        }
    }

    policy
}

fn apply_compaction_step(
    engine: &mut Engine,
    ts: u64,
    first_active_turn: usize,
    compacted_summary: Option<String>,
    pinned_state_block: Option<String>,
    last_compaction: &mut CompactionPersistCursor,
) {
    let has_summary_or_pin = compacted_summary.is_some() || pinned_state_block.is_some();
    if first_active_turn == 0 && !has_summary_or_pin {
        *last_compaction = CompactionPersistCursor {
            first_active_turn: engine.window().first_active_turn,
            compacted_summary: None,
            pinned_state_block: None,
        };
        return;
    }

    let pin = pinned_state_block.unwrap_or_default();
    let summary = compacted_summary.unwrap_or_default();
    let eff = engine.step(
        ts,
        CoreInput::RequestCompact {
            pinned_state_block: pin,
        },
    );
    if let Some(op_id) = eff.iter().find_map(|e| match e {
        CoreEffect::RunCompactSummary { op_id, .. } => Some(*op_id),
        _ => None,
    }) {
        let _ = engine.step(ts, CoreInput::CompactSummaryFinished { op_id, summary });
    }
    *last_compaction = CompactionPersistCursor {
        first_active_turn: engine.window().first_active_turn,
        compacted_summary: engine.window().compacted_summary.clone(),
        pinned_state_block: engine.window().pinned_state_block.clone(),
    };
}

pub(super) fn replay_single_turn(engine: &mut Engine, turn: &Turn) {
    if engine.phase() != &EnginePhase::Idle {
        return;
    }
    let ts_start = turn.started_at_ms;
    let ts_end = turn.finished_at_ms.unwrap_or(ts_start);

    let mut effects = engine.step(
        ts_start,
        CoreInput::SubmitUserPrompt {
            prompt: turn.user_prompt.clone(),
        },
    );

    let has_reject_nudge = turn.rounds.iter().any(|r| {
        r.nudge
            .as_deref()
            .is_some_and(|n| n.starts_with("User rejected changes with feedback: "))
    });
    let is_gov_rejected_turn = turn.outcome == Some(TurnOutcome::GovernanceRejected);
    let unchanged = turn.outcome == Some(TurnOutcome::Completed)
        && turn.outcome_detail.as_deref() == Some(len_core::engine::UNCHANGED_REJECTION);
    let is_deferred_turn = turn.outcome == Some(TurnOutcome::Completed)
        && turn.outcome_detail.as_deref() == Some("changes deferred in shadow workspace");
    let needs_shadow_replay =
        has_reject_nudge || is_gov_rejected_turn || is_deferred_turn || unchanged;
    let mut injected_shadow = false;

    for (round_idx, round) in turn.rounds.iter().enumerate() {
        let Some(comp_op_id) = effects.iter().find_map(|e| match e {
            CoreEffect::StartCompletion { op_id, .. } => Some(*op_id),
            _ => None,
        }) else {
            break;
        };

        let tool_calls: Vec<ApiToolCall> = round
            .tools
            .iter()
            .map(|rec| ApiToolCall {
                id: rec.invocation.call_id.clone(),
                kind: "function".to_string(),
                function: ApiFunctionCall {
                    name: rec.invocation.name.clone(),
                    arguments: rec.invocation.raw_arguments.clone(),
                },
            })
            .collect();
        let finish_reason = round.finish_reason.clone().unwrap_or_else(|| {
            if tool_calls.is_empty() {
                "stop".to_string()
            } else {
                "tool_calls".to_string()
            }
        });
        let outcome = CompletionOutcome {
            content: round.content.clone(),
            reasoning_content: round.reasoning.clone(),
            tool_calls,
            finish_reason,
            usage: round.usage,
            timings: None,
            wall_ms: 0,
        };

        effects = engine.step(
            ts_start,
            CoreInput::CompletionFinished {
                op_id: comp_op_id,
                outcome,
            },
        );

        let round_has_mutation = round
            .tools
            .iter()
            .any(|r| r.status == ToolStatus::Succeeded && is_historical_mutation_applied(r));
        let mut cancelled_in_round = false;
        let mut tool_cursor = 0usize;
        while let Some((tool_op_id, call_id)) = effects.iter().find_map(|e| match e {
            CoreEffect::ExecuteTool { op_id, call_id, .. } => Some((*op_id, call_id.clone())),
            _ => None,
        }) {
            let rec = round
                .tools
                .iter()
                .find(|r| r.invocation.call_id == call_id)
                .or_else(|| round.tools.get(tool_cursor));
            tool_cursor += 1;

            let Some(rec) = rec else {
                effects = engine.step(ts_end, CoreInput::Cancel);
                let _ = engine.step(ts_end, CoreInput::OpReaped { op_id: tool_op_id });
                cancelled_in_round = true;
                break;
            };

            if rec.status == ToolStatus::Cancelled {
                effects = engine.step(ts_end, CoreInput::Cancel);
                let _ = engine.step(ts_end, CoreInput::OpReaped { op_id: tool_op_id });
                cancelled_in_round = true;
                break;
            }

            let mutation_applied =
                rec.status == ToolStatus::Succeeded && is_historical_mutation_applied(rec);
            let shadow_id = if needs_shadow_replay
                && engine.active_shadow().is_none()
                && (mutation_applied || !round_has_mutation)
            {
                injected_shadow = true;
                Some(ShadowId::new(1))
            } else {
                None
            };

            effects = engine.step(
                ts_start,
                CoreInput::ToolFinished {
                    op_id: tool_op_id,
                    call_id,
                    ok: rec.status == ToolStatus::Succeeded,
                    output_for_api: rec.api_output_or_cancelled(),
                    preview: rec.preview.clone(),
                    error_code: rec.error_code.clone(),
                    duration_ms: rec.duration_ms.unwrap_or(0),
                    shadow_id,
                    mutation_applied,
                    workspace_fingerprint: None,
                },
            );
        }

        if cancelled_in_round {
            break;
        }

        if let Some(stage_op) = effects.iter().find_map(|e| match e {
            CoreEffect::StageGovernance { op_id, .. } => Some(*op_id),
            _ => None,
        }) {
            let is_last_round = round_idx + 1 == turn.rounds.len();
            if is_last_round && unchanged {
                effects = engine.step(
                    ts_end,
                    CoreInput::RejectedProposalUnchanged { op_id: stage_op },
                );
                continue;
            }
            if is_last_round && is_gov_rejected_turn {
                let reason = turn
                    .outcome_detail
                    .clone()
                    .unwrap_or_else(|| "governance rejected".to_string());
                effects = engine.step(
                    ts_end,
                    CoreInput::GovernanceFailed {
                        op_id: stage_op,
                        reason,
                    },
                );
                continue;
            }

            let feedback_text = round
                .nudge
                .as_deref()
                .and_then(|n| n.strip_prefix("User rejected changes with feedback: "))
                .map(str::to_string);
            let is_reject_round = feedback_text.is_some() && !is_last_round;
            let pid = ProposalId::new(1);
            let staged_eff = engine.step(
                ts_end,
                CoreInput::ProposalStaged {
                    inspect_only: false,
                    op_id: stage_op,
                    proposal_id: pid,
                    preview: String::new(),
                    energy_before: 1,
                    energy_after: 0,
                    needs_confirm: true,
                },
            );
            if let Some(confirm_id) = staged_eff.iter().find_map(|e| match e {
                CoreEffect::RequestProposalApproval { confirm_id, .. } => Some(*confirm_id),
                _ => None,
            }) {
                if is_reject_round {
                    effects = engine.step(
                        ts_end,
                        CoreInput::ProposalDecision {
                            confirm_id,
                            decision: ProposalUserDecision::Reject,
                            feedback: feedback_text,
                        },
                    );
                } else if is_last_round && is_deferred_turn {
                    effects = engine.step(
                        ts_end,
                        CoreInput::ProposalDecision {
                            confirm_id,
                            decision: ProposalUserDecision::Defer,
                            feedback: None,
                        },
                    );
                } else {
                    let commit_eff = engine.step(
                        ts_end,
                        CoreInput::ProposalDecision {
                            confirm_id,
                            decision: ProposalUserDecision::Approve,
                            feedback: None,
                        },
                    );
                    if let Some(commit_op) = commit_eff.iter().find_map(|e| match e {
                        CoreEffect::CommitProposal { op_id, .. } => Some(*op_id),
                        _ => None,
                    }) {
                        effects = engine.step(
                            ts_end,
                            CoreInput::ProposalCommitted {
                                op_id: commit_op,
                                proposal_id: pid,
                            },
                        );
                    }
                }
            }
        }
    }

    // Ensure Engine returns to Idle cleanly if replay ended mid-turn (e.g. ProviderError/Cancelled/ContextOverflow).
    if engine.phase() != &EnginePhase::Idle {
        if let EnginePhase::Streaming { op_id, .. } = *engine.phase() {
            match turn.outcome {
                Some(TurnOutcome::ProviderError | TurnOutcome::ContextOverflow) => {
                    let detail = turn.outcome_detail.clone().unwrap_or_else(|| {
                        if turn.outcome == Some(TurnOutcome::ContextOverflow) {
                            "context overflow".to_string()
                        } else {
                            String::new()
                        }
                    });
                    // Abort mid-turn ContextOverflow with status=None so len_core skips
                    // classify_http_400 reactive compaction (which would advance first_active_turn,
                    // stub tool outputs, and leave Engine in Streaming).
                    let _ = engine.step(
                        ts_end,
                        CoreInput::CompletionFailed {
                            op_id,
                            status: None,
                            body: String::new(),
                            error: ProviderError::StreamError(detail),
                        },
                    );
                }
                _ => {
                    let _ = engine.step(ts_end, CoreInput::Cancel);
                    let _ = engine.step(ts_end, CoreInput::OpReaped { op_id });
                }
            }
        } else {
            let active: Vec<OpId> = engine.active_ops().iter().copied().collect();
            let _ = engine.step(ts_end, CoreInput::Cancel);
            for op_id in active {
                let _ = engine.step(ts_end, CoreInput::OpReaped { op_id });
            }
        }
    }

    // Avoid leaking synthetic replay shadow into subsequent turns unless intentionally deferred.
    if !is_deferred_turn && injected_shadow && engine.active_shadow().is_some() {
        let _ = engine.step(ts_end, CoreInput::RequestDiscard);
    }
}

fn is_historical_mutation_applied(rec: &len_core::ToolCallRecord) -> bool {
    match rec.invocation.name.as_str() {
        "edit_file" | "delete_file" => true,
        "write_file" | "run_command" => rec
            .output_for_api
            .as_deref()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .and_then(|v| {
                v.get("mutation_applied")
                    .and_then(serde_json::Value::as_bool)
            })
            .unwrap_or(rec.invocation.name == "write_file"),
        _ => false,
    }
}

pub(super) fn list_sessions_from_store(
    store: &dyn SessionStore,
    limit: usize,
) -> Result<Vec<SessionSummary>, EngineError> {
    let ids = store.list_session_ids()?;
    let mut out = Vec::new();
    for sid in ids {
        let Ok(parsed) = store.load_readonly(&sid) else {
            continue;
        };
        let active = parsed.active_branch();
        let mut workspace_root = None;
        let mut model = None;
        let mut forked_from = None;
        let mut created_ts = active.first().map_or_else(String::new, |r| r.ts.clone());
        let updated_ts = active.last().map_or_else(String::new, |r| r.ts.clone());
        let mut turn_count = 0u64;
        let mut title = String::new();
        for rec in &active {
            match &rec.kind {
                RecordKind::SessionStart {
                    workspace_root: wr,
                    model: m,
                    forked_from: ff,
                    ..
                } => {
                    workspace_root = wr.clone();
                    model = m.clone();
                    forked_from = ff.as_ref().map(|f| f.source_session_id.clone());
                    if created_ts.is_empty() {
                        created_ts = rec.ts.clone();
                    }
                }
                RecordKind::MetaUpdate {
                    model: m,
                    workspace_root: wr,
                } => {
                    if m.is_some() {
                        model = m.clone();
                    }
                    if wr.is_some() {
                        workspace_root = wr.clone();
                    }
                }
                RecordKind::Turn { turn } => {
                    turn_count += 1;
                    let p = turn.user_prompt.trim();
                    if title.is_empty() && !p.is_empty() {
                        title = p.chars().take(120).collect();
                    }
                }
                _ => {}
            }
        }
        out.push(SessionSummary {
            session_id: sid,
            workspace_root,
            model,
            created_ts,
            updated_ts,
            turn_count,
            title,
            forked_from,
        });
    }
    out.sort_by(|a, b| {
        b.updated_ts
            .cmp(&a.updated_ts)
            .then_with(|| b.session_id.cmp(&a.session_id))
    });
    out.truncate(limit);
    Ok(out)
}

pub(super) fn search_sessions_in_store(
    store: &dyn SessionStore,
    query: &str,
    limit: usize,
) -> Result<Vec<SearchHit>, EngineError> {
    let q_lower = query.trim().to_ascii_lowercase();
    if q_lower.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }
    let ids = store.list_session_ids()?;
    let mut hits = Vec::new();
    for sid in ids {
        let Ok(parsed) = store.load_readonly(&sid) else {
            continue;
        };
        let active = parsed.active_branch();
        let mut model = None;
        let mut title = String::new();
        let updated_ts = active.last().map_or_else(String::new, |r| r.ts.clone());
        for rec in &active {
            match &rec.kind {
                RecordKind::SessionStart { model: m, .. } => model = m.clone(),
                RecordKind::MetaUpdate { model: m, .. } if m.is_some() => model = m.clone(),
                RecordKind::Turn { turn } if title.is_empty() => {
                    let p = turn.user_prompt.trim();
                    if !p.is_empty() {
                        title = p.chars().take(120).collect();
                    }
                }
                _ => {}
            }
        }
        for rec in &active {
            if let RecordKind::Turn { turn } = &rec.kind {
                if turn.user_prompt.to_ascii_lowercase().contains(&q_lower) {
                    hits.push(SearchHit {
                        session_id: sid.clone(),
                        seq: rec.seq,
                        role: "user".to_string(),
                        snippet: turn.user_prompt.chars().take(120).collect(),
                        title: title.clone(),
                        model: model.clone(),
                        updated_ts: updated_ts.clone(),
                    });
                    if hits.len() >= limit {
                        return Ok(hits);
                    }
                }
                for round in &turn.rounds {
                    if round.content.to_ascii_lowercase().contains(&q_lower) {
                        hits.push(SearchHit {
                            session_id: sid.clone(),
                            seq: rec.seq,
                            role: "assistant".to_string(),
                            snippet: round.content.chars().take(120).collect(),
                            title: title.clone(),
                            model: model.clone(),
                            updated_ts: updated_ts.clone(),
                        });
                        if hits.len() >= limit {
                            return Ok(hits);
                        }
                    }
                }
            }
        }
    }
    Ok(hits)
}

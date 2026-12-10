use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ids::TurnId;
use crate::policy::{CorePolicy, ReasoningHistoryPolicy};
use crate::protocol::{
    ApiFunctionCall, ApiMessage, ApiToolCall, estimate_message_tokens, estimate_tool_schemas_tokens,
};

pub(crate) const CANCELLED_TOOL_JSON: &str =
    r#"{"ok":false,"error":"cancelled","message":"tool execution cancelled"}"#;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageStats {
    pub prompt_tokens: u32,
    pub cached_tokens: u32,
    pub completion_tokens: u32,
    pub total_tokens: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenCalibration {
    pub valid: bool,
    pub anchor_first_active_turn: usize,
    pub anchor_turn_count: usize,
    pub anchor_last_turn_rounds: usize,
    pub calibrated_prompt_tokens: u32,
    pub last_prompt_tokens: u32,
    pub cumulative_prompt_tokens: u64,
    pub cumulative_cached_tokens: u64,
    pub cumulative_completion_tokens: u64,
}

impl TokenCalibration {
    /// Law I.4: missing or zero `prompt_tokens` NEVER overwrites token calibration.
    pub fn record_usage(
        &mut self,
        usage: Option<&UsageStats>,
        first_active_turn: usize,
        turns: &[Turn],
    ) {
        let Some(u) = usage else {
            return;
        };
        self.cumulative_cached_tokens = self
            .cumulative_cached_tokens
            .saturating_add(u.cached_tokens as u64);
        self.cumulative_completion_tokens = self
            .cumulative_completion_tokens
            .saturating_add(u.completion_tokens as u64);

        if u.prompt_tokens == 0 {
            return;
        }

        self.last_prompt_tokens = u.prompt_tokens;
        self.calibrated_prompt_tokens = u.prompt_tokens;
        self.cumulative_prompt_tokens = self
            .cumulative_prompt_tokens
            .saturating_add(u.prompt_tokens as u64);
        self.anchor_first_active_turn = first_active_turn;
        self.anchor_turn_count = turns.len();
        self.anchor_last_turn_rounds = turns.last().map_or(0, |t| t.rounds.len());
        self.valid = true;
    }

    pub fn invalidate(&mut self) {
        self.valid = false;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    Pending,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    Rejected,
}

impl ToolStatus {
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Cancelled | Self::Rejected
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolInvocation {
    pub call_id: String,
    pub name: String,
    pub raw_arguments: String,
    pub wire_arguments: String,
    pub valid_json_args: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallRecord {
    pub invocation: ToolInvocation,
    pub status: ToolStatus,
    pub args_summary: String,
    pub output_for_api: Option<String>,
    pub stubbed_original_bytes: Option<usize>,
    pub preview: Option<String>,
    pub error_code: Option<String>,
    pub duration_ms: Option<u64>,
}

impl ToolCallRecord {
    #[must_use]
    pub fn api_output_or_cancelled(&self) -> String {
        if let Some(out) = &self.output_for_api {
            out.clone()
        } else {
            CANCELLED_TOOL_JSON.to_string()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistantRound {
    pub round_index: usize,
    pub content: String,
    pub reasoning: String,
    pub tools: Vec<ToolCallRecord>,
    pub finish_reason: Option<String>,
    pub usage: Option<UsageStats>,
    pub nudge: Option<String>,
}

impl AssistantRound {
    #[must_use]
    pub fn project_wire_messages(&self, include_reasoning: bool) -> Vec<ApiMessage> {
        let mut out = Vec::new();
        self.extend_wire_messages(include_reasoning, &mut out);
        out
    }

    pub(crate) fn extend_wire_messages(&self, include_reasoning: bool, out: &mut Vec<ApiMessage>) {
        let api_tool_calls: Option<Vec<ApiToolCall>> = if self.tools.is_empty() {
            None
        } else {
            Some(
                self.tools
                    .iter()
                    .map(|rec| ApiToolCall {
                        id: rec.invocation.call_id.clone(),
                        kind: "function".to_string(),
                        function: ApiFunctionCall {
                            name: rec.invocation.name.clone(),
                            arguments: rec.invocation.wire_arguments.clone(),
                        },
                    })
                    .collect(),
            )
        };

        let reasoning = if include_reasoning && !self.reasoning.is_empty() {
            Some(self.reasoning.clone())
        } else {
            None
        };

        let content = if self.content.is_empty() && api_tool_calls.is_some() {
            None
        } else {
            Some(self.content.clone())
        };

        // Only emit an assistant message if it carries content, reasoning, or tool calls.
        if content.is_some() || reasoning.is_some() || api_tool_calls.is_some() {
            out.push(ApiMessage::assistant(content, reasoning, api_tool_calls));
        }

        // Law II.2: 1-to-1 tool result immediately paired with every tool_call_id.
        for rec in &self.tools {
            out.push(ApiMessage::tool_result(
                rec.invocation.call_id.clone(),
                rec.invocation.name.clone(),
                rec.api_output_or_cancelled(),
            ));
        }

        if let Some(nudge) = &self.nudge
            && !nudge.is_empty()
        {
            out.push(ApiMessage::user(nudge.clone()));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnOutcome {
    Completed,
    Cancelled,
    DoomLoop,
    ContextOverflow,
    ProviderError,
    GovernanceRejected,
    MaxRoundsExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Turn {
    pub id: TurnId,
    pub rev: u64,
    pub user_prompt: String,
    pub rounds: Vec<AssistantRound>,
    pub outcome: Option<TurnOutcome>,
    pub outcome_detail: Option<String>,
    pub started_at_ms: u64,
    pub finished_at_ms: Option<u64>,
}

impl Turn {
    #[must_use]
    pub fn has_executed_tools(&self) -> bool {
        self.rounds.iter().any(|r| {
            r.tools
                .iter()
                .any(|t| matches!(t.status, ToolStatus::Succeeded | ToolStatus::Failed))
        })
    }

    #[must_use]
    pub fn project_wire_messages(
        &self,
        reasoning_policy: ReasoningHistoryPolicy,
    ) -> Vec<ApiMessage> {
        let include_reasoning = match reasoning_policy {
            ReasoningHistoryPolicy::Omit => false,
            ReasoningHistoryPolicy::PreserveAll => true,
            ReasoningHistoryPolicy::CurrentTurn => self.outcome.is_none(),
        };
        let mut out = Vec::new();
        out.push(ApiMessage::user(self.user_prompt.clone()));
        for round in &self.rounds {
            round.extend_wire_messages(include_reasoning, &mut out);
        }
        out
    }

    #[must_use]
    pub fn render_summary_lines(&self) -> Vec<StyledLine> {
        let mut lines = Vec::new();
        lines.push(StyledLine::plain(StyleRole::UserPrefix, "› "));
        for text_line in self.user_prompt.lines() {
            lines.push(StyledLine::plain(StyleRole::UserBody, text_line));
        }
        for round in &self.rounds {
            if !round.reasoning.is_empty() {
                lines.push(StyledLine::plain(StyleRole::ReasoningPrefix, "┆ thinking"));
                for r_line in round.reasoning.lines() {
                    lines.push(StyledLine::plain(StyleRole::ReasoningBody, r_line));
                }
            }
            for rec in &round.tools {
                let status_role = match rec.status {
                    ToolStatus::Succeeded => StyleRole::ToolSuccess,
                    ToolStatus::Failed | ToolStatus::Rejected => StyleRole::ToolError,
                    ToolStatus::Cancelled => StyleRole::ToolCancelled,
                    ToolStatus::Pending | ToolStatus::Running => StyleRole::ToolHeader,
                };
                lines.push(StyledLine::from_spans(vec![
                    StyledSpan {
                        role: StyleRole::ToolHeader,
                        text: format!("{} ", rec.invocation.name),
                    },
                    StyledSpan {
                        role: StyleRole::ToolArgs,
                        text: rec.args_summary.clone(),
                    },
                ]));
                if let Some(prev) = &rec.preview {
                    lines.push(StyledLine::plain(status_role, prev));
                }
            }
            if !round.content.is_empty() {
                for c_line in round.content.lines() {
                    lines.push(StyledLine::plain(StyleRole::AssistantBody, c_line));
                }
            }
        }
        if let Some(detail) = &self.outcome_detail
            && !detail.is_empty()
        {
            let role = match self.outcome {
                Some(TurnOutcome::ProviderError | TurnOutcome::ContextOverflow) => StyleRole::Error,
                _ => StyleRole::Notice,
            };
            lines.push(StyledLine::plain(role, detail));
        }
        lines
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextOverflowInfo {
    pub estimated_tokens: u32,
    pub budget: u32,
    pub max_context: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnCheckpoint {
    pub turns_len: usize,
    pub first_active_turn: usize,
    pub calibration: TokenCalibration,
    pub compacted_summary: Option<String>,
    pub pinned_state_block: Option<String>,
    pub stubbed_records: Vec<StubbedPayloadSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StubbedPayloadSnapshot {
    pub turn_index: usize,
    pub round_index: usize,
    pub tool_index: usize,
    pub original_output: Option<String>,
    pub original_stub_bytes: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextWindow {
    pub turns: Vec<Turn>,
    pub first_active_turn: usize,
    pub compacted_summary: Option<String>,
    pub pinned_state_block: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionReport {
    pub dropped_turns: usize,
    pub stubbed_tool_outputs: usize,
    pub estimated_before: u32,
    pub estimated_after: u32,
}

impl ContextWindow {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn active_turns(&self) -> &[Turn] {
        let start = self.first_active_turn.min(self.turns.len());
        &self.turns[start..]
    }

    /// Build canonical wire messages with immutable `[system_prompt]` at index 0.
    #[must_use]
    pub fn wire_messages(
        &self,
        system_prompt: &str,
        reasoning_policy: ReasoningHistoryPolicy,
    ) -> Vec<ApiMessage> {
        let mut wire = Vec::new();
        if !system_prompt.trim().is_empty() {
            wire.push(ApiMessage::system(system_prompt.to_string()));
        }

        let summary_block = self.combined_summary_message();
        if let Some(summary) = summary_block {
            wire.push(ApiMessage::user(summary));
        }

        let active = self.active_turns();
        for (idx, turn) in active.iter().enumerate() {
            let effective_policy = match reasoning_policy {
                ReasoningHistoryPolicy::CurrentTurn if idx + 1 < active.len() => {
                    ReasoningHistoryPolicy::Omit
                }
                other => other,
            };
            wire.extend(turn.project_wire_messages(effective_policy));
        }
        wire
    }

    fn combined_summary_message(&self) -> Option<String> {
        match (&self.compacted_summary, &self.pinned_state_block) {
            (None, None) => None,
            (Some(s), None) if s.trim().is_empty() => None,
            (None, Some(p)) if p.trim().is_empty() => None,
            (Some(s), None) => Some(s.clone()),
            (None, Some(p)) => Some(p.clone()),
            (Some(s), Some(p)) => {
                if s.trim().is_empty() {
                    Some(p.clone())
                } else if p.trim().is_empty() {
                    Some(s.clone())
                } else {
                    Some(format!("{s}\n\n{p}"))
                }
            }
        }
    }

    /// Estimate full prompt tokens over the active window + system prompt + active tool schemas.
    #[must_use]
    pub fn estimate_full_prompt_tokens(&self, policy: &CorePolicy, tool_schemas: &[Value]) -> u32 {
        let tools_tokens = if tool_schemas.is_empty() {
            16
        } else {
            estimate_tool_schemas_tokens(tool_schemas)
        };
        let wire = self.wire_messages(&policy.system_prompt, policy.reasoning_history);
        let msg_tokens: u32 = wire.iter().map(estimate_message_tokens).sum();
        tools_tokens.saturating_add(msg_tokens)
    }

    /// Estimate prompt tokens using calibration anchor when valid and unchanged in prefix.
    #[must_use]
    pub fn estimate_prompt_tokens(
        &self,
        policy: &CorePolicy,
        tool_schemas: &[Value],
        calibration: &TokenCalibration,
    ) -> u32 {
        if calibration.valid
            && calibration.anchor_first_active_turn == self.first_active_turn
            && calibration.anchor_turn_count > 0
            && calibration.anchor_turn_count <= self.turns.len()
        {
            // Compute exact delta added after the calibrated prefix.
            let mut delta_msgs = Vec::new();
            let last_anchor_idx = calibration.anchor_turn_count - 1;
            if let Some(anchor_turn) = self.turns.get(last_anchor_idx)
                && anchor_turn.rounds.len() >= calibration.anchor_last_turn_rounds
            {
                let anchor_include_reasoning = match policy.reasoning_history {
                    ReasoningHistoryPolicy::Omit => false,
                    ReasoningHistoryPolicy::PreserveAll => true,
                    ReasoningHistoryPolicy::CurrentTurn => {
                        last_anchor_idx + 1 == self.turns.len() && anchor_turn.outcome.is_none()
                    }
                };
                for round in &anchor_turn.rounds[calibration.anchor_last_turn_rounds..] {
                    round.extend_wire_messages(anchor_include_reasoning, &mut delta_msgs);
                }
                let tail_turns = &self.turns[calibration.anchor_turn_count..];
                for (offset, turn) in tail_turns.iter().enumerate() {
                    let effective_policy = match policy.reasoning_history {
                        ReasoningHistoryPolicy::CurrentTurn if offset + 1 < tail_turns.len() => {
                            ReasoningHistoryPolicy::Omit
                        }
                        other => other,
                    };
                    delta_msgs.extend(turn.project_wire_messages(effective_policy));
                }
                let delta_tokens: u32 = delta_msgs.iter().map(estimate_message_tokens).sum();
                return calibration
                    .calibrated_prompt_tokens
                    .saturating_add(delta_tokens);
            }
        }
        self.estimate_full_prompt_tokens(policy, tool_schemas)
    }

    #[must_use]
    pub fn create_checkpoint(&self, calibration: &TokenCalibration) -> TurnCheckpoint {
        TurnCheckpoint {
            turns_len: self.turns.len(),
            first_active_turn: self.first_active_turn,
            calibration: *calibration,
            compacted_summary: self.compacted_summary.clone(),
            pinned_state_block: self.pinned_state_block.clone(),
            stubbed_records: Vec::new(),
        }
    }

    /// Restore `ContextWindow` and `TokenCalibration` in O(1) on Round-1 abort/cancel.
    pub fn restore_checkpoint(
        &mut self,
        mut checkpoint: TurnCheckpoint,
        calibration: &mut TokenCalibration,
    ) {
        self.turns
            .truncate(checkpoint.turns_len.min(self.turns.len()));
        self.first_active_turn = checkpoint.first_active_turn.min(self.turns.len());
        self.compacted_summary = checkpoint.compacted_summary;
        self.pinned_state_block = checkpoint.pinned_state_block;
        for snap in checkpoint.stubbed_records.drain(..).rev() {
            if let Some(turn) = self.turns.get_mut(snap.turn_index)
                && let Some(round) = turn.rounds.get_mut(snap.round_index)
                && let Some(rec) = round.tools.get_mut(snap.tool_index)
            {
                rec.output_for_api = snap.original_output;
                rec.stubbed_original_bytes = snap.original_stub_bytes;
            }
        }
        *calibration = checkpoint.calibration;
    }

    /// Proactive KV-cache hysteresis compaction:
    /// - Idle below High Watermark (`85%` of `effective_budget`)
    /// - Tier-1: shift `first_active_turn` in one batch down to Low Watermark (`55%`)
    /// - Tier-2: stub oldest completed tool outputs while preserving `tool_call_id`s
    pub fn compact_if_needed(
        &mut self,
        policy: &CorePolicy,
        tool_schemas: &[Value],
        calibration: &mut TokenCalibration,
        checkpoint: Option<&mut TurnCheckpoint>,
    ) -> Result<CompactionReport, ContextOverflowInfo> {
        let budget = policy.effective_budget();
        let high = policy.high_watermark_tokens();
        let low = policy.low_watermark_tokens();

        let est_before = self.estimate_prompt_tokens(policy, tool_schemas, calibration);
        if est_before <= high {
            return Ok(CompactionReport {
                dropped_turns: 0,
                stubbed_tool_outputs: 0,
                estimated_before: est_before,
                estimated_after: est_before,
            });
        }

        if !policy.auto_compact {
            if est_before > budget {
                return Err(ContextOverflowInfo {
                    estimated_tokens: est_before,
                    budget,
                    max_context: policy.max_context,
                });
            }
            return Ok(CompactionReport {
                dropped_turns: 0,
                stubbed_tool_outputs: 0,
                estimated_before: est_before,
                estimated_after: est_before,
            });
        }

        let mut dropped_turns = 0usize;
        let mut stubbed_tool_outputs = 0usize;

        // Tier-1: whole-turn batch cursor advance down to low watermark (never drop latest active turn).
        while self.first_active_turn + 1 < self.turns.len()
            && self.estimate_prompt_tokens(policy, tool_schemas, calibration) > low
        {
            self.first_active_turn += 1;
            dropped_turns += 1;
            calibration.invalidate();
        }

        // Tier-2: single-turn emergency compaction stubs oldest completed tool payloads while preserving tool_call_ids.
        if self.estimate_prompt_tokens(policy, tool_schemas, calibration) > budget {
            stubbed_tool_outputs += self.stub_oldest_tool_outputs_until(
                policy,
                tool_schemas,
                calibration,
                high.min(budget),
                checkpoint,
            );
        }

        let est_after = self.estimate_prompt_tokens(policy, tool_schemas, calibration);
        if est_after > budget {
            return Err(ContextOverflowInfo {
                estimated_tokens: est_after,
                budget,
                max_context: policy.max_context,
            });
        }

        Ok(CompactionReport {
            dropped_turns,
            stubbed_tool_outputs,
            estimated_before: est_before,
            estimated_after: est_after,
        })
    }

    /// Reactive Step-B compaction invoked on HTTP 400 ContextOverflow: guarantees strict reduction
    /// when possible (drop at least 1 turn toward low watermark, or stub oldest tool outputs).
    pub fn force_reactive_compact(
        &mut self,
        policy: &CorePolicy,
        tool_schemas: &[Value],
        calibration: &mut TokenCalibration,
        checkpoint: Option<&mut TurnCheckpoint>,
    ) -> CompactionReport {
        let est_before = self.estimate_prompt_tokens(policy, tool_schemas, calibration);
        let low = policy.low_watermark_tokens();
        let mut dropped_turns = 0usize;

        if self.first_active_turn + 1 < self.turns.len() {
            self.first_active_turn += 1;
            dropped_turns += 1;
            calibration.invalidate();

            while self.first_active_turn + 1 < self.turns.len()
                && self.estimate_prompt_tokens(policy, tool_schemas, calibration) > low
            {
                self.first_active_turn += 1;
                dropped_turns += 1;
            }
        }

        let target_after = est_before.saturating_sub(1).min(low);
        let stubbed = if dropped_turns == 0 {
            self.stub_oldest_tool_outputs_until(
                policy,
                tool_schemas,
                calibration,
                target_after,
                checkpoint,
            )
        } else if self.estimate_prompt_tokens(policy, tool_schemas, calibration)
            > policy.effective_budget()
        {
            self.stub_oldest_tool_outputs_until(
                policy,
                tool_schemas,
                calibration,
                policy.effective_budget().min(est_before.saturating_sub(1)),
                checkpoint,
            )
        } else {
            0
        };

        let est_after = self.estimate_prompt_tokens(policy, tool_schemas, calibration);
        CompactionReport {
            dropped_turns,
            stubbed_tool_outputs: stubbed,
            estimated_before: est_before,
            estimated_after: est_after,
        }
    }

    /// Manual `/compact` helper: pre-prunes when above 75% and installs LLM summary + machine-generated pinned block.
    pub fn apply_manual_compaction(
        &mut self,
        summary: String,
        pinned_state_block: String,
        keep_recent_turns: usize,
        calibration: &mut TokenCalibration,
    ) {
        let keep = keep_recent_turns.max(1);
        let target_first = self.turns.len().saturating_sub(keep);
        if target_first > self.first_active_turn {
            self.first_active_turn = target_first;
        }
        self.compacted_summary = if summary.trim().is_empty() {
            None
        } else {
            Some(summary)
        };
        self.pinned_state_block = if pinned_state_block.trim().is_empty() {
            None
        } else {
            Some(pinned_state_block)
        };
        calibration.invalidate();
    }

    /// Pre-prune if active estimate exceeds `pct`% of effective budget (per spec `/compact` rule).
    pub fn pre_prune_above_pct(
        &mut self,
        pct: u8,
        policy: &CorePolicy,
        tool_schemas: &[Value],
        calibration: &mut TokenCalibration,
    ) -> usize {
        let threshold = policy.budget_pct_tokens(pct);
        let low = policy.low_watermark_tokens();
        if self.estimate_prompt_tokens(policy, tool_schemas, calibration) <= threshold {
            return 0;
        }
        let mut dropped = 0usize;
        while self.first_active_turn + 1 < self.turns.len()
            && self.estimate_prompt_tokens(policy, tool_schemas, calibration) > low
        {
            self.first_active_turn += 1;
            dropped += 1;
            calibration.invalidate();
        }
        dropped
    }

    fn stub_oldest_tool_outputs_until(
        &mut self,
        policy: &CorePolicy,
        tool_schemas: &[Value],
        calibration: &mut TokenCalibration,
        target_tokens: u32,
        mut checkpoint: Option<&mut TurnCheckpoint>,
    ) -> usize {
        let start_turn = self.first_active_turn.min(self.turns.len());
        let mut stubbed_count = 0usize;

        for turn_idx in start_turn..self.turns.len() {
            let round_len = self.turns[turn_idx].rounds.len();
            for round_idx in 0..round_len {
                let tool_len = self.turns[turn_idx].rounds[round_idx].tools.len();
                for tool_idx in 0..tool_len {
                    if self.estimate_prompt_tokens(policy, tool_schemas, calibration)
                        <= target_tokens
                    {
                        return stubbed_count;
                    }
                    let rec = &mut self.turns[turn_idx].rounds[round_idx].tools[tool_idx];
                    if !rec.status.is_terminal() || rec.stubbed_original_bytes.is_some() {
                        continue;
                    }
                    let orig_len = rec.output_for_api.as_ref().map_or(0, String::len);
                    let stub = format!(
                        "[compacted tool output: tool={}, call_id={}, original_bytes={}]",
                        rec.invocation.name, rec.invocation.call_id, orig_len
                    );
                    if orig_len <= stub.len() {
                        continue;
                    }
                    if let Some(cp) = checkpoint.as_deref_mut() {
                        cp.stubbed_records.push(StubbedPayloadSnapshot {
                            turn_index: turn_idx,
                            round_index: round_idx,
                            tool_index: tool_idx,
                            original_output: rec.output_for_api.clone(),
                            original_stub_bytes: rec.stubbed_original_bytes,
                        });
                    }
                    rec.stubbed_original_bytes = Some(orig_len);
                    rec.output_for_api = Some(stub);
                    calibration.invalidate();
                    stubbed_count += 1;
                }
            }
        }
        stubbed_count
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StyleRole {
    UserPrefix,
    UserBody,
    AssistantPrefix,
    AssistantBody,
    ReasoningPrefix,
    ReasoningBody,
    ToolHeader,
    ToolArgs,
    ToolSuccess,
    ToolError,
    ToolCancelled,
    Notice,
    Error,
    Muted,
    Heading,
    Code,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StyledSpan {
    pub role: StyleRole,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StyledLine {
    pub spans: Vec<StyledSpan>,
}

impl StyledLine {
    #[must_use]
    pub fn plain(role: StyleRole, text: impl Into<String>) -> Self {
        Self {
            spans: vec![StyledSpan {
                role,
                text: text.into(),
            }],
        }
    }

    #[must_use]
    pub fn from_spans(spans: Vec<StyledSpan>) -> Self {
        Self { spans }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_turn(id: u64, prompt: &str, reply: &str) -> Turn {
        Turn {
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
            started_at_ms: id,
            finished_at_ms: Some(id),
        }
    }

    #[test]
    fn hysteresis_compaction_stays_idle_below_85_then_batches_to_55() {
        let policy = CorePolicy {
            system_prompt: "sys".to_string(),
            max_context: 1000,
            reserve_tokens: 200, // budget = 800, high = 680, low = 440
            tools_enabled: false,
            ..Default::default()
        };
        let mut win = ContextWindow::new();
        let mut cal = TokenCalibration::default();

        // Add 4 turns (~140 tokens each -> ~580 total < 680 high watermark)
        for i in 1..=4 {
            win.turns
                .push(make_turn(i, &"u".repeat(180), &"a".repeat(180)));
        }
        let r1 = win
            .compact_if_needed(&policy, &[], &mut cal, None)
            .expect("below high watermark should succeed");
        assert_eq!(r1.dropped_turns, 0);
        assert_eq!(win.first_active_turn, 0);

        // Add 5th turn pushing total past 680 -> Tier-1 shifts in one batch down to <= 440
        win.turns
            .push(make_turn(5, &"u".repeat(300), &"a".repeat(300)));
        let r2 = win
            .compact_if_needed(&policy, &[], &mut cal, None)
            .expect("batch compaction should fit");
        assert!(r2.dropped_turns >= 2);
        assert!(r2.estimated_after <= policy.low_watermark_tokens());
        assert!(win.first_active_turn >= 2);
    }

    #[test]
    fn tier2_emergency_compaction_stubs_oldest_tool_payloads_preserving_ids_and_restores_on_checkpoint()
     {
        let policy = CorePolicy {
            system_prompt: "sys".to_string(),
            max_context: 500,
            reserve_tokens: 100, // budget = 400
            tools_enabled: false,
            ..Default::default()
        };
        let mut win = ContextWindow::new();
        let mut cal = TokenCalibration::default();

        // Single huge turn with two completed tool payloads
        win.turns.push(Turn {
            id: TurnId::new(1),
            rev: 1,
            user_prompt: "inspect files".to_string(),
            rounds: vec![AssistantRound {
                round_index: 1,
                content: String::new(),
                reasoning: String::new(),
                tools: vec![
                    ToolCallRecord {
                        invocation: ToolInvocation {
                            call_id: "call_oldest".to_string(),
                            name: "read_file".to_string(),
                            raw_arguments: r#"{"path":"a.txt"}"#.to_string(),
                            wire_arguments: r#"{"path":"a.txt"}"#.to_string(),
                            valid_json_args: true,
                        },
                        status: ToolStatus::Succeeded,
                        args_summary: "a.txt".to_string(),
                        output_for_api: Some("X".repeat(1500)),
                        stubbed_original_bytes: None,
                        preview: None,
                        error_code: None,
                        duration_ms: Some(1),
                    },
                    ToolCallRecord {
                        invocation: ToolInvocation {
                            call_id: "call_newer".to_string(),
                            name: "read_file".to_string(),
                            raw_arguments: r#"{"path":"b.txt"}"#.to_string(),
                            wire_arguments: r#"{"path":"b.txt"}"#.to_string(),
                            valid_json_args: true,
                        },
                        status: ToolStatus::Succeeded,
                        args_summary: "b.txt".to_string(),
                        output_for_api: Some("ok".to_string()),
                        stubbed_original_bytes: None,
                        preview: None,
                        error_code: None,
                        duration_ms: Some(1),
                    },
                ],
                finish_reason: Some("tool_calls".to_string()),
                usage: None,
                nudge: None,
            }],
            outcome: None,
            outcome_detail: None,
            started_at_ms: 1,
            finished_at_ms: None,
        });

        let mut cp = win.create_checkpoint(&cal);
        let report = win
            .compact_if_needed(&policy, &[], &mut cal, Some(&mut cp))
            .expect("Tier-2 stubbing should bring single turn within budget");
        assert_eq!(report.dropped_turns, 0);
        assert_eq!(report.stubbed_tool_outputs, 1);

        let wire = win.wire_messages(&policy.system_prompt, policy.reasoning_history);
        let tool_msgs: Vec<&ApiMessage> = wire.iter().filter(|m| m.role == "tool").collect();
        assert_eq!(tool_msgs.len(), 2);
        assert_eq!(tool_msgs[0].tool_call_id.as_deref(), Some("call_oldest"));
        assert!(
            tool_msgs[0]
                .content
                .as_deref()
                .unwrap()
                .contains("[compacted tool output")
        );
        assert_eq!(tool_msgs[1].tool_call_id.as_deref(), Some("call_newer"));
        assert_eq!(tool_msgs[1].content.as_deref(), Some("ok"));

        // Round-1 checkpoint restores original unstubbed output in O(1)
        win.restore_checkpoint(cp, &mut cal);
        assert_eq!(
            win.turns[0].rounds[0].tools[0].output_for_api.as_deref(),
            Some("X".repeat(1500).as_str())
        );
    }

    #[test]
    fn manual_compaction_installs_summary_and_pinned_state_block() {
        let mut win = ContextWindow::new();
        let mut cal = TokenCalibration::default();
        win.turns.push(make_turn(1, "p1", "r1"));
        win.turns.push(make_turn(2, "p2", "r2"));
        win.apply_manual_compaction(
            "Discussed build".to_string(),
            "[PINNED: shadow=active, HEAD=abc123]".to_string(),
            1,
            &mut cal,
        );
        assert_eq!(win.first_active_turn, 1);
        let wire = win.wire_messages("sys", ReasoningHistoryPolicy::Omit);
        assert_eq!(wire[0].role, "system");
        assert_eq!(wire[1].role, "user");
        assert!(wire[1].content.as_deref().unwrap().contains("[PINNED:"));
        assert_eq!(wire[2].content.as_deref(), Some("p2"));
    }

    #[test]
    fn reasoning_history_policy_projects_omit_current_turn_and_preserve_all() {
        let mut win = ContextWindow::new();
        win.turns.push(Turn {
            id: TurnId::new(1),
            rev: 1,
            user_prompt: "turn 1".to_string(),
            rounds: vec![AssistantRound {
                round_index: 1,
                content: "ans 1".to_string(),
                reasoning: "old thought".to_string(),
                tools: Vec::new(),
                finish_reason: Some("stop".to_string()),
                usage: None,
                nudge: None,
            }],
            outcome: Some(TurnOutcome::Completed),
            outcome_detail: None,
            started_at_ms: 1,
            finished_at_ms: Some(2),
        });
        win.turns.push(Turn {
            id: TurnId::new(2),
            rev: 2,
            user_prompt: "turn 2".to_string(),
            rounds: vec![
                AssistantRound {
                    round_index: 1,
                    content: String::new(),
                    reasoning: "active thought r1".to_string(),
                    tools: vec![ToolCallRecord {
                        invocation: ToolInvocation {
                            call_id: "c1".to_string(),
                            name: "read_file".to_string(),
                            raw_arguments: "{}".to_string(),
                            wire_arguments: "{}".to_string(),
                            valid_json_args: true,
                        },
                        status: ToolStatus::Succeeded,
                        args_summary: "{}".to_string(),
                        output_for_api: Some("ok".to_string()),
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
                    content: "active ans r2".to_string(),
                    reasoning: "active thought r2".to_string(),
                    tools: Vec::new(),
                    finish_reason: Some("stop".to_string()),
                    usage: None,
                    nudge: None,
                },
            ],
            outcome: None,
            outcome_detail: None,
            started_at_ms: 3,
            finished_at_ms: None,
        });

        // CurrentTurn (default): omits older completed turn reasoning, keeps active turn rounds.
        let current_wire = win.wire_messages("sys", ReasoningHistoryPolicy::CurrentTurn);
        let current_assistants: Vec<&ApiMessage> = current_wire
            .iter()
            .filter(|m| m.role == "assistant")
            .collect();
        assert_eq!(current_assistants.len(), 3);
        assert_eq!(current_assistants[0].reasoning_content, None);
        assert_eq!(
            current_assistants[1].reasoning_content.as_deref(),
            Some("active thought r1")
        );
        assert_eq!(
            current_assistants[2].reasoning_content.as_deref(),
            Some("active thought r2")
        );

        // PreserveAll: includes reasoning on all turns including older completed turns.
        let preserve_wire = win.wire_messages("sys", ReasoningHistoryPolicy::PreserveAll);
        let preserve_assistants: Vec<&ApiMessage> = preserve_wire
            .iter()
            .filter(|m| m.role == "assistant")
            .collect();
        assert_eq!(
            preserve_assistants[0].reasoning_content.as_deref(),
            Some("old thought")
        );
        assert_eq!(
            preserve_assistants[1].reasoning_content.as_deref(),
            Some("active thought r1")
        );

        // Omit: strips reasoning everywhere.
        let omit_wire = win.wire_messages("sys", ReasoningHistoryPolicy::Omit);
        assert!(
            omit_wire
                .iter()
                .filter(|m| m.role == "assistant")
                .all(|m| m.reasoning_content.is_none())
        );

        // Once turn 2 completes, CurrentTurn also omits turn 2 reasoning.
        win.turns[1].outcome = Some(TurnOutcome::Completed);
        let completed_wire = win.wire_messages("sys", ReasoningHistoryPolicy::CurrentTurn);
        assert!(
            completed_wire
                .iter()
                .filter(|m| m.role == "assistant")
                .all(|m| m.reasoning_content.is_none())
        );
    }

    #[test]
    fn turn_render_summary_lines_formats_reasoning_tools_and_outcome_roles() {
        let make_rec = |id: &str, status: ToolStatus, preview: Option<&str>| ToolCallRecord {
            invocation: ToolInvocation {
                call_id: id.to_string(),
                name: "read_file".to_string(),
                raw_arguments: "{}".to_string(),
                wire_arguments: "{}".to_string(),
                valid_json_args: true,
            },
            status,
            args_summary: "a.rs".to_string(),
            output_for_api: None,
            stubbed_original_bytes: None,
            preview: preview.map(str::to_string),
            error_code: None,
            duration_ms: None,
        };

        let turn = Turn {
            id: TurnId::new(1),
            rev: 1,
            user_prompt: "line1\nline2".to_string(),
            rounds: vec![AssistantRound {
                round_index: 1,
                content: "reply line".to_string(),
                reasoning: "thought line".to_string(),
                tools: vec![
                    make_rec("c1", ToolStatus::Succeeded, Some("ok preview")),
                    make_rec("c2", ToolStatus::Failed, Some("err preview")),
                    make_rec("c3", ToolStatus::Cancelled, Some("cancel preview")),
                    make_rec("c4", ToolStatus::Pending, Some("pending preview")),
                ],
                finish_reason: Some("stop".to_string()),
                usage: None,
                nudge: None,
            }],
            outcome: Some(TurnOutcome::ProviderError),
            outcome_detail: Some("provider failed".to_string()),
            started_at_ms: 1,
            finished_at_ms: Some(2),
        };

        let lines = turn.render_summary_lines();
        assert!(
            lines
                .iter()
                .any(|l| l.spans.iter().any(|s| s.role == StyleRole::UserBody))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.spans.iter().any(|s| s.role == StyleRole::ReasoningBody))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.spans.iter().any(|s| s.role == StyleRole::ToolSuccess))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.spans.iter().any(|s| s.role == StyleRole::ToolError))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.spans.iter().any(|s| s.role == StyleRole::ToolCancelled))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.spans.iter().any(|s| s.role == StyleRole::AssistantBody))
        );
        assert_eq!(lines.last().unwrap().spans[0].role, StyleRole::Error);
    }
}

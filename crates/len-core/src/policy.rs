use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};

use serde::{Deserialize, Serialize};

/// Law I hard wire and memory caps (bytes / counts).
pub const MAX_SSE_LINE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_METADATA_BODY_BYTES: usize = 64 * 1024;
pub const MAX_COMPLETION_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_TOOL_CALLS_PER_ROUND: usize = 16;
pub const MAX_TOOL_CALLS_PER_TURN: usize = 32;
pub const MAX_TOOL_ARGS_BYTES: usize = 1024 * 1024;
pub const MAX_STDIN_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CONFIG_FILE_BYTES: usize = 1024 * 1024;
pub const MAX_PASTE_BYTES: usize = 128 * 1024;

pub const DEFAULT_SYSTEM_PROMPT: &str = "You are len, a concise, accurate local engineering assistant. Answer directly in the user's language without filler. When workspace tools are available, inspect exact files instead of guessing.";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionMode {
    ReadOnly,
    Shadow,
    #[default]
    Ask,
    Auto,
}

impl ExecutionMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::Shadow => "shadow",
            Self::Ask => "ask",
            Self::Auto => "auto",
        }
    }

    #[must_use]
    pub const fn allows_mutations(self) -> bool {
        !matches!(self, Self::ReadOnly)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkPolicy {
    #[default]
    Loopback,
    Private,
}

impl NetworkPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::Private => "private",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningHistoryPolicy {
    #[default]
    CurrentTurn,
    #[serde(alias = "keep")]
    PreserveAll,
    Omit,
}

impl ReasoningHistoryPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CurrentTurn => "current_turn",
            Self::PreserveAll => "preserve_all",
            Self::Omit => "omit",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThinkMode {
    #[default]
    Tagged,
    Prefilled,
    Off,
}

impl ThinkMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tagged => "tagged",
            Self::Prefilled => "prefilled",
            Self::Off => "off",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkspaceState {
    Governed,
    GovernedUninitialized,
    LiveDiverged,
    #[default]
    Unmanaged,
}

impl WorkspaceState {
    #[must_use]
    pub const fn allows_writes(self) -> bool {
        matches!(self, Self::Governed | Self::Unmanaged)
    }

    #[must_use]
    pub const fn is_governed(self) -> bool {
        matches!(self, Self::Governed)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Governed => "governed",
            Self::GovernedUninitialized => "governed-uninitialized",
            Self::LiveDiverged => "live-diverged",
            Self::Unmanaged => "unmanaged",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorePolicy {
    pub system_prompt: String,
    pub model: String,
    pub execution_mode: ExecutionMode,
    pub network_policy: NetworkPolicy,
    pub reasoning_history: ReasoningHistoryPolicy,
    pub think_mode: ThinkMode,
    pub workspace_state: WorkspaceState,
    pub tools_enabled: bool,
    pub max_context: u32,
    pub reserve_tokens: u32,
    pub desired_max_tokens: Option<u32>,
    pub max_rounds: usize,
    pub max_tool_calls_per_round: usize,
    pub max_tool_calls_per_turn: usize,
    pub compact_high_watermark_pct: u8,
    pub compact_low_watermark_pct: u8,
    pub auto_compact: bool,
    #[serde(default)]
    pub disabled_fields: BTreeSet<String>,
}

impl Default for CorePolicy {
    fn default() -> Self {
        Self {
            system_prompt: DEFAULT_SYSTEM_PROMPT.to_string(),
            model: String::new(),
            execution_mode: ExecutionMode::Ask,
            network_policy: NetworkPolicy::Loopback,
            reasoning_history: ReasoningHistoryPolicy::CurrentTurn,
            think_mode: ThinkMode::Tagged,
            workspace_state: WorkspaceState::Unmanaged,
            tools_enabled: true,
            max_context: 131_072,
            reserve_tokens: 4096,
            desired_max_tokens: Some(8192),
            max_rounds: 16,
            max_tool_calls_per_round: MAX_TOOL_CALLS_PER_ROUND,
            max_tool_calls_per_turn: MAX_TOOL_CALLS_PER_TURN,
            compact_high_watermark_pct: 85,
            compact_low_watermark_pct: 55,
            auto_compact: true,
            disabled_fields: BTreeSet::new(),
        }
    }
}

impl CorePolicy {
    #[must_use]
    pub fn effective_budget(&self) -> u32 {
        let reserve = self.reserve_tokens.min(self.max_context / 2);
        self.max_context.saturating_sub(reserve).max(1)
    }

    #[must_use]
    pub fn budget_pct_tokens(&self, pct: u8) -> u32 {
        let budget = u64::from(self.effective_budget());
        let clamped = u64::from(pct.clamp(1, 100));
        let tokens = ((budget * clamped) / 100).max(1);
        u32::try_from(tokens).unwrap_or(u32::MAX)
    }

    #[must_use]
    pub fn high_watermark_tokens(&self) -> u32 {
        self.budget_pct_tokens(self.compact_high_watermark_pct.clamp(1, 99))
    }

    #[must_use]
    pub fn low_watermark_tokens(&self) -> u32 {
        let high = self.compact_high_watermark_pct.clamp(1, 99);
        self.budget_pct_tokens(self.compact_low_watermark_pct.clamp(1, high))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasoning_history_policy_defaults_and_serde_aliases() {
        assert_eq!(
            ReasoningHistoryPolicy::default(),
            ReasoningHistoryPolicy::CurrentTurn
        );
        assert_eq!(
            CorePolicy::default().reasoning_history,
            ReasoningHistoryPolicy::CurrentTurn
        );
        assert_eq!(ReasoningHistoryPolicy::CurrentTurn.as_str(), "current_turn");
        assert_eq!(ReasoningHistoryPolicy::PreserveAll.as_str(), "preserve_all");
        assert_eq!(ReasoningHistoryPolicy::Omit.as_str(), "omit");

        assert_eq!(
            serde_json::from_str::<ReasoningHistoryPolicy>("\"current_turn\"").unwrap(),
            ReasoningHistoryPolicy::CurrentTurn
        );
        assert_eq!(
            serde_json::from_str::<ReasoningHistoryPolicy>("\"preserve_all\"").unwrap(),
            ReasoningHistoryPolicy::PreserveAll
        );
        assert_eq!(
            serde_json::from_str::<ReasoningHistoryPolicy>("\"keep\"").unwrap(),
            ReasoningHistoryPolicy::PreserveAll
        );
        assert_eq!(
            serde_json::from_str::<ReasoningHistoryPolicy>("\"omit\"").unwrap(),
            ReasoningHistoryPolicy::Omit
        );
    }

    #[test]
    fn budget_pct_tokens_calculates_watermarks_without_overflow() {
        let policy = CorePolicy {
            max_context: 1000,
            reserve_tokens: 200,
            compact_high_watermark_pct: 85,
            compact_low_watermark_pct: 55,
            ..Default::default()
        };
        assert_eq!(policy.effective_budget(), 800);
        assert_eq!(policy.high_watermark_tokens(), 680);
        assert_eq!(policy.low_watermark_tokens(), 440);
        assert_eq!(policy.budget_pct_tokens(75), 600);
    }
}

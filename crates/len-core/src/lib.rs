#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod composer;
pub mod engine;
pub mod ids;
pub mod patch;
pub mod policy;
pub mod protocol;
pub mod tools;
pub mod transcript;

pub use composer::{Composer, ComposerError, RenderedComposer};
pub use engine::{
    CoreEffect, CoreInput, DoomAction, DoomTracker, Engine, EnginePhase, GovernanceKind,
    GovernanceStage, ProposalUserDecision,
};
pub use ids::{ConfirmId, OpId, ProposalId, ShadowId, TurnId};
pub use patch::{EditHunk, EditRequest, LineEnding, PatchError, PatchResult, apply_edits};
pub use policy::{
    ActorSandboxMode, CorePolicy, DEFAULT_SYSTEM_PROMPT, ExecutionMode, MAX_COMPLETION_BYTES,
    MAX_CONFIG_FILE_BYTES, MAX_METADATA_BODY_BYTES, MAX_PASTE_BYTES, MAX_ROUNDS_CEILING,
    MAX_SSE_LINE_BYTES, MAX_STDIN_BYTES, MAX_TOOL_ARGS_BYTES, MAX_TOOL_CALLS_PER_ROUND,
    MAX_TOOL_CALLS_PER_TURN, MAX_TOOL_CALLS_PER_TURN_CEILING, NetworkPolicy,
    ReasoningHistoryPolicy, ThinkMode, WorkspaceState,
};
pub use protocol::{
    ApiFunctionCall, ApiMessage, ApiToolCall, CompletionOutcome, Http400Kind, ProviderError,
    SseLineDecoder, StreamAccumulator, StreamDelta, ThinkOutput, ThinkStateMachine, Timings,
    classify_http_400, estimate_message_tokens, estimate_text_tokens, estimate_tool_schemas_tokens,
    parse_non_streaming_response,
};
pub use tools::{
    ALL_TOOL_NAMES, CanonicalArgs, ToolKind, all_tool_schemas, canonicalize_tool_args,
    classify_tool_kind, is_tool_permitted, session_tool_schemas,
};
pub use transcript::{
    AssistantRound, CompactionReport, ContextOverflowInfo, ContextWindow, StyleRole, StyledLine,
    StyledSpan, TokenCalibration, ToolCallRecord, ToolInvocation, ToolStatus, Turn, TurnCheckpoint,
    TurnOutcome, UsageStats,
};

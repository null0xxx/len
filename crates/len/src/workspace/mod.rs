//! Two-tier workspace seam (`GovernedWorkspace`, `UnmanagedWorkspace`, `InMemoryWorkspace`),
//! Law III state detection, universal write deny-list, `read_set` drift verification, and
//! `SafeDir`-backed workspace tools.

pub mod actor;
pub mod governed;
mod in_memory;
mod review;
pub use review::AmendReview;
mod storage;
mod system;
mod system_command;
pub mod tools;
mod undo;
pub mod unmanaged;

pub use actor::{
    ACTOR_MAX_COMMAND_TIMEOUT_CEILING_SECS, ActorCommandRequest, ActorCommandRunner,
    ActorSandboxPolicy, DEFAULT_ACTOR_MAX_COMMAND_TIMEOUT_SECS, LenrekActorRunner, MockActorRunner,
    RecordedActorInvocation,
};
pub use governed::GovernedWorkspace;
pub use in_memory::{InMemoryFile, InMemoryUndoEntry, InMemoryWorkspace};
pub use system::SystemWorkspace;
pub use system_command::{SYSTEM_EXEC_ARG, SystemCommandRunner, exec_detached};
pub use unmanaged::UnmanagedWorkspace;

use std::collections::BTreeMap;
use std::fmt;
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};

use len_core::{
    ActorSandboxMode, ExecutionMode, GovernanceKind, PatchError, ProposalId, ShadowId, TurnId,
    WorkspaceState,
};
use lenrek::fs::{LeafKind, SafeDir};
use lenrek::kernel::{CONFIG_FILE, LenrekError, STORE_DIR, matches_prefix, normalize_rel_path};
use lenrek::store::load_verified_snapshot;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const DEFAULT_READ_FILE_MAX_LINES: usize = 200;
pub const MAX_READ_FILE_LINES: usize = 500;
pub const MAX_READ_FILE_OUTPUT_BYTES: usize = 128 * 1024;
pub const MAX_LIST_DIR_ENTRIES: usize = 1000;
pub const DEFAULT_GLOB_MAX_RESULTS: usize = 200;
pub const MAX_GLOB_RESULTS: usize = 500;
pub const DEFAULT_GREP_MAX_MATCHES: usize = 50;
pub const MAX_GREP_MATCHES: usize = 200;
pub const MAX_COMMAND_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_COMMAND_TIMEOUT_SECS: u64 = 120;

/// Cohesive error type across all `Workspace` adapters and tools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceError {
    InvalidPath(String),
    InvalidArguments(String),
    DeniedPath(String),
    SymlinkRefused(String),
    NotRegularFile(String),
    CrossDevice(String),
    ReadOnlyMode,
    GovernedUninitialized(String),
    LiveDiverged(String),
    GovernedRequired,
    ApprovalRequired(String),
    ZeroToZeroConfirmationRequired,
    LawAuthorizationRequired {
        law_hash: String,
        preview: Box<LawAuthPreview>,
    },
    LawAuthDeclined(String),
    LawOrthogonalityViolation(String),
    StaleFileRead {
        path: String,
        reason: String,
    },
    CasConflict(String),
    BaselineDrifted(String),
    NothingToRevert,
    ProposalNotFound(ProposalId),
    ShadowNotFound(ShadowId),
    Patch(PatchError),
    Sha256Mismatch {
        expected: String,
        actual: String,
    },
    NotFound(String),
    BinaryOrInvalidUtf8(String),
    InvalidRegex(String),
    InvalidGlob(String),
    InvalidLawConfig(String),
    UnsafeDirectory(String),
    Sandbox(String),
    Rejected(String),
    Io(String),
}

impl WorkspaceError {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidPath(_) => "invalid_path",
            Self::InvalidArguments(_) => "invalid_arguments",
            Self::DeniedPath(_) => "denied_path",
            Self::SymlinkRefused(_) => "symlink_refused",
            Self::NotRegularFile(_) => "not_regular_file",
            Self::CrossDevice(_) => "cross_device",
            Self::ReadOnlyMode => "read_only_mode",
            Self::GovernedUninitialized(_) => "governed_uninitialized",
            Self::LiveDiverged(_) => "live_diverged",
            Self::GovernedRequired => "governed_workspace_required",
            Self::ApprovalRequired(_) => "approval_required",
            Self::ZeroToZeroConfirmationRequired => "zero_to_zero_confirmation_required",
            Self::LawAuthorizationRequired { .. } => "law_authorization_required",
            Self::LawAuthDeclined(_) => "law_auth_declined",
            Self::LawOrthogonalityViolation(_) => "law_orthogonality_violation",
            Self::StaleFileRead { .. } => "stale_file_read",
            Self::CasConflict(_) => "cas_conflict",
            Self::BaselineDrifted(_) => "baseline_drifted",
            Self::NothingToRevert => "nothing_to_revert",
            Self::ProposalNotFound(_) => "proposal_not_found",
            Self::ShadowNotFound(_) => "shadow_not_found",
            Self::Patch(err) => err.code(),
            Self::Sha256Mismatch { .. } => "sha256_mismatch",
            Self::NotFound(_) => "not_found",
            Self::BinaryOrInvalidUtf8(_) => "binary_or_invalid_utf8",
            Self::InvalidRegex(_) => "invalid_regex",
            Self::InvalidGlob(_) => "invalid_glob",
            Self::InvalidLawConfig(_) => "invalid_law_config",
            Self::UnsafeDirectory(_) => "unsafe_directory",
            Self::Sandbox(_) => "sandbox_error",
            Self::Rejected(_) => "rejected",
            Self::Io(_) => "io_error",
        }
    }

    /// Whether this failure maps to CLI exit code `3` (policy / approval / CAS / probe gate).
    #[must_use]
    pub const fn is_gate_error(&self) -> bool {
        matches!(
            self,
            Self::ReadOnlyMode
                | Self::GovernedUninitialized(_)
                | Self::LiveDiverged(_)
                | Self::GovernedRequired
                | Self::ApprovalRequired(_)
                | Self::ZeroToZeroConfirmationRequired
                | Self::LawAuthorizationRequired { .. }
                | Self::LawAuthDeclined(_)
                | Self::LawOrthogonalityViolation(_)
                | Self::StaleFileRead { .. }
                | Self::CasConflict(_)
                | Self::BaselineDrifted(_)
                | Self::NothingToRevert
                | Self::Rejected(_)
        )
    }
}

impl fmt::Display for WorkspaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(m) => write!(f, "invalid path: {m}"),
            Self::InvalidArguments(m) => write!(f, "invalid tool arguments: {m}"),
            Self::DeniedPath(m) => write!(f, "write denied for path: {m}"),
            Self::SymlinkRefused(m) => write!(f, "symlink refused: {m}"),
            Self::NotRegularFile(m) => write!(f, "not a regular file: {m}"),
            Self::CrossDevice(m) => write!(f, "cross-device path refused: {m}"),
            Self::ReadOnlyMode => write!(f, "workspace is in read-only mode"),
            Self::GovernedUninitialized(m) => write!(f, "governed repository uninitialized: {m}"),
            Self::LiveDiverged(m) => write!(f, "governed repository live diverged: {m}"),
            Self::GovernedRequired => write!(f, "governed workspace required"),
            Self::ApprovalRequired(m) => write!(f, "approval required: {m}"),
            Self::ZeroToZeroConfirmationRequired => {
                write!(
                    f,
                    "zero-to-zero governed transition requires explicit confirmation"
                )
            }
            Self::LawAuthorizationRequired { law_hash, .. } => {
                write!(f, "law authorization required for {law_hash}")
            }
            Self::LawAuthDeclined(m) => write!(f, "law authorization declined: {m}"),
            Self::LawOrthogonalityViolation(m) => write!(f, "W ⊥ L violation: {m}"),
            Self::StaleFileRead { path, reason } => {
                write!(f, "stale_file_read for `{path}`: {reason}")
            }
            Self::CasConflict(m) => write!(f, "CAS conflict: {m}"),
            Self::BaselineDrifted(m) => write!(f, "baseline drifted: {m}"),
            Self::NothingToRevert => write!(f, "nothing to revert"),
            Self::ProposalNotFound(id) => write!(f, "staged proposal not found: {id}"),
            Self::ShadowNotFound(id) => write!(f, "shadow not found: {id}"),
            Self::Patch(e) => write!(f, "{e}"),
            Self::Sha256Mismatch { expected, actual } => {
                write!(f, "sha256 mismatch: expected {expected}, actual {actual}")
            }
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::BinaryOrInvalidUtf8(m) => write!(f, "binary or non-UTF-8 file: {m}"),
            Self::InvalidRegex(m) => write!(f, "invalid regex: {m}"),
            Self::InvalidGlob(m) => write!(f, "invalid glob pattern: {m}"),
            Self::InvalidLawConfig(m) => write!(f, "invalid lenrek.toml: {m}"),
            Self::UnsafeDirectory(m) => write!(f, "unsafe directory: {m}"),
            Self::Sandbox(m) => write!(f, "sandbox error: {m}"),
            Self::Rejected(m) => write!(f, "rejected: {m}"),
            Self::Io(m) => write!(f, "I/O error: {m}"),
        }
    }
}

impl std::error::Error for WorkspaceError {}

impl From<PatchError> for WorkspaceError {
    fn from(value: PatchError) -> Self {
        Self::Patch(value)
    }
}

impl From<std::io::Error> for WorkspaceError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

pub(crate) fn map_lenrek_error(err: LenrekError) -> WorkspaceError {
    match err {
        LenrekError::LiveDiverged { law, world } => WorkspaceError::LiveDiverged(format!(
            "live workspace diverged from HEAD (L: {}, W: {})",
            law.len(),
            world.len()
        )),
        LenrekError::Tampered(m) => WorkspaceError::LiveDiverged(m),
        LenrekError::Rejected(m) => WorkspaceError::Rejected(m),
        LenrekError::Invalid(m) => WorkspaceError::InvalidPath(m),
        LenrekError::Usage(m) => WorkspaceError::InvalidArguments(m),
        LenrekError::Io(m) => WorkspaceError::Io(m),
    }
}

/// Optional explicit storage root overrides (used primarily by tests without mutating process env).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnmanagedStorageRoots {
    pub xdg_cache_home: Option<PathBuf>,
    pub xdg_data_home: Option<PathBuf>,
    pub home: Option<PathBuf>,
    pub var_tmp_root: Option<PathBuf>,
}

/// Sandbox trampoline configuration owned inside `workspace/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxExecPaths {
    pub exec_arg: String,
    pub init_arg: String,
    /// When `None` (production), delegates directly to `lenrek::sandbox` (`/proc/self/exe`).
    /// When `Some(path)` (e.g. `lenrek` binary in pre-trampoline unit tests), invokes that binary.
    pub helper_exe: Option<PathBuf>,
}

impl Default for SandboxExecPaths {
    fn default() -> Self {
        Self {
            exec_arg: "--internal-lenrek-exec".to_string(),
            init_arg: "--internal-lenrek-init".to_string(),
            helper_exe: None,
        }
    }
}

/// Cohesive workspace configuration owned inside `workspace/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceConfig {
    pub execution_mode: ExecutionMode,
    pub trust_law: bool,
    /// Host-only actor sandbox policy strictly from user config / CLI / TUI (never repo `lenrek.toml`).
    pub actor_sandbox: ActorSandboxPolicy,
    /// Strictly populated from user `$XDG_CONFIG_HOME/len/config.toml` (never repo `lenrek.toml`).
    pub actor_read_allow: Vec<PathBuf>,
    /// Optional explicit read-only `CARGO_HOME` forwarded when permitted by host config.
    pub actor_cargo_home: Option<PathBuf>,
    pub max_read_bytes: usize,
    pub max_dir_entries: usize,
    pub max_search_matches: usize,
    pub default_command_timeout_secs: u64,
    pub session_id: String,
    pub unmanaged_roots: Option<UnmanagedStorageRoots>,
    pub sandbox_exec: SandboxExecPaths,
    /// `len`'s own configuration and data. File tools with system access never write there.
    pub protected_dirs: Vec<PathBuf>,
}

impl Default for WorkspaceConfig {
    fn default() -> Self {
        Self {
            execution_mode: ExecutionMode::Ask,
            trust_law: false,
            actor_sandbox: ActorSandboxPolicy::default(),
            actor_read_allow: Vec::new(),
            actor_cargo_home: None,
            max_read_bytes: MAX_READ_FILE_OUTPUT_BYTES,
            max_dir_entries: MAX_LIST_DIR_ENTRIES,
            max_search_matches: MAX_GREP_MATCHES,
            default_command_timeout_secs: DEFAULT_COMMAND_TIMEOUT_SECS,
            session_id: ulid::Ulid::new().to_string(),
            unmanaged_roots: None,
            sandbox_exec: SandboxExecPaths::default(),
            protected_dirs: Vec::new(),
        }
    }
}

/// Per-call context passed into `Workspace::execute_tool`.
pub struct ToolContext<'a> {
    pub turn_id: TurnId,
    pub command_approved: bool,
    /// Consent to every edit of a live file in this session.
    pub edits_approved: bool,
    /// Consent to the one change with this [`ChangePreview::digest`].
    pub approved_change: Option<&'a str>,
    pub cancel_fd: Option<BorrowedFd<'a>>,
}

impl Default for ToolContext<'_> {
    fn default() -> Self {
        Self {
            turn_id: TurnId::new(1),
            command_approved: false,
            edits_approved: false,
            approved_change: None,
            cancel_fd: None,
        }
    }
}

/// A change to a live file that waits for consent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangePreview {
    pub path: String,
    pub diff: String,
    /// Identifies the path and both contents. Consent does not carry over to any other change.
    pub digest: String,
}

/// Canonical tool result returned by `Workspace::execute_tool`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolResult {
    pub ok: bool,
    pub output_for_api: String,
    pub preview: Option<String>,
    pub error_code: Option<String>,
    pub shadow_id: Option<ShadowId>,
    pub mutation_applied: bool,
    pub workspace_fingerprint: Option<String>,
}

impl ToolResult {
    #[must_use]
    pub fn success(
        output_for_api: String,
        preview: Option<String>,
        shadow_id: Option<ShadowId>,
        mutation_applied: bool,
        workspace_fingerprint: Option<String>,
    ) -> Self {
        Self {
            ok: true,
            output_for_api,
            preview,
            error_code: None,
            shadow_id,
            mutation_applied,
            workspace_fingerprint,
        }
    }

    #[must_use]
    pub fn from_error(err: &WorkspaceError, shadow_id: Option<ShadowId>) -> Self {
        let code = err.code().to_string();
        let output_for_api = serde_json::to_string(&json!({
            "ok": false,
            "error": code,
            "message": err.to_string(),
        }))
        .unwrap_or_else(|_| {
            "{\"ok\":false,\"error\":\"internal_error\",\"message\":\"error serialization failed\"}"
                .to_string()
        });
        Self {
            ok: false,
            output_for_api,
            preview: Some(err.to_string()),
            error_code: Some(code),
            shadow_id,
            mutation_applied: false,
            workspace_fingerprint: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowStatus {
    pub shadow_id: ShadowId,
    pub changed_files: usize,
    pub amend_mode: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceInspection {
    pub state: WorkspaceState,
    pub root: PathBuf,
    pub detail: Option<String>,
    pub head_hash: Option<String>,
    pub world_hash: Option<String>,
    pub law_hash: Option<String>,
    pub energy: Option<u64>,
    pub chain_len: Option<usize>,
    pub active_shadow: Option<ShadowStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantPreview {
    pub name: String,
    pub cmd: Vec<String>,
    pub weight: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LawAuthPreview {
    pub law_hash: String,
    pub world_hash: String,
    pub head_hash: Option<String>,
    pub read_allow: Vec<String>,
    pub rw_allow: Vec<String>,
    pub env_allow: Vec<String>,
    pub invariants: Vec<InvariantPreview>,
    pub formatted_summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffEntryPreview {
    pub path: String,
    pub kind: String,
    pub layer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeOutcomePreview {
    pub name: String,
    pub weight: u64,
    pub passed: bool,
    pub exit_code: i32,
    pub tail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedProposal {
    pub proposal_id: ProposalId,
    pub preview: String,
    pub diff_entries: Vec<DiffEntryPreview>,
    pub energy_before: u64,
    pub energy_after: u64,
    pub needs_confirm: bool,
    pub dry_run_only: bool,
    pub admissible: bool,
    pub admissibility_error: Option<String>,
    pub probes: Vec<ProbeOutcomePreview>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StageGovernanceOutcome {
    LawAuthNeeded {
        law_hash: String,
        preview: Box<LawAuthPreview>,
    },
    /// A turn ended with the same delta the user rejected in this shadow.
    RejectedProposalUnchanged,
    ProposalStaged(StagedProposal),
    NoChanges,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmendStageOutput {
    #[serde(skip)]
    pub review: Option<AmendReview>,
    pub proposal_id: ProposalId,
    pub law_toml_content: String,
    pub protected_diff_preview: String,
    pub law_preview: LawAuthPreview,
    pub delta_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevertStageOutput {
    pub expected_head: String,
    pub parent_head: Option<String>,
    pub preview: String,
    pub step_kind: String,
    pub cas_drifted_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitOutcome {
    pub head_hash: String,
    pub world_hash: Option<String>,
    pub law_hash: Option<String>,
    pub energy: Option<u64>,
    pub changed_files: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevertCommitOutcome {
    pub reverted_head: String,
    pub new_head: Option<String>,
    pub changed_files: usize,
}

/// Snapshot recorded in `read_set` whenever a file is inspected by read tools.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadFileSnapshot {
    pub sha256: String,
    pub mtime_ns: i128,
    pub size: u64,
    pub head: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadSet {
    live_entries: BTreeMap<String, ReadFileSnapshot>,
    shadow_entries: BTreeMap<String, Option<ReadFileSnapshot>>,
}

impl ReadSet {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_live(&mut self, path: String, snap: ReadFileSnapshot) {
        self.live_entries.insert(path, snap);
    }

    pub fn record_shadow(&mut self, path: String, snap: ReadFileSnapshot) {
        self.shadow_entries.insert(path, Some(snap));
    }

    pub fn record_shadow_deleted(&mut self, path: &str) {
        self.shadow_entries.insert(path.to_string(), None);
    }

    pub fn forget_live(&mut self, path: &str) {
        self.live_entries.remove(path);
    }

    pub fn clear_shadow(&mut self) {
        self.shadow_entries.clear();
    }

    pub fn clear_all(&mut self) {
        self.live_entries.clear();
        self.shadow_entries.clear();
    }

    /// Refresh `mtime_ns` for restored `shadow_entries` whose `size` and `sha256` match on disk.
    pub fn refresh_shadow_mtimes(&mut self, shadow_dir: &SafeDir) -> Result<(), WorkspaceError> {
        for (path, snap_opt) in &mut self.shadow_entries {
            let Some(snap) = snap_opt else {
                continue;
            };
            if let Some((obs_size, obs_mtime, obs_sha)) =
                tools::probe_safe_dir_file_meta(shadow_dir, path)?
                && obs_size == snap.size
                && obs_sha == snap.sha256
            {
                snap.mtime_ns = obs_mtime;
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn live_entries(&self) -> &BTreeMap<String, ReadFileSnapshot> {
        &self.live_entries
    }

    #[must_use]
    pub fn shadow_entries(&self) -> &BTreeMap<String, Option<ReadFileSnapshot>> {
        &self.shadow_entries
    }

    /// Verify a single recorded `ReadFileSnapshot` against an observed `(size, mtime_ns, sha256)`.
    pub fn verify_snapshot(
        path: &str,
        snap: &ReadFileSnapshot,
        expected_head: Option<&str>,
        observed: Option<(u64, i128, &str)>,
        check_mtime: bool,
        scope_label: &str,
    ) -> Result<(), WorkspaceError> {
        if snap.head.as_deref() != expected_head {
            return Err(WorkspaceError::StaleFileRead {
                path: path.to_string(),
                reason: "workspace HEAD changed since read".to_string(),
            });
        }
        let Some((obs_size, obs_mtime, obs_sha)) = observed else {
            return Err(WorkspaceError::StaleFileRead {
                path: path.to_string(),
                reason: format!("{scope_label} file removed since read"),
            });
        };
        if obs_size != snap.size
            || (check_mtime && obs_mtime != snap.mtime_ns)
            || obs_sha != snap.sha256
        {
            return Err(WorkspaceError::StaleFileRead {
                path: path.to_string(),
                reason: format!("{scope_label} file modified since read"),
            });
        }
        Ok(())
    }

    /// Verify all `live_entries` snapshots against `expected_head` and a file metadata prober.
    pub fn verify_live_all<F>(
        &self,
        expected_head: Option<&str>,
        mut probe: F,
    ) -> Result<(), WorkspaceError>
    where
        F: FnMut(&str) -> Result<Option<(u64, i128, String)>, WorkspaceError>,
    {
        for (path, snap) in &self.live_entries {
            if snap.head.as_deref() != expected_head {
                return Err(WorkspaceError::StaleFileRead {
                    path: path.clone(),
                    reason: "workspace HEAD changed since read".to_string(),
                });
            }
            let obs = probe(path)?;
            Self::verify_snapshot(
                path,
                snap,
                expected_head,
                obs.as_ref().map(|(sz, mt, sha)| (*sz, *mt, sha.as_str())),
                true,
                "live",
            )?;
        }
        Ok(())
    }

    /// Verify a target mutation path against `shadow_entries` (or `live_entries` when absent).
    /// When `shadow_active` is `true`, `live_entries` hits are probed against the active shadow
    /// (ignoring materialization `mtime_ns` drift) rather than live disk.
    pub fn verify_target<F>(
        &self,
        path: &str,
        expected_head: Option<&str>,
        shadow_active: bool,
        mut probe_target: F,
    ) -> Result<(), WorkspaceError>
    where
        F: FnMut(&str, bool) -> Result<Option<(u64, i128, String)>, WorkspaceError>,
    {
        if let Some(entry) = self.shadow_entries.get(path) {
            if !shadow_active {
                return Err(WorkspaceError::StaleFileRead {
                    path: path.to_string(),
                    reason: "shadow no longer active since read".to_string(),
                });
            }
            match entry {
                Some(snap) => {
                    if snap.head.as_deref() != expected_head {
                        return Err(WorkspaceError::StaleFileRead {
                            path: path.to_string(),
                            reason: "workspace HEAD changed since read".to_string(),
                        });
                    }
                    let obs = probe_target(path, true)?;
                    return Self::verify_snapshot(
                        path,
                        snap,
                        expected_head,
                        obs.as_ref().map(|(sz, mt, sha)| (*sz, *mt, sha.as_str())),
                        true,
                        "shadow",
                    );
                }
                None => {
                    if probe_target(path, true)?.is_some() {
                        return Err(WorkspaceError::StaleFileRead {
                            path: path.to_string(),
                            reason: "shadow file recreated since delete".to_string(),
                        });
                    }
                    return Ok(());
                }
            }
        }
        if let Some(snap) = self.live_entries.get(path) {
            if snap.head.as_deref() != expected_head {
                return Err(WorkspaceError::StaleFileRead {
                    path: path.to_string(),
                    reason: "workspace HEAD changed since read".to_string(),
                });
            }
            let obs = probe_target(path, shadow_active)?;
            return Self::verify_snapshot(
                path,
                snap,
                expected_head,
                obs.as_ref().map(|(sz, mt, sha)| (*sz, *mt, sha.as_str())),
                !shadow_active,
                if shadow_active { "shadow" } else { "live" },
            );
        }
        Ok(())
    }
}

/// Deep module seam separating workspace governance/isolation from engine orchestration.
pub trait Workspace: Send {
    fn state(&self) -> WorkspaceState;
    fn inspection(&self) -> WorkspaceInspection;
    fn execution_mode(&self) -> ExecutionMode;
    fn set_execution_mode(&mut self, mode: ExecutionMode);
    fn actor_sandbox_mode(&self) -> ActorSandboxMode {
        ActorSandboxMode::Confined
    }
    fn set_actor_sandbox_mode(&mut self, _mode: ActorSandboxMode) {}

    /// Open the adapter that serves `tier` for the same root and settings. Needed when switching
    /// to or from `system`, which is a different adapter rather than a setting.
    fn reopen_with_tier(
        &self,
        tier: ActorSandboxMode,
    ) -> Result<Box<dyn Workspace>, WorkspaceError> {
        Err(WorkspaceError::Rejected(format!(
            "this workspace cannot switch to {} access",
            tier.as_str()
        )))
    }

    /// The change behind the latest `approval_required` result of a file tool.
    fn take_change_preview(&mut self) -> Option<ChangePreview> {
        None
    }

    fn active_shadow_id(&self) -> Option<ShadowId>;
    fn dirty_file_count(&self) -> usize;
    fn is_amend_mode(&self) -> bool;

    fn execute_tool(
        &mut self,
        name: &str,
        raw_arguments: &str,
        ctx: &ToolContext<'_>,
    ) -> ToolResult;

    /// A direct probe may need a law preview without creating a proposal or W′.
    fn check_invariants(
        &mut self,
        raw: &str,
        ctx: &ToolContext<'_>,
        _consent: Option<&LawAuthPreview>,
    ) -> Result<ToolResult, WorkspaceError> {
        Ok(self.execute_tool("check_invariants", raw, ctx))
    }

    fn clear_law_authorization(&mut self) {}

    fn rollback_turn(&mut self, turn_id: TurnId) -> Result<(), WorkspaceError>;

    fn stage_governance(
        &mut self,
        kind: GovernanceKind,
    ) -> Result<StageGovernanceOutcome, WorkspaceError>;

    fn authorize_and_stage(
        &mut self,
        approved: bool,
        cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<StagedProposal, WorkspaceError>;

    fn commit_proposal(
        &mut self,
        proposal_id: ProposalId,
        message: &str,
    ) -> Result<CommitOutcome, WorkspaceError>;

    /// Release the staged candidate and remember its exact delta for automatic reviews.
    fn reject_proposal(&mut self, proposal_id: ProposalId) -> Result<(), WorkspaceError>;
    fn discard_proposal(&mut self, proposal_id: ProposalId) -> Result<(), WorkspaceError>;
    fn discard_shadow(&mut self, shadow_id: ShadowId) -> Result<(), WorkspaceError>;

    fn enter_amend_mode(&mut self) -> Result<(), WorkspaceError>;
    fn exit_amend_mode(&mut self) -> Result<(), WorkspaceError>;
    fn stage_amend(&mut self) -> Result<AmendStageOutput, WorkspaceError>;
    fn commit_amend(
        &mut self,
        proposal_id: ProposalId,
        approved: bool,
        message: &str,
        cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<CommitOutcome, WorkspaceError>;

    fn stage_revert(&mut self) -> Result<RevertStageOutput, WorkspaceError>;
    fn commit_revert(
        &mut self,
        expected_head: &str,
        force: bool,
    ) -> Result<RevertCommitOutcome, WorkspaceError>;
}

/// Detect the Law III workspace state at `root` strictly read-only (zero `.lenrek/` or `.len/` created).
pub fn inspect_workspace(root: &Path) -> Result<WorkspaceInspection, WorkspaceError> {
    let canon_root = std::fs::canonicalize(root).map_err(WorkspaceError::from)?;
    let ws_dir = SafeDir::open_root(&canon_root).map_err(map_lenrek_error)?;

    match ws_dir
        .leaf_kind_nofollow(CONFIG_FILE)
        .map_err(map_lenrek_error)?
    {
        None => Ok(WorkspaceInspection {
            state: WorkspaceState::Unmanaged,
            root: canon_root,
            detail: None,
            head_hash: None,
            world_hash: None,
            law_hash: None,
            energy: None,
            chain_len: None,
            active_shadow: None,
        }),
        Some(LeafKind::Symlink | LeafKind::Other) => Ok(WorkspaceInspection {
            state: WorkspaceState::LiveDiverged,
            root: canon_root,
            detail: Some("lenrek.toml must be a regular file".to_string()),
            head_hash: None,
            world_hash: None,
            law_hash: None,
            energy: None,
            chain_len: None,
            active_shadow: None,
        }),
        Some(LeafKind::RegularFile) => {
            match ws_dir
                .leaf_kind_nofollow(STORE_DIR)
                .map_err(map_lenrek_error)?
            {
                None => Ok(WorkspaceInspection {
                    state: WorkspaceState::GovernedUninitialized,
                    root: canon_root,
                    detail: Some(
                        "lenrek.toml is present without .lenrek/; run `lenrek init` to initialize"
                            .to_string(),
                    ),
                    head_hash: None,
                    world_hash: None,
                    law_hash: None,
                    energy: None,
                    chain_len: None,
                    active_shadow: None,
                }),
                Some(_) => match load_verified_snapshot(&canon_root) {
                    Ok((_ws, _objs, _nodes, chain, verified)) => {
                        let base = verified.baseline();
                        Ok(WorkspaceInspection {
                            state: WorkspaceState::Governed,
                            root: canon_root,
                            detail: None,
                            head_hash: Some(base.head().node_hash.clone()),
                            world_hash: Some(base.world_hash().to_string()),
                            law_hash: Some(base.law_hash().to_string()),
                            energy: Some(base.head().after.energy),
                            chain_len: Some(chain.len()),
                            active_shadow: None,
                        })
                    }
                    Err(err) => Ok(WorkspaceInspection {
                        state: WorkspaceState::LiveDiverged,
                        root: canon_root,
                        detail: Some(err.to_string()),
                        head_hash: None,
                        world_hash: None,
                        law_hash: None,
                        energy: None,
                        chain_len: None,
                        active_shadow: None,
                    }),
                },
            }
        }
    }
}

pub fn detect_workspace_state(root: &Path) -> Result<WorkspaceState, WorkspaceError> {
    Ok(inspect_workspace(root)?.state)
}

/// Open the `Workspace` adapter for `root`.
///
/// System access is a request. Inside or below a governed folder it becomes `networked`, and the
/// caller reads the tier in effect from [`Workspace::actor_sandbox_mode`].
pub fn open_workspace(
    root: &Path,
    mut config: WorkspaceConfig,
) -> Result<Box<dyn Workspace>, WorkspaceError> {
    let state = detect_workspace_state(root)?;
    if config.actor_sandbox.mode == ActorSandboxMode::System {
        if state == WorkspaceState::Unmanaged && allows_system_access(root) {
            return Ok(Box::new(SystemWorkspace::open(root, config)?));
        }
        config.actor_sandbox.mode = ActorSandboxMode::Networked;
    }
    match state {
        WorkspaceState::Unmanaged => Ok(Box::new(UnmanagedWorkspace::open(root, config)?)),
        WorkspaceState::Governed
        | WorkspaceState::GovernedUninitialized
        | WorkspaceState::LiveDiverged => Ok(Box::new(GovernedWorkspace::open(root, config)?)),
    }
}

/// Whether neither `root` nor any folder above it is governed.
#[must_use]
pub fn allows_system_access(root: &Path) -> bool {
    std::fs::canonicalize(root).is_ok_and(|root| system::governing_folder(&root).is_none())
}

/// Open `root` with exactly `tier`, or explain why it is unavailable.
pub(crate) fn open_tier(
    root: &Path,
    config: &WorkspaceConfig,
    tier: ActorSandboxMode,
) -> Result<Box<dyn Workspace>, WorkspaceError> {
    let mut config = config.clone();
    config.actor_sandbox.mode = tier;
    let workspace = open_workspace(root, config)?;
    if workspace.actor_sandbox_mode() != tier {
        return Err(WorkspaceError::Rejected(format!(
            "{} access is not available in a folder governed by {CONFIG_FILE}",
            tier.as_str()
        )));
    }
    Ok(workspace)
}

/// Normalize a workspace-relative file path, rejecting traversal, leading/trailing slashes, NUL, and `\`.
pub fn normalize_file_path(raw: &str) -> Result<String, WorkspaceError> {
    let trimmed = raw.strip_prefix("./").unwrap_or(raw);
    if trimmed.is_empty() || trimmed == "." {
        return Err(WorkspaceError::InvalidPath(format!(
            "invalid file path `{raw}`"
        )));
    }
    normalize_rel_path(trimmed).map_err(|e| WorkspaceError::InvalidPath(e.to_string()))
}

/// Normalize a workspace-relative directory path (`""` or `"."` maps to `None` = workspace root).
pub fn normalize_dir_path(raw: &str) -> Result<Option<String>, WorkspaceError> {
    if raw.is_empty() || raw == "." || raw == "./" {
        return Ok(None);
    }
    let trimmed = raw.strip_prefix("./").unwrap_or(raw);
    if trimmed.starts_with('/') {
        return Err(WorkspaceError::InvalidPath(format!(
            "invalid directory path `{raw}`"
        )));
    }
    let trimmed = trimmed.strip_suffix('/').unwrap_or(trimmed);
    if trimmed.is_empty() || trimmed == "." {
        return Ok(None);
    }
    let norm =
        normalize_rel_path(trimmed).map_err(|e| WorkspaceError::InvalidPath(e.to_string()))?;
    Ok(Some(norm))
}

/// Universal write deny-list shared across both Governed and Unmanaged tiers:
/// `.git`, `.git/**`, `.lenrek`, `.lenrek/**` (including nested submodule `.git`/`.lenrek`).
#[must_use]
pub fn is_universally_denied_write_path(rel_path: &str) -> bool {
    rel_path == ".git"
        || matches_prefix(rel_path, ".git")
        || rel_path == STORE_DIR
        || matches_prefix(rel_path, STORE_DIR)
        || rel_path
            .split('/')
            .any(|seg| seg == ".git" || seg == STORE_DIR)
}

pub(crate) fn parse_tool_args(raw_arguments: &str) -> Result<Value, WorkspaceError> {
    if raw_arguments.trim().is_empty() {
        return Ok(Value::Object(Default::default()));
    }
    match serde_json::from_str::<Value>(raw_arguments) {
        Ok(v) if v.is_object() => Ok(v),
        _ => Err(WorkspaceError::InvalidArguments(
            "tool arguments must be a JSON object".to_string(),
        )),
    }
}

pub(crate) fn req_str<'a>(obj: &'a Value, key: &str) -> Result<&'a str, WorkspaceError> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| WorkspaceError::InvalidArguments(format!("missing string `{key}`")))
}

pub(crate) fn opt_str<'a>(obj: &'a Value, key: &str) -> Result<Option<&'a str>, WorkspaceError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(WorkspaceError::InvalidArguments(format!(
            "`{key}` must be a string"
        ))),
    }
}

pub(crate) fn opt_bool(obj: &Value, key: &str) -> Result<Option<bool>, WorkspaceError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(WorkspaceError::InvalidArguments(format!(
            "`{key}` must be a boolean"
        ))),
    }
}

pub(crate) fn opt_u64(obj: &Value, key: &str) -> Result<Option<u64>, WorkspaceError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            WorkspaceError::InvalidArguments(format!("`{key}` must be a non-negative integer"))
        }),
    }
}

pub(crate) fn opt_usize(obj: &Value, key: &str) -> Result<Option<usize>, WorkspaceError> {
    match opt_u64(obj, key)? {
        None => Ok(None),
        Some(n) => usize::try_from(n).map(Some).map_err(|_| {
            WorkspaceError::InvalidArguments(format!("`{key}` must be a non-negative integer"))
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lenrek::kernel::{Metrics, admit_genesis, authorize_law_amend};
    use lenrek::store::{commit_admitted, scan_workspace};
    use tempfile::TempDir;

    fn sample_law_toml() -> &'static str {
        "[law]\nprotect = [\"tests\"]\nignore_names = [\".git\", \"target\"]\n[[invariant]]\nname = \"ok\"\ncmd = [\"true\"]\nweight = 10\n"
    }

    fn init_governed_repo(ws: &Path) {
        std::fs::write(ws.join("lenrek.toml"), sample_law_toml()).unwrap();
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(ws.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
        std::fs::create_dir_all(ws.join("tests")).unwrap();
        std::fs::write(ws.join("tests/t.rs"), "// protected\n").unwrap();
        let (ws_dir, u0, spec) = scan_workspace(ws).unwrap();
        let auth = authorize_law_amend(&spec, true).unwrap();
        let metrics = Metrics {
            energy: 0,
            passed: vec!["ok".to_string()],
        };
        let genesis = admit_genesis(&u0, &auth, metrics, Some("init".to_string())).unwrap();
        commit_admitted(ws, &ws_dir, &genesis, None).unwrap();
    }

    #[test]
    fn state_detector_classifies_all_four_states_without_mutating_disk() {
        let tmp = TempDir::new().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();

        // 1. Unmanaged: no lenrek.toml, never creates .lenrek/ or .len/
        let unmanaged = root.join("unmanaged");
        std::fs::create_dir_all(&unmanaged).unwrap();
        assert_eq!(
            detect_workspace_state(&unmanaged).unwrap(),
            WorkspaceState::Unmanaged
        );
        assert!(!unmanaged.join(".lenrek").exists());
        assert!(!unmanaged.join(".len").exists());

        // 2. GovernedUninitialized: lenrek.toml present, .lenrek absent
        let uninit = root.join("uninit");
        std::fs::create_dir_all(&uninit).unwrap();
        std::fs::write(uninit.join("lenrek.toml"), sample_law_toml()).unwrap();
        assert_eq!(
            detect_workspace_state(&uninit).unwrap(),
            WorkspaceState::GovernedUninitialized
        );
        assert!(!uninit.join(".lenrek").exists());

        // 3. Governed: valid .lenrek chain matching live disk
        let gov = root.join("gov");
        std::fs::create_dir_all(&gov).unwrap();
        init_governed_repo(&gov);
        let insp = inspect_workspace(&gov).unwrap();
        assert_eq!(insp.state, WorkspaceState::Governed);
        assert_eq!(insp.energy, Some(0));
        assert!(insp.head_hash.is_some());

        // 4a. LiveDiverged: live file modified relative to HEAD
        std::fs::write(gov.join("src/lib.rs"), "pub fn v() -> i32 { 2 }\n").unwrap();
        assert_eq!(
            detect_workspace_state(&gov).unwrap(),
            WorkspaceState::LiveDiverged
        );

        // 4b. LiveDiverged: unresolved .lenrek/WAL present (must NOT delete or recover WAL)
        let gov_wal = root.join("gov_wal");
        std::fs::create_dir_all(&gov_wal).unwrap();
        init_governed_repo(&gov_wal);
        std::fs::write(gov_wal.join(".lenrek/WAL"), "{\"corrupt\":").unwrap();
        let wal_insp = inspect_workspace(&gov_wal).unwrap();
        assert_eq!(wal_insp.state, WorkspaceState::LiveDiverged);
        assert!(gov_wal.join(".lenrek/WAL").exists());

        // 5. open_workspace factory returns matching adapter states
        let w_unmanaged = open_workspace(&unmanaged, WorkspaceConfig::default()).unwrap();
        assert_eq!(w_unmanaged.state(), WorkspaceState::Unmanaged);
        let w_uninit = open_workspace(&uninit, WorkspaceConfig::default()).unwrap();
        assert_eq!(w_uninit.state(), WorkspaceState::GovernedUninitialized);
        let w_div = open_workspace(&gov_wal, WorkspaceConfig::default()).unwrap();
        assert_eq!(w_div.state(), WorkspaceState::LiveDiverged);
    }

    #[test]
    fn path_validation_and_universal_write_deny_list() {
        for bad in [
            "",
            ".",
            "./",
            "/",
            "/etc/passwd",
            "../secret",
            "a/../b",
            "a/./b",
            "src/",
            "a\\b",
            "bad\0name",
            "bad\nname",
        ] {
            assert!(
                normalize_file_path(bad).is_err(),
                "expected invalid file path for `{bad}`"
            );
        }
        assert_eq!(normalize_file_path("./src/lib.rs").unwrap(), "src/lib.rs");
        assert_eq!(normalize_dir_path("").unwrap(), None);
        assert_eq!(normalize_dir_path(".").unwrap(), None);
        assert_eq!(normalize_dir_path("./").unwrap(), None);
        assert_eq!(normalize_dir_path("src/").unwrap(), Some("src".to_string()));
        for bad_dir in ["/", ".//", "///", "/etc", "./src/.."] {
            assert!(
                matches!(
                    normalize_dir_path(bad_dir).unwrap_err(),
                    WorkspaceError::InvalidPath(_)
                ),
                "expected invalid dir path for `{bad_dir}`"
            );
        }

        for denied in [
            ".git",
            ".git/HEAD",
            ".git/hooks/pre-commit",
            ".lenrek",
            ".lenrek/HEAD",
            "sub/.git/config",
            "sub/.lenrek/WAL",
        ] {
            assert!(is_universally_denied_write_path(denied));
        }
        assert!(!is_universally_denied_write_path(".gitignore"));
        assert!(!is_universally_denied_write_path("src/lib.rs"));
        assert!(!is_universally_denied_write_path("lenrek.toml"));
    }

    #[test]
    fn in_memory_workspace_enforces_read_set_drift_checkpoints_and_governed_orthogonality() {
        let mut ws = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Ask);
        ws.set_protected_prefixes(["tests".to_string()]);
        ws.seed_live_file("lenrek.toml", sample_law_toml(), false);
        ws.seed_live_file("src/a.rs", "fn a() {}\r\n", false);
        ws.seed_live_file("tests/t.rs", "fn t() {}\n", false);

        // Read src/a.rs -> populates read_set with CRLF metadata
        let r = ws.execute_tool(
            "read_file",
            r#"{"path":"src/a.rs"}"#,
            &ToolContext::default(),
        );
        assert!(r.ok);
        let parsed: Value = serde_json::from_str(&r.output_for_api).unwrap();
        assert_eq!(parsed["line_ending"], "crlf");
        assert!(ws.active_shadow_id().is_none());

        // Concurrent external modification triggers stale_file_read on lazy W' activation
        ws.seed_live_file("src/a.rs", "fn a() { 99 }\r\n", false);
        let stale = ws.execute_tool(
            "write_file",
            r#"{"path":"src/b.rs","content":"new"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!stale.ok);
        assert_eq!(stale.error_code.as_deref(), Some("stale_file_read"));
        assert!(ws.active_shadow_id().is_none());

        // Re-read src/a.rs, then mutate in Turn 1 & Turn 2, and test Turn 2 rollback
        let r2 = ws.execute_tool(
            "read_file",
            r#"{"path":"src/a.rs"}"#,
            &ToolContext::default(),
        );
        assert!(r2.ok);
        let sha_a = serde_json::from_str::<Value>(&r2.output_for_api).unwrap()["sha256"]
            .as_str()
            .unwrap()
            .to_string();

        // Protected path write in WorldStep fails closed
        let prot_err = ws.execute_tool(
            "write_file",
            r#"{"path":"tests/t.rs","content":"tamper"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!prot_err.ok);
        assert_eq!(
            prot_err.error_code.as_deref(),
            Some("law_orthogonality_violation")
        );

        // Turn 1 edit_file preserves CRLF
        let edit_args = serde_json::json!({
            "path": "src/a.rs",
            "expected_sha256": sha_a,
            "edits": [{"old_text": "fn a() { 99 }", "new_text": "fn a() { 100 }"}]
        });
        let t1 = ws.execute_tool(
            "edit_file",
            &edit_args.to_string(),
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(t1.ok);
        assert!(t1.mutation_applied);

        // Turn 2 adds src/c.rs, then rolls back Turn 2 -> Turn 1 edit survives!
        let t2 = ws.execute_tool(
            "write_file",
            r#"{"path":"src/c.rs","content":"temp"}"#,
            &ToolContext {
                turn_id: TurnId::new(2),
                ..Default::default()
            },
        );
        assert!(t2.ok);
        ws.rollback_turn(TurnId::new(2)).unwrap();
        assert!(
            !ws.execute_tool(
                "read_file",
                r#"{"path":"src/c.rs"}"#,
                &ToolContext::default()
            )
            .ok
        );
        let after_rb = ws.execute_tool(
            "read_file",
            r#"{"path":"src/a.rs"}"#,
            &ToolContext::default(),
        );
        let after_json: Value = serde_json::from_str(&after_rb.output_for_api).unwrap();
        assert_eq!(after_json["content"], "fn a() { 100 }\r\n");

        // 2-phase Governance -> Commit -> Revert
        let stage = ws.stage_governance(GovernanceKind::TurnEnd).unwrap();
        assert!(matches!(
            stage,
            StageGovernanceOutcome::LawAuthNeeded { .. }
        ));
        let prop = ws.authorize_and_stage(true, None).unwrap();
        assert!(prop.needs_confirm);
        let committed = ws.commit_proposal(prop.proposal_id, "step 1").unwrap();
        assert!(ws.active_shadow_id().is_none());
        assert_eq!(ws.live_file("src/a.rs").unwrap(), b"fn a() { 100 }\r\n");

        let rev_stage = ws.stage_revert().unwrap();
        assert_eq!(rev_stage.expected_head, committed.head_hash);
        ws.commit_revert(&rev_stage.expected_head, false).unwrap();
        assert_eq!(ws.live_file("src/a.rs").unwrap(), b"fn a() { 99 }\r\n");
    }

    #[test]
    fn in_memory_workspace_aligns_edge_cases_and_shadow_commit_guard() {
        // 1. ExecutionMode::Shadow commit_proposal is rejected
        let mut shadow_ws =
            InMemoryWorkspace::new(WorkspaceState::Unmanaged, ExecutionMode::Shadow);
        shadow_ws.seed_live_file("a.txt", "hello\n", false);
        assert!(
            shadow_ws
                .execute_tool(
                    "write_file",
                    r#"{"path":"a.txt","content":"world\n"}"#,
                    &ToolContext::default()
                )
                .ok
        );
        let StageGovernanceOutcome::ProposalStaged(prop) =
            shadow_ws.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged");
        };
        assert!(prop.dry_run_only);
        assert!(matches!(
            shadow_ws
                .commit_proposal(prop.proposal_id, "nope")
                .unwrap_err(),
            WorkspaceError::Rejected(_)
        ));
        assert_eq!(shadow_ws.live_file("a.txt").unwrap(), b"hello\n");

        // 2. read_file > 128 KiB single line caps output & sets next_start_line/output_truncated
        let mut mem = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Ask);
        let huge = format!("{}\nline2\n", "a".repeat(200 * 1024));
        mem.seed_live_file("huge.txt", huge.as_bytes(), false);
        let rr = mem.execute_tool(
            "read_file",
            r#"{"path":"huge.txt"}"#,
            &ToolContext::default(),
        );
        assert!(rr.ok);
        let rv: Value = serde_json::from_str(&rr.output_for_api).unwrap();
        assert_eq!(rv["lines_returned"], 1);
        assert_eq!(rv["end_line"], 1);
        assert_eq!(rv["next_start_line"], 2);
        assert_eq!(rv["output_truncated"], true);
        assert_eq!(
            rv["content"].as_str().unwrap().len(),
            MAX_READ_FILE_OUTPUT_BYTES
        );
        let max_rr = mem.execute_tool(
            "read_file",
            &json!({"path": "huge.txt", "start_line": usize::MAX}).to_string(),
            &ToolContext::default(),
        );
        assert!(max_rr.ok);
        let max_rv: Value = serde_json::from_str(&max_rr.output_for_api).unwrap();
        assert_eq!(max_rv["lines_returned"], 0);
        assert_eq!(max_rv["has_more"], false);

        // 3. Empty glob pattern returns InvalidGlob; grep includes files_searched & skipped_oversized
        let glob_err = mem.execute_tool("glob", r#"{"pattern":""}"#, &ToolContext::default());
        assert!(!glob_err.ok);
        assert_eq!(glob_err.error_code.as_deref(), Some("invalid_glob"));

        let oversized = "needle\n".repeat(400_000);
        mem.seed_live_file("big.txt", oversized.as_bytes(), false);
        mem.seed_live_file("small.txt", "needle here\n", false);
        let gr = mem.execute_tool("grep", r#"{"query":"needle"}"#, &ToolContext::default());
        assert!(gr.ok);
        let gv: Value = serde_json::from_str(&gr.output_for_api).unwrap();
        assert_eq!(gv["files_searched"], 2);
        assert_eq!(gv["skipped_oversized"], 1);

        // 4. write_file missing file with expected_sha256 returns sha256_mismatch AND does not leak shadow
        let sha_miss = mem.execute_tool(
            "write_file",
            r#"{"path":"missing.txt","content":"x","expected_sha256":"deadbeef"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!sha_miss.ok);
        assert_eq!(sha_miss.error_code.as_deref(), Some("sha256_mismatch"));
        assert!(sha_miss.shadow_id.is_none());
        assert!(mem.active_shadow_id().is_none());
    }

    #[test]
    fn in_memory_read_delete_write_and_tombstone_drift_check() {
        let mut ws = InMemoryWorkspace::new(WorkspaceState::Unmanaged, ExecutionMode::Ask);
        ws.seed_live_file("src/temp.rs", "pub fn old() {}\n", false);
        ws.set_command_handler(|_cmd, shadow| {
            shadow.insert(
                "src/temp.rs".to_string(),
                InMemoryFile {
                    bytes: b"pub fn rogue() {}\n".to_vec(),
                    exec: false,
                    mtime_ns: 999,
                },
            );
            Ok((0, String::new()))
        });

        // 1. Live read_file -> delete_file -> write_file must succeed (no stale_file_read wedge)
        assert!(
            ws.execute_tool(
                "read_file",
                r#"{"path":"src/temp.rs"}"#,
                &ToolContext::default()
            )
            .ok
        );
        let del = ws.execute_tool(
            "delete_file",
            r#"{"path":"src/temp.rs"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(del.ok, "delete_file failed: {}", del.output_for_api);

        let rewrite = ws.execute_tool(
            "write_file",
            r#"{"path":"src/temp.rs","content":"pub fn new_fn() {}\n"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(
            rewrite.ok,
            "write_file after delete_file failed: {}",
            rewrite.output_for_api
        );

        // 2. Delete again, then recreate behind our back via run_command -> write_file must fail with stale_file_read
        assert!(
            ws.execute_tool(
                "delete_file",
                r#"{"path":"src/temp.rs"}"#,
                &ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                }
            )
            .ok
        );
        assert!(
            ws.execute_tool(
                "run_command",
                r#"{"command":"recreate"}"#,
                &ToolContext {
                    turn_id: TurnId::new(1),
                    command_approved: true,
                    ..Default::default()
                }
            )
            .ok
        );
        let stale = ws.execute_tool(
            "write_file",
            r#"{"path":"src/temp.rs","content":"clobber\n"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!stale.ok);
        assert_eq!(stale.error_code.as_deref(), Some("stale_file_read"));

        // Re-reading clears tombstone drift and allows write_file
        assert!(
            ws.execute_tool(
                "read_file",
                r#"{"path":"src/temp.rs"}"#,
                &ToolContext::default()
            )
            .ok
        );
        assert!(
            ws.execute_tool(
                "write_file",
                r#"{"path":"src/temp.rs","content":"pub fn clean() {}\n"}"#,
                &ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                }
            )
            .ok
        );
    }

    #[test]
    fn in_memory_rollback_preserves_shadow_read_set_and_shadow_blocks_commit_amend() {
        // 1. Multi-turn read_file -> Turn 1 edit_file -> Turn 2 write_file -> rollback_turn(2) -> Turn 3 edit_file
        let mut ws = InMemoryWorkspace::new(WorkspaceState::Unmanaged, ExecutionMode::Ask);
        ws.seed_live_file("src/a.rs", "pub fn v() -> i32 { 1 }\n", false);
        assert!(
            ws.execute_tool(
                "read_file",
                r#"{"path":"src/a.rs"}"#,
                &ToolContext::default()
            )
            .ok
        );
        let t1 = ws.execute_tool(
            "edit_file",
            r#"{"path":"src/a.rs","edits":[{"old_text":"{ 1 }","new_text":"{ 2 }"}]}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(t1.ok, "Turn 1 edit failed: {}", t1.output_for_api);

        let t2 = ws.execute_tool(
            "write_file",
            r#"{"path":"src/b.rs","content":"pub fn b() {}\n"}"#,
            &ToolContext {
                turn_id: TurnId::new(2),
                ..Default::default()
            },
        );
        assert!(t2.ok);
        ws.rollback_turn(TurnId::new(2)).unwrap();

        let t3 = ws.execute_tool(
            "edit_file",
            r#"{"path":"src/a.rs","edits":[{"old_text":"{ 2 }","new_text":"{ 3 }"}]}"#,
            &ToolContext {
                turn_id: TurnId::new(3),
                ..Default::default()
            },
        );
        assert!(
            t3.ok,
            "Turn 3 edit_file after rollback_turn(2) failed: {}",
            t3.output_for_api
        );
        let after = ws.execute_tool(
            "read_file",
            r#"{"path":"src/a.rs"}"#,
            &ToolContext::default(),
        );
        let after_v: Value = serde_json::from_str(&after.output_for_api).unwrap();
        assert_eq!(after_v["content"], "pub fn v() -> i32 { 3 }\n");

        // 2. ExecutionMode::Shadow must reject commit_amend without mutating live_files
        let mut gov_shadow =
            InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Shadow);
        gov_shadow.set_protected_prefixes(["tests".to_string()]);
        gov_shadow.seed_live_file("lenrek.toml", sample_law_toml(), false);
        gov_shadow.enter_amend_mode().unwrap();
        let amend_write = gov_shadow.execute_tool(
            "write_file",
            &json!({"path": "lenrek.toml", "content": format!("{}# shadow\n", sample_law_toml())})
                .to_string(),
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(
            amend_write.ok,
            "amend write_file failed: {}",
            amend_write.output_for_api
        );
        let staged = gov_shadow.stage_amend().unwrap();
        let err = gov_shadow
            .commit_amend(staged.proposal_id, true, "shadow amend", None)
            .unwrap_err();
        assert!(
            matches!(err, WorkspaceError::Rejected(_)),
            "expected Rejected in shadow mode, got {err:?}"
        );
        assert_eq!(
            gov_shadow.live_file("lenrek.toml").unwrap(),
            sample_law_toml().as_bytes()
        );
    }

    #[test]
    fn in_memory_shadow_diff_unified_diff_check_invariants_passed_and_timeout_validation() {
        let mut ws = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Auto);
        ws.set_trust_law(true);
        ws.seed_live_file("lenrek.toml", sample_law_toml(), false);
        ws.seed_live_file("src/a.rs", "line1\nline2\n", false);
        ws.set_probe_handler(|_| {
            Ok((
                0,
                vec![
                    ProbeOutcomePreview {
                        name: "ok".to_string(),
                        weight: 10,
                        passed: true,
                        exit_code: 0,
                        tail: String::new(),
                    },
                    ProbeOutcomePreview {
                        name: "warn".to_string(),
                        weight: 0,
                        passed: false,
                        exit_code: 1,
                        tail: "failed".to_string(),
                    },
                ],
            ))
        });

        // No active shadow: shadow_diff includes unified_diff="" and shadow_active=false
        let empty_diff = ws.execute_tool("shadow_diff", "{}", &ToolContext::default());
        assert!(empty_diff.ok);
        let empty_v: Value = serde_json::from_str(&empty_diff.output_for_api).unwrap();
        assert_eq!(empty_v["shadow_active"], false);
        assert_eq!(empty_v["unified_diff"], "");

        // Active shadow edit: shadow_diff includes unified_diff and truncated
        assert!(
            ws.execute_tool(
                "edit_file",
                r#"{"path":"src/a.rs","edits":[{"old_text":"line2","new_text":"line2_updated"}]}"#,
                &ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                }
            )
            .ok
        );
        let active_diff = ws.execute_tool("shadow_diff", "{}", &ToolContext::default());
        assert!(active_diff.ok);
        let diff_v: Value = serde_json::from_str(&active_diff.output_for_api).unwrap();
        assert_eq!(diff_v["shadow_active"], true);
        assert_eq!(diff_v["changed_count"], 1);
        assert_eq!(diff_v["truncated"], false);
        let udiff = diff_v["unified_diff"].as_str().unwrap();
        assert!(udiff.contains("-line2"), "expected -line2 in:\n{udiff}");
        assert!(
            udiff.contains("+line2_updated"),
            "expected +line2_updated in:\n{udiff}"
        );

        // check_invariants includes `passed` array matching passing outcomes
        let inv = ws.execute_tool("check_invariants", "{}", &ToolContext::default());
        assert!(inv.ok);
        let inv_v: Value = serde_json::from_str(&inv.output_for_api).unwrap();
        assert_eq!(inv_v["passed"], json!(["ok"]));

        // Invalid timeout_secs fails with invalid_arguments
        let bad_to = ws.execute_tool(
            "run_command",
            r#"{"command":"true","timeout_secs":"not_a_number"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(!bad_to.ok);
        assert_eq!(bad_to.error_code.as_deref(), Some("invalid_arguments"));

        // Grep with regex=true and invalid regex error
        let re_ok = ws.execute_tool(
            "grep",
            r#"{"query":"line2_\\w+","regex":true}"#,
            &ToolContext::default(),
        );
        assert!(re_ok.ok);
        let re_v: Value = serde_json::from_str(&re_ok.output_for_api).unwrap();
        assert_eq!(re_v["matches"].as_array().unwrap().len(), 1);
        let re_err = ws.execute_tool(
            "grep",
            r#"{"query":"(","regex":true}"#,
            &ToolContext::default(),
        );
        assert!(!re_err.ok);
        assert_eq!(re_err.error_code.as_deref(), Some("invalid_regex"));

        // actor_sandbox_mode getter/setter and run_command cwd validation
        assert_eq!(ws.actor_sandbox_mode(), ActorSandboxMode::Confined);
        ws.set_actor_sandbox_mode(ActorSandboxMode::Networked);
        assert_eq!(ws.actor_sandbox_mode(), ActorSandboxMode::Networked);
        let ok_cwd = ws.execute_tool(
            "run_command",
            r#"{"command":"true","cwd":"src"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(ok_cwd.ok, "valid cwd failed: {}", ok_cwd.output_for_api);
        for bad_cwd in [
            "../escape",
            "/",
            ".//",
            "/tmp",
            "",
            "missing_dir",
            "src/a.rs",
        ] {
            let err_cwd = ws.execute_tool(
                "run_command",
                &json!({"command": "true", "cwd": bad_cwd}).to_string(),
                &ToolContext {
                    turn_id: TurnId::new(1),
                    command_approved: true,
                    ..Default::default()
                },
            );
            assert!(!err_cwd.ok, "expected bad cwd `{bad_cwd}` to fail");
            assert_eq!(err_cwd.error_code.as_deref(), Some("invalid_arguments"));
        }
    }

    #[test]
    fn in_memory_failing_command_handler_rolls_back_new_shadow_and_preserves_existing() {
        let mut ws = InMemoryWorkspace::new(WorkspaceState::Unmanaged, ExecutionMode::Auto);
        ws.seed_live_file("a.txt", "hello\n", false);
        ws.set_command_handler(|_, _| Err("command runner crashed".to_string()));

        // 1. No pre-existing shadow: failure rolls back new shadow cleanly (shadow_active == false)
        let err = ws.execute_tool(
            "run_command",
            r#"{"command":"echo hi"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(!err.ok);
        assert_eq!(err.error_code.as_deref(), Some("sandbox_error"));
        assert!(err.shadow_id.is_none());
        assert!(ws.active_shadow_id().is_none());
        let diff_res = ws.execute_tool("shadow_diff", "{}", &ToolContext::default());
        assert!(diff_res.ok);
        let diff_v: Value = serde_json::from_str(&diff_res.output_for_api).unwrap();
        assert_eq!(diff_v["shadow_active"], false);

        // 2. Existing shadow created in Turn 1: Turn 2 failing command_handler keeps Turn 1 shadow active
        let write_res = ws.execute_tool(
            "write_file",
            r#"{"path":"a.txt","content":"updated\n"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(write_res.ok);
        let sid = ws.active_shadow_id().expect("shadow active");

        let err2 = ws.execute_tool(
            "run_command",
            r#"{"command":"echo hi"}"#,
            &ToolContext {
                turn_id: TurnId::new(2),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(!err2.ok);
        assert_eq!(err2.error_code.as_deref(), Some("sandbox_error"));
        assert_eq!(ws.active_shadow_id(), Some(sid));
        let diff_res2 = ws.execute_tool("shadow_diff", "{}", &ToolContext::default());
        let diff_v2: Value = serde_json::from_str(&diff_res2.output_for_api).unwrap();
        assert_eq!(diff_v2["shadow_active"], true);
    }
}

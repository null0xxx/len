//! Deep actor command execution seam (`ActorCommandRunner`) and 3-tier sandbox policy
//! (`Confined`, `Networked`, `Host`), secret-scrubbed environment construction, workspace-relative
//! `cwd` validation, and crash-safe RAII `RoMountStubGuard` cleanup.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use len_core::ActorSandboxMode;
use lenrek::fs::SafeDir;
use lenrek::kernel::{CONFIG_FILE, LawConfig, STORE_DIR, matches_prefix, normalize_rel_path};
use lenrek::sandbox::{
    CapturedStream, ConfinedOutput, ConfinedSpec, Profile, SandboxExecConfig, new_run_tmp,
    run_confined_captured,
};
use rustix::fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags, fstat, openat2, statat, unlinkat};
use rustix::io::Errno;

use super::tools::{collect_existing_git_paths, open_dir_safe};
use super::{
    SandboxExecPaths, WorkspaceError, is_universally_denied_write_path, map_lenrek_error,
    normalize_dir_path,
};

/// Hard ceiling (seconds) for `run_command` actor execution timeouts (`LAW.md` / `ActorSandboxPolicy`).
pub const ACTOR_MAX_COMMAND_TIMEOUT_CEILING_SECS: u64 = 1800;
/// Default per-config maximum timeout ceiling (seconds) for `run_command`.
pub const DEFAULT_ACTOR_MAX_COMMAND_TIMEOUT_SECS: u64 = 600;

const DENIED_ENV_EXACT: &[&str] = &[
    "LEN_API_KEY",
    "API_KEY",
    "AUTH_TOKEN",
    "ACCESS_TOKEN",
    "ACCESS_KEY",
    "SECRET_KEY",
    "PRIVATE_KEY",
    "PASSWORD",
    "PASSPHRASE",
    "SECRET",
    "TOKEN",
    "CREDENTIAL",
    "CREDENTIALS",
    "PGPASSWORD",
    "MYSQL_PWD",
];

const DENIED_ENV_PREFIXES: &[&str] = &[
    "SECRET_",
    "SECRET_KEY_",
    "API_KEY_",
    "ACCESS_KEY_",
    "ACCESS_TOKEN_",
    "AUTH_TOKEN_",
    "TOKEN_",
    "PASSWORD_",
    "PRIVATE_KEY_",
    "PASSPHRASE_",
    "CREDENTIAL_",
    "CREDENTIALS_",
];

const DENIED_ENV_SUFFIXES: &[&str] = &[
    "_API_KEY",
    "_SECRET",
    "_SECRET_KEY",
    "_PRIVATE_KEY",
    "_ACCESS_KEY",
    "_ACCESS_TOKEN",
    "_AUTH_TOKEN",
    "_TOKEN",
    "_PASSWORD",
    "_PASSPHRASE",
    "_CREDENTIAL",
    "_CREDENTIALS",
];

const DENIED_ENV_INFIXES: &[&str] = &[
    "_SECRET_",
    "_SECRET_KEY_",
    "_API_KEY_",
    "_ACCESS_KEY_",
    "_ACCESS_TOKEN_",
    "_AUTH_TOKEN_",
    "_TOKEN_",
    "_PASSWORD_",
    "_PRIVATE_KEY_",
    "_PASSPHRASE_",
    "_CREDENTIAL_",
    "_CREDENTIALS_",
];

const RESERVED_SANDBOX_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "PWD",
    "CARGO_TARGET_DIR",
    "TERM",
    "LANG",
    "LC_ALL",
    "CARGO_HOME",
    "RUSTUP_HOME",
];

/// Validate that `name` is a strict ASCII POSIX environment variable identifier (`[A-Za-z_][A-Za-z0-9_]*`).
#[must_use]
pub(crate) fn is_valid_posix_env_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && rest.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Returns `true` if `key` can be safely passed to `env -u <key>` without flag injection, `=`, or NUL.
fn is_safe_env_unset_key(key: &str) -> bool {
    !key.is_empty() && !key.starts_with('-') && !key.contains('=') && !key.contains('\0')
}

/// Returns `true` if `key` matches the unbreakable secret environment deny-list (case-insensitive).
#[must_use]
pub(crate) fn is_denied_actor_env_key(key: &str) -> bool {
    let norm: String = key
        .chars()
        .map(|c| match c {
            '-' | '.' | ':' | '/' => '_',
            _ => c.to_ascii_uppercase(),
        })
        .collect();
    DENIED_ENV_EXACT.contains(&norm.as_str())
        || DENIED_ENV_PREFIXES.iter().any(|pre| norm.starts_with(pre))
        || DENIED_ENV_SUFFIXES.iter().any(|suf| norm.ends_with(suf))
        || DENIED_ENV_INFIXES.iter().any(|inf| norm.contains(inf))
}

/// Pure host-side actor sandbox configuration (populated strictly from trusted user config / CLI / TUI).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorSandboxPolicy {
    pub mode: ActorSandboxMode,
    pub read_allow: Vec<PathBuf>,
    pub rw_allow: Vec<PathBuf>,
    pub env_allow: Vec<String>,
    pub ro_workspace_mounts: Vec<String>,
    pub max_command_timeout_secs: u64,
    pub cargo_home: Option<PathBuf>,
}

impl Default for ActorSandboxPolicy {
    fn default() -> Self {
        Self {
            mode: ActorSandboxMode::Confined,
            read_allow: Vec::new(),
            rw_allow: Vec::new(),
            env_allow: Vec::new(),
            ro_workspace_mounts: vec![".git".to_string()],
            max_command_timeout_secs: DEFAULT_ACTOR_MAX_COMMAND_TIMEOUT_SECS,
            cargo_home: None,
        }
    }
}

impl ActorSandboxPolicy {
    /// Clamp configured timeout ceiling into `1..=ACTOR_MAX_COMMAND_TIMEOUT_CEILING_SECS`.
    #[must_use]
    pub fn effective_max_command_timeout_secs(&self) -> u64 {
        self.max_command_timeout_secs
            .clamp(1, ACTOR_MAX_COMMAND_TIMEOUT_CEILING_SECS)
    }

    /// Deduplicated union of `self.read_allow` and `legacy_read_allow`, preserving first-seen order.
    #[must_use]
    pub fn merged_read_allow(&self, legacy_read_allow: &[PathBuf]) -> Vec<PathBuf> {
        let mut merged = Vec::with_capacity(self.read_allow.len() + legacy_read_allow.len());
        for path in self.read_allow.iter().chain(legacy_read_allow.iter()) {
            if !merged.contains(path) {
                merged.push(path.clone());
            }
        }
        merged
    }
}

/// Request handed across the [`ActorCommandRunner`] seam by workspace adapters.
pub struct ActorCommandRequest<'a> {
    pub ws_root: &'a Path,
    pub w_prime: &'a Path,
    pub law: &'a LawConfig,
    pub ro_bind_protected: bool,
    pub policy: &'a ActorSandboxPolicy,
    pub legacy_read_allow: &'a [PathBuf],
    pub legacy_cargo_home: Option<&'a Path>,
    pub exec_paths: &'a SandboxExecPaths,
    pub command: &'a str,
    pub cwd: Option<&'a str>,
    pub timeout_secs: u64,
    pub cancel_fd: Option<BorrowedFd<'a>>,
}

/// Deep module seam isolating `run_command` kernel sandbox execution from workspace state logic.
pub trait ActorCommandRunner: Send + Sync {
    fn run(&self, req: &ActorCommandRequest<'_>) -> Result<ConfinedOutput, WorkspaceError>;
}

/// Production [`ActorCommandRunner`] backed by `lenrek` v0.5.0 (`Profile::Actor` / `Profile::ActorHost`).
#[derive(Debug, Default, Clone, Copy)]
pub struct LenrekActorRunner;

/// Captured invocation details recorded by [`MockActorRunner`] for deterministic unit/integration tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedActorInvocation {
    pub ws_root: PathBuf,
    pub w_prime: PathBuf,
    pub ro_bind_protected: bool,
    pub mode: ActorSandboxMode,
    pub profile: Profile,
    pub actor_allow_network: bool,
    pub read_allow: Vec<PathBuf>,
    pub rw_allow: Vec<PathBuf>,
    pub env_allow: Vec<String>,
    pub ro_workspace_mounts: Vec<String>,
    pub ro_bind_from_live: Vec<String>,
    pub argv: Vec<String>,
    pub command: String,
    pub cwd: Option<String>,
    pub timeout_secs: u64,
    pub has_cancel_fd: bool,
}

type MockActorHandler =
    dyn FnMut(&ActorCommandRequest<'_>) -> Result<ConfinedOutput, WorkspaceError> + Send;

/// Deterministic [`ActorCommandRunner`] adapter for tests that do not require kernel namespaces.
pub struct MockActorRunner {
    recorded: Mutex<Vec<RecordedActorInvocation>>,
    queued: Mutex<VecDeque<Result<ConfinedOutput, WorkspaceError>>>,
    handler: Mutex<Option<Box<MockActorHandler>>>,
}

impl Default for MockActorRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl MockActorRunner {
    /// Create a mock runner returning `exit_code: 0` unless responses or a handler are configured.
    #[must_use]
    pub fn new() -> Self {
        Self {
            recorded: Mutex::new(Vec::new()),
            queued: Mutex::new(VecDeque::new()),
            handler: Mutex::new(None),
        }
    }

    /// Create a mock runner driven by a custom handler closure.
    #[must_use]
    pub fn with_handler<F>(handler: F) -> Self
    where
        F: FnMut(&ActorCommandRequest<'_>) -> Result<ConfinedOutput, WorkspaceError>
            + Send
            + 'static,
    {
        Self {
            recorded: Mutex::new(Vec::new()),
            queued: Mutex::new(VecDeque::new()),
            handler: Mutex::new(Some(Box::new(handler))),
        }
    }

    /// Queue a canned response to be returned by the next [`Self::run`] call.
    pub fn push_response(&self, resp: Result<ConfinedOutput, WorkspaceError>) {
        self.queued
            .lock()
            .expect("lock mock actor response queue")
            .push_back(resp);
    }

    /// Return a snapshot of all recorded invocations in chronological order.
    #[must_use]
    pub fn recorded(&self) -> Vec<RecordedActorInvocation> {
        self.recorded
            .lock()
            .expect("lock mock actor recorded invocations")
            .clone()
    }

    /// Clear previously recorded invocations.
    pub fn clear_recorded(&self) {
        self.recorded
            .lock()
            .expect("lock mock actor recorded invocations")
            .clear();
    }
}

impl ActorCommandRunner for MockActorRunner {
    fn run(&self, req: &ActorCommandRequest<'_>) -> Result<ConfinedOutput, WorkspaceError> {
        let env_snapshot = HostEnvSnapshot::from_process_env();
        let probe_fs = req.ws_root.exists() && req.w_prime.exists();
        let canon_w_live = if probe_fs {
            fs::canonicalize(req.ws_root).map_err(WorkspaceError::from)?
        } else {
            req.ws_root.to_path_buf()
        };
        let plan = plan_actor_execution(
            req,
            ActorPlanTarget {
                canon_w_live,
                run_tmp: Path::new("/mock-run-tmp"),
                sandbox_home: Path::new("/mock-run-tmp/home"),
                probe_fs,
            },
            &env_snapshot,
        )?;

        let ro_bind_from_live = plan.ro_live_paths();
        let invocation = RecordedActorInvocation {
            ws_root: req.ws_root.to_path_buf(),
            w_prime: req.w_prime.to_path_buf(),
            ro_bind_protected: req.ro_bind_protected,
            mode: req.policy.mode,
            profile: plan.profile,
            actor_allow_network: plan.actor_allow_network,
            read_allow: plan.validated_read_allow,
            rw_allow: plan.validated_rw_allow,
            env_allow: req.policy.env_allow.clone(),
            ro_workspace_mounts: req.policy.ro_workspace_mounts.clone(),
            ro_bind_from_live,
            argv: plan.argv,
            command: req.command.to_string(),
            cwd: plan.norm_cwd,
            timeout_secs: plan.clamped_timeout,
            has_cancel_fd: req.cancel_fd.is_some(),
        };
        self.recorded
            .lock()
            .expect("lock mock actor recorded invocations")
            .push(invocation);

        if let Some(queued) = self
            .queued
            .lock()
            .expect("lock mock actor response queue")
            .pop_front()
        {
            return queued;
        }
        if let Some(handler) = self
            .handler
            .lock()
            .expect("lock mock actor handler")
            .as_mut()
        {
            return handler(req);
        }
        Ok(ConfinedOutput {
            exit_code: 0,
            timed_out: false,
            cancelled: false,
            stdout: CapturedStream::default(),
            stderr: CapturedStream::default(),
        })
    }
}

impl ActorCommandRunner for LenrekActorRunner {
    fn run(&self, req: &ActorCommandRequest<'_>) -> Result<ConfinedOutput, WorkspaceError> {
        let canon_w_live = fs::canonicalize(req.ws_root).map_err(WorkspaceError::from)?;
        let run_tmp = new_run_tmp(&canon_w_live).map_err(map_lenrek_error)?;
        let run_tmp_safe = SafeDir::open_root(&run_tmp.path).map_err(map_lenrek_error)?;
        let _home_dir = run_tmp_safe
            .ensure_subdir("home", 0o700)
            .map_err(map_lenrek_error)?;
        let sandbox_home = run_tmp.path.join("home");

        let env_snapshot = HostEnvSnapshot::from_process_env();
        let plan = plan_actor_execution(
            req,
            ActorPlanTarget {
                canon_w_live,
                run_tmp: &run_tmp.path,
                sandbox_home: &sandbox_home,
                probe_fs: true,
            },
            &env_snapshot,
        )?;

        let ro_live = plan.ro_live_paths();
        let _stub_guard = RoMountStubGuard::capture(req.w_prime, &plan.ro_live_entries)?;

        let exec_cfg = SandboxExecConfig {
            exec_arg: req.exec_paths.exec_arg.clone(),
            init_arg: req.exec_paths.init_arg.clone(),
            ro_bind_protected: req.ro_bind_protected,
            actor_read_allow: plan.validated_read_allow,
            actor_allow_network: plan.actor_allow_network,
            actor_rw_allow: plan.validated_rw_allow,
            ro_bind_from_live: ro_live,
        };
        let spec = ConfinedSpec {
            ws_path: &plan.canon_w_live,
            w_prime: req.w_prime,
            run_tmp: &run_tmp.path,
            profile: plan.profile,
            law: &plan.effective_law,
            argv: &plan.argv,
            exec_cfg: &exec_cfg,
            timeout_secs: Some(plan.clamped_timeout),
        };

        match &req.exec_paths.helper_exe {
            None => run_confined_captured(&spec, req.cancel_fd).map_err(map_lenrek_error),
            #[cfg(test)]
            Some(helper) => {
                super::tools::test_helper::run_confined_via_helper(helper, &spec, req.cancel_fd)
            }
            #[cfg(not(test))]
            Some(_) => Err(WorkspaceError::Sandbox(
                "external sandbox helper binary is only supported in unit tests".to_string(),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RoLiveEntry {
    rel: String,
    is_dir: bool,
}

#[derive(Debug, Clone)]
struct ActorExecutionPlan {
    canon_w_live: PathBuf,
    effective_law: LawConfig,
    profile: Profile,
    actor_allow_network: bool,
    validated_read_allow: Vec<PathBuf>,
    validated_rw_allow: Vec<PathBuf>,
    ro_live_entries: Vec<RoLiveEntry>,
    argv: Vec<String>,
    norm_cwd: Option<String>,
    clamped_timeout: u64,
}

impl ActorExecutionPlan {
    fn ro_live_paths(&self) -> Vec<String> {
        self.ro_live_entries.iter().map(|e| e.rel.clone()).collect()
    }
}

struct ActorPlanTarget<'a> {
    canon_w_live: PathBuf,
    run_tmp: &'a Path,
    sandbox_home: &'a Path,
    probe_fs: bool,
}

struct ActorArgvContext<'a> {
    canon_w_live: &'a Path,
    run_tmp: &'a Path,
    sandbox_home: &'a Path,
    validated_read_allow: &'a [PathBuf],
    validated_rw_allow: &'a [PathBuf],
    norm_cwd: Option<&'a str>,
    env: &'a HostEnvSnapshot,
}

#[derive(Debug, Clone, Default)]
struct HostEnvSnapshot {
    home: Option<OsString>,
    cargo_home: Option<OsString>,
    rustup_home: Option<OsString>,
    vars: BTreeMap<String, String>,
    all_key_names: BTreeSet<String>,
}

impl HostEnvSnapshot {
    fn from_process_env() -> Self {
        let mut vars = BTreeMap::new();
        let mut all_key_names = BTreeSet::new();
        for (k, v) in std::env::vars_os() {
            if let Ok(ks) = k.into_string() {
                all_key_names.insert(ks.clone());
                if let Ok(vs) = v.into_string() {
                    vars.insert(ks, vs);
                }
            }
        }
        Self {
            home: std::env::var_os("HOME"),
            cargo_home: std::env::var_os("CARGO_HOME"),
            rustup_home: std::env::var_os("RUSTUP_HOME"),
            vars,
            all_key_names,
        }
    }
}

fn mode_to_profile(mode: ActorSandboxMode) -> Result<(Profile, bool), WorkspaceError> {
    match mode {
        ActorSandboxMode::Confined => Ok((Profile::Actor, false)),
        ActorSandboxMode::Networked => Ok((Profile::Actor, true)),
        ActorSandboxMode::Host => Ok((Profile::ActorHost, false)),
        // Only `SystemWorkspace` serves this tier. A shadow adapter must never honour it.
        ActorSandboxMode::System => Err(WorkspaceError::Sandbox(
            "system access is not available in this workspace".to_string(),
        )),
    }
}

fn resolve_allow_entries(
    req: &ActorCommandRequest<'_>,
    env_home: Option<&OsStr>,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>), WorkspaceError> {
    match req.policy.mode {
        ActorSandboxMode::Confined | ActorSandboxMode::Networked => {
            let merged_read = req.policy.merged_read_allow(req.legacy_read_allow);
            let read =
                validate_and_expand_allow_entries(&merged_read, "actor_read_allow", env_home)?;
            let rw = if req.policy.mode == ActorSandboxMode::Networked {
                validate_and_expand_allow_entries(&req.policy.rw_allow, "actor_rw_allow", env_home)?
            } else {
                Vec::new()
            };
            Ok((read, rw))
        }
        ActorSandboxMode::Host | ActorSandboxMode::System => Ok((Vec::new(), Vec::new())),
    }
}

fn plan_actor_execution(
    req: &ActorCommandRequest<'_>,
    target: ActorPlanTarget<'_>,
    env: &HostEnvSnapshot,
) -> Result<ActorExecutionPlan, WorkspaceError> {
    if req.command.contains('\0') {
        return Err(WorkspaceError::InvalidArguments(
            "command contains NUL byte".to_string(),
        ));
    }
    let clamped_timeout = req
        .timeout_secs
        .clamp(1, req.policy.effective_max_command_timeout_secs());
    let norm_cwd = normalize_actor_cwd(req.cwd)?;
    let (profile, actor_allow_network) = mode_to_profile(req.policy.mode)?;
    let (validated_read_allow, validated_rw_allow) =
        resolve_allow_entries(req, env.home.as_deref())?;

    let mut effective_law = req.law.clone();
    let ro_live_entries = if target.probe_fs {
        validate_actor_cwd_in_w_prime(req.w_prime, norm_cwd.as_deref())?;
        if req.ro_bind_protected {
            for git_rel in collect_existing_git_paths(req.w_prime) {
                if !effective_law.protect.iter().any(|p| p == &git_rel) {
                    effective_law.protect.push(git_rel);
                }
            }
        }
        resolve_ro_bind_from_live(
            &target.canon_w_live,
            req.w_prime,
            &effective_law,
            &req.policy.ro_workspace_mounts,
        )?
    } else {
        Vec::new()
    };

    let argv = build_actor_argv_with_env(
        req,
        &ActorArgvContext {
            canon_w_live: &target.canon_w_live,
            run_tmp: target.run_tmp,
            sandbox_home: target.sandbox_home,
            validated_read_allow: &validated_read_allow,
            validated_rw_allow: &validated_rw_allow,
            norm_cwd: norm_cwd.as_deref(),
            env,
        },
    )?;

    Ok(ActorExecutionPlan {
        canon_w_live: target.canon_w_live,
        effective_law,
        profile,
        actor_allow_network,
        validated_read_allow,
        validated_rw_allow,
        ro_live_entries,
        argv,
        norm_cwd,
        clamped_timeout,
    })
}

/// Normalize an optional `cwd` tool argument for `run_command`.
pub(crate) fn normalize_actor_cwd(raw: Option<&str>) -> Result<Option<String>, WorkspaceError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    if s.trim().is_empty() {
        return Err(WorkspaceError::InvalidArguments(
            "cwd must not be empty".to_string(),
        ));
    }
    let norm =
        normalize_dir_path(s).map_err(|e| WorkspaceError::InvalidArguments(e.to_string()))?;
    if let Some(ref rel) = norm
        && is_universally_denied_write_path(rel)
    {
        return Err(WorkspaceError::Rejected(format!(
            "cwd `{rel}` lies inside a universally denied path"
        )));
    }
    Ok(norm)
}

/// Verify via FD-pinned `SafeDir` (`BENEATH | NO_SYMLINKS | NO_XDEV`) that `norm_cwd` is an
/// existing non-symlink directory inside `w_prime`.
fn validate_actor_cwd_in_w_prime(
    w_prime: &Path,
    norm_cwd: Option<&str>,
) -> Result<(), WorkspaceError> {
    let w_prime_dir = SafeDir::open_root(w_prime).map_err(map_lenrek_error)?;
    let Some(rel) = norm_cwd else {
        return Ok(());
    };
    open_dir_safe(&w_prime_dir, Some(rel)).map_err(|err| match err {
        WorkspaceError::SymlinkRefused(_) | WorkspaceError::CrossDevice(_) => {
            WorkspaceError::Rejected(format!("cwd `{rel}` refused: {err}"))
        }
        WorkspaceError::NotFound(_) | WorkspaceError::InvalidPath(_) => {
            WorkspaceError::InvalidArguments(format!(
                "cwd `{rel}` must be an existing directory inside workspace: {err}"
            ))
        }
        other => other,
    })?;
    Ok(())
}

fn path_has_parent_or_nul(p: &Path) -> bool {
    p.as_os_str().as_bytes().contains(&b'\0')
        || p.components().any(|c| matches!(c, Component::ParentDir))
}

fn is_blank_allow(s: &str) -> bool {
    s.chars()
        .all(|c| c.is_whitespace() || matches!(c, '\u{001c}'..='\u{001f}'))
}

fn validate_allow_suffix(rest: &str, kind: &str, raw: &str) -> Result<(), WorkspaceError> {
    if rest.is_empty() {
        return Err(WorkspaceError::InvalidPath(format!(
            "invalid {kind} path `{raw}`: empty path suffix"
        )));
    }
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(WorkspaceError::InvalidPath(format!(
                "invalid {kind} path `{raw}`: must not contain empty, `.`, or `..` segments"
            )));
        }
    }
    Ok(())
}

fn validate_home_dir(env_home: Option<&OsStr>) -> Result<PathBuf, &'static str> {
    let Some(h) = env_home else {
        return Err("HOME is not set");
    };
    let bytes = h.as_bytes();
    if bytes.is_empty() || !bytes.starts_with(b"/") || bytes.contains(&b'\0') {
        return Err("HOME must be a NUL-free absolute path");
    }
    let home_path = PathBuf::from(h);
    if path_has_parent_or_nul(&home_path) {
        return Err("HOME must not contain `..` or NUL");
    }
    if bytes.iter().all(|&b| b == b'/') {
        return Err("HOME must not be `/`");
    }
    Ok(home_path)
}

fn resolve_home_dir(
    env_home: Option<&OsStr>,
    kind: &str,
    raw: &str,
) -> Result<PathBuf, WorkspaceError> {
    validate_home_dir(env_home).map_err(|reason| {
        WorkspaceError::InvalidPath(format!("cannot resolve {kind} path `{raw}`: {reason}"))
    })
}

enum AllowEntryKind<'a> {
    HomeRelative(&'a str),
    Absolute,
}

fn validate_allow_entry_lexical<'a>(
    entry: &'a Path,
    kind: &str,
) -> Result<AllowEntryKind<'a>, WorkspaceError> {
    if path_has_parent_or_nul(entry) {
        return Err(WorkspaceError::InvalidPath(format!(
            "{kind} entry `{}` contains forbidden `..` or NUL",
            entry.display()
        )));
    }
    let Some(raw) = entry.to_str() else {
        return Err(WorkspaceError::InvalidPath(format!(
            "non-UTF-8 path in {kind}"
        )));
    };
    if raw.contains('\0') || is_blank_allow(raw) {
        return Err(WorkspaceError::InvalidPath(format!(
            "invalid {kind} path `{raw}`: must be non-blank and NUL-free"
        )));
    }
    if raw == "~" || raw == "~/" {
        return Err(WorkspaceError::InvalidPath(format!(
            "invalid {kind} path `{raw}`: bare `~` or `~/` is forbidden"
        )));
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        if rest.is_empty() || rest.starts_with('/') {
            return Err(WorkspaceError::InvalidPath(format!(
                "invalid {kind} path `{raw}`: invalid `~/` subpath"
            )));
        }
        let trimmed = rest.strip_suffix('/').unwrap_or(rest);
        validate_allow_suffix(trimmed, kind, raw)?;
        Ok(AllowEntryKind::HomeRelative(rest))
    } else if let Some(rest) = raw.strip_prefix('/') {
        let trimmed = rest.strip_suffix('/').unwrap_or(rest);
        if trimmed.is_empty() {
            return Err(WorkspaceError::InvalidPath(format!(
                "invalid {kind} path `{raw}`: blanket root `/` is forbidden"
            )));
        }
        validate_allow_suffix(trimmed, kind, raw)?;
        Ok(AllowEntryKind::Absolute)
    } else {
        Err(WorkspaceError::InvalidPath(format!(
            "{kind} entry `{raw}` must be an absolute path or `~/...`"
        )))
    }
}

/// Shared strict lexical validation for `actor_read_allow`, `sandbox.read_allow`, and `sandbox.rw_allow`.
pub(crate) fn validate_actor_allow_entry(entry: &Path) -> Result<(), String> {
    validate_allow_entry_lexical(entry, "allow")
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Shared strict lexical validation and `~/` expansion for `actor_read_allow`,
/// `sandbox.read_allow`, and `sandbox.rw_allow`.
pub(crate) fn expand_actor_allow_entry(
    entry: &Path,
    home: Option<&OsStr>,
) -> Result<PathBuf, String> {
    expand_allow_entry_inner(entry, "allow", home).map_err(|e| e.to_string())
}

fn expand_allow_entry_inner(
    entry: &Path,
    kind: &str,
    env_home: Option<&OsStr>,
) -> Result<PathBuf, WorkspaceError> {
    let expanded = match validate_allow_entry_lexical(entry, kind)? {
        AllowEntryKind::HomeRelative(rest) => {
            let home = resolve_home_dir(env_home, kind, entry.to_str().unwrap_or_default())?;
            home.join(rest)
        }
        AllowEntryKind::Absolute => entry.to_path_buf(),
    };
    if path_has_parent_or_nul(&expanded) {
        return Err(WorkspaceError::InvalidPath(format!(
            "expanded {kind} entry `{}` contains forbidden `..` or NUL",
            expanded.display()
        )));
    }
    Ok(expanded)
}

fn has_curdir_or_trailing_slash(p: &Path) -> bool {
    let bytes = p.as_os_str().as_bytes();
    bytes.ends_with(b"/")
        || bytes.split(|&b| b == b'/').any(|seg| seg == b".")
        || p.components().any(|c| matches!(c, Component::CurDir))
}

/// Validate and expand `read_allow` / `rw_allow` entries matching `lenrek`'s strict rules
/// (absolute or `~/...`, no blank/NUL/relative/`.`/`..`, no bare `~` or `/`).
fn validate_and_expand_allow_entries(
    entries: &[PathBuf],
    kind: &str,
    env_home: Option<&OsStr>,
) -> Result<Vec<PathBuf>, WorkspaceError> {
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        out.push(expand_allow_entry_inner(entry, kind, env_home)?);
    }
    Ok(out)
}

/// Resolve an optional toolchain home directory (`CARGO_HOME` / `RUSTUP_HOME`) strictly inside
/// already-validated/expanded absolute paths in `allowed_dirs`.
fn resolve_allowed_toolchain_home_from_env(
    explicit: Option<&Path>,
    allowed_dirs: &[PathBuf],
    env_override: Option<&OsStr>,
    env_home: Option<&OsStr>,
    default_dot_dir: &str,
) -> Option<PathBuf> {
    let candidate = if let Some(p) = explicit {
        if !p.is_absolute() || path_has_parent_or_nul(p) || has_curdir_or_trailing_slash(p) {
            return None;
        }
        p.to_path_buf()
    } else if let Some(raw) = env_override.filter(|v| !v.is_empty()) {
        let p = PathBuf::from(raw);
        if !p.is_absolute() || path_has_parent_or_nul(&p) || has_curdir_or_trailing_slash(&p) {
            return None;
        }
        p
    } else {
        validate_home_dir(env_home).ok()?.join(default_dot_dir)
    };

    if has_curdir_or_trailing_slash(&candidate) {
        return None;
    }

    // Must exist on host as a real non-symlink directory.
    let meta = fs::symlink_metadata(&candidate).ok()?;
    if !meta.file_type().is_dir() {
        return None;
    }
    let canon_cand = fs::canonicalize(&candidate).ok()?;

    for allow in allowed_dirs {
        if !allow.is_absolute() || path_has_parent_or_nul(allow) {
            continue;
        }
        let Ok(canon_exp) = fs::canonicalize(allow) else {
            continue;
        };
        if canon_cand == canon_exp || canon_cand.starts_with(&canon_exp) {
            return Some(canon_cand);
        }
    }
    None
}

fn path_to_utf8<'a>(path: &'a Path, label: &str) -> Result<&'a str, WorkspaceError> {
    let s = path
        .to_str()
        .ok_or_else(|| WorkspaceError::InvalidPath(format!("non-UTF-8 {label}")))?;
    if s.contains('\0') {
        return Err(WorkspaceError::InvalidPath(format!(
            "{label} contains NUL byte"
        )));
    }
    Ok(s)
}

fn push_shell_command(argv: &mut Vec<String>, norm_cwd: Option<&str>, command: &str) {
    argv.push("/bin/sh".to_string());
    argv.push("-c".to_string());
    if let Some(rel) = norm_cwd {
        argv.push(
            "cd -- \"./$1\" && PWD=\"$(pwd)\" && export PWD && exec /bin/sh -c \"$2\"".to_string(),
        );
        argv.push("_".to_string());
        argv.push(rel.to_string());
        argv.push(command.to_string());
    } else {
        argv.push(command.to_string());
    }
}

fn build_actor_argv_with_env(
    req: &ActorCommandRequest<'_>,
    ctx: &ActorArgvContext<'_>,
) -> Result<Vec<String>, WorkspaceError> {
    let mode = req.policy.mode;
    let effective_pwd = match ctx.norm_cwd {
        Some(rel) => ctx.canon_w_live.join(rel),
        None => ctx.canon_w_live.to_path_buf(),
    };
    let effective_pwd_str = path_to_utf8(&effective_pwd, "effective PWD")?;

    if mode == ActorSandboxMode::Host {
        let mut unset_keys = BTreeSet::new();
        unset_keys.insert("LEN_API_KEY".to_string());
        for key in &ctx.env.all_key_names {
            if is_safe_env_unset_key(key) && is_denied_actor_env_key(key) {
                unset_keys.insert(key.clone());
            }
        }
        let mut argv = Vec::with_capacity(1 + unset_keys.len() * 2 + 7);
        argv.push("env".to_string());
        for key in unset_keys {
            argv.push("-u".to_string());
            argv.push(key);
        }
        argv.push(format!("PWD={effective_pwd_str}"));
        push_shell_command(&mut argv, ctx.norm_cwd, req.command);
        return Ok(argv);
    }

    let canon_w_live_str = path_to_utf8(ctx.canon_w_live, "workspace root")?;
    let sandbox_home_str = path_to_utf8(ctx.sandbox_home, "sandbox home")?;
    let run_tmp_str = path_to_utf8(ctx.run_tmp, "run_tmp")?;
    let cargo_target_dir = ctx.canon_w_live.join("target");
    let cargo_target_str = path_to_utf8(&cargo_target_dir, "CARGO_TARGET_DIR")?;

    let host_path = ctx
        .env
        .vars
        .get("PATH")
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .cloned()
        .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".to_string());

    let mut argv = vec![
        "env".to_string(),
        "-i".to_string(),
        format!("PATH={host_path}"),
        format!("HOME={sandbox_home_str}"),
        format!("TMPDIR={run_tmp_str}"),
        format!("PWD={canon_w_live_str}"),
        format!("CARGO_TARGET_DIR={cargo_target_str}"),
    ];

    for var in ["TERM", "LANG", "LC_ALL"] {
        if let Some(val) = ctx.env.vars.get(var)
            && !val.is_empty()
            && !val.contains('\0')
        {
            argv.push(format!("{var}={val}"));
        }
    }

    let mut coverage_dirs = ctx.validated_read_allow.to_vec();
    if mode == ActorSandboxMode::Networked {
        coverage_dirs.extend(ctx.validated_rw_allow.iter().cloned());
    }

    let explicit_cargo_home = req.policy.cargo_home.as_deref().or(req.legacy_cargo_home);
    if let Some(ch) = resolve_allowed_toolchain_home_from_env(
        explicit_cargo_home,
        &coverage_dirs,
        ctx.env.cargo_home.as_deref(),
        ctx.env.home.as_deref(),
        ".cargo",
    ) {
        argv.push(format!("CARGO_HOME={}", path_to_utf8(&ch, "CARGO_HOME")?));
    }

    if let Some(rh) = resolve_allowed_toolchain_home_from_env(
        None,
        &coverage_dirs,
        ctx.env.rustup_home.as_deref(),
        ctx.env.home.as_deref(),
        ".rustup",
    ) {
        argv.push(format!("RUSTUP_HOME={}", path_to_utf8(&rh, "RUSTUP_HOME")?));
    }

    let mut exported = BTreeSet::new();
    for key in &req.policy.env_allow {
        if !is_valid_posix_env_name(key)
            || is_denied_actor_env_key(key)
            || RESERVED_SANDBOX_ENV_KEYS.contains(&key.as_str())
        {
            continue;
        }
        if !exported.insert(key.as_str()) {
            continue;
        }
        if let Some(val) = ctx.env.vars.get(key)
            && !val.contains('\0')
        {
            argv.push(format!("{key}={val}"));
        }
    }

    push_shell_command(&mut argv, ctx.norm_cwd, req.command);
    Ok(argv)
}

fn map_ro_live_errno(e: Errno, rel: &str) -> WorkspaceError {
    match e {
        Errno::LOOP => WorkspaceError::SymlinkRefused(rel.to_string()),
        Errno::XDEV => WorkspaceError::CrossDevice(rel.to_string()),
        other => WorkspaceError::Io(format!("ro_workspace_mounts `{rel}`: {other}")),
    }
}

fn path_exists_in_w_prime(w_prime_dir: &SafeDir, rel: &str) -> Result<bool, WorkspaceError> {
    let mut cur = w_prime_dir.dup_fd().map_err(map_lenrek_error)?;
    let mut segs = rel.split('/').peekable();
    while let Some(seg) = segs.next() {
        let is_last = segs.peek().is_none();
        match statat(&cur, seg, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                let ft = FileType::from_raw_mode(st.st_mode as _);
                if ft == FileType::Symlink {
                    return Err(WorkspaceError::SymlinkRefused(rel.to_string()));
                }
                if st.st_dev != w_prime_dir.root_dev {
                    return Err(WorkspaceError::CrossDevice(rel.to_string()));
                }
                if is_last {
                    return Ok(true);
                }
                if ft != FileType::Directory {
                    return Err(WorkspaceError::InvalidPath(format!(
                        "non-directory parent `{seg}` in shadow for ro_workspace_mounts `{rel}`"
                    )));
                }
                cur = openat2(
                    &cur,
                    seg,
                    OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                    ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
                )
                .map_err(|e| map_ro_live_errno(e, rel))?;
            }
            Err(Errno::NOENT) => return Ok(false),
            Err(e) => return Err(map_ro_live_errno(e, rel)),
        }
    }
    Ok(false)
}

fn resolve_ro_bind_from_live(
    canon_w_live: &Path,
    w_prime: &Path,
    effective_law: &LawConfig,
    configured_mounts: &[String],
) -> Result<Vec<RoLiveEntry>, WorkspaceError> {
    if configured_mounts.is_empty() {
        return Ok(Vec::new());
    }

    let mut normalized_protect = Vec::with_capacity(effective_law.protect.len());
    for prot in &effective_law.protect {
        if let Ok(norm) = normalize_rel_path(prot) {
            normalized_protect.push(norm);
        }
    }

    let live_dir = SafeDir::open_root(canon_w_live).map_err(map_lenrek_error)?;
    let w_prime_dir = SafeDir::open_root(w_prime).map_err(map_lenrek_error)?;

    let mut candidates: BTreeMap<String, bool> = BTreeMap::new();
    for raw in configured_mounts {
        let rel =
            normalize_rel_path(raw).map_err(|e| WorkspaceError::InvalidPath(e.to_string()))?;
        if rel.split('/').any(|seg| seg == STORE_DIR) || matches_prefix(&rel, CONFIG_FILE) {
            continue;
        }
        if normalized_protect
            .iter()
            .any(|prot| matches_prefix(&rel, prot) || matches_prefix(prot, &rel))
        {
            continue;
        }

        let live_fd = match openat2(
            &live_dir.fd,
            rel.as_str(),
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT | Errno::NOTDIR) => continue,
            Err(e) => return Err(map_ro_live_errno(e, &rel)),
        };
        let live_st = fstat(&live_fd).map_err(|e| WorkspaceError::Io(e.to_string()))?;
        if live_st.st_dev != live_dir.root_dev {
            return Err(WorkspaceError::CrossDevice(rel));
        }
        let is_dir = match FileType::from_raw_mode(live_st.st_mode as _) {
            FileType::Directory => true,
            FileType::RegularFile => false,
            FileType::Symlink => return Err(WorkspaceError::SymlinkRefused(rel)),
            _ => {
                return Err(WorkspaceError::InvalidPath(format!(
                    "unsupported file type in ro_workspace_mounts `{rel}`"
                )));
            }
        };

        if path_exists_in_w_prime(&w_prime_dir, &rel)? {
            continue;
        }

        candidates.insert(rel, is_dir);
    }

    // Deduplicate overlapping ancestors identically to `lenrek::sandbox::deduplicate_rel_paths`.
    let mut minimal: Vec<RoLiveEntry> = Vec::with_capacity(candidates.len());
    for (rel, is_dir) in candidates {
        if minimal.iter().any(|anc| matches_prefix(&rel, &anc.rel)) {
            continue;
        }
        minimal.push(RoLiveEntry { rel, is_dir });
    }
    Ok(minimal)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StubTarget {
    rel: String,
    is_dir: bool,
    depth: usize,
}

/// RAII guard that removes ONLY newly created empty RO mountpoint stubs (and newly created empty
/// intermediate parent directories) inside `W'` before `clean_denied_paths_in_shadow` runs.
struct RoMountStubGuard {
    w_prime_dir: SafeDir,
    targets: Vec<StubTarget>,
}

impl RoMountStubGuard {
    fn capture(w_prime: &Path, ro_live: &[RoLiveEntry]) -> Result<Self, WorkspaceError> {
        let w_prime_dir = SafeDir::open_root(w_prime).map_err(map_lenrek_error)?;
        if ro_live.is_empty() {
            return Ok(Self {
                w_prime_dir,
                targets: Vec::new(),
            });
        }

        let mut absent: BTreeMap<String, bool> = BTreeMap::new();
        for entry in ro_live {
            let mut cur_fd = Some(w_prime_dir.dup_fd().map_err(map_lenrek_error)?);
            let mut prefix = String::new();
            let parts: Vec<&str> = entry.rel.split('/').collect();
            for (idx, seg) in parts.iter().enumerate() {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                let is_last = idx + 1 == parts.len();
                let target_is_dir = if is_last { entry.is_dir } else { true };

                if let Some(ref fd) = cur_fd {
                    match statat(fd, *seg, AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(st) => {
                            let ft = FileType::from_raw_mode(st.st_mode as _);
                            if !is_last && ft == FileType::Directory {
                                cur_fd = openat2(
                                    fd,
                                    *seg,
                                    OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                                    Mode::empty(),
                                    ResolveFlags::BENEATH
                                        | ResolveFlags::NO_SYMLINKS
                                        | ResolveFlags::NO_XDEV,
                                )
                                .ok();
                            } else {
                                cur_fd = None;
                            }
                            continue;
                        }
                        Err(Errno::NOENT) => {
                            cur_fd = None;
                        }
                        Err(_) => {
                            cur_fd = None;
                            continue;
                        }
                    }
                }
                absent.entry(prefix.clone()).or_insert(target_is_dir);
            }
        }

        let mut targets: Vec<StubTarget> = absent
            .into_iter()
            .map(|(rel, is_dir)| {
                let depth = rel.bytes().filter(|&b| b == b'/').count();
                StubTarget { rel, is_dir, depth }
            })
            .collect();
        // Clean deepest paths before their parent directories.
        targets.sort_by(|a, b| b.depth.cmp(&a.depth).then_with(|| b.rel.cmp(&a.rel)));

        Ok(Self {
            w_prime_dir,
            targets,
        })
    }
}

impl Drop for RoMountStubGuard {
    fn drop(&mut self) {
        for target in &self.targets {
            let (parent_dir, leaf) = match target.rel.rsplit_once('/') {
                Some((parent, leaf)) => match open_dir_safe(&self.w_prime_dir, Some(parent)) {
                    Ok(dir) => (Some(dir), leaf),
                    Err(_) => continue,
                },
                None => (None, target.rel.as_str()),
            };
            let parent_fd = parent_dir
                .as_ref()
                .map_or(&self.w_prime_dir.fd, |dir| &dir.fd);
            let Ok(st) = statat(parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) else {
                continue;
            };
            if st.st_dev != self.w_prime_dir.root_dev {
                continue;
            }
            match FileType::from_raw_mode(st.st_mode as _) {
                FileType::Directory if target.is_dir => {
                    let _ = unlinkat(parent_fd, leaf, AtFlags::REMOVEDIR);
                }
                FileType::RegularFile if !target.is_dir && st.st_size == 0 => {
                    let _ = unlinkat(parent_fd, leaf, AtFlags::empty());
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::os::unix::fs::symlink;
    use std::process::Command;
    use tempfile::TempDir;

    use super::super::tools::clean_denied_paths_in_shadow;

    const KERNEL_DONE: &str = "LEN_KERNEL_CHILD_COMPLETE";
    const KERNEL_SKIP: &str = "SKIPPING kernel actor: helper or sandbox unavailable";

    fn kernel_required() -> bool {
        std::env::var_os("LENREK_REQUIRED").as_deref() == Some(std::ffi::OsStr::new("1"))
    }

    fn kernel_helper() -> PathBuf {
        let path = std::env::var_os("LENREK_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|| "lenrek".into());
        if kernel_required() {
            use std::os::unix::fs::MetadataExt;
            let uid = rustix::process::getuid().as_raw();
            assert!(
                path.is_absolute()
                    && path.canonicalize().is_ok_and(|p| p == path)
                    && path.symlink_metadata().is_ok_and(|m| {
                        m.is_file() && m.uid() == uid && m.mode() & 0o6522 == 0o500
                    })
                    && path
                        .parent()
                        .and_then(|p| p.metadata().ok())
                        .is_some_and(|m| m.uid() == uid && m.mode() & 0o777 == 0o700),
                "kernel actor requires a trusted LENREK_BIN in a private directory"
            );
        }
        path
    }

    fn kernel_completed(success: bool, stderr: &str) -> bool {
        success && stderr.lines().filter(|line| *line == KERNEL_DONE).count() == 1
    }

    #[test]
    fn kernel_child_requires_success_and_exact_completion() {
        assert!(!kernel_completed(true, "running 0 tests"));
        assert!(!kernel_completed(false, KERNEL_DONE));
        assert!(!kernel_completed(true, KERNEL_SKIP));
        assert!(!kernel_completed(true, "missing LEN_KERNEL_CHILD_COMPLETE"));
        assert!(kernel_completed(true, KERNEL_DONE));
    }

    fn kernel_sandbox_ready() -> bool {
        let tmp = crate::private_tempdir();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws = root.join("ws");
        let wp = root.join("wp");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&wp).unwrap();
        let policy = ActorSandboxPolicy::default();
        let exec_paths = SandboxExecPaths {
            helper_exe: Some(kernel_helper()),
            exec_arg: "__exec".to_string(),
            init_arg: "__exec-init".to_string(),
        };
        let law = LawConfig::default();
        LenrekActorRunner
            .run(&ActorCommandRequest {
                ws_root: &ws,
                w_prime: &wp,
                law: &law,
                ro_bind_protected: false,
                policy: &policy,
                legacy_read_allow: &[],
                legacy_cargo_home: None,
                exec_paths: &exec_paths,
                command: "true",
                cwd: None,
                timeout_secs: 15,
                cancel_fd: None,
            })
            .is_ok_and(|out| out.exit_code == 0 && !out.timed_out && !out.cancelled)
    }

    #[test]
    fn secret_deny_list_and_policy_helpers() {
        for denied in [
            // Exact
            "LEN_API_KEY",
            "len_api_key",
            "Len_Api_Key",
            "API_KEY",
            "ACCESS_KEY",
            "SECRET_KEY",
            "AUTH_TOKEN",
            "ACCESS_TOKEN",
            "PRIVATE_KEY",
            "PASSWORD",
            "PASSPHRASE",
            "SECRET",
            "TOKEN",
            "CREDENTIAL",
            "CREDENTIALS",
            "PGPASSWORD",
            "pgpassword",
            "MYSQL_PWD",
            "mysql_pwd",
            // Suffixes
            "CUSTOM_API_KEY",
            "SERVICE_SECRET",
            "SERVICE_SECRET_KEY",
            "SSH_PRIVATE_KEY",
            "GIT_TOKEN",
            "DB_PASSWORD",
            "SIGNING_PASSPHRASE",
            "MY_ACCESS_KEY",
            "MY_SECRET_ACCESS_KEY",
            "SERVICE_CREDENTIAL",
            "SERVICE_CREDENTIALS",
            // Underscore-delimited prefixes
            "SECRET_VALUE",
            "SECRET_KEY_ID",
            "API_KEY_PROD",
            "ACCESS_KEY_ID",
            "ACCESS_KEY_PROD",
            "ACCESS_TOKEN_V2",
            "AUTH_TOKEN_READ",
            "TOKEN_RO",
            "PASSWORD_HASH",
            "PRIVATE_KEY_PEM",
            "PASSPHRASE_FILE",
            "CREDENTIAL_ID",
            "CREDENTIALS_JSON",
            // Underscore-delimited infixes
            "MY_SECRET_VALUE",
            "MY_SECRET_KEY_ID",
            "MY_API_KEY_PROD",
            "SERVICE_ACCESS_KEY_ID",
            "S3_ACCESS_KEY_RO",
            "SERVICE_ACCESS_TOKEN_V2",
            "SERVICE_AUTH_TOKEN_READ",
            "MY_TOKEN_RO",
            "DB_PASSWORD_HASH",
            "SSH_PRIVATE_KEY_PATH",
            "GPG_PASSPHRASE_FD",
            "APP_CREDENTIAL_ID",
            "APP_CREDENTIALS_PATH",
            "ORG_SECRET_ACCESS_KEY",
            // Non-POSIX secret key shapes
            "my-api_key",
            "my-api-key",
            "foo.token",
            "api-key.prod",
            "svc.secret.ro",
        ] {
            assert!(
                is_denied_actor_env_key(denied),
                "expected `{denied}` to be denied"
            );
        }

        for allowed in [
            "PATH",
            "HOME",
            "RUSTFLAGS",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "RUST_LOG",
            "CC",
            "PKG_CONFIG_PATH",
            "VIRTUAL_ENV",
            "NODE_ENV",
            "TERM",
            "LANG",
            "LEN_CONFIG",
            "TOKENIZER",
            "SECRETARY",
            "MY_PUBLIC_KEY",
        ] {
            assert!(
                !is_denied_actor_env_key(allowed),
                "expected `{allowed}` to be allowed"
            );
        }

        assert!(is_valid_posix_env_name("LEN_TEST_1"));
        assert!(is_valid_posix_env_name("_PRIVATE"));
        assert!(!is_valid_posix_env_name(""));
        assert!(!is_valid_posix_env_name("1BAD"));
        assert!(!is_valid_posix_env_name("A=B"));
        assert!(!is_valid_posix_env_name("A\0B"));

        assert!(is_safe_env_unset_key("LEN_API_KEY"));
        assert!(is_safe_env_unset_key("my-api_key"));
        assert!(is_safe_env_unset_key("foo.token"));
        assert!(!is_safe_env_unset_key(""));
        assert!(!is_safe_env_unset_key("-u"));
        assert!(!is_safe_env_unset_key("-SECRET_KEY"));
        assert!(!is_safe_env_unset_key("BAD=SECRET"));
        assert!(!is_safe_env_unset_key("BAD\0SECRET"));

        let default_policy = ActorSandboxPolicy::default();
        assert_eq!(default_policy.mode, ActorSandboxMode::Confined);
        assert_eq!(default_policy.ro_workspace_mounts, vec![".git"]);
        assert_eq!(default_policy.effective_max_command_timeout_secs(), 600);

        let clamped_low = ActorSandboxPolicy {
            max_command_timeout_secs: 0,
            ..Default::default()
        };
        assert_eq!(clamped_low.effective_max_command_timeout_secs(), 1);
        let clamped_high = ActorSandboxPolicy {
            max_command_timeout_secs: 9999,
            ..Default::default()
        };
        assert_eq!(
            clamped_high.effective_max_command_timeout_secs(),
            ACTOR_MAX_COMMAND_TIMEOUT_CEILING_SECS
        );

        let union = ActorSandboxPolicy {
            read_allow: vec![PathBuf::from("/opt/a"), PathBuf::from("/opt/b")],
            ..Default::default()
        }
        .merged_read_allow(&[PathBuf::from("/opt/b"), PathBuf::from("/opt/c")]);
        assert_eq!(
            union,
            vec![
                PathBuf::from("/opt/a"),
                PathBuf::from("/opt/b"),
                PathBuf::from("/opt/c"),
            ]
        );
    }

    #[test]
    fn mock_runner_records_all_three_tiers_and_env_scrubbing() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws = root.join("ws");
        let wp = root.join("wp");
        let read_dir = root.join("ro_tools");
        let rw_dir = root.join("rw_cache");
        fs::create_dir_all(ws.join(".git")).unwrap();
        fs::create_dir_all(wp.join("crates/app")).unwrap();
        fs::create_dir_all(&read_dir).unwrap();
        fs::create_dir_all(&rw_dir).unwrap();

        let law = LawConfig::default();
        let exec_paths = SandboxExecPaths::default();

        for (mode, expected_profile, expected_net) in [
            (ActorSandboxMode::Confined, Profile::Actor, false),
            (ActorSandboxMode::Networked, Profile::Actor, true),
            (ActorSandboxMode::Host, Profile::ActorHost, false),
        ] {
            let runner = MockActorRunner::new();
            let policy = ActorSandboxPolicy {
                mode,
                read_allow: vec![read_dir.clone()],
                rw_allow: vec![rw_dir.clone()],
                env_allow: vec!["LEN_API_KEY".to_string(), "CUSTOM_TOKEN".to_string()],
                ro_workspace_mounts: vec![".git".to_string()],
                max_command_timeout_secs: 900,
                cargo_home: None,
            };
            let out = runner
                .run(&ActorCommandRequest {
                    ws_root: &ws,
                    w_prime: &wp,
                    law: &law,
                    ro_bind_protected: true,
                    policy: &policy,
                    legacy_read_allow: &[],
                    legacy_cargo_home: None,
                    exec_paths: &exec_paths,
                    command: "pwd",
                    cwd: Some("crates/app"),
                    timeout_secs: 1200,
                    cancel_fd: None,
                })
                .unwrap();
            assert_eq!(out.exit_code, 0);

            let recs = runner.recorded();
            assert_eq!(recs.len(), 1);
            let rec = &recs[0];
            assert_eq!(rec.mode, mode);
            assert_eq!(rec.profile, expected_profile);
            assert_eq!(rec.actor_allow_network, expected_net);
            assert_eq!(rec.cwd.as_deref(), Some("crates/app"));
            assert_eq!(rec.timeout_secs, 900);
            assert_eq!(rec.ro_bind_from_live, vec![".git"]);
            assert!(!rec.argv.iter().any(|a| a.starts_with("LEN_API_KEY=")));
            assert!(!rec.argv.iter().any(|a| a.starts_with("CUSTOM_TOKEN=")));
            if mode == ActorSandboxMode::Host {
                assert!(rec.argv.windows(2).any(|w| w == ["-u", "LEN_API_KEY"]));
                assert!(rec.rw_allow.is_empty());
                assert!(rec.read_allow.is_empty());
            } else {
                assert_eq!(rec.argv[..2], ["env", "-i"]);
                assert_eq!(rec.read_allow, vec![read_dir.clone()]);
                if mode == ActorSandboxMode::Networked {
                    assert_eq!(rec.rw_allow, vec![rw_dir.clone()]);
                } else {
                    assert!(rec.rw_allow.is_empty());
                }
            }
        }

        // Synthetic non-existent paths still share pure planning (allow validation, cwd, timeout, argv)
        let synthetic_runner = MockActorRunner::new();
        let synthetic_policy = ActorSandboxPolicy {
            mode: ActorSandboxMode::Networked,
            read_allow: vec![read_dir.clone()],
            rw_allow: vec![rw_dir.clone()],
            max_command_timeout_secs: 60,
            ..Default::default()
        };
        let syn_ws = root.join("missing_ws");
        let syn_wp = root.join("missing_wp");
        let syn_out = synthetic_runner
            .run(&ActorCommandRequest {
                ws_root: &syn_ws,
                w_prime: &syn_wp,
                law: &law,
                ro_bind_protected: false,
                policy: &synthetic_policy,
                legacy_read_allow: &[],
                legacy_cargo_home: None,
                exec_paths: &exec_paths,
                command: "true",
                cwd: Some("./sub/"),
                timeout_secs: 999,
                cancel_fd: None,
            })
            .unwrap();
        assert_eq!(syn_out.exit_code, 0);
        let syn_recs = synthetic_runner.recorded();
        assert_eq!(syn_recs.len(), 1);
        assert_eq!(syn_recs[0].read_allow, vec![read_dir]);
        assert_eq!(syn_recs[0].rw_allow, vec![rw_dir]);
        assert_eq!(syn_recs[0].cwd.as_deref(), Some("sub"));
        assert_eq!(syn_recs[0].timeout_secs, 60);
        assert!(syn_recs[0].ro_bind_from_live.is_empty());
    }

    #[test]
    fn env_building_scrubs_secrets_and_auto_exports_allowed_cargo_and_rustup() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws = root.join("ws");
        let home = root.join("home");
        let cargo_dir = home.join(".cargo");
        let rustup_dir = home.join(".rustup");
        let custom_cargo = root.join("custom_cargo");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&cargo_dir).unwrap();
        fs::create_dir_all(&rustup_dir).unwrap();
        fs::create_dir_all(&custom_cargo).unwrap();

        let mut vars = BTreeMap::new();
        vars.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        vars.insert("TERM".to_string(), "xterm-256color".to_string());
        vars.insert("LANG".to_string(), "C.UTF-8".to_string());
        vars.insert("RUSTFLAGS".to_string(), "-C debuginfo=0".to_string());
        vars.insert("VIRTUAL_ENV".to_string(), "/opt/venv".to_string());
        vars.insert("NODE_ENV".to_string(), "test".to_string());
        vars.insert(
            "PKG_CONFIG_PATH".to_string(),
            "/usr/lib/pkgconfig".to_string(),
        );
        vars.insert("CC".to_string(), "cc".to_string());
        vars.insert("LEN_API_KEY".to_string(), "top-secret-api-key".to_string());
        vars.insert("MY_SERVICE_TOKEN".to_string(), "secret-token".to_string());
        vars.insert("PGPASSWORD".to_string(), "pg-pass".to_string());
        vars.insert("MYSQL_PWD".to_string(), "mysql-pass".to_string());
        vars.insert("API_KEY_PROD".to_string(), "prod-api-key".to_string());
        vars.insert("SVC_TOKEN_RO".to_string(), "ro-token".to_string());
        vars.insert(
            "MY_SECRET_ACCESS_KEY".to_string(),
            "secret-access".to_string(),
        );
        vars.insert("APP_CREDENTIALS".to_string(), "app-creds".to_string());
        vars.insert("BENIGN_BUILD_FLAG".to_string(), "fast".to_string());

        let mut all_keys: BTreeSet<String> = vars.keys().cloned().collect();
        all_keys.insert("LOWER_api_key".to_string());
        all_keys.insert("my-api_key".to_string());
        all_keys.insert("foo.token".to_string());
        all_keys.insert("BAD=NAME".to_string());
        all_keys.insert("BAD=TOKEN".to_string());
        all_keys.insert("-SECRET".to_string());

        let env = HostEnvSnapshot {
            home: Some(home.as_os_str().to_os_string()),
            cargo_home: None,
            rustup_home: None,
            vars,
            all_key_names: all_keys,
        };

        let run_tmp = root.join("run_tmp");
        let sandbox_home = run_tmp.join("home");
        let law = LawConfig::default();
        let exec_paths = SandboxExecPaths::default();

        let build_argv =
            |policy: &ActorSandboxPolicy, read_allow: &[PathBuf], rw_allow: &[PathBuf]| {
                let req = ActorCommandRequest {
                    ws_root: &ws,
                    w_prime: &ws,
                    law: &law,
                    ro_bind_protected: false,
                    policy,
                    legacy_read_allow: &[],
                    legacy_cargo_home: None,
                    exec_paths: &exec_paths,
                    command: "env",
                    cwd: None,
                    timeout_secs: 60,
                    cancel_fd: None,
                };
                let ctx = ActorArgvContext {
                    canon_w_live: &ws,
                    run_tmp: &run_tmp,
                    sandbox_home: &sandbox_home,
                    validated_read_allow: read_allow,
                    validated_rw_allow: rw_allow,
                    norm_cwd: None,
                    env: &env,
                };
                build_actor_argv_with_env(&req, &ctx).unwrap()
            };

        // 1. Confined without allowlist: CARGO_HOME / RUSTUP_HOME omitted; secrets blocked in env_allow
        let policy_empty = ActorSandboxPolicy {
            mode: ActorSandboxMode::Confined,
            env_allow: vec![
                "LEN_API_KEY".to_string(),
                "MY_SERVICE_TOKEN".to_string(),
                "PGPASSWORD".to_string(),
                "MYSQL_PWD".to_string(),
                "API_KEY_PROD".to_string(),
                "SVC_TOKEN_RO".to_string(),
                "MY_SECRET_ACCESS_KEY".to_string(),
                "APP_CREDENTIALS".to_string(),
                "HOME".to_string(),
                "RUSTFLAGS".to_string(),
                "VIRTUAL_ENV".to_string(),
                "NODE_ENV".to_string(),
                "PKG_CONFIG_PATH".to_string(),
                "CC".to_string(),
                "BENIGN_BUILD_FLAG".to_string(),
            ],
            ..Default::default()
        };
        let argv1 = build_argv(&policy_empty, &[], &[]);
        assert!(!argv1.iter().any(|a| a.starts_with("CARGO_HOME=")));
        assert!(!argv1.iter().any(|a| a.starts_with("RUSTUP_HOME=")));
        for leaked_val in [
            "top-secret-api-key",
            "secret-token",
            "pg-pass",
            "mysql-pass",
            "prod-api-key",
            "ro-token",
            "secret-access",
            "app-creds",
        ] {
            assert!(
                !argv1.iter().any(|a| a.contains(leaked_val)),
                "secret value `{leaked_val}` leaked into Confined argv"
            );
        }
        assert!(argv1.contains(&"BENIGN_BUILD_FLAG=fast".to_string()));
        assert!(argv1.contains(&"RUSTFLAGS=-C debuginfo=0".to_string()));
        assert!(argv1.contains(&"VIRTUAL_ENV=/opt/venv".to_string()));
        assert!(argv1.contains(&"NODE_ENV=test".to_string()));
        assert!(argv1.contains(&"PKG_CONFIG_PATH=/usr/lib/pkgconfig".to_string()));
        assert!(argv1.contains(&"CC=cc".to_string()));
        assert!(argv1.contains(&format!("HOME={}", sandbox_home.display())));

        // 2. Confined with read_allow = ["~/.cargo", "~/.rustup"] auto-exports both!
        let expanded_ro = validate_and_expand_allow_entries(
            &[PathBuf::from("~/.cargo"), PathBuf::from("~/.rustup")],
            "actor_read_allow",
            env.home.as_deref(),
        )
        .unwrap();
        let argv2 = build_argv(&policy_empty, &expanded_ro, &[]);
        assert!(argv2.contains(&format!("CARGO_HOME={}", cargo_dir.display())));
        assert!(argv2.contains(&format!("RUSTUP_HOME={}", rustup_dir.display())));

        // 3. Confined ignores rw_allow for CARGO_HOME/RUSTUP_HOME, whereas Networked allows it!
        let argv3_confined = build_argv(&policy_empty, &[], &expanded_ro);
        assert!(!argv3_confined.iter().any(|a| a.starts_with("CARGO_HOME=")));
        assert!(!argv3_confined.iter().any(|a| a.starts_with("RUSTUP_HOME=")));

        let policy_net = ActorSandboxPolicy {
            mode: ActorSandboxMode::Networked,
            ..policy_empty.clone()
        };
        let argv3_net = build_argv(&policy_net, &[], &expanded_ro);
        assert!(argv3_net.contains(&format!("CARGO_HOME={}", cargo_dir.display())));
        assert!(argv3_net.contains(&format!("RUSTUP_HOME={}", rustup_dir.display())));

        // 4. Host tier constructs `env -u LEN_API_KEY -u ...` for POSIX and safe non-POSIX secret keys
        let policy_host = ActorSandboxPolicy {
            mode: ActorSandboxMode::Host,
            ..policy_empty
        };
        let argv4_host = build_argv(&policy_host, &[], &[]);
        for expected_unset in [
            "LEN_API_KEY",
            "MY_SERVICE_TOKEN",
            "LOWER_api_key",
            "PGPASSWORD",
            "MYSQL_PWD",
            "API_KEY_PROD",
            "SVC_TOKEN_RO",
            "MY_SECRET_ACCESS_KEY",
            "APP_CREDENTIALS",
            "my-api_key",
            "foo.token",
        ] {
            assert!(
                argv4_host.windows(2).any(|w| w == ["-u", expected_unset]),
                "expected Host mode to emit `-u {expected_unset}` in {argv4_host:?}"
            );
        }
        for must_not_unset in [
            "BAD=NAME",
            "BAD=TOKEN",
            "-SECRET",
            "PATH",
            "TERM",
            "LANG",
            "RUSTFLAGS",
            "VIRTUAL_ENV",
            "NODE_ENV",
            "PKG_CONFIG_PATH",
            "CC",
        ] {
            assert!(
                !argv4_host.windows(2).any(|w| w == ["-u", must_not_unset]),
                "Host mode must not emit `-u {must_not_unset}`"
            );
        }
    }

    #[test]
    fn cargo_home_and_allow_entry_resolution_enforces_expansion_and_escapes() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let allowed_cargo = root.join("allowed/.cargo");
        let secret_ssh = root.join("allowed/.ssh");
        let home_dir = root.join("home_test");
        let home_cargo = home_dir.join(".cargo");
        fs::create_dir_all(&allowed_cargo).unwrap();
        fs::create_dir_all(&secret_ssh).unwrap();
        fs::create_dir_all(&home_cargo).unwrap();
        symlink(&secret_ssh, allowed_cargo.join("escape_link")).unwrap();

        let allow_list = vec![allowed_cargo.clone()];

        // 1. `..` traversal in CARGO_HOME must be rejected
        let traversal = allowed_cargo.join("../.ssh");
        assert_eq!(
            resolve_allowed_toolchain_home_from_env(
                None,
                &allow_list,
                Some(traversal.as_os_str()),
                Some(root.as_os_str()),
                ".cargo",
            ),
            None
        );

        // 2. Symlink escape inside allowed prefix must be rejected after canonicalization
        let sym_escape = allowed_cargo.join("escape_link");
        assert_eq!(
            resolve_allowed_toolchain_home_from_env(
                None,
                &allow_list,
                Some(sym_escape.as_os_str()),
                Some(root.as_os_str()),
                ".cargo",
            ),
            None
        );

        // 3. `..` in allow entry must be rejected
        let bad_allow = vec![allowed_cargo.join("../.ssh")];
        assert_eq!(
            resolve_allowed_toolchain_home_from_env(
                None,
                &bad_allow,
                Some(secret_ssh.as_os_str()),
                Some(root.as_os_str()),
                ".cargo",
            ),
            None
        );

        // 4. Unexpanded `~/...` in allowed_dirs is rejected (requires already-expanded paths)
        assert_eq!(
            resolve_allowed_toolchain_home_from_env(
                None,
                &[PathBuf::from("~/.cargo")],
                None,
                Some(home_dir.as_os_str()),
                ".cargo",
            ),
            None
        );

        // 5. Valid pre-expanded path under allowed prefix succeeds
        assert_eq!(
            resolve_allowed_toolchain_home_from_env(
                None,
                &allow_list,
                Some(allowed_cargo.as_os_str()),
                Some(root.as_os_str()),
                ".cargo",
            ),
            Some(allowed_cargo.clone())
        );

        // 6. Explicit CARGO_HOME with `..` is rejected; valid explicit succeeds
        assert_eq!(
            resolve_allowed_toolchain_home_from_env(
                Some(&traversal),
                &allow_list,
                None,
                Some(root.as_os_str()),
                ".cargo",
            ),
            None
        );
        assert_eq!(
            resolve_allowed_toolchain_home_from_env(
                Some(&allowed_cargo),
                &allow_list,
                None,
                Some(root.as_os_str()),
                ".cargo",
            ),
            Some(allowed_cargo)
        );

        // 7. validate_and_expand_allow_entries expands `~/.cargo/bin` and rejects invalid entries
        let expanded = validate_and_expand_allow_entries(
            &[PathBuf::from("~/.cargo/bin")],
            "actor_read_allow",
            Some(home_dir.as_os_str()),
        )
        .unwrap();
        assert_eq!(expanded, vec![home_dir.join(".cargo/bin")]);
        for bad_entry in ["~/../.ssh", "~", "~/", "/", "relative/dir", "   "] {
            assert!(
                validate_and_expand_allow_entries(
                    &[PathBuf::from(bad_entry)],
                    "actor_read_allow",
                    Some(home_dir.as_os_str()),
                )
                .is_err(),
                "expected `{bad_entry}` to fail validation"
            );
        }
        // Invalid HOME (`///`) is rejected cleanly by shared HOME validator
        assert!(
            validate_and_expand_allow_entries(
                &[PathBuf::from("~/.cargo")],
                "actor_read_allow",
                Some(OsStr::new("///")),
            )
            .is_err()
        );
        assert_eq!(
            resolve_allowed_toolchain_home_from_env(
                None,
                &[home_cargo],
                None,
                Some(OsStr::new("///")),
                ".cargo",
            ),
            None
        );

        // 8. expand_actor_allow_entry validates HOME and allow entries identically
        assert_eq!(
            expand_actor_allow_entry(Path::new("~/.cargo/bin"), Some(home_dir.as_os_str()))
                .unwrap(),
            home_dir.join(".cargo/bin")
        );
        assert_eq!(
            expand_actor_allow_entry(Path::new("/usr/bin"), None).unwrap(),
            PathBuf::from("/usr/bin")
        );
        for bad_home in [
            None,
            Some(""),
            Some("relative/home"),
            Some("/"),
            Some("/home/../evil"),
        ] {
            assert!(
                expand_actor_allow_entry(Path::new("~/.cargo"), bad_home.map(OsStr::new)).is_err(),
                "expected HOME={bad_home:?} to be rejected"
            );
        }
    }

    #[test]
    fn cwd_validation_accepts_relative_and_rejects_traversal_missing_or_symlink() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let w_prime = root.join("w_prime");
        let outside = root.join("outside");
        fs::create_dir_all(w_prime.join("crates/sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(w_prime.join("file.txt"), "hi\n").unwrap();
        symlink(&outside, w_prime.join("link_dir")).unwrap();

        assert_eq!(normalize_actor_cwd(None).unwrap(), None);
        assert_eq!(normalize_actor_cwd(Some(".")).unwrap(), None);
        assert_eq!(normalize_actor_cwd(Some("./")).unwrap(), None);
        assert_eq!(
            normalize_actor_cwd(Some("./crates/sub/")).unwrap(),
            Some("crates/sub".to_string())
        );
        validate_actor_cwd_in_w_prime(&w_prime, None).unwrap();
        validate_actor_cwd_in_w_prime(&w_prime, Some("crates/sub")).unwrap();

        for bad_syntax in [
            "",
            "   ",
            "/",
            ".//",
            "/tmp",
            "../outside",
            "crates/../outside",
            "crates/./sub",
            "crates\\sub",
            "bad\0dir",
            ".git",
            ".lenrek",
        ] {
            let err = normalize_actor_cwd(Some(bad_syntax)).unwrap_err();
            assert!(
                matches!(
                    err,
                    WorkspaceError::InvalidArguments(_) | WorkspaceError::Rejected(_)
                ),
                "expected InvalidArguments or Rejected for `{bad_syntax}`, got {err:?}"
            );
        }

        for bad_fs in ["missing_dir", "file.txt", "link_dir"] {
            let err = validate_actor_cwd_in_w_prime(&w_prime, Some(bad_fs)).unwrap_err();
            assert!(
                matches!(
                    err,
                    WorkspaceError::InvalidArguments(_) | WorkspaceError::Rejected(_)
                ),
                "expected InvalidArguments or Rejected for `{bad_fs}`, got {err:?}"
            );
        }
    }

    #[test]
    fn ro_bind_from_live_skips_protected_store_config_and_existing_entries() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let w_live = root.join("live");
        let w_prime = root.join("prime");
        fs::create_dir_all(w_live.join(".git")).unwrap();
        fs::create_dir_all(w_live.join(".lenrek")).unwrap();
        fs::create_dir_all(w_live.join("tests/nested")).unwrap();
        fs::create_dir_all(w_live.join("node_modules")).unwrap();
        fs::create_dir_all(w_live.join(".venv")).unwrap();
        fs::write(w_live.join("lenrek.toml"), "[law]\n").unwrap();

        // Pre-existing `.venv` in w_prime must be skipped; `.git` & `node_modules` absent in w_prime.
        fs::create_dir_all(w_prime.join(".venv")).unwrap();
        fs::create_dir_all(w_prime.join("tests")).unwrap();

        let law = LawConfig {
            protect: vec!["tests/nested".to_string()],
            ..Default::default()
        };
        let mounts = vec![
            ".git".to_string(),
            ".lenrek".to_string(),
            "lenrek.toml".to_string(),
            "tests".to_string(),
            "tests/nested".to_string(),
            ".venv".to_string(),
            "node_modules".to_string(),
            "absent_on_live".to_string(),
        ];

        let resolved = resolve_ro_bind_from_live(&w_live, &w_prime, &law, &mounts).unwrap();
        assert_eq!(
            resolved,
            vec![
                RoLiveEntry {
                    rel: ".git".to_string(),
                    is_dir: true,
                },
                RoLiveEntry {
                    rel: "node_modules".to_string(),
                    is_dir: true,
                },
            ]
        );
    }

    #[test]
    fn access_key_token_auth_env_keys_scrubbed_in_host_mode_and_filtered_from_env_allow() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws = root.join("ws");
        let run_tmp = root.join("run_tmp");
        let sandbox_home = run_tmp.join("home");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&sandbox_home).unwrap();

        let keys = [
            ("ACCESS_KEY_ID", "val-access-key-id"),
            ("SERVICE_ACCESS_KEY_ID", "val-service-access-key-id"),
            ("ACCESS_KEY_PROD", "val-access-key-prod"),
            ("S3_ACCESS_KEY_RO", "val-s3-access-key-ro"),
            ("ACCESS_TOKEN_V2", "val-access-token-v2"),
            ("AUTH_TOKEN_READ", "val-auth-token-read"),
            ("SERVICE_ACCESS_TOKEN_V2", "val-svc-access-token"),
            ("SERVICE_AUTH_TOKEN_READ", "val-svc-auth-token"),
        ];

        let mut vars = BTreeMap::new();
        vars.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        vars.insert("BENIGN_BUILD_FLAG".to_string(), "1".to_string());
        for (k, v) in keys {
            assert!(
                is_denied_actor_env_key(k),
                "expected `{k}` to be denied by is_denied_actor_env_key"
            );
            vars.insert(k.to_string(), v.to_string());
        }
        let all_key_names: BTreeSet<String> = vars.keys().cloned().collect();
        let env = HostEnvSnapshot {
            home: None,
            cargo_home: None,
            rustup_home: None,
            vars,
            all_key_names,
        };
        let law = LawConfig::default();
        let exec_paths = SandboxExecPaths::default();

        let mut env_allow: Vec<String> = keys.iter().map(|(k, _)| (*k).to_string()).collect();
        env_allow.push("BENIGN_BUILD_FLAG".to_string());

        // 1. Confined filters all credential keys from env_allow while keeping benign flag
        let confined_policy = ActorSandboxPolicy {
            mode: ActorSandboxMode::Confined,
            env_allow: env_allow.clone(),
            ..Default::default()
        };
        let confined_req = ActorCommandRequest {
            ws_root: &ws,
            w_prime: &ws,
            law: &law,
            ro_bind_protected: false,
            policy: &confined_policy,
            legacy_read_allow: &[],
            legacy_cargo_home: None,
            exec_paths: &exec_paths,
            command: "env",
            cwd: None,
            timeout_secs: 60,
            cancel_fd: None,
        };
        let ctx = ActorArgvContext {
            canon_w_live: &ws,
            run_tmp: &run_tmp,
            sandbox_home: &sandbox_home,
            validated_read_allow: &[],
            validated_rw_allow: &[],
            norm_cwd: None,
            env: &env,
        };
        let confined_argv = build_actor_argv_with_env(&confined_req, &ctx).unwrap();
        for (k, v) in keys {
            assert!(
                !confined_argv
                    .iter()
                    .any(|a| a.starts_with(&format!("{k}=")) || a.contains(v)),
                "credential `{k}` leaked into Confined env_allow argv: {confined_argv:?}"
            );
        }
        assert!(confined_argv.contains(&"BENIGN_BUILD_FLAG=1".to_string()));

        // 2. Host mode emits `-u <key>` for every one of the credential keys
        let host_policy = ActorSandboxPolicy {
            mode: ActorSandboxMode::Host,
            env_allow,
            ..Default::default()
        };
        let host_req = ActorCommandRequest {
            policy: &host_policy,
            ..confined_req
        };
        let host_argv = build_actor_argv_with_env(&host_req, &ctx).unwrap();
        for (k, _) in keys {
            assert!(
                host_argv.windows(2).any(|w| w == ["-u", k]),
                "expected Host mode to strip `{k}` via `-u`, got {host_argv:?}"
            );
        }
        assert!(
            !host_argv
                .windows(2)
                .any(|w| w == ["-u", "BENIGN_BUILD_FLAG"])
        );
    }

    #[test]
    fn ro_bind_from_live_skips_nested_store_dir_at_any_depth() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let w_live = root.join("live");
        let w_prime = root.join("prime");
        fs::create_dir_all(w_live.join("sub/.lenrek")).unwrap();
        fs::write(w_live.join("sub/.lenrek/WAL"), "secret\n").unwrap();
        fs::create_dir_all(w_live.join("a/b/.lenrek")).unwrap();
        fs::create_dir_all(w_live.join("sub/cache")).unwrap();
        fs::create_dir_all(&w_prime).unwrap();

        let law = LawConfig::default();
        let mounts = vec![
            "sub/.lenrek".to_string(),
            "sub/.lenrek/WAL".to_string(),
            "a/b/.lenrek".to_string(),
            "sub/cache".to_string(),
        ];

        let resolved = resolve_ro_bind_from_live(&w_live, &w_prime, &law, &mounts).unwrap();
        assert_eq!(
            resolved,
            vec![RoLiveEntry {
                rel: "sub/cache".to_string(),
                is_dir: true,
            }]
        );
    }

    #[test]
    fn toolchain_home_resolves_through_symlinked_ancestor_when_canonical_target_is_allowed() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let real_parent = root.join("real");
        let real_home = real_parent.join("home");
        let real_cargo = real_home.join(".cargo");
        let real_rustup = real_home.join(".rustup");
        let outside_dir = root.join("outside");
        fs::create_dir_all(&real_cargo).unwrap();
        fs::create_dir_all(&real_rustup).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        let link_parent = root.join("link");
        symlink(&real_parent, &link_parent).unwrap();
        let link_home = link_parent.join("home");
        let link_cargo = link_home.join(".cargo");
        let link_rustup = link_home.join(".rustup");
        // Leaf symlink inside allowed directory pointing outside must still be rejected.
        symlink(&outside_dir, real_cargo.join("leaf_escape")).unwrap();

        // 1. Symlinked ancestor candidate (link/home/.cargo) matches canonical `read_allow` (real/home/.cargo)
        let read_allow_real = vec![real_cargo.clone(), real_rustup.clone()];
        assert_eq!(
            resolve_allowed_toolchain_home_from_env(
                None,
                &read_allow_real,
                Some(link_cargo.as_os_str()),
                Some(link_home.as_os_str()),
                ".cargo",
            ),
            Some(real_cargo.clone())
        );
        assert_eq!(
            resolve_allowed_toolchain_home_from_env(
                None,
                &read_allow_real,
                None,
                Some(link_home.as_os_str()),
                ".rustup",
            ),
            Some(real_rustup.clone())
        );

        // 2. Canonical candidate also matches symlinked-ancestor entry in `read_allow`
        let read_allow_link = vec![link_cargo.clone(), link_rustup.clone()];
        assert_eq!(
            resolve_allowed_toolchain_home_from_env(
                None,
                &read_allow_link,
                Some(real_cargo.as_os_str()),
                Some(real_home.as_os_str()),
                ".cargo",
            ),
            Some(real_cargo.clone())
        );

        // 3. Leaf symlink escape is still rejected
        assert_eq!(
            resolve_allowed_toolchain_home_from_env(
                None,
                &read_allow_real,
                Some(link_cargo.join("leaf_escape").as_os_str()),
                Some(link_home.as_os_str()),
                ".cargo",
            ),
            None
        );

        // 4. End-to-end argv construction exports both CARGO_HOME and RUSTUP_HOME through symlinked HOME
        let ws = root.join("ws");
        let run_tmp = root.join("run_tmp");
        let sandbox_home = run_tmp.join("home");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&sandbox_home).unwrap();
        let env = HostEnvSnapshot {
            home: Some(link_home.as_os_str().to_os_string()),
            cargo_home: Some(link_cargo.as_os_str().to_os_string()),
            rustup_home: Some(link_rustup.as_os_str().to_os_string()),
            vars: BTreeMap::new(),
            all_key_names: BTreeSet::new(),
        };
        let policy = ActorSandboxPolicy {
            mode: ActorSandboxMode::Confined,
            read_allow: read_allow_real.clone(),
            ..Default::default()
        };
        let law = LawConfig::default();
        let exec_paths = SandboxExecPaths::default();
        let req = ActorCommandRequest {
            ws_root: &ws,
            w_prime: &ws,
            law: &law,
            ro_bind_protected: false,
            policy: &policy,
            legacy_read_allow: &[],
            legacy_cargo_home: None,
            exec_paths: &exec_paths,
            command: "env",
            cwd: None,
            timeout_secs: 60,
            cancel_fd: None,
        };
        let ctx = ActorArgvContext {
            canon_w_live: &ws,
            run_tmp: &run_tmp,
            sandbox_home: &sandbox_home,
            validated_read_allow: &read_allow_real,
            validated_rw_allow: &[],
            norm_cwd: None,
            env: &env,
        };
        let argv = build_actor_argv_with_env(&req, &ctx).unwrap();
        assert!(argv.contains(&format!("CARGO_HOME={}", real_cargo.display())));
        assert!(argv.contains(&format!("RUSTUP_HOME={}", real_rustup.display())));
    }

    #[test]
    fn ro_mount_stub_guard_cleans_empty_stubs_and_preserves_existing_or_nonempty() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let w_live = root.join("live");
        let w_prime = root.join("prime");
        fs::create_dir_all(w_live.join(".git")).unwrap();
        fs::create_dir_all(w_live.join("nested/cache")).unwrap();
        fs::create_dir_all(w_live.join("nonempty_dir")).unwrap();
        fs::write(w_live.join("worktree_git"), "gitdir: /tmp/git\n").unwrap();
        fs::write(w_live.join("nonempty_file"), "keep\n").unwrap();

        fs::create_dir_all(w_prime.join("preexisting")).unwrap();

        let entries = vec![
            RoLiveEntry {
                rel: ".git".to_string(),
                is_dir: true,
            },
            RoLiveEntry {
                rel: "nested/cache".to_string(),
                is_dir: true,
            },
            RoLiveEntry {
                rel: "worktree_git".to_string(),
                is_dir: false,
            },
            RoLiveEntry {
                rel: "nonempty_file".to_string(),
                is_dir: false,
            },
        ];

        {
            let _guard = RoMountStubGuard::capture(&w_prime, &entries).unwrap();
            // Simulate lenrek stub creation inside w_prime
            fs::create_dir_all(w_prime.join(".git")).unwrap();
            fs::create_dir_all(w_prime.join("nested/cache")).unwrap();
            fs::write(w_prime.join("worktree_git"), "").unwrap();
            fs::write(w_prime.join("nonempty_file"), "non-empty-data").unwrap();
        }

        // Empty stubs and newly created empty parent dir removed; non-empty & preexisting preserved!
        assert!(!w_prime.join(".git").exists());
        assert!(!w_prime.join("nested/cache").exists());
        assert!(!w_prime.join("nested").exists());
        assert!(!w_prime.join("worktree_git").exists());
        assert!(w_prime.join("preexisting").is_dir());
        assert_eq!(
            fs::read_to_string(w_prime.join("nonempty_file")).unwrap(),
            "non-empty-data"
        );

        // clean_denied_paths_in_shadow sees ZERO denied paths after RoMountStubGuard drop!
        let wp_dir = SafeDir::open_root(&w_prime).unwrap();
        let cleaned =
            clean_denied_paths_in_shadow(&wp_dir, &BTreeMap::new(), None, &w_live).unwrap();
        assert!(cleaned.is_empty());
    }

    #[test]
    fn real_kernel_all_three_tiers_ro_git_mounts_cwd_and_secret_scrubbing() {
        const CHILD_ENV_MARKER: &str = "LEN_ACTOR_SUBPROCESS_TEST";
        if std::env::var_os(CHILD_ENV_MARKER).is_none() {
            let exe = std::env::current_exe().unwrap();
            let out = Command::new(exe)
                .args([
                    "--exact",
                    "workspace::actor::tests::real_kernel_all_three_tiers_ro_git_mounts_cwd_and_secret_scrubbing",
                    "--nocapture",
                ])
                .env(CHILD_ENV_MARKER, "1")
                .env("LEN_API_KEY", "secret-host-api-key")
                .env("TEST_CUSTOM_API_KEY", "secret-custom-key")
                .env("PGPASSWORD", "secret-pg-pwd")
                .env("MYSQL_PWD", "secret-mysql-pwd")
                .env("API_KEY_PROD", "secret-prod-api-key")
                .env("MY_SECRET_ACCESS_KEY", "secret-access-val")
                .env("my-api_key", "secret-nonposix-dash")
                .env("foo.token", "secret-nonposix-dot")
                .env("LEN_HOST_BENIGN", "benign-host-value")
                .env("RUSTFLAGS", "-C debuginfo=0")
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !kernel_required()
                && out.status.success()
                && stderr.lines().any(|line| line == KERNEL_SKIP)
            {
                eprintln!("{KERNEL_SKIP}");
                return;
            }
            assert!(
                kernel_completed(out.status.success(), &stderr),
                "kernel actor failed or did not complete: {}\nstdout={}\nstderr={stderr}",
                out.status,
                String::from_utf8_lossy(&out.stdout)
            );
            eprintln!("LEN_EVIDENCE kernel_actor");
            return;
        }

        if !kernel_required() && !kernel_sandbox_ready() {
            eprintln!("{KERNEL_SKIP}");
            return;
        }

        let tmp = crate::private_tempdir();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws = root.join("ws");
        let wp = root.join("wp");
        let rw_host = root.join("rw_host");
        let home_dir = root.join("fake_home");
        let cargo_dir = home_dir.join(".cargo");
        let rustup_dir = home_dir.join(".rustup");
        fs::create_dir_all(ws.join(".git")).unwrap();
        fs::write(ws.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::create_dir_all(ws.join("tests")).unwrap();
        fs::write(ws.join("tests/prot.txt"), "protected\n").unwrap();
        fs::create_dir_all(ws.join("sub")).unwrap();
        fs::write(ws.join("sub/file.txt"), "live\n").unwrap();

        fs::create_dir_all(wp.join("tests")).unwrap();
        fs::write(wp.join("tests/prot.txt"), "protected\n").unwrap();
        fs::create_dir_all(wp.join("sub")).unwrap();
        fs::write(wp.join("sub/file.txt"), "shadow\n").unwrap();

        fs::create_dir_all(&rw_host).unwrap();
        fs::create_dir_all(&cargo_dir).unwrap();
        fs::create_dir_all(&rustup_dir).unwrap();

        let law = LawConfig {
            protect: vec!["tests".to_string()],
            ..Default::default()
        };
        let exec_paths = SandboxExecPaths {
            helper_exe: Some(kernel_helper()),
            exec_arg: "__exec".to_string(),
            init_arg: "__exec-init".to_string(),
        };

        // 1. Confined: cwd works, RO .git from live is readable & unwritable, stub unlinked after exit
        let confined_policy = ActorSandboxPolicy {
            mode: ActorSandboxMode::Confined,
            ro_workspace_mounts: vec![".git".to_string()],
            ..Default::default()
        };
        let out_confined = LenrekActorRunner
            .run(&ActorCommandRequest {
                ws_root: &ws,
                w_prime: &wp,
                law: &law,
                ro_bind_protected: true,
                policy: &confined_policy,
                legacy_read_allow: &[],
                legacy_cargo_home: None,
                exec_paths: &exec_paths,
                command: "pwd && cat ../.git/HEAD && cat file.txt && printenv LEN_API_KEY || true",
                cwd: Some("sub"),
                timeout_secs: 30,
                cancel_fd: None,
            })
            .unwrap();
        assert_eq!(out_confined.exit_code, 0);
        let confined_stdout = out_confined.stdout.to_lossy_string();
        assert!(confined_stdout.contains(&ws.join("sub").display().to_string()));
        assert!(confined_stdout.contains("ref: refs/heads/main"));
        assert!(confined_stdout.contains("shadow"));
        assert!(!confined_stdout.contains("secret-host-api-key"));
        assert!(
            !wp.join(".git").exists(),
            "RO .git stub must be removed from W' after exit"
        );

        // Worktree regular-file `.git` RO mount & cleanup
        let wt_ws = root.join("wt_ws");
        let wt_wp = root.join("wt_wp");
        fs::create_dir_all(&wt_ws).unwrap();
        fs::create_dir_all(&wt_wp).unwrap();
        fs::write(wt_ws.join(".git"), "gitdir: /tmp/worktrees/wt\n").unwrap();
        let out_wt = LenrekActorRunner
            .run(&ActorCommandRequest {
                ws_root: &wt_ws,
                w_prime: &wt_wp,
                law: &LawConfig::default(),
                ro_bind_protected: true,
                policy: &confined_policy,
                legacy_read_allow: &[],
                legacy_cargo_home: None,
                exec_paths: &exec_paths,
                command: "cat .git",
                cwd: None,
                timeout_secs: 30,
                cancel_fd: None,
            })
            .unwrap();
        assert_eq!(out_wt.exit_code, 0);
        assert!(out_wt.stdout.to_lossy_string().contains("gitdir:"));
        assert!(!wt_wp.join(".git").exists());

        // 2. Networked vs Confined TCP check + rw_allow writable + explicit CARGO_HOME + LEN_API_KEY scrubbed
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let connect_snippet = format!(
            "if [ -x /usr/bin/python3 ]; then /usr/bin/python3 -c 'import socket; s=socket.socket(); s.settimeout(2); s.connect((\"127.0.0.1\", {port}))'; elif [ -x /bin/bash ]; then /bin/bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}'; elif [ -x /usr/bin/bash ]; then /usr/bin/bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}'; else exit 99; fi"
        );
        let confined_net_attempt = LenrekActorRunner
            .run(&ActorCommandRequest {
                ws_root: &ws,
                w_prime: &wp,
                law: &law,
                ro_bind_protected: true,
                policy: &confined_policy,
                legacy_read_allow: &[],
                legacy_cargo_home: None,
                exec_paths: &exec_paths,
                command: &connect_snippet,
                cwd: None,
                timeout_secs: 15,
                cancel_fd: None,
            })
            .unwrap();
        assert_ne!(
            confined_net_attempt.exit_code, 0,
            "Confined CLONE_NEWNET must block loopback TCP connect"
        );

        let accept_thread = std::thread::spawn(move || listener.accept().is_ok());
        let net_policy = ActorSandboxPolicy {
            mode: ActorSandboxMode::Networked,
            read_allow: vec![cargo_dir.clone()],
            rw_allow: vec![rw_host.clone()],
            ro_workspace_mounts: vec![".git".to_string()],
            cargo_home: Some(cargo_dir.clone()),
            ..Default::default()
        };
        let net_cmd = format!(
            "echo ok > {}/net.txt && printenv CARGO_HOME && ({connect_snippet}) && (printenv LEN_API_KEY || echo SCRUBBED)",
            rw_host.display()
        );
        let out_net = LenrekActorRunner
            .run(&ActorCommandRequest {
                ws_root: &ws,
                w_prime: &wp,
                law: &law,
                ro_bind_protected: true,
                policy: &net_policy,
                legacy_read_allow: &[],
                legacy_cargo_home: None,
                exec_paths: &exec_paths,
                command: &net_cmd,
                cwd: None,
                timeout_secs: 30,
                cancel_fd: None,
            })
            .unwrap();
        assert_eq!(
            out_net.exit_code,
            0,
            "networked failed: stdout={} stderr={}",
            out_net.stdout.to_lossy_string(),
            out_net.stderr.to_lossy_string()
        );
        assert!(
            accept_thread.join().unwrap(),
            "Networked mode must complete real loopback TCP handshake"
        );
        assert_eq!(fs::read_to_string(rw_host.join("net.txt")).unwrap(), "ok\n");
        let net_stdout = out_net.stdout.to_lossy_string();
        assert!(net_stdout.contains(&cargo_dir.display().to_string()));
        assert!(net_stdout.contains("SCRUBBED"));
        assert!(!wp.join(".git").exists());

        // 3. Host: LEN_API_KEY & TEST_CUSTOM_API_KEY stripped, LEN_HOST_BENIGN kept, W' eclipses live W, .git RO
        let host_policy = ActorSandboxPolicy {
            mode: ActorSandboxMode::Host,
            ro_workspace_mounts: vec![".git".to_string()],
            ..Default::default()
        };
        let out_host = LenrekActorRunner
            .run(&ActorCommandRequest {
                ws_root: &ws,
                w_prime: &wp,
                law: &law,
                ro_bind_protected: true,
                policy: &host_policy,
                legacy_read_allow: &[],
                legacy_cargo_home: None,
                exec_paths: &exec_paths,
                command: "echo host_shadow > sub/from_host.txt && cat sub/file.txt && printenv LEN_HOST_BENIGN && printenv RUSTFLAGS && env && (echo bad > .git/HEAD 2>/dev/null || echo GIT_RO)",
                cwd: None,
                timeout_secs: 30,
                cancel_fd: None,
            })
            .unwrap();
        assert_eq!(
            out_host.exit_code,
            0,
            "host failed: stdout={} stderr={}",
            out_host.stdout.to_lossy_string(),
            out_host.stderr.to_lossy_string()
        );
        let host_out = out_host.stdout.to_lossy_string();
        assert!(host_out.contains("shadow"));
        assert!(host_out.contains("benign-host-value"));
        assert!(host_out.contains("-C debuginfo=0"));
        assert!(host_out.contains("GIT_RO"));
        for leaked in [
            "secret-host-api-key",
            "secret-custom-key",
            "secret-pg-pwd",
            "secret-mysql-pwd",
            "secret-prod-api-key",
            "secret-access-val",
            "secret-nonposix-dash",
            "secret-nonposix-dot",
        ] {
            assert!(
                !host_out.contains(leaked),
                "Host mode leaked secret `{leaked}` in:\n{host_out}"
            );
        }
        assert!(wp.join("sub/from_host.txt").exists());
        assert!(!ws.join("sub/from_host.txt").exists());
        assert!(!wp.join(".git").exists());
        assert_eq!(
            fs::read_to_string(ws.join(".git/HEAD")).unwrap(),
            "ref: refs/heads/main\n"
        );
        eprintln!("{KERNEL_DONE}");
    }

    #[test]
    fn resolve_allowed_toolchain_home_rejects_leaf_symlink_via_trailing_slash_or_curdir() {
        let tmp = tempfile::tempdir().unwrap();
        let allowed = tmp.path().join("allowed");
        let target_dir = tmp.path().join("real_cargo");
        fs::create_dir_all(&allowed).unwrap();
        fs::create_dir_all(&target_dir).unwrap();
        let sym = allowed.join("sym_cargo");
        std::os::unix::fs::symlink(&target_dir, &sym).unwrap();
        let real_subdir = allowed.join("real_sub");
        fs::create_dir_all(&real_subdir).unwrap();

        let allowed_dirs = vec![allowed.clone()];

        // Clean real directory works
        let resolved_real = resolve_allowed_toolchain_home_from_env(
            Some(&real_subdir),
            &allowed_dirs,
            None,
            None,
            ".cargo",
        );
        assert_eq!(resolved_real, Some(fs::canonicalize(&real_subdir).unwrap()));

        // Symlink itself and trailing `/` or `/.` bypass attempts MUST all return None
        let sym_trailing_slash = PathBuf::from(format!("{}/", sym.display()));
        let sym_trailing_dot = PathBuf::from(format!("{}/.", sym.display()));
        let sym_trailing_dot_slash = PathBuf::from(format!("{}/./", sym.display()));
        let real_trailing_slash = PathBuf::from(format!("{}/", real_subdir.display()));
        let real_interior_dot = allowed.join(".").join("real_sub");

        for bad in [
            &sym,
            &sym_trailing_slash,
            &sym_trailing_dot,
            &sym_trailing_dot_slash,
            &real_trailing_slash,
            &real_interior_dot,
        ] {
            assert_eq!(
                resolve_allowed_toolchain_home_from_env(
                    Some(bad),
                    &allowed_dirs,
                    None,
                    None,
                    ".cargo",
                ),
                None,
                "candidate `{}` must be rejected",
                bad.display()
            );
            assert_eq!(
                resolve_allowed_toolchain_home_from_env(
                    None,
                    &allowed_dirs,
                    Some(bad.as_os_str()),
                    None,
                    ".cargo",
                ),
                None,
                "env override `{}` must be rejected",
                bad.display()
            );
        }

        // Shared lexical validator checks
        assert!(validate_actor_allow_entry(Path::new("~/toolchain")).is_ok());
        assert!(validate_actor_allow_entry(Path::new("/opt/toolchain")).is_ok());
        for invalid in [
            "", "   ", ".", "..", "~", "~/", "~//sub", "/", "rel/path", "/a/./b", "/a/../b",
        ] {
            assert!(
                validate_actor_allow_entry(Path::new(invalid)).is_err(),
                "`{invalid}` must be rejected"
            );
        }
    }
}

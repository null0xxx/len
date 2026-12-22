//! Unmanaged tier workspace adapter:
//! - Zero `.lenrek/` or `.len/` dotfiles created inside the user's workspace
//! - Disk-backed `flock`-leased shadows under `$XDG_CACHE_HOME/len/shadows/<ws_id>/`
//!   (primary fallback `$HOME/.cache/len/shadows`, verified owner+`0700` `/var/tmp` fallback,
//!   never `XDG_RUNTIME_DIR`)
//! - External lock/WAL/pre-image CAS under `$XDG_DATA_HOME/len/undo/<ws_id>/`
//!   (primary fallback `$HOME/.local/share/len/undo/<ws_id>/`, verified `/var/tmp` fallback)
//! - `statx(MNT_ID)` `EXDEV`-free atomic apply and all-or-nothing CAS-checked 1-step `/revert`

use std::collections::BTreeMap;
use std::fs;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use len_core::{
    ActorSandboxMode, ExecutionMode, GovernanceKind, ProposalId, ShadowId, TurnId, WorkspaceState,
};
use lenrek::fs::{BlobSource, SafeDir, materialize_tree_nosync};
use lenrek::kernel::{Delta, LawConfig, Tree, diff, is_ignored};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::actor::{ActorCommandRunner, LenrekActorRunner};
use super::storage::{LeasedDirGuard, create_leased_dir, resolve_unmanaged_shadow_ws_dir};
use super::tools::{
    ActorRunTarget, build_actor_command_request, build_unified_diff_preview,
    clean_denied_paths_in_shadow, compute_tree_fingerprint, confined_output_to_tool_result,
    delete_file_safe, edit_file_safe_parsed, format_delta_summary, format_shadow_diff_result,
    glob_safe, grep_safe_with_limit, list_dir_safe_with_limit, no_active_shadow_diff_result,
    parse_edit_args, parse_run_command_preflight, probe_safe_dir_file_meta,
    read_file_safe_with_limit, resolve_run_command_approval_and_timeout,
    restore_tree_from_checkpoint, store_checkpoint_blobs, write_file_safe,
};
use super::undo::{Change, NewContent, UndoJournal};
use super::{
    AmendStageOutput, CommitOutcome, ReadSet, RevertCommitOutcome, RevertStageOutput,
    StageGovernanceOutcome, StagedProposal, ToolContext, ToolResult, Workspace, WorkspaceConfig,
    WorkspaceError, WorkspaceInspection, is_universally_denied_write_path, map_lenrek_error,
    normalize_dir_path, normalize_file_path, opt_str, parse_tool_args, req_str,
};

#[must_use]
pub fn unmanaged_ignore_law() -> LawConfig {
    LawConfig {
        ignore_names: vec![
            ".git".to_string(),
            ".lenrek".to_string(),
            ".venv".to_string(),
            "__pycache__".to_string(),
            "node_modules".to_string(),
            "target".to_string(),
        ],
        ..Default::default()
    }
}

#[must_use]
pub fn workspace_id_for_root(canon_root: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canon_root.as_os_str().as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    hex[..32].to_string()
}

#[derive(Debug, Clone)]
enum TurnCheckpointState {
    NoShadow,
    Snapshot {
        tree: Tree,
        cas: std::sync::Arc<LeasedDirGuard>,
        read_set: ReadSet,
    },
}

struct ActiveShadow {
    // Scoped to one immutable baseline. Delta entries include old/new content
    // hashes, executable bits and symlink targets, independent of preview caps.
    rejected_delta: Option<Delta>,
    id: ShadowId,
    _guard: LeasedDirGuard,
    dir: SafeDir,
    path: PathBuf,
    base_tree: Tree,
    checkpoints: BTreeMap<TurnId, TurnCheckpointState>,
}

struct StagedUnmanagedProposal {
    id: ProposalId,
    delta: Delta,
    u2: Tree,
}

/// Unmanaged workspace adapter (`lenrek.toml` absent; zero `.lenrek/` created).
pub struct UnmanagedWorkspace {
    canon_root: PathBuf,
    ws_id: String,
    config: WorkspaceConfig,
    actor_runner: Arc<dyn ActorCommandRunner>,
    ignore_law: LawConfig,
    read_set: ReadSet,
    active_shadow: Option<ActiveShadow>,
    staged_proposal: Option<StagedUnmanagedProposal>,
    next_shadow_id: u64,
    next_proposal_id: u64,
    journal: UndoJournal,
}

impl UnmanagedWorkspace {
    pub fn open(root: &Path, config: WorkspaceConfig) -> Result<Self, WorkspaceError> {
        Self::open_with_runner(root, config, Arc::new(LenrekActorRunner))
    }

    pub fn open_with_runner(
        root: &Path,
        config: WorkspaceConfig,
        actor_runner: Arc<dyn ActorCommandRunner>,
    ) -> Result<Self, WorkspaceError> {
        let canon_root = fs::canonicalize(root).map_err(WorkspaceError::from)?;
        let _ = SafeDir::open_root(&canon_root).map_err(map_lenrek_error)?;
        let ws_id = workspace_id_for_root(&canon_root);
        let journal = UndoJournal::new(
            &canon_root,
            false,
            ws_id.clone(),
            config.unmanaged_roots.clone(),
            &config.session_id,
            unmanaged_ignore_law(),
        )?;
        Ok(Self {
            canon_root,
            ws_id,
            config,
            actor_runner,
            ignore_law: unmanaged_ignore_law(),
            read_set: ReadSet::new(),
            active_shadow: None,
            staged_proposal: None,
            next_shadow_id: 1,
            next_proposal_id: 1,
            journal,
        })
    }

    #[must_use]
    pub fn workspace_id(&self) -> &str {
        &self.ws_id
    }

    fn open_active_or_live_dir(&self) -> Result<SafeDir, WorkspaceError> {
        match &self.active_shadow {
            Some(sh) => Ok(SafeDir {
                fd: sh.dir.dup_fd().map_err(map_lenrek_error)?,
                root_dev: sh.dir.root_dev,
            }),
            None => SafeDir::open_root(&self.canon_root).map_err(map_lenrek_error),
        }
    }

    fn verify_target_read_drift(&self, rel: &str) -> Result<(), WorkspaceError> {
        self.read_set
            .verify_target(rel, None, self.active_shadow.is_some(), |p, use_shadow| {
                if use_shadow {
                    let sh = self.active_shadow.as_ref().ok_or_else(|| {
                        WorkspaceError::StaleFileRead {
                            path: p.to_string(),
                            reason: "shadow no longer active since read".to_string(),
                        }
                    })?;
                    probe_safe_dir_file_meta(&sh.dir, p)
                } else {
                    let ws_dir = SafeDir::open_root(&self.canon_root).map_err(map_lenrek_error)?;
                    probe_safe_dir_file_meta(&ws_dir, p)
                }
            })
    }

    fn ensure_shadow_and_checkpoint(
        &mut self,
        turn_id: TurnId,
    ) -> Result<ShadowId, WorkspaceError> {
        if let Some(sh) = &mut self.active_shadow {
            if !sh.checkpoints.contains_key(&turn_id) {
                let (cache_ws_dir, cache_ws_path) = resolve_unmanaged_shadow_ws_dir(
                    &self.ws_id,
                    self.config.unmanaged_roots.as_ref(),
                )?;
                let snap_tree = sh
                    .dir
                    .scan_tree(&self.ignore_law)
                    .map_err(map_lenrek_error)?;
                let ckpt_guard =
                    std::sync::Arc::new(create_leased_dir(&cache_ws_dir, &cache_ws_path, "tmp")?);
                let ckpt_dir = SafeDir::open_root(&ckpt_guard.path).map_err(map_lenrek_error)?;
                let d_base = diff(&sh.base_tree, &snap_tree);
                store_checkpoint_blobs(&sh.dir, &ckpt_dir, &d_base)?;
                sh.checkpoints.insert(
                    turn_id,
                    TurnCheckpointState::Snapshot {
                        tree: snap_tree,
                        cas: ckpt_guard,
                        read_set: self.read_set.clone(),
                    },
                );
            }
            return Ok(sh.id);
        }

        // Lazy W' activation: verify read_set drift BEFORE creating shadow.
        if !self.read_set.live_entries().is_empty() {
            let ws_dir = SafeDir::open_root(&self.canon_root).map_err(map_lenrek_error)?;
            verify_live_read_set(&self.read_set, &ws_dir)?;
        }

        let (cache_ws_dir, cache_ws_path) =
            resolve_unmanaged_shadow_ws_dir(&self.ws_id, self.config.unmanaged_roots.as_ref())?;
        if cache_ws_path.starts_with(&self.canon_root)
            || self.canon_root.starts_with(&cache_ws_path)
        {
            return Err(WorkspaceError::UnsafeDirectory(
                "this folder contains Len's own storage, so it cannot be copied into a shadow. \
                 Start Len in a project folder, or use --actor-sandbox system for commands \
                 that act on the live system."
                    .to_string(),
            ));
        }
        let ws_dir = SafeDir::open_root(&self.canon_root).map_err(map_lenrek_error)?;
        let base_tree = ws_dir
            .scan_tree(&self.ignore_law)
            .map_err(map_lenrek_error)?;
        let guard = create_leased_dir(&cache_ws_dir, &cache_ws_path, "work")?;
        let sh_dir = SafeDir::open_root(&guard.path).map_err(map_lenrek_error)?;
        materialize_tree_nosync(&BlobSource::Dir(&ws_dir), &sh_dir, &base_tree, true)
            .map_err(map_lenrek_error)?;
        if sh_dir
            .scan_tree(&self.ignore_law)
            .map_err(map_lenrek_error)?
            != base_tree
        {
            return Err(WorkspaceError::CasConflict(
                "workspace modified concurrently during shadow materialization".to_string(),
            ));
        }

        let sid = ShadowId::new(self.next_shadow_id);
        self.next_shadow_id += 1;
        let mut checkpoints = BTreeMap::new();
        checkpoints.insert(turn_id, TurnCheckpointState::NoShadow);

        let path = guard.path.clone();
        self.active_shadow = Some(ActiveShadow {
            rejected_delta: None,
            id: sid,
            _guard: guard,
            dir: sh_dir,
            path,
            base_tree,
            checkpoints,
        });
        Ok(sid)
    }

    fn verify_write_allowed(&self, rel: &str) -> Result<(), WorkspaceError> {
        if self.config.execution_mode == ExecutionMode::ReadOnly {
            return Err(WorkspaceError::ReadOnlyMode);
        }
        if is_universally_denied_write_path(rel) {
            return Err(WorkspaceError::DeniedPath(rel.to_string()));
        }
        if is_ignored(&self.ignore_law, rel) {
            return Err(WorkspaceError::Rejected(format!(
                "cannot touch ignored path `{rel}`"
            )));
        }
        Ok(())
    }

    fn exec_shadow_diff_impl(&self, args: &Value) -> Result<ToolResult, WorkspaceError> {
        let filter = opt_str(args, "path")?
            .map(normalize_dir_path)
            .transpose()?
            .flatten();
        let Some(sh) = &self.active_shadow else {
            return no_active_shadow_diff_result();
        };

        let u2 = sh
            .dir
            .scan_tree(&self.ignore_law)
            .map_err(map_lenrek_error)?;
        let mut delta = diff(&sh.base_tree, &u2);
        if let Some(ref pref) = filter {
            delta.retain(|d| d.path == *pref || lenrek::kernel::matches_prefix(&d.path, pref));
        }
        let ws_dir = SafeDir::open_root(&self.canon_root).map_err(map_lenrek_error)?;
        format_shadow_diff_result(
            sh.id,
            &delta,
            &BlobSource::Dir(&ws_dir),
            &BlobSource::Dir(&sh.dir),
            None,
            None,
        )
    }

    fn exec_write_file_impl(
        &mut self,
        args: &Value,
        turn_id: TurnId,
    ) -> Result<ToolResult, WorkspaceError> {
        let rel = normalize_file_path(req_str(args, "path")?)?;
        let content = req_str(args, "content")?;
        let expected_sha = opt_str(args, "expected_sha256")?;
        self.verify_write_allowed(&rel)?;
        self.verify_target_read_drift(&rel)?;
        let shadow_was_none = self.active_shadow.is_none();
        let sid = self.ensure_shadow_and_checkpoint(turn_id)?;
        let res = (|| -> Result<ToolResult, WorkspaceError> {
            let sh = self
                .active_shadow
                .as_ref()
                .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;
            let (sha, changed, snap) = write_file_safe(&sh.dir, &rel, content, expected_sha)?;
            self.read_set.record_shadow(rel.clone(), snap);
            let u2 = sh
                .dir
                .scan_tree(&self.ignore_law)
                .map_err(map_lenrek_error)?;
            let fp = compute_tree_fingerprint(&u2);
            let payload = serde_json::to_string(&json!({
                "ok": true,
                "path": rel,
                "sha256": sha,
                "bytes": content.len(),
                "line_ending": len_core::patch::detect_line_ending(content),
                "mutation_applied": changed,
            }))
            .map_err(|e| WorkspaceError::Io(e.to_string()))?;
            Ok(ToolResult::success(
                payload,
                Some(format!("wrote {rel} ({} bytes)", content.len())),
                Some(sid),
                changed,
                Some(fp),
            ))
        })();
        if res.is_err() && shadow_was_none {
            let _ = self.rollback_turn(turn_id);
        }
        res
    }

    fn exec_edit_file_impl(
        &mut self,
        args: &Value,
        turn_id: TurnId,
    ) -> Result<ToolResult, WorkspaceError> {
        let (rel, expected_sha256, edits) = parse_edit_args(args)?;
        self.verify_write_allowed(&rel)?;
        self.verify_target_read_drift(&rel)?;
        let shadow_was_none = self.active_shadow.is_none();
        let sid = self.ensure_shadow_and_checkpoint(turn_id)?;
        let res = (|| -> Result<ToolResult, WorkspaceError> {
            let sh = self
                .active_shadow
                .as_ref()
                .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;
            let (norm, line_ending, hunks, sha, snap) =
                edit_file_safe_parsed(&sh.dir, &rel, expected_sha256, edits)?;
            self.read_set.record_shadow(norm.clone(), snap);
            let u2 = sh
                .dir
                .scan_tree(&self.ignore_law)
                .map_err(map_lenrek_error)?;
            let fp = compute_tree_fingerprint(&u2);
            let payload = serde_json::to_string(&json!({
                "ok": true,
                "path": norm,
                "sha256": sha,
                "line_ending": line_ending,
                "hunks_applied": hunks,
            }))
            .map_err(|e| WorkspaceError::Io(e.to_string()))?;
            Ok(ToolResult::success(
                payload,
                Some(format!("edited {norm} ({hunks} hunks)")),
                Some(sid),
                true,
                Some(fp),
            ))
        })();
        if res.is_err() && shadow_was_none {
            let _ = self.rollback_turn(turn_id);
        }
        res
    }

    fn exec_delete_file_impl(
        &mut self,
        args: &Value,
        turn_id: TurnId,
    ) -> Result<ToolResult, WorkspaceError> {
        let rel = normalize_file_path(req_str(args, "path")?)?;
        self.verify_write_allowed(&rel)?;
        self.verify_target_read_drift(&rel)?;
        let shadow_was_none = self.active_shadow.is_none();
        let sid = self.ensure_shadow_and_checkpoint(turn_id)?;
        let res = (|| -> Result<ToolResult, WorkspaceError> {
            let sh = self
                .active_shadow
                .as_ref()
                .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;
            let norm = delete_file_safe(&sh.dir, &rel)?;
            self.read_set.record_shadow_deleted(&norm);
            let u2 = sh
                .dir
                .scan_tree(&self.ignore_law)
                .map_err(map_lenrek_error)?;
            let fp = compute_tree_fingerprint(&u2);
            let payload = serde_json::to_string(&json!({
                "ok": true,
                "path": norm,
                "deleted": true,
            }))
            .map_err(|e| WorkspaceError::Io(e.to_string()))?;
            Ok(ToolResult::success(
                payload,
                Some(format!("deleted {norm}")),
                Some(sid),
                true,
                Some(fp),
            ))
        })();
        if res.is_err() && shadow_was_none {
            let _ = self.rollback_turn(turn_id);
        }
        res
    }

    fn exec_run_command_impl(
        &mut self,
        args: &Value,
        ctx: &ToolContext<'_>,
    ) -> Result<ToolResult, WorkspaceError> {
        let prepared = parse_run_command_preflight(args, self.config.execution_mode)?;
        let timeout_secs = resolve_run_command_approval_and_timeout(
            args,
            self.config.execution_mode,
            &self.config,
            ctx.command_approved,
        )?;

        let shadow_was_none = self.active_shadow.is_none();
        let sid = self.ensure_shadow_and_checkpoint(ctx.turn_id)?;
        let (w_prime_path, before_tree) = {
            let sh = self
                .active_shadow
                .as_ref()
                .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;
            let t = sh
                .dir
                .scan_tree(&self.ignore_law)
                .map_err(map_lenrek_error)?;
            (sh.path.clone(), t)
        };

        let req = build_actor_command_request(
            ActorRunTarget {
                ws_root: &self.canon_root,
                w_prime: &w_prime_path,
                law: &self.ignore_law,
                ro_bind_protected: true,
            },
            &self.config,
            &prepared,
            timeout_secs,
            ctx.cancel_fd,
        );
        let out = match self.actor_runner.run(&req) {
            Ok(out) => out,
            Err(err) => {
                if shadow_was_none {
                    let _ = self.rollback_turn(ctx.turn_id);
                }
                return Err(err);
            }
        };

        let sh = self
            .active_shadow
            .as_ref()
            .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;
        let denied = clean_denied_paths_in_shadow(&sh.dir, &sh.base_tree, None, &self.canon_root)?;
        if !denied.is_empty() {
            return Err(WorkspaceError::LawOrthogonalityViolation(format!(
                "actor created or modified universally denied path(s) and was cleaned: {}",
                denied.join(", ")
            )));
        }
        let after_tree = sh
            .dir
            .scan_tree(&self.ignore_law)
            .map_err(map_lenrek_error)?;
        let mutation_applied = after_tree != before_tree;
        let fp = compute_tree_fingerprint(&after_tree);
        confined_output_to_tool_result(&out, sid, mutation_applied, fp)
    }
}

impl Workspace for UnmanagedWorkspace {
    fn state(&self) -> WorkspaceState {
        WorkspaceState::Unmanaged
    }

    fn inspection(&self) -> WorkspaceInspection {
        WorkspaceInspection {
            state: WorkspaceState::Unmanaged,
            root: self.canon_root.clone(),
            detail: None,
            head_hash: self.journal.head().map(str::to_string),
            world_hash: None,
            law_hash: None,
            energy: None,
            chain_len: None,
            active_shadow: self.active_shadow.as_ref().map(|sh| {
                let changed = sh
                    .dir
                    .scan_tree(&self.ignore_law)
                    .map(|u2| diff(&sh.base_tree, &u2).len())
                    .unwrap_or(0);
                super::ShadowStatus {
                    shadow_id: sh.id,
                    changed_files: changed,
                    amend_mode: false,
                }
            }),
        }
    }

    fn execution_mode(&self) -> ExecutionMode {
        self.config.execution_mode
    }

    fn set_execution_mode(&mut self, mode: ExecutionMode) {
        self.config.execution_mode = mode;
    }

    fn actor_sandbox_mode(&self) -> ActorSandboxMode {
        self.config.actor_sandbox.mode
    }

    fn set_actor_sandbox_mode(&mut self, mode: ActorSandboxMode) {
        self.config.actor_sandbox.mode = mode;
    }

    fn reopen_with_tier(
        &self,
        tier: ActorSandboxMode,
    ) -> Result<Box<dyn Workspace>, WorkspaceError> {
        super::open_tier(&self.canon_root, &self.config, tier)
    }

    fn active_shadow_id(&self) -> Option<ShadowId> {
        self.active_shadow.as_ref().map(|s| s.id)
    }

    fn dirty_file_count(&self) -> usize {
        let Some(sh) = &self.active_shadow else {
            return 0;
        };
        sh.dir
            .scan_tree(&self.ignore_law)
            .map(|u2| diff(&sh.base_tree, &u2).len())
            .unwrap_or(0)
    }

    fn is_amend_mode(&self) -> bool {
        false
    }

    fn execute_tool(
        &mut self,
        name: &str,
        raw_arguments: &str,
        ctx: &ToolContext<'_>,
    ) -> ToolResult {
        let args = match parse_tool_args(raw_arguments) {
            Ok(v) => v,
            Err(e) => return ToolResult::from_error(&e, self.active_shadow_id()),
        };

        let res = match name {
            "list_dir" => self
                .open_active_or_live_dir()
                .and_then(|dir| list_dir_safe_with_limit(&dir, &args, self.config.max_dir_entries))
                .map(|mut r| {
                    r.shadow_id = self.active_shadow_id();
                    r
                }),
            "read_file" => self.open_active_or_live_dir().and_then(|dir| {
                let (mut r, rel, snap) =
                    read_file_safe_with_limit(&dir, &args, None, self.config.max_read_bytes)?;
                if self.active_shadow.is_some() {
                    self.read_set.record_shadow(rel, snap);
                } else {
                    self.read_set.record_live(rel, snap);
                }
                r.shadow_id = self.active_shadow_id();
                Ok(r)
            }),
            "glob" => self
                .open_active_or_live_dir()
                .and_then(|dir| glob_safe(&dir, &args))
                .map(|mut r| {
                    r.shadow_id = self.active_shadow_id();
                    r
                }),
            "grep" => self
                .open_active_or_live_dir()
                .and_then(|dir| grep_safe_with_limit(&dir, &args, self.config.max_search_matches))
                .map(|mut r| {
                    r.shadow_id = self.active_shadow_id();
                    r
                }),
            "shadow_diff" => self.exec_shadow_diff_impl(&args),
            "write_file" => self.exec_write_file_impl(&args, ctx.turn_id),
            "edit_file" => self.exec_edit_file_impl(&args, ctx.turn_id),
            "delete_file" => self.exec_delete_file_impl(&args, ctx.turn_id),
            "check_invariants" => Err(WorkspaceError::GovernedRequired),
            "run_command" => self.exec_run_command_impl(&args, ctx),
            other => Err(WorkspaceError::InvalidArguments(format!(
                "unknown tool `{other}`"
            ))),
        };
        res.unwrap_or_else(|e| ToolResult::from_error(&e, self.active_shadow_id()))
    }

    fn rollback_turn(&mut self, turn_id: TurnId) -> Result<(), WorkspaceError> {
        let Some(sh) = &mut self.active_shadow else {
            return Ok(());
        };
        let Some(cp) = sh.checkpoints.remove(&turn_id) else {
            return Ok(());
        };
        let to_drop: Vec<TurnId> = sh.checkpoints.range(turn_id..).map(|(k, _)| *k).collect();
        for k in to_drop {
            sh.checkpoints.remove(&k);
        }

        match cp {
            TurnCheckpointState::NoShadow => {
                self.active_shadow = None;
                self.staged_proposal = None;
                self.read_set.clear_shadow();
            }
            TurnCheckpointState::Snapshot {
                tree,
                cas,
                read_set,
            } => {
                let current_tree = sh
                    .dir
                    .scan_tree(&self.ignore_law)
                    .map_err(map_lenrek_error)?;
                let cas_dir = SafeDir::open_root(&cas.path).map_err(map_lenrek_error)?;
                let ws_dir = SafeDir::open_root(&self.canon_root).map_err(map_lenrek_error)?;
                let (_, stage_tmp_path) = resolve_unmanaged_shadow_ws_dir(
                    &self.ws_id,
                    self.config.unmanaged_roots.as_ref(),
                )?;
                let stage_parent = SafeDir::open_root(&stage_tmp_path).map_err(map_lenrek_error)?;
                let stage_guard = create_leased_dir(&stage_parent, &stage_tmp_path, "tmp")?;
                let stage_dir = SafeDir::open_root(&stage_guard.path).map_err(map_lenrek_error)?;
                restore_tree_from_checkpoint(
                    &sh.dir,
                    &current_tree,
                    &tree,
                    &sh.base_tree,
                    &cas_dir,
                    &BlobSource::Dir(&ws_dir),
                    &stage_dir,
                    &self.ignore_law,
                )?;
                self.staged_proposal = None;
                self.read_set = read_set;
                if let Some(sh) = &self.active_shadow {
                    self.read_set.refresh_shadow_mtimes(&sh.dir)?;
                }
            }
        }
        Ok(())
    }

    fn stage_governance(
        &mut self,
        kind: GovernanceKind,
    ) -> Result<StageGovernanceOutcome, WorkspaceError> {
        let Some(sh) = &self.active_shadow else {
            return Ok(StageGovernanceOutcome::NoChanges);
        };
        let u2 = sh
            .dir
            .scan_tree(&self.ignore_law)
            .map_err(map_lenrek_error)?;
        let delta = diff(&sh.base_tree, &u2);
        if delta.is_empty() {
            self.active_shadow = None;
            self.read_set.clear_shadow();
            return Ok(StageGovernanceOutcome::NoChanges);
        }
        if let Some(denied) = delta
            .iter()
            .find(|d| is_universally_denied_write_path(&d.path))
        {
            return Err(WorkspaceError::DeniedPath(denied.path.clone()));
        }
        if kind == GovernanceKind::TurnEnd && sh.rejected_delta.as_ref() == Some(&delta) {
            return Ok(StageGovernanceOutcome::RejectedProposalUnchanged);
        }
        let ws_dir = SafeDir::open_root(&self.canon_root).map_err(map_lenrek_error)?;
        let (udiff, _) = build_unified_diff_preview(
            &delta,
            &BlobSource::Dir(&ws_dir),
            &BlobSource::Dir(&sh.dir),
            None,
            None,
        )?;
        let diff_entries = format_delta_summary(&delta, None, None);
        let pid = ProposalId::new(self.next_proposal_id);
        self.next_proposal_id += 1;
        let needs_confirm = self.config.execution_mode != ExecutionMode::Auto;
        let preview = format!("{} file(s) changed (unmanaged)\n{udiff}", delta.len());
        self.staged_proposal = Some(StagedUnmanagedProposal { id: pid, delta, u2 });
        Ok(StageGovernanceOutcome::ProposalStaged(StagedProposal {
            proposal_id: pid,
            preview,
            diff_entries,
            energy_before: 0,
            energy_after: 0,
            needs_confirm,
            dry_run_only: self.config.execution_mode == ExecutionMode::Shadow,
            admissible: true,
            admissibility_error: None,
            probes: Vec::new(),
        }))
    }

    fn authorize_and_stage(
        &mut self,
        approved: bool,
        _cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<StagedProposal, WorkspaceError> {
        if !approved {
            return Err(WorkspaceError::LawAuthDeclined("declined".to_string()));
        }
        match self.stage_governance(GovernanceKind::TurnEnd)? {
            StageGovernanceOutcome::ProposalStaged(p) => Ok(p),
            StageGovernanceOutcome::RejectedProposalUnchanged => Err(WorkspaceError::Rejected(
                len_core::engine::UNCHANGED_REJECTION.into(),
            )),
            StageGovernanceOutcome::NoChanges => Err(WorkspaceError::Rejected(
                "no pending changes to stage".to_string(),
            )),
            StageGovernanceOutcome::LawAuthNeeded { .. } => unreachable!(),
        }
    }

    fn commit_proposal(
        &mut self,
        proposal_id: ProposalId,
        _message: &str,
    ) -> Result<CommitOutcome, WorkspaceError> {
        if matches!(
            self.config.execution_mode,
            ExecutionMode::Shadow | ExecutionMode::ReadOnly
        ) {
            return Err(WorkspaceError::Rejected(
                "commit forbidden in shadow or read-only mode".to_string(),
            ));
        }
        let Some(staged) = self.staged_proposal.as_ref() else {
            return Err(WorkspaceError::ProposalNotFound(proposal_id));
        };
        if staged.id != proposal_id {
            return Err(WorkspaceError::ProposalNotFound(proposal_id));
        }
        let staged_delta = staged.delta.clone();
        let staged_u2 = staged.u2.clone();
        let sh = self
            .active_shadow
            .as_ref()
            .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;

        let ws_dir = SafeDir::open_root(&self.canon_root).map_err(map_lenrek_error)?;
        let undo_id = self.journal.record(
            &ws_dir,
            Change {
                delta: &staged_delta,
                content: NewContent::Tree(&sh.dir),
                modes: None,
            },
            || {
                let live = ws_dir
                    .scan_tree(&self.ignore_law)
                    .map_err(map_lenrek_error)?;
                if live != sh.base_tree {
                    return Err(WorkspaceError::CasConflict(
                        "live workspace modified concurrently since shadow creation".to_string(),
                    ));
                }
                verify_live_read_set(&self.read_set, &ws_dir)
                    .map_err(|e| WorkspaceError::CasConflict(e.to_string()))
            },
            || {
                let live = ws_dir
                    .scan_tree(&self.ignore_law)
                    .map_err(map_lenrek_error)?;
                if live != staged_u2 {
                    return Err(WorkspaceError::CasConflict(
                        "post-apply workspace mismatch".to_string(),
                    ));
                }
                Ok(())
            },
        )?;

        self.active_shadow = None;
        self.staged_proposal = None;
        self.read_set.clear_all();

        Ok(CommitOutcome {
            head_hash: undo_id,
            world_hash: None,
            law_hash: None,
            energy: None,
            changed_files: staged_delta.len(),
        })
    }

    fn reject_proposal(&mut self, proposal_id: ProposalId) -> Result<(), WorkspaceError> {
        let staged = self
            .staged_proposal
            .take_if(|p| p.id == proposal_id)
            .ok_or(WorkspaceError::ProposalNotFound(proposal_id))?;
        let sh = self
            .active_shadow
            .as_mut()
            .ok_or(WorkspaceError::ProposalNotFound(proposal_id))?;
        sh.rejected_delta = Some(staged.delta);
        Ok(())
    }

    fn discard_proposal(&mut self, proposal_id: ProposalId) -> Result<(), WorkspaceError> {
        if self
            .staged_proposal
            .as_ref()
            .is_some_and(|p| p.id == proposal_id)
        {
            self.staged_proposal = None;
        }
        Ok(())
    }

    fn discard_shadow(&mut self, shadow_id: ShadowId) -> Result<(), WorkspaceError> {
        if self
            .active_shadow
            .as_ref()
            .is_none_or(|s| s.id != shadow_id)
        {
            return Err(WorkspaceError::ShadowNotFound(shadow_id));
        }
        self.active_shadow = None;
        self.staged_proposal = None;
        self.read_set.clear_shadow();
        Ok(())
    }

    fn enter_amend_mode(&mut self) -> Result<(), WorkspaceError> {
        Err(WorkspaceError::GovernedRequired)
    }

    fn exit_amend_mode(&mut self) -> Result<(), WorkspaceError> {
        Err(WorkspaceError::GovernedRequired)
    }

    fn stage_amend(&mut self) -> Result<AmendStageOutput, WorkspaceError> {
        Err(WorkspaceError::GovernedRequired)
    }

    fn commit_amend(
        &mut self,
        _proposal_id: ProposalId,
        _approved: bool,
        _message: &str,
        _cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<CommitOutcome, WorkspaceError> {
        Err(WorkspaceError::GovernedRequired)
    }

    fn stage_revert(&mut self) -> Result<RevertStageOutput, WorkspaceError> {
        let ws_dir = SafeDir::open_root(&self.canon_root).map_err(map_lenrek_error)?;
        self.journal.plan_revert(&ws_dir)
    }

    fn commit_revert(
        &mut self,
        expected_head: &str,
        force: bool,
    ) -> Result<RevertCommitOutcome, WorkspaceError> {
        let ws_dir = SafeDir::open_root(&self.canon_root).map_err(map_lenrek_error)?;
        let outcome = self.journal.revert(&ws_dir, expected_head, force)?;
        self.active_shadow = None;
        self.staged_proposal = None;
        self.read_set.clear_all();
        Ok(outcome)
    }
}

/// Fail if any file read from the live tree has changed since.
pub(super) fn verify_live_read_set(
    read_set: &ReadSet,
    ws_dir: &SafeDir,
) -> Result<(), WorkspaceError> {
    read_set.verify_live_all(None, |path| probe_safe_dir_file_meta(ws_dir, path))
}

#[cfg(test)]
mod tests {
    use super::super::storage::*;
    use super::super::tools::run_confined_actor_command;
    use super::super::undo::store_private_blob_0600;
    use super::*;
    use crate::workspace::UnmanagedStorageRoots;
    use lenrek::kernel::{DeltaEntry, Entry, invert};
    use rustix::fs::{AtFlags, FlockOperation, flock, fstat, unlinkat};
    use rustix::io::Errno;
    use rustix::process::getuid;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::TempDir;

    #[test]
    fn undo_locks_end_at_scope_exit_even_with_inherited_descriptors() {
        let tmp = TempDir::new().unwrap();
        let dir = SafeDir::open_root(tmp.path()).unwrap();
        assert!(read_lock_undo(&dir).unwrap().is_none());
        for exclusive in [true, false] {
            let guard = if exclusive {
                lock_undo(&dir).unwrap()
            } else {
                read_lock_undo(&dir).unwrap().unwrap()
            };
            // Model the open file description retained between fork and exec.
            let inherited = rustix::io::fcntl_dupfd_cloexec(&guard.0, 0).unwrap();
            let gc = fs::File::open(tmp.path().join("LOCK")).unwrap();
            let probe = || flock(&gc, FlockOperation::NonBlockingLockExclusive);
            assert_eq!(probe(), Err(Errno::WOULDBLOCK));
            drop(guard);
            probe().unwrap();
            drop(inherited);
        }
    }

    /// Undo ids are `<session>-<seq>-<ulid>`. Records are stored as `<session>/<seq>.json`.
    fn undo_record_path(undo_id: &str) -> String {
        let mut parts = undo_id.rsplitn(3, '-').skip(1);
        let (seq, session) = (parts.next().unwrap(), parts.next().unwrap());
        format!("{session}/{seq}.json")
    }

    fn test_config(roots: UnmanagedStorageRoots) -> WorkspaceConfig {
        WorkspaceConfig {
            execution_mode: ExecutionMode::Ask,
            unmanaged_roots: Some(roots),
            ..Default::default()
        }
    }

    #[test]
    fn unmanaged_xdg_fallbacks_and_var_tmp_verification_fail_closed() {
        use std::os::unix::fs::DirBuilderExt;
        let tmp = crate::private_tempdir();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_id = "ws_test_01";

        // 1. Primary $XDG_CACHE_HOME
        let xdg_cache = root.join("xdg_cache");
        let (d1, p1) = resolve_unmanaged_shadow_ws_dir(
            ws_id,
            Some(&UnmanagedStorageRoots {
                xdg_cache_home: Some(xdg_cache.clone()),
                home: Some(root.join("home")),
                ..Default::default()
            }),
        )
        .unwrap();
        assert!(p1.starts_with(&xdg_cache));
        assert_eq!(
            fstat(&d1.fd).unwrap().st_mode & 0o777,
            0o700,
            "shadow dir must be 0700"
        );
        assert!(xdg_cache.join("len/CACHEDIR.TAG").exists());

        // 2. Empty or relative XDG_CACHE_HOME falls back to $HOME/.cache (never relative path!)
        let home = root.join("home2");
        fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
        let (_d2, p2) = resolve_unmanaged_shadow_ws_dir(
            ws_id,
            Some(&UnmanagedStorageRoots {
                xdg_cache_home: Some(PathBuf::from("relative/cache")),
                home: Some(home.clone()),
                ..Default::default()
            }),
        )
        .unwrap();
        assert!(p2.starts_with(home.join(".cache/len/shadows")));

        // 3. Fallback to /var/tmp verifies uid == getuid() and strict 0700 mode; fails closed on 0755 or symlink!
        let vt_bad_mode = root.join("vt_bad_mode");
        let uid = getuid().as_raw();
        fs::create_dir_all(vt_bad_mode.join(format!("len-{uid}"))).unwrap();
        fs::set_permissions(
            vt_bad_mode.join(format!("len-{uid}")),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let err_mode = resolve_unmanaged_shadow_ws_dir(
            ws_id,
            Some(&UnmanagedStorageRoots {
                xdg_cache_home: Some(PathBuf::new()),
                home: Some(PathBuf::from("relative_home")),
                var_tmp_root: Some(vt_bad_mode),
                ..Default::default()
            }),
        )
        .unwrap_err();
        assert!(matches!(err_mode, WorkspaceError::UnsafeDirectory(_)));

        let vt_sym = root.join("vt_sym");
        let sym_target = root.join("sym_target");
        fs::create_dir_all(&vt_sym).unwrap();
        fs::create_dir_all(&sym_target).unwrap();
        fs::set_permissions(&sym_target, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&sym_target, vt_sym.join(format!("len-{uid}"))).unwrap();
        let err_sym = resolve_unmanaged_shadow_ws_dir(
            ws_id,
            Some(&UnmanagedStorageRoots {
                var_tmp_root: Some(vt_sym),
                ..Default::default()
            }),
        )
        .unwrap_err();
        assert!(matches!(err_sym, WorkspaceError::UnsafeDirectory(_)));

        // Valid /var/tmp fallback succeeds with strict 0700
        let vt_ok = root.join("vt_ok");
        fs::create_dir_all(&vt_ok).unwrap();
        let (d_ok, p_ok) = resolve_unmanaged_shadow_ws_dir(
            ws_id,
            Some(&UnmanagedStorageRoots {
                var_tmp_root: Some(vt_ok.clone()),
                ..Default::default()
            }),
        )
        .unwrap();
        assert!(p_ok.starts_with(vt_ok.join(format!("len-{uid}/shadows"))));
        assert_eq!(fstat(&d_ok.fd).unwrap().st_mode & 0o777, 0o700);

        // 4. Unset XDG_* with standard umask 0755 ~/.cache and ~/.local/share succeeds,
        //    while len/ remains strict 0700 and symlinked or 0777 ancestors fail closed.
        let std_home = root.join("std_home");
        fs::create_dir_all(std_home.join(".cache")).unwrap();
        fs::create_dir_all(std_home.join(".local/share")).unwrap();
        fs::set_permissions(&std_home, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(std_home.join(".cache"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(std_home.join(".local"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(
            std_home.join(".local/share"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        let std_roots = UnmanagedStorageRoots {
            home: Some(std_home.clone()),
            ..Default::default()
        };
        let (d_sh, p_sh) = resolve_unmanaged_shadow_ws_dir(ws_id, Some(&std_roots)).unwrap();
        assert!(p_sh.starts_with(std_home.join(".cache/len/shadows")));
        assert_eq!(fstat(&d_sh.fd).unwrap().st_mode & 0o777, 0o700);
        assert_eq!(
            fs::symlink_metadata(std_home.join(".cache/len"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let undo_dirs = ensure_unmanaged_undo_dirs(ws_id, Some(&std_roots)).unwrap();
        assert_eq!(fstat(&undo_dirs.ws_undo.fd).unwrap().st_mode & 0o777, 0o700);
        assert!(
            open_existing_unmanaged_undo_dirs(ws_id, Some(&std_roots))
                .unwrap()
                .is_some()
        );

        // Symlinked ancestor under XDG_CACHE_HOME fails closed (O_NOFOLLOW from /)
        let real_target = root.join("real_cache_target");
        fs::create_dir_all(&real_target).unwrap();
        let sym_cache = root.join("sym_cache");
        symlink(&real_target, &sym_cache).unwrap();
        let sym_err = resolve_unmanaged_shadow_ws_dir(
            ws_id,
            Some(&UnmanagedStorageRoots {
                xdg_cache_home: Some(sym_cache),
                ..Default::default()
            }),
        )
        .unwrap_err();
        assert!(matches!(sym_err, WorkspaceError::UnsafeDirectory(_)));

        // Group/world-writable ~/.cache (0775) fails closed
        let unsafe_home = root.join("unsafe_home");
        fs::create_dir_all(unsafe_home.join(".cache")).unwrap();
        fs::set_permissions(
            unsafe_home.join(".cache"),
            fs::Permissions::from_mode(0o775),
        )
        .unwrap();
        let gw_err = resolve_unmanaged_shadow_ws_dir(
            ws_id,
            Some(&UnmanagedStorageRoots {
                home: Some(unsafe_home),
                ..Default::default()
            }),
        )
        .unwrap_err();
        assert!(matches!(gw_err, WorkspaceError::UnsafeDirectory(_)));
    }

    #[test]
    fn unmanaged_lifecycle_zero_dotfiles_read_through_shadow_cas_apply_and_revert() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("project");
        fs::create_dir_all(&ws_path).unwrap();
        fs::write(ws_path.join("a.txt"), "one\n").unwrap();
        fs::write(ws_path.join("b.txt"), "two\n").unwrap();

        let roots = UnmanagedStorageRoots {
            xdg_cache_home: Some(root.join("cache")),
            xdg_data_home: Some(root.join("data")),
            home: Some(root.join("home")),
            var_tmp_root: Some(root.join("var_tmp")),
        };
        let mut ws = UnmanagedWorkspace::open(&ws_path, test_config(roots.clone())).unwrap();

        // Read-only creates zero shadows and zero .lenrek/ or .len/
        let r1 = ws.execute_tool("read_file", r#"{"path":"a.txt"}"#, &ToolContext::default());
        assert!(r1.ok);
        assert!(ws.active_shadow_id().is_none());
        assert!(!ws_path.join(".lenrek").exists());
        assert!(!ws_path.join(".len").exists());

        // External live modification triggers stale_file_read on lazy W' activation
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(ws_path.join("a.txt"), "external\n").unwrap();
        let stale = ws.execute_tool(
            "write_file",
            r#"{"path":"b.txt","content":"new"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!stale.ok);
        assert_eq!(stale.error_code.as_deref(), Some("stale_file_read"));
        assert!(ws.active_shadow_id().is_none());

        // Re-read fresh state, then mutate in Turn 1 & Turn 2; rollback Turn 2 preserves Turn 1
        assert!(
            ws.execute_tool("read_file", r#"{"path":"a.txt"}"#, &ToolContext::default())
                .ok
        );
        let w1 = ws.execute_tool(
            "write_file",
            r#"{"path":"a.txt","content":"shadow-v1\n"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(w1.ok);
        assert!(w1.mutation_applied);
        // Live disk still untouched, while read_file reads seamlessly through W'
        assert_eq!(
            fs::read_to_string(ws_path.join("a.txt")).unwrap(),
            "external\n"
        );
        let rt = ws.execute_tool("read_file", r#"{"path":"a.txt"}"#, &ToolContext::default());
        assert_eq!(
            serde_json::from_str::<Value>(&rt.output_for_api).unwrap()["content"],
            "shadow-v1\n"
        );

        let w2 = ws.execute_tool(
            "write_file",
            r#"{"path":"c.txt","content":"turn2\n"}"#,
            &ToolContext {
                turn_id: TurnId::new(2),
                ..Default::default()
            },
        );
        assert!(w2.ok);
        ws.rollback_turn(TurnId::new(2)).unwrap();
        assert!(
            !ws.execute_tool("read_file", r#"{"path":"c.txt"}"#, &ToolContext::default())
                .ok
        );
        let rt2 = ws.execute_tool("read_file", r#"{"path":"a.txt"}"#, &ToolContext::default());
        assert_eq!(
            serde_json::from_str::<Value>(&rt2.output_for_api).unwrap()["content"],
            "shadow-v1\n"
        );

        // Stage + Commit
        let StageGovernanceOutcome::ProposalStaged(prop) =
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged");
        };
        assert!(prop.needs_confirm);
        let committed = ws.commit_proposal(prop.proposal_id, "apply").unwrap();
        assert_eq!(
            fs::read_to_string(ws_path.join("a.txt")).unwrap(),
            "shadow-v1\n"
        );
        assert!(ws.active_shadow_id().is_none());
        assert!(!ws_path.join(".lenrek").exists());
        assert!(!ws_path.join(".len").exists());

        // Verify undo files are 0600 and dirs 0700
        let undo_ws = root.join("data/len/undo").join(ws.workspace_id());
        let latest_meta = fs::symlink_metadata(undo_ws.join("latest.json")).unwrap();
        assert_eq!(latest_meta.permissions().mode() & 0o777, 0o600);

        // CAS drift blocks /revert unless force=true
        fs::write(ws_path.join("a.txt"), "user-edit-after-commit\n").unwrap();
        let rev_stage = ws.stage_revert().unwrap();
        assert_eq!(rev_stage.cas_drifted_paths, vec!["a.txt".to_string()]);
        let cas_err = ws.commit_revert(&committed.head_hash, false).unwrap_err();
        assert!(matches!(cas_err, WorkspaceError::CasConflict(_)));
        assert_eq!(
            fs::read_to_string(ws_path.join("a.txt")).unwrap(),
            "user-edit-after-commit\n"
        );

        // Restoring live content matching commit allows clean CAS /revert
        fs::write(ws_path.join("a.txt"), "shadow-v1\n").unwrap();
        ws.commit_revert(&committed.head_hash, false).unwrap();
        assert_eq!(
            fs::read_to_string(ws_path.join("a.txt")).unwrap(),
            "external\n"
        );
    }

    #[test]
    fn unmanaged_run_command_enforces_ask_gate_and_confined_actor_env() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("project");
        fs::create_dir_all(&ws_path).unwrap();
        fs::write(ws_path.join("hello.txt"), "hi\n").unwrap();

        let roots = UnmanagedStorageRoots {
            xdg_cache_home: Some(root.join("cache")),
            xdg_data_home: Some(root.join("data")),
            home: Some(root.join("home")),
            var_tmp_root: Some(root.join("var_tmp")),
        };
        let mut cfg = test_config(roots);
        cfg.sandbox_exec.helper_exe = Some(PathBuf::from("lenrek"));
        cfg.sandbox_exec.exec_arg = "__exec".to_string();
        cfg.sandbox_exec.init_arg = "__exec-init".to_string();
        let mut ws = UnmanagedWorkspace::open(&ws_path, cfg).unwrap();

        // In ask mode without approval, run_command fails closed
        let denied = ws.execute_tool(
            "run_command",
            r#"{"command":"echo hi"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: false,
                ..Default::default()
            },
        );
        assert!(!denied.ok);
        assert_eq!(denied.error_code.as_deref(), Some("approval_required"));

        // With approval, runs confined inside Profile::Actor over W'
        let ok = ws.execute_tool(
            "run_command",
            r#"{"command":"echo from_actor > actor_out.txt && env"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(ok.ok, "run_command failed: {}", ok.output_for_api);
        let parsed: Value = serde_json::from_str(&ok.output_for_api).unwrap();
        let stdout = parsed["stdout"].as_str().unwrap();
        assert!(stdout.contains("CARGO_TARGET_DIR="));
        assert!(stdout.contains("TMPDIR="));
        assert!(!stdout.contains("LEN_API_KEY"));
        // Verify every exported env key belongs solely to minimal non-secret allowlist
        for line in stdout.lines() {
            if let Some((k, _)) = line.split_once('=') {
                assert!(
                    matches!(
                        k,
                        "PATH"
                            | "HOME"
                            | "TMPDIR"
                            | "PWD"
                            | "CARGO_TARGET_DIR"
                            | "TERM"
                            | "LANG"
                            | "LC_ALL"
                            | "CARGO_HOME"
                            | "SHLVL"
                            | "_"
                    ),
                    "unexpected env var leaked into Profile::Actor: {k}"
                );
            }
        }
        // Live workspace remains untouched!
        assert!(!ws_path.join("actor_out.txt").exists());
    }

    #[test]
    fn unmanaged_wal_recovery_cleans_stage_files_and_rolls_back_partial_apply() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("project");
        fs::create_dir_all(&ws_path).unwrap();
        fs::write(ws_path.join("a.txt"), "baseline\n").unwrap();

        let roots = UnmanagedStorageRoots {
            xdg_cache_home: Some(root.join("cache")),
            xdg_data_home: Some(root.join("data")),
            home: Some(root.join("home")),
            var_tmp_root: Some(root.join("var_tmp")),
        };
        let mut ws = UnmanagedWorkspace::open(&ws_path, test_config(roots.clone())).unwrap();
        let dirs = ensure_unmanaged_undo_dirs(ws.workspace_id(), Some(&roots)).unwrap();

        // Store baseline blob in CAS and simulate a crashed Apply WAL + leftover stage file
        let ws_dir = SafeDir::open_root(&ws_path).unwrap();
        let base_sha = lenrek::kernel::hash_blob(b"baseline\n");
        let new_sha = lenrek::kernel::hash_blob(b"crashed\n");
        store_private_blob_0600(&dirs.objects, &ws_dir, "a.txt", &base_sha).unwrap();
        fs::write(ws_path.join("a.txt"), "crashed\n").unwrap();
        fs::write(ws_path.join(".len-stage.9999.1"), "leftover\n").unwrap();

        let crashed_wal = json!({
            "op": "apply",
            "undo_id": "uncommitted-crash-id",
            "stage_prefix": ".len-stage",
            "delta": [DeltaEntry {
                path: "a.txt".to_string(),
                old: Some(Entry::File {
                    sha256: base_sha,
                    exec: false,
                }),
                new: Some(Entry::File {
                    sha256: new_sha,
                    exec: false,
                }),
            }],
        });
        write_private_0600_atomic(
            &dirs.ws_undo,
            "wal.json",
            &serde_json::to_vec_pretty(&crashed_wal).unwrap(),
        )
        .unwrap();

        // Recovering WAL on next commit restores baseline and cleans staging and wal files
        assert!(ws.commit_revert("no-such-change", false).is_err());
        assert_eq!(
            fs::read_to_string(ws_path.join("a.txt")).unwrap(),
            "baseline\n"
        );
        assert!(!ws_path.join(".len-stage.9999.1").exists());
        assert!(
            !root
                .join("data/len/undo")
                .join(ws.workspace_id())
                .join("wal.json")
                .exists()
        );
    }

    #[test]
    fn unmanaged_session_id_validation_and_undo_seq_across_reopen() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("project");
        fs::create_dir_all(&ws_path).unwrap();
        fs::write(ws_path.join("f.txt"), "v0\n").unwrap();

        let roots = UnmanagedStorageRoots {
            xdg_cache_home: Some(root.join("cache")),
            xdg_data_home: Some(root.join("data")),
            home: Some(root.join("home")),
            var_tmp_root: Some(root.join("var_tmp")),
        };

        for bad_sid in ["", ".", "..", "a/b", "a\\b", "bad\0sid"] {
            let mut cfg = test_config(roots.clone());
            cfg.session_id = bad_sid.to_string();
            let err = UnmanagedWorkspace::open(&ws_path, cfg)
                .err()
                .expect("invalid session_id");
            assert!(
                matches!(err, WorkspaceError::InvalidPath(_)),
                "expected InvalidPath for `{bad_sid}`, got {err:?}"
            );
        }

        // Session 1 commits seq 1 -> creates turns/resume-sess/1.json
        let mut cfg1 = test_config(roots.clone());
        cfg1.session_id = "resume-sess".to_string();
        let mut ws1 = UnmanagedWorkspace::open(&ws_path, cfg1).unwrap();
        assert!(
            ws1.execute_tool(
                "write_file",
                r#"{"path":"f.txt","content":"v1\n"}"#,
                &ToolContext::default()
            )
            .ok
        );
        let StageGovernanceOutcome::ProposalStaged(p1) =
            ws1.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged");
        };
        let c1 = ws1.commit_proposal(p1.proposal_id, "step 1").unwrap();
        drop(ws1);

        // Reopen with the SAME session_id -> commit 2 MUST write 2.json (never overwrite 1.json!)
        let mut cfg2 = test_config(roots);
        cfg2.session_id = "resume-sess".to_string();
        let mut ws2 = UnmanagedWorkspace::open(&ws_path, cfg2).unwrap();
        assert!(
            ws2.execute_tool(
                "write_file",
                r#"{"path":"f.txt","content":"v2\n"}"#,
                &ToolContext::default()
            )
            .ok
        );
        let StageGovernanceOutcome::ProposalStaged(p2) =
            ws2.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged");
        };
        let c2 = ws2.commit_proposal(p2.proposal_id, "step 2").unwrap();

        let sess_dir = root
            .join("data/len/undo")
            .join(ws2.workspace_id())
            .join("turns/resume-sess");
        assert!(
            sess_dir.join("1.json").exists(),
            "1.json must not be overwritten"
        );
        assert!(
            sess_dir.join("2.json").exists(),
            "2.json must be created on resumed session"
        );
        let rec2: Value =
            serde_json::from_slice(&fs::read(sess_dir.join("2.json")).unwrap()).unwrap();
        assert_eq!(rec2["seq"], 2);
        assert_eq!(rec2["parent_seq"], 1);
        assert_eq!(rec2["parent_id"], c1.head_hash);

        // Revert step 2 -> v1, then revert step 1 -> v0
        ws2.commit_revert(&c2.head_hash, false).unwrap();
        assert_eq!(fs::read_to_string(ws_path.join("f.txt")).unwrap(), "v1\n");
        ws2.commit_revert(&c1.head_hash, false).unwrap();
        assert_eq!(fs::read_to_string(ws_path.join("f.txt")).unwrap(), "v0\n");
    }

    #[test]
    fn unmanaged_shadow_commit_rejected_post_command_drift_and_failure_cleanup() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("project");
        fs::create_dir_all(&ws_path).unwrap();
        fs::write(ws_path.join("a.txt"), "init\n").unwrap();

        let roots = UnmanagedStorageRoots {
            xdg_cache_home: Some(root.join("cache")),
            xdg_data_home: Some(root.join("data")),
            home: Some(root.join("home")),
            var_tmp_root: Some(root.join("var_tmp")),
        };
        let mut cfg = test_config(roots.clone());
        cfg.execution_mode = ExecutionMode::Shadow;
        cfg.sandbox_exec.helper_exe = Some(PathBuf::from("lenrek"));
        cfg.sandbox_exec.exec_arg = "__exec".to_string();
        cfg.sandbox_exec.init_arg = "__exec-init".to_string();
        let mut ws = UnmanagedWorkspace::open(&ws_path, cfg).unwrap();

        // Failing write/edit/delete when no shadow exists must never leak an empty shadow
        let bad_edit = ws.execute_tool(
            "edit_file",
            r#"{"path":"a.txt","edits":"not-an-array"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!bad_edit.ok);
        assert!(bad_edit.shadow_id.is_none());
        assert!(ws.active_shadow_id().is_none());

        let bad_sha = ws.execute_tool(
            "write_file",
            r#"{"path":"a.txt","content":"x","expected_sha256":"0000"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!bad_sha.ok);
        assert!(bad_sha.shadow_id.is_none());
        assert!(ws.active_shadow_id().is_none());

        // Read a.txt (recorded in live_entries), then modify it in W' via run_command -> stale_file_read!
        assert!(
            ws.execute_tool("read_file", r#"{"path":"a.txt"}"#, &ToolContext::default())
                .ok
        );
        let cmd_res = ws.execute_tool(
            "run_command",
            r#"{"command":"echo mutated_by_cmd > a.txt"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(cmd_res.ok, "run_command failed: {}", cmd_res.output_for_api);
        assert!(cmd_res.mutation_applied);

        let stale = ws.execute_tool(
            "write_file",
            r#"{"path":"a.txt","content":"clobber\n"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!stale.ok);
        assert_eq!(stale.error_code.as_deref(), Some("stale_file_read"));

        // Re-read from W' clears drift and allows write_file
        assert!(
            ws.execute_tool("read_file", r#"{"path":"a.txt"}"#, &ToolContext::default())
                .ok
        );
        assert!(
            ws.execute_tool(
                "write_file",
                r#"{"path":"a.txt","content":"final\n"}"#,
                &ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                }
            )
            .ok
        );

        // Stage succeeds in Shadow mode (dry_run_only = true), commit_proposal MUST fail!
        let StageGovernanceOutcome::ProposalStaged(prop) =
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged");
        };
        assert!(prop.dry_run_only);
        assert!(matches!(
            ws.commit_proposal(prop.proposal_id, "forbidden")
                .unwrap_err(),
            WorkspaceError::Rejected(_)
        ));
        assert_eq!(fs::read_to_string(ws_path.join("a.txt")).unwrap(), "init\n");
    }

    #[test]
    fn unmanaged_open_existing_undo_dirs_validates_every_segment_and_handles_enoent() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_id = "ws_undo_sec_test";

        let roots = UnmanagedStorageRoots {
            xdg_data_home: Some(root.join("data")),
            home: Some(root.join("home")),
            ..Default::default()
        };

        // 1. Missing undo root returns Ok(None) cleanly
        assert!(
            open_existing_unmanaged_undo_dirs(ws_id, Some(&roots))
                .unwrap()
                .is_none()
        );

        // 2. Intermediate segment with 0o755 permissions fails closed with UnsafeDirectory
        let _dirs = ensure_unmanaged_undo_dirs(ws_id, Some(&roots)).unwrap();
        let undo_parent = root.join("data/len/undo");
        fs::set_permissions(&undo_parent, fs::Permissions::from_mode(0o755)).unwrap();
        let err_mode = open_existing_unmanaged_undo_dirs(ws_id, Some(&roots))
            .err()
            .expect("0755 intermediate segment must fail");
        assert!(matches!(err_mode, WorkspaceError::UnsafeDirectory(_)));
        fs::set_permissions(&undo_parent, fs::Permissions::from_mode(0o700)).unwrap();

        // 3. Intermediate segment replaced with symlink fails closed with UnsafeDirectory
        let decoy = root.join("decoy_undo");
        fs::create_dir_all(&decoy).unwrap();
        fs::set_permissions(&decoy, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(root.join("data/len/undo")).unwrap();
        symlink(&decoy, root.join("data/len/undo")).unwrap();
        let err_sym = open_existing_unmanaged_undo_dirs(ws_id, Some(&roots))
            .err()
            .expect("symlink intermediate segment must fail");
        assert!(matches!(err_sym, WorkspaceError::UnsafeDirectory(_)));
    }

    #[test]
    fn unmanaged_read_delete_write_and_tombstone_drift_check() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("project");
        fs::create_dir_all(&ws_path).unwrap();
        fs::write(ws_path.join("temp.txt"), "old\n").unwrap();

        let roots = UnmanagedStorageRoots {
            xdg_cache_home: Some(root.join("cache")),
            xdg_data_home: Some(root.join("data")),
            home: Some(root.join("home")),
            var_tmp_root: Some(root.join("var_tmp")),
        };
        let mut cfg = test_config(roots);
        cfg.sandbox_exec.helper_exe = Some(PathBuf::from("lenrek"));
        cfg.sandbox_exec.exec_arg = "__exec".to_string();
        cfg.sandbox_exec.init_arg = "__exec-init".to_string();
        let mut ws = UnmanagedWorkspace::open(&ws_path, cfg).unwrap();

        assert!(
            ws.execute_tool(
                "read_file",
                r#"{"path":"temp.txt"}"#,
                &ToolContext::default()
            )
            .ok
        );
        let del = ws.execute_tool(
            "delete_file",
            r#"{"path":"temp.txt"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(del.ok, "delete_file failed: {}", del.output_for_api);

        let rewrite = ws.execute_tool(
            "write_file",
            r#"{"path":"temp.txt","content":"new\n"}"#,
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

        assert!(
            ws.execute_tool(
                "delete_file",
                r#"{"path":"temp.txt"}"#,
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
                r#"{"command":"echo rogue > temp.txt"}"#,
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
            r#"{"path":"temp.txt","content":"clobber\n"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!stale.ok);
        assert_eq!(stale.error_code.as_deref(), Some("stale_file_read"));

        assert!(
            ws.execute_tool(
                "read_file",
                r#"{"path":"temp.txt"}"#,
                &ToolContext::default()
            )
            .ok
        );
        assert!(
            ws.execute_tool(
                "write_file",
                r#"{"path":"temp.txt","content":"clean\n"}"#,
                &ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                }
            )
            .ok
        );
    }

    #[test]
    fn unmanaged_rejects_writes_edits_deletes_on_ignored_and_denied_paths() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("project");
        fs::create_dir_all(ws_path.join("target")).unwrap();
        fs::write(ws_path.join("target/out.txt"), "artifact\n").unwrap();

        let roots = UnmanagedStorageRoots {
            xdg_cache_home: Some(root.join("cache")),
            xdg_data_home: Some(root.join("data")),
            home: Some(root.join("home")),
            var_tmp_root: Some(root.join("var_tmp")),
        };
        let mut ws = UnmanagedWorkspace::open(&ws_path, test_config(roots)).unwrap();

        for ignored in [
            "target/new.txt",
            "node_modules/pkg/index.js",
            ".venv/pyvenv.cfg",
            "__pycache__/mod.pyc",
        ] {
            let w = ws.execute_tool(
                "write_file",
                &json!({"path": ignored, "content": "x"}).to_string(),
                &ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                },
            );
            assert!(!w.ok, "expected ignored path `{ignored}` to fail");
            assert_eq!(w.error_code.as_deref(), Some("rejected"));
            assert!(ws.active_shadow_id().is_none());
        }

        let ed = ws.execute_tool(
            "edit_file",
            r#"{"path":"target/out.txt","edits":[{"old_text":"artifact","new_text":"x"}]}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!ed.ok);
        assert_eq!(ed.error_code.as_deref(), Some("rejected"));
        assert!(ws.active_shadow_id().is_none());

        let del = ws.execute_tool(
            "delete_file",
            r#"{"path":"target/out.txt"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!del.ok);
        assert_eq!(del.error_code.as_deref(), Some("rejected"));
        assert!(ws.active_shadow_id().is_none());

        for denied in [".git/HEAD", ".lenrek/WAL"] {
            let d = ws.execute_tool(
                "write_file",
                &json!({"path": denied, "content": "x"}).to_string(),
                &ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                },
            );
            assert!(!d.ok);
            assert_eq!(d.error_code.as_deref(), Some("denied_path"));
        }
    }

    #[test]
    fn unmanaged_run_command_cleans_denied_paths_and_ro_binds_git() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("project");
        fs::create_dir_all(ws_path.join(".git")).unwrap();
        fs::write(ws_path.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::create_dir_all(ws_path.join("sub")).unwrap();
        fs::write(ws_path.join("sub/mod.rs"), "pub fn m() {}\n").unwrap();

        let roots = UnmanagedStorageRoots {
            xdg_cache_home: Some(root.join("cache")),
            xdg_data_home: Some(root.join("data")),
            home: Some(root.join("home")),
            var_tmp_root: Some(root.join("var_tmp")),
        };
        let mut cfg = test_config(roots);
        cfg.execution_mode = ExecutionMode::Auto;
        cfg.sandbox_exec.helper_exe = Some(PathBuf::from("lenrek"));
        cfg.sandbox_exec.exec_arg = "__exec".to_string();
        cfg.sandbox_exec.init_arg = "__exec-init".to_string();
        let mut ws = UnmanagedWorkspace::open(&ws_path, cfg.clone()).unwrap();

        // 1. Actor command creating .git / sub/.git / .lenrek / sub/.lenrek is cleaned and rejected
        let cmd_err = ws.execute_tool(
            "run_command",
            r#"{"command":"mkdir -p .git sub/.git .lenrek sub/.lenrek && echo x > .git/HEAD && echo y > sub/.git/config && echo z > .lenrek/WAL && echo w > sub/.lenrek/HEAD"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(
            !cmd_err.ok,
            "expected run_command touching denied paths to fail: {}",
            cmd_err.output_for_api
        );
        assert_eq!(
            cmd_err.error_code.as_deref(),
            Some("law_orthogonality_violation")
        );
        let sh_path = ws.active_shadow.as_ref().unwrap().path.clone();
        assert!(!sh_path.join(".git").exists());
        assert!(!sh_path.join("sub/.git").exists());
        assert!(!sh_path.join(".lenrek").exists());
        assert!(!sh_path.join("sub/.lenrek").exists());
        // Live .git on disk remains untouched
        assert_eq!(
            fs::read_to_string(ws_path.join(".git/HEAD")).unwrap(),
            "ref: refs/heads/main\n"
        );

        // 2. Normal command succeeds even when live ws has .git and ro_bind_protected=true
        let ok_cmd = ws.execute_tool(
            "run_command",
            r#"{"command":"echo ok > sub/out.txt"}"#,
            &ToolContext {
                turn_id: TurnId::new(2),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(
            ok_cmd.ok,
            "normal run_command failed: {}",
            ok_cmd.output_for_api
        );

        // 3. When .git exists inside w_prime, run_confined_actor_command with ro_bind_protected=true
        //    bind-mounts .git read-only inside Profile::Actor (matching UnmanagedWorkspace's call)
        let w_prime_git = root.join("w_prime_with_git");
        fs::create_dir_all(w_prime_git.join(".git")).unwrap();
        fs::write(w_prime_git.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let ro_out = run_confined_actor_command(
            &ws_path,
            &w_prime_git,
            &unmanaged_ignore_law(),
            true,
            &cfg.actor_read_allow,
            cfg.actor_cargo_home.as_deref(),
            &cfg.sandbox_exec,
            "echo pwn > .git/HEAD",
            30,
            None,
        )
        .unwrap();
        assert_ne!(ro_out.exit_code, 0);
        assert_eq!(
            fs::read_to_string(w_prime_git.join(".git/HEAD")).unwrap(),
            "ref: refs/heads/main\n"
        );
    }

    #[test]
    fn unmanaged_readonly_timeout_validation_and_revert_wal_crash_recovery() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("project");
        fs::create_dir_all(&ws_path).unwrap();
        fs::write(ws_path.join("a.txt"), "before\n").unwrap();

        let roots = UnmanagedStorageRoots {
            xdg_cache_home: Some(root.join("cache")),
            xdg_data_home: Some(root.join("data")),
            home: Some(root.join("home")),
            var_tmp_root: Some(root.join("var_tmp")),
        };

        // 1. ExecutionMode::ReadOnly blocks all mutating tools while allowing read_file
        let mut ro_cfg = test_config(roots.clone());
        ro_cfg.execution_mode = ExecutionMode::ReadOnly;
        let mut ws_ro = UnmanagedWorkspace::open(&ws_path, ro_cfg).unwrap();
        assert!(
            ws_ro
                .execute_tool("read_file", r#"{"path":"a.txt"}"#, &ToolContext::default())
                .ok
        );
        for (tool, args) in [
            ("write_file", r#"{"path":"a.txt","content":"x"}"#),
            (
                "edit_file",
                r#"{"path":"a.txt","edits":[{"old_text":"before","new_text":"x"}]}"#,
            ),
            ("delete_file", r#"{"path":"a.txt"}"#),
            ("run_command", r#"{"command":"true"}"#),
        ] {
            let res = ws_ro.execute_tool(
                tool,
                args,
                &ToolContext {
                    turn_id: TurnId::new(1),
                    command_approved: true,
                    ..Default::default()
                },
            );
            assert!(!res.ok, "{tool} must fail in ReadOnly mode");
            assert_eq!(res.error_code.as_deref(), Some("read_only_mode"));
            assert!(ws_ro.active_shadow_id().is_none());
        }
        let ci = ws_ro.execute_tool("check_invariants", "{}", &ToolContext::default());
        assert!(!ci.ok);
        assert_eq!(
            ci.error_code.as_deref(),
            Some("governed_workspace_required")
        );

        // 2. Invalid timeout_secs returns invalid_arguments
        let mut ask_cfg = test_config(roots.clone());
        ask_cfg.execution_mode = ExecutionMode::Auto;
        ask_cfg.sandbox_exec.helper_exe = Some(PathBuf::from("lenrek"));
        ask_cfg.sandbox_exec.exec_arg = "__exec".to_string();
        ask_cfg.sandbox_exec.init_arg = "__exec-init".to_string();
        let mut ws = UnmanagedWorkspace::open(&ws_path, ask_cfg).unwrap();
        let bad_to = ws.execute_tool(
            "run_command",
            r#"{"command":"true","timeout_secs":"bad"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(!bad_to.ok);
        assert_eq!(bad_to.error_code.as_deref(), Some("invalid_arguments"));

        // 3. UnmanagedWalOp::Revert crash recovery (both crash points)
        assert!(
            ws.execute_tool(
                "write_file",
                r#"{"path":"a.txt","content":"after\n"}"#,
                &ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                }
            )
            .ok
        );
        let StageGovernanceOutcome::ProposalStaged(prop) =
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged");
        };
        let committed = ws.commit_proposal(prop.proposal_id, "step 1").unwrap();
        let dirs = ensure_unmanaged_undo_dirs(ws.workspace_id(), Some(&roots)).unwrap();
        let record: Value = serde_json::from_slice(
            &dirs
                .turns
                .read_file_bytes(&undo_record_path(&committed.head_hash))
                .unwrap(),
        )
        .unwrap();
        let inv = invert(&serde_json::from_value::<Delta>(record["delta"].clone()).unwrap());

        // 3a. Crash during Revert BEFORE latest.json updated: latest.json still equals rec.id ->
        //     recover_wal_locked restores post-commit ("after\n") and cleans leftover stage & WAL.
        fs::write(ws_path.join("a.txt"), "before\n").unwrap();
        fs::write(ws_path.join(".len-stage.9999.2"), "leftover\n").unwrap();
        let revert_wal = json!({
            "op": "revert",
            "undo_id": committed.head_hash,
            "stage_prefix": ".len-stage",
            "delta": inv,
        });
        write_private_0600_atomic(
            &dirs.ws_undo,
            "wal.json",
            &serde_json::to_vec_pretty(&revert_wal).unwrap(),
        )
        .unwrap();
        assert!(ws.commit_revert("no-such-change", false).is_err());
        assert_eq!(
            fs::read_to_string(ws_path.join("a.txt")).unwrap(),
            "after\n"
        );
        assert!(!ws_path.join(".len-stage.9999.2").exists());
        assert!(
            dirs.ws_undo
                .leaf_kind_nofollow("wal.json")
                .unwrap()
                .is_none()
        );

        // 3b. Crash during Revert AFTER latest.json unlinked, BEFORE wal.json unlinked:
        //     recover_wal_locked completes the revert to pre-commit ("before\n") and removes WAL.
        unlinkat(&dirs.ws_undo.fd, "latest.json", AtFlags::empty()).unwrap();
        fs::write(ws_path.join("a.txt"), "after\n").unwrap();
        write_private_0600_atomic(
            &dirs.ws_undo,
            "wal.json",
            &serde_json::to_vec_pretty(&revert_wal).unwrap(),
        )
        .unwrap();
        assert!(ws.commit_revert("no-such-change", false).is_err());
        assert_eq!(
            fs::read_to_string(ws_path.join("a.txt")).unwrap(),
            "before\n"
        );
        assert!(
            dirs.ws_undo
                .leaf_kind_nofollow("wal.json")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn unmanaged_rollback_refreshes_shadow_mtimes_for_turn_3_edit() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        fs::write(ws_path.join("a.txt"), "v0\n").unwrap();

        let mut cfg = test_config(UnmanagedStorageRoots {
            xdg_cache_home: Some(root.join("cache")),
            xdg_data_home: Some(root.join("data")),
            home: Some(root.join("home")),
            var_tmp_root: Some(root.join("var_tmp")),
        });
        cfg.session_id = "01J00000000000000000000051".to_string();
        let mut ws = UnmanagedWorkspace::open(&ws_path, cfg).unwrap();

        assert!(
            ws.execute_tool("read_file", r#"{"path":"a.txt"}"#, &ToolContext::default())
                .ok
        );
        assert!(
            ws.execute_tool(
                "edit_file",
                r#"{"path":"a.txt","edits":[{"old_text":"v0","new_text":"v1"}]}"#,
                &ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                },
            )
            .ok
        );
        assert!(
            ws.execute_tool(
                "edit_file",
                r#"{"path":"a.txt","edits":[{"old_text":"v1","new_text":"v2"}]}"#,
                &ToolContext {
                    turn_id: TurnId::new(2),
                    ..Default::default()
                },
            )
            .ok
        );
        ws.rollback_turn(TurnId::new(2)).unwrap();

        let t3 = ws.execute_tool(
            "edit_file",
            r#"{"path":"a.txt","edits":[{"old_text":"v1","new_text":"v3"}]}"#,
            &ToolContext {
                turn_id: TurnId::new(3),
                ..Default::default()
            },
        );
        assert!(
            t3.ok,
            "Turn 3 edit after unmanaged rollback_turn(2) failed: {}",
            t3.output_for_api
        );
    }

    #[test]
    fn unmanaged_open_with_runner_and_real_kernel_ro_git_mount_stub_cleanup_and_cwd() {
        use super::super::actor::{ActorSandboxPolicy, MockActorRunner};

        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("project");
        fs::create_dir_all(ws_path.join(".git")).unwrap();
        fs::write(ws_path.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::create_dir_all(ws_path.join("sub")).unwrap();
        fs::write(ws_path.join("sub/file.txt"), "hello\n").unwrap();

        let roots = UnmanagedStorageRoots {
            xdg_cache_home: Some(root.join("cache")),
            xdg_data_home: Some(root.join("data")),
            home: Some(root.join("home")),
            var_tmp_root: Some(root.join("var_tmp")),
        };

        // 1. MockActorRunner seam verification: mode getter/setter, cwd, timeout clamp
        let mock_runner = Arc::new(MockActorRunner::new());
        let mut mock_cfg = test_config(roots.clone());
        mock_cfg.execution_mode = ExecutionMode::Auto;
        mock_cfg.actor_sandbox = ActorSandboxPolicy {
            mode: ActorSandboxMode::Confined,
            max_command_timeout_secs: 750,
            ..Default::default()
        };
        let mut mock_ws =
            UnmanagedWorkspace::open_with_runner(&ws_path, mock_cfg, mock_runner.clone()).unwrap();
        assert_eq!(mock_ws.actor_sandbox_mode(), ActorSandboxMode::Confined);
        mock_ws.set_actor_sandbox_mode(ActorSandboxMode::Networked);
        assert_eq!(mock_ws.actor_sandbox_mode(), ActorSandboxMode::Networked);

        let mock_res = mock_ws.execute_tool(
            "run_command",
            r#"{"command":"pwd","cwd":"sub","timeout_secs":3000}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(mock_res.ok, "mock run_command failed: {mock_res:?}");
        let recs = mock_runner.recorded();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].mode, ActorSandboxMode::Networked);
        assert_eq!(recs[0].cwd.as_deref(), Some("sub"));
        assert_eq!(recs[0].timeout_secs, 750);
        assert_eq!(recs[0].ro_bind_from_live, vec![".git"]);

        let missing_cwd = mock_ws.execute_tool(
            "run_command",
            r#"{"command":"pwd","cwd":"missing_subdir"}"#,
            &ToolContext {
                turn_id: TurnId::new(2),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(!missing_cwd.ok);
        assert_eq!(missing_cwd.error_code.as_deref(), Some("invalid_arguments"));

        // 2. Real-kernel LenrekActorRunner: RO .git mount from live W, cwd execution, and
        //    stub cleanup BEFORE clean_denied_paths_in_shadow runs.
        let mut real_cfg = test_config(roots);
        real_cfg.execution_mode = ExecutionMode::Auto;
        real_cfg.sandbox_exec.helper_exe = Some(PathBuf::from("lenrek"));
        real_cfg.sandbox_exec.exec_arg = "__exec".to_string();
        real_cfg.sandbox_exec.init_arg = "__exec-init".to_string();
        let mut real_ws = UnmanagedWorkspace::open(&ws_path, real_cfg).unwrap();

        let real_res = real_ws.execute_tool(
            "run_command",
            r#"{"command":"pwd && cat ../.git/HEAD && echo child_out > created.txt","cwd":"sub"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(
            real_res.ok,
            "real unmanaged run_command with RO .git mount failed: {}",
            real_res.output_for_api
        );
        let parsed: Value = serde_json::from_str(&real_res.output_for_api).unwrap();
        let stdout = parsed["stdout"].as_str().unwrap();
        assert!(stdout.contains(&ws_path.join("sub").display().to_string()));
        assert!(stdout.contains("ref: refs/heads/main"));

        let sh_path = real_ws.active_shadow.as_ref().unwrap().path.clone();
        assert!(sh_path.join("sub/created.txt").exists());
        assert!(!sh_path.join(".git").exists());
        assert!(!ws_path.join("sub/created.txt").exists());
    }
    #[test]
    fn rejected_delta_respects_exec_bits_and_shadow_lifetime() {
        let tmp = crate::private_tempdir();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let repo = root.join("repo");
        fs::create_dir(&repo).unwrap();
        let mut ws = UnmanagedWorkspace::open(
            &repo,
            test_config(UnmanagedStorageRoots {
                xdg_cache_home: Some(root.join("cache")),
                xdg_data_home: Some(root.join("data")),
                home: Some(root.clone()),
                var_tmp_root: None,
            }),
        )
        .unwrap();
        let write = |ws: &mut UnmanagedWorkspace| {
            assert!(
                ws.execute_tool(
                    "write_file",
                    r#"{"path":"note","content":"one"}"#,
                    &ToolContext::default()
                )
                .ok
            );
        };
        write(&mut ws);
        let StageGovernanceOutcome::ProposalStaged(p) =
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!()
        };
        ws.reject_proposal(p.proposal_id).unwrap();
        assert_eq!(
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap(),
            StageGovernanceOutcome::RejectedProposalUnchanged
        );
        let sh = ws.active_shadow.as_ref().unwrap();
        let sid = sh.id;
        fs::set_permissions(sh.path.join("note"), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap(),
            StageGovernanceOutcome::ProposalStaged(_)
        ));
        ws.discard_shadow(sid).unwrap();
        write(&mut ws);
        assert!(matches!(
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap(),
            StageGovernanceOutcome::ProposalStaged(_)
        ));
        assert!(!repo.join("note").exists());
    }

    /// Commit `after.txt` over `before`, returning the workspace, the project and the undo directory.
    fn committed_edit(tmp: &TempDir) -> (UnmanagedWorkspace, PathBuf, PathBuf, String) {
        let root = fs::canonicalize(tmp.path()).unwrap();
        let project = root.join("project");
        fs::create_dir(&project).unwrap();
        fs::write(project.join("a.txt"), "before\n").unwrap();
        let roots = UnmanagedStorageRoots {
            xdg_cache_home: Some(root.join("cache")),
            xdg_data_home: Some(root.join("data")),
            home: Some(root.join("home")),
            var_tmp_root: None,
        };
        let mut ws = UnmanagedWorkspace::open(&project, test_config(roots)).unwrap();
        assert!(
            ws.execute_tool(
                "write_file",
                r#"{"path":"a.txt","content":"after\n"}"#,
                &ToolContext::default()
            )
            .ok
        );
        let StageGovernanceOutcome::ProposalStaged(proposal) =
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged");
        };
        let head = ws
            .commit_proposal(proposal.proposal_id, "")
            .unwrap()
            .head_hash;
        let undo = root.join("data/len/undo").join(ws.workspace_id());
        (ws, project, undo, head)
    }

    #[test]
    fn recovery_never_overwrites_a_file_someone_else_changed_unless_forced() {
        let tmp = crate::private_tempdir();
        let (mut ws, project, undo, head) = committed_edit(&tmp);
        let record: Value = serde_json::from_slice(
            &fs::read(undo.join("turns").join(undo_record_path(&head))).unwrap(),
        )
        .unwrap();
        // An interrupted second write, after which the user repaired the file by hand.
        interrupt(&undo, "interrupted", "apply", &record["delta"]);
        fs::write(project.join("a.txt"), "repaired by hand\n").unwrap();

        assert!(
            ws.execute_tool(
                "write_file",
                r#"{"path":"b.txt","content":"new\n"}"#,
                &ToolContext::default()
            )
            .ok
        );
        let StageGovernanceOutcome::ProposalStaged(proposal) =
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged");
        };
        let refused = ws.commit_proposal(proposal.proposal_id, "").unwrap_err();
        assert!(matches!(refused, WorkspaceError::LiveDiverged(ref m) if m.contains("a.txt")));

        let plan = ws.stage_revert().unwrap();
        assert_eq!(plan.expected_head, "interrupted");
        assert_eq!(plan.cas_drifted_paths, ["a.txt"]);
        assert!(ws.commit_revert("interrupted", false).is_err());
        assert_eq!(
            fs::read_to_string(project.join("a.txt")).unwrap(),
            "repaired by hand\n"
        );
        ws.commit_revert("interrupted", true).unwrap();
        assert_eq!(
            fs::read_to_string(project.join("a.txt")).unwrap(),
            "before\n"
        );
        assert!(!undo.join("wal.json").exists());
    }

    /// Leave the journal as a crash would.
    fn interrupt(undo: &Path, head: &str, op: &str, delta: &Value) {
        use std::os::unix::fs::OpenOptionsExt;
        let wal = json!({
            "op": op, "undo_id": head, "stage_prefix": ".len-stage", "delta": delta,
        });
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(undo.join("wal.json"))
            .unwrap();
        serde_json::to_writer(file, &wal).unwrap();
    }

    #[test]
    fn reverting_after_an_interruption_restores_the_original_content() {
        for (op, live) in [
            // The edit was recorded, but its WAL was still there.
            ("apply", "after\n"),
            // An earlier /revert had written the file, but not yet moved the pointer.
            ("revert", "before\n"),
        ] {
            let tmp = crate::private_tempdir();
            let (mut ws, project, undo, head) = committed_edit(&tmp);
            let record: Value = serde_json::from_slice(
                &fs::read(undo.join("turns").join(undo_record_path(&head))).unwrap(),
            )
            .unwrap();
            let mut delta: Delta = serde_json::from_value(record["delta"].clone()).unwrap();
            if op == "revert" {
                delta = invert(&delta);
            }
            fs::write(project.join("a.txt"), live).unwrap();
            interrupt(&undo, &head, op, &serde_json::to_value(&delta).unwrap());

            let plan = ws.stage_revert().unwrap();
            let outcome = ws.commit_revert(&plan.expected_head, false).unwrap();
            assert_eq!(outcome.new_head, None, "{op}");
            assert_eq!(
                fs::read_to_string(project.join("a.txt")).unwrap(),
                "before\n",
                "{op}"
            );
            assert!(matches!(
                ws.stage_revert(),
                Err(WorkspaceError::NothingToRevert)
            ));
        }
    }

    #[test]
    fn a_file_replaced_by_a_directory_can_be_reverted_without_force() {
        let tmp = crate::private_tempdir();
        let (mut ws, project, _, _) = committed_edit(&tmp);
        for (tool, args) in [
            ("delete_file", r#"{"path":"a.txt"}"#),
            ("write_file", r#"{"path":"a.txt/inner","content":"x"}"#),
        ] {
            let done = ws.execute_tool(tool, args, &ToolContext::default());
            assert!(done.ok, "{}", done.output_for_api);
        }
        let StageGovernanceOutcome::ProposalStaged(proposal) =
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged");
        };
        ws.commit_proposal(proposal.proposal_id, "").unwrap();
        assert!(project.join("a.txt/inner").exists());
        let plan = ws.stage_revert().unwrap();
        assert!(plan.cas_drifted_paths.is_empty());
        ws.commit_revert(&plan.expected_head, false).unwrap();
        assert_eq!(
            fs::read_to_string(project.join("a.txt")).unwrap(),
            "after\n"
        );
    }
}

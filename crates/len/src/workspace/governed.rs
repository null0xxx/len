//! Governed tier workspace adapter (`lenrek.toml` present):
//! - Enforces Law III states: `Governed`, `GovernedUninitialized` (fail-closed on write),
//!   and `LiveDiverged` (fail-closed on write without mutating `.lenrek/`)
//! - Strictly per-invocation in-memory Law Authorization keyed by `law_hash`
//! - `W ⊥ L` write mask in `WorldStep` and inverted write mask in `/amend` (`LawStep`)
//! - `Profile::Probe` (`check_invariants`) and `Profile::Actor` (`run_command`) with RO protected
//!   bind-mounts and post-command `P(W')` hash verification + CAS restore
//! - 2-phase opaque Governance bridge (`/commit`, `/discard`, `/amend`, `/revert`)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use len_core::{
    ActorSandboxMode, ExecutionMode, GovernanceKind, ProposalId, ShadowId, TurnId, WorkspaceState,
};
use lenrek::fs::{
    BlobSource, LeafKind, MAX_CONFIG_BYTES, MAX_METADATA_JSON_BYTES, SafeDir, UnignoredPutMode,
    materialize_tree_nosync,
};
use lenrek::kernel::{
    AdmittedStep, AuthorizedLaw, CONFIG_FILE, CollapseMode, Delta, DeltaEntry, Entry, LawConfig,
    LawSpec, LenrekError, Metrics, STORE_DIR, StepKind, Tree, VerifiedBaseline, WorldEligibility,
    WorldOutcome, admit_law_step, admit_world_step, assess_world_step, authorize_law_amend,
    authorize_world_law, check_law_orthogonality, check_world_orthogonality, diff, hash_blob,
    hash_law, hash_world, is_ignored, is_protected, matches_prefix, project,
    reject_actor_newly_unignored, verify_newly_unignored_sources,
};
use lenrek::sandbox::{TempDirGuard, new_run_tmp, new_work_shadow};
use lenrek::store::{
    RevertOutcome, WalEntry, commit_admitted, load_verified_baseline, parse_law_toml, plan_revert,
    revert_expected,
};
use serde_json::{Value, json};

use super::actor::{ActorCommandRunner, LenrekActorRunner};
use super::tools::{
    ActorRunTarget, apply_delta_safe, build_actor_command_request, build_unified_diff_preview,
    clean_denied_paths_in_shadow, compute_tree_fingerprint, confined_output_to_tool_result,
    delete_file_safe, edit_file_safe_parsed, format_delta_summary, format_shadow_diff_result,
    glob_safe, grep_safe_with_limit, list_dir_safe_with_limit, no_active_shadow_diff_result,
    parse_edit_args, parse_run_command_preflight, probe_outcomes_to_preview,
    probe_safe_dir_file_meta, read_file_safe_with_limit, resolve_run_command_approval_and_timeout,
    restore_tree_from_checkpoint, run_probes_confined, select_stage_location,
    store_checkpoint_blobs, write_file_safe,
};
use super::{
    AmendStageOutput, CommitOutcome, InvariantPreview, LawAuthPreview, ReadSet,
    RevertCommitOutcome, RevertStageOutput, ShadowStatus, StageGovernanceOutcome, StagedProposal,
    ToolContext, ToolResult, Workspace, WorkspaceConfig, WorkspaceError, WorkspaceInspection,
    inspect_workspace, is_universally_denied_write_path, map_lenrek_error, normalize_dir_path,
    normalize_file_path, opt_str, parse_tool_args, req_str,
};

#[derive(Debug)]
struct CachedAuth {
    law_hash: String,
    cfg_sha256: String,
    auth: AuthorizedLaw,
}

enum TurnCheckpoint {
    NoShadow,
    Snapshot {
        tree: Tree,
        cas_guard: Arc<TempDirGuard>,
        read_set: ReadSet,
    },
}

struct ActiveShadow {
    // Scoped to one immutable baseline. Delta entries include old/new content
    // hashes, executable bits and symlink targets, independent of preview caps.
    rejected_delta: Option<Delta>,
    id: ShadowId,
    _guard: TempDirGuard,
    dir: SafeDir,
    path: PathBuf,
    base_tree: Tree,
    base_law: LawSpec,
    base_head_hash: String,
    base_world_hash: String,
    base_law_hash: String,
    checkpoints: BTreeMap<TurnId, TurnCheckpoint>,
}

struct StagedWorldProposal {
    id: ProposalId,
    baseline: VerifiedBaseline,
    u2: Tree,
    metrics: Metrics,
    eligibility: Option<WorldEligibility>,
    delta: Delta,
}

struct StagedAmendProposal {
    review: super::AmendReview,
    id: ProposalId,
    base: VerifiedBaseline,
    cfg2_hash: String,
    spec2: LawSpec,
    u2: Tree,
    newly_unignored: Tree,
    delta: Delta,
}

struct ReadyGoverned {
    ws_dir: SafeDir,
    objs: SafeDir,
    base: VerifiedBaseline,
    live_law: LawSpec,
    cfg_sha: String,
}

/// Lenrek caps the node and the WAL when it reads them, not when it writes them. Refuse a step
/// over that limit here, or the committed history could no longer be loaded or reverted.
fn ensure_readable_step(step: &AdmittedStep) -> Result<(), WorkspaceError> {
    let node = serde_json::to_vec_pretty(&step.node).map(|b| b.len());
    let wal = serde_json::to_vec_pretty(&WalEntry {
        target_head: Some(step.node.node_hash.clone()),
        delta: step.node.delta.clone(),
    })
    .map(|b| b.len());
    for size in [node, wal] {
        let size = size.map_err(|e| WorkspaceError::Io(e.to_string()))?;
        if size > MAX_METADATA_JSON_BYTES {
            return Err(WorkspaceError::Rejected(format!(
                "this step is too large to record ({} files). Commit it in smaller parts.",
                step.node.delta.len()
            )));
        }
    }
    Ok(())
}

/// Governed workspace adapter wrapping upstream `lenrek`.
pub struct GovernedWorkspace {
    canon_root: PathBuf,
    config: WorkspaceConfig,
    actor_runner: Arc<dyn ActorCommandRunner>,
    read_set: ReadSet,
    auth_cache: Option<CachedAuth>,
    amend_mode: bool,
    active_shadow: Option<ActiveShadow>,
    staged_proposal: Option<StagedWorldProposal>,
    staged_amend: Option<StagedAmendProposal>,
    next_shadow_id: u64,
    next_proposal_id: u64,
}

impl GovernedWorkspace {
    pub fn open(root: &Path, config: WorkspaceConfig) -> Result<Self, WorkspaceError> {
        Self::open_with_runner(root, config, Arc::new(LenrekActorRunner))
    }

    pub fn open_with_runner(
        root: &Path,
        config: WorkspaceConfig,
        actor_runner: Arc<dyn ActorCommandRunner>,
    ) -> Result<Self, WorkspaceError> {
        let canon_root = fs::canonicalize(root).map_err(WorkspaceError::from)?;
        let insp = inspect_workspace(&canon_root)?;
        if insp.state == WorkspaceState::Unmanaged {
            return Err(WorkspaceError::GovernedRequired);
        }
        Ok(Self {
            canon_root,
            config,
            actor_runner,
            read_set: ReadSet::new(),
            auth_cache: None,
            amend_mode: false,
            active_shadow: None,
            staged_proposal: None,
            staged_amend: None,
            next_shadow_id: 1,
            next_proposal_id: 1,
        })
    }

    fn ensure_governed_files_present(&self) -> Result<(), WorkspaceError> {
        let ws_dir = SafeDir::open_root(&self.canon_root).map_err(map_lenrek_error)?;
        match ws_dir
            .leaf_kind_nofollow(CONFIG_FILE)
            .map_err(map_lenrek_error)?
        {
            None => return Err(WorkspaceError::GovernedRequired),
            Some(LeafKind::Symlink | LeafKind::Other) => {
                return Err(WorkspaceError::LiveDiverged(
                    "lenrek.toml must be a regular file".to_string(),
                ));
            }
            Some(LeafKind::RegularFile) => {}
        }
        if ws_dir
            .leaf_kind_nofollow(STORE_DIR)
            .map_err(map_lenrek_error)?
            .is_none()
        {
            return Err(WorkspaceError::GovernedUninitialized(
                "lenrek.toml is present without .lenrek/; run `lenrek init` to initialize"
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn require_ready_governed(&mut self) -> Result<ReadyGoverned, WorkspaceError> {
        self.ensure_governed_files_present()?;
        let (ws_dir, objs, _nodes, verified) =
            load_verified_baseline(&self.canon_root).map_err(|e| match e {
                LenrekError::LiveDiverged { .. } | LenrekError::Tampered(_) => map_lenrek_error(e),
                other => WorkspaceError::LiveDiverged(other.to_string()),
            })?;
        let base = verified.into_baseline();
        let cfg_bytes = ws_dir
            .read_file_bytes_limited(CONFIG_FILE, MAX_CONFIG_BYTES)
            .map_err(map_lenrek_error)?;
        let cfg_sha = hash_blob(&cfg_bytes);
        let cfg_str = std::str::from_utf8(&cfg_bytes)
            .map_err(|_| WorkspaceError::InvalidLawConfig("non-UTF-8 lenrek.toml".to_string()))?;
        let live_law =
            parse_law_toml(cfg_str).map_err(|e| WorkspaceError::InvalidLawConfig(e.to_string()))?;

        if base.law() != &live_law {
            self.auth_cache = None;
            return Err(WorkspaceError::LiveDiverged(
                "lenrek.toml differs from baseline".to_string(),
            ));
        }
        if let Some(cached) = &self.auth_cache
            && (cached.law_hash != base.law_hash() || cached.cfg_sha256 != cfg_sha)
        {
            self.auth_cache = None;
        }
        Ok(ReadyGoverned {
            ws_dir,
            objs,
            base,
            live_law,
            cfg_sha,
        })
    }

    fn active_scan_law(&self, sh: &ActiveShadow) -> LawConfig {
        if self.amend_mode {
            sh.dir
                .read_file_bytes_limited(CONFIG_FILE, MAX_CONFIG_BYTES)
                .ok()
                .and_then(|b| {
                    std::str::from_utf8(&b)
                        .ok()
                        .and_then(|s| parse_law_toml(s).ok())
                })
                .map_or_else(|| sh.base_law.law.clone(), |sp| sp.law)
        } else {
            sh.base_law.law.clone()
        }
    }

    fn ensure_read_permitted(&self) -> Result<WorkspaceInspection, WorkspaceError> {
        inspect_workspace(&self.canon_root)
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

    fn verify_live_read_set(&self, current_head: &str) -> Result<(), WorkspaceError> {
        if self.read_set.live_entries().is_empty() {
            return Ok(());
        }
        let ws_dir = SafeDir::open_root(&self.canon_root).map_err(map_lenrek_error)?;
        self.read_set.verify_live_all(Some(current_head), |path| {
            probe_safe_dir_file_meta(&ws_dir, path)
        })
    }

    fn verify_target_read_drift(&self, rel: &str, head_hash: &str) -> Result<(), WorkspaceError> {
        self.read_set.verify_target(
            rel,
            Some(head_hash),
            self.active_shadow.is_some(),
            |p, use_shadow| {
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
            },
        )
    }

    fn verify_write_mask(&self, rel: &str, base_law: &LawConfig) -> Result<(), WorkspaceError> {
        if self.config.execution_mode == ExecutionMode::ReadOnly {
            return Err(WorkspaceError::ReadOnlyMode);
        }
        if is_universally_denied_write_path(rel) {
            return Err(WorkspaceError::DeniedPath(rel.to_string()));
        }
        if self.amend_mode {
            if rel == CONFIG_FILE {
                return Ok(());
            }
            if is_ignored(base_law, rel) {
                return Err(WorkspaceError::LawOrthogonalityViolation(format!(
                    "ignored path `{rel}` cannot be created or modified in /amend (P3)"
                )));
            }
            if !is_protected(base_law, rel) {
                return Err(WorkspaceError::LawOrthogonalityViolation(format!(
                    "unprotected World path `{rel}` is immutable in /amend"
                )));
            }
            // Also check candidate lenrek.toml in W' if already edited and valid so reclassify-and-edit is caught early.
            if let Some(sh) = &self.active_shadow
                && let Ok(bytes) = sh
                    .dir
                    .read_file_bytes_limited(CONFIG_FILE, MAX_CONFIG_BYTES)
                && let Ok(s) = std::str::from_utf8(&bytes)
                && let Ok(spec2) = parse_law_toml(s)
                && !is_protected(&spec2.law, rel)
            {
                return Err(WorkspaceError::LawOrthogonalityViolation(format!(
                    "cannot un-protect and edit `{rel}` in the same /amend step"
                )));
            }
            Ok(())
        } else {
            if rel == CONFIG_FILE || is_protected(base_law, rel) {
                return Err(WorkspaceError::LawOrthogonalityViolation(format!(
                    "protected Law path `{rel}` is immutable in WorldStep (use /amend)"
                )));
            }
            if is_ignored(base_law, rel) {
                return Err(WorkspaceError::Rejected(format!(
                    "WorldStep cannot touch ignored path `{rel}`"
                )));
            }
            Ok(())
        }
    }

    fn ensure_shadow_and_checkpoint(
        &mut self,
        turn_id: TurnId,
    ) -> Result<ShadowId, WorkspaceError> {
        if let Some(sh) = &self.active_shadow {
            let expected_head = sh.base_head_hash.clone();
            let sid = sh.id;
            let already_checkpointed = sh.checkpoints.contains_key(&turn_id);
            let ready = self.require_ready_governed()?;
            if ready.base.head().node_hash != expected_head {
                return Err(WorkspaceError::CasConflict(
                    "baseline HEAD advanced concurrently while shadow was active".to_string(),
                ));
            }
            if already_checkpointed {
                return Ok(sid);
            }
            let sh = self
                .active_shadow
                .as_ref()
                .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;
            let scan_law = self.active_scan_law(sh);
            let snap_tree = sh.dir.scan_tree(&scan_law).map_err(map_lenrek_error)?;
            let cas_guard = Arc::new(new_run_tmp(&self.canon_root).map_err(map_lenrek_error)?);
            let cas_dir = SafeDir::open_root(&cas_guard.path).map_err(map_lenrek_error)?;
            let d_base = diff(&sh.base_tree, &snap_tree);
            store_checkpoint_blobs(&sh.dir, &cas_dir, &d_base)?;
            if let Some(sh_mut) = &mut self.active_shadow {
                sh_mut.checkpoints.insert(
                    turn_id,
                    TurnCheckpoint::Snapshot {
                        tree: snap_tree,
                        cas_guard,
                        read_set: self.read_set.clone(),
                    },
                );
            }
            return Ok(sid);
        }

        let ready = self.require_ready_governed()?;
        let head_hash = ready.base.head().node_hash.clone();
        self.verify_live_read_set(&head_hash)?;

        let use_store_tmp = self.config.execution_mode != ExecutionMode::Shadow;
        let guard = new_work_shadow(&self.canon_root, use_store_tmp).map_err(map_lenrek_error)?;
        let sh_dir = SafeDir::open_root(&guard.path).map_err(map_lenrek_error)?;
        materialize_tree_nosync(
            &BlobSource::Cas(&ready.objs),
            &sh_dir,
            ready.base.tree(),
            true,
        )
        .map_err(map_lenrek_error)?;
        if sh_dir
            .scan_tree(&ready.base.law().law)
            .map_err(map_lenrek_error)?
            != *ready.base.tree()
        {
            return Err(WorkspaceError::CasConflict(
                "shadow tree verification failed after materialization".to_string(),
            ));
        }

        let sid = ShadowId::new(self.next_shadow_id);
        self.next_shadow_id += 1;
        let mut checkpoints = BTreeMap::new();
        checkpoints.insert(turn_id, TurnCheckpoint::NoShadow);

        let path = guard.path.clone();
        self.active_shadow = Some(ActiveShadow {
            rejected_delta: None,
            id: sid,
            _guard: guard,
            dir: sh_dir,
            path,
            base_tree: ready.base.tree().clone(),
            base_law: ready.base.law().clone(),
            base_head_hash: head_hash,
            base_world_hash: ready.base.world_hash().to_string(),
            base_law_hash: ready.base.law_hash().to_string(),
            checkpoints,
        });
        Ok(sid)
    }

    fn build_law_auth_preview(
        &self,
        law_hash: &str,
        world_hash: &str,
        head_hash: Option<&str>,
        spec: &LawSpec,
    ) -> LawAuthPreview {
        let invariants: Vec<InvariantPreview> = spec
            .invariant
            .iter()
            .map(|inv| InvariantPreview {
                name: inv.name.clone(),
                cmd: inv.cmd.clone(),
                weight: inv.weight,
            })
            .collect();
        let mut lines = Vec::new();
        lines.push(format!(
            "Law Authorization: L={} W={}",
            &law_hash[..12.min(law_hash.len())],
            &world_hash[..12.min(world_hash.len())]
        ));
        if let Some(h) = head_hash {
            lines.push(format!("HEAD: {}", &h[..12.min(h.len())]));
        }
        lines.push(format!("read_allow: {:?}", spec.law.read_allow));
        lines.push(format!("rw_allow (ELEVATED): {:?}", spec.law.rw_allow));
        lines.push(format!("env_allow: {:?}", spec.law.env_allow));
        for inv in &spec.invariant {
            lines.push(format!(
                "invariant `{}` (w={}): {:?}",
                inv.name, inv.weight, inv.cmd
            ));
        }
        LawAuthPreview {
            law_hash: law_hash.to_string(),
            world_hash: world_hash.to_string(),
            head_hash: head_hash.map(str::to_string),
            read_allow: spec.law.read_allow.clone(),
            rw_allow: spec.law.rw_allow.clone(),
            env_allow: spec.law.env_allow.clone(),
            invariants,
            formatted_summary: lines.join("\n"),
        }
    }

    fn get_or_mint_auth(
        &mut self,
        base: &VerifiedBaseline,
        live_law: &LawSpec,
        cfg_sha: &str,
    ) -> Result<AuthorizedLaw, WorkspaceError> {
        if let Some(cached) = &self.auth_cache
            && cached.law_hash == base.law_hash()
            && cached.cfg_sha256 == cfg_sha
        {
            return Ok(cached.auth.clone());
        }
        if self.config.trust_law {
            let auth = authorize_world_law(base, live_law, true).map_err(map_lenrek_error)?;
            self.auth_cache = Some(CachedAuth {
                law_hash: base.law_hash().to_string(),
                cfg_sha256: cfg_sha.to_string(),
                auth: auth.clone(),
            });
            return Ok(auth);
        }
        let preview = self.build_law_auth_preview(
            base.law_hash(),
            base.world_hash(),
            Some(&base.head().node_hash),
            live_law,
        );
        Err(WorkspaceError::LawAuthorizationRequired {
            law_hash: base.law_hash().to_string(),
            preview: Box::new(preview),
        })
    }

    fn restore_shadow_delta_from_cas(
        &self,
        sh_dir: &SafeDir,
        objs: &SafeDir,
        delta: &[DeltaEntry],
        source_law: Option<&LawConfig>,
        target_law: Option<&LawConfig>,
    ) -> Result<(), WorkspaceError> {
        if delta.is_empty() {
            return Ok(());
        }
        let stage_tmp = new_run_tmp(&self.canon_root).map_err(map_lenrek_error)?;
        let stage_dir = SafeDir::open_root(&stage_tmp.path).map_err(map_lenrek_error)?;
        let stage_loc = select_stage_location(sh_dir, &stage_dir, ".len-restore")?;
        apply_delta_safe(
            sh_dir,
            &BlobSource::Cas(objs),
            stage_loc,
            delta,
            source_law,
            target_law,
            UnignoredPutMode::PreserveIfMatchingOrRestore,
        )
    }

    fn verify_and_restore_protected_post_actor(
        &self,
        sh: &ActiveShadow,
        objs: &SafeDir,
    ) -> Result<Tree, WorkspaceError> {
        let mut tampered_paths: BTreeSet<String> =
            clean_denied_paths_in_shadow(&sh.dir, &sh.base_tree, Some(objs), &self.canon_root)?
                .into_iter()
                .collect();

        // 1. Check `lenrek.toml` BEFORE scanning with `sh.base_law.law`.
        let expected_cfg = sh.base_tree.get(CONFIG_FILE).cloned();
        let cfg_intact = match (sh.dir.leaf_kind_nofollow(CONFIG_FILE), &expected_cfg) {
            (Ok(Some(LeafKind::RegularFile)), Some(Entry::File { sha256, .. })) => sh
                .dir
                .read_file_bytes_limited(CONFIG_FILE, MAX_CONFIG_BYTES)
                .ok()
                .is_some_and(|b| hash_blob(&b) == *sha256),
            _ => false,
        };
        if !cfg_intact {
            tampered_paths.insert(CONFIG_FILE.to_string());
            if let Some(exp) = &expected_cfg {
                let restore_delta = vec![lenrek::kernel::DeltaEntry {
                    path: CONFIG_FILE.to_string(),
                    old: None,
                    new: Some(exp.clone()),
                }];
                self.restore_shadow_delta_from_cas(
                    &sh.dir,
                    objs,
                    &restore_delta,
                    None,
                    Some(&sh.base_law.law),
                )?;
            }
        }

        // 2. Scan W' under immutable `sh.base_law.law` and check protected projection P(W') vs P(U_1).
        let u2 = sh
            .dir
            .scan_tree(&sh.base_law.law)
            .map_err(map_lenrek_error)?;
        let (_, p1) = project(&sh.base_tree, &sh.base_law.law);
        let (_, p2) = project(&u2, &sh.base_law.law);

        if p2 != p1 {
            let restore_delta = diff(&p2, &p1);
            for d in &restore_delta {
                tampered_paths.insert(d.path.clone());
            }
            self.restore_shadow_delta_from_cas(
                &sh.dir,
                objs,
                &restore_delta,
                Some(&sh.base_law.law),
                Some(&sh.base_law.law),
            )?;
        }

        if !tampered_paths.is_empty() {
            let list: Vec<String> = tampered_paths.into_iter().collect();
            return Err(WorkspaceError::LawOrthogonalityViolation(format!(
                "actor modified protected path(s) and CAS restored: {}",
                list.join(", ")
            )));
        }

        Ok(u2)
    }

    fn verify_and_restore_amend_post_actor(
        &self,
        sh: &ActiveShadow,
        objs: &SafeDir,
    ) -> Result<Tree, WorkspaceError> {
        let denied =
            clean_denied_paths_in_shadow(&sh.dir, &sh.base_tree, Some(objs), &self.canon_root)?;

        // Scan W' with immutable base law C1 FIRST so unprotected World mutations are ALWAYS
        // detected and CAS-restored even if the actor command deleted or corrupted `lenrek.toml`.
        let u2_base = sh
            .dir
            .scan_tree(&sh.base_law.law)
            .map_err(map_lenrek_error)?;
        let (w1, _) = project(&sh.base_tree, &sh.base_law.law);
        let (w2, _) = project(&u2_base, &sh.base_law.law);
        if w1 != w2 {
            // Restore modified World entries in /amend mode
            let restore_delta = diff(&w2, &w1);
            self.restore_shadow_delta_from_cas(
                &sh.dir,
                objs,
                &restore_delta,
                Some(&sh.base_law.law),
                Some(&sh.base_law.law),
            )?;
            return Err(WorkspaceError::LawOrthogonalityViolation(
                "actor modified unprotected World paths during /amend".to_string(),
            ));
        }

        if !denied.is_empty() {
            return Err(WorkspaceError::LawOrthogonalityViolation(format!(
                "actor created or modified universally denied path(s) during /amend and was cleaned: {}",
                denied.join(", ")
            )));
        }

        let cfg2_bytes = sh
            .dir
            .read_file_bytes_limited(CONFIG_FILE, MAX_CONFIG_BYTES)
            .map_err(map_lenrek_error)?;
        let cfg2_str = std::str::from_utf8(&cfg2_bytes)
            .map_err(|_| WorkspaceError::InvalidLawConfig("non-UTF-8 lenrek.toml".to_string()))?;
        let spec2 = parse_law_toml(cfg2_str)
            .map_err(|e| WorkspaceError::InvalidLawConfig(e.to_string()))?;
        let u2 = if spec2.law == sh.base_law.law {
            u2_base
        } else {
            sh.dir.scan_tree(&spec2.law).map_err(map_lenrek_error)?
        };
        reject_actor_newly_unignored(&u2, &sh.base_law.law).map_err(map_lenrek_error)?;
        Ok(u2)
    }

    fn probe_and_stage_internal(
        &mut self,
        base: VerifiedBaseline,
        objs: &SafeDir,
        u2: Tree,
        delta: Delta,
        auth: AuthorizedLaw,
        cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<StagedProposal, WorkspaceError> {
        let sh = self
            .active_shadow
            .as_ref()
            .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;

        let has_store = self.config.execution_mode != ExecutionMode::Shadow;
        let rep = run_probes_confined(
            &self.canon_root,
            &BlobSource::Dir(&sh.dir),
            &u2,
            &auth,
            has_store,
            &self.config.sandbox_exec,
            cancel_fd,
        )?;

        let (udiff, _) = build_unified_diff_preview(
            &delta,
            &BlobSource::Cas(objs),
            &BlobSource::Dir(&sh.dir),
            Some(&base.law().law),
            Some(&base.law().law),
        )?;
        let diff_entries =
            format_delta_summary(&delta, Some(&base.law().law), Some(&base.law().law));
        let e_before = base.head().after.energy;
        let e_after = rep.metrics.energy;

        let (eligibility, admissibility_error) =
            match assess_world_step(&base, &u2, &auth, &rep.metrics) {
                Ok(kind) => (Some(kind), None),
                Err(LenrekError::Rejected(reason)) => {
                    (None, Some(LenrekError::Rejected(reason).to_string()))
                }
                Err(other) => return Err(map_lenrek_error(other)),
            };
        let admissible = eligibility.is_some();
        let needs_confirm = self.config.execution_mode != ExecutionMode::Auto
            || eligibility != Some(WorldEligibility::StrictImprovement);

        let pid = ProposalId::new(self.next_proposal_id);
        self.next_proposal_id += 1;
        let preview = format!(
            "{} changed file(s), E: {} -> {}\n{udiff}",
            delta.len(),
            e_before,
            e_after
        );
        let probes = probe_outcomes_to_preview(&rep.outcomes);

        self.staged_proposal = Some(StagedWorldProposal {
            id: pid,
            baseline: base,
            u2,
            metrics: rep.metrics,
            eligibility,
            delta,
        });

        Ok(StagedProposal {
            proposal_id: pid,
            preview,
            diff_entries,
            energy_before: e_before,
            energy_after: e_after,
            needs_confirm,
            dry_run_only: self.config.execution_mode == ExecutionMode::Shadow,
            admissible,
            admissibility_error,
            probes,
        })
    }

    fn exec_shadow_diff_impl(&self, args: &Value) -> Result<ToolResult, WorkspaceError> {
        let _ = self.ensure_read_permitted()?;
        let filter = opt_str(args, "path")?
            .map(normalize_dir_path)
            .transpose()?
            .flatten();
        let Some(sh) = &self.active_shadow else {
            return no_active_shadow_diff_result();
        };

        let (_, objs, _, _) = load_verified_baseline(&self.canon_root).map_err(map_lenrek_error)?;
        let scan_law = self.active_scan_law(sh);
        let u2 = sh.dir.scan_tree(&scan_law).map_err(map_lenrek_error)?;
        let mut delta = diff(&sh.base_tree, &u2);
        if let Some(ref pref) = filter {
            delta.retain(|d| d.path == *pref || matches_prefix(&d.path, pref));
        }
        format_shadow_diff_result(
            sh.id,
            &delta,
            &BlobSource::Cas(&objs),
            &BlobSource::Dir(&sh.dir),
            Some(&sh.base_law.law),
            Some(&scan_law),
        )
    }

    fn exec_check_invariants_impl(
        &mut self,
        ctx: &ToolContext<'_>,
        consent: Option<&LawAuthPreview>,
    ) -> Result<ToolResult, WorkspaceError> {
        if self.config.execution_mode == ExecutionMode::ReadOnly {
            return Err(WorkspaceError::ReadOnlyMode);
        }
        let ready = self.require_ready_governed()?;
        if let Some(sh) = &self.active_shadow
            && (ready.base.head().node_hash != sh.base_head_hash
                || ready.base.world_hash() != sh.base_world_hash
                || ready.base.law_hash() != sh.base_law_hash)
        {
            return Err(WorkspaceError::CasConflict(
                "repository HEAD changed since shadow creation".to_string(),
            ));
        }
        if let Some(shown) = consent {
            let current = self.build_law_auth_preview(
                ready.base.law_hash(),
                ready.base.world_hash(),
                Some(&ready.base.head().node_hash),
                &ready.live_law,
            );
            if shown != &current {
                return Err(WorkspaceError::BaselineDrifted(
                    "project changed during check authorization".into(),
                ));
            }
            self.auth_cache = Some(CachedAuth {
                law_hash: ready.base.law_hash().to_string(),
                cfg_sha256: ready.cfg_sha.clone(),
                auth: authorize_world_law(&ready.base, &ready.live_law, true)
                    .map_err(map_lenrek_error)?,
            });
        }
        let auth = self.get_or_mint_auth(&ready.base, &ready.live_law, &ready.cfg_sha)?;
        let has_store = self.config.execution_mode != ExecutionMode::Shadow;

        let (rep, sid) = if let Some(sh) = &self.active_shadow {
            let u2 = sh
                .dir
                .scan_tree(&ready.base.law().law)
                .map_err(map_lenrek_error)?;
            let rep = run_probes_confined(
                &self.canon_root,
                &BlobSource::Dir(&sh.dir),
                &u2,
                &auth,
                has_store,
                &self.config.sandbox_exec,
                ctx.cancel_fd,
            )?;
            (rep, Some(sh.id))
        } else {
            let rep = run_probes_confined(
                &self.canon_root,
                &BlobSource::Cas(&ready.objs),
                ready.base.tree(),
                &auth,
                false,
                &self.config.sandbox_exec,
                ctx.cancel_fd,
            )?;
            (rep, None)
        };

        let outcomes = probe_outcomes_to_preview(&rep.outcomes);
        let payload = serde_json::to_string(&json!({
            "ok": true,
            "energy_before": ready.base.head().after.energy,
            "energy_after": rep.metrics.energy,
            "passed": rep.metrics.passed,
            "outcomes": outcomes,
        }))
        .map_err(|e| WorkspaceError::Io(e.to_string()))?;
        Ok(ToolResult::success(
            payload,
            Some(format!("invariants E={}", rep.metrics.energy)),
            sid,
            false,
            None,
        ))
    }

    fn exec_write_file_impl(
        &mut self,
        args: &Value,
        turn_id: TurnId,
    ) -> Result<ToolResult, WorkspaceError> {
        let rel = normalize_file_path(req_str(args, "path")?)?;
        let content = req_str(args, "content")?;
        let expected_sha = opt_str(args, "expected_sha256")?;
        let ready = self.require_ready_governed()?;
        let head_hash = ready.base.head().node_hash.clone();
        self.verify_write_mask(&rel, &ready.base.law().law)?;
        self.verify_target_read_drift(&rel, &head_hash)?;
        let shadow_was_none = self.active_shadow.is_none();
        let sid = self.ensure_shadow_and_checkpoint(turn_id)?;
        let res = (|| -> Result<ToolResult, WorkspaceError> {
            let sh = self
                .active_shadow
                .as_ref()
                .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;
            let (sha, changed, mut snap) = write_file_safe(&sh.dir, &rel, content, expected_sha)?;
            snap.head = Some(sh.base_head_hash.clone());
            self.read_set.record_shadow(rel.clone(), snap);
            let scan_law = self.active_scan_law(sh);
            let u2 = sh.dir.scan_tree(&scan_law).map_err(map_lenrek_error)?;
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
        let ready = self.require_ready_governed()?;
        let head_hash = ready.base.head().node_hash.clone();
        self.verify_write_mask(&rel, &ready.base.law().law)?;
        self.verify_target_read_drift(&rel, &head_hash)?;
        let shadow_was_none = self.active_shadow.is_none();
        let sid = self.ensure_shadow_and_checkpoint(turn_id)?;
        let res = (|| -> Result<ToolResult, WorkspaceError> {
            let sh = self
                .active_shadow
                .as_ref()
                .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;
            let (norm, line_ending, hunks, sha, mut snap) =
                edit_file_safe_parsed(&sh.dir, &rel, expected_sha256, edits)?;
            snap.head = Some(sh.base_head_hash.clone());
            self.read_set.record_shadow(norm.clone(), snap);
            let scan_law = self.active_scan_law(sh);
            let u2 = sh.dir.scan_tree(&scan_law).map_err(map_lenrek_error)?;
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
        let ready = self.require_ready_governed()?;
        let head_hash = ready.base.head().node_hash.clone();
        self.verify_write_mask(&rel, &ready.base.law().law)?;
        self.verify_target_read_drift(&rel, &head_hash)?;
        let shadow_was_none = self.active_shadow.is_none();
        let sid = self.ensure_shadow_and_checkpoint(turn_id)?;
        let res = (|| -> Result<ToolResult, WorkspaceError> {
            let sh = self
                .active_shadow
                .as_ref()
                .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;
            let norm = delete_file_safe(&sh.dir, &rel)?;
            self.read_set.record_shadow_deleted(&norm);
            let scan_law = self.active_scan_law(sh);
            let u2 = sh.dir.scan_tree(&scan_law).map_err(map_lenrek_error)?;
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
        let ready = self.require_ready_governed()?;
        let timeout_secs = resolve_run_command_approval_and_timeout(
            args,
            self.config.execution_mode,
            &self.config,
            ctx.command_approved,
        )?;

        let shadow_was_none = self.active_shadow.is_none();
        let sid = self.ensure_shadow_and_checkpoint(ctx.turn_id)?;
        let (w_prime_path, before_tree, scan_law) = {
            let sh = self
                .active_shadow
                .as_ref()
                .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;
            let law = self.active_scan_law(sh);
            let t = sh.dir.scan_tree(&law).map_err(map_lenrek_error)?;
            (sh.path.clone(), t, law)
        };

        let req = build_actor_command_request(
            ActorRunTarget {
                ws_root: &self.canon_root,
                w_prime: &w_prime_path,
                law: &scan_law,
                ro_bind_protected: !self.amend_mode,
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
        let after_tree = if !self.amend_mode {
            self.verify_and_restore_protected_post_actor(sh, &ready.objs)?
        } else {
            self.verify_and_restore_amend_post_actor(sh, &ready.objs)?
        };

        let mutation_applied = after_tree != before_tree;
        let fp = compute_tree_fingerprint(&after_tree);
        confined_output_to_tool_result(&out, sid, mutation_applied, fp)
    }
}

impl Workspace for GovernedWorkspace {
    fn state(&self) -> WorkspaceState {
        inspect_workspace(&self.canon_root)
            .map(|i| i.state)
            .unwrap_or(WorkspaceState::LiveDiverged)
    }

    fn inspection(&self) -> WorkspaceInspection {
        let mut insp =
            inspect_workspace(&self.canon_root).unwrap_or_else(|e| WorkspaceInspection {
                state: WorkspaceState::LiveDiverged,
                root: self.canon_root.clone(),
                detail: Some(e.to_string()),
                head_hash: None,
                world_hash: None,
                law_hash: None,
                energy: None,
                chain_len: None,
                active_shadow: None,
            });
        insp.active_shadow = self.active_shadow.as_ref().map(|sh| ShadowStatus {
            shadow_id: sh.id,
            changed_files: self.dirty_file_count(),
            amend_mode: self.amend_mode,
        });
        insp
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
        let scan_law = self.active_scan_law(sh);
        sh.dir
            .scan_tree(&scan_law)
            .map(|u2| diff(&sh.base_tree, &u2).len())
            .unwrap_or(0)
    }

    fn is_amend_mode(&self) -> bool {
        self.amend_mode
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
                .ensure_read_permitted()
                .and_then(|_| self.open_active_or_live_dir())
                .and_then(|dir| list_dir_safe_with_limit(&dir, &args, self.config.max_dir_entries))
                .map(|mut r| {
                    r.shadow_id = self.active_shadow_id();
                    r
                }),
            "read_file" => self.ensure_read_permitted().and_then(|insp| {
                let dir = self.open_active_or_live_dir()?;
                let effective_head = self
                    .active_shadow
                    .as_ref()
                    .map_or(insp.head_hash, |sh| Some(sh.base_head_hash.clone()));
                let (mut r, rel, snap) = read_file_safe_with_limit(
                    &dir,
                    &args,
                    effective_head,
                    self.config.max_read_bytes,
                )?;
                if self.active_shadow.is_some() {
                    self.read_set.record_shadow(rel, snap);
                } else {
                    self.read_set.record_live(rel, snap);
                }
                r.shadow_id = self.active_shadow_id();
                Ok(r)
            }),
            "glob" => self
                .ensure_read_permitted()
                .and_then(|_| self.open_active_or_live_dir())
                .and_then(|dir| glob_safe(&dir, &args))
                .map(|mut r| {
                    r.shadow_id = self.active_shadow_id();
                    r
                }),
            "grep" => self
                .ensure_read_permitted()
                .and_then(|_| self.open_active_or_live_dir())
                .and_then(|dir| grep_safe_with_limit(&dir, &args, self.config.max_search_matches))
                .map(|mut r| {
                    r.shadow_id = self.active_shadow_id();
                    r
                }),
            "shadow_diff" => self.exec_shadow_diff_impl(&args),
            "write_file" => self.exec_write_file_impl(&args, ctx.turn_id),
            "edit_file" => self.exec_edit_file_impl(&args, ctx.turn_id),
            "delete_file" => self.exec_delete_file_impl(&args, ctx.turn_id),
            "check_invariants" => self.exec_check_invariants_impl(ctx, None),
            "run_command" => self.exec_run_command_impl(&args, ctx),
            other => Err(WorkspaceError::InvalidArguments(format!(
                "unknown tool `{other}`"
            ))),
        };
        res.unwrap_or_else(|e| ToolResult::from_error(&e, self.active_shadow_id()))
    }

    fn check_invariants(
        &mut self,
        raw: &str,
        ctx: &ToolContext<'_>,
        consent: Option<&LawAuthPreview>,
    ) -> Result<ToolResult, WorkspaceError> {
        parse_tool_args(raw)?;
        self.exec_check_invariants_impl(ctx, consent)
    }

    fn clear_law_authorization(&mut self) {
        self.auth_cache = None;
    }

    fn rollback_turn(&mut self, turn_id: TurnId) -> Result<(), WorkspaceError> {
        let cp_opt = {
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
            cp
        };

        match cp_opt {
            TurnCheckpoint::NoShadow => {
                self.active_shadow = None;
                self.staged_proposal = None;
                self.staged_amend = None;
                self.read_set.clear_shadow();
            }
            TurnCheckpoint::Snapshot {
                tree,
                cas_guard,
                read_set,
            } => {
                let sh = self
                    .active_shadow
                    .as_ref()
                    .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;
                let scan_law = self.active_scan_law(sh);
                let (_, objs, _, _) =
                    load_verified_baseline(&self.canon_root).map_err(map_lenrek_error)?;
                let current_tree = sh.dir.scan_tree(&scan_law).map_err(map_lenrek_error)?;
                let cas_dir = SafeDir::open_root(&cas_guard.path).map_err(map_lenrek_error)?;
                let target_law = if self.amend_mode {
                    match tree.get(CONFIG_FILE) {
                        Some(Entry::File { sha256, .. }) => cas_dir
                            .read_file_bytes_limited(sha256, MAX_CONFIG_BYTES)
                            .or_else(|_| objs.read_file_bytes_limited(sha256, MAX_CONFIG_BYTES))
                            .ok()
                            .and_then(|b| {
                                std::str::from_utf8(&b)
                                    .ok()
                                    .and_then(|s| parse_law_toml(s).ok())
                            })
                            .map_or_else(|| scan_law.clone(), |sp| sp.law),
                        _ => scan_law.clone(),
                    }
                } else {
                    scan_law
                };
                let stage_tmp = new_run_tmp(&self.canon_root).map_err(map_lenrek_error)?;
                let stage_dir = SafeDir::open_root(&stage_tmp.path).map_err(map_lenrek_error)?;
                restore_tree_from_checkpoint(
                    &sh.dir,
                    &current_tree,
                    &tree,
                    &sh.base_tree,
                    &cas_dir,
                    &BlobSource::Cas(&objs),
                    &stage_dir,
                    &target_law,
                )?;
                self.staged_proposal = None;
                self.staged_amend = None;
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
        if self.amend_mode {
            return Err(WorkspaceError::Rejected(
                "finish or cancel /amend before staging WorldStep".to_string(),
            ));
        }
        let ready = self.require_ready_governed()?;
        let Some(sh) = &self.active_shadow else {
            return Ok(StageGovernanceOutcome::NoChanges);
        };
        if ready.base.head().node_hash != sh.base_head_hash
            || ready.base.world_hash() != sh.base_world_hash
            || ready.base.law_hash() != sh.base_law_hash
        {
            return Err(WorkspaceError::CasConflict(
                "repository HEAD changed since shadow creation".to_string(),
            ));
        }
        let u2 = sh
            .dir
            .scan_tree(&ready.base.law().law)
            .map_err(map_lenrek_error)?;
        let delta = diff(ready.base.tree(), &u2);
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
        let (_, p1) = project(ready.base.tree(), &ready.base.law().law);
        check_world_orthogonality(
            &delta,
            &ready.base.law().law,
            &p1,
            &u2,
            &ready.base.law().law,
        )
        .map_err(|e| WorkspaceError::LawOrthogonalityViolation(e.to_string()))?;

        if kind == GovernanceKind::TurnEnd && sh.rejected_delta.as_ref() == Some(&delta) {
            return Ok(StageGovernanceOutcome::RejectedProposalUnchanged);
        }
        match self.get_or_mint_auth(&ready.base, &ready.live_law, &ready.cfg_sha) {
            Ok(auth) => {
                let staged =
                    self.probe_and_stage_internal(ready.base, &ready.objs, u2, delta, auth, None)?;
                Ok(StageGovernanceOutcome::ProposalStaged(staged))
            }
            Err(WorkspaceError::LawAuthorizationRequired { law_hash, preview }) => {
                Ok(StageGovernanceOutcome::LawAuthNeeded { law_hash, preview })
            }
            Err(e) => Err(e),
        }
    }

    fn authorize_and_stage(
        &mut self,
        approved: bool,
        cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<StagedProposal, WorkspaceError> {
        if !approved {
            return Err(WorkspaceError::LawAuthDeclined(
                "user declined law authorization".to_string(),
            ));
        }
        let ready = self.require_ready_governed()?;
        let sh = self
            .active_shadow
            .as_ref()
            .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;
        if ready.base.head().node_hash != sh.base_head_hash
            || ready.base.world_hash() != sh.base_world_hash
            || ready.base.law_hash() != sh.base_law_hash
        {
            return Err(WorkspaceError::BaselineDrifted(
                "baseline changed during law authorization".to_string(),
            ));
        }

        let auth =
            authorize_world_law(&ready.base, &ready.live_law, true).map_err(map_lenrek_error)?;
        self.auth_cache = Some(CachedAuth {
            law_hash: ready.base.law_hash().to_string(),
            cfg_sha256: ready.cfg_sha,
            auth: auth.clone(),
        });

        let u2 = sh
            .dir
            .scan_tree(&ready.base.law().law)
            .map_err(map_lenrek_error)?;
        let delta = diff(ready.base.tree(), &u2);
        if delta.is_empty() {
            return Err(WorkspaceError::Rejected(
                "empty WorldStep delta".to_string(),
            ));
        }
        if let Some(denied) = delta
            .iter()
            .find(|d| is_universally_denied_write_path(&d.path))
        {
            return Err(WorkspaceError::DeniedPath(denied.path.clone()));
        }
        let (_, p1) = project(ready.base.tree(), &ready.base.law().law);
        check_world_orthogonality(
            &delta,
            &ready.base.law().law,
            &p1,
            &u2,
            &ready.base.law().law,
        )
        .map_err(|e| WorkspaceError::LawOrthogonalityViolation(e.to_string()))?;

        self.probe_and_stage_internal(ready.base, &ready.objs, u2, delta, auth, cancel_fd)
    }

    fn commit_proposal(
        &mut self,
        proposal_id: ProposalId,
        message: &str,
    ) -> Result<CommitOutcome, WorkspaceError> {
        if matches!(
            self.config.execution_mode,
            ExecutionMode::Shadow | ExecutionMode::ReadOnly
        ) {
            return Err(WorkspaceError::Rejected(
                "commit forbidden in shadow or read-only mode".to_string(),
            ));
        }
        let (exp_world, exp_law, exp_head) = {
            let staged = self
                .staged_proposal
                .as_ref()
                .ok_or(WorkspaceError::ProposalNotFound(proposal_id))?;
            if staged.id != proposal_id {
                return Err(WorkspaceError::ProposalNotFound(proposal_id));
            }
            (
                staged.baseline.world_hash().to_string(),
                staged.baseline.law_hash().to_string(),
                staged.baseline.head().node_hash.clone(),
            )
        };
        let ready = self.require_ready_governed()?;
        if ready.base.head().node_hash != exp_head
            || ready.base.world_hash() != exp_world
            || ready.base.law_hash() != exp_law
        {
            return Err(WorkspaceError::CasConflict(
                "repository HEAD modified concurrently before commit (shadow preserved)"
                    .to_string(),
            ));
        }
        let auth = self.get_or_mint_auth(&ready.base, &ready.live_law, &ready.cfg_sha)?;
        let staged = self
            .staged_proposal
            .as_ref()
            .ok_or(WorkspaceError::ProposalNotFound(proposal_id))?;
        let sh = self
            .active_shadow
            .as_ref()
            .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;

        let collapse_mode = match (self.config.execution_mode, staged.eligibility) {
            (_, None) => return Err(WorkspaceError::Rejected("inadmissible WorldStep".into())),
            (ExecutionMode::Auto, Some(WorldEligibility::StrictImprovement)) => CollapseMode::Auto,
            (ExecutionMode::Auto | ExecutionMode::Ask, _) => CollapseMode::Ask,
            (ExecutionMode::ReadOnly | ExecutionMode::Shadow, _) => CollapseMode::Never,
        };

        let outcome = admit_world_step(
            &staged.baseline,
            &staged.u2,
            &auth,
            staged.metrics.clone(),
            collapse_mode,
            || Ok(true),
            Some(message.to_string()),
        )
        .map_err(map_lenrek_error)?;

        let admitted: AdmittedStep = match outcome {
            WorldOutcome::Admitted(step) => *step,
            WorldOutcome::DryRun { .. } => {
                return Err(WorkspaceError::Rejected(
                    "dry-run cannot commit".to_string(),
                ));
            }
        };

        ensure_readable_step(&admitted)?;

        // CAS commit; on conflict, keep active_shadow intact so user's work is never lost!
        commit_admitted(
            &self.canon_root,
            &sh.dir,
            &admitted,
            Some((&exp_world, &exp_law, &exp_head)),
        )
        .map_err(|e| match e {
            LenrekError::Tampered(m) | LenrekError::Rejected(m) => WorkspaceError::CasConflict(m),
            other => map_lenrek_error(other),
        })?;

        let changed_files = staged.delta.len();
        self.active_shadow = None;
        self.staged_proposal = None;
        self.read_set.clear_all();

        Ok(CommitOutcome {
            head_hash: admitted.node.node_hash,
            world_hash: Some(admitted.node.w2),
            law_hash: Some(admitted.node.l2),
            energy: Some(admitted.node.after.energy),
            changed_files,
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
        if self
            .staged_amend
            .as_ref()
            .is_some_and(|p| p.id == proposal_id)
        {
            self.staged_amend = None;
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
        self.staged_amend = None;
        self.amend_mode = false;
        self.read_set.clear_shadow();
        Ok(())
    }

    fn enter_amend_mode(&mut self) -> Result<(), WorkspaceError> {
        if self.config.execution_mode == ExecutionMode::ReadOnly {
            return Err(WorkspaceError::ReadOnlyMode);
        }
        if self.config.execution_mode == ExecutionMode::Shadow {
            return Err(WorkspaceError::Rejected(
                "commit_amend forbidden in shadow mode".to_string(),
            ));
        }
        let _ = self.require_ready_governed()?;
        if self.dirty_file_count() > 0 {
            return Err(WorkspaceError::Rejected(
                "commit or discard pending WorldStep shadow changes before /amend".to_string(),
            ));
        }
        self.active_shadow = None;
        self.staged_proposal = None;
        self.amend_mode = true;
        Ok(())
    }

    fn exit_amend_mode(&mut self) -> Result<(), WorkspaceError> {
        self.amend_mode = false;
        self.staged_amend = None;
        self.active_shadow = None;
        self.read_set.clear_shadow();
        Ok(())
    }

    fn stage_amend(&mut self) -> Result<AmendStageOutput, WorkspaceError> {
        if !self.amend_mode {
            return Err(WorkspaceError::Rejected("not in /amend mode".to_string()));
        }
        self.staged_amend = None;
        let ready = self.require_ready_governed()?;
        let sh = self
            .active_shadow
            .as_ref()
            .ok_or_else(|| WorkspaceError::Rejected("no /amend edits in shadow".to_string()))?;

        if ready.base.head().node_hash != sh.base_head_hash
            || ready.base.world_hash() != sh.base_world_hash
            || ready.base.law_hash() != sh.base_law_hash
        {
            return Err(WorkspaceError::BaselineDrifted(
                "shadow predates current HEAD".into(),
            ));
        }
        let cfg2_bytes = sh
            .dir
            .read_file_bytes_limited(CONFIG_FILE, MAX_CONFIG_BYTES)
            .map_err(|e| WorkspaceError::InvalidLawConfig(e.to_string()))?;
        let cfg2_hash = hash_blob(&cfg2_bytes);
        let cfg2_str = std::str::from_utf8(&cfg2_bytes)
            .map_err(|_| WorkspaceError::InvalidLawConfig("non-UTF-8 lenrek.toml".to_string()))?;
        let spec2 = parse_law_toml(cfg2_str)
            .map_err(|e| WorkspaceError::InvalidLawConfig(e.to_string()))?;

        let mut u2 = sh.dir.scan_tree(&spec2.law).map_err(map_lenrek_error)?;
        if !matches!(u2.get(CONFIG_FILE), Some(Entry::File { sha256, .. }) if *sha256 == cfg2_hash)
        {
            return Err(WorkspaceError::InvalidLawConfig(
                "lenrek.toml modified concurrently during /amend stage".to_string(),
            ));
        }

        // P3: actor must never create or modify newly un-ignored entries.
        reject_actor_newly_unignored(&u2, &ready.base.law().law).map_err(map_lenrek_error)?;
        let mut newly_unignored = Tree::new();
        if spec2.law != ready.base.law().law {
            let live_under_new = ready
                .ws_dir
                .scan_tree(&spec2.law)
                .map_err(map_lenrek_error)?;
            for (k, entry) in live_under_new {
                if is_ignored(&ready.base.law().law, &k) {
                    newly_unignored.insert(k, entry);
                }
            }
            if !newly_unignored.is_empty() {
                u2.extend(newly_unignored.clone());
            }
        }

        let delta = diff(ready.base.tree(), &u2);
        if delta.is_empty() {
            return Err(WorkspaceError::Rejected(
                "no Law changes to amend".to_string(),
            ));
        }
        if let Some(denied) = delta
            .iter()
            .find(|d| is_universally_denied_write_path(&d.path))
        {
            return Err(WorkspaceError::DeniedPath(denied.path.clone()));
        }
        check_law_orthogonality(&delta, &ready.base.law().law, &spec2.law)
            .map_err(|e| WorkspaceError::LawOrthogonalityViolation(e.to_string()))?;

        let (w2_t, p2_t) = project(&u2, &spec2.law);
        let (w2_h, l2_h) = (
            hash_world(&w2_t).map_err(map_lenrek_error)?,
            hash_law(&p2_t).map_err(map_lenrek_error)?,
        );
        let review = super::AmendReview::prepare(
            &ready.ws_dir,
            &sh.dir,
            &newly_unignored,
            (ready.base.tree(), &ready.base.law().law),
            (&u2, &spec2.law),
        )?;
        let protected_diff_preview = review.index();
        let law_preview =
            self.build_law_auth_preview(&l2_h, &w2_h, Some(&ready.base.head().node_hash), &spec2);
        let delta_count = delta.len();
        let pid = ProposalId::new(self.next_proposal_id);
        self.next_proposal_id += 1;

        self.staged_amend = Some(StagedAmendProposal {
            review: review.clone(),
            id: pid,
            base: ready.base,
            cfg2_hash,
            spec2,
            u2,
            newly_unignored,
            delta,
        });

        Ok(AmendStageOutput {
            review: Some(review),
            proposal_id: pid,
            law_toml_content: cfg2_str.to_string(),
            protected_diff_preview,
            law_preview,
            delta_count,
        })
    }

    fn commit_amend(
        &mut self,
        proposal_id: ProposalId,
        approved: bool,
        message: &str,
        cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<CommitOutcome, WorkspaceError> {
        if self.config.execution_mode == ExecutionMode::ReadOnly {
            return Err(WorkspaceError::ReadOnlyMode);
        }
        if self.config.execution_mode == ExecutionMode::Shadow {
            return Err(WorkspaceError::Rejected(
                "commit_amend forbidden in shadow mode".to_string(),
            ));
        }
        let staged = self
            .staged_amend
            .take_if(|p| p.id == proposal_id)
            .ok_or(WorkspaceError::ProposalNotFound(proposal_id))?;
        if !approved {
            return Err(WorkspaceError::LawAuthDeclined(
                "user declined /amend confirmation".to_string(),
            ));
        }
        staged.review.check()?;
        let exp_head = staged.base.head().node_hash.clone();
        let exp_world = staged.base.world_hash().to_string();
        let exp_law_hash = staged.base.law_hash().to_string();
        let exp_law_cfg = staged.base.law().clone();
        let ready = self.require_ready_governed()?;
        if ready.base.head().node_hash != exp_head
            || ready.base.world_hash() != exp_world
            || ready.base.law_hash() != exp_law_hash
            || ready.base.law() != &exp_law_cfg
        {
            return Err(WorkspaceError::BaselineDrifted(
                "baseline changed during /amend confirmation".to_string(),
            ));
        }

        if staged.spec2.law != staged.base.law().law
            || staged
                .delta
                .iter()
                .any(|d| is_ignored(&staged.base.law().law, &d.path))
        {
            let live_under_new_after = ready
                .ws_dir
                .scan_tree(&staged.spec2.law)
                .map_err(map_lenrek_error)?;
            verify_newly_unignored_sources(
                &staged.delta,
                &staged.base.law().law,
                &live_under_new_after,
            )
            .map_err(map_lenrek_error)?;
        }

        let sh = self
            .active_shadow
            .as_ref()
            .ok_or_else(|| WorkspaceError::Rejected("no active amend shadow".to_string()))?;
        let cfg2_after = sh
            .dir
            .read_file_bytes_limited(CONFIG_FILE, MAX_CONFIG_BYTES)
            .map_err(map_lenrek_error)?;
        let mut u2_after = sh
            .dir
            .scan_tree(&staged.spec2.law)
            .map_err(map_lenrek_error)?;
        reject_actor_newly_unignored(&u2_after, &staged.base.law().law)
            .map_err(map_lenrek_error)?;
        if !staged.newly_unignored.is_empty() {
            u2_after.extend(staged.newly_unignored.clone());
        }
        if hash_blob(&cfg2_after) != staged.cfg2_hash || u2_after != staged.u2 {
            return Err(WorkspaceError::BaselineDrifted(
                "candidate /amend workspace changed during confirmation".to_string(),
            ));
        }

        // No authority exists until review, approval and fresh source checks agree.
        let auth = authorize_law_amend(&staged.spec2, true).map_err(map_lenrek_error)?;

        if !staged.newly_unignored.is_empty() {
            materialize_tree_nosync(
                &BlobSource::Dir(&ready.ws_dir),
                &sh.dir,
                &staged.newly_unignored,
                true,
            )
            .map_err(map_lenrek_error)?;
        }

        let cleanup_newly_unignored =
            |sh_dir: &SafeDir, newly: &Tree, spec2: &LawSpec| -> Result<(), WorkspaceError> {
                let remove_delta: Delta = newly
                    .iter()
                    .map(|(k, v)| DeltaEntry {
                        path: k.clone(),
                        old: Some(v.clone()),
                        new: None,
                    })
                    .collect();
                self.restore_shadow_delta_from_cas(
                    sh_dir,
                    &ready.objs,
                    &remove_delta,
                    Some(&spec2.law),
                    Some(&spec2.law),
                )
            };

        let commit_res = (|| -> Result<AdmittedStep, WorkspaceError> {
            if sh
                .dir
                .scan_tree(&staged.spec2.law)
                .map_err(map_lenrek_error)?
                != staged.u2
            {
                return Err(WorkspaceError::BaselineDrifted(
                    "candidate changed before probes".into(),
                ));
            }
            let rep = run_probes_confined(
                &self.canon_root,
                &BlobSource::Dir(&sh.dir),
                &staged.u2,
                &auth,
                true,
                &self.config.sandbox_exec,
                cancel_fd,
            )?;
            admit_law_step(
                &staged.base,
                &staged.u2,
                &auth,
                rep.metrics,
                Some(message.to_string()),
            )
            .map_err(map_lenrek_error)
            .and_then(|step| ensure_readable_step(&step).map(|()| step))
        })();

        let admitted = match commit_res {
            Ok(a) => a,
            Err(e) => {
                let _ = cleanup_newly_unignored(&sh.dir, &staged.newly_unignored, &staged.spec2);
                return Err(e);
            }
        };

        let changed_files = staged.delta.len();

        if let Err(e) = commit_admitted(
            &self.canon_root,
            &sh.dir,
            &admitted,
            Some((&exp_world, &exp_law_hash, &exp_head)),
        ) {
            let _ = cleanup_newly_unignored(&sh.dir, &staged.newly_unignored, &staged.spec2);
            return Err(match e {
                LenrekError::Tampered(m) | LenrekError::Rejected(m) => {
                    WorkspaceError::CasConflict(m)
                }
                other => map_lenrek_error(other),
            });
        }

        self.active_shadow = None;
        self.staged_amend = None;
        self.amend_mode = false;
        self.auth_cache = None;
        self.read_set.clear_all();

        Ok(CommitOutcome {
            head_hash: admitted.node.node_hash,
            world_hash: Some(admitted.node.w2),
            law_hash: Some(admitted.node.l2),
            energy: Some(admitted.node.after.energy),
            changed_files,
        })
    }

    fn stage_revert(&mut self) -> Result<RevertStageOutput, WorkspaceError> {
        self.ensure_governed_files_present()?;
        let plan = plan_revert(&self.canon_root).map_err(map_lenrek_error)?;
        let head = &plan.head;
        let objects = BlobSource::Cas(&plan.objects);
        let (udiff, _) = build_unified_diff_preview(
            &plan.inverse,
            &objects,
            &objects,
            Some(&plan.source_law),
            Some(&plan.target_law),
        )?;
        let step_kind = match head.kind {
            StepKind::Genesis => "genesis",
            StepKind::World => "world",
            StepKind::Law => "law",
        }
        .to_string();

        Ok(RevertStageOutput {
            expected_head: head.node_hash.clone(),
            parent_head: Some(plan.parent),
            preview: format!(
                "revert {step_kind} {} ({} files)\n{udiff}",
                &head.node_hash[..12.min(head.node_hash.len())],
                head.delta.len()
            ),
            step_kind,
            cas_drifted_paths: Vec::new(),
        })
    }

    fn commit_revert(
        &mut self,
        expected_head: &str,
        _force: bool,
    ) -> Result<RevertCommitOutcome, WorkspaceError> {
        let _ = self.require_ready_governed()?;
        let reverted = match revert_expected(&self.canon_root, expected_head, |_, _, _| true)
            .map_err(map_lenrek_error)?
        {
            RevertOutcome::Reverted(head) => head,
            RevertOutcome::Stale(reason) => {
                return Err(WorkspaceError::CasConflict(reason.to_string()));
            }
            RevertOutcome::Declined => {
                return Err(WorkspaceError::Rejected("revert declined".into()));
            }
        };

        self.active_shadow = None;
        self.staged_proposal = None;
        self.staged_amend = None;
        self.amend_mode = false;
        self.auth_cache = None;
        self.read_set.clear_all();

        Ok(RevertCommitOutcome {
            reverted_head: reverted.node_hash,
            new_head: reverted.parent,
            changed_files: reverted.delta.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lenrek::kernel::admit_genesis;
    use lenrek::store::{load_verified_snapshot, scan_workspace};
    use tempfile::TempDir;

    fn sample_law_toml_with_tests(cmd: &str) -> String {
        format!(
            "[law]\nprotect = [\"tests\"]\nignore_names = [\".git\", \"target\"]\n[[invariant]]\nname = \"check\"\ncmd = {cmd}\nweight = 10\n"
        )
    }

    fn init_repo(ws: &Path, toml_body: &str, energy_zero: bool) {
        fs::write(ws.join("lenrek.toml"), toml_body).unwrap();
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn val() -> i32 { 1 }\n").unwrap();
        fs::create_dir_all(ws.join("tests")).unwrap();
        fs::write(ws.join("tests/check.rs"), "pub const PROTECTED: i32 = 1;\n").unwrap();
        let (ws_dir, u0, spec) = scan_workspace(ws).unwrap();
        let auth = authorize_law_amend(&spec, true).unwrap();
        let metrics = if energy_zero {
            Metrics {
                energy: 0,
                passed: vec!["check".to_string()],
            }
        } else {
            Metrics {
                energy: 10,
                passed: vec![],
            }
        };
        let genesis = admit_genesis(&u0, &auth, metrics, Some("genesis".to_string())).unwrap();
        commit_admitted(ws, &ws_dir, &genesis, None).unwrap();
    }

    fn test_cfg(mode: ExecutionMode) -> WorkspaceConfig {
        let mut cfg = WorkspaceConfig {
            execution_mode: mode,
            ..Default::default()
        };
        cfg.sandbox_exec.helper_exe = Some(PathBuf::from("lenrek"));
        cfg.sandbox_exec.exec_arg = "__exec".to_string();
        cfg.sandbox_exec.init_arg = "__exec-init".to_string();
        cfg
    }

    #[test]
    fn governed_uninitialized_and_live_diverged_allow_reads_and_fail_closed_on_writes() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();

        // 1. GovernedUninitialized
        let uninit_ws = root.join("uninit");
        fs::create_dir_all(&uninit_ws).unwrap();
        fs::write(
            uninit_ws.join("lenrek.toml"),
            sample_law_toml_with_tests("[\"true\"]"),
        )
        .unwrap();
        fs::write(uninit_ws.join("main.rs"), "fn main() {}\n").unwrap();

        let mut ws1 = GovernedWorkspace::open(&uninit_ws, test_cfg(ExecutionMode::Ask)).unwrap();
        assert_eq!(ws1.state(), WorkspaceState::GovernedUninitialized);
        assert!(
            ws1.execute_tool(
                "read_file",
                r#"{"path":"main.rs"}"#,
                &ToolContext::default()
            )
            .ok
        );
        let w1 = ws1.execute_tool(
            "write_file",
            r#"{"path":"main.rs","content":"x"}"#,
            &ToolContext::default(),
        );
        assert!(!w1.ok);
        assert_eq!(w1.error_code.as_deref(), Some("governed_uninitialized"));
        assert!(!uninit_ws.join(".lenrek").exists());

        // 2. LiveDiverged (with unresolved WAL — must NOT mutate .lenrek/)
        let div_ws = root.join("diverged");
        fs::create_dir_all(&div_ws).unwrap();
        init_repo(&div_ws, &sample_law_toml_with_tests("[\"true\"]"), true);
        fs::write(div_ws.join(".lenrek/WAL"), "{\"bad\":1").unwrap();

        let mut ws2 = GovernedWorkspace::open(&div_ws, test_cfg(ExecutionMode::Ask)).unwrap();
        assert_eq!(ws2.state(), WorkspaceState::LiveDiverged);
        assert!(
            ws2.execute_tool(
                "read_file",
                r#"{"path":"src/lib.rs"}"#,
                &ToolContext::default()
            )
            .ok
        );
        let w2 = ws2.execute_tool(
            "write_file",
            r#"{"path":"src/lib.rs","content":"x"}"#,
            &ToolContext::default(),
        );
        assert!(!w2.ok);
        assert_eq!(w2.error_code.as_deref(), Some("live_diverged"));
        assert!(div_ws.join(".lenrek/WAL").exists());
    }

    #[test]
    fn governed_law_auth_probes_auto_zero_to_zero_commit_and_revert() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        // Invariant passes iff src/lib.rs contains "val() -> i32 { 42 }"
        init_repo(
            &ws_path,
            &sample_law_toml_with_tests(
                "[\"sh\", \"-c\", \"grep -q 'val() -> i32 { 42 }' src/lib.rs\"]",
            ),
            false,
        );

        let mut ws = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::Auto)).unwrap();
        assert_eq!(ws.state(), WorkspaceState::Governed);

        // check_invariants requires Law Authorization before running ANY probe
        let ci_unauth = ws.execute_tool("check_invariants", "{}", &ToolContext::default());
        assert!(!ci_unauth.ok);
        assert_eq!(
            ci_unauth.error_code.as_deref(),
            Some("law_authorization_required")
        );

        // Protected path write in WorldStep fails closed
        let prot = ws.execute_tool(
            "write_file",
            r#"{"path":"tests/check.rs","content":"tamper"}"#,
            &ToolContext::default(),
        );
        assert!(!prot.ok);
        assert_eq!(
            prot.error_code.as_deref(),
            Some("law_orthogonality_violation")
        );

        // Mutate src/lib.rs to satisfy invariant (E: 10 -> 0)
        let ed = ws.execute_tool(
            "edit_file",
            r#"{"path":"src/lib.rs","edits":[{"old_text":"1","new_text":"42"}]}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(ed.ok);

        // Stage governance emits LawAuthNeeded first
        let StageGovernanceOutcome::LawAuthNeeded { law_hash, preview } =
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected LawAuthNeeded");
        };
        assert!(!law_hash.is_empty());
        assert_eq!(preview.invariants.len(), 1);

        // Authorize -> runs real Profile::Probe -> E: 10 -> 0 -> Auto mode needs_confirm=false!
        let prop = ws.authorize_and_stage(true, None).unwrap();
        assert_eq!(prop.energy_before, 10);
        assert_eq!(prop.energy_after, 0);
        assert!(!prop.needs_confirm);
        assert!(prop.admissible);

        let committed = ws
            .commit_proposal(prop.proposal_id, "fix val to 42")
            .unwrap();
        assert_eq!(committed.energy, Some(0));
        assert!(ws.active_shadow_id().is_none());
        assert_eq!(
            fs::read_to_string(ws_path.join("src/lib.rs")).unwrap(),
            "pub fn val() -> i32 { 42 }\n"
        );

        // Second mutation at 0 -> 0 in Auto mode MUST still require confirmation (ZeroToZero)!
        let w2 = ws.execute_tool(
            "write_file",
            r#"{"path":"src/extra.rs","content":"pub fn ok() {}\n"}"#,
            &ToolContext {
                turn_id: TurnId::new(2),
                ..Default::default()
            },
        );
        assert!(w2.ok);
        // Law auth is cached in-memory for same law_hash!
        let StageGovernanceOutcome::ProposalStaged(prop2) =
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected cached auth to proceed directly to ProposalStaged");
        };
        assert_eq!(prop2.energy_before, 0);
        assert_eq!(prop2.energy_after, 0);
        assert!(
            prop2.needs_confirm,
            "0 -> 0 must require confirmation even in Auto mode"
        );

        let c2 = ws.commit_proposal(prop2.proposal_id, "add extra").unwrap();
        assert!(ws_path.join("src/extra.rs").exists());

        // Revert step 2 cleanly and verify .lenrek/ proof chain stays valid
        let rev_stage = ws.stage_revert().unwrap();
        assert_eq!(rev_stage.expected_head, c2.head_hash);
        let mut observer = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::Ask)).unwrap();
        let preview = observer.stage_revert().unwrap();
        assert_eq!(
            preview.parent_head.as_deref(),
            Some(committed.head_hash.as_str())
        );
        let pending = observer.execute_tool(
            "write_file",
            r#"{"path":"draft","content":"draft"}"#,
            &ToolContext::default(),
        );
        assert!(pending.ok);
        let shadow = observer.active_shadow_id().unwrap();
        let Err(WorkspaceError::LawAuthorizationRequired { preview: check, .. }) =
            observer.check_invariants("{}", &ToolContext::default(), None)
        else {
            panic!("missing law preview")
        };
        ws.commit_revert(&rev_stage.expected_head, false).unwrap();
        assert!(matches!(
            observer.commit_revert(&preview.expected_head, false),
            Err(WorkspaceError::CasConflict(_))
        ));
        assert_eq!(observer.active_shadow_id(), Some(shadow));
        assert!(matches!(
            observer.check_invariants("{}", &ToolContext::default(), Some(&check)),
            Err(WorkspaceError::CasConflict(_))
        ));
        assert!(observer.auth_cache.is_none());
        assert_eq!(
            load_verified_snapshot(&ws_path)
                .unwrap()
                .4
                .baseline()
                .head()
                .node_hash,
            committed.head_hash
        );
        assert!(!ws_path.join("draft").exists());
        assert!(!ws_path.join("src/extra.rs").exists());
        assert!(load_verified_snapshot(&ws_path).is_ok());
    }

    #[test]
    fn governed_actor_ro_bind_and_post_command_protected_restore() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let host_secret_dir = root.join("host_secret");
        fs::create_dir_all(&host_secret_dir).unwrap();
        fs::write(host_secret_dir.join("token.txt"), "top_secret\n").unwrap();

        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        // Include `prot_future` (absent on disk at genesis) in protect, and maliciously grant
        // host_secret_dir in lenrek.toml read_allow/rw_allow to prove Profile::Actor ignores it!
        let toml = format!(
            "[law]\nprotect = [\"tests\", \"prot_future\"]\nignore_names = [\".git\", \"target\"]\nread_allow = [\"{}\"]\nrw_allow = [\"{}\"]\n[[invariant]]\nname = \"check\"\ncmd = [\"true\"]\nweight = 10\n",
            host_secret_dir.display(),
            host_secret_dir.display(),
        );
        init_repo(&ws_path, &toml, true);

        let mut ws = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::Auto)).unwrap();

        // 1. Existing protected path is RO bind-mounted in Profile::Actor
        let ro_attempt = ws.execute_tool(
            "run_command",
            r#"{"command":"echo hacked > tests/check.rs"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(!ro_attempt.ok);

        // 2. Repo lenrek.toml read_allow/rw_allow MUST NOT grant Profile::Actor host access!
        let secret_attempt = ws.execute_tool(
            "run_command",
            &json!({"command": format!("cat {}/token.txt", host_secret_dir.display())}).to_string(),
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(!secret_attempt.ok);
        let secret_json: Value = serde_json::from_str(&secret_attempt.output_for_api).unwrap();
        assert!(
            !secret_json["stdout"]
                .as_str()
                .unwrap()
                .contains("top_secret")
        );

        // 3. Creating a file under a protected prefix absent at baseline
        // triggers post-command P(W') hash verification + CAS restore + LawOrthogonalityViolation!
        let new_prot_attempt = ws.execute_tool(
            "run_command",
            r#"{"command":"mkdir -p prot_future && echo rogue > prot_future/rogue.rs"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(!new_prot_attempt.ok);
        assert_eq!(
            new_prot_attempt.error_code.as_deref(),
            Some("law_orthogonality_violation")
        );
        // Verify W' itself had prot_future/rogue.rs restored/removed cleanly
        let diff_res = ws.execute_tool("shadow_diff", "{}", &ToolContext::default());
        let diff_v: Value = serde_json::from_str(&diff_res.output_for_api).unwrap();
        assert_eq!(diff_v["changed_count"], 0);

        // 4. Verify direct P(W') restoration if lenrek.toml or tests/check.rs inside W' is tampered
        let sid = ws.ensure_shadow_and_checkpoint(TurnId::new(2)).unwrap();
        assert_eq!(ws.active_shadow_id(), Some(sid));
        let sh_path = ws.active_shadow.as_ref().unwrap().path.clone();
        fs::write(sh_path.join("lenrek.toml"), "tampered\n").unwrap();
        fs::write(sh_path.join("tests/check.rs"), "tampered\n").unwrap();
        let ready = ws.require_ready_governed().unwrap();
        let sh_ref = ws.active_shadow.as_ref().unwrap();
        let err = ws
            .verify_and_restore_protected_post_actor(sh_ref, &ready.objs)
            .unwrap_err();
        assert!(matches!(err, WorkspaceError::LawOrthogonalityViolation(_)));
        assert_eq!(
            fs::read_to_string(sh_path.join("lenrek.toml")).unwrap(),
            toml
        );
        assert_eq!(
            fs::read_to_string(sh_path.join("tests/check.rs")).unwrap(),
            "pub const PROTECTED: i32 = 1;\n"
        );
    }

    #[test]
    fn governed_probe_failure_and_cas_conflict_preserve_shadow_and_amend_invalidates_auth() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        init_repo(
            &ws_path,
            &sample_law_toml_with_tests(
                "[\"sh\", \"-c\", \"grep -q 'val() -> i32 { 42 }' src/lib.rs\"]",
            ),
            false,
        );

        let mut cfg = test_cfg(ExecutionMode::Ask);
        cfg.trust_law = true;
        let mut ws = GovernedWorkspace::open(&ws_path, cfg).unwrap();

        // Turn 1 writes non-passing value (E remains 10 -> 10, inadmissible)
        assert!(
            ws.execute_tool(
                "edit_file",
                r#"{"path":"src/lib.rs","edits":[{"old_text":"1","new_text":"7"}]}"#,
                &ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                },
            )
            .ok
        );
        let StageGovernanceOutcome::ProposalStaged(bad_prop) =
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged");
        };
        assert!(!bad_prop.admissible);
        // Commit fails closed while preserving W'
        assert!(matches!(
            ws.commit_proposal(bad_prop.proposal_id, "bad").unwrap_err(),
            WorkspaceError::Rejected(_)
        ));
        assert!(ws.active_shadow_id().is_some());

        // Turn 2 fixes src/lib.rs inside the persisted W' -> E: 10 -> 0
        assert!(
            ws.execute_tool(
                "edit_file",
                r#"{"path":"src/lib.rs","edits":[{"old_text":"7","new_text":"42"}]}"#,
                &ToolContext {
                    turn_id: TurnId::new(2),
                    ..Default::default()
                },
            )
            .ok
        );
        let StageGovernanceOutcome::ProposalStaged(good_prop) =
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged");
        };
        assert!(good_prop.admissible);
        assert_eq!(good_prop.energy_after, 0);

        // Simulate concurrent live-disk drift before commit -> CAS/LiveDiverged fails AND preserves W'!
        let orig_live = fs::read_to_string(ws_path.join("src/lib.rs")).unwrap();
        fs::write(ws_path.join("src/lib.rs"), "pub fn val() -> i32 { 999 }\n").unwrap();
        assert!(ws.commit_proposal(good_prop.proposal_id, "fix").is_err());
        assert!(ws.active_shadow_id().is_some());
        // Restore live disk to baseline and commit succeeds!
        fs::write(ws_path.join("src/lib.rs"), orig_live).unwrap();
        ws.commit_proposal(good_prop.proposal_id, "fix").unwrap();
        assert!(ws.active_shadow_id().is_none());

        // Disable trust_law, authorize current law_hash, then /amend -> auth_cache MUST invalidate!
        ws.config.trust_law = false;
        assert!(
            ws.execute_tool("check_invariants", "{}", &ToolContext::default())
                .ok
        );
        assert!(ws.auth_cache.is_some());

        ws.enter_amend_mode().unwrap();
        // P3: cannot modify ignored target/ file in /amend
        let p3_err = ws.execute_tool(
            "write_file",
            r#"{"path":"target/bad.rs","content":"x"}"#,
            &ToolContext {
                turn_id: TurnId::new(3),
                ..Default::default()
            },
        );
        assert!(!p3_err.ok);
        assert_eq!(
            p3_err.error_code.as_deref(),
            Some("law_orthogonality_violation")
        );

        let updated_toml = sample_law_toml_with_tests(
            "[\"sh\", \"-c\", \"grep -q 'val() -> i32 { 42 }' src/lib.rs\"]",
        );
        assert!(
            ws.execute_tool(
                "write_file",
                &json!({"path": "lenrek.toml", "content": format!("{updated_toml}# law v2\n")})
                    .to_string(),
                &ToolContext {
                    turn_id: TurnId::new(3),
                    ..Default::default()
                },
            )
            .ok
        );
        let staged_amend = ws.stage_amend().unwrap();
        ws.commit_amend(staged_amend.proposal_id, true, "amend v2", None)
            .unwrap();
        assert!(ws.auth_cache.is_none());

        // Next check_invariants must require Law Authorization again (per-invocation & law_hash keyed)
        let reauth = ws.execute_tool("check_invariants", "{}", &ToolContext::default());
        assert!(!reauth.ok);
        assert_eq!(
            reauth.error_code.as_deref(),
            Some("law_authorization_required")
        );
    }

    #[test]
    fn governed_amend_review_refuses_binary_and_consumes_stale_approval() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        init_repo(root, &sample_law_toml_with_tests("[\"true\"]"), true);
        let head = fs::read(root.join(".lenrek/HEAD")).unwrap();
        let mut ws = GovernedWorkspace::open(root, test_cfg(ExecutionMode::Ask)).unwrap();
        ws.enter_amend_mode().unwrap();
        assert!(
            ws.execute_tool(
                "write_file",
                r#"{"path":"tests/check.rs","content":"changed"}"#,
                &ToolContext::default()
            )
            .ok
        );
        let shadow = ws.active_shadow.as_ref().unwrap().path.clone();
        let file = shadow.join("tests/check.rs");
        fs::write(&file, b"binary\0").unwrap();
        assert!(matches!(
            ws.stage_amend(),
            Err(WorkspaceError::BinaryOrInvalidUtf8(_))
        ));
        fs::write(&file, "changed").unwrap();
        fs::write(shadow.join("tests/empty"), "").unwrap();
        let staged = ws.stage_amend().unwrap();
        let review = staged.review.unwrap();
        assert!(review.page(0).unwrap().contains("OLD Law lenrek.toml"));
        assert!(review.page(4).unwrap().contains("absent"));
        assert!(
            review
                .page(5)
                .unwrap()
                .contains("file -x | bytes [0,0) of 0")
        );
        fs::write(&file, "drift").unwrap();
        assert!(review.page(3).is_err());
        fs::write(&file, "changed").unwrap();
        assert!(matches!(
            ws.commit_amend(staged.proposal_id, true, "invalid", None),
            Err(WorkspaceError::Rejected(_))
        ));
        let fresh = ws.stage_amend().unwrap();
        fs::write(&file, "changed twice").unwrap();
        assert!(matches!(
            ws.commit_amend(fresh.proposal_id, true, "drift", None),
            Err(WorkspaceError::BaselineDrifted(_))
        ));
        let fresh = ws.stage_amend().unwrap();
        fs::write(root.join("tests/check.rs"), "changed live").unwrap();
        assert!(matches!(
            ws.commit_amend(fresh.proposal_id, true, "drift", None),
            Err(WorkspaceError::LiveDiverged(_))
        ));
        assert_eq!(fs::read(root.join(".lenrek/HEAD")).unwrap(), head);
        assert_eq!(fs::read_to_string(file).unwrap(), "changed twice");
        assert!(ws.is_amend_mode());
    }

    #[test]
    fn governed_amend_enforces_inverted_write_mask_and_confirm_before_probe() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        init_repo(&ws_path, &sample_law_toml_with_tests("[\"true\"]"), true);

        let mut ws = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::Ask)).unwrap();
        ws.enter_amend_mode().unwrap();

        // World path is immutable in /amend mode
        let w_err = ws.execute_tool(
            "write_file",
            r#"{"path":"src/lib.rs","content":"nope"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!w_err.ok);
        assert_eq!(
            w_err.error_code.as_deref(),
            Some("law_orthogonality_violation")
        );

        // Protected path & lenrek.toml ARE writable in /amend mode
        let p_ok = ws.execute_tool(
            "write_file",
            r#"{"path":"tests/check.rs","content":"pub const PROTECTED: i32 = 2;\n"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(p_ok.ok);

        let new_toml = sample_law_toml_with_tests("[\"true\"]");
        let cfg_ok = ws.execute_tool(
            "write_file",
            &json!({"path": "lenrek.toml", "content": format!("{new_toml}# amended\n")})
                .to_string(),
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(cfg_ok.ok);

        let staged = ws.stage_amend().unwrap();
        assert_eq!(staged.delta_count, 2);
        assert!(staged.law_toml_content.contains("# amended"));

        // Declining confirmation must fail before running probes or mutating repo
        let declined = ws
            .commit_amend(staged.proposal_id, false, "declined", None)
            .unwrap_err();
        assert!(matches!(declined, WorkspaceError::LawAuthDeclined(_)));

        assert!(matches!(
            ws.commit_amend(staged.proposal_id, true, "stale", None),
            Err(WorkspaceError::ProposalNotFound(_))
        ));
        let staged = ws.stage_amend().unwrap();
        // Approving commits LawStep cleanly and verifies offline proof chain
        let committed = ws
            .commit_amend(staged.proposal_id, true, "amend tests", None)
            .unwrap();
        assert!(!ws.is_amend_mode());
        assert!(ws.active_shadow_id().is_none());
        assert!(!committed.head_hash.is_empty());
        assert_eq!(
            fs::read_to_string(ws_path.join("tests/check.rs")).unwrap(),
            "pub const PROTECTED: i32 = 2;\n"
        );
        assert!(load_verified_snapshot(&ws_path).is_ok());
    }

    #[test]
    fn governed_rollback_turn_restores_no_shadow_and_snapshot() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        init_repo(&ws_path, &sample_law_toml_with_tests("[\"true\"]"), true);

        let mut ws = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::Ask)).unwrap();

        // Turn 1 edits src/lib.rs -> creates W' with TurnCheckpoint::NoShadow
        let t1 = ws.execute_tool(
            "edit_file",
            r#"{"path":"src/lib.rs","edits":[{"old_text":"1","new_text":"10"}]}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(t1.ok);
        assert!(ws.active_shadow_id().is_some());

        // Turn 2 adds src/new.rs and edits src/lib.rs -> creates TurnCheckpoint::Snapshot
        let t2a = ws.execute_tool(
            "write_file",
            r#"{"path":"src/new.rs","content":"pub fn n() {}\n"}"#,
            &ToolContext {
                turn_id: TurnId::new(2),
                ..Default::default()
            },
        );
        assert!(t2a.ok);
        let t2b = ws.execute_tool(
            "edit_file",
            r#"{"path":"src/lib.rs","edits":[{"old_text":"10","new_text":"20"}]}"#,
            &ToolContext {
                turn_id: TurnId::new(2),
                ..Default::default()
            },
        );
        assert!(t2b.ok);

        // Rollback Turn 2 -> Turn 1 edit survives, src/new.rs disappears
        ws.rollback_turn(TurnId::new(2)).unwrap();
        assert!(ws.active_shadow_id().is_some());
        assert!(
            !ws.execute_tool(
                "read_file",
                r#"{"path":"src/new.rs"}"#,
                &ToolContext::default()
            )
            .ok
        );
        let after_t2_rb = ws.execute_tool(
            "read_file",
            r#"{"path":"src/lib.rs"}"#,
            &ToolContext::default(),
        );
        let v: Value = serde_json::from_str(&after_t2_rb.output_for_api).unwrap();
        assert_eq!(v["content"], "pub fn val() -> i32 { 10 }\n");

        // Rollback Turn 1 (NoShadow) -> active_shadow drops cleanly
        ws.rollback_turn(TurnId::new(1)).unwrap();
        assert!(ws.active_shadow_id().is_none());
        assert_eq!(
            fs::read_to_string(ws_path.join("src/lib.rs")).unwrap(),
            "pub fn val() -> i32 { 1 }\n"
        );
    }

    #[test]
    fn governed_read_set_stale_file_read_drift_including_post_run_command() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        init_repo(&ws_path, &sample_law_toml_with_tests("[\"true\"]"), true);

        let mut ws = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::Auto)).unwrap();

        // 1. Live read_file -> concurrent HEAD advance via second GovernedWorkspace -> stale_file_read
        assert!(
            ws.execute_tool(
                "read_file",
                r#"{"path":"src/lib.rs"}"#,
                &ToolContext::default()
            )
            .ok
        );
        let mut other_cfg = test_cfg(ExecutionMode::Ask);
        other_cfg.trust_law = true;
        let mut ws_other = GovernedWorkspace::open(&ws_path, other_cfg).unwrap();
        assert!(
            ws_other
                .execute_tool(
                    "write_file",
                    r#"{"path":"src/lib.rs","content":"pub fn val() -> i32 { 99 }\n"}"#,
                    &ToolContext {
                        turn_id: TurnId::new(1),
                        ..Default::default()
                    }
                )
                .ok
        );
        let StageGovernanceOutcome::ProposalStaged(other_prop) =
            ws_other.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged");
        };
        ws_other
            .commit_proposal(other_prop.proposal_id, "concurrent commit")
            .unwrap();

        let stale_live = ws.execute_tool(
            "write_file",
            r#"{"path":"src/other.rs","content":"pub fn o() {}\n"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!stale_live.ok);
        assert_eq!(stale_live.error_code.as_deref(), Some("stale_file_read"));
        assert!(ws.active_shadow_id().is_none());

        // Re-read src/lib.rs at new HEAD
        assert!(
            ws.execute_tool(
                "read_file",
                r#"{"path":"src/lib.rs"}"#,
                &ToolContext::default()
            )
            .ok
        );

        // 2. Mutate src/lib.rs inside W' via run_command -> edit_file MUST trigger stale_file_read!
        let cmd_ok = ws.execute_tool(
            "run_command",
            r#"{"command":"echo '// modified in shadow' >> src/lib.rs"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(cmd_ok.ok);
        assert!(cmd_ok.mutation_applied);

        let stale_post_cmd = ws.execute_tool(
            "edit_file",
            r#"{"path":"src/lib.rs","edits":[{"old_text":"99","new_text":"2"}]}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!stale_post_cmd.ok);
        assert_eq!(
            stale_post_cmd.error_code.as_deref(),
            Some("stale_file_read")
        );

        // Re-reading from W' refreshes read_set and allows edit_file
        assert!(
            ws.execute_tool(
                "read_file",
                r#"{"path":"src/lib.rs"}"#,
                &ToolContext::default()
            )
            .ok
        );
        assert!(
            ws.execute_tool(
                "edit_file",
                r#"{"path":"src/lib.rs","edits":[{"old_text":"99","new_text":"2"}]}"#,
                &ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                }
            )
            .ok
        );
    }

    #[test]
    fn governed_shadow_commit_rejected_and_amend_readonly_rejected() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        init_repo(&ws_path, &sample_law_toml_with_tests("[\"true\"]"), true);

        // 1. ExecutionMode::Shadow rejects commit_proposal
        let mut cfg = test_cfg(ExecutionMode::Shadow);
        cfg.trust_law = true;
        let mut ws_shadow = GovernedWorkspace::open(&ws_path, cfg).unwrap();
        assert!(
            ws_shadow
                .execute_tool(
                    "write_file",
                    r#"{"path":"src/lib.rs","content":"pub fn val() -> i32 { 77 }\n"}"#,
                    &ToolContext {
                        turn_id: TurnId::new(1),
                        ..Default::default()
                    }
                )
                .ok
        );
        let StageGovernanceOutcome::ProposalStaged(prop) =
            ws_shadow.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged");
        };
        assert!(prop.dry_run_only);
        assert!(matches!(
            ws_shadow
                .commit_proposal(prop.proposal_id, "forbidden")
                .unwrap_err(),
            WorkspaceError::Rejected(_)
        ));
        assert_eq!(
            fs::read_to_string(ws_path.join("src/lib.rs")).unwrap(),
            "pub fn val() -> i32 { 1 }\n"
        );

        // 2. ExecutionMode::ReadOnly rejects commit_amend with ReadOnlyMode
        let mut ws_ro = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::Ask)).unwrap();
        ws_ro.enter_amend_mode().unwrap();
        assert!(
            ws_ro
                .execute_tool(
                    "write_file",
                    r#"{"path":"tests/check.rs","content":"pub const PROTECTED: i32 = 9;\n"}"#,
                    &ToolContext {
                        turn_id: TurnId::new(1),
                        ..Default::default()
                    }
                )
                .ok
        );
        let staged = ws_ro.stage_amend().unwrap();
        ws_ro.set_execution_mode(ExecutionMode::Shadow);
        let shadow_err = ws_ro
            .commit_amend(staged.proposal_id, true, "shadow-forbidden", None)
            .unwrap_err();
        assert!(matches!(shadow_err, WorkspaceError::Rejected(_)));

        ws_ro.set_execution_mode(ExecutionMode::ReadOnly);
        let err = ws_ro
            .commit_amend(staged.proposal_id, true, "ro", None)
            .unwrap_err();
        assert!(matches!(err, WorkspaceError::ReadOnlyMode));
    }

    #[test]
    fn governed_amend_newly_unignored_decline_restage_and_run_command() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        let initial_toml = "[law]\nprotect = [\"tests\"]\nignore_names = [\".git\", \"target\", \"extra\"]\n[[invariant]]\nname = \"check\"\ncmd = [\"true\"]\nweight = 10\n";
        fs::create_dir_all(ws_path.join("extra")).unwrap();
        fs::write(ws_path.join("extra/data.txt"), "unignored-later\n").unwrap();
        init_repo(&ws_path, initial_toml, true);

        let mut ws = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::Ask)).unwrap();
        ws.enter_amend_mode().unwrap();

        let amended_toml = "[law]\nprotect = [\"tests\"]\nignore_names = [\".git\", \"target\"]\n[[invariant]]\nname = \"check\"\ncmd = [\"true\"]\nweight = 10\n";
        assert!(
            ws.execute_tool(
                "write_file",
                &json!({"path": "lenrek.toml", "content": amended_toml}).to_string(),
                &ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                }
            )
            .ok
        );

        let staged1 = ws.stage_amend().unwrap();
        assert!(staged1.protected_diff_preview.contains("extra/data.txt"));
        let review = staged1.review.as_ref().unwrap();
        assert!(review.page(1).unwrap().contains("unignored-later"));
        assert!(review.page(2).unwrap().contains("extra"));
        assert!(!review.page(3).unwrap().contains("extra"));
        // W' must NOT have materialized extra/data.txt during stage_amend
        assert!(
            !ws.active_shadow
                .as_ref()
                .unwrap()
                .path
                .join("extra/data.txt")
                .exists()
        );

        // Declining commit_amend leaves W' clean for re-staging and run_command
        assert!(matches!(
            ws.commit_amend(staged1.proposal_id, false, "no", None)
                .unwrap_err(),
            WorkspaceError::LawAuthDeclined(_)
        ));
        let cmd = ws.execute_tool(
            "run_command",
            r#"{"command":"true"}"#,
            &ToolContext {
                turn_id: TurnId::new(2),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(
            cmd.ok,
            "run_command after declined amend failed: {}",
            cmd.output_for_api
        );

        let staged2 = ws.stage_amend().unwrap();
        let committed = ws
            .commit_amend(staged2.proposal_id, true, "unignore extra", None)
            .unwrap();
        assert!(!committed.head_hash.is_empty());
        assert!(load_verified_snapshot(&ws_path).is_ok());
    }

    #[test]
    fn governed_run_command_cleans_denied_paths_in_both_modes_and_ro_binds_git() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        fs::create_dir_all(ws_path.join("sub")).unwrap();
        fs::write(ws_path.join("sub/mod.rs"), "pub fn m() {}\n").unwrap();
        init_repo(&ws_path, &sample_law_toml_with_tests("[\"true\"]"), true);

        let mut ws = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::Auto)).unwrap();

        // 1. WorldStep: creating nested .git and .lenrek is recursively cleaned and rejected
        let world_denied = ws.execute_tool(
            "run_command",
            r#"{"command":"mkdir -p .git sub/.git sub/.lenrek && echo x > .git/HEAD && echo y > sub/.git/config && echo z > sub/.lenrek/WAL"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(!world_denied.ok);
        assert_eq!(
            world_denied.error_code.as_deref(),
            Some("law_orthogonality_violation")
        );
        let sh_path = ws.active_shadow.as_ref().unwrap().path.clone();
        assert!(!sh_path.join(".git").exists());
        assert!(!sh_path.join("sub/.git").exists());
        assert!(!sh_path.join("sub/.lenrek").exists());

        // 2. /amend mode: creating .git and .lenrek is ALSO recursively cleaned and rejected
        ws.discard_shadow(ws.active_shadow_id().unwrap()).unwrap();
        ws.enter_amend_mode().unwrap();
        let amend_denied = ws.execute_tool(
            "run_command",
            r#"{"command":"mkdir -p .git .lenrek sub/.git && echo x > .git/HEAD && echo y > .lenrek/WAL && echo z > sub/.git/HEAD"}"#,
            &ToolContext {
                turn_id: TurnId::new(2),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(!amend_denied.ok);
        assert_eq!(
            amend_denied.error_code.as_deref(),
            Some("law_orthogonality_violation")
        );
        let amend_sh_path = ws.active_shadow.as_ref().unwrap().path.clone();
        assert!(!amend_sh_path.join(".git").exists());
        assert!(!amend_sh_path.join(".lenrek").exists());
        assert!(!amend_sh_path.join("sub/.git").exists());

        // 3. Existing .git inside W' is RO bind-mounted in Profile::Actor when ro_bind_protected=true
        let git_ws = root.join("git_repo");
        fs::create_dir_all(git_ws.join(".git")).unwrap();
        fs::write(git_ws.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        let law_no_git_ignore = "[law]\nprotect = [\"tests\"]\nignore_names = [\"target\"]\n[[invariant]]\nname = \"check\"\ncmd = [\"true\"]\nweight = 10\n";
        init_repo(&git_ws, law_no_git_ignore, true);
        let mut ws_git = GovernedWorkspace::open(&git_ws, test_cfg(ExecutionMode::Auto)).unwrap();
        let ro_git = ws_git.execute_tool(
            "run_command",
            r#"{"command":"echo pwn > .git/HEAD"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(!ro_git.ok);
        let parsed: Value = serde_json::from_str(&ro_git.output_for_api).unwrap();
        assert_ne!(parsed["exit_code"], 0);
    }

    #[test]
    fn governed_failing_mutation_on_new_shadow_rolls_back_and_validates_edits_first() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        init_repo(&ws_path, &sample_law_toml_with_tests("[\"true\"]"), true);

        let mut ws = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::Ask)).unwrap();

        let bad_edits = ws.execute_tool(
            "edit_file",
            r#"{"path":"src/lib.rs","edits":[]}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!bad_edits.ok);
        assert!(bad_edits.shadow_id.is_none());
        assert!(ws.active_shadow_id().is_none());

        let bad_sha = ws.execute_tool(
            "write_file",
            r#"{"path":"src/lib.rs","content":"x","expected_sha256":"deadbeef"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!bad_sha.ok);
        assert!(bad_sha.shadow_id.is_none());
        assert!(ws.active_shadow_id().is_none());

        let missing_del = ws.execute_tool(
            "delete_file",
            r#"{"path":"src/does_not_exist.rs"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(!missing_del.ok);
        assert!(missing_del.shadow_id.is_none());
        assert!(ws.active_shadow_id().is_none());
    }

    #[test]
    fn governed_amend_active_scan_law_consistency_across_tools() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        let base_toml = "[law]\nprotect = [\"tests\"]\nignore_names = [\"target\", \".git\", \".lenrek\"]\n[[invariant]]\nname = \"check\"\ncmd = [\"true\"]\nweight = 10\n";
        init_repo(&ws_path, base_toml, true);

        let mut ws = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::Ask)).unwrap();
        assert!(ws.enter_amend_mode().is_ok());

        // Turn 1 updates lenrek.toml in W' to newly ignore "scratch", plus writes a file inside tests/scratch/ and tests/
        let amended_toml = "[law]\nprotect = [\"tests\"]\nignore_names = [\"target\", \".git\", \".lenrek\", \"scratch\"]\n[[invariant]]\nname = \"check\"\ncmd = [\"true\"]\nweight = 10\n";
        let write_toml = ws.execute_tool(
            "write_file",
            &serde_json::json!({
                "path": "lenrek.toml",
                "content": amended_toml
            })
            .to_string(),
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(write_toml.ok, "write lenrek.toml failed: {write_toml:?}");

        let write_scratch = ws.execute_tool(
            "write_file",
            r#"{"path":"tests/scratch/tmp.txt","content":"ignored under new law\n"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(
            write_scratch.ok,
            "write tests/scratch/tmp.txt failed: {write_scratch:?}"
        );
        assert_eq!(
            write_scratch.workspace_fingerprint,
            write_toml.workspace_fingerprint
        );

        let write_test = ws.execute_tool(
            "write_file",
            r#"{"path":"tests/check.rs","content":"pub const PROTECTED: i32 = 2;\n"}"#,
            &ToolContext {
                turn_id: TurnId::new(2),
                ..Default::default()
            },
        );
        assert!(write_test.ok);

        // tests/scratch/tmp.txt is ignored under W'/lenrek.toml so dirty_file_count & shadow_diff report 2 (lenrek.toml + tests/check.rs)
        assert_eq!(ws.dirty_file_count(), 2);
        let diff_res = ws.execute_tool("shadow_diff", "{}", &ToolContext::default());
        assert!(diff_res.ok);
        let diff_v: Value = serde_json::from_str(&diff_res.output_for_api).unwrap();
        assert_eq!(diff_v["changed_count"], 2);

        // Turn 3 tests edit_file and delete_file under /amend active_scan_law, then rolls back Turn 3
        let edit_scratch = ws.execute_tool(
            "edit_file",
            r#"{"path":"tests/scratch/tmp.txt","edits":[{"old_text":"ignored","new_text":"changed"}]}"#,
            &ToolContext {
                turn_id: TurnId::new(3),
                ..Default::default()
            },
        );
        assert!(edit_scratch.ok, "edit_scratch failed: {edit_scratch:?}");
        assert_eq!(
            edit_scratch.workspace_fingerprint,
            write_test.workspace_fingerprint
        );

        let edit_res = ws.execute_tool(
            "edit_file",
            r#"{"path":"tests/check.rs","edits":[{"old_text":"= 2;","new_text":"= 3;"}]}"#,
            &ToolContext {
                turn_id: TurnId::new(3),
                ..Default::default()
            },
        );
        assert!(edit_res.ok, "edit failed: {edit_res:?}");

        let del_res = ws.execute_tool(
            "delete_file",
            r#"{"path":"tests/check.rs"}"#,
            &ToolContext {
                turn_id: TurnId::new(3),
                ..Default::default()
            },
        );
        assert!(del_res.ok, "delete failed: {del_res:?}");
        let del_scratch = ws.execute_tool(
            "delete_file",
            r#"{"path":"tests/scratch/tmp.txt"}"#,
            &ToolContext {
                turn_id: TurnId::new(3),
                ..Default::default()
            },
        );
        assert!(del_scratch.ok, "delete_scratch failed: {del_scratch:?}");
        assert_eq!(
            del_scratch.workspace_fingerprint,
            del_res.workspace_fingerprint
        );

        ws.rollback_turn(TurnId::new(3)).unwrap();

        let sh_path = ws.active_shadow.as_ref().unwrap().path.clone();
        assert_eq!(
            fs::read_to_string(sh_path.join("tests/check.rs")).unwrap(),
            "pub const PROTECTED: i32 = 2;\n"
        );
        // Note: tests/scratch/tmp.txt was deleted in Turn 3 and NOT tracked in Turn 3 snapshot because ensure_shadow_and_checkpoint & rollback_turn scanned using active_scan_law
        assert!(!sh_path.join("tests/scratch/tmp.txt").exists());
        assert_eq!(ws.dirty_file_count(), 2);
    }

    #[test]
    fn governed_read_delete_write_and_tombstone_drift_check() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        init_repo(&ws_path, &sample_law_toml_with_tests("[\"true\"]"), true);

        let mut ws = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::Ask)).unwrap();

        assert!(
            ws.execute_tool(
                "read_file",
                r#"{"path":"src/lib.rs"}"#,
                &ToolContext::default()
            )
            .ok
        );
        let del = ws.execute_tool(
            "delete_file",
            r#"{"path":"src/lib.rs"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                ..Default::default()
            },
        );
        assert!(del.ok, "delete_file failed: {}", del.output_for_api);

        let rewrite = ws.execute_tool(
            "write_file",
            r#"{"path":"src/lib.rs","content":"pub fn val() -> i32 { 2 }\n"}"#,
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
                r#"{"path":"src/lib.rs"}"#,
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
                r#"{"command":"echo 'pub fn rogue() {}' > src/lib.rs"}"#,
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
            r#"{"path":"src/lib.rs","content":"clobber\n"}"#,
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
                r#"{"path":"src/lib.rs"}"#,
                &ToolContext::default()
            )
            .ok
        );
        assert!(
            ws.execute_tool(
                "write_file",
                r#"{"path":"src/lib.rs","content":"pub fn val() -> i32 { 3 }\n"}"#,
                &ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                }
            )
            .ok
        );
    }

    #[test]
    fn governed_readonly_blocks_all_mutations_and_rejects_invalid_timeout_secs() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        init_repo(&ws_path, &sample_law_toml_with_tests("[\"true\"]"), true);

        let mut ws = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::ReadOnly)).unwrap();

        // Read-only tools succeed
        assert!(
            ws.execute_tool(
                "read_file",
                r#"{"path":"src/lib.rs"}"#,
                &ToolContext::default()
            )
            .ok
        );
        assert!(
            ws.execute_tool("list_dir", "{}", &ToolContext::default())
                .ok
        );
        assert!(
            ws.execute_tool("glob", r#"{"pattern":"**/*.rs"}"#, &ToolContext::default())
                .ok
        );
        assert!(
            ws.execute_tool("grep", r#"{"query":"val"}"#, &ToolContext::default())
                .ok
        );
        assert!(
            ws.execute_tool("shadow_diff", "{}", &ToolContext::default())
                .ok
        );

        // All mutating / check_invariants tools fail with read_only_mode
        for (tool, args) in [
            ("write_file", r#"{"path":"src/lib.rs","content":"x"}"#),
            (
                "edit_file",
                r#"{"path":"src/lib.rs","edits":[{"old_text":"1","new_text":"2"}]}"#,
            ),
            ("delete_file", r#"{"path":"src/lib.rs"}"#),
            ("run_command", r#"{"command":"true"}"#),
            ("check_invariants", "{}"),
        ] {
            let res = ws.execute_tool(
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
            assert!(ws.active_shadow_id().is_none());
        }

        // Invalid timeout_secs returns invalid_arguments in writable mode
        ws.set_execution_mode(ExecutionMode::Auto);
        let bad_to = ws.execute_tool(
            "run_command",
            r#"{"command":"true","timeout_secs":-5}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(!bad_to.ok);
        assert_eq!(bad_to.error_code.as_deref(), Some("invalid_arguments"));
    }

    #[test]
    fn governed_world_step_blocks_lenrek_toml_mutations_early_without_shadow() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        init_repo(&ws_path, &sample_law_toml_with_tests("[\"true\"]"), true);

        let mut ws = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::Ask)).unwrap();
        for (tool, args) in [
            (
                "write_file",
                r#"{"path":"lenrek.toml","content":"tampered"}"#,
            ),
            (
                "edit_file",
                r#"{"path":"lenrek.toml","edits":[{"old_text":"timeout_secs = 30","new_text":"timeout_secs = 1"}]}"#,
            ),
            ("delete_file", r#"{"path":"lenrek.toml"}"#),
        ] {
            let res = ws.execute_tool(
                tool,
                args,
                &ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                },
            );
            assert!(!res.ok, "{tool} on lenrek.toml must fail in WorldStep");
            assert_eq!(
                res.error_code.as_deref(),
                Some("law_orthogonality_violation")
            );
            assert!(ws.active_shadow_id().is_none());
        }
    }

    #[test]
    fn governed_rollback_refreshes_shadow_mtimes_for_turn_3_edit() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        init_repo(&ws_path, &sample_law_toml_with_tests("[\"true\"]"), true);

        let mut ws = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::Ask)).unwrap();
        assert!(
            ws.execute_tool(
                "read_file",
                r#"{"path":"src/lib.rs"}"#,
                &ToolContext::default()
            )
            .ok
        );
        assert!(
            ws.execute_tool(
                "edit_file",
                r#"{"path":"src/lib.rs","edits":[{"old_text":"{ 1 }","new_text":"{ 2 }"}]}"#,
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
                r#"{"path":"src/lib.rs","edits":[{"old_text":"{ 2 }","new_text":"{ 3 }"}]}"#,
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
            r#"{"path":"src/lib.rs","edits":[{"old_text":"{ 2 }","new_text":"{ 4 }"}]}"#,
            &ToolContext {
                turn_id: TurnId::new(3),
                ..Default::default()
            },
        );
        assert!(
            t3.ok,
            "Turn 3 edit after rollback_turn(2) failed: {}",
            t3.output_for_api
        );
    }

    #[test]
    fn governed_shadow_mode_run_command_succeeds_and_runner_seam_enforces_mode_cwd_and_timeout() {
        use super::super::actor::{ActorSandboxPolicy, MockActorRunner};
        use lenrek::sandbox::CapturedStream;

        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        init_repo(&ws_path, &sample_law_toml_with_tests("[\"true\"]"), true);

        let runner = Arc::new(MockActorRunner::with_handler(|req| {
            fs::write(
                req.w_prime.join("src/shadow_cmd.rs"),
                "pub fn from_shadow() -> i32 { 7 }\n",
            )
            .unwrap();
            Ok(lenrek::sandbox::ConfinedOutput {
                exit_code: 0,
                timed_out: false,
                cancelled: false,
                stdout: CapturedStream {
                    head: b"ran in shadow\n".to_vec(),
                    ..Default::default()
                },
                stderr: CapturedStream::default(),
            })
        }));

        let mut cfg = test_cfg(ExecutionMode::Shadow);
        cfg.trust_law = true;
        cfg.actor_sandbox = ActorSandboxPolicy {
            mode: ActorSandboxMode::Confined,
            max_command_timeout_secs: 900,
            ..Default::default()
        };

        let mut ws = GovernedWorkspace::open_with_runner(&ws_path, cfg, runner.clone()).unwrap();
        assert_eq!(ws.actor_sandbox_mode(), ActorSandboxMode::Confined);

        // 1. Regression test for fixed shadow-mode bug: run_command succeeds in ExecutionMode::Shadow
        //    and leaves live workspace untouched while staging dry_run_only proposal.
        let shadow_cmd = ws.execute_tool(
            "run_command",
            r#"{"command":"echo hi","cwd":"src","timeout_secs":5000}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: false,
                ..Default::default()
            },
        );
        assert!(
            shadow_cmd.ok,
            "run_command in ExecutionMode::Shadow must succeed: {}",
            shadow_cmd.output_for_api
        );
        assert!(!ws_path.join("src/shadow_cmd.rs").exists());

        let recs = runner.recorded();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].mode, ActorSandboxMode::Confined);
        assert_eq!(recs[0].cwd.as_deref(), Some("src"));
        assert_eq!(recs[0].timeout_secs, 900);

        let StageGovernanceOutcome::ProposalStaged(prop) =
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged");
        };
        assert!(prop.dry_run_only);
        assert!(
            prop.diff_entries
                .iter()
                .any(|d| d.path == "src/shadow_cmd.rs")
        );

        // 2. set_actor_sandbox_mode propagates across Networked and Host tiers
        ws.set_actor_sandbox_mode(ActorSandboxMode::Networked);
        assert_eq!(ws.actor_sandbox_mode(), ActorSandboxMode::Networked);
        assert!(
            ws.execute_tool(
                "run_command",
                r#"{"command":"true"}"#,
                &ToolContext {
                    turn_id: TurnId::new(2),
                    command_approved: false,
                    ..Default::default()
                },
            )
            .ok
        );
        ws.set_actor_sandbox_mode(ActorSandboxMode::Host);
        assert_eq!(ws.actor_sandbox_mode(), ActorSandboxMode::Host);
        assert!(
            ws.execute_tool(
                "run_command",
                r#"{"command":"true"}"#,
                &ToolContext {
                    turn_id: TurnId::new(3),
                    command_approved: false,
                    ..Default::default()
                },
            )
            .ok
        );
        let all_recs = runner.recorded();
        assert_eq!(all_recs[1].mode, ActorSandboxMode::Networked);
        assert_eq!(all_recs[2].mode, ActorSandboxMode::Host);

        // 3. Invalid cwd is rejected cleanly before mutating shadow
        let bad_cwd = ws.execute_tool(
            "run_command",
            r#"{"command":"true","cwd":"../escape"}"#,
            &ToolContext {
                turn_id: TurnId::new(4),
                command_approved: false,
                ..Default::default()
            },
        );
        assert!(!bad_cwd.ok);
        assert_eq!(bad_cwd.error_code.as_deref(), Some("invalid_arguments"));

        // 4. Real-kernel GovernedWorkspace::open in ExecutionMode::Shadow runs inside W' without mutating live W,
        //    and check_invariants succeeds in ExecutionMode::Shadow without mutating live .lenrek/.
        let shadow_inv_ws_path = root.join("shadow_inv_repo");
        fs::create_dir_all(&shadow_inv_ws_path).unwrap();
        init_repo(
            &shadow_inv_ws_path,
            &sample_law_toml_with_tests(
                "[\"sh\", \"-c\", \"grep -q 'val() -> i32 { 42 }' src/lib.rs\"]",
            ),
            false,
        );
        let store_head_before =
            fs::read_to_string(shadow_inv_ws_path.join(".lenrek/HEAD")).unwrap();

        let mut real_shadow_cfg = test_cfg(ExecutionMode::Shadow);
        real_shadow_cfg.trust_law = false;
        let mut real_ws = GovernedWorkspace::open(&shadow_inv_ws_path, real_shadow_cfg).unwrap();

        // Unauthorized check_invariants in Shadow mode still enforces Law Authorization first
        let unauth_shadow_ci =
            real_ws.execute_tool("check_invariants", "{}", &ToolContext::default());
        assert!(!unauth_shadow_ci.ok);
        assert_eq!(
            unauth_shadow_ci.error_code.as_deref(),
            Some("law_authorization_required")
        );

        real_ws.config.trust_law = true;
        // check_invariants on live baseline (no active shadow yet) succeeds in Shadow mode
        let live_shadow_ci =
            real_ws.execute_tool("check_invariants", "{}", &ToolContext::default());
        assert!(
            live_shadow_ci.ok,
            "check_invariants (baseline) in Shadow mode failed: {}",
            live_shadow_ci.output_for_api
        );
        let live_ci_v: Value = serde_json::from_str(&live_shadow_ci.output_for_api).unwrap();
        assert_eq!(live_ci_v["energy_before"], 10);
        assert_eq!(live_ci_v["energy_after"], 10);
        assert_eq!(live_ci_v["passed"], json!([]));
        assert!(real_ws.active_shadow_id().is_none());

        let real_shadow_cmd = real_ws.execute_tool(
            "run_command",
            r#"{"command":"echo 'pub fn val() -> i32 { 42 }' > lib.rs && echo kernel_shadow > real_shadow.rs","cwd":"src"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: false,
                ..Default::default()
            },
        );
        assert!(
            real_shadow_cmd.ok,
            "real-kernel shadow run_command failed: {}",
            real_shadow_cmd.output_for_api
        );
        assert!(!shadow_inv_ws_path.join("src/real_shadow.rs").exists());
        assert!(
            real_ws
                .active_shadow
                .as_ref()
                .unwrap()
                .path
                .join("src/real_shadow.rs")
                .exists()
        );

        // check_invariants over active shadow in Shadow mode reflects W' (E: 10 -> 0) and leaves .lenrek/ untouched
        let active_shadow_ci =
            real_ws.execute_tool("check_invariants", "{}", &ToolContext::default());
        assert!(
            active_shadow_ci.ok,
            "check_invariants (active shadow) in Shadow mode failed: {}",
            active_shadow_ci.output_for_api
        );
        let active_ci_v: Value = serde_json::from_str(&active_shadow_ci.output_for_api).unwrap();
        assert_eq!(active_ci_v["energy_before"], 10);
        assert_eq!(active_ci_v["energy_after"], 0);
        assert_eq!(active_ci_v["passed"], json!(["check"]));
        assert_eq!(
            fs::read_to_string(shadow_inv_ws_path.join(".lenrek/HEAD")).unwrap(),
            store_head_before
        );
        assert!(!shadow_inv_ws_path.join(".lenrek/work").exists());
        let snap = load_verified_snapshot(&shadow_inv_ws_path).unwrap();
        assert_eq!(snap.4.baseline().head().after.energy, 10);
    }

    #[test]
    fn governed_amend_post_actor_restores_world_files_even_when_lenrek_toml_corrupted_or_deleted() {
        use super::super::actor::MockActorRunner;

        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        init_repo(&ws_path, &sample_law_toml_with_tests("[\"true\"]"), true);

        let runner = Arc::new(MockActorRunner::with_handler(|req| {
            match req.command {
                "corrupt_and_mutate_world" => {
                    fs::write(req.w_prime.join("lenrek.toml"), "not = [valid toml\n").unwrap();
                    fs::write(
                        req.w_prime.join("src/lib.rs"),
                        "pub fn val() -> i32 { 999 }\n",
                    )
                    .unwrap();
                    fs::write(req.w_prime.join("src/rogue.rs"), "pub fn r() {}\n").unwrap();
                }
                "delete_and_delete_world" => {
                    fs::remove_file(req.w_prime.join("lenrek.toml")).unwrap();
                    fs::remove_file(req.w_prime.join("src/lib.rs")).unwrap();
                    fs::write(req.w_prime.join("src/extra.rs"), "pub fn e() {}\n").unwrap();
                }
                "delete_toml_only" => {
                    fs::remove_file(req.w_prime.join("lenrek.toml")).unwrap();
                }
                _ => {}
            }
            Ok(lenrek::sandbox::ConfinedOutput {
                exit_code: 0,
                timed_out: false,
                cancelled: false,
                stdout: Default::default(),
                stderr: Default::default(),
            })
        }));

        let mut ws =
            GovernedWorkspace::open_with_runner(&ws_path, test_cfg(ExecutionMode::Auto), runner)
                .unwrap();
        ws.enter_amend_mode().unwrap();

        // 1. Corrupt lenrek.toml + modify/add World files -> World MUST be CAS-restored before error
        let r1 = ws.execute_tool(
            "run_command",
            r#"{"command":"corrupt_and_mutate_world"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(!r1.ok);
        assert_eq!(
            r1.error_code.as_deref(),
            Some("law_orthogonality_violation")
        );
        let sh_path = ws.active_shadow.as_ref().unwrap().path.clone();
        assert_eq!(
            fs::read_to_string(sh_path.join("src/lib.rs")).unwrap(),
            "pub fn val() -> i32 { 1 }\n"
        );
        assert!(!sh_path.join("src/rogue.rs").exists());

        // 2. Delete lenrek.toml + delete/add World files -> World MUST be CAS-restored before error
        let r2 = ws.execute_tool(
            "run_command",
            r#"{"command":"delete_and_delete_world"}"#,
            &ToolContext {
                turn_id: TurnId::new(2),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(!r2.ok);
        assert_eq!(
            r2.error_code.as_deref(),
            Some("law_orthogonality_violation")
        );
        assert_eq!(
            fs::read_to_string(sh_path.join("src/lib.rs")).unwrap(),
            "pub fn val() -> i32 { 1 }\n"
        );
        assert!(!sh_path.join("src/extra.rs").exists());

        // 3. Delete lenrek.toml without touching World -> still fails cleanly on missing lenrek.toml
        ws.discard_shadow(ws.active_shadow_id().unwrap()).unwrap();
        ws.enter_amend_mode().unwrap();
        let r3 = ws.execute_tool(
            "run_command",
            r#"{"command":"delete_toml_only"}"#,
            &ToolContext {
                turn_id: TurnId::new(3),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(!r3.ok);
    }

    #[test]
    fn governed_check_invariants_rejects_external_head_drift_when_shadow_active() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        init_repo(&ws_path, &sample_law_toml_with_tests("[\"true\"]"), true);

        let mut cfg1 = test_cfg(ExecutionMode::Ask);
        cfg1.trust_law = true;
        let mut ws1 = GovernedWorkspace::open(&ws_path, cfg1).unwrap();
        assert!(
            ws1.execute_tool(
                "write_file",
                r#"{"path":"src/new.rs","content":"pub fn n() {}\n"}"#,
                &ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                },
            )
            .ok
        );
        let sid = ws1.active_shadow_id().expect("active shadow");

        // Second workspace advances HEAD externally
        let mut cfg2 = test_cfg(ExecutionMode::Ask);
        cfg2.trust_law = true;
        let mut ws2 = GovernedWorkspace::open(&ws_path, cfg2).unwrap();
        assert!(
            ws2.execute_tool(
                "write_file",
                r#"{"path":"src/lib.rs","content":"pub fn val() -> i32 { 77 }\n"}"#,
                &ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                },
            )
            .ok
        );
        let StageGovernanceOutcome::ProposalStaged(prop) =
            ws2.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged");
        };
        ws2.commit_proposal(prop.proposal_id, "external head advance")
            .unwrap();

        // ws1 check_invariants must reject with cas_conflict while preserving shadow
        let ci = ws1.execute_tool("check_invariants", "{}", &ToolContext::default());
        assert!(!ci.ok);
        assert_eq!(ci.error_code.as_deref(), Some("cas_conflict"));
        assert_eq!(ws1.active_shadow_id(), Some(sid));

        // ws2 without an active shadow succeeds against the new HEAD
        assert!(
            ws2.execute_tool("check_invariants", "{}", &ToolContext::default())
                .ok
        );
    }
    #[test]
    fn rejected_delta_is_checked_after_baseline_and_before_probes() {
        let tmp = crate::private_tempdir();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let ws_path = root.join("repo");
        fs::create_dir(&ws_path).unwrap();
        init_repo(&ws_path, &sample_law_toml_with_tests(r#"["true"]"#), true);
        let mut ws = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::Ask)).unwrap();
        let write = |ws: &mut GovernedWorkspace, content: &str| {
            let args = serde_json::json!({"path":"note","content":content});
            assert!(
                ws.execute_tool("write_file", &args.to_string(), &ToolContext::default())
                    .ok
            );
        };
        write(&mut ws, "abc");
        let p = ws.authorize_and_stage(true, None).unwrap();
        assert!(ws.reject_proposal(ProposalId::new(999)).is_err());
        ws.reject_proposal(p.proposal_id).unwrap();
        assert!(ws.commit_proposal(p.proposal_id, "stale").is_err());
        ws.auth_cache = None;
        ws.set_execution_mode(ExecutionMode::Auto);
        write(&mut ws, "xyz");
        write(&mut ws, "abc");
        assert_eq!(
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap(),
            StageGovernanceOutcome::RejectedProposalUnchanged
        );
        // Explicit review must still ask for current law; no authority was minted.
        assert!(matches!(
            ws.stage_governance(GovernanceKind::ManualCommit).unwrap(),
            StageGovernanceOutcome::LawAuthNeeded { .. }
        ));
        write(&mut ws, "abd");
        assert!(matches!(
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap(),
            StageGovernanceOutcome::LawAuthNeeded { .. }
        ));
        let changed = ws.authorize_and_stage(true, None).unwrap();
        assert!(changed.needs_confirm);
        assert_ne!(changed.proposal_id, p.proposal_id);
        ws.discard_proposal(changed.proposal_id).unwrap();
        write(&mut ws, "abc");
        fs::write(ws_path.join("src/lib.rs"), "external").unwrap();
        assert!(ws.stage_governance(GovernanceKind::TurnEnd).is_err());
        assert!(!ws_path.join("note").exists());
        eprintln!("LEN_EVIDENCE rejected_delta");
    }

    #[test]
    fn a_step_lenrek_could_not_read_back_is_refused_before_anything_is_written() {
        let tmp = TempDir::new().unwrap();
        let ws_path = fs::canonicalize(tmp.path()).unwrap().join("repo");
        fs::create_dir_all(&ws_path).unwrap();
        init_repo(&ws_path, &sample_law_toml_with_tests("[\"true\"]"), true);
        let mut ws = GovernedWorkspace::open(&ws_path, test_cfg(ExecutionMode::Ask)).unwrap();
        let wrote = ws.execute_tool(
            "write_file",
            r#"{"path":"src/extra.rs","content":"pub fn ok() {}\n"}"#,
            &ToolContext::default(),
        );
        assert!(wrote.ok);
        assert!(matches!(
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap(),
            StageGovernanceOutcome::LawAuthNeeded { .. }
        ));
        let proposal = ws.authorize_and_stage(true, None).unwrap().proposal_id;
        let head = fs::read(ws_path.join(".lenrek/HEAD")).unwrap();

        // The node stores the message, so this step exceeds what readers accept.
        let refused = ws.commit_proposal(proposal, &"m".repeat(17 * 1024 * 1024));
        assert!(matches!(refused, Err(WorkspaceError::Rejected(ref m)) if m.contains("too large")));
        assert_eq!(fs::read(ws_path.join(".lenrek/HEAD")).unwrap(), head);
        assert!(!ws_path.join("src/extra.rs").exists());
        assert!(load_verified_snapshot(&ws_path).is_ok());

        // W′ is intact, so the same work can still be committed.
        ws.commit_proposal(proposal, "add extra").unwrap();
        assert!(ws_path.join("src/extra.rs").exists());
        assert!(load_verified_snapshot(&ws_path).is_ok());
    }
}

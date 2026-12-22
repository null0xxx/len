//! Workspace adapter for the `system` tier: commands and edits act on the live system.
//!
//! There is no W′ and nothing to publish at the end of a turn. Consent comes before each action
//! instead. File edits are journaled, so `/revert` can undo them. Effects of commands cannot be
//! undone. This adapter never opens a governed workspace and its file tools never write into one.

use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use len_core::{
    ActorSandboxMode, EditRequest, ExecutionMode, GovernanceKind, ProposalId, ShadowId, TurnId,
    WorkspaceState, apply_edits, patch::detect_line_ending,
};
use lenrek::fs::SafeDir;
use lenrek::kernel::{CONFIG_FILE, DeltaEntry, Entry, LawConfig, hash_blob};
use rustix::process::geteuid;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::system_command::{SystemCommand, SystemCommandRunner};
use super::tools::{
    UnifiedDiffAcc, confined_output_to_tool_result, glob_safe, grep_safe_with_limit,
    list_dir_safe_with_limit, no_active_shadow_diff_result, open_dir_safe, open_file_ro_safe,
    parse_edit_args, parse_run_command_preflight, probe_safe_dir_file_meta, read_file_fd_capped,
    read_file_safe_with_limit, resolve_run_command_approval_and_timeout,
};
use super::undo::{Change, FileModes, NewContent, UndoJournal};
use super::unmanaged::workspace_id_for_root;
use super::{
    AmendStageOutput, ChangePreview, CommitOutcome, ReadFileSnapshot, ReadSet, RevertCommitOutcome,
    RevertStageOutput, StageGovernanceOutcome, StagedProposal, ToolContext, ToolResult, Workspace,
    WorkspaceConfig, WorkspaceError, WorkspaceInspection, is_universally_denied_write_path,
    map_lenrek_error, normalize_file_path, opt_str, parse_tool_args, req_str,
};

/// Larger files could not be restored: garbage collection drops undo blobs above this size.
const MAX_UNDOABLE_FILE_BYTES: usize = 16 * 1024 * 1024;
const NEW_FILE_MODE: u32 = 0o644;

pub struct SystemWorkspace {
    root: PathBuf,
    config: WorkspaceConfig,
    runner: SystemCommandRunner,
    journal: UndoJournal,
    read_set: ReadSet,
    pending_change: Option<ChangePreview>,
    last_command: Option<String>,
}

/// One file change, computed in full before anyone is asked about it.
struct PlannedChange {
    rel: String,
    old: Option<(Vec<u8>, u32)>,
    new: Option<Vec<u8>>,
    /// Tool-specific fields of the result.
    details: Value,
    summary: String,
}

impl PlannedChange {
    fn is_noop(&self) -> bool {
        self.old.as_ref().map(|(bytes, _)| bytes) == self.new.as_ref()
    }

    fn mode(&self) -> u32 {
        self.old.as_ref().map_or(NEW_FILE_MODE, |(_, mode)| *mode)
    }

    fn entry(&self) -> DeltaEntry {
        let exec = self.mode() & 0o111 != 0;
        let file = |bytes: &[u8]| Entry::File {
            sha256: hash_blob(bytes),
            exec,
        };
        DeltaEntry {
            path: self.rel.clone(),
            old: self.old.as_ref().map(|(bytes, _)| file(bytes)),
            new: self.new.as_deref().map(file),
        }
    }

    /// Consent is given to this exact change of this exact file.
    fn digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.rel.as_bytes());
        for side in [self.old.as_ref().map(|(b, _)| b), self.new.as_ref()] {
            hasher.update([0, u8::from(side.is_some())]);
            hasher.update(side.map_or_else(String::new, |bytes| hash_blob(bytes)));
        }
        format!("{:x}", hasher.finalize())
    }

    fn preview(&self, digest: String) -> ChangePreview {
        let mut diff = UnifiedDiffAcc::default();
        diff.push_entry(
            &self.rel,
            self.old.is_some(),
            self.new.is_some(),
            Some(self.old.as_ref().map_or(&[][..], |(bytes, _)| bytes)),
            Some(self.new.as_deref().unwrap_or_default()),
        );
        let (mut diff, truncated) = diff.finish();
        if truncated {
            diff.push_str("[The rest of this diff is not shown]\n");
        }
        ChangePreview {
            path: self.rel.clone(),
            diff,
            digest,
        }
    }
}

fn read_live(root: &SafeDir, rel: &str) -> Result<Option<(Vec<u8>, u32)>, WorkspaceError> {
    let (fd, st) = match open_file_ro_safe(root, rel) {
        Ok(found) => found,
        Err(WorkspaceError::NotFound(_)) => return Ok(None),
        Err(e) => return Err(e),
    };
    if st.st_uid != geteuid().as_raw() {
        return Err(WorkspaceError::Rejected(format!(
            "`{rel}` belongs to another user, and editing would change its owner. \
             Use run_command instead."
        )));
    }
    let bytes = read_file_fd_capped(&fd, MAX_UNDOABLE_FILE_BYTES)?.ok_or_else(|| {
        WorkspaceError::Rejected(format!(
            "`{rel}` is too large to edit with undo. Use run_command instead."
        ))
    })?;
    Ok(Some((bytes, st.st_mode & 0o777)))
}

/// Resolve links in the part of `path` that exists.
fn canonical_even_if_missing(path: &Path) -> PathBuf {
    for existing in path.ancestors() {
        if let Ok(canonical) = existing.canonicalize() {
            let rest = path.strip_prefix(existing).unwrap_or(Path::new(""));
            return canonical.join(rest);
        }
    }
    path.to_path_buf()
}

/// The nearest folder at or above `dir` that holds a `lenrek.toml`, whatever its type.
pub(super) fn governing_folder(dir: &Path) -> Option<&Path> {
    dir.ancestors()
        .find(|folder| folder.join(CONFIG_FILE).symlink_metadata().is_ok())
}

impl SystemWorkspace {
    pub fn open(root: &Path, config: WorkspaceConfig) -> Result<Self, WorkspaceError> {
        Self::open_with_runner(root, config, SystemCommandRunner::default())
    }

    pub fn open_with_runner(
        root: &Path,
        mut config: WorkspaceConfig,
        runner: SystemCommandRunner,
    ) -> Result<Self, WorkspaceError> {
        let root = std::fs::canonicalize(root).map_err(WorkspaceError::from)?;
        refuse_governed(&root)?;
        SafeDir::open_root(&root).map_err(map_lenrek_error)?;
        config.actor_sandbox.mode = ActorSandboxMode::System;
        for dir in &mut config.protected_dirs {
            *dir = canonical_even_if_missing(dir);
        }
        let journal = UndoJournal::new(
            &root,
            true,
            workspace_id_for_root(&root),
            config.unmanaged_roots.clone(),
            &config.session_id,
            LawConfig::default(),
        )?;
        Ok(Self {
            root,
            config,
            runner,
            journal,
            read_set: ReadSet::new(),
            pending_change: None,
            last_command: None,
        })
    }

    fn live_dir(&self) -> Result<SafeDir, WorkspaceError> {
        SafeDir::open_root(&self.root).map_err(map_lenrek_error)
    }

    /// The folder may have become governed since it was opened, so check before every action.
    fn ensure_may_act(&self, dir: &Path) -> Result<(), WorkspaceError> {
        match self.config.execution_mode {
            ExecutionMode::ReadOnly => return Err(WorkspaceError::ReadOnlyMode),
            ExecutionMode::Shadow => {
                return Err(WorkspaceError::Rejected(
                    "system access acts on live files, so shadow mode has nothing to preview. \
                     Use /mode ask or another /sandbox tier."
                        .to_string(),
                ));
            }
            ExecutionMode::Ask | ExecutionMode::Auto => {}
        }
        refuse_governed(dir)
    }

    fn ensure_may_write(&self, rel: &str) -> Result<(), WorkspaceError> {
        let target = self.root.join(rel);
        self.ensure_may_act(target.parent().unwrap_or(&self.root))?;
        let creates_law = target.file_name().is_some_and(|name| name == CONFIG_FILE);
        if creates_law
            || is_universally_denied_write_path(rel)
            || self
                .config
                .protected_dirs
                .iter()
                .any(|dir| target.starts_with(dir))
        {
            return Err(WorkspaceError::DeniedPath(rel.to_string()));
        }
        self.read_set.verify_target(rel, None, false, |path, _| {
            probe_safe_dir_file_meta(&self.live_dir()?, path)
        })
    }

    fn plan_write(&self, args: &Value) -> Result<PlannedChange, WorkspaceError> {
        let rel = normalize_file_path(req_str(args, "path")?)?;
        let content = req_str(args, "content")?;
        self.ensure_may_write(&rel)?;
        let old = read_live(&self.live_dir()?, &rel)?;
        if let Some(expected) = opt_str(args, "expected_sha256")? {
            let actual = old.as_ref().map(|(bytes, _)| sha256_hex(bytes));
            if !actual
                .as_deref()
                .is_some_and(|sha| sha.eq_ignore_ascii_case(expected.trim()))
            {
                return Err(WorkspaceError::Sha256Mismatch {
                    expected: expected.trim().to_string(),
                    actual: actual.unwrap_or_else(|| "missing".to_string()),
                });
            }
        }
        Ok(PlannedChange {
            old,
            new: Some(content.as_bytes().to_vec()),
            details: json!({
                "bytes": content.len(),
                "line_ending": detect_line_ending(content),
            }),
            summary: format!("wrote {rel} ({} bytes)", content.len()),
            rel,
        })
    }

    fn plan_edit(&self, args: &Value) -> Result<PlannedChange, WorkspaceError> {
        let (rel, expected_sha256, edits) = parse_edit_args(args)?;
        self.ensure_may_write(&rel)?;
        let (bytes, mode) = read_live(&self.live_dir()?, &rel)?
            .ok_or_else(|| WorkspaceError::NotFound(rel.clone()))?;
        let text = std::str::from_utf8(&bytes)
            .ok()
            .filter(|text| !text.contains('\0'))
            .ok_or_else(|| WorkspaceError::BinaryOrInvalidUtf8(rel.clone()))?;
        let patched = apply_edits(
            text,
            &EditRequest {
                expected_sha256,
                edits,
            },
        )?;
        Ok(PlannedChange {
            new: Some(patched.content.into_bytes()),
            details: json!({
                "line_ending": patched.line_ending,
                "hunks_applied": patched.hunks_applied,
            }),
            summary: format!("edited {rel} ({} hunks)", patched.hunks_applied),
            old: Some((bytes, mode)),
            rel,
        })
    }

    fn plan_delete(&self, args: &Value) -> Result<PlannedChange, WorkspaceError> {
        let rel = normalize_file_path(req_str(args, "path")?)?;
        self.ensure_may_write(&rel)?;
        let old = read_live(&self.live_dir()?, &rel)?
            .ok_or_else(|| WorkspaceError::NotFound(rel.clone()))?;
        Ok(PlannedChange {
            old: Some(old),
            new: None,
            details: json!({ "deleted": true }),
            summary: format!("deleted {rel}"),
            rel,
        })
    }

    fn apply(
        &mut self,
        plan: PlannedChange,
        ctx: &ToolContext<'_>,
    ) -> Result<ToolResult, WorkspaceError> {
        let changed = !plan.is_noop();
        if changed {
            let digest = plan.digest();
            let approved = self.config.execution_mode == ExecutionMode::Auto
                || match ctx.approved_change {
                    // An answer to a question counts for that question only, even if it also
                    // allows later edits.
                    Some(answered) => answered == digest,
                    None => ctx.edits_approved,
                };
            if !approved {
                self.pending_change = Some(plan.preview(digest));
                return Err(WorkspaceError::ApprovalRequired(
                    "changing a live file requires user approval in ask mode".to_string(),
                ));
            }
            if plan
                .new
                .as_ref()
                .is_some_and(|b| b.len() > MAX_UNDOABLE_FILE_BYTES)
            {
                return Err(WorkspaceError::Rejected(format!(
                    "`{}` would be too large to undo",
                    plan.rel
                )));
            }
            let live = self.live_dir()?;
            self.journal.record(
                &live,
                Change {
                    delta: &[plan.entry()],
                    content: NewContent::Bytes(plan.new.as_deref().unwrap_or_default()),
                    modes: Some(FileModes::from([(plan.rel.clone(), plan.mode())])),
                },
                // Recovery of an earlier write may have changed the file since it was planned.
                || match read_live(&live, &plan.rel)? {
                    now if now == plan.old => Ok(()),
                    _ => Err(WorkspaceError::CasConflict(format!(
                        "`{}` changed before it could be written",
                        plan.rel
                    ))),
                },
                || Ok(()),
            )?;
        }
        self.remember(&plan.rel)?;

        let mut payload = json!({ "ok": true, "path": plan.rel, "mutation_applied": changed });
        if let Some(new) = &plan.new {
            payload["sha256"] = json!(sha256_hex(new));
        }
        if let (Value::Object(payload), Value::Object(details)) = (&mut payload, plan.details) {
            payload.extend(details);
        }
        Ok(ToolResult::success(
            payload.to_string(),
            Some(plan.summary),
            None,
            changed,
            None,
        ))
    }

    /// The model knows the new content, so a later edit must not count as stale.
    fn remember(&mut self, rel: &str) -> Result<(), WorkspaceError> {
        match probe_safe_dir_file_meta(&self.live_dir()?, rel)? {
            Some((size, mtime_ns, sha256)) => self.read_set.record_live(
                rel.to_string(),
                ReadFileSnapshot {
                    sha256,
                    mtime_ns,
                    size,
                    head: None,
                },
            ),
            None => self.read_set.forget_live(rel),
        }
        Ok(())
    }

    fn run_command(
        &mut self,
        args: &Value,
        ctx: &ToolContext<'_>,
    ) -> Result<ToolResult, WorkspaceError> {
        let mode = self.config.execution_mode;
        let prepared = parse_run_command_preflight(args, mode)?;
        let cwd = prepared
            .cwd
            .as_deref()
            .map_or_else(|| self.root.clone(), |rel| self.root.join(rel));
        self.ensure_may_act(&cwd)?;
        open_dir_safe(&self.live_dir()?, prepared.cwd.as_deref())?;
        if prepared.command.contains('\0') {
            return Err(WorkspaceError::InvalidArguments(
                "command contains NUL byte".to_string(),
            ));
        }
        let timeout = resolve_run_command_approval_and_timeout(
            args,
            mode,
            &self.config,
            ctx.command_approved,
        )?;
        let output = self.runner.run(&SystemCommand {
            command: prepared.command,
            cwd: &cwd,
            timeout: Duration::from_secs(timeout),
            cancel_fd: ctx.cancel_fd,
        })?;
        // Nobody can tell what a command changed. Assume it did something, or a check could not
        // be repeated after an installation. Repeating one command in a row stays detectable.
        let may_have_changed = output.exit_code == 0
            && self
                .last_command
                .replace(prepared.command.to_string())
                .as_deref()
                != Some(prepared.command);
        let mut result = confined_output_to_tool_result(
            &output,
            ShadowId::default(),
            may_have_changed,
            String::new(),
        )?;
        result.shadow_id = None;
        result.workspace_fingerprint = None;
        Ok(result)
    }

    fn read_file(&mut self, args: &Value) -> Result<ToolResult, WorkspaceError> {
        let (result, rel, snapshot) =
            read_file_safe_with_limit(&self.live_dir()?, args, None, self.config.max_read_bytes)?;
        self.read_set.record_live(rel, snapshot);
        Ok(result)
    }
}

pub(super) fn refuse_governed(dir: &Path) -> Result<(), WorkspaceError> {
    match governing_folder(dir) {
        None => Ok(()),
        Some(folder) => Err(WorkspaceError::Rejected(format!(
            "{} is governed by {CONFIG_FILE}. System access never acts there. \
             Start Len in that folder to work under its law.",
            folder.display()
        ))),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

impl Workspace for SystemWorkspace {
    fn state(&self) -> WorkspaceState {
        WorkspaceState::Unmanaged
    }

    fn inspection(&self) -> WorkspaceInspection {
        WorkspaceInspection {
            state: WorkspaceState::Unmanaged,
            root: self.root.clone(),
            detail: None,
            head_hash: self.journal.head().map(str::to_string),
            world_hash: None,
            law_hash: None,
            energy: None,
            chain_len: None,
            active_shadow: None,
        }
    }

    fn execution_mode(&self) -> ExecutionMode {
        self.config.execution_mode
    }

    fn set_execution_mode(&mut self, mode: ExecutionMode) {
        self.config.execution_mode = mode;
    }

    fn actor_sandbox_mode(&self) -> ActorSandboxMode {
        ActorSandboxMode::System
    }

    fn reopen_with_tier(
        &self,
        tier: ActorSandboxMode,
    ) -> Result<Box<dyn Workspace>, WorkspaceError> {
        super::open_tier(&self.root, &self.config, tier)
    }

    fn take_change_preview(&mut self) -> Option<ChangePreview> {
        self.pending_change.take()
    }

    fn active_shadow_id(&self) -> Option<ShadowId> {
        None
    }

    fn dirty_file_count(&self) -> usize {
        0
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
        self.pending_change = None;
        parse_tool_args(raw_arguments)
            .and_then(|args| match name {
                "list_dir" => {
                    list_dir_safe_with_limit(&self.live_dir()?, &args, self.config.max_dir_entries)
                }
                "read_file" => self.read_file(&args),
                "glob" => glob_safe(&self.live_dir()?, &args),
                "grep" => {
                    grep_safe_with_limit(&self.live_dir()?, &args, self.config.max_search_matches)
                }
                "shadow_diff" => no_active_shadow_diff_result(),
                "write_file" => self
                    .plan_write(&args)
                    .and_then(|plan| self.apply(plan, ctx)),
                "edit_file" => self.plan_edit(&args).and_then(|plan| self.apply(plan, ctx)),
                "delete_file" => self
                    .plan_delete(&args)
                    .and_then(|plan| self.apply(plan, ctx)),
                "run_command" => self.run_command(&args, ctx),
                "check_invariants" => Err(WorkspaceError::GovernedRequired),
                other => Err(WorkspaceError::InvalidArguments(format!(
                    "unknown tool `{other}`"
                ))),
            })
            .unwrap_or_else(|e| ToolResult::from_error(&e, None))
    }

    fn rollback_turn(&mut self, _turn_id: TurnId) -> Result<(), WorkspaceError> {
        Ok(())
    }

    fn stage_governance(
        &mut self,
        _kind: GovernanceKind,
    ) -> Result<StageGovernanceOutcome, WorkspaceError> {
        Ok(StageGovernanceOutcome::NoChanges)
    }

    fn authorize_and_stage(
        &mut self,
        _approved: bool,
        _cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<StagedProposal, WorkspaceError> {
        Err(WorkspaceError::GovernedRequired)
    }

    fn commit_proposal(
        &mut self,
        proposal_id: ProposalId,
        _message: &str,
    ) -> Result<CommitOutcome, WorkspaceError> {
        Err(WorkspaceError::ProposalNotFound(proposal_id))
    }

    fn reject_proposal(&mut self, proposal_id: ProposalId) -> Result<(), WorkspaceError> {
        Err(WorkspaceError::ProposalNotFound(proposal_id))
    }

    fn discard_proposal(&mut self, _proposal_id: ProposalId) -> Result<(), WorkspaceError> {
        Ok(())
    }

    fn discard_shadow(&mut self, shadow_id: ShadowId) -> Result<(), WorkspaceError> {
        Err(WorkspaceError::ShadowNotFound(shadow_id))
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
        refuse_governed(&self.root)?;
        self.journal.plan_revert(&self.live_dir()?)
    }

    fn commit_revert(
        &mut self,
        expected_head: &str,
        force: bool,
    ) -> Result<RevertCommitOutcome, WorkspaceError> {
        refuse_governed(&self.root)?;
        let live = self.live_dir()?;
        let outcome = self.journal.revert(&live, expected_head, force)?;
        self.read_set.clear_all();
        Ok(outcome)
    }
}

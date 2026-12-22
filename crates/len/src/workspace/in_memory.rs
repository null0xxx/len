//! Pure in-memory `Workspace` adapter for deterministic engine and policy tests (zero disk I/O).

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::BorrowedFd;
use std::path::PathBuf;

use globset::Glob;
use len_core::patch::{detect_line_ending, sha256_hex};
use len_core::{
    ActorSandboxMode, EditRequest, ExecutionMode, GovernanceKind, ProposalId, ShadowId, TurnId,
    WorkspaceState, apply_edits,
};
use lenrek::kernel::{CONFIG_FILE, Delta, DeltaEntry, Entry, matches_prefix};
use regex::RegexBuilder;
use serde_json::{Value, json};

use super::tools::{
    MAX_DIFF_FILE_BYTES, MAX_GREP_FILE_BYTES, MAX_GREP_LINE_CHARS, UnifiedDiffAcc,
    no_active_shadow_diff_result, parse_edit_args, parse_run_command_preflight,
    push_utf8_capped_limit, resolve_run_command_approval_and_timeout,
};
use super::{
    AmendStageOutput, CommitOutcome, DEFAULT_GLOB_MAX_RESULTS, DEFAULT_GREP_MAX_MATCHES,
    DEFAULT_READ_FILE_MAX_LINES, DiffEntryPreview, LawAuthPreview, MAX_GLOB_RESULTS,
    MAX_READ_FILE_LINES, ProbeOutcomePreview, ReadFileSnapshot, ReadSet, RevertCommitOutcome,
    RevertStageOutput, ShadowStatus, StageGovernanceOutcome, StagedProposal, ToolContext,
    ToolResult, Workspace, WorkspaceConfig, WorkspaceError, WorkspaceInspection,
    is_universally_denied_write_path, normalize_dir_path, normalize_file_path, opt_bool, opt_str,
    opt_usize, parse_tool_args, req_str,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InMemoryFile {
    pub bytes: Vec<u8>,
    pub exec: bool,
    pub mtime_ns: i128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InMemoryUndoEntry {
    pub id: String,
    pub parent_id: Option<String>,
    pub before: BTreeMap<String, InMemoryFile>,
    pub after: BTreeMap<String, InMemoryFile>,
    pub delta_summary: Vec<DiffEntryPreview>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InMemoryStagedProposal {
    delta: Delta,
    id: ProposalId,
    delta_summary: Vec<DiffEntryPreview>,
    energy_before: u64,
    energy_after: u64,
    admissible: bool,
}

type InMemoryCommandHandler = Box<
    dyn FnMut(&str, &mut BTreeMap<String, InMemoryFile>) -> Result<(i32, String), String> + Send,
>;
type InMemoryProbeHandler = Box<
    dyn FnMut(&BTreeMap<String, InMemoryFile>) -> Result<(u64, Vec<ProbeOutcomePreview>), String>
        + Send,
>;

enum InMemoryTurnCheckpoint {
    NoShadow,
    Snapshot {
        shadow_files: BTreeMap<String, InMemoryFile>,
        read_set: ReadSet,
    },
}

/// Pure in-memory `Workspace` adapter for deterministic engine and policy tests (zero disk I/O).
pub struct InMemoryWorkspace {
    state: WorkspaceState,
    mode: ExecutionMode,
    trust_law: bool,
    law_authorized: bool,
    amend_mode: bool,
    protected_prefixes: BTreeSet<String>,
    live_files: BTreeMap<String, InMemoryFile>,
    shadow_files: Option<BTreeMap<String, InMemoryFile>>,
    rejected_delta: Option<Delta>,
    active_shadow_id: Option<ShadowId>,
    next_shadow_id: u64,
    next_proposal_id: u64,
    next_mtime_ns: i128,
    head_hash: Option<String>,
    energy: u64,
    read_set: ReadSet,
    turn_checkpoints: BTreeMap<TurnId, InMemoryTurnCheckpoint>,
    staged_proposal: Option<InMemoryStagedProposal>,
    staged_amend: Option<ProposalId>,
    undo_stack: Vec<InMemoryUndoEntry>,
    config: WorkspaceConfig,
    command_handler: Option<InMemoryCommandHandler>,
    probe_handler: Option<InMemoryProbeHandler>,
}

impl Default for InMemoryWorkspace {
    fn default() -> Self {
        Self::new(WorkspaceState::Unmanaged, ExecutionMode::Ask)
    }
}

impl InMemoryWorkspace {
    #[must_use]
    pub fn new(state: WorkspaceState, mode: ExecutionMode) -> Self {
        let head_hash = if state == WorkspaceState::Governed {
            Some("mem-genesis-head".to_string())
        } else {
            None
        };
        Self {
            state,
            mode,
            trust_law: false,
            law_authorized: false,
            amend_mode: false,
            protected_prefixes: BTreeSet::new(),
            live_files: BTreeMap::new(),
            shadow_files: None,
            rejected_delta: None,
            active_shadow_id: None,
            next_shadow_id: 1,
            next_proposal_id: 1,
            next_mtime_ns: 1_000_000_000,
            head_hash,
            energy: 0,
            read_set: ReadSet::new(),
            turn_checkpoints: BTreeMap::new(),
            staged_proposal: None,
            staged_amend: None,
            undo_stack: Vec::new(),
            config: WorkspaceConfig {
                execution_mode: mode,
                ..WorkspaceConfig::default()
            },
            command_handler: None,
            probe_handler: None,
        }
    }

    #[must_use]
    pub fn with_limits(
        mut self,
        max_read_bytes: usize,
        max_dir_entries: usize,
        max_search_matches: usize,
    ) -> Self {
        self.config.max_read_bytes = max_read_bytes;
        self.config.max_dir_entries = max_dir_entries;
        self.config.max_search_matches = max_search_matches;
        self
    }

    pub fn set_trust_law(&mut self, trust_law: bool) {
        self.trust_law = trust_law;
    }

    pub fn set_protected_prefixes(&mut self, prefixes: impl IntoIterator<Item = String>) {
        self.protected_prefixes = prefixes.into_iter().collect();
    }

    pub fn set_energy(&mut self, energy: u64) {
        self.energy = energy;
    }

    pub fn set_command_handler<F>(&mut self, f: F)
    where
        F: FnMut(&str, &mut BTreeMap<String, InMemoryFile>) -> Result<(i32, String), String>
            + Send
            + 'static,
    {
        self.command_handler = Some(Box::new(f));
    }

    pub fn set_probe_handler<F>(&mut self, f: F)
    where
        F: FnMut(
                &BTreeMap<String, InMemoryFile>,
            ) -> Result<(u64, Vec<ProbeOutcomePreview>), String>
            + Send
            + 'static,
    {
        self.probe_handler = Some(Box::new(f));
    }

    /// Seed or externally mutate a live-disk file (simulating concurrent external modification).
    pub fn seed_live_file(&mut self, rel_path: &str, bytes: impl Into<Vec<u8>>, exec: bool) {
        self.next_mtime_ns += 1_000_000;
        self.live_files.insert(
            rel_path.to_string(),
            InMemoryFile {
                bytes: bytes.into(),
                exec,
                mtime_ns: self.next_mtime_ns,
            },
        );
    }

    #[must_use]
    pub fn live_file(&self, rel_path: &str) -> Option<&[u8]> {
        self.live_files.get(rel_path).map(|f| f.bytes.as_slice())
    }

    fn is_protected_path(&self, rel_path: &str) -> bool {
        if self.state != WorkspaceState::Governed {
            return false;
        }
        rel_path == CONFIG_FILE
            || self
                .protected_prefixes
                .iter()
                .any(|p| matches_prefix(rel_path, p))
    }

    fn active_view(&self) -> &BTreeMap<String, InMemoryFile> {
        self.shadow_files.as_ref().unwrap_or(&self.live_files)
    }

    fn check_ready_for_mutation(&self) -> Result<(), WorkspaceError> {
        if self.mode == ExecutionMode::ReadOnly {
            return Err(WorkspaceError::ReadOnlyMode);
        }
        match self.state {
            WorkspaceState::GovernedUninitialized => Err(WorkspaceError::GovernedUninitialized(
                "run `lenrek init` first".to_string(),
            )),
            WorkspaceState::LiveDiverged => Err(WorkspaceError::LiveDiverged(
                "live workspace diverged from HEAD".to_string(),
            )),
            WorkspaceState::Governed | WorkspaceState::Unmanaged => Ok(()),
        }
    }

    fn verify_write_allowed(&self, rel_path: &str) -> Result<(), WorkspaceError> {
        self.check_ready_for_mutation()?;
        if is_universally_denied_write_path(rel_path) {
            return Err(WorkspaceError::DeniedPath(rel_path.to_string()));
        }
        if self.state == WorkspaceState::Governed {
            let is_prot = self.is_protected_path(rel_path);
            if self.amend_mode {
                if !is_prot {
                    return Err(WorkspaceError::LawOrthogonalityViolation(format!(
                        "unprotected World path `{rel_path}` is immutable in /amend"
                    )));
                }
            } else if is_prot {
                return Err(WorkspaceError::LawOrthogonalityViolation(format!(
                    "protected Law path `{rel_path}` is immutable in WorldStep"
                )));
            }
        }
        Ok(())
    }

    fn check_live_read_set_drift(&self) -> Result<(), WorkspaceError> {
        self.read_set
            .verify_live_all(self.head_hash.as_deref(), |path| {
                Ok(self
                    .live_files
                    .get(path)
                    .map(|cur| (cur.bytes.len() as u64, cur.mtime_ns, sha256_hex(&cur.bytes))))
            })
    }

    fn check_target_drift(&self, path: &str) -> Result<(), WorkspaceError> {
        self.read_set.verify_target(
            path,
            self.head_hash.as_deref(),
            self.shadow_files.is_some(),
            |p, use_shadow| {
                let view = if use_shadow {
                    self.active_view()
                } else {
                    &self.live_files
                };
                Ok(view
                    .get(p)
                    .map(|cur| (cur.bytes.len() as u64, cur.mtime_ns, sha256_hex(&cur.bytes))))
            },
        )
    }

    fn ensure_shadow_and_checkpoint(
        &mut self,
        turn_id: TurnId,
    ) -> Result<ShadowId, WorkspaceError> {
        if let Some(sid) = self.active_shadow_id
            && let Some(cur_shadow) = &self.shadow_files
        {
            self.turn_checkpoints.entry(turn_id).or_insert_with(|| {
                InMemoryTurnCheckpoint::Snapshot {
                    shadow_files: cur_shadow.clone(),
                    read_set: self.read_set.clone(),
                }
            });
            return Ok(sid);
        }
        self.check_live_read_set_drift()?;
        self.turn_checkpoints
            .entry(turn_id)
            .or_insert(InMemoryTurnCheckpoint::NoShadow);
        self.shadow_files = Some(self.live_files.clone());
        let sid = ShadowId::new(self.next_shadow_id);
        self.next_shadow_id += 1;
        self.rejected_delta = None;
        self.active_shadow_id = Some(sid);
        Ok(sid)
    }

    fn compute_diff(&self, filter: Option<&str>) -> Vec<DiffEntryPreview> {
        let Some(shadow) = &self.shadow_files else {
            return Vec::new();
        };
        let keys: BTreeSet<&String> = self.live_files.keys().chain(shadow.keys()).collect();
        let mut out = Vec::new();
        for k in keys {
            if let Some(prefix) = filter
                && k != prefix
                && !matches_prefix(k, prefix)
            {
                continue;
            }
            let a = self.live_files.get(k);
            let b = shadow.get(k);
            if a != b {
                let kind = match (a, b) {
                    (None, Some(_)) => "added",
                    (Some(_), None) => "deleted",
                    _ => "modified",
                }
                .to_string();
                let layer = if self.is_protected_path(k) {
                    if k == CONFIG_FILE { "law" } else { "protected" }
                } else {
                    "world"
                }
                .to_string();
                out.push(DiffEntryPreview {
                    path: k.clone(),
                    kind,
                    layer,
                });
            }
        }
        out.sort_by_key(|d| match d.layer.as_str() {
            "law" => 0u8,
            "protected" => 1,
            _ => 2,
        });
        out
    }

    fn candidate_delta(&self, changes: &[DiffEntryPreview]) -> Delta {
        let entry = |file: &InMemoryFile| Entry::File {
            sha256: sha256_hex(&file.bytes),
            exec: file.exec,
        };
        changes
            .iter()
            .map(|change| DeltaEntry {
                path: change.path.clone(),
                old: self.live_files.get(&change.path).map(entry),
                new: self.active_view().get(&change.path).map(entry),
            })
            .filter(|d| d.old != d.new)
            .collect()
    }

    fn fingerprint_active(&self) -> String {
        let mut buf = String::new();
        for (k, v) in self.active_view() {
            buf.push_str(k);
            buf.push(':');
            buf.push_str(&sha256_hex(&v.bytes));
            buf.push('\n');
        }
        sha256_hex(buf.as_bytes())
    }

    fn exec_read_file(&mut self, args: &Value) -> Result<ToolResult, WorkspaceError> {
        let raw_path = req_str(args, "path")?;
        let rel = normalize_file_path(raw_path)?;
        let start_line = opt_usize(args, "start_line")?.unwrap_or(1);
        if start_line == 0 {
            return Err(WorkspaceError::InvalidArguments(
                "start_line must be >= 1".to_string(),
            ));
        }
        let max_lines = opt_usize(args, "max_lines")?
            .unwrap_or(DEFAULT_READ_FILE_MAX_LINES)
            .clamp(1, MAX_READ_FILE_LINES);

        let file = self
            .active_view()
            .get(&rel)
            .cloned()
            .ok_or_else(|| WorkspaceError::NotFound(rel.clone()))?;
        if file.bytes.contains(&0) {
            return Err(WorkspaceError::BinaryOrInvalidUtf8(rel));
        }
        let text = std::str::from_utf8(&file.bytes)
            .map_err(|_| WorkspaceError::BinaryOrInvalidUtf8(rel.clone()))?;
        let line_ending = detect_line_ending(text);
        let sha256 = sha256_hex(&file.bytes);
        let lines: Vec<&str> = text.split_inclusive('\n').collect();
        let total_lines = lines.len();
        let start_idx = start_line.saturating_sub(1);
        let mut content_bytes: Vec<u8> = Vec::new();
        let mut returned = 0usize;
        let mut output_capped = false;
        let max_output_bytes = self.config.max_read_bytes.max(1);
        for line in lines.iter().skip(start_idx).take(max_lines) {
            let seg = line.as_bytes();
            if content_bytes.len() + seg.len() <= max_output_bytes {
                content_bytes.extend_from_slice(seg);
                returned += 1;
            } else if returned == 0 {
                push_utf8_capped_limit(&mut content_bytes, seg, max_output_bytes);
                output_capped = true;
                returned += 1;
                break;
            } else {
                output_capped = true;
                break;
            }
        }
        let content = String::from_utf8(content_bytes)
            .map_err(|_| WorkspaceError::BinaryOrInvalidUtf8(rel.clone()))?;
        let end_line = if returned == 0 {
            start_line.saturating_sub(1)
        } else {
            start_line.saturating_add(returned - 1)
        };
        let has_more = end_line < total_lines;
        let next_start_line = has_more.then_some(end_line.saturating_add(1));

        let snap = ReadFileSnapshot {
            sha256: sha256.clone(),
            mtime_ns: file.mtime_ns,
            size: file.bytes.len() as u64,
            head: self.head_hash.clone(),
        };
        if self.shadow_files.is_some() {
            self.read_set.record_shadow(rel.clone(), snap);
        } else {
            self.read_set.record_live(rel.clone(), snap);
        }

        let payload = serde_json::to_string(&json!({
            "ok": true,
            "path": rel,
            "start_line": start_line,
            "end_line": end_line,
            "lines_returned": returned,
            "total_lines": total_lines,
            "has_more": has_more,
            "next_start_line": next_start_line,
            "output_truncated": output_capped,
            "line_ending": line_ending,
            "sha256": sha256,
            "short_sha256": &sha256[..12.min(sha256.len())],
            "size_bytes": file.bytes.len(),
            "content": content,
        }))
        .map_err(|e| WorkspaceError::Io(e.to_string()))?;
        Ok(ToolResult::success(
            payload,
            Some(format!("read {rel} ({returned}/{total_lines} lines)")),
            self.active_shadow_id,
            false,
            None,
        ))
    }

    fn exec_list_dir(&self, args: &Value) -> Result<ToolResult, WorkspaceError> {
        let raw_path = opt_str(args, "path")?.unwrap_or(".");
        let dir = normalize_dir_path(raw_path)?;
        let show_hidden = opt_bool(args, "show_hidden")?.unwrap_or(false);

        if let Some(ref d) = dir
            && self.active_view().contains_key(d)
        {
            return Err(WorkspaceError::InvalidPath(format!(
                "`{d}` is a file, not a directory"
            )));
        }

        let mut seen = BTreeMap::<String, (&'static str, Option<usize>)>::new();
        let prefix = dir.as_deref().map(|d| format!("{d}/")).unwrap_or_default();
        let mut dir_exists = dir.is_none();

        for (path, file) in self.active_view() {
            let rest = if prefix.is_empty() {
                path.as_str()
            } else if let Some(r) = path.strip_prefix(&prefix) {
                dir_exists = true;
                r
            } else {
                continue;
            };
            let (first, is_dir) = match rest.split_once('/') {
                Some((seg, _)) => (seg, true),
                None => (rest, false),
            };
            if !show_hidden && first.starts_with('.') {
                continue;
            }
            if is_dir {
                seen.entry(first.to_string()).or_insert(("dir", None));
            } else {
                seen.insert(first.to_string(), ("file", Some(file.bytes.len())));
            }
        }
        if !dir_exists {
            return Err(WorkspaceError::NotFound(raw_path.to_string()));
        }

        let entry_cap = self.config.max_dir_entries.max(1);
        let total_entries = seen.len();
        let truncated = total_entries > entry_cap;
        let entries: Vec<Value> = seen
            .iter()
            .take(entry_cap)
            .map(|(name, (kind, size))| match size {
                Some(sz) => json!({ "name": name, "kind": kind, "size": sz }),
                None => json!({ "name": name, "kind": kind }),
            })
            .collect();
        let count = entries.len();
        let payload = serde_json::to_string(&json!({
            "ok": true,
            "path": dir.as_deref().unwrap_or("."),
            "entries": entries,
            "total_entries": total_entries,
            "truncated": truncated,
        }))
        .map_err(|e| WorkspaceError::Io(e.to_string()))?;
        Ok(ToolResult::success(
            payload,
            Some(format!("listed {count} entries")),
            self.active_shadow_id,
            false,
            None,
        ))
    }

    fn exec_glob(&self, args: &Value) -> Result<ToolResult, WorkspaceError> {
        let pattern = req_str(args, "pattern")?;
        let norm_pat = pattern.strip_prefix("./").unwrap_or(pattern);
        if norm_pat.is_empty() {
            return Err(WorkspaceError::InvalidGlob(
                "glob pattern must be non-empty".to_string(),
            ));
        }
        let matcher = Glob::new(norm_pat)
            .map_err(|e| WorkspaceError::InvalidGlob(e.to_string()))?
            .compile_matcher();
        let dir = normalize_dir_path(opt_str(args, "path")?.unwrap_or("."))?;
        let max_results = opt_usize(args, "max_results")?
            .unwrap_or(DEFAULT_GLOB_MAX_RESULTS)
            .clamp(1, MAX_GLOB_RESULTS);

        let mut matches = Vec::new();
        let mut truncated = false;
        for path in self.active_view().keys() {
            if is_universally_denied_write_path(path) {
                continue;
            }
            let rel_under = match &dir {
                None => path.as_str(),
                Some(d) => match path.strip_prefix(&format!("{d}/")) {
                    Some(r) => r,
                    None => continue,
                },
            };
            if matcher.is_match(rel_under) || matcher.is_match(path) {
                if matches.len() >= max_results {
                    truncated = true;
                    break;
                }
                matches.push(path.clone());
            }
        }
        let count = matches.len();
        let payload = serde_json::to_string(&json!({
            "ok": true,
            "pattern": pattern,
            "root": dir.as_deref().unwrap_or("."),
            "matches": matches,
            "truncated": truncated,
        }))
        .map_err(|e| WorkspaceError::Io(e.to_string()))?;
        Ok(ToolResult::success(
            payload,
            Some(format!("glob found {count} match(es)")),
            self.active_shadow_id,
            false,
            None,
        ))
    }

    fn exec_grep(&self, args: &Value) -> Result<ToolResult, WorkspaceError> {
        let query = req_str(args, "query")?;
        if query.is_empty() {
            return Err(WorkspaceError::InvalidArguments(
                "grep query must be non-empty".to_string(),
            ));
        }
        let use_regex = opt_bool(args, "regex")?.unwrap_or(false);
        let match_cap = self.config.max_search_matches.max(1);
        let max_matches = opt_usize(args, "max_matches")?
            .unwrap_or_else(|| DEFAULT_GREP_MAX_MATCHES.min(match_cap))
            .clamp(1, match_cap);
        let root_filter = normalize_dir_path(opt_str(args, "path")?.unwrap_or("."))?;
        let re = if use_regex {
            Some(
                RegexBuilder::new(query)
                    .size_limit(1 << 20)
                    .build()
                    .map_err(|e| WorkspaceError::InvalidRegex(e.to_string()))?,
            )
        } else {
            None
        };

        let mut matches = Vec::new();
        let mut truncated = false;
        let mut files_searched = 0usize;
        let mut skipped_binary = 0usize;
        let mut skipped_oversized = 0usize;
        for (path, file) in self.active_view() {
            if is_universally_denied_write_path(path) {
                continue;
            }
            if let Some(ref filter) = root_filter
                && path != filter
                && !matches_prefix(path, filter)
            {
                continue;
            }
            if (file.bytes.len() as u64) > MAX_GREP_FILE_BYTES {
                skipped_oversized += 1;
                continue;
            }
            if file.bytes.contains(&0) {
                skipped_binary += 1;
                continue;
            }
            let Ok(text) = std::str::from_utf8(&file.bytes) else {
                skipped_binary += 1;
                continue;
            };
            files_searched += 1;
            for (idx, line) in text.lines().enumerate() {
                let hit = match &re {
                    Some(r) => r.is_match(line),
                    None => line.contains(query),
                };
                if hit {
                    if matches.len() >= max_matches {
                        truncated = true;
                        break;
                    }
                    let clipped: String = line.chars().take(MAX_GREP_LINE_CHARS).collect();
                    matches.push(json!({
                        "path": path,
                        "line": idx + 1,
                        "text": clipped,
                    }));
                }
            }
            if truncated {
                break;
            }
        }
        let count = matches.len();
        let payload = serde_json::to_string(&json!({
            "ok": true,
            "query": query,
            "regex": use_regex,
            "matches": matches,
            "truncated": truncated,
            "files_searched": files_searched,
            "skipped_binary": skipped_binary,
            "skipped_oversized": skipped_oversized,
        }))
        .map_err(|e| WorkspaceError::Io(e.to_string()))?;
        Ok(ToolResult::success(
            payload,
            Some(format!("grep found {count} match(es)")),
            self.active_shadow_id,
            false,
            None,
        ))
    }

    fn exec_shadow_diff(&self, args: &Value) -> Result<ToolResult, WorkspaceError> {
        let filter = opt_str(args, "path")?
            .map(normalize_dir_path)
            .transpose()?
            .flatten();
        let Some(shadow) = &self.shadow_files else {
            return no_active_shadow_diff_result();
        };
        let changes = self.compute_diff(filter.as_deref());
        let count = changes.len();
        let mut acc = UnifiedDiffAcc::default();
        for d in &changes {
            if acc.is_full() {
                acc.mark_truncated();
                break;
            }
            let a = self.live_files.get(&d.path);
            let b = shadow.get(&d.path);
            let old_bytes = match a {
                Some(f) => (f.bytes.len() <= MAX_DIFF_FILE_BYTES).then_some(f.bytes.as_slice()),
                None => Some(&[][..]),
            };
            let new_bytes = match b {
                Some(f) => (f.bytes.len() <= MAX_DIFF_FILE_BYTES).then_some(f.bytes.as_slice()),
                None => Some(&[][..]),
            };
            acc.push_entry(&d.path, a.is_some(), b.is_some(), old_bytes, new_bytes);
        }
        let (udiff, truncated) = acc.finish();
        let payload = serde_json::to_string(&json!({
            "ok": true,
            "shadow_active": true,
            "changed_count": count,
            "changes": changes,
            "unified_diff": udiff,
            "truncated": truncated,
        }))
        .map_err(|e| WorkspaceError::Io(e.to_string()))?;
        Ok(ToolResult::success(
            payload,
            Some(format!("{count} pending change(s)")),
            self.active_shadow_id,
            false,
            None,
        ))
    }

    fn exec_write_file(
        &mut self,
        args: &Value,
        turn_id: TurnId,
    ) -> Result<ToolResult, WorkspaceError> {
        let rel = normalize_file_path(req_str(args, "path")?)?;
        let content = req_str(args, "content")?;
        let expected_sha = opt_str(args, "expected_sha256")?;
        self.verify_write_allowed(&rel)?;
        self.check_target_drift(&rel)?;
        let shadow_was_none = self.shadow_files.is_none();
        let sid = self.ensure_shadow_and_checkpoint(turn_id)?;

        let existing = self.shadow_files.as_ref().and_then(|s| s.get(&rel));
        if let Some(exp) = expected_sha {
            let trimmed = exp.trim();
            let check = match existing {
                Some(f) => {
                    let actual = sha256_hex(&f.bytes);
                    trimmed
                        .eq_ignore_ascii_case(&actual)
                        .then_some(())
                        .ok_or_else(|| WorkspaceError::Sha256Mismatch {
                            expected: trimmed.to_string(),
                            actual,
                        })
                }
                None => Err(WorkspaceError::Sha256Mismatch {
                    expected: trimmed.to_string(),
                    actual: "missing".to_string(),
                }),
            };
            if let Err(e) = check {
                if shadow_was_none {
                    let _ = self.rollback_turn(turn_id);
                }
                return Err(e);
            }
        }
        let new_bytes = content.as_bytes().to_vec();
        let exec = existing.is_some_and(|f| f.exec);
        let changed = existing.is_none_or(|f| f.bytes != new_bytes);
        self.next_mtime_ns += 1_000_000;
        let mtime_ns = self.next_mtime_ns;
        if let Some(shadow) = &mut self.shadow_files {
            shadow.insert(
                rel.clone(),
                InMemoryFile {
                    bytes: new_bytes.clone(),
                    exec,
                    mtime_ns,
                },
            );
        }
        let sha256 = sha256_hex(&new_bytes);
        self.read_set.record_shadow(
            rel.clone(),
            ReadFileSnapshot {
                sha256: sha256.clone(),
                mtime_ns,
                size: new_bytes.len() as u64,
                head: self.head_hash.clone(),
            },
        );
        let fp = self.fingerprint_active();
        let payload = serde_json::to_string(&json!({
            "ok": true,
            "path": rel,
            "sha256": sha256,
            "bytes": new_bytes.len(),
            "line_ending": detect_line_ending(content),
            "mutation_applied": changed,
        }))
        .map_err(|e| WorkspaceError::Io(e.to_string()))?;
        Ok(ToolResult::success(
            payload,
            Some(format!("wrote {rel} ({} bytes)", new_bytes.len())),
            Some(sid),
            changed,
            Some(fp),
        ))
    }

    fn exec_edit_file(
        &mut self,
        args: &Value,
        turn_id: TurnId,
    ) -> Result<ToolResult, WorkspaceError> {
        let (rel, expected_sha256, edits) = parse_edit_args(args)?;
        self.verify_write_allowed(&rel)?;
        self.check_target_drift(&rel)?;
        let shadow_was_none = self.shadow_files.is_none();
        let sid = self.ensure_shadow_and_checkpoint(turn_id)?;

        let apply_res = (|| -> Result<(Vec<u8>, bool, len_core::PatchResult), WorkspaceError> {
            let existing = self
                .shadow_files
                .as_ref()
                .and_then(|s| s.get(&rel))
                .cloned()
                .ok_or_else(|| WorkspaceError::NotFound(rel.clone()))?;
            if existing.bytes.contains(&0) {
                return Err(WorkspaceError::BinaryOrInvalidUtf8(rel.clone()));
            }
            let orig_str = std::str::from_utf8(&existing.bytes)
                .map_err(|_| WorkspaceError::BinaryOrInvalidUtf8(rel.clone()))?;
            let patch_res = apply_edits(
                orig_str,
                &EditRequest {
                    expected_sha256,
                    edits,
                },
            )?;
            let new_bytes = patch_res.content.as_bytes().to_vec();
            Ok((new_bytes, existing.exec, patch_res))
        })();

        let (new_bytes, exec, patch_res) = match apply_res {
            Ok(v) => v,
            Err(e) => {
                if shadow_was_none {
                    let _ = self.rollback_turn(turn_id);
                }
                return Err(e);
            }
        };

        self.next_mtime_ns += 1_000_000;
        let mtime_ns = self.next_mtime_ns;
        if let Some(shadow) = &mut self.shadow_files {
            shadow.insert(
                rel.clone(),
                InMemoryFile {
                    bytes: new_bytes.clone(),
                    exec,
                    mtime_ns,
                },
            );
        }
        self.read_set.record_shadow(
            rel.clone(),
            ReadFileSnapshot {
                sha256: patch_res.sha256.clone(),
                mtime_ns,
                size: new_bytes.len() as u64,
                head: self.head_hash.clone(),
            },
        );
        let fp = self.fingerprint_active();
        let payload = serde_json::to_string(&json!({
            "ok": true,
            "path": rel,
            "sha256": patch_res.sha256,
            "line_ending": patch_res.line_ending,
            "hunks_applied": patch_res.hunks_applied,
        }))
        .map_err(|e| WorkspaceError::Io(e.to_string()))?;
        Ok(ToolResult::success(
            payload,
            Some(format!("edited {rel} ({} hunks)", patch_res.hunks_applied)),
            Some(sid),
            true,
            Some(fp),
        ))
    }

    fn exec_delete_file(
        &mut self,
        args: &Value,
        turn_id: TurnId,
    ) -> Result<ToolResult, WorkspaceError> {
        let rel = normalize_file_path(req_str(args, "path")?)?;
        self.verify_write_allowed(&rel)?;
        self.check_target_drift(&rel)?;
        let shadow_was_none = self.shadow_files.is_none();
        let sid = self.ensure_shadow_and_checkpoint(turn_id)?;

        let Some(_) = self.shadow_files.as_mut().and_then(|s| s.remove(&rel)) else {
            if shadow_was_none {
                let _ = self.rollback_turn(turn_id);
            }
            return Err(WorkspaceError::NotFound(rel));
        };
        self.read_set.record_shadow_deleted(&rel);
        let fp = self.fingerprint_active();
        let payload = serde_json::to_string(&json!({
            "ok": true,
            "path": rel,
            "deleted": true,
        }))
        .map_err(|e| WorkspaceError::Io(e.to_string()))?;
        Ok(ToolResult::success(
            payload,
            Some(format!("deleted {rel}")),
            Some(sid),
            true,
            Some(fp),
        ))
    }

    fn exec_check_invariants(&mut self) -> Result<ToolResult, WorkspaceError> {
        self.check_ready_for_mutation()?;
        if self.state != WorkspaceState::Governed {
            return Err(WorkspaceError::GovernedRequired);
        }
        if !self.law_authorized && !self.trust_law {
            return Err(WorkspaceError::LawAuthorizationRequired {
                law_hash: "mem-law-hash".to_string(),
                preview: Box::new(LawAuthPreview {
                    law_hash: "mem-law-hash".to_string(),
                    world_hash: "mem-world-hash".to_string(),
                    head_hash: self.head_hash.clone(),
                    read_allow: Vec::new(),
                    rw_allow: Vec::new(),
                    env_allow: Vec::new(),
                    invariants: Vec::new(),
                    formatted_summary: "in-memory governed law".to_string(),
                }),
            });
        }
        let snapshot = self.active_view().clone();
        let (e_after, outcomes) = if let Some(handler) = &mut self.probe_handler {
            handler(&snapshot).map_err(WorkspaceError::Sandbox)?
        } else {
            (0, Vec::new())
        };
        let passed: Vec<String> = outcomes
            .iter()
            .filter(|o| o.passed)
            .map(|o| o.name.clone())
            .collect();
        let payload = serde_json::to_string(&json!({
            "ok": true,
            "energy_before": self.energy,
            "energy_after": e_after,
            "passed": passed,
            "outcomes": outcomes,
        }))
        .map_err(|e| WorkspaceError::Io(e.to_string()))?;
        Ok(ToolResult::success(
            payload,
            Some(format!("invariants E={e_after}")),
            self.active_shadow_id,
            false,
            None,
        ))
    }

    fn exec_run_command(
        &mut self,
        args: &Value,
        ctx: &ToolContext<'_>,
    ) -> Result<ToolResult, WorkspaceError> {
        let prepared = parse_run_command_preflight(args, self.mode)?;
        self.check_ready_for_mutation()?;
        let _ = resolve_run_command_approval_and_timeout(
            args,
            self.mode,
            &self.config,
            ctx.command_approved,
        )?;
        if let Some(ref rel_dir) = prepared.cwd {
            if self.active_view().contains_key(rel_dir) {
                return Err(WorkspaceError::InvalidArguments(format!(
                    "cwd `{rel_dir}` is a file, not a directory"
                )));
            }
            if !self
                .active_view()
                .keys()
                .any(|k| matches_prefix(k, rel_dir))
            {
                return Err(WorkspaceError::InvalidArguments(format!(
                    "cwd `{rel_dir}` is not an existing directory in workspace"
                )));
            }
        }

        let shadow_was_none = self.shadow_files.is_none();
        let sid = self.ensure_shadow_and_checkpoint(ctx.turn_id)?;
        let before = self.shadow_files.clone().unwrap_or_default();
        let (exit_code, output) = if let Some(handler) = &mut self.command_handler {
            let shadow = self
                .shadow_files
                .as_mut()
                .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;
            match handler(prepared.command, shadow) {
                Ok(res) => res,
                Err(msg) => {
                    if shadow_was_none {
                        let _ = self.rollback_turn(ctx.turn_id);
                    }
                    return Err(WorkspaceError::Sandbox(msg));
                }
            }
        } else {
            (0, String::new())
        };

        // Enforce universal deny-list on in-memory shadow after actor command.
        let mut denied_touched = Vec::new();
        if let Some(shadow) = &mut self.shadow_files {
            let denied_keys: Vec<String> = shadow
                .keys()
                .chain(before.keys())
                .filter(|k| is_universally_denied_write_path(k))
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            for k in denied_keys {
                if shadow.get(&k) != before.get(&k) {
                    denied_touched.push(k.clone());
                    match before.get(&k).cloned() {
                        Some(orig) => {
                            shadow.insert(k, orig);
                        }
                        None => {
                            shadow.remove(&k);
                        }
                    }
                }
            }
        }

        // Verify W ⊥ L protection after command: in WorldStep restore any protected paths
        // touched; in /amend restore any unprotected World paths touched.
        let mut tampered = Vec::new();
        if self.state == WorkspaceState::Governed {
            let check_protected = !self.amend_mode;
            let guarded: BTreeSet<String> = self
                .live_files
                .keys()
                .chain(
                    self.shadow_files
                        .as_ref()
                        .into_iter()
                        .flat_map(|s| s.keys()),
                )
                .filter(|k| self.is_protected_path(k) == check_protected)
                .cloned()
                .collect();
            for p in guarded {
                let expected = self.live_files.get(&p).cloned();
                let actual = self.shadow_files.as_ref().and_then(|s| s.get(&p)).cloned();
                if expected != actual {
                    tampered.push(p.clone());
                    if let Some(shadow) = &mut self.shadow_files {
                        match expected {
                            Some(orig) => {
                                shadow.insert(p, orig);
                            }
                            None => {
                                shadow.remove(&p);
                            }
                        }
                    }
                }
            }
        }
        if !denied_touched.is_empty() {
            return Err(WorkspaceError::LawOrthogonalityViolation(format!(
                "run_command modified denied path(s) and was restored: {}",
                denied_touched.join(", ")
            )));
        }
        if !tampered.is_empty() {
            let layer = if self.amend_mode {
                "unprotected World path(s) during /amend"
            } else {
                "protected path(s)"
            };
            return Err(WorkspaceError::LawOrthogonalityViolation(format!(
                "run_command modified {layer} and was restored: {}",
                tampered.join(", ")
            )));
        }

        let mutation_applied = self.shadow_files.as_ref() != Some(&before);
        let fp = self.fingerprint_active();
        let payload = serde_json::to_string(&json!({
            "ok": exit_code == 0,
            "exit_code": exit_code,
            "stdout": output,
            "stderr": "",
        }))
        .map_err(|e| WorkspaceError::Io(e.to_string()))?;
        Ok(ToolResult {
            ok: exit_code == 0,
            output_for_api: payload,
            preview: Some(format!("exit {exit_code}")),
            error_code: (exit_code != 0).then(|| "command_failed".to_string()),
            shadow_id: Some(sid),
            mutation_applied,
            workspace_fingerprint: Some(fp),
        })
    }
}

impl Workspace for InMemoryWorkspace {
    fn state(&self) -> WorkspaceState {
        self.state
    }

    fn inspection(&self) -> WorkspaceInspection {
        WorkspaceInspection {
            state: self.state,
            root: PathBuf::from("/in-memory"),
            detail: None,
            head_hash: self.head_hash.clone(),
            world_hash: None,
            law_hash: Some("mem-law-hash".to_string()),
            energy: Some(self.energy),
            chain_len: Some(self.undo_stack.len() + 1),
            active_shadow: self.active_shadow_id.map(|shadow_id| ShadowStatus {
                shadow_id,
                changed_files: self.dirty_file_count(),
                amend_mode: self.amend_mode,
            }),
        }
    }

    fn execution_mode(&self) -> ExecutionMode {
        self.mode
    }

    fn set_execution_mode(&mut self, mode: ExecutionMode) {
        self.mode = mode;
        self.config.execution_mode = mode;
    }

    fn actor_sandbox_mode(&self) -> ActorSandboxMode {
        self.config.actor_sandbox.mode
    }

    fn set_actor_sandbox_mode(&mut self, mode: ActorSandboxMode) {
        self.config.actor_sandbox.mode = mode;
    }

    fn active_shadow_id(&self) -> Option<ShadowId> {
        self.active_shadow_id
    }

    fn dirty_file_count(&self) -> usize {
        self.compute_diff(None).len()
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
            Err(e) => return ToolResult::from_error(&e, self.active_shadow_id),
        };

        let res = match name {
            "list_dir" => self.exec_list_dir(&args),
            "read_file" => self.exec_read_file(&args),
            "glob" => self.exec_glob(&args),
            "grep" => self.exec_grep(&args),
            "shadow_diff" => self.exec_shadow_diff(&args),
            "write_file" => self.exec_write_file(&args, ctx.turn_id),
            "edit_file" => self.exec_edit_file(&args, ctx.turn_id),
            "delete_file" => self.exec_delete_file(&args, ctx.turn_id),
            "check_invariants" => self.exec_check_invariants(),
            "run_command" => self.exec_run_command(&args, ctx),
            other => Err(WorkspaceError::InvalidArguments(format!(
                "unknown tool `{other}`"
            ))),
        };
        res.unwrap_or_else(|e| ToolResult::from_error(&e, self.active_shadow_id))
    }

    fn check_invariants(
        &mut self,
        raw: &str,
        _ctx: &ToolContext<'_>,
        consent: Option<&LawAuthPreview>,
    ) -> Result<ToolResult, WorkspaceError> {
        serde_json::from_str::<serde_json::Map<String, Value>>(raw)
            .map_err(|e| WorkspaceError::InvalidArguments(e.to_string()))?;
        if let Some(shown) = consent {
            if shown.head_hash != self.head_hash || shown.law_hash != "mem-law-hash" {
                return Err(WorkspaceError::BaselineDrifted(
                    "project changed during check authorization".into(),
                ));
            }
            self.law_authorized = true;
        }
        self.exec_check_invariants()
    }

    fn clear_law_authorization(&mut self) {
        self.law_authorized = false;
    }

    fn rollback_turn(&mut self, turn_id: TurnId) -> Result<(), WorkspaceError> {
        let Some(cp) = self.turn_checkpoints.remove(&turn_id) else {
            return Ok(());
        };
        let to_drop: Vec<TurnId> = self
            .turn_checkpoints
            .range(turn_id..)
            .map(|(k, _)| *k)
            .collect();
        for k in to_drop {
            self.turn_checkpoints.remove(&k);
        }
        match cp {
            InMemoryTurnCheckpoint::NoShadow => {
                self.shadow_files = None;
                self.active_shadow_id = None;
                self.staged_proposal = None;
                self.staged_amend = None;
                self.read_set.clear_shadow();
            }
            InMemoryTurnCheckpoint::Snapshot {
                shadow_files,
                read_set,
            } => {
                self.shadow_files = Some(shadow_files);
                self.staged_proposal = None;
                self.staged_amend = None;
                self.read_set = read_set;
            }
        }
        Ok(())
    }

    fn stage_governance(
        &mut self,
        kind: GovernanceKind,
    ) -> Result<StageGovernanceOutcome, WorkspaceError> {
        match self.state {
            WorkspaceState::GovernedUninitialized => {
                return Err(WorkspaceError::GovernedUninitialized(
                    "run `lenrek init` first".to_string(),
                ));
            }
            WorkspaceState::LiveDiverged => {
                return Err(WorkspaceError::LiveDiverged(
                    "live workspace diverged from HEAD".to_string(),
                ));
            }
            WorkspaceState::Governed | WorkspaceState::Unmanaged => {}
        }
        let changes = self.compute_diff(None);
        if changes.is_empty() {
            self.shadow_files = None;
            self.active_shadow_id = None;
            return Ok(StageGovernanceOutcome::NoChanges);
        }
        if let Some(denied) = changes
            .iter()
            .find(|c| is_universally_denied_write_path(&c.path))
        {
            return Err(WorkspaceError::DeniedPath(denied.path.clone()));
        }
        if kind == GovernanceKind::TurnEnd
            && self
                .rejected_delta
                .as_ref()
                .is_some_and(|d| *d == self.candidate_delta(&changes))
        {
            return Ok(StageGovernanceOutcome::RejectedProposalUnchanged);
        }
        if self.state == WorkspaceState::Governed && !self.law_authorized && !self.trust_law {
            return Ok(StageGovernanceOutcome::LawAuthNeeded {
                law_hash: "mem-law-hash".to_string(),
                preview: Box::new(LawAuthPreview {
                    law_hash: "mem-law-hash".to_string(),
                    world_hash: "mem-world-hash".to_string(),
                    head_hash: self.head_hash.clone(),
                    read_allow: Vec::new(),
                    rw_allow: Vec::new(),
                    env_allow: Vec::new(),
                    invariants: Vec::new(),
                    formatted_summary: "in-memory governed law".to_string(),
                }),
            });
        }
        let staged = self.authorize_and_stage(true, None)?;
        Ok(StageGovernanceOutcome::ProposalStaged(staged))
    }

    fn authorize_and_stage(
        &mut self,
        approved: bool,
        _cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<StagedProposal, WorkspaceError> {
        if !approved {
            return Err(WorkspaceError::LawAuthDeclined(
                "user declined law authorization".to_string(),
            ));
        }
        self.law_authorized = true;
        let changes = self.compute_diff(None);
        if let Some(denied) = changes
            .iter()
            .find(|c| is_universally_denied_write_path(&c.path))
        {
            return Err(WorkspaceError::DeniedPath(denied.path.clone()));
        }
        let shadow = self
            .shadow_files
            .as_ref()
            .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?;
        let (e_after, probes) = if self.state == WorkspaceState::Governed {
            if let Some(handler) = &mut self.probe_handler {
                handler(shadow).map_err(WorkspaceError::Sandbox)?
            } else {
                (0, Vec::new())
            }
        } else {
            (0, Vec::new())
        };
        let e_before = self.energy;
        let admissible = self.state != WorkspaceState::Governed
            || e_after < e_before
            || (e_before == 0 && e_after == 0);
        let needs_confirm = match self.mode {
            ExecutionMode::Ask | ExecutionMode::Shadow | ExecutionMode::ReadOnly => true,
            ExecutionMode::Auto => {
                !admissible
                    || (self.state == WorkspaceState::Governed && e_before == 0 && e_after == 0)
            }
        };
        let pid = ProposalId::new(self.next_proposal_id);
        self.next_proposal_id += 1;
        let preview = format!(
            "{} changed file(s), E: {} -> {}",
            changes.len(),
            e_before,
            e_after
        );
        self.staged_proposal = Some(InMemoryStagedProposal {
            delta: self.candidate_delta(&changes),
            id: pid,
            delta_summary: changes.clone(),
            energy_before: e_before,
            energy_after: e_after,
            admissible,
        });
        Ok(StagedProposal {
            proposal_id: pid,
            preview,
            diff_entries: changes,
            energy_before: e_before,
            energy_after: e_after,
            needs_confirm,
            dry_run_only: self.mode == ExecutionMode::Shadow,
            admissible,
            admissibility_error: (!admissible)
                .then(|| format!("energy did not decrease ({e_before} -> {e_after})")),
            probes,
        })
    }

    fn commit_proposal(
        &mut self,
        proposal_id: ProposalId,
        _message: &str,
    ) -> Result<CommitOutcome, WorkspaceError> {
        if matches!(self.mode, ExecutionMode::Shadow | ExecutionMode::ReadOnly) {
            return Err(WorkspaceError::Rejected(
                "commit forbidden in shadow or read-only mode".to_string(),
            ));
        }
        let Some(staged) = self.staged_proposal.clone() else {
            return Err(WorkspaceError::ProposalNotFound(proposal_id));
        };
        if staged.id != proposal_id {
            return Err(WorkspaceError::ProposalNotFound(proposal_id));
        }
        if !staged.admissible {
            return Err(WorkspaceError::Rejected(format!(
                "energy did not decrease ({} -> {})",
                staged.energy_before, staged.energy_after
            )));
        }
        let shadow = self
            .shadow_files
            .as_ref()
            .ok_or_else(|| WorkspaceError::Rejected("no active shadow".to_string()))?
            .clone();

        // Check CAS against read_set live entries before committing.
        self.check_live_read_set_drift()
            .map_err(|e| WorkspaceError::CasConflict(e.to_string()))?;

        let prev_head = self.head_hash.clone();
        let new_head = format!("mem-head-{}", self.undo_stack.len() + 1);
        self.undo_stack.push(InMemoryUndoEntry {
            id: new_head.clone(),
            parent_id: prev_head,
            before: self.live_files.clone(),
            after: shadow.clone(),
            delta_summary: staged.delta_summary.clone(),
        });
        self.live_files = shadow;
        self.head_hash = Some(new_head.clone());
        self.energy = staged.energy_after;
        self.shadow_files = None;
        self.active_shadow_id = None;
        self.staged_proposal = None;
        self.turn_checkpoints.clear();
        self.read_set.clear_all();
        Ok(CommitOutcome {
            head_hash: new_head,
            world_hash: None,
            law_hash: None,
            energy: Some(self.energy),
            changed_files: staged.delta_summary.len(),
        })
    }

    fn reject_proposal(&mut self, proposal_id: ProposalId) -> Result<(), WorkspaceError> {
        let staged = self
            .staged_proposal
            .take_if(|p| p.id == proposal_id)
            .ok_or(WorkspaceError::ProposalNotFound(proposal_id))?;
        self.rejected_delta = Some(staged.delta);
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
        if self.staged_amend == Some(proposal_id) {
            self.staged_amend = None;
        }
        Ok(())
    }

    fn discard_shadow(&mut self, shadow_id: ShadowId) -> Result<(), WorkspaceError> {
        if self.active_shadow_id != Some(shadow_id) {
            return Err(WorkspaceError::ShadowNotFound(shadow_id));
        }
        self.shadow_files = None;
        self.active_shadow_id = None;
        self.staged_proposal = None;
        self.staged_amend = None;
        self.amend_mode = false;
        self.turn_checkpoints.clear();
        self.read_set.clear_shadow();
        Ok(())
    }

    fn enter_amend_mode(&mut self) -> Result<(), WorkspaceError> {
        if self.mode == ExecutionMode::ReadOnly {
            return Err(WorkspaceError::ReadOnlyMode);
        }
        if self.state != WorkspaceState::Governed {
            return Err(WorkspaceError::GovernedRequired);
        }
        if self.dirty_file_count() > 0 {
            return Err(WorkspaceError::Rejected(
                "commit or discard pending WorldStep shadow changes before /amend".to_string(),
            ));
        }
        self.amend_mode = true;
        Ok(())
    }

    fn exit_amend_mode(&mut self) -> Result<(), WorkspaceError> {
        self.amend_mode = false;
        self.staged_amend = None;
        self.shadow_files = None;
        self.active_shadow_id = None;
        self.turn_checkpoints.clear();
        self.read_set.clear_shadow();
        Ok(())
    }

    fn stage_amend(&mut self) -> Result<AmendStageOutput, WorkspaceError> {
        if self.state != WorkspaceState::Governed || !self.amend_mode {
            return Err(WorkspaceError::Rejected("not in /amend mode".to_string()));
        }
        let changes = self.compute_diff(None);
        if changes.is_empty() {
            return Err(WorkspaceError::Rejected(
                "no Law changes to amend".to_string(),
            ));
        }
        if let Some(denied) = changes
            .iter()
            .find(|c| is_universally_denied_write_path(&c.path))
        {
            return Err(WorkspaceError::DeniedPath(denied.path.clone()));
        }
        let pid = ProposalId::new(self.next_proposal_id);
        self.next_proposal_id += 1;
        self.staged_amend = Some(pid);
        let toml_text = self
            .active_view()
            .get(CONFIG_FILE)
            .and_then(|f| std::str::from_utf8(&f.bytes).ok())
            .unwrap_or("")
            .to_string();
        Ok(AmendStageOutput {
            review: None,
            proposal_id: pid,
            law_toml_content: toml_text,
            protected_diff_preview: format!("{} law/protected change(s)", changes.len()),
            law_preview: LawAuthPreview {
                law_hash: "mem-law-hash".to_string(),
                world_hash: "mem-world-hash".to_string(),
                head_hash: self.head_hash.clone(),
                read_allow: Vec::new(),
                rw_allow: Vec::new(),
                env_allow: Vec::new(),
                invariants: Vec::new(),
                formatted_summary: "in-memory amend law".to_string(),
            },
            delta_count: changes.len(),
        })
    }

    fn commit_amend(
        &mut self,
        proposal_id: ProposalId,
        approved: bool,
        _message: &str,
        _cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<CommitOutcome, WorkspaceError> {
        if self.mode == ExecutionMode::ReadOnly {
            return Err(WorkspaceError::ReadOnlyMode);
        }
        if self.mode == ExecutionMode::Shadow {
            return Err(WorkspaceError::Rejected(
                "commit_amend forbidden in shadow mode".to_string(),
            ));
        }
        if !approved {
            return Err(WorkspaceError::LawAuthDeclined(
                "user declined /amend".to_string(),
            ));
        }
        if self.staged_amend != Some(proposal_id) {
            return Err(WorkspaceError::ProposalNotFound(proposal_id));
        }
        let shadow = self
            .shadow_files
            .clone()
            .ok_or_else(|| WorkspaceError::Rejected("no active amend shadow".to_string()))?;
        let changes = self.compute_diff(None);
        let prev_head = self.head_hash.clone();
        let new_head = format!("mem-head-{}", self.undo_stack.len() + 1);
        self.undo_stack.push(InMemoryUndoEntry {
            id: new_head.clone(),
            parent_id: prev_head,
            before: self.live_files.clone(),
            after: shadow.clone(),
            delta_summary: changes.clone(),
        });
        self.live_files = shadow;
        self.head_hash = Some(new_head.clone());
        self.shadow_files = None;
        self.active_shadow_id = None;
        self.amend_mode = false;
        self.staged_amend = None;
        self.law_authorized = false;
        self.turn_checkpoints.clear();
        self.read_set.clear_all();
        Ok(CommitOutcome {
            head_hash: new_head,
            world_hash: None,
            law_hash: None,
            energy: Some(self.energy),
            changed_files: changes.len(),
        })
    }

    fn stage_revert(&mut self) -> Result<RevertStageOutput, WorkspaceError> {
        let Some(top) = self.undo_stack.last() else {
            return Err(WorkspaceError::NothingToRevert);
        };
        let mut drifted = Vec::new();
        for d in &top.delta_summary {
            if self.live_files.get(&d.path) != top.after.get(&d.path) {
                drifted.push(d.path.clone());
            }
        }
        Ok(RevertStageOutput {
            expected_head: top.id.clone(),
            parent_head: top.parent_id.clone(),
            preview: format!("revert {} ({} files)", top.id, top.delta_summary.len()),
            step_kind: if self.state == WorkspaceState::Governed {
                "world".to_string()
            } else {
                "unmanaged".to_string()
            },
            cas_drifted_paths: drifted,
        })
    }

    fn commit_revert(
        &mut self,
        expected_head: &str,
        force: bool,
    ) -> Result<RevertCommitOutcome, WorkspaceError> {
        let Some(top) = self.undo_stack.last().cloned() else {
            return Err(WorkspaceError::NothingToRevert);
        };
        if top.id != expected_head {
            return Err(WorkspaceError::CasConflict(format!(
                "HEAD changed (expected {expected_head}, got {})",
                top.id
            )));
        }
        if !force {
            for d in &top.delta_summary {
                if self.live_files.get(&d.path) != top.after.get(&d.path) {
                    return Err(WorkspaceError::CasConflict(format!(
                        "live file `{}` changed since commit",
                        d.path
                    )));
                }
            }
        }
        self.undo_stack.pop();
        self.live_files = top.before;
        self.head_hash = top.parent_id.clone();
        self.shadow_files = None;
        self.active_shadow_id = None;
        self.amend_mode = false;
        self.turn_checkpoints.clear();
        self.read_set.clear_all();
        Ok(RevertCommitOutcome {
            reverted_head: top.id,
            new_head: top.parent_id,
            changed_files: top.delta_summary.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_amend_run_command_restores_unprotected_world_and_allows_protected() {
        let mut ws = InMemoryWorkspace::new(WorkspaceState::Governed, ExecutionMode::Auto);
        ws.set_protected_prefixes(["tests".to_string()]);
        ws.seed_live_file("lenrek.toml", "[law]\nprotect = [\"tests\"]\n", false);
        ws.seed_live_file("tests/t.rs", "pub const P: i32 = 1;\n", false);
        ws.seed_live_file("src/a.rs", "pub fn a() -> i32 { 1 }\n", false);
        ws.seed_live_file("src/b.rs", "pub fn b() -> i32 { 2 }\n", false);

        ws.set_command_handler(|cmd, shadow| {
            match cmd {
                "touch_protected" => {
                    shadow.insert(
                        "tests/t.rs".to_string(),
                        InMemoryFile {
                            bytes: b"pub const P: i32 = 2;\n".to_vec(),
                            exec: false,
                            mtime_ns: 2_000_000,
                        },
                    );
                }
                "mutate_world" => {
                    shadow.insert(
                        "src/a.rs".to_string(),
                        InMemoryFile {
                            bytes: b"pub fn a() -> i32 { 999 }\n".to_vec(),
                            exec: false,
                            mtime_ns: 2_000_000,
                        },
                    );
                    shadow.remove("src/b.rs");
                    shadow.insert(
                        "src/new.rs".to_string(),
                        InMemoryFile {
                            bytes: b"pub fn rogue() {}\n".to_vec(),
                            exec: false,
                            mtime_ns: 2_000_000,
                        },
                    );
                }
                _ => {}
            }
            Ok((0, String::new()))
        });

        ws.enter_amend_mode().unwrap();

        // 1. Touching protected Law path in /amend run_command succeeds
        let ok_res = ws.execute_tool(
            "run_command",
            r#"{"command":"touch_protected"}"#,
            &ToolContext {
                turn_id: TurnId::new(1),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(
            ok_res.ok,
            "protected edit in /amend should succeed: {}",
            ok_res.output_for_api
        );
        assert!(ok_res.mutation_applied);

        // 2. Modifying, deleting, or adding unprotected World files in /amend run_command
        //    restores all World entries from live_files, preserves prior protected edit, and
        //    returns LawOrthogonalityViolation.
        let err_res = ws.execute_tool(
            "run_command",
            r#"{"command":"mutate_world"}"#,
            &ToolContext {
                turn_id: TurnId::new(2),
                command_approved: true,
                ..Default::default()
            },
        );
        assert!(!err_res.ok);
        assert_eq!(
            err_res.error_code.as_deref(),
            Some("law_orthogonality_violation")
        );

        let shadow = ws.shadow_files.as_ref().expect("active shadow preserved");
        assert_eq!(
            shadow.get("src/a.rs").unwrap().bytes,
            b"pub fn a() -> i32 { 1 }\n"
        );
        assert_eq!(
            shadow.get("src/b.rs").unwrap().bytes,
            b"pub fn b() -> i32 { 2 }\n"
        );
        assert!(!shadow.contains_key("src/new.rs"));
        assert_eq!(
            shadow.get("tests/t.rs").unwrap().bytes,
            b"pub const P: i32 = 2;\n"
        );
    }
}

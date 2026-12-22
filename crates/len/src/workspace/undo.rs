//! Undo journal for ungoverned workspaces.
//!
//! One change is durable in this order: blobs, WAL, live files, record, `latest.json`, WAL removal.
//! After an interruption the WAL says which side is complete and recovery finishes or undoes the
//! change. Recovery and undo never overwrite content they did not write unless forced.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use lenrek::fs::{
    BlobSource, SafeDir, StageLocation, UnignoredPutMode, hash_blob_fd, read_dir_raw, write_all_fd,
};
use lenrek::kernel::{BlobHasher, Delta, DeltaEntry, Entry, LawConfig, hash_blob, invert};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, fchmod, fsync, openat, readlinkat, renameat, statat, unlinkat,
};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use super::storage::{
    UndoDirs, ensure_private_subdir, ensure_unmanaged_undo_dirs, lock_undo, next_private_tmp_name,
    open_existing_private_subdir, open_existing_unmanaged_undo_dirs, read_lock_undo,
    write_private_0600_atomic,
};
use super::system::refuse_governed;
use super::tools::{
    apply_delta_safe, delete_file_safe, ensure_parent_dir_safe, inspect_target_leaf,
    open_file_ro_safe, select_stage_location, write_staged_and_renameat,
};
use super::{
    RevertCommitOutcome, RevertStageOutput, UnmanagedStorageRoots, WorkspaceError, map_lenrek_error,
};

const STAGE_PREFIX: &str = ".len-stage";
/// Readers reject larger metadata, so writers must refuse it too.
const MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;

/// Permission bits of each file in a direct edit. Absent for changes published from W′.
pub(super) type FileModes = BTreeMap<String, u32>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WalOp {
    Apply,
    Revert,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wal {
    op: WalOp,
    undo_id: String,
    stage_prefix: String,
    delta: Delta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    modes: Option<FileModes>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UndoPointer {
    latest_id: String,
    session_id: String,
    seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UndoRecord {
    id: String,
    parent_id: Option<String>,
    parent_session: Option<String>,
    parent_seq: Option<u64>,
    session_id: String,
    seq: u64,
    delta: Delta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    modes: Option<FileModes>,
}

/// Where the new content of a change is read from.
pub(super) enum NewContent<'a> {
    Tree(&'a SafeDir),
    Bytes(&'a [u8]),
}

pub(super) struct Change<'a> {
    pub delta: &'a [DeltaEntry],
    pub content: NewContent<'a>,
    pub modes: Option<FileModes>,
}

pub(super) struct UndoJournal {
    root: PathBuf,
    /// Leave governed subfolders alone. Required for system access.
    spares_governed: bool,
    ws_id: String,
    roots: Option<UnmanagedStorageRoots>,
    session_id: String,
    ignore_law: LawConfig,
    next_seq: u64,
    head: Option<String>,
}

pub(super) fn validate_session_id(session_id: &str) -> Result<(), WorkspaceError> {
    if session_id.is_empty()
        || session_id == "."
        || session_id == ".."
        || session_id.contains(['/', '\\', '\0'])
    {
        return Err(WorkspaceError::InvalidPath(format!(
            "invalid session_id `{session_id}`"
        )));
    }
    Ok(())
}

fn to_json(value: &impl Serialize, files: usize) -> Result<Vec<u8>, WorkspaceError> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| WorkspaceError::Io(e.to_string()))?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(WorkspaceError::Rejected(format!(
            "this change is too large to undo ({files} files). Commit it in smaller parts."
        )));
    }
    Ok(bytes)
}

fn from_json<T: for<'de> Deserialize<'de>>(bytes: &[u8], what: &str) -> Result<T, WorkspaceError> {
    serde_json::from_slice(bytes).map_err(|e| WorkspaceError::Io(format!("corrupt {what}: {e}")))
}

impl UndoJournal {
    pub(super) fn new(
        root: &Path,
        spares_governed: bool,
        ws_id: String,
        roots: Option<UnmanagedStorageRoots>,
        session_id: &str,
        ignore_law: LawConfig,
    ) -> Result<Self, WorkspaceError> {
        validate_session_id(session_id)?;
        Ok(Self {
            root: root.to_path_buf(),
            spares_governed,
            ws_id,
            roots,
            session_id: session_id.to_string(),
            ignore_law,
            next_seq: 1,
            head: None,
        })
    }

    /// Latest change recorded or restored by this process.
    pub(super) fn head(&self) -> Option<&str> {
        self.head.as_deref()
    }

    /// Record and apply `change`. `before` runs under the lock ahead of any write and `after`
    /// verifies the live result. If either fails, the live files keep their old content.
    pub(super) fn record(
        &mut self,
        ws_dir: &SafeDir,
        change: Change<'_>,
        before: impl FnOnce() -> Result<(), WorkspaceError>,
        after: impl FnOnce() -> Result<(), WorkspaceError>,
    ) -> Result<String, WorkspaceError> {
        let dirs = ensure_unmanaged_undo_dirs(&self.ws_id, self.roots.as_ref())?;
        let _lock = lock_undo(&dirs.ws_undo)?;
        self.recover(&dirs, ws_dir, false)?;
        self.ensure_may_write(change.delta)?;
        before()?;

        let previous = self.latest(&dirs)?;
        let seq = self.next_session_seq(&dirs, previous.as_ref())?;
        let undo_id = format!("{}-{}-{}", self.session_id, seq, ulid::Ulid::new());
        let files = change.delta.len();
        let parent = previous.map(|(pointer, _)| pointer);
        let record = to_json(
            &UndoRecord {
                id: undo_id.clone(),
                parent_id: parent.as_ref().map(|p| p.latest_id.clone()),
                parent_session: parent.as_ref().map(|p| p.session_id.clone()),
                parent_seq: parent.as_ref().map(|p| p.seq),
                session_id: self.session_id.clone(),
                seq,
                delta: change.delta.to_vec(),
                modes: change.modes.clone(),
            },
            files,
        )?;
        let wal = to_json(
            &Wal {
                op: WalOp::Apply,
                undo_id: undo_id.clone(),
                stage_prefix: STAGE_PREFIX.to_string(),
                delta: change.delta.to_vec(),
                modes: change.modes.clone(),
            },
            files,
        )?;
        let pointer = to_json(
            &UndoPointer {
                latest_id: undo_id.clone(),
                session_id: self.session_id.clone(),
                seq,
            },
            1,
        )?;

        for entry in change.delta {
            if let Some(Entry::File { sha256, .. }) = &entry.old {
                store_private_blob_0600(&dirs.objects, ws_dir, &entry.path, sha256)?;
            }
            if let Some(Entry::File { sha256, .. }) = &entry.new {
                match change.content {
                    NewContent::Tree(tree) => {
                        store_private_blob_0600(&dirs.objects, tree, &entry.path, sha256)?;
                    }
                    NewContent::Bytes(bytes) => store_bytes_0600(&dirs.objects, bytes, sha256)?,
                }
            }
        }

        write_private_0600_atomic(&dirs.ws_undo, "wal.json", &wal)?;
        let applied = self
            .apply(&dirs, ws_dir, change.delta, change.modes.as_ref())
            .and_then(|()| after());
        if let Err(cause) = applied {
            // Without a complete rollback the WAL is the only way back. Keep it.
            return Err(
                match self.apply_missing(&dirs, ws_dir, invert(change.delta), change.modes.as_ref())
                {
                    Ok(()) => {
                        remove_wal(&dirs)?;
                        cause
                    }
                    Err(rollback) => WorkspaceError::LiveDiverged(format!(
                        "{cause}. Undoing the partial write also failed: {rollback}. \
                         Fix the cause, then use /revert to finish."
                    )),
                },
            );
        }

        let session = ensure_private_subdir(&dirs.turns, &self.session_id)?;
        write_private_0600_atomic(&session, &format!("{seq}.json"), &record)?;
        write_private_0600_atomic(&dirs.ws_undo, "latest.json", &pointer)?;
        remove_wal(&dirs)?;

        self.next_seq = seq + 1;
        self.head = Some(undo_id.clone());
        Ok(undo_id)
    }

    /// Describe what `revert` would do. An interrupted write comes before the latest change.
    pub(super) fn plan_revert(
        &self,
        ws_dir: &SafeDir,
    ) -> Result<RevertStageOutput, WorkspaceError> {
        let Some(dirs) = open_existing_unmanaged_undo_dirs(&self.ws_id, self.roots.as_ref())?
        else {
            return Err(WorkspaceError::NothingToRevert);
        };
        let _shared = read_lock_undo(&dirs.ws_undo)?;
        let latest = self.latest(&dirs)?;
        if let Some(wal) = read_wal(&dirs)? {
            return Ok(RevertStageOutput {
                expected_head: wal.undo_id.clone(),
                parent_head: latest.map(|(pointer, _)| pointer.latest_id),
                preview: format!("finish an interrupted write ({} files)", wal.delta.len()),
                step_kind: "unmanaged".to_string(),
                cas_drifted_paths: foreign_paths(ws_dir, &wal.delta)?,
            });
        }
        let Some((_, record)) = latest else {
            return Err(WorkspaceError::NothingToRevert);
        };
        Ok(RevertStageOutput {
            preview: format!(
                "revert unmanaged commit {} ({} files)",
                record.id,
                record.delta.len()
            ),
            cas_drifted_paths: drifted_paths(ws_dir, &record.delta)?,
            expected_head: record.id,
            parent_head: record.parent_id,
            step_kind: "unmanaged".to_string(),
        })
    }

    /// Undo the latest change, or finish the interrupted write that `plan_revert` reported.
    pub(super) fn revert(
        &mut self,
        ws_dir: &SafeDir,
        expected_head: &str,
        force: bool,
    ) -> Result<RevertCommitOutcome, WorkspaceError> {
        let Some(dirs) = open_existing_unmanaged_undo_dirs(&self.ws_id, self.roots.as_ref())?
        else {
            return Err(WorkspaceError::NothingToRevert);
        };
        let _lock = lock_undo(&dirs.ws_undo)?;
        let interrupted = read_wal(&dirs)?;
        let finishing = interrupted
            .as_ref()
            .is_some_and(|wal| wal.undo_id == expected_head);
        self.recover(&dirs, ws_dir, force && finishing)?;
        let latest = self.latest(&dirs)?;
        // If the change is still the latest one, recovery only settled it. Undo it now.
        let still_latest = latest
            .as_ref()
            .is_some_and(|(pointer, _)| pointer.latest_id == expected_head);
        if let Some(wal) = interrupted
            && finishing
            && !still_latest
        {
            self.head = latest.map(|(pointer, _)| pointer.latest_id);
            return Ok(RevertCommitOutcome {
                reverted_head: wal.undo_id,
                new_head: self.head.clone(),
                changed_files: wal.delta.len(),
            });
        }

        let Some((_, record)) = latest else {
            return Err(WorkspaceError::NothingToRevert);
        };
        if record.id != expected_head {
            return Err(WorkspaceError::CasConflict(format!(
                "undo HEAD changed (expected {expected_head}, got {})",
                record.id
            )));
        }
        if !force {
            let drifted = drifted_paths(ws_dir, &record.delta)?;
            if !drifted.is_empty() {
                return Err(WorkspaceError::CasConflict(format!(
                    "live file(s) changed since commit: {}",
                    drifted.join(", ")
                )));
            }
        }

        let inverse = invert(&record.delta);
        self.ensure_may_write(&inverse)?;
        for entry in &inverse {
            if let Some(Entry::File { sha256, .. }) = &entry.new {
                dirs.objects.verify_blob_file(sha256).map_err(|e| {
                    WorkspaceError::CasConflict(format!(
                        "missing pre-image blob `{}` for `{}`: {e}",
                        &sha256[..12.min(sha256.len())],
                        entry.path
                    ))
                })?;
            }
        }
        let wal = Wal {
            op: WalOp::Revert,
            undo_id: record.id.clone(),
            stage_prefix: STAGE_PREFIX.to_string(),
            delta: inverse.clone(),
            modes: record.modes.clone(),
        };
        write_private_0600_atomic(&dirs.ws_undo, "wal.json", &to_json(&wal, inverse.len())?)?;
        self.apply(&dirs, ws_dir, &inverse, record.modes.as_ref())?;

        match parent_pointer(&dirs, &record) {
            Some(pointer) => {
                write_private_0600_atomic(&dirs.ws_undo, "latest.json", &to_json(&pointer, 1)?)?;
            }
            None => {
                let _ = unlinkat(&dirs.ws_undo.fd, "latest.json", AtFlags::empty());
                fsync(&dirs.ws_undo.fd).map_err(|e| WorkspaceError::Io(e.to_string()))?;
            }
        }
        remove_wal(&dirs)?;

        self.head.clone_from(&record.parent_id);
        Ok(RevertCommitOutcome {
            reverted_head: record.id,
            new_head: record.parent_id,
            changed_files: inverse.len(),
        })
    }

    /// Finish or undo an interrupted change. The caller holds the exclusive lock.
    fn recover(
        &self,
        dirs: &UndoDirs,
        ws_dir: &SafeDir,
        overwrite_foreign: bool,
    ) -> Result<(), WorkspaceError> {
        let Some(wal) = read_wal(dirs)? else {
            return Ok(());
        };
        reap_in_target_stage_files(ws_dir, &wal.delta, &wal.stage_prefix);
        if !overwrite_foreign {
            let foreign = foreign_paths(ws_dir, &wal.delta)?;
            if !foreign.is_empty() {
                return Err(WorkspaceError::LiveDiverged(format!(
                    "an interrupted write is unfinished and these files have changed since: {}. \
                     Use /revert to review and finish it.",
                    foreign.join(", ")
                )));
            }
        }
        let recorded = self
            .pointer(dirs)
            .ok()
            .flatten()
            .is_some_and(|p| p.latest_id == wal.undo_id);
        // The pointer moves after the live files. Until then the previous state is the valid one.
        let complete = match wal.op {
            WalOp::Apply => recorded,
            WalOp::Revert => !recorded,
        };
        let delta = if complete {
            wal.delta
        } else {
            invert(&wal.delta)
        };
        // A folder governed since then keeps its present state. Its own law covers it now.
        let delta = delta
            .into_iter()
            .filter(|entry| self.ensure_may_write(std::slice::from_ref(entry)).is_ok())
            .collect();
        self.apply_missing(dirs, ws_dir, delta, wal.modes.as_ref())?;
        remove_wal(dirs)
    }

    fn ensure_may_write(&self, delta: &[DeltaEntry]) -> Result<(), WorkspaceError> {
        if !self.spares_governed {
            return Ok(());
        }
        delta.iter().try_for_each(|entry| {
            let target = self.root.join(&entry.path);
            refuse_governed(target.parent().unwrap_or(&self.root))
        })
    }

    /// Apply only what the live tree does not hold yet. A write that failed because its folder
    /// is read-only needs no rollback, and attempting one would fail the same way forever.
    fn apply_missing(
        &self,
        dirs: &UndoDirs,
        ws_dir: &SafeDir,
        delta: Delta,
        modes: Option<&FileModes>,
    ) -> Result<(), WorkspaceError> {
        let missing = drifted_paths(ws_dir, &delta)?;
        let delta: Delta = delta
            .into_iter()
            .filter(|entry| missing.contains(&entry.path))
            .collect();
        if delta.is_empty() {
            return Ok(());
        }
        self.apply(dirs, ws_dir, &delta, modes)
    }

    fn apply(
        &self,
        dirs: &UndoDirs,
        ws_dir: &SafeDir,
        delta: &[DeltaEntry],
        modes: Option<&FileModes>,
    ) -> Result<(), WorkspaceError> {
        if let Some(modes) = modes {
            return delta
                .iter()
                .try_for_each(|entry| apply_direct(ws_dir, &dirs.objects, entry, modes));
        }
        let stage: StageLocation<'_> = select_stage_location(ws_dir, &dirs.tmp, STAGE_PREFIX)?;
        apply_delta_safe(
            ws_dir,
            &BlobSource::Cas(&dirs.objects),
            stage,
            delta,
            Some(&self.ignore_law),
            Some(&self.ignore_law),
            UnignoredPutMode::PreserveIfMatchingOrRestore,
        )
    }

    fn pointer(&self, dirs: &UndoDirs) -> Result<Option<UndoPointer>, WorkspaceError> {
        dirs.ws_undo
            .read_file_bytes_opt_limited("latest.json", MAX_RECORD_BYTES)
            .map_err(map_lenrek_error)?
            .map(|bytes| from_json(&bytes, "undo latest.json"))
            .transpose()
    }

    fn latest(&self, dirs: &UndoDirs) -> Result<Option<(UndoPointer, UndoRecord)>, WorkspaceError> {
        let Some(pointer) = self.pointer(dirs)? else {
            return Ok(None);
        };
        validate_session_id(&pointer.session_id)?;
        let Some(session) = open_existing_private_subdir(&dirs.turns, &pointer.session_id)? else {
            return Err(WorkspaceError::Io(format!(
                "missing undo session dir `{}`",
                pointer.session_id
            )));
        };
        let bytes = session
            .read_file_bytes_limited(&format!("{}.json", pointer.seq), MAX_RECORD_BYTES)
            .map_err(map_lenrek_error)?;
        let record = from_json(&bytes, "undo record")?;
        Ok(Some((pointer, record)))
    }

    fn next_session_seq(
        &self,
        dirs: &UndoDirs,
        previous: Option<&(UndoPointer, UndoRecord)>,
    ) -> Result<u64, WorkspaceError> {
        let mut max_seq = self.next_seq.saturating_sub(1);
        if let Some((pointer, _)) = previous
            && pointer.session_id == self.session_id
        {
            max_seq = max_seq.max(pointer.seq);
        }
        if let Some(session) = open_existing_private_subdir(&dirs.turns, &self.session_id)? {
            for raw in read_dir_raw(&session.fd).map_err(map_lenrek_error)? {
                if let Ok(name) = raw.into_string()
                    && let Some(stem) = name.strip_suffix(".json")
                    && let Ok(seq) = stem.parse::<u64>()
                {
                    max_seq = max_seq.max(seq);
                }
            }
        }
        max_seq
            .checked_add(1)
            .ok_or_else(|| WorkspaceError::Io("undo sequence overflow".to_string()))
    }
}

fn read_wal(dirs: &UndoDirs) -> Result<Option<Wal>, WorkspaceError> {
    dirs.ws_undo
        .read_file_bytes_opt_limited("wal.json", MAX_RECORD_BYTES)
        .map_err(map_lenrek_error)?
        .map(|bytes| {
            serde_json::from_slice(&bytes)
                .map_err(|e| WorkspaceError::LiveDiverged(format!("corrupt undo WAL: {e}")))
        })
        .transpose()
}

fn remove_wal(dirs: &UndoDirs) -> Result<(), WorkspaceError> {
    unlinkat(&dirs.ws_undo.fd, "wal.json", AtFlags::empty())
        .map_err(|e| WorkspaceError::Io(format!("unlink wal.json: {e}")))?;
    fsync(&dirs.ws_undo.fd).map_err(|e| WorkspaceError::Io(e.to_string()))
}

/// The parent of `record`, if its own record is still available.
fn parent_pointer(dirs: &UndoDirs, record: &UndoRecord) -> Option<UndoPointer> {
    let (latest_id, session_id, seq) = (
        record.parent_id.clone()?,
        record.parent_session.clone()?,
        record.parent_seq?,
    );
    validate_session_id(&session_id).ok()?;
    let session = open_existing_private_subdir(&dirs.turns, &session_id).ok()??;
    let kind = session.leaf_kind_nofollow(&format!("{seq}.json")).ok()??;
    (kind == lenrek::fs::LeafKind::RegularFile).then_some(UndoPointer {
        latest_id,
        session_id,
        seq,
    })
}

#[derive(PartialEq, Eq)]
enum Live {
    Is(Option<Entry>),
    /// A special file or unreadable path. Never something this journal wrote.
    Other,
}

fn live_entry(ws_dir: &SafeDir, rel: &str) -> Result<Live, WorkspaceError> {
    let Some((parent, leaf)) = ws_dir.open_parent_opt(rel).map_err(map_lenrek_error)? else {
        return Ok(Live::Is(None));
    };
    let st = match statat(&parent, &leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Ok(Live::Is(None)),
        Err(e) => return Err(WorkspaceError::Io(format!("stat `{rel}`: {e}"))),
    };
    Ok(match FileType::from_raw_mode(st.st_mode as _) {
        FileType::RegularFile => match open_file_ro_safe(ws_dir, rel) {
            Ok((fd, _)) => Live::Is(Some(Entry::File {
                sha256: hash_blob_fd(&fd).map_err(map_lenrek_error)?,
                exec: st.st_mode & 0o111 != 0,
            })),
            Err(_) => Live::Other,
        },
        FileType::Symlink => {
            match readlinkat(&parent, &leaf, Vec::new()).map(|t| t.into_string()) {
                Ok(Ok(target)) => Live::Is(Some(Entry::Symlink { target })),
                _ => Live::Other,
            }
        }
        // Trees list files only, so a directory in place of a file means the file is absent.
        FileType::Directory => Live::Is(None),
        _ => Live::Other,
    })
}

fn paths_where(
    ws_dir: &SafeDir,
    delta: &[DeltaEntry],
    unexpected: impl Fn(&Live, &DeltaEntry) -> bool,
) -> Result<Vec<String>, WorkspaceError> {
    let mut paths = Vec::new();
    for entry in delta {
        if unexpected(&live_entry(ws_dir, &entry.path)?, entry) {
            paths.push(entry.path.clone());
        }
    }
    Ok(paths)
}

/// Paths that no longer hold what the change wrote.
fn drifted_paths(ws_dir: &SafeDir, delta: &[DeltaEntry]) -> Result<Vec<String>, WorkspaceError> {
    paths_where(
        ws_dir,
        delta,
        |live, entry| !matches!(live, Live::Is(found) if *found == entry.new),
    )
}

/// Paths that hold neither side of the change, so someone else wrote them.
fn foreign_paths(ws_dir: &SafeDir, delta: &[DeltaEntry]) -> Result<Vec<String>, WorkspaceError> {
    paths_where(
        ws_dir,
        delta,
        |live, entry| !matches!(live, Live::Is(found) if *found == entry.new || *found == entry.old),
    )
}

/// Replace or delete one live file, keeping its recorded permission bits.
fn apply_direct(
    ws_dir: &SafeDir,
    objects: &SafeDir,
    entry: &DeltaEntry,
    modes: &FileModes,
) -> Result<(), WorkspaceError> {
    let rel = entry.path.as_str();
    match &entry.new {
        Some(Entry::File { sha256, .. }) => {
            let bytes = objects.read_file_bytes(sha256).map_err(map_lenrek_error)?;
            if hash_blob(&bytes) != *sha256 {
                return Err(WorkspaceError::CasConflict(format!(
                    "undo blob for `{rel}` is corrupt"
                )));
            }
            let mode = *modes.get(rel).ok_or_else(|| {
                WorkspaceError::Io(format!("undo record has no mode for `{rel}`"))
            })?;
            let (parent, leaf) = ensure_parent_dir_safe(ws_dir, rel)?;
            inspect_target_leaf(ws_dir.root_dev, &parent, &leaf, rel)?;
            write_staged_and_renameat(&parent, &leaf, &bytes, mode, STAGE_PREFIX)?;
            let (file, _) = open_file_ro_safe(ws_dir, rel)?;
            fsync(&file)
                .and_then(|()| fsync(&parent))
                .map_err(|e| WorkspaceError::Io(format!("fsync `{rel}`: {e}")))
        }
        None => match delete_file_safe(ws_dir, rel) {
            Ok(_) | Err(WorkspaceError::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        },
        Some(Entry::Symlink { .. }) => Err(WorkspaceError::SymlinkRefused(rel.to_string())),
    }
}

fn store_bytes_0600(objects: &SafeDir, bytes: &[u8], sha256: &str) -> Result<(), WorkspaceError> {
    if hash_blob(bytes) != sha256 {
        return Err(WorkspaceError::CasConflict(
            "new content does not match its hash".to_string(),
        ));
    }
    if objects.verify_blob_file(sha256).is_ok() {
        return Ok(());
    }
    write_private_0600_atomic(objects, sha256, bytes)
}

pub(super) fn store_private_blob_0600(
    objs: &SafeDir,
    src: &SafeDir,
    rel: &str,
    expected_sha: &str,
) -> Result<(), WorkspaceError> {
    if let Ok(st) = statat(&objs.fd, expected_sha, AtFlags::SYMLINK_NOFOLLOW) {
        if FileType::from_raw_mode(st.st_mode as _) == FileType::RegularFile {
            objs.verify_blob_file(expected_sha)
                .map_err(map_lenrek_error)?;
            return Ok(());
        }
        return Err(WorkspaceError::UnsafeDirectory(format!(
            "non-regular CAS object `{expected_sha}`"
        )));
    }
    let (sfd, _) = src.open_file_ro(rel).map_err(map_lenrek_error)?;
    let tmp = next_private_tmp_name();
    let dfd = openat(
        &objs.fd,
        &tmp,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .map_err(|e| WorkspaceError::Io(format!("create CAS tmp: {e}")))?;

    let res = (|| -> Result<(), WorkspaceError> {
        let mut hasher = BlobHasher::new();
        let mut buf = [0u8; 65536];
        loop {
            match rustix::io::read(&sfd, &mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    hasher.update(&buf[..n]);
                    write_all_fd(&dfd, &buf[..n]).map_err(map_lenrek_error)?;
                }
                Err(Errno::INTR | Errno::AGAIN) => continue,
                Err(e) => return Err(WorkspaceError::Io(e.to_string())),
            }
        }
        if hasher.finish() != expected_sha {
            return Err(WorkspaceError::CasConflict(format!(
                "blob hash mismatch storing `{rel}`"
            )));
        }
        fchmod(&dfd, Mode::from_bits_truncate(0o600))
            .map_err(|e| WorkspaceError::Io(e.to_string()))?;
        fsync(&dfd).map_err(|e| WorkspaceError::Io(e.to_string()))?;
        Ok(())
    })();
    drop(dfd);
    if let Err(e) = res {
        let _ = unlinkat(&objs.fd, &tmp, AtFlags::empty());
        return Err(e);
    }
    if let Err(e) = renameat(&objs.fd, &tmp, &objs.fd, expected_sha) {
        let _ = unlinkat(&objs.fd, &tmp, AtFlags::empty());
        return Err(WorkspaceError::Io(format!("rename CAS blob: {e}")));
    }
    fsync(&objs.fd).map_err(|e| WorkspaceError::Io(e.to_string()))?;
    Ok(())
}

fn reap_in_target_stage_files(ws: &SafeDir, delta: &[DeltaEntry], prefix: &str) {
    let mut parents = BTreeSet::new();
    for d in delta {
        if let Some((p, _)) = d.path.rsplit_once('/') {
            parents.insert(p.to_string());
        } else {
            parents.insert(String::new());
        }
    }
    let marker = format!("{prefix}.");
    for p in parents {
        let dir = if p.is_empty() {
            SafeDir {
                fd: match ws.dup_fd() {
                    Ok(fd) => fd,
                    Err(_) => continue,
                },
                root_dev: ws.root_dev,
            }
        } else {
            match ws.open_subdir(&p) {
                Ok(d) => d,
                Err(_) => continue,
            }
        };
        let Ok(names) = read_dir_raw(&dir.fd) else {
            continue;
        };
        for raw in names {
            let Ok(name) = raw.to_str() else {
                continue;
            };
            if !name.starts_with(&marker) {
                continue;
            }
            if let Ok(st) = statat(&dir.fd, name, AtFlags::SYMLINK_NOFOLLOW)
                && st.st_dev == dir.root_dev
                && matches!(
                    FileType::from_raw_mode(st.st_mode as _),
                    FileType::RegularFile | FileType::Symlink
                )
            {
                let _ = unlinkat(&dir.fd, name, AtFlags::empty());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn file(content: &[u8]) -> Option<Entry> {
        Some(Entry::File {
            sha256: hash_blob(content),
            exec: false,
        })
    }

    #[test]
    fn a_failed_rollback_keeps_the_wal_until_the_change_can_be_undone() {
        let tmp = crate::private_tempdir();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let (live, shadow) = (root.join("live"), root.join("shadow"));
        for (dir, content) in [(&live, "old"), (&shadow, "new")] {
            fs::create_dir_all(dir.join("sub")).unwrap();
            fs::write(dir.join("sub/a.txt"), content).unwrap();
        }
        let roots = UnmanagedStorageRoots {
            xdg_data_home: Some(root.join("data")),
            ..UnmanagedStorageRoots::default()
        };
        let mut journal = UndoJournal::new(
            &live,
            false,
            "ws".into(),
            Some(roots),
            "session",
            LawConfig::default(),
        )
        .unwrap();
        let live_dir = SafeDir::open_root(&live).unwrap();
        let shadow_dir = SafeDir::open_root(&shadow).unwrap();
        let delta = [DeltaEntry {
            path: "sub/a.txt".into(),
            old: file(b"old"),
            new: file(b"new"),
        }];
        let blob = root
            .join("data/len/undo/ws/objects")
            .join(hash_blob(b"old"));
        let away = root.join("blob");

        let failed = journal.record(
            &live_dir,
            Change {
                delta: &delta,
                content: NewContent::Tree(&shadow_dir),
                modes: None,
            },
            || Ok(()),
            || {
                // The pre-image is unavailable at the moment of the rollback.
                fs::rename(&blob, &away).unwrap();
                Err(WorkspaceError::CasConflict("changed meanwhile".into()))
            },
        );
        let message = failed.unwrap_err().to_string();
        assert!(message.contains("changed meanwhile"), "{message}");
        assert!(message.contains("/revert"), "{message}");
        assert!(root.join("data/len/undo/ws/wal.json").exists());

        fs::rename(&away, &blob).unwrap();
        let plan = journal.plan_revert(&live_dir).unwrap();
        assert!(plan.cas_drifted_paths.is_empty());
        journal
            .revert(&live_dir, &plan.expected_head, false)
            .unwrap();
        assert_eq!(fs::read_to_string(live.join("sub/a.txt")).unwrap(), "old");
        assert!(!root.join("data/len/undo/ws/wal.json").exists());
    }

    #[test]
    fn metadata_that_could_not_be_read_back_is_refused_before_writing() {
        assert!(to_json(&"x".repeat(MAX_RECORD_BYTES), 7).is_err());
        assert!(to_json(&"x".repeat(1024), 7).is_ok());
    }
}

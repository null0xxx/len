//! Bounded lock-safe garbage collection for undo history, cache shadows, and optional session pruning.

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{
    AtFlags, Dir, FileType, FlockOperation, Mode, OFlags, Stat, flock, fsync, openat, statat,
    unlinkat,
};
use rustix::io::Errno;
use rustix::process::getuid;
use serde_json::Value;

use super::{
    StoreError, StorePaths, StoreResult, ensure_secure_dir_0700, io_err, open_existing_dir_0700,
    open_existing_dir_checked, open_secure_file_0600, read_fd_bounded, verify_dir_mode,
    verify_file_mode, write_atomic_0600,
};

pub const DEFAULT_MAX_UNDO_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MAX_UNDO_TURNS_PER_SESSION: usize = 20;
pub const DEFAULT_MAX_UNDO_AGE_SECS: u64 = 14 * 86_400;
pub const DEFAULT_MAX_UNDO_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_MAX_CACHE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const DEFAULT_BLOB_GRACE_WINDOW_SECS: u64 = 600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcPolicy {
    pub max_undo_file_bytes: u64,
    pub max_undo_turns_per_session: usize,
    pub max_undo_age: Duration,
    pub max_undo_total_bytes: u64,
    pub max_cache_bytes: u64,
    pub blob_grace_window: Duration,
    pub sessions_older_than: Option<Duration>,
}

impl Default for GcPolicy {
    fn default() -> Self {
        Self {
            max_undo_file_bytes: DEFAULT_MAX_UNDO_FILE_BYTES,
            max_undo_turns_per_session: DEFAULT_MAX_UNDO_TURNS_PER_SESSION,
            max_undo_age: Duration::from_secs(DEFAULT_MAX_UNDO_AGE_SECS),
            max_undo_total_bytes: DEFAULT_MAX_UNDO_TOTAL_BYTES,
            max_cache_bytes: DEFAULT_MAX_CACHE_BYTES,
            blob_grace_window: Duration::from_secs(DEFAULT_BLOB_GRACE_WINDOW_SECS),
            sessions_older_than: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcReport {
    pub skipped_contended: bool,
    pub skipped_locked_sessions: usize,
    pub removed_undo_turns: usize,
    pub removed_undo_objects: usize,
    pub preserved_grace_objects: usize,
    pub removed_cache_entries: usize,
    pub removed_sessions: usize,
    pub bytes_reclaimed: u64,
}

#[derive(Debug)]
pub struct GcLock {
    _fd: super::StoreLock,
}

pub fn try_acquire_gc_lock(paths: &StorePaths) -> StoreResult<Option<GcLock>> {
    let state_fd = ensure_secure_dir_0700(&paths.state_dir)?;
    let lock_path = paths.gc_lock_path();
    let fd = open_secure_file_0600(
        &state_fd,
        "gc.lock",
        &lock_path,
        OFlags::RDWR | OFlags::CREATE | OFlags::NONBLOCK,
    )?;
    match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(GcLock {
            _fd: super::StoreLock(fd),
        })),
        Err(Errno::WOULDBLOCK) => Ok(None),
        Err(e) => Err(io_err(Some(&lock_path), e)),
    }
}

pub fn run_gc(paths: &StorePaths, policy: &GcPolicy) -> StoreResult<GcReport> {
    run_gc_at(paths, policy, SystemTime::now())
}

pub fn run_gc_at(paths: &StorePaths, policy: &GcPolicy, now: SystemTime) -> StoreResult<GcReport> {
    let Some(_gc_lock) = try_acquire_gc_lock(paths)? else {
        return Ok(GcReport {
            skipped_contended: true,
            ..Default::default()
        });
    };

    let mut report = GcReport::default();
    let active_sessions = probe_active_session_locks(&paths.sessions_dir())?;
    report.skipped_locked_sessions = active_sessions.len();

    sweep_undo_root(
        &paths.undo_dir(),
        policy,
        now,
        &active_sessions,
        &mut report,
    )?;
    sweep_cache_lru(&paths.cache_dir, policy, &mut report)?;

    if let Some(max_session_age) = policy.sessions_older_than {
        sweep_old_sessions(
            &paths.sessions_dir(),
            max_session_age,
            now,
            &active_sessions,
            &mut report,
        )?;
    }

    write_gc_stamp(paths, &report)?;
    Ok(report)
}

enum LockProbe {
    Missing,
    ContendedOrUnsafe,
    Acquired(super::StoreLock),
}

fn probe_and_lock_at(dir_fd: &impl AsFd, leaf: &str) -> LockProbe {
    let fd = match openat(
        dir_fd,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return LockProbe::Missing,
        Err(_) => return LockProbe::ContendedOrUnsafe,
    };
    let Ok(st) = rustix::fs::fstat(&fd) else {
        return LockProbe::ContendedOrUnsafe;
    };
    if FileType::from_raw_mode(st.st_mode as _) != FileType::RegularFile
        || st.st_uid != getuid().as_raw()
    {
        return LockProbe::ContendedOrUnsafe;
    }
    match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => LockProbe::Acquired(super::StoreLock(fd)),
        Err(_) => LockProbe::ContendedOrUnsafe,
    }
}

fn open_dir_at_nofollow(
    parent_fd: &impl AsFd,
    leaf: &str,
    full_path: &Path,
) -> StoreResult<Option<OwnedFd>> {
    match openat(
        parent_fd,
        leaf,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            if verify_dir_mode(&fd, full_path, false).is_err() {
                return Ok(None);
            }
            Ok(Some(fd))
        }
        Err(Errno::NOENT | Errno::LOOP | Errno::NOTDIR) => Ok(None),
        Err(e) => Err(io_err(Some(full_path), e)),
    }
}

fn read_dir_names(dir_fd: &impl AsFd, dir_path: &Path) -> StoreResult<Vec<String>> {
    let dir = Dir::read_from(dir_fd).map_err(|e| io_err(Some(dir_path), e))?;
    let mut names = Vec::new();
    for entry in dir {
        let entry = entry.map_err(|e| io_err(Some(dir_path), e))?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if name == "." || name == ".." {
            continue;
        }
        names.push(name.to_string());
    }
    Ok(names)
}

fn stat_mtime(st: &Stat) -> SystemTime {
    if st.st_mtime >= 0 {
        SystemTime::UNIX_EPOCH
            + Duration::new(
                st.st_mtime as u64,
                u32::try_from(st.st_mtime_nsec).unwrap_or(0),
            )
    } else {
        SystemTime::UNIX_EPOCH
    }
}

struct RegularEntry {
    name: String,
    size: u64,
    mtime: SystemTime,
}

fn collect_regular_entries_at(dir_fd: &impl AsFd, dir_path: &Path) -> Vec<RegularEntry> {
    let Ok(names) = read_dir_names(dir_fd, dir_path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for name in names {
        if let Ok(st) = statat(dir_fd, &name, AtFlags::SYMLINK_NOFOLLOW)
            && FileType::from_raw_mode(st.st_mode as _) == FileType::RegularFile
        {
            let size = u64::try_from(st.st_size).unwrap_or(0);
            out.push(RegularEntry {
                name,
                size,
                mtime: stat_mtime(&st),
            });
        }
    }
    out
}

fn probe_active_session_locks(sessions_dir: &Path) -> StoreResult<HashSet<String>> {
    let mut active = HashSet::new();
    let Some(dir_fd) = open_existing_dir_0700(sessions_dir)? else {
        return Ok(active);
    };
    for name in read_dir_names(&dir_fd, sessions_dir)? {
        if let Some(sid) = name.strip_suffix(".lock")
            && !sid.is_empty()
            && matches!(
                probe_and_lock_at(&dir_fd, &name),
                LockProbe::ContendedOrUnsafe
            )
        {
            active.insert(sid.to_string());
        }
    }
    Ok(active)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LatestChainEntry {
    id: String,
    session_id: String,
    seq: u64,
}

#[derive(Debug, Clone)]
struct UndoTurnFile {
    sess_dir_fd: Arc<OwnedFd>,
    sid: String,
    file_name: String,
    full_path: PathBuf,
    seq: u64,
    size: u64,
    mtime: SystemTime,
}

struct WorkspaceUndoState {
    _ws_lock: Option<super::StoreLock>,
    ws_dir_fd: OwnedFd,
    ws_path: PathBuf,
    turns_root_fd: Option<OwnedFd>,
    objects_dir_fd: Option<OwnedFd>,
    objects_dir_path: PathBuf,
    kept_turns: Vec<UndoTurnFile>,
    locked_refs: BTreeSet<String>,
    /// `None` if a WAL exists but cannot be read.
    wal_refs: Option<BTreeSet<String>>,
    latest_had_file: bool,
    latest_chain: Vec<LatestChainEntry>,
    grace_objects: BTreeSet<String>,
}

fn sweep_undo_root(
    undo_dir: &Path,
    policy: &GcPolicy,
    now: SystemTime,
    active_sessions: &HashSet<String>,
    report: &mut GcReport,
) -> StoreResult<()> {
    let Some(undo_fd) = open_existing_dir_checked(undo_dir, false)? else {
        return Ok(());
    };

    let mut workspaces = Vec::new();
    let mut total_bytes = 0u64;
    for entry_name in read_dir_names(&undo_fd, undo_dir)? {
        let entry_path = undo_dir.join(&entry_name);
        let Ok(st) = statat(&undo_fd, &entry_name, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        let ft = FileType::from_raw_mode(st.st_mode as _);
        if ft == FileType::RegularFile {
            total_bytes = total_bytes.saturating_add(u64::try_from(st.st_size).unwrap_or(0));
            continue;
        }
        if ft != FileType::Directory {
            continue;
        }
        if let Some((ws_state, ws_bytes)) = sweep_single_workspace(
            &undo_fd,
            &entry_name,
            &entry_path,
            policy,
            now,
            active_sessions,
            report,
        )? {
            total_bytes = total_bytes.saturating_add(ws_bytes);
            workspaces.push(ws_state);
        }
    }

    if total_bytes > policy.max_undo_total_bytes {
        enforce_global_undo_budget(&mut workspaces, total_bytes, policy, now, report);
    }

    for ws in &workspaces {
        reconcile_latest_pointer(ws, active_sessions);
    }

    report.preserved_grace_objects = workspaces.iter().map(|ws| ws.grace_objects.len()).sum();
    Ok(())
}

fn sweep_single_workspace(
    undo_fd: &OwnedFd,
    ws_name: &str,
    ws_path: &Path,
    policy: &GcPolicy,
    now: SystemTime,
    active_sessions: &HashSet<String>,
    report: &mut GcReport,
) -> StoreResult<Option<(WorkspaceUndoState, u64)>> {
    let Some(ws_dir_fd) = open_dir_at_nofollow(undo_fd, ws_name, ws_path)? else {
        return Ok(None);
    };
    let ws_lock = match probe_and_lock_at(&ws_dir_fd, "LOCK") {
        LockProbe::ContendedOrUnsafe => return Ok(None),
        LockProbe::Acquired(fd) => Some(fd),
        LockProbe::Missing => None,
    };

    // An unreadable WAL cannot tell which blobs recovery needs, so none may be removed.
    let wal_refs = match statat(&ws_dir_fd, "wal.json", AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => Some(BTreeSet::new()),
        _ => read_json_value_at(
            &ws_dir_fd,
            "wal.json",
            &ws_path.join("wal.json"),
            DEFAULT_MAX_UNDO_FILE_BYTES as usize,
        )
        .map(|wal| {
            let mut refs = BTreeSet::new();
            collect_strings_from_json(&wal, &mut refs);
            refs
        }),
    };
    let mut locked_refs = BTreeSet::new();
    let mut kept_turns = Vec::new();
    let turns_root_path = ws_path.join("turns");
    let turns_root_fd = open_dir_at_nofollow(&ws_dir_fd, "turns", &turns_root_path)?;
    let (latest_had_file, latest_chain) = read_latest_chain(
        &ws_dir_fd,
        ws_path,
        turns_root_fd.as_ref(),
        &turns_root_path,
    );
    let protected_latest_head = latest_chain.first().map(|e| (e.session_id.clone(), e.seq));

    if let Some(ref turns_root_fd) = turns_root_fd {
        for sid in read_dir_names(turns_root_fd, &turns_root_path)? {
            let sess_path = turns_root_path.join(&sid);
            let Some(sess_fd) = open_dir_at_nofollow(turns_root_fd, &sid, &sess_path)? else {
                continue;
            };
            sweep_workspace_session_turns(
                Arc::new(sess_fd),
                &sess_path,
                &sid,
                policy,
                now,
                active_sessions,
                protected_latest_head.as_ref(),
                &mut locked_refs,
                &mut kept_turns,
                report,
            );
        }
    }

    let objects_dir_path = ws_path.join("objects");
    let objects_dir_fd = open_dir_at_nofollow(&ws_dir_fd, "objects", &objects_dir_path)?;
    let mut ws_state = WorkspaceUndoState {
        _ws_lock: ws_lock,
        ws_dir_fd,
        ws_path: ws_path.to_path_buf(),
        turns_root_fd,
        objects_dir_fd,
        objects_dir_path,
        kept_turns,
        locked_refs,
        wal_refs,
        latest_had_file,
        latest_chain,
        grace_objects: BTreeSet::new(),
    };
    let _ = sweep_workspace_objects(&mut ws_state, policy, now, report);
    let remaining_bytes = dir_total_bytes_at(&ws_state.ws_dir_fd, ws_path);
    Ok(Some((ws_state, remaining_bytes)))
}

fn read_json_value_at(
    dir_fd: &impl AsFd,
    leaf: &str,
    path: &Path,
    max_bytes: usize,
) -> Option<Value> {
    let fd = openat(
        dir_fd,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    if verify_file_mode(&fd, path, false).is_err() {
        return None;
    }
    let bytes = read_fd_bounded(&fd, path, max_bytes).ok()?;
    serde_json::from_slice::<Value>(&bytes).ok()
}

fn is_safe_turn_sid(sid: &str) -> bool {
    !sid.is_empty()
        && sid != "."
        && sid != ".."
        && !sid.contains('/')
        && !sid.contains('\\')
        && !sid.contains('\0')
}

fn read_latest_chain(
    ws_dir_fd: &OwnedFd,
    ws_path: &Path,
    turns_root_fd: Option<&OwnedFd>,
    turns_root_path: &Path,
) -> (bool, Vec<LatestChainEntry>) {
    let latest_path = ws_path.join("latest.json");
    let exists = statat(ws_dir_fd, "latest.json", AtFlags::SYMLINK_NOFOLLOW).is_ok();
    if !exists {
        return (false, Vec::new());
    }
    let Some(val) = read_json_value_at(
        ws_dir_fd,
        "latest.json",
        &latest_path,
        DEFAULT_MAX_UNDO_FILE_BYTES as usize,
    ) else {
        return (true, Vec::new());
    };
    let (Some(head_id), Some(head_sid), Some(head_seq)) = (
        val.get("latest_id").and_then(Value::as_str),
        val.get("session_id").and_then(Value::as_str),
        val.get("seq").and_then(Value::as_u64),
    ) else {
        return (true, Vec::new());
    };
    if !is_safe_turn_sid(head_sid) {
        return (true, Vec::new());
    }

    let mut chain = vec![LatestChainEntry {
        id: head_id.to_string(),
        session_id: head_sid.to_string(),
        seq: head_seq,
    }];
    let Some(turns_fd) = turns_root_fd else {
        return (true, chain);
    };
    let mut visited = HashSet::new();
    visited.insert((head_sid.to_string(), head_seq));
    let mut cur_sid = head_sid.to_string();
    let mut cur_seq = head_seq;

    for _ in 0..1024 {
        let sess_path = turns_root_path.join(&cur_sid);
        let Ok(Some(sess_fd)) = open_dir_at_nofollow(turns_fd, &cur_sid, &sess_path) else {
            break;
        };
        let rec_name = format!("{cur_seq}.json");
        let Some(rec_val) = read_json_value_at(
            &sess_fd,
            &rec_name,
            &sess_path.join(&rec_name),
            DEFAULT_MAX_UNDO_FILE_BYTES as usize,
        ) else {
            break;
        };
        let (Some(psid), Some(pseq)) = (
            rec_val.get("parent_session").and_then(Value::as_str),
            rec_val.get("parent_seq").and_then(Value::as_u64),
        ) else {
            break;
        };
        if !is_safe_turn_sid(psid) || !visited.insert((psid.to_string(), pseq)) {
            break;
        }
        let parent_sess_path = turns_root_path.join(psid);
        let Ok(Some(parent_sess_fd)) = open_dir_at_nofollow(turns_fd, psid, &parent_sess_path)
        else {
            break;
        };
        let parent_rec_name = format!("{pseq}.json");
        let parent_id = read_json_value_at(
            &parent_sess_fd,
            &parent_rec_name,
            &parent_sess_path.join(&parent_rec_name),
            DEFAULT_MAX_UNDO_FILE_BYTES as usize,
        )
        .and_then(|pv| pv.get("id").and_then(Value::as_str).map(str::to_string))
        .or_else(|| {
            rec_val
                .get("parent_id")
                .and_then(Value::as_str)
                .map(str::to_string)
        });
        let Some(pid) = parent_id else {
            break;
        };
        chain.push(LatestChainEntry {
            id: pid,
            session_id: psid.to_string(),
            seq: pseq,
        });
        cur_sid = psid.to_string();
        cur_seq = pseq;
    }

    (true, chain)
}

fn turn_exists_in_turns_root(
    turns_root_fd: &OwnedFd,
    turns_root_path: &Path,
    sid: &str,
    seq: u64,
) -> bool {
    if !is_safe_turn_sid(sid) {
        return false;
    }
    let sess_path = turns_root_path.join(sid);
    let Ok(Some(sess_fd)) = open_dir_at_nofollow(turns_root_fd, sid, &sess_path) else {
        return false;
    };
    let rec_name = format!("{seq}.json");
    matches!(
        statat(&sess_fd, &rec_name, AtFlags::SYMLINK_NOFOLLOW),
        Ok(st) if FileType::from_raw_mode(st.st_mode as _) == FileType::RegularFile
    )
}

fn reconcile_latest_pointer(ws: &WorkspaceUndoState, active_sessions: &HashSet<String>) {
    if !ws.latest_had_file || ws.latest_chain.is_empty() {
        return;
    }
    let turns_root_path = ws.ws_path.join("turns");
    let survivor = ws.latest_chain.iter().enumerate().find(|(_, entry)| {
        active_sessions.contains(&entry.session_id)
            || ws.turns_root_fd.as_ref().is_some_and(|tfd| {
                turn_exists_in_turns_root(tfd, &turns_root_path, &entry.session_id, entry.seq)
            })
    });

    match survivor {
        Some((0, _)) => {}
        Some((_, entry)) => {
            let payload = serde_json::json!({
                "latest_id": entry.id,
                "session_id": entry.session_id,
                "seq": entry.seq,
            });
            if let Ok(bytes) = serde_json::to_vec_pretty(&payload) {
                let tmp = format!(".len-gc-latest.tmp.{}", std::process::id());
                let latest_path = ws.ws_path.join("latest.json");
                let _ = write_atomic_0600(&ws.ws_dir_fd, &latest_path, "latest.json", &tmp, &bytes);
            }
        }
        None => {
            let _ = unlinkat(&ws.ws_dir_fd, "latest.json", AtFlags::empty());
            let _ = fsync(&ws.ws_dir_fd);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn sweep_workspace_session_turns(
    sess_dir_fd: Arc<OwnedFd>,
    sess_path: &Path,
    sid: &str,
    policy: &GcPolicy,
    now: SystemTime,
    active_sessions: &HashSet<String>,
    protected_latest_head: Option<&(String, u64)>,
    locked_refs: &mut BTreeSet<String>,
    kept_turns: &mut Vec<UndoTurnFile>,
    report: &mut GcReport,
) {
    let is_locked = active_sessions.contains(sid);
    let mut sess_turns: Vec<UndoTurnFile> =
        collect_regular_entries_at(sess_dir_fd.as_ref(), sess_path)
            .into_iter()
            .map(|entry| {
                let seq = entry
                    .name
                    .strip_suffix(".json")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let full_path = sess_path.join(&entry.name);
                UndoTurnFile {
                    sess_dir_fd: Arc::clone(&sess_dir_fd),
                    sid: sid.to_string(),
                    file_name: entry.name,
                    full_path,
                    seq,
                    size: entry.size,
                    mtime: entry.mtime,
                }
            })
            .collect();

    if is_locked {
        for tf in &sess_turns {
            locked_refs.extend(collect_json_refs_at(
                tf.sess_dir_fd.as_ref(),
                &tf.file_name,
                &tf.full_path,
                DEFAULT_MAX_UNDO_FILE_BYTES as usize,
            ));
        }
        return;
    }

    let mut survivors = Vec::new();
    for tf in sess_turns.drain(..) {
        let age = now.duration_since(tf.mtime).unwrap_or(Duration::ZERO);
        if tf.size > policy.max_undo_file_bytes || age > policy.max_undo_age {
            if remove_regular_file_at(tf.sess_dir_fd.as_ref(), &tf.file_name) {
                report.removed_undo_turns += 1;
                report.bytes_reclaimed += tf.size;
            }
        } else {
            survivors.push(tf);
        }
    }

    survivors.sort_by(|a, b| {
        let a_is_head = protected_latest_head.is_some_and(|h| h.0 == a.sid && h.1 == a.seq);
        let b_is_head = protected_latest_head.is_some_and(|h| h.0 == b.sid && h.1 == b.seq);
        b_is_head
            .cmp(&a_is_head)
            .then_with(|| b.mtime.cmp(&a.mtime))
            .then_with(|| b.seq.cmp(&a.seq))
    });
    for tf in survivors.drain(policy.max_undo_turns_per_session.min(survivors.len())..) {
        if remove_regular_file_at(tf.sess_dir_fd.as_ref(), &tf.file_name) {
            report.removed_undo_turns += 1;
            report.bytes_reclaimed += tf.size;
        }
    }
    kept_turns.extend(survivors);
}

fn enforce_global_undo_budget(
    workspaces: &mut [WorkspaceUndoState],
    mut total_bytes: u64,
    policy: &GcPolicy,
    now: SystemTime,
    report: &mut GcReport,
) {
    let mut all_evictable: Vec<(usize, bool, UndoTurnFile)> = Vec::new();
    for (ws_idx, ws) in workspaces.iter().enumerate() {
        let head = ws.latest_chain.first().map(|e| (&e.session_id, e.seq));
        for tf in &ws.kept_turns {
            let is_head = head.is_some_and(|(sid, seq)| sid == &tf.sid && seq == tf.seq);
            all_evictable.push((ws_idx, is_head, tf.clone()));
        }
    }
    all_evictable.sort_by(|a, b| {
        a.1.cmp(&b.1)
            .then_with(|| a.2.mtime.cmp(&b.2.mtime))
            .then_with(|| a.2.seq.cmp(&b.2.seq))
    });

    for (ws_idx, _is_head, tf) in all_evictable {
        if total_bytes <= policy.max_undo_total_bytes {
            break;
        }
        if remove_regular_file_at(tf.sess_dir_fd.as_ref(), &tf.file_name) {
            report.removed_undo_turns += 1;
            report.bytes_reclaimed += tf.size;
            total_bytes = total_bytes.saturating_sub(tf.size);
            workspaces[ws_idx]
                .kept_turns
                .retain(|k| k.full_path != tf.full_path);
            let reclaimed_objs =
                sweep_workspace_objects(&mut workspaces[ws_idx], policy, now, report);
            total_bytes = total_bytes.saturating_sub(reclaimed_objs);
        }
    }

    if total_bytes <= policy.max_undo_total_bytes {
        return;
    }

    // Evict oldest unreferenced objects past grace window if still over global budget.
    for ws in workspaces {
        if total_bytes <= policy.max_undo_total_bytes {
            break;
        }
        if ws.wal_refs.is_none() {
            continue;
        }
        let Some(ref objects_fd) = ws.objects_dir_fd else {
            continue;
        };
        let refs = collect_ws_refs(ws);
        let mut objs = collect_regular_entries_at(objects_fd, &ws.objects_dir_path);
        objs.sort_by_key(|a| a.mtime);
        for obj in objs {
            if total_bytes <= policy.max_undo_total_bytes {
                break;
            }
            if refs.contains(&obj.name) {
                continue;
            }
            let age = now.duration_since(obj.mtime).unwrap_or(Duration::ZERO);
            if age > policy.blob_grace_window && remove_regular_file_at(objects_fd, &obj.name) {
                report.removed_undo_objects += 1;
                report.bytes_reclaimed += obj.size;
                total_bytes = total_bytes.saturating_sub(obj.size);
            }
        }
    }
}

fn sweep_workspace_objects(
    ws: &mut WorkspaceUndoState,
    policy: &GcPolicy,
    now: SystemTime,
    report: &mut GcReport,
) -> u64 {
    let Some(ref objects_fd) = ws.objects_dir_fd else {
        return 0;
    };
    let refs = collect_ws_refs(ws);
    let mut reclaimed = 0u64;
    for obj in collect_regular_entries_at(objects_fd, &ws.objects_dir_path) {
        if ws.locked_refs.contains(&obj.name)
            || ws.wal_refs.as_ref().is_some_and(|r| r.contains(&obj.name))
        {
            continue;
        }
        let age = now.duration_since(obj.mtime).unwrap_or(Duration::ZERO);
        let in_grace = age <= policy.blob_grace_window;
        let is_referenced = refs.contains(&obj.name);

        if is_referenced && obj.size <= policy.max_undo_file_bytes {
            continue;
        }
        if in_grace {
            if !is_referenced {
                ws.grace_objects.insert(obj.name);
            }
            continue;
        }
        if ws.wal_refs.is_none() {
            continue;
        }
        if (!is_referenced || obj.size > policy.max_undo_file_bytes)
            && remove_regular_file_at(objects_fd, &obj.name)
        {
            report.removed_undo_objects += 1;
            report.bytes_reclaimed += obj.size;
            reclaimed = reclaimed.saturating_add(obj.size);
        }
    }
    reclaimed
}

fn collect_ws_refs(ws: &WorkspaceUndoState) -> BTreeSet<String> {
    let mut refs = ws.wal_refs.clone().unwrap_or_default();
    refs.extend(ws.locked_refs.iter().cloned());
    for tf in &ws.kept_turns {
        refs.extend(collect_json_refs_at(
            tf.sess_dir_fd.as_ref(),
            &tf.file_name,
            &tf.full_path,
            DEFAULT_MAX_UNDO_FILE_BYTES as usize,
        ));
    }
    refs
}

fn collect_json_refs_at(
    dir_fd: &impl AsFd,
    leaf: &str,
    path: &Path,
    max_bytes: usize,
) -> BTreeSet<String> {
    let mut refs = BTreeSet::new();
    let Ok(fd) = openat(
        dir_fd,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return refs;
    };
    if verify_file_mode(&fd, path, false).is_err() {
        return refs;
    }
    let Ok(bytes) = read_fd_bounded(&fd, path, max_bytes) else {
        return refs;
    };
    let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
        return refs;
    };
    collect_strings_from_json(&val, &mut refs);
    refs
}

fn collect_strings_from_json(val: &Value, out: &mut BTreeSet<String>) {
    match val {
        Value::String(s) => {
            if !s.is_empty() {
                out.insert(s.clone());
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_strings_from_json(item, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_strings_from_json(v, out);
            }
        }
        _ => {}
    }
}

struct CacheVictim {
    parent_fd: Arc<OwnedFd>,
    _ws_lock: Option<Arc<super::StoreLock>>,
    name: String,
    full_path: PathBuf,
    is_dir: bool,
    is_shadow_entry: bool,
    size: u64,
    mtime: SystemTime,
}

fn sweep_cache_lru(cache_dir: &Path, policy: &GcPolicy, report: &mut GcReport) -> StoreResult<()> {
    let Some(cache_fd) = open_existing_dir_checked(cache_dir, false)? else {
        return Ok(());
    };
    let mut total_cache_bytes = dir_total_bytes_at(&cache_fd, cache_dir);
    if total_cache_bytes <= policy.max_cache_bytes {
        return Ok(());
    }

    let cache_fd = Arc::new(cache_fd);
    let mut victims = Vec::new();
    let mut ws_locks: Vec<Arc<super::StoreLock>> = Vec::new();
    let shadows_path = cache_dir.join("shadows");
    if let Some(shadows_fd) = open_dir_at_nofollow(cache_fd.as_ref(), "shadows", &shadows_path)? {
        let shadows_fd = Arc::new(shadows_fd);
        for ws_name in read_dir_names(shadows_fd.as_ref(), &shadows_path)? {
            if ws_name == "LOCK" || ws_name.ends_with(".lock") {
                continue;
            }
            let ws_path = shadows_path.join(&ws_name);
            let Ok(ws_st) = statat(shadows_fd.as_ref(), &ws_name, AtFlags::SYMLINK_NOFOLLOW) else {
                continue;
            };
            match FileType::from_raw_mode(ws_st.st_mode as _) {
                FileType::Directory => {
                    let Some(ws_fd) =
                        open_dir_at_nofollow(shadows_fd.as_ref(), &ws_name, &ws_path)?
                    else {
                        continue;
                    };
                    let ws_lock = match probe_and_lock_at(&ws_fd, "LOCK") {
                        LockProbe::ContendedOrUnsafe => continue,
                        LockProbe::Acquired(fd) => {
                            let arc_fd = Arc::new(fd);
                            ws_locks.push(Arc::clone(&arc_fd));
                            Some(arc_fd)
                        }
                        LockProbe::Missing => None,
                    };
                    let ws_fd = Arc::new(ws_fd);
                    for s_name in read_dir_names(ws_fd.as_ref(), &ws_path)? {
                        if s_name == "LOCK" || s_name.ends_with(".lock") {
                            continue;
                        }
                        let s_path = ws_path.join(&s_name);
                        if has_active_shadow_lock_at(ws_fd.as_ref(), &s_name, &s_path) {
                            continue;
                        }
                        if let Some(victim) =
                            inspect_cache_victim_at(&ws_fd, ws_lock.clone(), &s_name, &s_path, true)
                        {
                            victims.push(victim);
                        }
                    }
                }
                FileType::RegularFile => {
                    if let Some(victim) =
                        inspect_cache_victim_at(&shadows_fd, None, &ws_name, &ws_path, false)
                    {
                        victims.push(victim);
                    }
                }
                _ => {}
            }
        }
    }

    // Also include extra disposable cache files (preserving CACHEDIR.TAG, lockfiles, and sqlite DBs).
    for name in read_dir_names(cache_fd.as_ref(), cache_dir)? {
        if name == "CACHEDIR.TAG"
            || name == "shadows"
            || name == "LOCK"
            || name.ends_with(".lock")
            || name.starts_with("sessions.sqlite")
        {
            continue;
        }
        let full_path = cache_dir.join(&name);
        if let Some(victim) = inspect_cache_victim_at(&cache_fd, None, &name, &full_path, false) {
            victims.push(victim);
        }
    }

    victims.sort_by_key(|a| a.mtime);
    for victim in victims {
        if total_cache_bytes <= policy.max_cache_bytes {
            break;
        }
        let (sidecar_name, sidecar_lock_fd, _sub_lock_fd) = if victim.is_shadow_entry {
            let sub_lock_fd = if victim.is_dir {
                let Ok(Some(sub_fd)) = open_dir_at_nofollow(
                    victim.parent_fd.as_ref(),
                    &victim.name,
                    &victim.full_path,
                ) else {
                    continue;
                };
                match probe_and_lock_at(&sub_fd, "LOCK") {
                    LockProbe::ContendedOrUnsafe => continue,
                    LockProbe::Acquired(fd) => Some(fd),
                    LockProbe::Missing => None,
                }
            } else {
                None
            };
            let sidecar = shadow_lease_name(victim.parent_fd.as_ref(), &victim.name);
            let lock_fd = match probe_and_lock_at(victim.parent_fd.as_ref(), &sidecar) {
                LockProbe::ContendedOrUnsafe => continue,
                LockProbe::Acquired(fd) => Some(fd),
                LockProbe::Missing => None,
            };
            (Some(sidecar), lock_fd, sub_lock_fd)
        } else {
            (None, None, None)
        };

        let removed = if victim.is_dir {
            remove_dir_recursive_at(victim.parent_fd.as_ref(), &victim.name, &victim.full_path)
        } else {
            remove_regular_file_at(victim.parent_fd.as_ref(), &victim.name)
        };
        if removed {
            if let (Some(sidecar), Some(lock_fd)) = (sidecar_name, sidecar_lock_fd) {
                let _ = unlinkat(victim.parent_fd.as_ref(), &sidecar, AtFlags::empty());
                drop(lock_fd);
            }
            report.removed_cache_entries += 1;
            report.bytes_reclaimed += victim.size;
            total_cache_bytes = total_cache_bytes.saturating_sub(victim.size);
        }
        drop(_sub_lock_fd);
    }

    drop(ws_locks);
    Ok(())
}

/// Workspace adapters name leases through Lenrek. Older entries used `<name>.lock`.
fn shadow_lease_name(ws_fd: &impl AsFd, shadow_name: &str) -> String {
    let lease = lenrek::fs::lease_file_name(shadow_name);
    match statat(ws_fd, &lease, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => format!("{shadow_name}.lock"),
        _ => lease,
    }
}

fn has_active_shadow_lock_at(ws_fd: &impl AsFd, shadow_name: &str, shadow_path: &Path) -> bool {
    if let Ok(Some(sub_fd)) = open_dir_at_nofollow(ws_fd, shadow_name, shadow_path)
        && matches!(
            probe_and_lock_at(&sub_fd, "LOCK"),
            LockProbe::ContendedOrUnsafe
        )
    {
        return true;
    }
    let sidecar = shadow_lease_name(ws_fd, shadow_name);
    matches!(
        probe_and_lock_at(ws_fd, &sidecar),
        LockProbe::ContendedOrUnsafe
    )
}

fn inspect_cache_victim_at(
    parent_fd: &Arc<OwnedFd>,
    ws_lock: Option<Arc<super::StoreLock>>,
    name: &str,
    full_path: &Path,
    is_shadow_entry: bool,
) -> Option<CacheVictim> {
    let st = statat(parent_fd.as_ref(), name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
    let ft = FileType::from_raw_mode(st.st_mode as _);
    if ft == FileType::Symlink {
        return None;
    }
    let is_dir = ft == FileType::Directory;
    let size = if is_dir {
        let sub_fd = open_dir_at_nofollow(parent_fd.as_ref(), name, full_path).ok()??;
        dir_total_bytes_at(&sub_fd, full_path)
    } else if ft == FileType::RegularFile {
        u64::try_from(st.st_size).unwrap_or(0)
    } else {
        return None;
    };
    Some(CacheVictim {
        parent_fd: Arc::clone(parent_fd),
        _ws_lock: ws_lock,
        name: name.to_string(),
        full_path: full_path.to_path_buf(),
        is_dir,
        is_shadow_entry,
        size,
        mtime: stat_mtime(&st),
    })
}

fn sweep_old_sessions(
    sessions_dir: &Path,
    max_age: Duration,
    now: SystemTime,
    active_sessions: &HashSet<String>,
    report: &mut GcReport,
) -> StoreResult<()> {
    let Some(sessions_fd) = open_existing_dir_0700(sessions_dir)? else {
        return Ok(());
    };
    for name in read_dir_names(&sessions_fd, sessions_dir)? {
        let Some(sid) = name.strip_suffix(".jsonl") else {
            continue;
        };
        if sid.is_empty() || active_sessions.contains(sid) {
            continue;
        }
        let Ok(st) = statat(&sessions_fd, &name, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        if FileType::from_raw_mode(st.st_mode as _) != FileType::RegularFile
            || st.st_uid != getuid().as_raw()
        {
            continue;
        }
        let age = now
            .duration_since(stat_mtime(&st))
            .unwrap_or(Duration::ZERO);
        if age <= max_age {
            continue;
        }
        let lock_name = format!("{sid}.lock");
        let lock_guard = match probe_and_lock_at(&sessions_fd, &lock_name) {
            LockProbe::ContendedOrUnsafe => {
                report.skipped_locked_sessions += 1;
                continue;
            }
            LockProbe::Acquired(fd) => fd,
            LockProbe::Missing => {
                let lock_path = sessions_dir.join(&lock_name);
                let fd = match open_secure_file_0600(
                    &sessions_fd,
                    &lock_name,
                    &lock_path,
                    OFlags::RDWR | OFlags::CREATE | OFlags::NONBLOCK,
                ) {
                    Ok(fd) => fd,
                    Err(
                        StoreError::InvalidFileType { .. } | StoreError::PermissionError { .. },
                    ) => {
                        report.skipped_locked_sessions += 1;
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
                    Ok(()) => super::StoreLock(fd),
                    Err(Errno::WOULDBLOCK) => {
                        report.skipped_locked_sessions += 1;
                        continue;
                    }
                    Err(e) => return Err(io_err(Some(&lock_path), e)),
                }
            }
        };

        let Ok(locked_st) = statat(&sessions_fd, &name, AtFlags::SYMLINK_NOFOLLOW) else {
            let _ = unlinkat(&sessions_fd, &lock_name, AtFlags::empty());
            drop(lock_guard);
            continue;
        };
        if FileType::from_raw_mode(locked_st.st_mode as _) != FileType::RegularFile
            || locked_st.st_uid != getuid().as_raw()
        {
            drop(lock_guard);
            continue;
        }
        let locked_age = now
            .duration_since(stat_mtime(&locked_st))
            .unwrap_or(Duration::ZERO);
        if locked_age <= max_age {
            drop(lock_guard);
            continue;
        }

        if remove_regular_file_at(&sessions_fd, &name) {
            report.removed_sessions += 1;
            report.bytes_reclaimed += u64::try_from(locked_st.st_size).unwrap_or(0);
            let _ = unlinkat(&sessions_fd, &lock_name, AtFlags::empty());
        }
        drop(lock_guard);
    }
    Ok(())
}

fn write_gc_stamp(paths: &StorePaths, report: &GcReport) -> StoreResult<()> {
    let state_fd = ensure_secure_dir_0700(&paths.state_dir)?;
    let stamp_path = paths.gc_stamp_path();
    let payload = serde_json::json!({
        "ts": super::jsonl::now_rfc3339_utc(),
        "removed_undo_turns": report.removed_undo_turns,
        "removed_undo_objects": report.removed_undo_objects,
        "preserved_grace_objects": report.preserved_grace_objects,
        "removed_cache_entries": report.removed_cache_entries,
        "removed_sessions": report.removed_sessions,
        "bytes_reclaimed": report.bytes_reclaimed,
    });
    let mut bytes = serde_json::to_vec(&payload).map_err(|e| super::StoreError::Io {
        path: Some(stamp_path),
        detail: e.to_string(),
    })?;
    bytes.push(b'\n');

    write_atomic_0600(&state_fd, &paths.state_dir, "gc.stamp", ".gc.stamp", &bytes)
}

fn dir_total_bytes_at(dir_fd: &impl AsFd, dir_path: &Path) -> u64 {
    let Ok(names) = read_dir_names(dir_fd, dir_path) else {
        return 0;
    };
    let mut total = 0u64;
    for name in names {
        let Ok(st) = statat(dir_fd, &name, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        match FileType::from_raw_mode(st.st_mode as _) {
            FileType::RegularFile => {
                total = total.saturating_add(u64::try_from(st.st_size).unwrap_or(0));
            }
            FileType::Directory => {
                let sub_path = dir_path.join(&name);
                if let Ok(Some(sub_fd)) = open_dir_at_nofollow(dir_fd, &name, &sub_path) {
                    total = total.saturating_add(dir_total_bytes_at(&sub_fd, &sub_path));
                }
            }
            _ => {}
        }
    }
    total
}

fn remove_regular_file_at(dir_fd: &impl AsFd, leaf: &str) -> bool {
    let Ok(st) = statat(dir_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) else {
        return false;
    };
    if FileType::from_raw_mode(st.st_mode as _) != FileType::RegularFile
        || st.st_uid != getuid().as_raw()
    {
        return false;
    }
    unlinkat(dir_fd, leaf, AtFlags::empty()).is_ok()
}

fn remove_dir_recursive_at(parent_fd: &impl AsFd, leaf: &str, full_path: &Path) -> bool {
    let Ok(Some(dir_fd)) = open_dir_at_nofollow(parent_fd, leaf, full_path) else {
        return false;
    };
    let Ok(names) = read_dir_names(&dir_fd, full_path) else {
        return false;
    };
    for name in names {
        let Ok(st) = statat(&dir_fd, &name, AtFlags::SYMLINK_NOFOLLOW) else {
            return false;
        };
        if FileType::from_raw_mode(st.st_mode as _) == FileType::Directory {
            if !remove_dir_recursive_at(&dir_fd, &name, &full_path.join(&name)) {
                return false;
            }
        } else if unlinkat(&dir_fd, &name, AtFlags::empty()).is_err() {
            return false;
        }
    }
    drop(dir_fd);
    unlinkat(parent_fd, leaf, AtFlags::REMOVEDIR).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::jsonl::SessionMeta;
    use crate::store::{SessionStore, StorePaths, XdgJsonlStore};
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, SystemTime};
    use tempfile::TempDir;

    fn set_mtime(path: &std::path::Path, when: SystemTime) {
        let meta = std::fs::symlink_metadata(path).unwrap();
        let f = if meta.file_type().is_dir() {
            std::fs::File::open(path).unwrap()
        } else {
            std::fs::OpenOptions::new().write(true).open(path).unwrap()
        };
        f.set_modified(when).unwrap();
    }

    #[test]
    fn default_gc_policy_matches_law_and_spec_caps() {
        let p = GcPolicy::default();
        assert_eq!(p.max_undo_file_bytes, 16 * 1024 * 1024);
        assert_eq!(p.max_undo_turns_per_session, 20);
        assert_eq!(p.max_undo_age, Duration::from_secs(14 * 86_400));
        assert_eq!(p.max_undo_total_bytes, 512 * 1024 * 1024);
        assert_eq!(p.max_cache_bytes, 4 * 1024 * 1024 * 1024);
        assert_eq!(p.blob_grace_window, Duration::from_secs(600));
        assert_eq!(p.sessions_older_than, None);
    }

    #[test]
    fn gc_enforces_undo_caps_grace_window_cache_lru_and_never_auto_deletes_sessions() {
        let tmp = TempDir::new().unwrap();
        let paths = StorePaths::new(
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("state"),
        );
        let store = XdgJsonlStore::new(paths.clone());

        let h_old = store
            .create_session(SessionMeta {
                workspace_root: None,
                model: None,
                system_prompt: "sys".to_string(),
                forked_from: None,
            })
            .unwrap();
        let old_sid = h_old.session_id().to_string();
        drop(h_old);

        let now = SystemTime::now();
        let old_time = now - Duration::from_secs(30 * 86_400);
        let old_jsonl = paths.sessions_dir().join(format!("{old_sid}.jsonl"));
        set_mtime(&old_jsonl, old_time);

        let h_locked = store
            .create_session(SessionMeta {
                workspace_root: None,
                model: None,
                system_prompt: "sys".to_string(),
                forked_from: None,
            })
            .unwrap();
        let locked_sid = h_locked.session_id().to_string();

        let ws_undo = paths.undo_dir().join("ws1");
        let objects_dir = ws_undo.join("objects");
        let turns_old_dir = ws_undo.join("turns").join(&old_sid);
        let turns_locked_dir = ws_undo.join("turns").join(&locked_sid);
        std::fs::create_dir_all(&objects_dir).unwrap();
        std::fs::create_dir_all(&turns_old_dir).unwrap();
        std::fs::create_dir_all(&turns_locked_dir).unwrap();

        let locked_blob = objects_dir.join("locked_blob_sha");
        std::fs::write(&locked_blob, vec![b'L'; 128]).unwrap();
        set_mtime(&locked_blob, old_time);
        let locked_turn = turns_locked_dir.join("1.json");
        std::fs::write(&locked_turn, r#"{"objects":["locked_blob_sha"]}"#).unwrap();
        set_mtime(&locked_turn, old_time);

        let kept_blob = objects_dir.join("kept_blob_sha");
        std::fs::write(&kept_blob, vec![b'K'; 32]).unwrap();
        let t1 = turns_old_dir.join("1.json");
        let t2 = turns_old_dir.join("2.json");
        let t3_oversized = turns_old_dir.join("3.json");
        std::fs::write(&t1, r#"{"objects":[]}"#).unwrap();
        set_mtime(&t1, now - Duration::from_secs(120));
        std::fs::write(&t2, r#"{"objects":["kept_blob_sha"]}"#).unwrap();
        set_mtime(&t2, now - Duration::from_secs(60));
        std::fs::write(
            &t3_oversized,
            format!("{{\"pad\":\"{}\"}}", "x".repeat(200)),
        )
        .unwrap();
        set_mtime(&t3_oversized, now - Duration::from_secs(30));

        let fresh_unreferenced = objects_dir.join("fresh_unreferenced_sha");
        std::fs::write(&fresh_unreferenced, vec![b'F'; 64]).unwrap();
        set_mtime(&fresh_unreferenced, now - Duration::from_secs(120));

        let stale_unreferenced = objects_dir.join("stale_unreferenced_sha");
        std::fs::write(&stale_unreferenced, vec![b'S'; 64]).unwrap();
        set_mtime(&stale_unreferenced, now - Duration::from_secs(900));

        let shadow_ws = paths.shadows_dir().join("ws1");
        let shadow_old = shadow_ws.join("s-old");
        let shadow_new = shadow_ws.join("s-new");
        std::fs::create_dir_all(&shadow_old).unwrap();
        std::fs::create_dir_all(&shadow_new).unwrap();
        let sf_old = shadow_old.join("data.bin");
        let sf_new = shadow_new.join("data.bin");
        std::fs::write(&sf_old, vec![b'1'; 256]).unwrap();
        std::fs::write(&sf_new, vec![b'2'; 256]).unwrap();
        set_mtime(&sf_old, now - Duration::from_secs(300));
        set_mtime(&shadow_old, now - Duration::from_secs(300));
        set_mtime(&sf_new, now - Duration::from_secs(10));
        set_mtime(&shadow_new, now - Duration::from_secs(10));

        let policy = GcPolicy {
            max_undo_file_bytes: 100,
            max_undo_turns_per_session: 2,
            max_undo_age: Duration::from_secs(14 * 86_400),
            max_undo_total_bytes: 512 * 1024 * 1024,
            max_cache_bytes: 500,
            blob_grace_window: Duration::from_secs(600),
            sessions_older_than: None,
        };

        let report = run_gc_at(&paths, &policy, now).expect("gc should succeed");
        assert!(!report.skipped_contended);
        assert!(report.skipped_locked_sessions >= 1);
        assert!(
            old_jsonl.exists(),
            "sessions MUST never auto-delete when sessions_older_than is None"
        );
        assert!(
            locked_turn.exists(),
            "active locked session undo must be skipped"
        );
        assert!(
            locked_blob.exists(),
            "active locked session blob must be kept"
        );
        assert!(
            !t3_oversized.exists(),
            "oversized turn > max_undo_file_bytes must be removed"
        );
        assert!(kept_blob.exists(), "referenced blob must be kept");
        assert!(
            fresh_unreferenced.exists(),
            "blob within 10-min grace window must survive"
        );
        assert!(
            !stale_unreferenced.exists(),
            "stale unreferenced blob must be swept"
        );
        assert!(
            !shadow_old.exists(),
            "oldest cache shadow must be LRU-evicted"
        );
        assert!(
            shadow_new.exists(),
            "newest cache shadow fitting under cap must remain"
        );
        assert_eq!(
            std::fs::metadata(paths.gc_stamp_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let mut prune_policy = policy;
        prune_policy.sessions_older_than = Some(Duration::from_secs(10 * 86_400));
        let report2 = run_gc_at(&paths, &prune_policy, now).unwrap();
        assert_eq!(report2.removed_sessions, 1);
        assert!(!old_jsonl.exists());
        assert!(
            paths
                .sessions_dir()
                .join(format!("{locked_sid}.jsonl"))
                .exists()
        );

        drop(h_locked);
    }

    #[test]
    fn gc_enforces_global_max_undo_total_bytes_cap() {
        let tmp = TempDir::new().unwrap();
        let paths = StorePaths::new(
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("state"),
        );
        let now = SystemTime::now();
        let ws_undo = paths.undo_dir().join("ws1");
        let objects_dir = ws_undo.join("objects");
        let turns_dir = ws_undo.join("turns").join("s1");
        std::fs::create_dir_all(&objects_dir).unwrap();
        std::fs::create_dir_all(&turns_dir).unwrap();

        let b1 = objects_dir.join("blob1");
        let b2 = objects_dir.join("blob2");
        std::fs::write(&b1, vec![b'A'; 400]).unwrap();
        std::fs::write(&b2, vec![b'B'; 400]).unwrap();
        set_mtime(&b1, now - Duration::from_secs(1200));
        set_mtime(&b2, now - Duration::from_secs(1200));

        let t1 = turns_dir.join("1.json");
        let t2 = turns_dir.join("2.json");
        std::fs::write(&t1, r#"{"objects":["blob1"]}"#).unwrap();
        std::fs::write(&t2, r#"{"objects":["blob2"]}"#).unwrap();
        set_mtime(&t1, now - Duration::from_secs(200));
        set_mtime(&t2, now - Duration::from_secs(100));

        let policy = GcPolicy {
            max_undo_file_bytes: 1024,
            max_undo_turns_per_session: 20,
            max_undo_age: Duration::from_secs(14 * 86_400),
            max_undo_total_bytes: 450,
            max_cache_bytes: 1024 * 1024,
            blob_grace_window: Duration::from_secs(600),
            sessions_older_than: None,
        };
        let report = run_gc_at(&paths, &policy, now).unwrap();
        assert!(report.removed_undo_turns >= 1);
        assert!(report.removed_undo_objects >= 1);
        assert!(
            !b1.exists(),
            "oldest undo turn + blob must be evicted to fit total cap"
        );
        assert!(
            b2.exists(),
            "newest undo turn + blob fitting under cap should remain"
        );
    }

    #[test]
    fn gc_returns_cleanly_when_gc_lock_is_contended() {
        let tmp = TempDir::new().unwrap();
        let paths = StorePaths::new(
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("state"),
        );
        let held = try_acquire_gc_lock(&paths)
            .unwrap()
            .expect("first gc lock succeeds");
        let report = run_gc(&paths, &GcPolicy::default()).expect("contended gc must return Ok");
        assert!(report.skipped_contended);
        let inherited = rustix::io::fcntl_dupfd_cloexec(&held._fd.0, 0).unwrap();
        drop(held);
        assert!(try_acquire_gc_lock(&paths).unwrap().is_some());
        drop(inherited);
    }

    #[test]
    fn gc_enforces_max_age_and_preserves_actively_locked_cache_shadows() {
        let tmp = TempDir::new().unwrap();
        let paths = StorePaths::new(
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("state"),
        );
        let now = SystemTime::now();

        // Turn older than 14d max_undo_age must be removed even when turns <= 20
        let turns_dir = paths.undo_dir().join("ws1").join("turns").join("s1");
        std::fs::create_dir_all(&turns_dir).unwrap();
        let old_turn = turns_dir.join("1.json");
        let fresh_turn = turns_dir.join("2.json");
        std::fs::write(&old_turn, "{}").unwrap();
        std::fs::write(&fresh_turn, "{}").unwrap();
        set_mtime(&old_turn, now - Duration::from_secs(15 * 86_400));
        set_mtime(&fresh_turn, now - Duration::from_secs(60));

        // Shadow with active flock LOCK must never be evicted even when oldest and over cache cap
        let shadow_ws = paths.shadows_dir().join("ws1");
        let locked_shadow = shadow_ws.join("locked-shadow");
        let unlocked_shadow = shadow_ws.join("unlocked-shadow");
        std::fs::create_dir_all(&locked_shadow).unwrap();
        std::fs::create_dir_all(&unlocked_shadow).unwrap();
        std::fs::write(locked_shadow.join("payload.bin"), vec![b'X'; 300]).unwrap();
        std::fs::write(unlocked_shadow.join("payload.bin"), vec![b'Y'; 300]).unwrap();
        let lock_path = locked_shadow.join("LOCK");
        let lock_fd = rustix::fs::open(
            &lock_path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .unwrap();
        flock(&lock_fd, FlockOperation::NonBlockingLockExclusive).unwrap();
        set_mtime(&locked_shadow, now - Duration::from_secs(600));
        set_mtime(&unlocked_shadow, now - Duration::from_secs(300));

        let policy = GcPolicy {
            max_cache_bytes: 350,
            ..GcPolicy::default()
        };
        let report = run_gc_at(&paths, &policy, now).unwrap();
        assert_eq!(report.removed_undo_turns, 1);
        assert!(!old_turn.exists());
        assert!(fresh_turn.exists());
        assert!(
            locked_shadow.exists(),
            "actively locked shadow must not be evicted"
        );
        assert!(
            !unlocked_shadow.exists(),
            "unlocked shadow over cache cap must be evicted"
        );
    }

    #[test]
    fn gc_never_traverses_or_deletes_symlinked_undo_or_shadow_dirs() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let paths = StorePaths::new(
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("state"),
        );
        let now = SystemTime::now();

        let outside_undo = tmp.path().join("outside_undo");
        let outside_shadow = tmp.path().join("outside_shadow");
        std::fs::create_dir_all(&outside_undo).unwrap();
        std::fs::create_dir_all(&outside_shadow).unwrap();
        let outside_undo_file = outside_undo.join("precious.txt");
        let outside_shadow_file = outside_shadow.join("precious.txt");
        std::fs::write(&outside_undo_file, "keep-undo").unwrap();
        std::fs::write(&outside_shadow_file, "keep-shadow").unwrap();
        set_mtime(&outside_shadow_file, now - Duration::from_secs(900));
        set_mtime(&outside_shadow, now - Duration::from_secs(900));

        std::fs::create_dir_all(paths.undo_dir()).unwrap();
        std::fs::create_dir_all(paths.shadows_dir()).unwrap();
        symlink(&outside_undo, paths.undo_dir().join("sym_ws")).unwrap();
        symlink(&outside_shadow, paths.shadows_dir().join("sym_ws")).unwrap();

        let real_shadow = paths.shadows_dir().join("ws1").join("old-shadow");
        std::fs::create_dir_all(&real_shadow).unwrap();
        std::fs::write(real_shadow.join("data.bin"), vec![b'Z'; 256]).unwrap();

        let policy = GcPolicy {
            max_cache_bytes: 10,
            ..GcPolicy::default()
        };
        run_gc_at(&paths, &policy, now).unwrap();

        assert_eq!(
            std::fs::read_to_string(&outside_undo_file).unwrap(),
            "keep-undo"
        );
        assert_eq!(
            std::fs::read_to_string(&outside_shadow_file).unwrap(),
            "keep-shadow"
        );
        assert!(
            !real_shadow.exists(),
            "real unlocked shadow should still be evicted"
        );
    }

    #[test]
    fn gc_preserves_shadow_lock_sidecar_under_lru_and_probes_0400_locks() {
        let tmp = TempDir::new().unwrap();
        let paths = StorePaths::new(
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("state"),
        );
        let now = SystemTime::now();
        let old_time = now - Duration::from_secs(30 * 86_400);

        // Old session with 0400 lockfile held via flock -> must be detected as contended
        let store = XdgJsonlStore::new(paths.clone());
        let h = store
            .create_session(SessionMeta {
                workspace_root: None,
                model: None,
                system_prompt: "sys".to_string(),
                forked_from: None,
            })
            .unwrap();
        let sid = h.session_id().to_string();
        drop(h);
        let sess_jsonl = paths.sessions_dir().join(format!("{sid}.jsonl"));
        set_mtime(&sess_jsonl, old_time);
        let sess_lock = paths.sessions_dir().join(format!("{sid}.lock"));
        std::fs::set_permissions(&sess_lock, std::fs::Permissions::from_mode(0o400)).unwrap();
        let sess_lock_fd = rustix::fs::open(
            &sess_lock,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        flock(&sess_lock_fd, FlockOperation::NonBlockingLockExclusive).unwrap();

        // Shadow with 0400 sidecar .lock held via flock -> neither shadow nor .lock may be deleted
        let shadow_ws = paths.shadows_dir().join("ws1");
        let locked_shadow = shadow_ws.join("locked-sidecar");
        let unlocked_shadow = shadow_ws.join("unlocked-sidecar");
        std::fs::create_dir_all(&locked_shadow).unwrap();
        std::fs::create_dir_all(&unlocked_shadow).unwrap();
        std::fs::write(locked_shadow.join("payload.bin"), vec![b'A'; 300]).unwrap();
        std::fs::write(unlocked_shadow.join("payload.bin"), vec![b'B'; 300]).unwrap();

        let locked_sidecar = shadow_ws.join("locked-sidecar.lock");
        let lfd = rustix::fs::open(
            &locked_sidecar,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .unwrap();
        set_mtime(&locked_sidecar, now - Duration::from_secs(900));
        std::fs::set_permissions(&locked_sidecar, std::fs::Permissions::from_mode(0o400)).unwrap();
        flock(&lfd, FlockOperation::NonBlockingLockExclusive).unwrap();
        set_mtime(&locked_shadow, now - Duration::from_secs(600));

        let unlocked_sidecar = shadow_ws.join("unlocked-sidecar.lock");
        std::fs::write(&unlocked_sidecar, b"").unwrap();
        set_mtime(&unlocked_sidecar, now - Duration::from_secs(500));
        set_mtime(&unlocked_shadow, now - Duration::from_secs(400));

        let policy = GcPolicy {
            max_cache_bytes: 350,
            sessions_older_than: Some(Duration::from_secs(10 * 86_400)),
            ..GcPolicy::default()
        };
        let report = run_gc_at(&paths, &policy, now).unwrap();

        assert!(
            sess_jsonl.exists(),
            "session with 0400 contended lockfile must NOT be swept"
        );
        assert!(locked_shadow.exists(), "locked shadow must survive");
        assert!(
            locked_sidecar.exists(),
            "contended shadow sidecar .lock must NOT be deleted as a cache victim"
        );
        assert!(!unlocked_shadow.exists(), "unlocked shadow must be evicted");
        assert!(
            !unlocked_sidecar.exists(),
            "uncontended shadow sidecar .lock should be removed alongside evicted shadow"
        );
        assert_eq!(report.removed_sessions, 0);

        drop(lfd);
        drop(sess_lock_fd);
    }

    #[test]
    fn gc_counts_grace_objects_once_per_workspace_and_caps_oversized_json_refs() {
        let tmp = TempDir::new().unwrap();
        let paths = StorePaths::new(
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("state"),
        );
        let now = SystemTime::now();

        let ws_undo = paths.undo_dir().join("ws1");
        let objects_dir = ws_undo.join("objects");
        let turns_dir = ws_undo.join("turns").join("s1");
        std::fs::create_dir_all(&objects_dir).unwrap();
        std::fs::create_dir_all(&turns_dir).unwrap();

        // Sparse oversized wal.json > 16 MiB must be bounded-skipped without OOM
        let wal_file = std::fs::File::create(ws_undo.join("wal.json")).unwrap();
        wal_file
            .set_len(DEFAULT_MAX_UNDO_FILE_BYTES + 1024)
            .unwrap();

        // One unreferenced object in grace window
        let grace_obj = objects_dir.join("grace_blob");
        std::fs::write(&grace_obj, vec![b'G'; 64]).unwrap();
        set_mtime(&grace_obj, now - Duration::from_secs(60));

        // 3 turns that trigger global max_undo_total_bytes eviction loop across multiple turns
        for seq in 1..=3u64 {
            let p = turns_dir.join(format!("{seq}.json"));
            std::fs::write(
                &p,
                format!("{{\"seq\":{seq},\"pad\":\"{}\"}}", "a".repeat(80)),
            )
            .unwrap();
            set_mtime(&p, now - Duration::from_secs(400 - seq * 30));
        }

        let policy = GcPolicy {
            max_undo_file_bytes: 1024,
            max_undo_turns_per_session: 20,
            max_undo_age: Duration::from_secs(14 * 86_400),
            max_undo_total_bytes: 160,
            max_cache_bytes: 1024 * 1024,
            blob_grace_window: Duration::from_secs(600),
            sessions_older_than: None,
        };
        let report = run_gc_at(&paths, &policy, now).unwrap();
        assert!(report.removed_undo_turns >= 2);
        assert!(grace_obj.exists());
        assert_eq!(
            report.preserved_grace_objects, 1,
            "grace object must be counted once per workspace, not once per turn eviction iteration"
        );
    }

    #[test]
    fn probe_active_session_locks_propagates_errors_and_sweep_old_sessions_locks_missing_lockfile()
    {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let paths = StorePaths::new(
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("state"),
        );
        let now = SystemTime::now();

        // Missing sessions_dir -> Ok(empty)
        let empty = probe_active_session_locks(&paths.sessions_dir()).unwrap();
        assert!(empty.is_empty());

        // Symlinked sessions_dir -> must propagate InvalidFileType error, not swallow into empty set
        std::fs::create_dir_all(&paths.data_dir).unwrap();
        std::fs::set_permissions(&paths.data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let target_dir = tmp.path().join("sym-target");
        std::fs::create_dir_all(&target_dir).unwrap();
        symlink(&target_dir, paths.sessions_dir()).unwrap();
        let sym_err = probe_active_session_locks(&paths.sessions_dir()).unwrap_err();
        assert!(
            matches!(sym_err, crate::store::StoreError::InvalidFileType { .. }),
            "symlinked sessions_dir must fail closed, got {sym_err:?}"
        );
        let gc_sym_err = run_gc_at(&paths, &GcPolicy::default(), now).unwrap_err();
        assert!(matches!(
            gc_sym_err,
            crate::store::StoreError::InvalidFileType { .. }
        ));

        // Unsafe 0755 sessions_dir -> must propagate PermissionError
        std::fs::remove_file(paths.sessions_dir()).unwrap();
        std::fs::create_dir_all(paths.sessions_dir()).unwrap();
        std::fs::set_permissions(paths.sessions_dir(), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let perm_err = probe_active_session_locks(&paths.sessions_dir()).unwrap_err();
        assert!(matches!(
            perm_err,
            crate::store::StoreError::PermissionError { .. }
        ));

        // Harden sessions_dir to 0700 and create an old session WITHOUT a pre-existing .lock sidecar
        std::fs::set_permissions(paths.sessions_dir(), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let orphan_sid = "01J00000000000000000ORPHAN";
        let orphan_jsonl = paths.sessions_dir().join(format!("{orphan_sid}.jsonl"));
        let orphan_lock = paths.sessions_dir().join(format!("{orphan_sid}.lock"));
        std::fs::write(&orphan_jsonl, b"{\"v\":1}\n").unwrap();
        std::fs::set_permissions(&orphan_jsonl, std::fs::Permissions::from_mode(0o600)).unwrap();
        set_mtime(&orphan_jsonl, now - Duration::from_secs(30 * 86_400));
        assert!(!orphan_lock.exists());

        // Also test unlocked shadow with BOTH inner LOCK and sidecar .lock is cleanly evicted & cleaned up
        let shadow_ws = paths.shadows_dir().join("ws1");
        let evict_shadow = shadow_ws.join("evict-with-locks");
        std::fs::create_dir_all(&evict_shadow).unwrap();
        std::fs::write(evict_shadow.join("data.bin"), vec![b'E'; 300]).unwrap();
        std::fs::write(evict_shadow.join("LOCK"), b"").unwrap();
        std::fs::write(shadow_ws.join("evict-with-locks.lock"), b"").unwrap();
        set_mtime(&evict_shadow, now - Duration::from_secs(600));

        // And a contended workspace LOCK protects its shadows from sweep_cache_lru
        let locked_ws = paths.shadows_dir().join("ws-locked");
        let protected_shadow = locked_ws.join("protected");
        std::fs::create_dir_all(&protected_shadow).unwrap();
        std::fs::write(protected_shadow.join("data.bin"), vec![b'P'; 300]).unwrap();
        let ws_lock_fd = rustix::fs::open(
            locked_ws.join("LOCK"),
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .unwrap();
        flock(&ws_lock_fd, FlockOperation::NonBlockingLockExclusive).unwrap();
        set_mtime(&protected_shadow, now - Duration::from_secs(900));

        let policy = GcPolicy {
            max_cache_bytes: 100,
            sessions_older_than: Some(Duration::from_secs(10 * 86_400)),
            ..GcPolicy::default()
        };
        let report = run_gc_at(&paths, &policy, now).unwrap();
        assert_eq!(report.removed_sessions, 1);
        assert!(!orphan_jsonl.exists());
        assert!(
            !orphan_lock.exists(),
            "temporary lock acquired during sweep_old_sessions must be unlinked cleanly"
        );
        assert!(!evict_shadow.exists());
        assert!(!shadow_ws.join("evict-with-locks.lock").exists());
        assert!(protected_shadow.exists());

        drop(ws_lock_fd);
    }

    #[test]
    fn unmanaged_undo_and_gc_latest_pointer_seam() {
        use crate::workspace::{
            UnmanagedStorageRoots, UnmanagedWorkspace, Workspace, WorkspaceConfig, WorkspaceError,
        };
        use len_core::{ExecutionMode, GovernanceKind, TurnId};

        let tmp = TempDir::new().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let xdg_cache = root.join("cache");
        let xdg_data = root.join("data");
        let xdg_state = root.join("state");
        let ws_path = root.join("proj");
        std::fs::create_dir_all(&ws_path).unwrap();
        std::fs::write(ws_path.join("a.txt"), "v0\n").unwrap();

        let paths = StorePaths {
            data_dir: xdg_data.join("len"),
            state_dir: xdg_state.join("len"),
            cache_dir: xdg_cache.join("len"),
        };
        let roots = UnmanagedStorageRoots {
            xdg_cache_home: Some(xdg_cache),
            xdg_data_home: Some(xdg_data),
            home: Some(root.join("home")),
            var_tmp_root: Some(root.join("var_tmp")),
        };

        let mut cfg = WorkspaceConfig {
            execution_mode: ExecutionMode::Ask,
            unmanaged_roots: Some(roots.clone()),
            session_id: "01J00000000000000000GCSEAM".to_string(),
            ..WorkspaceConfig::default()
        };
        let mut ws = UnmanagedWorkspace::open(&ws_path, cfg.clone()).unwrap();

        // Commit 1: v0 -> v1
        assert!(
            ws.execute_tool(
                "write_file",
                r#"{"path":"a.txt","content":"v1\n"}"#,
                &crate::workspace::ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                }
            )
            .ok
        );
        let crate::workspace::StageGovernanceOutcome::ProposalStaged(p1) =
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged 1");
        };
        ws.commit_proposal(p1.proposal_id, "c1").unwrap();

        // Commit 2: v1 -> v2
        assert!(
            ws.execute_tool(
                "write_file",
                r#"{"path":"a.txt","content":"v2\n"}"#,
                &crate::workspace::ToolContext {
                    turn_id: TurnId::new(2),
                    ..Default::default()
                }
            )
            .ok
        );
        let crate::workspace::StageGovernanceOutcome::ProposalStaged(p2) =
            ws.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged 2");
        };
        ws.commit_proposal(p2.proposal_id, "c2").unwrap();

        let ws_undo_dir = paths.undo_dir().join(ws.workspace_id());
        let turn1_path = ws_undo_dir.join("turns/01J00000000000000000GCSEAM/1.json");
        let turn2_path = ws_undo_dir.join("turns/01J00000000000000000GCSEAM/2.json");
        let now = SystemTime::now();
        set_mtime(&turn1_path, now - Duration::from_secs(60));
        set_mtime(&turn2_path, now - Duration::from_secs(120));

        // Phase A: GC preserves latest.json target (turn 2) over older non-head turn (turn 1) when max_turns = 1
        let gc_keep_head = GcPolicy {
            max_undo_turns_per_session: 1,
            blob_grace_window: Duration::ZERO,
            ..GcPolicy::default()
        };
        let _ = run_gc_at(&paths, &gc_keep_head, now).unwrap();
        assert!(turn2_path.exists(), "latest.json target turn must survive");
        assert!(
            !turn1_path.exists(),
            "older non-head turn evicted by max_turns=1"
        );
        let st_rev = ws.stage_revert().unwrap();
        ws.commit_revert(&st_rev.expected_head, false).unwrap();
        assert_eq!(
            std::fs::read_to_string(ws_path.join("a.txt")).unwrap(),
            "v1\n"
        );

        // Phase B: Commit 3 (v1 -> v3), then age-evict BOTH turn 3 and ancestor turn 1 -> latest.json cleanly unlinked
        cfg.session_id = "01J00000000000000000GCSEA2".to_string();
        let mut ws2 = UnmanagedWorkspace::open(&ws_path, cfg).unwrap();
        assert!(
            ws2.execute_tool(
                "write_file",
                r#"{"path":"a.txt","content":"v3\n"}"#,
                &crate::workspace::ToolContext {
                    turn_id: TurnId::new(1),
                    ..Default::default()
                }
            )
            .ok
        );
        let crate::workspace::StageGovernanceOutcome::ProposalStaged(p3) =
            ws2.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged 3");
        };
        ws2.commit_proposal(p3.proposal_id, "c3").unwrap();
        let turn3_path = ws_undo_dir.join("turns/01J00000000000000000GCSEA2/1.json");
        set_mtime(&turn3_path, now - Duration::from_secs(600));

        let gc_evict_all = GcPolicy {
            max_undo_age: Duration::from_secs(10),
            blob_grace_window: Duration::ZERO,
            ..GcPolicy::default()
        };
        let _ = run_gc_at(&paths, &gc_evict_all, now).unwrap();
        assert!(!turn3_path.exists());
        assert!(!ws_undo_dir.join("latest.json").exists());
        assert!(matches!(
            ws2.stage_revert().unwrap_err(),
            WorkspaceError::NothingToRevert
        ));

        // Next commit after GC unlinked latest.json succeeds cleanly instead of failing permanently!
        assert!(
            ws2.execute_tool(
                "write_file",
                r#"{"path":"a.txt","content":"v4\n"}"#,
                &crate::workspace::ToolContext {
                    turn_id: TurnId::new(2),
                    ..Default::default()
                }
            )
            .ok
        );
        let crate::workspace::StageGovernanceOutcome::ProposalStaged(p4) =
            ws2.stage_governance(GovernanceKind::TurnEnd).unwrap()
        else {
            panic!("expected ProposalStaged 4");
        };
        ws2.commit_proposal(p4.proposal_id, "c4").unwrap();
        let st_rev4 = ws2.stage_revert().unwrap();
        ws2.commit_revert(&st_rev4.expected_head, false).unwrap();
        assert_eq!(
            std::fs::read_to_string(ws_path.join("a.txt")).unwrap(),
            "v3\n"
        );
    }

    #[test]
    fn gc_never_evicts_the_shadow_of_a_running_workspace() {
        use crate::workspace::{
            ToolContext, UnmanagedStorageRoots, UnmanagedWorkspace, Workspace, WorkspaceConfig,
        };

        let tmp = crate::private_tempdir();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let project = root.join("project");
        std::fs::create_dir(&project).unwrap();
        let mut ws = UnmanagedWorkspace::open(
            &project,
            WorkspaceConfig {
                unmanaged_roots: Some(UnmanagedStorageRoots {
                    xdg_cache_home: Some(root.join("cache")),
                    xdg_data_home: Some(root.join("data")),
                    home: Some(root.clone()),
                    var_tmp_root: None,
                }),
                ..WorkspaceConfig::default()
            },
        )
        .unwrap();
        let read = |ws: &mut UnmanagedWorkspace| {
            ws.execute_tool(
                "read_file",
                r#"{"path":"draft.txt"}"#,
                &ToolContext::default(),
            )
        };
        let wrote = ws.execute_tool(
            "write_file",
            r#"{"path":"draft.txt","content":"unpublished"}"#,
            &ToolContext::default(),
        );
        assert!(wrote.ok, "{}", wrote.output_for_api);

        let paths = StorePaths::new(
            root.join("data/len"),
            root.join("cache/len"),
            root.join("state/len"),
        );
        let policy = GcPolicy {
            max_cache_bytes: 0,
            ..GcPolicy::default()
        };
        run_gc(&paths, &policy).unwrap();

        let kept = read(&mut ws);
        assert!(kept.ok, "{}", kept.output_for_api);
        assert!(kept.output_for_api.contains("unpublished"));
    }

    #[test]
    fn gc_keeps_every_blob_an_interrupted_write_may_need() {
        let tmp = TempDir::new().unwrap();
        let paths = StorePaths::new(
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("state"),
        );
        let now = SystemTime::now();
        let policy = GcPolicy {
            max_undo_file_bytes: 1024,
            ..GcPolicy::default()
        };
        // An unreadable WAL proves nothing about which blobs are free.
        for (ws, wal) in [("referenced", "{\"delta\":[\"aa\"]}"), ("corrupt", "{")] {
            let ws_dir = paths.undo_dir().join(ws);
            let blob = ws_dir.join("objects/aa");
            std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
            std::fs::write(ws_dir.join("wal.json"), wal).unwrap();
            std::fs::set_permissions(
                ws_dir.join("wal.json"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            std::fs::write(&blob, vec![b'x'; 4096]).unwrap();
            set_mtime(&blob, now - Duration::from_secs(86_400));
            run_gc_at(&paths, &policy, now).unwrap();
            assert!(blob.exists(), "{ws} WAL lost its pre-image");
        }
    }
}

//! Unmanaged tier workspace adapter:
//! - Zero `.lenrek/` or `.len/` dotfiles created inside the user's workspace
//! - Disk-backed `flock`-leased shadows under `$XDG_CACHE_HOME/len/shadows/<ws_id>/`
//!   (primary fallback `$HOME/.cache/len/shadows`, verified owner+`0700` `/var/tmp` fallback,
//!   never `XDG_RUNTIME_DIR`)
//! - External lock/WAL/pre-image CAS under `$XDG_DATA_HOME/len/undo/<ws_id>/`
//!   (primary fallback `$HOME/.local/share/len/undo/<ws_id>/`, verified `/var/tmp` fallback)
//! - `statx(MNT_ID)` `EXDEV`-free atomic apply and all-or-nothing CAS-checked 1-step `/revert`

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use len_core::{
    ActorSandboxMode, ExecutionMode, GovernanceKind, ProposalId, ShadowId, TurnId, WorkspaceState,
};
use lenrek::fs::{
    BlobSource, LEASE_CREATING_HEADER, SafeDir, UnignoredPutMode, lease_file_name, lock_exclusive,
    lock_shared_existing, materialize_tree_nosync, read_dir_raw, reap_dead_leased_dirs_in,
    remove_tree_force_in, write_all_fd,
};
use lenrek::kernel::{
    BlobHasher, Delta, DeltaEntry, Entry, LawConfig, Tree, diff, invert, is_ignored,
};
use rustix::fs::{
    AtFlags, FileType, FlockOperation, Mode, OFlags, ResolveFlags, fchmod, flock, fstat, fsync,
    mkdirat, open, openat, openat2, renameat, statat, unlinkat,
};
use rustix::io::Errno;
use rustix::process::getuid;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::actor::{ActorCommandRunner, LenrekActorRunner};
use super::tools::{
    ActorRunTarget, apply_delta_safe, build_actor_command_request, build_unified_diff_preview,
    clean_denied_paths_in_shadow, compute_tree_fingerprint, confined_output_to_tool_result,
    delete_file_safe, edit_file_safe_parsed, format_delta_summary, format_shadow_diff_result,
    glob_safe, grep_safe_with_limit, list_dir_safe_with_limit, no_active_shadow_diff_result,
    parse_edit_args, parse_run_command_preflight, probe_safe_dir_file_meta,
    read_file_safe_with_limit, resolve_run_command_approval_and_timeout,
    restore_tree_from_checkpoint, select_stage_location, store_checkpoint_blobs, write_file_safe,
};
use super::{
    AmendStageOutput, CommitOutcome, ReadSet, RevertCommitOutcome, RevertStageOutput,
    StageGovernanceOutcome, StagedProposal, ToolContext, ToolResult, UnmanagedStorageRoots,
    Workspace, WorkspaceConfig, WorkspaceError, WorkspaceInspection,
    is_universally_denied_write_path, map_lenrek_error, normalize_dir_path, normalize_file_path,
    opt_str, parse_tool_args, req_str,
};
use crate::store::StoreLock;

const CACHEDIR_TAG_BODY: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by len.\n";
const UNMANAGED_STAGE_PREFIX: &str = ".len-stage";
const MAX_WAL_JSON_BYTES: usize = 16 * 1024 * 1024;
const MAX_TEMP_LEASE_ATTEMPTS: usize = 64;

static SHADOW_SEQ: AtomicU64 = AtomicU64::new(1);
static UNDO_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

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

fn validate_session_id(session_id: &str) -> Result<(), WorkspaceError> {
    if session_id.is_empty()
        || session_id == "."
        || session_id == ".."
        || session_id.contains('/')
        || session_id.contains('\\')
        || session_id.contains('\0')
    {
        return Err(WorkspaceError::InvalidPath(format!(
            "invalid session_id `{session_id}`"
        )));
    }
    Ok(())
}

#[must_use]
pub fn workspace_id_for_root(canon_root: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canon_root.as_os_str().as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    hex[..32].to_string()
}

fn valid_abs_dir_value(raw: Option<OsString>) -> Option<PathBuf> {
    let val = raw?;
    let bytes = val.as_bytes();
    if bytes.is_empty() || bytes.contains(&b'\0') {
        return None;
    }
    let path = PathBuf::from(val);
    if !path.is_absolute() {
        return None;
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    Some(path)
}

fn resolve_env_path(
    env_name: &str,
    roots: Option<&UnmanagedStorageRoots>,
    pick: impl FnOnce(&UnmanagedStorageRoots) -> Option<&Path>,
) -> Option<PathBuf> {
    match roots {
        Some(r) => valid_abs_dir_value(pick(r).map(|p| p.as_os_str().to_os_string())),
        None => valid_abs_dir_value(std::env::var_os(env_name)),
    }
}

/// Verify `/var/tmp/len-<uid>` (or custom `var_tmp_root`) is a directory owned by `getuid()` with
/// exact `0700` mode and `O_NOFOLLOW`, creating it `0700` if absent and failing closed on mismatch.
fn open_verified_var_tmp_len_dir(
    var_tmp_root: Option<&Path>,
) -> Result<(SafeDir, PathBuf), WorkspaceError> {
    let base = var_tmp_root
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/var/tmp"));
    let base_fd = open(
        &base,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| WorkspaceError::UnsafeDirectory(format!("open `{}`: {e}", base.display())))?;

    let uid = getuid().as_raw();
    let dir_name = format!("len-{uid}");
    match mkdirat(&base_fd, &dir_name, Mode::from_bits_truncate(0o700)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => {
            return Err(WorkspaceError::UnsafeDirectory(format!(
                "mkdir `{}/{dir_name}`: {e}",
                base.display()
            )));
        }
    }

    let child_fd = openat(
        &base_fd,
        &dir_name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        WorkspaceError::UnsafeDirectory(format!(
            "unsafe fallback dir `{}/{dir_name}`: {e}",
            base.display()
        ))
    })?;
    let st = fstat(&child_fd)
        .map_err(|e| WorkspaceError::UnsafeDirectory(format!("fstat fallback dir: {e}")))?;
    if FileType::from_raw_mode(st.st_mode as _) != FileType::Directory
        || st.st_uid != uid
        || (st.st_mode & 0o777) != 0o700
    {
        return Err(WorkspaceError::UnsafeDirectory(format!(
            "fallback dir `{}/{dir_name}` failed uid={} mode=0700 check (uid={}, mode={:#o})",
            base.display(),
            uid,
            st.st_uid,
            st.st_mode & 0o777
        )));
    }
    let full = base.join(&dir_name);
    let canon = fs::canonicalize(&full).map_err(WorkspaceError::from)?;
    let meta = fs::symlink_metadata(&canon).map_err(WorkspaceError::from)?;
    if meta.dev() != st.st_dev || meta.ino() != st.st_ino {
        return Err(WorkspaceError::UnsafeDirectory(format!(
            "fallback dir `{}` canonical identity mismatch",
            full.display()
        )));
    }
    Ok((
        SafeDir {
            fd: child_fd,
            root_dev: st.st_dev,
        },
        canon,
    ))
}

fn map_store_dir_err(err: crate::store::StoreError) -> WorkspaceError {
    match err {
        crate::store::StoreError::PermissionError { .. }
        | crate::store::StoreError::InvalidFileType { .. }
        | crate::store::StoreError::InvalidPath { .. } => {
            WorkspaceError::UnsafeDirectory(err.to_string())
        }
        other => WorkspaceError::Io(other.to_string()),
    }
}

fn verify_shared_user_dir(
    fd: &OwnedFd,
    label: &str,
    uid: u32,
) -> Result<rustix::fs::Stat, WorkspaceError> {
    let st = fstat(fd).map_err(|e| WorkspaceError::Io(e.to_string()))?;
    if FileType::from_raw_mode(st.st_mode as _) != FileType::Directory
        || st.st_uid != uid
        || (st.st_mode & 0o022) != 0
    {
        return Err(WorkspaceError::UnsafeDirectory(format!(
            "directory `{label}` has unsafe ownership or permissions ({:#o})",
            st.st_mode & 0o777
        )));
    }
    Ok(st)
}

/// Ensure `<parent>/<seg>` exists for shared OS user parents (`~/.cache`, `~/.local`,
/// `~/.local/share`): permits standard `0755` (`umask 0022`) as well as `0700`, while
/// enforcing `Directory`, `O_NOFOLLOW`, `st_uid == getuid()`, and `(st_mode & 0o022) == 0`.
fn ensure_shared_user_subdir(parent: &SafeDir, seg: &str) -> Result<SafeDir, WorkspaceError> {
    let uid = getuid().as_raw();
    match mkdirat(&parent.fd, seg, Mode::from_bits_truncate(0o700)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => {
            return Err(WorkspaceError::UnsafeDirectory(format!(
                "mkdir `{seg}`: {e}"
            )));
        }
    }
    let fd = openat(
        &parent.fd,
        seg,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| WorkspaceError::UnsafeDirectory(format!("open shared dir `{seg}`: {e}")))?;
    let st = verify_shared_user_dir(&fd, seg, uid)?;
    Ok(SafeDir {
        fd,
        root_dev: st.st_dev,
    })
}

fn open_existing_shared_user_subdir(
    parent: &SafeDir,
    seg: &str,
) -> Result<Option<SafeDir>, WorkspaceError> {
    let uid = getuid().as_raw();
    let fd = match openat(
        &parent.fd,
        seg,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => {
            return Err(WorkspaceError::UnsafeDirectory(format!(
                "symlink refused at `{seg}`"
            )));
        }
        Err(e) => {
            return Err(WorkspaceError::UnsafeDirectory(format!(
                "open shared dir `{seg}`: {e}"
            )));
        }
    };
    let st = verify_shared_user_dir(&fd, seg, uid)?;
    Ok(Some(SafeDir {
        fd,
        root_dev: st.st_dev,
    }))
}

/// Ensure `<parent>/<seg>` exists with mode `0700`, owned by `getuid()`, no symlinks, no `0077` bits.
fn ensure_private_subdir(parent: &SafeDir, seg: &str) -> Result<SafeDir, WorkspaceError> {
    let uid = getuid().as_raw();
    match mkdirat(&parent.fd, seg, Mode::from_bits_truncate(0o700)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => {
            return Err(WorkspaceError::UnsafeDirectory(format!(
                "mkdir `{seg}`: {e}"
            )));
        }
    }
    let fd = openat(
        &parent.fd,
        seg,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| WorkspaceError::UnsafeDirectory(format!("open private subdir `{seg}`: {e}")))?;
    let st = fstat(&fd).map_err(|e| WorkspaceError::Io(e.to_string()))?;
    if FileType::from_raw_mode(st.st_mode as _) != FileType::Directory
        || st.st_uid != uid
        || (st.st_mode & 0o077) != 0
    {
        return Err(WorkspaceError::UnsafeDirectory(format!(
            "directory `{seg}` has unsafe ownership or permissions ({:#o})",
            st.st_mode & 0o777
        )));
    }
    Ok(SafeDir {
        fd,
        root_dev: st.st_dev,
    })
}

fn ensure_abs_dir_nofollow(abs_base: &Path) -> Result<(SafeDir, PathBuf), WorkspaceError> {
    let uid = getuid().as_raw();
    let fd = match crate::store::open_existing_dir_checked(abs_base, false)
        .map_err(map_store_dir_err)?
    {
        Some(existing) => existing,
        None => crate::store::ensure_secure_dir_0700(abs_base).map_err(map_store_dir_err)?,
    };
    let st = verify_shared_user_dir(&fd, &abs_base.display().to_string(), uid)?;
    Ok((
        SafeDir {
            fd,
            root_dev: st.st_dev,
        },
        abs_base.to_path_buf(),
    ))
}

fn write_cachedir_tag_if_missing(len_cache_dir: &SafeDir) -> Result<(), WorkspaceError> {
    match openat(
        &len_cache_dir.fd,
        "CACHEDIR.TAG",
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o600),
    ) {
        Ok(fd) => {
            write_all_fd(&fd, CACHEDIR_TAG_BODY).map_err(map_lenrek_error)?;
            let _ = fchmod(&fd, Mode::from_bits_truncate(0o600));
            Ok(())
        }
        Err(Errno::EXIST) => Ok(()),
        Err(e) => Err(WorkspaceError::Io(format!("create CACHEDIR.TAG: {e}"))),
    }
}

/// Resolve `$XDG_CACHE_HOME/len/shadows/<ws_id>` -> `$HOME/.cache/len/shadows/<ws_id>` ->
/// verified `/var/tmp/len-<uid>/shadows/<ws_id>` (NEVER `XDG_RUNTIME_DIR`).
pub fn resolve_unmanaged_shadow_ws_dir(
    ws_id: &str,
    roots: Option<&UnmanagedStorageRoots>,
) -> Result<(SafeDir, PathBuf), WorkspaceError> {
    let xdg_cache = resolve_env_path("XDG_CACHE_HOME", roots, |r| r.xdg_cache_home.as_deref());
    let home = resolve_env_path("HOME", roots, |r| r.home.as_deref());

    let (len_dir, len_path) = if let Some(cache) = xdg_cache {
        let (base, clean_base) = ensure_abs_dir_nofollow(&cache)?;
        let len_dir = ensure_private_subdir(&base, "len")?;
        (len_dir, clean_base.join("len"))
    } else if let Some(h) = home {
        let (home_dir, clean_home) = ensure_abs_dir_nofollow(&h)?;
        let cache_dir = ensure_shared_user_subdir(&home_dir, ".cache")?;
        let len_dir = ensure_private_subdir(&cache_dir, "len")?;
        (len_dir, clean_home.join(".cache").join("len"))
    } else {
        open_verified_var_tmp_len_dir(roots.and_then(|r| r.var_tmp_root.as_deref()))?
    };

    write_cachedir_tag_if_missing(&len_dir)?;
    let shadows_dir = ensure_private_subdir(&len_dir, "shadows")?;
    let ws_dir = ensure_private_subdir(&shadows_dir, ws_id)?;
    Ok((ws_dir, len_path.join("shadows").join(ws_id)))
}

/// Resolve the unmanaged undo storage root without creating directories.
fn resolve_unmanaged_undo_path(roots: Option<&UnmanagedStorageRoots>) -> UndoRootKind {
    let xdg_data = resolve_env_path("XDG_DATA_HOME", roots, |r| r.xdg_data_home.as_deref());
    let home = resolve_env_path("HOME", roots, |r| r.home.as_deref());

    if let Some(data) = xdg_data {
        UndoRootKind::Base(data)
    } else if let Some(h) = home {
        UndoRootKind::Home(h)
    } else {
        UndoRootKind::VarTmp(roots.and_then(|r| r.var_tmp_root.clone()))
    }
}

enum UndoRootKind {
    Base(PathBuf),
    Home(PathBuf),
    VarTmp(Option<PathBuf>),
}

fn ensure_unmanaged_undo_dirs(
    ws_id: &str,
    roots: Option<&UnmanagedStorageRoots>,
) -> Result<UndoDirs, WorkspaceError> {
    let kind = resolve_unmanaged_undo_path(roots);
    let len_dir = match kind {
        UndoRootKind::Base(data) => {
            let (base, _clean) = ensure_abs_dir_nofollow(&data)?;
            ensure_private_subdir(&base, "len")?
        }
        UndoRootKind::Home(h) => {
            let (home_dir, _clean) = ensure_abs_dir_nofollow(&h)?;
            let local = ensure_shared_user_subdir(&home_dir, ".local")?;
            let share = ensure_shared_user_subdir(&local, "share")?;
            ensure_private_subdir(&share, "len")?
        }
        UndoRootKind::VarTmp(vt) => open_verified_var_tmp_len_dir(vt.as_deref())?.0,
    };
    let undo_root = ensure_private_subdir(&len_dir, "undo")?;
    let ws_undo = ensure_private_subdir(&undo_root, ws_id)?;
    let objects = ensure_private_subdir(&ws_undo, "objects")?;
    let turns = ensure_private_subdir(&ws_undo, "turns")?;
    let tmp = ensure_private_subdir(&ws_undo, "tmp")?;
    Ok(UndoDirs {
        ws_undo,
        objects,
        turns,
        tmp,
    })
}

fn open_existing_private_subdir(
    parent: &SafeDir,
    seg: &str,
) -> Result<Option<SafeDir>, WorkspaceError> {
    let uid = getuid().as_raw();
    let fd = match openat(
        &parent.fd,
        seg,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => {
            return Err(WorkspaceError::UnsafeDirectory(format!(
                "symlink refused at `{seg}`"
            )));
        }
        Err(e) => {
            return Err(WorkspaceError::UnsafeDirectory(format!(
                "open private subdir `{seg}`: {e}"
            )));
        }
    };
    let st = fstat(&fd).map_err(|e| WorkspaceError::Io(e.to_string()))?;
    if FileType::from_raw_mode(st.st_mode as _) != FileType::Directory
        || st.st_uid != uid
        || (st.st_mode & 0o077) != 0
    {
        return Err(WorkspaceError::UnsafeDirectory(format!(
            "directory `{seg}` has unsafe ownership or permissions ({:#o})",
            st.st_mode & 0o777
        )));
    }
    Ok(Some(SafeDir {
        fd,
        root_dev: st.st_dev,
    }))
}

fn open_existing_abs_dir(abs_base: &Path) -> Result<Option<SafeDir>, WorkspaceError> {
    let Some(fd) =
        crate::store::open_existing_dir_checked(abs_base, false).map_err(map_store_dir_err)?
    else {
        return Ok(None);
    };
    let uid = getuid().as_raw();
    let st = verify_shared_user_dir(&fd, &abs_base.display().to_string(), uid)?;
    Ok(Some(SafeDir {
        fd,
        root_dev: st.st_dev,
    }))
}

fn open_existing_var_tmp_len_dir(
    var_tmp_root: Option<&Path>,
) -> Result<Option<SafeDir>, WorkspaceError> {
    let base = var_tmp_root
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/var/tmp"));
    let base_fd = match open(
        &base,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => {
            return Err(WorkspaceError::UnsafeDirectory(format!(
                "open `{}`: {e}",
                base.display()
            )));
        }
    };
    let uid = getuid().as_raw();
    let dir_name = format!("len-{uid}");
    let child_fd = match openat(
        &base_fd,
        &dir_name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => {
            return Err(WorkspaceError::UnsafeDirectory(format!(
                "unsafe fallback dir `{}/{dir_name}`: {e}",
                base.display()
            )));
        }
    };
    let st = fstat(&child_fd)
        .map_err(|e| WorkspaceError::UnsafeDirectory(format!("fstat fallback dir: {e}")))?;
    if FileType::from_raw_mode(st.st_mode as _) != FileType::Directory
        || st.st_uid != uid
        || (st.st_mode & 0o777) != 0o700
    {
        return Err(WorkspaceError::UnsafeDirectory(format!(
            "fallback dir `{}/{dir_name}` failed uid={} mode=0700 check (uid={}, mode={:#o})",
            base.display(),
            uid,
            st.st_uid,
            st.st_mode & 0o777
        )));
    }
    Ok(Some(SafeDir {
        fd: child_fd,
        root_dev: st.st_dev,
    }))
}

fn open_existing_unmanaged_undo_dirs(
    ws_id: &str,
    roots: Option<&UnmanagedStorageRoots>,
) -> Result<Option<UndoDirs>, WorkspaceError> {
    let kind = resolve_unmanaged_undo_path(roots);
    let len_dir = match kind {
        UndoRootKind::Base(data) => {
            let Some(base) = open_existing_abs_dir(&data)? else {
                return Ok(None);
            };
            let Some(len_dir) = open_existing_private_subdir(&base, "len")? else {
                return Ok(None);
            };
            len_dir
        }
        UndoRootKind::Home(h) => {
            let Some(home_dir) = open_existing_abs_dir(&h)? else {
                return Ok(None);
            };
            let Some(local) = open_existing_shared_user_subdir(&home_dir, ".local")? else {
                return Ok(None);
            };
            let Some(share) = open_existing_shared_user_subdir(&local, "share")? else {
                return Ok(None);
            };
            let Some(len_dir) = open_existing_private_subdir(&share, "len")? else {
                return Ok(None);
            };
            len_dir
        }
        UndoRootKind::VarTmp(vt) => {
            let Some(len_dir) = open_existing_var_tmp_len_dir(vt.as_deref())? else {
                return Ok(None);
            };
            len_dir
        }
    };

    let Some(undo_root) = open_existing_private_subdir(&len_dir, "undo")? else {
        return Ok(None);
    };
    let Some(ws_undo) = open_existing_private_subdir(&undo_root, ws_id)? else {
        return Ok(None);
    };
    let Some(objects) = open_existing_private_subdir(&ws_undo, "objects")? else {
        return Ok(None);
    };
    let Some(turns) = open_existing_private_subdir(&ws_undo, "turns")? else {
        return Ok(None);
    };
    let Some(tmp) = open_existing_private_subdir(&ws_undo, "tmp")? else {
        return Ok(None);
    };
    Ok(Some(UndoDirs {
        ws_undo,
        objects,
        turns,
        tmp,
    }))
}

struct UndoDirs {
    ws_undo: SafeDir,
    objects: SafeDir,
    turns: SafeDir,
    tmp: SafeDir,
}

fn lock_undo(dir: &SafeDir) -> Result<StoreLock, WorkspaceError> {
    lock_exclusive(dir, "LOCK")
        .map(StoreLock)
        .map_err(map_lenrek_error)
}

fn read_lock_undo(dir: &SafeDir) -> Result<Option<StoreLock>, WorkspaceError> {
    lock_shared_existing(dir, "LOCK")
        .map(|fd| fd.map(StoreLock))
        .map_err(map_lenrek_error)
}

/// Kernel `flock(LOCK_EX | LOCK_NB)` leased shadow directory cleaned up automatically on Drop
/// or reaped after process crash by `lenrek::fs::reap_dead_leased_dirs_in`.
#[derive(Debug)]
struct LeasedDirGuard {
    path: PathBuf,
    parent_fd: OwnedFd,
    name: String,
    lease_name: String,
    lease_fd: OwnedFd,
    root_dev: u64,
    root_ino: u64,
}

impl Drop for LeasedDirGuard {
    fn drop(&mut self) {
        if remove_tree_force_in(
            &self.parent_fd,
            &self.name,
            Some((self.root_dev, self.root_ino)),
        )
        .is_ok()
        {
            let _ = unlinkat(&self.parent_fd, &self.lease_name, AtFlags::empty());
        }
        let _ = &self.lease_fd;
    }
}

fn create_leased_dir(
    parent: &SafeDir,
    canon_parent: &Path,
    prefix: &str,
) -> Result<LeasedDirGuard, WorkspaceError> {
    reap_dead_leased_dirs_in(&parent.fd);
    let pid = std::process::id();
    let uid = getuid().as_raw();

    for _ in 0..MAX_TEMP_LEASE_ATTEMPTS {
        let seq = SHADOW_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!("{prefix}-{pid}-{seq}");
        let lease_name = lease_file_name(&name);
        let lease_fd = match openat(
            &parent.fd,
            &lease_name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        ) {
            Ok(fd) => fd,
            Err(Errno::EXIST) => continue,
            Err(e) => return Err(WorkspaceError::Io(format!("create shadow lease: {e}"))),
        };
        if flock(&lease_fd, FlockOperation::NonBlockingLockExclusive).is_err() {
            continue;
        }
        let Ok(lst) = fstat(&lease_fd) else {
            continue;
        };
        let Ok(cur_st) = statat(&parent.fd, &lease_name, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        if cur_st.st_dev != lst.st_dev || cur_st.st_ino != lst.st_ino {
            continue;
        }
        if let Err(e) = write_all_fd(&lease_fd, LEASE_CREATING_HEADER.as_bytes()) {
            let _ = unlinkat(&parent.fd, &lease_name, AtFlags::empty());
            return Err(map_lenrek_error(e));
        }

        match mkdirat(&parent.fd, &name, Mode::from_bits_truncate(0o700)) {
            Ok(()) => {
                let post = (|| -> Result<(u64, u64), WorkspaceError> {
                    let child_fd = openat2(
                        &parent.fd,
                        &name,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                        Mode::empty(),
                        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
                    )
                    .map_err(|e| WorkspaceError::Io(format!("open leased dir: {e}")))?;
                    let st = fstat(&child_fd).map_err(|e| WorkspaceError::Io(e.to_string()))?;
                    if FileType::from_raw_mode(st.st_mode as _) != FileType::Directory
                        || st.st_uid != uid
                        || (st.st_mode & 0o077) != 0
                    {
                        return Err(WorkspaceError::UnsafeDirectory(format!(
                            "leased shadow dir `{name}` unsafe"
                        )));
                    }
                    let line = format!("active {name} {} {}\n", st.st_dev, st.st_ino);
                    write_all_fd(&lease_fd, line.as_bytes()).map_err(map_lenrek_error)?;
                    Ok((st.st_dev, st.st_ino))
                })();
                match post {
                    Ok((root_dev, root_ino)) => {
                        let parent_fd = parent.dup_fd().map_err(map_lenrek_error)?;
                        return Ok(LeasedDirGuard {
                            path: canon_parent.join(&name),
                            parent_fd,
                            name,
                            lease_name,
                            lease_fd,
                            root_dev,
                            root_ino,
                        });
                    }
                    Err(e) => {
                        let _ = unlinkat(&parent.fd, &name, AtFlags::REMOVEDIR);
                        let _ = unlinkat(&parent.fd, &lease_name, AtFlags::empty());
                        return Err(e);
                    }
                }
            }
            Err(Errno::EXIST) => {
                let _ = unlinkat(&parent.fd, &lease_name, AtFlags::empty());
                continue;
            }
            Err(e) => {
                let _ = unlinkat(&parent.fd, &lease_name, AtFlags::empty());
                return Err(WorkspaceError::Io(format!("mkdir leased dir: {e}")));
            }
        }
    }
    Err(WorkspaceError::Io(
        "exhausted shadow lease candidates".to_string(),
    ))
}

fn write_private_0600_atomic(
    dir: &SafeDir,
    leaf: &str,
    bytes: &[u8],
) -> Result<(), WorkspaceError> {
    let pid = std::process::id();
    let seq = UNDO_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = format!(".len.tmp.{pid}.{seq}");
    let fd = openat(
        &dir.fd,
        &tmp,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .map_err(|e| WorkspaceError::Io(format!("create private tmp `{tmp}`: {e}")))?;
    let res = (|| -> Result<(), WorkspaceError> {
        write_all_fd(&fd, bytes).map_err(map_lenrek_error)?;
        fchmod(&fd, Mode::from_bits_truncate(0o600))
            .map_err(|e| WorkspaceError::Io(format!("fchmod `{tmp}`: {e}")))?;
        fsync(&fd).map_err(|e| WorkspaceError::Io(format!("fsync `{tmp}`: {e}")))?;
        Ok(())
    })();
    drop(fd);
    if let Err(e) = res {
        let _ = unlinkat(&dir.fd, &tmp, AtFlags::empty());
        return Err(e);
    }
    if let Err(e) = renameat(&dir.fd, &tmp, &dir.fd, leaf) {
        let _ = unlinkat(&dir.fd, &tmp, AtFlags::empty());
        return Err(WorkspaceError::Io(format!("rename `{leaf}`: {e}")));
    }
    fsync(&dir.fd).map_err(|e| WorkspaceError::Io(format!("fsync dir `{leaf}`: {e}")))?;
    Ok(())
}

fn store_private_blob_0600(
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
    let pid = std::process::id();
    let seq = UNDO_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = format!(".len.tmp.{pid}.{seq}");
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum UnmanagedWalOp {
    Apply,
    Revert,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnmanagedWal {
    op: UnmanagedWalOp,
    undo_id: String,
    stage_prefix: String,
    delta: Delta,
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
    next_undo_seq: u64,
    cached_latest_id: Option<String>,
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
        validate_session_id(&config.session_id)?;
        let canon_root = fs::canonicalize(root).map_err(WorkspaceError::from)?;
        let _ = SafeDir::open_root(&canon_root).map_err(map_lenrek_error)?;
        let ws_id = workspace_id_for_root(&canon_root);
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
            next_undo_seq: 1,
            cached_latest_id: None,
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

    fn verify_live_read_set(&self) -> Result<(), WorkspaceError> {
        if self.read_set.live_entries().is_empty() {
            return Ok(());
        }
        let ws_dir = SafeDir::open_root(&self.canon_root).map_err(map_lenrek_error)?;
        self.read_set
            .verify_live_all(None, |path| probe_safe_dir_file_meta(&ws_dir, path))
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
        self.verify_live_read_set()?;

        let (cache_ws_dir, cache_ws_path) =
            resolve_unmanaged_shadow_ws_dir(&self.ws_id, self.config.unmanaged_roots.as_ref())?;
        if cache_ws_path.starts_with(&self.canon_root)
            || self.canon_root.starts_with(&cache_ws_path)
        {
            return Err(WorkspaceError::UnsafeDirectory(
                "unmanaged shadow base overlaps workspace".to_string(),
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

    fn recover_wal_locked(&self, dirs: &UndoDirs, ws_dir: &SafeDir) -> Result<(), WorkspaceError> {
        let Some(wal_bytes) = dirs
            .ws_undo
            .read_file_bytes_opt_limited("wal.json", MAX_WAL_JSON_BYTES)
            .map_err(map_lenrek_error)?
        else {
            return Ok(());
        };
        let wal: UnmanagedWal = serde_json::from_slice(&wal_bytes)
            .map_err(|e| WorkspaceError::LiveDiverged(format!("corrupt unmanaged WAL: {e}")))?;

        // Reap any leftover sibling `.len-stage.*` temp files in target parents.
        reap_in_target_stage_files(ws_dir, &wal.delta, &wal.stage_prefix);

        let latest_ptr = dirs
            .ws_undo
            .read_file_bytes_opt_limited("latest.json", MAX_WAL_JSON_BYTES)
            .map_err(map_lenrek_error)?
            .and_then(|b| serde_json::from_slice::<UndoPointer>(&b).ok());

        let committed_target = latest_ptr
            .as_ref()
            .is_some_and(|p| p.latest_id == wal.undo_id);
        let recovery_delta = match wal.op {
            UnmanagedWalOp::Apply => {
                if committed_target {
                    wal.delta
                } else {
                    invert(&wal.delta)
                }
            }
            UnmanagedWalOp::Revert => {
                if committed_target {
                    invert(&wal.delta)
                } else {
                    wal.delta
                }
            }
        };

        let stage_loc = select_stage_location(ws_dir, &dirs.tmp, &wal.stage_prefix)?;
        apply_delta_safe(
            ws_dir,
            &BlobSource::Cas(&dirs.objects),
            stage_loc,
            &recovery_delta,
            Some(&self.ignore_law),
            Some(&self.ignore_law),
            UnignoredPutMode::PreserveIfMatchingOrRestore,
        )?;

        unlinkat(&dirs.ws_undo.fd, "wal.json", AtFlags::empty())
            .map_err(|e| WorkspaceError::Io(format!("unlink WAL: {e}")))?;
        fsync(&dirs.ws_undo.fd).map_err(|e| WorkspaceError::Io(e.to_string()))?;
        Ok(())
    }

    fn load_latest_undo(
        &self,
        dirs: &UndoDirs,
    ) -> Result<Option<(UndoPointer, UndoRecord)>, WorkspaceError> {
        let Some(ptr_bytes) = dirs
            .ws_undo
            .read_file_bytes_opt_limited("latest.json", MAX_WAL_JSON_BYTES)
            .map_err(map_lenrek_error)?
        else {
            return Ok(None);
        };
        let ptr: UndoPointer = serde_json::from_slice(&ptr_bytes)
            .map_err(|e| WorkspaceError::Io(format!("corrupt undo latest.json: {e}")))?;
        validate_session_id(&ptr.session_id)?;
        let Some(sess_dir) = open_existing_private_subdir(&dirs.turns, &ptr.session_id)? else {
            return Err(WorkspaceError::Io(format!(
                "missing undo session dir `{}`",
                ptr.session_id
            )));
        };
        let rec_name = format!("{}.json", ptr.seq);
        let rec_bytes = sess_dir
            .read_file_bytes_limited(&rec_name, MAX_WAL_JSON_BYTES)
            .map_err(map_lenrek_error)?;
        let rec: UndoRecord = serde_json::from_slice(&rec_bytes)
            .map_err(|e| WorkspaceError::Io(format!("corrupt undo record: {e}")))?;
        Ok(Some((ptr, rec)))
    }

    fn next_session_undo_seq(
        &self,
        dirs: &UndoDirs,
        prev_ptr: Option<&(UndoPointer, UndoRecord)>,
    ) -> Result<u64, WorkspaceError> {
        let mut max_seq = self.next_undo_seq.saturating_sub(1);
        if let Some((ptr, _)) = prev_ptr
            && ptr.session_id == self.config.session_id
        {
            max_seq = max_seq.max(ptr.seq);
        }
        if let Some(sess_dir) = open_existing_private_subdir(&dirs.turns, &self.config.session_id)?
        {
            for raw in read_dir_raw(&sess_dir.fd).map_err(map_lenrek_error)? {
                let Ok(name) = raw.into_string() else {
                    continue;
                };
                if let Some(stem) = name.strip_suffix(".json")
                    && let Ok(n) = stem.parse::<u64>()
                {
                    max_seq = max_seq.max(n);
                }
            }
        }
        max_seq
            .checked_add(1)
            .ok_or_else(|| WorkspaceError::Io("undo sequence overflow".to_string()))
    }

    fn rollback_failed_apply(
        &self,
        dirs: &UndoDirs,
        ws_dir: &SafeDir,
        stage_loc: lenrek::fs::StageLocation<'_>,
        staged_delta: &[DeltaEntry],
    ) {
        let inv = invert(staged_delta);
        let _ = apply_delta_safe(
            ws_dir,
            &BlobSource::Cas(&dirs.objects),
            stage_loc,
            &inv,
            Some(&self.ignore_law),
            Some(&self.ignore_law),
            UnignoredPutMode::PreserveIfMatchingOrRestore,
        );
        let _ = unlinkat(&dirs.ws_undo.fd, "wal.json", AtFlags::empty());
    }

    fn scan_revert_drifted_paths(
        &self,
        ws_dir: &SafeDir,
        delta: &[DeltaEntry],
    ) -> Result<Vec<String>, WorkspaceError> {
        let live_u = ws_dir
            .scan_tree(&self.ignore_law)
            .map_err(map_lenrek_error)?;
        let mut drifted = Vec::new();
        for d in delta {
            if live_u.get(&d.path) != d.new.as_ref() {
                drifted.push(d.path.clone());
            }
        }
        Ok(drifted)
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
            head_hash: self.cached_latest_id.clone(),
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
        validate_session_id(&self.config.session_id)?;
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

        let dirs = ensure_unmanaged_undo_dirs(&self.ws_id, self.config.unmanaged_roots.as_ref())?;
        let _lock = lock_undo(&dirs.ws_undo)?;
        let ws_dir = SafeDir::open_root(&self.canon_root).map_err(map_lenrek_error)?;
        self.recover_wal_locked(&dirs, &ws_dir)?;

        // CAS check: live disk must match baseline `U_1` and read_set.
        let live_u = ws_dir
            .scan_tree(&self.ignore_law)
            .map_err(map_lenrek_error)?;
        if live_u != sh.base_tree {
            return Err(WorkspaceError::CasConflict(
                "live workspace modified concurrently since shadow creation".to_string(),
            ));
        }
        self.verify_live_read_set()
            .map_err(|e| WorkspaceError::CasConflict(e.to_string()))?;

        // Store pre-images (from live ws) and post-images (from W') in XDG CAS before WAL/apply.
        for d in &staged_delta {
            if let Some(Entry::File { sha256, .. }) = &d.old {
                store_private_blob_0600(&dirs.objects, &ws_dir, &d.path, sha256)?;
            }
            if let Some(Entry::File { sha256, .. }) = &d.new {
                store_private_blob_0600(&dirs.objects, &sh.dir, &d.path, sha256)?;
            }
        }

        let prev_ptr = self.load_latest_undo(&dirs)?;
        let seq = self.next_session_undo_seq(&dirs, prev_ptr.as_ref())?;
        let undo_id = format!("{}-{}-{}", self.config.session_id, seq, ulid::Ulid::new());

        let wal = UnmanagedWal {
            op: UnmanagedWalOp::Apply,
            undo_id: undo_id.clone(),
            stage_prefix: UNMANAGED_STAGE_PREFIX.to_string(),
            delta: staged_delta.clone(),
        };
        let wal_bytes =
            serde_json::to_vec_pretty(&wal).map_err(|e| WorkspaceError::Io(e.to_string()))?;
        write_private_0600_atomic(&dirs.ws_undo, "wal.json", &wal_bytes)?;

        let stage_loc = select_stage_location(&ws_dir, &dirs.tmp, UNMANAGED_STAGE_PREFIX)?;
        if let Err(e) = apply_delta_safe(
            &ws_dir,
            &BlobSource::Cas(&dirs.objects),
            stage_loc,
            &staged_delta,
            Some(&self.ignore_law),
            Some(&self.ignore_law),
            UnignoredPutMode::PreserveIfMatchingOrRestore,
        ) {
            self.rollback_failed_apply(&dirs, &ws_dir, stage_loc, &staged_delta);
            return Err(e);
        }

        let post_u = ws_dir
            .scan_tree(&self.ignore_law)
            .map_err(map_lenrek_error)?;
        if post_u != staged_u2 {
            self.rollback_failed_apply(&dirs, &ws_dir, stage_loc, &staged_delta);
            return Err(WorkspaceError::CasConflict(
                "post-apply workspace mismatch".to_string(),
            ));
        }

        let sess_dir = ensure_private_subdir(&dirs.turns, &self.config.session_id)?;
        let rec = UndoRecord {
            id: undo_id.clone(),
            parent_id: prev_ptr.as_ref().map(|(p, _)| p.latest_id.clone()),
            parent_session: prev_ptr.as_ref().map(|(p, _)| p.session_id.clone()),
            parent_seq: prev_ptr.as_ref().map(|(p, _)| p.seq),
            session_id: self.config.session_id.clone(),
            seq,
            delta: staged_delta.clone(),
        };
        let rec_bytes =
            serde_json::to_vec_pretty(&rec).map_err(|e| WorkspaceError::Io(e.to_string()))?;
        write_private_0600_atomic(&sess_dir, &format!("{seq}.json"), &rec_bytes)?;

        let ptr = UndoPointer {
            latest_id: undo_id.clone(),
            session_id: self.config.session_id.clone(),
            seq,
        };
        let ptr_bytes =
            serde_json::to_vec_pretty(&ptr).map_err(|e| WorkspaceError::Io(e.to_string()))?;
        write_private_0600_atomic(&dirs.ws_undo, "latest.json", &ptr_bytes)?;

        unlinkat(&dirs.ws_undo.fd, "wal.json", AtFlags::empty())
            .map_err(|e| WorkspaceError::Io(format!("unlink wal.json: {e}")))?;
        fsync(&dirs.ws_undo.fd).map_err(|e| WorkspaceError::Io(e.to_string()))?;

        self.next_undo_seq = seq + 1;
        self.cached_latest_id = Some(undo_id.clone());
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
        let Some(dirs) =
            open_existing_unmanaged_undo_dirs(&self.ws_id, self.config.unmanaged_roots.as_ref())?
        else {
            return Err(WorkspaceError::NothingToRevert);
        };
        let _shared = read_lock_undo(&dirs.ws_undo)?;
        if dirs
            .ws_undo
            .leaf_kind_nofollow("wal.json")
            .map_err(map_lenrek_error)?
            .is_some()
        {
            return Err(WorkspaceError::LiveDiverged(
                "unresolved unmanaged WAL present".to_string(),
            ));
        }
        let Some((_, rec)) = self.load_latest_undo(&dirs)? else {
            return Err(WorkspaceError::NothingToRevert);
        };
        let ws_dir = SafeDir::open_root(&self.canon_root).map_err(map_lenrek_error)?;
        let drifted = self.scan_revert_drifted_paths(&ws_dir, &rec.delta)?;
        Ok(RevertStageOutput {
            expected_head: rec.id.clone(),
            parent_head: rec.parent_id.clone(),
            preview: format!(
                "revert unmanaged commit {} ({} files)",
                rec.id,
                rec.delta.len()
            ),
            step_kind: "unmanaged".to_string(),
            cas_drifted_paths: drifted,
        })
    }

    fn commit_revert(
        &mut self,
        expected_head: &str,
        force: bool,
    ) -> Result<RevertCommitOutcome, WorkspaceError> {
        let Some(dirs) =
            open_existing_unmanaged_undo_dirs(&self.ws_id, self.config.unmanaged_roots.as_ref())?
        else {
            return Err(WorkspaceError::NothingToRevert);
        };
        let _lock = lock_undo(&dirs.ws_undo)?;
        let ws_dir = SafeDir::open_root(&self.canon_root).map_err(map_lenrek_error)?;
        self.recover_wal_locked(&dirs, &ws_dir)?;

        let Some((_ptr, rec)) = self.load_latest_undo(&dirs)? else {
            return Err(WorkspaceError::NothingToRevert);
        };
        if rec.id != expected_head {
            return Err(WorkspaceError::CasConflict(format!(
                "undo HEAD changed (expected {expected_head}, got {})",
                rec.id
            )));
        }

        // Verify SHA-256 CAS of every touched file all-or-nothing before mutating any file.
        if !force {
            let drifted = self.scan_revert_drifted_paths(&ws_dir, &rec.delta)?;
            if !drifted.is_empty() {
                return Err(WorkspaceError::CasConflict(format!(
                    "live file(s) changed since commit: {}",
                    drifted.join(", ")
                )));
            }
        }

        let inv = invert(&rec.delta);
        for d in &inv {
            if let Some(Entry::File { sha256, .. }) = &d.new {
                dirs.objects.verify_blob_file(sha256).map_err(|e| {
                    WorkspaceError::CasConflict(format!(
                        "missing pre-image blob `{}` for `{}`: {e}",
                        &sha256[..12.min(sha256.len())],
                        d.path
                    ))
                })?;
            }
        }

        let wal = UnmanagedWal {
            op: UnmanagedWalOp::Revert,
            undo_id: rec.id.clone(),
            stage_prefix: UNMANAGED_STAGE_PREFIX.to_string(),
            delta: inv.clone(),
        };
        let wal_bytes =
            serde_json::to_vec_pretty(&wal).map_err(|e| WorkspaceError::Io(e.to_string()))?;
        write_private_0600_atomic(&dirs.ws_undo, "wal.json", &wal_bytes)?;

        let stage_loc = select_stage_location(&ws_dir, &dirs.tmp, UNMANAGED_STAGE_PREFIX)?;
        apply_delta_safe(
            &ws_dir,
            &BlobSource::Cas(&dirs.objects),
            stage_loc,
            &inv,
            Some(&self.ignore_law),
            Some(&self.ignore_law),
            UnignoredPutMode::PreserveIfMatchingOrRestore,
        )?;

        match (&rec.parent_id, &rec.parent_session, rec.parent_seq) {
            (Some(pid), Some(psess), Some(pseq))
                if validate_session_id(psess).is_ok()
                    && open_existing_private_subdir(&dirs.turns, psess)
                        .ok()
                        .flatten()
                        .and_then(|sdir| {
                            sdir.leaf_kind_nofollow(&format!("{pseq}.json"))
                                .ok()
                                .flatten()
                        })
                        == Some(lenrek::fs::LeafKind::RegularFile) =>
            {
                let ptr = UndoPointer {
                    latest_id: pid.clone(),
                    session_id: psess.clone(),
                    seq: pseq,
                };
                let ptr_bytes = serde_json::to_vec_pretty(&ptr)
                    .map_err(|e| WorkspaceError::Io(e.to_string()))?;
                write_private_0600_atomic(&dirs.ws_undo, "latest.json", &ptr_bytes)?;
            }
            _ => {
                let _ = unlinkat(&dirs.ws_undo.fd, "latest.json", AtFlags::empty());
                fsync(&dirs.ws_undo.fd).map_err(|e| WorkspaceError::Io(e.to_string()))?;
            }
        }

        unlinkat(&dirs.ws_undo.fd, "wal.json", AtFlags::empty())
            .map_err(|e| WorkspaceError::Io(format!("unlink wal.json: {e}")))?;
        fsync(&dirs.ws_undo.fd).map_err(|e| WorkspaceError::Io(e.to_string()))?;

        self.cached_latest_id = rec.parent_id.clone();
        self.active_shadow = None;
        self.staged_proposal = None;
        self.read_set.clear_all();

        Ok(RevertCommitOutcome {
            reverted_head: rec.id,
            new_head: rec.parent_id,
            changed_files: inv.len(),
        })
    }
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
    use super::super::tools::run_confined_actor_command;
    use super::*;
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
                cancel_fd: None,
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
                cancel_fd: None,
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
        let ws = UnmanagedWorkspace::open(&ws_path, test_config(roots.clone())).unwrap();
        let dirs = ensure_unmanaged_undo_dirs(ws.workspace_id(), Some(&roots)).unwrap();

        // Store baseline blob in CAS and simulate a crashed Apply WAL + leftover stage file
        let ws_dir = SafeDir::open_root(&ws_path).unwrap();
        let base_sha = lenrek::kernel::hash_blob(b"baseline\n");
        let new_sha = lenrek::kernel::hash_blob(b"crashed\n");
        store_private_blob_0600(&dirs.objects, &ws_dir, "a.txt", &base_sha).unwrap();
        fs::write(ws_path.join("a.txt"), "crashed\n").unwrap();
        fs::write(ws_path.join(".len-stage.9999.1"), "leftover\n").unwrap();

        let crashed_wal = UnmanagedWal {
            op: UnmanagedWalOp::Apply,
            undo_id: "uncommitted-crash-id".to_string(),
            stage_prefix: UNMANAGED_STAGE_PREFIX.to_string(),
            delta: vec![DeltaEntry {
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
        };
        write_private_0600_atomic(
            &dirs.ws_undo,
            "wal.json",
            &serde_json::to_vec_pretty(&crashed_wal).unwrap(),
        )
        .unwrap();

        // Recovering WAL on next commit restores baseline and cleans staging and wal files
        ws.recover_wal_locked(&dirs, &ws_dir).unwrap();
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
        let rec2: UndoRecord =
            serde_json::from_slice(&fs::read(sess_dir.join("2.json")).unwrap()).unwrap();
        assert_eq!(rec2.seq, 2);
        assert_eq!(rec2.parent_seq, Some(1));
        assert_eq!(rec2.parent_id.as_deref(), Some(c1.head_hash.as_str()));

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
                cancel_fd: None,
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
                    cancel_fd: None,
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
                cancel_fd: None,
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
                cancel_fd: None,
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
                    cancel_fd: None,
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
                cancel_fd: None,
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
        let ws_dir = SafeDir::open_root(&ws_path).unwrap();
        let (_, rec) = ws.load_latest_undo(&dirs).unwrap().unwrap();
        let inv = invert(&rec.delta);

        // 3a. Crash during Revert BEFORE latest.json updated: latest.json still equals rec.id ->
        //     recover_wal_locked restores post-commit ("after\n") and cleans leftover stage & WAL.
        fs::write(ws_path.join("a.txt"), "before\n").unwrap();
        fs::write(ws_path.join(".len-stage.9999.2"), "leftover\n").unwrap();
        let revert_wal = UnmanagedWal {
            op: UnmanagedWalOp::Revert,
            undo_id: committed.head_hash.clone(),
            stage_prefix: UNMANAGED_STAGE_PREFIX.to_string(),
            delta: inv.clone(),
        };
        write_private_0600_atomic(
            &dirs.ws_undo,
            "wal.json",
            &serde_json::to_vec_pretty(&revert_wal).unwrap(),
        )
        .unwrap();
        ws.recover_wal_locked(&dirs, &ws_dir).unwrap();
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
        ws.recover_wal_locked(&dirs, &ws_dir).unwrap();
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
                cancel_fd: None,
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
                cancel_fd: None,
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
                cancel_fd: None,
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
}

//! Private on-disk storage for ungoverned workspaces: leased shadow directories in the user's
//! cache and undo directories in the user's data directory. Nothing here touches a workspace.

use std::ffi::OsString;
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use lenrek::fs::{
    LEASE_CREATING_HEADER, SafeDir, lease_file_name, lock_exclusive, lock_shared_existing,
    reap_dead_leased_dirs_in, remove_tree_force_in, write_all_fd,
};
use rustix::fs::{
    AtFlags, FileType, FlockOperation, Mode, OFlags, ResolveFlags, fchmod, flock, fstat, fsync,
    mkdirat, open, openat, openat2, renameat, statat, unlinkat,
};
use rustix::io::Errno;
use rustix::process::getuid;

use super::{UnmanagedStorageRoots, WorkspaceError, map_lenrek_error};
use crate::store::StoreLock;

const CACHEDIR_TAG_BODY: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag created by len.\n";
const MAX_TEMP_LEASE_ATTEMPTS: usize = 64;

static SHADOW_SEQ: AtomicU64 = AtomicU64::new(1);
static UNDO_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) fn next_private_tmp_name() -> String {
    let seq = UNDO_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!(".len.tmp.{}.{seq}", std::process::id())
}

pub(super) fn valid_abs_dir_value(raw: Option<OsString>) -> Option<PathBuf> {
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

pub(super) fn resolve_env_path(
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
pub(super) fn open_verified_var_tmp_len_dir(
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

pub(super) fn map_store_dir_err(err: crate::store::StoreError) -> WorkspaceError {
    match err {
        crate::store::StoreError::PermissionError { .. }
        | crate::store::StoreError::InvalidFileType { .. }
        | crate::store::StoreError::InvalidPath { .. } => {
            WorkspaceError::UnsafeDirectory(err.to_string())
        }
        other => WorkspaceError::Io(other.to_string()),
    }
}

pub(super) fn verify_shared_user_dir(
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
pub(super) fn ensure_shared_user_subdir(
    parent: &SafeDir,
    seg: &str,
) -> Result<SafeDir, WorkspaceError> {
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

pub(super) fn open_existing_shared_user_subdir(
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
pub(super) fn ensure_private_subdir(
    parent: &SafeDir,
    seg: &str,
) -> Result<SafeDir, WorkspaceError> {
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

pub(super) fn ensure_abs_dir_nofollow(
    abs_base: &Path,
) -> Result<(SafeDir, PathBuf), WorkspaceError> {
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

pub(super) fn write_cachedir_tag_if_missing(len_cache_dir: &SafeDir) -> Result<(), WorkspaceError> {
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
pub(super) fn resolve_unmanaged_undo_path(roots: Option<&UnmanagedStorageRoots>) -> UndoRootKind {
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

pub(super) enum UndoRootKind {
    Base(PathBuf),
    Home(PathBuf),
    VarTmp(Option<PathBuf>),
}

pub(super) fn ensure_unmanaged_undo_dirs(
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

pub(super) fn open_existing_private_subdir(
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

pub(super) fn open_existing_abs_dir(abs_base: &Path) -> Result<Option<SafeDir>, WorkspaceError> {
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

pub(super) fn open_existing_var_tmp_len_dir(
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

pub(super) fn open_existing_unmanaged_undo_dirs(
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

pub(super) struct UndoDirs {
    pub(super) ws_undo: SafeDir,
    pub(super) objects: SafeDir,
    pub(super) turns: SafeDir,
    pub(super) tmp: SafeDir,
}

pub(super) fn lock_undo(dir: &SafeDir) -> Result<StoreLock, WorkspaceError> {
    lock_exclusive(dir, "LOCK")
        .map(StoreLock)
        .map_err(map_lenrek_error)
}

pub(super) fn read_lock_undo(dir: &SafeDir) -> Result<Option<StoreLock>, WorkspaceError> {
    lock_shared_existing(dir, "LOCK")
        .map(|fd| fd.map(StoreLock))
        .map_err(map_lenrek_error)
}

/// Kernel `flock(LOCK_EX | LOCK_NB)` leased shadow directory cleaned up automatically on Drop
/// or reaped after process crash by `lenrek::fs::reap_dead_leased_dirs_in`.
#[derive(Debug)]
pub(super) struct LeasedDirGuard {
    pub(super) path: PathBuf,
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

pub(super) fn create_leased_dir(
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

pub(super) fn write_private_0600_atomic(
    dir: &SafeDir,
    leaf: &str,
    bytes: &[u8],
) -> Result<(), WorkspaceError> {
    let tmp = next_private_tmp_name();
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

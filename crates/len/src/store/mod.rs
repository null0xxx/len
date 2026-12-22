//! XDG session store, FTS5 cache, GC, and flight recorder.

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::{
    AtFlags, Dir, FileType, FlockOperation, Mode, OFlags, RenameFlags, Stat, fdatasync, flock,
    fstat, fsync, mkdirat, open, openat, renameat_with, statat, unlinkat,
};
use rustix::io::Errno;
use rustix::process::getuid;
use ulid::Ulid;

use self::jsonl::{
    ForkResult, ForkTarget, JsonlSessionWriter, ParsedSession, RECORD_VERSION, RecordEnvelope,
    RecordKind, SessionMeta, build_fork_plan, build_rewind_head, fork_session_in_dir,
    now_rfc3339_utc, parse_session_in_dir_fd, validate_session_id_leaf,
};

pub mod flight;
pub mod gc;
pub mod index;
pub mod jsonl;

pub const CACHEDIR_TAG_SIGNATURE: &str = "Signature: 8a477f597d28d172789f06886806bc55\n";
pub const CACHEDIR_TAG_CONTENTS: &str = "Signature: 8a477f597d28d172789f06886806bc55\n\
# This file is a cache directory tag created by len.\n\
# For information about cache directory tags, see https://bford.info/cachedir/\n";
pub const MAX_CACHEDIR_TAG_BYTES: usize = 4096;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub type StoreResult<T> = Result<T, StoreError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    InvalidPath {
        path: PathBuf,
        detail: String,
    },
    NotFound {
        path: PathBuf,
    },
    FileTooLarge {
        path: PathBuf,
        size: u64,
        limit: usize,
    },
    SessionNotFound {
        session_id: String,
    },
    SessionLocked {
        session_id: String,
    },
    InvalidFileType {
        path: PathBuf,
        detail: String,
    },
    PermissionError {
        path: PathBuf,
        detail: String,
    },
    Corruption {
        path: PathBuf,
        line: usize,
        offset: u64,
        detail: String,
    },
    ForkTargetNotFound {
        session_id: String,
        target: String,
    },
    Database {
        detail: String,
    },
    AlreadyExists {
        path: PathBuf,
    },
    Io {
        path: Option<PathBuf>,
        detail: String,
    },
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath { path, detail } => {
                write!(f, "invalid store path {}: {detail}", path.display())
            }
            Self::NotFound { path } => write!(f, "store path not found: {}", path.display()),
            Self::FileTooLarge { path, size, limit } => write!(
                f,
                "file {} exceeds maximum size ({size} bytes > {limit} bytes)",
                path.display()
            ),
            Self::SessionNotFound { session_id } => {
                write!(f, "session not found: {session_id}")
            }
            Self::SessionLocked { session_id } => {
                write!(
                    f,
                    "session {session_id} is currently locked by another writer"
                )
            }
            Self::InvalidFileType { path, detail } => {
                write!(f, "invalid file type at {}: {detail}", path.display())
            }
            Self::PermissionError { path, detail } => {
                write!(f, "unsafe permissions at {}: {detail}", path.display())
            }
            Self::Corruption {
                path,
                line,
                offset,
                detail,
            } => write!(
                f,
                "corrupt session file {} at line {line} (byte offset {offset}): {detail}",
                path.display()
            ),
            Self::ForkTargetNotFound { session_id, target } => {
                write!(
                    f,
                    "fork target '{target}' not found in session {session_id}"
                )
            }
            Self::Database { detail } => write!(f, "index database error: {detail}"),
            Self::AlreadyExists { path } => write!(f, "file already exists: {}", path.display()),
            Self::Io {
                path: Some(path),
                detail,
            } => write!(f, "store I/O error at {}: {detail}", path.display()),
            Self::Io { path: None, detail } => write!(f, "store I/O error: {detail}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// Cohesive filesystem layout owned by the store subsystem (populated by Wave 3 wiring).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorePaths {
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub state_dir: PathBuf,
}

impl StorePaths {
    #[must_use]
    pub fn new(data_dir: PathBuf, cache_dir: PathBuf, state_dir: PathBuf) -> Self {
        Self {
            data_dir,
            cache_dir,
            state_dir,
        }
    }

    #[must_use]
    pub fn sessions_dir(&self) -> PathBuf {
        self.data_dir.join("sessions")
    }

    #[must_use]
    pub fn undo_dir(&self) -> PathBuf {
        self.data_dir.join("undo")
    }

    #[must_use]
    pub fn shadows_dir(&self) -> PathBuf {
        self.cache_dir.join("shadows")
    }

    #[must_use]
    pub fn cachedir_tag_path(&self) -> PathBuf {
        self.cache_dir.join("CACHEDIR.TAG")
    }

    #[must_use]
    pub fn index_db_path(&self) -> PathBuf {
        self.cache_dir.join("sessions.sqlite")
    }

    #[must_use]
    pub fn gc_lock_path(&self) -> PathBuf {
        self.state_dir.join("gc.lock")
    }

    #[must_use]
    pub fn gc_stamp_path(&self) -> PathBuf {
        self.state_dir.join("gc.stamp")
    }

    #[must_use]
    pub fn logs_dir(&self) -> PathBuf {
        self.state_dir.join("logs")
    }
}

pub(crate) fn io_err(path: Option<&Path>, err: Errno) -> StoreError {
    StoreError::Io {
        path: path.map(Path::to_path_buf),
        detail: std::io::Error::from_raw_os_error(err.raw_os_error()).to_string(),
    }
}

fn collect_abs_dir_segments(dir: &Path) -> StoreResult<Vec<OsString>> {
    if !dir.is_absolute() || dir.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(StoreError::InvalidPath {
            path: dir.to_path_buf(),
            detail: "directory must be an absolute path without NUL bytes".to_string(),
        });
    }
    let mut segments = Vec::new();
    for comp in dir.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => segments.push(seg.to_os_string()),
            Component::ParentDir => {
                return Err(StoreError::InvalidPath {
                    path: dir.to_path_buf(),
                    detail: "directory path must not contain '..' components".to_string(),
                });
            }
            Component::CurDir | Component::Prefix(_) => {
                return Err(StoreError::InvalidPath {
                    path: dir.to_path_buf(),
                    detail: "invalid directory segment".to_string(),
                });
            }
        }
    }
    Ok(segments)
}

fn open_verified_root_dir() -> StoreResult<OwnedFd> {
    let root = Path::new("/");
    let fd = open(
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| io_err(Some(root), e))?;
    verify_dir_ancestor(&fd, root)?;
    Ok(fd)
}

pub(crate) fn ensure_secure_dir_0700(dir: &Path) -> StoreResult<OwnedFd> {
    let segments = collect_abs_dir_segments(dir)?;
    let mut cur_fd = open_verified_root_dir()?;
    if segments.is_empty() {
        verify_dir_0700(&cur_fd, dir)?;
        return Ok(cur_fd);
    }

    let mut cur_path = PathBuf::from("/");
    let mut creating = false;
    for (idx, seg) in segments.iter().enumerate() {
        cur_path.push(seg);
        let is_target = idx + 1 == segments.len();

        let next_fd = if creating {
            create_and_open_dir_0700(&cur_fd, seg, &cur_path)?
        } else {
            match openat(
                &cur_fd,
                seg,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => {
                    if is_target {
                        verify_dir_0700(&fd, &cur_path)?;
                    } else {
                        verify_dir_ancestor(&fd, &cur_path)?;
                    }
                    fd
                }
                Err(Errno::NOENT) => {
                    creating = true;
                    create_and_open_dir_0700(&cur_fd, seg, &cur_path)?
                }
                Err(e) => return Err(map_dir_open_err(&cur_path, e)),
            }
        };

        cur_fd = next_fd;
    }

    Ok(cur_fd)
}

fn create_and_open_dir_0700(
    parent_fd: &OwnedFd,
    seg: &std::ffi::OsStr,
    full_path: &Path,
) -> StoreResult<OwnedFd> {
    match mkdirat(parent_fd, seg, Mode::from_bits_truncate(0o700)) {
        Ok(()) => {
            fsync(parent_fd).map_err(|e| io_err(Some(full_path), e))?;
        }
        Err(Errno::EXIST) => {}
        Err(e) => return Err(io_err(Some(full_path), e)),
    }
    let fd = openat(
        parent_fd,
        seg,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| map_dir_open_err(full_path, e))?;
    verify_dir_0700(&fd, full_path)?;
    Ok(fd)
}

pub(crate) fn open_existing_dir_0700(dir: &Path) -> StoreResult<Option<OwnedFd>> {
    open_existing_dir_checked(dir, true)
}

pub(crate) fn open_existing_dir_checked(
    dir: &Path,
    require_0700: bool,
) -> StoreResult<Option<OwnedFd>> {
    let segments = collect_abs_dir_segments(dir)?;
    let mut cur_fd = open_verified_root_dir()?;
    if segments.is_empty() {
        verify_dir_mode(&cur_fd, dir, require_0700)?;
        return Ok(Some(cur_fd));
    }

    let mut cur_path = PathBuf::from("/");
    for (idx, seg) in segments.iter().enumerate() {
        cur_path.push(seg);
        let is_target = idx + 1 == segments.len();
        match openat(
            &cur_fd,
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => {
                if is_target {
                    verify_dir_mode(&fd, &cur_path, require_0700)?;
                } else {
                    verify_dir_ancestor(&fd, &cur_path)?;
                }
                cur_fd = fd;
            }
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(map_dir_open_err(&cur_path, e)),
        }
    }

    Ok(Some(cur_fd))
}

pub(crate) fn map_dir_open_err(path: &Path, err: Errno) -> StoreError {
    match err {
        Errno::LOOP => StoreError::InvalidFileType {
            path: path.to_path_buf(),
            detail: "symbolic link directory refused (O_NOFOLLOW)".to_string(),
        },
        Errno::NOTDIR => StoreError::InvalidFileType {
            path: path.to_path_buf(),
            detail: "expected directory".to_string(),
        },
        other => io_err(Some(path), other),
    }
}

fn verify_dir_ancestor(fd: &impl AsFd, path: &Path) -> StoreResult<()> {
    let st = fstat(fd).map_err(|e| io_err(Some(path), e))?;
    if FileType::from_raw_mode(st.st_mode as _) != FileType::Directory {
        return Err(StoreError::InvalidFileType {
            path: path.to_path_buf(),
            detail: "expected directory".to_string(),
        });
    }
    let uid = getuid().as_raw();
    if st.st_uid != uid && st.st_uid != 0 {
        return Err(StoreError::PermissionError {
            path: path.to_path_buf(),
            detail: "ancestor directory is not owned by current user or root".to_string(),
        });
    }
    if (st.st_mode & 0o002) != 0 && (st.st_mode & 0o1000) == 0 {
        return Err(StoreError::PermissionError {
            path: path.to_path_buf(),
            detail: format!(
                "ancestor directory mode {:04o} is world-writable without sticky bit",
                st.st_mode & 0o7777
            ),
        });
    }
    Ok(())
}

pub(crate) fn verify_dir_mode(fd: &impl AsFd, path: &Path, require_0700: bool) -> StoreResult<()> {
    let st = fstat(fd).map_err(|e| io_err(Some(path), e))?;
    if FileType::from_raw_mode(st.st_mode as _) != FileType::Directory {
        return Err(StoreError::InvalidFileType {
            path: path.to_path_buf(),
            detail: "expected directory".to_string(),
        });
    }
    if st.st_uid != getuid().as_raw() {
        return Err(StoreError::PermissionError {
            path: path.to_path_buf(),
            detail: "directory is not owned by current user".to_string(),
        });
    }
    if require_0700 {
        if (st.st_mode & 0o077) != 0 {
            return Err(StoreError::PermissionError {
                path: path.to_path_buf(),
                detail: format!(
                    "directory mode {:04o} has unsafe group/other permissions (expected 0700)",
                    st.st_mode & 0o777
                ),
            });
        }
    } else if (st.st_mode & 0o002) != 0 && (st.st_mode & 0o1000) == 0 {
        return Err(StoreError::PermissionError {
            path: path.to_path_buf(),
            detail: format!(
                "directory mode {:04o} is world-writable without sticky bit",
                st.st_mode & 0o7777
            ),
        });
    }
    Ok(())
}

pub(crate) fn verify_dir_0700(fd: &impl AsFd, path: &Path) -> StoreResult<()> {
    verify_dir_mode(fd, path, true)
}

pub(crate) fn open_secure_file_0600(
    dir_fd: &impl AsFd,
    leaf: &str,
    full_path: &Path,
    flags: OFlags,
) -> StoreResult<OwnedFd> {
    let fd = openat(
        dir_fd,
        leaf,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .map_err(|e| match e {
        Errno::LOOP => StoreError::InvalidFileType {
            path: full_path.to_path_buf(),
            detail: "symbolic link refused (O_NOFOLLOW)".to_string(),
        },
        Errno::ISDIR | Errno::NXIO => StoreError::InvalidFileType {
            path: full_path.to_path_buf(),
            detail: "expected regular file".to_string(),
        },
        Errno::EXIST => StoreError::AlreadyExists {
            path: full_path.to_path_buf(),
        },
        other => io_err(Some(full_path), other),
    })?;

    verify_file_0600(&fd, full_path)?;
    Ok(fd)
}

pub(crate) fn verify_file_mode(
    fd: &impl AsFd,
    path: &Path,
    require_0600: bool,
) -> StoreResult<Stat> {
    let st = fstat(fd).map_err(|e| io_err(Some(path), e))?;
    if FileType::from_raw_mode(st.st_mode as _) != FileType::RegularFile {
        return Err(StoreError::InvalidFileType {
            path: path.to_path_buf(),
            detail: "expected regular file".to_string(),
        });
    }
    if st.st_uid != getuid().as_raw() {
        return Err(StoreError::PermissionError {
            path: path.to_path_buf(),
            detail: "file is not owned by current user".to_string(),
        });
    }
    if require_0600 && (st.st_mode & 0o077) != 0 {
        return Err(StoreError::PermissionError {
            path: path.to_path_buf(),
            detail: format!(
                "file mode {:04o} has unsafe group/other permissions (expected 0600)",
                st.st_mode & 0o777
            ),
        });
    }
    Ok(st)
}

pub(crate) fn verify_file_0600(fd: &impl AsFd, path: &Path) -> StoreResult<()> {
    verify_file_mode(fd, path, true).map(|_| ())
}

pub(crate) fn write_all_fd(fd: &impl AsFd, path: &Path, mut data: &[u8]) -> StoreResult<()> {
    while !data.is_empty() {
        match rustix::io::write(fd, data) {
            Ok(n) => data = &data[n..],
            Err(Errno::INTR | Errno::AGAIN) => continue,
            Err(e) => return Err(io_err(Some(path), e)),
        }
    }
    Ok(())
}

pub(crate) fn write_atomic_0600(
    dir_fd: &impl AsFd,
    dir_path: &Path,
    leaf: &str,
    tmp_prefix: &str,
    bytes: &[u8],
) -> StoreResult<()> {
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_leaf = format!("{tmp_prefix}.{}.{seq}.tmp", std::process::id());
    let tmp_path = dir_path.join(&tmp_leaf);
    let target_path = dir_path.join(leaf);

    let fd = open_secure_file_0600(
        dir_fd,
        &tmp_leaf,
        &tmp_path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
    )?;
    let write_res = (|| {
        write_all_fd(&fd, &tmp_path, bytes)?;
        fdatasync(&fd).map_err(|e| io_err(Some(&tmp_path), e))
    })();
    drop(fd);
    if let Err(err) = write_res {
        let _ = unlinkat(dir_fd, &tmp_leaf, AtFlags::empty());
        return Err(err);
    }
    if let Err(err) = renameat_with(dir_fd, &tmp_leaf, dir_fd, leaf, RenameFlags::empty()) {
        let _ = unlinkat(dir_fd, &tmp_leaf, AtFlags::empty());
        return Err(io_err(Some(&target_path), err));
    }
    fsync(dir_fd).map_err(|e| io_err(Some(dir_path), e))?;
    Ok(())
}

pub(crate) fn read_fd_bounded(
    fd: &impl AsFd,
    path: &Path,
    max_bytes: usize,
) -> StoreResult<Vec<u8>> {
    let st = fstat(fd).map_err(|e| io_err(Some(path), e))?;
    if FileType::from_raw_mode(st.st_mode as _) != FileType::RegularFile {
        return Err(StoreError::InvalidFileType {
            path: path.to_path_buf(),
            detail: "expected a regular file".to_string(),
        });
    }
    if st.st_size < 0 {
        return Err(StoreError::InvalidFileType {
            path: path.to_path_buf(),
            detail: "negative file size reported".to_string(),
        });
    }
    let reported_size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    if reported_size > max_bytes as u64 {
        return Err(StoreError::FileTooLarge {
            path: path.to_path_buf(),
            size: reported_size,
            limit: max_bytes,
        });
    }

    let cap = usize::try_from(reported_size)
        .unwrap_or(max_bytes)
        .min(max_bytes);
    let mut out = Vec::with_capacity(cap);
    let mut chunk = [0u8; 16_384];
    loop {
        match rustix::io::read(fd, &mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > max_bytes {
                    return Err(StoreError::FileTooLarge {
                        path: path.to_path_buf(),
                        size: (out.len() + n) as u64,
                        limit: max_bytes,
                    });
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(Errno::INTR | Errno::AGAIN) => continue,
            Err(e) => return Err(io_err(Some(path), e)),
        }
    }
    Ok(out)
}

pub trait SessionHandle: fmt::Debug + Send {
    fn session_id(&self) -> &str;
    fn records(&self) -> &[RecordEnvelope];
    fn append(&mut self, kind: RecordKind) -> StoreResult<RecordEnvelope>;
    fn rewind_to(&mut self, target_id: &str, reason: Option<String>)
    -> StoreResult<RecordEnvelope>;
}

pub trait SessionStore: Send + Sync {
    fn create_session(&self, meta: SessionMeta) -> StoreResult<Box<dyn SessionHandle>>;
    fn open_session(&self, session_id: &str) -> StoreResult<Box<dyn SessionHandle>>;
    fn load_readonly(&self, session_id: &str) -> StoreResult<ParsedSession>;
    fn fork_session(&self, source_session_id: &str, target: ForkTarget) -> StoreResult<ForkResult>;
    fn list_session_ids(&self) -> StoreResult<Vec<String>>;
}

#[derive(Debug)]
pub(crate) struct StoreLock(pub(crate) OwnedFd);

impl Drop for StoreLock {
    fn drop(&mut self) {
        // A concurrent fork may retain the open file description until exec.
        // End the critical section here even if that copy is still open.
        let _ = flock(&self.0, FlockOperation::Unlock);
    }
}

/// Non-blocking exclusive `flock` sidecar guard (`0600` with `O_NOFOLLOW`).
#[derive(Debug)]
pub struct SessionLock {
    _fd: StoreLock,
    pub path: PathBuf,
}

impl SessionLock {
    pub fn try_acquire(sessions_dir: &Path, session_id: &str) -> StoreResult<Self> {
        validate_session_id_leaf(session_id, sessions_dir)?;
        let dir_fd = ensure_secure_dir_0700(sessions_dir)?;
        let leaf = format!("{session_id}.lock");
        let lock_path = sessions_dir.join(&leaf);
        let fd = open_secure_file_0600(
            &dir_fd,
            &leaf,
            &lock_path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NONBLOCK,
        )?;
        match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Self {
                _fd: StoreLock(fd),
                path: lock_path,
            }),
            Err(Errno::WOULDBLOCK) => Err(StoreError::SessionLocked {
                session_id: session_id.to_string(),
            }),
            Err(e) => Err(io_err(Some(&lock_path), e)),
        }
    }
}

pub fn ensure_cachedir_tag(cache_dir: &Path) -> StoreResult<PathBuf> {
    let dir_fd = ensure_secure_dir_0700(cache_dir)?;
    let tag_path = cache_dir.join("CACHEDIR.TAG");

    match openat(
        &dir_fd,
        "CACHEDIR.TAG",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            verify_file_0600(&fd, &tag_path)?;
            let existing = read_fd_bounded(&fd, &tag_path, MAX_CACHEDIR_TAG_BYTES)?;
            if existing.starts_with(CACHEDIR_TAG_SIGNATURE.as_bytes()) {
                return Ok(tag_path);
            }
            drop(fd);
            write_atomic_0600(
                &dir_fd,
                cache_dir,
                "CACHEDIR.TAG",
                ".CACHEDIR.TAG",
                CACHEDIR_TAG_CONTENTS.as_bytes(),
            )?;
            Ok(tag_path)
        }
        Err(Errno::NOENT) => {
            match open_secure_file_0600(
                &dir_fd,
                "CACHEDIR.TAG",
                &tag_path,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            ) {
                Ok(fd) => {
                    write_all_fd(&fd, &tag_path, CACHEDIR_TAG_CONTENTS.as_bytes())?;
                    fdatasync(&fd).map_err(|e| io_err(Some(&tag_path), e))?;
                    fsync(&dir_fd).map_err(|e| io_err(Some(cache_dir), e))?;
                    Ok(tag_path)
                }
                Err(StoreError::AlreadyExists { .. }) => {
                    let fd = open_secure_file_0600(
                        &dir_fd,
                        "CACHEDIR.TAG",
                        &tag_path,
                        OFlags::RDONLY | OFlags::NONBLOCK,
                    )?;
                    let existing = read_fd_bounded(&fd, &tag_path, MAX_CACHEDIR_TAG_BYTES)?;
                    if existing.starts_with(CACHEDIR_TAG_SIGNATURE.as_bytes()) {
                        Ok(tag_path)
                    } else {
                        Err(StoreError::AlreadyExists { path: tag_path })
                    }
                }
                Err(e) => Err(e),
            }
        }
        Err(Errno::LOOP) => Err(StoreError::InvalidFileType {
            path: tag_path,
            detail: "symbolic link CACHEDIR.TAG refused (O_NOFOLLOW)".to_string(),
        }),
        Err(Errno::ISDIR | Errno::NXIO) => Err(StoreError::InvalidFileType {
            path: tag_path,
            detail: "expected regular file for CACHEDIR.TAG".to_string(),
        }),
        Err(e) => Err(io_err(Some(&tag_path), e)),
    }
}

#[derive(Debug, Clone)]
pub struct XdgJsonlStore {
    paths: StorePaths,
}

impl XdgJsonlStore {
    #[must_use]
    pub fn new(paths: StorePaths) -> Self {
        Self { paths }
    }

    #[must_use]
    pub fn paths(&self) -> &StorePaths {
        &self.paths
    }
}

#[derive(Debug)]
struct XdgSessionHandle {
    _lock: SessionLock,
    writer: JsonlSessionWriter,
}

impl SessionHandle for XdgSessionHandle {
    fn session_id(&self) -> &str {
        self.writer.session_id()
    }

    fn records(&self) -> &[RecordEnvelope] {
        self.writer.records()
    }

    fn append(&mut self, kind: RecordKind) -> StoreResult<RecordEnvelope> {
        self.writer.append(kind)
    }

    fn rewind_to(
        &mut self,
        target_id: &str,
        reason: Option<String>,
    ) -> StoreResult<RecordEnvelope> {
        self.writer.rewind_to(target_id, reason)
    }
}

impl SessionStore for XdgJsonlStore {
    fn create_session(&self, meta: SessionMeta) -> StoreResult<Box<dyn SessionHandle>> {
        let _ = ensure_secure_dir_0700(&self.paths.data_dir)?;
        let sessions_dir = self.paths.sessions_dir();
        let _ = ensure_secure_dir_0700(&sessions_dir)?;
        let _ = ensure_cachedir_tag(&self.paths.cache_dir)?;
        let session_id = Ulid::new().to_string();
        let lock = SessionLock::try_acquire(&sessions_dir, &session_id)?;
        let writer = JsonlSessionWriter::create_with_id_in_dir(&sessions_dir, &session_id, meta)?;
        Ok(Box::new(XdgSessionHandle {
            _lock: lock,
            writer,
        }))
    }

    fn open_session(&self, session_id: &str) -> StoreResult<Box<dyn SessionHandle>> {
        let _ = ensure_secure_dir_0700(&self.paths.data_dir)?;
        let sessions_dir = self.paths.sessions_dir();
        validate_session_id_leaf(session_id, &sessions_dir)?;
        let dir_fd = ensure_secure_dir_0700(&sessions_dir)?;
        let jsonl_leaf = format!("{session_id}.jsonl");
        let jsonl_path = sessions_dir.join(&jsonl_leaf);
        match statat(&dir_fd, &jsonl_leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => {}
            Err(Errno::NOENT) => {
                return Err(StoreError::SessionNotFound {
                    session_id: session_id.to_string(),
                });
            }
            Err(e) => return Err(io_err(Some(&jsonl_path), e)),
        }

        let lock = SessionLock::try_acquire(&sessions_dir, session_id)?;
        let writer = JsonlSessionWriter::open_in_dir(&sessions_dir, session_id)?;
        Ok(Box::new(XdgSessionHandle {
            _lock: lock,
            writer,
        }))
    }

    fn load_readonly(&self, session_id: &str) -> StoreResult<ParsedSession> {
        let sessions_dir = self.paths.sessions_dir();
        validate_session_id_leaf(session_id, &sessions_dir)?;
        let Some(dir_fd) = open_existing_dir_0700(&sessions_dir)? else {
            return Err(StoreError::SessionNotFound {
                session_id: session_id.to_string(),
            });
        };
        let leaf = format!("{session_id}.jsonl");
        let path = sessions_dir.join(&leaf);
        match parse_session_in_dir_fd(&dir_fd, &leaf, &path) {
            Ok(parsed) => Ok(parsed),
            Err(StoreError::NotFound { .. }) => Err(StoreError::SessionNotFound {
                session_id: session_id.to_string(),
            }),
            Err(e) => Err(e),
        }
    }

    fn fork_session(&self, source_session_id: &str, target: ForkTarget) -> StoreResult<ForkResult> {
        fork_session_in_dir(&self.paths.sessions_dir(), source_session_id, target)
    }

    fn list_session_ids(&self) -> StoreResult<Vec<String>> {
        let sessions_dir = self.paths.sessions_dir();
        let Some(dir_fd) = open_existing_dir_0700(&sessions_dir)? else {
            return Ok(Vec::new());
        };
        let dir = Dir::read_from(&dir_fd).map_err(|e| io_err(Some(&sessions_dir), e))?;
        let mut ids = Vec::new();
        for entry in dir {
            let entry = entry.map_err(|e| io_err(Some(&sessions_dir), e))?;
            let name = entry.file_name().to_string_lossy();
            if let Some(stem) = name.strip_suffix(".jsonl")
                && !stem.is_empty()
            {
                ids.push(stem.to_string());
            }
        }
        ids.sort();
        Ok(ids)
    }
}

#[derive(Debug, Default)]
struct EphemeralState {
    sessions: BTreeMap<String, Vec<RecordEnvelope>>,
    locked: HashSet<String>,
}

#[derive(Debug, Clone, Default)]
pub struct EphemeralStore {
    state: Arc<Mutex<EphemeralState>>,
}

impl EphemeralStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug)]
struct EphemeralSessionHandle {
    session_id: String,
    records: Vec<RecordEnvelope>,
    active_tip_id: Option<String>,
    state: Arc<Mutex<EphemeralState>>,
}

impl Drop for EphemeralSessionHandle {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.locked.remove(&self.session_id);
        }
    }
}

impl SessionHandle for EphemeralSessionHandle {
    fn session_id(&self) -> &str {
        &self.session_id
    }

    fn records(&self) -> &[RecordEnvelope] {
        &self.records
    }

    fn append(&mut self, kind: RecordKind) -> StoreResult<RecordEnvelope> {
        let parent_id = self.active_tip_id.clone();
        self.append_with_parent(parent_id, kind)
    }

    fn rewind_to(
        &mut self,
        target_id: &str,
        reason: Option<String>,
    ) -> StoreResult<RecordEnvelope> {
        let head = build_rewind_head(&self.records, &self.session_id, target_id, reason)?;
        self.append_with_parent(Some(target_id.to_string()), head)
    }
}

impl EphemeralSessionHandle {
    fn append_with_parent(
        &mut self,
        parent_id: Option<String>,
        kind: RecordKind,
    ) -> StoreResult<RecordEnvelope> {
        let seq = self.records.len() as u64 + 1;
        let id = Ulid::new().to_string();
        let mut env = RecordEnvelope {
            v: RECORD_VERSION,
            seq,
            id: id.clone(),
            parent_id,
            ts: now_rfc3339_utc(),
            crc32c: 0,
            kind,
        };
        let (_, checksum) = env.encode_line(Path::new("ephemeral.jsonl"))?;
        env.crc32c = checksum;
        self.records.push(env.clone());
        self.active_tip_id = Some(id);
        if let Ok(mut guard) = self.state.lock() {
            guard
                .sessions
                .insert(self.session_id.clone(), self.records.clone());
        }
        Ok(env)
    }
}

impl SessionStore for EphemeralStore {
    fn create_session(&self, meta: SessionMeta) -> StoreResult<Box<dyn SessionHandle>> {
        let session_id = Ulid::new().to_string();
        {
            let mut guard = self.state.lock().map_err(|_| StoreError::Io {
                path: None,
                detail: "ephemeral store lock poisoned".to_string(),
            })?;
            guard.locked.insert(session_id.clone());
            guard.sessions.insert(session_id.clone(), Vec::new());
        }
        let mut handle = EphemeralSessionHandle {
            session_id: session_id.clone(),
            records: Vec::new(),
            active_tip_id: None,
            state: Arc::clone(&self.state),
        };
        handle.append(RecordKind::SessionStart {
            session_id,
            workspace_root: meta.workspace_root,
            model: meta.model,
            system_prompt: meta.system_prompt,
            forked_from: meta.forked_from,
        })?;
        Ok(Box::new(handle))
    }

    fn open_session(&self, session_id: &str) -> StoreResult<Box<dyn SessionHandle>> {
        let mut guard = self.state.lock().map_err(|_| StoreError::Io {
            path: None,
            detail: "ephemeral store lock poisoned".to_string(),
        })?;
        let Some(records) = guard.sessions.get(session_id).cloned() else {
            return Err(StoreError::SessionNotFound {
                session_id: session_id.to_string(),
            });
        };
        if !guard.locked.insert(session_id.to_string()) {
            return Err(StoreError::SessionLocked {
                session_id: session_id.to_string(),
            });
        }
        let active_tip_id = records.last().map(|r| r.id.clone());
        Ok(Box::new(EphemeralSessionHandle {
            session_id: session_id.to_string(),
            records,
            active_tip_id,
            state: Arc::clone(&self.state),
        }))
    }

    fn load_readonly(&self, session_id: &str) -> StoreResult<ParsedSession> {
        let guard = self.state.lock().map_err(|_| StoreError::Io {
            path: None,
            detail: "ephemeral store lock poisoned".to_string(),
        })?;
        let Some(records) = guard.sessions.get(session_id).cloned() else {
            return Err(StoreError::SessionNotFound {
                session_id: session_id.to_string(),
            });
        };
        Ok(ParsedSession {
            records,
            valid_end_offset: 0,
            torn_tail: None,
        })
    }

    fn fork_session(&self, source_session_id: &str, target: ForkTarget) -> StoreResult<ForkResult> {
        let records = {
            let guard = self.state.lock().map_err(|_| StoreError::Io {
                path: None,
                detail: "ephemeral store lock poisoned".to_string(),
            })?;
            guard
                .sessions
                .get(source_session_id)
                .cloned()
                .ok_or_else(|| StoreError::SessionNotFound {
                    session_id: source_session_id.to_string(),
                })?
        };

        let plan = build_fork_plan(
            &records,
            source_session_id,
            Path::new("ephemeral.jsonl"),
            &target,
        )?;
        let mut forked = self.create_session(plan.meta)?;
        for kind in plan.records_to_copy {
            forked.append(kind)?;
        }
        forked.append(plan.fork_marker)?;

        let new_id = forked.session_id().to_string();
        let count = forked.records().len();
        Ok(ForkResult {
            file_path: PathBuf::from(format!("ephemeral://{new_id}.jsonl")),
            session_id: new_id,
            records_written: count,
        })
    }

    fn list_session_ids(&self) -> StoreResult<Vec<String>> {
        let guard = self.state.lock().map_err(|_| StoreError::Io {
            path: None,
            detail: "ephemeral store lock poisoned".to_string(),
        })?;
        Ok(guard.sessions.keys().cloned().collect())
    }
}

pub(crate) fn unlink_if_regular_or_missing(
    dir_fd: &impl AsFd,
    leaf: &str,
    full_path: &Path,
) -> StoreResult<()> {
    match statat(dir_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            let ft = FileType::from_raw_mode(st.st_mode as _);
            if ft != FileType::RegularFile {
                return Err(StoreError::InvalidFileType {
                    path: full_path.to_path_buf(),
                    detail: "refusing to unlink non-regular file".to_string(),
                });
            }
            unlinkat(dir_fd, leaf, AtFlags::empty()).map_err(|e| io_err(Some(full_path), e))
        }
        Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(io_err(Some(full_path), e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::jsonl::{ForkTarget, RecordKind, SessionMeta};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::TempDir;

    fn sample_meta(prompt: &str) -> SessionMeta {
        SessionMeta {
            workspace_root: None,
            model: Some("local".to_string()),
            system_prompt: prompt.to_string(),
            forked_from: None,
        }
    }

    fn exercise_session_store_parity(store: &dyn SessionStore) {
        let mut handle = store.create_session(sample_meta("sys")).unwrap();
        let sid = handle.session_id().to_string();
        handle
            .append(RecordKind::MetaUpdate {
                model: Some("local-2".to_string()),
                workspace_root: None,
            })
            .unwrap();
        assert_eq!(handle.records().len(), 2);
        let tip_id = handle.records()[1].id.clone();

        // Concurrent second writer to the same session must fail with SessionLocked
        let lock_err = store.open_session(&sid).unwrap_err();
        assert!(matches!(lock_err, StoreError::SessionLocked { .. }));
        drop(handle);

        // Once released, reopening and rewinding/forking works
        let mut reopened = store.open_session(&sid).unwrap();
        reopened
            .rewind_to(&tip_id, Some("branch".to_string()))
            .unwrap();
        assert_eq!(reopened.records().len(), 3);
        drop(reopened);

        let ro = store.load_readonly(&sid).unwrap();
        assert_eq!(ro.records.len(), 3);

        let forked = store.fork_session(&sid, ForkTarget::Seq(2)).unwrap();
        assert_ne!(forked.session_id, sid);
        let ids = store.list_session_ids().unwrap();
        assert!(ids.contains(&sid));
        assert!(ids.contains(&forked.session_id));
    }

    #[test]
    fn xdg_jsonl_store_and_ephemeral_store_share_behavioral_parity() {
        let tmp = TempDir::new().unwrap();
        let paths = StorePaths::new(
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("state"),
        );
        let xdg_store = XdgJsonlStore::new(paths.clone());
        exercise_session_store_parity(&xdg_store);

        // CACHEDIR.TAG created with 0600 and exact specification signature
        let tag_path = paths.cachedir_tag_path();
        assert!(tag_path.exists());
        let tag_mode = std::fs::metadata(&tag_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(tag_mode, 0o600);
        let tag_body = std::fs::read_to_string(&tag_path).unwrap();
        assert!(tag_body.starts_with(CACHEDIR_TAG_SIGNATURE));

        // EphemeralStore passes the exact same behavioral suite with zero disk paths
        let eph_store = EphemeralStore::new();
        exercise_session_store_parity(&eph_store);
    }

    #[test]
    fn lock_and_session_creation_reject_symlinks_and_unsafe_permissions() {
        let tmp = TempDir::new().unwrap();
        let paths = StorePaths::new(
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("state"),
        );
        let store = XdgJsonlStore::new(paths.clone());

        // Pre-plant a symlinked sessions dir -> must fail closed
        std::fs::create_dir_all(&paths.data_dir).unwrap();
        std::fs::set_permissions(&paths.data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let real_dir = tmp.path().join("elsewhere");
        std::fs::create_dir_all(&real_dir).unwrap();
        symlink(&real_dir, paths.sessions_dir()).unwrap();
        let err = store.create_session(sample_meta("sys")).unwrap_err();
        assert!(matches!(err, StoreError::InvalidFileType { .. }));

        // Pre-plant an unsafe 0755 sessions dir -> must fail closed
        std::fs::remove_file(paths.sessions_dir()).unwrap();
        std::fs::create_dir_all(paths.sessions_dir()).unwrap();
        std::fs::set_permissions(paths.sessions_dir(), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let err = store.create_session(sample_meta("sys")).unwrap_err();
        assert!(matches!(err, StoreError::PermissionError { .. }));
    }

    #[test]
    fn readonly_and_list_do_not_create_missing_dir_and_reject_unsafe_dir() {
        let tmp = TempDir::new().unwrap();
        let paths = StorePaths::new(
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("state"),
        );
        let store = XdgJsonlStore::new(paths.clone());

        assert!(store.list_session_ids().unwrap().is_empty());
        assert!(!paths.sessions_dir().exists());
        let err = store
            .load_readonly("01J00000000000000000000000")
            .unwrap_err();
        assert!(matches!(err, StoreError::SessionNotFound { .. }));
        assert!(!paths.sessions_dir().exists());

        std::fs::create_dir_all(paths.sessions_dir()).unwrap();
        std::fs::set_permissions(paths.sessions_dir(), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let err = store.list_session_ids().unwrap_err();
        assert!(
            matches!(err, StoreError::PermissionError { .. }),
            "expected PermissionError for 0755 sessions_dir, got {err:?}"
        );
        let err = store
            .load_readonly("01J00000000000000000000000")
            .unwrap_err();
        assert!(
            matches!(err, StoreError::PermissionError { .. }),
            "expected PermissionError for 0755 sessions_dir in load_readonly, got {err:?}"
        );
    }

    #[test]
    fn cachedir_tag_rejects_oversized_file() {
        let tmp = TempDir::new().unwrap();
        let cache_dir = tmp.path().join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let tag_path = cache_dir.join("CACHEDIR.TAG");
        std::fs::write(&tag_path, vec![b'A'; 4097]).unwrap();
        std::fs::set_permissions(&tag_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let err = ensure_cachedir_tag(&cache_dir).unwrap_err();
        assert!(matches!(err, StoreError::FileTooLarge { limit: 4096, .. }));
    }

    #[test]
    fn cachedir_tag_replaces_invalid_contents_atomically_at_0600() {
        use std::os::unix::fs::MetadataExt;

        let tmp = TempDir::new().unwrap();
        let cache_dir = tmp.path().join("cache");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let tag_path = cache_dir.join("CACHEDIR.TAG");
        std::fs::write(&tag_path, b"stale-invalid-header").unwrap();
        std::fs::set_permissions(&tag_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let old_ino = std::fs::metadata(&tag_path).unwrap().ino();

        let returned = ensure_cachedir_tag(&cache_dir).unwrap();
        assert_eq!(returned, tag_path);
        assert_eq!(
            std::fs::read_to_string(&tag_path).unwrap(),
            CACHEDIR_TAG_CONTENTS
        );
        assert_eq!(
            std::fs::metadata(&tag_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_ne!(
            std::fs::metadata(&tag_path).unwrap().ino(),
            old_ino,
            "invalid CACHEDIR.TAG must be replaced atomically via renameat, not truncated in place"
        );
        let entries: Vec<_> = std::fs::read_dir(&cache_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["CACHEDIR.TAG".to_string()]);
    }
}

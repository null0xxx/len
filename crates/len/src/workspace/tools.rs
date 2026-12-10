//! `SafeDir`-backed (`openat2` `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`,
//! `O_NONBLOCK`, `fstat` `RegularFile`, `AT_SYMLINK_NOFOLLOW`) tool primitives and confined
//! `Profile::Actor` / `Profile::Probe` sandbox execution helpers.

use std::collections::{BTreeSet, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use globset::Glob;
use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use len_core::patch::sha256_hex;
use len_core::{EditHunk, EditRequest, LineEnding, apply_edits};
use lenrek::fs::{
    BlobSource, SafeDir, StageLocation, UnignoredPutMode, apply_delta_disk_with, read_dir_raw,
    remove_tree_force_in,
};
use lenrek::kernel::{
    AuthorizedLaw, CONFIG_FILE, Delta, DeltaEntry, Entry, LawConfig, STORE_DIR, Tree, diff,
    is_protected, matches_prefix, normalize_rel_path,
};
use lenrek::sandbox::{
    ConfinedOutput, ConfinedSpec, ProbeOutcome, ProbeReport, Profile, SandboxExecConfig,
    new_run_tmp, run_confined_captured, run_probes_with,
};
use regex::RegexBuilder;
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, ResolveFlags, Stat, StatxFlags, fchmod, fstat, mkdirat,
    openat, openat2, renameat, statat, statx, unlinkat,
};
use rustix::io::Errno;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use similar::TextDiff;

use super::{
    DEFAULT_GLOB_MAX_RESULTS, DEFAULT_GREP_MAX_MATCHES, DEFAULT_READ_FILE_MAX_LINES,
    MAX_COMMAND_TIMEOUT_SECS, MAX_GLOB_RESULTS, MAX_GREP_MATCHES, MAX_LIST_DIR_ENTRIES,
    MAX_READ_FILE_LINES, MAX_READ_FILE_OUTPUT_BYTES, ProbeOutcomePreview, ReadFileSnapshot,
    SandboxExecPaths, ToolResult, WorkspaceError, is_universally_denied_write_path,
    map_lenrek_error, normalize_dir_path, normalize_file_path, opt_bool, opt_str, opt_usize,
    req_str,
};

const MAX_GITIGNORE_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_GREP_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub(crate) const MAX_DIFF_FILE_BYTES: usize = 64 * 1024;
const MAX_DIFF_OUTPUT_LINES: usize = 400;
pub(crate) const MAX_GREP_LINE_CHARS: usize = 500;
const MAX_TMP_ATTEMPTS: usize = 512;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

#[must_use]
pub fn stat_mtime_ns(st: &Stat) -> i128 {
    i128::from(st.st_mtime) * 1_000_000_000 + i128::from(st.st_mtime_nsec)
}

pub fn sha256_fd(fd: &impl AsFd) -> Result<String, WorkspaceError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        match rustix::io::read(fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(Errno::INTR | Errno::AGAIN) => continue,
            Err(e) => return Err(WorkspaceError::Io(e.to_string())),
        }
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn map_openat2_err(e: Errno, rel: &str) -> WorkspaceError {
    match e {
        Errno::LOOP => WorkspaceError::SymlinkRefused(rel.to_string()),
        Errno::XDEV => WorkspaceError::CrossDevice(rel.to_string()),
        Errno::NOENT => WorkspaceError::NotFound(rel.to_string()),
        Errno::NOTDIR => WorkspaceError::InvalidPath(format!("non-directory segment in `{rel}`")),
        Errno::ISDIR => WorkspaceError::NotRegularFile(rel.to_string()),
        Errno::NXIO => WorkspaceError::NotRegularFile(rel.to_string()),
        other => WorkspaceError::Io(format!("open `{rel}`: {other}")),
    }
}

fn open_subdir_segment(
    parent_fd: BorrowedFd<'_>,
    seg: &str,
    root_dev: u64,
    err_path: &str,
) -> Result<SafeDir, WorkspaceError> {
    let next = openat2(
        parent_fd,
        seg,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(|e| map_openat2_err(e, err_path))?;
    let st = fstat(&next).map_err(|e| WorkspaceError::Io(e.to_string()))?;
    if FileType::from_raw_mode(st.st_mode as _) != FileType::Directory {
        return Err(WorkspaceError::InvalidPath(format!(
            "`{err_path}` is not a directory"
        )));
    }
    if st.st_dev != root_dev {
        return Err(WorkspaceError::CrossDevice(err_path.to_string()));
    }
    Ok(SafeDir { fd: next, root_dev })
}

fn open_leaf_ro_safe(
    parent_fd: &OwnedFd,
    leaf: &str,
    root_dev: u64,
    full_rel: &str,
) -> Result<(OwnedFd, Stat), WorkspaceError> {
    let fd = openat2(
        parent_fd,
        leaf,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(|e| map_openat2_err(e, full_rel))?;
    let st = fstat(&fd).map_err(|e| WorkspaceError::Io(e.to_string()))?;
    let ft = FileType::from_raw_mode(st.st_mode as _);
    if ft == FileType::Symlink {
        return Err(WorkspaceError::SymlinkRefused(full_rel.to_string()));
    }
    if ft != FileType::RegularFile {
        return Err(WorkspaceError::NotRegularFile(full_rel.to_string()));
    }
    if st.st_dev != root_dev {
        return Err(WorkspaceError::CrossDevice(full_rel.to_string()));
    }
    Ok((fd, st))
}

/// Open a directory relative to `root` strictly with `BENEATH | NO_SYMLINKS | NO_XDEV`.
pub fn open_dir_safe(root: &SafeDir, rel: Option<&str>) -> Result<SafeDir, WorkspaceError> {
    let Some(rel) = rel else {
        let fd = root.dup_fd().map_err(map_lenrek_error)?;
        return Ok(SafeDir {
            fd,
            root_dev: root.root_dev,
        });
    };
    let norm = normalize_rel_path(rel).map_err(|e| WorkspaceError::InvalidPath(e.to_string()))?;
    let mut cur = root.dup_fd().map_err(map_lenrek_error)?;
    for seg in norm.split('/') {
        cur = open_subdir_segment(cur.as_fd(), seg, root.root_dev, &norm)?.fd;
    }
    Ok(SafeDir {
        fd: cur,
        root_dev: root.root_dev,
    })
}

/// Open a regular file read-only via `openat2(BENEATH | NO_SYMLINKS | NO_XDEV) + O_NONBLOCK + fstat(RegularFile)`.
pub fn open_file_ro_safe(root: &SafeDir, rel: &str) -> Result<(OwnedFd, Stat), WorkspaceError> {
    let norm = normalize_rel_path(rel).map_err(|e| WorkspaceError::InvalidPath(e.to_string()))?;
    let (parent_dir, leaf) = match norm.rsplit_once('/') {
        Some((p, l)) => (Some(open_dir_safe(root, Some(p))?), l),
        None => (None, norm.as_str()),
    };
    let pfd = parent_dir.as_ref().map_or(&root.fd, |d| &d.fd);
    open_leaf_ro_safe(pfd, leaf, root.root_dev, &norm)
}

/// Walk or create parent directories for `rel` strictly with `BENEATH | NO_SYMLINKS | NO_XDEV`.
pub fn ensure_parent_dir_safe(
    root: &SafeDir,
    rel: &str,
) -> Result<(OwnedFd, String), WorkspaceError> {
    let norm = normalize_rel_path(rel).map_err(|e| WorkspaceError::InvalidPath(e.to_string()))?;
    let Some((parent, leaf)) = norm.rsplit_once('/') else {
        return Ok((root.dup_fd().map_err(map_lenrek_error)?, norm));
    };
    let mut cur = root.dup_fd().map_err(map_lenrek_error)?;
    for seg in parent.split('/') {
        cur = match open_subdir_segment(cur.as_fd(), seg, root.root_dev, &norm) {
            Ok(dir) => dir.fd,
            Err(WorkspaceError::NotFound(_)) => {
                match mkdirat(&cur, seg, Mode::from_bits_truncate(0o755)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => return Err(WorkspaceError::Io(format!("mkdir `{seg}`: {e}"))),
                }
                open_subdir_segment(cur.as_fd(), seg, root.root_dev, &norm)?.fd
            }
            Err(e) => return Err(e),
        };
    }
    Ok((cur, leaf.to_string()))
}

fn write_all_raw(fd: &impl AsFd, mut data: &[u8]) -> Result<(), WorkspaceError> {
    while !data.is_empty() {
        match rustix::io::write(fd, data) {
            Ok(n) => data = &data[n..],
            Err(Errno::INTR | Errno::AGAIN) => continue,
            Err(e) => return Err(WorkspaceError::Io(e.to_string())),
        }
    }
    Ok(())
}

/// Stage content into a unique `O_CREAT | O_EXCL | O_NOFOLLOW` sibling temp file and publish via `renameat`.
/// Never truncates an existing inode in-place (`O_TRUNC` forbidden), preserving hardlinks.
pub fn write_temp_and_renameat(
    parent_fd: &OwnedFd,
    leaf: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<(), WorkspaceError> {
    let pid = std::process::id();
    let mut created: Option<(String, OwnedFd)> = None;
    for _ in 0..MAX_TMP_ATTEMPTS {
        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".len.tmp.{pid}.{seq}");
        match openat(
            parent_fd,
            &tmp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(mode),
        ) {
            Ok(fd) => {
                created = Some((tmp_name, fd));
                break;
            }
            Err(Errno::EXIST) => continue,
            Err(e) => return Err(WorkspaceError::Io(format!("stage temp file: {e}"))),
        }
    }
    let Some((tmp_name, fd)) = created else {
        return Err(WorkspaceError::Io(
            "exhausted unique temp filenames".to_string(),
        ));
    };
    let prep = (|| {
        write_all_raw(&fd, bytes)?;
        fchmod(&fd, Mode::from_bits_truncate(mode))
            .map_err(|e| WorkspaceError::Io(format!("fchmod temp file: {e}")))?;
        Ok(())
    })();
    drop(fd);
    if let Err(e) = prep {
        let _ = unlinkat(parent_fd, &tmp_name, AtFlags::empty());
        return Err(e);
    }
    if let Err(e) = renameat(parent_fd, &tmp_name, parent_fd, leaf) {
        let _ = unlinkat(parent_fd, &tmp_name, AtFlags::empty());
        return Err(WorkspaceError::Io(format!("renameat `{leaf}`: {e}")));
    }
    Ok(())
}

/// Inspect existing target leaf without following symlinks and reject symlinks/dirs/specials/cross-dev.
pub fn inspect_target_leaf(
    root_dev: u64,
    parent_fd: &OwnedFd,
    leaf: &str,
    rel: &str,
) -> Result<Option<Stat>, WorkspaceError> {
    match statat(parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(WorkspaceError::Io(format!("stat `{rel}`: {e}"))),
        Ok(st) => {
            let ft = FileType::from_raw_mode(st.st_mode as _);
            if ft == FileType::Symlink {
                return Err(WorkspaceError::SymlinkRefused(rel.to_string()));
            }
            if ft != FileType::RegularFile {
                return Err(WorkspaceError::NotRegularFile(rel.to_string()));
            }
            if st.st_dev != root_dev {
                return Err(WorkspaceError::CrossDevice(rel.to_string()));
            }
            Ok(Some(st))
        }
    }
}

pub fn read_file_fd_all_utf8(fd: &OwnedFd, rel: &str) -> Result<String, WorkspaceError> {
    let mut bytes = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        match rustix::io::read(fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if buf[..n].contains(&0) {
                    return Err(WorkspaceError::BinaryOrInvalidUtf8(rel.to_string()));
                }
                bytes.extend_from_slice(&buf[..n]);
            }
            Err(Errno::INTR | Errno::AGAIN) => continue,
            Err(e) => return Err(WorkspaceError::Io(e.to_string())),
        }
    }
    String::from_utf8(bytes).map_err(|_| WorkspaceError::BinaryOrInvalidUtf8(rel.to_string()))
}

pub fn list_dir_safe(root: &SafeDir, args: &Value) -> Result<ToolResult, WorkspaceError> {
    list_dir_safe_with_limit(root, args, MAX_LIST_DIR_ENTRIES)
}

pub fn list_dir_safe_with_limit(
    root: &SafeDir,
    args: &Value,
    max_entries: usize,
) -> Result<ToolResult, WorkspaceError> {
    let raw_path = opt_str(args, "path")?.unwrap_or(".");
    let dir_rel = normalize_dir_path(raw_path)?;
    let show_hidden = opt_bool(args, "show_hidden")?.unwrap_or(false);
    let dir = open_dir_safe(root, dir_rel.as_deref())?;
    let entry_cap = max_entries.max(1);

    let raw_names = read_dir_raw(&dir.fd).map_err(map_lenrek_error)?;
    let mut names: Vec<String> = raw_names
        .into_iter()
        .filter_map(|c| c.into_string().ok())
        .filter(|n| show_hidden || !n.starts_with('.'))
        .collect();
    names.sort_unstable();

    let total_entries = names.len();
    let truncated = total_entries > entry_cap;
    let mut entries = Vec::with_capacity(total_entries.min(entry_cap));
    for name in names.into_iter().take(entry_cap) {
        let Ok(st) = statat(&dir.fd, &name, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        let ft = FileType::from_raw_mode(st.st_mode as _);
        let kind = match ft {
            FileType::Directory => "dir",
            FileType::RegularFile => "file",
            FileType::Symlink => "symlink",
            _ => "other",
        };
        if ft == FileType::RegularFile {
            entries.push(json!({ "name": name, "kind": kind, "size": st.st_size.max(0) as u64 }));
        } else {
            entries.push(json!({ "name": name, "kind": kind }));
        }
    }

    let payload = serde_json::to_string(&json!({
        "ok": true,
        "path": dir_rel.as_deref().unwrap_or("."),
        "entries": entries,
        "total_entries": total_entries,
        "truncated": truncated,
    }))
    .map_err(|e| WorkspaceError::Io(e.to_string()))?;

    Ok(ToolResult::success(
        payload,
        Some(format!("listed {} entries", entries.len())),
        None,
        false,
        None,
    ))
}

pub(crate) fn push_utf8_capped_limit(
    content_bytes: &mut Vec<u8>,
    seg: &[u8],
    max_output_bytes: usize,
) {
    let room = max_output_bytes.max(1).saturating_sub(content_bytes.len());
    let take = room.min(seg.len());
    content_bytes.extend_from_slice(&seg[..take]);
    if let Some(pos) = content_bytes
        .iter()
        .rposition(|&b| (b & 0b1100_0000) != 0b1000_0000)
        && std::str::from_utf8(&content_bytes[pos..]).is_err()
    {
        content_bytes.truncate(pos);
    }
}

/// Streaming `read_file` past 64 KiB with exact `LineEnding`, full-file `sha256`, and `ReadFileSnapshot`.
pub fn read_file_safe(
    root: &SafeDir,
    args: &Value,
    head_hash: Option<String>,
) -> Result<(ToolResult, String, ReadFileSnapshot), WorkspaceError> {
    read_file_safe_with_limit(root, args, head_hash, MAX_READ_FILE_OUTPUT_BYTES)
}

pub fn read_file_safe_with_limit(
    root: &SafeDir,
    args: &Value,
    head_hash: Option<String>,
    max_read_bytes: usize,
) -> Result<(ToolResult, String, ReadFileSnapshot), WorkspaceError> {
    let max_output_bytes = max_read_bytes.max(1);
    let rel = normalize_file_path(req_str(args, "path")?)?;
    let start_line = opt_usize(args, "start_line")?.unwrap_or(1);
    if start_line == 0 {
        return Err(WorkspaceError::InvalidArguments(
            "start_line must be >= 1".to_string(),
        ));
    }
    let max_lines = opt_usize(args, "max_lines")?
        .unwrap_or(DEFAULT_READ_FILE_MAX_LINES)
        .clamp(1, MAX_READ_FILE_LINES);

    let (fd, st) = open_file_ro_safe(root, &rel)?;

    let mut hasher = Sha256::new();
    let mut chunk = [0u8; 65536];
    let mut utf8_carry: Vec<u8> = Vec::new();
    let mut prev_cr = false;
    let mut crlf_count = 0usize;
    let mut lf_count = 0usize;
    let mut total_lines = 0usize;
    let mut at_line_start = true;

    let mut content_bytes: Vec<u8> = Vec::new();
    let mut returned_lines = 0usize;
    let mut cur_line_emitted = false;
    let mut cur_line_start_offset = 0usize;
    let mut output_capped = false;
    let mut total_bytes: u64 = 0;

    loop {
        let n = match rustix::io::read(&fd, &mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(Errno::INTR | Errno::AGAIN) => continue,
            Err(e) => return Err(WorkspaceError::Io(e.to_string())),
        };
        let bytes = &chunk[..n];
        if bytes.contains(&0) {
            return Err(WorkspaceError::BinaryOrInvalidUtf8(rel));
        }
        hasher.update(bytes);
        total_bytes = total_bytes.saturating_add(n as u64);

        // Incremental UTF-8 validation across chunk boundaries.
        let combined: Vec<u8>;
        let to_check = if utf8_carry.is_empty() {
            bytes
        } else {
            combined = [utf8_carry.as_slice(), bytes].concat();
            &combined
        };
        match std::str::from_utf8(to_check) {
            Ok(_) => utf8_carry.clear(),
            Err(e) => {
                if e.error_len().is_some() {
                    return Err(WorkspaceError::BinaryOrInvalidUtf8(rel));
                }
                utf8_carry = to_check[e.valid_up_to()..].to_vec();
            }
        }

        // Streaming line counter, line-ending classifier, and paginated slice collector.
        let mut idx = 0usize;
        while idx < bytes.len() {
            if at_line_start {
                total_lines += 1;
                at_line_start = false;
                cur_line_emitted = false;
                cur_line_start_offset = content_bytes.len();
            }
            let cur_line = total_lines;
            let in_window =
                cur_line >= start_line && cur_line < start_line.saturating_add(max_lines);

            if let Some(rel_nl) = bytes[idx..].iter().position(|&b| b == b'\n') {
                let end_idx = idx + rel_nl + 1;
                let ends_with_cr = if rel_nl > 0 {
                    bytes[idx + rel_nl - 1] == b'\r'
                } else {
                    prev_cr
                };
                if ends_with_cr {
                    crlf_count += 1;
                } else {
                    lf_count += 1;
                }
                prev_cr = false;

                if in_window {
                    if !output_capped {
                        let seg = &bytes[idx..end_idx];
                        if content_bytes.len() + seg.len() <= max_output_bytes {
                            content_bytes.extend_from_slice(seg);
                            returned_lines += 1;
                        } else if returned_lines == 0 || cur_line_emitted {
                            push_utf8_capped_limit(&mut content_bytes, seg, max_output_bytes);
                            output_capped = true;
                            if content_bytes.len() > cur_line_start_offset {
                                returned_lines += 1;
                            }
                        } else {
                            output_capped = true;
                        }
                    } else if cur_line_emitted {
                        returned_lines += 1;
                    }
                }
                cur_line_emitted = false;
                at_line_start = true;
                idx = end_idx;
            } else {
                prev_cr = bytes[bytes.len() - 1] == b'\r';
                if in_window && !output_capped {
                    let seg = &bytes[idx..];
                    if content_bytes.len() + seg.len() <= max_output_bytes {
                        content_bytes.extend_from_slice(seg);
                        cur_line_emitted = true;
                    } else if returned_lines == 0 || cur_line_emitted {
                        push_utf8_capped_limit(&mut content_bytes, seg, max_output_bytes);
                        cur_line_emitted = content_bytes.len() > cur_line_start_offset;
                        output_capped = true;
                    } else {
                        output_capped = true;
                    }
                }
                break;
            }
        }
    }

    if !utf8_carry.is_empty() {
        return Err(WorkspaceError::BinaryOrInvalidUtf8(rel));
    }

    // If the last line ended without `\n` and landed inside our window, count it as returned.
    if !at_line_start
        && total_lines >= start_line
        && total_lines < start_line.saturating_add(max_lines)
        && (!output_capped || cur_line_emitted)
    {
        returned_lines += 1;
    }

    let line_ending = match (crlf_count, lf_count) {
        (0, 0) => LineEnding::None,
        (_, 0) => LineEnding::Crlf,
        (0, _) => LineEnding::Lf,
        _ => LineEnding::Mixed,
    };

    // Trim trailing partial UTF-8 sequence if output_capped cut mid-chunk.
    while !content_bytes.is_empty() && std::str::from_utf8(&content_bytes).is_err() {
        content_bytes.pop();
    }
    let content = String::from_utf8(content_bytes)
        .map_err(|_| WorkspaceError::BinaryOrInvalidUtf8(rel.clone()))?;

    let sha256 = format!("{:x}", hasher.finalize());
    let end_line = if returned_lines == 0 {
        start_line.saturating_sub(1)
    } else {
        start_line.saturating_add(returned_lines - 1)
    };
    let has_more = end_line < total_lines;
    let next_start_line = has_more.then_some(end_line.saturating_add(1));

    let snap = ReadFileSnapshot {
        sha256: sha256.clone(),
        mtime_ns: stat_mtime_ns(&st),
        size: st.st_size.max(0) as u64,
        head: head_hash,
    };

    let payload = serde_json::to_string(&json!({
        "ok": true,
        "path": rel,
        "start_line": start_line,
        "end_line": end_line,
        "lines_returned": returned_lines,
        "total_lines": total_lines,
        "has_more": has_more,
        "next_start_line": next_start_line,
        "output_truncated": output_capped,
        "line_ending": line_ending,
        "sha256": sha256,
        "short_sha256": &sha256[..12],
        "size_bytes": total_bytes,
        "content": content,
    }))
    .map_err(|e| WorkspaceError::Io(e.to_string()))?;

    let preview = Some(format!("read {rel} ({returned_lines}/{total_lines} lines)"));
    Ok((
        ToolResult::success(payload, preview, None, false, None),
        rel,
        snap,
    ))
}

fn load_dir_gitignore(dir: &SafeDir, dir_rel: &str) -> Option<Gitignore> {
    let fd = match openat2(
        &dir.fd,
        ".gitignore",
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    ) {
        Ok(fd) => fd,
        Err(_) => return None,
    };
    let Ok(st) = fstat(&fd) else {
        return None;
    };
    if FileType::from_raw_mode(st.st_mode as _) != FileType::RegularFile
        || st.st_dev != dir.root_dev
        || st.st_size < 0
        || (st.st_size as usize) > MAX_GITIGNORE_BYTES
    {
        return None;
    }
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match rustix::io::read(&fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > MAX_GITIGNORE_BYTES {
                    return None;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(Errno::INTR | Errno::AGAIN) => continue,
            Err(_) => return None,
        }
    }
    let Ok(text) = std::str::from_utf8(&raw) else {
        return None;
    };
    let virtual_root = if dir_rel.is_empty() {
        PathBuf::from("/__ws")
    } else {
        Path::new("/__ws").join(dir_rel)
    };
    let mut builder = GitignoreBuilder::new(&virtual_root);
    for line in text.lines() {
        let _ = builder.add_line(None, line);
    }
    builder.build().ok()
}

fn is_gitignored(stack: &[Gitignore], rel_path: &str, is_dir: bool) -> bool {
    let candidate = Path::new("/__ws").join(rel_path);
    for gi in stack.iter().rev() {
        match gi.matched(&candidate, is_dir) {
            Match::Ignore(_) => return true,
            Match::Whitelist(_) => return false,
            Match::None => {}
        }
    }
    false
}

/// Walk `start_dir_rel` under `root` safely using `openat2(BENEATH | NO_SYMLINKS | NO_XDEV)`,
/// `(st_dev, st_ino)` cycle detection, and stacked `.gitignore` evaluation.
fn walk_safe_files<F>(
    root: &SafeDir,
    start_dir_rel: Option<&str>,
    mut on_file: F,
) -> Result<(), WorkspaceError>
where
    F: FnMut(&SafeDir, &str, &str, &Stat) -> Result<bool, WorkspaceError>,
{
    let mut base_ignores = Vec::new();
    if let Some(gi) = load_dir_gitignore(root, "") {
        base_ignores.push(gi);
    }

    let start_dir = if let Some(sub) = start_dir_rel {
        let mut cur = root.dup_fd().map_err(map_lenrek_error)?;
        let mut cur_rel = String::new();
        for seg in sub.split('/') {
            let safe = open_subdir_segment(cur.as_fd(), seg, root.root_dev, sub)?;
            if cur_rel.is_empty() {
                cur_rel.push_str(seg);
            } else {
                cur_rel.push('/');
                cur_rel.push_str(seg);
            }
            if let Some(gi) = load_dir_gitignore(&safe, &cur_rel) {
                base_ignores.push(gi);
            }
            cur = safe.fd;
        }
        SafeDir {
            fd: cur,
            root_dev: root.root_dev,
        }
    } else {
        open_dir_safe(root, None)?
    };

    let start_st = fstat(&start_dir.fd).map_err(|e| WorkspaceError::Io(e.to_string()))?;
    let mut visited_dirs: HashSet<(u64, u64)> = HashSet::new();
    visited_dirs.insert((start_st.st_dev, start_st.st_ino));

    let mut stack = vec![(
        start_dir,
        start_dir_rel.unwrap_or("").to_string(),
        base_ignores,
    )];

    while let Some((dir, dir_rel, mut ignores)) = stack.pop() {
        if !dir_rel.is_empty()
            && Some(dir_rel.as_str()) != start_dir_rel
            && let Some(gi) = load_dir_gitignore(&dir, &dir_rel)
        {
            ignores.push(gi);
        }

        let raw_names = read_dir_raw(&dir.fd).map_err(map_lenrek_error)?;
        let mut names: Vec<String> = raw_names
            .into_iter()
            .filter_map(|c| c.into_string().ok())
            .collect();
        names.sort_unstable();

        // Push subdirectories in reverse order after processing files/dirs deterministically.
        let mut subdirs_to_push = Vec::new();
        for name in names {
            if name == ".git" || name == STORE_DIR {
                continue;
            }
            let child_rel = if dir_rel.is_empty() {
                name.clone()
            } else {
                format!("{dir_rel}/{name}")
            };
            let Ok(st) = statat(&dir.fd, &name, AtFlags::SYMLINK_NOFOLLOW) else {
                continue;
            };
            let ft = FileType::from_raw_mode(st.st_mode as _);
            match ft {
                FileType::Symlink => continue,
                FileType::Directory => {
                    if st.st_dev != root.root_dev {
                        continue;
                    }
                    if is_gitignored(&ignores, &child_rel, true) {
                        continue;
                    }
                    if !visited_dirs.insert((st.st_dev, st.st_ino)) {
                        continue;
                    }
                    let Ok(child_dir) =
                        open_subdir_segment(dir.fd.as_fd(), &name, root.root_dev, &child_rel)
                    else {
                        continue;
                    };
                    subdirs_to_push.push((child_dir, child_rel, ignores.clone()));
                }
                FileType::RegularFile => {
                    if st.st_dev != root.root_dev {
                        continue;
                    }
                    if is_gitignored(&ignores, &child_rel, false) {
                        continue;
                    }
                    if !on_file(&dir, &name, &child_rel, &st)? {
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
        for item in subdirs_to_push.into_iter().rev() {
            stack.push(item);
        }
    }
    Ok(())
}

pub fn glob_safe(root: &SafeDir, args: &Value) -> Result<ToolResult, WorkspaceError> {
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
    let dir_rel = normalize_dir_path(opt_str(args, "path")?.unwrap_or("."))?;
    let max_results = opt_usize(args, "max_results")?
        .unwrap_or(DEFAULT_GLOB_MAX_RESULTS)
        .clamp(1, MAX_GLOB_RESULTS);

    let mut matches = Vec::new();
    let mut truncated = false;
    let prefix = dir_rel.as_deref().map(|d| format!("{d}/"));

    walk_safe_files(root, dir_rel.as_deref(), |_dir, _leaf, rel, _st| {
        let rel_under = match &prefix {
            Some(p) => rel.strip_prefix(p).unwrap_or(rel),
            None => rel,
        };
        if matcher.is_match(rel_under) || matcher.is_match(rel) {
            if matches.len() >= max_results {
                truncated = true;
                return Ok(false);
            }
            matches.push(rel.to_string());
        }
        Ok(true)
    })?;

    let count = matches.len();
    let payload = serde_json::to_string(&json!({
        "ok": true,
        "pattern": pattern,
        "root": dir_rel.as_deref().unwrap_or("."),
        "matches": matches,
        "truncated": truncated,
    }))
    .map_err(|e| WorkspaceError::Io(e.to_string()))?;

    Ok(ToolResult::success(
        payload,
        Some(format!("glob found {count} match(es)")),
        None,
        false,
        None,
    ))
}

enum GrepMatcher {
    Plain(String),
    Regex(regex::Regex),
}

impl GrepMatcher {
    fn is_match(&self, line: &str) -> bool {
        match self {
            Self::Plain(q) => line.contains(q.as_str()),
            Self::Regex(re) => re.is_match(line),
        }
    }
}

struct GrepState {
    matcher: GrepMatcher,
    max_matches: usize,
    matches: Vec<Value>,
    truncated: bool,
    files_searched: usize,
    skipped_binary: usize,
    skipped_oversized: usize,
}

fn grep_single_file(
    dir: &SafeDir,
    leaf: &str,
    rel: &str,
    st: &Stat,
    state: &mut GrepState,
) -> Result<bool, WorkspaceError> {
    if st.st_size < 0 || (st.st_size as u64) > MAX_GREP_FILE_BYTES {
        state.skipped_oversized += 1;
        return Ok(true);
    }
    let fd = match openat2(
        &dir.fd,
        leaf,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    ) {
        Ok(fd) => fd,
        Err(_) => return Ok(true),
    };
    let Ok(fst) = fstat(&fd) else {
        return Ok(true);
    };
    if FileType::from_raw_mode(fst.st_mode as _) != FileType::RegularFile
        || fst.st_dev != dir.root_dev
        || fst.st_size < 0
        || (fst.st_size as u64) > MAX_GREP_FILE_BYTES
    {
        if fst.st_size >= 0 && (fst.st_size as u64) > MAX_GREP_FILE_BYTES {
            state.skipped_oversized += 1;
        }
        return Ok(true);
    }

    let mut raw = Vec::with_capacity((fst.st_size as usize).min(65536));
    let mut buf = [0u8; 16384];
    loop {
        match rustix::io::read(&fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if buf[..n].contains(&0) {
                    state.skipped_binary += 1;
                    return Ok(true);
                }
                if (raw.len() + n) as u64 > MAX_GREP_FILE_BYTES {
                    state.skipped_oversized += 1;
                    return Ok(true);
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(Errno::INTR | Errno::AGAIN) => continue,
            Err(_) => return Ok(true),
        }
    }
    let Ok(text) = std::str::from_utf8(&raw) else {
        state.skipped_binary += 1;
        return Ok(true);
    };
    state.files_searched += 1;

    for (idx, line) in text.lines().enumerate() {
        if state.matcher.is_match(line) {
            if state.matches.len() >= state.max_matches {
                state.truncated = true;
                return Ok(false);
            }
            let clipped: String = line.chars().take(MAX_GREP_LINE_CHARS).collect();
            state.matches.push(json!({
                "path": rel,
                "line": idx + 1,
                "text": clipped,
            }));
        }
    }
    Ok(true)
}

pub fn grep_safe(root: &SafeDir, args: &Value) -> Result<ToolResult, WorkspaceError> {
    grep_safe_with_limit(root, args, MAX_GREP_MATCHES)
}

pub fn grep_safe_with_limit(
    root: &SafeDir,
    args: &Value,
    max_search_matches: usize,
) -> Result<ToolResult, WorkspaceError> {
    let query = req_str(args, "query")?;
    if query.is_empty() {
        return Err(WorkspaceError::InvalidArguments(
            "grep query must be non-empty".to_string(),
        ));
    }
    let use_regex = opt_bool(args, "regex")?.unwrap_or(false);
    let match_cap = max_search_matches.max(1);
    let max_matches = opt_usize(args, "max_matches")?
        .unwrap_or_else(|| DEFAULT_GREP_MAX_MATCHES.min(match_cap))
        .clamp(1, match_cap);
    let matcher = if use_regex {
        GrepMatcher::Regex(
            RegexBuilder::new(query)
                .size_limit(1 << 20)
                .build()
                .map_err(|e| WorkspaceError::InvalidRegex(e.to_string()))?,
        )
    } else {
        GrepMatcher::Plain(query.to_string())
    };

    let raw_path = opt_str(args, "path")?.unwrap_or(".");
    let dir_opt = normalize_dir_path(raw_path)?;

    let mut state = GrepState {
        matcher,
        max_matches,
        matches: Vec::new(),
        truncated: false,
        files_searched: 0,
        skipped_binary: 0,
        skipped_oversized: 0,
    };

    // If `path` resolves directly to a regular file, search that file; otherwise walk directory.
    if let Some(ref rel) = dir_opt {
        let (pfd_owned, leaf) = match rel.rsplit_once('/') {
            Some((p, l)) => (Some(open_dir_safe(root, Some(p))?), l),
            None => (None, rel.as_str()),
        };
        let pfd = pfd_owned.as_ref().unwrap_or(root);
        let st = statat(&pfd.fd, leaf, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| map_openat2_err(e, rel))?;
        match FileType::from_raw_mode(st.st_mode as _) {
            FileType::Symlink => return Err(WorkspaceError::SymlinkRefused(rel.clone())),
            FileType::RegularFile => {
                if st.st_dev != root.root_dev {
                    return Err(WorkspaceError::CrossDevice(rel.clone()));
                }
                grep_single_file(pfd, leaf, rel, &st, &mut state)?;
            }
            FileType::Directory => {
                walk_safe_files(root, Some(rel.as_str()), |dir, leaf, child_rel, fst| {
                    grep_single_file(dir, leaf, child_rel, fst, &mut state)
                })?;
            }
            _ => return Err(WorkspaceError::NotRegularFile(rel.clone())),
        }
    } else {
        walk_safe_files(root, None, |dir, leaf, child_rel, fst| {
            grep_single_file(dir, leaf, child_rel, fst, &mut state)
        })?;
    }

    let count = state.matches.len();
    let payload = serde_json::to_string(&json!({
        "ok": true,
        "query": query,
        "regex": use_regex,
        "matches": state.matches,
        "truncated": state.truncated,
        "files_searched": state.files_searched,
        "skipped_binary": state.skipped_binary,
        "skipped_oversized": state.skipped_oversized,
    }))
    .map_err(|e| WorkspaceError::Io(e.to_string()))?;

    Ok(ToolResult::success(
        payload,
        Some(format!("grep found {count} match(es)")),
        None,
        false,
        None,
    ))
}

pub fn write_file_safe(
    root: &SafeDir,
    rel: &str,
    content: &str,
    expected_sha256: Option<&str>,
) -> Result<(String, bool, ReadFileSnapshot), WorkspaceError> {
    let norm = normalize_file_path(rel)?;
    let (parent_fd, leaf) = ensure_parent_dir_safe(root, &norm)?;
    let existing = inspect_target_leaf(root.root_dev, &parent_fd, &leaf, &norm)?;

    let (mode, prev_bytes) = if let Some(st) = existing {
        let (fd, _) = open_leaf_ro_safe(&parent_fd, &leaf, root.root_dev, &norm)?;
        let mut buf = Vec::new();
        let mut tmp = [0u8; 16384];
        loop {
            match rustix::io::read(&fd, &mut tmp) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(Errno::INTR | Errno::AGAIN) => continue,
                Err(e) => return Err(WorkspaceError::Io(e.to_string())),
            }
        }
        if let Some(exp) = expected_sha256 {
            let trimmed = exp.trim();
            let actual = sha256_hex(&buf);
            if !trimmed.eq_ignore_ascii_case(&actual) {
                return Err(WorkspaceError::Sha256Mismatch {
                    expected: trimmed.to_string(),
                    actual,
                });
            }
        }
        (st.st_mode & 0o777, Some(buf))
    } else {
        if let Some(exp) = expected_sha256 {
            return Err(WorkspaceError::Sha256Mismatch {
                expected: exp.trim().to_string(),
                actual: "missing".to_string(),
            });
        }
        (0o644, None)
    };

    let new_bytes = content.as_bytes();
    let changed = prev_bytes.as_deref() != Some(new_bytes);
    if changed {
        write_temp_and_renameat(&parent_fd, &leaf, new_bytes, mode)?;
    }

    let (_, new_st) = open_leaf_ro_safe(&parent_fd, &leaf, root.root_dev, &norm)?;
    let sha = sha256_hex(new_bytes);
    let snap = ReadFileSnapshot {
        sha256: sha.clone(),
        mtime_ns: stat_mtime_ns(&new_st),
        size: new_bytes.len() as u64,
        head: None,
    };
    Ok((sha, changed, snap))
}

pub fn parse_edit_args(
    args: &Value,
) -> Result<(String, Option<String>, Vec<EditHunk>), WorkspaceError> {
    let rel = normalize_file_path(req_str(args, "path")?)?;
    let expected_sha256 = opt_str(args, "expected_sha256")?.map(str::to_string);
    let edits_val = args
        .get("edits")
        .and_then(Value::as_array)
        .ok_or_else(|| WorkspaceError::InvalidArguments("missing `edits` array".to_string()))?;
    let mut edits = Vec::with_capacity(edits_val.len());
    for item in edits_val {
        edits.push(EditHunk {
            old_text: req_str(item, "old_text")?.to_string(),
            new_text: req_str(item, "new_text")?.to_string(),
        });
    }
    if edits.is_empty() {
        return Err(WorkspaceError::Patch(len_core::PatchError::EmptyEdits));
    }
    Ok((rel, expected_sha256, edits))
}

pub fn edit_file_safe_parsed(
    root: &SafeDir,
    rel: &str,
    expected_sha256: Option<String>,
    edits: Vec<EditHunk>,
) -> Result<(String, LineEnding, usize, String, ReadFileSnapshot), WorkspaceError> {
    let (fd, st) = open_file_ro_safe(root, rel)?;
    let original = read_file_fd_all_utf8(&fd, rel)?;
    drop(fd);

    let patch_res = apply_edits(
        &original,
        &EditRequest {
            expected_sha256,
            edits,
        },
    )?;

    let (parent_fd, leaf) = ensure_parent_dir_safe(root, rel)?;
    let _ = inspect_target_leaf(root.root_dev, &parent_fd, &leaf, rel)?;
    write_temp_and_renameat(
        &parent_fd,
        &leaf,
        patch_res.content.as_bytes(),
        st.st_mode & 0o777,
    )?;

    let (_, new_st) = open_leaf_ro_safe(&parent_fd, &leaf, root.root_dev, rel)?;
    let snap = ReadFileSnapshot {
        sha256: patch_res.sha256.clone(),
        mtime_ns: stat_mtime_ns(&new_st),
        size: patch_res.content.len() as u64,
        head: None,
    };
    Ok((
        rel.to_string(),
        patch_res.line_ending,
        patch_res.hunks_applied,
        patch_res.sha256,
        snap,
    ))
}

pub fn delete_file_safe(root: &SafeDir, rel: &str) -> Result<String, WorkspaceError> {
    let norm = normalize_file_path(rel)?;
    let (parent_fd, leaf) = match norm.rsplit_once('/') {
        Some((p, l)) => (open_dir_safe(root, Some(p))?.fd, l.to_string()),
        None => (root.dup_fd().map_err(map_lenrek_error)?, norm.clone()),
    };
    let Some(_) = inspect_target_leaf(root.root_dev, &parent_fd, &leaf, &norm)? else {
        return Err(WorkspaceError::NotFound(norm));
    };
    unlinkat(&parent_fd, &leaf, AtFlags::empty())
        .map_err(|e| WorkspaceError::Io(format!("unlink `{norm}`: {e}")))?;
    Ok(norm)
}

pub fn order_delta_entries<'a>(
    delta: &'a [DeltaEntry],
    law_a: Option<&LawConfig>,
    law_b: Option<&LawConfig>,
) -> Vec<&'a DeltaEntry> {
    let is_prot = |p: &str| {
        law_a.is_some_and(|la| is_protected(la, p)) || law_b.is_some_and(|lb| is_protected(lb, p))
    };
    let mut ordered = Vec::with_capacity(delta.len());
    ordered.extend(delta.iter().filter(|d| d.path == CONFIG_FILE));
    ordered.extend(
        delta
            .iter()
            .filter(|d| d.path != CONFIG_FILE && is_prot(&d.path)),
    );
    ordered.extend(
        delta
            .iter()
            .filter(|d| d.path != CONFIG_FILE && !is_prot(&d.path)),
    );
    ordered
}

pub fn build_unified_diff_preview(
    delta: &[DeltaEntry],
    old_src: &BlobSource<'_>,
    new_src: &BlobSource<'_>,
    law_a: Option<&LawConfig>,
    law_b: Option<&LawConfig>,
) -> Result<(String, bool), WorkspaceError> {
    build_unified_diff_preview_with(delta, old_src, |_| new_src, law_a, law_b)
}

#[derive(Default)]
pub(crate) struct UnifiedDiffAcc {
    out: String,
    lines_used: usize,
    truncated: bool,
}

impl UnifiedDiffAcc {
    pub(crate) fn is_full(&self) -> bool {
        self.lines_used >= MAX_DIFF_OUTPUT_LINES
    }

    pub(crate) fn mark_truncated(&mut self) {
        self.truncated = true;
    }

    pub(crate) fn push_entry(
        &mut self,
        path: &str,
        old_exists: bool,
        new_exists: bool,
        old_bytes: Option<&[u8]>,
        new_bytes: Option<&[u8]>,
    ) {
        if self.is_full() {
            self.truncated = true;
            return;
        }
        let header = match (old_exists, new_exists) {
            (false, true) => format!("+++ {path}\n"),
            (true, false) => format!("--- {path}\n"),
            _ => format!("~~~ {path}\n"),
        };
        self.out.push_str(&header);
        self.lines_used += 1;

        match (old_bytes, new_bytes) {
            (Some(ob), Some(nb)) if !ob.contains(&0) && !nb.contains(&0) => {
                if let (Ok(os), Ok(ns)) = (std::str::from_utf8(ob), std::str::from_utf8(nb)) {
                    let diff = TextDiff::from_lines(os, ns);
                    let udiff = diff
                        .unified_diff()
                        .context_radius(3)
                        .header(&format!("a/{path}"), &format!("b/{path}"))
                        .to_string();
                    for line in udiff.lines() {
                        if self.is_full() {
                            self.truncated = true;
                            break;
                        }
                        self.out.push_str(line);
                        self.out.push('\n');
                        self.lines_used += 1;
                    }
                } else {
                    self.out.push_str("  [binary file changed]\n");
                    self.lines_used += 1;
                }
            }
            _ => {
                self.out
                    .push_str("  [binary/large or symlink entry changed]\n");
                self.lines_used += 1;
            }
        }
    }

    pub(crate) fn finish(self) -> (String, bool) {
        (self.out, self.truncated)
    }
}

pub fn build_unified_diff_preview_with<'a>(
    delta: &[DeltaEntry],
    old_src: &BlobSource<'_>,
    pick_new_src: impl Fn(&str) -> &'a BlobSource<'a>,
    law_a: Option<&LawConfig>,
    law_b: Option<&LawConfig>,
) -> Result<(String, bool), WorkspaceError> {
    let ordered = order_delta_entries(delta, law_a, law_b);
    let mut acc = UnifiedDiffAcc::default();

    for d in ordered {
        if acc.is_full() {
            acc.mark_truncated();
            break;
        }
        let old_bytes = match &d.old {
            Some(Entry::File { sha256, .. }) => read_blob_capped(old_src, &d.path, sha256)?,
            _ => Some(Vec::new()),
        };
        let new_src = pick_new_src(&d.path);
        let new_bytes = match &d.new {
            Some(Entry::File { sha256, .. }) => read_blob_capped(new_src, &d.path, sha256)?,
            _ => Some(Vec::new()),
        };
        acc.push_entry(
            &d.path,
            d.old.is_some(),
            d.new.is_some(),
            old_bytes.as_deref(),
            new_bytes.as_deref(),
        );
    }
    Ok(acc.finish())
}

fn read_blob_capped(
    src: &BlobSource<'_>,
    rel: &str,
    sha256: &str,
) -> Result<Option<Vec<u8>>, WorkspaceError> {
    let res = match src {
        BlobSource::Dir(d) => d.read_file_capped(rel, MAX_DIFF_FILE_BYTES),
        BlobSource::Cas(c) => c.read_file_capped(sha256, MAX_DIFF_FILE_BYTES),
    };
    res.map(|(opt, _)| opt).map_err(map_lenrek_error)
}

pub fn format_delta_summary(
    delta: &[DeltaEntry],
    law_a: Option<&LawConfig>,
    law_b: Option<&LawConfig>,
) -> Vec<super::DiffEntryPreview> {
    order_delta_entries(delta, law_a, law_b)
        .into_iter()
        .map(|d| {
            let kind = match (&d.old, &d.new) {
                (None, Some(_)) => "added",
                (Some(_), None) => "deleted",
                _ => "modified",
            }
            .to_string();
            let layer = if d.path == CONFIG_FILE {
                "law"
            } else if law_a.is_some_and(|la| is_protected(la, &d.path))
                || law_b.is_some_and(|lb| is_protected(lb, &d.path))
            {
                "protected"
            } else {
                "world"
            }
            .to_string();
            super::DiffEntryPreview {
                path: d.path.clone(),
                kind,
                layer,
            }
        })
        .collect()
}

/// Tree fingerprint computed deterministically over tracked entries.
#[must_use]
pub fn compute_tree_fingerprint(tree: &Tree) -> String {
    let mut hasher = Sha256::new();
    for (k, v) in tree {
        hasher.update(k.as_bytes());
        hasher.update(b":");
        match v {
            Entry::File { sha256, exec } => {
                hasher.update(b"F:");
                hasher.update(sha256.as_bytes());
                hasher.update(if *exec { b":1\n" } else { b":0\n" });
            }
            Entry::Symlink { target } => {
                hasher.update(b"S:");
                hasher.update(target.as_bytes());
                hasher.update(b"\n");
            }
        }
    }
    format!("{:x}", hasher.finalize())
}

/// Choose `StageLocation::External` when `tmp_dir` and `ws` share the same Linux mount (`statx(MNT_ID)`),
/// or `StageLocation::InTargetParent` (`O_TMPFILE` + `linkat` / sibling rename) on cross-mount `EXDEV`.
pub fn select_stage_location<'a>(
    ws: &SafeDir,
    external_tmp: &'a SafeDir,
    in_target_prefix: &'a str,
) -> Result<StageLocation<'a>, WorkspaceError> {
    if same_mount_statx(ws, external_tmp)? {
        Ok(StageLocation::External(external_tmp))
    } else {
        Ok(StageLocation::InTargetParent {
            prefix: in_target_prefix,
        })
    }
}

pub fn same_mount_statx(a: &SafeDir, b: &SafeDir) -> Result<bool, WorkspaceError> {
    if a.root_dev != b.root_dev {
        return Ok(false);
    }
    let m1 = statx_mnt_id(&a.fd)?;
    let m2 = statx_mnt_id(&b.fd)?;
    Ok(match (m1, m2) {
        (Some(x), Some(y)) => x == y,
        _ => true,
    })
}

fn statx_mnt_id(fd: &OwnedFd) -> Result<Option<u64>, WorkspaceError> {
    match statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID) {
        Ok(stx) => {
            let has = StatxFlags::from_bits_retain(stx.stx_mask).contains(StatxFlags::MNT_ID);
            Ok(has.then_some(stx.stx_mnt_id))
        }
        Err(Errno::NOSYS | Errno::INVAL) => Ok(None),
        Err(e) => Err(WorkspaceError::Io(e.to_string())),
    }
}

/// Apply a delta across two `SafeDir` trees without `EXDEV` errors using `lenrek`'s `apply_delta_disk_with`.
pub fn apply_delta_safe(
    dst: &SafeDir,
    src: &BlobSource<'_>,
    stage: StageLocation<'_>,
    delta: &[DeltaEntry],
    source_law: Option<&LawConfig>,
    target_law: Option<&LawConfig>,
    unignored_put: UnignoredPutMode,
) -> Result<(), WorkspaceError> {
    apply_delta_disk_with(
        dst,
        src,
        stage,
        delta,
        source_law,
        target_law,
        unignored_put,
    )
    .map_err(map_lenrek_error)
}

/// Copy changed files between `base_tree` and `snap_tree` into `cas_dir` for per-turn checkpoints.
pub fn store_checkpoint_blobs(
    src_dir: &SafeDir,
    cas_dir: &SafeDir,
    delta_from_base: &[DeltaEntry],
) -> Result<(), WorkspaceError> {
    for d in delta_from_base {
        if let Some(Entry::File { sha256, .. }) = &d.new {
            lenrek::fs::store_blob_streaming(cas_dir, src_dir, &d.path, sha256)
                .map_err(map_lenrek_error)?;
        }
    }
    Ok(())
}

/// Restore `w_prime_dir` from `current_tree` back to `target_tree` using `target_cas` for shadow-modified
/// entries and `baseline_src` for entries reverting to baseline.
#[allow(clippy::too_many_arguments)]
pub fn restore_tree_from_checkpoint(
    w_prime_dir: &SafeDir,
    current_tree: &Tree,
    target_tree: &Tree,
    base_tree: &Tree,
    target_cas: &SafeDir,
    baseline_src: &BlobSource<'_>,
    stage_tmp: &SafeDir,
    law: &LawConfig,
) -> Result<(), WorkspaceError> {
    let full_delta = diff(current_tree, target_tree);
    if full_delta.is_empty() {
        return Ok(());
    }
    let stage_loc = select_stage_location(w_prime_dir, stage_tmp, ".len-ckpt")?;

    let mut deletes_and_shadow_puts: Delta = Vec::new();
    let mut baseline_puts: Delta = Vec::new();

    for d in full_delta {
        match &d.new {
            None => deletes_and_shadow_puts.push(d),
            Some(new_entry) => {
                if base_tree.get(&d.path) == Some(new_entry) {
                    baseline_puts.push(d);
                } else {
                    deletes_and_shadow_puts.push(d);
                }
            }
        }
    }

    if !deletes_and_shadow_puts.is_empty() {
        apply_delta_safe(
            w_prime_dir,
            &BlobSource::Cas(target_cas),
            stage_loc,
            &deletes_and_shadow_puts,
            Some(law),
            Some(law),
            UnignoredPutMode::PreserveIfMatchingOrRestore,
        )?;
    }
    if !baseline_puts.is_empty() {
        apply_delta_safe(
            w_prime_dir,
            baseline_src,
            stage_loc,
            &baseline_puts,
            Some(law),
            Some(law),
            UnignoredPutMode::PreserveIfMatchingOrRestore,
        )?;
    }
    Ok(())
}

/// Return the canonical empty `shadow_diff` tool result when no shadow is active.
pub fn no_active_shadow_diff_result() -> Result<ToolResult, WorkspaceError> {
    let payload = serde_json::to_string(&json!({
        "ok": true,
        "shadow_active": false,
        "changed_count": 0,
        "changes": [],
        "unified_diff": "",
    }))
    .map_err(|e| WorkspaceError::Io(e.to_string()))?;
    Ok(ToolResult::success(
        payload,
        Some("no active shadow".to_string()),
        None,
        false,
        None,
    ))
}

pub fn format_shadow_diff_result(
    shadow_id: super::ShadowId,
    delta: &[DeltaEntry],
    old_src: &BlobSource<'_>,
    new_src: &BlobSource<'_>,
    law_a: Option<&LawConfig>,
    law_b: Option<&LawConfig>,
) -> Result<ToolResult, WorkspaceError> {
    let (udiff, truncated) = build_unified_diff_preview(delta, old_src, new_src, law_a, law_b)?;
    let summary = format_delta_summary(delta, law_a, law_b);
    let count = summary.len();
    let payload = serde_json::to_string(&json!({
        "ok": true,
        "shadow_active": true,
        "changed_count": count,
        "changes": summary,
        "unified_diff": udiff,
        "truncated": truncated,
    }))
    .map_err(|e| WorkspaceError::Io(e.to_string()))?;
    Ok(ToolResult::success(
        payload,
        Some(format!("{count} pending change(s)")),
        Some(shadow_id),
        false,
        None,
    ))
}

pub fn confined_output_to_tool_result(
    out: &ConfinedOutput,
    shadow_id: super::ShadowId,
    mutation_applied: bool,
    fingerprint: String,
) -> Result<ToolResult, WorkspaceError> {
    let stdout_s = out.stdout.to_lossy_string();
    let stderr_s = out.stderr.to_lossy_string();
    let ok = !out.timed_out && !out.cancelled && out.exit_code == 0;
    let error_code = if out.cancelled {
        Some("cancelled".to_string())
    } else if out.timed_out {
        Some("timed_out".to_string())
    } else if out.exit_code != 0 {
        Some("command_failed".to_string())
    } else {
        None
    };

    let payload = serde_json::to_string(&json!({
        "ok": ok,
        "exit_code": out.exit_code,
        "timed_out": out.timed_out,
        "cancelled": out.cancelled,
        "stdout": stdout_s,
        "stderr": stderr_s,
        "mutation_applied": mutation_applied,
    }))
    .map_err(|e| WorkspaceError::Io(e.to_string()))?;

    Ok(ToolResult {
        ok,
        output_for_api: payload,
        preview: Some(if out.timed_out {
            "timed out".to_string()
        } else if out.cancelled {
            "cancelled".to_string()
        } else {
            format!("exit {}", out.exit_code)
        }),
        error_code,
        shadow_id: Some(shadow_id),
        mutation_applied,
        workspace_fingerprint: Some(fingerprint),
    })
}

/// Probe metadata (`size`, `mtime_ns`, `sha256`) of an existing regular file under `SafeDir`,
/// returning `Ok(None)` when absent and mapping non-regular/symlink/cross-device errors into
/// `WorkspaceError::StaleFileRead`.
pub fn probe_safe_dir_file_meta(
    dir: &SafeDir,
    rel: &str,
) -> Result<Option<(u64, i128, String)>, WorkspaceError> {
    let (fd, st) = match open_file_ro_safe(dir, rel) {
        Ok(res) => res,
        Err(WorkspaceError::NotFound(_)) => return Ok(None),
        Err(e) => {
            return Err(WorkspaceError::StaleFileRead {
                path: rel.to_string(),
                reason: e.to_string(),
            });
        }
    };
    let sha = sha256_fd(&fd)?;
    Ok(Some((st.st_size.max(0) as u64, stat_mtime_ns(&st), sha)))
}

/// Walk `shadow_dir` strictly via `openat2(BENEATH | NO_SYMLINKS | NO_XDEV)` and remove or
/// restore any entries matching `is_universally_denied_write_path` (git store or lenrek store).
pub fn clean_denied_paths_in_shadow(
    shadow_dir: &SafeDir,
    base_tree: &Tree,
    baseline_objs: Option<&SafeDir>,
    ws_root: &Path,
) -> Result<Vec<String>, WorkspaceError> {
    let mut cleaned = BTreeSet::new();
    let mut visited = HashSet::new();
    let root_st = fstat(&shadow_dir.fd).map_err(|e| WorkspaceError::Io(e.to_string()))?;
    visited.insert((root_st.st_dev, root_st.st_ino));
    let root_dir = SafeDir {
        fd: shadow_dir.dup_fd().map_err(map_lenrek_error)?,
        root_dev: shadow_dir.root_dev,
    };
    let mut stack = vec![(root_dir, String::new())];

    while let Some((dir, prefix)) = stack.pop() {
        let names = read_dir_raw(&dir.fd).map_err(map_lenrek_error)?;
        for raw in names {
            let Ok(name) = raw.into_string() else {
                continue;
            };
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let Ok(st) = statat(&dir.fd, &name, AtFlags::SYMLINK_NOFOLLOW) else {
                continue;
            };
            let ft = FileType::from_raw_mode(st.st_mode as _);
            if is_universally_denied_write_path(&rel) {
                let has_baseline = base_tree
                    .keys()
                    .any(|k| k == &rel || matches_prefix(k, &rel));
                if !has_baseline {
                    if ft == FileType::Directory {
                        remove_tree_force_in(&dir.fd, &name, None).map_err(map_lenrek_error)?;
                    } else {
                        unlinkat(&dir.fd, &name, AtFlags::empty()).map_err(|e| {
                            WorkspaceError::Io(format!("unlink denied `{rel}`: {e}"))
                        })?;
                    }
                    cleaned.insert(rel);
                } else if ft == FileType::Directory {
                    let objs = baseline_objs.ok_or_else(|| {
                        WorkspaceError::LawOrthogonalityViolation(format!(
                            "denied baseline path `{rel}` cannot be restored without CAS"
                        ))
                    })?;
                    let unignored_law = LawConfig::default();
                    let sub_dir = SafeDir {
                        fd: openat2(
                            &dir.fd,
                            &name,
                            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                            Mode::empty(),
                            ResolveFlags::BENEATH
                                | ResolveFlags::NO_SYMLINKS
                                | ResolveFlags::NO_XDEV,
                        )
                        .map_err(|e| WorkspaceError::Io(format!("open denied `{rel}`: {e}")))?,
                        root_dev: shadow_dir.root_dev,
                    };
                    let cur_sub = sub_dir
                        .scan_tree(&unignored_law)
                        .map_err(map_lenrek_error)?;
                    let mut expected_sub = Tree::new();
                    let sub_prefix = format!("{rel}/");
                    for (k, v) in base_tree {
                        if let Some(rest) = k.strip_prefix(&sub_prefix) {
                            expected_sub.insert(rest.to_string(), v.clone());
                        }
                    }
                    if cur_sub != expected_sub {
                        let restore_sub = diff(&cur_sub, &expected_sub);
                        for d in &restore_sub {
                            cleaned.insert(format!("{rel}/{}", d.path));
                        }
                        let stage_tmp = new_run_tmp(ws_root).map_err(map_lenrek_error)?;
                        let stage_dir =
                            SafeDir::open_root(&stage_tmp.path).map_err(map_lenrek_error)?;
                        let stage_loc =
                            select_stage_location(shadow_dir, &stage_dir, ".len-restore")?;
                        let full_delta: Delta = restore_sub
                            .into_iter()
                            .map(|mut d| {
                                d.path = format!("{rel}/{}", d.path);
                                d
                            })
                            .collect();
                        apply_delta_safe(
                            shadow_dir,
                            &BlobSource::Cas(objs),
                            stage_loc,
                            &full_delta,
                            None,
                            None,
                            UnignoredPutMode::PreserveIfMatchingOrRestore,
                        )?;
                    }
                } else if !base_tree.contains_key(&rel) {
                    unlinkat(&dir.fd, &name, AtFlags::empty())
                        .map_err(|e| WorkspaceError::Io(format!("unlink denied `{rel}`: {e}")))?;
                    cleaned.insert(rel);
                }
                continue;
            }
            if ft == FileType::Directory
                && st.st_dev == shadow_dir.root_dev
                && visited.insert((st.st_dev, st.st_ino))
                && let Ok(next_fd) = openat2(
                    &dir.fd,
                    &name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                    ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
                )
            {
                stack.push((
                    SafeDir {
                        fd: next_fd,
                        root_dev: shadow_dir.root_dev,
                    },
                    rel,
                ));
            }
        }
    }
    Ok(cleaned.into_iter().collect())
}

fn collect_existing_git_paths(w_prime: &Path) -> Vec<String> {
    let Ok(root) = SafeDir::open_root(w_prime) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    let mut visited = HashSet::new();
    if let Ok(root_st) = fstat(&root.fd) {
        visited.insert((root_st.st_dev, root_st.st_ino));
    }
    let mut stack = vec![(root, String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let Ok(names) = read_dir_raw(&dir.fd) else {
            continue;
        };
        for raw in names {
            let Ok(name) = raw.into_string() else {
                continue;
            };
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if name == ".git" {
                found.push(rel);
                continue;
            }
            if matches!(
                name.as_str(),
                STORE_DIR | "target" | "node_modules" | ".venv" | "__pycache__"
            ) {
                continue;
            }
            let Ok(st) = statat(&dir.fd, &name, AtFlags::SYMLINK_NOFOLLOW) else {
                continue;
            };
            if FileType::from_raw_mode(st.st_mode as _) == FileType::Directory
                && st.st_dev == dir.root_dev
                && visited.insert((st.st_dev, st.st_ino))
                && let Ok(sub) = open_subdir_segment(dir.fd.as_fd(), &name, dir.root_dev, &rel)
            {
                stack.push((sub, rel));
            }
        }
    }
    found
}

/// Execute an untrusted shell command strictly under `Profile::Actor` (NEVER `Profile::ActorHost`).
#[allow(clippy::too_many_arguments)]
pub fn run_confined_actor_command(
    ws_root: &Path,
    w_prime: &Path,
    law: &LawConfig,
    ro_bind_protected: bool,
    actor_read_allow: &[PathBuf],
    actor_cargo_home: Option<&Path>,
    exec_paths: &SandboxExecPaths,
    command: &str,
    timeout_secs: u64,
    cancel_fd: Option<BorrowedFd<'_>>,
) -> Result<ConfinedOutput, WorkspaceError> {
    let clamped_timeout = timeout_secs.clamp(1, MAX_COMMAND_TIMEOUT_SECS);
    let canon_w_live = fs::canonicalize(ws_root).map_err(WorkspaceError::from)?;
    let run_tmp = new_run_tmp(&canon_w_live).map_err(map_lenrek_error)?;
    let run_tmp_safe = SafeDir::open_root(&run_tmp.path).map_err(map_lenrek_error)?;
    let _home_dir = run_tmp_safe
        .ensure_subdir("home", 0o700)
        .map_err(map_lenrek_error)?;

    let sandbox_home = run_tmp.path.join("home");
    let cargo_target_dir = canon_w_live.join("target");
    let host_path = std::env::var_os("PATH")
        .and_then(|v| v.into_string().ok())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".to_string());

    let mut argv = vec![
        "env".to_string(),
        "-i".to_string(),
        format!("PATH={host_path}"),
        format!("HOME={}", sandbox_home.display()),
        format!("TMPDIR={}", run_tmp.path.display()),
        format!("PWD={}", canon_w_live.display()),
        format!("CARGO_TARGET_DIR={}", cargo_target_dir.display()),
    ];
    for var in ["TERM", "LANG", "LC_ALL"] {
        if let Some(val) = std::env::var_os(var).and_then(|v| v.into_string().ok())
            && !val.is_empty()
        {
            argv.push(format!("{var}={val}"));
        }
    }
    let validated_actor_read_allow = validate_and_expand_actor_read_allow(
        actor_read_allow,
        std::env::var_os("HOME").as_deref(),
    )?;
    if let Some(ch) = resolve_allowed_cargo_home(actor_cargo_home, &validated_actor_read_allow) {
        argv.push(format!("CARGO_HOME={}", ch.display()));
    }
    argv.push("/bin/sh".to_string());
    argv.push("-c".to_string());
    argv.push(command.to_string());

    let mut effective_law = law.clone();
    if ro_bind_protected {
        for git_rel in collect_existing_git_paths(w_prime) {
            if !effective_law.protect.iter().any(|p| p == &git_rel) {
                effective_law.protect.push(git_rel);
            }
        }
    }

    let exec_cfg = SandboxExecConfig {
        exec_arg: exec_paths.exec_arg.clone(),
        init_arg: exec_paths.init_arg.clone(),
        ro_bind_protected,
        actor_read_allow: validated_actor_read_allow,
    };
    let spec = ConfinedSpec {
        ws_path: &canon_w_live,
        w_prime,
        run_tmp: &run_tmp.path,
        profile: Profile::Actor,
        law: &effective_law,
        argv: &argv,
        exec_cfg: &exec_cfg,
        timeout_secs: Some(clamped_timeout),
    };

    match &exec_paths.helper_exe {
        None => run_confined_captured(&spec, cancel_fd).map_err(map_lenrek_error),
        #[cfg(test)]
        Some(helper) => test_helper::run_confined_via_helper(helper, &spec, cancel_fd),
        #[cfg(not(test))]
        Some(_) => Err(WorkspaceError::Sandbox(
            "external sandbox helper binary is only supported in unit tests".to_string(),
        )),
    }
}

fn path_has_parent_or_nul(p: &Path) -> bool {
    p.as_os_str().as_bytes().contains(&b'\0')
        || p.components().any(|c| matches!(c, Component::ParentDir))
}

fn resolve_allowed_cargo_home(
    explicit: Option<&Path>,
    actor_read_allow: &[PathBuf],
) -> Option<PathBuf> {
    let env_ch = std::env::var_os("CARGO_HOME");
    let env_home = std::env::var_os("HOME");
    resolve_allowed_cargo_home_from_env(
        explicit,
        actor_read_allow,
        env_ch.as_deref(),
        env_home.as_deref(),
    )
}

fn resolve_allowed_cargo_home_from_env(
    explicit: Option<&Path>,
    actor_read_allow: &[PathBuf],
    env_cargo_home: Option<&OsStr>,
    env_home: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        if !p.is_absolute() || path_has_parent_or_nul(p) {
            return None;
        }
        return fs::canonicalize(p).ok().or_else(|| Some(p.to_path_buf()));
    }
    let env_ch = env_cargo_home
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && !path_has_parent_or_nul(p))?;
    let home = env_home
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && !path_has_parent_or_nul(p));
    for allow in actor_read_allow {
        let Some(exp) = expand_allow_tilde(allow, home.as_deref()) else {
            continue;
        };
        if path_has_parent_or_nul(&exp) {
            continue;
        }
        if !(env_ch == exp || env_ch.starts_with(&exp)) {
            continue;
        }
        if let (Ok(canon_ch), Ok(canon_exp)) = (fs::canonicalize(&env_ch), fs::canonicalize(&exp)) {
            if canon_ch == canon_exp || canon_ch.starts_with(&canon_exp) {
                return Some(canon_ch);
            }
        } else if exp.symlink_metadata().is_err() {
            return Some(env_ch);
        }
    }
    None
}

fn validate_and_expand_actor_read_allow(
    entries: &[PathBuf],
    env_home: Option<&OsStr>,
) -> Result<Vec<PathBuf>, WorkspaceError> {
    let home = env_home
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && !path_has_parent_or_nul(p));
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        if path_has_parent_or_nul(entry) {
            return Err(WorkspaceError::InvalidPath(format!(
                "actor_read_allow entry `{}` contains forbidden `..` or NUL",
                entry.display()
            )));
        }
        let Some(exp) = expand_allow_tilde(entry, home.as_deref()) else {
            return Err(WorkspaceError::InvalidPath(format!(
                "actor_read_allow entry `{}` must be an absolute path or `~/...` with valid HOME",
                entry.display()
            )));
        };
        if path_has_parent_or_nul(&exp) {
            return Err(WorkspaceError::InvalidPath(format!(
                "expanded actor_read_allow entry `{}` contains forbidden `..` or NUL",
                exp.display()
            )));
        }
        out.push(exp);
    }
    Ok(out)
}

fn expand_allow_tilde(p: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let s = p.to_str()?;
    if let Some(rest) = s.strip_prefix("~/") {
        if rest.is_empty() {
            return None;
        }
        let h = home?;
        if h.is_absolute() {
            return Some(h.join(rest));
        }
        return None;
    }
    p.is_absolute().then(|| p.to_path_buf())
}

/// Run workspace `[[invariant]]` probes strictly under `Profile::Probe` after `AuthorizedLaw`.
pub fn run_probes_confined(
    ws_root: &Path,
    src: &BlobSource<'_>,
    tree: &Tree,
    auth: &AuthorizedLaw,
    has_store: bool,
    exec_paths: &SandboxExecPaths,
    cancel_fd: Option<BorrowedFd<'_>>,
) -> Result<ProbeReport, WorkspaceError> {
    let exec_cfg = SandboxExecConfig {
        exec_arg: exec_paths.exec_arg.clone(),
        init_arg: exec_paths.init_arg.clone(),
        ro_bind_protected: false,
        actor_read_allow: Vec::new(),
    };
    match &exec_paths.helper_exe {
        None => run_probes_with(
            ws_root,
            src,
            tree,
            auth,
            has_store,
            &exec_cfg,
            cancel_fd,
            |_| {},
        )
        .map_err(map_lenrek_error),
        #[cfg(test)]
        Some(helper) => test_helper::run_probes_via_helper(
            helper, ws_root, src, tree, auth, has_store, exec_paths, cancel_fd,
        ),
        #[cfg(not(test))]
        Some(_) => Err(WorkspaceError::Sandbox(
            "external sandbox helper binary is only supported in unit tests".to_string(),
        )),
    }
}

pub fn probe_outcomes_to_preview(outcomes: &[ProbeOutcome]) -> Vec<ProbeOutcomePreview> {
    outcomes
        .iter()
        .map(|o| ProbeOutcomePreview {
            name: o.name.clone(),
            weight: o.weight,
            passed: o.passed,
            exit_code: o.exit_code,
            tail: o.tail.clone(),
        })
        .collect()
}

#[cfg(test)]
mod test_helper {
    use std::collections::{BTreeSet, VecDeque};
    use std::ffi::OsString;
    use std::fs;
    use std::os::fd::{AsFd, BorrowedFd};
    use std::path::Path;
    use std::process::{Command, ExitStatus, Stdio};
    use std::time::{Duration, Instant};

    use lenrek::fs::{BlobSource, SafeDir, materialize_tree_nosync};
    use lenrek::kernel::{
        AuthorizedLaw, CONFIG_FILE, Tree, compute_energy, matches_prefix, normalize_rel_path,
    };
    use lenrek::sandbox::{
        CAPTURE_HEAD_BYTES, CAPTURE_TAIL_BYTES, ConfinedOutput, ConfinedSpec, ProbeOutcome,
        ProbeReport, Profile, SandboxExecConfig, new_run_tmp, new_work_shadow,
    };
    use rustix::event::{PollFd, PollFlags, Timespec};
    use rustix::fs::OFlags;
    use rustix::io::Errno;
    use rustix::process::{Pid, PidfdFlags, pidfd_open};

    use super::super::{SandboxExecPaths, WorkspaceError, map_lenrek_error};

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_probes_via_helper(
        helper: &Path,
        ws_root: &Path,
        src: &BlobSource<'_>,
        tree: &Tree,
        auth: &AuthorizedLaw,
        has_store: bool,
        exec_paths: &SandboxExecPaths,
        cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<ProbeReport, WorkspaceError> {
        if is_fd_cancelled(cancel_fd)? {
            return Err(WorkspaceError::Rejected("probes cancelled".to_string()));
        }
        let spec = auth.spec();
        let canon_w_live = fs::canonicalize(ws_root).map_err(WorkspaceError::from)?;
        let mut passed_set = BTreeSet::new();
        let mut outcomes = Vec::with_capacity(spec.invariant.len());

        let cfg = SandboxExecConfig {
            exec_arg: exec_paths.exec_arg.clone(),
            init_arg: exec_paths.init_arg.clone(),
            ro_bind_protected: false,
            actor_read_allow: Vec::new(),
        };

        for inv in &spec.invariant {
            if is_fd_cancelled(cancel_fd)? {
                return Err(WorkspaceError::Rejected("probes cancelled".to_string()));
            }
            let shadow = new_work_shadow(&canon_w_live, has_store).map_err(map_lenrek_error)?;
            let shadow_dir = SafeDir::open_root(&shadow.path).map_err(map_lenrek_error)?;
            materialize_tree_nosync(src, &shadow_dir, tree, true).map_err(map_lenrek_error)?;
            let run_tmp = new_run_tmp(&canon_w_live).map_err(map_lenrek_error)?;

            let cspec = ConfinedSpec {
                ws_path: &canon_w_live,
                w_prime: &shadow.path,
                run_tmp: &run_tmp.path,
                profile: Profile::Probe,
                law: &spec.law,
                argv: &inv.cmd,
                exec_cfg: &cfg,
                timeout_secs: None,
            };
            let out = run_confined_via_helper(helper, &cspec, cancel_fd)?;
            if out.cancelled {
                return Err(WorkspaceError::Rejected("probes cancelled".to_string()));
            }
            let passed = !out.timed_out && out.exit_code == 0;
            if passed {
                passed_set.insert(inv.name.clone());
            }
            let out_s = out.stdout.to_lossy_string();
            let err_s = out.stderr.to_lossy_string();
            let tail = match (out_s.is_empty(), err_s.is_empty()) {
                (true, true) => String::new(),
                (false, true) => out_s,
                (true, false) => err_s,
                (false, false) if out_s.ends_with('\n') => format!("{out_s}{err_s}"),
                (false, false) => format!("{out_s}\n{err_s}"),
            };
            outcomes.push(ProbeOutcome {
                name: inv.name.clone(),
                weight: inv.weight,
                passed,
                exit_code: out.exit_code,
                tail,
            });
        }

        let metrics = compute_energy(spec, &passed_set).map_err(map_lenrek_error)?;
        Ok(ProbeReport { metrics, outcomes })
    }

    fn collect_helper_ro_binds(spec: &ConfinedSpec<'_>) -> Result<Vec<String>, WorkspaceError> {
        let mut sorted = BTreeSet::new();
        sorted.insert(CONFIG_FILE.to_string());
        for p in &spec.law.protect {
            sorted.insert(normalize_rel_path(p).map_err(map_lenrek_error)?);
        }
        if spec.w_prime.join(".git").symlink_metadata().is_ok() {
            sorted.insert(".git".to_string());
        }
        let mut minimal: Vec<String> = Vec::with_capacity(sorted.len());
        for p in sorted {
            if minimal.iter().any(|anc| matches_prefix(&p, anc)) {
                continue;
            }
            minimal.push(p);
        }
        Ok(minimal)
    }

    pub(super) fn run_confined_via_helper(
        helper: &Path,
        spec: &ConfinedSpec<'_>,
        cancel_fd: Option<BorrowedFd<'_>>,
    ) -> Result<ConfinedOutput, WorkspaceError> {
        if spec.argv.is_empty() {
            return Err(WorkspaceError::InvalidArguments(
                "missing command".to_string(),
            ));
        }
        if is_fd_cancelled(cancel_fd)? {
            return Ok(ConfinedOutput {
                exit_code: 1,
                timed_out: false,
                cancelled: true,
                stdout: Default::default(),
                stderr: Default::default(),
            });
        }
        let timeout_secs = spec.timeout_secs.unwrap_or(spec.law.timeout_secs).max(1);
        let (status_r, status_w) = std::io::pipe().map_err(WorkspaceError::from)?;
        let (stdout_r, stdout_w) = std::io::pipe().map_err(WorkspaceError::from)?;
        let (stderr_r, stderr_w) = std::io::pipe().map_err(WorkspaceError::from)?;
        set_nonblock(&status_r)?;
        set_nonblock(&stdout_r)?;
        set_nonblock(&stderr_r)?;

        let prof_str = match spec.profile {
            Profile::Probe => "probe",
            Profile::Actor => "actor",
            Profile::ActorHost => {
                return Err(WorkspaceError::Sandbox(
                    "Profile::ActorHost is forbidden".to_string(),
                ));
            }
        };
        let mut cmd = Command::new(helper);
        cmd.arg(&spec.exec_cfg.exec_arg)
            .arg("--profile")
            .arg(prof_str)
            .arg("--w-live")
            .arg(spec.ws_path)
            .arg("--w-prime")
            .arg(spec.w_prime)
            .arg("--run-tmp")
            .arg(spec.run_tmp)
            .arg("--timeout")
            .arg(timeout_secs.to_string())
            .arg("--ppid")
            .arg(std::process::id().to_string())
            .arg("--init-arg")
            .arg(&spec.exec_cfg.init_arg);
        if spec.profile == Profile::Probe {
            for rp in &spec.law.read_allow {
                cmd.arg("--read").arg(rp);
            }
            for rw in &spec.law.rw_allow {
                cmd.arg("--rw").arg(rw);
            }
        } else {
            if spec.exec_cfg.ro_bind_protected {
                for rel in collect_helper_ro_binds(spec)? {
                    cmd.arg("--ro-bind").arg(rel);
                }
            }
            for arp in &spec.exec_cfg.actor_read_allow {
                cmd.arg("--actor-read").arg(arp);
            }
        }
        cmd.arg("--status-stdin").arg("--").args(spec.argv);

        const SAFE_VARS: &[&str] = &["PATH", "HOME", "USER", "LOGNAME", "LANG", "TERM", "TZ"];
        let clean_env: Vec<(OsString, OsString)> = std::env::vars_os()
            .filter(|(k, _)| {
                let ks = k.to_string_lossy();
                SAFE_VARS.contains(&ks.as_ref())
                    || ks.starts_with("LC_")
                    || (spec.profile == Profile::Probe
                        && spec.law.env_allow.iter().any(|a| a == &ks))
            })
            .collect();
        cmd.env_clear()
            .envs(clean_env)
            .stdin(Stdio::from(status_w))
            .stdout(Stdio::from(stdout_w))
            .stderr(Stdio::from(stderr_w));

        let mut child = cmd.spawn().map_err(WorkspaceError::from)?;
        drop(cmd);

        let pidfd = pidfd_open(Pid::from_child(&child), PidfdFlags::empty()).ok();
        let deadline = Instant::now().checked_add(Duration::from_secs(timeout_secs));
        let mut pipes = HelperPipes::new(status_r, stdout_r, stderr_r);
        let mut child_status: Option<ExitStatus> = None;
        let mut timed_out = false;
        let mut cancelled = false;

        while pipes.any_open() || child_status.is_none() {
            if child_status.is_none()
                && let Some(st) = child.try_wait().map_err(WorkspaceError::from)?
            {
                child_status = Some(st);
            }
            if !pipes.any_open() && child_status.is_some() {
                break;
            }
            if let Some(d) = deadline
                && Instant::now() >= d
            {
                timed_out = true;
                let _ = child.kill();
                if child_status.is_none() {
                    child_status = Some(child.wait().map_err(WorkspaceError::from)?);
                }
                pipes.drain_all()?;
                break;
            }

            let mut pfds = Vec::with_capacity(5);
            let mut tags = Vec::with_capacity(5);
            pipes.push_poll_fds(&mut pfds, &mut tags);
            if child_status.is_none()
                && let Some(ref pfd) = pidfd
            {
                pfds.push(PollFd::new(pfd, PollFlags::IN));
                tags.push(3u8);
            }
            if let Some(cfd) = cancel_fd {
                pfds.push(PollFd::from_borrowed_fd(cfd, PollFlags::IN));
                tags.push(4u8);
            }

            let rem = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            let ts = rem.map(|d| {
                Timespec::try_from(d).unwrap_or(Timespec {
                    tv_sec: i64::MAX,
                    tv_nsec: 0,
                })
            });
            match rustix::event::poll(&mut pfds, ts.as_ref()) {
                Ok(_) => {}
                Err(Errno::INTR) => continue,
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(WorkspaceError::Io(format!("poll sandbox child: {e}")));
                }
            }
            let mut cancel_ready = false;
            let mut pidfd_ready = false;
            for (pfd, tag) in pfds.iter().zip(tags.iter()) {
                if pfd.revents().is_empty() {
                    continue;
                }
                if *tag == 4
                    && pfd.revents().intersects(
                        PollFlags::IN | PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL,
                    )
                {
                    cancel_ready = true;
                } else if *tag == 3 {
                    pidfd_ready = true;
                }
            }
            drop(pfds);
            if cancel_ready {
                cancelled = true;
                let _ = child.kill();
                if child_status.is_none() {
                    child_status = Some(child.wait().map_err(WorkspaceError::from)?);
                }
                pipes.drain_all()?;
                break;
            }
            pipes.drain_all()?;
            if pidfd_ready && child_status.is_none() {
                child_status = child.try_wait().map_err(WorkspaceError::from)?;
            }
        }

        let st = match child_status {
            Some(st) => st,
            None => child.wait().map_err(WorkspaceError::from)?,
        };
        if !cancelled && st.code() == Some(124) {
            timed_out = true;
        }
        let (status_buf, stdout, stderr) = pipes.finish();
        if !cancelled && (!timed_out || status_buf.starts_with(b"E")) && status_buf != b"R" {
            let detail = if let Some(msg) = status_buf.strip_prefix(b"E") {
                String::from_utf8_lossy(msg).trim().to_string()
            } else if status_buf.is_empty() {
                format!("sandbox child terminated before exec ({st})")
            } else {
                format!(
                    "unexpected sandbox status ({:?}, {st})",
                    String::from_utf8_lossy(&status_buf)
                )
            };
            return Err(WorkspaceError::Sandbox(format!(
                "sandbox setup failed: {detail}"
            )));
        }
        Ok(ConfinedOutput {
            exit_code: if timed_out {
                124
            } else {
                st.code().unwrap_or(1)
            },
            timed_out,
            cancelled,
            stdout,
            stderr,
        })
    }

    fn set_nonblock(fd: &impl AsFd) -> Result<(), WorkspaceError> {
        let flags = rustix::fs::fcntl_getfl(fd).map_err(|e| WorkspaceError::Io(e.to_string()))?;
        rustix::fs::fcntl_setfl(fd, flags | OFlags::NONBLOCK)
            .map_err(|e| WorkspaceError::Io(e.to_string()))?;
        Ok(())
    }

    fn is_fd_cancelled(cancel_fd: Option<BorrowedFd<'_>>) -> Result<bool, WorkspaceError> {
        let Some(fd) = cancel_fd else {
            return Ok(false);
        };
        let mut pfd = [PollFd::from_borrowed_fd(fd, PollFlags::IN)];
        loop {
            match rustix::event::poll(
                &mut pfd,
                Some(&Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                }),
            ) {
                Ok(_) => {
                    return Ok(pfd[0].revents().intersects(
                        PollFlags::IN | PollFlags::HUP | PollFlags::ERR | PollFlags::NVAL,
                    ));
                }
                Err(Errno::INTR) => continue,
                Err(e) => return Err(WorkspaceError::Io(format!("poll cancel_fd: {e}"))),
            }
        }
    }

    struct HelperPipes {
        status_r: std::io::PipeReader,
        stdout_r: std::io::PipeReader,
        stderr_r: std::io::PipeReader,
        status_open: bool,
        stdout_open: bool,
        stderr_open: bool,
        status_buf: Vec<u8>,
        stdout_acc: HelperStreamAcc,
        stderr_acc: HelperStreamAcc,
    }

    impl HelperPipes {
        fn new(
            status_r: std::io::PipeReader,
            stdout_r: std::io::PipeReader,
            stderr_r: std::io::PipeReader,
        ) -> Self {
            Self {
                status_r,
                stdout_r,
                stderr_r,
                status_open: true,
                stdout_open: true,
                stderr_open: true,
                status_buf: Vec::new(),
                stdout_acc: HelperStreamAcc::default(),
                stderr_acc: HelperStreamAcc::default(),
            }
        }

        fn any_open(&self) -> bool {
            self.status_open || self.stdout_open || self.stderr_open
        }

        fn push_poll_fds<'a>(&'a self, pfds: &mut Vec<PollFd<'a>>, tags: &mut Vec<u8>) {
            if self.status_open {
                pfds.push(PollFd::new(&self.status_r, PollFlags::IN));
                tags.push(0);
            }
            if self.stdout_open {
                pfds.push(PollFd::new(&self.stdout_r, PollFlags::IN));
                tags.push(1);
            }
            if self.stderr_open {
                pfds.push(PollFd::new(&self.stderr_r, PollFlags::IN));
                tags.push(2);
            }
        }

        fn drain_all(&mut self) -> Result<(), WorkspaceError> {
            if self.status_open {
                let buf = &mut self.status_buf;
                drain_pipe_into(&self.status_r, &mut self.status_open, |chunk| {
                    let rem = 4096usize.saturating_sub(buf.len());
                    if rem > 0 {
                        buf.extend_from_slice(&chunk[..chunk.len().min(rem)]);
                    }
                })?;
            }
            if self.stdout_open {
                let acc = &mut self.stdout_acc;
                drain_pipe_into(&self.stdout_r, &mut self.stdout_open, |chunk| {
                    acc.push(chunk)
                })?;
            }
            if self.stderr_open {
                let acc = &mut self.stderr_acc;
                drain_pipe_into(&self.stderr_r, &mut self.stderr_open, |chunk| {
                    acc.push(chunk)
                })?;
            }
            Ok(())
        }

        fn finish(
            self,
        ) -> (
            Vec<u8>,
            lenrek::sandbox::CapturedStream,
            lenrek::sandbox::CapturedStream,
        ) {
            (
                self.status_buf,
                self.stdout_acc.finish(),
                self.stderr_acc.finish(),
            )
        }
    }

    fn drain_pipe_into(
        fd: &impl AsFd,
        open_flag: &mut bool,
        mut on_bytes: impl FnMut(&[u8]),
    ) -> Result<(), WorkspaceError> {
        let mut buf = [0u8; 8192];
        for _ in 0..8 {
            match rustix::io::read(fd, &mut buf) {
                Ok(0) => {
                    *open_flag = false;
                    return Ok(());
                }
                Ok(n) => on_bytes(&buf[..n]),
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => return Ok(()),
                Err(e) => return Err(WorkspaceError::Io(e.to_string())),
            }
        }
        Ok(())
    }

    #[derive(Default)]
    struct HelperStreamAcc {
        head: Vec<u8>,
        tail: VecDeque<u8>,
        total_bytes: u64,
        truncated: bool,
    }

    impl HelperStreamAcc {
        fn push(&mut self, mut chunk: &[u8]) {
            if chunk.is_empty() {
                return;
            }
            self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);
            if self.head.len() < CAPTURE_HEAD_BYTES {
                let take = (CAPTURE_HEAD_BYTES - self.head.len()).min(chunk.len());
                self.head.extend_from_slice(&chunk[..take]);
                chunk = &chunk[take..];
            }
            if chunk.is_empty() {
                return;
            }
            if chunk.len() >= CAPTURE_TAIL_BYTES {
                if !self.tail.is_empty() || chunk.len() > CAPTURE_TAIL_BYTES {
                    self.truncated = true;
                }
                self.tail.clear();
                self.tail.extend(&chunk[chunk.len() - CAPTURE_TAIL_BYTES..]);
            } else {
                let excess = (self.tail.len() + chunk.len()).saturating_sub(CAPTURE_TAIL_BYTES);
                if excess > 0 {
                    self.truncated = true;
                    self.tail.drain(..excess);
                }
                self.tail.extend(chunk);
            }
        }

        fn finish(self) -> lenrek::sandbox::CapturedStream {
            lenrek::sandbox::CapturedStream {
                head: self.head,
                tail: self.tail.into_iter().collect(),
                total_bytes: self.total_bytes,
                truncated: self.truncated,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn read_file_streams_past_64kib_and_detects_line_endings_and_binary() {
        let tmp = TempDir::new().unwrap();
        let root_path = fs::canonicalize(tmp.path()).unwrap();

        // Build a 2500-line CRLF file (~90 KiB) with multi-byte Georgian UTF-8 lines.
        let mut big = String::new();
        for i in 1..=2500 {
            big.push_str(&format!("line-{i:04}-გამარჯობა-0123456789abcdef\r\n"));
        }
        assert!(big.len() > 80 * 1024);
        fs::write(root_path.join("big.txt"), big.as_bytes()).unwrap();
        fs::write(root_path.join("bin.dat"), b"hello\x00world").unwrap();
        fs::write(root_path.join("bad_utf8.txt"), [0xff, 0xfe, b'\n']).unwrap();

        let root = SafeDir::open_root(&root_path).unwrap();
        let (res, rel, snap) = read_file_safe(
            &root,
            &json!({"path": "big.txt", "start_line": 2000, "max_lines": 50}),
            None,
        )
        .unwrap();
        assert_eq!(rel, "big.txt");
        assert!(res.ok);
        let parsed: Value = serde_json::from_str(&res.output_for_api).unwrap();
        assert_eq!(parsed["start_line"], 2000);
        assert_eq!(parsed["end_line"], 2049);
        assert_eq!(parsed["total_lines"], 2500);
        assert_eq!(parsed["has_more"], true);
        assert_eq!(parsed["line_ending"], "crlf");
        assert_eq!(parsed["sha256"], sha256_hex(big.as_bytes()));
        assert_eq!(snap.sha256, sha256_hex(big.as_bytes()));
        assert!(
            parsed["content"]
                .as_str()
                .unwrap()
                .starts_with("line-2000-გამარჯობა")
        );

        let bin_err = read_file_safe(&root, &json!({"path": "bin.dat"}), None).unwrap_err();
        assert!(matches!(bin_err, WorkspaceError::BinaryOrInvalidUtf8(_)));
        let utf8_err = read_file_safe(&root, &json!({"path": "bad_utf8.txt"}), None).unwrap_err();
        assert!(matches!(utf8_err, WorkspaceError::BinaryOrInvalidUtf8(_)));
    }

    #[test]
    fn grep_and_glob_guard_symlink_cycles_respect_gitignore_and_skip_binary_oversized() {
        let tmp = TempDir::new().unwrap();
        let root_path = fs::canonicalize(tmp.path()).unwrap();
        fs::write(root_path.join(".gitignore"), "ignored_dir/\n*.log\n").unwrap();
        fs::create_dir_all(root_path.join("src")).unwrap();
        fs::create_dir_all(root_path.join("ignored_dir")).unwrap();
        fs::create_dir_all(root_path.join(".git")).unwrap();
        fs::write(root_path.join(".git/HEAD"), "needle\n").unwrap();
        fs::write(root_path.join("ignored_dir/skip.rs"), "needle\n").unwrap();
        fs::write(root_path.join("app.log"), "needle\n").unwrap();
        fs::write(root_path.join("src/a.rs"), "fn hit() { // needle }\n").unwrap();
        fs::write(root_path.join("src/bin.o"), b"\x00needle\x00").unwrap();
        // > 2 MiB oversized file with repeated needle should be skipped without exhausting quota
        let big = "needle\n".repeat(400_000);
        fs::write(root_path.join("src/huge.txt"), big.as_bytes()).unwrap();

        // Symlink cycle back to root and sibling symlink inside src/
        symlink(&root_path, root_path.join("src/loop_root")).unwrap();
        symlink(root_path.join("src/a.rs"), root_path.join("src/link_a.rs")).unwrap();

        let root = SafeDir::open_root(&root_path).unwrap();

        let glob_res = glob_safe(&root, &json!({"pattern": "**/*.rs"})).unwrap();
        let glob_v: Value = serde_json::from_str(&glob_res.output_for_api).unwrap();
        assert_eq!(glob_v["matches"], json!(["src/a.rs"]));

        let grep_res = grep_safe(&root, &json!({"query": "needle", "max_matches": 10})).unwrap();
        let grep_v: Value = serde_json::from_str(&grep_res.output_for_api).unwrap();
        assert_eq!(grep_v["matches"].as_array().unwrap().len(), 1);
        assert_eq!(grep_v["matches"][0]["path"], "src/a.rs");
        assert_eq!(grep_v["skipped_binary"], 1);
        assert_eq!(grep_v["skipped_oversized"], 1);

        // Direct read/grep on symlink fails closed
        let sym_read = read_file_safe(&root, &json!({"path": "src/link_a.rs"}), None).unwrap_err();
        assert!(matches!(sym_read, WorkspaceError::SymlinkRefused(_)));
        let sym_grep =
            grep_safe(&root, &json!({"query": "hit", "path": "src/link_a.rs"})).unwrap_err();
        assert!(matches!(sym_grep, WorkspaceError::SymlinkRefused(_)));
    }

    #[test]
    fn write_and_edit_use_temp_renameat_preserving_hardlinks_and_crlf() {
        let tmp = TempDir::new().unwrap();
        let root_path = fs::canonicalize(tmp.path()).unwrap();
        fs::write(root_path.join("orig.txt"), "hello\r\nworld\r\n").unwrap();
        fs::hard_link(
            root_path.join("orig.txt"),
            root_path.join("hardlink_peer.txt"),
        )
        .unwrap();

        let root = SafeDir::open_root(&root_path).unwrap();
        let (edit_rel, edit_sha, edit_hunks) = parse_edit_args(&json!({
            "path": "orig.txt",
            "edits": [{"old_text": "world", "new_text": "rust"}]
        }))
        .unwrap();
        let edit_res = edit_file_safe_parsed(&root, &edit_rel, edit_sha, edit_hunks).unwrap();
        assert_eq!(edit_res.1, LineEnding::Crlf);
        assert_eq!(
            fs::read_to_string(root_path.join("orig.txt")).unwrap(),
            "hello\r\nrust\r\n"
        );
        // Hardlink peer must remain untouched!
        assert_eq!(
            fs::read_to_string(root_path.join("hardlink_peer.txt")).unwrap(),
            "hello\r\nworld\r\n"
        );

        write_file_safe(&root, "orig.txt", "replaced\n", None).unwrap();
        assert_eq!(
            fs::read_to_string(root_path.join("orig.txt")).unwrap(),
            "replaced\n"
        );
        assert_eq!(
            fs::read_to_string(root_path.join("hardlink_peer.txt")).unwrap(),
            "hello\r\nworld\r\n"
        );

        // Symlink write & delete refused
        symlink(root_path.join("orig.txt"), root_path.join("sym.txt")).unwrap();
        assert!(matches!(
            write_file_safe(&root, "sym.txt", "x", None).unwrap_err(),
            WorkspaceError::SymlinkRefused(_)
        ));
        assert!(matches!(
            delete_file_safe(&root, "sym.txt").unwrap_err(),
            WorkspaceError::SymlinkRefused(_)
        ));

        // FIFO refuses immediately via O_NONBLOCK + RegularFile check (never hangs!)
        let fifo_path = root_path.join("pipe.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(matches!(
            read_file_safe(&root, &json!({"path": "pipe.fifo"}), None).unwrap_err(),
            WorkspaceError::NotRegularFile(_)
        ));
        let listed = list_dir_safe(&root, &json!({"path": ".", "show_hidden": false})).unwrap();
        assert!(listed.ok);

        // Non-directory parent segment in ensure_parent_dir_safe must return InvalidPath (matching open_dir_safe)
        let parent_err = ensure_parent_dir_safe(&root, "orig.txt/child.txt").unwrap_err();
        assert!(
            matches!(parent_err, WorkspaceError::InvalidPath(_)),
            "expected InvalidPath, got {parent_err:?}"
        );
    }

    #[test]
    fn read_file_paginates_single_line_over_128kib_without_infinite_loop() {
        let tmp = TempDir::new().unwrap();
        let root_path = fs::canonicalize(tmp.path()).unwrap();

        // Single line > 300 KiB (spans 5 x 64 KiB read chunks before `\n`), followed by line 2.
        let huge_line = "x".repeat(300 * 1024);
        let content = format!("{huge_line}\nsecond-line\n");
        fs::write(root_path.join("huge_line.txt"), content.as_bytes()).unwrap();

        // Also test a > 300 KiB single line with NO trailing newline, and a short line 1 + huge line 2.
        fs::write(root_path.join("huge_no_nl.txt"), huge_line.as_bytes()).unwrap();
        let two_lines = format!("first\n{huge_line}\nthird\n");
        fs::write(root_path.join("two_lines.txt"), two_lines.as_bytes()).unwrap();

        let root = SafeDir::open_root(&root_path).unwrap();

        // 1. Page 1 at start_line=1 must return end_line=1 and next_start_line=Some(2)
        let (res1, _, _) = read_file_safe(
            &root,
            &json!({"path": "huge_line.txt", "start_line": 1}),
            None,
        )
        .unwrap();
        let p1: Value = serde_json::from_str(&res1.output_for_api).unwrap();
        assert_eq!(p1["lines_returned"], 1);
        assert_eq!(p1["end_line"], 1);
        assert_eq!(p1["total_lines"], 2);
        assert_eq!(p1["has_more"], true);
        assert_eq!(p1["next_start_line"], 2);
        assert_eq!(p1["output_truncated"], true);
        assert_eq!(
            p1["content"].as_str().unwrap().len(),
            MAX_READ_FILE_OUTPUT_BYTES
        );

        // Page 2 advances cleanly to line 2
        let (res2, _, _) = read_file_safe(
            &root,
            &json!({"path": "huge_line.txt", "start_line": 2}),
            None,
        )
        .unwrap();
        let p2: Value = serde_json::from_str(&res2.output_for_api).unwrap();
        assert_eq!(p2["lines_returned"], 1);
        assert_eq!(p2["end_line"], 2);
        assert_eq!(p2["has_more"], false);
        assert!(p2["next_start_line"].is_null());
        assert_eq!(p2["content"], "second-line\n");

        // 2. Single huge line without trailing `\n`
        let (res_no_nl, _, _) = read_file_safe(
            &root,
            &json!({"path": "huge_no_nl.txt", "start_line": 1}),
            None,
        )
        .unwrap();
        let pn: Value = serde_json::from_str(&res_no_nl.output_for_api).unwrap();
        assert_eq!(pn["lines_returned"], 1);
        assert_eq!(pn["end_line"], 1);
        assert_eq!(pn["has_more"], false);
        assert!(pn["next_start_line"].is_null());
        assert_eq!(pn["output_truncated"], true);

        // 3. Short line 1 + huge line 2 spanning >=3 chunks: pagination advances past line 2 to 3
        let (res_two, _, _) = read_file_safe(
            &root,
            &json!({"path": "two_lines.txt", "start_line": 1}),
            None,
        )
        .unwrap();
        let pt: Value = serde_json::from_str(&res_two.output_for_api).unwrap();
        assert_eq!(pt["lines_returned"], 2);
        assert_eq!(pt["end_line"], 2);
        assert_eq!(pt["has_more"], true);
        assert_eq!(pt["next_start_line"], 3);
        assert_eq!(pt["output_truncated"], true);
    }

    #[test]
    fn read_file_handles_usize_max_start_line_and_multibyte_utf8_at_128kib_boundary() {
        let tmp = TempDir::new().unwrap();
        let root_path = fs::canonicalize(tmp.path()).unwrap();

        // 1. Line 1 = 131,070 bytes (131,069 'a' + '\n'), Line 2 = 3-byte UTF-8 'გ' + '\n', Line 3 = "after\n"
        //    ('გ' straddles the 131,072-byte cap and 64 KiB chunk 2/3 boundary)
        let line1 = "a".repeat(131_069);
        let boundary_with_nl = format!("{line1}\nგ\nafter\n");
        assert_eq!(line1.len() + 1, 131_070);
        fs::write(root_path.join("utf8_cap.txt"), boundary_with_nl.as_bytes()).unwrap();

        // Also test when line 2 is final line without trailing '\n'
        let boundary_no_nl = format!("{line1}\nგ");
        fs::write(
            root_path.join("utf8_cap_no_nl.txt"),
            boundary_no_nl.as_bytes(),
        )
        .unwrap();

        let root = SafeDir::open_root(&root_path).unwrap();

        // start_line = usize::MAX must never panic or overflow
        let (max_res, _, _) = read_file_safe(
            &root,
            &json!({"path": "utf8_cap.txt", "start_line": usize::MAX}),
            None,
        )
        .unwrap();
        let max_v: Value = serde_json::from_str(&max_res.output_for_api).unwrap();
        assert_eq!(max_v["lines_returned"], 0);
        assert_eq!(max_v["has_more"], false);
        assert!(max_v["next_start_line"].is_null());
        assert_eq!(max_v["content"], "");

        // Page 1 stops cleanly after line 1 and resumes at line 2 (never skipping 'გ')
        let (p1_res, _, _) = read_file_safe(
            &root,
            &json!({"path": "utf8_cap.txt", "start_line": 1}),
            None,
        )
        .unwrap();
        let p1: Value = serde_json::from_str(&p1_res.output_for_api).unwrap();
        assert_eq!(p1["lines_returned"], 1);
        assert_eq!(p1["end_line"], 1);
        assert_eq!(p1["total_lines"], 3);
        assert_eq!(p1["has_more"], true);
        assert_eq!(p1["next_start_line"], 2);
        assert_eq!(p1["output_truncated"], true);
        assert_eq!(p1["content"].as_str().unwrap().len(), 131_070);

        let (p2_res, _, _) = read_file_safe(
            &root,
            &json!({"path": "utf8_cap.txt", "start_line": 2}),
            None,
        )
        .unwrap();
        let p2: Value = serde_json::from_str(&p2_res.output_for_api).unwrap();
        assert_eq!(p2["lines_returned"], 2);
        assert_eq!(p2["end_line"], 3);
        assert_eq!(p2["has_more"], false);
        assert_eq!(p2["content"], "გ\nafter\n");

        // Final line without trailing '\n' also must not be skipped
        let (pn1_res, _, _) = read_file_safe(
            &root,
            &json!({"path": "utf8_cap_no_nl.txt", "start_line": 1}),
            None,
        )
        .unwrap();
        let pn1: Value = serde_json::from_str(&pn1_res.output_for_api).unwrap();
        assert_eq!(pn1["lines_returned"], 1);
        assert_eq!(pn1["end_line"], 1);
        assert_eq!(pn1["has_more"], true);
        assert_eq!(pn1["next_start_line"], 2);

        let (pn2_res, _, _) = read_file_safe(
            &root,
            &json!({"path": "utf8_cap_no_nl.txt", "start_line": 2}),
            None,
        )
        .unwrap();
        let pn2: Value = serde_json::from_str(&pn2_res.output_for_api).unwrap();
        assert_eq!(pn2["lines_returned"], 1);
        assert_eq!(pn2["content"], "გ");
    }

    #[test]
    fn cargo_home_resolution_rejects_parent_traversal_and_symlink_escapes() {
        let tmp = TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let allowed_cargo = root.join("allowed/.cargo");
        let secret_ssh = root.join("allowed/.ssh");
        fs::create_dir_all(&allowed_cargo).unwrap();
        fs::create_dir_all(&secret_ssh).unwrap();
        symlink(&secret_ssh, allowed_cargo.join("escape_link")).unwrap();

        let allow_list = vec![allowed_cargo.clone()];

        // 1. `..` traversal in CARGO_HOME must be rejected
        let traversal = allowed_cargo.join("../.ssh");
        assert_eq!(
            resolve_allowed_cargo_home_from_env(
                None,
                &allow_list,
                Some(traversal.as_os_str()),
                Some(root.as_os_str()),
            ),
            None
        );

        // 2. Symlink escape inside allowed prefix must be rejected after canonicalization
        let sym_escape = allowed_cargo.join("escape_link");
        assert_eq!(
            resolve_allowed_cargo_home_from_env(
                None,
                &allow_list,
                Some(sym_escape.as_os_str()),
                Some(root.as_os_str()),
            ),
            None
        );

        // 3. `..` in actor_read_allow entry must be rejected
        let bad_allow = vec![allowed_cargo.join("../.ssh")];
        assert_eq!(
            resolve_allowed_cargo_home_from_env(
                None,
                &bad_allow,
                Some(secret_ssh.as_os_str()),
                Some(root.as_os_str()),
            ),
            None
        );

        // 4. Valid path under allowed prefix succeeds
        assert_eq!(
            resolve_allowed_cargo_home_from_env(
                None,
                &allow_list,
                Some(allowed_cargo.as_os_str()),
                Some(root.as_os_str()),
            ),
            Some(allowed_cargo.clone())
        );

        // 5. Explicit CARGO_HOME with `..` is rejected; valid explicit succeeds
        assert_eq!(
            resolve_allowed_cargo_home_from_env(
                Some(&traversal),
                &allow_list,
                None,
                Some(root.as_os_str()),
            ),
            None
        );
        assert_eq!(
            resolve_allowed_cargo_home_from_env(
                Some(&allowed_cargo),
                &allow_list,
                None,
                Some(root.as_os_str()),
            ),
            Some(allowed_cargo)
        );
    }

    #[test]
    fn list_dir_reports_entry_kinds_hidden_filter_and_grep_handles_regex() {
        let tmp = TempDir::new().unwrap();
        let root_path = fs::canonicalize(tmp.path()).unwrap();
        fs::create_dir_all(root_path.join("subdir")).unwrap();
        fs::write(root_path.join("alpha.txt"), "hello world 123\n").unwrap();
        fs::write(root_path.join(".hidden"), "secret\n").unwrap();
        symlink(root_path.join("alpha.txt"), root_path.join("link.txt")).unwrap();

        let root = SafeDir::open_root(&root_path).unwrap();

        // show_hidden = false omits dotfile, reports exact kinds and file size
        let listed = list_dir_safe(&root, &json!({"path": ".", "show_hidden": false})).unwrap();
        assert!(listed.ok);
        let lv: Value = serde_json::from_str(&listed.output_for_api).unwrap();
        assert_eq!(lv["total_entries"], 3);
        let entries = lv["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(
            entries[0],
            json!({"name": "alpha.txt", "kind": "file", "size": 16})
        );
        assert_eq!(entries[1], json!({"name": "link.txt", "kind": "symlink"}));
        assert_eq!(entries[2], json!({"name": "subdir", "kind": "dir"}));

        // show_hidden = true includes .hidden
        let listed_hidden =
            list_dir_safe(&root, &json!({"path": ".", "show_hidden": true})).unwrap();
        let lhv: Value = serde_json::from_str(&listed_hidden.output_for_api).unwrap();
        assert_eq!(lhv["total_entries"], 4);
        assert!(
            lhv["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["name"] == ".hidden" && e["kind"] == "file")
        );

        // grep with regex: true matches and invalid regex returns InvalidRegex
        let re_ok = grep_safe(&root, &json!({"query": "world\\s+\\d+", "regex": true})).unwrap();
        let rv: Value = serde_json::from_str(&re_ok.output_for_api).unwrap();
        assert_eq!(rv["regex"], true);
        assert_eq!(rv["matches"].as_array().unwrap().len(), 1);
        assert_eq!(rv["matches"][0]["path"], "alpha.txt");

        let re_err = grep_safe(&root, &json!({"query": "[unclosed", "regex": true})).unwrap_err();
        assert!(matches!(re_err, WorkspaceError::InvalidRegex(_)));

        let (capped_read, _, _) =
            read_file_safe_with_limit(&root, &json!({"path": "alpha.txt"}), None, 4).unwrap();
        let capped_v: Value = serde_json::from_str(&capped_read.output_for_api).unwrap();
        assert!(capped_v["content"].as_str().unwrap().len() <= 4);

        let home_dir = root_path.join("home_test");
        let expanded = validate_and_expand_actor_read_allow(
            &[PathBuf::from("~/.cargo/bin")],
            Some(home_dir.as_os_str()),
        )
        .unwrap();
        assert_eq!(expanded, vec![home_dir.join(".cargo/bin")]);
        assert!(
            validate_and_expand_actor_read_allow(
                &[PathBuf::from("~/../.ssh")],
                Some(home_dir.as_os_str()),
            )
            .is_err()
        );
    }
}

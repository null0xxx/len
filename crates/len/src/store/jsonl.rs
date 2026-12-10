//! Framed DAG JSONL session log with pure-Rust Castagnoli CRC-32C.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use len_core::Turn;
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{Mode, OFlags, SeekFrom, fdatasync, fsync, ftruncate, openat, seek};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use ulid::Ulid;

use super::{
    StoreError, StoreResult, ensure_secure_dir_0700, io_err, open_existing_dir_0700,
    open_secure_file_0600, verify_file_mode, write_all_fd,
};

pub const RECORD_VERSION: u16 = 1;
pub const MAX_JSONL_LINE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SESSION_FILE_BYTES: u64 = 256 * 1024 * 1024;
const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

/// Pure-Rust Castagnoli CRC-32C checksum (reflected polynomial `0x82F63B78`).
#[must_use]
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = CRC32C_TABLE[idx] ^ (crc >> 8);
    }
    !crc
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForkOrigin {
    pub source_session_id: String,
    pub source_record_id: String,
    pub source_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionMeta {
    pub workspace_root: Option<String>,
    pub model: Option<String>,
    pub system_prompt: String,
    pub forked_from: Option<ForkOrigin>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RecordKind {
    SessionStart {
        session_id: String,
        workspace_root: Option<String>,
        model: Option<String>,
        system_prompt: String,
        forked_from: Option<ForkOrigin>,
    },
    Turn {
        turn: Turn,
    },
    Compaction {
        first_active_turn: usize,
        compacted_summary: Option<String>,
        pinned_state_block: Option<String>,
        dropped_turns: usize,
        stubbed_tool_outputs: usize,
    },
    Head {
        target_id: String,
        target_seq: u64,
        reason: Option<String>,
    },
    Recovery {
        truncated_from_bytes: u64,
        truncated_to_bytes: u64,
        reason: String,
    },
    Fork {
        source_session_id: String,
        source_record_id: String,
        source_seq: u64,
        materialized_turns: usize,
    },
    MetaUpdate {
        model: Option<String>,
        workspace_root: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordEnvelope {
    pub v: u16,
    pub seq: u64,
    pub id: String,
    pub parent_id: Option<String>,
    pub ts: String,
    pub crc32c: u32,
    pub kind: RecordKind,
}

impl RecordEnvelope {
    /// Encode record in canonical field order with Castagnoli CRC-32C computed over the frame.
    pub fn encode_line(&self, path: &Path) -> StoreResult<(String, u32)> {
        let id_json = serde_json::to_string(&self.id).map_err(|e| StoreError::Io {
            path: Some(path.to_path_buf()),
            detail: e.to_string(),
        })?;
        let parent_json = serde_json::to_string(&self.parent_id).map_err(|e| StoreError::Io {
            path: Some(path.to_path_buf()),
            detail: e.to_string(),
        })?;
        let ts_json = serde_json::to_string(&self.ts).map_err(|e| StoreError::Io {
            path: Some(path.to_path_buf()),
            detail: e.to_string(),
        })?;
        let kind_json = serde_json::to_string(&self.kind).map_err(|e| StoreError::Io {
            path: Some(path.to_path_buf()),
            detail: e.to_string(),
        })?;

        let prefix = format!(
            r#"{{"v":{},"seq":{},"id":{id_json},"parent_id":{parent_json},"ts":{ts_json},"crc32c":"#,
            self.v, self.seq
        );
        let suffix = format!(r#","kind":{kind_json}}}"#);

        let mut zeroed = String::with_capacity(prefix.len() + 1 + suffix.len());
        zeroed.push_str(&prefix);
        zeroed.push('0');
        zeroed.push_str(&suffix);
        let checksum = crc32c(zeroed.as_bytes());

        let mut line = String::with_capacity(prefix.len() + 12 + suffix.len());
        line.push_str(&prefix);
        line.push_str(&checksum.to_string());
        line.push_str(&suffix);
        line.push('\n');
        Ok((line, checksum))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TornTail {
    pub valid_end_offset: u64,
    pub total_bytes: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSession {
    pub records: Vec<RecordEnvelope>,
    pub valid_end_offset: u64,
    pub torn_tail: Option<TornTail>,
}

impl ParsedSession {
    /// Linearize the active DAG branch from root to active tip (ignoring abandoned rewind branches).
    #[must_use]
    pub fn active_branch(&self) -> Vec<&RecordEnvelope> {
        self.records
            .last()
            .map_or_else(Vec::new, |tip| ancestor_chain(&self.records, tip))
    }
}

pub(crate) fn ancestor_chain<'a>(
    records: &'a [RecordEnvelope],
    tip: &'a RecordEnvelope,
) -> Vec<&'a RecordEnvelope> {
    let by_id: BTreeMap<&str, &RecordEnvelope> =
        records.iter().map(|r| (r.id.as_str(), r)).collect();
    let mut chain = Vec::new();
    let mut cursor = Some(tip);
    let mut visited = HashSet::new();
    while let Some(rec) = cursor {
        if !visited.insert(rec.id.as_str()) {
            break;
        }
        chain.push(rec);
        cursor = rec
            .parent_id
            .as_deref()
            .and_then(|pid| by_id.get(pid).copied());
    }
    chain.reverse();
    chain
}

pub(crate) fn build_rewind_head(
    records: &[RecordEnvelope],
    session_id: &str,
    target_id: &str,
    reason: Option<String>,
) -> StoreResult<RecordKind> {
    let target_seq = records
        .iter()
        .find(|r| r.id == target_id)
        .map(|r| r.seq)
        .ok_or_else(|| StoreError::ForkTargetNotFound {
            session_id: session_id.to_string(),
            target: target_id.to_string(),
        })?;
    Ok(RecordKind::Head {
        target_id: target_id.to_string(),
        target_seq,
        reason,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForkTarget {
    Seq(u64),
    Id(String),
    Latest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkResult {
    pub session_id: String,
    pub file_path: PathBuf,
    pub records_written: usize,
}

#[derive(Debug)]
pub struct JsonlSessionWriter {
    session_id: String,
    file_path: PathBuf,
    fd: OwnedFd,
    records: Vec<RecordEnvelope>,
    active_tip_id: Option<String>,
    next_seq: u64,
}

impl JsonlSessionWriter {
    pub fn create_in_dir(sessions_dir: &Path, meta: SessionMeta) -> StoreResult<Self> {
        let session_id = Ulid::new().to_string();
        Self::create_with_id_in_dir(sessions_dir, &session_id, meta)
    }

    pub(crate) fn create_with_id_in_dir(
        sessions_dir: &Path,
        session_id: &str,
        meta: SessionMeta,
    ) -> StoreResult<Self> {
        let dir_fd = ensure_secure_dir_0700(sessions_dir)?;
        let leaf = format!("{session_id}.jsonl");
        let file_path = sessions_dir.join(&leaf);

        let fd = open_secure_file_0600(
            &dir_fd,
            &leaf,
            &file_path,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
        )?;
        fsync(&dir_fd).map_err(|e| io_err(Some(sessions_dir), e))?;

        let mut writer = Self {
            session_id: session_id.to_string(),
            file_path,
            fd,
            records: Vec::new(),
            active_tip_id: None,
            next_seq: 1,
        };

        writer.append(RecordKind::SessionStart {
            session_id: session_id.to_string(),
            workspace_root: meta.workspace_root,
            model: meta.model,
            system_prompt: meta.system_prompt,
            forked_from: meta.forked_from,
        })?;

        Ok(writer)
    }

    pub fn open_in_dir(sessions_dir: &Path, session_id: &str) -> StoreResult<Self> {
        validate_session_id_leaf(session_id, sessions_dir)?;
        let dir_fd = ensure_secure_dir_0700(sessions_dir)?;
        let leaf = format!("{session_id}.jsonl");
        let file_path = sessions_dir.join(&leaf);

        let fd = match openat(
            &dir_fd,
            &leaf,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                return Err(StoreError::SessionNotFound {
                    session_id: session_id.to_string(),
                });
            }
            Err(Errno::LOOP) => {
                return Err(StoreError::InvalidFileType {
                    path: file_path,
                    detail: "symbolic link refused (O_NOFOLLOW)".to_string(),
                });
            }
            Err(Errno::ISDIR | Errno::NXIO) => {
                return Err(StoreError::InvalidFileType {
                    path: file_path,
                    detail: "expected regular session file".to_string(),
                });
            }
            Err(e) => return Err(io_err(Some(&file_path), e)),
        };

        super::verify_file_0600(&fd, &file_path)?;
        let parsed = parse_session_fd(&fd, &file_path)?;

        let active_tip_id = parsed.records.last().map(|r| r.id.clone());
        let next_seq = parsed.records.len() as u64 + 1;
        let mut writer = Self {
            session_id: session_id.to_string(),
            file_path: file_path.clone(),
            fd,
            records: parsed.records,
            active_tip_id,
            next_seq,
        };

        if let Some(torn) = parsed.torn_tail {
            ftruncate(&writer.fd, torn.valid_end_offset)
                .map_err(|e| io_err(Some(&file_path), e))?;
            fdatasync(&writer.fd).map_err(|e| io_err(Some(&file_path), e))?;
            seek(&writer.fd, SeekFrom::End(0)).map_err(|e| io_err(Some(&file_path), e))?;
            writer.append(RecordKind::Recovery {
                truncated_from_bytes: torn.total_bytes,
                truncated_to_bytes: torn.valid_end_offset,
                reason: torn.reason,
            })?;
        } else {
            seek(&writer.fd, SeekFrom::End(0)).map_err(|e| io_err(Some(&file_path), e))?;
        }

        Ok(writer)
    }

    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    #[must_use]
    pub fn file_path(&self) -> &Path {
        &self.file_path
    }

    #[must_use]
    pub fn records(&self) -> &[RecordEnvelope] {
        &self.records
    }

    #[must_use]
    pub fn active_tip_id(&self) -> Option<&str> {
        self.active_tip_id.as_deref()
    }

    pub fn append(&mut self, kind: RecordKind) -> StoreResult<RecordEnvelope> {
        let parent_id = self.active_tip_id.clone();
        self.append_with_parent(parent_id, kind)
    }

    pub fn rewind_to(
        &mut self,
        target_id: &str,
        reason: Option<String>,
    ) -> StoreResult<RecordEnvelope> {
        let head = build_rewind_head(&self.records, &self.session_id, target_id, reason)?;
        self.append_with_parent(Some(target_id.to_string()), head)
    }

    pub fn append_with_parent(
        &mut self,
        parent_id: Option<String>,
        kind: RecordKind,
    ) -> StoreResult<RecordEnvelope> {
        let seq = self.next_seq;
        let id = Ulid::new().to_string();
        let ts = now_rfc3339_utc();
        let mut envelope = RecordEnvelope {
            v: RECORD_VERSION,
            seq,
            id: id.clone(),
            parent_id,
            ts,
            crc32c: 0,
            kind,
        };
        let (line, checksum) = envelope.encode_line(&self.file_path)?;
        envelope.crc32c = checksum;

        write_all_fd(&self.fd, &self.file_path, line.as_bytes())?;
        fdatasync(&self.fd).map_err(|e| io_err(Some(&self.file_path), e))?;

        self.next_seq += 1;
        self.active_tip_id = Some(id);
        self.records.push(envelope.clone());
        Ok(envelope)
    }
}

pub(crate) struct ForkPlan {
    pub meta: SessionMeta,
    pub records_to_copy: Vec<RecordKind>,
    pub fork_marker: RecordKind,
}

pub(crate) fn build_fork_plan(
    records: &[RecordEnvelope],
    source_session_id: &str,
    source_path: &Path,
    target: &ForkTarget,
) -> StoreResult<ForkPlan> {
    let target_label = match target {
        ForkTarget::Seq(s) => format!("seq:{s}"),
        ForkTarget::Id(id) => format!("id:{id}"),
        ForkTarget::Latest => "latest".to_string(),
    };
    let target_rec = match target {
        ForkTarget::Seq(seq) => records.iter().find(|r| r.seq == *seq),
        ForkTarget::Id(id) => records.iter().find(|r| r.id == *id),
        ForkTarget::Latest => records.last(),
    }
    .ok_or_else(|| StoreError::ForkTargetNotFound {
        session_id: source_session_id.to_string(),
        target: target_label,
    })?;

    let prefix = ancestor_chain(records, target_rec);

    let (workspace_root, model, system_prompt) = prefix
        .iter()
        .find_map(|r| match &r.kind {
            RecordKind::SessionStart {
                workspace_root,
                model,
                system_prompt,
                ..
            } => Some((workspace_root.clone(), model.clone(), system_prompt.clone())),
            _ => None,
        })
        .ok_or_else(|| StoreError::Corruption {
            path: source_path.to_path_buf(),
            line: 1,
            offset: 0,
            detail: "session is missing initial SessionStart record".to_string(),
        })?;

    let mut records_to_copy = Vec::new();
    let mut materialized_turns = 0usize;
    for rec in &prefix {
        match &rec.kind {
            RecordKind::SessionStart { .. } | RecordKind::Head { .. } | RecordKind::Fork { .. } => {
            }
            RecordKind::Turn { .. } => {
                materialized_turns += 1;
                records_to_copy.push(rec.kind.clone());
            }
            other => {
                records_to_copy.push(other.clone());
            }
        }
    }

    Ok(ForkPlan {
        meta: SessionMeta {
            workspace_root,
            model,
            system_prompt,
            forked_from: Some(ForkOrigin {
                source_session_id: source_session_id.to_string(),
                source_record_id: target_rec.id.clone(),
                source_seq: target_rec.seq,
            }),
        },
        records_to_copy,
        fork_marker: RecordKind::Fork {
            source_session_id: source_session_id.to_string(),
            source_record_id: target_rec.id.clone(),
            source_seq: target_rec.seq,
            materialized_turns,
        },
    })
}

pub fn fork_session_in_dir(
    sessions_dir: &Path,
    source_session_id: &str,
    target: ForkTarget,
) -> StoreResult<ForkResult> {
    validate_session_id_leaf(source_session_id, sessions_dir)?;
    let leaf = format!("{source_session_id}.jsonl");
    let source_path = sessions_dir.join(&leaf);
    let Some(dir_fd) = open_existing_dir_0700(sessions_dir)? else {
        return Err(StoreError::SessionNotFound {
            session_id: source_session_id.to_string(),
        });
    };
    let parsed = match parse_session_in_dir_fd(&dir_fd, &leaf, &source_path) {
        Ok(p) => p,
        Err(StoreError::NotFound { .. }) => {
            return Err(StoreError::SessionNotFound {
                session_id: source_session_id.to_string(),
            });
        }
        Err(e) => return Err(e),
    };
    if let Some(torn) = parsed.torn_tail {
        return Err(StoreError::Corruption {
            path: source_path,
            line: parsed.records.len() + 1,
            offset: torn.valid_end_offset,
            detail: format!(
                "cannot fork session with unrecovered torn tail: {}",
                torn.reason
            ),
        });
    }

    let plan = build_fork_plan(&parsed.records, source_session_id, &source_path, &target)?;
    let mut forked_writer = JsonlSessionWriter::create_in_dir(sessions_dir, plan.meta)?;
    for kind in plan.records_to_copy {
        forked_writer.append(kind)?;
    }
    forked_writer.append(plan.fork_marker)?;

    Ok(ForkResult {
        session_id: forked_writer.session_id().to_string(),
        file_path: forked_writer.file_path().to_path_buf(),
        records_written: forked_writer.records().len(),
    })
}

pub(crate) fn validate_session_id_leaf(session_id: &str, dir: &Path) -> StoreResult<()> {
    if session_id.is_empty()
        || session_id == "."
        || session_id == ".."
        || session_id.contains('/')
        || session_id.contains('\\')
        || session_id.contains('\0')
    {
        return Err(StoreError::InvalidPath {
            path: dir.join(session_id),
            detail: format!("invalid session identifier '{session_id}'"),
        });
    }
    Ok(())
}

pub fn parse_session_file(path: &Path) -> StoreResult<ParsedSession> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(StoreError::InvalidPath {
            path: path.to_path_buf(),
            detail: "session file path must have a parent directory".to_string(),
        });
    };
    let Some(leaf) = path.file_name().and_then(|s| s.to_str()) else {
        return Err(StoreError::InvalidPath {
            path: path.to_path_buf(),
            detail: "session file path must end in a valid UTF-8 filename".to_string(),
        });
    };
    let Some(dir_fd) = open_existing_dir_0700(parent)? else {
        return Err(StoreError::NotFound {
            path: path.to_path_buf(),
        });
    };
    parse_session_in_dir_fd(&dir_fd, leaf, path)
}

pub(crate) fn parse_session_in_dir_fd(
    dir_fd: &impl AsFd,
    leaf: &str,
    path: &Path,
) -> StoreResult<ParsedSession> {
    let fd = openat(
        dir_fd,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::NOENT => StoreError::NotFound {
            path: path.to_path_buf(),
        },
        Errno::LOOP => StoreError::InvalidFileType {
            path: path.to_path_buf(),
            detail: "symbolic link refused (O_NOFOLLOW)".to_string(),
        },
        Errno::ISDIR | Errno::NXIO => StoreError::InvalidFileType {
            path: path.to_path_buf(),
            detail: "expected regular session file".to_string(),
        },
        other => io_err(Some(path), other),
    })?;

    parse_session_fd(&fd, path)
}

fn parse_session_fd(fd: &impl AsFd, path: &Path) -> StoreResult<ParsedSession> {
    let st = verify_file_mode(fd, path, false)?;
    if st.st_size < 0 {
        return Err(StoreError::InvalidFileType {
            path: path.to_path_buf(),
            detail: "negative session file size reported".to_string(),
        });
    }
    let reported_size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    if reported_size > MAX_SESSION_FILE_BYTES {
        return Err(StoreError::FileTooLarge {
            path: path.to_path_buf(),
            size: reported_size,
            limit: MAX_SESSION_FILE_BYTES as usize,
        });
    }

    let mut reader = FdLineReader::new(fd.as_fd(), path);
    let mut records = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut expected_seq = 1u64;
    let mut line_num = 0usize;

    while let Some((line_start, has_newline, is_final_line)) = reader.next_line()? {
        line_num += 1;
        if let Some(parsed) = validate_and_push_record(
            path,
            line_num,
            line_start,
            &reader.line_buf,
            has_newline,
            is_final_line,
            reader.total_read,
            &mut records,
            &mut seen_ids,
            &mut expected_seq,
        )? {
            return Ok(parsed);
        }
    }

    Ok(ParsedSession {
        records,
        valid_end_offset: reader.total_read,
        torn_tail: None,
    })
}

struct FdLineReader<'a> {
    fd: BorrowedFd<'a>,
    path: &'a Path,
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
    eof: bool,
    total_read: u64,
    line_buf: Vec<u8>,
}

impl<'a> FdLineReader<'a> {
    fn new(fd: BorrowedFd<'a>, path: &'a Path) -> Self {
        Self {
            fd,
            path,
            buf: vec![0u8; 65_536],
            pos: 0,
            filled: 0,
            eof: false,
            total_read: 0,
            line_buf: Vec::new(),
        }
    }

    fn refill(&mut self) -> StoreResult<bool> {
        if self.pos < self.filled {
            return Ok(true);
        }
        if self.eof {
            return Ok(false);
        }
        loop {
            match rustix::io::read(self.fd, &mut self.buf) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(false);
                }
                Ok(n) => {
                    self.total_read = self.total_read.saturating_add(n as u64);
                    if self.total_read > MAX_SESSION_FILE_BYTES {
                        return Err(StoreError::FileTooLarge {
                            path: self.path.to_path_buf(),
                            size: self.total_read,
                            limit: MAX_SESSION_FILE_BYTES as usize,
                        });
                    }
                    self.pos = 0;
                    self.filled = n;
                    return Ok(true);
                }
                Err(Errno::INTR | Errno::AGAIN) => continue,
                Err(e) => return Err(io_err(Some(self.path), e)),
            }
        }
    }

    fn next_line(&mut self) -> StoreResult<Option<(u64, bool, bool)>> {
        self.line_buf.clear();
        if !self.refill()? {
            return Ok(None);
        }
        let line_start = self.total_read - (self.filled - self.pos) as u64;
        loop {
            let avail = &self.buf[self.pos..self.filled];
            if let Some(rel_nl) = avail.iter().position(|&b| b == b'\n') {
                if self.line_buf.len().saturating_add(rel_nl) > MAX_JSONL_LINE_BYTES {
                    return Err(StoreError::FileTooLarge {
                        path: self.path.to_path_buf(),
                        size: (self.line_buf.len() + rel_nl) as u64,
                        limit: MAX_JSONL_LINE_BYTES,
                    });
                }
                self.line_buf.extend_from_slice(&avail[..rel_nl]);
                self.pos += rel_nl + 1;
                let has_more = self.refill()?;
                return Ok(Some((line_start, true, !has_more)));
            }
            if self.line_buf.len().saturating_add(avail.len()) > MAX_JSONL_LINE_BYTES {
                return Err(StoreError::FileTooLarge {
                    path: self.path.to_path_buf(),
                    size: (self.line_buf.len() + avail.len()) as u64,
                    limit: MAX_JSONL_LINE_BYTES,
                });
            }
            self.line_buf.extend_from_slice(avail);
            self.pos = self.filled;
            if !self.refill()? {
                return Ok(Some((line_start, false, true)));
            }
        }
    }
}

pub fn parse_session_bytes(path: &Path, raw: &[u8]) -> StoreResult<ParsedSession> {
    let total_bytes = raw.len() as u64;
    let mut records = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut expected_seq = 1u64;
    let mut offset = 0usize;
    let mut line_num = 0usize;

    while offset < raw.len() {
        line_num += 1;
        let line_start = offset;
        let rel_nl = raw[offset..].iter().position(|&b| b == b'\n');
        let (line_bytes, next_offset, has_newline) = match rel_nl {
            Some(pos) => (&raw[offset..offset + pos], offset + pos + 1, true),
            None => (&raw[offset..], raw.len(), false),
        };
        let is_final_line = next_offset == raw.len();

        if let Some(parsed) = validate_and_push_record(
            path,
            line_num,
            line_start as u64,
            line_bytes,
            has_newline,
            is_final_line,
            total_bytes,
            &mut records,
            &mut seen_ids,
            &mut expected_seq,
        )? {
            return Ok(parsed);
        }
        offset = next_offset;
    }

    Ok(ParsedSession {
        records,
        valid_end_offset: total_bytes,
        torn_tail: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn validate_and_push_record(
    path: &Path,
    line_num: usize,
    line_start: u64,
    line_bytes: &[u8],
    has_newline: bool,
    is_final_line: bool,
    total_bytes: u64,
    records: &mut Vec<RecordEnvelope>,
    seen_ids: &mut HashSet<String>,
    expected_seq: &mut u64,
) -> StoreResult<Option<ParsedSession>> {
    if line_bytes.len() > MAX_JSONL_LINE_BYTES {
        return Err(StoreError::FileTooLarge {
            path: path.to_path_buf(),
            size: line_bytes.len() as u64,
            limit: MAX_JSONL_LINE_BYTES,
        });
    }

    let parsed_res = if !has_newline {
        Err("incomplete final line without trailing newline".to_string())
    } else if line_bytes.is_empty() {
        Err("empty record line".to_string())
    } else {
        validate_single_record_line(line_bytes, *expected_seq, seen_ids)
    };

    match parsed_res {
        Ok(env) => {
            seen_ids.insert(env.id.clone());
            records.push(env);
            *expected_seq += 1;
            Ok(None)
        }
        Err(reason) => {
            if is_final_line {
                return Ok(Some(ParsedSession {
                    records: std::mem::take(records),
                    valid_end_offset: line_start,
                    torn_tail: Some(TornTail {
                        valid_end_offset: line_start,
                        total_bytes,
                        reason,
                    }),
                }));
            }
            Err(StoreError::Corruption {
                path: path.to_path_buf(),
                line: line_num,
                offset: line_start,
                detail: reason,
            })
        }
    }
}

fn validate_single_record_line(
    line_bytes: &[u8],
    expected_seq: u64,
    seen_ids: &HashSet<String>,
) -> Result<RecordEnvelope, String> {
    let line_str = std::str::from_utf8(line_bytes)
        .map_err(|e| format!("invalid UTF-8 in record line: {e}"))?;
    let env: RecordEnvelope =
        serde_json::from_str(line_str).map_err(|e| format!("invalid JSON record: {e}"))?;

    if env.v != RECORD_VERSION {
        return Err(format!(
            "unsupported record version {} (expected {RECORD_VERSION})",
            env.v
        ));
    }
    if env.id.is_empty() {
        return Err("empty record id".to_string());
    }
    if seen_ids.contains(&env.id) {
        return Err(format!("duplicate record id '{}'", env.id));
    }
    if env.seq != expected_seq {
        return Err(format!(
            "non-sequential seq {} (expected {expected_seq})",
            env.seq
        ));
    }
    if expected_seq == 1 {
        if env.parent_id.is_some() {
            return Err("first record (seq=1) must have parent_id=null".to_string());
        }
    } else {
        match &env.parent_id {
            Some(pid) if seen_ids.contains(pid) => {}
            Some(pid) => {
                return Err(format!(
                    "broken parent_id '{pid}' not found in prior records"
                ));
            }
            None => {
                return Err(format!("record seq={} is missing parent_id", env.seq));
            }
        }
    }

    verify_raw_crc32c(line_bytes, env.crc32c)?;
    Ok(env)
}

fn verify_raw_crc32c(line_bytes: &[u8], expected_crc: u32) -> Result<(), String> {
    let (val_start, val_end) = find_top_level_crc32c_span(line_bytes)
        .ok_or_else(|| "missing top-level crc32c field".to_string())?;
    let mut zeroed = Vec::with_capacity(line_bytes.len());
    zeroed.extend_from_slice(&line_bytes[..val_start]);
    zeroed.push(b'0');
    zeroed.extend_from_slice(&line_bytes[val_end..]);
    let actual = crc32c(&zeroed);
    if actual != expected_crc {
        return Err(format!(
            "crc32c mismatch (stored={expected_crc:#010x}, computed={actual:#010x})"
        ));
    }
    Ok(())
}

/// Locate the byte span `[start, end)` of the numeric value of top-level `"crc32c"`.
fn find_top_level_crc32c_span(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut expecting_key = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'{' => {
                depth += 1;
                expecting_key = true;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                expecting_key = false;
                i += 1;
            }
            b'[' => {
                depth += 1;
                expecting_key = false;
                i += 1;
            }
            b']' => {
                depth = depth.saturating_sub(1);
                expecting_key = false;
                i += 1;
            }
            b',' => {
                expecting_key = depth == 1;
                i += 1;
            }
            b':' => {
                expecting_key = false;
                i += 1;
            }
            b'"' => {
                let str_start = i + 1;
                i += 1;
                let mut escaped = false;
                while i < bytes.len() {
                    if escaped {
                        escaped = false;
                    } else if bytes[i] == b'\\' {
                        escaped = true;
                    } else if bytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
                let str_end = i;
                if i < bytes.len() {
                    i += 1;
                }
                if depth == 1 && expecting_key && &bytes[str_start..str_end] == b"crc32c" {
                    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    if i >= bytes.len() || bytes[i] != b':' {
                        return None;
                    }
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    let val_start = i;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    if i > val_start {
                        return Some((val_start, i));
                    }
                    return None;
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    None
}

pub(crate) fn now_rfc3339_utc() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    format_unix_millis_utc(millis)
}

pub(crate) fn format_unix_millis_utc(millis: u128) -> String {
    let total_secs = (millis / 1000) as i64;
    let ms = (millis % 1000) as u32;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{ms:03}Z")
}

const fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn castagnoli_crc32c_matches_standard_vector() {
        assert_eq!(crc32c(b""), 0x0000_0000);
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn dag_jsonl_creates_0600_file_frames_records_and_detects_crc_tampering() {
        let tmp = TempDir::new().unwrap();
        let sessions_dir = tmp.path().join("sessions");

        let mut writer = JsonlSessionWriter::create_in_dir(
            &sessions_dir,
            SessionMeta {
                workspace_root: Some(tmp.path().display().to_string()),
                model: Some("local-model".to_string()),
                system_prompt: "You are helpful.".to_string(),
                forked_from: None,
            },
        )
        .expect("creating new JSONL session should succeed");

        let session_id = writer.session_id().to_string();
        let file_path = sessions_dir.join(format!("{session_id}.jsonl"));
        let dir_mode = std::fs::metadata(&sessions_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = std::fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);

        let rec2 = writer
            .append(RecordKind::MetaUpdate {
                model: Some("local-model-v2".to_string()),
                workspace_root: None,
            })
            .expect("appending second record should succeed");
        assert_eq!(rec2.seq, 2);
        assert_eq!(rec2.v, 1);
        assert_eq!(
            rec2.parent_id.as_deref(),
            Some(writer.records()[0].id.as_str())
        );

        let raw = std::fs::read_to_string(&file_path).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with(r#"{"v":1,"seq":1,"id":""#));
        assert!(lines[0].contains(r#""parent_id":null,"ts":""#));
        assert!(lines[0].contains(r#""crc32c":"#));

        drop(writer);
        let parsed = parse_session_file(&file_path).expect("valid DAG JSONL must parse");
        assert_eq!(parsed.records.len(), 2);
        assert!(parsed.torn_tail.is_none());

        // Single-byte tampering in line 1 (mid-file) must fail closed
        let mut bytes = std::fs::read(&file_path).unwrap();
        let pos = raw.find("You are helpful.").unwrap();
        bytes[pos] = b'X';
        std::fs::write(&file_path, &bytes).unwrap();
        let err = parse_session_file(&file_path).unwrap_err();
        assert!(matches!(err, StoreError::Corruption { .. }));
    }

    fn make_turn(id: u64, prompt: &str, reply: &str) -> len_core::Turn {
        len_core::Turn {
            id: len_core::TurnId::new(id),
            rev: 1,
            user_prompt: prompt.to_string(),
            rounds: vec![len_core::AssistantRound {
                round_index: 1,
                content: reply.to_string(),
                reasoning: String::new(),
                tools: Vec::new(),
                finish_reason: Some("stop".to_string()),
                usage: None,
                nudge: None,
            }],
            outcome: Some(len_core::TurnOutcome::Completed),
            outcome_detail: None,
            started_at_ms: id * 1000,
            finished_at_ms: Some(id * 1000 + 50),
        }
    }

    #[test]
    fn open_recovers_torn_tail_with_ftruncate_and_audit_record_while_mid_file_fails_closed() {
        let tmp = TempDir::new().unwrap();
        let sessions_dir = tmp.path().join("sessions");

        let mut writer = JsonlSessionWriter::create_in_dir(
            &sessions_dir,
            SessionMeta {
                workspace_root: None,
                model: Some("m".to_string()),
                system_prompt: "sys".to_string(),
                forked_from: None,
            },
        )
        .unwrap();
        writer
            .append(RecordKind::Turn {
                turn: make_turn(1, "hello", "world"),
            })
            .unwrap();
        let sid = writer.session_id().to_string();
        let path = writer.file_path().to_path_buf();
        drop(writer);

        let valid_bytes = std::fs::read(&path).unwrap();
        let valid_len = valid_bytes.len() as u64;

        // Case A: incomplete trailing line (no newline) -> ftruncate + recovery audit record
        let mut with_torn_tail = valid_bytes.clone();
        with_torn_tail.extend_from_slice(br#"{"v":1,"seq":3,"id":"PARTIAL"#);
        std::fs::write(&path, &with_torn_tail).unwrap();

        let reopened = JsonlSessionWriter::open_in_dir(&sessions_dir, &sid)
            .expect("torn tail must recover cleanly");
        assert_eq!(reopened.records().len(), 3);
        assert!(matches!(
            &reopened.records()[2].kind,
            RecordKind::Recovery {
                truncated_from_bytes,
                truncated_to_bytes,
                ..
            } if *truncated_from_bytes == with_torn_tail.len() as u64
                && *truncated_to_bytes == valid_len
        ));
        drop(reopened);

        // Recovered file parses cleanly with no torn tail
        let parsed = parse_session_file(&path).unwrap();
        assert!(parsed.torn_tail.is_none());
        assert_eq!(parsed.records.len(), 3);

        // Case B: bad CRC32C on FINAL line (with newline) -> also torn tail recovery
        let before_bad_final = std::fs::read(&path).unwrap();
        let mut bad_final = before_bad_final.clone();
        bad_final.extend_from_slice(
            br#"{"v":1,"seq":4,"id":"01J00000000000000000000004","parent_id":null,"ts":"2026-12-10T00:00:00.000Z","crc32c":1,"kind":{"type":"meta_update","model":null,"workspace_root":null}}"#,
        );
        bad_final.push(b'\n');
        std::fs::write(&path, &bad_final).unwrap();
        let reopened2 = JsonlSessionWriter::open_in_dir(&sessions_dir, &sid)
            .expect("bad CRC on final line must recover via ftruncate + audit");
        assert_eq!(reopened2.records().len(), 4);
        assert!(matches!(
            reopened2.records()[3].kind,
            RecordKind::Recovery { .. }
        ));
        drop(reopened2);

        // Case C: mid-file corruption (bad seq / bad CRC / broken parent BEFORE EOF) MUST fail closed
        let mut lines: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(ToString::to_string)
            .collect();
        assert!(lines.len() >= 3);
        lines[1] = lines[1].replace("world", "tampered");
        let mid_corrupt = format!("{}\n", lines.join("\n"));
        std::fs::write(&path, &mid_corrupt).unwrap();
        let err = JsonlSessionWriter::open_in_dir(&sessions_dir, &sid).unwrap_err();
        assert!(matches!(err, StoreError::Corruption { line: 2, .. }));
        // File must NOT have been truncated on mid-file corruption
        assert_eq!(std::fs::read_to_string(&path).unwrap(), mid_corrupt);
    }

    #[test]
    fn rewind_and_self_contained_fork_preserve_ancestor_prefix_and_metadata() {
        let tmp = TempDir::new().unwrap();
        let sessions_dir = tmp.path().join("sessions");

        let mut writer = JsonlSessionWriter::create_in_dir(
            &sessions_dir,
            SessionMeta {
                workspace_root: Some("/tmp/ws".to_string()),
                model: Some("local".to_string()),
                system_prompt: "sys".to_string(),
                forked_from: None,
            },
        )
        .unwrap();
        let r_turn1 = writer
            .append(RecordKind::Turn {
                turn: make_turn(1, "q1", "a1"),
            })
            .unwrap();
        let _r_turn2_abandoned = writer
            .append(RecordKind::Turn {
                turn: make_turn(2, "q2-wrong", "a2-wrong"),
            })
            .unwrap();
        writer
            .rewind_to(&r_turn1.id, Some("user rewind".to_string()))
            .unwrap();
        let r_turn2_good = writer
            .append(RecordKind::Turn {
                turn: make_turn(3, "q2-good", "a2-good"),
            })
            .unwrap();
        let _r_turn3 = writer
            .append(RecordKind::Turn {
                turn: make_turn(4, "q3", "a3"),
            })
            .unwrap();

        let source_id = writer.session_id().to_string();
        let source_path = writer.file_path().to_path_buf();
        drop(writer);

        // Fork at r_turn2_good by record id: should exclude q2-wrong and q3!
        let fork = fork_session_in_dir(
            &sessions_dir,
            &source_id,
            ForkTarget::Id(r_turn2_good.id.clone()),
        )
        .expect("fork by id should succeed");
        assert_ne!(fork.session_id, source_id);

        // Delete original source session to prove forked session is 100% self-contained
        std::fs::remove_file(&source_path).unwrap();

        let parsed_fork = parse_session_file(&fork.file_path).unwrap();
        assert!(parsed_fork.torn_tail.is_none());
        let prompts: Vec<&str> = parsed_fork
            .records
            .iter()
            .filter_map(|r| match &r.kind {
                RecordKind::Turn { turn } => Some(turn.user_prompt.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(prompts, vec!["q1", "q2-good"]);
        assert!(matches!(
            &parsed_fork.records[0].kind,
            RecordKind::SessionStart {
                forked_from: Some(origin),
                ..
            } if origin.source_session_id == source_id
                && origin.source_record_id == r_turn2_good.id
                && origin.source_seq == r_turn2_good.seq
        ));
        assert!(matches!(
            &parsed_fork.records.last().unwrap().kind,
            RecordKind::Fork {
                source_session_id,
                materialized_turns: 2,
                ..
            } if source_session_id == &source_id
        ));

        // Fork by seq works as well
        let fork2 = fork_session_in_dir(&sessions_dir, &fork.session_id, ForkTarget::Seq(2))
            .expect("fork by seq should succeed");
        let parsed_fork2 = parse_session_file(&fork2.file_path).unwrap();
        let prompts2: Vec<&str> = parsed_fork2
            .records
            .iter()
            .filter_map(|r| match &r.kind {
                RecordKind::Turn { turn } => Some(turn.user_prompt.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(prompts2, vec!["q1"]);
    }

    #[test]
    fn mid_file_bad_seq_and_broken_parent_with_valid_crc_fail_closed() {
        let tmp = TempDir::new().unwrap();
        let sessions_dir = tmp.path().join("sessions");

        let mut writer = JsonlSessionWriter::create_in_dir(
            &sessions_dir,
            SessionMeta {
                workspace_root: None,
                model: None,
                system_prompt: "sys".to_string(),
                forked_from: None,
            },
        )
        .unwrap();
        let r1 = writer.records()[0].clone();
        let mut r2 = writer
            .append(RecordKind::MetaUpdate {
                model: Some("m2".to_string()),
                workspace_root: None,
            })
            .unwrap();
        let r3 = writer
            .append(RecordKind::MetaUpdate {
                model: Some("m3".to_string()),
                workspace_root: None,
            })
            .unwrap();
        let path = writer.file_path().to_path_buf();
        drop(writer);

        // Case 1: valid CRC32C on line 2, but bad seq (seq=9 instead of 2) before line 3
        let mut bad_seq_env = r2.clone();
        bad_seq_env.seq = 9;
        let (l1, _) = r1.encode_line(&path).unwrap();
        let (l2_bad_seq, _) = bad_seq_env.encode_line(&path).unwrap();
        let (l3, _) = r3.encode_line(&path).unwrap();
        std::fs::write(&path, format!("{l1}{l2_bad_seq}{l3}")).unwrap();
        let err = parse_session_file(&path).unwrap_err();
        assert!(matches!(err, StoreError::Corruption { line: 2, .. }));

        // Case 2: valid CRC32C and valid seq=2 on line 2, but broken parent_id before line 3
        r2.parent_id = Some("01NONEXISTENT00000000000000".to_string());
        let (l2_bad_parent, _) = r2.encode_line(&path).unwrap();
        std::fs::write(&path, format!("{l1}{l2_bad_parent}{l3}")).unwrap();
        let err2 = parse_session_file(&path).unwrap_err();
        assert!(matches!(err2, StoreError::Corruption { line: 2, .. }));
    }

    #[test]
    fn oversized_jsonl_line_and_sparse_file_fail_with_file_too_large() {
        let tmp = TempDir::new().unwrap();
        let sessions_dir = tmp.path().join("sessions");
        std::fs::create_dir_all(&sessions_dir).unwrap();
        std::fs::set_permissions(&sessions_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Case 1: Single line > 16 MiB rejected by parse_session_file and open_in_dir
        let big_line_path = sessions_dir.join("bigline.jsonl");
        let big_len = 16 * 1024 * 1024 + 64;
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&big_line_path)
                .unwrap();
            let chunk = vec![b'a'; 65_536];
            let mut remaining = big_len;
            while remaining > 0 {
                let to_write = remaining.min(chunk.len());
                f.write_all(&chunk[..to_write]).unwrap();
                remaining -= to_write;
            }
            f.write_all(b"\n").unwrap();
        }
        std::fs::set_permissions(&big_line_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let err = parse_session_file(&big_line_path).unwrap_err();
        assert!(
            matches!(err, StoreError::FileTooLarge { .. }),
            "expected FileTooLarge for >16 MiB line, got {err:?}"
        );
        let err_open = JsonlSessionWriter::open_in_dir(&sessions_dir, "bigline").unwrap_err();
        assert!(
            matches!(err_open, StoreError::FileTooLarge { .. }),
            "expected FileTooLarge on open_in_dir for >16 MiB line, got {err_open:?}"
        );
        let raw_big = vec![b'b'; MAX_JSONL_LINE_BYTES + 1];
        let err_bytes = parse_session_bytes(&big_line_path, &raw_big).unwrap_err();
        assert!(matches!(err_bytes, StoreError::FileTooLarge { .. }));

        // Case 2: Sparse file > 256 MiB rejected via fstat without reading
        let sparse_path = sessions_dir.join("sparse.jsonl");
        {
            let f = std::fs::File::create(&sparse_path).unwrap();
            f.set_len(256 * 1024 * 1024 + 1).unwrap();
        }
        std::fs::set_permissions(&sparse_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let err_sparse = parse_session_file(&sparse_path).unwrap_err();
        assert!(
            matches!(err_sparse, StoreError::FileTooLarge { .. }),
            "expected FileTooLarge for sparse >256 MiB file, got {err_sparse:?}"
        );
    }

    #[test]
    fn parse_session_file_checks_0700_parent_without_creating_missing_dir() {
        let tmp = TempDir::new().unwrap();
        let missing_dir = tmp.path().join("missing_sessions");
        let missing_file = missing_dir.join("s1.jsonl");
        let err = parse_session_file(&missing_file).unwrap_err();
        assert!(matches!(err, StoreError::NotFound { .. }));
        assert!(!missing_dir.exists());

        std::fs::create_dir_all(&missing_dir).unwrap();
        std::fs::set_permissions(&missing_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&missing_file, "").unwrap();
        let err_perm = parse_session_file(&missing_file).unwrap_err();
        assert!(
            matches!(err_perm, StoreError::PermissionError { .. }),
            "expected PermissionError for 0755 parent, got {err_perm:?}"
        );
    }
}

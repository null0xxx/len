//! Disposable SQLite FTS5 session search index.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, params};
use rustix::fd::OwnedFd;
use rustix::fs::{
    AtFlags, Dir, FileType, FlockOperation, Mode, OFlags, fchmod, flock, fsync, openat, statat,
};
use rustix::io::Errno;

use super::jsonl::{RecordKind, parse_session_in_dir_fd};
use super::{
    StoreError, StorePaths, StoreResult, ensure_cachedir_tag, ensure_secure_dir_0700, io_err,
    open_existing_dir_0700, open_secure_file_0600, unlink_if_regular_or_missing, verify_file_0600,
    verify_file_mode,
};

pub const INDEX_SCHEMA_VERSION: i64 = 1;
const MAX_FTS_QUERY_BYTES: usize = 1024;
const MAX_FTS_QUERY_TOKENS: usize = 32;
const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const SQLITE_BUNDLE_FILES: [&str; 3] = [
    "sessions.sqlite",
    "sessions.sqlite-wal",
    "sessions.sqlite-shm",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSummary {
    pub session_id: String,
    pub workspace_root: Option<String>,
    pub model: Option<String>,
    pub created_ts: String,
    pub updated_ts: String,
    pub turn_count: u64,
    pub title: String,
    pub forked_from: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub session_id: String,
    pub seq: u64,
    pub role: String,
    pub snippet: String,
    pub title: String,
    pub model: Option<String>,
    pub updated_ts: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncStats {
    pub indexed_sessions: usize,
    pub skipped_unchanged: usize,
    pub removed_stale: usize,
    pub skipped_corrupt: usize,
    pub rebuilt_from_scratch: bool,
}

pub struct SessionIndex {
    conn: Connection,
    cache_dir: PathBuf,
    db_path: PathBuf,
    sessions_dir: PathBuf,
    pub last_sync: SyncStats,
}

impl SessionIndex {
    pub fn open_and_sync(paths: &StorePaths) -> StoreResult<Self> {
        let cache_fd = ensure_secure_dir_0700(&paths.cache_dir)?;
        let _ = ensure_cachedir_tag(&paths.cache_dir)?;
        let _lock_fd = acquire_index_lock(&cache_fd, &paths.cache_dir)?;
        let db_path = paths.index_db_path();
        let sessions_dir = paths.sessions_dir();

        let (conn, rebuilt_from_scratch) =
            open_or_recreate_db(&cache_fd, &paths.cache_dir, &db_path)?;
        let mut index = Self {
            conn,
            cache_dir: paths.cache_dir.clone(),
            db_path,
            sessions_dir,
            last_sync: SyncStats::default(),
        };
        let stats = index.sync_incremental_locked(&cache_fd)?;
        index.last_sync = SyncStats {
            rebuilt_from_scratch: rebuilt_from_scratch || stats.rebuilt_from_scratch,
            ..stats
        };
        Ok(index)
    }

    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn sync_incremental(&mut self) -> StoreResult<SyncStats> {
        let cache_fd = ensure_secure_dir_0700(&self.cache_dir)?;
        let _lock_fd = acquire_index_lock(&cache_fd, &self.cache_dir)?;
        self.sync_incremental_locked(&cache_fd)
    }

    fn sync_incremental_locked(&mut self, cache_fd: &OwnedFd) -> StoreResult<SyncStats> {
        let mut stats = SyncStats::default();
        let Some(sessions_fd) = open_existing_dir_0700(&self.sessions_dir)? else {
            inspect_sqlite_bundle(cache_fd, &self.cache_dir)?;
            ensure_sqlite_sidecars_0600(cache_fd, &self.cache_dir)?;
            self.prune_all()?;
            inspect_sqlite_bundle(cache_fd, &self.cache_dir)?;
            return Ok(stats);
        };

        inspect_sqlite_bundle(cache_fd, &self.cache_dir)?;
        ensure_sqlite_sidecars_0600(cache_fd, &self.cache_dir)?;

        let existing_meta = self.load_cached_file_stats()?;
        let mut disk_ids = HashSet::new();

        let dir = Dir::read_from(&sessions_fd).map_err(|e| io_err(Some(&self.sessions_dir), e))?;
        let mut files: Vec<(String, String)> = Vec::new();
        for entry in dir {
            let entry = entry.map_err(|e| io_err(Some(&self.sessions_dir), e))?;
            let name_str = entry.file_name().to_string_lossy();
            if let Some(sid) = name_str.strip_suffix(".jsonl")
                && !sid.is_empty()
            {
                files.push((sid.to_string(), name_str.into_owned()));
            }
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));

        for (sid, leaf) in files {
            let path = self.sessions_dir.join(&leaf);
            let Some(file_stat) = read_regular_stat_at(&sessions_fd, &leaf, &path)? else {
                continue;
            };
            disk_ids.insert(sid.clone());
            if existing_meta.get(&sid) == Some(&file_stat) {
                stats.skipped_unchanged += 1;
                continue;
            }

            let parsed = match parse_session_in_dir_fd(&sessions_fd, &leaf, &path) {
                Ok(p) => p,
                Err(StoreError::Corruption { .. }) => {
                    stats.skipped_corrupt += 1;
                    continue;
                }
                Err(e) => return Err(e),
            };

            self.upsert_session(&sid, file_stat, &parsed)?;
            stats.indexed_sessions += 1;
        }

        let stale_ids: Vec<String> = existing_meta
            .keys()
            .filter(|sid| !disk_ids.contains(*sid))
            .cloned()
            .collect();
        if !stale_ids.is_empty() {
            let tx = self.conn.transaction().map_err(db_err)?;
            for sid in &stale_ids {
                tx.execute("DELETE FROM sessions WHERE session_id = ?1", params![sid])
                    .map_err(db_err)?;
                tx.execute(
                    "DELETE FROM messages_fts WHERE session_id = ?1",
                    params![sid],
                )
                .map_err(db_err)?;
                stats.removed_stale += 1;
            }
            tx.commit().map_err(db_err)?;
        }

        inspect_sqlite_bundle(cache_fd, &self.cache_dir)?;
        Ok(stats)
    }

    pub fn list_sessions(&self, limit: usize) -> StoreResult<Vec<SessionSummary>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT session_id, workspace_root, model, created_ts, updated_ts, turn_count, title, forked_from
                 FROM sessions
                 ORDER BY updated_ts DESC, session_id DESC
                 LIMIT ?1",
            )
            .map_err(db_err)?;

        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = stmt
            .query_map(params![limit_i64], |row| {
                let tc: i64 = row.get(5)?;
                Ok(SessionSummary {
                    session_id: row.get(0)?,
                    workspace_root: row.get(1)?,
                    model: row.get(2)?,
                    created_ts: row.get(3)?,
                    updated_ts: row.get(4)?,
                    turn_count: u64::try_from(tc).unwrap_or(0),
                    title: row.get(6)?,
                    forked_from: row.get(7)?,
                })
            })
            .map_err(db_err)?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    pub fn search(&self, query: &str, limit: usize) -> StoreResult<Vec<SearchHit>> {
        let Some(fts_query) = build_fts5_query(query) else {
            return Ok(Vec::new());
        };
        let mut stmt = self
            .conn
            .prepare(
                "SELECT m.session_id,
                        m.seq,
                        m.role,
                        snippet(messages_fts, 3, '[', ']', '...', 24) AS snip,
                        COALESCE(s.title, ''),
                        s.model,
                        COALESCE(s.updated_ts, '')
                 FROM messages_fts AS m
                 LEFT JOIN sessions AS s ON s.session_id = m.session_id
                 WHERE messages_fts MATCH ?1
                 ORDER BY bm25(messages_fts), s.updated_ts DESC, m.seq ASC
                 LIMIT ?2",
            )
            .map_err(db_err)?;

        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = stmt
            .query_map(params![fts_query, limit_i64], |row| {
                let seq: i64 = row.get(1)?;
                Ok(SearchHit {
                    session_id: row.get(0)?,
                    seq: u64::try_from(seq).unwrap_or(0),
                    role: row.get(2)?,
                    snippet: row.get(3)?,
                    title: row.get(4)?,
                    model: row.get(5)?,
                    updated_ts: row.get(6)?,
                })
            })
            .map_err(db_err)?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(db_err)?);
        }
        Ok(out)
    }

    fn prune_all(&mut self) -> StoreResult<()> {
        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute("DELETE FROM sessions", []).map_err(db_err)?;
        tx.execute("DELETE FROM messages_fts", []).map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    fn load_cached_file_stats(&self) -> StoreResult<BTreeMap<String, CachedFileStat>> {
        let mut stmt = self
            .conn
            .prepare("SELECT session_id, dev, ino, size, mtime_ns FROM sessions")
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    CachedFileStat {
                        dev: row.get(1)?,
                        ino: row.get(2)?,
                        size: row.get(3)?,
                        mtime_ns: row.get(4)?,
                    },
                ))
            })
            .map_err(db_err)?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (id, stat) = row.map_err(db_err)?;
            out.insert(id, stat);
        }
        Ok(out)
    }

    fn upsert_session(
        &mut self,
        session_id: &str,
        file_stat: CachedFileStat,
        parsed: &super::jsonl::ParsedSession,
    ) -> StoreResult<()> {
        let active = parsed.active_branch();
        let mut workspace_root: Option<String> = None;
        let mut model: Option<String> = None;
        let mut forked_from: Option<String> = None;
        let mut created_ts = active.first().map_or_else(String::new, |r| r.ts.clone());
        let updated_ts = active.last().map_or_else(String::new, |r| r.ts.clone());
        let mut turn_count = 0u64;
        let mut title = String::new();
        let mut fts_rows: Vec<(i64, &'static str, String)> = Vec::new();

        for rec in &active {
            match &rec.kind {
                RecordKind::SessionStart {
                    workspace_root: wr,
                    model: m,
                    forked_from: ff,
                    ..
                } => {
                    workspace_root = wr.clone();
                    model = m.clone();
                    forked_from = ff.as_ref().map(|f| f.source_session_id.clone());
                    if created_ts.is_empty() {
                        created_ts = rec.ts.clone();
                    }
                }
                RecordKind::MetaUpdate {
                    model: m,
                    workspace_root: wr,
                } => {
                    if m.is_some() {
                        model = m.clone();
                    }
                    if wr.is_some() {
                        workspace_root = wr.clone();
                    }
                }
                RecordKind::Turn { turn } => {
                    turn_count += 1;
                    let seq_i64 = i64::try_from(rec.seq).unwrap_or(i64::MAX);
                    let prompt = turn.user_prompt.trim();
                    if !prompt.is_empty() {
                        if title.is_empty() {
                            title = truncate_title(prompt, 120);
                        }
                        fts_rows.push((seq_i64, "user", turn.user_prompt.clone()));
                    }
                    for round in &turn.rounds {
                        if !round.content.trim().is_empty() {
                            fts_rows.push((seq_i64, "assistant", round.content.clone()));
                        }
                        for tool in &round.tools {
                            if !tool.args_summary.trim().is_empty() {
                                fts_rows.push((
                                    seq_i64,
                                    "tool",
                                    format!("{} {}", tool.invocation.name, tool.args_summary),
                                ));
                            }
                        }
                    }
                }
                RecordKind::Compaction {
                    compacted_summary: Some(summary),
                    ..
                } if !summary.trim().is_empty() => {
                    let seq_i64 = i64::try_from(rec.seq).unwrap_or(i64::MAX);
                    fts_rows.push((seq_i64, "compaction", summary.clone()));
                }
                _ => {}
            }
        }

        let tx = self.conn.transaction().map_err(db_err)?;
        tx.execute(
            "INSERT OR REPLACE INTO sessions (
                session_id, dev, ino, size, mtime_ns,
                workspace_root, model, created_ts, updated_ts,
                turn_count, title, forked_from
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                session_id,
                file_stat.dev,
                file_stat.ino,
                file_stat.size,
                file_stat.mtime_ns,
                workspace_root,
                model,
                created_ts,
                updated_ts,
                i64::try_from(turn_count).unwrap_or(i64::MAX),
                title,
                forked_from,
            ],
        )
        .map_err(db_err)?;
        tx.execute(
            "DELETE FROM messages_fts WHERE session_id = ?1",
            params![session_id],
        )
        .map_err(db_err)?;
        {
            let mut ins = tx
                .prepare(
                    "INSERT INTO messages_fts (session_id, seq, role, content)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(db_err)?;
            for (seq, role, content) in fts_rows {
                ins.execute(params![session_id, seq, role, content])
                    .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CachedFileStat {
    dev: i64,
    ino: i64,
    size: i64,
    mtime_ns: i64,
}

fn read_regular_stat_at(
    dir_fd: &OwnedFd,
    leaf: &str,
    path: &Path,
) -> StoreResult<Option<CachedFileStat>> {
    match statat(dir_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            if FileType::from_raw_mode(st.st_mode as _) != FileType::RegularFile {
                return Ok(None);
            }
            let mtime_ns = st
                .st_mtime
                .saturating_mul(1_000_000_000)
                .saturating_add(st.st_mtime_nsec as i64);
            Ok(Some(CachedFileStat {
                dev: st.st_dev as i64,
                ino: st.st_ino as i64,
                size: st.st_size,
                mtime_ns,
            }))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(io_err(Some(path), e)),
    }
}

struct IndexLock(OwnedFd);

impl Drop for IndexLock {
    fn drop(&mut self) {
        // A concurrent fork may retain the open file description until exec.
        // End the critical section here even if that copy is still open.
        let _ = flock(&self.0, FlockOperation::Unlock);
    }
}

fn acquire_index_lock(cache_fd: &OwnedFd, cache_dir: &Path) -> StoreResult<IndexLock> {
    let lock_path = cache_dir.join("sessions.sqlite.lock");
    let lock_fd = open_secure_file_0600(
        cache_fd,
        "sessions.sqlite.lock",
        &lock_path,
        OFlags::RDWR | OFlags::CREATE | OFlags::NONBLOCK,
    )?;
    flock(&lock_fd, FlockOperation::LockExclusive).map_err(|e| io_err(Some(&lock_path), e))?;
    Ok(IndexLock(lock_fd))
}

fn ensure_sqlite_sidecars_0600(cache_fd: &OwnedFd, cache_dir: &Path) -> StoreResult<()> {
    for leaf in &SQLITE_BUNDLE_FILES[1..] {
        let full_path = cache_dir.join(leaf);
        let _fd = open_secure_file_0600(
            cache_fd,
            leaf,
            &full_path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NONBLOCK,
        )?;
    }
    Ok(())
}

fn open_or_recreate_db(
    cache_fd: &OwnedFd,
    cache_dir: &Path,
    db_path: &Path,
) -> StoreResult<(Connection, bool)> {
    let main_len = inspect_sqlite_bundle(cache_fd, cache_dir)?;
    if let Some(file_len) = main_len {
        ensure_sqlite_sidecars_0600(cache_fd, cache_dir)?;
        match try_open_verified_existing(db_path, file_len) {
            Ok((conn, rebuilt)) => {
                inspect_sqlite_bundle(cache_fd, cache_dir)?;
                return Ok((conn, rebuilt));
            }
            Err(_) => {
                // Disposable cache: remove corrupt or schema-mismatched SQLite + sidecars and rebuild.
                remove_sqlite_bundle(cache_fd, cache_dir)?;
                let conn = create_fresh_db(cache_fd, cache_dir, db_path)?;
                inspect_sqlite_bundle(cache_fd, cache_dir)?;
                return Ok((conn, true));
            }
        }
    }

    // Missing main DB: remove any orphaned -wal/-shm sidecars before creating a fresh DB.
    remove_sqlite_bundle(cache_fd, cache_dir)?;
    let conn = create_fresh_db(cache_fd, cache_dir, db_path)?;
    inspect_sqlite_bundle(cache_fd, cache_dir)?;
    Ok((conn, true))
}

fn inspect_sqlite_bundle(cache_fd: &OwnedFd, cache_dir: &Path) -> StoreResult<Option<u64>> {
    let mut main_len = None;
    for (idx, leaf) in SQLITE_BUNDLE_FILES.iter().enumerate() {
        let full_path = cache_dir.join(leaf);
        match openat(
            cache_fd,
            *leaf,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let st = verify_file_mode(&fd, &full_path, false)?;
                if (st.st_mode & 0o077) != 0 {
                    if idx > 0 {
                        fchmod(&fd, Mode::from_bits_truncate(0o600))
                            .map_err(|e| io_err(Some(&full_path), e))?;
                    }
                    verify_file_0600(&fd, &full_path)?;
                }
                if idx == 0 {
                    main_len = Some(u64::try_from(st.st_size).unwrap_or(0));
                }
            }
            Err(Errno::NOENT) => {}
            Err(Errno::LOOP) => {
                return Err(StoreError::InvalidFileType {
                    path: full_path,
                    detail: format!("symbolic link {leaf} refused (O_NOFOLLOW)"),
                });
            }
            Err(Errno::ISDIR | Errno::NXIO) => {
                return Err(StoreError::InvalidFileType {
                    path: full_path,
                    detail: format!("expected regular file for {leaf}"),
                });
            }
            Err(e) => return Err(io_err(Some(&full_path), e)),
        }
    }
    Ok(main_len)
}

fn create_fresh_db(
    cache_fd: &OwnedFd,
    cache_dir: &Path,
    db_path: &Path,
) -> StoreResult<Connection> {
    let _fd = open_secure_file_0600(
        cache_fd,
        "sessions.sqlite",
        db_path,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
    )?;
    ensure_sqlite_sidecars_0600(cache_fd, cache_dir)?;
    fsync(cache_fd).map_err(|e| io_err(Some(cache_dir), e))?;
    let conn = open_sqlite_conn(db_path).map_err(db_err)?;
    apply_schema(&conn).map_err(db_err)?;
    Ok(conn)
}

fn open_sqlite_conn(db_path: &Path) -> Result<Connection, rusqlite::Error> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
    Ok(conn)
}

fn try_open_verified_existing(
    db_path: &Path,
    file_len: u64,
) -> Result<(Connection, bool), rusqlite::Error> {
    let conn = open_sqlite_conn(db_path)?;
    let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    if version != INDEX_SCHEMA_VERSION {
        if version == 0 && file_len == 0 {
            apply_schema(&conn)?;
            return Ok((conn, true));
        }
        return Err(rusqlite::Error::InvalidQuery);
    }
    let check: String = conn.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
    if check != "ok" {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let has_sessions: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'sessions'",
        [],
        |r| r.get(0),
    )?;
    let has_fts: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'messages_fts'",
        [],
        |r| r.get(0),
    )?;
    if has_sessions != 1 || has_fts != 1 {
        return Err(rusqlite::Error::InvalidQuery);
    }
    conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
    Ok((conn, false))
}

fn apply_schema(conn: &Connection) -> Result<(), rusqlite::Error> {
    let sql = format!(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE IF NOT EXISTS sessions (
             session_id TEXT PRIMARY KEY,
             dev INTEGER NOT NULL,
             ino INTEGER NOT NULL,
             size INTEGER NOT NULL,
             mtime_ns INTEGER NOT NULL,
             workspace_root TEXT,
             model TEXT,
             created_ts TEXT NOT NULL,
             updated_ts TEXT NOT NULL,
             turn_count INTEGER NOT NULL,
             title TEXT NOT NULL,
             forked_from TEXT
         );
         CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
             session_id UNINDEXED,
             seq UNINDEXED,
             role UNINDEXED,
             content
         );
         PRAGMA user_version = {INDEX_SCHEMA_VERSION};"
    );
    conn.execute_batch(&sql)
}

fn remove_sqlite_bundle(cache_fd: &OwnedFd, cache_dir: &Path) -> StoreResult<()> {
    for leaf in [
        "sessions.sqlite-wal",
        "sessions.sqlite-shm",
        "sessions.sqlite",
    ] {
        let full = cache_dir.join(leaf);
        unlink_if_regular_or_missing(cache_fd, leaf, &full)?;
    }
    Ok(())
}

fn build_fts5_query(raw: &str) -> Option<String> {
    let cleaned = if raw.contains('\0') {
        Cow::Owned(raw.replace('\0', ""))
    } else {
        Cow::Borrowed(raw)
    };
    let bounded = if cleaned.len() > MAX_FTS_QUERY_BYTES {
        let mut end = MAX_FTS_QUERY_BYTES;
        while end > 0 && !cleaned.is_char_boundary(end) {
            end -= 1;
        }
        &cleaned[..end]
    } else {
        cleaned.as_ref()
    };
    let tokens: Vec<String> = bounded
        .split_whitespace()
        .filter(|t| !t.is_empty())
        .take(MAX_FTS_QUERY_TOKENS)
        .map(|tok| format!("\"{}\"", tok.replace('"', "\"\"")))
        .collect();
    if tokens.is_empty() {
        None
    } else {
        Some(tokens.join(" "))
    }
}

fn truncate_title(raw: &str, max_chars: usize) -> String {
    let single_line: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (idx, ch) in single_line.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

fn db_err(err: rusqlite::Error) -> StoreError {
    StoreError::Database {
        detail: err.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::jsonl::{RecordKind, SessionMeta};
    use crate::store::{CACHEDIR_TAG_SIGNATURE, SessionStore, StorePaths, XdgJsonlStore};
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    fn sample_turn(id: u64, prompt: &str, reply: &str) -> len_core::Turn {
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
    fn fts5_index_creates_0600_wal_db_searches_and_rebuilds_when_deleted_or_corrupt() {
        let tmp = TempDir::new().unwrap();
        let paths = StorePaths::new(
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("state"),
        );
        let store = XdgJsonlStore::new(paths.clone());

        let mut h1 = store
            .create_session(SessionMeta {
                workspace_root: Some("/tmp/ws-alpha".to_string()),
                model: Some("local-a".to_string()),
                system_prompt: "sys".to_string(),
                forked_from: None,
            })
            .unwrap();
        let sid1 = h1.session_id().to_string();
        h1.append(RecordKind::Turn {
            turn: sample_turn(1, "investigate landlock sandbox rules", "checked ABI v3"),
        })
        .unwrap();
        drop(h1);

        let mut h2 = store
            .create_session(SessionMeta {
                workspace_root: Some("/tmp/ws-beta".to_string()),
                model: Some("local-b".to_string()),
                system_prompt: "sys".to_string(),
                forked_from: None,
            })
            .unwrap();
        let sid2 = h2.session_id().to_string();
        h2.append(RecordKind::Turn {
            turn: sample_turn(1, "repair sqlite cache-tag", "rebuilt deterministically"),
        })
        .unwrap();
        drop(h2);

        let index = SessionIndex::open_and_sync(&paths).expect("index sync should succeed");
        let db_path = paths.index_db_path();
        assert!(db_path.exists());
        assert_eq!(
            std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let tag = std::fs::read_to_string(paths.cachedir_tag_path()).unwrap();
        assert!(tag.starts_with(CACHEDIR_TAG_SIGNATURE));

        let listed = index.list_sessions(10).unwrap();
        assert_eq!(listed.len(), 2);

        let hits = index.search("landlock", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].session_id, sid1);

        // Special characters in FTS query must not throw syntax error
        let hyphen_hits = index.search("cache-tag", 10).unwrap();
        assert_eq!(hyphen_hits.len(), 1);
        assert_eq!(hyphen_hits[0].session_id, sid2);
        assert!(index.search("cache-tag \"unclosed", 10).unwrap().is_empty());

        // Delete DB -> deterministic rebuild restores exact search & listing
        drop(index);
        std::fs::remove_file(&db_path).unwrap();
        let rebuilt = SessionIndex::open_and_sync(&paths).expect("rebuild after delete");
        assert_eq!(rebuilt.list_sessions(10).unwrap().len(), 2);
        assert_eq!(rebuilt.search("landlock", 10).unwrap()[0].session_id, sid1);
        drop(rebuilt);

        // Corrupt DB with garbage bytes -> deterministic rebuild restores cleanly
        std::fs::write(&db_path, b"not a valid sqlite database at all").unwrap();
        let recovered =
            SessionIndex::open_and_sync(&paths).expect("rebuild after corruption must succeed");
        assert_eq!(recovered.list_sessions(10).unwrap().len(), 2);
        assert_eq!(
            recovered.search("deterministically", 10).unwrap()[0].session_id,
            sid2
        );

        // Second sync without modifications skips both unchanged files cleanly
        let mut recovered_mut = recovered;
        let inc = recovered_mut.sync_incremental().unwrap();
        assert_eq!(inc.skipped_unchanged, 2);
        assert_eq!(inc.indexed_sessions, 0);
        drop(recovered_mut);

        // Schema user_version mismatch triggers deterministic rebuild
        let raw_conn = rusqlite::Connection::open(&db_path).unwrap();
        raw_conn.execute_batch("PRAGMA user_version = 99;").unwrap();
        drop(raw_conn);

        let schema_rebuilt = SessionIndex::open_and_sync(&paths)
            .expect("schema version mismatch must trigger deterministic rebuild");
        assert!(schema_rebuilt.last_sync.rebuilt_from_scratch);
        assert_eq!(schema_rebuilt.list_sessions(10).unwrap().len(), 2);
        assert_eq!(
            schema_rebuilt.search("landlock", 10).unwrap()[0].session_id,
            sid1
        );
    }

    #[test]
    fn rebuilt_from_scratch_and_symlinked_wal_shm_and_query_bounds() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let paths = StorePaths::new(
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("state"),
        );
        let store = XdgJsonlStore::new(paths.clone());

        let mut h = store
            .create_session(SessionMeta {
                workspace_root: None,
                model: Some("local".to_string()),
                system_prompt: "sys".to_string(),
                forked_from: None,
            })
            .unwrap();
        let sid = h.session_id().to_string();
        h.append(RecordKind::Turn {
            turn: sample_turn(1, "alpha beta gamma", "delta epsilon"),
        })
        .unwrap();
        drop(h);

        // Initial missing DB creation must report rebuilt_from_scratch = true
        let idx1 = SessionIndex::open_and_sync(&paths).unwrap();
        assert!(
            idx1.last_sync.rebuilt_from_scratch,
            "missing DB creation must report rebuilt_from_scratch = true"
        );
        for sidecar in ["sessions.sqlite-wal", "sessions.sqlite-shm"] {
            let p = paths.cache_dir.join(sidecar);
            if p.exists() {
                assert_eq!(
                    std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
        drop(idx1);

        // Subsequent clean open must report rebuilt_from_scratch = false
        let idx2 = SessionIndex::open_and_sync(&paths).unwrap();
        assert!(
            !idx2.last_sync.rebuilt_from_scratch,
            "clean open must report rebuilt_from_scratch = false"
        );

        // S9: limit = usize::MAX and NUL bytes / long query
        assert_eq!(idx2.list_sessions(usize::MAX).unwrap().len(), 1);
        assert_eq!(idx2.search("alpha\0", usize::MAX).unwrap().len(), 1);
        assert!(idx2.search("\0\0\0", 10).unwrap().is_empty());
        let huge_query = format!("{} alpha", "noise ".repeat(60));
        let _ = idx2.search(&huge_query, 10).unwrap();
        drop(idx2);

        // Recreate after deletion reports rebuilt_from_scratch = true
        std::fs::remove_file(paths.index_db_path()).unwrap();
        let idx3 = SessionIndex::open_and_sync(&paths).unwrap();
        assert!(idx3.last_sync.rebuilt_from_scratch);
        drop(idx3);

        // Symlinked -wal and -shm sidecars fail closed and leave targets untouched
        let decoy = tmp.path().join("outside-target");
        std::fs::write(&decoy, "untouched").unwrap();

        let wal_path = paths.cache_dir.join("sessions.sqlite-wal");
        let _ = std::fs::remove_file(&wal_path);
        symlink(&decoy, &wal_path).unwrap();
        let err_wal = SessionIndex::open_and_sync(&paths).err().unwrap();
        assert!(
            matches!(err_wal, StoreError::InvalidFileType { .. }),
            "symlinked -wal must fail closed, got {err_wal:?}"
        );
        assert_eq!(std::fs::read_to_string(&decoy).unwrap(), "untouched");
        std::fs::remove_file(&wal_path).unwrap();

        let shm_path = paths.cache_dir.join("sessions.sqlite-shm");
        let _ = std::fs::remove_file(&shm_path);
        symlink(&decoy, &shm_path).unwrap();
        let err_shm = SessionIndex::open_and_sync(&paths).err().unwrap();
        assert!(
            matches!(err_shm, StoreError::InvalidFileType { .. }),
            "symlinked -shm must fail closed, got {err_shm:?}"
        );
        assert_eq!(std::fs::read_to_string(&decoy).unwrap(), "untouched");
        std::fs::remove_file(&shm_path).unwrap();

        // Concurrent open_and_sync threads on fresh cache serialize cleanly without races
        let _ = std::fs::remove_file(paths.index_db_path());
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let p = paths.clone();
                std::thread::spawn(move || {
                    SessionIndex::open_and_sync(&p).map(|i| i.list_sessions(10))
                })
            })
            .collect();
        for handle in handles {
            let listed = handle.join().unwrap().unwrap().unwrap();
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].session_id, sid);
        }

        // Unsafe 0755 sessions_dir fails sync_incremental
        let mut idx4 = SessionIndex::open_and_sync(&paths).unwrap();
        std::fs::set_permissions(paths.sessions_dir(), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        let err_perm = idx4.sync_incremental().unwrap_err();
        assert!(matches!(err_perm, StoreError::PermissionError { .. }));
    }

    #[test]
    fn open_and_sync_hardens_0644_wal_shm_and_sync_prunes_symlinked_or_dir_sessions() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let paths = StorePaths::new(
            tmp.path().join("data"),
            tmp.path().join("cache"),
            tmp.path().join("state"),
        );
        let store = XdgJsonlStore::new(paths.clone());

        let mut h1 = store
            .create_session(SessionMeta {
                workspace_root: Some("/tmp/ws1".to_string()),
                model: Some("local".to_string()),
                system_prompt: "sys".to_string(),
                forked_from: None,
            })
            .unwrap();
        let sid1 = h1.session_id().to_string();
        h1.append(RecordKind::Turn {
            turn: sample_turn(1, "unique_alpha_query", "alpha reply"),
        })
        .unwrap();
        drop(h1);

        let mut h2 = store
            .create_session(SessionMeta {
                workspace_root: Some("/tmp/ws2".to_string()),
                model: Some("local".to_string()),
                system_prompt: "sys".to_string(),
                forked_from: None,
            })
            .unwrap();
        let sid2 = h2.session_id().to_string();
        h2.append(RecordKind::Turn {
            turn: sample_turn(1, "unique_beta_query", "beta reply"),
        })
        .unwrap();
        drop(h2);

        // Initial open creates DB + 0600 -wal/-shm
        let idx = SessionIndex::open_and_sync(&paths).unwrap();
        assert_eq!(idx.list_sessions(10).unwrap().len(), 2);
        let wal_path = paths.cache_dir.join("sessions.sqlite-wal");
        let shm_path = paths.cache_dir.join("sessions.sqlite-shm");
        assert!(wal_path.exists());
        assert!(shm_path.exists());
        assert_eq!(
            std::fs::metadata(&wal_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&shm_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(idx);

        // Plant user-owned 0644 -wal and -shm sidecars (as if left by SQLite under 0022 umask),
        // including live WAL frames via a direct SQLite connection.
        let raw_conn = open_sqlite_conn(&paths.index_db_path()).unwrap();
        raw_conn
            .execute_batch("PRAGMA journal_mode = WAL; UPDATE sessions SET title = title;")
            .unwrap();
        std::fs::set_permissions(&wal_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&shm_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        drop(raw_conn);
        if !wal_path.exists() {
            std::fs::write(&wal_path, b"").unwrap();
        }
        if !shm_path.exists() {
            std::fs::write(&shm_path, b"").unwrap();
        }
        std::fs::set_permissions(&wal_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&shm_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        // First open_and_sync must recover cleanly and harden both to 0600
        let idx_a =
            SessionIndex::open_and_sync(&paths).expect("must recover and harden 0644 sidecars");
        assert_eq!(idx_a.list_sessions(10).unwrap().len(), 2);
        assert_eq!(
            std::fs::metadata(&wal_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&shm_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Second back-to-back open_and_sync (both overlapping and sequential) keeps 0600
        let mut idx_b = SessionIndex::open_and_sync(&paths).unwrap();
        assert_eq!(
            std::fs::metadata(&wal_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&shm_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(idx_a);

        // Replace sid1.jsonl with a symlink -> sync_incremental must prune sid1 from sessions & FTS
        let s1_path = paths.sessions_dir().join(format!("{sid1}.jsonl"));
        let decoy = tmp.path().join("decoy-session.jsonl");
        std::fs::copy(&s1_path, &decoy).unwrap();
        std::fs::remove_file(&s1_path).unwrap();
        symlink(&decoy, &s1_path).unwrap();

        let prune_stats = idx_b.sync_incremental().unwrap();
        assert_eq!(prune_stats.removed_stale, 1);
        let remaining = idx_b.list_sessions(10).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].session_id, sid2);
        assert!(
            idx_b.search("unique_alpha_query", 10).unwrap().is_empty(),
            "FTS must prune rows for symlink-replaced session"
        );
        assert_eq!(idx_b.search("unique_beta_query", 10).unwrap().len(), 1);

        // Replace sid2.jsonl with a directory -> sync_incremental must prune sid2 as well
        let s2_path = paths.sessions_dir().join(format!("{sid2}.jsonl"));
        std::fs::remove_file(&s2_path).unwrap();
        std::fs::create_dir(&s2_path).unwrap();
        let prune_stats2 = idx_b.sync_incremental().unwrap();
        assert_eq!(prune_stats2.removed_stale, 1);
        assert!(idx_b.list_sessions(10).unwrap().is_empty());
        assert!(idx_b.search("unique_beta_query", 10).unwrap().is_empty());

        // Model an inherited descriptor without racing an actual fork.
        let cache = ensure_secure_dir_0700(&paths.cache_dir).unwrap();
        let guard = acquire_index_lock(&cache, &paths.cache_dir).unwrap();
        let inherited = rustix::io::fcntl_dupfd_cloexec(&guard.0, 0).unwrap();
        drop(guard);

        // Subsequent sync_incremental acquires sessions.sqlite.lock
        let lock_path = paths.cache_dir.join("sessions.sqlite.lock");
        let lock_fd = rustix::fs::open(
            &lock_path,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .unwrap();
        flock(&lock_fd, FlockOperation::NonBlockingLockExclusive).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let res = idx_b.sync_incremental();
            let _ = tx.send(res);
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(80)).is_err(),
            "sync_incremental must block while sessions.sqlite.lock is held"
        );
        drop(inherited);
        drop(lock_fd);
        let sync_res = rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
        assert_eq!(sync_res.removed_stale, 0);
        handle.join().unwrap();
    }
}

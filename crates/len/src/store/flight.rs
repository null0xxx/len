//! Flight recorder with pre-disk secret redaction, `0600`+`flock`, and bounded rotation.

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::{Captures, Regex};
use rustix::fd::OwnedFd;
use rustix::fs::{
    FlockOperation, OFlags, RenameFlags, SeekFrom, fdatasync, flock, fstat, fsync, ftruncate,
    renameat_with, seek,
};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::jsonl::now_rfc3339_utc;
use super::{
    StoreError, StoreResult, ensure_secure_dir_0700, io_err, open_secure_file_0600,
    unlink_if_regular_or_missing, write_all_fd,
};

pub const DEFAULT_FLIGHT_MAX_BYTES: u64 = 50 * 1024 * 1024;
pub const DEFAULT_FLIGHT_MAX_ROTATIONS: usize = 3;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FlightMode {
    #[default]
    Diagnostic,
    Replay,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlightConfig {
    pub log_path: PathBuf,
    pub mode: FlightMode,
    pub log_sse: bool,
    pub max_file_bytes: u64,
    pub max_rotations: usize,
    pub explicit_secrets: Vec<String>,
}

impl FlightConfig {
    #[must_use]
    pub fn new(log_path: impl Into<PathBuf>) -> Self {
        let mut explicit_secrets = Vec::new();
        if let Ok(api_key) = std::env::var("LEN_API_KEY") {
            let trimmed = api_key.trim();
            if !trimmed.is_empty() {
                explicit_secrets.push(trimmed.to_string());
            }
        }
        Self {
            log_path: log_path.into(),
            mode: FlightMode::Diagnostic,
            log_sse: false,
            max_file_bytes: DEFAULT_FLIGHT_MAX_BYTES,
            max_rotations: DEFAULT_FLIGHT_MAX_ROTATIONS,
            explicit_secrets,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FlightEvent {
    Diagnostic {
        category: String,
        message: String,
        meta: Value,
    },
    ReplayInput {
        seq: u64,
        payload: Value,
    },
    ReplayEffect {
        seq: u64,
        payload: Value,
    },
    SseChunk {
        op_id: u64,
        bytes: String,
    },
}

#[derive(Debug)]
pub struct FlightRecorder {
    config: FlightConfig,
    sorted_explicit_secrets: Vec<String>,
    dir_path: PathBuf,
    leaf_name: String,
    dir_fd: OwnedFd,
    _lock_fd: super::StoreLock,
    fd: OwnedFd,
    current_bytes: u64,
}

impl FlightRecorder {
    pub fn open(config: FlightConfig) -> StoreResult<Self> {
        let Some(parent) = config
            .log_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
        else {
            return Err(StoreError::InvalidPath {
                path: config.log_path.clone(),
                detail: "flight log path must have an absolute parent directory".to_string(),
            });
        };
        let Some(leaf) = config.log_path.file_name().and_then(|s| s.to_str()) else {
            return Err(StoreError::InvalidPath {
                path: config.log_path.clone(),
                detail: "flight log path must end in a valid UTF-8 filename".to_string(),
            });
        };
        if leaf.is_empty() || leaf == "." || leaf == ".." || leaf.contains('\0') {
            return Err(StoreError::InvalidPath {
                path: config.log_path.clone(),
                detail: "invalid flight log filename".to_string(),
            });
        }

        let dir_fd = ensure_secure_dir_0700(parent)?;
        let lock_leaf = format!("{leaf}.lock");
        let lock_path = parent.join(&lock_leaf);
        let lock_fd = open_and_lock_sidecar(&dir_fd, &lock_leaf, &lock_path, leaf)?;
        let fd = open_secure_file_0600(
            &dir_fd,
            leaf,
            &config.log_path,
            OFlags::RDWR | OFlags::CREATE | OFlags::APPEND | OFlags::NONBLOCK,
        )?;
        fsync(&dir_fd).map_err(|e| io_err(Some(parent), e))?;

        let st = fstat(&fd).map_err(|e| io_err(Some(&config.log_path), e))?;
        let current_bytes = u64::try_from(st.st_size).unwrap_or(0);
        let sorted_explicit_secrets = sort_explicit_secrets(&config.explicit_secrets);

        Ok(Self {
            dir_path: parent.to_path_buf(),
            leaf_name: leaf.to_string(),
            sorted_explicit_secrets,
            config,
            dir_fd,
            _lock_fd: lock_fd,
            fd,
            current_bytes,
        })
    }

    pub fn record(&mut self, event: &FlightEvent) -> StoreResult<bool> {
        let emitted = match (self.config.mode, event) {
            (FlightMode::Diagnostic, FlightEvent::SseChunk { .. }) => return Ok(false),
            (FlightMode::Replay, FlightEvent::SseChunk { .. }) if !self.config.log_sse => {
                return Ok(false);
            }
            (FlightMode::Diagnostic, FlightEvent::ReplayInput { seq, payload }) => {
                summarize_replay_event("replay_input_summary", *seq, payload)
            }
            (FlightMode::Diagnostic, FlightEvent::ReplayEffect { seq, payload }) => {
                summarize_replay_event("replay_effect_summary", *seq, payload)
            }
            (mode, ev) => {
                let mut value = serde_json::to_value(ev).map_err(|e| StoreError::Io {
                    path: Some(self.config.log_path.clone()),
                    detail: e.to_string(),
                })?;
                redact_json_value_presorted(&mut value, &self.sorted_explicit_secrets);
                if let Value::Object(ref mut map) = value {
                    map.insert("ts".to_string(), Value::String(now_rfc3339_utc()));
                    map.insert(
                        "mode".to_string(),
                        Value::String(match mode {
                            FlightMode::Diagnostic => "diagnostic".to_string(),
                            FlightMode::Replay => "replay".to_string(),
                        }),
                    );
                }
                value
            }
        };

        let mut line = serde_json::to_string(&emitted).map_err(|e| StoreError::Io {
            path: Some(self.config.log_path.clone()),
            detail: e.to_string(),
        })?;
        line.push('\n');

        let line_len = line.len() as u64;
        if self.config.max_file_bytes > 0
            && self.current_bytes > 0
            && self.current_bytes.saturating_add(line_len) > self.config.max_file_bytes
        {
            self.rotate()?;
        }

        write_all_fd(&self.fd, &self.config.log_path, line.as_bytes())?;
        fdatasync(&self.fd).map_err(|e| io_err(Some(&self.config.log_path), e))?;
        self.current_bytes = self.current_bytes.saturating_add(line_len);
        Ok(true)
    }

    fn rotate(&mut self) -> StoreResult<()> {
        let max_rot = self.config.max_rotations;
        if max_rot == 0 {
            ftruncate(&self.fd, 0).map_err(|e| io_err(Some(&self.config.log_path), e))?;
            seek(&self.fd, SeekFrom::Start(0))
                .map_err(|e| io_err(Some(&self.config.log_path), e))?;
            fdatasync(&self.fd).map_err(|e| io_err(Some(&self.config.log_path), e))?;
            self.current_bytes = 0;
            return Ok(());
        }

        let oldest_leaf = format!("{}.{max_rot}", self.leaf_name);
        let oldest_path = self.dir_path.join(&oldest_leaf);
        unlink_if_regular_or_missing(&self.dir_fd, &oldest_leaf, &oldest_path)?;

        for idx in (1..max_rot).rev() {
            let src_leaf = format!("{}.{idx}", self.leaf_name);
            let dst_leaf = format!("{}.{}", self.leaf_name, idx + 1);
            match renameat_with(
                &self.dir_fd,
                &src_leaf,
                &self.dir_fd,
                &dst_leaf,
                RenameFlags::empty(),
            ) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(e) => return Err(io_err(Some(&self.dir_path.join(&dst_leaf)), e)),
            }
        }

        let first_rot = format!("{}.1", self.leaf_name);
        match renameat_with(
            &self.dir_fd,
            &self.leaf_name,
            &self.dir_fd,
            &first_rot,
            RenameFlags::empty(),
        ) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => return Err(io_err(Some(&self.config.log_path), e)),
        }

        let fresh_fd = open_secure_file_0600(
            &self.dir_fd,
            &self.leaf_name,
            &self.config.log_path,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NONBLOCK,
        )?;
        fsync(&self.dir_fd).map_err(|e| io_err(Some(&self.dir_path), e))?;
        self.fd = fresh_fd;
        self.current_bytes = 0;
        Ok(())
    }
}

fn open_and_lock_sidecar(
    dir_fd: &OwnedFd,
    lock_leaf: &str,
    lock_path: &Path,
    log_leaf: &str,
) -> StoreResult<super::StoreLock> {
    let fd = open_secure_file_0600(
        dir_fd,
        lock_leaf,
        lock_path,
        OFlags::RDWR | OFlags::CREATE | OFlags::NONBLOCK,
    )?;
    match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(super::StoreLock(fd)),
        Err(Errno::WOULDBLOCK) => Err(StoreError::SessionLocked {
            session_id: log_leaf.to_string(),
        }),
        Err(e) => Err(io_err(Some(lock_path), e)),
    }
}

fn summarize_replay_event(kind: &str, seq: u64, payload: &Value) -> Value {
    let serialized = serde_json::to_vec(payload).unwrap_or_default();
    serde_json::json!({
        "ts": now_rfc3339_utc(),
        "mode": "diagnostic",
        "kind": kind,
        "seq": seq,
        "payload_bytes": serialized.len(),
        "payload_sha256_8": sha256_prefix_8(&serialized),
    })
}

fn sort_explicit_secrets(explicit_secrets: &[String]) -> Vec<String> {
    let mut sorted: Vec<String> = explicit_secrets
        .iter()
        .filter(|s| !s.is_empty())
        .cloned()
        .collect();
    sorted.sort_by_key(|a| std::cmp::Reverse(a.len()));
    sorted.dedup();
    sorted
}

const SENSITIVE_KEY_SUBSTRINGS: &[&str] = &[
    "api_key",
    "api-key",
    "x-api-key",
    "x_api_key",
    "apikey",
    "authorization",
    "password",
    "passwd",
    "secret",
    "token",
    "private_key",
    "access_key",
    "bearer",
    "credential",
    "cookie",
    "set-cookie",
];

fn is_sensitive_json_key(key: &str) -> bool {
    if is_strict_redacted_marker(key) {
        return false;
    }
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEY_SUBSTRINGS
        .iter()
        .any(|term| lower.contains(term))
}

const MAX_JSON_REDACT_DEPTH: usize = 4;

fn redact_json_value_presorted(value: &mut Value, sorted_explicit: &[String]) {
    redact_json_value_presorted_inner(value, sorted_explicit, false, 0);
}

fn redact_json_value_presorted_inner(
    value: &mut Value,
    sorted_explicit: &[String],
    force_redact: bool,
    depth: usize,
) {
    match value {
        Value::String(s) => {
            if force_redact {
                if !s.is_empty() && !is_strict_redacted_marker(s) {
                    *s = format_redacted("secret", s.as_bytes());
                }
            } else {
                *s = redact_secrets_presorted_depth(s, sorted_explicit, depth);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                redact_json_value_presorted_inner(item, sorted_explicit, force_redact, depth);
            }
        }
        Value::Object(map) => {
            let old = std::mem::take(map);
            for (key, mut val) in old {
                let child_force = force_redact || is_sensitive_json_key(&key);
                redact_json_value_presorted_inner(&mut val, sorted_explicit, child_force, depth);
                let redacted_key = redact_secrets_presorted_depth(&key, sorted_explicit, depth);
                map.insert(redacted_key, val);
            }
        }
        _ => {}
    }
}

static PEM_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|[\s\S]*)",
    )
    .expect("valid PEM regex")
});

static URL_CRED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)([a-z][a-z0-9+.-]*://)([^@/\s\x22'<>]+)@").expect("valid URL cred regex")
});

static BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?i)(?:"#,
        r#"((?:\\"|["'])?\bauthorization(?:\\"|["'])?[ \t]*[:=][ \t]*(?:\\"|["'])?(?:[A-Za-z][A-Za-z0-9._-]*[ \t]+(?:\\")?)?)"#,
        r#"(\[REDACTED:[a-z0-9_]+:[0-9a-f]{8}\][^\s"'\\;,\}\]]*|"#,
        r#"[A-Za-z0-9_.-]+=(?:"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*'|[^\s"'\\,;\}\]{}\[]+)(?:[ \t]*,[ \t]*[A-Za-z0-9_.-]+=(?:"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*'|[^\s"'\\,;\}\]{}\[]+))*|"#,
        r#""(?:[^"\\\r\n]|\\.)+"|"#,
        r#"'(?:[^'\\\r\n]|\\.)+'|"#,
        r#"[^\s"'\\;,\}\]{}\[]+)"#,
        r#"|"#,
        r#"((?:(?i)\b(?:bearer|apikey)|(?-i:\b(?:Basic|Token)))[ \t]+(?:\\")?)"#,
        r#"(\[REDACTED:[a-z0-9_]+:[0-9a-f]{8}\][^\s"'\\;,\}\]]*|"#,
        r#""(?:[^"\\\r\n]|\\.)+"|"#,
        r#"'(?:[^'\\\r\n]|\\.)+'|"#,
        r#"[^\s"'\\;,\}\]{}\[]+)"#,
        r#")"#,
    ))
    .expect("valid bearer regex")
});

static COOKIE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?i)((?:\\"|["'])?\b(?:set[-_]cookie|cookies?)\b(?:\\"|["'])?[ \t]*[:=][ \t]*)"#,
        r#"(?:\\"((?:[^"\\\r\n]|\\\\\\"|\\[^"\r\n])+)\\""#,
        r#"|"((?:[^"\\\r\n]|\\.)+)""#,
        r#"|'((?:[^'\\\r\n]|\\.)+)'"#,
        r#"|((?:\\"|["'])?)(\[REDACTED:[a-z0-9_]+:[0-9a-f]{8}\][^\r\n\\\}\]]*|(?:[^\s"'\\\}\]{}\[]|"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*')(?:[^\r\n\\\}\]{}\[]|"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*')*))"#,
    ))
    .expect("valid cookie regex")
});

static HEADER_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?i)((?:\\"|["'])?\b(?:x[-_]api[-_]keys?|api[-_]?keys?|apikeys?)\b(?:\\"|["'])?[ \t]*[:=][ \t]*)"#,
        r#"(?:\\"((?:[^"\\\r\n]|\\\\\\"|\\[^"\r\n])+)\\""#,
        r#"|"((?:[^"\\\r\n]|\\.)+)""#,
        r#"|'((?:[^'\\\r\n]|\\.)+)'"#,
        r#"|((?:\\"|["'])?)(\[REDACTED:[a-z0-9_]+:[0-9a-f]{8}\][^\s"'\\;,\}\]]*|[^\s"'\\;,\}\]{}\[]+))"#,
    ))
    .expect("valid api-key header regex")
});

static SK_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bsk-[A-Za-z0-9_-]{16,}\b").expect("valid sk regex"));

static GH_TOK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")
        .expect("valid github token regex")
});

static AWS_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").expect("valid aws regex"));

static JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
        .expect("valid jwt regex")
});

static ENV_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?i)((?:\\"|["'])?\b[A-Z0-9_-]*(?:API[-_]?KEYS?|APIKEYS?|SECRET[-_]?KEYS?|ACCESS[-_]?KEYS?|ACCESS[-_]?TOKENS?|AUTH[-_]?TOKENS?|PRIVATE[-_]?KEYS?|PASSWORDS?|PASSWDS?|SECRETS?|CREDENTIALS?|COOKIES?|TOKENS?|BEARER)\b(?:\\"|["'])?[ \t]*[:=][ \t]*)"#,
        r#"(?:\\"((?:[^"\\\r\n]|\\\\\\"|\\[^"\r\n])+)\\""#,
        r#"|"((?:[^"\\\r\n]|\\.)+)""#,
        r#"|'((?:[^'\\\r\n]|\\.)+)'"#,
        r#"|((?:\\"|["'])?)(\[REDACTED:[a-z0-9_]+:[0-9a-f]{8}\][^\s"'\\;,\}\]]*|[^\s"'\\;,\}\]{}\[]+))"#,
    ))
    .expect("valid env secret regex")
});

static HIGH_ENTROPY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9+_=-]{24,}").expect("valid entropy token regex"));

#[must_use]
pub fn redact_secrets(input: &str, explicit_secrets: &[String]) -> String {
    let sorted = sort_explicit_secrets(explicit_secrets);
    redact_secrets_presorted_depth(input, &sorted, 0)
}

fn redact_secrets_presorted_depth(input: &str, sorted_explicit: &[String], depth: usize) -> String {
    if depth < MAX_JSON_REDACT_DEPTH {
        let trimmed = input.trim();
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && let Ok(mut parsed) = serde_json::from_str::<Value>(trimmed)
        {
            let orig = parsed.clone();
            redact_json_value_presorted_inner(&mut parsed, sorted_explicit, false, depth + 1);
            if parsed != orig
                && let Ok(serialized) = serde_json::to_string(&parsed)
            {
                let lead_len = input.len() - input.trim_start().len();
                let trail_len = input.len() - input.trim_end().len();
                return format!(
                    "{}{}{}",
                    &input[..lead_len],
                    serialized,
                    &input[input.len() - trail_len..]
                );
            }
            return input.to_string();
        }
    }

    let mut out = if depth < MAX_JSON_REDACT_DEPTH {
        let seg = redact_json_segments(input, sorted_explicit, depth).into_owned();
        redact_sensitive_container_subtrees(&seg)
    } else {
        input.to_string()
    };

    for secret in sorted_explicit {
        if !secret.is_empty() && out.contains(secret.as_str()) {
            let tag = format_redacted("api_key", secret.as_bytes());
            if let Cow::Owned(replaced) = replace_literal_outside_redacted(&out, secret, &tag) {
                out = replaced;
            }
        }
    }

    if let Cow::Owned(next) = replace_outside_redacted(&out, &PEM_KEY_RE, |caps| {
        Some(format_redacted("pem_key", caps[0].as_bytes()))
    }) {
        out = next;
    }

    if let Cow::Owned(next) = replace_outside_redacted(&out, &URL_CRED_RE, |caps| {
        let creds = &caps[2];
        if is_strict_redacted_marker(creds) {
            None
        } else {
            Some(format!(
                "{}{}@",
                &caps[1],
                format_redacted("url_cred", creds.as_bytes())
            ))
        }
    }) {
        out = next;
    }

    if let Cow::Owned(next) = replace_outside_redacted(&out, &BEARER_RE, |caps| {
        let (prefix, tok) = if let (Some(p), Some(t)) = (caps.get(1), caps.get(2)) {
            (p.as_str(), t.as_str())
        } else if let (Some(p), Some(t)) = (caps.get(3), caps.get(4)) {
            (p.as_str(), t.as_str())
        } else {
            return None;
        };
        if is_strict_redacted_marker(tok) {
            None
        } else {
            Some(format!(
                "{prefix}{}",
                format_redacted("bearer", tok.as_bytes())
            ))
        }
    }) {
        out = next;
    }

    if let Cow::Owned(next) = replace_outside_redacted(&out, &COOKIE_RE, |caps| {
        format_key_value_redaction(caps, "cookie")
    }) {
        out = next;
    }

    if let Cow::Owned(next) = replace_outside_redacted(&out, &HEADER_KEY_RE, |caps| {
        format_key_value_redaction(caps, "api_key")
    }) {
        out = next;
    }

    if let Cow::Owned(next) = replace_outside_redacted(&out, &SK_KEY_RE, |caps| {
        Some(format_redacted("api_key", caps[0].as_bytes()))
    }) {
        out = next;
    }

    if let Cow::Owned(next) = replace_outside_redacted(&out, &GH_TOK_RE, |caps| {
        Some(format_redacted("token", caps[0].as_bytes()))
    }) {
        out = next;
    }

    if let Cow::Owned(next) = replace_outside_redacted(&out, &AWS_KEY_RE, |caps| {
        Some(format_redacted("aws_key", caps[0].as_bytes()))
    }) {
        out = next;
    }

    if let Cow::Owned(next) = replace_outside_redacted(&out, &JWT_RE, |caps| {
        Some(format_redacted("jwt", caps[0].as_bytes()))
    }) {
        out = next;
    }

    if let Cow::Owned(next) = replace_outside_redacted(&out, &ENV_SECRET_RE, |caps| {
        format_key_value_redaction(caps, "env_secret")
    }) {
        out = next;
    }

    if let Cow::Owned(next) = replace_outside_redacted(&out, &HIGH_ENTROPY_RE, |caps| {
        let tok = &caps[0];
        if looks_like_secret_token(tok) {
            Some(format_redacted("high_entropy", tok.as_bytes()))
        } else {
            None
        }
    }) {
        out = next;
    }

    out
}

fn redact_json_segments<'a>(
    input: &'a str,
    sorted_explicit: &[String],
    depth: usize,
) -> Cow<'a, str> {
    if !input.contains('{') && !input.contains('[') {
        return Cow::Borrowed(input);
    }

    let mut out: Option<String> = None;
    let mut pos = 0usize;
    let mut last_copied = 0usize;
    let mut failed_probes = 0usize;

    while pos < input.len() && failed_probes < 16 {
        let Some(rel) = input[pos..].find(['{', '[']) else {
            break;
        };
        let idx = pos + rel;
        if is_inside_redacted_marker(input, idx, idx + 1) || input[idx..].starts_with("[REDACTED:")
        {
            pos = idx + 1;
            continue;
        }

        let mut de = serde_json::Deserializer::from_str(&input[idx..]).into_iter::<Value>();
        if let Some(Ok(mut val)) = de.next() {
            let consumed = de.byte_offset();
            let orig = val.clone();
            redact_json_value_presorted_inner(&mut val, sorted_explicit, false, depth + 1);
            if val != orig
                && let Ok(serialized) = serde_json::to_string(&val)
            {
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                buf.push_str(&input[last_copied..idx]);
                buf.push_str(&serialized);
                last_copied = idx + consumed;
            }
            pos = idx + consumed;
        } else if let Some(rest) = input[idx..]
            .strip_prefix("{\\\"")
            .or_else(|| input[idx..].strip_prefix("[\\\""))
            && !rest.is_empty()
            && let Some((end, unescaped)) = extract_escaped_json_candidate(input, idx)
            && let Ok(mut val) = serde_json::from_str::<Value>(&unescaped)
        {
            let orig = val.clone();
            redact_json_value_presorted_inner(&mut val, sorted_explicit, false, depth + 1);
            if val != orig
                && let Ok(serialized) = serde_json::to_string(&val)
                && let Ok(re_escaped_quoted) = serde_json::to_string(&serialized)
                && re_escaped_quoted.len() >= 2
            {
                let re_escaped = &re_escaped_quoted[1..re_escaped_quoted.len() - 1];
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                buf.push_str(&input[last_copied..idx]);
                buf.push_str(re_escaped);
                last_copied = end;
            }
            pos = end;
        } else {
            failed_probes += 1;
            pos = idx + 1;
        }
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&input[last_copied..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(input),
    }
}

fn extract_escaped_json_candidate(input: &str, start: usize) -> Option<(usize, String)> {
    let bytes = input.as_bytes();
    let max_end = input.len().min(start.saturating_add(1024 * 1024));
    let slice = &bytes[start..max_end];
    if slice.is_empty() {
        return None;
    }
    let open = slice[0];
    if open != b'{' && open != b'[' {
        return None;
    }
    let mut depth = 0usize;
    let mut in_escaped_str = false;
    let mut i = 0usize;
    while i < slice.len() {
        let b = slice[i];
        if in_escaped_str {
            if b == b'\\' && i + 1 < slice.len() {
                if slice[i + 1] == b'"' {
                    in_escaped_str = false;
                    i += 2;
                    continue;
                }
                i += 2;
                continue;
            }
            if b == b'"' || b == b'\n' || b == b'\r' {
                return None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\\' if i + 1 < slice.len() && slice[i + 1] == b'"' => {
                in_escaped_str = true;
                i += 2;
                continue;
            }
            b'"' => return None,
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let raw_frag = std::str::from_utf8(&slice[..=i]).ok()?;
                    let wrapped = format!("\"{raw_frag}\"");
                    if let Ok(unescaped) = serde_json::from_str::<String>(&wrapped) {
                        return Some((start + i + 1, unescaped));
                    }
                    return None;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

static CONTAINER_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?i)(?:\\"|["'])?\b[A-Z0-9_-]*(?:"#,
        r#"AUTHORIZATION|X[-_]?API[-_]?KEYS?|API[-_]?KEYS?|APIKEYS?|SECRET[-_]?KEYS?|ACCESS[-_]?KEYS?|ACCESS[-_]?TOKENS?|AUTH[-_]?TOKENS?|PRIVATE[-_]?KEYS?|PASSWORDS?|PASSWDS?|SECRETS?|CREDENTIALS?|COOKIES?|SET[-_]?COOKIE|TOKENS?|BEARER"#,
        r#")\b(?:\\"|["'])?[ \t]*[:=][ \t]*(?:\{|\[)"#,
    ))
    .expect("valid container key regex")
});

/// Redact string and scalar values inside nested `{...}` / `[...]` subtrees directly under
/// sensitive keys when JSON parsing could not handle a truncated or malformed payload.
fn redact_sensitive_container_subtrees(input: &str) -> String {
    if (!input.contains('{') && !input.contains('[')) || !CONTAINER_KEY_RE.is_match(input) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(m) = CONTAINER_KEY_RE.find(&input[pos..]) {
        let abs_brace_start = pos + m.end() - 1;
        if input[abs_brace_start..].starts_with("[REDACTED:") {
            let advance = abs_brace_start + 1;
            out.push_str(&input[pos..advance]);
            pos = advance;
            continue;
        }
        out.push_str(&input[pos..abs_brace_start]);
        let (end_idx, redacted_chunk) = redact_subtree_chunk(&input[abs_brace_start..]);
        out.push_str(&redacted_chunk);
        pos = abs_brace_start + end_idx;
    }
    out.push_str(&input[pos..]);
    out
}

fn redact_subtree_chunk(slice: &str) -> (usize, String) {
    let bytes = slice.as_bytes();
    let mut out = String::with_capacity(slice.len());
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut expect_value = false;
    let mut in_array_stack: Vec<bool> = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'{' || b == b'[' {
            depth += 1;
            in_array_stack.push(b == b'[');
            expect_value = b == b'[';
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'}' || b == b']' {
            depth = depth.saturating_sub(1);
            let _ = in_array_stack.pop();
            expect_value = false;
            out.push(b as char);
            i += 1;
            if depth == 0 {
                break;
            }
            continue;
        }
        if b == b':' || b == b'=' {
            expect_value = true;
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b',' {
            expect_value = in_array_stack.last().copied().unwrap_or(false);
            out.push(',');
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            out.push(b as char);
            i += 1;
            continue;
        }
        // Quoted token: \"...\" or "..." or '...'
        if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
            let start_tok = i;
            i += 2;
            let content_start = i;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    if i + 3 < bytes.len()
                        && bytes[i + 1] == b'\\'
                        && bytes[i + 2] == b'\\'
                        && bytes[i + 3] == b'"'
                    {
                        i += 4;
                        continue;
                    }
                    if bytes[i + 1] == b'"' {
                        let content = &slice[content_start..i];
                        if expect_value
                            && !content.is_empty()
                            && !is_strict_redacted_marker(content)
                        {
                            out.push_str("\\\"");
                            out.push_str(&format_redacted("secret", content.as_bytes()));
                            out.push_str("\\\"");
                        } else {
                            out.push_str(&slice[start_tok..i + 2]);
                        }
                        i += 2;
                        closed = true;
                        break;
                    }
                    i += 2;
                    continue;
                }
                i += 1;
            }
            if !closed {
                let content = &slice[content_start..];
                if expect_value && !content.is_empty() && !is_strict_redacted_marker(content) {
                    out.push_str("\\\"");
                    out.push_str(&format_redacted("secret", content.as_bytes()));
                } else {
                    out.push_str(&slice[start_tok..]);
                }
                i = bytes.len();
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let q = b;
            let start_tok = i;
            i += 1;
            let content_start = i;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    let content = &slice[content_start..i];
                    if expect_value && !content.is_empty() && !is_strict_redacted_marker(content) {
                        out.push(q as char);
                        out.push_str(&format_redacted("secret", content.as_bytes()));
                        out.push(q as char);
                    } else {
                        out.push_str(&slice[start_tok..=i]);
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                let content = &slice[content_start..];
                if expect_value && !content.is_empty() && !is_strict_redacted_marker(content) {
                    out.push(q as char);
                    out.push_str(&format_redacted("secret", content.as_bytes()));
                } else {
                    out.push_str(&slice[start_tok..]);
                }
                i = bytes.len();
            }
            continue;
        }
        let tok_start = i;
        while i < bytes.len()
            && !matches!(bytes[i], b',' | b'}' | b']' | b':' | b'=' | b'{' | b'[')
            && !bytes[i].is_ascii_whitespace()
        {
            i += 1;
        }
        let tok = &slice[tok_start..i];
        if expect_value
            && !tok.is_empty()
            && !matches!(tok, "null" | "true" | "false")
            && !is_strict_redacted_marker(tok)
        {
            out.push_str(&format_redacted("secret", tok.as_bytes()));
        } else {
            out.push_str(tok);
        }
    }
    (i, out)
}

fn format_key_value_redaction(caps: &Captures<'_>, kind: &str) -> Option<String> {
    let prefix = &caps[1];
    if let Some(val) = caps.get(2) {
        let s = val.as_str();
        if is_strict_redacted_marker(s) {
            return None;
        }
        return Some(format!(
            "{prefix}\\\"{}\\\"",
            format_redacted(kind, s.as_bytes())
        ));
    }
    if let Some(val) = caps.get(3) {
        let s = val.as_str();
        if is_strict_redacted_marker(s) {
            return None;
        }
        return Some(format!(
            "{prefix}\"{}\"",
            format_redacted(kind, s.as_bytes())
        ));
    }
    if let Some(val) = caps.get(4) {
        let s = val.as_str();
        if is_strict_redacted_marker(s) {
            return None;
        }
        return Some(format!("{prefix}'{}'", format_redacted(kind, s.as_bytes())));
    }
    let open_q = caps.get(5).map_or("", |m| m.as_str());
    let val = caps.get(6).map_or("", |m| m.as_str());
    if val.is_empty() || is_strict_redacted_marker(val) {
        return None;
    }
    Some(format!(
        "{prefix}{open_q}{}",
        format_redacted(kind, val.as_bytes())
    ))
}

fn replace_literal_outside_redacted<'a>(
    text: &'a str,
    needle: &str,
    replacement: &str,
) -> Cow<'a, str> {
    let mut out: Option<String> = None;
    let mut search_from = 0usize;
    let mut last_copied = 0usize;
    while let Some(rel) = text[search_from..].find(needle) {
        let start = search_from + rel;
        let end = start + needle.len();
        if !is_inside_redacted_marker(text, start, end) {
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[last_copied..start]);
            buf.push_str(replacement);
            last_copied = end;
        }
        search_from = end;
    }
    match out {
        Some(mut buf) => {
            buf.push_str(&text[last_copied..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(text),
    }
}

fn replace_outside_redacted<'a, F>(text: &'a str, re: &Regex, mut replacer: F) -> Cow<'a, str>
where
    F: FnMut(&Captures<'_>) -> Option<String>,
{
    let mut out: Option<String> = None;
    let mut last = 0usize;
    for caps in re.captures_iter(text) {
        let m = caps.get(0).unwrap();
        if is_inside_redacted_marker(text, m.start(), m.end()) {
            continue;
        }
        if let Some(replacement) = replacer(&caps) {
            let buf = out.get_or_insert_with(|| String::with_capacity(text.len()));
            buf.push_str(&text[last..m.start()]);
            buf.push_str(&replacement);
            last = m.end();
        }
    }
    match out {
        Some(mut buf) => {
            buf.push_str(&text[last..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(text),
    }
}

fn is_strict_redacted_marker(span: &str) -> bool {
    let Some(inner) = span
        .strip_prefix("[REDACTED:")
        .and_then(|s| s.strip_suffix(']'))
    else {
        return false;
    };
    let Some((kind, hex)) = inner.split_once(':') else {
        return false;
    };
    !kind.is_empty()
        && kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && hex.len() == 8
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_inside_redacted_marker(text: &str, start: usize, end: usize) -> bool {
    let prefix = &text[..start];
    let Some(open) = prefix.rfind("[REDACTED:") else {
        return false;
    };
    if prefix[open..].contains(']') {
        return false;
    }
    let Some(rel_close) = text[start..].find(']') else {
        return false;
    };
    let close = start + rel_close + 1;
    end <= close && is_strict_redacted_marker(&text[open..close])
}

fn looks_like_secret_token(tok: &str) -> bool {
    if tok.len() < 24 || tok.contains('/') {
        return false;
    }
    if tok.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let has_lower = tok.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = tok.bytes().any(|b| b.is_ascii_uppercase());
    let has_digit = tok.bytes().any(|b| b.is_ascii_digit());
    if !(has_lower && has_upper && has_digit) {
        return false;
    }
    shannon_entropy(tok.as_bytes()) >= 3.7
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<u8, usize> = HashMap::new();
    for &b in bytes {
        *counts.entry(b).or_insert(0) += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for count in counts.into_values() {
        let p = count as f64 / len;
        entropy -= p * p.log2();
    }
    entropy
}

fn format_redacted(kind: &str, secret_bytes: &[u8]) -> String {
    format!("[REDACTED:{kind}:{}]", sha256_prefix_8(secret_bytes))
}

fn sha256_prefix_8(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let hex = format!("{digest:x}");
    hex[..8].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use tempfile::TempDir;

    fn sha256_8(secret: &str) -> String {
        let digest = Sha256::digest(secret.as_bytes());
        format!("{digest:x}")[..8].to_string()
    }

    #[test]
    fn default_flight_config_uses_diagnostic_mode_50_mib_and_3_rotations() {
        let cfg = FlightConfig::new("/tmp/len-test.log");
        assert_eq!(cfg.mode, FlightMode::Diagnostic);
        assert_eq!(cfg.max_file_bytes, 50 * 1024 * 1024);
        assert_eq!(cfg.max_rotations, 3);
        assert!(!cfg.log_sse);
    }

    #[test]
    fn pre_disk_redaction_scrubs_all_secret_classes_and_preserves_safe_hashes() {
        let tmp = TempDir::new().unwrap();
        let log_path = tmp.path().join("logs").join("flight.jsonl");

        let explicit_key = "my-custom-len-secret-999";
        let bearer_tok = "tok_live_SuperSecretBearer123456";
        let url_creds = "alice:s3cr3tPass";
        let sk_key = "sk-proj-AbCdEf1234567890GhIjKl";
        let pem_key = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIB\n-----END PRIVATE KEY-----";
        let high_entropy = "Zx9KmP4qR7vW2nB8cT5yH3jL";
        let git_sha = "df9fd82076e799075da532c61ad7f6e59f3a74a2";

        let mut cfg = FlightConfig::new(&log_path);
        cfg.mode = FlightMode::Replay;
        cfg.explicit_secrets.push(explicit_key.to_string());

        let mut rec = FlightRecorder::open(cfg).unwrap();
        assert_eq!(
            std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        rec.record(&FlightEvent::ReplayInput {
            seq: 1,
            payload: serde_json::json!({
                "auth_header": format!("Authorization: Bearer {bearer_tok}"),
                "url": format!("http://{url_creds}@127.0.0.1:8080/v1"),
                "env_line": format!("LEN_API_KEY={explicit_key}"),
                "sk": sk_key,
                "pem": pem_key,
                "entropy": high_entropy,
                "safe_sha": git_sha,
            }),
        })
        .unwrap();
        drop(rec);

        let disk_bytes = std::fs::read_to_string(&log_path).unwrap();
        for secret in [
            explicit_key,
            bearer_tok,
            "s3cr3tPass",
            sk_key,
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIB",
            high_entropy,
        ] {
            assert!(
                !disk_bytes.contains(secret),
                "raw secret '{secret}' must NEVER touch disk"
            );
        }

        assert!(disk_bytes.contains(&format!("[REDACTED:api_key:{}]", sha256_8(explicit_key))));
        assert!(disk_bytes.contains(&format!("[REDACTED:bearer:{}]", sha256_8(bearer_tok))));
        assert!(disk_bytes.contains(&format!("[REDACTED:url_cred:{}]", sha256_8(url_creds))));
        assert!(disk_bytes.contains(&format!("[REDACTED:api_key:{}]", sha256_8(sk_key))));
        // Redaction must be strictly idempotent across repeated passes
        assert_eq!(
            redact_secrets(&disk_bytes, &[explicit_key.to_string()]),
            disk_bytes
        );
        assert!(disk_bytes.contains(&format!("[REDACTED:pem_key:{}]", sha256_8(pem_key))));
        assert!(disk_bytes.contains(&format!(
            "[REDACTED:high_entropy:{}]",
            sha256_8(high_entropy)
        )));
        assert!(
            disk_bytes.contains(git_sha),
            "safe lowercase git/sha256 hashes must not be falsely redacted"
        );
    }

    #[test]
    fn diagnostic_mode_omits_raw_replay_bodies_and_enforces_flock_nofollow_and_rotation() {
        let tmp = TempDir::new().unwrap();
        let logs_dir = tmp.path().join("logs");
        let log_path = logs_dir.join("flight.jsonl");

        let mut cfg = FlightConfig::new(&log_path);
        cfg.mode = FlightMode::Diagnostic;
        cfg.max_file_bytes = 220;
        cfg.max_rotations = 3;

        let mut rec = FlightRecorder::open(cfg.clone()).unwrap();

        assert!(FlightRecorder::open(cfg).is_err());

        let wrote_sse = rec
            .record(&FlightEvent::SseChunk {
                op_id: 1,
                bytes: "data: secret-content".to_string(),
            })
            .unwrap();
        assert!(!wrote_sse);

        rec.record(&FlightEvent::ReplayInput {
            seq: 1,
            payload: serde_json::json!({"prompt": "RAW_SENSITIVE_PROMPT_TEXT"}),
        })
        .unwrap();

        for idx in 1..=10 {
            rec.record(&FlightEvent::Diagnostic {
                category: "provider".to_string(),
                message: format!("completed request #{idx} with padding payload"),
                meta: serde_json::json!({"idx": idx}),
            })
            .unwrap();
        }
        drop(rec);

        let all_logs = [
            logs_dir.join("flight.jsonl"),
            logs_dir.join("flight.jsonl.1"),
            logs_dir.join("flight.jsonl.2"),
            logs_dir.join("flight.jsonl.3"),
        ];
        for p in &all_logs {
            assert!(p.exists(), "expected rotated log {}", p.display());
            assert_eq!(
                std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let content = std::fs::read_to_string(p).unwrap();
            assert!(!content.contains("RAW_SENSITIVE_PROMPT_TEXT"));
        }
        assert!(
            !logs_dir.join("flight.jsonl.4").exists(),
            "rotations must be bounded by max_rotations = 3"
        );

        let sym_log = logs_dir.join("symlinked.jsonl");
        let target = tmp.path().join("target.jsonl");
        std::fs::write(&target, "").unwrap();
        symlink(&target, &sym_log).unwrap();
        assert!(FlightRecorder::open(FlightConfig::new(&sym_log)).is_err());

        // Replay mode with log_sse = true records redacted SSE chunks
        let sse_log = logs_dir.join("sse.jsonl");
        let mut sse_cfg = FlightConfig::new(&sse_log);
        sse_cfg.mode = FlightMode::Replay;
        sse_cfg.log_sse = true;
        let mut sse_rec = FlightRecorder::open(sse_cfg).unwrap();
        assert!(
            sse_rec
                .record(&FlightEvent::SseChunk {
                    op_id: 7,
                    bytes: "data: AKIAIOSFODNN7EXAMPLE".to_string(),
                })
                .unwrap()
        );
        drop(sse_rec);
        let sse_disk = std::fs::read_to_string(&sse_log).unwrap();
        assert!(!sse_disk.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(sse_disk.contains("[REDACTED:aws_key:"));
    }

    #[test]
    fn redaction_blocks_spoofed_marker_bypass_keeps_valid_jsonl_and_covers_all_variants() {
        let tmp = TempDir::new().unwrap();
        let log_path = tmp.path().join("logs").join("flight-edge.jsonl");

        let mut cfg = FlightConfig::new(&log_path);
        cfg.mode = FlightMode::Replay;
        let mut rec = FlightRecorder::open(cfg).unwrap();

        let spoofed = "[REDACTED:x Authorization: Bearer sk-proj-AbCdEf1234567890GhIjKl ]";
        let truncated_pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw";
        let complete_pem_with_suffix =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE_BODY\n-----END RSA PRIVATE KEY----- keep-tail";

        rec.record(&FlightEvent::ReplayInput {
            seq: 1,
            payload: serde_json::json!({
                "spoofed": spoofed,
                "quote_msg_env": "LEN_API_KEY=abcde\"tail",
                "quote_msg_auth": "Bearer 1234567\"tail",
                "multiline_quote": "first\nLEN_API_KEY=abcde\"tail\nBearer 1234567\"tail",
                "x-api-key": "shortkey",
                "password": "pw1",
                "empty_password": "",
                "token": "[REDACTED:token:0123abcd]",
                "sk-proj-AbCdEf1234567890GhIjKl": "key-is-secret",
                "single_quoted_env": "API_KEY='single_quoted_val'",
                "embedded_json": r#"{"x-api-key":"emb_hdr_secret","password":"emb_pw_secret"}"#,
                "basic_auth": "Authorization: Basic dXNlcjpwYXNz",
                "hdr_scheme_3": "Authorization: Token my_token_987",
                "quoted_auth": "Authorization: Bearer \"quoted_bearer_987\"",
                "pg_url": "postgres://pguser:pgpass@db.local:5432/app",
                "userinfo_url": "https://onlytoken@api.local/v1",
                "trunc_pem": truncated_pem,
                "full_pem": complete_pem_with_suffix,
            }),
        })
        .unwrap();
        drop(rec);

        let disk = std::fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = disk.lines().collect();
        assert_eq!(lines.len(), 1);
        let parsed: Value = serde_json::from_str(lines[0]).expect("disk line must be valid JSONL");
        let payload = &parsed["payload"];

        for leaked in [
            "sk-proj-AbCdEf1234567890GhIjKl",
            "abcde",
            "1234567",
            "shortkey",
            "pw1",
            "single_quoted_val",
            "emb_hdr_secret",
            "emb_pw_secret",
            "dXNlcjpwYXNz",
            "my_token_987",
            "quoted_bearer_987",
            "pguser:pgpass",
            "onlytoken",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw",
            "MIIE_BODY",
        ] {
            assert!(
                !disk.contains(leaked),
                "secret '{leaked}' must not appear on disk: {disk}"
            );
        }

        assert_eq!(payload["empty_password"], "");
        assert_eq!(payload["token"], "[REDACTED:token:0123abcd]");
        assert!(
            payload["full_pem"]
                .as_str()
                .unwrap()
                .ends_with(" keep-tail"),
            "safe text after complete PEM block must survive: {}",
            payload["full_pem"]
        );
        assert!(
            payload["quote_msg_env"]
                .as_str()
                .unwrap()
                .ends_with("\"tail"),
            "quote tail must stay valid JSON string: {}",
            payload["quote_msg_env"]
        );
        assert!(
            payload["quote_msg_auth"]
                .as_str()
                .unwrap()
                .ends_with("\"tail"),
            "quote tail after bearer must stay valid JSON string: {}",
            payload["quote_msg_auth"]
        );
        assert!(
            payload["hdr_scheme_3"]
                .as_str()
                .unwrap()
                .starts_with("Authorization: Token [REDACTED:bearer:")
        );
        let raw_sample = "first\nLEN_API_KEY=abcde\"tail\nBearer 1234567\"tail";
        let once = redact_secrets(raw_sample, &[]);
        assert_eq!(redact_secrets(&once, &[]), once);
        let mut parsed_again = parsed.clone();
        redact_json_value_presorted(&mut parsed_again, &[]);
        assert_eq!(parsed_again, parsed);
    }

    #[test]
    fn max_rotations_zero_truncates_in_place_without_deadlock() {
        let tmp = TempDir::new().unwrap();
        let logs_dir = tmp.path().join("logs");
        let log_path = logs_dir.join("flight-zero.jsonl");

        let mut cfg = FlightConfig::new(&log_path);
        cfg.mode = FlightMode::Diagnostic;
        cfg.max_file_bytes = 120;
        cfg.max_rotations = 0;

        let mut rec = FlightRecorder::open(cfg).unwrap();
        for idx in 1..=5 {
            rec.record(&FlightEvent::Diagnostic {
                category: "rot0".to_string(),
                message: format!("event-{idx}-with-padding-to-trigger-truncation"),
                meta: serde_json::json!({"idx": idx}),
            })
            .unwrap();
        }
        drop(rec);

        assert!(log_path.exists());
        assert!(!logs_dir.join("flight-zero.jsonl.1").exists());
        assert_eq!(
            std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let disk = std::fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = disk.lines().collect();
        assert_eq!(lines.len(), 1);
        let parsed: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(parsed["meta"]["idx"], 5);
    }

    #[test]
    fn redaction_handles_escaped_json_all_auth_schemes_cookies_slash_entropy_and_nested_objects() {
        let tmp = TempDir::new().unwrap();
        let log_path = tmp.path().join("logs").join("flight-s1.jsonl");

        let mut cfg = FlightConfig::new(&log_path);
        cfg.mode = FlightMode::Replay;
        let mut rec = FlightRecorder::open(cfg).unwrap();

        let high_entropy_seg = "Zx9KmP4qR7vW2nB8cT5yH3jL";
        let b64_slash_auth = "AbCd/EfGh+IjKl==";
        let b64_slash_env = "MnOp/QrSt+UvWx==";
        let b64_slash_hdr = "YzAb/CdEf+GhIj==";

        rec.record(&FlightEvent::ReplayInput {
            seq: 1,
            payload: serde_json::json!({
                "escaped_fragment": r#"\"x-api-key\":\"secret123\",\"password\":\"pw1234\",\"Authorization\":\"Basic dXNlcjpwYXNz\""#,
                "esc_auth_line": r#"\"Authorization\":\"Bearer tok1\""#,
                "line_hdr_auth_ak": "Authorization: ApiKey mykey123",
                "line_auth_digest": "Authorization: Digest username=\"alice\", realm=\"api\", response=\"digest_sec99\"",
                "line_auth_custom": "Authorization: CustomScheme custom_sec_1",
                "line_short_1": "Bearer x",
                "line_short_2": "Authorization: Basic z",
                "line_short_3": "Authorization: Token t",
                "line_short_4": "Authorization: ApiKey k",
                "line_hdr_1": "Cookie: a=1; session=secret2; extra=secret3",
                "line_hdr_2": "Set-Cookie: sid=sess_xyz; Path=/; HttpOnly; SameSite=Strict",
                "esc_hdr_3": r#"\"Cookie\":\"a=1; session=cookie_esc_99\""#,
                "url_with_entropy": format!("https://api.example.com/v1/{high_entropy_seg}/items"),
                "safe_fs_path": "/usr/local/bin/cargo",
                "slash_case_1": format!("Authorization: Bearer {b64_slash_auth}"),
                "slash_case_2": format!("API_SECRET={b64_slash_env}"),
                "slash_case_3": format!("x-api-key: {b64_slash_hdr}"),
                "headers": {
                    "authorization": ["Bearer x", ""],
                },
                "credentials": {
                    "nested": "val",
                    "deep": ["v1", {"inner": "v2"}]
                },
                "embedded_nested_json": r#"{"headers":{"authorization":["Bearer emb_short"]},"credentials":{"nested":"emb_val"}}"#,
                "sse_embedded": r#"data: {"x-api-key":"sse_key_1","credentials":{"nested":"sse_val"}}"#,
            }),
        })
        .unwrap();
        drop(rec);

        let disk = std::fs::read_to_string(&log_path).unwrap();
        let parsed: Value = serde_json::from_str(disk.lines().next().unwrap())
            .expect("disk JSONL line must parse cleanly");
        let payload = &parsed["payload"];

        for leaked in [
            "secret123",
            "pw1234",
            "dXNlcjpwYXNz",
            "tok1",
            "mykey123",
            "digest_sec99",
            "custom_sec_1",
            "secret2",
            "secret3",
            "sess_xyz",
            "cookie_esc_99",
            high_entropy_seg,
            b64_slash_auth,
            b64_slash_env,
            b64_slash_hdr,
            "emb_short",
            "emb_val",
            "sse_key_1",
            "sse_val",
        ] {
            assert!(
                !disk.contains(leaked),
                "secret '{leaked}' must not appear on disk: {disk}"
            );
        }

        // Short 1-char values inside nested sensitive objects/arrays must be redacted, empty kept
        assert_ne!(payload["headers"]["authorization"][0], "Bearer x");
        assert!(
            payload["headers"]["authorization"][0]
                .as_str()
                .unwrap()
                .starts_with("[REDACTED:")
        );
        assert_eq!(payload["headers"]["authorization"][1], "");
        assert!(
            payload["credentials"]["nested"]
                .as_str()
                .unwrap()
                .starts_with("[REDACTED:")
        );
        assert!(
            payload["credentials"]["deep"][0]
                .as_str()
                .unwrap()
                .starts_with("[REDACTED:")
        );
        assert!(
            payload["credentials"]["deep"][1]["inner"]
                .as_str()
                .unwrap()
                .starts_with("[REDACTED:")
        );

        // Short tokens after Bearer/Authorization schemes must be redacted
        assert_eq!(
            payload["line_short_1"],
            format!("Bearer [REDACTED:bearer:{}]", sha256_8("x"))
        );
        assert_eq!(
            payload["line_short_2"],
            format!("Authorization: Basic [REDACTED:bearer:{}]", sha256_8("z"))
        );
        assert_eq!(
            payload["line_short_3"],
            format!("Authorization: Token [REDACTED:bearer:{}]", sha256_8("t"))
        );
        assert_eq!(
            payload["line_short_4"],
            format!("Authorization: ApiKey [REDACTED:bearer:{}]", sha256_8("k"))
        );
        assert_eq!(
            payload["line_hdr_auth_ak"],
            format!(
                "Authorization: ApiKey [REDACTED:bearer:{}]",
                sha256_8("mykey123")
            )
        );
        assert_eq!(
            payload["line_auth_custom"],
            format!(
                "Authorization: CustomScheme [REDACTED:bearer:{}]",
                sha256_8("custom_sec_1")
            )
        );
        assert_eq!(
            payload["line_hdr_1"],
            format!(
                "Cookie: [REDACTED:cookie:{}]",
                sha256_8("a=1; session=secret2; extra=secret3")
            )
        );
        assert_eq!(
            payload["line_hdr_2"],
            format!(
                "Set-Cookie: [REDACTED:cookie:{}]",
                sha256_8("sid=sess_xyz; Path=/; HttpOnly; SameSite=Strict")
            )
        );

        // Standalone short tokens after Basic / Token / ApiKey
        assert_eq!(
            redact_secrets("Basic x", &[]),
            format!("Basic [REDACTED:bearer:{}]", sha256_8("x"))
        );
        assert_eq!(
            redact_secrets("Token y", &[]),
            format!("Token [REDACTED:bearer:{}]", sha256_8("y"))
        );
        assert_eq!(
            redact_secrets("ApiKey z", &[]),
            format!("ApiKey [REDACTED:bearer:{}]", sha256_8("z"))
        );

        // Escaped-quote JSON fragment must preserve valid escaping around \"
        let esc_bearer = payload["esc_auth_line"].as_str().unwrap();
        assert_eq!(
            esc_bearer,
            format!(
                r#"\"Authorization\":\"Bearer [REDACTED:bearer:{}]\""#,
                sha256_8("tok1")
            )
        );
        let unescaped_bearer: String =
            serde_json::from_str(&format!("\"{esc_bearer}\"")).expect("valid JSON string escaping");
        assert!(unescaped_bearer.starts_with("\"Authorization\":\"Bearer [REDACTED:bearer:"));

        let esc_frag = payload["escaped_fragment"].as_str().unwrap();
        let wrapped_esc = format!("\"{{{esc_frag}}}\"");
        let unescaped_frag: String =
            serde_json::from_str(&wrapped_esc).expect("escaped fragment must preserve valid JSON");
        let inner_json: Value =
            serde_json::from_str(&unescaped_frag).expect("unescaped fragment must be valid JSON");
        assert!(
            inner_json["x-api-key"]
                .as_str()
                .unwrap()
                .starts_with("[REDACTED:")
        );
        assert!(
            inner_json["password"]
                .as_str()
                .unwrap()
                .starts_with("[REDACTED:")
        );
        assert!(
            inner_json["Authorization"]
                .as_str()
                .unwrap()
                .starts_with("Basic [REDACTED:")
        );

        // Safe filesystem path stays unredacted while URL path segment high-entropy token is redacted
        assert_eq!(payload["safe_fs_path"], "/usr/local/bin/cargo");
        assert_eq!(
            payload["url_with_entropy"],
            format!(
                "https://api.example.com/v1/[REDACTED:high_entropy:{}]/items",
                sha256_8(high_entropy_seg)
            )
        );
        assert_eq!(
            payload["slash_case_1"],
            format!(
                "Authorization: Bearer [REDACTED:bearer:{}]",
                sha256_8(b64_slash_auth)
            )
        );
        assert_eq!(
            payload["slash_case_2"],
            format!(
                "API_SECRET=[REDACTED:env_secret:{}]",
                sha256_8(b64_slash_env)
            )
        );
        assert_eq!(
            payload["slash_case_3"],
            format!("x-api-key: [REDACTED:api_key:{}]", sha256_8(b64_slash_hdr))
        );

        // Bounded JSON recursion depth (>4 still redacts via regex without infinite recursion)
        let mut deep = serde_json::json!({"headers": {"authorization": ["Bearer depth_sec"]}});
        for _ in 0..6 {
            deep = Value::String(serde_json::to_string(&deep).unwrap());
        }
        let deep_str = deep.as_str().unwrap();
        let deep_redacted = redact_secrets(deep_str, &[]);
        assert!(!deep_redacted.contains("depth_sec"));

        // Idempotency across both Value and string forms
        let mut parsed_again = parsed.clone();
        redact_json_value_presorted(&mut parsed_again, &[]);
        assert_eq!(parsed_again, parsed);
        assert_eq!(redact_secrets(&disk, &[]), disk);
    }

    #[test]
    fn flight_recorder_holds_persistent_0600_sidecar_lock_across_rotations() {
        let tmp = TempDir::new().unwrap();
        let logs_dir = tmp.path().join("logs");
        let log_path = logs_dir.join("flight.jsonl");
        let lock_path = logs_dir.join("flight.jsonl.lock");

        let mut cfg = FlightConfig::new(&log_path);
        cfg.mode = FlightMode::Diagnostic;
        cfg.max_file_bytes = 120;
        cfg.max_rotations = 2;

        let mut rec = FlightRecorder::open(cfg.clone()).unwrap();
        assert!(
            lock_path.exists(),
            "persistent sidecar lockfile {} must exist while FlightRecorder is open",
            lock_path.display()
        );
        assert_eq!(
            std::fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Concurrent open must fail with SessionLocked before rotation
        let err_before = FlightRecorder::open(cfg.clone()).unwrap_err();
        assert!(matches!(err_before, StoreError::SessionLocked { .. }));

        // Trigger multiple rotations while a second thread hammers FlightRecorder::open
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_clone = std::sync::Arc::clone(&stop);
        let cfg_clone = cfg.clone();
        let racer = std::thread::spawn(move || {
            while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                match FlightRecorder::open(cfg_clone.clone()) {
                    Err(StoreError::SessionLocked { .. }) => {}
                    other => panic!(
                        "concurrent open during rotation must fail with SessionLocked, got {other:?}"
                    ),
                }
            }
        });

        for idx in 1..=12 {
            rec.record(&FlightEvent::Diagnostic {
                category: "rot".to_string(),
                message: format!("rotation-event-{idx}-padding-payload-to-force-roll"),
                meta: serde_json::json!({"idx": idx}),
            })
            .unwrap();
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        racer.join().unwrap();

        // Still locked after rotations
        let err_after = FlightRecorder::open(cfg.clone()).unwrap_err();
        assert!(matches!(err_after, StoreError::SessionLocked { .. }));
        assert!(logs_dir.join("flight.jsonl.1").exists());
        assert!(logs_dir.join("flight.jsonl.2").exists());

        let inherited = rustix::io::fcntl_dupfd_cloexec(&rec._lock_fd.0, 0).unwrap();
        drop(rec);

        // Once dropped, a new FlightRecorder::open succeeds cleanly
        let rec2 = FlightRecorder::open(cfg).unwrap();
        drop(inherited);
        drop(rec2);

        // Symlinked sidecar lockfile must fail closed
        let decoy = tmp.path().join("decoy-lock");
        std::fs::write(&decoy, "").unwrap();
        std::fs::remove_file(&lock_path).unwrap();
        symlink(&decoy, &lock_path).unwrap();
        let sym_err = FlightRecorder::open(FlightConfig::new(&log_path)).unwrap_err();
        assert!(matches!(sym_err, StoreError::InvalidFileType { .. }));
    }

    #[test]
    fn flight_redacts_escaped_truncated_json_inner_quotes_cookies_and_padded_env_key() {
        // S1: Escaped JSON fragments, truncated JSON/SSE, plural key variants, array auth
        let escaped_nested = r#"msg=\"{\"credentials\":{\"nested\":\"raw_sec_nested\"}}\""#;
        let out_escaped = redact_secrets(escaped_nested, &[]);
        assert!(!out_escaped.contains("raw_sec_nested"), "{out_escaped}");

        let truncated_sse = r#"data: {"token":{"access":"raw_sec_trunc""#;
        let out_trunc = redact_secrets(truncated_sse, &[]);
        assert!(!out_trunc.contains("raw_sec_trunc"), "{out_trunc}");

        let esc_arr_auth = r#"\"authorization\":[\"raw_auth_arr\"]"#;
        let out_arr = redact_secrets(esc_arr_auth, &[]);
        assert!(!out_arr.contains("raw_auth_arr"), "{out_arr}");

        let plural = "credentials=pl_cred1 passwords=pl_pw1 secrets=pl_sec1 tokens=pl_tok1 bearer=pl_br1 private-key=pl_pk1 access-key=pl_ak1";
        let out_plural = redact_secrets(plural, &[]);
        for raw in [
            "pl_cred1", "pl_pw1", "pl_sec1", "pl_tok1", "pl_br1", "pl_pk1", "pl_ak1",
        ] {
            assert!(!out_plural.contains(raw), "leaked {raw} in {out_plural}");
        }

        // S2: Truncated escaped JSON token, inner escaped quote, RFC 6265 quoted cookies, quoted Bearer
        let trunc_esc = r#"\"token\":\"raw_trunc_esc_val"#;
        let out_te = redact_secrets(trunc_esc, &[]);
        assert!(!out_te.contains("raw_trunc_esc_val"), "{out_te}");
        assert!(out_te.contains("[REDACTED:"), "{out_te}");

        let inner_esc_q = r#"\"password\":\"mysecret\\\"val\""#;
        let out_ieq = redact_secrets(inner_esc_q, &[]);
        assert!(!out_ieq.contains("mysecret"), "{out_ieq}");
        assert!(!out_ieq.contains("val"), "{out_ieq}");

        let quoted_set_cookie = r#"Set-Cookie: sid="secret_cookie_val"; Path=/"#;
        let out_sc = redact_secrets(quoted_set_cookie, &[]);
        assert!(!out_sc.contains("secret_cookie_val"), "{out_sc}");

        let quoted_cookie = r#"Cookie: a=1; session="secret_cookie_val2""#;
        let out_ck = redact_secrets(quoted_cookie, &[]);
        assert!(!out_ck.contains("secret_cookie_val2"), "{out_ck}");

        let quoted_bearer = r#"Authorization: Bearer "tok1 tok2""#;
        let out_qb = redact_secrets(quoted_bearer, &[]);
        assert!(!out_qb.contains("tok1"), "{out_qb}");
        assert!(!out_qb.contains("tok2"), "{out_qb}");

        // Int-S6: trimmed explicit secret redaction even when unkeyed
        let trimmed = redact_secrets(
            "leaked padded_secret_token here",
            &["padded_secret_token".to_string()],
        );
        assert!(!trimmed.contains("padded_secret_token"), "{trimmed}");
    }
}

//! Explicit manual self-update deep module (`len update`) behind the [`ReleaseTransport`] seam.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, Stat, fchmod, fcntl_getfl, fcntl_setfl, fdatasync, fstat,
    fsync, openat, renameat, statat, unlinkat,
};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, geteuid, pidfd_open};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

/// Maximum `SHA256SUMS` payload accepted from upstream releases (`64 KiB`).
pub const MAX_CHECKSUMS_BYTES: usize = 64 * 1024;

/// Maximum release binary download size accepted before aborting (`64 MiB`).
pub const MAX_RELEASE_BINARY_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum `curl -w %{url_effective}` stdout length accepted when resolving latest tag (`4 KiB`).
pub const MAX_LATEST_TAG_URL_BYTES: usize = 4 * 1024;

/// Maximum runtime permitted for the isolated `<staged> --version` pre-swap verification.
pub const STAGED_VERSION_TIMEOUT: Duration = Duration::from_secs(5);

/// Compile-time package version string of the running `len` binary.
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

use crate::ui::cli::{EXIT_GATE, EXIT_RUNTIME, EXIT_USAGE};

/// Strict `MAJOR.MINOR.PATCH` semantic version (`v?MAJOR.MINOR.PATCH`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl SemVer {
    /// Construct a [`SemVer`] from numeric components.
    #[must_use]
    pub const fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Parse a strict `v?MAJOR.MINOR.PATCH` version string with no whitespace, prerelease, or build suffix.
    pub fn parse(raw: &str) -> Result<Self, UpdateError> {
        let rest = raw.strip_prefix('v').unwrap_or(raw);
        let mut parts = rest.split('.');
        let (Some(maj_s), Some(min_s), Some(pat_s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(UpdateError::new(
                UpdateErrorKind::InvalidVersion,
                format!("invalid version `{raw}` (expected strict v?MAJOR.MINOR.PATCH)"),
            ));
        };
        let major = parse_semver_component(maj_s, raw)?;
        let minor = parse_semver_component(min_s, raw)?;
        let patch = parse_semver_component(pat_s, raw)?;
        Ok(Self {
            major,
            minor,
            patch,
        })
    }

    /// Format as bare `MAJOR.MINOR.PATCH` (matching `len --version` output suffix).
    #[must_use]
    pub fn bare(self) -> String {
        format!("{}.{}.{}", self.major, self.minor, self.patch)
    }

    /// Format as canonical `vMAJOR.MINOR.PATCH` release tag.
    #[must_use]
    pub fn tag(self) -> String {
        format!("v{}.{}.{}", self.major, self.minor, self.patch)
    }

    /// Expected official Linux `x86_64` release asset filename for this version.
    #[must_use]
    pub fn asset_name(self) -> String {
        format!("len-{}-linux-x86_64", self.tag())
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for SemVer {
    type Err = UpdateError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for SemVer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.tag())
    }
}

impl<'de> Deserialize<'de> for SemVer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Stable error categories for [`UpdateError`], mapped 1-to-1 onto frozen CLI codes and exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateErrorKind {
    InvalidVersion,
    InvalidInstallDir,
    TargetSymlinkRefused,
    TargetNotWritable,
    DowngradeRefused,
    ChecksumMismatch,
    BinaryVerificationFailed,
    UnsupportedPlatform,
    CurlNotFound,
    Transport,
    Io,
}

impl UpdateErrorKind {
    /// Stable machine-readable error code emitted in `--json` responses and plain stderr prefixes.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidVersion => "invalid_version",
            Self::InvalidInstallDir => "invalid_install_dir",
            Self::TargetSymlinkRefused => "target_symlink_refused",
            Self::TargetNotWritable => "target_not_writable",
            Self::DowngradeRefused => "downgrade_refused",
            Self::ChecksumMismatch => "checksum_mismatch",
            Self::BinaryVerificationFailed => "binary_verification_failed",
            Self::UnsupportedPlatform => "unsupported_platform",
            Self::CurlNotFound => "curl_not_found",
            Self::Transport => "transport_error",
            Self::Io => "io_error",
        }
    }

    /// Frozen CLI exit code (`1` runtime, `2` usage, `3` policy/verification gate).
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::InvalidVersion | Self::InvalidInstallDir => EXIT_USAGE,
            Self::TargetSymlinkRefused
            | Self::TargetNotWritable
            | Self::DowngradeRefused
            | Self::ChecksumMismatch
            | Self::BinaryVerificationFailed => EXIT_GATE,
            Self::UnsupportedPlatform | Self::CurlNotFound | Self::Transport | Self::Io => {
                EXIT_RUNTIME
            }
        }
    }

    /// Whether this failure represents a security/policy/verification gate (`exit_code == 3`).
    #[must_use]
    pub const fn is_gate_error(self) -> bool {
        self.exit_code() == EXIT_GATE
    }
}

/// Typed error returned across [`ReleaseTransport`] and [`run_update`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateError {
    pub kind: UpdateErrorKind,
    pub message: String,
}

impl UpdateError {
    /// Construct a typed [`UpdateError`].
    #[must_use]
    pub fn new(kind: UpdateErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// Error category.
    #[must_use]
    pub const fn kind(&self) -> UpdateErrorKind {
        self.kind
    }

    /// Stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }

    /// Frozen CLI exit code (`1`, `2`, or `3`).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        self.kind.exit_code()
    }

    /// Whether this failure represents a gate error (`exit_code == 3`).
    #[must_use]
    pub const fn is_gate_error(&self) -> bool {
        self.kind.is_gate_error()
    }
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for UpdateError {}

/// Outcome status reported by [`run_update`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatus {
    UpToDate,
    UpdateAvailable,
    Updated,
}

impl UpdateStatus {
    /// Canonical lowercase snake_case representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UpToDate => "up_to_date",
            Self::UpdateAvailable => "update_available",
            Self::Updated => "updated",
        }
    }
}

impl fmt::Display for UpdateStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit configuration inputs for [`run_update`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateOptions {
    pub check: bool,
    pub version: Option<String>,
    pub force: bool,
    pub install_dir: Option<PathBuf>,
    pub current_version: Option<SemVer>,
    pub current_exe_override: Option<PathBuf>,
}

/// Structured result of an explicit manual [`run_update`] invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateReport {
    pub status: UpdateStatus,
    pub current_version: SemVer,
    pub target_version: SemVer,
    pub target_path: PathBuf,
    pub sha256: Option<String>,
    pub checked_only: bool,
    pub installed: bool,
}

/// Transport seam separating release network operations from SemVer, verification, and atomic install.
pub trait ReleaseTransport {
    fn resolve_latest_tag(&self) -> Result<String, UpdateError>;
    fn fetch_checksums(&self, tag: &str, max_bytes: usize) -> Result<String, UpdateError>;
    fn download_asset_to_file(
        &self,
        tag: &str,
        asset_name: &str,
        dest: &mut File,
        max_bytes: u64,
    ) -> Result<u64, UpdateError>;
}

const SAFE_CURL_ENV_VARS: &[&str] = &["PATH", "HOME", "TMPDIR", "TERM", "LANG", "LC_ALL"];
const CURL_STDERR_LIMIT_BYTES: usize = 16 * 1024;
const CURL_CONNECT_TIMEOUT_SECS: u64 = 15;
const CURL_METADATA_MAX_TIME_SECS: u64 = 30;
const CURL_DOWNLOAD_MAX_TIME_SECS: u64 = 120;
const CURL_TIMEOUT_GRACE_SECS: u64 = 5;
const CURL_METADATA_TIMEOUT: Duration =
    Duration::from_secs(CURL_METADATA_MAX_TIME_SECS + CURL_TIMEOUT_GRACE_SECS);
const CURL_DOWNLOAD_TIMEOUT: Duration =
    Duration::from_secs(CURL_DOWNLOAD_MAX_TIME_SECS + CURL_TIMEOUT_GRACE_SECS);

fn scrubbed_curl_env_from<I>(vars: I) -> Vec<(OsString, OsString)>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    vars.into_iter()
        .filter(|(k, _)| {
            k.to_str()
                .is_some_and(|name| SAFE_CURL_ENV_VARS.contains(&name))
        })
        .collect()
}

fn validate_https_repo_url(url: &str) -> Result<(), UpdateError> {
    let rest = url.strip_prefix("https://").ok_or_else(|| {
        UpdateError::new(
            UpdateErrorKind::Transport,
            format!("release repository URL `{url}` must use https://"),
        )
    })?;
    if rest.is_empty()
        || rest.starts_with('/')
        || url.contains('\0')
        || url.chars().any(char::is_whitespace)
    {
        return Err(UpdateError::new(
            UpdateErrorKind::Transport,
            format!("invalid release repository URL `{url}`"),
        ));
    }
    Ok(())
}

fn validate_url_segment(seg: &str, label: &str) -> Result<(), UpdateError> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains('?')
        || seg.contains('#')
        || seg.contains('\0')
        || seg.chars().any(char::is_whitespace)
    {
        return Err(UpdateError::new(
            UpdateErrorKind::Transport,
            format!("invalid release {label} segment `{seg}`"),
        ));
    }
    Ok(())
}

enum CurlCallbackError {
    StdoutTooLarge { limit: usize },
    BinaryTooLarge { limit: u64 },
    DestWrite(io::Error),
}

fn map_curl_exec_error(err: SpawnStreamError<CurlCallbackError>, op: &str) -> UpdateError {
    match err {
        SpawnStreamError::Spawn(e) if e.kind() == io::ErrorKind::NotFound => UpdateError::new(
            UpdateErrorKind::CurlNotFound,
            "system `curl` executable not found on PATH",
        ),
        SpawnStreamError::Spawn(e) => {
            UpdateError::new(UpdateErrorKind::Transport, format!("{op}: spawn curl: {e}"))
        }
        SpawnStreamError::Callback(CurlCallbackError::StdoutTooLarge { limit }) => {
            UpdateError::new(
                UpdateErrorKind::Transport,
                format!("{op}: response exceeded {limit} byte limit"),
            )
        }
        SpawnStreamError::Callback(CurlCallbackError::BinaryTooLarge { limit }) => {
            UpdateError::new(
                UpdateErrorKind::BinaryVerificationFailed,
                format!("release binary exceeded {limit} byte cap"),
            )
        }
        SpawnStreamError::Callback(CurlCallbackError::DestWrite(e)) => UpdateError::new(
            UpdateErrorKind::Io,
            format!("write staged release binary: {e}"),
        ),
        SpawnStreamError::TimedOut => UpdateError::new(
            UpdateErrorKind::Transport,
            format!("{op}: curl request timed out"),
        ),
        SpawnStreamError::Io(msg) => {
            UpdateError::new(UpdateErrorKind::Transport, format!("{op}: {msg}"))
        }
    }
}

/// Production [`ReleaseTransport`] adapter invoking scrubbed system `curl` over TLS >= 1.2 HTTPS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurlReleaseTransport {
    repo_url: String,
    curl_program: OsString,
}

impl CurlReleaseTransport {
    /// Construct a production [`CurlReleaseTransport`] pinned to compile-time `CARGO_PKG_REPOSITORY`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            repo_url: env!("CARGO_PKG_REPOSITORY")
                .trim_end_matches('/')
                .to_string(),
            curl_program: OsString::from("curl"),
        }
    }

    #[cfg(test)]
    fn with_curl_and_repo(curl_program: impl Into<OsString>, repo_url: impl Into<String>) -> Self {
        Self {
            repo_url: repo_url.into().trim_end_matches('/').to_string(),
            curl_program: curl_program.into(),
        }
    }

    /// Configured upstream repository origin URL.
    #[must_use]
    pub fn repo_url(&self) -> &str {
        &self.repo_url
    }

    fn build_curl_base(
        &self,
        max_time_secs: u64,
        extra_args: &[&str],
        url: &str,
    ) -> Result<Command, UpdateError> {
        validate_https_repo_url(&self.repo_url)?;
        let mut cmd = Command::new(&self.curl_program);
        cmd.arg("-q")
            .args(["--proto", "=https"])
            .arg("--tlsv1.2")
            .args(["--proto-redir", "=https"])
            .args(["--connect-timeout", &CURL_CONNECT_TIMEOUT_SECS.to_string()])
            .args(["--max-time", &max_time_secs.to_string()])
            .args(extra_args)
            .arg("--")
            .arg(url)
            .env_clear()
            .envs(scrubbed_curl_env_from(std::env::vars_os()));
        Ok(cmd)
    }

    fn build_latest_tag_command(&self) -> Result<Command, UpdateError> {
        self.build_curl_base(
            CURL_METADATA_MAX_TIME_SECS,
            &["-fsSLI", "-o", "/dev/null", "-w", "%{url_effective}"],
            &format!("{}/releases/latest", self.repo_url),
        )
    }

    fn build_checksums_command(&self, tag: &str) -> Result<Command, UpdateError> {
        validate_url_segment(tag, "tag")?;
        self.build_curl_base(
            CURL_METADATA_MAX_TIME_SECS,
            &["-fsSL"],
            &format!("{}/releases/download/{tag}/SHA256SUMS", self.repo_url),
        )
    }

    fn build_download_command(&self, tag: &str, asset_name: &str) -> Result<Command, UpdateError> {
        validate_url_segment(tag, "tag")?;
        validate_url_segment(asset_name, "asset")?;
        self.build_curl_base(
            CURL_DOWNLOAD_MAX_TIME_SECS,
            &["-fsSL"],
            &format!("{}/releases/download/{tag}/{asset_name}", self.repo_url),
        )
    }

    fn run_curl_streaming<FOut>(
        &self,
        cmd: Command,
        timeout: Duration,
        op: &str,
        on_stdout: FOut,
    ) -> Result<(), UpdateError>
    where
        FOut: FnMut(&[u8]) -> Result<(), CurlCallbackError>,
    {
        let (status, stderr_buf) =
            spawn_and_stream(cmd, CURL_STDERR_LIMIT_BYTES, timeout, false, on_stdout)
                .map_err(|e| map_curl_exec_error(e, op))?;

        if !status.success() {
            let err_msg = String::from_utf8_lossy(&stderr_buf);
            return Err(UpdateError::new(
                UpdateErrorKind::Transport,
                format!("curl failed {op} ({status}): {}", err_msg.trim()),
            ));
        }
        Ok(())
    }

    fn run_curl_buffered(
        &self,
        cmd: Command,
        max_stdout_bytes: usize,
        timeout: Duration,
        op: &str,
    ) -> Result<Vec<u8>, UpdateError> {
        let mut stdout_buf = Vec::new();
        self.run_curl_streaming(cmd, timeout, op, |chunk| {
            push_bounded(&mut stdout_buf, chunk, max_stdout_bytes)
                .map_err(|limit| CurlCallbackError::StdoutTooLarge { limit })
        })?;
        Ok(stdout_buf)
    }
}

impl Default for CurlReleaseTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl ReleaseTransport for CurlReleaseTransport {
    fn resolve_latest_tag(&self) -> Result<String, UpdateError> {
        let cmd = self.build_latest_tag_command()?;
        let stdout = self.run_curl_buffered(
            cmd,
            MAX_LATEST_TAG_URL_BYTES,
            CURL_METADATA_TIMEOUT,
            "resolve latest release tag",
        )?;

        let effective = std::str::from_utf8(&stdout).map_err(|e| {
            UpdateError::new(
                UpdateErrorKind::Transport,
                format!("curl returned non-UTF-8 effective URL: {e}"),
            )
        })?;
        let trimmed = effective.trim_end_matches(&['\r', '\n', ' '][..]);
        let after_scheme = trimmed.strip_prefix("https://").ok_or_else(|| {
            UpdateError::new(
                UpdateErrorKind::Transport,
                format!("resolved release URL `{trimmed}` must use https://"),
            )
        })?;
        let path_part = after_scheme
            .split_once('/')
            .map(|(_, p)| p)
            .unwrap_or("")
            .trim_end_matches('/');
        let segment = path_part.rsplit('/').next().unwrap_or("");
        if segment.is_empty() {
            return Err(UpdateError::new(
                UpdateErrorKind::Transport,
                format!("resolved release URL `{trimmed}` had no tag path segment"),
            ));
        }
        Ok(segment.to_string())
    }

    fn fetch_checksums(&self, tag: &str, max_bytes: usize) -> Result<String, UpdateError> {
        let cmd = self.build_checksums_command(tag)?;
        let stdout =
            self.run_curl_buffered(cmd, max_bytes, CURL_METADATA_TIMEOUT, "fetch SHA256SUMS")?;

        String::from_utf8(stdout).map_err(|e| {
            UpdateError::new(
                UpdateErrorKind::ChecksumMismatch,
                format!("SHA256SUMS is not valid UTF-8: {e}"),
            )
        })
    }

    fn download_asset_to_file(
        &self,
        tag: &str,
        asset_name: &str,
        dest: &mut File,
        max_bytes: u64,
    ) -> Result<u64, UpdateError> {
        let cmd = self.build_download_command(tag, asset_name)?;
        let mut total: u64 = 0;
        self.run_curl_streaming(
            cmd,
            CURL_DOWNLOAD_TIMEOUT,
            "download release binary",
            |chunk| {
                let next_total = total.saturating_add(chunk.len() as u64);
                if next_total > max_bytes {
                    return Err(CurlCallbackError::BinaryTooLarge { limit: max_bytes });
                }
                dest.write_all(chunk)
                    .map_err(CurlCallbackError::DestWrite)?;
                total = next_total;
                Ok(())
            },
        )?;

        dest.flush().map_err(|e| {
            UpdateError::new(UpdateErrorKind::Io, format!("flush staged binary: {e}"))
        })?;
        Ok(total)
    }
}

/// Call counters and last-requested parameters recorded by [`MockReleaseTransport`].
#[derive(Debug, Default)]
pub struct MockCallCounts {
    pub resolve_latest_tag: AtomicUsize,
    pub fetch_checksums: AtomicUsize,
    pub download_asset: AtomicUsize,
    pub last_checksum_tag: Mutex<Option<String>>,
    pub last_download_tag: Mutex<Option<String>>,
    pub last_download_asset: Mutex<Option<String>>,
}

/// Deterministic offline [`ReleaseTransport`] adapter for unit and law-symmetry integration tests.
#[derive(Debug, Clone)]
pub struct MockReleaseTransport {
    pub latest_tag: Result<String, UpdateError>,
    pub checksums: Result<String, UpdateError>,
    pub asset_bytes: Result<Vec<u8>, UpdateError>,
    pub calls: Arc<MockCallCounts>,
}

impl MockReleaseTransport {
    /// Construct a [`MockReleaseTransport`] with a valid `SHA256SUMS` entry for `bytes`.
    #[must_use]
    pub fn with_valid_release(tag: &str, bytes: Vec<u8>) -> Self {
        let canonical = SemVer::parse(tag).map_or_else(|_| tag.to_string(), SemVer::tag);
        let asset_name = format!("len-{canonical}-linux-x86_64");
        let digest = sha256_hex_slice(&bytes);
        Self {
            latest_tag: Ok(canonical),
            checksums: Ok(format!("{digest}  {asset_name}\n")),
            asset_bytes: Ok(bytes),
            calls: Arc::new(MockCallCounts::default()),
        }
    }
}

impl Default for MockReleaseTransport {
    fn default() -> Self {
        Self {
            latest_tag: Err(UpdateError::new(
                UpdateErrorKind::Transport,
                "mock latest_tag not configured",
            )),
            checksums: Err(UpdateError::new(
                UpdateErrorKind::Transport,
                "mock checksums not configured",
            )),
            asset_bytes: Err(UpdateError::new(
                UpdateErrorKind::Transport,
                "mock asset_bytes not configured",
            )),
            calls: Arc::new(MockCallCounts::default()),
        }
    }
}

impl ReleaseTransport for MockReleaseTransport {
    fn resolve_latest_tag(&self) -> Result<String, UpdateError> {
        self.calls.resolve_latest_tag.fetch_add(1, Ordering::SeqCst);
        self.latest_tag.clone()
    }

    fn fetch_checksums(&self, tag: &str, max_bytes: usize) -> Result<String, UpdateError> {
        self.calls.fetch_checksums.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = self.calls.last_checksum_tag.lock() {
            *guard = Some(tag.to_string());
        }
        match &self.checksums {
            Ok(s) => {
                if s.len() > max_bytes {
                    Err(UpdateError::new(
                        UpdateErrorKind::Transport,
                        format!("SHA256SUMS exceeded {max_bytes} byte limit"),
                    ))
                } else {
                    Ok(s.clone())
                }
            }
            Err(err) => Err(err.clone()),
        }
    }

    fn download_asset_to_file(
        &self,
        tag: &str,
        asset_name: &str,
        dest: &mut File,
        max_bytes: u64,
    ) -> Result<u64, UpdateError> {
        self.calls.download_asset.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = self.calls.last_download_tag.lock() {
            *guard = Some(tag.to_string());
        }
        if let Ok(mut guard) = self.calls.last_download_asset.lock() {
            *guard = Some(asset_name.to_string());
        }
        match &self.asset_bytes {
            Ok(bytes) => {
                if bytes.len() as u64 > max_bytes {
                    return Err(UpdateError::new(
                        UpdateErrorKind::BinaryVerificationFailed,
                        format!("release binary exceeded {max_bytes} byte cap"),
                    ));
                }
                dest.write_all(bytes)
                    .map_err(|e| UpdateError::new(UpdateErrorKind::Io, e.to_string()))?;
                Ok(bytes.len() as u64)
            }
            Err(err) => Err(err.clone()),
        }
    }
}

fn parse_semver_component(part: &str, raw: &str) -> Result<u64, UpdateError> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UpdateError::new(
            UpdateErrorKind::InvalidVersion,
            format!("invalid version `{raw}` (expected strict v?MAJOR.MINOR.PATCH)"),
        ));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(UpdateError::new(
            UpdateErrorKind::InvalidVersion,
            format!("invalid version `{raw}` (leading zero not permitted)"),
        ));
    }
    part.parse::<u64>().map_err(|_| {
        UpdateError::new(
            UpdateErrorKind::InvalidVersion,
            format!("invalid version `{raw}` (numeric overflow)"),
        )
    })
}

/// Assert that the runtime host OS and CPU architecture are supported (`linux` `x86_64`).
pub fn assert_supported_platform(os: &str, arch: &str) -> Result<(), UpdateError> {
    if os == "linux" && arch == "x86_64" {
        Ok(())
    } else {
        Err(UpdateError::new(
            UpdateErrorKind::UnsupportedPlatform,
            format!("self-update is only supported on linux x86_64 (detected {os} {arch})"),
        ))
    }
}

/// Parse `SHA256SUMS` and extract the strict 64-hex lowercase digest for `asset_name`.
pub fn parse_sha256sums(contents: &str, asset_name: &str) -> Result<String, UpdateError> {
    if asset_name.is_empty()
        || asset_name.contains('\0')
        || asset_name.contains('/')
        || asset_name.contains('\\')
        || asset_name.chars().any(char::is_whitespace)
    {
        return Err(UpdateError::new(
            UpdateErrorKind::ChecksumMismatch,
            format!("invalid release asset name `{asset_name}`"),
        ));
    }

    let mut matched_digest: Option<String> = None;
    for (idx, raw_line) in contents.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let line_no = idx + 1;
        let Some(sep_idx) = line.find([' ', '\t']) else {
            return Err(UpdateError::new(
                UpdateErrorKind::ChecksumMismatch,
                format!("malformed SHA256SUMS entry at line {line_no}"),
            ));
        };
        let digest = &line[..sep_idx];
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(UpdateError::new(
                UpdateErrorKind::ChecksumMismatch,
                format!("invalid SHA-256 digest at line {line_no} in SHA256SUMS"),
            ));
        }
        let rest = &line[sep_idx..];
        let after_ws = rest.trim_start_matches([' ', '\t']);
        let filename = after_ws.strip_prefix('*').unwrap_or(after_ws);
        if filename.is_empty()
            || filename.contains('\0')
            || filename.chars().any(char::is_whitespace)
        {
            return Err(UpdateError::new(
                UpdateErrorKind::ChecksumMismatch,
                format!("malformed filename in SHA256SUMS at line {line_no}"),
            ));
        }
        if filename == asset_name {
            if matched_digest.is_some() {
                return Err(UpdateError::new(
                    UpdateErrorKind::ChecksumMismatch,
                    format!("duplicate SHA256SUMS entry for `{asset_name}`"),
                ));
            }
            matched_digest = Some(digest.to_string());
        }
    }

    matched_digest.ok_or_else(|| {
        UpdateError::new(
            UpdateErrorKind::ChecksumMismatch,
            format!("missing SHA256SUMS entry for `{asset_name}`"),
        )
    })
}

/// Verify the first 20 bytes represent an ELF64 little-endian `x86_64` header.
pub fn verify_elf64_x86_64(header: &[u8]) -> Result<(), UpdateError> {
    const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
    const ELFCLASS64: u8 = 2;
    const ELFDATA2LSB: u8 = 1;
    const EM_X86_64: u16 = 0x003e;

    if header.len() < 20 {
        return Err(UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!(
                "downloaded binary too small for ELF64 header ({} bytes < 20)",
                header.len()
            ),
        ));
    }
    if header[0..4] != ELF_MAGIC {
        return Err(UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            "downloaded binary is not an ELF executable (bad magic)",
        ));
    }
    if header[4] != ELFCLASS64 {
        return Err(UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!(
                "downloaded binary is not ELF64 (e_ident[4]={}, expected 2)",
                header[4]
            ),
        ));
    }
    if header[5] != ELFDATA2LSB {
        return Err(UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!(
                "downloaded binary is not little-endian ELF (e_ident[5]={}, expected 1)",
                header[5]
            ),
        ));
    }
    let e_machine = u16::from_le_bytes([header[18], header[19]]);
    if e_machine != EM_X86_64 {
        return Err(UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!(
                "downloaded binary is not x86_64 ELF (e_machine=0x{e_machine:04x}, expected 0x003e)"
            ),
        ));
    }
    Ok(())
}

static UPDATE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
const MAX_TMP_ATTEMPTS: usize = 512;

fn sha256_hex_slice(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn map_errno_writable(err: Errno, context: &str) -> UpdateError {
    match err {
        Errno::ACCESS | Errno::ROFS | Errno::PERM => UpdateError::new(
            UpdateErrorKind::TargetNotWritable,
            format!("{context}: {err}"),
        ),
        Errno::LOOP => UpdateError::new(
            UpdateErrorKind::TargetSymlinkRefused,
            format!("{context}: symbolic link refused ({err})"),
        ),
        other => UpdateError::new(UpdateErrorKind::Io, format!("{context}: {other}")),
    }
}

struct StagedTarget {
    parent_fd: OwnedFd,
    parent_path: PathBuf,
    target_path: PathBuf,
    leaf: OsString,
    allow_symlink: bool,
}

struct StagedReleaseGuard {
    target: StagedTarget,
    staged_name: String,
    armed: bool,
}

impl StagedReleaseGuard {
    fn new(target: StagedTarget, staged_name: String) -> Self {
        Self {
            target,
            staged_name,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagedReleaseGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = unlinkat(&self.target.parent_fd, &self.staged_name, AtFlags::empty());
        }
    }
}

struct VerifiedRelease {
    guard: StagedReleaseGuard,
    staged_stat: Stat,
    sha256: String,
    euid: u32,
}

enum TargetResolution {
    InstallDir {
        dir_fd: OwnedFd,
        parent_path: PathBuf,
        target_path: PathBuf,
    },
    CurrentExe {
        parent_path: PathBuf,
        target_path: PathBuf,
        leaf: OsString,
    },
}

impl TargetResolution {
    fn target_path(&self) -> &Path {
        match self {
            Self::InstallDir { target_path, .. } | Self::CurrentExe { target_path, .. } => {
                target_path
            }
        }
    }
}

fn fstat_dir(fd: &impl AsFd, path: &Path) -> Result<Stat, UpdateError> {
    fstat(fd).map_err(|e| {
        UpdateError::new(
            UpdateErrorKind::Io,
            format!("fstat `{}`: {e}", path.display()),
        )
    })
}

fn open_verified_dir(dir: &Path) -> Result<OwnedFd, UpdateError> {
    if dir.as_os_str().is_empty() || dir.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(UpdateError::new(
            UpdateErrorKind::InvalidInstallDir,
            "install directory must not be empty or contain NUL bytes",
        ));
    }
    if !dir.is_absolute() {
        return Err(UpdateError::new(
            UpdateErrorKind::InvalidInstallDir,
            format!("install directory `{}` must be absolute", dir.display()),
        ));
    }
    if dir
        .as_os_str()
        .as_encoded_bytes()
        .split(|&b| b == b'/')
        .any(|seg| seg == b"." || seg == b"..")
    {
        return Err(UpdateError::new(
            UpdateErrorKind::InvalidInstallDir,
            format!(
                "install directory `{}` must not contain `.`, `..`, or prefixes",
                dir.display()
            ),
        ));
    }

    let mut segments: Vec<OsString> = Vec::new();
    for comp in dir.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => segments.push(seg.to_os_string()),
            Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                return Err(UpdateError::new(
                    UpdateErrorKind::InvalidInstallDir,
                    format!(
                        "install directory `{}` must not contain `.`, `..`, or prefixes",
                        dir.display()
                    ),
                ));
            }
        }
    }

    let total_segments = segments.len();
    let root = Path::new("/");
    let root_flags = if total_segments == 0 {
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC
    } else {
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC
    };
    let mut cur_fd = openat(rustix::fs::CWD, root, root_flags, Mode::empty())
        .map_err(|e| UpdateError::new(UpdateErrorKind::Io, format!("open `/`: {e}")))?;

    let euid = geteuid().as_raw();
    verify_dir_component(&cur_fd, root, euid)?;

    let mut cur_path = PathBuf::from("/");
    for (idx, seg) in segments.into_iter().enumerate() {
        cur_path.push(&seg);
        let is_final = idx + 1 == total_segments;
        let open_flags = if is_final {
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
        } else {
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
        };
        let next_fd = openat(&cur_fd, &seg, open_flags, Mode::empty()).map_err(|e| match e {
            Errno::NOENT => UpdateError::new(
                UpdateErrorKind::InvalidInstallDir,
                format!("install directory `{}` does not exist", cur_path.display()),
            ),
            Errno::NOTDIR => {
                if matches!(
                    statat(&cur_fd, &seg, AtFlags::SYMLINK_NOFOLLOW),
                    Ok(st) if FileType::from_raw_mode(st.st_mode as _) == FileType::Symlink
                ) {
                    UpdateError::new(
                        UpdateErrorKind::TargetSymlinkRefused,
                        format!(
                            "install directory component `{}` is a symbolic link",
                            cur_path.display()
                        ),
                    )
                } else {
                    UpdateError::new(
                        UpdateErrorKind::InvalidInstallDir,
                        format!(
                            "install directory component `{}` is not a directory",
                            cur_path.display()
                        ),
                    )
                }
            }
            Errno::LOOP => UpdateError::new(
                UpdateErrorKind::TargetSymlinkRefused,
                format!(
                    "install directory component `{}` is a symbolic link",
                    cur_path.display()
                ),
            ),
            other => map_errno_writable(
                other,
                &format!("open install directory `{}`", cur_path.display()),
            ),
        })?;
        verify_dir_component(&next_fd, &cur_path, euid)?;
        cur_fd = next_fd;
    }

    Ok(cur_fd)
}

fn validate_target_leaf(
    parent_fd: &OwnedFd,
    leaf: &OsStr,
    target_path: &Path,
    allow_symlink: bool,
) -> Result<(), UpdateError> {
    match statat(parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(map_errno_writable(
            e,
            &format!("stat target `{}`", target_path.display()),
        )),
        Ok(st) => {
            let ft = FileType::from_raw_mode(st.st_mode as _);
            if ft == FileType::Symlink {
                if allow_symlink {
                    return Ok(());
                }
                return Err(UpdateError::new(
                    UpdateErrorKind::TargetSymlinkRefused,
                    format!(
                        "refusing to overwrite symlinked binary `{}` (use --install-dir)",
                        target_path.display()
                    ),
                ));
            }
            if ft == FileType::Directory {
                return Err(UpdateError::new(
                    UpdateErrorKind::InvalidInstallDir,
                    format!("target path `{}` is a directory", target_path.display()),
                ));
            }
            if ft != FileType::RegularFile {
                return Err(UpdateError::new(
                    UpdateErrorKind::Io,
                    format!(
                        "target path `{}` is not a regular file",
                        target_path.display()
                    ),
                ));
            }
            Ok(())
        }
    }
}

fn verify_dir_component(fd: &impl AsFd, path: &Path, euid: u32) -> Result<(), UpdateError> {
    let st = fstat_dir(fd, path)?;
    let ft = FileType::from_raw_mode(st.st_mode as _);
    if ft == FileType::Symlink {
        return Err(UpdateError::new(
            UpdateErrorKind::TargetSymlinkRefused,
            format!(
                "install directory component `{}` is a symbolic link",
                path.display()
            ),
        ));
    }
    if ft != FileType::Directory {
        return Err(UpdateError::new(
            UpdateErrorKind::InvalidInstallDir,
            format!("`{}` is not a directory", path.display()),
        ));
    }
    if st.st_uid != euid && st.st_uid != 0 {
        return Err(UpdateError::new(
            UpdateErrorKind::TargetSymlinkRefused,
            format!(
                "unsafe install directory component `{}`: not owned by current user or root",
                path.display()
            ),
        ));
    }
    if (st.st_mode & 0o002) != 0 && (st.st_mode & 0o1000) == 0 {
        return Err(UpdateError::new(
            UpdateErrorKind::TargetSymlinkRefused,
            format!(
                "unsafe install directory component `{}`: world-writable without sticky bit (mode {:04o})",
                path.display(),
                st.st_mode & 0o7777
            ),
        ));
    }
    Ok(())
}

fn reopen_verified_same_dir(
    dir_path: &Path,
    expected_stat: &Stat,
    context: &str,
) -> Result<OwnedFd, UpdateError> {
    let verified_fd = open_verified_dir(dir_path)?;
    let new_st = fstat_dir(&verified_fd, dir_path)?;
    if new_st.st_dev != expected_stat.st_dev || new_st.st_ino != expected_stat.st_ino {
        return Err(UpdateError::new(
            UpdateErrorKind::TargetSymlinkRefused,
            format!("install directory `{}` {context}", dir_path.display()),
        ));
    }
    Ok(verified_fd)
}

fn resolve_target_layout(opts: &UpdateOptions) -> Result<TargetResolution, UpdateError> {
    if let Some(ref dir) = opts.install_dir {
        let dir_fd = open_verified_dir(dir)?;
        let target_path = dir.join("len");
        validate_target_leaf(&dir_fd, OsStr::new("len"), &target_path, true)?;
        return Ok(TargetResolution::InstallDir {
            dir_fd,
            parent_path: dir.clone(),
            target_path,
        });
    }

    let target_path = match &opts.current_exe_override {
        Some(p) => p.clone(),
        None => std::env::current_exe().map_err(|e| {
            UpdateError::new(
                UpdateErrorKind::Io,
                format!("failed to resolve current executable path: {e}"),
            )
        })?,
    };

    if target_path.as_os_str().is_empty()
        || target_path.as_os_str().as_encoded_bytes().contains(&0)
        || !target_path.is_absolute()
    {
        return Err(UpdateError::new(
            UpdateErrorKind::Io,
            format!("invalid executable target path `{}`", target_path.display()),
        ));
    }

    let parent_path = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            UpdateError::new(
                UpdateErrorKind::Io,
                format!(
                    "target executable path `{}` has no parent directory",
                    target_path.display()
                ),
            )
        })?
        .to_path_buf();
    let leaf = target_path
        .file_name()
        .filter(|n| !n.is_empty() && *n != OsStr::new(".") && *n != OsStr::new(".."))
        .ok_or_else(|| {
            UpdateError::new(
                UpdateErrorKind::Io,
                format!(
                    "target executable path `{}` has no filename",
                    target_path.display()
                ),
            )
        })?
        .to_os_string();

    Ok(TargetResolution::CurrentExe {
        parent_path,
        target_path,
        leaf,
    })
}

fn open_install_parent_and_leaf(layout: TargetResolution) -> Result<StagedTarget, UpdateError> {
    match layout {
        TargetResolution::InstallDir {
            dir_fd,
            parent_path,
            target_path,
        } => {
            let old_st = fstat_dir(&dir_fd, &parent_path)?;
            let parent_fd =
                reopen_verified_same_dir(&parent_path, &old_st, "changed before staging")?;
            let leaf = OsString::from("len");
            validate_target_leaf(&parent_fd, &leaf, &target_path, true)?;
            Ok(StagedTarget {
                parent_fd,
                parent_path,
                target_path,
                leaf,
                allow_symlink: true,
            })
        }
        TargetResolution::CurrentExe {
            parent_path,
            target_path,
            leaf,
        } => {
            let parent_fd = open_verified_dir(&parent_path)?;
            validate_target_leaf(&parent_fd, &leaf, &target_path, false)?;
            Ok(StagedTarget {
                parent_fd,
                parent_path,
                target_path,
                leaf,
                allow_symlink: false,
            })
        }
    }
}

fn create_staged_temp_file(
    parent_fd: &OwnedFd,
    parent_path: &Path,
) -> Result<(String, OwnedFd), UpdateError> {
    let pid = std::process::id();
    for _ in 0..MAX_TMP_ATTEMPTS {
        let seq = UPDATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!(".len.update.tmp.{pid}.{seq}");
        match openat(
            parent_fd,
            &name,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o700),
        ) {
            Ok(fd) => return Ok((name, fd)),
            Err(Errno::EXIST) => continue,
            Err(e) => {
                return Err(map_errno_writable(
                    e,
                    &format!("create staged update binary in `{}`", parent_path.display()),
                ));
            }
        }
    }
    Err(UpdateError::new(
        UpdateErrorKind::Io,
        "exhausted unique temporary filenames for staged update",
    ))
}

fn hash_staged_file_bounded(file: &mut File, max_bytes: u64) -> Result<(String, u64), UpdateError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| UpdateError::new(UpdateErrorKind::Io, format!("seek staged binary: {e}")))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut total: u64 = 0;
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(UpdateError::new(
                    UpdateErrorKind::Io,
                    format!("read staged binary for SHA-256 verification: {e}"),
                ));
            }
        };
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(UpdateError::new(
                UpdateErrorKind::BinaryVerificationFailed,
                format!("staged release binary exceeded {max_bytes} byte cap"),
            ));
        }
        hasher.update(&buf[..n]);
    }
    Ok((format!("{:x}", hasher.finalize()), total))
}

const MAX_PIPE_READS_PER_TURN: usize = 16;
const TXTBSY_MAX_RETRIES: usize = 20;
const TXTBSY_RETRY_DELAY: Duration = Duration::from_millis(5);
const STAGED_VERSION_STDOUT_LIMIT_BYTES: usize = 4 * 1024;
const STAGED_VERSION_STDERR_LIMIT_BYTES: usize = 4 * 1024;

#[derive(Debug)]
enum SpawnStreamError<E> {
    Spawn(io::Error),
    TimedOut,
    Io(String),
    Callback(E),
}

fn set_nonblock(fd: &impl AsFd) -> Result<(), String> {
    let flags = fcntl_getfl(fd).map_err(|e| format!("fcntl_getfl: {e}"))?;
    fcntl_setfl(fd, flags | OFlags::NONBLOCK).map_err(|e| format!("fcntl_setfl: {e}"))?;
    Ok(())
}

fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn push_capped(buf: &mut Vec<u8>, chunk: &[u8], limit: usize) {
    let room = limit.saturating_sub(buf.len());
    if room > 0 {
        let take = room.min(chunk.len());
        buf.extend_from_slice(&chunk[..take]);
    }
}

fn push_bounded(buf: &mut Vec<u8>, chunk: &[u8], limit: usize) -> Result<(), usize> {
    if buf.len().saturating_add(chunk.len()) > limit {
        return Err(limit);
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

fn drain_pipe_nonblock<R, E, F>(
    pipe: &mut Option<R>,
    chunk: &mut [u8],
    deadline: Instant,
    label: &str,
    mut on_bytes: F,
) -> Result<(), SpawnStreamError<E>>
where
    R: Read,
    F: FnMut(&[u8]) -> Result<(), E>,
{
    let Some(reader) = pipe.as_mut() else {
        return Ok(());
    };
    for _ in 0..MAX_PIPE_READS_PER_TURN {
        if Instant::now() >= deadline {
            return Err(SpawnStreamError::TimedOut);
        }
        match reader.read(chunk) {
            Ok(0) => {
                *pipe = None;
                return Ok(());
            }
            Ok(n) => {
                on_bytes(&chunk[..n]).map_err(SpawnStreamError::Callback)?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) => return Err(SpawnStreamError::Io(format!("read child {label}: {e}"))),
        }
    }
    Ok(())
}

fn poll_child_streams<E, FOut, FErr>(
    mut child: Child,
    timeout: Duration,
    mut on_stdout: FOut,
    mut on_stderr: FErr,
) -> Result<ExitStatus, SpawnStreamError<E>>
where
    FOut: FnMut(&[u8]) -> Result<(), E>,
    FErr: FnMut(&[u8]),
{
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();

    if let Some(ref out) = stdout
        && let Err(e) = set_nonblock(out)
    {
        kill_and_reap(&mut child);
        return Err(SpawnStreamError::Io(e));
    }
    if let Some(ref err) = stderr
        && let Err(e) = set_nonblock(err)
    {
        kill_and_reap(&mut child);
        return Err(SpawnStreamError::Io(e));
    }

    let pidfd = pidfd_open(Pid::from_child(&child), PidfdFlags::empty()).ok();
    let deadline = Instant::now() + timeout;
    let mut child_status: Option<ExitStatus> = None;
    let mut chunk = [0u8; 65_536];

    while stdout.is_some() || stderr.is_some() || child_status.is_none() {
        if child_status.is_none() {
            match child.try_wait() {
                Ok(Some(st)) => child_status = Some(st),
                Ok(None) => {}
                Err(e) => {
                    kill_and_reap(&mut child);
                    return Err(SpawnStreamError::Io(format!("try_wait: {e}")));
                }
            }
        }
        if stdout.is_none() && stderr.is_none() && child_status.is_some() {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            kill_and_reap(&mut child);
            return Err(SpawnStreamError::TimedOut);
        }

        let mut wait_slice = deadline.saturating_duration_since(now);
        if pidfd.is_none() && child_status.is_none() {
            wait_slice = wait_slice.min(Duration::from_millis(50));
        }
        let ts = Timespec::try_from(wait_slice).unwrap_or(Timespec {
            tv_sec: i64::MAX,
            tv_nsec: 0,
        });

        let mut pfds = Vec::with_capacity(3);
        if let Some(ref out) = stdout {
            pfds.push(PollFd::new(out, PollFlags::IN));
        }
        if let Some(ref err) = stderr {
            pfds.push(PollFd::new(err, PollFlags::IN));
        }
        if child_status.is_none()
            && let Some(ref pfd) = pidfd
        {
            pfds.push(PollFd::new(pfd, PollFlags::IN));
        }

        match rustix::event::poll(&mut pfds, Some(&ts)) {
            Ok(_) => {}
            Err(Errno::INTR) => continue,
            Err(e) => {
                kill_and_reap(&mut child);
                return Err(SpawnStreamError::Io(format!("poll child: {e}")));
            }
        }
        drop(pfds);

        if let Err(err) =
            drain_pipe_nonblock(&mut stdout, &mut chunk, deadline, "stdout", &mut on_stdout)
        {
            kill_and_reap(&mut child);
            return Err(err);
        }
        if let Err(err) =
            drain_pipe_nonblock(&mut stderr, &mut chunk, deadline, "stderr", |bytes| {
                on_stderr(bytes);
                Ok(())
            })
        {
            kill_and_reap(&mut child);
            return Err(err);
        }
    }

    match child_status {
        Some(st) => Ok(st),
        None => child
            .wait()
            .map_err(|e| SpawnStreamError::Io(format!("wait child: {e}"))),
    }
}

fn spawn_with_txtbsy_retry(cmd: &mut Command) -> Result<Child, io::Error> {
    let txtbsy = Errno::TXTBSY.raw_os_error();
    let mut attempt = 0;
    loop {
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(e) if e.raw_os_error() == Some(txtbsy) && attempt + 1 < TXTBSY_MAX_RETRIES => {
                attempt += 1;
                std::thread::sleep(TXTBSY_RETRY_DELAY);
            }
            Err(e) => return Err(e),
        }
    }
}

fn spawn_and_stream<E, FOut>(
    mut cmd: Command,
    stderr_limit: usize,
    timeout: Duration,
    retry_txtbsy: bool,
    on_stdout: FOut,
) -> Result<(ExitStatus, Vec<u8>), SpawnStreamError<E>>
where
    FOut: FnMut(&[u8]) -> Result<(), E>,
{
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let child = if retry_txtbsy {
        spawn_with_txtbsy_retry(&mut cmd)
    } else {
        cmd.spawn()
    }
    .map_err(SpawnStreamError::Spawn)?;

    let mut stderr_buf = Vec::new();
    let status = poll_child_streams(child, timeout, on_stdout, |chunk| {
        push_capped(&mut stderr_buf, chunk, stderr_limit)
    })?;

    Ok((status, stderr_buf))
}

fn build_staged_version_command_fd(exec_fd: &OwnedFd, display_path: &Path) -> Command {
    let mut cmd = Command::new(format!("/proc/self/fd/{}", exec_fd.as_raw_fd()));
    cmd.arg0(display_path).arg("--version").env_clear();
    cmd
}

#[cfg(test)]
fn build_staged_version_command(staged_path: &Path) -> Command {
    let mut cmd = Command::new(staged_path);
    cmd.arg("--version").env_clear();
    cmd
}

#[cfg(test)]
fn verify_staged_binary_version(
    staged_path: &Path,
    target: SemVer,
    timeout: Duration,
) -> Result<(), UpdateError> {
    verify_staged_binary_version_with_cmd(
        build_staged_version_command(staged_path),
        target,
        timeout,
    )
}

fn verify_staged_binary_version_fd(
    exec_fd: &OwnedFd,
    display_path: &Path,
    target: SemVer,
    timeout: Duration,
) -> Result<(), UpdateError> {
    verify_staged_binary_version_with_cmd(
        build_staged_version_command_fd(exec_fd, display_path),
        target,
        timeout,
    )
}

fn verify_staged_binary_version_with_cmd(
    cmd: Command,
    target: SemVer,
    timeout: Duration,
) -> Result<(), UpdateError> {
    let mut stdout = Vec::new();
    let (status, stderr) = spawn_and_stream(
        cmd,
        STAGED_VERSION_STDERR_LIMIT_BYTES,
        timeout,
        true,
        |chunk| push_bounded(&mut stdout, chunk, STAGED_VERSION_STDOUT_LIMIT_BYTES),
    )
    .map_err(|err| match err {
        SpawnStreamError::Spawn(e) => UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!("failed to execute staged binary `--version`: {e}"),
        ),
        SpawnStreamError::Callback(limit) => UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!("staged binary `--version` stdout exceeded {limit} bytes"),
        ),
        SpawnStreamError::TimedOut => UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!(
                "staged binary `--version` timed out after {}ms",
                timeout.as_millis()
            ),
        ),
        SpawnStreamError::Io(msg) => UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!("staged binary `--version` I/O failure: {msg}"),
        ),
    })?;

    if !status.success() {
        let stderr_preview = String::from_utf8_lossy(&stderr);
        return Err(UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!(
                "staged binary `--version` exited with {status} ({})",
                stderr_preview.trim()
            ),
        ));
    }

    let stdout_str = std::str::from_utf8(&stdout).map_err(|e| {
        UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!("staged binary `--version` output is not valid UTF-8: {e}"),
        )
    })?;
    let expected = format!("len {}", target.bare());
    if stdout_str.trim() != expected {
        return Err(UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!(
                "staged binary `--version` mismatch: expected `{expected}`, got `{}`",
                stdout_str.trim()
            ),
        ));
    }
    Ok(())
}

fn verify_stat_identity(
    st: &Stat,
    expected: &Stat,
    euid: u32,
    context: &str,
) -> Result<(), UpdateError> {
    let ft = FileType::from_raw_mode(st.st_mode as _);
    if ft == FileType::Symlink {
        return Err(UpdateError::new(
            UpdateErrorKind::TargetSymlinkRefused,
            format!("{context}: staged binary was replaced with a symbolic link"),
        ));
    }
    if ft != FileType::RegularFile {
        return Err(UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!("{context}: staged binary is no longer a regular file"),
        ));
    }
    if st.st_dev != expected.st_dev || st.st_ino != expected.st_ino {
        return Err(UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!("{context}: staged binary inode identity changed"),
        ));
    }
    if st.st_uid != euid {
        return Err(UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!("{context}: staged binary owner changed"),
        ));
    }
    if st.st_size != expected.st_size {
        return Err(UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!("{context}: staged binary size changed"),
        ));
    }
    if (st.st_mode & 0o7777) != 0o755 {
        return Err(UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!(
                "{context}: staged binary mode {:04o} != 0755",
                st.st_mode & 0o7777
            ),
        ));
    }
    Ok(())
}

fn verify_staged_identity(
    parent_fd: &OwnedFd,
    staged_name: &str,
    expected: &Stat,
    euid: u32,
    context: &str,
) -> Result<(), UpdateError> {
    let st = statat(parent_fd, staged_name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|e| map_errno_writable(e, context))?;
    verify_stat_identity(&st, expected, euid, context)
}

fn verify_staged_before_exec(
    parent_fd: &OwnedFd,
    parent_path: &Path,
    parent_stat: &Stat,
    staged_name: &str,
    staged_stat: &Stat,
    euid: u32,
) -> Result<OwnedFd, UpdateError> {
    let _reverified_parent = reopen_verified_same_dir(
        parent_path,
        parent_stat,
        "changed before staged verification",
    )?;
    let exec_fd = openat(
        parent_fd,
        staged_name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|e| {
        if e == Errno::LOOP {
            UpdateError::new(
                UpdateErrorKind::TargetSymlinkRefused,
                "verify staged binary before execution: staged binary was replaced with a symbolic link",
            )
        } else {
            map_errno_writable(e, "verify staged binary before execution")
        }
    })?;
    let st = fstat(&exec_fd)
        .map_err(|e| map_errno_writable(e, "verify staged binary before execution"))?;
    verify_stat_identity(
        &st,
        staged_stat,
        euid,
        "verify staged binary before execution",
    )?;
    // Keep exec_fd outside stdio slots (0..=2) so Command::spawn's stdio dup2 never clobbers /proc/self/fd/<N>.
    let exec_fd = if exec_fd.as_raw_fd() <= 2 {
        rustix::io::fcntl_dupfd_cloexec(&exec_fd, 3)
            .map_err(|e| map_errno_writable(e, "verify staged binary before execution"))?
    } else {
        exec_fd
    };
    Ok(exec_fd)
}

fn stage_and_verify_release(
    layout: TargetResolution,
    target_version: SemVer,
    transport: &dyn ReleaseTransport,
) -> Result<VerifiedRelease, UpdateError> {
    let target = open_install_parent_and_leaf(layout)?;
    let (staged_name, staged_fd) = create_staged_temp_file(&target.parent_fd, &target.parent_path)?;
    let guard = StagedReleaseGuard::new(target, staged_name);

    let asset_name = target_version.asset_name();
    let checksums = transport.fetch_checksums(&target_version.tag(), MAX_CHECKSUMS_BYTES)?;
    if checksums.len() > MAX_CHECKSUMS_BYTES {
        return Err(UpdateError::new(
            UpdateErrorKind::Transport,
            format!("SHA256SUMS exceeded {MAX_CHECKSUMS_BYTES} byte cap"),
        ));
    }
    let expected_sha256 = parse_sha256sums(&checksums, &asset_name)?;

    let mut staged_file = File::from(staged_fd);
    let reported_bytes = transport.download_asset_to_file(
        &target_version.tag(),
        &asset_name,
        &mut staged_file,
        MAX_RELEASE_BINARY_BYTES,
    )?;
    if reported_bytes > MAX_RELEASE_BINARY_BYTES {
        return Err(UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!("release binary exceeded {MAX_RELEASE_BINARY_BYTES} byte cap"),
        ));
    }
    staged_file
        .flush()
        .map_err(|e| UpdateError::new(UpdateErrorKind::Io, format!("flush staged binary: {e}")))?;

    let (actual_sha256, actual_bytes) =
        hash_staged_file_bounded(&mut staged_file, MAX_RELEASE_BINARY_BYTES)?;
    if actual_bytes != reported_bytes {
        return Err(UpdateError::new(
            UpdateErrorKind::BinaryVerificationFailed,
            format!(
                "staged binary size mismatch: transport reported {reported_bytes} bytes, file holds {actual_bytes} bytes"
            ),
        ));
    }
    if actual_sha256 != expected_sha256 {
        return Err(UpdateError::new(
            UpdateErrorKind::ChecksumMismatch,
            format!(
                "SHA-256 mismatch for `{asset_name}`: expected {expected_sha256}, got {actual_sha256}"
            ),
        ));
    }

    staged_file.seek(SeekFrom::Start(0)).map_err(|e| {
        UpdateError::new(
            UpdateErrorKind::Io,
            format!("seek staged binary header: {e}"),
        )
    })?;
    let mut header = [0u8; 20];
    if let Err(err) = staged_file.read_exact(&mut header) {
        let kind = if err.kind() == io::ErrorKind::UnexpectedEof {
            UpdateErrorKind::BinaryVerificationFailed
        } else {
            UpdateErrorKind::Io
        };
        return Err(UpdateError::new(
            kind,
            format!("read ELF64 header from staged binary: {err}"),
        ));
    }
    verify_elf64_x86_64(&header)?;

    fchmod(&staged_file, Mode::from_bits_truncate(0o755))
        .map_err(|e| map_errno_writable(e, "fchmod staged binary to 0755"))?;
    fdatasync(&staged_file).map_err(|e| {
        UpdateError::new(UpdateErrorKind::Io, format!("fdatasync staged binary: {e}"))
    })?;
    let euid = geteuid().as_raw();
    let parent_stat = fstat_dir(&guard.target.parent_fd, &guard.target.parent_path)?;
    let staged_stat = fstat(&staged_file)
        .map_err(|e| UpdateError::new(UpdateErrorKind::Io, format!("fstat staged binary: {e}")))?;
    drop(staged_file);

    let exec_fd = verify_staged_before_exec(
        &guard.target.parent_fd,
        &guard.target.parent_path,
        &parent_stat,
        &guard.staged_name,
        &staged_stat,
        euid,
    )?;
    let staged_path = guard.target.parent_path.join(&guard.staged_name);
    verify_staged_binary_version_fd(
        &exec_fd,
        &staged_path,
        target_version,
        STAGED_VERSION_TIMEOUT,
    )?;
    drop(exec_fd);

    Ok(VerifiedRelease {
        guard,
        staged_stat,
        sha256: actual_sha256,
        euid,
    })
}

fn commit_staged_release(mut staged: VerifiedRelease) -> Result<(PathBuf, String), UpdateError> {
    let target = &staged.guard.target;
    let staged_name = &staged.guard.staged_name;

    verify_staged_identity(
        &target.parent_fd,
        staged_name,
        &staged.staged_stat,
        staged.euid,
        "re-verify staged binary before atomic install",
    )?;
    verify_dir_component(&target.parent_fd, &target.parent_path, staged.euid)?;
    validate_target_leaf(
        &target.parent_fd,
        &target.leaf,
        &target.target_path,
        target.allow_symlink,
    )?;

    renameat(
        &target.parent_fd,
        staged_name,
        &target.parent_fd,
        &target.leaf,
    )
    .map_err(|e| {
        map_errno_writable(
            e,
            &format!("atomically install `{}`", target.target_path.display()),
        )
    })?;
    let installed_path = target.target_path.clone();
    staged.guard.disarm();

    fsync(&staged.guard.target.parent_fd).map_err(|e| {
        UpdateError::new(
            UpdateErrorKind::Io,
            format!(
                "fsync install directory `{}`: {e}",
                staged.guard.target.parent_path.display()
            ),
        )
    })?;

    Ok((installed_path, staged.sha256))
}

/// Execute the explicit manual update workflow through [`ReleaseTransport`].
pub fn run_update(
    opts: &UpdateOptions,
    transport: &dyn ReleaseTransport,
) -> Result<UpdateReport, UpdateError> {
    assert_supported_platform(std::env::consts::OS, std::env::consts::ARCH)?;

    let current = match opts.current_version {
        Some(v) => v,
        None => SemVer::parse(CURRENT_VERSION)?,
    };

    let explicit_target = opts.version.as_deref().map(SemVer::parse).transpose()?;
    let layout = resolve_target_layout(opts)?;

    let target_version = match explicit_target {
        Some(v) => v,
        None => {
            let raw_tag = transport.resolve_latest_tag()?;
            SemVer::parse(&raw_tag)?
        }
    };

    if !opts.force && target_version == current {
        return Ok(UpdateReport {
            status: UpdateStatus::UpToDate,
            current_version: current,
            target_version,
            target_path: layout.target_path().to_path_buf(),
            sha256: None,
            checked_only: opts.check,
            installed: false,
        });
    }

    if !opts.force && target_version < current {
        return Err(UpdateError::new(
            UpdateErrorKind::DowngradeRefused,
            format!("refusing downgrade from {current} to {target_version} without --force"),
        ));
    }

    if opts.check {
        return Ok(UpdateReport {
            status: UpdateStatus::UpdateAvailable,
            current_version: current,
            target_version,
            target_path: layout.target_path().to_path_buf(),
            sha256: None,
            checked_only: true,
            installed: false,
        });
    }

    let staged = stage_and_verify_release(layout, target_version, transport)?;
    let (target_path, sha256) = commit_staged_release(staged)?;

    Ok(UpdateReport {
        status: UpdateStatus::Updated,
        current_version: current,
        target_version,
        target_path,
        sha256: Some(sha256),
        checked_only: false,
        installed: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parse_strict_and_rejects_malformed() {
        let v1 = SemVer::parse("v1.2.3").expect("v1.2.3");
        assert_eq!(v1, SemVer::new(1, 2, 3));
        assert_eq!(v1.tag(), "v1.2.3");
        assert_eq!(v1.bare(), "1.2.3");
        assert_eq!(v1.asset_name(), "len-v1.2.3-linux-x86_64");
        assert_eq!(v1.to_string(), "v1.2.3");

        let v2 = SemVer::parse("0.10.20").expect("0.10.20");
        assert_eq!(v2, SemVer::new(0, 10, 20));
        assert!(v2 < v1);

        let v3 = SemVer::parse("v0.0.0").expect("v0.0.0");
        assert_eq!(v3, SemVer::new(0, 0, 0));

        for bad in [
            "",
            "v",
            "1.2",
            "1.2.3.4",
            "V1.2.3",
            "v1.2.3-rc1",
            "1.2.3+build1",
            " v1.2.3",
            "v1.2.3 ",
            "v1.2.3\n",
            "v01.2.3",
            "1.02.3",
            "1.2.03",
            "v+1.2.3",
            "v1.2.3/evil",
            "../v1.2.3",
            "latest",
            "v18446744073709551616.0.0",
        ] {
            let err = SemVer::parse(bad).expect_err(bad);
            assert_eq!(err.kind(), UpdateErrorKind::InvalidVersion);
            assert_eq!(err.code(), "invalid_version");
            assert_eq!(err.exit_code(), 2);
            assert!(!err.is_gate_error());
        }
    }

    #[test]
    fn assert_supported_platform_accepts_only_linux_x86_64() {
        assert!(assert_supported_platform("linux", "x86_64").is_ok());

        for (os, arch) in [
            ("macos", "x86_64"),
            ("macos", "aarch64"),
            ("linux", "aarch64"),
            ("windows", "x86_64"),
            ("freebsd", "x86_64"),
        ] {
            let err = assert_supported_platform(os, arch).expect_err("unsupported");
            assert_eq!(err.kind(), UpdateErrorKind::UnsupportedPlatform);
            assert_eq!(err.code(), "unsupported_platform");
            assert_eq!(err.exit_code(), 1);
            assert!(!err.is_gate_error());
        }
    }

    #[test]
    fn parse_sha256sums_extracts_strict_lowercase_digest_and_rejects_malformed() {
        let valid_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let other_hash = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let asset = "len-v1.1.0-linux-x86_64";

        let sums_multi = format!("{other_hash}  LAW.md\n\n{valid_hash}  {asset}\n");
        assert_eq!(
            parse_sha256sums(&sums_multi, asset).expect("valid multi-line"),
            valid_hash
        );

        let sums_binary_crlf = format!("{valid_hash} *{asset}\r\n");
        assert_eq!(
            parse_sha256sums(&sums_binary_crlf, asset).expect("binary mode crlf"),
            valid_hash
        );

        let sums_tab = format!("{valid_hash}\t{asset}");
        assert_eq!(
            parse_sha256sums(&sums_tab, asset).expect("single tab separator"),
            valid_hash
        );

        // Missing entry
        let missing = format!("{other_hash}  LAW.md\n");
        let err = parse_sha256sums(&missing, asset).expect_err("missing entry");
        assert_eq!(err.kind(), UpdateErrorKind::ChecksumMismatch);
        assert_eq!(err.code(), "checksum_mismatch");
        assert_eq!(err.exit_code(), 3);
        assert!(err.is_gate_error());

        // Malformed variants
        let upper = valid_hash.to_ascii_uppercase();
        let short_hex = &valid_hash[..63];
        let long_hex = format!("{valid_hash}0");
        let non_hex = format!("g{}", &valid_hash[1..]);
        let duplicate = format!("{valid_hash}  {asset}\n{valid_hash}  {asset}\n");
        let leading_space = format!(" {valid_hash}  {asset}\n");
        let garbage_line = format!("<html>404</html>\n{valid_hash}  {asset}\n");

        for bad in [
            "",
            &format!("{upper}  {asset}"),
            &format!("{short_hex}  {asset}"),
            &format!("{long_hex}  {asset}"),
            &format!("{non_hex}  {asset}"),
            &format!("{valid_hash}  "),
            &format!("{valid_hash}  {asset} extra"),
            &duplicate,
            &leading_space,
            &garbage_line,
        ] {
            let err = parse_sha256sums(bad, asset).expect_err(bad);
            assert_eq!(err.kind(), UpdateErrorKind::ChecksumMismatch);
        }
    }

    #[test]
    fn verify_elf64_x86_64_accepts_valid_and_rejects_bad_headers() {
        let exec_hdr: [u8; 64] = build_test_elf64_x86_64(&[], &[])[..64]
            .try_into()
            .expect("64-byte elf header");
        assert!(verify_elf64_x86_64(&exec_hdr[..20]).is_ok());

        let mut dyn_hdr = exec_hdr;
        dyn_hdr[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN (PIE)
        assert!(verify_elf64_x86_64(&dyn_hdr).is_ok());

        // Too short
        for short in [&[][..], &exec_hdr[..19]] {
            let err = verify_elf64_x86_64(short).expect_err("too short");
            assert_eq!(err.kind(), UpdateErrorKind::BinaryVerificationFailed);
            assert_eq!(err.exit_code(), 3);
        }

        // Script instead of ELF
        let script = b"#!/bin/sh\necho len 9.9.9\n";
        assert_eq!(
            verify_elf64_x86_64(script)
                .expect_err("script rejected")
                .kind(),
            UpdateErrorKind::BinaryVerificationFailed
        );

        // 32-bit ELF
        let mut elf32 = exec_hdr;
        elf32[4] = 1;
        assert_eq!(
            verify_elf64_x86_64(&elf32)
                .expect_err("elf32 rejected")
                .kind(),
            UpdateErrorKind::BinaryVerificationFailed
        );

        // Big-endian ELF
        let mut be = exec_hdr;
        be[5] = 2;
        assert_eq!(
            verify_elf64_x86_64(&be).expect_err("be rejected").kind(),
            UpdateErrorKind::BinaryVerificationFailed
        );

        // Wrong machine (aarch64 0x00b7 and x86 0x0003)
        for machine in [0x00b7u16, 0x0003u16] {
            let mut wrong_arch = exec_hdr;
            wrong_arch[18..20].copy_from_slice(&machine.to_le_bytes());
            assert_eq!(
                verify_elf64_x86_64(&wrong_arch)
                    .expect_err("wrong arch")
                    .kind(),
                UpdateErrorKind::BinaryVerificationFailed
            );
        }
    }

    #[test]
    fn run_update_up_to_date_skips_download_and_writes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("len");
        let transport = MockReleaseTransport {
            latest_tag: Ok("v1.0.0".to_string()),
            ..Default::default()
        };

        let opts = UpdateOptions {
            check: false,
            current_version: Some(SemVer::new(1, 0, 0)),
            current_exe_override: Some(target.clone()),
            ..Default::default()
        };
        let report = run_update(&opts, &transport).expect("up to date");
        assert_eq!(report.status, UpdateStatus::UpToDate);
        assert_eq!(report.current_version, SemVer::new(1, 0, 0));
        assert_eq!(report.target_version, SemVer::new(1, 0, 0));
        assert_eq!(report.target_path, target);
        assert_eq!(report.sha256, None);
        assert!(!report.checked_only);
        assert!(!report.installed);
        assert_eq!(transport.calls.resolve_latest_tag.load(Ordering::SeqCst), 1);
        assert_eq!(transport.calls.fetch_checksums.load(Ordering::SeqCst), 0);
        assert_eq!(transport.calls.download_asset.load(Ordering::SeqCst), 0);
        assert!(!target.exists());

        let check_opts = UpdateOptions {
            check: true,
            ..opts
        };
        let check_report = run_update(&check_opts, &transport).expect("up to date check");
        assert_eq!(check_report.status, UpdateStatus::UpToDate);
        assert!(check_report.checked_only);
        assert!(!check_report.installed);
    }

    #[test]
    fn run_update_check_newer_version_is_strictly_readonly() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().expect("tempdir");
        let real_bin = dir.path().join("real_len");
        std::fs::write(&real_bin, b"old").expect("write real");
        let sym_bin = dir.path().join("len");
        symlink(&real_bin, &sym_bin).expect("symlink");

        // Make dir read-only to prove --check writes nothing and ignores symlink/writability gates.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555))
            .expect("chmod 0555");

        let transport = MockReleaseTransport {
            latest_tag: Ok("v1.2.0".to_string()),
            ..Default::default()
        };
        let opts = UpdateOptions {
            check: true,
            current_version: Some(SemVer::new(1, 0, 0)),
            current_exe_override: Some(sym_bin.clone()),
            ..Default::default()
        };
        let res = run_update(&opts, &transport);

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755))
            .expect("restore perms");

        let report = res.expect("check must succeed without touching disk");
        assert_eq!(report.status, UpdateStatus::UpdateAvailable);
        assert_eq!(report.current_version, SemVer::new(1, 0, 0));
        assert_eq!(report.target_version, SemVer::new(1, 2, 0));
        assert_eq!(report.target_path, sym_bin);
        assert_eq!(report.sha256, None);
        assert!(report.checked_only);
        assert!(!report.installed);
        assert_eq!(transport.calls.fetch_checksums.load(Ordering::SeqCst), 0);
        assert_eq!(transport.calls.download_asset.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn run_update_refuses_downgrade_unless_forced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("len");
        let transport = MockReleaseTransport::default();

        let err = run_update(
            &UpdateOptions {
                version: Some("v1.0.0".to_string()),
                current_version: Some(SemVer::new(1, 1, 0)),
                current_exe_override: Some(target.clone()),
                ..Default::default()
            },
            &transport,
        )
        .expect_err("downgrade refused");
        assert_eq!(err.kind(), UpdateErrorKind::DowngradeRefused);
        assert_eq!(err.code(), "downgrade_refused");
        assert_eq!(err.exit_code(), 3);
        assert!(err.is_gate_error());

        let forced_check = run_update(
            &UpdateOptions {
                check: true,
                force: true,
                version: Some("v1.0.0".to_string()),
                current_version: Some(SemVer::new(1, 1, 0)),
                current_exe_override: Some(target),
                ..Default::default()
            },
            &transport,
        )
        .expect("forced downgrade check succeeds");
        assert_eq!(forced_check.status, UpdateStatus::UpdateAvailable);
        assert!(forced_check.checked_only);
        assert!(!forced_check.installed);
    }

    #[test]
    fn run_update_rejects_invalid_version_and_install_dir_offline() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("not_a_dir");
        std::fs::write(&file_path, b"x").expect("write file");

        let transport = MockReleaseTransport {
            latest_tag: Ok("v9.9.9".to_string()),
            ..Default::default()
        };

        let ver_err = run_update(
            &UpdateOptions {
                version: Some("v1.0.0-rc1".to_string()),
                current_version: Some(SemVer::new(1, 0, 0)),
                install_dir: Some(dir.path().to_path_buf()),
                ..Default::default()
            },
            &transport,
        )
        .expect_err("invalid version");
        assert_eq!(ver_err.kind(), UpdateErrorKind::InvalidVersion);
        assert_eq!(ver_err.exit_code(), 2);
        assert_eq!(transport.calls.resolve_latest_tag.load(Ordering::SeqCst), 0);

        let missing_dir = dir.path().join("missing_subdir");
        let dotdot_dir = dir.path().join("sub").join("..").join("other");
        for bad_dir in [
            PathBuf::from(""),
            PathBuf::from("relative/bin"),
            dotdot_dir,
            file_path,
            missing_dir,
        ] {
            let err = run_update(
                &UpdateOptions {
                    check: true,
                    current_version: Some(SemVer::new(1, 0, 0)),
                    install_dir: Some(bad_dir),
                    ..Default::default()
                },
                &transport,
            )
            .expect_err("invalid install dir");
            assert_eq!(err.kind(), UpdateErrorKind::InvalidInstallDir);
            assert_eq!(err.code(), "invalid_install_dir");
            assert_eq!(err.exit_code(), 2);
            assert_eq!(transport.calls.resolve_latest_tag.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn run_update_refuses_symlink_target_and_symlink_install_dir() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let real_bin = dir.path().join("real_len");
        std::fs::write(&real_bin, b"old").expect("write real");
        let sym_bin = dir.path().join("len");
        symlink(&real_bin, &sym_bin).expect("symlink bin");

        let real_sub = dir.path().join("real_dir");
        std::fs::create_dir(&real_sub).expect("mkdir");
        let sym_sub = dir.path().join("sym_dir");
        symlink(&real_sub, &sym_sub).expect("symlink dir");

        let transport = MockReleaseTransport {
            latest_tag: Ok("v2.0.0".to_string()),
            ..Default::default()
        };

        let err1 = run_update(
            &UpdateOptions {
                current_version: Some(SemVer::new(1, 0, 0)),
                current_exe_override: Some(sym_bin),
                ..Default::default()
            },
            &transport,
        )
        .expect_err("symlink target refused");
        assert_eq!(err1.kind(), UpdateErrorKind::TargetSymlinkRefused);
        assert_eq!(err1.code(), "target_symlink_refused");
        assert_eq!(err1.exit_code(), 3);
        assert!(err1.is_gate_error());

        let err2 = run_update(
            &UpdateOptions {
                current_version: Some(SemVer::new(1, 0, 0)),
                install_dir: Some(sym_sub),
                ..Default::default()
            },
            &transport,
        )
        .expect_err("symlink install dir refused");
        assert_eq!(err2.kind(), UpdateErrorKind::TargetSymlinkRefused);
        assert_eq!(err2.exit_code(), 3);
        assert_eq!(transport.calls.fetch_checksums.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn run_update_refuses_readonly_install_dir_before_download() {
        use std::os::unix::fs::PermissionsExt;

        if geteuid().as_raw() == 0 {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let ro_dir = dir.path().join("ro_bin");
        std::fs::create_dir(&ro_dir).expect("mkdir");
        std::fs::write(ro_dir.join("len"), b"old").expect("write old");
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555))
            .expect("chmod 0555");

        let transport = MockReleaseTransport {
            latest_tag: Ok("v2.0.0".to_string()),
            ..Default::default()
        };
        let res = run_update(
            &UpdateOptions {
                current_version: Some(SemVer::new(1, 0, 0)),
                install_dir: Some(ro_dir.clone()),
                ..Default::default()
            },
            &transport,
        );

        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o755))
            .expect("restore perms");

        let err = res.expect_err("readonly target refused");
        assert_eq!(err.kind(), UpdateErrorKind::TargetNotWritable);
        assert_eq!(err.code(), "target_not_writable");
        assert_eq!(err.exit_code(), 3);
        assert!(err.is_gate_error());
        assert_eq!(transport.calls.fetch_checksums.load(Ordering::SeqCst), 0);
        assert_eq!(transport.calls.download_asset.load(Ordering::SeqCst), 0);
    }

    fn build_test_elf64_x86_64(code: &[u8], trailing: &[u8]) -> Vec<u8> {
        let header_size: usize = 64;
        let phdr_size: usize = 56;
        let code_offset: usize = header_size + phdr_size; // 0x78
        let vaddr: u64 = 0x400_000;
        let entry: u64 = vaddr + code_offset as u64;
        let total_len = code_offset + code.len() + trailing.len();
        let mut buf = vec![0u8; header_size + phdr_size];

        // Elf64_Ehdr
        buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[18..20].copy_from_slice(&0x003eu16.to_le_bytes()); // EM_X86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        buf[24..32].copy_from_slice(&entry.to_le_bytes()); // e_entry
        buf[32..40].copy_from_slice(&(header_size as u64).to_le_bytes()); // e_phoff
        buf[52..54].copy_from_slice(&(header_size as u16).to_le_bytes()); // e_ehsize
        buf[54..56].copy_from_slice(&(phdr_size as u16).to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

        // Elf64_Phdr
        let p = header_size;
        buf[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[p + 4..p + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        buf[p + 8..p + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
        buf[p + 16..p + 24].copy_from_slice(&vaddr.to_le_bytes()); // p_vaddr
        buf[p + 24..p + 32].copy_from_slice(&vaddr.to_le_bytes()); // p_paddr
        buf[p + 32..p + 40].copy_from_slice(&(total_len as u64).to_le_bytes()); // p_filesz
        buf[p + 40..p + 48].copy_from_slice(&(total_len as u64).to_le_bytes()); // p_memsz
        buf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

        buf.extend_from_slice(code);
        buf.extend_from_slice(trailing);
        buf
    }

    fn make_test_elf64_x86_64_binary(stdout_bytes: &[u8], exit_code: u8) -> Vec<u8> {
        // x86_64 machine code (36 bytes):
        //   mov eax, 1               (sys_write)
        //   mov edi, 1               (stdout)
        //   lea rsi, [rip + 19]      (stdout_bytes right after code)
        //   mov edx, msg_len
        //   syscall
        //   mov eax, 60              (sys_exit)
        //   mov edi, exit_code
        //   syscall
        let mut code = Vec::with_capacity(36);
        code.extend_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00]); // mov eax, 1
        code.extend_from_slice(&[0xbf, 0x01, 0x00, 0x00, 0x00]); // mov edi, 1
        code.extend_from_slice(&[0x48, 0x8d, 0x35]); // lea rsi, [rip + disp32]
        code.extend_from_slice(&19i32.to_le_bytes());
        code.push(0xba); // mov edx, imm32
        code.extend_from_slice(&(stdout_bytes.len() as u32).to_le_bytes());
        code.extend_from_slice(&[0x0f, 0x05]); // syscall
        code.extend_from_slice(&[0xb8, 0x3c, 0x00, 0x00, 0x00]); // mov eax, 60
        code.push(0xbf); // mov edi, imm32
        code.extend_from_slice(&u32::from(exit_code).to_le_bytes());
        code.extend_from_slice(&[0x0f, 0x05]); // syscall
        assert_eq!(code.len(), 36);

        build_test_elf64_x86_64(&code, stdout_bytes)
    }

    fn make_test_elf64_hanging_binary() -> Vec<u8> {
        build_test_elf64_x86_64(&[0xeb, 0xfe], &[])
    }

    fn make_test_elf64_stderr_spam_binary() -> Vec<u8> {
        // x86_64 machine code (26 bytes) that writes 4096 bytes to stderr in an infinite loop:
        // loop_start:
        //   mov eax, 1               (sys_write)
        //   mov edi, 2               (stderr)
        //   lea rsi, [rip + 9]       (payload immediately after code)
        //   mov edx, 4096
        //   syscall
        //   jmp loop_start           (-26)
        let payload_len: u32 = 4096;
        let mut code = Vec::with_capacity(26);
        code.extend_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00]); // mov eax, 1
        code.extend_from_slice(&[0xbf, 0x02, 0x00, 0x00, 0x00]); // mov edi, 2
        code.extend_from_slice(&[0x48, 0x8d, 0x35]); // lea rsi, [rip + disp32]
        code.extend_from_slice(&9i32.to_le_bytes());
        code.push(0xba); // mov edx, imm32
        code.extend_from_slice(&payload_len.to_le_bytes());
        code.extend_from_slice(&[0x0f, 0x05]); // syscall
        code.extend_from_slice(&[0xeb, (-26i8) as u8]); // jmp loop_start
        assert_eq!(code.len(), 26);

        let payload = vec![b'E'; payload_len as usize];
        build_test_elf64_x86_64(&code, &payload)
    }

    struct RestoreDirMode {
        path: PathBuf,
        mode: u32,
    }

    impl Drop for RestoreDirMode {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(self.mode));
        }
    }

    fn assert_no_update_temp_files(dir: &Path) {
        for ent in std::fs::read_dir(dir).expect("read_dir") {
            let name = ent.expect("dir entry").file_name();
            let s = name.to_string_lossy();
            assert!(
                !s.starts_with(".len.update.tmp."),
                "stray staged temp file left behind: {s}"
            );
        }
    }

    #[test]
    fn run_update_atomic_install_replaces_target_preserves_old_inode_and_cleans_temp() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("len");
        std::fs::write(&target, b"OLD_BINARY_PAYLOAD").expect("write old");
        let mut old_handle = File::open(&target).expect("open old inode");

        let new_bin = make_test_elf64_x86_64_binary(b"len 2.0.0\n", 0);
        let expected_sha = sha256_hex_slice(&new_bin);
        let transport = MockReleaseTransport::with_valid_release("v2.0.0", new_bin.clone());

        let report = run_update(
            &UpdateOptions {
                current_version: Some(SemVer::new(1, 0, 0)),
                current_exe_override: Some(target.clone()),
                ..Default::default()
            },
            &transport,
        )
        .expect("atomic update succeeds");

        assert_eq!(report.status, UpdateStatus::Updated);
        assert_eq!(report.current_version, SemVer::new(1, 0, 0));
        assert_eq!(report.target_version, SemVer::new(2, 0, 0));
        assert_eq!(report.target_path, target);
        assert_eq!(report.sha256.as_deref(), Some(expected_sha.as_str()));
        assert!(!report.checked_only);
        assert!(report.installed);

        // Old open file handle keeps old inode intact.
        let mut old_read = Vec::new();
        old_handle.read_to_end(&mut old_read).expect("read old");
        assert_eq!(old_read, b"OLD_BINARY_PAYLOAD");

        // New binary is installed, executable (0755), and executes cleanly.
        assert_eq!(std::fs::read(&target).expect("read new"), new_bin);
        let mode = std::fs::metadata(&target)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
        assert_no_update_temp_files(dir.path());

        let out = Command::new(&target)
            .arg("--version")
            .output()
            .expect("exec updated binary");
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), "len 2.0.0\n");
    }

    #[test]
    fn run_update_install_dir_and_force_reinstall_and_downgrade() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bin_1_0_0 = make_test_elf64_x86_64_binary(b"len 1.0.0\n", 0);

        // Install into empty --install-dir with --force when target == current.
        let same_transport = MockReleaseTransport::with_valid_release("v1.0.0", bin_1_0_0.clone());
        let r1 = run_update(
            &UpdateOptions {
                force: true,
                version: Some("1.0.0".to_string()),
                install_dir: Some(dir.path().to_path_buf()),
                current_version: Some(SemVer::new(1, 0, 0)),
                ..Default::default()
            },
            &same_transport,
        )
        .expect("force same version");
        assert_eq!(r1.status, UpdateStatus::Updated);
        assert_eq!(r1.target_path, dir.path().join("len"));
        assert!(dir.path().join("len").exists());
        assert_no_update_temp_files(dir.path());

        // Force downgrade 2.0.0 -> 1.0.0.
        let r2 = run_update(
            &UpdateOptions {
                force: true,
                version: Some("v1.0.0".to_string()),
                install_dir: Some(dir.path().to_path_buf()),
                current_version: Some(SemVer::new(2, 0, 0)),
                ..Default::default()
            },
            &same_transport,
        )
        .expect("force downgrade");
        assert_eq!(r2.status, UpdateStatus::Updated);
        assert_eq!(r2.target_version, SemVer::new(1, 0, 0));
        assert_no_update_temp_files(dir.path());
    }

    #[test]
    fn run_update_verification_failures_preserve_target_and_cleanup_temp() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("len");
        std::fs::write(&target, b"ORIGINAL_LEN").expect("write original");

        let opts = UpdateOptions {
            current_version: Some(SemVer::new(1, 0, 0)),
            current_exe_override: Some(target.clone()),
            ..Default::default()
        };

        // 1. Missing entry in SHA256SUMS -> ChecksumMismatch, skips binary download.
        let missing_entry = MockReleaseTransport {
            latest_tag: Ok("v2.0.0".to_string()),
            checksums: Ok(format!("{}  LAW.md\n", "a".repeat(64))),
            asset_bytes: Ok(vec![1, 2, 3]),
            ..Default::default()
        };
        let err = run_update(&opts, &missing_entry).expect_err("missing entry");
        assert_eq!(err.kind(), UpdateErrorKind::ChecksumMismatch);
        assert_eq!(missing_entry.calls.download_asset.load(Ordering::SeqCst), 0);
        assert_eq!(std::fs::read(&target).unwrap(), b"ORIGINAL_LEN");
        assert_no_update_temp_files(dir.path());

        // 2. Oversized SHA256SUMS -> Transport.
        let oversized_sums = MockReleaseTransport {
            latest_tag: Ok("v2.0.0".to_string()),
            checksums: Ok("a".repeat(MAX_CHECKSUMS_BYTES + 1)),
            ..Default::default()
        };
        assert_eq!(
            run_update(&opts, &oversized_sums)
                .expect_err("oversized checksums")
                .kind(),
            UpdateErrorKind::Transport
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"ORIGINAL_LEN");
        assert_no_update_temp_files(dir.path());

        // 3. SHA-256 mismatch -> ChecksumMismatch.
        let good_bin = make_test_elf64_x86_64_binary(b"len 2.0.0\n", 0);
        let mut wrong_sha = MockReleaseTransport::with_valid_release("v2.0.0", good_bin);
        wrong_sha.asset_bytes = Ok(make_test_elf64_x86_64_binary(b"len 2.0.1\n", 0));
        assert_eq!(
            run_update(&opts, &wrong_sha)
                .expect_err("sha mismatch")
                .kind(),
            UpdateErrorKind::ChecksumMismatch
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"ORIGINAL_LEN");
        assert_no_update_temp_files(dir.path());

        // 4. Non-ELF script with matching SHA-256 -> BinaryVerificationFailed.
        let script = b"#!/bin/sh\necho len 2.0.0\n".to_vec();
        let script_transport = MockReleaseTransport::with_valid_release("v2.0.0", script);
        assert_eq!(
            run_update(&opts, &script_transport)
                .expect_err("non-ELF script")
                .kind(),
            UpdateErrorKind::BinaryVerificationFailed
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"ORIGINAL_LEN");
        assert_no_update_temp_files(dir.path());

        // 5. Wrong-arch ELF (aarch64 0x00b7) with matching SHA-256 -> BinaryVerificationFailed.
        let mut wrong_arch = make_test_elf64_x86_64_binary(b"len 2.0.0\n", 0);
        wrong_arch[18..20].copy_from_slice(&0x00b7u16.to_le_bytes());
        let arch_transport = MockReleaseTransport::with_valid_release("v2.0.0", wrong_arch);
        assert_eq!(
            run_update(&opts, &arch_transport)
                .expect_err("wrong arch")
                .kind(),
            UpdateErrorKind::BinaryVerificationFailed
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"ORIGINAL_LEN");
        assert_no_update_temp_files(dir.path());

        // 6. <staged> --version prints wrong version -> BinaryVerificationFailed.
        let wrong_ver = make_test_elf64_x86_64_binary(b"len 1.9.9\n", 0);
        let wrong_ver_transport = MockReleaseTransport::with_valid_release("v2.0.0", wrong_ver);
        assert_eq!(
            run_update(&opts, &wrong_ver_transport)
                .expect_err("wrong version stdout")
                .kind(),
            UpdateErrorKind::BinaryVerificationFailed
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"ORIGINAL_LEN");
        assert_no_update_temp_files(dir.path());

        // 7. <staged> --version exits non-zero -> BinaryVerificationFailed.
        let nonzero_ver = make_test_elf64_x86_64_binary(b"len 2.0.0\n", 1);
        let nonzero_transport = MockReleaseTransport::with_valid_release("v2.0.0", nonzero_ver);
        assert_eq!(
            run_update(&opts, &nonzero_transport)
                .expect_err("nonzero version exit")
                .kind(),
            UpdateErrorKind::BinaryVerificationFailed
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"ORIGINAL_LEN");
        assert_no_update_temp_files(dir.path());
    }

    #[test]
    fn verify_staged_binary_version_kills_hanging_child_on_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let bin_path = dir.path().join("hang_elf");
        std::fs::write(&bin_path, make_test_elf64_hanging_binary()).expect("write hang elf");
        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");

        let start = Instant::now();
        let err = verify_staged_binary_version(
            &bin_path,
            SemVer::new(2, 0, 0),
            Duration::from_millis(80),
        )
        .expect_err("hanging binary times out");
        let elapsed = start.elapsed();

        assert_eq!(err.kind(), UpdateErrorKind::BinaryVerificationFailed);
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "timeout took too long: {elapsed:?}"
        );

        let cmd = build_staged_version_command(&bin_path);
        assert_eq!(cmd.get_envs().count(), 0);
    }

    fn write_test_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        // Write and chmod the mock executable inside a single-threaded child process so
        // the multithreaded `cargo test` process never holds an O_WRONLY fd to this inode
        // across concurrent forks in sibling tests (which otherwise triggers Linux ETXTBSY).
        let mut child = Command::new("/bin/sh")
            .args(["-c", "cat > \"$1\" && chmod 0755 \"$1\"", "sh"])
            .arg(&path)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sh to write test script");
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(body.as_bytes())
            .expect("write test script stdin");
        let output = child.wait_with_output().expect("wait sh write test script");
        assert!(
            output.status.success(),
            "write_test_script failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        path
    }

    #[test]
    fn curl_transport_derives_repo_from_cargo_pkg_and_scrubs_secrets() {
        let prod = CurlReleaseTransport::new();
        assert_eq!(
            prod.repo_url(),
            env!("CARGO_PKG_REPOSITORY").trim_end_matches('/')
        );
        assert!(prod.repo_url().starts_with("https://"));

        // Ensure LEN_API_KEY and arbitrary env vars are stripped, only allowlist retained.
        let fake_env = [
            (OsString::from("PATH"), OsString::from("/usr/bin")),
            (OsString::from("HOME"), OsString::from("/home/tester")),
            (OsString::from("TMPDIR"), OsString::from("/tmp")),
            (OsString::from("TERM"), OsString::from("xterm-256color")),
            (OsString::from("LANG"), OsString::from("C.UTF-8")),
            (OsString::from("LC_ALL"), OsString::from("C")),
            (OsString::from("LEN_API_KEY"), OsString::from("secret-key")),
            (OsString::from("AWS_SECRET_ACCESS_KEY"), OsString::from("x")),
            (
                OsString::from("HTTP_PROXY"),
                OsString::from("http://1.2.3.4"),
            ),
        ];
        let cleaned = scrubbed_curl_env_from(fake_env);
        let keys: Vec<String> = cleaned
            .iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            keys,
            vec!["PATH", "HOME", "TMPDIR", "TERM", "LANG", "LC_ALL"]
        );

        let cmd = prod
            .build_latest_tag_command()
            .expect("build latest tag cmd");
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args.first().map(String::as_str), Some("-q"));
        assert!(args.contains(&"-fsSLI".to_string()));
        assert!(args.contains(&"--proto".to_string()));
        assert!(args.contains(&"=https".to_string()));
        assert!(args.contains(&"--tlsv1.2".to_string()));
        assert!(args.contains(&"--proto-redir".to_string()));
        assert!(args.contains(&"%{url_effective}".to_string()));
        assert!(args.iter().any(|a| a.ends_with("/releases/latest")));
        assert!(!cmd.get_envs().any(|(k, _)| k == OsStr::new("LEN_API_KEY")));

        let base_cmd = prod
            .build_curl_base(
                CURL_METADATA_MAX_TIME_SECS,
                &["-fsSL"],
                "https://example.invalid/test",
            )
            .expect("build curl base");
        let base_args: Vec<String> = base_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(base_args.first().map(String::as_str), Some("-q"));
        assert_eq!(
            base_args.get(base_args.len() - 2).map(String::as_str),
            Some("--")
        );

        for sub_cmd in [
            prod.build_checksums_command("v1.0.0")
                .expect("build checksums cmd"),
            prod.build_download_command("v1.0.0", "len-v1.0.0-linux-x86_64")
                .expect("build download cmd"),
        ] {
            let sub_args: Vec<String> = sub_cmd
                .get_args()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            assert_eq!(sub_args.first().map(String::as_str), Some("-q"));
            assert_eq!(
                sub_args.get(sub_args.len() - 2).map(String::as_str),
                Some("--")
            );
        }
    }

    #[test]
    fn curl_transport_missing_binary_returns_curl_not_found() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("no_such_curl_binary");
        let transport =
            CurlReleaseTransport::with_curl_and_repo(missing, "https://example.invalid/owner/len");

        let err = transport.resolve_latest_tag().expect_err("missing curl");
        assert_eq!(err.kind(), UpdateErrorKind::CurlNotFound);
        assert_eq!(err.code(), "curl_not_found");
        assert_eq!(err.exit_code(), 1);
    }

    #[test]
    fn curl_transport_enforces_caps_https_and_failure_paths_with_mock_script() {
        let dir = tempfile::tempdir().expect("tempdir");

        // 1. resolve_latest_tag extracts final segment and enforces 4 KiB cap and HTTPS URL.
        let ok_tag_script = write_test_script(
            dir.path(),
            "curl_tag_ok.sh",
            "#!/bin/sh\nprintf 'https://example.invalid/owner/len/releases/tag/v1.4.2\\n'\n",
        );
        let t_ok = CurlReleaseTransport::with_curl_and_repo(
            &ok_tag_script,
            "https://example.invalid/owner/len",
        );
        assert_eq!(t_ok.resolve_latest_tag().expect("resolve tag"), "v1.4.2");

        let http_tag_script = write_test_script(
            dir.path(),
            "curl_tag_http.sh",
            "#!/bin/sh\nprintf 'http://example.invalid/releases/tag/v1.4.2'\n",
        );
        let t_http = CurlReleaseTransport::with_curl_and_repo(
            &http_tag_script,
            "https://example.invalid/owner/len",
        );
        assert_eq!(
            t_http
                .resolve_latest_tag()
                .expect_err("non-https rejected")
                .kind(),
            UpdateErrorKind::Transport
        );

        let big_tag_script = write_test_script(
            dir.path(),
            "curl_tag_big.sh",
            "#!/bin/sh\nprintf 'https://example.invalid/'\ndd if=/dev/zero bs=1 count=4200 2>/dev/null | tr '\\0' 'a'\n",
        );
        let t_big_tag = CurlReleaseTransport::with_curl_and_repo(
            &big_tag_script,
            "https://example.invalid/owner/len",
        );
        assert_eq!(
            t_big_tag
                .resolve_latest_tag()
                .expect_err("oversized url")
                .kind(),
            UpdateErrorKind::Transport
        );

        // 2. fetch_checksums exact cap passes, cap + 1 fails closed, path traversal rejected.
        let exact_sums_script = write_test_script(
            dir.path(),
            "curl_sums_exact.sh",
            "#!/bin/sh\nprintf '%064d' 0\n",
        );
        let t_sums = CurlReleaseTransport::with_curl_and_repo(
            &exact_sums_script,
            "https://example.invalid/owner/len",
        );
        assert_eq!(
            t_sums
                .fetch_checksums("v1.0.0", 64)
                .expect("exact cap passes")
                .len(),
            64
        );
        assert_eq!(
            t_sums
                .fetch_checksums("v1.0.0", 63)
                .expect_err("cap+1 fails")
                .kind(),
            UpdateErrorKind::Transport
        );
        assert_eq!(
            t_sums
                .fetch_checksums("../evil", 64)
                .expect_err("traversal rejected")
                .kind(),
            UpdateErrorKind::Transport
        );

        // 3. download_asset_to_file streams exact cap and kills on cap + 1 with BinaryVerificationFailed.
        let bin_script = write_test_script(
            dir.path(),
            "curl_bin.sh",
            "#!/bin/sh\nprintf '0123456789'\n",
        );
        let t_bin = CurlReleaseTransport::with_curl_and_repo(
            &bin_script,
            "https://example.invalid/owner/len",
        );
        let out_ok = dir.path().join("dl_ok");
        let mut f_ok = File::create(&out_ok).expect("create ok");
        let n = t_bin
            .download_asset_to_file("v1.0.0", "len-v1.0.0-linux-x86_64", &mut f_ok, 10)
            .expect("exact max_bytes succeeds");
        assert_eq!(n, 10);
        assert_eq!(std::fs::read(&out_ok).unwrap(), b"0123456789");

        let out_over = dir.path().join("dl_over");
        let mut f_over = File::create(&out_over).expect("create over");
        let err = t_bin
            .download_asset_to_file("v1.0.0", "len-v1.0.0-linux-x86_64", &mut f_over, 9)
            .expect_err("over max_bytes fails");
        assert_eq!(err.kind(), UpdateErrorKind::BinaryVerificationFailed);
        assert_eq!(err.exit_code(), 3);
    }

    #[test]
    fn curl_and_mock_transports_are_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<CurlReleaseTransport>();
        assert_send_sync::<MockReleaseTransport>();
        assert_send_sync::<UpdateOptions>();
        assert_send_sync::<UpdateReport>();
        assert_send_sync::<UpdateError>();
    }

    #[test]
    fn update_error_kinds_map_exact_codes_and_exit_codes() {
        let cases = [
            (UpdateErrorKind::InvalidVersion, "invalid_version", 2, false),
            (
                UpdateErrorKind::InvalidInstallDir,
                "invalid_install_dir",
                2,
                false,
            ),
            (
                UpdateErrorKind::TargetSymlinkRefused,
                "target_symlink_refused",
                3,
                true,
            ),
            (
                UpdateErrorKind::TargetNotWritable,
                "target_not_writable",
                3,
                true,
            ),
            (
                UpdateErrorKind::DowngradeRefused,
                "downgrade_refused",
                3,
                true,
            ),
            (
                UpdateErrorKind::ChecksumMismatch,
                "checksum_mismatch",
                3,
                true,
            ),
            (
                UpdateErrorKind::BinaryVerificationFailed,
                "binary_verification_failed",
                3,
                true,
            ),
            (
                UpdateErrorKind::UnsupportedPlatform,
                "unsupported_platform",
                1,
                false,
            ),
            (UpdateErrorKind::CurlNotFound, "curl_not_found", 1, false),
            (UpdateErrorKind::Transport, "transport_error", 1, false),
            (UpdateErrorKind::Io, "io_error", 1, false),
        ];
        for (kind, code, exit, gate) in cases {
            let err = UpdateError::new(kind, "msg");
            assert_eq!(err.code(), code);
            assert_eq!(err.exit_code(), exit);
            assert_eq!(err.is_gate_error(), gate);
        }
    }

    #[test]
    fn update_report_serializes_spec_json_fields() {
        let report = UpdateReport {
            status: UpdateStatus::Updated,
            current_version: SemVer::new(1, 0, 0),
            target_version: SemVer::new(1, 1, 0),
            target_path: PathBuf::from("/opt/len/bin/len"),
            sha256: Some("a".repeat(64)),
            checked_only: false,
            installed: true,
        };
        let val = serde_json::to_value(&report).expect("serialize UpdateReport");
        assert_eq!(val["status"], "updated");
        assert_eq!(val["current_version"], "v1.0.0");
        assert_eq!(val["target_version"], "v1.1.0");
        assert_eq!(val["target_path"], "/opt/len/bin/len");
        assert_eq!(val["sha256"], "a".repeat(64));
        assert_eq!(val["checked_only"], false);
        assert_eq!(val["installed"], true);
    }

    #[test]
    fn run_update_refuses_broken_symlink_and_oversized_reported_binary() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let dangling = dir.path().join("len_dangling");
        symlink(dir.path().join("missing_target"), &dangling).expect("dangling symlink");

        let transport = MockReleaseTransport::with_valid_release(
            "v2.0.0",
            make_test_elf64_x86_64_binary(b"len 2.0.0\n", 0),
        );
        let sym_err = run_update(
            &UpdateOptions {
                current_version: Some(SemVer::new(1, 0, 0)),
                current_exe_override: Some(dangling),
                ..Default::default()
            },
            &transport,
        )
        .expect_err("broken symlink refused");
        assert_eq!(sym_err.kind(), UpdateErrorKind::TargetSymlinkRefused);

        struct OverReportingTransport {
            sums: String,
        }
        impl ReleaseTransport for OverReportingTransport {
            fn resolve_latest_tag(&self) -> Result<String, UpdateError> {
                Ok("v2.0.0".to_string())
            }
            fn fetch_checksums(
                &self,
                _tag: &str,
                _max_bytes: usize,
            ) -> Result<String, UpdateError> {
                Ok(self.sums.clone())
            }
            fn download_asset_to_file(
                &self,
                _tag: &str,
                _asset_name: &str,
                _dest: &mut File,
                _max_bytes: u64,
            ) -> Result<u64, UpdateError> {
                Ok(MAX_RELEASE_BINARY_BYTES + 1)
            }
        }

        let target = dir.path().join("len");
        std::fs::write(&target, b"OLD").expect("write old");
        let over_t = OverReportingTransport {
            sums: format!("{}  len-v2.0.0-linux-x86_64\n", "0".repeat(64)),
        };
        let cap_err = run_update(
            &UpdateOptions {
                current_version: Some(SemVer::new(1, 0, 0)),
                current_exe_override: Some(target.clone()),
                ..Default::default()
            },
            &over_t,
        )
        .expect_err("oversized reported binary refused");
        assert_eq!(cap_err.kind(), UpdateErrorKind::BinaryVerificationFailed);
        assert_eq!(std::fs::read(&target).unwrap(), b"OLD");
        assert_no_update_temp_files(dir.path());
    }

    #[test]
    fn curl_transport_handles_errors_invalid_urls_and_kills_infinite_stream() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Non-zero exit with stderr propagated as Transport.
        let fail_script = write_test_script(
            dir.path(),
            "curl_fail.sh",
            "#!/bin/sh\necho 'curl: (22) HTTP 404' >&2\nexit 22\n",
        );
        let t_fail = CurlReleaseTransport::with_curl_and_repo(
            &fail_script,
            "https://example.invalid/owner/len",
        );
        let err = t_fail.resolve_latest_tag().expect_err("404 fails");
        assert_eq!(err.kind(), UpdateErrorKind::Transport);
        assert!(err.to_string().contains("404"));

        // URL without tag path segment fails cleanly.
        let no_seg_script = write_test_script(
            dir.path(),
            "curl_noseg.sh",
            "#!/bin/sh\nprintf 'https://example.invalid'\n",
        );
        let t_noseg = CurlReleaseTransport::with_curl_and_repo(
            &no_seg_script,
            "https://example.invalid/owner/len",
        );
        assert_eq!(
            t_noseg.resolve_latest_tag().expect_err("no seg").kind(),
            UpdateErrorKind::Transport
        );

        // Infinite stream aborted & killed promptly once exceeding max_bytes.
        let inf_script = write_test_script(
            dir.path(),
            "curl_inf.sh",
            "#!/bin/sh\nexec dd if=/dev/zero bs=4096 2>/dev/null\n",
        );
        let t_inf = CurlReleaseTransport::with_curl_and_repo(
            &inf_script,
            "https://example.invalid/owner/len",
        );
        let dest_path = dir.path().join("inf_out");
        let mut dest = File::create(&dest_path).expect("create");
        let start = Instant::now();
        let inf_err = t_inf
            .download_asset_to_file("v1.0.0", "len-v1.0.0-linux-x86_64", &mut dest, 1024)
            .expect_err("infinite stream aborted");
        assert_eq!(inf_err.kind(), UpdateErrorKind::BinaryVerificationFailed);
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(std::fs::metadata(&dest_path).unwrap().len() <= 1024);

        // Path traversal rejected on download_asset_to_file too.
        assert_eq!(
            t_inf
                .download_asset_to_file("v1.0.0", "../etc/passwd", &mut dest, 1024)
                .expect_err("traversal rejected")
                .kind(),
            UpdateErrorKind::Transport
        );
    }

    #[test]
    fn run_update_end_to_end_through_curl_transport_with_mock_curl() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("len");
        std::fs::write(&target, b"OLD_LEN").expect("write old");

        let bin = make_test_elf64_x86_64_binary(b"len 2.1.0\n", 0);
        let bin_path = dir.path().join("release_bin");
        std::fs::write(&bin_path, &bin).expect("write release bin");
        let sums = format!("{}  len-v2.1.0-linux-x86_64\n", sha256_hex_slice(&bin));
        let sums_path = dir.path().join("SHA256SUMS");
        std::fs::write(&sums_path, &sums).expect("write sums");

        let mock_curl = write_test_script(
            dir.path(),
            "mock_curl.sh",
            &format!(
                "#!/bin/sh\n\
                case \"$1\" in\n\
                  -q) ;;\n\
                  *) echo \"first curl arg must be -q, got: $1\" >&2; exit 2 ;;\n\
                esac\n\
                case \"$*\" in\n\
                  *'/releases/latest'*) printf 'https://example.invalid/owner/len/releases/tag/v2.1.0\\n' ;;\n\
                  *'/SHA256SUMS'*) cat '{}' ;;\n\
                  *'/len-v2.1.0-linux-x86_64'*) cat '{}' ;;\n\
                  *) echo \"unexpected args: $*\" >&2; exit 2 ;;\n\
                esac\n",
                sums_path.display(),
                bin_path.display(),
            ),
        );

        let transport = CurlReleaseTransport::with_curl_and_repo(
            mock_curl,
            "https://example.invalid/owner/len",
        );
        let report = run_update(
            &UpdateOptions {
                current_version: Some(SemVer::new(1, 0, 0)),
                current_exe_override: Some(target.clone()),
                ..Default::default()
            },
            &transport,
        )
        .expect("end-to-end curl transport update");

        assert_eq!(report.status, UpdateStatus::Updated);
        assert_eq!(report.target_version, SemVer::new(2, 1, 0));
        assert!(report.installed);
        assert_eq!(std::fs::read(&target).unwrap(), bin);
        assert_no_update_temp_files(dir.path());
    }

    #[test]
    fn run_update_current_exe_refuses_ancestor_symlink_and_dotdot_segments() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let real_sub = dir.path().join("real_sub");
        let nested_bin_dir = real_sub.join("bin");
        std::fs::create_dir_all(&nested_bin_dir).expect("mkdir");
        std::fs::write(nested_bin_dir.join("len"), b"OLD").expect("write old");

        let sym_sub = dir.path().join("sym_sub");
        symlink(&real_sub, &sym_sub).expect("symlink ancestor");
        let target_via_ancestor_symlink = sym_sub.join("bin").join("len");

        let transport = MockReleaseTransport {
            latest_tag: Ok("v2.0.0".to_string()),
            ..Default::default()
        };

        let err = run_update(
            &UpdateOptions {
                current_version: Some(SemVer::new(1, 0, 0)),
                current_exe_override: Some(target_via_ancestor_symlink),
                ..Default::default()
            },
            &transport,
        )
        .expect_err("ancestor symlink in CurrentExe must be refused");
        assert_eq!(err.kind(), UpdateErrorKind::TargetSymlinkRefused);
        assert_eq!(err.exit_code(), 3);
        assert_eq!(transport.calls.fetch_checksums.load(Ordering::SeqCst), 0);
        assert_eq!(transport.calls.download_asset.load(Ordering::SeqCst), 0);

        let dotdot_target = nested_bin_dir.join("..").join("bin").join("len");
        let dotdot_err = run_update(
            &UpdateOptions {
                current_version: Some(SemVer::new(1, 0, 0)),
                current_exe_override: Some(dotdot_target),
                ..Default::default()
            },
            &transport,
        )
        .expect_err("dotdot segment in CurrentExe parent must be refused");
        assert_eq!(dotdot_err.kind(), UpdateErrorKind::InvalidInstallDir);
        assert_eq!(dotdot_err.exit_code(), 2);
    }

    #[test]
    fn run_update_current_exe_refuses_non_sticky_world_writable_parent_but_allows_sticky() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let ww_parent = dir.path().join("ww_parent");
        std::fs::create_dir(&ww_parent).expect("mkdir ww");
        std::fs::set_permissions(&ww_parent, std::fs::Permissions::from_mode(0o777))
            .expect("chmod 0777");
        let target = ww_parent.join("len");
        std::fs::write(&target, b"OLD").expect("write old");

        let transport = MockReleaseTransport::with_valid_release(
            "v2.0.0",
            make_test_elf64_x86_64_binary(b"len 2.0.0\n", 0),
        );

        let err = run_update(
            &UpdateOptions {
                current_version: Some(SemVer::new(1, 0, 0)),
                current_exe_override: Some(target),
                ..Default::default()
            },
            &transport,
        )
        .expect_err("non-sticky world-writable parent must be refused");
        assert_eq!(err.kind(), UpdateErrorKind::TargetSymlinkRefused);
        assert_eq!(err.exit_code(), 3);
        assert_eq!(transport.calls.fetch_checksums.load(Ordering::SeqCst), 0);
        assert_eq!(transport.calls.download_asset.load(Ordering::SeqCst), 0);

        // Non-sticky world-writable ancestor (even with safe 0755 leaf dir) must also be refused.
        let safe_sub = ww_parent.join("sub");
        std::fs::create_dir(&safe_sub).expect("mkdir sub");
        std::fs::set_permissions(&safe_sub, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");
        let nested_target = safe_sub.join("len");
        std::fs::write(&nested_target, b"OLD").expect("write old");
        let ancestor_err = run_update(
            &UpdateOptions {
                current_version: Some(SemVer::new(1, 0, 0)),
                current_exe_override: Some(nested_target),
                ..Default::default()
            },
            &transport,
        )
        .expect_err("non-sticky world-writable ancestor must be refused");
        assert_eq!(ancestor_err.kind(), UpdateErrorKind::TargetSymlinkRefused);
        assert_eq!(ancestor_err.exit_code(), 3);

        std::fs::set_permissions(&ww_parent, std::fs::Permissions::from_mode(0o755))
            .expect("restore perms");

        // A sticky world-writable directory (0o1777, like /tmp) owned by current user/root succeeds.
        let sticky_parent = dir.path().join("sticky_parent");
        std::fs::create_dir(&sticky_parent).expect("mkdir sticky");
        std::fs::set_permissions(&sticky_parent, std::fs::Permissions::from_mode(0o1777))
            .expect("chmod 1777");
        let sticky_target = sticky_parent.join("len");
        std::fs::write(&sticky_target, b"OLD").expect("write old");

        let report = run_update(
            &UpdateOptions {
                current_version: Some(SemVer::new(1, 0, 0)),
                current_exe_override: Some(sticky_target.clone()),
                ..Default::default()
            },
            &transport,
        )
        .expect("sticky world-writable parent allowed");
        assert_eq!(report.status, UpdateStatus::Updated);
        assert!(sticky_target.exists());
    }

    #[test]
    fn verify_staged_identity_rejects_swap_mode_tamper_and_symlink() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let parent_fd = open_verified_dir(dir.path()).expect("open dir");
        let parent_stat = fstat(&parent_fd).expect("fstat dir");
        let euid = geteuid().as_raw();

        let (staged_name, staged_fd) =
            create_staged_temp_file(&parent_fd, dir.path()).expect("create staged");
        fchmod(&staged_fd, Mode::from_bits_truncate(0o755)).expect("fchmod 0755");
        let staged_stat = fstat(&staged_fd).expect("fstat staged");
        drop(staged_fd);

        let staged_path = dir.path().join(&staged_name);
        let exec_fd = verify_staged_before_exec(
            &parent_fd,
            dir.path(),
            &parent_stat,
            &staged_name,
            &staged_stat,
            euid,
        )
        .expect("freshly staged file passes identity verification");
        let exec_stat = fstat(&exec_fd).expect("fstat exec_fd");
        assert_eq!(exec_stat.st_dev, staged_stat.st_dev);
        assert_eq!(exec_stat.st_ino, staged_stat.st_ino);
        let fd_cmd = build_staged_version_command_fd(&exec_fd, &staged_path);
        assert_eq!(
            fd_cmd.get_program(),
            OsStr::new(&format!("/proc/self/fd/{}", exec_fd.as_raw_fd()))
        );
        assert_eq!(fd_cmd.get_envs().count(), 0);
        drop(exec_fd);

        // Tamper mode (0o777 instead of 0o755) -> BinaryVerificationFailed.
        let staged_path = dir.path().join(&staged_name);
        let ro_fd = openat(
            &parent_fd,
            &staged_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("open staged");
        fchmod(&ro_fd, Mode::from_bits_truncate(0o777)).expect("fchmod 0777");
        drop(ro_fd);
        let mode_err = verify_staged_identity(
            &parent_fd,
            &staged_name,
            &staged_stat,
            euid,
            "mode tamper check",
        )
        .expect_err("wrong mode rejected");
        assert_eq!(mode_err.kind(), UpdateErrorKind::BinaryVerificationFailed);

        // Replace staged file with a different inode at mode 0755 -> BinaryVerificationFailed.
        let replacement = dir.path().join("replacement");
        std::fs::write(&replacement, b"swapped").expect("write replacement");
        std::fs::rename(&replacement, &staged_path).expect("swap inode");
        let swapped_fd = openat(
            &parent_fd,
            &staged_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("open swapped");
        fchmod(&swapped_fd, Mode::from_bits_truncate(0o755)).expect("fchmod swapped");
        drop(swapped_fd);
        let ino_err = verify_staged_identity(
            &parent_fd,
            &staged_name,
            &staged_stat,
            euid,
            "inode swap check",
        )
        .expect_err("swapped inode rejected");
        assert_eq!(ino_err.kind(), UpdateErrorKind::BinaryVerificationFailed);

        // Replace staged file with a symlink -> TargetSymlinkRefused.
        std::fs::remove_file(&staged_path).expect("remove swapped");
        symlink(dir.path().join("other"), &staged_path).expect("plant symlink");
        let sym_err = verify_staged_identity(
            &parent_fd,
            &staged_name,
            &staged_stat,
            euid,
            "symlink swap check",
        )
        .expect_err("symlink staged rejected");
        assert_eq!(sym_err.kind(), UpdateErrorKind::TargetSymlinkRefused);
        let sym_exec_err = verify_staged_before_exec(
            &parent_fd,
            dir.path(),
            &parent_stat,
            &staged_name,
            &staged_stat,
            euid,
        )
        .expect_err("symlink staged rejected by openat NOFOLLOW");
        assert_eq!(sym_exec_err.kind(), UpdateErrorKind::TargetSymlinkRefused);
    }

    #[test]
    fn verify_staged_binary_version_times_out_on_continuous_stderr_spam() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let bin_path = dir.path().join("stderr_spam_elf");
        std::fs::write(&bin_path, make_test_elf64_stderr_spam_binary()).expect("write spam elf");
        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");

        let start = Instant::now();
        let err = verify_staged_binary_version(
            &bin_path,
            SemVer::new(2, 0, 0),
            Duration::from_millis(80),
        )
        .expect_err("continuous stderr spam must hit timeout");
        let elapsed = start.elapsed();

        assert_eq!(err.kind(), UpdateErrorKind::BinaryVerificationFailed);
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "timeout bypassed or took too long: {elapsed:?}"
        );
    }

    #[test]
    fn open_verified_dir_and_run_update_succeed_through_execute_only_ancestor() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let ancestor = dir.path().join("exec_only_ancestor");
        let nested_bin = ancestor.join("bin");
        std::fs::create_dir_all(&nested_bin).expect("mkdir nested_bin");
        let target = nested_bin.join("len");
        std::fs::write(&target, b"OLD_BINARY").expect("write old");

        let _restore = RestoreDirMode {
            path: ancestor.clone(),
            mode: 0o700,
        };
        std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o111))
            .expect("chmod 0111");

        let dir_fd = open_verified_dir(&nested_bin)
            .expect("open_verified_dir must traverse 0111 execute-only ancestor");
        fsync(&dir_fd).expect("fsync on final target dir fd must succeed");
        drop(dir_fd);

        let new_bin = make_test_elf64_x86_64_binary(b"len 2.0.0\n", 0);
        let transport = MockReleaseTransport::with_valid_release("v2.0.0", new_bin.clone());
        let report = run_update(
            &UpdateOptions {
                current_version: Some(SemVer::new(1, 0, 0)),
                install_dir: Some(nested_bin.clone()),
                ..Default::default()
            },
            &transport,
        )
        .expect("run_update succeeds through 0111 execute-only ancestor");

        assert_eq!(report.status, UpdateStatus::Updated);
        assert_eq!(report.target_path, target);
        assert_eq!(std::fs::read(&target).expect("read installed"), new_bin);
        assert_no_update_temp_files(&nested_bin);
    }

    #[test]
    fn drain_pipe_nonblock_bounds_reads_per_turn_and_enforces_deadline() {
        struct CountingNonblockReader {
            remaining: usize,
            reads: usize,
        }

        impl Read for CountingNonblockReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.remaining == 0 {
                    return Err(io::Error::new(io::ErrorKind::WouldBlock, "empty"));
                }
                self.remaining -= 1;
                self.reads += 1;
                let n = buf.len().min(64);
                buf[..n].fill(b'x');
                Ok(n)
            }
        }

        let mut chunk = [0u8; 256];
        let mut pipe = Some(CountingNonblockReader {
            remaining: 40,
            reads: 0,
        });
        let mut total_bytes = 0usize;
        let future_deadline = Instant::now() + Duration::from_secs(5);

        drain_pipe_nonblock::<_, (), _>(
            &mut pipe,
            &mut chunk,
            future_deadline,
            "stderr",
            |bytes| {
                total_bytes += bytes.len();
                Ok(())
            },
        )
        .expect("turn yields cleanly after MAX_PIPE_READS_PER_TURN");

        let reader = pipe.as_ref().expect("pipe remains open until EOF");
        assert_eq!(reader.reads, MAX_PIPE_READS_PER_TURN);
        assert_eq!(reader.remaining, 40 - MAX_PIPE_READS_PER_TURN);
        assert_eq!(total_bytes, MAX_PIPE_READS_PER_TURN * 64);

        let expired_deadline = Instant::now() - Duration::from_millis(1);
        let err = drain_pipe_nonblock::<_, (), _>(
            &mut pipe,
            &mut chunk,
            expired_deadline,
            "stderr",
            |_| Ok(()),
        )
        .expect_err("expired deadline inside drain_pipe_nonblock must return TimedOut");
        assert!(matches!(err, SpawnStreamError::TimedOut));
    }
}

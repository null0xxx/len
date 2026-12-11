# Design Specification: `len update` (Explicit Manual Self-Update)

- **Status:** Frozen for Implementation (v1.1.0 / v1.0.x patch-or-minor)
- **Date:** 2026-12-11
- **Authority:** Subordinate to [`LAW.md`](../../../LAW.md) and [`ADR-0002`](../../adr/0002-explicit-manual-update-seam.md); uses [`codebase-design`](https://github.com/mattpocock/skills) deep-module vocabulary.

---

## 1. Architectural Vocabulary (`codebase-design`)

- **Module:** `crates/len/src/update.rs` — one deep module owning release-tag resolution, SemVer comparison, bounded HTTPS transport invocation, `SHA256SUMS` parsing, in-process SHA-256 verification, ELF64 `x86_64` verification, isolated staged `--version` execution, and same-filesystem atomic `renameat` installation.
- **Seam:** `pub trait ReleaseTransport` (plus `env::current_exe()` injection via `UpdateOptions::current_exe_override` / target resolution).
- **Adapters:** `CurlReleaseTransport` (production HTTPS via scrubbed `curl`) and `MockReleaseTransport` (deterministic offline test double).
- **Interface:** A single cohesive entry point (`run_update(&UpdateOptions, &dyn ReleaseTransport) -> Result<UpdateReport, UpdateError>`) plus value types (`UpdateOptions`, `UpdateReport`, `UpdateStatus`, `UpdateError`, `UpdateErrorKind`).
- **Depth / Leverage / Locality:** Callers (`crates/len/src/ui/cli.rs` and tests) cross one narrow seam to get full SemVer, checksum, ELF, staging, and atomic replacement guarantees without duplicating filesystem, hashing, or transport logic.

---

## 2. `LAW.md` Compliance Matrix

| Law Clause | Requirement for `len update` | Enforcement |
|---|---|---|
| **Law I.1 (Zero vendor hardcoding / hidden egress / default TLS)** | Zero new crates; zero TLS linked; origin strictly from `env!("CARGO_PKG_REPOSITORY")`; zero background checks or TUI auto-checks | `CurlReleaseTransport` uses external `curl` `--proto =https --tlsv1.2`; `cargo tree --locked` zero TLS check stays 0 |
| **Law I.1 (No secret leakage)** | Never leak `LEN_API_KEY` or arbitrary host env vars to `curl` or staged verification process | `Command::env_clear()` forwarding only minimal non-secret env (`PATH`, `HOME`, `TMPDIR`, `TERM`, `LANG`, `LC_ALL`, optional proxy env ONLY when explicitly configured in OS if curl requires it, or clean minimal set — never `LEN_API_KEY`) |
| **Law I.3 (Hard caps before allocation)** | Bound checksum download and asset download | `MAX_CHECKSUMS_BYTES = 64 * 1024`; `MAX_RELEASE_BINARY_BYTES = 64 * 1024 * 1024` (abort & kill `curl` if exceeded) |
| **Law II.1 (`len-core` `#![no_std]`)** | Zero changes to `crates/len-core` | All logic lives inside `crates/len` |
| **Law III (Zero dotfiles / `O_NOFOLLOW`)** | Never create `.len/` or `.lenrek/`; refuse symlinked target binaries when replacing directly | `openat2` / `openat(..., O_NOFOLLOW)` + `lstat`/`fstat` checks; stage temp inside target parent dir |
| **Law IV.2–IV.3 (Honest CLI / TTY / JSON / Exit Codes)** | Sanitize untrusted strings on TTY; emit `schema_version: 1` JSON via shared `emit_json_success` / `emit_cli_error`; honor frozen exit codes `0`, `1`, `2`, `3` | Implemented in `crates/len/src/ui/cli.rs` using existing `emit_*` helpers |

---

## 3. CLI Surface & Contracts (`crates/len/src/ui/cli.rs`)

### 3.1 Subcommand Definition

Add `Subcommand::Update(UpdateArgs)` to `enum Subcommand` in `crates/len/src/ui/cli.rs`:

```rust
#[derive(Debug, Clone, Args)]
pub struct UpdateArgs {
    /// Check whether a newer release is available without modifying the binary.
    #[arg(long = "check")]
    pub check: bool,

    /// Target release tag (e.g. v1.0.0 or 1.0.0). Defaults to latest upstream release.
    #[arg(long = "version", value_name = "TAG")]
    pub version: Option<String>,

    /// Reinstall even when the target version matches or is older than current_version.
    #[arg(long = "force")]
    pub force: bool,

    /// Install directory override (absolute path). Defaults to parent directory of current executable.
    #[arg(long = "install-dir", value_name = "DIR")]
    pub install_dir: Option<PathBuf>,
}
```

### 3.2 Dispatch & Execution Rules

- `run_cli` matches `Some(Subcommand::Update(ref args))` alongside `Init` and `Gc` **before** `load_runtime_from_cli(&cli)`.
- Runs `run_update` inside `tokio::task::spawn_blocking` so Tokio runtime threads are never blocked on network or file I/O.
- Rejects `--stream-json` (or matches `OutputFormat::Json` / `OutputFormat::Plain` cleanly — if `format == OutputFormat::StreamJson`, either reject with `EXIT_USAGE` `"unsupported_flag"` `"len update does not support --stream-json"` OR emit single `emit_json_success` line; explicitly **rejecting `--stream-json` with `EXIT_USAGE = 2`** via `emit_cli_error` keeps JSON contracts unambiguous).

### 3.3 Exit Codes (`EXIT_OK = 0`, `EXIT_RUNTIME = 1`, `EXIT_USAGE = 2`, `EXIT_GATE = 3`)

| `UpdateErrorKind` | Error `code` | Exit Code | Cause |
|---|---|---|---|
| `InvalidVersion` | `invalid_version` | `2` (`EXIT_USAGE`) | Malformed `--version` or upstream resolved tag (not strict `v?MAJOR.MINOR.PATCH`) |
| `InvalidInstallDir` | `invalid_install_dir` | `2` (`EXIT_USAGE`) | Empty/relative `--install-dir`, non-directory, or missing parent path |
| `TargetSymlinkRefused` | `target_symlink_refused` | `3` (`EXIT_GATE`) | Target `len` path is a symlink when replacing without `--install-dir` (or `--install-dir` component unsafe) |
| `TargetNotWritable` | `target_not_writable` | `3` (`EXIT_GATE`) | Target install directory is read-only / permission denied (`EACCES`/`EROFS`/`EPERM`) |
| `DowngradeRefused` | `downgrade_refused` | `3` (`EXIT_GATE`) | Target version `< current_version` without `--force` |
| `ChecksumMismatch` | `checksum_mismatch` | `3` (`EXIT_GATE`) | Missing entry in `SHA256SUMS`, malformed entry, or SHA-256 mismatch |
| `BinaryVerificationFailed` | `binary_verification_failed` | `3` (`EXIT_GATE`) | Invalid ELF64 `x86_64` header, oversized binary, or `<staged> --version` mismatch/failure |
| `UnsupportedPlatform` | `unsupported_platform` | `1` (`EXIT_RUNTIME`) | Non-Linux or non-`x86_64` host |
| `CurlNotFound` | `curl_not_found` | `1` (`EXIT_RUNTIME`) | `curl` executable missing on `PATH` |
| `Transport` | `transport_error` | `1` (`EXIT_RUNTIME`) | Network/HTTP/TLS/timeout error resolving tag or downloading assets |
| `Io` | `io_error` | `1` (`EXIT_RUNTIME`) | Unexpected filesystem / OS I/O error |

### 3.4 Output Formats

1. **`--json` Success (emitted via shared `emit_json_success(format, "update", ...)`):**
   Contains standard wrapper fields (`schema_version: 1`, `ok: true`, `exit_code: 0`, `command: "update"`) plus:
   - `"status"`: `"up_to_date"` | `"update_available"` | `"updated"`
   - `"current_version"`: `"v1.0.0"`
   - `"target_version"`: `"v1.0.0"`
   - `"target_path"`: `"/home/user/.local/bin/len"`
   - `"sha256"`: `Option<String>` (`None` on `up_to_date` / `--check` unless checksum fetched, `Some(hex)` when verified/installed)
   - `"checked_only"`: `bool`
   - `"installed"`: `bool`
2. **`--json` Error (emitted via shared `emit_cli_error`):**
   Contains `schema_version: 1`, `ok: false`, `error: { "code": "...", "message": "..." }`, `is_gate_error: (exit == 3)`.
3. **Plain (`stdout` / `stderr`):**
   Every untrusted string (`tag`, `target_path`, `sha256`, transport message) passes through `sanitize_tty_line(..., stdout_is_tty / stderr_is_tty)` when emitting to a TTY.

---

## 4. Deep Module Internals (`crates/len/src/update.rs`)

### 4.1 `ReleaseTransport` Seam

```rust
pub trait ReleaseTransport {
    fn resolve_latest_tag(&self) -> Result<String, UpdateError>;
    fn fetch_checksums(&self, tag: &str, max_bytes: usize) -> Result<String, UpdateError>;
    fn download_asset_to_file(
        &self,
        tag: &str,
        asset_name: &str,
        dest: &mut std::fs::File,
        max_bytes: u64,
    ) -> Result<u64, UpdateError>;
}
```

- **`CurlReleaseTransport`:**
  - Derives base URL strictly from `env!("CARGO_PKG_REPOSITORY")` (trimmed trailing `/`).
  - `resolve_latest_tag`: executes `curl -fsSLI --proto =https --tlsv1.2 --proto-redir =https --connect-timeout 15 --max-time 30 -o /dev/null -w %{url_effective} <repo>/releases/latest` (stdout bounded <= 4 KiB) and extracts the final path segment.
  - `fetch_checksums`: executes `curl -fsSL --proto =https --tlsv1.2 --proto-redir =https --connect-timeout 15 --max-time 30 <repo>/releases/download/<tag>/SHA256SUMS` reading with bounded `take((max_bytes + 1) as u64)`; fails closed if length `> max_bytes`.
  - `download_asset_to_file`: spawns `curl -fsSL --proto =https --tlsv1.2 --proto-redir =https --connect-timeout 15 --max-time 120 <repo>/releases/download/<tag>/<asset_name>` with `Stdio::piped()` stdout; streams chunks directly into `dest` while tracking total bytes and computing `sha2::Sha256` (or computes during streaming), killing and reaping `curl` immediately if `total > max_bytes`.
  - All `curl` invocations use `Command::env_clear()`, passing only safe variables (`PATH`, `HOME`, `TMPDIR`, `TERM`, `LANG`, `LC_ALL`) — **never** `LEN_API_KEY`.
- **`MockReleaseTransport`:**
  - Public offline test **Adapter** (`pub struct MockReleaseTransport`) implementing `ReleaseTransport` so both `crates/len` unit tests and `tests/law_symmetry.rs` integration tests exercise the exact `run_update` seam without network egress.

### 4.2 Pure Verification & Atomic Replacement Pipeline

1. **Platform & SemVer Gate:**
   - Verify `cfg!(target_os = "linux") && cfg!(target_arch = "x86_64")` (parameterized `assert_supported_platform(os, arch)` for unit tests).
   - Parse `CURRENT_VERSION` (`env!("CARGO_PKG_VERSION")`) as `SemVer`.
   - Resolve target version (`opts.version` or `transport.resolve_latest_tag()`), strictly parsed as `SemVer` (`^[v]?(\d+)\.(\d+)\.(\d+)$`, no whitespace/prerelease/path segments) -> canonical `vX.Y.Z`.
2. **Comparison & `--check` Gate:**
   - If `!opts.force && target == current`: return `UpdateReport { status: UpdateStatus::UpToDate, ... }` immediately without downloading the binary.
   - If `!opts.force && target < current`: return `Err(UpdateErrorKind::DowngradeRefused)`.
   - If `opts.check`: return `UpdateReport { status: UpdateStatus::UpdateAvailable, ... }` (`checked_only: true`, `installed: false`) without touching disk!
3. **Target Path & Preflight Writability:**
   - Resolve `target_path`: if `opts.install_dir` is `Some(dir)`, require `dir.is_absolute()`, non-symlinked writable directory, `target = dir.join("len")`; otherwise use `current_exe` after checking `symlink_metadata(&target)` is NOT a symlink (`TargetSymlinkRefused` if symlink).
   - Open `parent_fd` with `rustix::fs::openat` (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`) and check `target` is writable by staging a unique temp file `.len.update.tmp.<pid>.<seq>` via `openat(..., O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, Mode::from_bits_truncate(0o700))`. Map `EACCES`/`EROFS`/`EPERM` cleanly to `UpdateErrorKind::TargetNotWritable`. Protect with a drop guard that unlinks the temp file unless committed.
4. **Download & Triple Verification (`SHA-256` -> `ELF64 x86_64` -> `<staged> --version`):**
   - Fetch `SHA256SUMS` (`<= 64 KiB`), extract strict 64-hex lowercase digest for `len-{target}-linux-x86_64`.
   - Stream download to the staged `File` (`<= 64 MiB`), compute actual `Sha256` digest, verify `actual == expected` (`ChecksumMismatch` on mismatch).
   - Read first 20 bytes (`seek(Start(0))`) and validate ELF64 little-endian `x86_64` header: `[0x7f, b'E', b'L', b'F']`, `e_ident[4] == 2` (`ELFCLASS64`), `e_ident[5] == 1` (`ELFDATA2LSB`), `e_machine == 0x003e` (`EM_X86_64`).
   - `fchmod(&staged_fd, Mode::from_bits_truncate(0o755))` + `fdatasync(&staged_fd)` + drop `File` handle before executing (avoids `ETXTBSY`).
   - Execute `staged_path --version` with `env_clear()`, bounded 5s timeout (poll + kill/reap), asserting exit `0` and `stdout.trim() == format!("len {}", target.bare())` (`BinaryVerificationFailed` otherwise).
5. **Atomic Swap:**
   - Atomically replace via `rustix::fs::renameat(&parent_fd, &staged_name, &parent_fd, "len")` (guarantees same-filesystem atomic replace without breaking a currently-running `len` inode).
   - `fsync(&parent_fd)` (best-effort/error-propagated durability) and disarm RAII cleanup guard.

---

## 5. Three-Ticket Implementation DAG (Disjoint Ownership for Atlas-Weave)

| Node | Owned Files | Scope | Dependencies |
|---|---|---|---|
| **Node 1** | `crates/len/src/update.rs`, `crates/len/src/lib.rs` | Implement `ReleaseTransport` seam, `CurlReleaseTransport`, `MockReleaseTransport`, `SemVer`, `parse_sha256sums`, ELF verification, staged `--version` verification, atomic `renameat` replacement, `run_update`, and thorough unit tests | None |
| **Node 2** | `crates/len/src/ui/cli.rs`, `README.md` | Wire `Subcommand::Update(UpdateArgs)` in `cli.rs` before `load_runtime_from_cli`, emit frozen `schema_version: 1` JSON / TTY-sanitized plain output, enforce exit codes `0/1/2/3`, document `len update` in `README.md`, and add CLI unit tests | Blocked by Node 1 |
| **Node 3** | `tests/law_symmetry.rs` | Add law-symmetry / adversarial integration tests: `len update --help`, `--version` validation (exit `2`), `--check` non-disturbance (`up_to_date` / `update_available`), `--stream-json` rejection (exit `2`), symlink target refusal (exit `3`), non-writable dir refusal (exit `3`), checksum mismatch / ELF mismatch / downgrade refusal (exit `3`), atomic install + `LEN_API_KEY` non-leakage, zero-default-TLS regression guard | Blocked by Node 1, Node 2 |

---

## 6. Verification Bar

Every implementation node and final union must pass all 4 gates in `LAW.md` Law IV.4:
1. `cargo fmt --check`
2. `cargo clippy --locked --workspace --all-targets -- -D warnings`
3. Two consecutive `cargo test --locked --workspace` runs (`0` failures) + zero-default-TLS check (`cargo tree --workspace --locked -e normal --prefix none`) + `len-core` `#![no_std]` untouched
4. `lenrek status --trust-law` -> `EQUILIBRIUM (E=0)` (without creating `.lenrek/`) + `cargo run --locked -p len -- doctor` + `cargo run --locked -p len -- update --check --json` smoke test

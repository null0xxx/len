# ADR-0002: Explicit Manual Self-Update Subcommand Behind a `ReleaseTransport` Seam

- **Status:** Accepted
- **Date:** 2026-12-11

## Context

Users installing prebuilt `len` binaries via `https://lensys.org/install.sh` need a direct, cryptographically verified `len update` command to inspect and apply upstream GitHub Releases. However, `LAW.md` imposes strict constraints that naive self-updaters violate:

1. **Zero Default TLS (`LAW.md` Law I.1):** Default builds must link zero TLS crates (`rustls`, `native-tls`, `openssl`, `tokio-rustls`). `LocalHttpProvider` also unconditionally refuses public routable IP addresses so inference requests can never leak to external hosts.
2. **Zero Background Auto-Updaters (`LAW.md` Law I.1):** Remote telemetry and automatic background update checks are unconditionally forbidden.
3. **`crates/len-core` Purity (`LAW.md` Law II.1):** `len-core` must remain `#![no_std]` + `alloc` with only its four pure dependencies.
4. **Zero Host-Secret Leakage & Crash Atomicity:** Spawning child processes must scrub environment secrets (`LEN_API_KEY`) and never corrupt a running executable in place (`renameat` atomic replacement).

## Decision

1. **Strictly Manual CLI Subcommand (`len update`):**
   - `len update` executes ONLY when explicitly invoked by the user from the CLI. Startup, plain chat, TUI launch, read-only subcommands, and LLM tools never check for updates or invoke `update`.
   - `run_cli` dispatches `Subcommand::Update` alongside `Init` and `Gc` before `RuntimeConfig::load` so broken configs or non-workspace directories never trap users out of upgrading `len`.

2. **One Deep Module Behind a Real 2-Adapter `ReleaseTransport` Seam (`crates/len/src/update.rs`):**
   - `crates/len/src/update.rs` exposes a minimal **Interface**: `run_update(&UpdateOptions, &dyn ReleaseTransport) -> Result<UpdateReport, UpdateError>`.
   - The **Seam** `ReleaseTransport` has two concrete **Adapters**:
     - `CurlReleaseTransport` (production): resolves origin solely from compile-time `env!("CARGO_PKG_REPOSITORY")`, invokes system `curl` via `Command::env_clear()` with a minimal non-secret environment allowlist (never inheriting `LEN_API_KEY`) and `--proto =https --tlsv1.2 --proto-redir =https`, enforcing bounded streaming caps (`64 KiB` `SHA256SUMS`, `64 MiB` release binary).
     - `MockReleaseTransport` (tests): deterministic offline adapter exercising version resolution, checksum rejection, ELF header checks, staged binary verification, downgrade refusal, and atomic replacement without network access.
   - Zero Cargo dependencies are added (`Cargo.lock` retains zero default TLS crates; `sha2` and `rustix` are already workspace dependencies).

3. **Defense-in-Depth Verification & Atomic Install:**
   - Every downloaded binary is verified **in-process** with `sha2::Sha256` against `SHA256SUMS`, checked for an ELF64 `x86_64` header, staged under the **same parent directory** (`openat` `O_CREAT | O_EXCL | O_NOFOLLOW`), marked executable (`fchmod 0755`), `fdatasync`-ed, sanity-checked via `<staged> --version` (under `env_clear()` with bounded timeout), atomically swapped via `renameat`, and `fsync`-ed on the parent directory.
   - `len update` never invokes `sudo` or privilege escalation; non-writable install directories (e.g., system package manager paths) fail closed with exit code `3` (`target_not_writable`), instructing the user to pass `--install-dir` or use their package manager.

## Alternatives Considered

- **Enabling `reqwest/rustls` by default:** Rejected; directly violates `LAW.md` Law I.1 zero-default-TLS and weakens static enforcement that `LocalHttpProvider` never opens public TLS sockets.
- **Spawning `sh -c "curl ... | sh"` from inside `len`:** Rejected; executes unpinned remote shell scripts, breaks `--check` / `--json` contracts, cannot verify SHA-256 / ELF / SemVer deterministically in-process, and prevents offline seam testing.
- **Placing update types in `crates/len-core`:** Rejected; violates `LAW.md` Law II.1 (`len-core` has no filesystem, process, or release semantics).

## Consequences

- **Positive:** Zero new crates in `Cargo.lock`, zero default TLS crates, zero background network activity, full offline testability via `MockReleaseTransport`, crash-atomic `renameat` replacement, and strict adherence to `LAW.md` Laws I–IV.
- **Constraints:** Live HTTPS updates require system `curl` on `PATH` and currently support `Linux` `x86_64` official release artifacts; non-writable system paths require explicit `--install-dir` or package-manager updates.

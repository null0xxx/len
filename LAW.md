# The Four Laws of `len` (Schema v1)

`len` is engineered backwards from formal, unbreakable invariants.
This document sits **above** all implementations (`crates/len-core`, `crates/len`, and the law-symmetry integration tests under `tests/`). Every clause below is mechanically enforced by the Rust type system, Linux kernel primitives, or explicit adversarial tests under `tests/`.

---

## Law I — Local Sovereignty, Zero Hidden Egress & Transparent Wire

1. **Zero Vendor Hardcoding & Zero Hidden Egress:**
   - Source code, tests, CLI help, documentation, and built-in config defaults MUST contain zero hardcoded backend vendor branding, hardcoded model identifiers, or host-specific filesystem paths.
   - `RuntimeConfig::load` is strictly read-only (`#[serde(deny_unknown_fields)]`, `schema_version = 1`). When `$XDG_CONFIG_HOME/len/config.toml` is absent and `--config` / `LEN_CONFIG` is unset, `len` operates from compiled-in generic defaults (`base_url = "http://127.0.0.1:8080/v1"`, `model = None` auto-discovered via `GET /v1/models`, `network_policy = "loopback"`, generic vendor-free `system_prompt`) with zero disk writes.
   - Cloud LLM providers, OAuth, remote telemetry, auto-updaters, embedded JS/Python/WASM/MCP runtimes, and silent prompt auto-discovery (e.g., `.cursorrules` or hidden system reminders) are unconditionally forbidden. File context is strictly explicit (`$XDG_CONFIG_HOME/len/system.md`, `@path`, `--include`).
   - `len` NEVER creates `.len/` inside any user workspace (`.lenrek/` belongs solely to `lenrek`).
   - Every outbound HTTP client enforces `.no_proxy()`, `.redirect(reqwest::redirect::Policy::none())`, `.http1_only()`, `.pool_max_idle_per_host(0)`, `.tcp_nodelay(true)`, and a custom DNS resolver validating `network_policy` on every resolved `SocketAddr`:
     - **`loopback` (default):** permits `127.0.0.0/8`, `::1`, IPv4-mapped `::ffff:127.0.0.0/104`, resolved `localhost` (only when every resolved IP is loopback), or Unix domain sockets (UDS).
     - **`private` (explicit opt-in):** adds RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), RFC6598 (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`) and link-local (`fe80::/10`), and UDS. Public routable IP addresses are unconditionally refused under all policies.
   - Optional `LEN_API_KEY` bearer authentication is refused over non-loopback plaintext HTTP unless `allow_plaintext_auth = true`.
   - Default Cargo builds link zero TLS crates (`rustls`, `native-tls`, `openssl`, and `tokio-rustls` MUST NOT appear in default `Cargo.lock` dependency resolution); the optional `tls` feature is off by default.

2. **Transparent Immutable Prefix:**
   - Every outbound completion request contains ONLY: (a) the user's explicit `$XDG_CONFIG_HOME/len/system.md` / configured `system_prompt`, (b) canonical wire-projected conversation turns, and (c) deterministic, `BTreeMap`-sorted active tool schemas (when tools are enabled).
   - The `[system_prompt + tools]` prefix MUST remain byte-identical for the lifetime of a session: `len` MUST NEVER mutate `system_prompt` or drop `tools` mid-session (including when reaching `max_rounds`).

3. **Hard Memory & Wire Caps (Bounded Before Allocation):**
   - SSE line buffer: `<= 4 MiB` (`4,194,304` bytes)
   - Metadata HTTP responses (`/v1/models`, `/health`, `/props`): `<= 64 KiB` (`65,536` bytes)
   - Non-streaming completion HTTP body: `<= 16 MiB` (`16,777,216` bytes)
   - Streamed completion total bytes: `<= 16 MiB` (`16,777,216` bytes)
   - Tool calls per round: `<= 16`; tool calls per turn: `<= 32`; single tool-call arguments: `<= 1 MiB` (`1,048,576` bytes)
   - Piped stdin: `<= 4 MiB` (`4,194,304` bytes; fail closed unless `--truncate-stdin`; rejects NUL bytes and invalid UTF-8)
   - Config and prompt files: `<= 1 MiB` (`1,048,576` bytes)
   - Composer paste payload: `<= 128 KiB` (`131,072` bytes)

4. **Honest Stream & Usage Semantics:**
   - SSE completion requires an explicit `data: [DONE]` terminator (or a complete verified non-streaming JSON body). Premature TCP EOF without `[DONE]` MUST return `Err(ProviderError::PrematureEof)` and MUST NEVER fabricate `"stop"`.
   - Token usage is strictly `Option<UsageStats>`; missing usage or zero `prompt_tokens` MUST NEVER overwrite token calibration.
   - Tool calls accumulated under `finish_reason == "length"` MUST NEVER be executed.
   - Malformed tool-call JSON arguments MUST be canonicalized cleanly (e.g., `{"_invalid_json": "<truncated>"}`) in wire history.

---

## Law II — `#![no_std]` Sans-I/O Core, Transactional Transcript & KV-Cache Discipline

1. **Compiler-Enforced Purity (`crates/len-core`):**
   - `crates/len-core` MUST declare `#![no_std]`, `#![forbid(unsafe_code)]`, and `extern crate alloc`.
   - `crates/len-core` MUST depend ONLY on four pure `no_std` + `alloc` crates: `serde`, `serde_json`, `unicode-segmentation`, and `unicode-width`.
   - `crates/len-core` has zero access to `std::fs`, `std::net`, `std::process`, `std::env`, `std::time::Instant`, `HashMap`/`HashSet`, `tokio`, `ratatui`, `pulldown-cmark`, `similar`, or `lenrek`.
   - Time enters exclusively as monotonic `now_ms: u64`; all internal maps and sets use deterministic `BTreeMap` and `BTreeSet`.

2. **Single-Source Chronological Transcript & O(1) Rollback:**
   - `turns: Vec<Turn>` (with monotonic `TurnId` and per-turn `rev: u64`) is the sole source of truth for both wire projection and UI rendering.
   - Every assistant `tool_calls` entry pairs 1-to-1 with its `role: "tool"` result in `AssistantRound::tools`.
   - Compaction operates via a non-destructive `ContextWindow` cursor over `turns`.
   - `TurnCheckpoint` restores `ContextWindow` and token calibration in O(1) on Round-1 abort or cancel.
   - Once side-effecting tools execute in rounds 1 through k, aborting round k + 1 MUST NEVER erase completed tool results from history; it appends synthetic `"cancelled"` results for interrupted calls and marks `TurnOutcome::Cancelled`.

3. **KV-Cache Hysteresis & Bounded Agent Loops:**
   - Auto-compaction stays idle below High Watermark (`85%` of `effective_max_context - reserve`) and compacts in one whole-turn batch to Low Watermark (`55%`) — never 1-turn-per-turn prefix thrashing.
   - Tier-2 single-turn emergency compaction stubs oldest completed tool payloads while preserving `tool_call_id` pairings.
   - Reactive HTTP 400 context-overflow recovery executes at most 2 retries per round with strict monotonic reduction, attempting Step-A dynamic `max_tokens` clamping before Step-B batch compaction.
   - `DoomTracker` tracks `(mutation_epoch, canonical_args_hash, consecutive_error_streak, workspace_fingerprint_cycle)` where `mutation_epoch` increments ONLY on successful byte-changing edits, applying 2-strike escalation (Strike 1: diagnostic tool error nudge; Strike 2: clean stop with `TurnOutcome::DoomLoop`).

4. **Operation Generation & Reap-Before-Reuse:**
   - Every asynchronous `CoreEffect` carries a monotonic `OpId(u64)`; `Engine::step` drops any `CoreInput` whose `OpId` is not active.
   - `CoreInput::Cancel` transitions to `EnginePhase::Cancelling { pending_reap }` and refuses new mutating turns until every in-flight subprocess and workspace `OpId` reports `CoreInput::OpReaped`.

---

## Law III — Non-Disturbance & Two-Tier Workspace Reality (`W ⊥ L` & `lenrek`)

1. **Zero-Friction Read Path & `SafeDir` Discipline:**
   - Plain chat and read-only tools NEVER create shadows (`W'`), NEVER execute probes, NEVER create `.lenrek/` or `.len/`, and NEVER mutate live disk.
   - All file tools operate strictly through FD-pinned `lenrek::fs::SafeDir` (`openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`, `O_NONBLOCK`, `fstat` `RegularFile`, `AT_SYMLINK_NOFOLLOW`), eliminating TOCTOU races, symlink escapes, symlink-cycle DoS, and FIFO hangs.

2. **Four Explicit Workspace States:**
   - **`Governed`**: `lenrek.toml` and `.lenrek/HEAD` exist and verify clean (`VerifiedChain`). Enforces full `lenrek` 4-Law compliance (`W ⊥ L`, `WorldStep`/`LawStep`, `Profile::Probe`, lock-time CAS/WAL, independently verifiable `ProofNode` chain, and unitary `/revert`).
   - **`GovernedUninitialized`**: `lenrek.toml` exists and `.lenrek/` is absent. Read-only inspection succeeds; workspace mutations MUST fail closed (exit `3`, instructing the user to run `lenrek init`) — NEVER silently downgrade to `Unmanaged`.
   - **`LiveDiverged`**: `.lenrek/WAL` is corrupt/unrecovered, proof chain is tampered, or live disk diverged from `HEAD`. Read-only inspection succeeds without mutating `.lenrek/`; workspace mutations MUST fail closed until resolved.
   - **`Unmanaged`**: `lenrek.toml` is absent. Zero `.lenrek/` is created; mutations use a disk-backed sparse/cache shadow under `$XDG_CACHE_HOME/len/shadows` (falling back primarily to `$HOME/.cache/len/shadows` when `$XDG_CACHE_HOME` is unset/empty/non-absolute and `$HOME` is set and absolute; when falling back to `/var/tmp`, requiring `mkdtemp` or `openat(..., O_DIRECTORY | O_NOFOLLOW)` + `fstat` ownership (`st_uid == getuid()`) and strict `0700` mode verification, failing closed on mismatch — NEVER `XDG_RUNTIME_DIR` `tmpfs`), external lock/WAL/pre-image CAS under `$XDG_DATA_HOME/len/undo/<ws_id>/` (with `$HOME/.local/share/len/undo/<ws_id>/` primary fallback), `statx(MNT_ID)` `EXDEV`-free atomic apply, and CAS-checked 1-step `/revert`. Documented boundary: `Unmanaged` provides shadow isolation, CAS safety, and atomic undo, **not** an offline cryptographic `ProofNode` chain.

3. **Strictly Per-Invocation Law Authorization Gate:**
   - Startup and read-only commands execute **zero probes** (offline `load_verified_baseline` only).
   - Law Authorization is strictly **per-invocation**: zero persistent workspace trust files on disk; cached in process memory only, keyed by `law_hash`, and invalidated immediately if `lenrek.toml` changes.
   - Before minting `lenrek::kernel::AuthorizedLaw` and running ANY probe, the TUI MUST present a sanitized Law Authorization modal (and headless CLI requires explicit `--trust-law`) showing `law_hash`, every `[[invariant]]` `cmd`, `read_allow`, `rw_allow` (danger-highlighted), and `env_allow`, re-verifying baseline drift after confirmation.
   - In `/amend` (`LawStep`), human confirmation of the full `lenrek.toml` + protected diff MUST occur **strictly before** `authorize_law_amend` and `run_probes`, enforcing `check_law_orthogonality` and P3 un-ignore separation.

4. **Zero Direct LLM Live-Disk Mutation, `W ⊥ L`, Confinement & Execution Modes:**
   - Every write/edit/delete/shell tool runs strictly against an isolated shadow `W'`. Once `W'` is active, ALL read tools read seamlessly through `W'` (unified read-through-shadow view). Lazy `W'` creation checks session `read_set` (`sha256`, `mtime_ns`, `size`, `HEAD`) against `U_1` and fails closed with `stale_file_read` if live disk drifted since read.
   - **Universal Write Deny-List (both tiers):** `.git`, `.git/**`, `.lenrek`, `.lenrek/**`, symlinks, non-regular files, and cross-`root_dev` paths. Additionally in `Governed` `WorldStep`, `lenrek.toml` and all `is_protected(C1, path)` paths (`P(U)`) are strictly immutable (`W ⊥ L`).
   - In-process `write_file` and `edit_file` ALWAYS stage a temporary file and `renameat` (never `O_TRUNC` in-place, preventing hardlink bypasses).
   - **`Profile::Probe` vs `Profile::Actor`:**
     - `Profile::Probe` evaluates workspace `[[invariant]]` commands inside a fresh disposable shadow + `0700` `run_tmp` under Linux namespaces (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWIPC`) and Landlock ABI V3 `FullyEnforced`, honoring `[law].read_allow`, `[law].rw_allow`, and `[law].env_allow` strictly after `AuthorizedLaw`.
     - Untrusted LLM `run_command` executes strictly under `Profile::Actor` (`Profile::ActorHost` is NEVER exposed to LLM tools): full namespace isolation + Landlock ABI V3 `FullyEnforced` + `setsid` + `PR_SET_PDEATHSIG(SIGKILL)` + `PR_SET_NO_NEW_PRIVS`, starting from `env_clear()` with ONLY a minimal non-secret environment allowlist (`PATH`, sandbox-scoped `HOME`/`TMPDIR`, `TERM`, `LANG`/`LC_ALL`, optional RO `CARGO_HOME`, and `CARGO_TARGET_DIR` — NEVER inheriting `LEN_API_KEY` or host secrets into tool execution or stdout, enforced by the law-symmetry integration tests under `tests/`), keeping ONLY `W'` (`w_live`) + `run_tmp` Landlock-RW with `CARGO_TARGET_DIR = <w_live>/target` (zero host `rw_allow`; Actor and Probe NEVER share a writable `CARGO_TARGET_DIR`), optional `actor_read_allow` RO toolchain paths strictly from user `$XDG_CONFIG_HOME/len/config.toml` (never untrusted repo `lenrek.toml`), RO bind-mounted protected paths inside `CLONE_NEWNS`, AND post-command `P(W')` hash verification (immediately restoring from CAS and returning a `W ⊥ L` violation error if touched).
   - **Execution Modes (`read-only | shadow | ask | auto`) & Persistent `W'`:**
     - `W'` is checkpointed per `TurnId` (turn rollback restores `W'` to `TurnId - 1`), persists across turns on probe failure or user deferral (`d`) until `/commit` or `/discard`, stays preserved on turn-end CAS conflict, and resets after commit, `/amend`, or `/revert`.
     - `read-only`: no shadow is created; mutating and execution tools are disabled (`CollapseMode::Never`).
     - `shadow`: mutations run in `W'`, probes run if authorized, live disk is never touched (`CollapseMode::Never`).
     - `ask` (TUI default): gates `run_command` and opens Approval Workspace (`CollapseMode::Ask`); headless CLI fails closed with exit `3` (`approval_required`).
     - `auto`: auto-approves confined `run_command`; in `Unmanaged` auto-applies atomically at turn end (with CAS + XDG undo); in `Governed` maps to `lenrek::kernel::CollapseMode::Auto` (auto-commits strictly when `after.energy < before.energy`; on `0 -> 0`, `lenrek` Law II mandates human `Confirmation::ZeroToZero` — TUI opens Approval Workspace passing `CollapseMode::Ask` + `|| Ok(true)` after approval, while headless CLI fails closed with exit `3` `zero_to_zero_confirmation_required`).

---

## Law IV — Unified Engine, Safe Trampoline, Honest Terminals & Executable Verification

1. **Single-Thread Trampoline & TID-Bound Sandbox Lifecycle:**
   - The `len` crate entrypoint (`fn main() -> ExitCode`, no `#[tokio::main]`) MUST be synchronous.
   - Its first lines MUST inspect `std::env::args_os().nth(1)` for `--internal-lenrek-exec` / `--internal-lenrek-init` **before** Tokio runtime creation, config loading, or `clap` parsing.
   - Sandbox re-exec MUST invoke `/proc/self/exe` (immune to bind-mount eclipse and binary upgrade unlink), pass a 1-byte parent-alive pipe to `exec_init` (closing the PID-1 orphan race), and drive a single `rustix::event::poll` loop inside one `spawn_blocking` TID (preserving `PR_SET_PDEATHSIG`, eliminating pipe deadlock, capping output head 16 KiB + tail 16 KiB, and enabling immediate `Esc` cancellation).

2. **Unified Engine Seam, Terminal Safety & File Permissions:**
   - TUI and Headless CLI drive the exact same `EngineDriver` (`Op` / `Event`).
   - All untrusted text passes through the zero-bypass ECMA-48 output sanitizer module (`VisibleEscape` on diffs/modals/filenames; `StripAnsi`/`SafeSgrOnly` on markdown/tool output; mandatory `\t` expansion and BiDi control stripping; CLI stdout sanitized iff `stdout.is_terminal()`).
   - Read-only subcommands NEVER mutate disk.
   - All `len` XDG directories are created `0700` and files `0600` at `open(2)` with `O_NOFOLLOW`, ignoring empty or non-absolute `XDG_*` environment variables.

3. **Frozen CLI Exit Codes & JSON Contract:**
   - `0`: success
   - `1`: runtime / provider / I/O error
   - `2`: CLI / config / stdin validation error
   - `3`: policy / approval / CAS / probe / context-limit gate
   - `130`: `SIGINT`
   - `141`: `SIGPIPE` (cancels active inference immediately)
   - `143`: `SIGTERM`
   - Under `--json` or `--stream-json`, `stdout` is ALWAYS valid `schema_version: 1` JSON (including on errors).

4. **Executable 4-Gate Verification Bar:**
   Every change is complete only after directly observing all four pass:
   1. `cargo fmt --check`
   2. `cargo clippy --workspace --all-targets -- -D warnings`
   3. `cargo test --workspace` twice consecutively (`0` failures, including the law-symmetry integration tests under `tests/` covering every Law I–IV clause and offline `ProofNode` chain verification of a `len`-committed step), plus `len-core` `#![no_std]` compilation and `Cargo.lock` zero-default-TLS verification
   4. Self-equilibrium (`lenrek status --trust-law` on `lenrek.toml` -> `EQUILIBRIUM (E=0)` without creating `.lenrek/`) + `len doctor` clean pass.

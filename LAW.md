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
   - Tool calls per round: `<= 16` (`MAX_TOOL_CALLS_PER_ROUND`); tool calls per turn: default `32` (`MAX_TOOL_CALLS_PER_TURN`), user-configurable ceiling `MAX_TOOL_CALLS_PER_TURN_CEILING = 128` (`[tools].max_tool_calls_per_turn` in `max_tool_calls_per_round..=128`); agent rounds per turn: default `16`, user-configurable ceiling `MAX_ROUNDS_CEILING = 64` (`[tools].max_rounds` in `1..=64`); single tool-call arguments: `<= 1 MiB` (`1,048,576` bytes)
   - `run_command` execution `timeout_secs`: `1..=1800` seconds, clamped by trusted user `[sandbox].max_command_timeout_secs` (`1..=1800`, default `600`) and defaulting when omitted to `[tools].default_command_timeout_secs` (`1..=sandbox.max_command_timeout_secs`, default `120`)
   - `[provider]` transport timeouts: `connect_timeout_secs` `1..=120` (default `10`), `first_event_timeout_secs` `5..=3600` (default `300`), and `stream_idle_timeout_secs` `5..=3600` (default `90`)
   - `[generation].extra_body` payload caps: `<= 32` top-level keys, nesting depth `<= 4`, and `<= 16 KiB` (`16,384` bytes) serialized JSON; MUST reject reserved keys (`messages`, `tools`, `stream`, `model`), TOML `Datetime` values, and non-finite floats, and MUST skip keys listed in `disabled_fields` when projecting completion payloads
   - `--include <path>` context caps: `<= 1 MiB` (`1,048,576` bytes) per file and `<= 4 MiB` (`4,194,304` bytes) combined across all included files; relative paths open strictly inside `--workspace` via `SafeDir` and absolute paths open strictly via `O_NOFOLLOW | O_NONBLOCK` + `fstat` `RegularFile` + UTF-8/no-NUL validation; formatted with random 16-byte (32-hex) nonce boundaries (`<included_file path="..." boundary="...">...</included_file boundary="...">`, repeating `boundary="..."` in the closing tag so literal `</included_file>` in untrusted content cannot break out, verifying the nonce does not appear in the included content, and sanitizing quotes, `>`, and control characters in the `path` attribute) prepended to the user prompt (preserving the immutable `[system_prompt + tools]` prefix); MUST fail closed with exit `2` on non-prompt subcommands (`health`, `status`, `config`, `doctor`, `sessions`, `revert`, `init`, `gc`, `replay`, `update`) or when launching the TUI without `-p`/`--prompt-file` or piped stdin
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
   - Every write/edit/delete/shell tool runs strictly against an isolated shadow `W'`. The only exception is system access under Law III.5, which this clause does not govern. Once `W'` is active, ALL read tools read seamlessly through `W'` (unified read-through-shadow view). Lazy `W'` creation checks session `read_set` (`sha256`, `mtime_ns`, `size`, `HEAD`) against `U_1` and fails closed with `stale_file_read` if live disk drifted since read.
   - **Universal Write Deny-List (all tiers):** `.git`, `.git/**`, `.lenrek`, `.lenrek/**`, symlinks, non-regular files, and cross-`root_dev` paths. Additionally in `Governed` `WorldStep`, `lenrek.toml` and all `is_protected(C1, path)` paths (`P(U)`) are strictly immutable (`W ⊥ L`).
   - In-process `write_file` and `edit_file` ALWAYS stage a temporary file and `renameat` (never `O_TRUNC` in-place, preventing hardlink bypasses).
   - **`Profile::Probe` vs Three-Tier `ActorSandboxMode` (`crates/len/src/workspace/actor.rs`):**
     - **`Profile::Probe` (full lockdown):** Evaluates workspace `[[invariant]]` commands inside a fresh disposable shadow + `0700` `run_tmp` under Linux namespaces (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWIPC`) and Landlock ABI V3 `FullyEnforced` + `setsid` + `PR_SET_PDEATHSIG(SIGKILL)` + `PR_SET_NO_NEW_PRIVS`, honoring `[law].read_allow`, `[law].rw_allow`, and `[law].env_allow` strictly after `AuthorizedLaw`. `Profile::Probe` unconditionally rejects actor-only flags (`--actor-read`, `--actor-rw`, `--actor-net`, `--ro-bind`, `--ro-live`) and NEVER shares a writable `CARGO_TARGET_DIR` with `run_command`.
     - **Trusted User-Only `[sandbox]` Policy:** `[sandbox]` (`mode`, `read_allow` merged with legacy `actor_read_allow`, `rw_allow`, `env_allow`, `ro_workspace_mounts` default `[".git"]`, `max_command_timeout_secs` default `600` in `1..=1800`) and interactive/CLI overrides (`--actor-sandbox`, `/sandbox`) come **strictly** from trusted user `$XDG_CONFIG_HOME/len/config.toml`, CLI flags, or interactive TUI — **never** from untrusted repo `lenrek.toml`. `[sandbox].read_allow` and `[sandbox].rw_allow` permit only validated absolute or home-tilde paths (lexically validated: rejecting blank entries, relative paths, bare tilde, filesystem root, `.`, `..`, and NUL; resolved `CARGO_HOME` / `RUSTUP_HOME` additionally reject leaf symlinks while permitting symlinked ancestors, and `len doctor` flags leaf symlinks as warnings); `[sandbox].env_allow` permits only valid ASCII POSIX identifiers `[A-Za-z_][A-Za-z0-9_]*` and unconditionally rejects `LEN_API_KEY` and secret-pattern keys; `[sandbox].ro_workspace_mounts` validates relative paths at config load and rejects `.lenrek` (at any depth) and `lenrek.toml`. Escalating `ActorSandboxMode` (`Confined < Networked < Host`) clears in-memory session command approval.
     - **`confined` (default, `Profile::Actor`):** Enforces full Linux namespaces (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWIPC`) + Landlock ABI V3 `FullyEnforced` + `setsid` + `PR_SET_PDEATHSIG(SIGKILL)` + `PR_SET_NO_NEW_PRIVS`, keeping ONLY `W'` (`w_live`) + `run_tmp` Landlock-RW (`CARGO_TARGET_DIR = <w_live>/target`, zero host `rw_allow`), Landlock-RO on OS runtime + validated user `[sandbox].read_allow` (merged with legacy `actor_read_allow`) + `ro_bind_protected` (`P(U)`) + `ro_bind_from_live`, and starting from `env -i` with ONLY a minimal non-secret baseline (`PATH`, sandbox-scoped `HOME`/`TMPDIR` under `run_tmp`, `PWD`, `CARGO_TARGET_DIR`, optional `TERM`/`LANG`/`LC_ALL`), auto-exported `CARGO_HOME`/`RUSTUP_HOME` when covered by `read_allow`, and validated `[sandbox].env_allow` minus the secret deny-list.
     - **`networked` (explicit opt-in, `Profile::Actor`):** Preserves `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC`, Landlock ABI V3 `FullyEnforced`, `setsid`, `PR_SET_PDEATHSIG(SIGKILL)`, `PR_SET_NO_NEW_PRIVS`, and `env -i` synthesis while omitting ONLY `CLONE_NEWNET`, adding OS DNS/name-resolution runtime paths RO in Landlock (hosts, resolv.conf, host.conf, gai.conf, services, protocols, and system resolver directories, skipping absent paths), and adding validated user `[sandbox].rw_allow` (`lenrek::sandbox::SandboxExecConfig::actor_rw_allow`, also checked for `CARGO_HOME`/`RUSTUP_HOME` auto-export) RW in Landlock while unconditionally scrubbing `LEN_API_KEY` and secret deny-list keys.
     - **`host` (explicit opt-in, hardened `Profile::ActorHost`):** Runs under `CLONE_NEWUSER | CLONE_NEWNS` (without `CLONE_NEWNET`, `CLONE_NEWPID`, `CLONE_NEWIPC`, or Landlock) with host filesystem and network accessible, plus nested `CLONE_NEWUSER` (without `CLONE_NEWNS`) when `uid == 0 || euid == 0` to drop `CAP_SYS_ADMIN` over the mount namespace, `mount_bind(W', W)` live-disk eclipse, `ro_bind_protected` (`P(U)`), FD-pinned `ro_bind_from_live`, `setsid`, `PR_SET_PDEATHSIG(SIGKILL)`, `PR_SET_NO_NEW_PRIVS`, and host environment wrapped via `env -u LEN_API_KEY` plus `-u` for every secret deny-list key. *Documented kernel boundary:* because `host` omits `CLONE_NEWPID` and Landlock, a same-UID child command under explicit `host` tier can access the host filesystem and host `/proc` (including same-UID `/proc/<pid>/environ`) — users requiring kernel-enforced filesystem or `/proc` isolation MUST use `confined` (default) or `networked`; additionally, timeout/cancellation sends `SIGKILL` to BOTH the child process group (`kill_process_group`) and the direct child PID (closing the pre-`setsid()` race), while any descendant that explicitly calls `setsid()` to create a new session cannot be atomically kernel-reaped like a PID-1 namespace.
     - **Invariants Enforced Across ALL 3 Tiers:**
       - Live `W` (and `.lenrek/`) is ALWAYS eclipsed inside `CLONE_NEWNS` by `mount_bind(W', W)`.
       - `ro_bind_protected` + post-command `P(W')` hash verification & CAS restoration remain active (returning a `W ⊥ L` violation error if tampered; in `/amend` mode, `W(W')` is verified and CAS-restored instead).
       - Universal write deny-list stays active, and `clean_denied_paths_in_shadow` removes/restores any unauthorized denied-path mutations.
       - At runtime (`resolve_ro_bind_from_live` in `crates/len/src/workspace/actor.rs`), `len` skips `.lenrek` (at any depth), `lenrek.toml`, entries already present in `W'`, and entries overlapping `P(U)` (`lenrek.toml` and `[law].protect` prefixes) before invoking `lenrek`, while lower-level `lenrek::sandbox::SandboxExecConfig::ro_bind_from_live` fails closed with `Err(LenrekError::Invalid)` if passed `.lenrek`, `lenrek.toml`, or any path overlapping `P(U)` directly. Accepted live entries are FD-pinned via `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`) before eclipsing `W`, verified for `(st_dev, st_ino)` identity, remounted `MS_BIND | MS_RDONLY`, and dropped before `execve`; RAII `RoMountStubGuard` (`crates/len/src/workspace/actor.rs`) snapshots absent mountpoints in `W'` beforehand and unlinks ONLY newly created empty RO mount stubs (and newly created empty parent dirs) strictly **before** `clean_denied_paths_in_shadow` executes.
       - `LEN_API_KEY` and the unbreakable secret deny-list are unconditionally scrubbed from child process initial environments across all 3 tiers (`env -i` + `env_allow` filtering on `confined` / `networked`, `env -u` on `host`) and rejected in `[sandbox].env_allow`, preventing environment-variable leakage into child `env`/`printenv` (enforced by `tests/law_symmetry.rs`).
       - `run_command` validates optional workspace-relative `cwd` via `normalize_actor_cwd` and FD-pinned `SafeDir` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`) against `W'`, failing closed on empty, traversal, denied, symlink, cross-device, or non-directory targets.
   - **Execution Modes (`read-only | shadow | ask | auto`) & Persistent `W'`:**
     - `W'` is checkpointed per `TurnId` (turn rollback restores `W'` to `TurnId - 1`), persists across turns on probe failure or user deferral (`d`) until `/commit` or `/discard`, stays preserved on turn-end CAS conflict, and resets after commit, `/amend`, or `/revert`.
     - `read-only`: no shadow is created; mutating, `run_command`, and `check_invariants` tools are disabled (`CollapseMode::Never`).
     - `shadow`: permits file mutations, `run_command`, and (in `Governed`) `check_invariants` inside `W'` without publishing to live `W` (`CollapseMode::Never`).
     - `ask` (TUI default): gates `run_command` and opens Approval Workspace (`CollapseMode::Ask`); headless CLI fails closed with exit `3` (`approval_required`).
     - `auto`: auto-approves `run_command`; in `Unmanaged` auto-applies atomically at turn end (with CAS + XDG undo); in `Governed` maps to `lenrek::kernel::CollapseMode::Auto` (auto-commits strictly when `after.energy < before.energy`; on `0 -> 0`, `lenrek` Law II mandates human `Confirmation::ZeroToZero` — TUI opens Approval Workspace passing `CollapseMode::Ask` + `|| Ok(true)` after approval, while headless CLI fails closed with exit `3` `zero_to_zero_confirmation_required`).

5. **System Access — Explicit Consent Instead of `W'` (`crates/len/src/workspace/system.rs`):**
   - **Selection.** `ActorSandboxMode::System` comes strictly from the trusted user (`[sandbox].mode`, `--actor-sandbox system`, `/sandbox system`), never from a repository. `confined` stays the built-in default. `System` ranks above `Host`, so selecting it clears every session grant.
   - **Never in governed folders.** `len` MUST NOT grant system access at or below a folder that contains `lenrek.toml`, whatever its state. A configured or CLI request there falls back to `networked` and reports the tier in effect. An interactive request is refused. The check repeats before every action, so a folder that becomes governed later is protected at once. The laws, admission rules, proof chain and verifier of `lenrek` are unaffected.
   - **Consent precedes each action.** In `ask`, every command and every file change needs its own approval or a session grant. Grants for commands and for edits are separate, live in memory only and end with the session, the mode or the tier. Approval of a change binds its path and the content hashes of both sides. If the file differs when the answer arrives, `len` MUST ask again, even if the answer also allows later edits. `auto` acts without asking. `read-only` and `shadow` refuse, and headless `ask` fails closed with exit `3`.
   - **Commands** run as `/bin/sh -c` on the live system with the user's `HOME`, network and privileges, without namespaces, Landlock or `PR_SET_NO_NEW_PRIVS`. The secret deny-list is still removed from the child's initial environment. The child leaves the terminal session, so no prompt can reach the interface. Timeout and cancellation kill its process group, and the result says so if part of it survives, as a process of another user can. A background process outlives a command that exits normally, but the command's output closes then, so its own output must be redirected.
   - **File tools** change one live file at a time, keep its permission bits and journal the change before writing. `/revert` undoes the latest change and refuses to overwrite later edits without explicit force. They MUST refuse the universal write deny-list, `lenrek.toml`, symlinks, other filesystems, files of another user, `len`'s own XDG directories and every path in a governed subtree. Revert and recovery refuse governed paths too.
   - *Documented boundary:* an approved command can do whatever the user can, including changing a governed folder, and `/revert` cannot undo it. `lenrek` detects such a change as drift (`LiveDiverged`).
   - Enforced by `tests/system_access.rs`.

6. **Undo Journal Durability (`crates/len/src/workspace/undo.rs`):**
   - The WAL is removed only after the change or its rollback is complete. A failed rollback keeps it.
   - Recovery MUST NOT overwrite content that matches neither side of the interrupted change. It reports the paths, and only an explicit forced `/revert` may replace them.
   - A write that failed without changing anything MUST NOT block later changes.
   - `len` MUST refuse to write undo or proof metadata larger than its readers accept.

---

## Law IV — Unified Engine, Safe Trampoline, Honest Terminals & Executable Verification

1. **Single-Thread Trampoline & TID-Bound Sandbox Lifecycle:**
   - The `len` crate entrypoint (`fn main() -> ExitCode`, no `#[tokio::main]`) MUST be synchronous.
   - Its first lines MUST inspect `std::env::args_os().nth(1)` for `--internal-lenrek-exec` / `--internal-lenrek-init` / `--internal-len-system-exec` **before** Tokio runtime creation, config loading, or `clap` parsing.
   - Sandbox re-exec MUST invoke `/proc/self/exe` (immune to bind-mount eclipse and binary upgrade unlink), pass a 1-byte parent-alive pipe to `exec_init` (closing the PID-1 orphan race), and drive a single `rustix::event::poll` loop inside one `spawn_blocking` TID (preserving `PR_SET_PDEATHSIG`, eliminating pipe deadlock, capping output head 16 KiB + tail 16 KiB, and enabling immediate `Esc` cancellation).

2. **Unified Engine Seam, Terminal Safety & File Permissions:**
   - TUI and Headless CLI drive the exact same `EngineDriver` (`Op` / `Event`).
   - All untrusted text passes through the zero-bypass ECMA-48 output sanitizer module (`VisibleEscape` on diffs/modals/filenames; `StripAnsi`/`SafeSgrOnly` on markdown/tool output; mandatory `\t` expansion and BiDi control stripping; CLI stdout sanitized iff `stdout.is_terminal()`).
   - Read-only subcommands NEVER mutate disk.
   - A held key MUST count as one press at usual keyboard repeat settings (first repeat within 1 s, then at least four per second). A key that grants consent is ignored if it auto-repeats or arrives before the current decision could be read.
   - An interactive start in `/`, the home directory or a parent of it, without an explicit folder or session, MUST explain the situation and let the user choose before a session opens.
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

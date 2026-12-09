# `len` v1.0 — Sovereign Law-Driven Local LLM Terminal & Coding Agent Architecture

**Date:** 2026-12-09  
**Repository:** `https://github.com/null0xxx/len`  
**Status:** Architecture Specification (Authoritative Blueprint for `LAW.md`, `GLOSSARY.md`, `docs/adr/`, and `atlas-weave` Execution)

---

## 1. Intent, Why, and Scope

`len` v0.1 is a flat 6,695-line prototype hardcoded to a single local inference server (`Basalt`, `qwen4-uncensored`, `/var/lib/basalt/config/len/`, 78 hardcoded references), with 3 read-only tools, no persistence, 26 `clippy -D warnings` errors, and multiple security/correctness defects (intra-workspace symlink-cycle DoS, broken 64 KiB pagination in `read_file`, broken rollback after context trim, KV-cache thrashing, `reqwest` 3xx redirect SSRF gap, O(N)-per-token TUI redraws, `?1003h` mouse hover storm).

`len` v1.0 transforms this repository into a **public, open-source, elite-tier local LLM terminal and coding agent** engineered backwards from formal, unbreakable laws (`LAW.md`) — following the same zero-compromise systems discipline as [`lenrek`](https://github.com/null0xxx/lenrek).

### Unique Niche & Value Proposition
Mainstream AI CLIs mutate live workspaces on trust and inject tens of thousands of hidden prompt tokens. `len` combines:
1. **Zero-bloat local sovereignty**: speaks standard OpenAI-compatible HTTP/SSE to *any* local LLM server (llama.cpp, Ollama, vLLM, SGLang, LM Studio, or any custom loopback/private-network local inference server) with zero hardcoded backend branding, zero public-internet egress, zero telemetry, and zero hidden prompt injection.
2. **Proof-carrying workspace reality**: integrates `lenrek` directly so plain chat and read-only inspection stay instant and frictionless, while **every LLM workspace mutation** runs in an isolated shadow `W'`, enforces $W \perp L$ protection, verifies invariants via Linux namespaces + Landlock ABI V3, previews diffs, applies atomically with lock-time CAS/WAL, and supports 1-step `/revert` — producing independently `verify.py`-verifiable `ProofNode` chains in governed repos.
3. **Deterministic `#![no_std]` Sans-I/O core**: all turn state, compaction, protocol parsing, doom-loop detection, and governance transitions live in a pure, OS-free state machine verifiable by deterministic simulation tests in milliseconds.

### Goals
- Complete removal of all `basalt`, `qwen4-uncensored`, and `/var/lib/basalt` branding/hardcoding from `len` source, tests, CLI help, config defaults, and docs (without touching the host's `/var/lib/basalt/` runtime).
- Public OSS readiness: `git clone https://github.com/null0xxx/len && cargo build --release` works cleanly on any Linux host without local sibling paths.
- Full coding-agent capability: surgical file tools, Governed `check_invariants`, confined `run_command`, two-tier workspace safety, durable crash-safe sessions (`--resume`, `--continue`, `--fork`, `/sessions`, `/export`), high-FPS virtualized TUI, and scriptable Unix CLI (`--json`, `--stream-json`, `--mode shadow`, pipe+prompt composition).
- Mechanical enforcement of all four Laws in `LAW.md` via Rust's type system (`#![no_std]`, `#![forbid(unsafe_code)]`, `lenrek` private typestate tokens), Linux kernel primitives (`openat2`, userns/mntns/netns/pidns/ipcns, Landlock ABI V3, `flock`), and a 1-to-1 adversarial test suite (`tests/law_symmetry.rs`).

### Non-Goals & Anti-Goals (Explicitly Forbidden in v1.0)
- **No cloud LLM providers**, OAuth, remote telemetry, auto-updaters, or public-internet egress.
- **No default TLS crate bloat** (`rustls`/`openssl`/`native-tls` excluded from default build; optional `tls` Cargo feature off by default for homelab/Tailscale HTTPS).
- **No MCP runtime**, plugin marketplace, or embedded JS/Python/WASM runtimes.
- **No hidden prompt auto-discovery** (never silently inject `.cursorrules`, `CLAUDE.md`, or hidden third-party system reminders; file context is always explicit via `system.md`, `@path`, or `--include`).
- **No workspace dotfile pollution**: `len` NEVER creates `.len/` inside a user's workspace (`.lenrek/` belongs solely to `lenrek`).
- **No unsandboxed host shell tool** (`ActorHost` is NEVER exposed to LLM `run_command`).
- **No silent downgrade** from a repo containing `lenrek.toml` to Unmanaged mode.
- **No silent breakage of the host's `/var/lib/basalt/` runtime** (only the `len` repository is de-branded; host runtime models/servers remain untouched).

### User-Confirmed Architectural Decisions
1. **Network Policy (Decision 1A):** Default `network_policy = "loopback"` (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`, resolved `localhost`, UDS) + explicit opt-in `"private"` (RFC1918, RFC6598/Tailscale, IPv6 ULA/link-local, UDS; public routable IPs unconditionally blocked) + optional local `LEN_API_KEY` (refused over non-loopback plaintext HTTP unless `allow_plaintext_auth = true`).
2. **Agent Command Execution (Decision 2A):** Ship surgical file tools + Governed `check_invariants` (`Profile::Probe`) **plus** confined `run_command` (`Profile::Actor`, gated by approval in `ask` mode, disabled in `read-only`, keeping `W'` + `run_tmp` Landlock-RW with `CARGO_TARGET_DIR = <w_live>/target` and zero host `rw_allow`, RO bind-mounted protected paths in `CLONE_NEWNS`, optional `actor_read_allow` strictly from user `config.toml`, and post-command `P(W')` hash verification & CAS restore).

---

## 2. Approaches Considered & Architectural Decision

| Approach | Summary | Why Kept / Rejected |
|---|---|---|
| **6-Crate Workspace (`len-core`, `len-provider`, `len-workspace`, `len-store`, `len-tui`, `len-cli`)** | Split every subsystem into its own Cargo crate. | **Rejected (fails `codebase-design` Deletion Test):** With a single binary, `len-store` and `len-tui` become shallow pass-through crates with cross-crate orphan-rule and trait-boxing boilerplate. |
| **External `lenrek` Helper Binary (IPC)** | Keep `len` decoupled via JSON-over-stdio calls to a separate `lenrek` executable. | **Rejected:** Two-binary `$PATH`/version lockstep hazard, serialization boundary loses compile-time safety of `lenrek`'s private typestate tokens (`AuthorizedLaw`, `VerifiedBaseline`, `AdmittedStep`), and duplicates FS/diff primitives. |
| **Single-Crate Rewrite (`src/lib.rs`)** | One crate with module conventions for pure core. | **Rejected:** Purity becomes an honor-system convention rather than a compiler proof; easy for future changes to leak `std::fs`/`tokio`/`Instant` into core. |
| **Fork/Copy `lenrek` Source into `len`** | Vendor `lenrek` modules inside `len`. | **Rejected:** Breaks `lenrek`'s zero-monopoly lockstep across `LAW.md`, `verify.py`, `toml 0.8`, and 10,698 lines of red-team tests. |
| **Selected: 2-Crate Workspace (`crates/len-core` + `crates/len`) + Pinned Upstream `lenrek` (`v0.4.0`)** | `crates/len-core` (`#![no_std]` + `alloc` Sans-I/O engine) + `crates/len` (single native binary with 5 deep modules: `engine`, `provider`, `workspace`, `store`, `ui`) + pinned-rev upstream `lenrek` crate. | **Selected:** Compile-time proof of pure core (`#![no_std]`), zero shallow crates, 5 deep modules across real 2+-adapter seams, direct compile-time typestate safety with `lenrek` & 100% `verify.py` parity, single native binary. |

> **Strict `#![no_std]` Dependency Boundary:** `crates/len-core` depends **ONLY** on 4 pure `no_std`+`alloc` crates (`serde`, `serde_json`, `unicode-segmentation`, `unicode-width`) so it never pulls `std` transitively. `pulldown-cmark` (`default-features = false`) and `similar` live strictly inside `crates/len/src/ui/tui/` (for full GFM rendering and off-thread `-U3` diff generation), leaving `len-core` 100% `#![no_std]`.

---

## 3. The Four Laws of `len` (Normative Specification for `LAW.md`)

`LAW.md` sits **above** all code. Every clause below is mechanically enforced by the compiler, the Linux kernel, or an explicit test in `tests/law_symmetry.rs`.

### Law I — Local Sovereignty, Zero Hidden Egress & Transparent Wire
1. **No Hidden Egress:** Outbound HTTP uses `.no_proxy()`, `.redirect(reqwest::redirect::Policy::none())`, `.http1_only()`, `.pool_max_idle_per_host(0)`, `.tcp_nodelay(true)`, and a custom DNS resolver enforcing `network_policy` on every resolved `SocketAddr`:
   - `loopback` (default): `127.0.0.0/8`, `::1`, IPv4-mapped `::ffff:127.0.0.0/104`, resolved `localhost` (only if resolved IP is loopback), or UDS.
   - `private` (explicit opt-in): adds RFC1918 (`10/8`, `172.16/12`, `192.168/16`), RFC6598/Tailscale (`100.64/10`), IPv6 ULA (`fc00::/7`) & link-local (`fe80::/10`), and UDS. Public routable IPs are unconditionally refused.
   - Default Cargo build links zero TLS crates (verified against `Cargo.lock`); optional `tls` feature is off by default. Zero telemetry, zero update checks, zero hardcoded vendor strings.
2. **Transparent Immutable Prefix:** Every outbound completion request contains ONLY: (a) the user's explicit `system.md` prompt, (b) canonical wire-projected conversation turns, and (c) deterministic, sorted active tool schemas (when tools are enabled). `[system_prompt + tools]` is byte-identical for the lifetime of a session (never mutate system prompt or drop `tools` mid-session, including on `max_rounds`).
3. **Hard Memory & Wire Caps:** Every external input is bounded before allocation: SSE line buffer `<= 4 MiB`, metadata HTTP body `<= 64 KiB`, non-streaming completion `<= 16 MiB`, streamed completion total `<= 16 MiB`, tool calls per round `<= 16` / per turn `<= 32`, tool args `<= 1 MiB`, piped stdin `<= 4 MiB` (fail closed), config/prompt files `<= 1 MiB`, paste `<= 128 KiB`.
4. **Honest Stream & Usage Semantics:** SSE completion requires explicit `data: [DONE]` (or verified non-streaming JSON); premature TCP close without terminator is `Err(ProviderError::PrematureEof)`, never fabricated `"stop"`. Usage is `Option<UsageStats>` — missing or zero `prompt_tokens` NEVER overwrites token calibration. Tool calls accumulated under `finish_reason == "length"` are NEVER executed.

### Law II — `#![no_std]` Sans-I/O Core, Transactional Transcript & KV-Cache Discipline
1. **Compiler-Enforced Purity:** `crates/len-core` declares `#![no_std]`, `#![forbid(unsafe_code)]`, and `extern crate alloc`. It depends ONLY on `no_std`+`alloc` pure crates (`serde`, `serde_json`, `unicode-segmentation`, `unicode-width`). It has zero access to `std::fs`, `std::net`, `std::process`, `std::env`, `std::time::Instant`, `HashMap`/`HashSet`, `tokio`, `ratatui`, `pulldown-cmark`, `similar`, or `lenrek`. Time enters exclusively as monotonic `now_ms: u64`; all maps/sets are `BTreeMap`/`BTreeSet`.
2. **Single-Source Chronological Transcript & O(1) Rollback:** `turns: Vec<Turn>` (with monotonic `TurnId` and per-turn `rev: u64`) is the sole source of truth for both wire projection and UI rendering. Every assistant `tool_calls` entry pairs 1-to-1 with its `role: "tool"` result in `AssistantRound::tools`. Compaction is a non-destructive `ContextWindow` cursor over `turns`; `TurnCheckpoint` restores `ContextWindow` and calibration in O(1) on Round-1 abort/cancel. Once side-effecting tools have executed in rounds `1..k`, aborting round `k+1` NEVER erases completed tool results from history (it appends synthetic `"cancelled"` results for interrupted calls and marks `TurnOutcome::Cancelled`).
3. **KV-Cache Hysteresis & Bounded Agent Loops:** Auto-compaction stays idle below High Watermark (`85%` of `effective_max_context - reserve`) and compacts in one batch to Low Watermark (`55%`) — never 1-turn-per-turn prefix thrashing. Tier-2 single-turn emergency compaction stubs oldest completed tool payloads while preserving `tool_call_id`s. Reactive HTTP 400 overflow recovery runs at most 2 retries per round with strict monotonic reduction, attempting Step-A dynamic `max_tokens` clamping before Step-B compaction. Doom-loop detection uses `(mutation_epoch, canonical_args_hash, consecutive_error_streak, workspace_fingerprint_cycle)` with 2-strike escalation (nudge -> clean stop).
4. **Operation Generation & Reap-Before-Reuse:** Every async `CoreEffect` carries a monotonic `OpId(u64)`; `Engine::step` drops any `CoreInput` whose `OpId` is not active. `CoreInput::Cancel` transitions to `EnginePhase::Cancelling { pending_reap }` and refuses new mutating turns until all in-flight subprocess/workspace `OpId`s report `CoreInput::OpReaped`.

### Law III — Non-Disturbance & Two-Tier Workspace Reality (`W ⊥ L` & `lenrek`)
1. **Zero-Friction Read Path:** Plain chat and read-only tools NEVER create shadows, NEVER run probes, NEVER create `.lenrek/` or `.len/`, and NEVER mutate live disk. All file tools operate strictly through FD-pinned `lenrek::fs::SafeDir` (`openat2` `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`, `O_NONBLOCK`, `fstat` `RegularFile`, `AT_SYMLINK_NOFOLLOW`), closing TOCTOU, symlink escape, symlink-cycle DoS, and FIFO hangs.
2. **Four Explicit Workspace States:**
   - **`Governed`** (`lenrek.toml` + `.lenrek/HEAD` present, verified clean): full `lenrek` 4-Law compliance (`W ⊥ L`, `WorldStep`/`LawStep`, `Probe`, `WAL`/`CAS`, `verify.py`-verifiable `ProofNode` chain, unitary `/revert`).
   - **`GovernedUninitialized`** (`lenrek.toml` present, `.lenrek/` absent): read-only allowed; writes **fail closed** (exit `3`, instructing user to run `lenrek init`) — NEVER silently downgrade to Unmanaged.
   - **`LiveDiverged`** (corrupt/unrecovered `.lenrek/WAL` or tampered chain): read-only allowed without mutating `.lenrek/`; writes fail closed until resolved.
   - **`Unmanaged`** (`lenrek.toml` absent): zero `.lenrek/` created; disk-backed sparse/cache shadow `$XDG_CACHE_HOME/len/shadows` (NEVER `XDG_RUNTIME_DIR` `tmpfs`!), external lock/WAL/pre-image CAS in `$XDG_DATA_HOME/len/undo/<ws_id>/`, `statx(MNT_ID)` `EXDEV`-free atomic apply, and CAS-checked 1-step `/revert`.
   - *Documented boundary:* Unmanaged mode provides shadow isolation, CAS safety, and atomic undo, **not** an offline cryptographic `verify.py` proof chain.
3. **Untrusted Repo Probe Authorization Gate (Strictly Per-Invocation):** Startup and read-only commands execute **zero probes** (offline `load_verified_baseline` only). Law Authorization is strictly **per-invocation** (no persistent workspace trust file on disk; cached in memory for the current process keyed by `law_hash`, invalidated immediately if `lenrek.toml` changes). Before minting `lenrek::kernel::AuthorizedLaw` and running ANY probe, TUI MUST present a sanitized Law Authorization modal (and headless CLI requires explicit `--trust-law`) showing `law_hash`, every `[[invariant]]` `cmd`, `read_allow`, `rw_allow` (danger-highlighted), and `env_allow`, re-verifying baseline drift after confirmation. In `/amend` (`LawStep`), human confirmation of the full `lenrek.toml` + protected diff MUST occur **strictly before** `authorize_law_amend` and `run_probes`.
4. **Zero Direct LLM Live-Disk Mutation & `W ⊥ L` Enforcement:**
   - Every write/edit/delete/shell tool runs against an isolated shadow `W'`. Once `W'` activates, ALL read tools read seamlessly through `W'` (unified read-through-shadow view). Lazy `W'` creation checks the session `read_set` (`sha256`, `mtime_ns`, `size`, `HEAD`) against `U_1` and fails closed with `stale_file_read` if live disk drifted since read.
   - **Universal Write Deny-List (both tiers):** `.git`, `.git/**`, `.lenrek`, `.lenrek/**`, symlinks, non-regular files, cross-`root_dev` paths.
   - In-process `write_file`/`edit_file` ALWAYS write temp + `renameat` (never `O_TRUNC` in-place, preventing hardlink bypasses).
   - Untrusted `run_command` runs in `lenrek` `Profile::Actor` (`NEWUSER|NEWNS|NEWNET|NEWPID|NEWIPC` + Landlock ABI V3 `FullyEnforced` + `setsid` + `PR_SET_PDEATHSIG(SIGKILL)`), keeping `W'` (`w_live`) + `run_tmp` Landlock-RW with `CARGO_TARGET_DIR = <w_live>/target` (zero host `rw_allow`), optional RO toolchain paths (`actor_read_allow`) read strictly from the user's own `config.toml` (never untrusted repo `lenrek.toml`), protected paths RO bind-mounted in `CLONE_NEWNS`, AND `P(W')` re-hashed after every command (immediately restoring from CAS and returning a `W ⊥ L` violation error if touched). Actor and Probe NEVER share a writable `CARGO_TARGET_DIR`.
   - **Persistent Multi-Turn `W'` & Strict `Mode -> CollapseMode` Mapping:** Shadows are checkpointed per `TurnId` (turn rollback restores `W'` to `TurnId - 1`), persist across turns when probes fail (e.g., `E: 0 -> 10` mid-refactor) or the user defers (`d`) until explicit `/commit` or `/discard`, stay preserved on turn-end CAS conflict (never losing user's work), and reset immediately after commit, `/amend`, or `/revert`. Under `--mode auto`: `Unmanaged` auto-applies atomically at turn end (with CAS + XDG undo); `Governed` maps to `lenrek::kernel::CollapseMode::Auto` (auto-commits strictly when `after.energy < before.energy`; on `0 -> 0`, `lenrek` Law II mandates human `Confirmation::ZeroToZero` — TUI opens Approval Workspace passing `CollapseMode::Ask` + `|| Ok(true)` after approval, while headless CLI fails closed with exit `3` `zero_to_zero_confirmation_required`). Under `--mode shadow`, `CollapseMode::Never` runs probes if authorized without touching live disk; under `--mode read-only`, no shadow is created.

### Law IV — Unified Engine, Safe Trampoline, Honest Terminals & Executable Verification
1. **Single-Thread Trampoline & TID-Bound Sandbox Lifecycle:** `crates/len/src/main.rs` is a synchronous `fn main() -> ExitCode` (no `#[tokio::main]`). Its first lines inspect `std::env::args_os().nth(1)` for `--internal-lenrek-exec` / `--internal-lenrek-init` **before** Tokio runtime creation, config loading, or `clap` parsing. Sandbox re-exec uses `/proc/self/exe` (immune to binary upgrade unlink), a 1-byte parent-alive pipe in `exec_init` (closing PID-1 orphan race), and a single `rustix::event::poll` loop inside one `spawn_blocking` TID (preserving `PR_SET_PDEATHSIG`, eliminating pipe deadlock, capping output, and supporting instant `Esc` cancellation).
2. **Unified Engine Seam & Terminal Safety:** TUI and Headless CLI drive the exact same `EngineDriver` (`Op` / `Event`). All untrusted text passes through zero-bypass ECMA-48 `sanitize.rs` (`VisibleEscape` on diffs/modals/filenames; `StripAnsi`/`SafeSgrOnly` on markdown/tool output; mandatory `\t` expansion and BiDi stripping; CLI stdout sanitized iff `stdout.is_terminal()`). Read-only subcommands NEVER mutate disk. All `len` directories are `0700`, files `0600` at `open(2)` with `O_NOFOLLOW`.
3. **Frozen CLI Exit Codes & JSON Contract:** `0` ok, `1` runtime/provider/I/O error, `2` CLI/config/stdin error, `3` policy/approval/CAS/probe/context-limit gate, `130` `SIGINT`, `141` `SIGPIPE` (cancels active inference immediately), `143` `SIGTERM`. Under `--json` or `--stream-json`, stdout is ALWAYS valid `schema_version: 1` JSON (even on errors).
4. **Executable Self-Verification Bar:** Every change passes:
   1. `cargo fmt --check`
   2. `cargo clippy --workspace --all-targets -- -D warnings`
   3. `cargo test --workspace` twice consecutively (`0` failures, including `tests/law_symmetry.rs` covering every Law I–IV clause and external `lenrek/verify.py` verification of a `len`-committed `ProofNode`)
   4. `len` self-equilibrium (`lenrek status --trust-law` on `len/lenrek.toml` -> `EQUILIBRIUM (E=0)` without creating `.lenrek/`) + `len doctor` clean pass.

---

## 4. Deep-Module Architecture & Exact Crate Layout (`codebase-design`)

```text
len/
├── Cargo.toml                         # Workspace root (members = ["crates/len-core", "crates/len"])
├── LAW.md                             # Authoritative 4 Laws (above all code)
├── AGENTS.md                          # Constitution, gotchas, 4-gate verification bar, skills pointers
├── GLOSSARY.md                        # Canonical domain vocabulary (lazily maintained)
├── lenrek.toml                        # Self-governing invariants (protect = ["LAW.md", "tests"])
├── .github/workflows/ci.yml           # 4-gate CI (fmt, clippy, 2x test, self-equilibrium + no_std check)
├── docs/
│   ├── adr/                           # Architecture Decision Records (0001+ for hard-to-reverse choices)
│   ├── agents/                        # issue-tracker.md, triage-labels.md, domain.md, release.md
│   └── superpowers/specs/             # This specification & atlas-weave prompts
├── crates/
│   ├── len-core/                      # [Crate 1] #![no_std] + alloc, #![forbid(unsafe_code)], Sans-I/O
│   │   ├── Cargo.toml                 # ONLY: serde, serde_json, unicode-segmentation, unicode-width
│   │   └── src/
│   │       ├── lib.rs                 # Public surface re-exports
│   │       ├── ids.rs                 # TurnId, OpId, ShadowId, ProposalId, ConfirmId
│   │       ├── policy.rs              # CorePolicy, ExecutionMode, NetworkPolicy, ReasoningHistoryPolicy
│   │       ├── transcript.rs          # Turn, AssistantRound, ToolInvocation, TurnOutcome, ContextWindow, TurnCheckpoint
│   │       ├── engine.rs              # Engine::step(now_ms, CoreInput) -> Vec<CoreEffect>, EnginePhase, DoomTracker
│   │       ├── protocol.rs            # SseLineDecoder (capped), StreamAccumulator, <think> latch, 400 classifier, wire projection
│   │       ├── tools.rs               # Typed tool schemas (deterministic BTreeMap order), arg canonicalizer, permission policy
│   │       ├── patch.rs               # Pure CRLF-preserving multi-hunk edit_file matcher & line-end validator
│   │       └── composer.rs            # Pure grapheme Composer, sanitized splice paste, undo/redo snapshots
│   └── len/                           # [Crate 2] Single native binary + 5 deep modules, #![forbid(unsafe_code)]
│       ├── Cargo.toml                 # toml = "0.8", pinned-rev lenrek (linux), reqwest (no-tls default), tokio, ratatui, crossterm, clap, pulldown-cmark, similar, rusqlite (cache), crc32fast, ulid
│       └── src/
│           ├── main.rs                # Sync fn main(): trampoline -> runtime -> cli dispatch
│           ├── lib.rs                 # Exposes modules for integration & law_symmetry tests
│           ├── config.rs              # Read-only XDG config resolution, deny_unknown_fields, AppConfig -> CorePolicy projection
│           ├── engine/                # [Module 1] Thin Tokio EngineDriver: executes CoreEffects, OpId routing, unified CancellationToken
│           ├── provider/              # [Module 2] Seam: LlmTransport (LocalHttpProvider | ReplayMockProvider)
│           ├── workspace/             # [Module 3] Seam: Workspace (GovernedWorkspace(lenrek) | UnmanagedWorkspace | InMemoryWorkspace)
│           │   ├── mod.rs             # Trait, state detector (4 states), read_set, unified read-through-shadow
│           │   ├── governed.rs        # 2-phase opaque lenrek bridge, Law Authorization, /amend, /revert, P(W') enforcement
│           │   ├── unmanaged.rs       # Disk-backed sparse/cache shadow, XDG undo WAL/CAS, statx(MNT_ID) EXDEV-free apply
│           │   └── tools.rs           # SafeDir-backed list_dir, read_file (streaming pagination), glob, grep, write_file, edit_file, delete_file, shadow_diff, check_invariants, run_command
│           ├── store/                 # [Module 4] Seam: SessionStore (XdgJsonlStore | EphemeralStore)
│           │   ├── mod.rs             # XDG 0700/0600 helpers, CACHEDIR.TAG, flock sidecar lock
│           │   ├── jsonl.rs           # Framed DAG JSONL (CRC32C, seq, parent_id, fdatasync+dir fsync, torn-tail recovery, --fork)
│           │   ├── index.rs           # Disposable SQLite FTS5 cache ($XDG_CACHE_HOME/len/sessions.sqlite), incremental stat rebuild
│           │   ├── gc.rs              # Lock-safe bounded GC (undo 512 MiB / 14d / 20 turns, 10-min grace window, cache 4 GiB)
│           │   └── flight.rs          # Flight Recorder (--log-file, diagnostic|replay, pre-disk secret redaction, 50 MiB rotation)
│           └── ui/                    # [Module 5] Seam: Frontend (TUI | Headless CLI/Oneshot)
│               ├── cli.rs             # Clap CLI (zero top-level positional_prompt!), subcommands, frozen exit codes
│               ├── oneshot.rs         # Pipe+prompt (4 MiB cap, nonce boundary), SIGPIPE cancel, versioned --json / --stream-json, --mode shadow
│               └── tui/               # terminal.rs, sanitize.rs, theme.rs, highlight.rs, markdown.rs, transcript.rs, approval.rs, mod.rs
└── tests/
    └── law_symmetry.rs                # 1-to-1 adversarial tests for Laws I–IV + external verify.py check
```

### Real Seam Verification (Two-Adapters Rule)
Every external seam has 2+ real adapters:
1. **`LlmTransport`**: `LocalHttpProvider` (production HTTP/SSE) | `ReplayMockProvider` (tests & `len replay`).
2. **`Workspace`**: `GovernedWorkspace` (`lenrek`) | `UnmanagedWorkspace` (sparse/XDG CAS) | `InMemoryWorkspace` (tests).
3. **`SessionStore`**: `XdgJsonlStore` (production) | `EphemeralStore` (oneshot `--ephemeral` & tests).
4. **`Frontend`**: `TuiFrontend` (Ratatui) | `HeadlessFrontend` (oneshot / pipe / `--json` / `--stream-json`).

---

## 5. Layer-by-Layer Engineering Specifications

### Layer 0 — Upstream Prerequisite in `lenrek` (`v0.4.0`, separate repo `/home/secc/Projects/lenrek`)
Four minimal, backward-compatible library additions with **zero changes to `lenrek/src/kernel.rs`, `lenrek/LAW.md`, or `lenrek/verify.py`** (must pass all 10,698 lines of `lenrek/tests/law_symmetry.rs` + 4-gate CI, tagged `v0.4.0`):
1. **`SandboxExecConfig` + `/proc/self/exe` + Parent-Alive Pipe (`sandbox.rs`)**:
   - Accept configurable `exec_arg` / `init_arg` (defaulting to `"__exec"` / `"__exec-init"` for `lenrek` CLI) and flow it through `build_confined` for both actors and probes.
   - Always spawn via `Command::new("/proc/self/exe")` (never `std::env::current_exe()`).
   - Pass a 1-byte parent-alive pipe write-end from `exec_child` to `exec_init`; immediately after `PR_SET_PDEATHSIG(SIGKILL)` in `exec_init`, poll the read-end with timeout `0` — exit `2` on `POLLHUP`/EOF (eliminates PID-1 orphan race).
   - Optional RO bind-mount of existing `lenrek.toml` and top-level protected paths inside `CLONE_NEWNS` for `Profile::Actor` (preserving inherited locked mount flags via `statvfs`), plus optional explicit `actor_read_allow` (RO only, NEVER `rw_allow`).
2. **Unified `rustix::event::poll` Confined Execution (`sandbox.rs`, enable `rustix` `"event"` feature)**:
   - Add `run_confined_captured(spec, cancel_fd) -> Result<ConfinedOutput>` and `run_probes_with(ws, law, baseline, cfg, cancel_fd, on_probe) -> Result<ProbeReport>`.
   - Drain `[status_r, stdout_r, stderr_r, cancel_r]` concurrently in ONE `poll` loop inside the spawning `spawn_blocking` thread (preserving `PR_SET_PDEATHSIG` TID, eliminating pipe deadlock and `.probe.log` `tmpfs` DoS, enforcing head 16 KiB + tail 16 KiB byte caps, and killing PID 1 immediately on `cancel_fd` wakeup).
3. **Fast Ephemeral Shadow Materialization (`fs.rs`)**:
   - Add `materialize_tree_nosync(src, dst, tree, verify_sha)`: caches created dirs in a `HashSet`, skips per-segment `fsync_dir_fd` on disposable shadows, probes `src.root_dev == dst.root_dev` once for `rustix::fs::ioctl_ficlone` on non-empty regular files (disabling reflink on first `EXDEV | EOPNOTSUPP | ENOSYS | EINVAL`), keeping SHA-256 verification on `BlobSource::Dir`.
4. **Mount-Safe `apply_delta_disk` (`fs.rs`)**:
   - Parameterize staging via `StageLocation<'a> { External(&'a SafeDir), InTargetParent { prefix: &'a str } }` and accept `BlobSource` (keeping existing signature as a wrapper for zero breakage). On cross-mount (`statx(MNT_ID)` mismatch), use `O_TMPFILE` + `linkat` for new regular files and sibling `pfd` staging + `renameat` for overwrites/symlinks.

### Layer 1 — `crates/len-core` (`#![no_std]` + `alloc` Sans-I/O Engine)
- **Core step interface**: `Engine::step(&mut self, now_ms: u64, input: CoreInput) -> Vec<CoreEffect>` and `Engine::wire_messages(&self) -> Vec<ApiMessage>`.
- **2-Phase Opaque Governance Protocol** (zero `lenrek` types, zero parked threads):
  - `CoreEffect::StageGovernance { op_id, shadow_id, kind }` -> `CoreInput::LawAuthNeeded { op_id, law_hash, preview }` or `CoreInput::ProposalStaged { op_id, proposal_id, preview, energy_before, energy_after, needs_confirm }`.
  - `CoreEffect::ProbeAndStage { op_id, shadow_id, law_authorized: true }` (after user approves law modal).
  - `CoreEffect::CommitProposal { op_id, proposal_id, message }` (calls `admit_world_step` with immediate `|| Ok(true)` closure + `commit_admitted`).
  - `CoreEffect::StageRevert { op_id }` -> `CoreInput::RevertStaged { op_id, expected_head, preview }` -> `CoreEffect::CommitRevert { op_id, expected_head }`.
  - Every cancel / reject / `/new` emits `CoreEffect::DiscardProposal` / `CoreEffect::DiscardShadow`.
- **Protocol Codec (`protocol.rs`)**:
  - Byte-capped `SseLineDecoder` (`MAX_SSE_LINE_BYTES = 4 MiB`, lossy UTF-8, `\r\n`/`\n`, multi-line `data:`, `: keep-alive`, both `{"error":{"message":...}}` and `{"error":"..."}`).
  - Single-channel reasoning lock (`reasoning_content` or `reasoning`, first non-empty key wins and disarms inline `<think>`). Anchored `<think>` state machine (`tagged` default: opens ONLY at stream position 0 before any visible content, hold-back tail buffer of `tag.len() - 1` bytes, ignores quoted/fenced `</think>`, permanently latches to `Content` after `</think>`; also `prefilled` and `off`).
  - Tool-call accumulator: handles string AND JSON object `arguments`, missing `index` continuation onto last open call, session-unique ID synthesis (`call_s{seq}_{idx}`) + deduplication, refuses execution when `finish_reason == "length"`, canonicalizes malformed JSON args to `{"_invalid_json": "<truncated>"}` in wire history.
  - Strict HTTP 400 classifier separating `ContextOverflow { prompt_tokens, max_context, room }` from `BadRequest` / `UnsupportedField` (enabling auto-downgrade of `stream_options` or `reasoning_content`).
- **Compaction & Tokenization**:
  - Unicode-aware estimator: ASCII `ceil(n/3)`, Latin/Cyrillic `ceil(n*1.0)`, Georgian/Armenian/Indic/CJK/Emoji `ceil(n*2.2)`, plus dynamic serialized tool-schema byte count (no hardcoded `320`).
  - High watermark `85%` -> Low watermark `55%` whole-turn cursor shift; Tier-2 single-turn oldest-tool stubbing; `/compact` summarizes when `< 75%` (pre-pruning if above) and appends a machine-generated pinned workspace/shadow/`HEAD` state block outside LLM prose.
- **Doom-Loop Tracker**:
  - `mutation_epoch` incremented ONLY on successful byte-changing edits. Triggers on: (1) stale-epoch exact repeat `>= 2` of `(name, canonical_args_hash, mutation_epoch)`, (2) `>= 3` consecutive failures of `(name, target, error_code)`, or (3) period-2/3 `workspace_fingerprint` cycle. 2-strike escalation: Strike 1 injects diagnostic tool error; Strike 2 stops cleanly with `TurnOutcome::DoomLoop`.
- **Pure `patch.rs` & `composer.rs`**:
  - `edit_file`: atomic multi-hunk exact match (`expected_sha256?`, `edits: [{ old_text, new_text }]`), CRLF-preserving normalization when file is uniformly CRLF, `0` matches -> `match_not_found` with nearest line hint, `>1` -> `ambiguous_match { count, line_numbers }`, `old == new` -> `no_op_edit`.
  - `composer.rs`: grapheme editing, `lines.splice` linear paste (`<= 128 KiB`, strips controls/BiDi, expands `\t` -> 4 spaces), visual-line `Up`/`Down`, coalesced 64-entry undo/redo.

### Layer 2 — `crates/len/src/workspace/`
- **Tool Suite (10 lean tools, deterministic sorted schemas)**:
  - Read-only (no shadow needed when clean; read-through-shadow when `W'` active; populate `read_set`): `list_dir`, `read_file` (true streaming line pagination past 64 KiB + line-ending metadata + short `sha256`), `glob` (`.gitignore`-aware), `grep` (regex/plain, `.gitignore`-aware, visited `(dev, ino)` symlink-cycle guard, skips binary/oversized without exhausting match quota), `shadow_diff` (fast diff of `W'` vs baseline).
  - Mutating (lazily materialize `W'` after `read_set` drift check; enforce universal deny-list + early `W ⊥ L` check): `write_file`, `edit_file`, `delete_file`.
  - Execution: `check_invariants` (Governed-only, post Law-Authorization, `Profile::Probe`), `run_command` (confined `Profile::Actor`, `ask` approval gate, disabled in `read-only`, keeps `W'` + `run_tmp` Landlock-RW with `CARGO_TARGET_DIR = <w_live>/target` and zero host `rw_allow`, optional `actor_read_allow` RO toolchain paths strictly from user `$XDG_CONFIG_HOME/len/config.toml` — never untrusted repo `lenrek.toml`, RO bind-mounted protected paths + post-command `P(W')` hash verification + CAS restore).
- **Execution Modes & Multi-Turn Shadow Lifecycle (`/commit`, `/discard`)**:
  - `W'` is lazily created on first mutation and persists across turns when dirty (masthead shows `● shadow: N files`) so multi-turn refactors survive intermediate `0 -> 10` probe failures or user deferral (`d` in Approval Workspace) until explicit `/commit` or `/discard`.
  - `read-only`: no shadow, write/exec tools disabled (`CollapseMode::Never`). `shadow`: mutations in `W'`, probes run if authorized, live disk never touched (`CollapseMode::Never`). `ask` (TUI default): approval for `run_command` + Approval Workspace (`CollapseMode::Ask`); headless fails closed with exit `3` (`approval_required`). `auto`: auto-approves confined `run_command`; in `Unmanaged` auto-applies at turn end; in `Governed` maps to `CollapseMode::Auto` (auto-commits only when `E_after < E_before`; on `0 -> 0`, TUI opens Approval Workspace with `CollapseMode::Ask` + `|| Ok(true)` after approval, while headless fails closed with exit `3` `zero_to_zero_confirmation_required`).
- **`/amend` Flow (Governed `LawStep`)**:
  - Inverts in-process write mask (ONLY `lenrek.toml` and `is_protected(C1, path)` writable; unprotected `W` read-only, enforcing `check_law_orthogonality` + P3 un-ignore separation).
  - Shows full `lenrek.toml` + protected diff and `Law execution preview` **before** calling `authorize_law_amend` and `run_probes`.
- **Unmanaged Mode Storage & Recovery**:
  - Default ignore set: `.git`, `target`, `node_modules`, `.venv`, `__pycache__`, `.lenrek`.
  - Shadow in `$XDG_CACHE_HOME/len/shadows/<ws_id>/<session>-<pid>` (fallback `/var/tmp/len-$UID`), `flock`-leased with dead-lease reaper.
  - Journal/undo in `$XDG_DATA_HOME/len/undo/<ws_id>/{LOCK, wal.json, objects/<sha256>, turns/<session>/<seq>.json}` (`0700`/`0600`).
  - Atomic apply checks `statx(MNT_ID)`: same mount uses external staging; cross-mount uses `O_TMPFILE`+`linkat` (new files) or sibling `.len-stage-<run_id>-<seq>` (overwrites/symlinks) recorded in `wal.json` for `SIGKILL` recovery.
  - `/revert` verifies SHA-256 CAS of every touched file all-or-nothing before mutating any file (exit `3` on drift unless `--force`).

### Layer 3 — `crates/len/src/provider/`
- **Non-Blocking Capability Probe**:
  - Never gate `chat_completion` on `/health`.
  - Probe `GET /v1/models` first (match selected `cfg.model`, parse `meta.n_ctx` / `max_model_len` / `context_length` / `status.value`; treat `0` as `Unknown`).
  - Optional `GET /health` (2s timeout; 404 or empty `200` treated as "no extended health", never an error).
  - Lazy `GET /props` ONLY after `loaded == true` or after first completion (avoids cold-load blocking).
- **Wire Compatibility**:
  - Two-phase timeouts: `connect = 10s`, `first_event = 300s` (reset on `: keep-alive`/`prompt_progress`), `stream_idle = 90s`.
  - `x-session-id: <uuid>` HTTP header only (stable across compaction, rotated on `/new`).
  - Non-standard request fields (`return_progress`, `top_k`, `min_p`, `repetition_penalty`, `reasoning_effort`, `enable_thinking`) omitted unless user-configured or capability-detected (default `reasoning_effort = None`).
  - `reasoning_history_policy`: `current_turn` (default) | `preserve_all` (auto when probe indicates `preserve_thinking`) | `omit` (auto-downgraded on HTTP 400/422 extra-field rejection).
  - `503 Retry-After` (delta-seconds or HTTP-date, clamped `[250ms, 30s]`, bounded total wait 120s, cancellable).
  - Dynamic `max_tokens` clamp to `effective_max_context - est_prompt - 64` + Step-A zero-cache-loss clamp before Step-B batch compaction on classified HTTP 400 overflow.

### Layer 4 — `crates/len/src/store/` & `ui/{cli,oneshot}`
- **Strict XDG Layout** (ignoring empty/non-absolute `XDG_*` vars; all dirs `0700`, all files `0600` at `open(2)` with `O_NOFOLLOW`):
  - `$XDG_CONFIG_HOME/len/{config.toml, system.md}`
  - `$XDG_DATA_HOME/len/{sessions/<ulid>.jsonl, sessions/<ulid>.lock, undo/}`
  - `$XDG_STATE_HOME/len/{history, gc.stamp, gc.lock, logs/}`
  - `$XDG_CACHE_HOME/len/{CACHEDIR.TAG, sessions.sqlite, shadows/}`
- **Canonical DAG JSONL + Disposable SQLite FTS5 Index**:
  - JSONL record: `{"v":1,"seq":N,"id":"<ulid>","parent_id":"...|null","ts":"...","crc32c":U,"kind":...}\n`, `write_all` + `fdatasync` + creation dir-`fsync`.
  - Torn trailing line -> `ftruncate` + `recovery` audit record; mid-file corruption -> fail closed (`len sessions repair --salvage <id>`).
  - Compaction appends a `compaction` node; rewind appends new branch + `head` node; `--fork` writes a self-contained new `<ulid>.jsonl` with inline materialized prefix snapshot.
  - `sessions.sqlite` (WAL, FTS5) caches `(dev, ino, size, mtime_ns, workspace_hash, ...)` and rebuilds deterministically from JSONL if missing/corrupt.
- **Bounded GC**:
  - Undo caps: `max_file_bytes = 16 MiB`, `max_turns_per_session = 20`, `max_age_days = 14`, `max_total_bytes = 512 MiB`. Lock-safe mark-and-sweep (`gc.lock` `LOCK_NB`, skip sessions with active `<ulid>.lock`, 10-min blob `mtime` grace window). Cache cap: `4 GiB` LRU (across `shadows/` and cache artifacts). Sessions never auto-deleted without explicit `len gc --sessions-older-than`.
- **Zero-Config Defaults & `len init`**:
  - When `$XDG_CONFIG_HOME/len/config.toml` is absent and `--config`/`LEN_CONFIG` is unset, `RuntimeConfig::load` runs read-only from compiled-in defaults (`source = "built-in"`, zero disk writes): `base_url = "http://127.0.0.1:8080/v1"`, `model = None` (auto-discovered via `GET /v1/models`: auto-select if 1 model; in TUI pick first `"loaded"` model or prompt `/model`; in headless CLI fail closed with exit `2` listing available models unless `--model` is passed), `network_policy = "loopback"`, and generic vendor-free `system_prompt` (`"You are len, a concise, accurate local engineering assistant. Answer directly in the user's language without filler. When workspace tools are available, inspect exact files instead of guessing."`).
  - If server is unreachable at startup, TUI opens cleanly with `○ Offline` and setup hint; headless CLI exits `1`.
  - `len init` explicitly writes `0700`/`0600` (`O_CREAT|O_EXCL`, `--force` to overwrite) starter `~/.config/len/config.toml` (`schema_version = 1`, `base_url = "http://127.0.0.1:8080/v1"`, `# model = ""`, `network_policy = "loopback"`) and `~/.config/len/system.md`.
- **Zero-Side-Effect Config & CLI**:
  - `RuntimeConfig::load` is strictly read-only (`#[serde(deny_unknown_fields)]`, `schema_version = 1`; workspace loaded lazily only by commands that need it). Only `len init` writes starter files; `len doctor` prints a generic migration hint if `<exe>/../config/len/config.toml` exists while XDG config is absent.
  - **No top-level `positional_prompt`:** `len` (TTY) -> TUI; `len -p "..."` / `len --prompt-file` / `cmd | len` -> oneshot; explicit subcommands: `health`, `status`, `config`, `doctor`, `sessions`, `revert`, `init`, `gc`, `replay`. Every subcommand honors `--json`.
  - Execution modes: `--mode read-only | shadow | ask | auto`. Non-TTY defaults to `read-only` (or `ask` failing closed with exit `3` + JSON pending diff). `--mode shadow` prints clean unified diff to stdout and probe summary to stderr (exit `3` if probes fail).
  - Pipe + `-p`: reads stdin (`<= 4 MiB` fail-closed unless `--truncate-stdin`; rejects NUL/invalid UTF-8; `0` bytes from `/dev/null` treated as no stdin; `--no-stdin` override) wrapped in a per-request random nonce delimiter `<piped_stdin boundary="len_...">`.
  - Signals: child processes in own process group (`setpgid`/PID namespace); 1st `SIGINT`/`SIGTERM` cancels cleanly, 2nd `SIGINT` restores terminal + `SIGKILL` + `_exit(130)`; `EPIPE` cancels inference immediately and exits `141`.
- **Flight Recorder (`--log-file` / `--log-dir`)**:
  - Modes: `diagnostic` (default, metadata/hashes) and `replay` (full sanitized `len-core` replay boundary, optional `--log-sse`).
  - Mandatory pre-disk redaction of auth headers, URL credentials, and common token/key regexes (`[REDACTED:<kind>:<sha256_8>]`); `0600` + `flock` + `50 MiB` rotation (`max_rotations = 3`).

### Layer 5 — `crates/len/src/ui/tui/`
- **Terminal & Selection Protocol (`terminal.rs`)**:
  - Alt-screen + **DEC Mode 2026 Synchronized Output** (`\x1b[?2026h`...`\x1b[?2026l`).
  - Explicit `\x1b[?1000h\x1b[?1002h\x1b[?1006h` (**NEVER `?1003h`**). Live `Alt+M` / `/mouse` toggle.
  - In-app logical gutter-free selection + tiered clipboard (non-blocking `wl-copy`/`xclip`/`xsel`/`pbcopy` + 56 KB capped OSC 52) + `/copy`, `/copy code [N]`, clickable `[copy]` header badge + `Ctrl+P` `$PAGER` + optional `ui.dump_on_exit`.
  - Single-RTT startup DA1 sentinel probe (`\x1b[?u` + `\x1b]11;?\x07` + `\x1b[c`, 80ms cap) enabling Kitty **Flag 1 (`DISAMBIGUATE_ESCAPE_CODES`) ONLY** (never Flag 8) + universal `Ctrl+J`/`Alt+Enter`/`\`+`Enter` fallbacks.
  - Atomic `ACTIVE_MODES: AtomicU32` idempotent teardown across `Drop`, panic hook, `SIGTERM`/`SIGHUP`/`SIGQUIT`, and `$EDITOR` suspend/resume (explicitly dropping `EventStream` before spawning `$EDITOR`!).
- **Rendering & Performance (`markdown.rs`, `transcript.rs`, `highlight.rs`, `theme.rs`)**:
  - Virtualized direct-to-buffer renderer (`O(log B + viewport_h)` via prefix-sum `block_line_offsets` + `partition_point` + `buffer.set_line`, zero full-transcript `Vec<Line>` cloning).
  - Incremental `committed_bytes` `pulldown-cmark` (`default-features = false`) Markdown cache + ~300-line zero-dep line-stateful lexical syntax highlighter (`HighlightLineState` for O(1) streaming code blocks across Rust, Python, JS/TS, Go, C/C++, Bash, SQL, JSON, TOML, YAML, Diff, HTML/CSS).
  - `ScrollAnchor::Bottom | Pinned { block_id, byte_offset, screen_row }` eliminating streaming scroll drift and resize jumpiness; resize coalescing + lazy off-screen re-wrap.
  - Bounded event channel (cap 512) + `try_recv` batching (up to 256) + split-urgency redraw (urgent keys/clicks/modals immediate <2ms; streaming/spinner capped 16–33ms) with `biased;` input priority.
  - Adaptive theme honoring `NO_COLOR`, color depth (TrueColor/256/ANSI-16), and auto dark/light background (`OSC 11` / `COLORFGBG` / config).
- **Approval Workspace & Sanitization (`approval.rs`, `sanitize.rs`)**:
  - Full-canvas adaptive approval workspace: wide (`>= 110` cols) left `W ⊥ L` rail + right diff/probe pane; narrow (`< 110`, including `80×24`) tabbed `[1:Files] [2:Diff] [3:Probes] [4:Transcript]`.
  - Off-thread `-U3` context diffs (`similar`, horizontal scroll `h`/`l`, hunk jumps `{`/`}`, `v` `$PAGER`), `W ⊥ L` priority order (`[LAW]`, `[PROTECTED]`, `[WORLD]`), extra confirmation guardrail on `[LAW]`/`[PROTECTED]`/`Energy > 0`, **Reject-with-Feedback (`r`)** feeding user critique directly back into the active turn.
  - Zero-bypass ECMA-48 `sanitize.rs`: `VisibleEscape` (diffs/modals/filenames/BiDi + `\t` expansion) + `StripAnsi`/`SafeSgrOnly` (markdown/`run_command`, stripping OSC/DCS/APC/DSR/BiDi, handling `\r` progress overwrite).
  - Strict `Esc` precedence: `CompletionPopup` -> `RejectionInput` -> `Overlay/Modal` -> `ClearSelection` -> `CancelActiveTurn`.

---

## 6. Phased Delivery & File-Disjoint `atlas-weave` Execution Map

Because `atlas-weave` operates per git repository with file-disjoint plan-DAG nodes, delivery is cleanly split into **two repository runs**:

### Run 0 — Upstream `lenrek` Library Additions (`/home/secc/Projects/lenrek`, release `v0.4.0`)
- **Disjoint Node Scopes**:
  - Node 0A (`src/fs.rs`, `tests/`): `materialize_tree_nosync` + `FICLONE` fast-path + `StageLocation`/`BlobSource` on `apply_delta_disk`.
  - Node 0B (`Cargo.toml`, `src/sandbox.rs`, `tests/`): `SandboxExecConfig`, `/proc/self/exe`, parent-alive pipe, RO protected bind-mount, `rustix::event::poll` `run_confined_captured` & `run_probes_with`.
- **Gate**: All 4 `lenrek` verification gates + 10,698-line `tests/law_symmetry.rs` + zero diff to `LAW.md`/`src/kernel.rs`/`verify.py` -> commit & tag `v0.4.0` + push to `origin`.

### Run 1 — `len` v1.0 Architecture Rebuild (`/home/secc/Projects/len`, in 3 phased waves)
- **Wave 1 (Foundation & Pure Core)**:
  - `LAW.md`, upgraded `AGENTS.md`, `GLOSSARY.md`, `lenrek.toml`, `.github/workflows/ci.yml`, `docs/agents/release.md`, `docs/adr/0001-two-crate-sans-io-lenrek.md`
  - Workspace `Cargo.toml` (`toml = "0.8"`, pinned `lenrek` `v0.4.0` commit rev) + `crates/len-core/**` (`#![no_std]` + `alloc` Sans-I/O core + deterministic simulation test suite).
- **Wave 2 (3 Parallel File-Disjoint Deep Adapters — `atlas-weave` W=3 Pool)**:
  - Node A (`crates/len/src/provider/**`): Local OpenAI-compatible HTTP/SSE transport, DNS-verified `network_policy`, non-blocking capability probe, `ReplayMockProvider`.
  - Node B (`crates/len/src/workspace/**`): `GovernedWorkspace` (`lenrek`), `UnmanagedWorkspace` (disk-backed sparse/XDG CAS/`statx` `EXDEV`-free), `SafeDir` 10-tool suite, `read_set`, `/amend`, `/revert`.
  - Node C (`crates/len/src/store/**`, `crates/len/src/config.rs`): Read-only XDG config, DAG JSONL + SQLite FTS5 cache, bounded GC, Flight Recorder.
- **Wave 3 (Unified Engine, Frontends & Law Symmetry + Legacy Cleanup)**:
  - Node D (`crates/len/src/engine/**`, `crates/len/src/main.rs`, `crates/len/src/lib.rs`): Sync `fn main()` trampoline + `EngineDriver` + unified cancellation hierarchy.
  - Node E (`crates/len/src/ui/cli.rs`, `crates/len/src/ui/oneshot.rs`): Subcommands (`health`, `status`, `config`, `doctor`, `sessions`, `revert`, `init`, `gc`, `replay`), `--mode`, pipe+`-p`, `--json`/`--stream-json`, `SIGPIPE`.
  - Node F (`crates/len/src/ui/tui/**`): Virtualized Ratatui TUI, `terminal.rs`, `sanitize.rs`, `highlight.rs`, `markdown.rs`, `approval.rs`, `composer` integration.
  - Node G (`tests/law_symmetry.rs`, `README.md`, remove legacy flat `src/`): 1-to-1 adversarial Law I–IV suite + external `lenrek/verify.py` parity verification + zero-`basalt` source audit!

---

## 7. What Is Left to the Builder

Builders may freely choose within spec constraints:
- Internal private helper/struct naming inside each module (outside the named public interfaces and `GLOSSARY.md` terms).
- Exact RGB/256/ANSI-16 palette values for dark and light themes (preserving semantic readability, `NO_COLOR`, and `Color::Reset` base).
- Internal buffer pre-allocation sizes and cache capacity defaults within the hard Law I / Layer 4 caps.
- Exact unit-test fixture strings beyond the required Georgian/UTF-8, CRLF, symlink, SSRF, OOM, CAS, and `verify.py` adversarial matrices.

### Builder-Check Resolutions (Architect Calls)
Following an independent `Architecture Builder Reviewer` pass, four ambiguities were explicitly resolved in §§1, 3, and 5 above:
1. **Multi-turn persistent `W'` + `--mode auto` vs `lenrek` Law II (`0 -> 0`):** `W'` persists across turns until `/commit`, `/amend`, `/revert`, or `/discard`; `--mode auto` honors `lenrek`'s mandatory `Confirmation::ZeroToZero` gate (TUI opens Approval Workspace on `0 -> 0`; headless fails closed with exit `3`).
2. **`run_command` Landlock scope & toolchain allowlist:** `Profile::Actor` keeps `W'` + `run_tmp` Landlock-RW (`CARGO_TARGET_DIR = <w_live>/target`, zero host `rw_allow`) with RO protected bind-mounts + post-command `P(W')` restore; optional `actor_read_allow` comes strictly from user `$XDG_CONFIG_HOME/len/config.toml` (never untrusted repo `lenrek.toml`); removed unused `$XDG_CACHE_HOME/len/builds/`.
3. **Per-invocation Law Authorization:** Removed `trusted-workspaces.toml` so Law Authorization stays strictly per-invocation (in-memory per process + `--trust-law` in headless CLI), matching `lenrek/LAW.md` and the zero-workspace-dotfiles anti-goal.
4. **Zero-config defaults:** Added compiled-in read-only defaults (`base_url = "http://127.0.0.1:8080/v1"`, `model = None` auto-discovered via `GET /v1/models`, generic vendor-free `system_prompt`) and exact `len init` output.

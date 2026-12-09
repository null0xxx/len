# `atlas-weave` Execution Playbook for `len` v1.0

Authoritative architecture blueprint: [`docs/superpowers/specs/2026-12-09-len-v1-architecture-design.md`](./2026-12-09-len-v1-architecture-design.md).

Because `atlas-weave` runs per repository, decomposes changes into **file-disjoint plan-DAG nodes** (`<= 3` concurrent inner `atlas` sub-runs per wave), and merges via a combined-tree differential gate (`INTEGRATE`), the rebuild executes cleanly across **1 prerequisite run in `lenrek`** + **3 phased waves in `len`**.

---

## Pre-Flight Git Baseline (Run Once Before Launching Atlas)

`atlas-weave` snapshots `git rev-parse --verify HEAD` (`baseline_sha`) to build isolated node worktrees. Untracked files do **not** exist in node worktrees! Commit the skill setup and architecture spec to `main` in `/home/secc/Projects/len` first:

```bash
cd /home/secc/Projects/len
git add AGENTS.md docs/agents docs/superpowers/specs
git commit -m "docs(architecture): configure agent skills and freeze len v1.0 architecture spec"
```

---

## Prompt 0 — Prerequisite Run in `/home/secc/Projects/lenrek` (`v0.4.0` Library Additions)

Open a session in **`/home/secc/Projects/lenrek`** and paste:

```text
/atlas-orchestrator:atlas-weave Ground first by dispatching context-scout across LAW.md, AGENTS.md, Cargo.toml, src/lib.rs, src/fs.rs, src/sandbox.rs, tests/law_symmetry.rs, and Section 5 (Layer 0) of /home/secc/Projects/len/docs/superpowers/specs/2026-12-09-len-v1-architecture-design.md. Implement the four minimal, backward-compatible library additions needed for downstream `len` v1.0 integration using 2 file-disjoint nodes:

Node 0A (src/fs.rs, tests/law_symmetry.rs or tests/lib_additions.rs):
1) Add `materialize_tree_nosync(src, dst, tree, verify_sha)` that caches created relative directories in a HashSet, skips per-segment `fsync_dir_fd` on disposable shadows, probes `src.root_dev == dst.root_dev` once to try `rustix::fs::ioctl_ficlone` on non-empty regular files (disabling reflink on first `EXDEV | EOPNOTSUPP | ENOSYS | EINVAL`), and keeps SHA-256 verification on `BlobSource::Dir`.
2) Generalize `apply_delta_disk` staging via `StageLocation<'a> { External(&'a SafeDir), InTargetParent { prefix: &'a str } }` and accept `BlobSource` (keeping the existing `apply_delta_disk` signature as a backward-compatible wrapper); on `statx(MNT_ID)` cross-mount mismatch use `O_TMPFILE` + `linkat` for new regular files and sibling `pfd` staging + `renameat` for overwrites/symlinks.

Node 0B (Cargo.toml, src/sandbox.rs, tests/sandbox_captured.rs):
1) Add `SandboxExecConfig` (`exec_arg`, `init_arg`, defaulting to `"__exec"` / `"__exec-init"`) flowing through `build_confined` for both actors and probes; always spawn via `Command::new("/proc/self/exe")` (never `std::env::current_exe()`).
2) Add a 1-byte parent-alive pipe write-end held by `exec_child` and polled (`timeout=0`) by `exec_init` right after `PR_SET_PDEATHSIG(SIGKILL)` (exit 2 on `POLLHUP`/EOF, closing the PID-1 orphan race).
3) Support optional RO bind-mount of existing `lenrek.toml` and top-level protected paths inside `CLONE_NEWNS` for `Profile::Actor` (preserving inherited locked mount flags via `statvfs`), plus optional explicit `actor_read_allow` (RO only, NEVER `rw_allow`).
4) Enable `rustix` `"event"` feature and implement ONE `rustix::event::poll` loop inside the spawning thread for `run_confined_captured(spec, cancel_fd) -> Result<ConfinedOutput>` and `run_probes_with(ws, law, baseline, cfg, cancel_fd, on_probe) -> Result<ProbeReport>`, draining `[status_r, stdout_r, stderr_r, cancel_r]` concurrently with head 16 KiB + tail 16 KiB caps and instant PID-1 kill on `cancel_fd`.

STRICT INVARIANT: Do NOT modify `LAW.md`, `src/kernel.rs`, or `verify.py`, and preserve `#![forbid(unsafe_code)]` and `toml = "0.8"`. verify_cmd: cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test && cargo test && cargo build && ./target/debug/lenrek status --trust-law success: all 4 lenrek verification gates pass, zero diff to LAW.md/src/kernel.rs/verify.py, new unit/integration tests prove materialize_tree_nosync, cross-mount EXDEV-free apply_delta_disk, /proc/self/exe + SandboxExecConfig, parent-alive pipe, and cancellable run_confined_captured/run_probes_with scope: Cargo.toml,src/fs.rs,src/sandbox.rs,tests/
```

**Post-Merge Release Step in `/home/secc/Projects/lenrek` (per `lenrek/docs/agents/release.md`):**  
Bump `version` to `0.4.0` in `Cargo.toml`, run `cargo check --offline`, commit `release: v0.4.0`, tag `v0.4.0`, push `main` + `v0.4.0`, and record `git rev-parse v0.4.0^{commit}` (the exact 40-char commit SHA) for `len`'s `Cargo.toml`.

---

## Prompt 1 — `len` Wave 1 (`/home/secc/Projects/len`): Governance Constitution & `#![no_std]` `crates/len-core`

Open a session in **`/home/secc/Projects/len`** (replacing `<LENREK_V0_4_0_REV>` with the 40-char SHA from Prompt 0) and paste:

```text
/atlas-orchestrator:atlas-weave Ground first by dispatching context-scout across docs/superpowers/specs/2026-12-09-len-v1-architecture-design.md, AGENTS.md, docs/agents/domain.md, docs/agents/issue-tracker.md, docs/agents/triage-labels.md, legacy src/ (editor.rs, markdown.rs, api.rs, session.rs, tools.rs, config.rs), and /home/secc/Projects/lenrek/{LAW.md,AGENTS.md,lenrek.toml,.github/workflows/ci.yml}. Execute Wave 1 of the `len` v1.0 architecture rebuild using 2 file-disjoint nodes (do NOT delete legacy `src/` yet; keep workspace root compiling cleanly):

Node 1A (Governance & Repo Constitution — LAW.md, AGENTS.md, GLOSSARY.md, lenrek.toml, .github/workflows/ci.yml, docs/agents/release.md, docs/adr/0001-two-crate-sans-io-lenrek.md):
1) Write `LAW.md` encoding the complete normative 4 Laws from Section 3 of `2026-12-09-len-v1-architecture-design.md` (zero basalt hardcoding, network_policy loopback|private, immutable prefix, hard wire/memory caps, strict `[DONE]` & `Option<UsageStats>`, `#![no_std]` Sans-I/O core, 4 explicit workspace states, strictly per-invocation Law Authorization, `W ⊥ L` + universal write deny-list, sync fn main trampoline, frozen exit codes & JSON contract, 4-gate verification bar).
2) Upgrade `AGENTS.md` (keeping its `## Agent skills` section intact) with authoritative pointers to `LAW.md`, purity rules (`#![no_std]` `len-core`, `#![forbid(unsafe_code)]`, `toml = "0.8"` parity with `lenrek`), and the 4-gate verification bar.
3) Create `GLOSSARY.md` (domain terms only, matching `docs/agents/domain.md` format), `docs/adr/0001-two-crate-sans-io-lenrek.md` (2-crate `#![no_std]` Sans-I/O + pinned `lenrek` + `toml = "0.8"` decision), `docs/agents/release.md`, `lenrek.toml` (`protect = ["LAW.md", "tests"]`, invariants for `cargo fmt --check`, `cargo clippy`, `len-core` tests), and `.github/workflows/ci.yml` (4 gates + `Cargo.lock` zero-default-TLS check).

Node 1B (Workspace Root + Pure Core — Cargo.toml, crates/len-core/**):
1) Convert root `Cargo.toml` into a Cargo workspace (`members = ["crates/len-core", "crates/len"]`, temporarily keeping a minimal `crates/len` stub crate or pointing cleanly until Waves 2–3, OR keeping root legacy package untouched if cleaner — verify `cargo test -p len-core` and `cargo clippy -p len-core --all-targets -- -D warnings` pass cleanly; pin `lenrek` to `https://github.com/null0xxx/lenrek.git`, `rev = "<LENREK_V0_4_0_REV>"` and `toml = "0.8"` in workspace dependencies).
2) Implement the entire `#![no_std]` + `extern crate alloc` + `#![forbid(unsafe_code)]` `crates/len-core` crate per Sections 3, 4, and 5 (Layer 1) of the spec:
   - `Cargo.toml` depending ONLY on `serde` (`default-features = false, features = ["derive", "alloc"]`), `serde_json` (`default-features = false, features = ["alloc"]`), `unicode-segmentation`, `unicode-width`, plus `clippy.toml` banning `HashMap`, `HashSet`, `Instant`, `SystemTime`, `std::fs`, `std::net`, `std::process`, `std::env`.
   - `ids.rs`, `policy.rs`, `transcript.rs` (`Turn`, `AssistantRound`, `ToolInvocation`, `TurnOutcome`, `ContextWindow`, `TurnCheckpoint`, `StyleRole`, `StyledLine`), `engine.rs` (`Engine::step(now_ms, CoreInput) -> Vec<CoreEffect>`, 2-phase opaque governance handles `ShadowId`/`ProposalId`/`ConfirmId`, `OpId` stale rejection, `EnginePhase::Cancelling { pending_reap }`, state-epoch + error-streak + period-2/3 `workspace_fingerprint` `DoomTracker` with 2-strike escalation), `protocol.rs` (4 MiB capped `SseLineDecoder` with lossy UTF-8, single-channel reasoning lock + anchored `<think>` state machine, string+object tool-call accumulator, session-unique IDs, `finish_reason == "length"` guard, malformed JSON canonicalization, strict HTTP 400 classifier, Unicode/Georgian token estimator), `tools.rs` (10 sorted tool schemas + arg canonicalizer), `patch.rs` (CRLF-preserving multi-hunk `edit_file` matcher), and `composer.rs` (grapheme editor, `lines.splice` <= 128 KiB sanitized paste, visual-line navigation, 64-entry undo/redo).
   - Comprehensive deterministic simulation & adversarial unit tests inside `crates/len-core` covering Georgian split-UTF-8 SSE, `<think>` fences/quotes, truncated tool calls, trim+rollback KV invariance, 2-strike doom-loop, `OpId` stale cancellation, and CRLF `edit_file`.

verify_cmd: cargo fmt --check && cargo clippy -p len-core --all-targets -- -D warnings && cargo test -p len-core && cargo test -p len-core success: LAW.md/AGENTS.md/GLOSSARY.md/lenrek.toml/ci.yml/ADR-0001 created, crates/len-core compiles strictly #![no_std] + alloc + #![forbid(unsafe_code)] with zero std I/O deps, and both consecutive len-core test runs pass 100% scope: LAW.md,AGENTS.md,GLOSSARY.md,lenrek.toml,.github/workflows/ci.yml,docs/agents/release.md,docs/adr/0001-two-crate-sans-io-lenrek.md,Cargo.toml,crates/len-core/,crates/len/Cargo.toml,crates/len/src/main.rs
```

---

## Prompt 2 — `len` Wave 2 (`/home/secc/Projects/len`): 3 Parallel Deep Adapters (`provider`, `workspace`, `store` + `config`)

After committing/landing Wave 1, paste in **`/home/secc/Projects/len`** (designed specifically for `atlas-weave`'s 3-worker parallel pool `W=3`):

```text
/atlas-orchestrator:atlas-weave Ground every node first by dispatching context-scout across docs/superpowers/specs/2026-12-09-len-v1-architecture-design.md, LAW.md, GLOSSARY.md, Cargo.toml, and crates/len-core/src/**. Implement Wave 2 of `len` v1.0 inside `crates/len` as 3 strictly file-disjoint parallel deep adapter modules behind clean seams, preserving `#![forbid(unsafe_code)]`:

Node 2A (`crates/len/src/provider/**`):
Implement the `LlmTransport` seam with two real adapters (`LocalHttpProvider` and `ReplayMockProvider`):
- Enforce Law I: `.no_proxy()`, `.redirect(reqwest::redirect::Policy::none())`, `.http1_only()`, `.pool_max_idle_per_host(0)`, `.tcp_nodelay(true)`, custom DNS resolver checking resolved `SocketAddr` against `NetworkPolicy` (`loopback` default vs opt-in `private`; unconditional block on public routable IPs), optional `tls` Cargo feature off by default, optional `LEN_API_KEY` redacted in logs/errors and refused over non-loopback plaintext HTTP unless `allow_plaintext_auth = true`.
- Non-blocking capability probe: `GET /v1/models` first (match selected model, or auto-discover per zero-config spec), optional 2s `GET /health` (404 / empty 200 is not an error), lazy `GET /props` only after `loaded == true` or first completion.
- Two-phase timeouts (`connect = 10s`, `first_event = 300s`, `stream_idle = 90s`), `x-session-id` header, capability-gated optional fields, `reasoning_history_policy` (`current_turn` | `preserve_all` | `omit` with 400/422 downgrade), `503 Retry-After` handling, hard body caps (64 KiB metadata / 16 MiB completion), strict `[DONE]` requirement.
- Comprehensive unit + mock-TCP tests (SSRF redirect refusal, DNS rebinding rejection, 503 Retry-After, empty `/health` 200, premature EOF, Georgian streaming).

Node 2B (`crates/len/src/workspace/**`):
Implement the `Workspace` seam with `GovernedWorkspace` (using pinned upstream `lenrek` v0.4.0), `UnmanagedWorkspace`, and `InMemoryWorkspace`:
- Enforce Law III 4 workspace states (`Governed`, `GovernedUninitialized` fail-closed on write, `LiveDiverged` fail-closed on write, `Unmanaged` zero `.lenrek/`).
- Implement all 10 `SafeDir`-backed (`openat2`, `O_NONBLOCK`, `RegularFile`, `AT_SYMLINK_NOFOLLOW`) tools (`list_dir`, `read_file` with streaming line pagination past 64 KiB + line-ending metadata + `sha256`, `glob`, `grep` with `(dev, ino)` cycle guard & `.gitignore`, `shadow_diff`, `write_file`, `edit_file`, `delete_file`, `check_invariants` Governed-only, `run_command` Actor-confined with `W'`+`run_tmp` RW, `CARGO_TARGET_DIR = <w_live>/target`, `actor_read_allow` from user config only, RO protected bind-mount, and post-command `P(W')` hash verification + CAS restore).
- Implement `read_set` drift verification on lazy `W'` activation, universal write deny-list (`.git/**`, `.lenrek/**`, symlinks, cross-dev), temp+`renameat` writes (never `O_TRUNC`), per-`TurnId` shadow checkpoints, 2-phase opaque Governance bridge (per-invocation Law Authorization modal / `--trust-law`, `/amend` inverted write mask with confirm-before-probe, `/commit`, `/discard`, `/revert`), and Unmanaged disk-backed `$XDG_CACHE_HOME/len/shadows` + `$XDG_DATA_HOME/len/undo/<ws_id>/` WAL/CAS + `statx(MNT_ID)` `EXDEV`-free apply.
- Comprehensive tests covering `GovernedUninitialized`, `LiveDiverged`, `read_set` drift, hardlink `W ⊥ L` protection, symlink-cycle `grep`, 64 KiB+ `read_file`, and Unmanaged CAS `/revert`.

Node 2C (`crates/len/src/store/**`, `crates/len/src/config.rs`, `crates/len/Cargo.toml`):
1) Update `crates/len/Cargo.toml` with workspace dependencies (`toml = "0.8"`, `lenrek`, `reqwest` no-tls default + optional `tls`, `tokio`, `ratatui`, `crossterm`, `clap`, `pulldown-cmark` no-default-features, `similar`, `rusqlite`, `crc32fast`, `ulid`) and zero-basalt descriptions.
2) Implement strictly read-only `config.rs` (`#[serde(deny_unknown_fields)]`, `schema_version = 1`, `XDG_*` absolute-path guard, compiled-in zero-config defaults `base_url = "http://127.0.0.1:8080/v1"`, `model = None`, `actor_read_allow`, `AppConfig -> CorePolicy` projection, explicit `len init` writer).
3) Implement `SessionStore` (`XdgJsonlStore` | `EphemeralStore`): `0700`/`0600` at `open(2)` with `O_NOFOLLOW`, `CACHEDIR.TAG`, `flock` sidecar lock, framed DAG JSONL (`CRC32C`, `seq`, `parent_id`, `fdatasync` + dir-`fsync`, torn-tail recovery, fail-closed mid-file corruption, self-contained `--fork`), disposable SQLite FTS5 cache in `$XDG_CACHE_HOME/len/sessions.sqlite`, bounded GC (16 MiB/file, 20 turns, 14d, 512 MiB undo, 4 GiB cache, 10-min grace window), and Flight Recorder (`diagnostic` | `replay`, secret redaction, `0600` + `flock`, 50 MiB rotation).

verify_cmd: cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo test --workspace success: provider, workspace, store, and config compile cleanly under #![forbid(unsafe_code)], len-core remains untouched and #![no_std], zero basalt strings exist in crates/, and both consecutive workspace test runs pass 100% scope: crates/len/Cargo.toml,crates/len/src/config.rs,crates/len/src/provider/,crates/len/src/workspace/,crates/len/src/store/
```

---

## Prompt 3 — `len` Wave 3 (`/home/secc/Projects/len`): Unified Engine, Frontends (`cli`/`oneshot`/`tui`), `tests/law_symmetry.rs` & Legacy Cleanup

After committing/landing Wave 2, paste in **`/home/secc/Projects/len`**:

```text
/atlas-orchestrator:atlas-weave Ground every node first by dispatching context-scout across docs/superpowers/specs/2026-12-09-len-v1-architecture-design.md, LAW.md, GLOSSARY.md, crates/len-core/src/**, and crates/len/src/{config.rs,provider/,workspace/,store/}, plus legacy src/ for UX details worth preserving. Execute Wave 3 (final assembly & law verification) using file-disjoint parallel nodes:

Node 3A (`crates/len/src/engine/**`, `crates/len/src/main.rs`, `crates/len/src/lib.rs`):
- Replace any `#[tokio::main]` with synchronous `fn main() -> ExitCode` inspecting `std::env::args_os().nth(1)` for `--internal-lenrek-exec` / `--internal-lenrek-init` BEFORE creating Tokio runtime, loading config, or running `clap`, dispatching directly to `lenrek::sandbox::exec_child` / `exec_init`.
- Implement `EngineDriver` in `engine/` driving `len_core::Engine` via bounded `Op`/`Event` channels, routing `CoreEffect`s to `LlmTransport`, `Workspace`, and `SessionStore`, running blocking `lenrek`/FS ops in same-TID `spawn_blocking`, enforcing `OpId` and `Cancelling { pending_reap }`, and coordinating unified cancellation across SSE sockets, FS tasks, and child PID-1 namespaces.

Node 3B (`crates/len/src/ui/mod.rs`, `crates/len/src/ui/cli.rs`, `crates/len/src/ui/oneshot.rs`):
- Implement `clap` CLI with ZERO top-level `positional_prompt`, explicit subcommands (`health`, `status`, `config`, `doctor`, `sessions`, `revert`, `init`, `gc`, `replay`), `--mode read-only|shadow|ask|auto`, `--trust-law`, `--allow-private-network`, `--log-file`/`--log-mode`, `--json`/`--stream-json` (honored on EVERY subcommand), and frozen exit codes (`0`, `1`, `2`, `3`, `130`, `141`, `143`).
- Implement `oneshot.rs`: compose piped stdin + `-p` (`<= 4 MiB` fail-closed, binary/UTF-8 rejection, `/dev/null` tolerance, `--no-stdin`, random nonce `<piped_stdin boundary="...">`), `EPIPE` immediate inference cancel + exit `141`, 2nd `SIGINT` force-exit, `--mode shadow` unified diff stdout / probe stderr, `schema_version: 1` JSON/NDJSON always on stdout even on errors, and terminal sanitization when `stdout.is_terminal()`.
- Implement `len doctor` (auditing loopback connectivity, Linux `userns`/`openat2`/Landlock ABI V3 `FullyEnforced`, XDG `0700`/`0600` perms, offline workspace state, and `<exe>/../config/len/config.toml` migration hint without mutating disk).

Node 3C (`crates/len/src/ui/tui/**`):
- Implement the elite Ratatui TUI per Section 5 (Layer 5) of the spec:
  - `terminal.rs`: Alt-screen + DEC Mode 2026 sync output, explicit `\x1b[?1000h\x1b[?1002h\x1b[?1006h` (NEVER `?1003h`), `Alt+M` live toggle, 1-RTT DA1 probe (`\x1b[?u` + `\x1b]11;?\x07` + `\x1b[c`, 80ms) enabling Kitty Flag 1 ONLY + `Ctrl+J`/`Alt+Enter`/`\`+`Enter` fallbacks, `ACTIVE_MODES: AtomicU32` teardown (`Drop`, panic, `SIGTERM`/`SIGHUP`/`SIGQUIT`), safe `$EDITOR` handoff (dropping `EventStream` before suspend), tiered clipboard (`wl-copy`/`xclip`/`xsel`/`pbcopy` + 56 KB OSC 52), `/copy`, `Ctrl+P` `$PAGER`, optional `ui.dump_on_exit`.
  - `sanitize.rs`: Zero-bypass ECMA-48 state machine (`VisibleEscape` + `StripAnsi`/`SafeSgrOnly`, mandatory `\t` expansion, BiDi stripping, `\r` overwrite handling).
  - `theme.rs`, `highlight.rs`, `markdown.rs`, `transcript.rs`: `NO_COLOR`/auto theme, ~300-line line-stateful lexical highlighter, `pulldown-cmark` incremental `committed_bytes` cache, O(log B + viewport_h) direct-to-buffer virtualized renderer, `ScrollAnchor::Bottom|Pinned`, logical gutter-free drag selection, bounded channel + split-urgency coalescing loop.
  - `approval.rs`, `mod.rs`: Full-canvas adaptive Approval Workspace (`>= 110` split vs `< 110` tabbed, off-thread `-U3` diffs via `similar`, `W ⊥ L` priority order, `[LAW]`/`[PROTECTED]`/`Energy > 0` guardrail, Reject-with-Feedback `r`, Law Authorization modal, `/amend`/`/commit`/`/discard`/`/revert`/`/compact`/`/sessions`/`/model`/`/context`), `Composer` + async `@file`/`/` completion, strict `Esc` precedence.

Node 3D (`tests/law_symmetry.rs`, `README.md`, remove legacy `src/`):
- Remove legacy flat `src/` directory completely so `crates/len-core` and `crates/len` are the sole Rust sources.
- Write `README.md` (clean public OSS docs, zero basalt/qwen4/`/var/lib/basalt` references).
- Write `tests/law_symmetry.rs` with 1-to-1 adversarial tests proving every Law I–IV clause: SSRF redirect & DNS rebinding rejection, zero default TLS crates in `Cargo.lock`, capped SSE/metadata/stdin OOM guards, premature EOF rejection, `usage=0` non-poisoning, KV hysteresis + `TurnId` rollback, symlink-cycle & `read_file` >64 KiB pagination, `GovernedUninitialized` & `LiveDiverged` fail-closed, untrusted `lenrek.toml` probe gate + `/amend` pre-probe confirm, `run_command` `P(W')` tampering restore, `EXDEV`-free Unmanaged apply + CAS `/revert`, sync trampoline (`--internal-lenrek-exec` before positional arg clash), ECMA-48 OSC 52/BiDi sanitization, `--json` error stdout, AND an integration test committing a `WorldStep` via `GovernedWorkspace` and verifying the resulting `.lenrek/` proof chain with external `/home/secc/Projects/lenrek/verify.py` (when python3 & userns/landlock are available).

verify_cmd: cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo test --workspace && cargo build && lenrek status --trust-law && ! grep -rn -iE 'basalt|qwen4-uncensored|/var/lib/basalt' crates/ LAW.md README.md tests/ success: 4-gate verification passes (fmt, clippy -D warnings, 2 consecutive workspace test runs, lenrek self-equilibrium E=0), legacy src/ removed, zero basalt strings in source/docs/tests, and verify.py cross-check passes scope: crates/len/src/engine/,crates/len/src/main.rs,crates/len/src/lib.rs,crates/len/src/ui/,tests/,README.md,src/
```

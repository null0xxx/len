# `atlas-weave` Execution Playbook — `len` v1.2 & `lenrek` v0.5

Authoritative frozen specification: [`docs/superpowers/specs/2026-12-16-actor-sandbox-and-local-llm-design.md`](./2026-12-16-actor-sandbox-and-local-llm-design.md).

---

## Prompt 0 — Prerequisite Run in `/home/secc/Projects/lenrek` (`v0.5.0` Sandbox Library Additions)

```text
/atlas-orchestrator:atlas-weave Ground first by dispatching context-scout across LAW.md, AGENTS.md, Cargo.toml, src/lib.rs, src/sandbox.rs, src/fs.rs, tests/, and Section 3 of /home/secc/Projects/len/docs/superpowers/specs/2026-12-16-actor-sandbox-and-local-llm-design.md. Implement the backward-compatible Layer 0 sandbox library additions in `src/sandbox.rs` and `tests/sandbox_actor_tiers.rs` following Section 3 of the frozen spec verbatim:

1) Additive `SandboxExecConfig` fields (`actor_allow_network: bool`, `actor_rw_allow: Vec<PathBuf>`, `ro_bind_from_live: Vec<String>`, all defaulting to v0.4.0 behavior) with strict fail-closed validation matrix across `Profile::Probe`, `Profile::Actor`, and `Profile::ActorHost` in BOTH `build_confined` and `parse_exec_args`.
2) Networked `Profile::Actor` (`actor_allow_network = true`): omits ONLY `CLONE_NEWNET` (retains `NEWUSER|NEWNS|NEWPID|NEWIPC`, `setsid`, `PR_SET_PDEATHSIG`, `NNP`, `ro_bind_protected`, Landlock ABI V3 `FullyEnforced`) and adds OS DNS runtime paths (`/etc/hosts`, `/etc/resolv.conf`, `/etc/host.conf`, `/etc/gai.conf`, `/etc/services`, `/etc/protocols`, `/run/systemd/resolve`, `/run/NetworkManager/resolv.conf`, `/run/resolvconf`) RO via `add_landlock_opt`.
3) `actor_rw_allow` on `Profile::Actor`: validated via `open_allow_entries` labeled `"actor_rw_allow"`, attached to Landlock RW for `Profile::Actor` only.
4) FD-pinned `ro_bind_from_live` (`.git` dir OR git-worktree regular file, `.venv`, `node_modules`, rejecting `.lenrek`, `lenrek.toml`, and `ro_bind_protected` overlaps): open live entry via `openat2(BENEATH|NO_SYMLINKS|NO_XDEV)` before `mount_bind(w_prime, w_live)`, safely create matching stub in `w_prime` if absent, bind-mount live FD onto eclipsed `w_live/<rel>`, verify `(st_dev, st_ino)` identity, remount `MS_BIND|MS_RDONLY` preserving inherited `statvfs` flags, and drop live FDs before `execve`.
5) `Profile::ActorHost` hardening: honor `ro_bind_protected` + `ro_bind_from_live`, call `setsid()`, enter nested `unshare(NEWUSER)` without `NEWNS` when `uid==0 || euid==0` to drop `CAP_SYS_ADMIN` over mountns, and in `run_confined_captured` timeout/cancel kill BOTH `kill_process_group(child_pid, SIGKILL)` (ignoring `ESRCH`) and `child.kill()`.
6) Comprehensive integration tests in `tests/sandbox_actor_tiers.rs` covering all 6 invariant categories.

STRICT INVARIANTS: ZERO changes to `LAW.md`, `src/kernel.rs`, or `verify.py`. Preserve `#![forbid(unsafe_code)]` and `toml = "0.8"`.
verify_cmd: cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test && cargo test && cargo build && ./target/debug/lenrek status --trust-law
success: all 4 lenrek gates pass, zero diff to LAW.md/src/kernel.rs/verify.py, all actor-tier/DNS/ro_bind_from_live/ActorHost tests pass
scope: src/sandbox.rs,tests/
```

**Post-Merge Release Step in `/home/secc/Projects/lenrek`:**  
Bump `version = "0.5.0"` in `Cargo.toml`, run `cargo check --offline`, commit `release: v0.5.0`, tag `v0.5.0`, push `main` + `v0.5.0`, record `git rev-parse v0.5.0^{commit}` as `<LENREK_V0_5_0_REV>`.

---

## Pre-Flight Commit in `/home/secc/Projects/len` (Before Wave 1)

```bash
cd /home/secc/Projects/len
git add docs/superpowers/specs/2026-12-16-actor-sandbox-and-local-llm-design.md docs/superpowers/specs/2026-12-16-atlas-weave-prompts.md
git commit -m "docs(spec): freeze 3-tier actor sandbox and local LLM usability architecture"
```

---

## Prompt 1 — `len` Wave 1 (`/home/secc/Projects/len`): Constitution, Pure Core & Deep `ActorCommandRunner` Seam

```text
/atlas-orchestrator:atlas-weave Ground first by dispatching context-scout across docs/superpowers/specs/2026-12-16-actor-sandbox-and-local-llm-design.md, LAW.md, AGENTS.md, GLOSSARY.md, Cargo.toml, crates/len-core/src/{policy.rs,tools.rs}, and crates/len/src/workspace/{mod.rs,tools.rs,governed.rs,unmanaged.rs,in_memory.rs}. Implement Wave 1 strictly following Sections 1, 2, 4.1, and 4.2 of the frozen spec across 3 file-disjoint nodes:

Node 1A (`Cargo.toml`, `Cargo.lock`, `LAW.md`, `GLOSSARY.md`, `docs/adr/0003-three-tier-actor-sandbox-seam.md`):
- Pin `lenrek` to `rev = "0ed45100cb174ddd00e2ac35656c5cbd41583f36"` (`v0.5.0`, preserving `toml = "0.8"` and zero default TLS crates in `Cargo.lock`).
- Update `LAW.md` Law I.3 (coherent tool-call ceiling 128 / default 32, max_rounds ceiling 64 / default 16) and Law III.4 (3 explicit user-only `ActorSandboxMode` tiers `confined | networked | host`, unbreakable `W'`/`W ⊥ L`/`LEN_API_KEY`/`Profile::Probe` invariants, RO `.git` mount, documented `ActorHost` non-PID-ns boundary).
- Update `GLOSSARY.md` (`ActorSandboxMode`, `ActorCommandRunner`) and write `docs/adr/0003-three-tier-actor-sandbox-seam.md`.

Node 1B (`crates/len-core/src/policy.rs`, `crates/len-core/src/tools.rs`):
- Preserve `#![no_std]`, `#![forbid(unsafe_code)]`, and strictly 4 pure deps.
- Add `ActorSandboxMode { Confined, Networked, Host }` (`is_more_permissive_than`, `allows_network`, `as_str`), `CorePolicy.actor_sandbox_mode`, `MAX_TOOL_CALLS_PER_TURN_CEILING = 128`, `MAX_ROUNDS_CEILING = 64`.
- Add optional `cwd` and `1..=1800` `timeout_secs` to `run_command` tool schema with deterministic `BTreeMap` order and unit tests.

Node 1C (`crates/len/src/workspace/actor.rs`, `crates/len/src/workspace/{mod.rs,tools.rs,governed.rs,unmanaged.rs,in_memory.rs}`):
- Implement deep module `workspace/actor.rs` with `ActorCommandRunner` seam + 2 real adapters (`LenrekActorRunner` and `MockActorRunner`), keeping `WorkspaceConfig` pure `Clone + PartialEq + Eq` (inject runner via `open_with_runner`, preserve `test_helper` for existing `helper_exe` tests).
- Implement `build_actor_env` (unbreakable `LEN_API_KEY` strip across all 3 tiers including `Host`, auto `CARGO_HOME` & `RUSTUP_HOME` export when `~/.cargo`/`~/.rustup` are covered by `read_allow`/`rw_allow` even when unset in host env), `cwd` validation, and crash-safe RAII `RoMountStubGuard` removing only newly created empty RO mountpoint stubs before `clean_denied_paths_in_shadow`.
- Fix `GovernedWorkspace::exec_run_command_impl` shadow-mode copy-paste bug (`governed.rs:893-897`).
- Add comprehensive unit tests across `actor.rs`, `governed.rs`, and `unmanaged.rs`.

verify_cmd: cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo test --workspace && cargo check -p len-core --no-default-features && ! grep -E '"(rustls|native-tls|openssl|tokio-rustls)"' Cargo.lock
success: LAW.md/GLOSSARY.md/ADR-0003 updated, lenrek v0.5.0 pinned, len-core #![no_std], ActorCommandRunner deep seam + 2 adapters + RoMountStubGuard + governed shadow fix implemented, zero default TLS, 2 consecutive workspace test passes
scope: Cargo.toml,Cargo.lock,LAW.md,GLOSSARY.md,docs/adr/0003-three-tier-actor-sandbox-seam.md,crates/len-core/,crates/len/src/workspace/
```

---

## Prompt 2 — `len` Wave 2 (`/home/secc/Projects/len`): Config, Provider/Engine Ergonomics, CLI/TUI & `tests/law_symmetry.rs`

```text
/atlas-orchestrator:atlas-weave Ground first by dispatching context-scout across docs/superpowers/specs/2026-12-16-actor-sandbox-and-local-llm-design.md, LAW.md, crates/len/src/{config.rs,provider/,engine/,ui/}, and tests/law_symmetry.rs. Implement Wave 2 strictly following Sections 4.3 and 4.4 of the frozen spec across 3 file-disjoint nodes:

Node 2A (`crates/len/src/config.rs`, `crates/len/src/provider/{mod.rs,wire.rs}`, `crates/len/src/engine/{mod.rs,driver.rs}`):
- Add `[sandbox]` (`mode`, `read_allow` merged with legacy `actor_read_allow`, `rw_allow`, `env_allow` rejecting `LEN_API_KEY`, `ro_workspace_mounts = [".git"]`, `max_command_timeout_secs = 600` in `1..=1800`), `[provider]` timeouts, bounded `generation.extra_body` (validated from `toml::Value` rejecting `Datetime`/non-finite/depth>4/keys>32/>16 KiB/reserved keys `messages|tools|stream|model`), and aligned `tools.max_rounds` (`1..=64`) / `max_tool_calls_per_turn` (`..=128`).
- Merge `extra_body` in `provider/wire.rs` and wire `UiCommand::SetActorSandboxMode` + session-scoped `CommandApprovalDecision { op_id, approved, approve_for_session }` (resetting session approval whenever switching to a more permissive sandbox tier or `/new`) + `Timings` propagation in `engine/`.

Node 2B (`crates/len/src/ui/{cli.rs,oneshot.rs,tui/mod.rs,tui/approval.rs}`):
- Add `--actor-sandbox <confined|networked|host>` and bounded repeatable `--include <path>` (`<= 1 MiB`/file, `<= 4 MiB` total, `SafeDir` for relative / `O_NOFOLLOW` regular-file for absolute, nonce `<included_file path="..." boundary="...">`, exit `2` on non-prompt subcommands or bare TUI).
- Expose `timings` and `actor_sandbox_mode` in `--json`/`--stream-json` and TUI turn footer; add `/sandbox`, danger-highlighted `CommandApprovalModal` with `[a] Approve for session`, and read-only `len doctor` audit of sandbox tier, DNS files, and allowlist paths.

Node 2C (`tests/law_symmetry.rs`, `README.md`):
- Add 1-to-1 adversarial end-to-end tests proving: default `confined` blocks loopback TCP; `--actor-sandbox networked` connects to loopback TCP while preserving Landlock V3 + `ro_bind_protected` + `P(W')` restore + `LEN_API_KEY` strip + RO `.git` mount (`EROFS` on write, clean stub removal); `--actor-sandbox host` preserves live-disk eclipse + `ro_bind_protected` + `P(W')` restore + `LEN_API_KEY` strip; repo `lenrek.toml` cannot escalate sandbox tier/allowlists; `--include` caps & symlink/binary rejection; `extra_body` forwarding & reserved-key exit `2`; session-approval reset on tier escalation; and `len doctor` audit.
- Update `README.md` with vendor-free docs for `[sandbox]`, `--actor-sandbox`, `--include`, `extra_body`, and benchmarking output.

verify_cmd: cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace && cargo test --workspace && cargo check -p len-core --no-default-features && ! grep -E '"(rustls|native-tls|openssl|tokio-rustls)"' Cargo.lock && lenrek status --trust-law && cargo run --quiet -p len -- doctor
success: all 4 verification gates pass (fmt, clippy -D warnings, 2 consecutive full workspace test runs with all new law_symmetry tests, len-core no_std, zero default TLS, lenrek status E=0, len doctor clean)
scope: crates/len/src/config.rs,crates/len/src/provider/,crates/len/src/engine/,crates/len/src/ui/,tests/law_symmetry.rs,README.md
```

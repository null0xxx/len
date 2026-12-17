# `len` v1.2 & `lenrek` v0.5 — Three-Tier Actor Sandbox & Full Local-LLM Usability Architecture

**Date:** 2026-12-16  
**Repositories:** `/home/secc/Projects/lenrek` (`v0.4.0` -> `v0.5.0`) + `/home/secc/Projects/len` (`v1.1.0` -> `v1.2.0`)  
**Status:** Frozen Architecture Specification (Authoritative Blueprint for `LAW.md`, `GLOSSARY.md`, `ADR-0003`, and `atlas-weave` Execution)

---

## 1. Intent, Why, and Non-Negotiable Laws

`len` v1.1 enforces full local sovereignty and `W ⊥ L` workspace governance, but three concrete implementation constraints prevent 100% real-world evaluation of local LLMs, custom inference engines, and custom models:

1. **Unconditional `CLONE_NEWNET` + missing OS DNS files in `Profile::Actor`** (`lenrek/src/sandbox.rs:707-728,1278-1283`, `len/crates/len/src/workspace/tools.rs:1817-1906`): every `run_command` has zero internet, zero LAN, and zero `127.0.0.1` loopback access; `/etc/resolv.conf` (symlink to `../run/systemd/resolve/stub-resolv.conf`), `/etc/hosts`, `/etc/host.conf`, `/etc/gai.conf`, `/etc/services`, `/etc/protocols`, and `/run/systemd/resolve` are absent from Landlock `sys_ro`.
2. **Broken toolchain/environment plumbing & eclipsed ignored subtrees in `W'`**:
   - `resolve_allowed_cargo_home_from_env` (`crates/len/src/workspace/tools.rs:1913-1964`) only exports `CARGO_HOME` if host `CARGO_HOME` env is already set (standard `~/.cargo` installs do not set it), `RUSTUP_HOME` is never exported, and `HOME` is set to empty `run_tmp/home`.
   - There is no user-only `rw_allow` (required for `cargo`'s `.package-cache` lock, `pip`/`uv`/`npm` caches) and no user-only `env_allow`.
   - `W'` materializes only tracked files (`base_tree`), so `.git`, `node_modules`, `.venv`, and `target` vanish inside `mount_bind(w_prime, w_live)` — breaking `git status`/`diff`/`log`, `pytest`, `npm test`, etc.
   - Copy-paste bug in `crates/len/src/workspace/governed.rs:893-897` rejects `run_command` in `ExecutionMode::Shadow` with `"commit_amend forbidden in shadow mode"`.
3. **Evaluation & ergonomics gaps**: `--include <path>` (promised by `LAW.md` Law I.1) is unimplemented; `CommandApprovalModal` lacks sandbox-tier visibility and session-scoped approval; `run_command` lacks workspace-relative `cwd` and configurable timeout ceiling; `tools.max_rounds` (`32`) and `MAX_TOOL_CALLS_PER_TURN` (`32`) restrict long agent test loops; provider timeouts and generic `generation.extra_body` cannot be configured; `Timings` (`prompt_per_second`, `predicted_per_second`, `cache_n`, `wall_ms`) are not surfaced in `--json`/`--stream-json`/TUI.

### Non-Negotiable Law Invariants (Zero Regressions)
- **`lenrek` (`LAW.md` Laws I–IV):** ZERO changes to `lenrek/LAW.md`, `lenrek/src/kernel.rs`, or `lenrek/verify.py`. `Profile::Probe` remains 100% locked down (`CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWIPC` + Landlock ABI V3 `FullyEnforced` + `setsid` + `PR_SET_PDEATHSIG(SIGKILL)` + `PR_SET_NO_NEW_PRIVS`). Default `lenrek run` / `lenrek amend` CLI behavior is byte-identical.
- **`len` Law I:** Zero vendor hardcoding, zero public LLM egress (`LocalHttpProvider` stays `loopback` | `private`), zero default TLS crates in `Cargo.lock`, zero `.len/` dotfiles, immutable `[system_prompt + tools]` prefix, bounded caps before allocation.
- **`len` Law II:** `crates/len-core` remains `#![no_std]` + `extern crate alloc` + `#![forbid(unsafe_code)]` with strictly the same 4 pure dependencies (`serde`, `serde_json`, `unicode-segmentation`, `unicode-width`).
- **`len` Law III:** Default `sandbox.mode = "confined"` preserves 100% of existing default Law III.4 behavior (`CLONE_NEWNET`, zero host RW, Landlock ABI V3, `env -i`). Escalated tiers (`networked`, `host`) and all `read_allow`/`rw_allow`/`env_allow`/`ro_workspace_mounts` come **exclusively** from trusted user `$XDG_CONFIG_HOME/len/config.toml`, CLI flags, or interactive TUI — **never** from untrusted repo `lenrek.toml`. Across **all 3 tiers**, live `W` is eclipsed by `W'`, `ro_bind_protected` + post-command `P(W')` hash verification & CAS restore remain active, universal write deny-list (`.git/**`, `.lenrek/**`) remains active, and `LEN_API_KEY` is unconditionally scrubbed.
- **`len` Law IV:** Synchronous `fn main() -> ExitCode` trampoline, unified `EngineDriver`, zero-bypass ECMA-48 sanitizer, frozen exit codes, and 4-gate CI bar.

---

## 2. Deep-Module Architecture (`codebase-design`)

### Three Explicit Actor Sandbox Tiers (`ActorSandboxMode`)
Pure `Copy` enum in `crates/len-core/src/policy.rs`:

| Tier | Default | Namespaces & Landlock | Filesystem & Live `W` | Network | Env & Secrets |
|---|---|---|---|---|---|
| `confined` | **Yes** | `NEWUSER\|NEWNS\|NEWNET\|NEWPID\|NEWIPC` + Landlock V3 `FullyEnforced` + `setsid` + `PDEATHSIG` + `NNP` | `W'` + `run_tmp` RW; OS runtime + user `read_allow` RO; `ro_bind_protected` + `ro_bind_from_live` RO | None (`CLONE_NEWNET`) | `env -i` + baseline + auto `CARGO_HOME`/`RUSTUP_HOME` (if allowed) + user `env_allow` minus secret deny-list |
| `networked` | Opt-in | `NEWUSER\|NEWNS\|NEWPID\|NEWIPC` + Landlock V3 `FullyEnforced` + `setsid` + `PDEATHSIG` + `NNP` (**only `CLONE_NEWNET` omitted**) | `W'` + `run_tmp` + user `rw_allow` RW; OS runtime + OS DNS files + user `read_allow` RO; `ro_bind_protected` + `ro_bind_from_live` RO | **Full host network** (internet, LAN, `127.0.0.1`) | Same as `confined` (strictly scrubs `LEN_API_KEY` and secret deny-list) |
| `host` | Explicit opt-in | `NEWUSER\|NEWNS` + nested `NEWUSER` if `euid == 0` (drops `CAP_SYS_ADMIN` over mountns!) + `mount_bind(w_prime, w_live)` + `ro_bind_protected` + `ro_bind_from_live` + `setsid` + `PDEATHSIG` + `NNP` | Live `W` & `.lenrek/` eclipsed by `W'`; protected + `ro_bind_from_live` RO; host FS accessible (no Landlock) | Full host network + Unix sockets | Host env minus **unbreakable secret deny-list** (`LEN_API_KEY` unconditionally stripped) |

**Documented kernel boundary for `host` tier:** Because `host` does not enter `CLONE_NEWPID`, cancellation/timeout sends `SIGKILL` to BOTH the child process group (`kill_process_group(child_pid, Signal::KILL)`) AND the direct child PID (`child.kill()`) to close the pre-`setsid()` race; however, a descendant that explicitly calls `setsid()` to create a new session cannot be kernel-reaped like a PID-1 namespace. `confined` and `networked` retain full `CLONE_NEWPID` atomic reaping.

---

## 3. Layer 0 Specification — `lenrek` `v0.5.0` (`/home/secc/Projects/lenrek`)

**Scope:** `src/sandbox.rs`, `tests/sandbox_captured.rs` (ZERO edits to `LAW.md`, `src/kernel.rs`, `verify.py`, or `Cargo.toml`; `#![forbid(unsafe_code)]` preserved; `tests/sandbox_captured.rs` already uses `[[test]] harness = false` for `/proc/self/exe` trampoline dispatch).

### 3.1 Additive `SandboxExecConfig` Fields
```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxExecConfig {
    pub exec_arg: String,
    pub init_arg: String,
    pub ro_bind_protected: bool,
    pub actor_read_allow: Vec<PathBuf>,
    /// Allow host network namespace on `Profile::Actor` (omits ONLY `CLONE_NEWNET`;
    /// retains `NEWPID`, `NEWIPC`, Landlock ABI V3 `FullyEnforced`, and adds OS DNS runtime paths RO).
    /// Forbidden (`Err(LenrekError::Invalid)`) on `Profile::Probe` and `Profile::ActorHost`.
    pub actor_allow_network: bool,
    /// Host RW allowlist strictly for `Profile::Actor` (validated with `open_allow_entries`,
    /// labeled `"actor_rw_allow"`, outside `w_live`, no symlinks, no bare `~` or `/`).
    /// Forbidden on `Profile::Probe` and `Profile::ActorHost`.
    pub actor_rw_allow: Vec<PathBuf>,
    /// Workspace-relative paths (e.g. `.git`, `.venv`, `node_modules`) to bind-mount READ-ONLY
    /// from live `w_live` onto `w_prime` inside `CLONE_NEWNS` (never mutating live `w_live`).
    /// Permitted on `Profile::Actor` and `Profile::ActorHost`; forbidden on `Profile::Probe`.
    pub ro_bind_from_live: Vec<String>,
}
```
`Default::default()` sets `actor_allow_network: false`, `actor_rw_allow: Vec::new()`, `ro_bind_from_live: Vec::new()` — byte-identical to `v0.4.0`.

### 3.2 Strict Profile & CLI Arg Enforcement (`build_confined` & `parse_exec_args`)
New internal exec flags (parsed in `parse_exec_args`):
- `--actor-net` (bool flag)
- `--actor-rw <path>` (repeatable)
- `--ro-live <rel>` (repeatable)

Hard validation matrix (enforced in BOTH `build_confined` returning `Err(LenrekError::Invalid)` AND `parse_exec_args` returning `None`):
| Flag / Field | `Profile::Probe` | `Profile::Actor` | `Profile::ActorHost` |
|---|---|---|---|
| `--read`, `--rw` | Allowed | Forbidden | Forbidden |
| `--actor-read`, `--actor-rw`, `--actor-net` | Forbidden | Allowed | Forbidden |
| `--ro-bind`, `--ro-live` | Forbidden | Allowed | Allowed |

Additionally, for `--ro-live` (`ro_bind_from_live`):
- Every entry is validated via `normalize_rel_path` and deduplicated (`deduplicate_rel_paths`).
- Any entry equal to `STORE_DIR` (`.lenrek`) or starting with `.lenrek/`, or equal to `CONFIG_FILE` (`lenrek.toml`), or overlapping (prefix/ancestor/equal) any `ro_bind_protected` path MUST fail closed with `Err(LenrekError::Invalid)`.

### 3.3 Networked `Profile::Actor` & OS DNS Runtime Paths
1. In `exec_child`:
   ```rust
   let mut flags = UnshareFlags::NEWUSER | UnshareFlags::NEWNS;
   if ea.prof != Profile::ActorHost {
       flags |= UnshareFlags::NEWPID | UnshareFlags::NEWIPC;
       if !(ea.prof == Profile::Actor && ea.actor_allow_network) {
           flags |= UnshareFlags::NEWNET;
       }
   }
   ```
2. Forward `--actor-net` and `--actor-rw` to `exec_init` child command when `ea.prof == Profile::Actor`.
3. In `exec_init` -> `apply_landlock(..., rw_kind: &str, allow_network_dns: bool)`:
   - Pass `"rw_allow"` for `Profile::Probe` and `"actor_rw_allow"` for `Profile::Actor` so error messages distinguish repo vs host RW allowlists.
   - When `allow_network_dns == true` (ONLY `Profile::Actor` with `actor_allow_network == true`), additionally call `add_landlock_opt` (RO only) for OS DNS/network-resolution runtime paths:
     ```rust
     const NET_DNS_RO: &[&str] = &[
         "/etc/hosts",
         "/etc/resolv.conf",
         "/etc/host.conf",
         "/etc/gai.conf",
         "/etc/services",
         "/etc/protocols",
         "/run/systemd/resolve",
         "/run/NetworkManager/resolv.conf",
         "/run/resolvconf",
     ];
     ```
     (`add_landlock_opt` uses `PathFd::new` + `fstat` — strictly for hardcoded OS runtime paths, safely resolving distro symlinks such as `/etc/resolv.conf -> ../run/systemd/resolve/stub-resolv.conf` while silently skipping absent paths.)

### 3.4 FD-Pinned `ro_bind_from_live` Syscall Sequence (Zero Symlink Escape, Zero Live Mutation)
Inside `exec_child` (for `Profile::Actor` and `Profile::ActorHost` when `!ea.ro_live.is_empty()`):
1. **Before `mount_bind(&w_prime, &w_live)`**, open `live_root_fd = open(&w_live, PATH | DIRECTORY | NOFOLLOW | CLOEXEC)` and `live_st = fstat(&live_root_fd)`.
2. For each deduplicated relative path `rel` in `ea.ro_live`:
   - Open `src_fd = openat2(&live_root_fd, rel, PATH | CLOEXEC, empty, BENEATH | NO_SYMLINKS | NO_XDEV)`.
     - On `Errno::NOENT | Errno::NOTDIR`: skip cleanly (path absent on live disk).
     - On `Errno::LOOP | Errno::XDEV` or any other error: fail closed!
   - `src_st = fstat(&src_fd)`: allow ONLY `FileType::Directory` or `FileType::RegularFile` (supports both `.git/` directories AND git worktree `.git` regular files; refuses symlinks/FIFOs/devices/cross-dev!).
   - Record `(rel, src_fd, src_st, is_dir)`.
3. **Ensure safe target mountpoint inside `w_prime`** (strictly via `w_prime_fd = open(&w_prime, PATH | DIRECTORY | NOFOLLOW | CLOEXEC)` and `openat2(..., BENEATH | NO_SYMLINKS | NO_XDEV)`):
   - Walk parent segments safely (creating missing parent dirs `0o700` via `mkdirat` if needed, failing closed on any symlink/non-dir/cross-dev).
   - Check leaf with `statat(&parent_fd, leaf, SYMLINK_NOFOLLOW)`:
     - If absent (`ENOENT`): create matching empty stub (`mkdirat(..., 0o700)` if `is_dir`, or `openat(..., CREAT | EXCL | NOFOLLOW | WRONLY, 0o600)` empty regular file if `!is_dir`).
     - If present: verify `FileType` matches `is_dir` (refuse symlink/type mismatch/cross-dev!).
4. Perform `mount_bind(&w_prime, &w_live)` (eclipsing live `W` and `.lenrek/`).
5. Apply `apply_ro_bind_mounts(&w_live, &ea.ro_bind)` (if non-empty).
6. For each opened `(rel, src_fd, src_st, is_dir)`:
   - Open target mountpoint inside eclipsed `w_live` via `openat2(&eclipsed_w_live_fd, rel, PATH | CLOEXEC, empty, BENEATH | NO_SYMLINKS | NO_XDEV)` -> `dst_fd`.
   - Verify `dst_fd` is not a symlink and matches `is_dir`.
   - `mount_bind(format!("/proc/self/fd/{}", src_fd.as_raw_fd()), format!("/proc/self/fd/{}", dst_fd.as_raw_fd()))`.
   - Re-open mounted path via `openat2(&eclipsed_w_live_fd, rel, PATH | CLOEXEC, empty, BENEATH | NO_SYMLINKS)` -> `mp_fd`, verify `(mp_st.st_dev, mp_st.st_ino) == (src_st.st_dev, src_st.st_ino)`.
   - `statvfs(&mp_proc)` -> `mount_remount(&mp_proc, inherited | MountFlags::BIND | MountFlags::RDONLY, "")`.
   - Drop `src_fd`, `dst_fd`, `mp_fd` immediately so zero live-workspace FDs leak past `execve`!

> **Stub Cleanup Ownership:** `lenrek` `exec_child` does NOT mutate `w_prime` after child exit (because `exec_child` may be `SIGKILL`ed on timeout/cancel). Instead, the caller (`len`'s `LenrekActorRunner`) records preexisting paths in `w_prime` before invocation and runs a RAII `Drop` guard after `run_confined_captured` returns to unlink ONLY newly created empty stubs (`unlinkat(..., REMOVEDIR)` for dirs, `unlinkat(..., empty)` for 0-byte stub files) BEFORE `clean_denied_paths_in_shadow` runs!

### 3.5 `Profile::ActorHost` Hardening
In `exec_child` when `ea.prof == Profile::ActorHost`:
1. Apply `apply_ro_bind_mounts(&w_live, &ea.ro_bind)` if `!ea.ro_bind.is_empty()` and `ro_bind_from_live` mounts above.
2. Call `setsid()?` so the process leads its own process group (`pgid == pid`).
3. If `getuid().is_root() || geteuid().is_root()`, enter a nested `unshare(UnshareFlags::NEWUSER)` without `NEWNS` (writing `setgroups="deny"`, `uid_map`, `gid_map`, re-arming `PR_SET_PDEATHSIG(SIGKILL)`) to drop `CAP_SYS_ADMIN` over the mount namespace before `set_no_new_privs(true)` + `cmd.exec()`.
4. In `run_confined_captured` timeout/cancel kill helper: for `Profile::ActorHost`, invoke BOTH `rustix::process::kill_process_group(Pid::from_child(&child), Signal::KILL)` (ignoring `ESRCH` if `setsid` hasn't executed yet) AND `child.kill()`.

---

## 4. Layer 1–4 Specifications — `len` `v1.2.0` (`/home/secc/Projects/len`)

### 4.1 Layer 1 — `crates/len-core` (`#![no_std]` + `alloc` + 4 pure deps)
- `crates/len-core/src/policy.rs`:
  - `pub const MAX_TOOL_CALLS_PER_TURN_CEILING: usize = 128;` (keep `MAX_TOOL_CALLS_PER_TURN = 32` as default; `MAX_ROUNDS_CEILING = 64`, default `16`).
  - Pure enum `ActorSandboxMode { #[default] Confined, Networked, Host }` (`#[serde(rename_all = "kebab-case")]`) with `as_str(self) -> &'static str`, `allows_network(self) -> bool`, `is_more_permissive_than(self, other: Self) -> bool`.
  - Add `pub actor_sandbox_mode: ActorSandboxMode` to `CorePolicy` (default `Confined`).
- `crates/len-core/src/tools.rs`:
  - Add optional `"cwd"` string property to `run_command` schema (`"Optional workspace-relative working directory (default '.')."`), deterministic `BTreeMap` order.
  - Update `run_command` `timeout_secs` schema maximum to `1800` (clamped at runtime by host config `sandbox.max_command_timeout_secs`).

### 4.2 Layer 2 — Deep Module & Internal Seam: `crates/len/src/workspace/actor.rs`
- **External Seam (`Workspace` trait in `workspace/mod.rs`):**
  - Keep `WorkspaceConfig` pure data (`Clone, PartialEq, Eq`) by adding `pub actor_sandbox: ActorSandboxPolicy` (`mode`, `read_allow`, `rw_allow`, `env_allow`, `ro_workspace_mounts`, `max_command_timeout_secs`, `cargo_home`) and keeping `actor_read_allow` synced/deprecated cleanly.
  - Add `fn actor_sandbox_mode(&self) -> ActorSandboxMode;` and `fn set_actor_sandbox_mode(&mut self, mode: ActorSandboxMode);` to `Workspace`.
  - Provide `GovernedWorkspace::open_with_runner(root, config, runner: Arc<dyn ActorCommandRunner>)` and `UnmanagedWorkspace::open_with_runner(root, config, runner)` (with `open(...)` defaulting to `Arc::new(LenrekActorRunner)`). Preserve `test_helper` for existing `helper_exe` real-kernel unit tests.
- **Internal Seam (`ActorCommandRunner` in `workspace/actor.rs`):**
  ```rust
  pub trait ActorCommandRunner: Send + Sync {
      fn run(
          &self,
          req: &ActorCommandRequest<'_>,
          cancel_fd: Option<BorrowedFd<'_>>,
      ) -> Result<ConfinedOutput, WorkspaceError>;
  }
  ```
  - **Adapter 1 (`LenrekActorRunner`):**
    1. Validates `cwd_rel` via `normalize_dir_path` and checks it resolves inside `w_prime` via `open_dir_safe` (refusing symlinks/traversal/missing dir).
    2. Maps `ActorSandboxMode`:
       - `Confined` -> `Profile::Actor`, `actor_allow_network = false`, `actor_rw_allow = []`.
       - `Networked` -> `Profile::Actor`, `actor_allow_network = true`, `actor_rw_allow = validated_rw_allow`.
       - `Host` -> `Profile::ActorHost`, `ro_bind_protected = req.ro_bind_protected`, `ro_bind_from_live = effective_ro_mounts`.
    3. **Secret-Scrubbed Environment Synthesis (`build_actor_env`):**
       - Unbreakable secret deny-list: `LEN_API_KEY` is ALWAYS stripped across all 3 tiers (including `Host`) and rejected by config validation in `env_allow`.
       - For `Confined` / `Networked`: starts from `env -i` with `PATH`, `HOME=<run_tmp>/home`, `TMPDIR=<run_tmp>`, `PWD=<effective_cwd>`, `CARGO_TARGET_DIR=<w_live>/target`, `TERM`/`LANG`/`LC_ALL` + validated `env_allow` (from host env, never `LEN_API_KEY`) + automatic `CARGO_HOME` and `RUSTUP_HOME` export whenever `~/.cargo` (or host `CARGO_HOME`) / `~/.rustup` (or host `RUSTUP_HOME`) is covered by `read_allow` OR `rw_allow` (even when host env does not export `CARGO_HOME` / `RUSTUP_HOME`!).
       - For `Host`: wraps command with `env -u LEN_API_KEY` (preserving host env/PATH/HOME/toolchains while guaranteeing `LEN_API_KEY` never enters the child process, and setting `PWD=<effective_cwd>` + `TMPDIR=<run_tmp>`).
    4. **Crash-Safe RO-Mount Stub Guard (`RoMountStubGuard`):**
       - Before `run_confined_captured`, probes `w_prime` via `SafeDir` (`statat(..., SYMLINK_NOFOLLOW)`) for each path in `effective_ro_mounts` to record which paths did NOT exist in `w_prime` (plus newly created parent dirs if nested).
       - On `Drop` (normal exit, error, timeout, cancel), removes ONLY newly created empty stubs (`unlinkat(..., REMOVEDIR)` for dirs, `unlinkat(..., empty)` for 0-byte regular files) — guaranteeing `clean_denied_paths_in_shadow` never trips on RO `.git` mount stubs while still catching genuine actor `.git` creation when no live `.git` existed!
  - **Adapter 2 (`MockActorRunner`, `#[cfg(test)]`):** captures resolved `ActorCommandRequest`, effective `Profile`, `SandboxExecConfig`, and env map for fast deterministic tests without requiring kernel userns.
- **Shadow-mode bugfix (`governed.rs:893-897`):** Remove the erroneous `if self.config.execution_mode == ExecutionMode::Shadow { return Err(WorkspaceError::Rejected("commit_amend forbidden in shadow mode")) }` check from `exec_run_command_impl`.

### 4.3 Layer 3 — Config, Provider & Engine (`config.rs`, `provider/`, `engine/`)
- **`config.rs` (`schema_version = 1`, `#[serde(deny_unknown_fields)]`, 100% backward-compatible):**
  - `[sandbox]` table:
    - `mode = "confined"` (`"confined" | "networked" | "host"`)
    - `read_allow = []` (merged with backward-compatible top-level `actor_read_allow`)
    - `rw_allow = []` (absolute or `~/...`, no `..`, no NUL, no bare `~` or `/`)
    - `env_allow = []` (valid ASCII POSIX env var names `[A-Za-z_][A-Za-z0-9_]*`, unconditionally rejecting `LEN_API_KEY`)
    - `ro_workspace_mounts = [".git"]` (valid relative paths via `normalize_rel_path`, rejecting `.lenrek` and `lenrek.toml`)
    - `max_command_timeout_secs = 600` (`1..=1800`)
  - `[provider]` table:
    - `connect_timeout_secs = 10` (`1..=120`)
    - `first_event_timeout_secs = 300` (`5..=3600`)
    - `stream_idle_timeout_secs = 90` (`5..=3600`)
  - `[generation]`:
    - `extra_body: BTreeMap<String, serde_json::Value>` (deserialized via `toml::Value` -> validated JSON converter rejecting TOML `Datetime` and non-finite floats, max `32` top-level keys, max nesting depth `4`, max serialized JSON `16 KiB`, unconditionally rejecting reserved keys `messages`, `tools`, `stream`, `model`).
  - `[tools]`:
    - `max_rounds` valid `1..=64` (default `16`), `max_tool_calls_per_turn` valid `max_tool_calls_per_round..=128` (default `32`), `default_command_timeout_secs` valid `1..=sandbox.max_command_timeout_secs` (default `120`).
- **`provider/wire.rs`:** merge `extra_body` entries into `build_chat_completion_payload` (skipping keys in `disabled_fields`, never overwriting `messages`/`tools`/`stream`/`model`).
- **`engine/`:**
  - Add `UiCommand::SetActorSandboxMode(ActorSandboxMode)` (rejected while an op is active; updates both `Engine`/`CorePolicy` and `Workspace`; **resets `session_commands_approved = false` whenever `new_mode.is_more_permissive_than(old_mode)`**).
  - Extend `UiCommand::CommandApprovalDecision { op_id, approved, approve_for_session: bool }` (session approval stays strictly in memory, cleared on `/new` or sandbox escalation).
  - Include `actor_sandbox_mode` in `StatusSnapshot` and `CommandApprovalRequest` (plus optional `cwd`), and propagate `Timings` on turn completion.

### 4.4 Layer 4 — CLI, Oneshot, TUI & `len doctor` (`ui/`)
- **`cli.rs` & `oneshot.rs`:**
  - `--actor-sandbox <confined|networked|host>` global flag.
  - `--include <path>` repeatable global flag:
    - Fails closed with exit `2` (`invalid_arguments`) if passed alongside non-prompt subcommands (`health`, `status`, `config`, `doctor`, `sessions`, `revert`, `init`, `gc`, `replay`, `update`) or when launching TUI with neither `-p`/`--prompt-file` nor piped stdin.
    - Relative paths resolve strictly inside `--workspace` via `SafeDir` (`open_file_ro_safe`); absolute paths open strictly via `O_NOFOLLOW | O_NONBLOCK` + `fstat(RegularFile)` + UTF-8/no-NUL check.
    - Bounded per-file (`<= 1 MiB`) AND combined across all `--include` files (`<= 4 MiB` total, matching Law I.3 `MAX_STDIN_BYTES`), formatted with random 16-hex nonce boundaries (`<included_file path="..." boundary="...">...</included_file>`) prepended to the user prompt (preserving immutable `[system_prompt + tools]` prefix).
  - Include `timings` (`prompt_per_second`, `predicted_per_second`, `cache_n`, `wall_ms`) and `actor_sandbox_mode` in `--json` and `--stream-json` (`schema_version: 1`).
  - `len doctor` (strictly read-only): audit `sandbox.mode`, OS DNS files (`/etc/resolv.conf`, `/etc/hosts`), and each configured `sandbox.read_allow` / `sandbox.rw_allow` path (exists, non-symlink, outside workspace).
- **`ui/tui/`:**
  - `/sandbox <confined|networked|host>` slash command + completion + masthead badge (`[HOST]` danger-highlighted).
  - `CommandApprovalModal` displays sandbox tier (`confined` / `networked` / `HOST (no Landlock)` danger-highlighted), optional `cwd`, and `[y/Enter] Approve · [a] Approve for session · [n/Esc] Deny`.
  - Turn metrics footer displays `tok/s` and `cache_n` when reported by the local inference server.

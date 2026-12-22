# `len`

Sovereign, law-driven local LLM terminal and coding agent built backwards from formal invariants in [`LAW.md`](LAW.md).

`len` keeps plain chat and read-only inspection instant and zero-friction, while confining every workspace mutation and shell command inside an isolated shadow (`W'`) enforced by the Rust type system, Linux user/mount/network/PID/IPC namespaces, Landlock ABI V3, and [`lenrek`](https://github.com/null0xxx/lenrek) proof-carrying governance.

## Quick Install (Linux x86_64)

```bash
curl -fsSL https://lensys.org/install.sh | sh
```

The installer ([`scripts/install.sh`](scripts/install.sh)) downloads the latest GitHub Release binary and `SHA256SUMS` over HTTPS (`--tlsv1.2`), strictly verifies the SHA-256 digest before installing atomically to `~/.local/bin/len` (override with `LEN_INSTALL_DIR` or `LEN_VERSION`). Once installed, explicit manual checks and upgrades run via `len update --check` and `len update`.

---

## Architecture

`len` is structured as a two-crate `#![forbid(unsafe_code)]` Rust workspace (Edition 2024):

| Crate | Purpose | Purity & Dependencies |
|---|---|---|
| [`crates/len-core`](crates/len-core) | `#![no_std]` + `alloc` Sans-I/O state machine, transcript/KV-cache manager, SSE codec, edit matcher, and grapheme composer | Depends **only** on `serde`, `serde_json`, `unicode-segmentation`, and `unicode-width`; zero `std::fs`/`net`/`process`/`env`/`HashMap`/`Instant` |
| [`crates/len`](crates/len) | Native binary shell (`fn main() -> ExitCode` synchronous trampoline), `EngineDriver`, HTTP/SSE adapter, `Workspace` adapters, XDG JSONL store, CLI, and Ratatui TUI | Pins upstream [Lenrek commit b09a084](https://github.com/null0xxx/lenrek/commit/b09a084437c06804632e33b99e449b101a9c3377) (package 0.5.0) and `toml = "0.8"` for TOML 1.0.0 and offline proof-chain parity |

Key structural guarantees:

- **Zero default TLS**: `default = []` links zero TLS crates (`rustls`, `native-tls`, `openssl`, `tokio-rustls` are absent from the default dependency graph). `https://` endpoints require opting into `--features tls`.
- **Zero workspace dotfiles**: `len` never creates `.len/` inside any repository (`.lenrek/` belongs solely to `lenrek`). All `len` config, sessions, undo CAS, shadows, and flight logs live under XDG directories (`0700` dirs, `0600` files opened with `O_NOFOLLOW`).
- **Zero vendor hardcoding**: No built-in vendor branding, model identifiers, cloud providers, telemetry, OAuth, embedded runtimes, or silent prompt auto-discovery (`.cursorrules`, etc.).

See [`GLOSSARY.md`](GLOSSARY.md) for canonical terminology and [`docs/adr/0001-two-crate-sans-io-lenrek.md`](docs/adr/0001-two-crate-sans-io-lenrek.md) for the architecture decision record.

---

## The Four Laws (Summary)

Full normative clauses live in [`LAW.md`](LAW.md):

1. **Law I — Local Sovereignty, Zero Hidden Egress & Transparent Wire**:
   - Read-only `RuntimeConfig::load` with generic built-in defaults (`http://127.0.0.1:8080/v1`, auto-discovered model, `network_policy = "loopback"`).
   - Outbound HTTP enforces `.no_proxy()`, `.redirect(Policy::none())`, `.http1_only()`, `.pool_max_idle_per_host(0)`, and custom DNS resolution blocking public routable IPs (`loopback` permits `127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`, `localhost`, UDS; opt-in `private` adds RFC1918, RFC6598, IPv6 ULA/link-local).
   - Optional `LEN_API_KEY` bearer auth is refused over non-loopback plaintext HTTP unless `allow_plaintext_auth = true`.
   - Byte-identical `[system_prompt + tools]` prefix for the session lifetime; bounded caps before allocation (`4 MiB` SSE line / piped stdin, `64 KiB` metadata bodies, `16 MiB` completions, `1 MiB` tool args/configs, `128 KiB` composer paste).
   - Strict `data: [DONE]` termination (`PrematureEof` otherwise), `Option<UsageStats>` calibration protection on missing/zero usage, and non-execution of `finish_reason == "length"` tool calls.
2. **Law II — `#![no_std]` Sans-I/O Core, Transactional Transcript & KV-Cache Discipline**:
   - Compiler-enforced `len-core` purity (`#![no_std]`, `#![forbid(unsafe_code)]`, `BTreeMap`/`BTreeSet`, monotonic `now_ms: u64`).
   - Single-source `turns: Vec<Turn>` with 1-to-1 `tool_calls` / `role: "tool"` pairing, non-destructive `ContextWindow` cursor, O(1) `TurnCheckpoint` rollback, and round `k + 1` cancellation preserving completed rounds `0..=k` with synthetic `"cancelled"` results.
   - KV-cache hysteresis compaction (`85%` high watermark -> `55%` low watermark batch), bounded HTTP 400 recovery, 2-strike `DoomTracker`, and `OpId` / `Cancelling { pending_reap }` lifecycle discipline.
3. **Law III — Non-Disturbance & Two-Tier Workspace Reality (`W ⊥ L` & `lenrek`)**:
   - Read-only tools run directly through FD-pinned `lenrek::fs::SafeDir` (`openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`, `O_NONBLOCK`, `fstat` regular-file checks) without creating shadows or mutating disk.
   - Enforces the 4 workspace states (`Governed`, `GovernedUninitialized`, `LiveDiverged`, `Unmanaged`), per-invocation Law Authorization, `W ⊥ L` orthogonality, confined `Profile::Probe` and 3-tier actor (`Profile::Actor` / `Profile::ActorHost`) execution, and transactional `/commit`, `/amend`, and `/revert`.
4. **Law IV — Unified Engine, Safe Trampoline, Honest Terminals & Executable Verification**:
   - Synchronous `fn main() -> ExitCode` intercepts `--internal-lenrek-exec` / `--internal-lenrek-init` before Tokio/clap, re-execing `/proc/self/exe` with a parent-alive pipe and single-TID `rustix::event::poll` loop.
   - Unified `EngineDriver` (`Op` / `Event`) shared by TUI and headless CLI, zero-bypass ECMA-48 terminal sanitizer (`VisibleEscape`, `StripAnsi`, `SafeSgrOnly`, BiDi stripping, `\t` expansion), frozen exit codes, and `schema_version: 1` JSON contracts.

---

## Two-Tier Workspace Governance

`len` inspects the target workspace read-only into one of four explicit states:

| State | Detection | Read Tools | Mutations & Commits |
|---|---|---|---|
| `Governed` | `lenrek.toml` and `.lenrek/HEAD` exist and verify clean (`VerifiedChain`) | Allowed | Full `lenrek` `W ⊥ L` governance: `WorldStep`, `/amend` (`LawStep`), `Profile::Probe`, lock-time CAS/WAL, offline-verifiable `ProofNode` chain, unitary `/revert` |
| `GovernedUninitialized` | `lenrek.toml` present without `.lenrek/` | Allowed | **Fail closed** (exit `3`, instructing `lenrek init`); never downgrades to `Unmanaged` |
| `LiveDiverged` | `.lenrek/WAL` unrecovered/corrupt, tampered proof chain, or live disk drift from `HEAD` | Allowed (never mutates `.lenrek/`) | **Fail closed** until resolved |
| `Unmanaged` | `lenrek.toml` absent | Allowed | Zero `.lenrek/` created; disk-backed shadow in `$XDG_CACHE_HOME/len/shadows`, lock/WAL/CAS undo in `$XDG_DATA_HOME/len/undo/<ws_id>/`, `statx(MNT_ID)` `EXDEV`-free apply, CAS-checked 1-step `/revert` *(does not emit an offline `ProofNode` chain)* |

### `W ⊥ L`, Shadow `W'`, and Execution Modes

- **`W ⊥ L`**: A governed workspace `U` partitions cleanly into protected Law paths `P(U)` (`lenrek.toml` + `protect` prefixes) and unprotected World paths `W(U)`. Normal `WorldStep` edits touch only `W(U)`; `.git/**` and `.lenrek/**` are universally denied across both tiers.
- **Shadow `W'` & `read_set`**: Mutations materialize `W'` lazily after verifying session `read_set` snapshots (`sha256`, `mtime_ns`, `size`, `HEAD`), failing closed with `stale_file_read` on drift. All read tools read transparently through `W'` once active.
- **Confinement (`Profile::Probe` vs 3-Tier `ActorSandboxMode`)**:
  - `Profile::Probe` executes `[[invariant]]` probes in a fresh disposable shadow + `0700` `run_tmp` under Linux namespaces and Landlock ABI V3 `FullyEnforced`, honoring `[law].read_allow`, `[law].rw_allow`, and `[law].env_allow` strictly after per-invocation `AuthorizedLaw`.
  - **`ActorSandboxMode` for `run_command`** *(configured strictly via user `[sandbox]`, `--actor-sandbox`, or `/sandbox`, never repo `lenrek.toml`; see [`LAW.md`](LAW.md) Law III.4)*:
    - **`confined`** *(default, `Profile::Actor`)*: Full Linux namespaces (`user`, `mount`, `net`, `pid`, `ipc`), Landlock ABI V3 `FullyEnforced` (RW limited to `W'` + `run_tmp`), and `env -i` minimal non-secret baseline plus user `[sandbox].read_allow` / legacy `actor_read_allow`.
    - **`networked`** *(opt-in, `Profile::Actor`)*: Retains namespaces, Landlock ABI V3, and `env -i` while omitting `CLONE_NEWNET`, enabling Landlock-RO OS DNS paths and Landlock-RW user `[sandbox].rw_allow`.
    - **`host`** *(explicit opt-in, `Profile::ActorHost`)*: Runs under `CLONE_NEWUSER | CLONE_NEWNS` with live `W` eclipse (`W'`), RO protected/workspace mounts, `P(W')` CAS restore, and `env -u` secret scrubbing. *Kernel boundary:* omits Landlock, `CLONE_NEWNET` (permitting host and outbound network access), `CLONE_NEWIPC`, and `CLONE_NEWPID` — so same-UID child commands can access the host filesystem and host `/proc` (including same-UID `/proc/<pid>/environ`), and descendants calling `setsid()` cannot be atomically kernel-reaped like a PID-1 namespace (use `confined` or `networked` for kernel-enforced filesystem, `/proc`, and PID isolation).
    - **`system`** *(explicit opt-in, ungoverned folders only)*: No `W'` and no sandbox. See [System access](#system-access).
    - **Shared invariants** *(tiers with `W'`)*: `.git` mounts read-only via `ro_workspace_mounts`, `LEN_API_KEY` and secret-pattern variables are scrubbed from initial child process environments across all tiers (`env -i` on `confined` / `networked`, `env -u` on `host`), and `P(W')` + universal deny-list invariants remain enforced.
- **Execution Modes (`--mode` / `/mode`)**:
  - `read-only`: no shadow created; mutating/execution tools disabled.
  - `shadow`: edits execute in `W'`, probes run if authorized, live disk is never mutated (`CollapseMode::Never`).
  - `ask` *(default)*: gates `run_command` and opens the Approval Workspace; headless CLI fails closed with exit `3` (`approval_required`).
  - `auto`: auto-approves confined `run_command`; in `Unmanaged` applies atomically with XDG undo; in `Governed` auto-commits only when `after.energy < before.energy` (`0 -> 0` requires human `Confirmation::ZeroToZero` in TUI and fails closed with exit `3` in headless CLI).

### Automatic tools with final review

Start a fresh interactive session with `len --mode ask --actor-sandbox confined --approve-commands`. This lets every model-requested shell command run inside the confined sandbox for this session, including commands you have not seen. Edits stay in the shadow until you approve publication. The option is unavailable for resumed sessions, non-interactive prompts, disabled tools, other modes or other sandbox tiers.

Use `/permissions` to see the scope. Use `/permissions revoke` while idle to restore command prompts. Starting another session, leaving Ask or increasing sandbox access clears the grant. Auto and Shadow already run commands without prompting. Switch to Ask to request prompts.

The first direct project check or staged change that needs probes requests authorization for the current Law. Review all commands and host allowlists. The terminal always requests this decision even when given the headless `--trust-law` flag. A command grant never approves a project check, a zero-to-zero transition, an amendment or a revert. A changed Law requires fresh consent.

### System access

By default nothing the model does reaches your system before review. That also means it cannot install software for you. With `system` access, commands and edits act directly on your machine, after you approve them.

```bash
len --actor-sandbox system            # this session
# or permanently, in $XDG_CONFIG_HOME/len/config.toml:
# [sandbox]
# mode = "system"
```

| | `ask` | `auto` |
|---|---|---|
| Command | Asks. `y` once, `a` for this session, `n` deny | Runs |
| File change | Shows the diff. `y` once, `a` all edits this session, `n` deny | Applies |

- It works in any folder, including your home directory. `$HOME` and the network are those of your own shell. A background process keeps running if you redirect its output, for example `server >server.log 2>&1 &`.
- `/revert` undoes the latest file edit. **It cannot undo what a command did.**
- `sudo` works only if it needs no password. `len` never asks for one. Run such commands yourself. Cancelling may not stop a command that runs as root. The result says so.
- File tools leave files of other users alone.
- API keys and other secrets on the deny-list are still removed from the command's environment.
- Folders with a `lenrek.toml`, and everything below them, never get system access. `len` uses `networked` there and shows it.
- An approved command can do anything you can. Use `auto` with `system` only if you accept that.

Started in `/` or your home directory without `--workspace`, `len` first offers to create or open a project in `~/len-projects`.

### Reading and navigating the terminal

- In `/help`, type `/` to filter the command registry and shortcuts. Use arrows, Page Up/Down, Home or End in Help, Context and ID details. Escape clears a filter or returns from detail before closing. Enter in Help never runs an example.
- In `/model` and `/sessions`, `>` marks the cursor and `*` the active identity. Right opens the complete ID. Use `r` in the model picker to refresh. If a selection disappears, choose again with an arrow. In Sessions, Tab switches search focus, Enter opens and Ctrl+F forks. Escape leaves the draft intact.
- When offline, use Ctrl+R while idle to retry with the draft intact. See `/context` for the full error. On small screens Gov means Governed, Init! requires initialization, Drift means live divergence and Free means Unmanaged. Box, Net and HOST show actor isolation.
- Ctrl+T expands tool results, including consecutive successful reads in one round. A completed invariant call can report failing checks. Ctrl+O folds or expands supplied thinking when enabled. Folding is local to the display. Full transcript exports still include enabled thinking. With `show_thinking = false`, it stays out of the display and exports. Ctrl+P opens the pager, Ctrl+E edits the draft and Ctrl+End follows the newest output.
- Review needs at least 40 columns and 10 rows. After resizing or arming an action, read the updated choice and press again. A pending diff or a passed check does not mean files were written. A zero-to-zero change still needs a second confirmation. Rejection keeps the shadow. Use `/commit` to inspect unchanged work again.
- Governed `/revert` restores the immediate parent. The former `f` shortcut is inactive there. Unmanaged undo offers `f` only for detected drift. Read the affected paths before overwriting them.

Changing execution mode keeps the current session tool list fixed. To expose additional tools after starting in read-only mode, start a new session after switching mode.

### Workspace Tools

1. `list_dir`
2. `read_file` (streaming pagination past 64 KiB, line endings, full-file SHA-256)
3. `glob` (respects `.gitignore`, symlink-cycle guarded)
4. `grep` (`(dev, ino)` cycle guarded, skips binary/oversized files)
5. `shadow_diff`
6. `write_file` (staged temp + `renameat`, optional `expected_sha256`)
7. `edit_file` (CRLF-preserving multi-hunk matcher)
8. `delete_file`
9. `check_invariants` (`Governed` only, requires per-invocation Law Authorization)
10. `run_command` (tiers `confined` | `networked` | `host` | `system`, optional workspace-relative `cwd` and `timeout_secs`)

---

## Build from Source

### Prerequisites

- Rust toolchain (`cargo`, Edition 2024)
- Linux kernel supporting user namespaces, `openat2`, and Landlock ABI V3 for confined sandbox execution (audit with `len doctor`)
- Any local OpenAI-compatible HTTP server (default endpoint `http://127.0.0.1:8080/v1`, zero API key required)

### Building

```bash
# Default build (zero TLS crates linked)
cargo build --locked --release -p len
# Binary: target/release/len

# Optional HTTPS support (enables reqwest/rustls)
cargo build --locked --release -p len --features tls
```

---

## Zero-Config Startup & Diagnostics

`len` runs out of the box with zero files written to disk (`base_url = "http://127.0.0.1:8080/v1"`, auto-discovering the model via `GET /v1/models` when the server exposes one model, or selectable via `--model` / TUI picker):

```bash
# Audit environment, kernel sandbox primitives (userns, openat2, Landlock V3), sandbox_mode, DNS paths, allowlists, XDG permissions, and workspace state
len doctor

# Probe configured local inference endpoint (/v1/models + optional /health)
len health

# Inspect offline workspace governance state and effective settings
len status

# Print effective redacted configuration and prompt sources
len config

# Explicitly create starter XDG config ($XDG_CONFIG_HOME/len/config.toml & system.md)
len init
```

`len doctor` (`--json` / plain) audits `sandbox_mode`, `/etc/resolv.conf`, `/etc/hosts`, and `[sandbox].read_allow` / `[sandbox].rw_allow` (flagging leaf symlinks as warnings) read-only without creating XDG directories or workspace dotfiles.

Configuration overrides:

- `--config <FILE>` or `LEN_CONFIG` (`schema_version = 1`, `#[serde(deny_unknown_fields)]`)
- `--system-prompt <FILE>`
- `--actor-sandbox <confined|networked|host|system>` (CLI override; `/sandbox` switches interactively in TUI)
- `LEN_API_KEY` (redacted in logs/config; sent over loopback or HTTPS, refused on non-loopback plaintext HTTP unless `allow_plaintext_auth = true`)

### Configuration Example

```toml
schema_version = 1
base_url = "http://127.0.0.1:8080/v1"
network_policy = "loopback"
execution_mode = "ask"

[sandbox]
mode = "confined"                  # "confined", "networked", "host", or "system"
read_allow = []                    # absolute or ~/... RO paths (merged with actor_read_allow)
rw_allow = []                      # absolute or ~/... RW paths (enabled in networked tier)
env_allow = []                     # ASCII POSIX env var names (secrets always denied)
ro_workspace_mounts = [".git"]     # workspace-relative RO mounts from live W into W'
max_command_timeout_secs = 600     # 1..=1800

[provider]
connect_timeout_secs = 10          # 1..=120
first_event_timeout_secs = 300     # 5..=3600
stream_idle_timeout_secs = 90      # 5..=3600

[generation]
max_tokens = 8192
[generation.extra_body]
min_p = 0.05                       # <= 32 keys, depth <= 4, <= 16 KiB JSON

[tools]
enabled = true
max_rounds = 16                    # 1..=64
max_tool_calls_per_round = 16      # 1..=16
max_tool_calls_per_turn = 32       # max_tool_calls_per_round..=128
default_command_timeout_secs = 120 # 1..=sandbox.max_command_timeout_secs
```

---

## CLI Usage

`len` defines **no top-level positional prompt argument** so misspelled subcommands (such as `len healht`) fail closed with exit code `2` instead of running as prompts.

```bash
# Interactive TUI (when stdin & stdout are TTYs)
len

# One-shot prompt (stdout = answer, stderr = trace/diagnostics)
len -p "Inspect Cargo.toml and summarize workspace crates."

# Read prompt from file or piped stdin (<= 4 MiB unless --truncate-stdin)
len --prompt-file prompt.txt
git diff | len -p "Review these changes"

# Attach explicit context files (repeatable; <= 1 MiB/file, <= 4 MiB total) with nonce boundaries
len --include Cargo.toml --include LAW.md -p "Check workspace invariants"

# Autonomous governed execution (requires explicit --trust-law to run [[invariant]] probes)
len --workspace /path/to/repo --mode auto --actor-sandbox networked --trust-law -p "Fix failing test" --json

# Dry-run in shadow W' (prints unified diff to stdout without touching live disk)
len --mode shadow --trust-law -p "Refactor parser"

# Streaming NDJSON events or single JSON object (always schema_version: 1, includes actor_sandbox_mode and timings)
len -p "Summarize src/" --json
len -p "Explain main loop" --stream-json

# Session management, undo, GC, self-update, and deterministic replay verification
len sessions list
len sessions search "refactor"
len sessions show <SESSION_ID>
len sessions fork <SESSION_ID> --at-turn 2
len sessions rewind <SESSION_ID> <RECORD_ID>
len revert [--force]
len gc --max-undo-age-days 14 --max-cache-mb 4096
len update --check [--json]
len update [--version v1.0.0] [--force] [--install-dir ~/.local/bin]
len replay /path/to/flight-replay.jsonl
```

- **Explicit context attachments (`--include <path>`, repeatable)**: Attaches UTF-8/NUL-free files (`<= 1 MiB` per file, `<= 4 MiB` combined; relative inside `--workspace` via `SafeDir`, absolute via `O_NOFOLLOW`) wrapped in random 32-hex nonce boundary tags prepended to the user prompt so `[system_prompt + tools]` stays byte-identical; fails closed with exit `2` on non-prompt subcommands or bare TUI launch without `-p`/`--prompt-file`/piped stdin.

### Explicit Self-Update (`len update`)

`len update` is strictly manual — `len` never runs background update checks, startup version checks, or remote telemetry ([`ADR-0002`](docs/adr/0002-explicit-manual-update-seam.md)). It dispatches before config loading, so it works even without XDG user config, `LEN_API_KEY`, or a workspace directory, and never creates `.len/` or `.lenrek/`.

- **Zero default TLS & scrubbed subprocess env**: Invokes system `curl` (`--proto =https --tlsv1.2 --proto-redir =https`) against `CARGO_PKG_REPOSITORY` under `env_clear()` (never inheriting `LEN_API_KEY`), keeping zero TLS crates linked in default `Cargo.lock` builds.
- **Triple verification & atomic install** *(Linux `x86_64`)*: Bounds `SHA256SUMS` (`<= 64 KiB`) and binary downloads (`<= 64 MiB`), verifies the in-process SHA-256 digest, checks the ELF64 `x86_64` header, runs `<staged> --version` in isolation, and atomically replaces the target via `renameat` + parent `fsync`.
- **Flags & guardrails**:
  - `--check`: Report `up_to_date` or `update_available` without modifying disk.
  - `--version <TAG>`: Target an explicit strict `v?MAJOR.MINOR.PATCH` release tag.
  - `--force`: Permit reinstalling the current version or downgrading (downgrades otherwise fail closed with exit `3`).
  - `--install-dir <DIR>`: Override the install directory with an explicit absolute path (rejecting `.`/`..` segments with exit `2`).
  - `--json`: Emit `schema_version: 1` JSON (`--stream-json` is rejected with exit `2`).
  - Refuses to overwrite symlinked executables directly and never invokes `sudo` (read-only/system directories fail closed with exit `3`; pass `--install-dir` or use your package manager).

### Frozen Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Runtime / provider / I/O error |
| `2` | CLI / config / stdin validation error |
| `3` | Policy / approval / CAS / probe / context-limit gate |
| `130` | `SIGINT` |
| `141` | `SIGPIPE` (cancels active inference immediately) |
| `143` | `SIGTERM` |

---

## Interactive TUI

### Keybindings

| Key | Action |
|---|---|
| `Enter` | Send prompt / execute slash command (or accept non-exact completion) |
| `Ctrl+J`, `Alt+Enter`, `Shift+Enter`, `\`+`Enter` | Insert newline in composer |
| `Esc` | Dismiss popup -> clear/close overlay or modal -> clear selection -> cancel turn |
| `Ctrl+C` | Copy active selection -> cancel active turn/modal -> press twice within 2s to quit |
| `Ctrl+D` | Exit when idle with empty composer |
| `Ctrl+E` | Open `$EDITOR` on composer draft |
| `Ctrl+P` | Open `$PAGER` on plain transcript dump |
| `Alt+M` | Toggle mouse capture (`?1000h` + `?1002h` + `?1006h`; never `?1003h`) |
| `PageUp` / `PageDown`, `Ctrl+Home` / `Ctrl+End` | Scroll transcript / jump to top or bottom |
| `Ctrl+Z` / `Ctrl+Y` | Composer undo / redo |
| `Ctrl+W`, `Ctrl+K`, `Ctrl+U`, `Ctrl+A` | Delete word backward, kill to end/start, move to line start |
| `@` / `/` | Trigger async workspace file / slash-command completion (`Tab` / `Enter` / `Up` / `Down`) |

### Slash Commands

- `/permissions [revoke]` — Inspect or revoke this session’s command and edit grants
- `/help` — Show keybindings and slash commands
- `/commit [msg]` — Stage and commit active shadow changes
- `/discard` — Discard active shadow changes without mutating disk
- `/amend [enter|stage|exit]` — Enter, stage, or exit `LawStep` amendment mode
- `/revert` — Stage and revert last committed step (CAS-checked)
- `/compact` — Compact conversation context and install pinned workspace state
- `/sessions [query]` — Browse, search, open, or fork saved sessions
- `/model [name]` — Inspect or switch active local model
- `/mode <read-only|shadow|ask|auto>` — Switch workspace execution mode
- `/sandbox [confined|networked|host|system]` — Show or switch active actor sandbox tier (escalating clears session command approval)
- `/context` — Show token budget, calibration, and context breakdown
- `/copy [all | code [N]]` — Copy selection, response, transcript, or code block N
- `/mouse [on|off]` — Toggle mouse capture
- `/reconnect` — Probe local server connection and models
- `/new` — Start a fresh session
- `/quit` — Exit `len` cleanly

### Approval Workspace & Governance Modals

- **Approval Workspace**: Full-canvas adaptive review (`>= 110` columns split rail + diff + probes; `< 110` columns 4-tab `1:Files`, `2:Diff`, `3:Probes`, `4:Transcript`). Sorts changed files strictly `[LAW]` -> `[PROTECTED]` -> `[WORLD]` with `-U3` diffs:
  - `a` / `y`: Approve and commit (enforces a two-step confirmation guardrail when touching `[LAW]`, `[PROTECTED]`, `energy > 0`, or `0 -> 0` transitions)
  - `d` / `Esc`: Defer changes in `W'` (inspect, `/commit`, or `/discard` later)
  - `r`: Reject with feedback. Len keeps the edits in W′ for revision. If the result matches the last rejected change set in this shadow, Len skips automatic probes, review and publication. A revised change set follows the usual rules. Use `/commit` to reconsider or `/discard` to drop the edits.
  - `v`: View full sanitized diff in `$PAGER`
  - `j` / `k` / `h` / `l` / `{` / `}` / `Tab`: Navigate files, scroll diff, jump hunks, switch panes/tabs
- **Law Authorization Modal (Per-Invocation)**: Displays `law_hash`, `world_hash`, `[[invariant]]` commands, `read_allow`, danger-highlighted `rw_allow`, and `env_allow` before minting `AuthorizedLaw` (`y`/`Enter` authorize, `n`/`Esc` decline).
- **`/amend` Pre-Probe Modal**: Review the old and new configuration and every changed side before authorization. Use Tab and Shift+Tab to switch sides, PageUp and PageDown to navigate content, Home for the index and End for the final page. Non-text files or a failed read block authorization. Each page rechecks the source, so large files may take longer.
- **`CommandApprovalModal` (`run_command` in `ask` mode)**: Displays command, sanitized `cwd`, timeout, and sandbox tier (rendering a danger-highlighted `HOST (no Landlock)` warning alongside the masthead `[HOST]` badge in `host` tier): `y`/`Enter` approve once, `a` (`[a] Approve for session`, cleared on sandbox escalation or `/new`), `n`/`Esc` deny.

### Turn Metrics Footer

- `tok/s` and `cache_n` display when reported by the local inference server, whereas `wall_ms` (`...ms`) is client-measured elapsed turn duration displayed whenever `wall_ms > 0` (even when server timings are omitted).

---

## Verification Bar

Every change must pass all 4 gates in [`LAW.md`](LAW.md) (Law IV.4) and [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

```bash
cargo fmt --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo check --locked -p len-core --lib --target riscv64gc-unknown-none-elf
python3 .github/check_suite.py --local
```

Use a clean Linux checkout and an unprivileged account with Python 3.11+, Git, user namespaces, Landlock, PTYs, and a second writable mount such as /dev/shm. The runner fetches the immutable upstream revision over HTTPS, verifies it against Cargo.lock and stages the CLI and Python verifier privately. It runs the whole suite twice per mask (0002 and 0022), checks equilibrium using that CLI, and runs doctor. CI uses one pass per mask. Review warnings separately. The model tests use a loopback mock.

A mandatory pass compares the discovered names with the final libtest summary and requires every named scenario. Missing tools, skipped checks, unexpected output and missing or repeated checkpoints fail verification. `--self-test` checks only the runner. Ordinary Cargo runs may omit external checks when tools are unavailable. Equilibrium covers the configured invariants only.

See [ADR-0005](docs/adr/0005-automatic-tools.md) for the dependency decision and [ADR-0006](docs/adr/0006-system-access.md) for system access.

---

## License

Copyright (C) 2026 Null.

`len` is licensed under the **GNU Affero General Public License v3.0 only** (`AGPL-3.0-only`). See [`LICENSE`](LICENSE) for the full text.

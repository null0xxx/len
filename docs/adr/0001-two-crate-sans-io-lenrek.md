# ADR-0001: Two-Crate `#![no_std]` Sans-I/O Workspace and Pinned `lenrek` Integration

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

`len` v0.1 was a flat single-crate prototype mixing state-machine logic with Tokio networking, filesystem I/O, terminal rendering, and backend-specific assumptions. Rebuilding `len` v1.0 backwards from `LAW.md` requires two hard guarantees:

1. **Deterministic, OS-free pure engine verification:** Turn orchestration, SSE stream accumulation, KV-cache compaction hysteresis, `DoomTracker` loop detection, line-ending-preserving patching, and composer editing must be mechanically isolated from filesystem, network, clock, and async runtime side effects so they can be verified in millisecond deterministic simulations.
2. **Proof-carrying workspace governance (`W ⊥ L`):** Workspace mutations must integrate directly with `lenrek` (`WorldStep`/`LawStep`, Linux namespace + Landlock ABI V3 `Profile::Probe`/`Profile::Actor`, lock-time CAS/WAL, and offline-verifiable `ProofNode` chains) without creating `$PATH`/version lockstep hazards or losing compile-time typestate safety, while keeping public `git clone` builds reproducible on any Linux host.

## Decision

1. **2-Crate Cargo Workspace (`crates/len-core` + `crates/len`):**
   - `crates/len-core` is a pure `#![no_std]` + `extern crate alloc` + `#![forbid(unsafe_code)]` Sans-I/O library exposing `Engine::step(now_ms, CoreInput) -> Vec<CoreEffect>`. Its dependencies are strictly limited to four `no_std` + `alloc` crates: `serde`, `serde_json`, `unicode-segmentation`, and `unicode-width` (zero `std`, `HashMap`/`HashSet`, `Instant`, `tokio`, `ratatui`, `pulldown-cmark`, `similar`, or `lenrek`).
   - `crates/len` is a single `#![forbid(unsafe_code)]` native binary organized into five deep modules (`engine`, `provider`, `workspace`, `store`, `ui`) across four real multi-adapter seams (`LlmTransport`, `Workspace`, `SessionStore`, `Frontend`). `pulldown-cmark` (`default-features = false`) and `similar` live strictly inside `crates/len/src/ui/tui/`, and the `len` crate entrypoint provides a synchronous `fn main() -> ExitCode` trampoline before Tokio runtime initialization.
   - `len-core` communicates governance actions via an opaque 2-phase protocol (`CoreEffect::StageGovernance`, `ProbeAndStage`, `CommitProposal`, `StageRevert`, `CommitRevert`) so `len-core` never depends on `lenrek` types.

2. **Pinned Upstream Git Dependency on `lenrek` v0.4.0:**
   - `crates/len` depends directly on `lenrek` from `https://github.com/null0xxx/lenrek.git` pinned strictly to commit `rev = "df9fd82076e799075da532c61ad7f6e59f3a74a2"` (`v0.4.0`), never a local sibling path dependency and never a vendored fork.
   - Direct library integration preserves `lenrek`'s unforgeable private typestate tokens (`AuthorizedLaw`, `VerifiedBaseline`, `AdmittedStep`, `VerifiedChain`), leverages `lenrek` v0.4.0 primitives (`SandboxExecConfig` with `/proc/self/exe` + parent-alive pipe + RO protected bind-mount, `rustix::event::poll` `run_confined_captured` and `run_probes_with`, `materialize_tree_nosync` + `FICLONE`, and mount-safe `StageLocation`/`BlobSource` `apply_delta_disk`), and guarantees 100% `lenrek` proof-chain parity.

3. **`toml = "0.8"` Parity with `lenrek`:**
   - `crates/len` pins `toml = "0.8"` (replacing `toml = "1.2.3"` from v0.1) to match `lenrek`'s exact TOML 1.0.0 parsing rules (`i64::MAX` integer bounds, rejection of TOML 1.1 syntax extensions, identical `parse_law_toml` / proof-chain semantics) and avoid duplicate incompatible `toml` major versions in `Cargo.lock`.

## Alternatives Considered

- **6-Crate Workspace (`len-core`, `len-provider`, `len-workspace`, `len-store`, `len-tui`, `len-cli`):** Rejected; `len-store` and `len-tui` collapse into shallow pass-through wrappers with orphan-rule and trait-boxing boilerplate for a single binary.
- **External `lenrek` Helper Binary over IPC:** Rejected; introduces two-binary `$PATH`/version skew, duplicates filesystem/diff primitives, and erases compile-time enforcement of `lenrek`'s private typestate tokens at the serialization boundary.
- **Single-Crate Rewrite (monolithic library crate):** Rejected; keeping core logic pure becomes an unenforceable convention rather than a compiler-checked `#![no_std]` guarantee.
- **Vendoring / Forking `lenrek` Source Inside `len`:** Rejected; breaks lockstep with `lenrek`'s `LAW.md`, proof-chain invariants, and red-team test suite.

## Consequences

- **Positive:** Compiler-enforced `#![no_std]` purity in `len-core`, fast deterministic simulation testing, zero shallow pass-through crates, reproducible public OSS builds with zero local paths, compile-time governance typestate safety, exact `lenrek` proof-chain compatibility, and single-version `toml = "0.8"` resolution in `Cargo.lock`.
- **Constraints:** `len-core` must use `BTreeMap`/`BTreeSet` and monotonic `u64` timestamps rather than `std` collections or clocks; upgrading `lenrek` or `toml` requires explicit ADR/lockstep review against `LAW.md` and `lenrek` proof-chain invariants.

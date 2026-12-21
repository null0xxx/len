# len

`len` is built backwards from `LAW.md` — the specification sits above every implementation.

## Authoritative pointers

- **Normative specification (`LAW.md`):** Read `LAW.md` before changing outbound networking, `#![no_std]` core logic, `W ⊥ L` workspace governance, sandbox confinement, XDG persistence, terminal sanitization, or CLI exit/JSON contracts.
- **Architecture blueprint:** `docs/superpowers/specs/2026-12-09-len-v1-architecture-design.md` defines the 2-crate workspace layout, deep modules, adapter seams, and layer contracts.
- **Canonical domain vocabulary:** `GLOSSARY.md` defines the authoritative terms across workspace governance and the Sans-I/O engine. Do not invent synonyms.
- **Architecture decisions:** `docs/adr/` records hard-to-reverse choices (starting with `docs/adr/0001-two-crate-sans-io-lenrek.md`).

## Architecture & unwritten gotchas

- **`#![no_std]` core & workspace `#![forbid(unsafe_code)]`:** Keep `crates/len-core` strictly `std`-free and `unsafe`-free using only the four permitted crates in `LAW.md` (Law II.1) and `docs/adr/0001-two-crate-sans-io-lenrek.md`; both crates forbid `unsafe` and use `rustix` / `lenrek` safe wrappers.
- **`toml = "0.8"` & upstream `lenrek` pin:** Never use `toml = "1.x"` or a local path/fork for `lenrek`; `crates/len` pins upstream `lenrek` at `0c8f2ba` (package 0.5.0) and `toml = "0.8"` for TOML 1.0.0 and proof-chain parity (see `docs/adr/0004-verified-lenrek-revision.md`).
- **Sync trampoline before Tokio init:** The `len` crate entrypoint (`fn main() -> ExitCode`, no `#[tokio::main]`) must dispatch `--internal-lenrek-exec` / `--internal-lenrek-init` before creating a Tokio runtime or parsing CLI flags so `PR_SET_PDEATHSIG` and sandbox re-exec stay single-threaded (see `LAW.md` Law IV.1).
- **Zero default TLS, zero dotfiles, zero branding:** Keep `tls` off by default (`Cargo.lock` links zero TLS crates), never create `.len/` in any workspace (`.lenrek/` belongs solely to `lenrek`), and never hardcode backend vendors, model IDs, or host paths (see `LAW.md` Law I.1).

## Verification bar

Every change is complete only after directly observing the 4-gate bar in `LAW.md` (Law IV.4) and `.github/workflows/ci.yml` pass:
1. `cargo fmt --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. Run `python3 .github/check_suite.py --local` in a clean checkout for two consecutive full passes per mask (`0` failures, including the law-symmetry integration tests under `tests/`), plus `len-core` `#![no_std]` compilation and `Cargo.lock` zero-default-TLS verification
4. `lenrek status --trust-law` on `lenrek.toml` -> `EQUILIBRIUM (E=0)` (without creating `.lenrek/`) + `len doctor` clean pass

## Maintaining this file

Add only durable cross-cutting invariants or non-obvious repo traps. Route protocol/law specs to `LAW.md`, architectural decisions to `docs/adr/`, and terms to `GLOSSARY.md`; delete any line that duplicates an existing file or no longer holds.

## Agent skills

### Issue tracker

Issues are tracked in GitHub Issues on `null0xxx/len` via `gh`. See `docs/agents/issue-tracker.md`.

### Triage labels

Canonical 5-label triage vocabulary (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout (`GLOSSARY.md` and `docs/adr/` at the repo root). See `docs/agents/domain.md`.

### Releases

Routine commits to `main` never bump versions or tag; read `docs/agents/release.md` only when cutting a versioned release.

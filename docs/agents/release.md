# Release Procedure

Cut a release only when binary behavior, protocol/provider/workspace/store/TUI/CLI behavior, or `LAW.md` conformance changed since the last tag — never for docs/CI/refactor-only commits.

## SemVer

- **PATCH (`x.y.Z`):** backward-compatible bug fixes, hardening, parity, or performance improvements.
- **MINOR (`x.Y.0`):** backward-compatible new CLI, config, or tool surface (or pre-1.0 breaking changes).
- **MAJOR (`X.0.0`):** permanent freeze or breaking change to `LAW.md` Schema v1, `$XDG_CONFIG_HOME/len/config.toml` `schema_version`, or frozen CLI exit-code and `--json` contracts.

## Steps

1. Ensure the working tree is clean on `main` and every check in `AGENTS.md`'s verification bar passes.
2. Bump `[workspace.package].version` in the workspace root `Cargo.toml` (the sole version source of truth), run `cargo check --offline` so Cargo syncs `Cargo.lock`, commit as `release: vX.Y.Z`, and push to `main`. Never force-push `main` or move an existing tag.
3. Wait for `.github/workflows/ci.yml` to pass on that commit.
4. Build with `cargo build --release --locked`, stage `len-vX.Y.Z-linux-x86_64` (from `target/release/len`) and `LAW.md` in a temporary directory outside the repo, and generate `SHA256SUMS` (`sha256sum len-vX.Y.Z-linux-x86_64 LAW.md > SHA256SUMS && sha256sum -c SHA256SUMS`).
5. Create an immutable annotated tag (`git tag -a vX.Y.Z -m "len vX.Y.Z"`), push `vX.Y.Z`, and publish the GitHub Release via `gh release create vX.Y.Z` with the staged artifacts and concise factual notes.

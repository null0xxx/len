# ADR-0004 · Pin the verified Lenrek revision

Accepted 2026-12-22. Supersedes only the revision in [ADR-0003](0003-three-tier-actor-sandbox-seam.md).

## Decision

Use upstream [commit 0c8f2ba06fb7233a00de3c6608a189fd378bb689](https://github.com/null0xxx/lenrek/commit/0c8f2ba06fb7233a00de3c6608a189fd378bb689) for the Rust dependency, the CLI and the Python verifier. The package still identifies as 0.5.0. The v0.5.0 tag remains at 0ed4510. The newer commit adds test and CI coverage and preserves production interfaces and Schema v1.

## Evidence

[Lenrek CI](https://github.com/null0xxx/lenrek/actions/runs/50886814963) passed on this exact revision. The [integration specification](https://github.com/null0xxx/len/issues/5) requires the forked and stacked histories, immediate-parent reversions and explicit completion evidence in both repositories.

## Consequences

Read the immutable revision from the workspace dependency and check the lockfile before staging tools. Each update requires successful upstream CI and a fresh local validation with the selected revision. The CLI and Rust snapshot share implementation code. The independent Python verifier and fixture-defined expectations complement their results. A successful equilibrium check covers only the configured invariants.

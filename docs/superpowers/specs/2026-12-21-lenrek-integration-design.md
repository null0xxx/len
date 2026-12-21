# Len and Lenrek integration, phase one

## Intent

Make the two repositories reproduce the same verified workspace result on Linux. A successful integration run must mean that the Lenrek Rust library, the installed Lenrek CLI and the independent Python verifier agreed on the workspace produced by Len. Keep existing user commands, proof formats, permissions and default network behavior unchanged.

## Approaches

The maintainer chose incremental changes with separate pushes over a coordinated rewrite. A rewrite would change both sides of the interface before establishing a reliable baseline. Within this phase, setting a permissive test environment globally would hide fixture defects. Instead, create private test roots and exercise both common masks.

## Lenrek

Keep the existing plain verify output. Add regression assertions comparing the full success line from the CLI and verify.py with the verified baseline, including node count and the 12-character HEAD, W and L prefixes. Exercise genesis, a world change, a law amendment and a restored workspace after revert in disposable repositories. Check that both reject live drift. Reuse existing fixtures and check that verification leaves tracked data and HEAD unchanged. Run the two CI test passes with explicit 0002 and 0022 masks and locked dependencies. No proof format or verifier semantics change.

## Len

Create private test HOME and XDG directories with explicit 0700 permissions, including parents created by test helpers. Preserve deliberate invalid-permission cases and production ownership checks. Never change process-wide umask from a Rust test.

Derive the Lenrek revision from the workspace manifest in CI. Check agreement with Cargo.lock. Check out that exact upstream commit outside the Len workspace and build the CLI from it with its own lockfile. Supply the trusted verifier and CLI by explicit absolute paths. Do not relax the current verifier ownership, file type or permission checks.

Require both tools in CI and in the release validation runs. In that mode an absent, untrusted or failing tool must fail the suite with a useful diagnostic. Ordinary local runs without the tools retain unconditional Rust verification and optional external checks. Compare the complete success line at existing governed checkpoints, including WorldStep and LawStep. Exercise Len revert on a temporary governed workspace and compare the restored state with the original baseline. Use a mock provider and isolated HOME and XDG paths. Include a negative test for missing required verification. Document the local command and why equilibrium alone does not cover integration.

## Acceptance and delivery

Run formatting, all-target Clippy with warnings denied and two consecutive full locked test passes per repository under each mask locally. Run both equilibrium checks without creating repository state, Len doctor, the bare-metal len-core check and the default TLS dependency check. Inspect actual external verification output. CI runs one full pass per mask. Preserve explicit warnings about unavailable local services.

Push tested Lenrek changes to its own upstream main first, without force. Use that published commit for the Len manifest, lockfile, CI and current dependency documentation. Test Len against that commit before pushing Len to its upstream main. Verify both remote heads and CI outcomes. If upstream moves, reconcile and retest before pushing. No release or tag. A later phase can examine mode switching and performance separately.

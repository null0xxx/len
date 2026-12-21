# Len and Lenrek integration, phase one

The [approved specification](https://github.com/null0xxx/len/issues/5) extends the forked history below with a stacked history. Both are mandatory. The stacked case amends the WorldStep, then verifies the intermediate parent and Genesis after successive Len reversions.

## Intent

Make the two repositories reproduce the same verified workspace result on Linux. A successful integration run must mean that the Rust library verified the expected complete workspace state and both the pinned CLI and independent Python verifier returned the exact expected public summary. The CLI shares Rust code with the library. Its 12-character fields are display prefixes, not full-state comparisons. Keep existing user commands, proof formats, permissions and default network behavior unchanged.

## Approaches

The maintainer chose incremental changes with separate pushes over a coordinated rewrite. A rewrite would change both sides of the interface before establishing a reliable baseline. Within this phase, setting a permissive test environment globally would hide fixture defects. Instead, create private test roots and exercise both common masks.

## Lenrek

Keep the existing plain verify output. Add regression assertions comparing the full success line from the CLI and verify.py with the verified baseline, including node count and the 12-character HEAD, W and L prefixes. Exercise genesis, a world change, a law amendment and a restored workspace after revert in disposable repositories. Check that both reject live drift. Reuse existing fixtures and check that verification leaves tracked data and HEAD unchanged. Run the two CI test passes with explicit 0002 and 0022 masks and locked dependencies. No proof format or verifier semantics change.

## Len

Create private test HOME and XDG directories with explicit 0700 permissions, including parents created by test helpers. Preserve deliberate invalid-permission cases and production ownership checks. Never change process-wide umask from a Rust test.

Derive the Lenrek revision from the workspace manifest in CI. Check agreement with Cargo.lock. Check out that exact upstream commit outside the Len workspace and build the CLI from it with its own lockfile. Supply the trusted verifier and CLI by explicit absolute paths. Do not relax the current verifier ownership, file type or permission checks.

Require both tools in CI and in the release validation runs. In that mode an absent, untrusted or failing tool must fail the suite with a useful diagnostic. Ordinary local runs without the tools retain unconditional Rust verification and optional external checks. Compare the complete success line at existing governed checkpoints, including WorldStep and LawStep. Exercise Len revert on a temporary governed workspace and compare the restored state with the original baseline. Use a mock provider and isolated HOME and XDG paths. Include a negative test for missing required verification. Document the local command and why equilibrium alone does not cover integration.

## Required execution and evidence

The existing sandbox_ready helper treats an advisory from doctor as a hard stop. In mandatory runs, execute the actual operations in disposable workspaces, retaining all normal sandbox protections. Do not return success early on warnings. A failure to run an operation fails the required check with its diagnostic. Account for all five early returns and three conditional blocks in tests/law_symmetry.rs. Report completed scenario names and expected checkpoints per run. Fail if a required scenario or verifier was skipped, even if Cargo reports zero ignored tests. Keep optional local skips visible. Test required-mode failure for missing tools, unsafe permissions, malformed output, a nonzero process exit and unavailable sandbox operations.

In addition to synthetic fixtures, use the real pinned lenrek init with affirmative stdin in a private disposable project. The init subcommand does not accept --trust-law. Start with a failing greeting invariant. Have Len write the corrected file via a loopback mock provider, changing energy from 10 to 0. Revert with Len. Then amend a protected fixture via lenrek amend and revert with Len again. At genesis, both commits and both reversions, verify the expected tree, full HEAD, world and law identifiers in Rust and compare each external summary as a single line. Assert the expected parent, changed projection and exact restored tracked bytes. Check snapshot contents before and after verification. Finally introduce live file drift and require both verifiers to reject it. Retain the separate Len-driven amendment case.

Build the pinned tools in a private directory under 0022 before varying the test process mask. Keep the checkout separate from the project under test. Verify its full commit and use the same absolute binary for the CLI checks and Len equilibrium. For Lenrek run cargo build --locked and its own ./target/debug/lenrek status --trust-law. Record doctor exit code, failures, warnings and advisories separately. Require zero exit and no failed checks. Report warnings explicitly and require direct evidence for affected sandbox behavior. An unavailable optional model does not establish real-model coverage.

## Acceptance and delivery

Run formatting, all-target Clippy with warnings denied and two consecutive full locked test passes per repository under each mask locally. Run both equilibrium checks without creating repository state, Len doctor, the bare-metal len-core check and the default TLS dependency check. Inspect actual external verification output. CI runs one full pass per mask. Preserve explicit warnings about unavailable local services.

Push tested Lenrek changes to its own upstream main first, without force. Wait for successful Lenrek CI on that exact commit and verify the remote head again before updating Len. Stop promotion if CI fails, is missing or the head moves. Use that published commit for the Len manifest, lockfile, CI and current dependency documentation. Supersede only the revision in ADR-0003 and update AGENTS.md. Distinguish the new revision from the unchanged v0.5.0 tag. Test Len against that commit before pushing Len to its upstream main. Verify both remote heads and CI outcomes. If upstream moves, reconcile and retest before pushing. No release or tag. A later phase can examine mode switching and performance separately.

# ADR-0006 · Serve system access from its own workspace adapter

Accepted 2026-12-22. Extends the tiers of [ADR-0003](0003-three-tier-actor-sandbox-seam.md). Lenrek stays at the revision in [ADR-0005](0005-automatic-tools.md).

## Context

Every tier ran commands against W′. That protects a project but prevents ordinary system work. Files installed under `$HOME` disappeared with the sandbox, ignored directories such as `.venv` were never published, and a session started in a home directory could run nothing because its shadow would contain itself. Copying a home directory is not an option at tens of gigabytes.

## Decision

Add a fourth tier, `system`, served by `SystemWorkspace`. It has no W′. Consent moves from the end of a turn to each action.

- `open_workspace` selects the adapter and is the only place that grants the tier. A governed folder, or one below it, never receives it.
- The shadow adapters reject the tier. Their guarantee stays unconditional, with no "unless system" branch inside.
- Switching to or from `system` replaces the adapter and needs an empty W′.
- Both ungoverned adapters share `UndoJournal`, which owns locking, the WAL, blobs, records and recovery.
- `ShadowReconciled` lets the engine adopt the workspace's view of W′. It replaces two flags that tracked the same fact.

## Alternatives

- **Relax `host`.** It would change what its users consented to, and both shadow adapters would need to know whether W′ exists.
- **Keep the shadow outside the home directory.** It would still copy the whole tree and still lose installations.
- **Sparse overlay for edits.** Commands act on live files, so a command after an edit would not see it.

## Consequences

An approved command has the user's full authority. This is documented in Law III.5 instead of being softened by checks on the command text, which a shell can always evade. `confined` remains the default.

`/revert` covers file edits only. Undo records of direct edits carry permission bits in an optional `modes` field. Older versions of `len` reject records with that field, so undo newer edits before downgrading.

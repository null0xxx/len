# System access, launch guard and safety repairs

Approved in conversation on 2026-12-22. Decision record: [ADR-0006](../../adr/0006-system-access.md).

## Why

Started in a home directory, `len` refuses every command with `unmanaged shadow base overlaps workspace`. Started in a project, no tier can finish an ordinary installation:

| Observed with v1.3.0 | confined | networked | host |
|---|---|---|---|
| `curl` over HTTPS | no network | certificate error | works |
| Files written to `$HOME` remain | no | no | yes |
| `.venv` created in the project remains | no | no | no |
| `sudo` | refused | refused | refused |

The user wants `len` to run any command on the real system with their consent, as other terminal agents do.

## Goals

- An explicit `system` tier that runs commands on the live system and applies file edits directly, from any directory.
- A guard that explains a launch in `/`, the home directory or a parent of it, and offers a project folder.
- Repairs for the defects listed below, each with a regression test.

## Non-goals and anti-goals

- No change to Lenrek: its laws, source, pin and `verify.py` stay as they are.
- A folder governed by `lenrek.toml`, or below one, never gets system access.
- `confined` remains the shipped default. Nothing in a repository can select `system`.
- No password entry through `len`. No persistent command grants.

## Approaches

1. **Third production `Workspace` adapter (chosen).** `SystemWorkspace` acts on the live tree. The shadow adapters keep their single guarantee: live disk changes only through a reviewed proposal.
2. Relax `host`. Rejected: it changes what existing users consented to and spreads "is there a W′?" through both adapters.
3. Move the shadow outside the home directory. Rejected: it would copy the whole home directory (93 GB here) and still lose installations.

## Behaviour

**Selection.** `[sandbox].mode = "system"`, `--actor-sandbox system` or `/sandbox system`. It ranks above `host`, so selecting it clears session grants. `open_workspace` grants it only to an `Unmanaged` root with no `lenrek.toml` in any ancestor. Otherwise the tier falls back to `networked` and the status shows the effective tier. An explicit `/sandbox system` there is refused. Changing to or from `system` reopens the workspace and requires that no W′ is active.

**Commands.** `sh -c` in the live directory, with the real `HOME` and network, no namespaces and no `no_new_privs`. A trampoline calls `setsid`, so a command has no terminal and `sudo` fails fast unless it needs no password. Secrets on the deny-list are still removed from the environment. Timeout and cancellation kill the process group. A background process survives a command that exits normally.

**Edits.** `write_file`, `edit_file` and `delete_file` change one live file at a time. Permission bits are preserved. Each change is journaled first and `/revert` undoes the latest one. Effects of commands cannot be undone.

**Consent.**

| Mode | Command | File change |
|---|---|---|
| `ask` | once, session or deny | diff, then once, session or deny |
| `auto` | runs | applies |
| `shadow`, `read-only` | refused | refused |

Command and edit grants are separate. Consent to an edit binds the path and the hashes of the old and new content. If the file changes meanwhile, the user is asked again.

**File tools always refuse** `.git`, `.lenrek`, symlinks, other filesystems, `len`'s own configuration, data and cache directories, and any path inside a governed subtree. Commands cannot be limited this way and that boundary is documented.

**Launch guard.** Only for an interactive start without `--workspace`, `--resume` or `--continue`. Choices: create or open `~/len-projects/<name>`, continue here, quit. The shadow-overlap error also states the remedy.

## Undo journal

The lock, WAL, blobs, records and recovery move from `UnmanagedWorkspace` into one module, `UndoJournal`, used by both adapters. Two rules are new:

- The WAL survives a failed rollback.
- Recovery changes a file only if its content matches one side of the interrupted change. Otherwise it stops and reports the path. `/revert` can then finish it with explicit force.

## Defects repaired

1. `len gc` looks for a lease under the wrong name and can delete a live W′.
2. The undo WAL is deleted even if rollback failed.
3. Cancelling a command can orphan its W′ and carry it into a new session.
4. `/compact` accepts an empty or truncated summary and drops the history.
5. Auto-repeat of a held key can grant several approvals.
6. A governed step can be too large for Lenrek to read back. `len` now refuses it before writing.
7. `len gc` can delete a blob that an interrupted write still needs.

## Verification

Regression test first for each defect. Adapter tests on real temporary trees, integration tests through the real binary and a PTY, then all four gates in LAW.md with the pinned Lenrek tools.

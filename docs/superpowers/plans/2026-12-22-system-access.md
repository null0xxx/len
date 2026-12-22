# Implementation plan: system access

Design: [2026-12-22-system-access-design.md](../specs/2026-12-22-system-access-design.md). Each task is one commit with its tests. A task starts only when its prerequisites are committed.

| # | Task | Needs | Done when |
|---|---|---|---|
| 1 | GC honours real shadow leases and WAL blobs | – | A leased `UnmanagedWorkspace` shadow and an oversized WAL blob survive `run_gc` |
| 2 | Reject blank and truncated compaction summaries | – | History, summary and cursor are unchanged after failure |
| 3 | Reconcile a cancelled command's W′ | – | Discard and `/new` remove it, also after an earlier tool |
| 4 | Consent ignores held keys | – | Repeats never arm or approve, a fresh press does |
| 5 | Refuse unreadable governed steps | – | An oversized step fails before any write to `.lenrek` |
| 6 | Extract `UndoJournal`, keep the WAL, safe recovery | 1 | Failed rollback keeps the WAL, foreign edits are not overwritten |
| 7 | Launch guard | – | All three choices and name validation are covered |
| 8 | `system` tier, policy, runner and trampoline | – | Timeout, cancel, no terminal, background process and scrubbing are covered |
| 9 | `SystemWorkspace` | 6, 8 | Edits, modes, revert, denied paths and governed subtrees are covered |
| 10 | Driver and terminal consent for file changes | 4, 9 | Separate grants, stale diff asks again, tier switching reopens |
| 11 | LAW, ADR-0006, glossary, README | 7–10 | Every new clause names its test |
| 12 | Four gates and independent review | all | Results recorded in the final report |

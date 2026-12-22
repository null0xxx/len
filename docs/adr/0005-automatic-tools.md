# ADR-0005 · Separate tool execution, Law authorization and publication

Accepted for [phase II](https://github.com/null0xxx/len/issues/14). Supersedes the dependency revision in [ADR-0004](0004-verified-lenrek-revision.md).

Use [b09a084](https://github.com/null0xxx/lenrek/commit/b09a084437c06804632e33b99e449b101a9c3377) for the Rust dependency, CLI and independent Python verifier. [Lenrek CI](https://github.com/null0xxx/lenrek/actions/runs/50991638102) passed before adoption. The package remains 0.5.0 and proof Schema v1 stays unchanged.

The kernel assesses WorldStep eligibility without granting publication. The engine routes the proposal using the active mode and the workspace performs final admission and lock-time CAS. Lenrek owns the verified immediate-parent plan. The writer revalidates it after confirmation. No lock is held while the terminal waits.

Command consent belongs to the interactive session. A Law grant covers only the verified law in this invocation. It is independent of the shell grant and a decision to apply a reviewed proposal. Preserve the initial wire tool definitions and check current execution permissions separately. Keep protected review content local to the workspace and terminal.

For rollback revert consumers of the new Rust interfaces first, then restore the prior dependency and locked tool revision together. Existing receipts need no migration. Keep incomplete reviews blocked if navigation is unavailable.

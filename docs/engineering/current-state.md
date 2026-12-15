# Start a Simbox engineering session

Read [the repository rules](../../AGENTS.md), [past failures](../../COMMON_ISSUES.md), and [the dependency graph](../../ARCHITECTURE.md) first. Identify the current branch, base, full commit, uncommitted work, and single PR owner. Compare these with the [handoff procedure](handoffs/README.md) before editing.

## Integration baseline

`main` includes Slices 1–4A. The spec, policy router and local topology support the outbound mesh, hybrid build/test, differential verification, sweeps, portable state, interop adapters and the modular warm pool. Android, physical iOS and Tart drivers have landed. Check the [capability matrix](../PARITY.md) for execution limits and live evidence.

The [two-role ownership decision](architecture-decisions/001-review-ownership.md) remains authoritative. One Builder/Publisher owns edits, publication and the PR watch. A distinct Post-Push Independent Verifier reviews the exact pushed, CI-green SHA and returns one consolidated verdict.

Read [open risks](known-issues.md) and the [engineering roadmap](roadmap.md). Identify the affected [invariant](invariants.md) and matching [verification](verification-matrix.md) before starting.

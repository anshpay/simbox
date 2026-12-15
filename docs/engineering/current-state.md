# Start a Simbox engineering session

Read [the repository rules](../../AGENTS.md), [past failures](../../COMMON_ISSUES.md), and [the dependency graph](../../ARCHITECTURE.md) first. Identify the current branch, base, full commit, uncommitted work, and single PR owner. Compare these with the [handoff procedure](handoffs/README.md) before editing.

## Integration baseline

The default branch (`main`) contains the native simulator, VM, and deployment paths. Dependent execution-fabric layers land strictly bottom-up onto `main` rather than stacking unmerged monoliths:

1. Land base fabric slices (`#60` → `#61` → `#62` → `#65`) cleanly onto `main` first.
2. Land Slice 4A as bounded, single-subsystem PRs on `main` (core/turbo/ETag streaming, host driver hardening, Android/physical iOS drivers, Tart VM driver, and the modular `warm_pool` package) rather than one monolith diff.

Read [open risks](known-issues.md) and [the integration sequence](roadmap.md). For each change identify the [invariant](invariants.md) being modified and the matching [verification](verification-matrix.md). Follow [the single-writer ownership decision](architecture-decisions/001-review-ownership.md) across sessions.

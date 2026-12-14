# Start a Simbox engineering session

Read [the repository rules](../../AGENTS.md), [past failures](../../COMMON_ISSUES.md) and [the dependency graph](../../ARCHITECTURE.md) first. Identify the current branch, base, full commit, uncommitted work and owner. Compare these with the [last handoff](handoffs/README.md) before editing. An archived report describes only its recorded revision.

## Integration baseline

The default branch contains the native simulator, VM and deployment paths. The execution fabric is a dependent stack. At the 14 December 2026 pilot checkpoint the dependencies were [60](https://github.com/anshpay/simbox/pull/60) → [61](https://github.com/anshpay/simbox/pull/61) → [62](https://github.com/anshpay/simbox/pull/62) → [65](https://github.com/anshpay/simbox/pull/65) → [66](https://github.com/anshpay/simbox/pull/66). Check the current base and head on the forge. The warm pool belongs to the last layer. Avoid testing an unmerged layer against the default checkout.

Read the [open risks](known-issues.md) and [next steps](roadmap.md). For each change identify the [invariant](invariants.md) being modified and the matching [verification](verification-matrix.md). Preserve the [ownership decision](architecture-decisions/001-review-ownership.md) across sessions.

# Single-writer ownership and two-role verification

Accepted on 15 December 2026 (superseding the five-role pilot layout).

Parallel agents probing and steering an active builder's uncommitted drafts caused duplicate codebases, interrupted test runs, and unbounded review churn without clearing base-layer conflicts.

## Roles

1. **Single Builder / Publisher (one per PR):** Owns implementation, rebasing, publishing, review replies, and the active PR watch. Only one writer may edit or push a PR branch. No other agent may steer or inject synthetic probes against uncommitted drafts mid-run.
2. **Post-Push Independent Verifier:** Runs only against a pushed, CI-green SHA. Produces one consolidated verdict per SHA (`independent` receipt) and live infrastructure evidence where required (`infra` receipt), always using an actor distinct from the Builder/Publisher. Live infrastructure execution may optionally be delegated to a dedicated host verifier, also distinct from the Builder/Publisher.

## Scope and merge-blocking bar

- **Merge bottom-up:** Resolve conflicts and land base stack layers on `main` before optimizing or refactoring dependent layers.
- **Keep PRs bounded along architectural seams:** Split large features into single-subsystem PRs (contracts, modular core, individual drivers, CLI wiring) rather than 100k-line monolith diffs or 10k-line god modules.
- **Enforce a disciplined blocking bar:** Block merges on real correctness, data-integrity, security, contract, and real-infrastructure defects. Track speculative multi-fault mock-injection edge cases as follow-up issues instead of holding up unrelated subsystems indefinitely.

If a PR owner stops or fails, cleanly unwatch and checkpoint the branch before transferring ownership to a single replacement.

# Start a Simbox engineering session

Read [the repository rules](../../AGENTS.md), [past failures](../../COMMON_ISSUES.md), and [the dependency graph](../../ARCHITECTURE.md) first. Identify the current branch, base, full commit, uncommitted work, and single PR owner. Compare these with the [handoff procedure](handoffs/README.md) before editing.

## Integration baseline

`main` includes Slices 1–4B and the Phase 4 workflows. Named command steps, deterministic test sharding through the Python API and distributed topology use the fabric’s policy and worker capabilities. Android supports APK verification and sweeps. Offline HTML reports, redacted trace diagnostics and synthetic state fixtures extend the evidence formats. Check the [capability matrix](../PARITY.md) for driver limits and live evidence.

The [deployment roadmap](../../ROADMAP.md#slice-4b--cloud-deployment-implemented) covers multi-architecture GHCR images, Coolify, Helm and standalone Kubernetes. Keep a single console writer. The Railway nonroot profile is experimental.

The [two-role ownership decision](architecture-decisions/001-review-ownership.md) remains authoritative. One Builder/Publisher owns edits, publication and the PR watch. A distinct Post-Push Independent Verifier reviews the exact pushed, CI-green SHA and returns one consolidated verdict.

Read [open risks](known-issues.md) and the [engineering roadmap](roadmap.md). Identify the affected [invariant](invariants.md) and matching [verification](verification-matrix.md) before starting.

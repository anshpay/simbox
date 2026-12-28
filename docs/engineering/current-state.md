# Start a Simbox engineering session

Read [the repository rules](../../AGENTS.md), [past failures](../../COMMON_ISSUES.md), and [the dependency graph](../../ARCHITECTURE.md) first. Identify the current branch, base, full commit, uncommitted work, and single PR owner. Compare these with the [handoff procedure](handoffs/README.md) before editing.

## Integration baseline

Named command steps, deterministic test sharding through the Python API and distributed topology use the fabric’s policy and worker capabilities. The [native Android driver](../PARITY.md#android-lifecycle-and-state) has live evidence for emulator recovery. Python APK checks and sweeps still need a live run. The [Offstage Mac build](../PARITY.md#offstage-mac-build) verified the embedded revision without launching the app. Simulator acceptance remains open. Offline HTML reports, redacted trace diagnostics and synthetic state fixtures extend the evidence formats. Check the [capability matrix](../PARITY.md) for driver limits and live evidence.

The [deployment guide](../../deploy/README.md) covers multi-architecture GHCR images, Coolify, Helm and standalone Kubernetes. Keep a single console writer. The Railway nonroot profile is experimental.

The [two-role ownership decision](architecture-decisions/001-review-ownership.md) remains authoritative. One Builder/Publisher owns edits, publication and the PR watch. A distinct Post-Push Independent Verifier reviews the exact pushed, CI-green SHA and returns one consolidated verdict.

Read [open risks](known-issues.md) and the [roadmap](../../ROADMAP.md). Identify the affected [invariant](invariants.md) and matching [verification](verification-matrix.md) before starting.

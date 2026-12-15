# Execution fabric engineering roadmap

Slices 1–4A are on `main`. Start new work from the integrated baseline and keep each change within a single subsystem where possible.

1. Close the [live verification gaps](known-issues.md) for immediate refreeze, Darwin drivers and Android. Record each result on the exact tested SHA.
2. Complete the [workflow follow-ups](../../ROADMAP.md#phase-4-workflow-follow-ups-planned), including named workflow execution, Android APK identity and sweeps, and explicit Tart guest sessions.
3. Deliver Slice 4B deployment support for Helm/Kubernetes, Coolify and multi-architecture OCI images. Preserve restricted CPU-only startup for both images and check optional accelerators with and without prerequisites.

Follow the [two-role ownership decision](architecture-decisions/001-review-ownership.md). One Builder/Publisher owns the branch and PR watch. A separate Post-Push Independent Verifier reviews the pushed, CI-green SHA using the [handoff procedure](handoffs/README.md) and [verification matrix](verification-matrix.md). Block on correctness, safety, contract or live-infrastructure failures.

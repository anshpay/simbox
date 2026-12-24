# Execution fabric engineering roadmap

Slices 1–4B and [Phase 4 workflows and reliability](../../ROADMAP.md#phase-4-workflows-and-reliability-implemented) have landed. The current baseline includes multi-architecture GHCR publishing, Coolify, Helm, Kubernetes, the Railway nonroot trial, named workflows, sharding APIs, mesh topology, Android APK verification, offline reports and portable diagnostics and fixtures.

1. Close the [live verification gaps](known-issues.md) for Darwin drivers, paired iPhones and Android emulators. Record results against the exact tested SHA and retain immediate refreeze as a Linux regression check.
2. Verify the [explicit guest acceptance path](../../examples/physical-ios/README.md) on a running VM before expanding general driver operations. Keep physical iOS screenshot support out of the advertised capabilities until implemented and verified.
3. Recheck restricted CPU-only startup for both images on amd64 and arm64. Exercise optional accelerators with and without their prerequisites and record Railway boot evidence separately from console readiness.

Follow the [two-role ownership decision](architecture-decisions/001-review-ownership.md). One Builder/Publisher owns the branch and PR watch. A separate Post-Push Independent Verifier reviews the pushed, CI-green SHA using the [handoff procedure](handoffs/README.md) and [verification matrix](verification-matrix.md). Block on correctness, safety, contract or live-infrastructure failures.

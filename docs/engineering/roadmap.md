# Execution fabric integration sequence

1. **Enforce single-writer ownership:** Keep one Builder/Publisher per PR and one Post-Push Independent Verifier per pushed, CI-green SHA. Never probe or steer uncommitted drafts mid-run.
2. **Merge bottom-up onto `main`:** Resolve base conflicts and open review threads on lower stack layers (`#60` → `#61` → `#62` → `#65`) before landing higher layers.
3. **Decompose along architectural seams:** Split large features into single-subsystem PRs with clean DAG boundaries (pure state/policy modules separated from OS/driver side-effect adapters, and explicit typed device/operation identity handles across boot → workload → stop/cooldown).
4. **Apply a disciplined merge-blocking bar:** Fix real correctness, safety, contract, and live-infrastructure bugs before merge; file extreme synthetic multi-fault mock-injection races as follow-up issues instead of spinning infinite rounds.
5. **Verify on real infrastructure:** Run the [verification matrix](verification-matrix.md) on the pushed, CI-green head and record real-host / container / live-reboot results before closing each milestone.

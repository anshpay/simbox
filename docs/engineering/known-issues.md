# Known issues and active verification gates

Check live forge metadata before acting on any recorded item. Mark a fix verified only on the tested commit.

- **Stack base (`#60` → `#65`):** Reconcile PR `#60`'s base conflict (`.github/workflows/ci.yml`) and 11 unresolved threads first, then rebase and land `#61`, `#62`, and `#65` onto `main` before opening decomposed Slice 4A PRs.
- **Slice 4A decomposition (`#66`):** Replace the 124k-line monolith PR with bounded single-subsystem PRs on `main`, promoting the modular `warm_pool` package split and typed device/operation identity boundaries directly instead of landing the 13k-line facade.
- **Live immediate reboot:** A live immediate reboot previously failed on an older candidate (`a2c6fb1`). Real-infrastructure verification must confirm home readiness and running state on the merged/reviewed head; offline mocked replays cannot close this check.

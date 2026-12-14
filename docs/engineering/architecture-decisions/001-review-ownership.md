# One integration owner per candidate

Accepted for the execution fabric pilot on 14 December 2026.

Multiple agents received the same PR notifications. Reviewers sent partial results to both implementation and infrastructure. An older fixture even produced a false alarm while the builder was implementing a different fix.

The builder owns integration, publication, review replies and the active watch for that PR. The independent reviewer uses a fixed revision, reproduces behavior and publishes one consolidated report. The builder reads the report after focused tests and before publication. A new substantive comment after close amends the report. A correction that affects ongoing work, or an imminent unsafe effect, goes directly to the owner.

The verifier prepares fixtures while reviews run. A final run requires an explicit candidate and the checks in the [handoff procedure](../handoffs/README.md). Oversight intervenes on a missed handoff, a stale verdict or a request for a distinct investigation. End idle turns. Leave existing duties on other PRs intact.

This concentrates notification handling on one owner. If that owner fails, assign a replacement and confirm its receipt and watch before retiring the previous watch. Only one writer may publish. Reconcile unsent reports and unresolved discussions before continuing.

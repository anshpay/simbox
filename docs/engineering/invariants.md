# Lifecycle invariants

| Contract | Observable result |
| --- | --- |
| Device identity | A renamed or replaced device cannot inherit a previous target's rollback. Refuse an ambiguous thaw before any process effect or record removal. |
| Readiness | A successful wait alone cannot establish a running device. Recheck inventory after zero resumes. A frozen device cannot receive a cached warm grant. |
| Lease ownership | A stale generation cannot stop or release a later grant, even with a reused owner name. Ambiguous retries leave every matching row intact. |
| Recovery | A failed unlink after resume preserves recovery evidence. A surviving record by itself cannot prove the device is frozen. |
| Reconciliation | Repeating a scan cannot discard unresolved secondary records. Affirmative removal or reassignment lets recovery progress. |
| Persistence | Readers see a complete snapshot. Preserve the previous readable state on a rejected write. Inventory work must permit competing callers to acquire the pool lock. |

Use one passing control for each refusal. Check writes, removed records, the owner, the current generation and the driver calls as applicable. A change that always refuses must fail the control.

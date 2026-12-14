# Execution fabric integration sequence

1. Keep a single builder and collect one independent report per candidate. Retain urgent corrections. Check the verifier queue at handoffs.
2. Reproduce the open lifecycle defects and verify permanent regressions against both the failing revision and replacement. If the same invariant breaks twice, map all readers, writers and effects before the next patch.
3. Run the [verification matrix](verification-matrix.md) on the reviewed head. Record any missing platform as unverified. Preserve the final audit and dependency order.
4. Land policy extractions in separately testable commits. Keep serialized snapshots and public entry points compatible. Isolate identity, recovery, lease selection and cooldown decisions from driver effects. Rebase and rerun the matrix after upstream repairs.
5. At each feature boundary, write a [handoff](handoffs/README.md). After three comparable rounds or earlier completion, compare ignored findings, follow-up pushes, time through live verification and routine interruptions. Restore backup coverage if an owner misses a handoff.

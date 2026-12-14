# Transfer a candidate

1. Finish or checkpoint the current operation. Record the goal, outstanding constraints, base branch and SHA, head SHA, owner, artifact locations, failing controls, completed checks and next decision. Use a private directory outside Git for machine-specific evidence. Keep secrets out of every report.
2. Create a fresh session for a new feature or independent assessment. A fork retains prior context. Confirm receipt and the new owner's ability to read the exact commit. Transfer the watch before the previous owner retires. Do not run two publishers.
3. Copy [candidate.json](candidate.json) outside Git. Use one writer and publish each revision by atomic rename. Include the latest reviewed inline reply, review body and overflow evidence. Record an explicit checked absence when a surface has no comments. Invalidate review passes when a substantive reply arrives. Check for a receipt before resending a report.
4. Give each finding a stable ID and evidence. Record discovered, reproduced, confirmed, assigned and fixed states as work proceeds. For a verified finding include the passing head SHA. Withdraw an invalid finding with its reason. Merge duplicate reports under one ID and keep both reproductions. Track approved unrelated improvements separately. A deferred required finding still blocks.
5. Enter a check's SHA only after it passes. Use independent, live PR values for the command arguments. Build `review_ref` from the latest review ID, latest substantive inline reply ID (including resolved threads) and last overflow comment ID. Include edit timestamps for edited comments. Use a stable order, for example `review-42/reply-51/overflow-none`. Recompute it from the forge before both stages. When any part changes, clear the review, independent and live passes and reassess the changes before issuing another revision. The script checks the record locally. It cannot authenticate evidence, fetch current comments or authorize a merge.

```bash
python scripts/check-handoff.py "$record" --pr "$pr" --base "$base" --head "$head" --review-ref "$review_ref" --stage infra
```

After live verification, repeat with `--stage final`. A new head, base or review scope requires fresh evidence. Exit status 1 means the record is incomplete or stale. Status 2 means the input could not be read. If the owner disappears, preserve the report and contact oversight once with the missing action.

# Transfer a candidate

Give each PR one publisher and one watch. Finish or checkpoint the current operation before transferring either. Keep the goal, constraints, failing controls, evidence locations and next decision together. A new owner must acknowledge the exact commit and be able to read it before the previous owner retires. Start a fresh session for a new feature or independent assessment. A fork retains prior context.

## Coordinate one report per candidate

The reviewer can start offline checks while CI and external review run. Collect all review surfaces before sending a single report. Identify a correction by its superseded finding. Check whether the recipient already received it before resending. Escalate an urgent risk immediately. Otherwise let the builder finish the current operation before delivering the next assignment.

If offline checks finish first, the reviewer saves a partial report and records which external review is pending. The builder owns the completion notice. On the watch event, check the live head, report revision, recipient queue and delivery log before waiting for the final verdict. If the same reviewer is idle and still waiting on that review, send one completion notice with the SHA and review ID. The reviewer updates the same report and sends one pointer back. If the external review finished first, the reviewer can finish directly. An idle reviewer with a partial report and an idle builder who received the event indicate a missed handoff. Recover that notice once and record the receipt.

Copy [candidate.json](candidate.json) to a private directory outside Git. Keep one writer, increment the publication revision and replace the file by atomic rename. Keep secrets out. Use stable actor IDs, evidence links or artifact paths and concrete risk scenarios. Record explicit checked absences for empty review surfaces. Include the full body, outside-diff items, overflow and replies on resolved conversations.

Keep a separate private delivery log. Before assigning work, look up the PR, full head, purpose, recipient and scope. For the initial offline review use the base and head until the report exists. Record the request ID and pending status atomically before sending. Record acknowledgement and completion against that ID. If delivery is uncertain, reconcile the recipient’s queue and reuse the ID. A passing check is repeatable. It never triggers a second assignment. Preserve failed verdicts and document the reason for a new attempt.

Track each finding under a stable ID. Collect duplicate reproductions under that ID. An open, assigned, deferred or fixed finding still needs verification. A completed entry looks like this.

```json
{"id":"F1","head":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","status":"verified","evidence":"replay.log#L83"}
```

Withdraw a false report only with current-head evidence and a separate `reason`. Keep unrelated suggestions in the backlog.

## Check the evidence

Obtain the PR number, base branch, full base and candidate SHAs, unresolved count and latest review from the forge. Take the comma-separated finding IDs from the independent report, including withdrawals, or use `none` after an explicit clean review. Hash the latest independent report file into `report_sha256`, including any amendments. Never derive the command arguments from the candidate record itself. Use `none` only for checked absences on review surfaces or an empty finding list. Every required receipt names its check and links to evidence.

Build `review_ref` in the form `review-42/reply-51/overflow-none`. Use the most recent substantive reply across all conversations and the latest overflow comment, or `none` for either absence. For edited items append `/edits-` followed by the SHA-256 of the sorted edited item IDs and UTC update timestamps, one `id timestamp` line per item with a final newline. Refresh all observations before each handoff.

```bash
report_sha256=$(sha256sum < "$report" | cut -d' ' -f1)
candidate=(python scripts/check-handoff.py "$record" --pr "$pr" --base-branch "$branch"
           --base "$base" --head "$head" --review-ref "$review_ref"
           --report-sha256 "$report_sha256" --findings "$ids" --unresolved "$unresolved")
"${candidate[@]}" --stage scope
```

The first command prints a fingerprint once all findings have dispositions and zero threads remain open. It covers every field except the checks and publication revision. Give each verifier the fingerprint with the candidate. Attach a receipt under its check name only after the verifier reports a pass for that fingerprint. Never copy a new fingerprint onto old approvals.

```json
{"check":"infra","scope":"<fingerprint>","by":"<actor ID>","result":"pass","evidence":"<run URL or report path>"}
```

1. Run `"${candidate[@]}" --stage infra` before assigning live work. It requires CI, review and independent receipts. The independent reviewer must differ from the publisher.
2. Run `"${candidate[@]}" --stage final` after the live verifier reports. It also requires an infra receipt from a separate verifier and a stack receipt confirming the dependency chain is current and conflict-free. Recheck the base and head after any restack.

A scope change invalidates previous receipts even at the same commit. Reassess affected evidence before signing the new scope. Exit 1 means incomplete or stale evidence. Exit 2 means invalid input. The checker reads a regular UTF-8 JSON file up to 1 MiB. It cannot authenticate evidence, read the forge, transfer a watch or authorize a merge. If an owner disappears, preserve the report and notify oversight once with the missing action.

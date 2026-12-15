# Transfer a candidate

Give each PR **one Builder/Publisher** and **one PR watch**. Finish or checkpoint the current operation and call `unwatch_pull_request` before transferring ownership. Never probe or steer another agent's uncommitted draft mid-run.

## Post-push verification handoff

1. The Builder pushes a clean commit, verifies local checks and CI are green, resolves open review threads, and hands off **one exact pushed SHA** to the Independent Verifier.
2. The Independent Verifier checks that exact SHA against all review surfaces (`inline`, `body`, `outside_diff`, `resolved_replies`, `overflow`) and returns **one consolidated verdict**.
3. Block merges on real correctness, safety, contract, and live-infrastructure failures. Record speculative multi-fault mock-injection scenarios as follow-up issues rather than reopening unbounded review loops.
4. Keep candidate records in a private directory outside Git (copied from [candidate.json](candidate.json)) and update them by atomic rename. Never commit secrets, logs, or scratch receipts.

Track each blocking finding under a stable ID:

```json
{"id":"F1","head":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","status":"verified","evidence":"replay.log#L83"}
```

Withdraw a false report only with current-head evidence and a separate `reason`.

## Check the evidence

Obtain the PR number, base branch, full base and candidate SHAs, unresolved count, and latest review from the forge. Take the comma-separated finding IDs from the independent report, including withdrawals, or use `none` after an explicit clean review. Hash the latest independent report file into `report_sha256`. Never derive the command arguments from the candidate record itself.

Build `review_ref` in the form `review-42/reply-51/overflow-none`. Use the most recent substantive reply across all conversations and the latest overflow comment, or `none` for either absence. For edited items append `/edits-` followed by the SHA-256 of the sorted edited item IDs and UTC update timestamps, one `id timestamp` line per item with a final newline.

```bash
report_sha256=$(sha256sum < "$report" | cut -d' ' -f1)
candidate=(python scripts/check-handoff.py "$record" --pr "$pr" --base-branch "$branch"
           --base "$base" --head "$head" --review-ref "$review_ref"
           --report-sha256 "$report_sha256" --findings "$ids" --unresolved "$unresolved")
"${candidate[@]}" --stage scope
```

The first command prints a scope fingerprint once all findings have dispositions and zero threads remain open. Attach each pass receipt under its check name only after that check passes for that exact fingerprint:

```json
{"check":"infra","scope":"<fingerprint>","by":"<actor ID>","result":"pass","evidence":"<run URL or report path>"}
```

1. Run `"${candidate[@]}" --stage infra` before live verification. It requires `ci`, `review`, and `independent` receipts, with an independent verifier distinct from the publisher.
2. After live verification reports, obtain the forge observations again, rebuild `candidate` from them, and run `"${candidate[@]}" --stage final`. It also requires an `infra` receipt from a verifier distinct from the publisher (either the same Post-Push Independent Verifier or a dedicated host verifier) and a `stack` receipt confirming the base chain is current and conflict-free.

A scope change invalidates previous receipts even at the same commit. Exit `1` means incomplete or stale evidence; exit `2` means invalid input.

# Check older expense clients before an API change

With a testing wheel that includes `matrix` installed on Linux, run each
command separately from any directory.

```sh
python -I -m simbox.examples.expenses matrix --candidate broken  # exits 1
python -I -m simbox.examples.expenses matrix --candidate fixed   # exits 0
```

In the broken report, `comparison["open-expense"]` maps `101` to `affected`
and `202` to `unaffected`. Both are `unaffected` with the fix. Missing or
conflicting evidence yields `untested`. The two retained JSON contracts
simulate client reads. No APK is installed or executed.

From the checkout root with Python 3.12 or later, use the same runner.

```sh
python -m scripts.client_matrix --candidate broken  # exits 1
python -m scripts.client_matrix --candidate fixed   # exits 0
```

Each command checks two synthetic client contracts against the known-good
`stable` API and the selected proposal. Each build and API pair gets its own
disposable HTTP server on 127.0.0.1 with the same coffee expense. The revision
names identify variants in the runner. The JSON fixtures select the field each
client reads for the price in cents. The runner verifies their SHA-256 digests
against the supported roster before use.

| Build | Workflow | stable | broken | fixed |
| --- | --- | --- | --- | --- |
| 101 | list-expenses | pass | pass | pass |
| 101 | open-expense | pass | missing `amount` | pass |
| 202 | list-expenses | pass | pass | pass |
| 202 | open-expense | pass | pass | pass |

The broken API returns only `total` for the price. The fix restores `amount`
alongside `total` so both clients read 450. Inspect the JSON results for the
build digest, API role and revision, workflow, expected value and observation.

To reproduce incomplete coverage, pass `--fixtures DIR` with only a copy of
`202.json`. All four rows for 101 report `untested` with reason `missing-build`.
Use regular files up to 4 KiB each. The runner rejects symlinks, named pipes
and files with unexpected digests. Exit 1 means a failed or untested row.
Exit 2 means invalid input or an incomplete run. Only a complete pass exits 0.

This is synthetic service-only evidence. No mobile binary, device, production
API or saved user history participates in the check.

For executable Android sync logic, see [Linux replay](../offline-expenses/README.md#replay-retained-sync-clients-on-linux).

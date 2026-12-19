# Compare offline expenses on Linux

## Reproduce the synthetic loss from an installed wheel

With the wheel installed on Linux, run these commands from any directory.
They use synthetic Python migrations and temporary HTTP services on
`127.0.0.1`. Revision IDs represent fixture data. No Git revisions, live app
installs, devices or external services are involved.

```bash
python -m simbox.examples.expenses explore --candidate broken --seed 1
python -m simbox.examples.expenses explore --candidate broken --order save-lunch upgrade
python -m simbox.examples.expenses explore --candidate fixed --order save-lunch upgrade
python -m simbox.examples.expenses bisect
```

Run the commands separately. The first two exit 1 with
`reconnect:each-expense-synced-once:e-lunch:missing` on all five retries.
Seed 1 produces `save-lunch refresh upgrade`. The reduction drops `refresh`.
The fixed control exits 0 with five null retries. Bisection exits 0 when it
finds the exact boundary between fixtures two and three and verifies both
repair attempts.

To replay a pinned checkpoint, create a private directory and capture the
digest when producing the archive. Keep that original digest for each replay.

```bash
export SIMBOX_HOME="$(mktemp -d)"
pin=$(python - <<'PYTHON'
import os
from pathlib import Path
from simbox.examples.expenses.bisect import prepare_checkpoint

print(prepare_checkpoint(Path(os.environ["SIMBOX_HOME"]) / "offline.simstate", None, None))
PYTHON
)
python -m simbox.examples.expenses bisect \
  --checkpoint "$SIMBOX_HOME/offline.simstate" --checkpoint-sha256 "$pin"
```

The input archive remains in `SIMBOX_HOME` for reuse. A changed archive or
missing pin exits 2. The experiment removes its temporary worker files.

## Check older client contracts

Run `python -I -m simbox.examples.expenses matrix --candidate broken` to see
which synthetic client still needs the `amount` field. The command exits 1
because build 101 fails to open the coffee expense. Replace `broken` with
`fixed` to verify both builds pass. The [client matrix guide](../examples/expense-clients/README.md)
also covers missing fixtures and the eight workflow observations.

## Compare two running services from the checkout

Run two disposable sync services with distinct storage directories and loopback ports.
Use the Android offline-expenses fixture from [PR #124](https://github.com/anshpay/simbox/pull/124)
or a compatible service. The comparison needs only Python 3.12+ and reads each
service once with `GET /expenses`. Pause writes while it runs. Different ports
alone cannot prove storage isolation.

After reconnecting each client, run the first command. Retry sync on both clients
and run the second command. The step labels describe actions you have already taken.

```bash
python scripts/compare_expenses.py --baseline 8765 --candidate 8766 --step reconnect
python scripts/compare_expenses.py --baseline 8765 --candidate 8766 --step retry
```

Both services must return a JSON array with a Content-Length of at most 64 KiB.
Each row needs a string `id`, a positive numeric `amount` and `currency` set to
`EUR`. The checkpoint expects exactly one `e-coffee` (€4.50) and one `e-lunch`
(€12.00). Both histories are checked independently so a shared loss fails.
The first difference follows baseline then candidate, coffee then lunch, then
unexpected IDs in lexical order. Response order and descriptions are ignored.

Exit 0 means both histories passed. Exit 1 means a mismatch. For example, a
candidate missing lunch produces this `first_difference` in the JSON report.

```json
{"service":"candidate","id":"e-lunch","reason":"missing","expected_count":1,"observed_count":0}
```

Exit 2 means invalid arguments or unavailable or malformed evidence. The result
covers server state only. It cannot establish device contents, upgrade behavior
or which client wrote a row.

## Replay a regression on Linux

Run from the checkout with Python 3.12 or newer. Each invocation creates a
temporary directory under `SIMBOX_HOME` and needs two free loopback ports.

```bash
PYTHONPATH=src python -m scripts.replay_expenses --candidate broken
PYTHONPATH=src python -m scripts.replay_expenses --candidate fixed
```

The runner extracts one synthetic `.simstate` twice. It checks both pending
queues against the original bytes and verifies that both HTTP histories are
empty before upgrading either fork. Each service has its own in-memory ledger
keyed by expense ID. Reconnect posts the migrated queue. Retry resends it to
exercise idempotency. The runner reads both histories after each action and
stops at the first failing step.

The broken migration keeps only the first entry. Expect exit 1 at reconnect
with candidate `e-lunch` count 0 instead of 1. The fixed migration preserves
the queue and exits 0 after retry. Both runs use the same history assertion.
Compare `queue_sha256` across runs and inspect both histories in `steps`.
Exit 2 indicates invalid input, a rejected start or incomplete execution.

This is **service-level evidence** from synthetic Python migrations and real
loopback HTTP requests. It does not exercise an APK, device storage, UI,
signing, or the Android example's sync implementation.

## Find the first loss and verify the fix

From the checkout root on Linux with Python 3.12+ and loopback available, run

```bash
PYTHONPATH=src python -m scripts.bisect_expenses
```

The command saves one two-expense checkpoint and stages five small JSON
migration descriptors in a temporary artifact store under `SIMBOX_HOME`.
The revision IDs identify synthetic fixtures. They do not identify Git commits
or APKs. The search checks four ordered revisions twice each. Every attempt
leases a local worker, verifies its build, restores a private queue, and checks
an empty HTTP service before migration. Successful reconnects trigger a retry.

Expect `search.status` to be `exact`. The second entry in `history` is the last
pass and the third is the first failure. Both broken revisions lose `e-lunch`
at reconnect. The fifth build runs twice outside the search because it repairs
the regression. Compare the checkpoint and assertion hashes in
`search.observations` and `fix`. Both repairs must preserve coffee and lunch
exactly once after reconnect and retry. Times are seconds since startup.
The command removes the temporary store and checkpoint on exit.

Exit 0 confirms this whole sequence, including the expected failures.
Exit 1 means the evidence did not confirm it. Inspect `search.uncertain` and
the outcomes for unavailable probes. Exit 2 indicates invalid arguments or
an incomplete experiment. This exercises real loopback HTTP with synthetic
migrations. It provides no device or installed-app evidence.

### Replay one checkpoint on separate workers

Give each worker a copy of the same archive and the SHA-256 from a trusted
producer. Set `SIMBOX_HOME` to a separate empty directory on each worker.

```bash
PYTHONPATH=src python -m scripts.bisect_expenses \
  --checkpoint /input/offline.simstate --checkpoint-sha256 "$EXPECTED_SHA256"
```

Supply both options or omit both. The default creates a fresh state ID each
run. To prepare a shared input from the repository root, run this once with
`PYTHONPATH=src` and Python's `-c` option or in a Python session.

```python
from pathlib import Path
from scripts.bisect_expenses import prepare_checkpoint

print(prepare_checkpoint(Path("offline.simstate"), None, None))
```

The worker checks the lowercase digest of the archive (up to 16 MiB), then
verifies the manifest and payload before building any revisions. It expects
the redacted Linux fixture named `offline` for `org.simbox.expenses` with
only the original `Documents/pending.json` queue. A mismatch exits 2.
Compare `search` and `fix` across workers. Elapsed times vary.

## Explore the order of offline saves and migration

From the checkout root on Linux with Python 3.12+, run these service-only checks.
The first two exit 1. The controls exit 0.

```sh
export PYTHONPATH=src
python -m scripts.explore_expenses --candidate broken --seed 1
python -m scripts.explore_expenses --candidate broken --order save-lunch upgrade
python -m scripts.explore_expenses --candidate fixed --order save-lunch upgrade
python -m scripts.explore_expenses --candidate broken --order upgrade save-lunch
```

Each trial starts with coffee pending in a fresh temporary queue under
`SIMBOX_HOME` and an empty loopback HTTP service. Seed 1 orders the events
`save-lunch refresh upgrade`. Refresh reads the server while both saves are
still local. Removing it preserves the missing lunch at reconnect. The broken
migration keeps only the first pending row. Saving lunch after migration or
using the fixed migration preserves both rows.

Deletion probes that omit the upgrade use the stable queue adapter. If a
probe omits the lunch save, it happens just before reconnect. This keeps
both purchases mandatory. After sync and again after an idempotent sync retry,
the same comparator checks the server for exactly one coffee (EUR 4.50) and
one lunch (EUR 12.00), stopping at the first difference.

`--order` runs the supplied sequence without shuffling, then shrinks any
failure. Replay the recorded `minimized` list on both revisions. The JSON
reports discovery, deletion probes, and independent retries of the retained
order (`--retries` defaults to 5, range 1–100). A null retry passed.
Rates exclude discovery and probes. Exit 1 means discovery or a retry failed.
Invalid input or incomplete execution exits 2. Port assignment, scheduling,
and filesystem and network latency remain uncontrolled. This exercises a
synthetic migration and real HTTP traffic without an APK or device.

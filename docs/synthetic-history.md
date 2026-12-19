# Reproduce an upgrade-only loss on Linux

This synthetic Python fixture uses a JSON ledger and a disposable SQLite database.
It runs no APK, simulator or external sync service. Run the example from a checkout
with Simbox installed. Keep the returned pin separately from the archive.

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from simbox.fabric.synthetic_history import replay_history, retain_history
from simbox.paths import SimboxPaths

with TemporaryDirectory() as directory:
    paths = SimboxPaths(home=Path(directory))
    archive = paths.home / "offline.simstate"
    pin = retain_history(paths, archive)
    for build in ("stable", "broken", "fixed"):
        result = replay_history(
            paths, build, history=archive, parent_sha256=pin, interrupt=build == "stable"
        )
        print(result, result.passed)
    print("clean", replay_history(paths, "broken").passed)
```

The v1 checkpoint contains pending bus (325 cents) and lunch (1299 cents)
expenses. Each run extracts a fresh pinned fork and skips v2. The deliberately
broken v3 migration drops lunch from both stores. A fresh v3 install bypasses
migration and syncs both expenses. Stable and fixed use the same preserving
migration. With interruption enabled the fixture closes the database after the
first commit, before local acknowledgement. It reopens both stores and retries
bus with the same ID, then uploads lunch. A final reconnect finds no pending work.

Use a persistent private directory to retain the archive across sessions. Call
`retain_history` only once per destination. Publication refuses replacement.
The SHA-256 pin detects subsequent changes by a writer with filesystem access.

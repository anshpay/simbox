# Replay one synthetic assertion on Linux

Use the Python API in `simbox.fabric.private_replay` with a trusted local
operator and disposable test data. The operator supplies a pinned .simstate
archive up to 1 MiB containing `Documents/value`, the expected bytes and one
random 32-byte key per worker. The entire archive travels to each authorized
worker. Never include real accounts, tokens or production data.

Create a fresh mode 0700 directory under a trusted parent. Run the following
in the operator process with the archive path, independently recorded digest
and worker keys already provisioned.

```python
from simbox.fabric.private_replay import PrivateReplay

with PrivateReplay(
    directory / "broker",
    archive,
    parent_sha256=digest,
    expected=b"paid",
    worker_keys=keys,
    ttl=600,
) as grant:
    give_reviewers(grant.reference)
    grant.serve_forever()
```

Here `give_reviewers` stands for your private handoff. Only the reference
travels in that handoff. Configure the socket path and each worker's key
separately. Use a fresh SIMBOX_HOME per worker.

```python
from simbox.fabric.private_replay import replay_private
from simbox.paths import SimboxPaths

receipt = replay_private(SimboxPaths.resolve(), reference, endpoint=socket_path, worker_key=my_key)
```

Compare the parent and expected and observed SHA-256 values across receipts.
A seed containing `pending` reproduces a failed comparison with `paid`.
A denied request raises FabricError. Each successful resolution creates a
new writable fork, including when the comparison fails.

Call `grant.revoke()` to block further resolutions. Expiry and revocation
cannot retract data already released. Call `grant.shutdown()` from another
thread and remove the temporary directory after closing the server.
Restarting the issuer creates a new reference.

The test uses separate processes under one trusted Linux account. The socket
directory and its parents must remain under operator control. This provides
no OS isolation against hostile processes running as that user. It exercises
file restoration only. It does not run a device, app or backend.

Run `PYTHONPATH=src python -m pytest -v tests/test_private_replay.py` for a
self-contained example with fresh keys.

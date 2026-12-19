from __future__ import annotations

import hashlib
import json
import secrets
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from simbox.errors import FabricError
from simbox.fabric.private_replay import PrivateReplay, replay_private
from simbox.fabric.simstate import create_simstate
from simbox.paths import SimboxPaths

WORKER = """
import json, sys
from pathlib import Path
from simbox.fabric.private_replay import replay_private
from simbox.paths import SimboxPaths
from simbox.errors import FabricError
try:
    print(json.dumps(replay_private(SimboxPaths.resolve(),sys.argv[1],
        endpoint=Path("broker"),worker_key=sys.stdin.buffer.read())))
except FabricError:
    sys.exit(2)
"""


def test_private_workers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    archive = tmp_path / "parent.simstate"
    create_simstate(
        archive,
        name="seed",
        bundle_id="com.example.demo",
        files_map={"Documents/value": b"pending"},
    )
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    keys = (secrets.token_bytes(32), secrets.token_bytes(32))
    src = Path(__file__).resolve().parents[1] / "src"
    with tempfile.TemporaryDirectory() as directory:
        endpoint = Path(directory) / "broker"

        def run(worker: str, key: bytes, ref: str, code: int = 0) -> Path:
            home = tmp_path / worker
            proc = subprocess.run(
                [sys.executable, "-c", WORKER, ref],
                input=key,
                capture_output=True,
                env={
                    "PYTHONPATH": str(src),
                    "HOME": str(home),
                    "SIMBOX_HOME": str(home),
                    "LC_ALL": "C",
                },
                cwd=directory,
                timeout=15,
                check=False,
            )
            assert proc.returncode == code, proc.stderr
            assert key not in proc.stdout + proc.stderr
            if code:
                assert not home.exists()
                return home
            receipt = json.loads(proc.stdout)
            assert receipt["passed"] is False
            assert receipt["expected_sha256"] == hashlib.sha256(b"paid").hexdigest()
            assert receipt["observed_sha256"] == hashlib.sha256(b"pending").hexdigest()
            assert receipt["parent_sha256"] == digest
            workspace = Path(receipt["workspace"])
            assert workspace.parent == home / "state-forks"
            return workspace / "files/Documents/value"

        with pytest.raises(FabricError, match="mismatch"):
            PrivateReplay(
                endpoint,
                archive,
                parent_sha256="0" * 64,
                expected=b"paid",
                worker_keys=keys,
                ttl=60,
            )
        with PrivateReplay(
            endpoint, archive, parent_sha256=digest, expected=b"paid", worker_keys=keys, ttl=60
        ) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                ref = server.reference
                run("unauthorized", secrets.token_bytes(32), ref, 2)
                run("unknown", keys[0], "0" * 64, 2)
                a = run("first", keys[0], ref)
                a.write_bytes(b"changed")
                b = run("second", keys[1], ref)
                assert b.read_bytes() == b"pending"
                assert a.read_bytes() == b"changed"
                assert hashlib.sha256(archive.read_bytes()).hexdigest() == digest
                with monkeypatch.context() as patch:
                    patch.setattr("time.clock_gettime", lambda clock: float("inf"))
                    run("expired", keys[1], ref, 2)
                with monkeypatch.context() as patch:
                    patch.setattr(server, "resolve", lambda *_: b"x" * 100)
                    with pytest.raises(FabricError, match="mismatch"):
                        replay_private(
                            SimboxPaths(tmp_path / "bad"),
                            ref,
                            endpoint=endpoint,
                            worker_key=keys[1],
                        )
                    assert not (tmp_path / "bad").exists()
                server.revoke()
                run("revoked", keys[0], ref, 2)
            finally:
                server.shutdown()
                thread.join(5)

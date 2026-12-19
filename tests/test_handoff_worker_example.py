"""Disposable operator input and real outbound counter polls."""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

import simbox
from simbox.deploy import DeployConfig, HostCapabilityReport, create_deploy_server
from simbox.deploy.mesh_worker import mesh_exchange
from simbox.examples import handoff_worker
from simbox.fabric.handoff import digest, request_digest, synthetic_seed
from simbox.fabric.mesh_protocol import MESH_PROTOCOL_VERSION
from simbox.fabric.models import BackendKind, HardwareProvenance, NodeCapabilityManifest, NodeStatus
from simbox.paths import SimboxPaths


def test_local_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    tmp_path.chmod(0o700)
    origin = "https://console.example"
    op = "op-" + "a" * 32
    req = dict(
        version=1,
        project_id="demo",
        target_id="counter",
        node_id="linux",
        enrollment_id="a" * 32,
        lease_generation=1,
        op_id=op,
        source_rev="a" * 40,
        artifact_id="b" * 64,
        expires_at=int(time.time()) + 120,
    )
    binding = request_digest(req)
    req["request_digest"] = binding
    session = dict(
        protocol_version=MESH_PROTOCOL_VERSION, session_id="session-demo", lease_generation=1
    )
    bundle = dict(
        origin=origin,
        request=req,
        key=secrets.token_urlsafe(32),
        session=session,
        worker=secrets.token_hex(32),
    )
    path = tmp_path / "worker.json"
    data = json.dumps(bundle).encode()
    path.write_bytes(data)
    path.chmod(0o600)

    def refuse(raw: bytes = data, *args: str, checksum: str | None = None) -> None:
        monkeypatch.setattr(
            sys, "argv", ["worker", *(args or (origin, op, binding)), checksum or digest(raw)]
        )
        assert handoff_worker.main() == 2
        captured = capsys.readouterr()
        assert captured.err == ""
        assert json.loads(captured.out) == dict(
            ok=False, type="HandoffWorkerError", error="invalid_input"
        )

    with patch.object(handoff_worker, "run_handoff_once") as poll:
        for url in (
            "http://localhost",
            "http://192.0.2.1",
            "https://user@host",
            "https://host/path",
            "https://host?x",
            "https://host#x",
        ):
            raw = json.dumps(dict(bundle, origin=url)).encode()
            path.write_bytes(raw)
            refuse(raw, url, op, binding)
        changed = dict(req, source_rev="b" * 40)
        del changed["request_digest"]
        changed["request_digest"] = request_digest(changed)
        for fields in (
            dict(request=changed),
            dict(control="extra"),
            dict(key="short"),
            dict(worker="short"),
            dict(session=dict(session, lease_generation=True)),
            dict(session=dict(session, lease_generation=2)),
            dict(session=dict(session, protocol_version=2.0)),
            dict(session=dict(session, session_id="bad")),
            dict(session=dict(session, action="lease")),
        ):
            raw = json.dumps(dict(bundle, **fields)).encode()
            path.write_bytes(raw)
            refuse(raw)
        for raw in (b'{"origin":"other",' + data[1:], b" " * 8193, b"\xff"):
            path.write_bytes(raw)
            refuse(raw)
        path.write_bytes(data)
        refuse(data, "https://different.example", op, binding)
        refuse(data, origin, "op-" + "c" * 32, binding)
        refuse(data, origin, op, "c" * 64)
        for replacement in (
            dict(key=secrets.token_urlsafe(32)),
            dict(session=dict(session, session_id="session-changed")),
        ):
            path.write_bytes(json.dumps(dict(bundle, **replacement)).encode())
            refuse()
        path.write_bytes(data)
        (tmp_path / "mesh").symlink_to(tmp_path)
        refuse()
        (tmp_path / "mesh").unlink()
        refuse(checksum="0" * 64)
        path.chmod(0o640)
        refuse()
        path.chmod(0o600)
        tmp_path.chmod(0o755)
        refuse()
        tmp_path.chmod(0o700)
        path.rename("real")
        path.symlink_to("real")
        refuse()
        poll.assert_not_called()


@pytest.mark.parametrize(
    "reply",
    [
        {"phase": None},
        {"ok": False, "phase": None},
        {"ok": 1, "phase": "fork", "result": "completed"},
        {"ok": False, "phase": None, "receipt": {"phase": "cleanup", "result": "completed"}},
        {"ok": True, "phase": None, "request": {"op_id": "other"}},
        {"ok": True, "phase": None, "ready": True},
        {"ok": True, "phase": None, "result": "failed"},
    ],
)
def test_unconfirmed_reply(
    reply: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["worker", "origin", "op", "binding", "checksum"])
    bundle = dict(key="private", session={}, request={}, worker="private")
    reply = {"request": bundle["request"], **reply}
    with (
        patch.object(handoff_worker, "_load", return_value=bundle),
        patch.object(handoff_worker, "run_handoff_once", return_value=reply),
    ):
        assert handoff_worker.main() == 1
    output = capsys.readouterr()
    assert not output.err
    assert json.loads(output.out) == dict(
        ok=False, type="HandoffWorkerError", error="poll_unconfirmed"
    )


def test_restart(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "worker"
    home.mkdir(mode=0o700)
    control = tmp_path / "broker"
    control.mkdir()
    caps = HostCapabilityReport(
        "linux-vm",
        "x86_64",
        False,
        "synthetic",
        False,
        False,
        False,
        "cpu",
        "cpu",
        8192,
        6144,
        64.0,
        str(control),
        "native",
        "synthetic",
        (),
    )
    with patch("simbox.deploy.onboarding.probe_host_capabilities", return_value=caps):
        server, _, _ = create_deploy_server(
            SimboxPaths(home=control),
            DeployConfig(host="127.0.0.1", port=0, auto_token=True, auto_install_engine=False),
        )
    with server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            broker = server.mesh
            assert broker
            origin = f"http://127.0.0.1:{server.server_port}"
            node = "demo-linux"
            manifest = NodeCapabilityManifest(
                node,
                BackendKind.LINUX_X86SIM,
                HardwareProvenance.LINUX_EMULATED,
                NodeStatus.READY,
                "linux",
                "x86_64",
                1,
                1.0,
            )
            pair = broker.pair(
                broker.issue_join_code(node_id=node)["code"],
                dict(protocol_version=MESH_PROTOCOL_VERSION, manifest=manifest.to_dict()),
            )
            assert pair
            key = pair["key"]
            session = dict(protocol_version=MESH_PROTOCOL_VERSION, session_id=secrets.token_hex(16))
            session["lease_generation"] = mesh_exchange(
                origin, "poll", key, dict(session, action="establish")
            )["lease_generation"]
            seed = synthetic_seed(control)
            grant = broker.approve_handoff(node, "demo", "counter", "a" * 40, seed, ttl=120)
            req = grant.request
            data = json.dumps(
                dict(origin=origin, key=key, session=session, request=req, worker=grant.worker)
            ).encode()
            path = home / "worker.json"
            path.write_bytes(data)
            path.chmod(0o600)

            def invoke(phase: str | None = None) -> None:
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-P",
                        "-m",
                        "simbox.examples.handoff_worker",
                        origin,
                        req["op_id"],
                        req["request_digest"],
                        digest(data),
                    ],
                    cwd=home,
                    env=dict(
                        os.environ, LC_ALL="C", PYTHONPATH=str(Path(simbox.__file__).parents[1])
                    ),
                    capture_output=True,
                    timeout=20,
                )
                assert proc.stderr == b""
                assert proc.returncode == (0 if phase else 1)
                if phase == "idle":
                    assert json.loads(proc.stdout) == dict(ok=True, result="idle")
                    return
                assert json.loads(proc.stdout) == (
                    dict(ok=True, phase=phase, result="completed")
                    if phase
                    else dict(ok=False, type="HandoffWorkerError", error="poll_unconfirmed")
                )

            invoke("idle")
            broker.handoff(req, grant.fork, "fork")
            poll = broker.poll

            def interrupt(token: str, payload: dict[str, Any]) -> dict[str, Any] | None:
                return None if "result" in payload else poll(token, payload)

            with monkeypatch.context() as scoped:
                scoped.setattr(broker, "poll", interrupt)
                invoke()
            assert broker.inspect_handoff(req)["state"] == "dispatched"
            (fork,) = home.rglob("fork.simstate")
            assert fork.read_bytes() == seed
            with fork.open("rb") as held:
                before = os.fstat(held.fileno())
                invoke("fork")
                invoke("fork")
                assert os.path.samestat(before, fork.stat())
                assert before.st_ctime_ns == fork.stat().st_ctime_ns
            assert broker.inspect_handoff(req)["state"] == "completed"
            broker.handoff(req, grant.control, "cleanup")
            with monkeypatch.context() as scoped:
                scoped.setattr(broker, "poll", interrupt)
                invoke()
            assert broker.inspect_handoff(req)["cleanup"] == "dispatched"
            assert not fork.exists()
            invoke("cleanup")
            invoke("cleanup")
            assert not list(home.rglob("fork.simstate"))
            assert broker.inspect_handoff(req)["cleanup"] == "completed"
            for phase in ("fork", "cleanup"):
                assert json.loads(fork.with_name(phase + ".json").read_bytes()) == dict(
                    request=req, phase=phase, result="completed"
                )
            broker.handoff(req, grant.control, "revoke")
            invoke()
        finally:
            server.shutdown()
            thread.join(5)

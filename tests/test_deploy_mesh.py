"""Unit and concurrency tests for MeshBroker (outbound multi-node mesh)."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import stat
import struct
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

import simbox.deploy.mesh as mesh_mod
from simbox.deploy.mesh import (
    MAX_ACTIVE_JOIN_CODES,
    MESH_REGISTRY_SCHEMA_VERSION,
    MeshBroker,
)
from simbox.errors import FabricError
from simbox.fabric.mesh_protocol import (
    MAX_PENDING_JOBS_PER_NODE,
    MESH_OFFLINE_SECONDS,
    MESH_PROTOCOL_VERSION,
    MeshJobRequest,
    MeshOperationError,
)
from simbox.fabric.models import (
    BackendKind,
    HardwareProvenance,
    NodeStatus,
    StepKind,
)


def _make_valid_png_b64() -> str:
    """Build a minimal valid 1x1 RGB RFC 2083 PNG encoded as base64."""

    def _chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x11\x22\x33")
    raw = (
        b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")
    )
    return base64.b64encode(raw).decode("ascii")


def _make_manifest(
    node_id: str,
    *,
    backend: BackendKind = BackendKind.MAC_NATIVE,
    provenance: HardwareProvenance = HardwareProvenance.APPLE_HARDWARE,
    labels: list[str] | None = None,
    xcode_version: str | None = "27.2",
) -> dict[str, Any]:
    return {
        "node_id": node_id,
        "backend": backend.value,
        "provenance": provenance.value,
        "status": NodeStatus.READY.value,
        "host_os": "Darwin 25.0" if backend == BackendKind.MAC_NATIVE else "Linux 6.12",
        "host_arch": "arm64" if backend == BackendKind.MAC_NATIVE else "x86_64",
        "cpu_cores": 10,
        "memory_gb": 32.0,
        "gpu_available": True,
        "gpu_name": "Apple M4" if backend == BackendKind.MAC_NATIVE else "RTX 4090",
        "kvm_available": backend != BackendKind.MAC_NATIVE,
        "xcode_version": xcode_version,
        "engine_version": None,
        "supported_platforms": ["ios", "ipados"],
        "supported_runtimes": ["iOS-27-2"],
        "supported_steps": [StepKind.DEV_RUN.value, StepKind.TEST.value],
        "labels": labels if labels is not None else ["rack-a"],
        "warnings": [],
        "probed_at": "2026-12-13T00:00:00+00:00",
    }


def _pair_node(
    broker: MeshBroker,
    node_id: str,
    *,
    backend: BackendKind = BackendKind.MAC_NATIVE,
    provenance: HardwareProvenance = HardwareProvenance.APPLE_HARDWARE,
    code_labels: list[str] | None = None,
    manifest_labels: list[str] | None = None,
    pin_node_id: bool = True,
    establish: bool = True,
) -> dict[str, Any]:
    issued = broker.issue_join_code(
        node_id=node_id if pin_node_id else None,
        labels=code_labels or (),
    )
    payload: dict[str, Any] = {
        "protocol_version": MESH_PROTOCOL_VERSION,
        "manifest": _make_manifest(
            node_id,
            backend=backend,
            provenance=provenance,
            labels=manifest_labels,
        ),
    }
    if not pin_node_id:
        payload["node_id"] = node_id
    paired = broker.pair(issued["code"], payload)
    assert paired is not None
    if establish:
        session_id = f"sess-{node_id}-1"
        est = broker.poll(
            paired["key"],
            {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "action": "establish",
                "session_id": session_id,
            },
        )
        assert est is not None
        paired = {**paired, "session_id": session_id, "lease_generation": est["lease_generation"]}
    return paired


def _lease_payload(
    node: dict[str, Any], *, manifest: dict[str, Any] | None = None
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "protocol_version": MESH_PROTOCOL_VERSION,
        "action": "lease",
        "session_id": node["session_id"],
        "lease_generation": node["lease_generation"],
    }
    if manifest is not None:
        body["manifest"] = manifest
    return body


def _complete_payload(
    node: dict[str, Any],
    leased: dict[str, Any],
    result: dict[str, Any],
    *,
    exec_ms: float = 1.5,
) -> dict[str, Any]:
    op = leased["job"]["op"]
    req = MeshJobRequest.from_dict(leased["job"])
    res_body = {"op": op, "outcome": "completed" if result.get("ok") else "failed", **result}
    return {
        "protocol_version": MESH_PROTOCOL_VERSION,
        "action": "complete",
        "session_id": node["session_id"],
        "lease_generation": node["lease_generation"],
        "op_id": leased["op_id"],
        "job_id": leased["job_id"],
        "op": op,
        "request_digest": req.request_digest,
        "exec_ms": exec_ms,
        "result": res_body,
    }


class TestJoinCodesAndEnrollment:
    def test_issue_join_code_validation_and_local_stripping(self, tmp_path: Path) -> None:
        broker = MeshBroker(tmp_path)

        issued = broker.issue_join_code(
            node_id="mac-mini-1",
            labels=["local", "LOCAL", "team-ios", "team-ios", "gpu"],
            ttl_seconds=120,
        )
        assert issued["node_id"] == "mac-mini-1"
        assert issued["labels"] == ["team-ios", "gpu"]
        assert issued["expires_in"] == 120
        assert len(issued["code"]) >= 24

        with pytest.raises(FabricError):
            broker.issue_join_code(node_id="../escape")
        with pytest.raises(FabricError):
            broker.issue_join_code(ttl_seconds=True)  # type: ignore[arg-type]
        with pytest.raises(FabricError):
            broker.issue_join_code(ttl_seconds=5)

    def test_join_code_expiry_and_single_use(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clock = [1000.0]
        monkeypatch.setattr(mesh_mod.time, "monotonic", lambda: clock[0])
        broker = MeshBroker(tmp_path)

        expiring = broker.issue_join_code(node_id="mac-1", ttl_seconds=30)
        clock[0] = 1031.0
        assert (
            broker.pair(
                expiring["code"],
                {"protocol_version": MESH_PROTOCOL_VERSION, "manifest": _make_manifest("mac-1")},
            )
            is None
        )

        fresh = broker.issue_join_code(node_id="mac-1", ttl_seconds=60)
        paired = broker.pair(
            fresh["code"],
            {"protocol_version": MESH_PROTOCOL_VERSION, "manifest": _make_manifest("mac-1")},
        )
        assert paired is not None
        assert paired["node_id"] == "mac-1"
        # Reusing the same code fails closed with None.
        assert (
            broker.pair(
                fresh["code"],
                {"protocol_version": MESH_PROTOCOL_VERSION, "manifest": _make_manifest("mac-1")},
            )
            is None
        )
        # Malformed codes return None without raising.
        assert (
            broker.pair(
                "bad!",
                {"protocol_version": MESH_PROTOCOL_VERSION, "manifest": _make_manifest("mac-2")},
            )
            is None
        )

    def test_pinned_vs_unpinned_node_id_and_duplicate_rejection(self, tmp_path: Path) -> None:
        broker = MeshBroker(tmp_path)

        # Pinned code rejects conflicting payload node_id without consuming code.
        pinned = broker.issue_join_code(node_id="mac-pinned")
        with pytest.raises(FabricError, match="pinned"):
            broker.pair(
                pinned["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "node_id": "other-node",
                    "manifest": _make_manifest("other-node"),
                },
            )
        # Same code still succeeds when node_id matches (or is omitted in payload).
        paired = broker.pair(
            pinned["code"],
            {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "manifest": _make_manifest("ignored-in-manifest"),
            },
        )
        assert paired is not None
        assert paired["node_id"] == "mac-pinned"

        # Issuing a pinned code for an already-enrolled node is rejected.
        with pytest.raises(FabricError, match="already enrolled"):
            broker.issue_join_code(node_id="mac-pinned")

        # Unpinned code rejects empty payload node_id rather than falling back.
        unpinned = broker.issue_join_code()
        with pytest.raises(FabricError):
            broker.pair(
                unpinned["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "node_id": "",
                    "manifest": _make_manifest("linux-1"),
                },
            )
        # Unpinned code rejects duplicate enrollment via manifest node_id.
        with pytest.raises(FabricError, match="already enrolled"):
            broker.pair(
                unpinned["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "manifest": _make_manifest("mac-pinned"),
                },
            )
        # Unpinned code falls back to manifest.node_id when payload.node_id is omitted.
        paired2 = broker.pair(
            unpinned["code"],
            {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "manifest": _make_manifest(
                    "linux-gpu-1",
                    backend=BackendKind.LINUX_X86SIM,
                    provenance=HardwareProvenance.LINUX_EMULATED,
                ),
            },
        )
        assert paired2 is not None
        assert paired2["node_id"] == "linux-gpu-1"

    def test_max_active_join_codes_and_max_nodes_bounds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clock = [500.0]
        monkeypatch.setattr(mesh_mod.time, "monotonic", lambda: clock[0])
        broker = MeshBroker(tmp_path)

        for _ in range(MAX_ACTIVE_JOIN_CODES):
            broker.issue_join_code(ttl_seconds=30)
        with pytest.raises(FabricError, match="Too many active mesh join codes"):
            broker.issue_join_code(ttl_seconds=30)

        # Advancing past expiry prunes expired codes and allows new issuance.
        clock[0] = 531.0
        assert broker.issue_join_code(ttl_seconds=30)["code"]

        # Test MAX_MESH_NODES bound using patched cap to stay fast.
        monkeypatch.setattr(mesh_mod, "MAX_MESH_NODES", 2)
        _pair_node(broker, "node-a")
        _pair_node(broker, "node-b")
        with pytest.raises(FabricError, match="Maximum enrolled mesh nodes"):
            broker.issue_join_code()

        # Also verify pair() enforces MAX_MESH_NODES if a code was issued before hitting the cap.
        monkeypatch.setattr(mesh_mod, "MAX_MESH_NODES", 3)
        c1 = broker.issue_join_code(node_id="node-c")["code"]
        c2 = broker.issue_join_code(node_id="node-d")["code"]
        assert (
            broker.pair(
                c1,
                {"protocol_version": MESH_PROTOCOL_VERSION, "manifest": _make_manifest("node-c")},
            )
            is not None
        )
        with pytest.raises(FabricError, match="Maximum enrolled mesh nodes"):
            broker.pair(
                c2,
                {"protocol_version": MESH_PROTOCOL_VERSION, "manifest": _make_manifest("node-d")},
            )


class TestPersistenceAndRestartSafety:
    def test_digest_only_persistence_permissions_and_restart(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)
        broker = MeshBroker(tmp_path)
        paired = _pair_node(
            broker,
            "mac-mini-1",
            code_labels=["team-ios"],
            manifest_labels=["local", "m4-pro"],
        )
        token = paired["key"]
        expected_digest = hashlib.sha256(token.encode("ascii")).hexdigest()

        assert broker.mesh_dir.is_dir()
        assert stat.S_IMODE(broker.mesh_dir.stat().st_mode) == 0o700
        assert broker.registry_path.is_file()
        assert stat.S_IMODE(broker.registry_path.stat().st_mode) == 0o600

        raw_text = broker.registry_path.read_text(encoding="utf-8")
        assert token not in raw_text
        saved = json.loads(raw_text)
        assert saved["schema_version"] == MESH_REGISTRY_SCHEMA_VERSION
        node_entry = saved["nodes"]["mac-mini-1"]
        assert node_entry["digest"] == expected_digest
        assert node_entry["backend"] == BackendKind.MAC_NATIVE.value
        assert node_entry["provenance"] == HardwareProvenance.APPLE_HARDWARE.value
        assert "local" not in node_entry["labels"]
        assert "remote" in node_entry["labels"]
        assert "team-ios" in node_entry["labels"]
        assert isinstance(node_entry["enrolled_at"], str) and node_entry["enrolled_at"]

        # Concurrent second broker on the same home fails closed with broker_locked.
        with pytest.raises(MeshOperationError, match="already holds"):
            MeshBroker(tmp_path)

        # Restart broker from same home directory: node starts offline until worker polls.
        broker.close()
        restarted = MeshBroker(tmp_path)
        assert restarted.authenticate_worker(token) == "mac-mini-1"
        assert restarted.authenticate_worker("x" * 43) is None
        assert restarted.authenticate_worker("bad") is None

        nodes = restarted.list_nodes()
        assert len(nodes) == 1
        assert nodes[0]["node_id"] == "mac-mini-1"
        assert nodes[0]["online"] is False
        assert nodes[0]["last_seen_age_seconds"] is None
        assert nodes[0]["manifest"] is None

        with pytest.raises(FabricError, match="offline"):
            restarted.submit_job({"node_id": "mac-mini-1", "op": "probe"})

        # Worker poll with same established session brings node online and restores live manifest.
        poll_resp = restarted.poll(
            token,
            _lease_payload(paired, manifest=_make_manifest("mac-mini-1", labels=["m4-pro"])),
        )
        assert poll_resp == {"ok": True, "action": "lease"}
        nodes_online = restarted.list_nodes()
        assert nodes_online[0]["online"] is True
        assert nodes_online[0]["last_seen_age_seconds"] is not None
        assert nodes_online[0]["manifest"] is not None
        assert "remote" in nodes_online[0]["labels"]
        assert "team-ios" in nodes_online[0]["labels"]
        restarted.close()

    def test_corrupt_or_symlinked_registry_fails_without_wiping(self, tmp_path: Path) -> None:
        mesh_dir = tmp_path / "mesh"
        mesh_dir.mkdir(mode=0o700)
        nodes_path = mesh_dir / "nodes.json"

        # Invalid JSON must raise FabricError and preserve the file intact.
        nodes_path.write_text("{corrupt", encoding="utf-8")
        with pytest.raises(FabricError, match="Corrupt mesh node registry"):
            MeshBroker(tmp_path)
        assert nodes_path.read_text(encoding="utf-8") == "{corrupt"

        # Non-standard NaN constant rejected by strict_json_loads.
        nodes_path.write_text('{"schema_version": 1, "nodes": NaN}', encoding="utf-8")
        with pytest.raises(FabricError, match="Corrupt mesh node registry"):
            MeshBroker(tmp_path)

        # Bad schema version rejected.
        nodes_path.write_text('{"schema_version": 99, "nodes": {}}', encoding="utf-8")
        with pytest.raises(FabricError, match="schema_version"):
            MeshBroker(tmp_path)

        # Symlinked nodes.json rejected.
        outside = tmp_path / "outside.json"
        outside.write_text('{"schema_version": 1, "nodes": {}}', encoding="utf-8")
        nodes_path.unlink()
        nodes_path.symlink_to(outside)
        with pytest.raises(FabricError, match="Failed to read mesh node registry"):
            MeshBroker(tmp_path)
        assert nodes_path.is_symlink()

        # Symlinked mesh directory rejected on init and save.
        home2 = tmp_path / "home2"
        home2.mkdir()
        outside_dir = tmp_path / "outside_dir"
        outside_dir.mkdir()
        (home2 / "mesh").symlink_to(outside_dir)
        with pytest.raises(FabricError, match="symlinked mesh directory"):
            MeshBroker(home2)

    def test_oserror_during_pair_or_revoke_preserves_consistency(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        broker = MeshBroker(tmp_path)
        issued = broker.issue_join_code(node_id="mac-mini-1")

        def _boom(*_args: Any, **_kwargs: Any) -> None:
            raise OSError("No space left on device")

        monkeypatch.setattr(mesh_mod, "atomic_write_bytes", _boom)
        with pytest.raises(FabricError, match="Failed to persist") as exc_info:
            broker.pair(
                issued["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "manifest": _make_manifest("mac-mini-1"),
                },
            )
        assert isinstance(exc_info.value.__cause__, OSError)
        # In-memory state is unchanged and join code was NOT consumed.
        assert broker.list_nodes() == []

        # Restoring persistence lets the exact same join code succeed!
        monkeypatch.undo()
        paired = broker.pair(
            issued["code"],
            {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "manifest": _make_manifest("mac-mini-1"),
            },
        )
        assert paired is not None
        assert len(broker.list_nodes()) == 1

        # Persistence error on revoke keeps node enrolled in memory.
        monkeypatch.setattr(mesh_mod, "atomic_write_bytes", _boom)
        with pytest.raises(FabricError, match="Failed to persist"):
            broker.revoke_node("mac-mini-1")
        assert len(broker.list_nodes()) == 1
        assert broker.authenticate_worker(paired["key"]) == "mac-mini-1"


class TestConcurrencyIsolationAndLifecycle:
    def test_concurrent_multi_node_roundtrip_and_cross_node_isolation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.2)
        broker = MeshBroker(tmp_path)
        mac = _pair_node(
            broker,
            "mac-mini-1",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )
        linux = _pair_node(
            broker,
            "linux-gpu-1",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
        )
        valid_png = _make_valid_png_b64()

        # 1. Verify cross-node job hijacking is impossible:
        # Submit a job to mac-mini-1, lease it to mac-mini-1, then have linux-gpu-1
        # try to submit a fake result for mac-mini-1's job_id.
        mac_result_box: list[dict[str, Any]] = []
        mac_err_box: list[BaseException] = []

        def _call_mac() -> None:
            try:
                mac_result_box.append(
                    broker.submit_job(
                        {
                            "node_id": "mac-mini-1",
                            "op": "screenshot",
                            "params": {"device_name": "iphone-16"},
                            "timeout_seconds": 5.0,
                        }
                    )
                )
            except BaseException as exc:  # pragma: no cover
                mac_err_box.append(exc)

        caller = threading.Thread(target=_call_mac)
        caller.start()

        leased = broker.poll(mac["key"], _lease_payload(mac))
        assert leased is not None and "job_id" in leased
        assert leased["job"]["op"] == "screenshot"

        # Rogue/other node linux-gpu-1 tries to complete mac-mini-1's job!
        with pytest.raises(MeshOperationError) as hijack_err:
            broker.poll(
                linux["key"],
                _complete_payload(
                    linux,
                    leased,
                    {"ok": True, "detail": "hijacked", "png_b64": valid_png},
                ),
            )
        assert hijack_err.value.code == "invalid_completion"
        assert caller.is_alive()
        assert mac_result_box == []

        # Legitimate node mac-mini-1 delivers the real result via separate completion ack.
        ack = broker.poll(
            mac["key"],
            _complete_payload(
                mac,
                leased,
                {"ok": True, "detail": "captured", "png_b64": valid_png},
            ),
        )
        assert ack is not None and ack["ack"]["accepted"] is True
        caller.join(timeout=3.0)
        assert not caller.is_alive()
        assert mac_err_box == []
        assert len(mac_result_box) == 1
        assert mac_result_box[0]["ok"] is True
        assert mac_result_box[0]["detail"] == "captured"
        assert mac_result_box[0]["png_b64"] == valid_png

        # 2. Simultaneous multi-node concurrent jobs (3 per node = 6 concurrent jobs).
        stop_workers = threading.Event()

        def _worker_loop(node_info: dict[str, Any], tag: str) -> None:
            while not stop_workers.is_set():
                resp = broker.poll(node_info["key"], _lease_payload(node_info))
                if resp is None:
                    return
                if "job_id" in resp:
                    op = resp["job"]["op"]
                    if op == "screenshot":
                        res = {
                            "ok": True,
                            "detail": f"{tag}:{op}",
                            "png_b64": valid_png,
                        }
                    else:
                        res = {"ok": True, "detail": f"{tag}:{op}", "data": {"tag": tag}}
                    broker.poll(node_info["key"], _complete_payload(node_info, resp, res))

        w_mac = threading.Thread(target=_worker_loop, args=(mac, "mac"), daemon=True)
        w_lin = threading.Thread(target=_worker_loop, args=(linux, "lin"), daemon=True)
        w_mac.start()
        w_lin.start()

        results: dict[str, dict[str, Any]] = {}
        errors: list[BaseException] = []
        results_lock = threading.Lock()

        def _submit(key: str, req: dict[str, Any]) -> None:
            try:
                res = broker.submit_job(req)
                with results_lock:
                    results[key] = res
            except BaseException as exc:  # pragma: no cover
                with results_lock:
                    errors.append(exc)

        jobs = [
            ("mac-1", {"node_id": "mac-mini-1", "op": "probe", "timeout_seconds": 5.0}),
            ("mac-2", {"node_id": "mac-mini-1", "op": "list_devices", "timeout_seconds": 5.0}),
            (
                "mac-3",
                {
                    "node_id": "mac-mini-1",
                    "op": "screenshot",
                    "params": {"device_name": "sim-a"},
                    "timeout_seconds": 5.0,
                },
            ),
            ("lin-1", {"node_id": "linux-gpu-1", "op": "probe", "timeout_seconds": 5.0}),
            ("lin-2", {"node_id": "linux-gpu-1", "op": "list_devices", "timeout_seconds": 5.0}),
            (
                "lin-3",
                {
                    "node_id": "linux-gpu-1",
                    "op": "screenshot",
                    "params": {"device_name": "sim-b"},
                    "timeout_seconds": 5.0,
                },
            ),
        ]
        callers = [threading.Thread(target=_submit, args=(k, r)) for k, r in jobs]
        for t in callers:
            t.start()
        for t in callers:
            t.join(timeout=5.0)
            assert not t.is_alive()

        stop_workers.set()
        w_mac.join(timeout=2.0)
        w_lin.join(timeout=2.0)

        assert errors == []
        assert len(results) == 6
        assert results["mac-1"]["data"] == {"tag": "mac"}
        assert results["mac-3"]["png_b64"] == valid_png
        assert results["lin-1"]["data"] == {"tag": "lin"}
        assert results["lin-3"]["png_b64"] == valid_png

    def test_invalid_png_result_fails_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)
        broker = MeshBroker(tmp_path)
        mac = _pair_node(broker, "mac-mini-1")

        out: list[dict[str, Any]] = []
        t = threading.Thread(
            target=lambda: out.append(
                broker.submit_job(
                    {
                        "node_id": "mac-mini-1",
                        "op": "screenshot",
                        "params": {"device_name": "iphone-16"},
                        "timeout_seconds": 5.0,
                    }
                )
            )
        )
        t.start()

        leased = broker.poll(mac["key"], _lease_payload(mac))
        assert leased is not None and "job_id" in leased
        bogus_b64 = base64.b64encode(b"not-a-valid-png").decode("ascii")
        # Malformed PNG completion is rejected (400 invalid_completion) without corrupting the op!
        with pytest.raises(MeshOperationError) as bad_err:
            broker.poll(
                mac["key"],
                _complete_payload(mac, leased, {"ok": True, "png_b64": bogus_b64}),
            )
        assert bad_err.value.http_status == 400
        assert bad_err.value.code == "invalid_completion"
        assert t.is_alive()

        # Worker then sends a valid failed completion and unblocks caller cleanly.
        broker.poll(
            mac["key"],
            _complete_payload(
                mac,
                leased,
                {"ok": False, "error": "Driver produced invalid PNG screenshot"},
            ),
        )
        t.join(timeout=3.0)
        assert not t.is_alive()
        assert len(out) == 1
        assert out[0]["ok"] is False
        assert "PNG" in out[0]["error"]

    def test_queue_backpressure_and_timeout_cleanup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)
        broker = MeshBroker(tmp_path)
        _pair_node(broker, "mac-mini-1")
        _pair_node(
            broker,
            "linux-gpu-1",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
        )

        # Fill mac-mini-1's queue to MAX_PENDING_JOBS_PER_NODE.
        threads: list[threading.Thread] = []
        errs: list[BaseException] = []
        errs_lock = threading.Lock()

        def _hold() -> None:
            try:
                broker.submit_job({"node_id": "mac-mini-1", "op": "probe", "timeout_seconds": 5.0})
            except BaseException as exc:
                with errs_lock:
                    errs.append(exc)

        for _ in range(MAX_PENDING_JOBS_PER_NODE):
            t = threading.Thread(target=_hold)
            t.start()
            threads.append(t)

        # Wait until all MAX_PENDING_JOBS_PER_NODE jobs are registered in active_jobs.
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            nodes = {n["node_id"]: n for n in broker.list_nodes()}
            if nodes["mac-mini-1"]["active_jobs"] == MAX_PENDING_JOBS_PER_NODE:
                break
            time.sleep(0.01)
        assert {n["node_id"]: n for n in broker.list_nodes()}["mac-mini-1"][
            "active_jobs"
        ] == MAX_PENDING_JOBS_PER_NODE

        # Next submission to mac-mini-1 fails immediately with busy error.
        with pytest.raises(FabricError, match="busy"):
            broker.submit_job({"node_id": "mac-mini-1", "op": "probe", "timeout_seconds": 1.0})

        # Unblock all queued waiters by revoking mac-mini-1 (returns ok=False).
        broker.close()
        for t in threads:
            t.join(timeout=3.0)
            assert not t.is_alive()
        assert len(errs) == MAX_PENDING_JOBS_PER_NODE

        # Test clean job timeout on a fresh broker.
        broker2 = MeshBroker(tmp_path / "b2")
        _pair_node(broker2, "mac-timeout")
        with pytest.raises(FabricError, match="Timed out"):
            broker2.submit_job({"node_id": "mac-timeout", "op": "probe", "timeout_seconds": 1.0})
        assert broker2.list_nodes()[0]["active_jobs"] == 0

    def test_revoke_unblocks_submit_job_and_poller(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 2.0)
        broker = MeshBroker(tmp_path)
        mac = _pair_node(broker, "mac-mini-1")
        assert broker.revoke_node("nonexistent-node") is False

        submit_res: list[dict[str, Any]] = []

        t_submit = threading.Thread(
            target=lambda: submit_res.append(
                broker.submit_job({"node_id": "mac-mini-1", "op": "probe", "timeout_seconds": 10.0})
            )
        )
        t_submit.start()

        # Lease the job so the submitter is waiting, then revoke while in-flight.
        leased = broker.poll(mac["key"], _lease_payload(mac))
        assert leased is not None and "job_id" in leased

        assert broker.revoke_node("mac-mini-1") is True
        t_submit.join(timeout=2.0)
        assert not t_submit.is_alive()

        assert len(submit_res) == 1
        assert submit_res[0]["ok"] is False
        assert submit_res[0]["outcome"] == "uncertain"
        assert "revoked" in submit_res[0]["error"].lower()
        assert broker.poll(mac["key"], _lease_payload(mac)) is None
        assert broker.authenticate_worker(mac["key"]) is None
        assert broker.list_nodes() == []

    def test_close_unblocks_waiters_and_pollers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 3.0)
        broker = MeshBroker(tmp_path)
        mac = _pair_node(broker, "mac-mini-1")

        submit_err: list[BaseException] = []
        poll_out: list[dict[str, Any] | None] = []

        def _submit() -> None:
            try:
                broker.submit_job({"node_id": "mac-mini-1", "op": "probe", "timeout_seconds": 10.0})
            except BaseException as exc:
                submit_err.append(exc)

        t_submit = threading.Thread(target=_submit)
        t_submit.start()

        leased = broker.poll(mac["key"], _lease_payload(mac))
        assert leased is not None and "job_id" in leased

        # Start an idle poller on a second enrolled node to confirm close unblocks long-polls.
        mac2 = _pair_node(broker, "mac-mini-2")
        t_poll = threading.Thread(
            target=lambda: poll_out.append(broker.poll(mac2["key"], _lease_payload(mac2)))
        )
        t_poll.start()
        time.sleep(0.05)

        broker.close()
        t_submit.join(timeout=2.0)
        t_poll.join(timeout=2.0)
        assert not t_submit.is_alive()
        assert not t_poll.is_alive()

        assert len(submit_err) == 1
        assert isinstance(submit_err[0], FabricError)
        assert "closed" in submit_err[0].message.lower()
        assert poll_out == [None]

        # Post-close operations fail cleanly.
        assert broker.poll(mac["key"], _lease_payload(mac)) is None
        with pytest.raises(FabricError, match="closed"):
            broker.issue_join_code()
        with pytest.raises(FabricError, match="closed"):
            broker.submit_job({"node_id": "mac-mini-1", "op": "probe"})


class TestRogueWorkerDefenses:
    def test_rogue_worker_cannot_inject_local_spoof_node_or_switch_backend(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)
        broker = MeshBroker(tmp_path)
        linux = _pair_node(
            broker,
            "linux-gpu-1",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
            code_labels=["gpu-pool"],
            manifest_labels=["local", "LOCAL", "rtx-4090"],
        )
        assert "local" not in linux["labels"]
        assert "LOCAL" not in linux["labels"]
        assert "remote" in linux["labels"]
        assert "gpu-pool" in linux["labels"]

        # Heartbeat trying to inject "local" and spoof node_id gets normalized/pinned.
        spoofed_manifest = _make_manifest(
            "mac-mini-victim",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
            labels=["local", "Local", "new-tag"],
        )
        assert broker.poll(linux["key"], _lease_payload(linux, manifest=spoofed_manifest)) == {
            "ok": True,
            "action": "lease",
        }
        nodes = broker.list_nodes()
        assert len(nodes) == 1
        assert nodes[0]["node_id"] == "linux-gpu-1"
        assert nodes[0]["manifest"]["node_id"] == "linux-gpu-1"
        assert "local" not in [lbl.lower() for lbl in nodes[0]["labels"]]
        assert "remote" in nodes[0]["labels"]
        assert "gpu-pool" in nodes[0]["labels"]
        assert "new-tag" in nodes[0]["labels"]

        # Heartbeat trying to switch backend to mac-native is rejected!
        bad_backend_manifest = _make_manifest(
            "linux-gpu-1",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )
        with pytest.raises(FabricError, match="cannot switch backend"):
            broker.poll(linux["key"], _lease_payload(linux, manifest=bad_backend_manifest))

        # Heartbeat trying to escalate provenance to apple-hardware is also rejected!
        bad_prov_manifest = _make_manifest(
            "linux-gpu-1",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )
        with pytest.raises(FabricError, match="cannot switch provenance"):
            broker.poll(linux["key"], _lease_payload(linux, manifest=bad_prov_manifest))

        # Existing node metadata remains untouched after rejected heartbeats.
        after = broker.list_nodes()[0]
        assert after["backend"] == BackendKind.LINUX_X86SIM.value
        assert after["provenance"] == HardwareProvenance.LINUX_EMULATED.value

    def test_offline_threshold_hides_stale_manifest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        clock = [100.0]
        monkeypatch.setattr(mesh_mod.time, "monotonic", lambda: clock[0])
        broker = MeshBroker(tmp_path)
        _pair_node(broker, "mac-mini-1")

        # Immediately after pairing: online with live manifest.
        snap = broker.list_nodes()[0]
        assert snap["online"] is True
        assert snap["manifest"] is not None
        assert snap["last_seen_age_seconds"] == 0.0

        # After MESH_OFFLINE_SECONDS elapses: offline, manifest hidden, submit_job rejected.
        clock[0] = 100.0 + MESH_OFFLINE_SECONDS + 1.5
        stale = broker.list_nodes()[0]
        assert stale["online"] is False
        assert stale["manifest"] is None
        assert stale["last_seen_age_seconds"] == round(MESH_OFFLINE_SECONDS + 1.5, 3)

        with pytest.raises(FabricError, match="offline"):
            broker.submit_job({"node_id": "mac-mini-1", "op": "probe"})


def _queue_record(
    broker: MeshBroker, node: dict[str, Any], op: str = "probe"
) -> mesh_mod._OpRecord:
    """Stage a real request under the broker lock without a blocking HTTP waiter."""
    broker._op_seq += 1
    params: dict[str, Any] = {}
    if op == "screenshot":
        params["device_name"] = "phone"
    if op == "run_step":
        params = {"step_kind": "test", "command": ["swift", "test"]}
    job = MeshJobRequest(
        node_id=node["node_id"],
        op=op,
        params=params,
        op_id=f"op-queue-{broker._op_seq:08d}",
    )
    assert job.op_id is not None
    rec = mesh_mod._OpRecord(
        op_id=job.op_id,
        node_id=node["node_id"],
        enrollment_id=node["enrollment_id"],
        op=op,
        request_digest=job.request_digest,
        request_dict=job.to_dict(),
        state="queued",
        created_seq=broker._op_seq,
    )
    broker._ops[rec.op_id] = rec
    return rec


@pytest.mark.parametrize("transition", ["lost", "expired", "incompatible", "revoke", "takeover"])
def test_failed_batch_does_not_publish_or_acknowledge(
    tmp_path: Path,
    transition: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0)
    with contextlib.closing(MeshBroker(tmp_path)) as broker:
        node = _pair_node(broker, "worker")
        with broker._cond:
            rec = _queue_record(
                broker, node, "run_step" if transition == "incompatible" else "probe"
            )
            broker._save_ops_unlocked()
        lease = _lease_payload(node)
        dispatched = transition in {"lost", "revoke", "takeover"}
        if dispatched:
            job = broker.poll(node["key"], lease)
            assert job is not None
            completion = _complete_payload(node, job, {"ok": True, "data": {"manifest": {}}})
        if transition == "expired":
            rec.queue_deadline_mono = 0.0
        if transition == "takeover":
            broker._nodes["worker"].last_seen = float("-inf")

        def apply_transition() -> None:
            if transition == "revoke":
                broker.revoke_node("worker")
            elif transition == "takeover":
                broker.poll(
                    node["key"],
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "establish",
                        "session_id": "replacement",
                        "expected_generation": node["lease_generation"],
                    },
                )
            else:
                broker.poll(node["key"], lease)

        before = broker.ops_path.read_bytes()
        with (
            patch.object(
                broker,
                "_save_ops_unlocked",
                side_effect=MeshOperationError(
                    "disk full", code="journal_unavailable", http_status=507
                ),
            ),
            pytest.raises(MeshOperationError, match="disk full"),
        ):
            apply_transition()
        assert broker.ops_path.read_bytes() == before
        assert broker._ops[rec.op_id] is rec
        assert rec.state == ("dispatched" if dispatched else "queued")
        assert rec.outcome is None and rec.result_ok is None
        if transition == "lost":
            ack = broker.poll(node["key"], completion)
            assert ack and not ack["ack"]["duplicate"]
            assert broker.submit_job(rec.request_dict)["ok"] is True
        elif transition in {"revoke", "takeover"}:
            assert broker.submit_job(rec.request_dict)["outcome"] == "uncertain"
        else:
            broker.poll(node["key"], lease)
            assert broker.submit_job(rec.request_dict)["outcome"] == "failed"


def test_overlapping_polls_dispatch_only_one_job(tmp_path: Path) -> None:
    with contextlib.closing(MeshBroker(tmp_path)) as broker, ThreadPoolExecutor(2) as pool:
        node = _pair_node(broker, "worker")

        def poll() -> dict[str, Any] | None:
            return broker.poll(node["key"], _lease_payload(node))

        # Park both HTTP requests at the same wait boundary, then add two jobs atomically.
        waiting = threading.Event()
        real_wait = broker._cond.wait_for

        def parked(predicate: Any, timeout: float) -> bool:
            waiting.set()
            return real_wait(lambda: len(broker._ops) == 2 and predicate(), timeout=timeout)

        with patch.object(broker._cond, "wait_for", side_effect=parked):
            first = pool.submit(poll)
            assert waiting.wait(2)
            waiting.clear()
            second = pool.submit(poll)
            assert waiting.wait(2)
            with broker._cond:
                a = _queue_record(broker, node)
                b = _queue_record(broker, node)
                broker._cond.notify_all()
            results = [first.result(timeout=2), second.result(timeout=2)]
        assert [r["op_id"] for r in results if r and "job_id" in r] == [a.op_id]
        assert a.state == "dispatched" and b.state == "queued"


@pytest.mark.parametrize("op", ["list_devices", "probe"])
@pytest.mark.parametrize("receipt_only", [True, False])
def test_evicted_reads_require_a_fresh_operation(
    tmp_path: Path,
    op: str,
    receipt_only: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with contextlib.closing(MeshBroker(tmp_path)) as broker:
        node = _pair_node(broker, "worker")
        with broker._cond:
            rec = _queue_record(broker, node, op)
        job = broker.poll(node["key"], _lease_payload(node))
        assert job
        data = {"devices": []} if op == "list_devices" else {"manifest": _make_manifest("worker")}
        completion = _complete_payload(node, job, {"ok": True, "data": data})
        assert broker.poll(node["key"], completion)
        monkeypatch.setattr(mesh_mod, "MAX_BROKER_OPS", 0)
        if receipt_only:
            monkeypatch.setattr(mesh_mod, "MAX_OP_TOMBSTONES", 0)
        with broker._cond:
            broker._save_ops_unlocked()
        assert rec.op_id not in broker._ops
        assert (rec.op_id not in broker._tombstones) is receipt_only
        result = broker.submit_job(rec.request_dict)
        assert result["ok"] is False and result["outcome"] == "failed"
        assert "evicted" in result["detail"]
        assert broker.poll(node["key"], completion)["ack"]["duplicate"]


def test_eviction_uses_one_payload_pass(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with contextlib.closing(MeshBroker(tmp_path)) as broker, broker._cond:
        node = _pair_node(broker, "worker")
        for _ in range(64):
            rec = _queue_record(broker, node)
            rec.state = rec.outcome = "completed"
            rec.result_ok = True
            rec.data = {"manifest": _make_manifest("worker")}
        active = _queue_record(broker, node)
        monkeypatch.setattr(mesh_mod, "MAX_OPS_JOURNAL_BYTES", 4096)
        with patch.object(broker, "_build_ops_payload", wraps=broker._build_ops_payload) as build:
            broker._save_ops_unlocked()
        assert build.call_count == 1
        assert broker.ops_path.stat().st_size <= 4096
        assert list(broker._ops) == [active.op_id]
        assert 0 < len(broker._tombstones) < 64


@pytest.mark.parametrize("restart", [False, True])
@pytest.mark.parametrize("evict", [False, True])
def test_pruned_frames_reclaimed_after_durable_recovery(
    tmp_path: Path, restart: bool, evict: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mesh_mod, "MAX_RETAINED_FRAMES", 2 if evict else 1)
    broker = MeshBroker(tmp_path)
    try:
        node = _pair_node(broker, "worker")
        frames = []
        real_sync = mesh_mod._fsync_dir_strict
        for index in range(2):
            with broker._cond:
                rec = _queue_record(broker, node, "screenshot")
                frames.append(broker._frame_path(rec.op_id))
            job = broker.poll(node["key"], _lease_payload(node))
            assert job
            completion = _complete_payload(
                node, job, {"ok": True, "png_b64": _make_valid_png_b64()}
            )
            if index == 0:
                assert broker.poll(node["key"], completion)
                continue
            if evict:
                monkeypatch.setattr(mesh_mod, "MAX_BROKER_OPS", 1)

            def fail_ops(path: Path) -> None:
                if path == broker.mesh_dir:
                    raise OSError("lost dir sync")
                real_sync(path)

            with (
                patch.object(mesh_mod, "_fsync_dir_strict", side_effect=fail_ops),
                pytest.raises(MeshOperationError, match="lost dir sync"),
            ):
                broker.poll(node["key"], completion)
        assert all(path.is_file() for path in frames)
        if restart:
            broker.close()
            broker = MeshBroker(tmp_path)
        assert broker.poll(node["key"], completion)["ack"]["duplicate"]
        assert not frames[0].exists()
        assert frames[1].is_file()
    finally:
        broker.close()


@pytest.mark.parametrize("legacy", [True, False])
def test_gpu_labels_follow_worker_after_restart(tmp_path: Path, legacy: bool) -> None:
    with contextlib.closing(MeshBroker(tmp_path)) as broker:
        node = _pair_node(broker, "worker", code_labels=["team"], manifest_labels=["gpu"])
        if legacy:
            saved = json.loads(broker.registry_path.read_text())
            saved["nodes"]["worker"].pop("forced_labels")
            broker.registry_path.write_text(json.dumps(saved))
    with contextlib.closing(MeshBroker(tmp_path)) as broker:
        payload = _lease_payload(node, manifest=_make_manifest("worker", labels=["cpu-only"]))
        payload["action"] = "heartbeat"
        broker.poll(node["key"], payload)
        labels = broker.list_nodes()[0]["labels"]
        assert "team" in labels and "cpu-only" in labels and "gpu" not in labels


def test_revoke_node_not_blocked_by_prior_ops_reconciliation_failure(tmp_path: Path) -> None:
    with contextlib.closing(MeshBroker(tmp_path)) as broker:
        node_a = _pair_node(broker, "worker-a")
        node_b = _pair_node(broker, "worker-b")
        broker._reconcile_needed = True
        with (
            patch.object(
                broker,
                "_reconcile_ops_against_nodes_unlocked",
                side_effect=MeshOperationError("ops disk full", code="io_error", http_status=507),
            ),
            pytest.raises(MeshOperationError, match="ops disk full"),
        ):
            broker.revoke_node("worker-b")
        # Worker B's credential must already be fenced even though ops reconciliation failed.
        assert broker.authenticate_worker(node_b["key"]) is None
        assert broker.authenticate_worker(node_a["key"]) == "worker-a"


def test_broker_starts_again_after_stopping_with_a_job_still_waiting(tmp_path: Path) -> None:
    broker = MeshBroker(tmp_path)
    _pair_node(broker, "mac-a")
    with ThreadPoolExecutor(max_workers=1) as pool:
        waiting = pool.submit(broker.submit_job, {"node_id": "mac-a", "op": "probe", "params": {}})
        with broker._cond:
            assert broker._cond.wait_for(lambda: broker._ops, timeout=10)
        broker.close()
        with pytest.raises(MeshOperationError, match="Mesh broker closed"):
            waiting.result(timeout=10)

    restarted = MeshBroker(tmp_path)
    try:
        (rec,) = restarted._ops.values()
        assert (rec.state, rec.detail) == (
            "failed",
            "Broker restarted before dispatching operation to worker",
        )
    finally:
        restarted.close()

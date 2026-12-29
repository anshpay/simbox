"""Deterministic fault-injection and recovery acceptance tests for Slice 2A mesh delivery."""

from __future__ import annotations

import base64
import json
import secrets
import stat
import threading
import time
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from simbox.deploy import mesh as mesh_mod
from simbox.deploy import mesh_worker as worker_mod
from simbox.deploy.mesh import MeshBroker
from simbox.deploy.mesh_worker import (
    MeshLeaseSuperseded,
    WorkerOpJournal,
    execute_mesh_job,
    load_mesh_worker_credentials,
    mesh_exchange,
    pair_mesh_worker,
    serve_mesh_worker,
    worker_credential_path,
    worker_journal_path,
)
from simbox.deploy.models import DeployConfig, HostCapabilityReport
from simbox.deploy.server import create_deploy_server
from simbox.errors import FabricError
from simbox.fabric.drivers.remote_mesh import (
    RemoteMeshClient,
    RemoteMeshDriver,
    collect_remote_mesh_manifests,
)
from simbox.fabric.mesh_protocol import (
    MESH_PROTOCOL_VERSION,
    MeshJobRequest,
    MeshJobResult,
    MeshOperationError,
    generate_op_id,
    validate_mesh_job_result,
    validate_worker_completion_payload,
)
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    RouteRequirements,
    StepKind,
)
from simbox.fabric.router import PolicyRouter
from simbox.paths import SimboxPaths


def _make_valid_png_bytes() -> bytes:
    sig = b"\x89PNG\r\n\x1a\n"

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return len(data).to_bytes(4, "big") + ctype + data + crc.to_bytes(4, "big")

    ihdr = (1).to_bytes(4, "big") + (1).to_bytes(4, "big") + bytes([8, 2, 0, 0, 0])
    idat = zlib.compress(b"\x00\x11\x22\x33")
    return sig + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _make_valid_png_b64() -> str:
    return base64.b64encode(_make_valid_png_bytes()).decode("ascii")


class _PhysicalFakeDriver:
    """Counting fake driver whose physical device state survives simulated worker restarts."""

    def __init__(
        self,
        *,
        node_id: str,
        backend: BackendKind = BackendKind.LINUX_X86SIM,
        provenance: HardwareProvenance = HardwareProvenance.LINUX_EMULATED,
        platforms: tuple[str, ...] = ("ios", "ipados"),
        runtimes: tuple[str, ...] = ("iOS 27.2 (24B8117)",),
        physical_state: dict[str, str] | None = None,
        partial_boot_fail: bool = False,
        on_boot: Any = None,
    ) -> None:
        self._node_id = node_id
        self._backend = backend
        self._provenance = provenance
        self._platforms = platforms
        self._runtimes = runtimes
        self.physical_state: dict[str, str] = physical_state if physical_state is not None else {}
        self.partial_boot_fail = partial_boot_fail
        self.on_boot = on_boot
        self.calls: list[tuple[str, dict[str, Any]]] = []

    @property
    def node_id(self) -> str:
        return self._node_id

    @property
    def backend(self) -> BackendKind:
        return self._backend

    @property
    def provenance(self) -> HardwareProvenance:
        return self._provenance

    def probe_capabilities(
        self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
    ) -> NodeCapabilityManifest:
        return NodeCapabilityManifest(
            node_id=node_id or self._node_id,
            backend=self._backend,
            provenance=self._provenance,
            status=NodeStatus.READY,
            host_os="linux" if self._backend != BackendKind.MAC_NATIVE else "darwin",
            host_arch="x86_64" if self._backend != BackendKind.MAC_NATIVE else "arm64",
            cpu_cores=8,
            memory_gb=32.0,
            gpu_available=True,
            gpu_name="Test GPU",
            supported_platforms=self._platforms,
            supported_runtimes=self._runtimes,
            supported_steps=(StepKind.BOOT, StepKind.DEV_RUN, StepKind.TEST),
            labels=("remote", *labels),
        )

    def list_devices(self) -> list[dict[str, Any]]:
        self.calls.append(("list_devices", {}))
        return [{"name": k, "state": v} for k, v in sorted(self.physical_state.items())]

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        self.calls.append(("ensure_device", {"name": spec.name, "dry_run": dry_run}))
        prior = self.physical_state.get(spec.name, "absent")
        if not dry_run and prior == "absent":
            self.physical_state[spec.name] = "stopped"
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="ensure-device",
            device=spec.name,
            detail=f"ensured {spec.name}",
            data={"created": prior == "absent", "prior_state": prior},
        )

    def boot_device(
        self, device_name: str, *, preset: str | None = None, dry_run: bool = False
    ) -> DriverActionResult:
        self.calls.append(
            ("boot_device", {"device_name": device_name, "preset": preset, "dry_run": dry_run})
        )
        if self.on_boot is not None:
            self.on_boot(device_name)
        prior = self.physical_state.get(device_name, "stopped")
        already = prior == "running"
        if self.partial_boot_fail:
            self.physical_state[device_name] = "running"
            return DriverActionResult(
                ok=False,
                backend=self._backend,
                node_id=self._node_id,
                action="boot-device",
                device=device_name,
                detail="Boot reached partial state before readiness timeout",
                data={
                    "prior_state": prior,
                    "already_booted": False,
                    "partial_boot": True,
                    "lifecycle_transition": "partial_boot",
                },
            )
        if not dry_run:
            self.physical_state[device_name] = "running"
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="boot-device",
            device=device_name,
            detail=f"booted {device_name}",
            data={
                "prior_state": prior,
                "already_booted": already,
                "partial_boot": False,
                "lifecycle_transition": "noop" if already else "started",
            },
        )

    def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
        self.calls.append(("stop_device", {"device_name": device_name, "dry_run": dry_run}))
        if not dry_run:
            self.physical_state[device_name] = "stopped"
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="stop-device",
            device=device_name,
            detail=f"stopped {device_name}",
        )

    def install_app(
        self, device_name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        self.calls.append(("install_app", {"device_name": device_name}))
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="install-app",
            device=device_name,
            detail="installed",
        )

    def launch_app(
        self,
        device_name: str,
        bundle_id: str,
        *,
        args: tuple[str, ...] = (),
        timeout: float = 60.0,
    ) -> DriverActionResult:
        self.calls.append(("launch_app", {"device_name": device_name, "bundle_id": bundle_id}))
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="launch-app",
            device=device_name,
            detail=f"launched {bundle_id}",
        )

    def screenshot(
        self, device_name: str, output_path: Path, *, timeout: float = 30.0
    ) -> DriverActionResult:
        self.calls.append(("screenshot", {"device_name": device_name}))
        output_path.write_bytes(_make_valid_png_bytes())
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="screenshot",
            device=device_name,
            detail="captured",
        )


def _pair_and_establish(
    broker: MeshBroker,
    driver: _PhysicalFakeDriver,
    *,
    session_id: str | None = None,
) -> dict[str, Any]:
    inv = broker.issue_join_code(node_id=driver.node_id)
    paired = broker.pair(
        inv["code"],
        {
            "protocol_version": MESH_PROTOCOL_VERSION,
            "manifest": driver.probe_capabilities().to_dict(),
        },
    )
    assert paired is not None
    sid = session_id or f"sess-{driver.node_id}-1"
    est = broker.poll(
        paired["key"],
        {
            "protocol_version": MESH_PROTOCOL_VERSION,
            "action": "establish",
            "session_id": sid,
            "manifest": driver.probe_capabilities().to_dict(),
        },
    )
    assert est is not None
    return {
        **paired,
        "session_id": sid,
        "lease_generation": est["lease_generation"],
    }


def _complete_msg(
    worker: dict[str, Any],
    leased: dict[str, Any],
    result: MeshJobResult,
    *,
    exec_ms: float = 5.0,
) -> dict[str, Any]:
    res_dict = result.to_dict()
    res_dict.pop("timings_ms", None)
    res_dict.pop("lease_generation", None)
    res_dict.pop("op_id", None)
    return {
        "protocol_version": MESH_PROTOCOL_VERSION,
        "action": "complete",
        "session_id": worker["session_id"],
        "lease_generation": worker["lease_generation"],
        "op_id": leased["op_id"],
        "job_id": leased["job_id"],
        "op": leased["job"]["op"],
        "request_digest": leased["request_digest"],
        "exec_ms": exec_ms,
        "result": res_dict,
    }


def _in_memory_client(broker: MeshBroker, monkeypatch: pytest.MonkeyPatch) -> RemoteMeshClient:
    client = RemoteMeshClient("http://127.0.0.1", "offline-fixture")

    def _dispatch(
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        timeout: float | None = None,
        op_id: str | None = None,
    ) -> dict[str, Any]:
        if method == "GET" and path == "/api/mesh/nodes":
            return {"ok": True, "nodes": broker.list_nodes()}
        if method == "POST" and path == "/api/mesh/jobs":
            assert payload is not None
            return broker.submit_job(json.loads(json.dumps(payload)))
        raise AssertionError(f"Unexpected call {method} {path}")

    monkeypatch.setattr(client, "_request_json", _dispatch)
    return client


def test_delayed_boot_ack_recovers_with_same_op_id_and_fresh_op_id_runs_new_boot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Upgraded mesh_deadline_demo contract: same op_id recovers once; new op_id runs fresh."""
    broker = MeshBroker(tmp_path)
    driver_a = _PhysicalFakeDriver(node_id="worker-a")
    driver_b = _PhysicalFakeDriver(node_id="worker-b")
    _pair_and_establish(broker, driver_a)
    worker_b = _pair_and_establish(broker, driver_b)
    client = _in_memory_client(broker, monkeypatch)
    remote_b = RemoteMeshDriver(
        client,
        node_id="worker-b",
        backend=driver_b.backend,
        provenance=driver_b.provenance,
        enrollment_id=worker_b["enrollment_id"],
    )

    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 2.0)
            # First call times out waiting for ack after worker already executed boot_device.
            fut = pool.submit(remote_b.boot_device, "duo", timeout=1.0)
            leased = broker.poll(
                worker_b["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": worker_b["session_id"],
                    "lease_generation": worker_b["lease_generation"],
                },
            )
            assert leased is not None and "job_id" in leased
            req = MeshJobRequest.from_dict(leased["job"])
            res = execute_mesh_job(driver_b, req, work_dir=tmp_path, node_id="worker-b")
            assert res.ok is True

            with pytest.raises(MeshOperationError) as timeout_exc:
                fut.result(timeout=3.0)
            assert timeout_exc.value.code == "wait_timeout"
            assert timeout_exc.value.op_id == leased["op_id"]
            first_op_id = timeout_exc.value.op_id
            assert first_op_id is not None

            # Late completion arrives on broker AFTER caller timed out.
            ack = broker.poll(worker_b["key"], _complete_msg(worker_b, leased, res, exec_ms=42.5))
            assert ack is not None and ack["ack"]["accepted"] is True

            # Retrying with the SAME op_id recovers the exact completed result with ZERO new boot!
            recovered = remote_b.boot_device("duo", op_id=first_op_id, timeout=1.0)
            assert recovered.ok is True
            assert recovered.data["outcome"] == "completed"
            assert recovered.data["op_id"] == first_op_id
            assert recovered.data["prior_state"] == "stopped"
            assert recovered.data["lifecycle_transition"] == "started"
            assert recovered.data["timings_ms"]["exec_ms"] == 42.5
            assert recovered.data["timings_ms"]["queue_ms"] is not None
            assert recovered.data["timings_ms"]["total_ms"] is not None
            assert recovered.data["timings_ms"]["ack_ms"] is not None

            # Zero calls on worker-a, EXACTLY ONE boot call on worker-b so far.
            assert sum(op == "boot_device" for op, _ in driver_a.calls) == 0
            assert sum(op == "boot_device" for op, _ in driver_b.calls) == 1

            # A deliberate fresh user call (no op_id -> fresh op_id) runs a fresh second boot.
            fut2 = pool.submit(remote_b.boot_device, "duo", timeout=3.0)
            leased2 = broker.poll(
                worker_b["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": worker_b["session_id"],
                    "lease_generation": worker_b["lease_generation"],
                },
            )
            assert leased2 is not None and leased2["op_id"] != first_op_id
            req2 = MeshJobRequest.from_dict(leased2["job"])
            res2 = execute_mesh_job(driver_b, req2, work_dir=tmp_path, node_id="worker-b")
            broker.poll(worker_b["key"], _complete_msg(worker_b, leased2, res2, exec_ms=11.0))
            second = fut2.result(timeout=3.0)
            assert second.ok is True
            assert second.data["already_booted"] is True
            assert sum(op == "boot_device" for op, _ in driver_b.calls) == 2
    finally:
        broker.close()


def test_scenario_1_broker_crash_after_durable_dispatch_before_poll_response(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scenario 1: lost poll response -> idle reconnect marks uncertain without re-execution."""
    monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)
    broker = MeshBroker(tmp_path)
    driver = _PhysicalFakeDriver(node_id="worker-1")
    worker = _pair_and_establish(broker, driver)
    op_id = generate_op_id()

    with ThreadPoolExecutor(max_workers=1) as pool:
        fut = pool.submit(
            broker.submit_job,
            {
                "node_id": "worker-1",
                "op": "boot_device",
                "op_id": op_id,
                "params": {"device_name": "duo"},
                "timeout_seconds": 2.0,
            },
        )
        # Broker durably dispatches, then simulated crash happens before worker receives response.
        leased = broker.poll(
            worker["key"],
            {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "action": "lease",
                "session_id": worker["session_id"],
                "lease_generation": worker["lease_generation"],
            },
        )
        assert leased is not None and leased["op_id"] == op_id
        broker.close()
        with pytest.raises(MeshOperationError) as closed_err:
            fut.result(timeout=2.0)
        assert closed_err.value.code == "broker_restarting"

    # Restart broker: surviving worker (never got the lease) polls idle with action="lease".
    restarted = MeshBroker(tmp_path)
    try:
        resp = restarted.poll(
            worker["key"],
            {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "action": "lease",
                "session_id": worker["session_id"],
                "lease_generation": worker["lease_generation"],
            },
        )
        assert resp == {"ok": True, "action": "lease"}
        # Caller retry immediately gets explicit uncertain outcome — NOT stuck, ZERO duplicate boot!
        recovered = restarted.submit_job(
            {
                "node_id": "worker-1",
                "op": "boot_device",
                "op_id": op_id,
                "params": {"device_name": "duo"},
            }
        )
        assert recovered["ok"] is False
        assert recovered["outcome"] == "uncertain"
        assert driver.calls == []
        assert restarted.list_nodes()[0]["active_jobs"] == 0
    finally:
        restarted.close()


def test_scenarios_2_and_3_broker_crash_during_exec_and_after_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scenarios 2 & 3: broker restarts mid-exec/post-commit; exact recovery + idempotent ack."""
    monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)
    broker = MeshBroker(tmp_path)
    driver = _PhysicalFakeDriver(node_id="worker-1")
    worker = _pair_and_establish(broker, driver)
    op_id = generate_op_id()

    with ThreadPoolExecutor(max_workers=1) as pool:
        fut = pool.submit(
            broker.submit_job,
            {
                "node_id": "worker-1",
                "op": "boot_device",
                "op_id": op_id,
                "params": {"device_name": "duo"},
                "timeout_seconds": 2.0,
            },
        )
        leased = broker.poll(
            worker["key"],
            {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "action": "lease",
                "session_id": worker["session_id"],
                "lease_generation": worker["lease_generation"],
            },
        )
        assert leased is not None and leased["op_id"] == op_id
        # Broker crashes WHILE worker is executing!
        broker.close()
        with pytest.raises(MeshOperationError):
            fut.result(timeout=2.0)

    # Worker finishes executing boot_device locally.
    req = MeshJobRequest.from_dict(leased["job"])
    res = execute_mesh_job(driver, req, work_dir=tmp_path, node_id="worker-1")
    assert res.ok is True

    # Scenario 2: Restarted broker accepts completion from same session and preserves None for
    # restart-spanning monotonic timings (never fabricating 0.0).
    restarted1 = MeshBroker(tmp_path)
    try:
        ack1 = restarted1.poll(worker["key"], _complete_msg(worker, leased, res, exec_ms=77.25))
        assert ack1 is not None and ack1["ack"] == {
            "accepted": True,
            "duplicate": False,
            "op_id": op_id,
            "job_id": leased["job_id"],
            "outcome": "completed",
        }
        # Scenario 3: Broker crashes AGAIN before ack reaches worker; restart and replay completion.
    finally:
        restarted1.close()

    restarted2 = MeshBroker(tmp_path)
    try:
        # Replaying duplicate completion gets idempotent ack without overwriting stored result!
        ack2 = restarted2.poll(
            worker["key"],
            _complete_msg(
                worker,
                leased,
                MeshJobResult(ok=False, op="boot_device", outcome="failed", error="must-ignore"),
                exec_ms=999.0,
            ),
        )
        assert ack2 is not None and ack2["ack"]["accepted"] is True
        assert ack2["ack"]["duplicate"] is True
        assert ack2["ack"]["outcome"] == "completed"

        recovered = restarted2.submit_job(
            {
                "node_id": "worker-1",
                "op": "boot_device",
                "op_id": op_id,
                "params": {"device_name": "duo"},
            }
        )
        assert recovered["ok"] is True
        assert recovered["outcome"] == "completed"
        assert recovered["timings_ms"]["exec_ms"] == 77.25
        # Restart-spanning total_ms and ack_ms are None (clock continuity broken across restart).
        assert recovered["timings_ms"]["total_ms"] is None
        assert recovered["timings_ms"]["ack_ms"] is None
    finally:
        restarted2.close()


def test_scenarios_4_5_6_worker_crash_recovery_without_duplicate_boot_or_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scenarios 4, 5, 6: worker crashes pre-exec, post-mutation, and post-persist."""
    monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)
    broker = MeshBroker(tmp_path / "broker")
    worker_paths = SimboxPaths(home=tmp_path / "worker")
    shared_physical: dict[str, str] = {
        "duo-pre": "stopped",
        "duo-mut": "stopped",
        "duo-ok": "stopped",
    }
    driver = _PhysicalFakeDriver(node_id="worker-1", physical_state=shared_physical)
    worker = _pair_and_establish(broker, driver, session_id="sess-crash-1")
    origin = "http://127.0.0.1:8080"

    def _wire_to_broker(
        _origin: str, route: str, token: str, payload: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        assert route == "poll"
        resp = broker.poll(token, payload)
        assert resp is not None
        return resp

    monkeypatch.setattr(worker_mod, "mesh_exchange", _wire_to_broker)

    try:
        # --- Scenario 4: Worker persists "running", crashes BEFORE invoking driver ---
        op4 = generate_op_id()
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut4 = pool.submit(
                broker.submit_job,
                {
                    "node_id": "worker-1",
                    "op": "boot_device",
                    "op_id": op4,
                    "params": {"device_name": "duo-pre"},
                    "timeout_seconds": 3.0,
                },
            )
            leased4 = broker.poll(
                worker["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": worker["session_id"],
                    "lease_generation": worker["lease_generation"],
                },
            )
            assert leased4 is not None
            j4 = WorkerOpJournal(
                worker_paths,
                origin=origin,
                node_id="worker-1",
                enrollment_id=worker["enrollment_id"],
            )
            j4.record_running(
                op_id=op4,
                job_id=leased4["job_id"],
                op="boot_device",
                request_digest=leased4["request_digest"],
                session_id=worker["session_id"],
                lease_generation=worker["lease_generation"],
            )
            j4.close()  # Simulated crash before driver invocation!

            # Restart worker with once=True: reconciles "running" -> "uncertain", flushes to broker!
            serve_mesh_worker(
                worker_paths,
                origin=origin,
                key=worker["key"],
                node_id="worker-1",
                driver=driver,
                initial_manifest=driver.probe_capabilities(),
                enrollment_id=worker["enrollment_id"],
                session_id="sess-crash-2",
                once=True,
            )
            res4 = fut4.result(timeout=3.0)
            assert res4["ok"] is False
            assert res4["outcome"] == "uncertain"
            assert driver.calls == []  # Zero automatic boot or stop!

        # Update tracked session/gen after worker-2 established sess-crash-2.
        cur_node = broker.list_nodes()[0]
        gen2 = cur_node["lease_generation"]
        assert gen2 > worker["lease_generation"]

        # --- Scenario 5: Worker mutates physical device, crashes BEFORE recording finished ---
        op5 = generate_op_id()
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut5 = pool.submit(
                broker.submit_job,
                {
                    "node_id": "worker-1",
                    "op": "boot_device",
                    "op_id": op5,
                    "params": {"device_name": "duo-mut"},
                    "timeout_seconds": 3.0,
                },
            )
            leased5 = broker.poll(
                worker["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": "sess-crash-2",
                    "lease_generation": gen2,
                },
            )
            assert leased5 is not None
            j5 = WorkerOpJournal(
                worker_paths,
                origin=origin,
                node_id="worker-1",
                enrollment_id=worker["enrollment_id"],
            )
            j5.record_running(
                op_id=op5,
                job_id=leased5["job_id"],
                op="boot_device",
                request_digest=leased5["request_digest"],
                session_id="sess-crash-2",
                lease_generation=gen2,
            )
            # Physical mutation happens!
            driver.boot_device("duo-mut")
            assert shared_physical["duo-mut"] == "running"
            j5.close()  # Simulated crash before record_finished!

            serve_mesh_worker(
                worker_paths,
                origin=origin,
                key=worker["key"],
                node_id="worker-1",
                driver=driver,
                initial_manifest=driver.probe_capabilities(),
                enrollment_id=worker["enrollment_id"],
                session_id="sess-crash-3",
                once=True,
            )
            res5 = fut5.result(timeout=3.0)
            assert res5["ok"] is False
            assert res5["outcome"] == "uncertain"
            # Exactly 1 physical boot, ZERO second boot, ZERO compensating stop!
            assert sum(op == "boot_device" for op, _ in driver.calls) == 1
            assert sum(op == "stop_device" for op, _ in driver.calls) == 0
            assert shared_physical["duo-mut"] == "running"

        gen3 = broker.list_nodes()[0]["lease_generation"]
        assert gen3 > gen2

        # --- Scenario 6: Worker persists completion, crashes BEFORE sending ack ---
        op6 = generate_op_id()
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut6 = pool.submit(
                broker.submit_job,
                {
                    "node_id": "worker-1",
                    "op": "boot_device",
                    "op_id": op6,
                    "params": {"device_name": "duo-ok"},
                    "timeout_seconds": 3.0,
                },
            )
            leased6 = broker.poll(
                worker["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": "sess-crash-3",
                    "lease_generation": gen3,
                },
            )
            assert leased6 is not None
            j6 = WorkerOpJournal(
                worker_paths,
                origin=origin,
                node_id="worker-1",
                enrollment_id=worker["enrollment_id"],
            )
            j6.record_running(
                op_id=op6,
                job_id=leased6["job_id"],
                op="boot_device",
                request_digest=leased6["request_digest"],
                session_id="sess-crash-3",
                lease_generation=gen3,
            )
            exec_res = execute_mesh_job(
                driver,
                MeshJobRequest.from_dict(leased6["job"]),
                work_dir=tmp_path,
                node_id="worker-1",
            )
            j6.record_finished(op6, result=exec_res, exec_ms=33.0)
            j6.close()  # Simulated crash after persisting completion, before sending ack!

            # Restarted worker flushes persisted completion under (sess-crash-3, gen3) BEFORE
            # establishing sess-crash-4 -> broker recovers exact completed result!
            serve_mesh_worker(
                worker_paths,
                origin=origin,
                key=worker["key"],
                node_id="worker-1",
                driver=driver,
                initial_manifest=driver.probe_capabilities(),
                enrollment_id=worker["enrollment_id"],
                session_id="sess-crash-4",
                once=True,
            )
            res6 = fut6.result(timeout=3.0)
            assert res6["ok"] is True
            assert res6["outcome"] == "completed"
            assert res6["timings_ms"]["exec_ms"] == 33.0
            # Only 1 boot for duo-ok (total 2 boots across scenarios 5 & 6).
            assert [p["device_name"] for op, p in driver.calls if op == "boot_device"] == [
                "duo-mut",
                "duo-ok",
            ]
    finally:
        broker.close()


def test_scenarios_7_and_8_stale_session_fencing_and_revoke_reenroll_across_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scenarios 7 & 8: stale poll rejected without ping-pong; revoke+re-enroll bumps gen."""
    monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)
    broker = MeshBroker(tmp_path)
    driver = _PhysicalFakeDriver(node_id="mac-a")
    w1 = _pair_and_establish(broker, driver, session_id="sess-old-A")
    gen1 = w1["lease_generation"]
    enrollment1 = w1["enrollment_id"]

    # Worker B explicitly takes over with a new session -> bumps lease_generation strictly.
    est_b = broker.poll(
        w1["key"],
        {
            "protocol_version": MESH_PROTOCOL_VERSION,
            "action": "establish",
            "session_id": "sess-new-B",
            "expected_generation": gen1,
        },
    )
    assert est_b is not None
    gen2 = est_b["lease_generation"]
    assert gen2 > gen1

    # Conditional establish with stale expected_generation fails closed.
    with pytest.raises(MeshOperationError) as stale_est:
        broker.poll(
            w1["key"],
            {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "action": "establish",
                "session_id": "sess-stale-C",
                "expected_generation": gen1,
            },
        )
    assert stale_est.value.http_status == 409
    assert stale_est.value.code == "stale_lease"

    # Scenario 7: Delayed old-session poll/heartbeat arrives after takeover -> 409 stale_lease,
    # generation stays gen2 (no ping-pong!), no job leased.
    for action in ("lease", "heartbeat"):
        with pytest.raises(MeshOperationError) as stale_err:
            broker.poll(
                w1["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": action,
                    "session_id": "sess-old-A",
                    "lease_generation": gen1,
                },
            )
        assert stale_err.value.http_status == 409
        assert stale_err.value.code == "stale_lease"
    assert broker.list_nodes()[0]["lease_generation"] == gen2

    # Scenario 8: Revoke mac-a, restart broker, re-enroll mac-a -> generation increases strictly
    # and old pinned enrollment_id fails closed!
    assert broker.revoke_node("mac-a") is True
    broker.close()

    restarted = MeshBroker(tmp_path)
    try:
        w2 = _pair_and_establish(restarted, driver, session_id="sess-reenrolled")
        assert w2["lease_generation"] > gen2
        assert w2["enrollment_id"] != enrollment1
        assert restarted.authenticate_worker(w1["key"]) is None

        # Pinned RemoteMeshDriver referencing old enrollment1 refuses to run on replacement w2!
        client = _in_memory_client(restarted, monkeypatch)
        pinned_old = RemoteMeshDriver(
            client,
            node_id="mac-a",
            backend=driver.backend,
            provenance=driver.provenance,
            enrollment_id=enrollment1,
        )
        with pytest.raises(MeshOperationError) as mismatch:
            pinned_old.boot_device("duo")
        assert mismatch.value.http_status == 409
        assert mismatch.value.code == "enrollment_mismatch"
        assert driver.calls == []
    finally:
        restarted.close()


def test_scenarios_9_and_10_concurrent_waiters_and_permanent_409_conflict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scenarios 9 & 10: concurrent same-op_id waiters share 1 exec; changed params -> 409."""
    monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.2)
    broker = MeshBroker(tmp_path)
    driver = _PhysicalFakeDriver(node_id="worker-1")
    worker = _pair_and_establish(broker, driver)
    op_id = generate_op_id()

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            # Caller 1 waits 4s; Caller 2 attaches with 1s timeout.
            fut1 = pool.submit(
                broker.submit_job,
                {
                    "node_id": "worker-1",
                    "op": "boot_device",
                    "op_id": op_id,
                    "params": {"device_name": "duo"},
                    "timeout_seconds": 4.0,
                },
            )
            leased = broker.poll(
                worker["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": worker["session_id"],
                    "lease_generation": worker["lease_generation"],
                },
            )
            assert leased is not None and leased["op_id"] == op_id

            # Concurrent second identical submission with shorter timeout attaches to same op!
            fut2 = pool.submit(
                broker.submit_job,
                {
                    "node_id": "worker-1",
                    "op": "boot_device",
                    "op_id": op_id,
                    "params": {"device_name": "duo"},
                    "timeout_seconds": 1.0,
                },
            )
            with pytest.raises(MeshOperationError) as short_timeout:
                fut2.result(timeout=2.5)
            assert short_timeout.value.code == "wait_timeout"
            assert short_timeout.value.op_id == op_id

            # Worker finishes the SINGLE leased boot; Caller 1 receives completed result.
            res = execute_mesh_job(
                driver,
                MeshJobRequest.from_dict(leased["job"]),
                work_dir=tmp_path,
                node_id="worker-1",
            )
            broker.poll(worker["key"], _complete_msg(worker, leased, res, exec_ms=25.0))
            out1 = fut1.result(timeout=3.0)
            assert out1["ok"] is True
            assert out1["timings_ms"]["exec_ms"] == 25.0
            assert sum(op == "boot_device" for op, _ in driver.calls) == 1

            # Caller 2 retries same op_id -> recovers identical result & original timings!
            out2 = broker.submit_job(
                {
                    "node_id": "worker-1",
                    "op": "boot_device",
                    "op_id": op_id,
                    "params": {"device_name": "duo"},
                    "timeout_seconds": 1.0,
                }
            )
            assert out2["timings_ms"] == out1["timings_ms"]
            assert sum(op == "boot_device" for op, _ in driver.calls) == 1

        # Scenario 10: Reusing op_id with changed node, op, or params -> permanent 409 EVEN OFFLINE!
        assert broker.revoke_node("worker-1") is True
        for bad_req in (
            {
                "node_id": "worker-other",
                "op": "boot_device",
                "op_id": op_id,
                "params": {"device_name": "duo"},
            },
            {
                "node_id": "worker-1",
                "op": "stop_device",
                "op_id": op_id,
                "params": {"device_name": "duo"},
            },
            {
                "node_id": "worker-1",
                "op": "boot_device",
                "op_id": op_id,
                "params": {"device_name": "other"},
            },
        ):
            with pytest.raises(MeshOperationError) as conflict:
                broker.submit_job(bad_req)
            assert conflict.value.http_status == 409
            assert conflict.value.code == "op_id_conflict"
            assert conflict.value.op_id == op_id

        # Also confirm immutable request digest survives external params dict mutation!
        req_obj = MeshJobRequest(
            node_id="worker-1",
            op="boot_device",
            op_id="op-immutable01",
            params={"device_name": "duo"},
        )
        orig_digest = req_obj.request_digest
        req_obj.params["device_name"] = "tampered"
        assert req_obj.request_digest == orig_digest
        assert req_obj.to_dict()["params"]["device_name"] == "duo"
    finally:
        broker.close()


def test_scenario_11_journal_capacity_never_evicts_active_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scenario 11: both broker and worker journals refuse to evict active/unacked entries."""
    monkeypatch.setattr(mesh_mod, "MAX_BROKER_OPS", 2)
    monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)
    broker = MeshBroker(tmp_path / "broker")
    driver = _PhysicalFakeDriver(node_id="worker-1")
    worker = _pair_and_establish(broker, driver)

    try:
        # Complete op1 and op2 -> fills broker active journal to cap (2 terminal ops).
        op1, op2, op3 = generate_op_id(), generate_op_id(), generate_op_id()
        for oid in (op1, op2):
            with ThreadPoolExecutor(max_workers=1) as pool:
                fut = pool.submit(
                    broker.submit_job,
                    {
                        "node_id": "worker-1",
                        "op": "list_devices",
                        "op_id": oid,
                        "timeout_seconds": 3.0,
                    },
                )
                leased = broker.poll(
                    worker["key"],
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "lease",
                        "session_id": worker["session_id"],
                        "lease_generation": worker["lease_generation"],
                    },
                )
                assert leased is not None
                res = execute_mesh_job(
                    driver,
                    MeshJobRequest.from_dict(leased["job"]),
                    work_dir=tmp_path,
                    node_id="worker-1",
                )
                broker.poll(worker["key"], _complete_msg(worker, leased, res))
                assert fut.result(timeout=3.0)["ok"] is True

        # Admitting op3 evicts oldest terminal op1 into tombstones while keeping conflict check!
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut3 = pool.submit(
                broker.submit_job,
                {"node_id": "worker-1", "op": "list_devices", "op_id": op3, "timeout_seconds": 3.0},
            )
            leased3 = broker.poll(
                worker["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": worker["session_id"],
                    "lease_generation": worker["lease_generation"],
                },
            )
            assert leased3 is not None
            res3 = execute_mesh_job(
                driver,
                MeshJobRequest.from_dict(leased3["job"]),
                work_dir=tmp_path,
                node_id="worker-1",
            )
            broker.poll(worker["key"], _complete_msg(worker, leased3, res3))
            assert fut3.result(timeout=3.0)["ok"] is True

        # Evicted op1 tombstone STILL rejects conflicting params with 409!
        with pytest.raises(MeshOperationError) as tomb_conflict:
            broker.submit_job(
                {"node_id": "worker-1", "op": "probe", "op_id": op1, "timeout_seconds": 1.0}
            )
        assert tomb_conflict.value.http_status == 409
        assert tomb_conflict.value.code == "op_id_conflict"

        # Fill journal with 2 ACTIVE (queued) ops -> 3rd fails closed with 507!
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_a = pool.submit(
                broker.submit_job,
                {"node_id": "worker-1", "op": "probe", "timeout_seconds": 2.0},
            )
            f_b = pool.submit(
                broker.submit_job,
                {"node_id": "worker-1", "op": "probe", "timeout_seconds": 2.0},
            )
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and broker.list_nodes()[0]["active_jobs"] < 2:
                time.sleep(0.01)
            with pytest.raises(MeshOperationError) as full_err:
                broker.submit_job({"node_id": "worker-1", "op": "probe", "timeout_seconds": 1.0})
            assert full_err.value.http_status == 507
            assert full_err.value.code == "journal_unavailable"
            broker.close()
            for f in (f_a, f_b):
                with pytest.raises(MeshOperationError):
                    f.result(timeout=2.0)

        # WorkerOpJournal also refuses to evict unacked entries when at MAX_WORKER_OPS!
        monkeypatch.setattr(worker_mod, "MAX_WORKER_OPS", 1)
        wpaths = SimboxPaths(home=tmp_path / "wcap")
        journal = WorkerOpJournal(wpaths, origin="http://127.0.0.1:8080", node_id="worker-1")
        try:
            journal.record_running(
                op_id="op-active0001",
                job_id="0" * 32,
                op="boot_device",
                request_digest="a" * 64,
                session_id="sess-cap-1",
                lease_generation=1,
            )
            with pytest.raises(MeshOperationError) as w_full:
                journal.record_running(
                    op_id="op-active0002",
                    job_id="1" * 32,
                    op="boot_device",
                    request_digest="b" * 64,
                    session_id="sess-cap-1",
                    lease_generation=1,
                )
            assert w_full.value.code == "journal_unavailable"
            assert journal.get("op-active0001") is not None
        finally:
            journal.close()
    finally:
        broker.close()


def test_scenario_12_two_same_backend_workers_exact_placement_and_removal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scenario 12: two same-backend workers with distinct inventories; removing B fails closed."""
    broker = MeshBroker(tmp_path)
    driver_a = _PhysicalFakeDriver(
        node_id="x86-worker-a",
        platforms=("ios", "ipados"),
        runtimes=("iOS 27.2 (24B8117)",),
    )
    driver_b = _PhysicalFakeDriver(
        node_id="x86-worker-b",
        platforms=("ios", "ipados", "watchos"),
        runtimes=("iOS 27.2 (24B8117)", "watchOS 27.2 (24S118)"),
    )
    _pair_and_establish(broker, driver_a)
    worker_b = _pair_and_establish(broker, driver_b)
    client = _in_memory_client(broker, monkeypatch)

    try:
        manifests = collect_remote_mesh_manifests(client)
        assert {m.node_id for m in manifests} == {"x86-worker-a", "x86-worker-b"}

        # Router selects exact x86-worker-b for watchos!
        decision = PolicyRouter().select_node(
            manifests, RouteRequirements(step=StepKind.BOOT, platform="watchos")
        )
        assert decision.selected_node.node_id == "x86-worker-b"

        # Remove x86-worker-b -> routing fails unavailable AND RemoteMeshDriver fails closed
        # with ZERO calls to x86-worker-a!
        assert broker.revoke_node("x86-worker-b") is True
        after_manifests = collect_remote_mesh_manifests(client)
        assert (
            PolicyRouter().explain_route(
                after_manifests, RouteRequirements(step=StepKind.BOOT, platform="watchos")
            )["matched"]
            is False
        )

        remote_b = RemoteMeshDriver(
            client,
            node_id="x86-worker-b",
            backend=driver_b.backend,
            provenance=driver_b.provenance,
            enrollment_id=worker_b["enrollment_id"],
        )
        with pytest.raises(MeshOperationError) as gone_err:
            remote_b.boot_device("watch-1")
        assert gone_err.value.code == "node_not_enrolled"
        assert driver_a.calls == []
    finally:
        broker.close()


def test_scenario_13_worker_once_mode_leaves_second_queued_job_undispatched(
    tmp_path: Path,
) -> None:
    """Scenario 13: --once runs Job A, acks separately, leaves Job B queued; stale HTTP -> 409."""
    auth_token = secrets.token_urlsafe(32)
    server_paths = SimboxPaths(home=tmp_path / "server")
    server_paths.home.mkdir(parents=True, exist_ok=True)
    worker_paths = SimboxPaths(home=tmp_path / "worker")
    cfg = DeployConfig(
        host="127.0.0.1",
        port=0,
        auth_token=auth_token,
        allow_unauthenticated=False,
        auto_token=False,
    )
    fake_caps = HostCapabilityReport(
        platform_hint="linux-vm",
        arch="x86_64",
        userns_available=True,
        userns_detail="synthetic test userns",
        kvm_available=False,
        fuse_available=False,
        udmabuf_available=False,
        gpu_vendor="cpu",
        gpu_summary="lavapipe software Vulkan",
        mem_total_mb=8192,
        mem_available_mb=6144,
        disk_free_gb=64.0,
        data_dir=str(tmp_path / "data"),
        mode="native",
        mode_reason="synthetic host-isolated test capability",
        warnings=(),
    )
    with patch("simbox.deploy.onboarding.probe_host_capabilities", return_value=fake_caps):
        server, _tok, _gen = create_deploy_server(server_paths, cfg)
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    origin = f"http://127.0.0.1:{int(server.server_address[1])}"
    driver = _PhysicalFakeDriver(node_id="once-node")
    try:
        client = RemoteMeshClient(origin, auth_token, timeout=10.0)
        code = client.issue_join_code(node_id="once-node")["code"]
        cred = pair_mesh_worker(
            worker_paths,
            origin=origin,
            code=code,
            driver=driver,
            manifest=driver.probe_capabilities(),
            node_id="once-node",
        )
        assert server.mesh is not None
        # Establish initial session so both jobs can be queued before worker runs --once.
        server.mesh.poll(
            cred["key"],
            {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "action": "establish",
                "session_id": "sess-once-pre",
            },
        )
        # Verify stale lease over live HTTP translates cleanly to MeshLeaseSuperseded (HTTP 409).
        with pytest.raises(MeshLeaseSuperseded) as stale_http:
            mesh_exchange(
                origin,
                "poll",
                cred["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "heartbeat",
                    "session_id": "sess-wrong-id",
                    "lease_generation": 1,
                },
            )
        assert stale_http.value.http_status == 409
        assert stale_http.value.code == "stale_lease"

        op_a, op_b = generate_op_id(), generate_op_id()
        with ThreadPoolExecutor(max_workers=2) as pool:
            fut_a = pool.submit(
                client.submit_job,
                MeshJobRequest(
                    node_id="once-node",
                    op="boot_device",
                    op_id=op_a,
                    params={"device_name": "duo-a"},
                    timeout_seconds=5.0,
                ),
            )
            # Wait briefly so op_a gets lower created_seq than op_b.
            time.sleep(0.05)
            fut_b = pool.submit(
                client.submit_job,
                MeshJobRequest(
                    node_id="once-node",
                    op="boot_device",
                    op_id=op_b,
                    params={"device_name": "duo-b"},
                    timeout_seconds=1.5,
                ),
            )
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and server.mesh.list_nodes()[0]["active_jobs"] < 2:
                time.sleep(0.01)

            # Run worker in --once mode: executes ONLY op_a, sends separate complete ack, exits!
            serve_mesh_worker(
                worker_paths,
                origin=origin,
                key=cred["key"],
                node_id="once-node",
                driver=driver,
                initial_manifest=driver.probe_capabilities(),
                enrollment_id=cred["enrollment_id"],
                session_id="sess-once-pre",
                once=True,
            )
            res_a = fut_a.result(timeout=5.0)
            assert res_a.ok is True
            assert res_a.op_id == op_a

            # op_b was NEVER dispatched to the exiting --once worker!
            with pytest.raises(MeshOperationError) as err_b:
                fut_b.result(timeout=3.0)
            assert err_b.value.code == "wait_timeout"
            assert [p["device_name"] for op, p in driver.calls if op == "boot_device"] == ["duo-a"]
    finally:
        server.signal_tunnels_shutdown()
        server.shutdown()
        server.server_close()
        srv_thread.join(timeout=5.0)


def test_scenario_14_disk_failure_at_each_persistence_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scenario 14: OSError during persist leaves zero unsafe dispatch or forgotten mutation."""
    monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)
    broker = MeshBroker(tmp_path / "broker")
    driver = _PhysicalFakeDriver(node_id="worker-1")
    worker = _pair_and_establish(broker, driver)

    def _fail_disk(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("ENOSPC simulated")

    try:
        # 1. Disk failure during submit_job admission -> 507, zero queued op in memory!
        monkeypatch.setattr(mesh_mod, "atomic_write_bytes", _fail_disk)
        with pytest.raises(MeshOperationError) as admit_err:
            broker.submit_job({"node_id": "worker-1", "op": "probe", "timeout_seconds": 2.0})
        assert admit_err.value.http_status == 507
        assert admit_err.value.code == "journal_unavailable"
        assert broker.list_nodes()[0]["active_jobs"] == 0
        monkeypatch.undo()

        # 2. Disk failure during durable dispatch -> 507, op reverted to queued cleanly!
        op_id = generate_op_id()
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(
                broker.submit_job,
                {"node_id": "worker-1", "op": "probe", "op_id": op_id, "timeout_seconds": 3.0},
            )
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and broker.list_nodes()[0]["active_jobs"] < 1:
                time.sleep(0.01)

            monkeypatch.setattr(mesh_mod, "atomic_write_bytes", _fail_disk)
            with pytest.raises(MeshOperationError) as lease_err:
                broker.poll(
                    worker["key"],
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "lease",
                        "session_id": worker["session_id"],
                        "lease_generation": worker["lease_generation"],
                    },
                )
            assert lease_err.value.code == "journal_unavailable"
            monkeypatch.undo()

            # Once disk recovers, same queued op dispatches and completes cleanly!
            leased = broker.poll(
                worker["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": worker["session_id"],
                    "lease_generation": worker["lease_generation"],
                },
            )
            assert leased is not None and leased["op_id"] == op_id

            # 3. Disk failure during completion commit -> 507, dispatch remains intact for retry!
            res = execute_mesh_job(
                driver,
                MeshJobRequest.from_dict(leased["job"]),
                work_dir=tmp_path,
                node_id="worker-1",
            )
            monkeypatch.setattr(mesh_mod, "atomic_write_bytes", _fail_disk)
            with pytest.raises(MeshOperationError) as comp_err:
                broker.poll(worker["key"], _complete_msg(worker, leased, res))
            assert comp_err.value.code == "journal_unavailable"
            monkeypatch.undo()

            # Retrying completion after disk recovery succeeds!
            ack = broker.poll(worker["key"], _complete_msg(worker, leased, res))
            assert ack is not None and ack["ack"]["accepted"] is True
            assert fut.result(timeout=3.0)["ok"] is True

        # 4. Disk failure on worker record_running -> 507, driver NEVER invoked!
        wpaths = SimboxPaths(home=tmp_path / "worker")
        journal = WorkerOpJournal(wpaths, origin="http://127.0.0.1:8080", node_id="worker-1")
        try:
            monkeypatch.setattr(worker_mod, "atomic_write_json", _fail_disk)
            with pytest.raises(MeshOperationError) as w_err:
                journal.record_running(
                    op_id="op-wdiskfail1",
                    job_id="a" * 32,
                    op="boot_device",
                    request_digest="b" * 64,
                    session_id="sess-1",
                    lease_generation=1,
                )
            assert w_err.value.code == "journal_unavailable"
            assert journal.get("op-wdiskfail1") is None
        finally:
            monkeypatch.undo()
            journal.close()
    finally:
        broker.close()


def test_scenarios_15_and_16_screenshot_sidecar_and_partial_boot_preservation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scenarios 15 & 16: screenshot stored outside ops.json; partial_boot preserved."""
    monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)
    broker = MeshBroker(tmp_path / "broker")
    driver = _PhysicalFakeDriver(
        node_id="worker-1",
        physical_state={"preexisting-phone": "running"},
        partial_boot_fail=True,
    )
    worker = _pair_and_establish(broker, driver)

    try:
        # Scenario 15: Screenshot PNG stored in op-frames/<op_id>.png, NOT inline inside ops.json!
        shot_op = generate_op_id()
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(
                broker.submit_job,
                {
                    "node_id": "worker-1",
                    "op": "screenshot",
                    "op_id": shot_op,
                    "params": {"device_name": "preexisting-phone"},
                    "timeout_seconds": 3.0,
                },
            )
            leased = broker.poll(
                worker["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": worker["session_id"],
                    "lease_generation": worker["lease_generation"],
                },
            )
            assert leased is not None
            res = execute_mesh_job(
                driver,
                MeshJobRequest.from_dict(leased["job"]),
                work_dir=tmp_path,
                node_id="worker-1",
            )
            broker.poll(worker["key"], _complete_msg(worker, leased, res))
            shot_out = fut.result(timeout=3.0)
            assert shot_out["ok"] is True
            assert shot_out["png_b64"] == _make_valid_png_b64()

        # Verify ops.json stays compact without base64 PNG data, and retry recovers exact PNG!
        ops_raw = broker.ops_path.read_text(encoding="utf-8")
        assert _make_valid_png_b64() not in ops_raw
        assert (broker.frames_dir / f"{shot_op}.png").is_file()
        retried_shot = broker.submit_job(
            {
                "node_id": "worker-1",
                "op": "screenshot",
                "op_id": shot_op,
                "params": {"device_name": "preexisting-phone"},
            }
        )
        assert retried_shot["ok"] is True
        assert retried_shot["png_b64"] == _make_valid_png_b64()

        # Scenario 16: Failed partial_boot preserves lifecycle keys across restart (no auto stop).
        boot_op = generate_op_id()
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut_b = pool.submit(
                broker.submit_job,
                {
                    "node_id": "worker-1",
                    "op": "boot_device",
                    "op_id": boot_op,
                    "params": {"device_name": "preexisting-phone"},
                    "timeout_seconds": 3.0,
                },
            )
            leased_b = broker.poll(
                worker["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": worker["session_id"],
                    "lease_generation": worker["lease_generation"],
                },
            )
            assert leased_b is not None
            res_b = execute_mesh_job(
                driver,
                MeshJobRequest.from_dict(leased_b["job"]),
                work_dir=tmp_path,
                node_id="worker-1",
            )
            broker.poll(worker["key"], _complete_msg(worker, leased_b, res_b))
            boot_out = fut_b.result(timeout=3.0)
            assert boot_out["ok"] is False
            assert boot_out["outcome"] == "failed"
            assert boot_out["data"]["partial_boot"] is True
            assert boot_out["data"]["prior_state"] == "running"
            assert boot_out["data"]["lifecycle_transition"] == "partial_boot"

        broker.close()
        restarted = MeshBroker(tmp_path / "broker")
        try:
            recovered_b = restarted.submit_job(
                {
                    "node_id": "worker-1",
                    "op": "boot_device",
                    "op_id": boot_op,
                    "params": {"device_name": "preexisting-phone"},
                }
            )
            assert recovered_b["data"]["partial_boot"] is True
            assert recovered_b["data"]["prior_state"] == "running"
            assert recovered_b["data"]["lifecycle_transition"] == "partial_boot"
            assert sum(op == "stop_device" for op, _ in driver.calls) == 0
        finally:
            restarted.close()
    finally:
        broker.close()


def test_worker_journal_path_collision_immunity_and_strict_result_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Node 'ops-mac-1' never collides with worker-ops journal; strict op/outcome checks."""
    paths = SimboxPaths(home=tmp_path / "home")
    origin = "https://console.example.com"
    driver = _PhysicalFakeDriver(node_id="ops-mac-1")
    monkeypatch.setattr(
        worker_mod,
        "mesh_exchange",
        lambda *_a, **_kw: {
            "key": "W" * 43,
            "node_id": "ops-mac-1",
            "enrollment_id": "0123456789abcdef",
            "lease_generation": 1,
            "labels": ["remote"],
        },
    )
    pair_mesh_worker(
        paths,
        origin=origin,
        code="C" * 32,
        driver=driver,
        manifest=driver.probe_capabilities(),
        node_id="ops-mac-1",
    )
    journal = WorkerOpJournal(
        paths, origin=origin, node_id="ops-mac-1", enrollment_id="0123456789abcdef"
    )
    try:
        journal.record_running(
            op_id="op-nocollide1",
            job_id="1" * 32,
            op="probe",
            request_digest="2" * 64,
            session_id="sess-col-1",
            lease_generation=1,
        )
        cred_file = worker_credential_path(paths, "ops-mac-1")
        jour_file = worker_journal_path(paths, "ops-mac-1")
        assert cred_file != jour_file
        assert stat.S_IMODE(jour_file.stat().st_mode) == 0o600
        # Credential discovery via worker-*.json MUST NOT trip on worker-ops/ops-mac-1.json!
        loaded = load_mesh_worker_credentials(paths)
        assert loaded["node_id"] == "ops-mac-1"
    finally:
        journal.close()

    # Result validation rejects op mismatch and inconsistent ok/outcome combinations.
    with pytest.raises(FabricError, match="op mismatch"):
        validate_mesh_job_result(
            "boot_device", {"ok": True, "op": "stop_device", "outcome": "completed"}
        )
    with pytest.raises(FabricError, match="Inconsistent"):
        validate_mesh_job_result(
            "boot_device", {"ok": True, "op": "boot_device", "outcome": "uncertain"}
        )
    with pytest.raises(FabricError, match="Inconsistent"):
        validate_mesh_job_result(
            "boot_device", {"ok": False, "op": "boot_device", "outcome": "completed"}
        )
    with pytest.raises(MeshOperationError) as bad_comp:
        validate_worker_completion_payload(
            {
                "op_id": "op-badcomp01",
                "job_id": "a" * 32,
                "op": "boot_device",
                "request_digest": "b" * 64,
                "exec_ms": 10.0,
                "result": {
                    "ok": True,
                    "op": "boot_device",
                    "outcome": "completed",
                    "timings_ms": {"queue_ms": 0.0},  # Workers cannot spoof broker timings!
                },
            }
        )
    assert bad_comp.value.code == "invalid_completion"


def test_slow_boot_heartbeat_keeps_worker_online_and_measures_independent_phase_timings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Slow boot emits heartbeats staying online past offline threshold with phase timings."""
    now = 0.0
    clock = SimpleNamespace(monotonic=lambda: now)
    monkeypatch.setattr(mesh_mod, "time", clock)
    monkeypatch.setattr(worker_mod, "time", clock)
    monkeypatch.setattr(mesh_mod, "MESH_OFFLINE_SECONDS", 0.35)
    broker = MeshBroker(tmp_path / "broker")
    heartbeat = threading.Condition()

    def _boot(_device_name: str) -> None:
        nonlocal now
        with heartbeat:
            for _ in range(2):
                now += 0.25
                assert broker.list_nodes()[0]["online"] is True
                assert heartbeat.wait_for(
                    lambda: broker.list_nodes()[0]["last_seen_age_seconds"] == 0.0,
                    timeout=2.0,
                )

    driver = _PhysicalFakeDriver(node_id="slow-worker", on_boot=_boot)
    worker = _pair_and_establish(broker, driver, session_id="sess-slow-1")

    def _wire(
        _origin: str, route: str, token: str, payload: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        nonlocal now
        with heartbeat:
            if payload["action"] == "complete":
                now += 0.0625
            resp = broker.poll(token, payload)
            assert resp is not None
            if payload["action"] == "heartbeat":
                heartbeat.notify()
            return resp

    monkeypatch.setattr(worker_mod, "mesh_exchange", _wire)
    with ThreadPoolExecutor(max_workers=1) as pool:
        try:
            fut = pool.submit(
                broker.submit_job,
                {
                    "node_id": "slow-worker",
                    "op": "boot_device",
                    "params": {"device_name": "duo-slow"},
                    "timeout_seconds": 5.0,
                },
            )
            with broker._cond:
                assert broker._cond.wait_for(
                    lambda: broker.list_nodes()[0]["active_jobs"] == 1, timeout=2.0
                )
                now += 0.125
            serve_mesh_worker(
                paths=SimboxPaths(home=tmp_path / "worker"),
                origin="http://127.0.0.1:8080",
                key=worker["key"],
                node_id="slow-worker",
                driver=driver,
                initial_manifest=driver.probe_capabilities(),
                enrollment_id=worker["enrollment_id"],
                session_id="sess-slow-1",
                once=True,
                execution_heartbeat_seconds=0.1,
            )
            result = fut.result(timeout=5.0)
            assert result["ok"] is True
            assert result["timings_ms"] == {
                "queue_ms": 125.0,
                "exec_ms": 500.0,
                "ack_ms": 62.5,
                "total_ms": 687.5,
            }
            now += 0.5
            assert broker.list_nodes()[0]["online"] is False
        finally:
            broker.close()


def test_astra_p1_and_p2_regressions_tombstones_locks_timings_retired_sessions_and_frames(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regressions for Astra findings #1-#13 across broker, worker, protocol, and client."""
    # #2: Fresh-home concurrent brokers cannot race before mesh/ exists.
    fresh_home = tmp_path / "fresh-home"
    b1 = MeshBroker(fresh_home)
    try:
        with pytest.raises(MeshOperationError) as lock_err:
            MeshBroker(fresh_home)
        assert lock_err.value.code == "broker_locked"
    finally:
        b1.close()

    # #1: Byte-bounded broker journal evicts old tombstones under sustained traffic instead of 507.
    monkeypatch.setattr(mesh_mod, "MAX_BROKER_OPS", 4)
    monkeypatch.setattr(mesh_mod, "MAX_OPS_JOURNAL_BYTES", 4096)
    monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)
    b_cap = MeshBroker(tmp_path / "cap-broker")
    d_cap = _PhysicalFakeDriver(node_id="cap-worker")
    w_cap = _pair_and_establish(b_cap, d_cap)
    try:
        for _ in range(25):
            oid = generate_op_id()
            with ThreadPoolExecutor(max_workers=1) as pool:
                fut = pool.submit(
                    b_cap.submit_job,
                    {
                        "node_id": "cap-worker",
                        "op": "list_devices",
                        "op_id": oid,
                        "timeout_seconds": 3.0,
                    },
                )
                leased = b_cap.poll(
                    w_cap["key"],
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "lease",
                        "session_id": w_cap["session_id"],
                        "lease_generation": w_cap["lease_generation"],
                    },
                )
                assert leased is not None
                res = execute_mesh_job(
                    d_cap,
                    MeshJobRequest.from_dict(leased["job"]),
                    work_dir=tmp_path,
                    node_id="cap-worker",
                )
                b_cap.poll(w_cap["key"], _complete_msg(w_cap, leased, res))
                assert fut.result(timeout=3.0)["ok"] is True
        b_cap.close()
        reloaded = MeshBroker(tmp_path / "cap-broker")
        reloaded.close()
    finally:
        b_cap.close()
    monkeypatch.undo()

    # #3: Completion delayed >24h sets out-of-range monotonic timings to None so ops.json reloads.
    clock = [1000.0]
    monkeypatch.setattr(mesh_mod.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)
    b_25h = MeshBroker(tmp_path / "b25h")
    d_25h = _PhysicalFakeDriver(node_id="w-25h")
    w_25h = _pair_and_establish(b_25h, d_25h)
    try:
        op25 = generate_op_id()
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut = pool.submit(
                b_25h.submit_job,
                {
                    "node_id": "w-25h",
                    "op": "boot_device",
                    "op_id": op25,
                    "params": {"device_name": "d"},
                    "timeout_seconds": 5.0,
                },
            )
            leased = b_25h.poll(
                w_25h["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": w_25h["session_id"],
                    "lease_generation": w_25h["lease_generation"],
                },
            )
            assert leased is not None
            clock[0] += 25 * 3600.0  # 25 hours later (> MAX_TIMING_MS)!
            res = execute_mesh_job(
                d_25h, MeshJobRequest.from_dict(leased["job"]), work_dir=tmp_path, node_id="w-25h"
            )
            ack = b_25h.poll(w_25h["key"], _complete_msg(w_25h, leased, res, exec_ms=50.0))
            assert ack is not None and ack["ack"]["accepted"] is True
            out = fut.result(timeout=3.0)
            assert out["ok"] is True
            assert out["timings_ms"]["total_ms"] is None
            assert out["timings_ms"]["ack_ms"] is None
            assert out["timings_ms"]["exec_ms"] == 50.0
        b_25h.close()
        reloaded_25h = MeshBroker(tmp_path / "b25h")
        assert (
            reloaded_25h.submit_job(
                {
                    "node_id": "w-25h",
                    "op": "boot_device",
                    "op_id": op25,
                    "params": {"device_name": "d"},
                }
            )["ok"]
            is True
        )
        reloaded_25h.close()
    finally:
        b_25h.close()
    monkeypatch.undo()

    # #4 & #7: Delayed establish retry for superseded session fails 409;
    # stale establish does NOT mutate manifest.
    monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)
    b_est = MeshBroker(tmp_path / "best")
    d_ios = _PhysicalFakeDriver(
        node_id="w-est", platforms=("ios",), runtimes=("iOS 27.2 (24B8117)",)
    )
    d_watch = _PhysicalFakeDriver(
        node_id="w-est", platforms=("watchos",), runtimes=("watchOS 27.2 (24S118)",)
    )
    w_a = _pair_and_establish(b_est, d_ios, session_id="sess-A-orig")
    try:
        # Worker B takes over conditionally with expected_generation -> retires sess-A-orig.
        est_b = b_est.poll(
            w_a["key"],
            {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "action": "establish",
                "session_id": "sess-B-new",
                "expected_generation": w_a["lease_generation"],
                "manifest": d_ios.probe_capabilities().to_dict(),
            },
        )
        assert est_b is not None
        gen_b = est_b["lease_generation"]

        # Delayed retry of sess-A-orig WITHOUT expected_generation MUST fail 409 stale_lease!
        with pytest.raises(MeshOperationError) as retired_err:
            b_est.poll(
                w_a["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": "sess-A-orig",
                    "manifest": d_watch.probe_capabilities().to_dict(),
                },
            )
        assert retired_err.value.http_status == 409
        assert retired_err.value.code == "stale_lease"
        assert b_est.list_nodes()[0]["lease_generation"] == gen_b
        # #7: Rejected stale establish (bad expected_generation) MUST NOT alter live manifest!
        with pytest.raises(MeshOperationError) as bad_gen_err:
            b_est.poll(
                w_a["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": "sess-C-stale",
                    "expected_generation": 1,
                    "manifest": d_watch.probe_capabilities().to_dict(),
                },
            )
        assert bad_gen_err.value.code == "stale_lease"
        assert b_est.list_nodes()[0]["manifest"]["supported_platforms"] == ["ios"]
    finally:
        b_est.close()

    # #6: First short waiter's timeout does not terminate queued op for longer waiter.
    b_q = MeshBroker(tmp_path / "bq")
    d_q = _PhysicalFakeDriver(node_id="w-q")
    w_q = _pair_and_establish(b_q, d_q)
    try:
        op_q = generate_op_id()
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_short = pool.submit(
                b_q.submit_job,
                {"node_id": "w-q", "op": "probe", "op_id": op_q, "timeout_seconds": 1.0},
            )
            time.sleep(0.05)
            f_long = pool.submit(
                b_q.submit_job,
                {"node_id": "w-q", "op": "probe", "op_id": op_q, "timeout_seconds": 5.0},
            )
            with pytest.raises(MeshOperationError) as short_err:
                f_short.result(timeout=2.5)
            assert short_err.value.code == "wait_timeout"
            # Worker polls AFTER short waiter timed out -> STILL leases op_q for the 5s waiter!
            leased_q = b_q.poll(
                w_q["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": w_q["session_id"],
                    "lease_generation": w_q["lease_generation"],
                },
            )
            assert leased_q is not None and leased_q["op_id"] == op_q
            res_q = execute_mesh_job(
                d_q, MeshJobRequest.from_dict(leased_q["job"]), work_dir=tmp_path, node_id="w-q"
            )
            b_q.poll(w_q["key"], _complete_msg(w_q, leased_q, res_q))
            assert f_long.result(timeout=3.0)["ok"] is True
    finally:
        b_q.close()

    # #10: Slow screenshot completing AFTER 8 newer screenshots does NOT self-evict its own frame.
    monkeypatch.setattr(mesh_mod, "MAX_RETAINED_FRAMES", 2)
    b_fr = MeshBroker(tmp_path / "bfr")
    d_fr = _PhysicalFakeDriver(node_id="w-fr")
    w_fr = _pair_and_establish(b_fr, d_fr)
    try:
        op_slow = generate_op_id()
        with ThreadPoolExecutor(max_workers=3) as pool:
            f_slow = pool.submit(
                b_fr.submit_job,
                {
                    "node_id": "w-fr",
                    "op": "screenshot",
                    "op_id": op_slow,
                    "params": {"device_name": "d"},
                    "timeout_seconds": 5.0,
                },
            )
            leased_slow = b_fr.poll(
                w_fr["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": w_fr["session_id"],
                    "lease_generation": w_fr["lease_generation"],
                },
            )
            assert leased_slow is not None and leased_slow["op_id"] == op_slow

            # Complete 2 newer screenshots while op_slow is still in-flight (using a 2nd node).
            d_fast = _PhysicalFakeDriver(node_id="w-fast")
            w_fast = _pair_and_establish(b_fr, d_fast)
            for _ in range(3):
                oid_f = generate_op_id()
                f_fast = pool.submit(
                    b_fr.submit_job,
                    {
                        "node_id": "w-fast",
                        "op": "screenshot",
                        "op_id": oid_f,
                        "params": {"device_name": "d"},
                        "timeout_seconds": 3.0,
                    },
                )
                l_f = b_fr.poll(
                    w_fast["key"],
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "lease",
                        "session_id": w_fast["session_id"],
                        "lease_generation": w_fast["lease_generation"],
                    },
                )
                assert l_f is not None
                r_f = execute_mesh_job(
                    d_fast,
                    MeshJobRequest.from_dict(l_f["job"]),
                    work_dir=tmp_path,
                    node_id="w-fast",
                )
                b_fr.poll(w_fast["key"], _complete_msg(w_fast, l_f, r_f))
                assert f_fast.result(timeout=3.0)["ok"] is True

            # Now op_slow completes LAST: its frame MUST survive pruning and reach f_slow!
            r_slow = execute_mesh_job(
                d_fr,
                MeshJobRequest.from_dict(leased_slow["job"]),
                work_dir=tmp_path,
                node_id="w-fr",
            )
            b_fr.poll(w_fr["key"], _complete_msg(w_fr, leased_slow, r_slow))
            out_slow = f_slow.result(timeout=3.0)
            assert out_slow["ok"] is True
            assert out_slow["png_b64"] == _make_valid_png_b64()
    finally:
        b_fr.close()
    monkeypatch.undo()

    # #5 & #8 & #11: Unaccepted ack not discarded; 413 keeps successful mutation ok=True;
    # worker sidecars never collide across (worker-1, op-shot1234) vs (worker-1-op, shot1234).
    wpaths = SimboxPaths(home=tmp_path / "w-shared")
    j1 = WorkerOpJournal(wpaths, origin="http://127.0.0.1:8080", node_id="worker-1")
    j2 = WorkerOpJournal(wpaths, origin="http://127.0.0.1:8080", node_id="worker-1-op")
    try:
        assert j1._frame_path("op-shot1234") != j2._frame_path("shot1234")

        # #5: Unaccepted ack keeps entry unacked in worker journal.
        e_ack = j1.record_running(
            op_id="op-ackcheck1",
            job_id="1" * 32,
            op="launch_app",
            request_digest="2" * 64,
            session_id="sess-1",
            lease_generation=1,
        )
        e_ack = j1.record_finished(
            e_ack.op_id,
            result=MeshJobResult(
                ok=True,
                op="launch_app",
                outcome="completed",
                detail="launched",
                data={"big": "x" * 2048, "lifecycle_transition": "started"},
            ),
            exec_ms=12.0,
        )
        monkeypatch.setattr(
            worker_mod,
            "mesh_exchange",
            lambda *_a, **_kw: {"ok": False, "ack": {"accepted": False}},
        )
        with pytest.raises(FabricError, match="invalid completion acknowledgement"):
            worker_mod._deliver_completion(
                j1,
                e_ack,
                origin="http://127.0.0.1:8080",
                key="W" * 43,
                stop_event=threading.Event(),
                once=True,
            )
        assert j1.get("op-ackcheck1") is not None
        assert j1.get("op-ackcheck1").acked is False  # type: ignore[union-attr]

        # #8: HTTP 413 on successful launch_app compacts data while preserving ok=True, completed!
        sent_after_413: list[dict[str, Any]] = []

        def _fail_413_then_ok(
            _o: str, _r: str, _t: str, p: dict[str, Any], **_kw: Any
        ) -> dict[str, Any]:
            sent_after_413.append(p)
            if len(sent_after_413) == 1:
                raise worker_mod.MeshUploadRejected("HTTP 413")
            return {
                "ok": True,
                "action": "complete",
                "ack": {"accepted": True, "op_id": p["op_id"], "job_id": p["job_id"]},
            }

        monkeypatch.setattr(worker_mod, "mesh_exchange", _fail_413_then_ok)
        assert (
            worker_mod._deliver_completion(
                j1,
                e_ack,
                origin="http://127.0.0.1:8080",
                key="W" * 43,
                stop_event=threading.Event(),
                once=True,
            )
            is True
        )
        assert len(sent_after_413) == 2
        assert sent_after_413[1]["result"]["ok"] is True
        assert sent_after_413[1]["result"]["outcome"] == "completed"
        assert sent_after_413[1]["result"]["data"]["result_data_truncated"] is True
        assert sent_after_413[1]["result"]["data"]["lifecycle_transition"] == "started"
    finally:
        j1.close()
        j2.close()
    monkeypatch.undo()

    # #9: Oversized launch_app request rejected upfront (> MAX_MESH_REQUEST_BYTES = 128 KiB).
    with pytest.raises(MeshOperationError) as big_req_err:
        MeshJobRequest(
            node_id="w-1",
            op="launch_app",
            params={
                "device_name": "duo",
                "bundle_id": "com.example.app",
                "args": ["é" * 4096 for _ in range(20)],
            },
        )
    assert big_req_err.value.http_status == 413

    # #12 & #13: RemoteMeshClient rejects mismatched op_id & preserves op_id on errors.
    c_test = RemoteMeshClient("http://127.0.0.1:8080", "tok-1")
    monkeypatch.setattr(
        c_test,
        "_request_json",
        lambda *_a, **_kw: {
            "ok": True,
            "op": "boot_device",
            "outcome": "completed",
            "op_id": "op-wrong9999",
        },
    )
    with pytest.raises(MeshOperationError) as id_mismatch:
        c_test.submit_job(
            MeshJobRequest(
                node_id="w-1",
                op="boot_device",
                op_id="op-actual123",
                params={"device_name": "duo"},
            )
        )
    assert id_mismatch.value.code == "invalid_response"
    assert id_mismatch.value.op_id == "op-actual123"

    # Mismatched op name also preserves original op_id!
    monkeypatch.setattr(
        c_test,
        "_request_json",
        lambda *_a, **_kw: {"ok": True, "op": "stop_device", "outcome": "completed"},
    )
    with pytest.raises(MeshOperationError) as op_mismatch:
        c_test.submit_job(
            MeshJobRequest(
                node_id="w-1",
                op="boot_device",
                op_id="op-actual456",
                params={"device_name": "duo"},
            )
        )
    assert op_mismatch.value.code == "invalid_response"
    assert op_mismatch.value.op_id == "op-actual456"

    # #13: Local screenshot write error preserves generated op_id for recovery!
    monkeypatch.setattr(
        c_test,
        "_request_json",
        lambda *_a, **kw: {
            "ok": True,
            "op": "screenshot",
            "op_id": kw["op_id"],
            "outcome": "completed",
            "png_b64": _make_valid_png_b64(),
        },
    )
    monkeypatch.setattr(
        "simbox.fabric.drivers.remote_mesh.atomic_write_bytes",
        lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("read-only dir")),
    )
    drv = RemoteMeshDriver(
        c_test,
        node_id="w-1",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
    )
    with pytest.raises(MeshOperationError) as write_err:
        drv.screenshot("duo", tmp_path / "out.png")
    assert write_err.value.code == "local_write_failed"
    assert write_err.value.outcome == "completed"
    assert write_err.value.op_id is not None and write_err.value.op_id.startswith("op-")


def test_astra_recheck_10_findings_all_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deterministic regressions for all 10 findings from the focused Astra High recheck."""
    import http.client

    from simbox.fabric.mesh_protocol import MAX_MESH_REQUEST_BYTES, MAX_TIMING_MS

    monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)

    # 1. Lost completion ack survives eviction of BOTH ops and tombstones across broker restart,
    #    and clears cleanly once the worker advances to action='lease'.
    r_home = tmp_path / "receipt-broker"
    b_rec = MeshBroker(r_home)
    d_a = _PhysicalFakeDriver(node_id="node-receipt-a")
    d_b = _PhysicalFakeDriver(node_id="node-receipt-b")
    w_a = _pair_and_establish(b_rec, d_a)
    w_b = _pair_and_establish(b_rec, d_b)
    with ThreadPoolExecutor(max_workers=2) as pool:
        op_lost_ack = generate_op_id()
        fut_a = pool.submit(
            b_rec.submit_job,
            {
                "node_id": "node-receipt-a",
                "op": "boot_device",
                "op_id": op_lost_ack,
                "params": {"device_name": "duo-a"},
                "timeout_seconds": 5.0,
            },
        )
        leased_a = b_rec.poll(
            w_a["key"],
            {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "action": "lease",
                "session_id": w_a["session_id"],
                "lease_generation": w_a["lease_generation"],
            },
        )
        assert leased_a is not None and leased_a["op_id"] == op_lost_ack
        comp_payload_a = _complete_msg(
            w_a,
            leased_a,
            MeshJobResult(ok=True, op="boot_device", outcome="completed", detail="booted"),
        )
        first_ack = b_rec.poll(w_a["key"], comp_payload_a)
        assert first_ack is not None and first_ack["ack"]["accepted"] is True
        assert fut_a.result()["ok"] is True

    # Evict op_lost_ack from BOTH _ops and _tombstones via heavy traffic on node-receipt-b!
    monkeypatch.setattr(mesh_mod, "MAX_BROKER_OPS", 4)
    monkeypatch.setattr(mesh_mod, "MAX_OP_TOMBSTONES", 4)
    with ThreadPoolExecutor(max_workers=2) as pool:
        for idx in range(12):
            oid = generate_op_id()
            fb = pool.submit(
                b_rec.submit_job,
                {
                    "node_id": "node-receipt-b",
                    "op": "probe",
                    "op_id": oid,
                    "params": {},
                    "timeout_seconds": 5.0,
                },
            )
            lb = b_rec.poll(
                w_b["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": w_b["session_id"],
                    "lease_generation": w_b["lease_generation"],
                },
            )
            assert lb is not None and lb["op_id"] == oid
            b_rec.poll(
                w_b["key"],
                _complete_msg(
                    w_b,
                    lb,
                    MeshJobResult(ok=True, op="probe", outcome="completed", detail=f"ok-{idx}"),
                ),
            )
            assert fb.result()["ok"] is True
    assert op_lost_ack not in b_rec._ops and op_lost_ack not in b_rec._tombstones

    # Restart broker and replay lost completion ack -> MUST still succeed via durable receipt!
    b_rec.close()
    b_rec2 = MeshBroker(r_home)
    try:
        dup_ack = b_rec2.poll(w_a["key"], comp_payload_a)
        assert dup_ack is not None
        assert dup_ack["ack"]["accepted"] is True
        assert dup_ack["ack"]["duplicate"] is True
        assert dup_ack["ack"]["op_id"] == op_lost_ack
        # Once worker advances to action='lease', receipt is cleared durably.
        idle = b_rec2.poll(
            w_a["key"],
            {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "action": "lease",
                "session_id": w_a["session_id"],
                "lease_generation": w_a["lease_generation"],
            },
        )
        assert idle == {"ok": True, "action": "lease"}
        assert "node-receipt-a" not in b_rec2._session_receipts
    finally:
        b_rec2.close()
    monkeypatch.undo()
    monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)

    # 2. After 35 takeovers (beyond 32-entry retired_sessions) + restart, delayed establish for
    #    original session WITHOUT expected_generation STILL fails 409 stale_lease, while
    #    idempotent retry of current session with its prior expected_generation succeeds!
    t_home = tmp_path / "takeover-broker"
    b_tk = MeshBroker(t_home)
    d_tk = _PhysicalFakeDriver(node_id="node-tk")
    w_tk = _pair_and_establish(b_tk, d_tk, session_id="sess-orig-0")
    cur_gen = w_tk["lease_generation"]
    last_prev_gen = cur_gen
    last_sess = "sess-orig-0"
    for idx in range(1, 36):
        next_sess = f"sess-tk-{idx}"
        resp = b_tk.poll(
            w_tk["key"],
            {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "action": "establish",
                "session_id": next_sess,
                "expected_generation": cur_gen,
            },
        )
        assert resp is not None
        last_prev_gen = cur_gen
        cur_gen = resp["lease_generation"]
        last_sess = next_sess
    b_tk.close()
    b_tk2 = MeshBroker(t_home)
    try:
        # Delayed establish retry from sess-orig-0 (long evicted from retired_sessions) fails 409!
        with pytest.raises(MeshOperationError) as old_est:
            b_tk2.poll(
                w_tk["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": "sess-orig-0",
                },
            )
        assert old_est.value.http_status == 409
        assert old_est.value.code == "stale_lease"
        assert b_tk2.list_nodes()[0]["lease_generation"] == cur_gen

        # Idempotent retry of the CURRENT session using its pre-takeover expected_generation works!
        idem = b_tk2.poll(
            w_tk["key"],
            {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "action": "establish",
                "session_id": last_sess,
                "expected_generation": last_prev_gen,
            },
        )
        assert idem is not None and idem["lease_generation"] == cur_gen
    finally:
        b_tk2.close()

    # 3. Closed broker refuses revoke_node() and cannot reacquire lock or overwrite newer state!
    c_home = tmp_path / "closed-broker"
    old_b = MeshBroker(c_home)
    d_old = _PhysicalFakeDriver(node_id="old-node")
    _pair_and_establish(old_b, d_old)
    old_b.close()
    new_b = MeshBroker(c_home)
    d_new = _PhysicalFakeDriver(node_id="new-node")
    _pair_and_establish(new_b, d_new)
    new_b.close()
    with pytest.raises(MeshOperationError) as closed_rev:
        old_b.revoke_node("old-node")
    assert closed_rev.value.http_status == 503
    assert closed_rev.value.code == "broker_restarting"
    verify_b = MeshBroker(c_home)
    try:
        assert sorted(n["node_id"] for n in verify_b.list_nodes()) == ["new-node", "old-node"]
    finally:
        verify_b.close()

    # 4. Rejected 429 waiter MUST NOT extend queued op's queue_deadline_mono!
    w_home = tmp_path / "waiter-cap"
    b_wc = MeshBroker(w_home)
    d_wc = _PhysicalFakeDriver(node_id="node-wc")
    _pair_and_establish(b_wc, d_wc)
    try:
        oid_wc = generate_op_id()
        with ThreadPoolExecutor(max_workers=1) as pool:
            f_wc = pool.submit(
                b_wc.submit_job,
                {
                    "node_id": "node-wc",
                    "op": "boot_device",
                    "op_id": oid_wc,
                    "params": {"device_name": "duo"},
                    "timeout_seconds": 1.0,
                },
            )
            deadline = time.monotonic() + 2.0
            while oid_wc not in b_wc._ops and time.monotonic() < deadline:
                time.sleep(0.01)
            orig_q_deadline = b_wc._ops[oid_wc].queue_deadline_mono
            assert orig_q_deadline is not None
            # Saturate waiter capacity so next retry is rejected with 429.
            saved_waiters = b_wc._active_waiters
            b_wc._active_waiters = mesh_mod.MAX_CONCURRENT_MESH_WAITERS
            try:
                with pytest.raises(MeshOperationError) as cap_err:
                    b_wc.submit_job(
                        {
                            "node_id": "node-wc",
                            "op": "boot_device",
                            "op_id": oid_wc,
                            "params": {"device_name": "duo"},
                            "timeout_seconds": 60.0,
                        }
                    )
                assert cap_err.value.http_status == 429
                assert b_wc._ops[oid_wc].queue_deadline_mono == orig_q_deadline
            finally:
                b_wc._active_waiters = saved_waiters
            with pytest.raises(MeshOperationError):
                f_wc.result()
    finally:
        b_wc.close()

    # 5. Worker execution exceeding 24h (> MAX_TIMING_MS) stores exec_ms=None, survives reload,
    #    and broker accepts completion cleanly without 400 invalid_completion!
    w25_paths = SimboxPaths(home=tmp_path / "w25")
    j25 = WorkerOpJournal(w25_paths, origin="http://127.0.0.1:8080", node_id="node-25h")
    op_25 = generate_op_id()
    b25 = MeshBroker(tmp_path / "b25")
    d25 = _PhysicalFakeDriver(node_id="node-25h")
    w25 = _pair_and_establish(b25, d25)
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            f25 = pool.submit(
                b25.submit_job,
                {
                    "node_id": "node-25h",
                    "op": "boot_device",
                    "op_id": op_25,
                    "params": {"device_name": "duo"},
                    "timeout_seconds": 5.0,
                },
            )
            l25 = b25.poll(
                w25["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": w25["session_id"],
                    "lease_generation": w25["lease_generation"],
                },
            )
            assert l25 is not None
            j25.record_running(
                op_id=op_25,
                job_id=l25["job_id"],
                op="boot_device",
                request_digest=l25["request_digest"],
                session_id=w25["session_id"],
                lease_generation=w25["lease_generation"],
            )
            e25 = j25.record_finished(
                op_25,
                result=MeshJobResult(ok=True, op="boot_device", outcome="completed", detail="ok"),
                exec_ms=MAX_TIMING_MS + 3_600_000.0,  # 25 hours!
            )
            assert e25.exec_ms is None
            j25.close()
            # Re-open journal from disk to confirm persistence & reload preserve exec_ms=None.
            j25 = WorkerOpJournal(w25_paths, origin="http://127.0.0.1:8080", node_id="node-25h")
            reloaded_25 = j25.get(op_25)
            assert reloaded_25 is not None and reloaded_25.exec_ms is None
            payload_25 = worker_mod._build_complete_payload(
                reloaded_25, j25.build_completion_result(reloaded_25)
            )
            assert payload_25["exec_ms"] is None
            ack25 = b25.poll(w25["key"], payload_25)
            assert ack25 is not None and ack25["ack"]["accepted"] is True
            res25 = f25.result()
            assert res25["ok"] is True
            assert res25["timings_ms"]["exec_ms"] is None
            assert res25["timings_ms"]["ack_ms"] is None
    finally:
        j25.close()
        b25.close()

    # 6 & 7. Journal eviction protects newly completed slow screenshot AND failed commit does NOT
    #        unlink previously durable frames!
    f_home = tmp_path / "frame-protect"
    b_fr = MeshBroker(f_home)
    d_fr = _PhysicalFakeDriver(node_id="node-fr")
    w_fr = _pair_and_establish(b_fr, d_fr)
    try:
        # First, complete two screenshots (with MAX_RETAINED_FRAMES=2), then fail a 3rd commit
        # and verify the 1st frame stays intact on disk & frame_stored=True!
        monkeypatch.setattr(mesh_mod, "MAX_RETAINED_FRAMES", 2)
        shot_ids: list[str] = []
        with ThreadPoolExecutor(max_workers=2) as pool:
            for _ in range(2):
                sid = generate_op_id()
                fs = pool.submit(
                    b_fr.submit_job,
                    {
                        "node_id": "node-fr",
                        "op": "screenshot",
                        "op_id": sid,
                        "params": {"device_name": "duo"},
                        "timeout_seconds": 5.0,
                    },
                )
                ls = b_fr.poll(
                    w_fr["key"],
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "lease",
                        "session_id": w_fr["session_id"],
                        "lease_generation": w_fr["lease_generation"],
                    },
                )
                assert ls is not None
                b_fr.poll(
                    w_fr["key"],
                    _complete_msg(
                        w_fr,
                        ls,
                        MeshJobResult(
                            ok=True,
                            op="screenshot",
                            outcome="completed",
                            detail="ok",
                            png_b64=_make_valid_png_b64(),
                        ),
                    ),
                )
                assert fs.result()["ok"] is True
                shot_ids.append(sid)

            # Dispatch 3rd screenshot and fail _persist_json_strict during completion!
            sid3 = generate_op_id()
            f3 = pool.submit(
                b_fr.submit_job,
                {
                    "node_id": "node-fr",
                    "op": "screenshot",
                    "op_id": sid3,
                    "params": {"device_name": "duo"},
                    "timeout_seconds": 2.0,
                },
            )
            l3 = b_fr.poll(
                w_fr["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": w_fr["session_id"],
                    "lease_generation": w_fr["lease_generation"],
                },
            )
            assert l3 is not None
            orig_persist = mesh_mod._persist_json_strict
            monkeypatch.setattr(
                mesh_mod,
                "_persist_json_strict",
                lambda *_a, **_kw: (_ for _ in ()).throw(
                    MeshOperationError("disk full", code="journal_unavailable", http_status=507)
                ),
            )
            with pytest.raises(MeshOperationError) as disk_err:
                b_fr.poll(
                    w_fr["key"],
                    _complete_msg(
                        w_fr,
                        l3,
                        MeshJobResult(
                            ok=True,
                            op="screenshot",
                            outcome="completed",
                            detail="ok",
                            png_b64=_make_valid_png_b64(),
                        ),
                    ),
                )
            assert disk_err.value.http_status == 507
            monkeypatch.setattr(mesh_mod, "_persist_json_strict", orig_persist)
            # #7: Previously durable shot_ids[0] frame MUST still exist and be retrievable!
            assert b_fr._ops[shot_ids[0]].frame_stored is True
            assert b_fr._frame_path(shot_ids[0]).is_file()
            assert not b_fr._frame_path(sid3).exists()
            # Now commit sid3 under tight byte budget while giving sid3 the lowest created_seq (#6).
            b_fr._ops[sid3].created_seq = 0
            cur_size = len(b_fr.ops_path.read_bytes())
            monkeypatch.setattr(mesh_mod, "MAX_OPS_JOURNAL_BYTES", cur_size + 256)
            ack3 = b_fr.poll(
                w_fr["key"],
                _complete_msg(
                    w_fr,
                    l3,
                    MeshJobResult(
                        ok=True,
                        op="screenshot",
                        outcome="completed",
                        detail="ok",
                        png_b64=_make_valid_png_b64(),
                    ),
                ),
            )
            assert ack3 is not None and ack3["ack"]["accepted"] is True
            res3 = f3.result()
            assert res3["ok"] is True and res3.get("png_b64") is not None
            assert sid3 in b_fr._ops and b_fr._ops[sid3].frame_stored is True
            assert b_fr._frame_path(sid3).is_file()
    finally:
        b_fr.close()
    monkeypatch.undo()

    # 8. Complete 128 KiB request cap enforced on MeshJobRequest envelope AND /api/mesh/jobs!
    #    131,000-byte params fits alone (< 131,072), but full JSON envelope exceeds 131,072!
    with pytest.raises(MeshOperationError) as env_big:
        MeshJobRequest(
            node_id="w-1",
            op="launch_app",
            params={
                "device_name": "duo",
                "bundle_id": "com.example.app",
                "args": ["a" * 10_000 for _ in range(13)] + ["b" * 950],
            },
        )
    assert env_big.value.http_status == 413

    # HTTP server rejects > MAX_MESH_REQUEST_BYTES on /api/mesh/jobs with HTTP 413 before parsing!
    srv_home = tmp_path / "srv-128k"
    token_srv = "tok-128k-limit-check"
    srv = create_deploy_server(
        SimboxPaths(home=srv_home), DeployConfig(host="127.0.0.1", port=0, auth_token=token_srv)
    )[0]
    srv_t = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_t.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", int(srv.server_address[1]), timeout=5.0)
        try:
            oversized = b'{"x":"' + (b"a" * MAX_MESH_REQUEST_BYTES) + b'"}'
            conn.request(
                "POST",
                "/api/mesh/jobs",
                body=oversized,
                headers={
                    "Authorization": f"Bearer {token_srv}",
                    "Content-Type": "application/json",
                    "X-Simbox-Request": "1",
                    "Origin": f"http://127.0.0.1:{int(srv.server_address[1])}",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            body_413 = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 413
            assert body_413["code"] == "payload_too_large"
        finally:
            conn.close()
    finally:
        srv.signal_tunnels_shutdown()
        srv.shutdown()
        srv.server_close()
        srv_t.join(timeout=5)

    # 9. RemoteMeshClient rejects missing op_id ({"ok": True}) and malformed non-bool ok with
    #    mismatched op_id, always preserving original op_id!
    c9 = RemoteMeshClient("http://127.0.0.1:8080", "tok-1")
    for bad_resp in (
        {"ok": True},
        {"ok": True, "op": "boot_device"},
        {"ok": "yes", "op": "boot_device", "op_id": "op-wrong00001"},
        {"ok": "yes", "op": "boot_device", "op_id": "op-expected99"},
    ):
        monkeypatch.setattr(c9, "_request_json", lambda *_a, _r=bad_resp, **_kw: _r)
        with pytest.raises(MeshOperationError) as bad_id_err:
            c9.submit_job(
                MeshJobRequest(
                    node_id="w-1",
                    op="boot_device",
                    op_id="op-expected99",
                    params={"device_name": "duo"},
                )
            )
        assert bad_id_err.value.code == "invalid_response"
        assert bad_id_err.value.op_id == "op-expected99"

    # 10. HTTP 413 compaction fails closed for read ops (list_devices, probe, screenshot) while
    #     keeping ok=True for completed mutations (launch_app, boot_device)!
    for read_op in ("list_devices", "probe", "screenshot"):
        read_entry = worker_mod._WorkerOpEntry(
            op_id=generate_op_id(),
            job_id="a" * 32,
            op=read_op,
            request_digest="b" * 64,
            session_id="sess-413-read",
            lease_generation=1,
            state="completed",
            acked=False,
            seq=1,
            result_ok=True,
            outcome="completed",
            data={"devices": [{"name": "x"}]},
        )
        compacted_read = worker_mod._compact_413_result(read_entry)
        assert compacted_read.ok is False
        assert compacted_read.outcome == "failed"
        assert compacted_read.error_type == "MeshUploadRejected"
    for mut_op in ("launch_app", "boot_device"):
        mut_entry = worker_mod._WorkerOpEntry(
            op_id=generate_op_id(),
            job_id="c" * 32,
            op=mut_op,
            request_digest="d" * 64,
            session_id="sess-413-mut",
            lease_generation=1,
            state="completed",
            acked=False,
            seq=2,
            result_ok=True,
            outcome="completed",
            data={"lifecycle_transition": "started"},
        )
        compacted_mut = worker_mod._compact_413_result(mut_entry)
        assert compacted_mut.ok is True
        assert compacted_mut.outcome == "completed"
        assert compacted_mut.data["result_data_truncated"] is True

    # Follow-up 5 edge-case regressions:
    # (a) Client retry of evicted op_id recovers via durable receipt (never shadows receipt).
    r_sh = MeshBroker(tmp_path / "receipt-shadow")
    d_sh = _PhysicalFakeDriver(node_id="n-sh")
    w_sh = _pair_and_establish(r_sh, d_sh)
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            oid_sh = generate_op_id()
            f_sh = pool.submit(
                r_sh.submit_job,
                {
                    "node_id": "n-sh",
                    "op": "boot_device",
                    "op_id": oid_sh,
                    "params": {"device_name": "duo"},
                    "timeout_seconds": 5.0,
                },
            )
            l_sh = r_sh.poll(
                w_sh["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": w_sh["session_id"],
                    "lease_generation": w_sh["lease_generation"],
                },
            )
            assert l_sh is not None
            comp_sh = _complete_msg(
                w_sh,
                l_sh,
                MeshJobResult(ok=True, op="boot_device", outcome="completed", detail="ok"),
            )
            assert r_sh.poll(w_sh["key"], comp_sh) is not None
            assert f_sh.result()["ok"] is True
        # Evict from both _ops and _tombstones, then verify client retry AND worker ack retry!
        r_sh._ops.clear()
        r_sh._tombstones.clear()
        recovered_client = r_sh.submit_job(
            {
                "node_id": "n-sh",
                "op": "boot_device",
                "op_id": oid_sh,
                "params": {"device_name": "duo"},
                "timeout_seconds": 5.0,
            }
        )
        assert recovered_client["ok"] is True and recovered_client["op_id"] == oid_sh
        dup_worker_ack = r_sh.poll(w_sh["key"], comp_sh)
        assert dup_worker_ack is not None and dup_worker_ack["ack"]["accepted"] is True
    finally:
        r_sh.close()

    # (b) Worker crash after broker commits takeover BEFORE worker persists returned generation:
    #     pending_session_id in WorkerOpJournal lets restart recover idempotently!
    wal_broker = MeshBroker(tmp_path / "wal-broker")
    wal_paths = SimboxPaths(home=tmp_path / "wal-worker")
    d_wal = _PhysicalFakeDriver(node_id="n-wal")
    w_wal = _pair_and_establish(wal_broker, d_wal, session_id="sess-wal-0")
    try:
        # Simulate worker 1 having previously established at gen 1.
        jw = WorkerOpJournal(
            wal_paths,
            origin="http://127.0.0.1:8080",
            node_id="n-wal",
            enrollment_id=w_wal["enrollment_id"],
        )
        jw.record_established(w_wal["lease_generation"])
        jw.close()

        # Worker 2 starts, persists pending_session_id, broker commits takeover (gen 1 -> 2),
        # then network/process crashes BEFORE serve_mesh_worker receives the response!
        crashed_once = False

        def _broker_crash_after_establish(
            _origin: str, _route: str, token: str, payload: dict[str, Any], **_kw: Any
        ) -> dict[str, Any]:
            nonlocal crashed_once
            resp = wal_broker.poll(token, payload)
            assert resp is not None
            if payload.get("action") == "establish" and not crashed_once:
                crashed_once = True
                raise KeyboardInterrupt("simulated crash before persisting generation")
            return resp

        monkeypatch.setattr(worker_mod, "mesh_exchange", _broker_crash_after_establish)
        with pytest.raises(KeyboardInterrupt):
            serve_mesh_worker(
                wal_paths,
                origin="http://127.0.0.1:8080",
                key=w_wal["key"],
                node_id="n-wal",
                driver=d_wal,
                initial_manifest=d_wal.probe_capabilities(),
                enrollment_id=w_wal["enrollment_id"],
                once=True,
            )
        assert wal_broker.list_nodes()[0]["lease_generation"] == 2

        # Restart worker WITHOUT explicit session_id -> reuses pending_session_id & recovers!
        stop_wal = threading.Event()

        def _broker_recover_then_stop(
            _origin: str, _route: str, token: str, payload: dict[str, Any], **_kw: Any
        ) -> dict[str, Any]:
            resp = wal_broker.poll(token, payload)
            assert resp is not None
            if payload.get("action") == "establish":
                stop_wal.set()
            return resp

        monkeypatch.setattr(worker_mod, "mesh_exchange", _broker_recover_then_stop)
        serve_mesh_worker(
            wal_paths,
            origin="http://127.0.0.1:8080",
            key=w_wal["key"],
            node_id="n-wal",
            driver=d_wal,
            initial_manifest=d_wal.probe_capabilities(),
            enrollment_id=w_wal["enrollment_id"],
            stop_event=stop_wal,
        )
        assert wal_broker.list_nodes()[0]["lease_generation"] == 2
        jw2 = WorkerOpJournal(
            wal_paths,
            origin="http://127.0.0.1:8080",
            node_id="n-wal",
            enrollment_id=w_wal["enrollment_id"],
        )
        try:
            assert jw2.last_lease_generation == 2
            assert jw2.pending_session_id is None
        finally:
            jw2.close()
    finally:
        wal_broker.close()
    monkeypatch.undo()

    # (c) Numeric exec_ms > 24h in validate_worker_completion_payload becomes None (not 400).
    comp_over_24h = validate_worker_completion_payload(
        {
            "op_id": generate_op_id(),
            "job_id": "e" * 32,
            "op": "boot_device",
            "request_digest": "f" * 64,
            "exec_ms": MAX_TIMING_MS + 10_000.0,
            "result": {"ok": True, "op": "boot_device", "outcome": "completed", "detail": "ok"},
        }
    )
    assert comp_over_24h.exec_ms is None

    # (d) Post-replace directory fsync failure keeps ops.json and newly referenced PNG intact!
    fs_home = tmp_path / "post-replace-fsync"
    b_fs = MeshBroker(fs_home)
    d_fs = _PhysicalFakeDriver(node_id="n-fs")
    w_fs = _pair_and_establish(b_fs, d_fs)
    try:
        oid_fs = generate_op_id()
        with ThreadPoolExecutor(max_workers=1) as pool:
            f_fs = pool.submit(
                b_fs.submit_job,
                {
                    "node_id": "n-fs",
                    "op": "screenshot",
                    "op_id": oid_fs,
                    "params": {"device_name": "duo"},
                    "timeout_seconds": 3.0,
                },
            )
            l_fs = b_fs.poll(
                w_fs["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": w_fs["session_id"],
                    "lease_generation": w_fs["lease_generation"],
                },
            )
            assert l_fs is not None
            orig_fsync = mesh_mod._fsync_dir_strict
            # Allow frame dir fsync, fail only the ops.json parent dir fsync AFTER os.replace!
            monkeypatch.setattr(
                mesh_mod,
                "_fsync_dir_strict",
                lambda d: (
                    orig_fsync(d)
                    if d == b_fs.frames_dir
                    else (_ for _ in ()).throw(OSError("fsync EIO"))
                ),
            )
            with pytest.raises(MeshOperationError) as fs_err:
                b_fs.poll(
                    w_fs["key"],
                    _complete_msg(
                        w_fs,
                        l_fs,
                        MeshJobResult(
                            ok=True,
                            op="screenshot",
                            outcome="completed",
                            detail="ok",
                            png_b64=_make_valid_png_b64(),
                        ),
                    ),
                )
            assert fs_err.value.http_status == 507
            # Neither a waiting submitter nor a retry can acknowledge an unsynced result.
            retry = {
                "node_id": "n-fs",
                "op": "screenshot",
                "op_id": oid_fs,
                "params": {"device_name": "duo"},
                "timeout_seconds": 3.0,
            }
            with pytest.raises(MeshOperationError) as waiting:
                f_fs.result(timeout=5)
            assert waiting.value.http_status == 507
            with pytest.raises(MeshOperationError) as cached:
                b_fs.submit_job(retry)
            assert cached.value.http_status == 507
            assert b_fs._frame_path(oid_fs).is_file()
            monkeypatch.setattr(mesh_mod, "_fsync_dir_strict", orig_fsync)
            res_fs = b_fs.submit_job(retry)
            assert res_fs["ok"] is True and res_fs.get("png_b64") is not None
            assert not b_fs._ops_dir_fsync_needed
        b_fs.close()
        b_fs2 = MeshBroker(fs_home)
        try:
            rec_fs = b_fs2.submit_job(
                {
                    "node_id": "n-fs",
                    "op": "screenshot",
                    "op_id": oid_fs,
                    "params": {"device_name": "duo"},
                    "timeout_seconds": 3.0,
                }
            )
            assert rec_fs["ok"] is True and rec_fs.get("png_b64") is not None
        finally:
            b_fs2.close()
    finally:
        b_fs.close()

    # (e) Non-2xx error response carrying a foreign op_id MUST NOT overwrite caller's op_id!
    c_err = RemoteMeshClient("http://127.0.0.1:8080", "tok-1")

    class _BadErrConn:
        def request(self, *_a: Any, **_kw: Any) -> None:
            pass

        def getresponse(self) -> Any:
            import io

            payload = json.dumps(
                {
                    "ok": False,
                    "code": "node_busy",
                    "op_id": "op-foreign9999",
                    "outcome": "failed",
                    "error": "busy",
                }
            ).encode("utf-8")

            class _R:
                def __init__(self) -> None:
                    self.status = 429
                    self.headers = {"Content-Length": str(len(payload))}
                    self.chunked = False
                    self.length = len(payload)
                    self._b = io.BytesIO(payload)

                def read(self, amt: int = -1) -> bytes:
                    return self._b.read(amt)

            return _R()

        def close(self) -> None:
            pass

    monkeypatch.setattr(c_err, "_open_connection", lambda _t: _BadErrConn())
    with pytest.raises(MeshOperationError) as foreign_err:
        c_err.submit_job(
            MeshJobRequest(
                node_id="w-1",
                op="boot_device",
                op_id="op-caller7777",
                params={"device_name": "duo"},
            )
        )
    assert foreign_err.value.http_status == 429
    assert foreign_err.value.op_id == "op-caller7777"
    assert foreign_err.value.outcome is None


def test_coderabbit_post_replace_fsync_and_active_lease_takeover_fencing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regressions for CodeRabbit Threads 2, 3, 4, and 8 on PR #61."""
    monkeypatch.setattr(mesh_mod, "MESH_POLL_SECONDS", 0.05)

    # Thread 2: pair() post-replace dir fsync failure stays recoverable (pre-replace keeps code).
    p_home = tmp_path / "pair-fsync"
    b_p = MeshBroker(p_home)
    d_p = _PhysicalFakeDriver(node_id="n-pair-fs")
    try:
        inv_pre = b_p.issue_join_code(node_id="n-pair-pre")
        orig_atomic = mesh_mod.atomic_write_bytes
        monkeypatch.setattr(
            mesh_mod,
            "atomic_write_bytes",
            lambda *_a, **_kw: (_ for _ in ()).throw(OSError("ENOSPC before replace")),
        )
        with pytest.raises(MeshOperationError) as pre_err:
            b_p.pair(
                inv_pre["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "manifest": _PhysicalFakeDriver(node_id="n-pair-pre")
                    .probe_capabilities()
                    .to_dict(),
                },
            )
        assert pre_err.value.http_status == 507
        monkeypatch.setattr(mesh_mod, "atomic_write_bytes", orig_atomic)
        # Pre-replace failure left code usable and node unenrolled!
        assert b_p.list_nodes() == []
        ok_pre = b_p.pair(
            inv_pre["code"],
            {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "manifest": _PhysicalFakeDriver(node_id="n-pair-pre")
                .probe_capabilities()
                .to_dict(),
            },
        )
        assert ok_pre is not None and ok_pre["node_id"] == "n-pair-pre"

        # Now fail ONLY dir fsync AFTER nodes.json replacement!
        inv_post = b_p.issue_join_code(node_id="n-pair-fs")
        orig_fsync = mesh_mod._fsync_dir_strict
        monkeypatch.setattr(
            mesh_mod,
            "_fsync_dir_strict",
            lambda _d: (_ for _ in ()).throw(OSError("dir fsync EIO")),
        )
        with pytest.raises(MeshOperationError) as post_err:
            b_p.pair(
                inv_post["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "manifest": d_p.probe_capabilities().to_dict(),
                },
            )
        assert post_err.value.http_status == 507
        monkeypatch.setattr(mesh_mod, "_fsync_dir_strict", orig_fsync)
        # Retry with the same code recovers the exact committed enrollment + key ONCE!
        # Also verify unsupported protocol_version and mismatched node_id fail closed!
        with pytest.raises(MeshOperationError) as conflict_node_err:
            b_p.pair(
                inv_post["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "node_id": "other-node-id",
                    "manifest": d_p.probe_capabilities().to_dict(),
                },
            )
        assert conflict_node_err.value.http_status == 409
        assert conflict_node_err.value.code == "pair_attempt_conflict"
        with pytest.raises(FabricError):
            b_p.pair(
                inv_post["code"],
                {
                    "protocol_version": 999,
                    "manifest": d_p.probe_capabilities().to_dict(),
                },
            )
        rec_pair = b_p.pair(
            inv_post["code"],
            {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "manifest": d_p.probe_capabilities().to_dict(),
            },
        )
        assert rec_pair is not None and rec_pair["node_id"] == "n-pair-fs"
        assert b_p.authenticate_worker(rec_pair["key"]) == "n-pair-fs"
        # After returning the un-nonced key once, code is strictly spent!
        assert (
            b_p.pair(
                inv_post["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "manifest": d_p.probe_capabilities().to_dict(),
                },
            )
            is None
        )
    finally:
        b_p.close()

    # Thread 3: revoke_node() post-replace dir fsync failure STILL fences revoked key in memory!
    r_home = tmp_path / "revoke-fsync"
    b_r = MeshBroker(r_home)
    d_r = _PhysicalFakeDriver(node_id="n-rev-fs")
    w_r = _pair_and_establish(b_r, d_r)
    try:
        orig_fsync = mesh_mod._fsync_dir_strict
        monkeypatch.setattr(
            mesh_mod,
            "_fsync_dir_strict",
            lambda _d: (_ for _ in ()).throw(OSError("dir fsync EIO")),
        )
        with pytest.raises(MeshOperationError) as rev_err:
            b_r.revoke_node("n-rev-fs")
        assert rev_err.value.http_status == 507
        monkeypatch.setattr(mesh_mod, "_fsync_dir_strict", orig_fsync)
        # Key MUST ALREADY be fenced in memory!
        assert b_r.authenticate_worker(w_r["key"]) is None
        assert b_r.list_nodes() == []
        # Retrying revoke_node() while fsync is still failing MUST raise 507 (not return False!),
        # and once fsync succeeds it returns True, then a subsequent call returns False.
        monkeypatch.setattr(
            mesh_mod,
            "_fsync_dir_strict",
            lambda _d: (_ for _ in ()).throw(OSError("dir fsync EIO 2")),
        )
        with pytest.raises(MeshOperationError) as rev_err2:
            b_r.revoke_node("n-rev-fs")
        assert rev_err2.value.http_status == 507
        monkeypatch.setattr(mesh_mod, "_fsync_dir_strict", orig_fsync)
        assert b_r.revoke_node("n-rev-fs") is True
        assert b_r.revoke_node("n-rev-fs") is False
    finally:
        b_r.close()

    # Thread 4: Takeover post-replace dir fsync failure followed by same-session establish retry
    #           reconciles gen-1 dispatched op to uncertain!
    t4_home = tmp_path / "takeover-fsync"
    b_t4 = MeshBroker(t4_home)
    d_t4 = _PhysicalFakeDriver(node_id="n-tk-fs")
    w_t4 = _pair_and_establish(b_t4, d_t4, session_id="sess-t4-gen1")
    try:
        oid_t4 = generate_op_id()
        with ThreadPoolExecutor(max_workers=1) as pool:
            f_t4 = pool.submit(
                b_t4.submit_job,
                {
                    "node_id": "n-tk-fs",
                    "op": "boot_device",
                    "op_id": oid_t4,
                    "params": {"device_name": "duo"},
                    "timeout_seconds": 3.0,
                },
            )
            l_t4: dict[str, Any] | None = None
            lease_deadline = time.monotonic() + 3.0
            while time.monotonic() < lease_deadline:
                cand = b_t4.poll(
                    w_t4["key"],
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "lease",
                        "session_id": w_t4["session_id"],
                        "lease_generation": w_t4["lease_generation"],
                    },
                )
                if cand is not None and "job" in cand:
                    l_t4 = cand
                    break
            assert l_t4 is not None and l_t4["op_id"] == oid_t4
            # Expire worker 1's lease offline so takeover is eligible, then fail dir fsync.
            b_t4._nodes["n-tk-fs"].last_seen = time.monotonic() - (
                mesh_mod.MESH_OFFLINE_SECONDS + 10.0
            )
            orig_fsync = mesh_mod._fsync_dir_strict
            monkeypatch.setattr(
                mesh_mod,
                "_fsync_dir_strict",
                lambda _d: (_ for _ in ()).throw(OSError("dir fsync EIO")),
            )
            with pytest.raises(MeshOperationError) as tk_err:
                b_t4.poll(
                    w_t4["key"],
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "establish",
                        "session_id": "sess-t4-gen2",
                        "expected_generation": w_t4["lease_generation"],
                    },
                )
            assert tk_err.value.http_status == 507
            # While dir fsync still fails, same-session retry MUST NOT report success yet!
            with pytest.raises(MeshOperationError) as tk_retry_err:
                b_t4.poll(
                    w_t4["key"],
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "establish",
                        "session_id": "sess-t4-gen2",
                        "expected_generation": w_t4["lease_generation"],
                    },
                )
            assert tk_retry_err.value.http_status == 507
            monkeypatch.setattr(mesh_mod, "_fsync_dir_strict", orig_fsync)
            # Same-session establish retry now syncs registry & reconciles stale gen-1 op!
            est_retry = b_t4.poll(
                w_t4["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": "sess-t4-gen2",
                    "expected_generation": w_t4["lease_generation"],
                },
            )
            assert (
                est_retry is not None and est_retry["lease_generation"] > w_t4["lease_generation"]
            )
            res_t4 = f_t4.result()
            assert res_t4["ok"] is False and res_t4["outcome"] == "uncertain"
    finally:
        b_t4.close()

    # Thread 8: Blocking mid-boot driver proves Worker B takeover is rejected (409 lease_active)
    #           while Worker A is online & executing boot_device, preventing stop_device overlap!
    t8_home = tmp_path / "active-lease-fence"
    b_t8 = MeshBroker(t8_home)
    boot_entered = threading.Event()
    release_boot = threading.Event()
    d_t8 = _PhysicalFakeDriver(
        node_id="n-fence",
        on_boot=lambda _dev: (boot_entered.set(), release_boot.wait(5.0)),
    )
    w_t8 = _pair_and_establish(b_t8, d_t8, session_id="sess-worker-A")
    try:
        oid_boot = generate_op_id()
        with ThreadPoolExecutor(max_workers=2) as pool:
            fut_boot = pool.submit(
                b_t8.submit_job,
                {
                    "node_id": "n-fence",
                    "op": "boot_device",
                    "op_id": oid_boot,
                    "params": {"device_name": "duo-1"},
                    "timeout_seconds": 5.0,
                },
            )
            leased_a: dict[str, Any] | None = None
            lease_deadline = time.monotonic() + 3.0
            while time.monotonic() < lease_deadline:
                cand_a = b_t8.poll(
                    w_t8["key"],
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "lease",
                        "session_id": "sess-worker-A",
                        "lease_generation": w_t8["lease_generation"],
                    },
                )
                if cand_a is not None and "job" in cand_a:
                    leased_a = cand_a
                    break
            assert leased_a is not None and leased_a["op_id"] == oid_boot
            # Run Worker A's boot in a background thread so it blocks mid-boot!
            work_dir = tmp_path / "work-t8"
            work_dir.mkdir()
            fut_exec = pool.submit(
                execute_mesh_job,
                d_t8,
                MeshJobRequest.from_dict(leased_a["job"]),
                work_dir=work_dir,
                node_id="n-fence",
                labels=(),
            )
            assert boot_entered.wait(timeout=3.0)

            # Worker B attempts takeover while Worker A is mid-boot and online -> 409 lease_active!
            with pytest.raises(MeshOperationError) as active_err:
                b_t8.poll(
                    w_t8["key"],
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "establish",
                        "session_id": "sess-worker-B",
                        "expected_generation": w_t8["lease_generation"],
                    },
                )
            assert active_err.value.http_status == 409
            assert active_err.value.code == "lease_active"
            assert b_t8.list_nodes()[0]["lease_generation"] == w_t8["lease_generation"]

            # Release Worker A's boot and complete cleanly -> NOW Worker B can take over!
            release_boot.set()
            boot_res = fut_exec.result(timeout=5.0)
            ack_a = b_t8.poll(w_t8["key"], _complete_msg(w_t8, leased_a, boot_res))
            assert ack_a is not None and ack_a["ack"]["accepted"] is True
            assert fut_boot.result()["ok"] is True

            est_b = b_t8.poll(
                w_t8["key"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": "sess-worker-B",
                    "expected_generation": w_t8["lease_generation"],
                },
            )
            assert est_b is not None and est_b["lease_generation"] == w_t8["lease_generation"] + 1
    finally:
        release_boot.set()
        b_t8.close()

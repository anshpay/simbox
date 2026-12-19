"""Live loopback integration and security tests for the control-plane mesh HTTP routes."""

from __future__ import annotations

import base64
import contextlib
import http.client
import json
import os
import secrets
import select
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

import simbox.deploy as deploy_pkg
from simbox._png import parse_and_validate_png_bytes
from simbox.deploy import (
    DeployConfig,
    HostCapabilityReport,
    MeshBroker,
    MeshUploadRejected,
    MeshWorkerConfig,
    MeshWorkerRejected,
    SimboxDeployServer,
    create_deploy_server,
    execute_mesh_job,
    pair_mesh_worker,
    run_mesh_worker,
    select_local_worker_driver,
    serve_mesh_worker,
)
from simbox.deploy.mesh_worker import mesh_exchange, run_handoff_once, worker_credential_path
from simbox.deploy.private_handoff import serve_private_handoff
from simbox.errors import FabricError, HostCheckError
from simbox.fabric.drivers.remote_mesh import (
    RemoteMeshClient,
    RemoteMeshDriver,
    collect_remote_mesh_manifests,
)
from simbox.fabric.handoff import HandoffGrant, request_digest, synthetic_seed
from simbox.fabric.mesh_protocol import (
    MAX_MESH_BODY_BYTES,
    MAX_PENDING_JOBS_PER_NODE,
    MESH_PROTOCOL_VERSION,
    MeshJobRequest,
    MeshOperationError,
)
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    PolicyConfig,
    RouteRequirements,
    StepKind,
)
from simbox.fabric.protocol import merge_labels, utc_now_iso
from simbox.fabric.router import PolicyRouter
from simbox.fabric.simstate import create_simstate, load_simstate
from simbox.paths import SimboxPaths

NODE = shutil.which("node")


def _make_fake_caps(mode: str = "native") -> HostCapabilityReport:
    return HostCapabilityReport(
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
        data_dir="/tmp/simbox-test",
        mode=mode,
        mode_reason="synthetic host-isolated test capability",
        warnings=(),
    )


def _make_valid_png(width: int = 4, height: int = 3) -> bytes:
    """Build a deterministic RFC 2083 valid RGB PNG payload."""

    def _chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_rows = b"".join(b"\x00" + (b"\x20\x90\xe0" * width) for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(raw_rows))
        + _chunk(b"IEND", b"")
    )


class _FakeMacNativeDriver:
    """In-memory fake MacNativeDriver advertising genuine Apple-hardware provenance."""

    def __init__(self, *, png_bytes: bytes | None = None) -> None:
        self.png_bytes = png_bytes if png_bytes is not None else _make_valid_png(4, 3)
        self.devices: dict[str, dict[str, Any]] = {
            "existing-iphone": {
                "name": "existing-iphone",
                "platform": "ios",
                "preset": "iphone-17-pro",
                "state": "Shutdown",
            }
        }
        self.calls: list[tuple[str, dict[str, Any]]] = []

    @property
    def backend(self) -> BackendKind:
        return BackendKind.MAC_NATIVE

    @property
    def provenance(self) -> HardwareProvenance:
        return HardwareProvenance.APPLE_HARDWARE

    def probe_capabilities(
        self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
    ) -> NodeCapabilityManifest:
        self.calls.append(("probe", {"node_id": node_id, "labels": labels}))
        return NodeCapabilityManifest(
            node_id=node_id or "mac-mini-lab",
            backend=self.backend,
            provenance=self.provenance,
            status=NodeStatus.READY,
            host_os="darwin",
            host_arch="arm64",
            cpu_cores=12,
            memory_gb=32.0,
            gpu_available=True,
            gpu_name="Apple M4 Pro",
            kvm_available=False,
            xcode_version="27.2",
            supported_platforms=("ios", "ipados"),
            supported_runtimes=("iOS 27.2 (24B8117)",),
            supported_steps=(
                StepKind.DEV_RUN,
                StepKind.BUILD,
                StepKind.TEST,
                StepKind.XCTEST,
                StepKind.SIGN,
                StepKind.ARCHIVE,
                StepKind.RELEASE,
                StepKind.VERIFY,
                StepKind.BOOT,
            ),
            # Include "local" deliberately to verify mesh strips "local" and enforces "remote".
            labels=merge_labels(("local", "apple-silicon"), labels),
            warnings=(),
            probed_at=utc_now_iso(),
        )

    def list_devices(self) -> list[dict[str, Any]]:
        self.calls.append(("list_devices", {}))
        return [dict(item) for item in self.devices.values()]

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        self.calls.append(("ensure_device", {"spec": spec.to_dict(), "dry_run": dry_run}))
        if not dry_run and spec.name not in self.devices:
            self.devices[spec.name] = {
                "name": spec.name,
                "platform": spec.platform,
                "preset": spec.preset,
                "state": "Shutdown",
            }
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id="mac-mini-lab",
            action="ensure-device",
            device=spec.name,
            detail=f"Ensured device {spec.name}",
            data={"created": True, "dry_run": dry_run},
        )

    def boot_device(
        self, device_name: str, *, preset: str | None = None, dry_run: bool = False
    ) -> DriverActionResult:
        self.calls.append(
            ("boot_device", {"device_name": device_name, "preset": preset, "dry_run": dry_run})
        )
        if not dry_run and device_name in self.devices:
            self.devices[device_name]["state"] = "Booted"
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id="mac-mini-lab",
            action="boot-device",
            device=device_name,
            detail=f"Booted {device_name}",
            data={"state": "Booted", "preset": preset},
        )

    def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
        self.calls.append(("stop_device", {"device_name": device_name, "dry_run": dry_run}))
        if not dry_run and device_name in self.devices:
            self.devices[device_name]["state"] = "Shutdown"
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id="mac-mini-lab",
            action="stop-device",
            device=device_name,
            detail=f"Stopped {device_name}",
            data={"state": "Shutdown"},
        )

    def launch_app(
        self,
        device_name: str,
        bundle_id: str,
        *,
        args: tuple[str, ...] = (),
        timeout: float = 60.0,
    ) -> DriverActionResult:
        self.calls.append(
            (
                "launch_app",
                {
                    "device_name": device_name,
                    "bundle_id": bundle_id,
                    "args": args,
                    "timeout": timeout,
                },
            )
        )
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id="mac-mini-lab",
            action="launch-app",
            device=device_name,
            detail=f"Launched {bundle_id} on {device_name}",
            data={"bundle_id": bundle_id, "args": list(args), "pid": 4242},
        )

    def screenshot(
        self, device_name: str, output_path: Path, *, timeout: float = 30.0
    ) -> DriverActionResult:
        self.calls.append(("screenshot", {"device_name": device_name, "timeout": timeout}))
        output_path.write_bytes(self.png_bytes)
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id="mac-mini-lab",
            action="screenshot",
            device=device_name,
            detail=f"Captured screenshot for {device_name}",
            artifacts=(str(output_path),),
            data={"device": device_name},
        )

    def install_app(
        self, device_name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id="mac-mini-lab",
            action="install-app",
            device=device_name,
            detail=f"Installed {app_path.name}",
        )


@contextlib.contextmanager
def _live_deploy_server(
    tmp_path: Path,
    *,
    auth_token: str | None,
) -> Iterator[tuple[SimboxDeployServer, str]]:
    """Run a real host-isolated SimboxDeployServer on an ephemeral loopback port."""
    control_paths = SimboxPaths(home=tmp_path / "control-plane")
    control_paths.home.mkdir(parents=True, exist_ok=True)
    cfg = DeployConfig(
        host="127.0.0.1",
        port=0,
        auth_token=auth_token,
        allow_unauthenticated=(auth_token is None),
        auto_token=False,
    )
    with patch(
        "simbox.deploy.onboarding.probe_host_capabilities",
        return_value=_make_fake_caps("native"),
    ):
        server, _effective_token, _generated = create_deploy_server(control_paths, cfg)
    port = int(server.server_address[1])
    origin = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, origin
    finally:
        server.shutdown()
        thread.join(timeout=5.0)
        server.server_close()


def _http_json(
    port: int,
    method: str,
    path: str,
    *,
    body: dict[str, Any] | bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    req_headers: dict[str, str] = {"Connection": "close"}
    if headers:
        req_headers.update(headers)
    raw_body: bytes | None = None
    if isinstance(body, bytes):
        raw_body = body
    elif body is not None:
        raw_body = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    try:
        conn.request(method, path, body=raw_body, headers=req_headers)
        with conn.getresponse() as resp:
            payload = resp.read(256 * 1024)
            return resp.status, json.loads(payload.decode("utf-8"))
    finally:
        conn.close()


def test_deploy_package_exports_mesh_symbols() -> None:
    expected = (
        "MeshBroker",
        "MeshUploadRejected",
        "MeshWorkerConfig",
        "MeshWorkerRejected",
        "execute_mesh_job",
        "pair_mesh_worker",
        "run_mesh_worker",
        "select_local_worker_driver",
        "serve_mesh_worker",
    )
    for name in expected:
        assert name in deploy_pkg.__all__
        assert hasattr(deploy_pkg, name)
    assert deploy_pkg.MeshBroker is MeshBroker
    assert deploy_pkg.MeshUploadRejected is MeshUploadRejected
    assert deploy_pkg.MeshWorkerConfig is MeshWorkerConfig
    assert deploy_pkg.MeshWorkerRejected is MeshWorkerRejected
    assert deploy_pkg.execute_mesh_job is execute_mesh_job
    assert deploy_pkg.pair_mesh_worker is pair_mesh_worker
    assert deploy_pkg.run_mesh_worker is run_mesh_worker
    assert deploy_pkg.select_local_worker_driver is select_local_worker_driver
    assert deploy_pkg.serve_mesh_worker is serve_mesh_worker


def test_live_loopback_mesh_end_to_end_lifecycle_and_provenance(tmp_path: Path) -> None:
    """Exercise full operator -> HTTP server -> MeshBroker -> mesh_worker -> driver round-trip."""
    auth_token = secrets.token_urlsafe(32)
    worker_paths = SimboxPaths(home=tmp_path / "mac-worker-home")
    fake_mac_driver = _FakeMacNativeDriver(png_bytes=_make_valid_png(6, 4))

    with _live_deploy_server(tmp_path, auth_token=auth_token) as (server, origin):
        assert server.mesh is not None
        client = RemoteMeshClient(origin, auth_token, timeout=15.0)

        # 1. Operator issues join code pinned to mac-mini-lab with "signing" label.
        issued = client.issue_join_code(node_id="mac-mini-lab", labels=("signing",))
        assert issued["ok"] is True
        assert issued["node_id"] == "mac-mini-lab"
        assert issued["labels"] == ["signing"]
        join_code = issued["code"]
        assert isinstance(join_code, str) and len(join_code) >= 24

        # 2. Worker pairs via pair_mesh_worker and launches serve_mesh_worker in background thread.
        initial_manifest = fake_mac_driver.probe_capabilities(
            node_id="mac-mini-lab", labels=("lab-rack-1",)
        )
        paired = pair_mesh_worker(
            worker_paths,
            origin=origin,
            code=join_code,
            driver=fake_mac_driver,
            manifest=initial_manifest,
            node_id="mac-mini-lab",
            labels=("lab-rack-1",),
        )
        assert paired["node_id"] == "mac-mini-lab"
        assert paired["backend"] == BackendKind.MAC_NATIVE.value
        assert "remote" in paired["labels"]
        assert "signing" in paired["labels"]
        assert "local" not in paired["labels"]

        cred_file = worker_credential_path(worker_paths, "mac-mini-lab")
        assert cred_file.is_file()
        assert stat.S_IMODE(cred_file.stat().st_mode) == 0o600

        stop_event = threading.Event()
        worker_errors: list[BaseException] = []

        def _run_worker_loop() -> None:
            try:
                serve_mesh_worker(
                    worker_paths,
                    origin=origin,
                    key=paired["key"],
                    node_id="mac-mini-lab",
                    driver=fake_mac_driver,
                    initial_manifest=initial_manifest,
                    labels=tuple(paired["labels"]),
                    stop_event=stop_event,
                    heartbeat_refresh_seconds=60.0,
                )
            except BaseException as exc:  # pragma: no cover - asserted below
                worker_errors.append(exc)

        worker_thread = threading.Thread(target=_run_worker_loop, daemon=True)
        worker_thread.start()

        try:
            # 3. Operator lists nodes and collects manifests via RemoteMeshClient.
            nodes = client.list_nodes()
            assert len(nodes) == 1
            record = nodes[0]
            assert record.node_id == "mac-mini-lab"
            assert record.online is True
            assert record.backend is BackendKind.MAC_NATIVE
            assert record.provenance is HardwareProvenance.APPLE_HARDWARE
            assert "remote" in record.labels
            assert "signing" in record.labels
            assert "local" not in record.labels

            remote_manifests = collect_remote_mesh_manifests(client)
            assert len(remote_manifests) == 1
            mac_manifest = remote_manifests[0]
            assert mac_manifest.node_id == "mac-mini-lab"
            assert mac_manifest.status is NodeStatus.READY
            assert mac_manifest.provenance is HardwareProvenance.APPLE_HARDWARE
            assert "remote" in mac_manifest.labels
            assert "signing" in mac_manifest.labels
            assert "local" not in mac_manifest.labels

            # 4. PolicyRouter routes StepKind.SIGN to mac-mini-lab over a local Linux node.
            local_linux = NodeCapabilityManifest(
                node_id="local-linux-x86sim",
                backend=BackendKind.LINUX_X86SIM,
                provenance=HardwareProvenance.LINUX_EMULATED,
                status=NodeStatus.READY,
                host_os="linux",
                host_arch="x86_64",
                cpu_cores=16,
                memory_gb=64.0,
                gpu_available=True,
                supported_platforms=("ios",),
                supported_runtimes=("iOS 27.2 (24B8117)",),
                supported_steps=(StepKind.DEV_RUN, StepKind.BOOT, StepKind.SIGN),
                labels=("local", "linux"),
                probed_at=utc_now_iso(),
            )
            router = PolicyRouter(PolicyConfig())
            decision = router.select_node(
                [local_linux, *remote_manifests],
                RouteRequirements(step=StepKind.SIGN, platform="ios"),
            )
            assert decision.selected_node.node_id == "mac-mini-lab"
            assert decision.selected_node.provenance is HardwareProvenance.APPLE_HARDWARE
            assert decision.selected_node.backend is BackendKind.MAC_NATIVE
            assert decision.provenance.provenance is HardwareProvenance.APPLE_HARDWARE

            # 5. RemoteMeshDriver executes full device lifecycle end-to-end across HTTP mesh.
            remote_driver = RemoteMeshDriver(
                client,
                node_id="mac-mini-lab",
                backend=BackendKind.MAC_NATIVE,
                provenance=HardwareProvenance.APPLE_HARDWARE,
                labels=("signing",),
            )
            devices = remote_driver.list_devices()
            assert [d["name"] for d in devices] == ["existing-iphone"]

            ensure_res = remote_driver.ensure_device(
                DeviceSpec(name="ci-iphone", platform="ios", preset="iphone-17-pro")
            )
            assert ensure_res.ok is True
            assert ensure_res.device == "ci-iphone"
            assert ensure_res.data["created"] is True

            boot_res = remote_driver.boot_device("ci-iphone", preset="iphone-17-pro")
            assert boot_res.ok is True
            assert boot_res.data["state"] == "Booted"

            launch_res = remote_driver.launch_app(
                "ci-iphone",
                "com.example.DemoApp",
                args=("--flag", "1"),
            )
            assert launch_res.ok is True
            assert launch_res.data["args"] == ["--flag", "1"]
            assert launch_res.data["pid"] == 4242

            shot_path = tmp_path / "artifacts" / "remote-shot.png"
            shot_res = remote_driver.screenshot("ci-iphone", shot_path)
            assert shot_res.ok is True
            assert shot_path.is_file()
            written = shot_path.read_bytes()
            assert written == fake_mac_driver.png_bytes
            parsed_png, png_err = parse_and_validate_png_bytes(written)
            assert parsed_png is not None and not png_err
            assert (parsed_png.width, parsed_png.height) == (6, 4)

            stop_res = remote_driver.stop_device("ci-iphone")
            assert stop_res.ok is True
            assert stop_res.data["state"] == "Shutdown"

            recorded_ops = [op for op, _ in fake_mac_driver.calls]
            for expected_op in (
                "list_devices",
                "ensure_device",
                "boot_device",
                "launch_app",
                "screenshot",
                "stop_device",
            ):
                assert expected_op in recorded_ops

            # 6. Operator revokes node -> worker gets HTTP 401 (MeshWorkerRejected) and exits!
            assert client.revoke_node("mac-mini-lab") is True
            worker_thread.join(timeout=5.0)
            assert not worker_thread.is_alive()
            assert len(worker_errors) == 1
            assert isinstance(worker_errors[0], MeshWorkerRejected)

            # Subsequent revoke returns False and submit_job fails cleanly with 404.
            assert client.revoke_node("mac-mini-lab") is False
            with pytest.raises(FabricError, match="HTTP 404"):
                client.submit_job(MeshJobRequest(node_id="mac-mini-lab", op="list_devices"))
        finally:
            stop_event.set()
            worker_thread.join(timeout=5.0)


def test_mesh_auth_boundaries_oversized_413_and_invalid_join_codes(tmp_path: Path) -> None:
    auth_token = secrets.token_urlsafe(32)
    worker_paths = SimboxPaths(home=tmp_path / "worker")
    fake_driver = _FakeMacNativeDriver()

    with _live_deploy_server(tmp_path, auth_token=auth_token) as (server, origin):
        port = server.server_port
        client = RemoteMeshClient(origin, auth_token)

        # Operator endpoints reject unauthenticated and wrong-token requests with 401.
        for method, path, body in (
            ("GET", "/api/mesh/nodes", None),
            ("POST", "/api/mesh/join-code", {}),
            ("POST", "/api/mesh/revoke", {"node_id": "mac-1"}),
            ("POST", "/api/mesh/jobs", {"node_id": "mac-1", "op": "list_devices"}),
        ):
            status, payload = _http_json(port, method, path, body=body)
            assert status == 401 and payload["ok"] is False
            status2, _ = _http_json(
                port,
                method,
                path,
                body=body,
                headers={"Authorization": "Bearer wrong-token-value-123456"},
            )
            assert status2 == 401

        # Worker endpoints reject missing auth, Bearer scheme, and bogus join codes with 401.
        for auth_hdr in ("", f"Bearer {auth_token}", "Mesh invalid-short", "Mesh " + "A" * 32):
            status, payload = _http_json(
                port,
                "POST",
                "/mesh/pair",
                body={"protocol_version": MESH_PROTOCOL_VERSION, "manifest": {}},
                headers={"Authorization": auth_hdr} if auth_hdr else None,
            )
            assert status == 401 and payload["ok"] is False

        # Unauthenticated /mesh/poll with huge Content-Length is rejected with 401 BEFORE body read.
        raw_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            raw_sock.sendall(
                (
                    "POST /mesh/poll HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Authorization: Mesh {'Z' * 43}\r\n"
                    f"Content-Length: {MAX_MESH_BODY_BYTES + 4096}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
            )
            raw_resp = raw_sock.recv(4096)
            assert b"401 Unauthorized" in raw_resp
        finally:
            raw_sock.close()

        # Issue a valid join code and test oversized /mesh/pair -> 413 without consuming code.
        issued = client.issue_join_code(node_id="mac-oversize")
        code = issued["code"]
        raw_pair_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            raw_pair_sock.sendall(
                (
                    "POST /mesh/pair HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Authorization: Mesh {code}\r\n"
                    "Content-Length: 131072\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
            )
            pair_413 = raw_pair_sock.recv(4096)
            assert b"413" in pair_413
        finally:
            raw_pair_sock.close()

        # Code is still valid and pairs once; replaying the same join code returns 401.
        manifest = fake_driver.probe_capabilities(node_id="mac-oversize")
        paired = pair_mesh_worker(
            worker_paths,
            origin=origin,
            code=code,
            driver=fake_driver,
            manifest=manifest,
            node_id="mac-oversize",
        )
        with pytest.raises(MeshWorkerRejected):
            pair_mesh_worker(
                worker_paths,
                origin=origin,
                code=code,
                driver=fake_driver,
                manifest=manifest,
                node_id="mac-oversize",
            )

        # Worker credential cannot call operator endpoints (401).
        st_op, _ = _http_json(
            port,
            "GET",
            "/api/mesh/nodes",
            headers={"Authorization": f"Mesh {paired['key']}"},
        )
        assert st_op == 401

        # Authenticated /mesh/poll exceeding MAX_MESH_BODY_BYTES returns 413 without reading body.
        raw_poll_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
        try:
            raw_poll_sock.sendall(
                (
                    "POST /mesh/poll HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Authorization: Mesh {paired['key']}\r\n"
                    f"Content-Length: {MAX_MESH_BODY_BYTES + 1}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
            )
            poll_413 = raw_poll_sock.recv(4096)
            assert b"413" in poll_413
        finally:
            raw_poll_sock.close()


def test_mesh_auth_disabled_server_fails_closed(tmp_path: Path) -> None:
    with _live_deploy_server(tmp_path, auth_token=None) as (server, _origin):
        assert server.mesh is None
        assert server.relay is None
        with pytest.raises(HostCheckError):
            server.enable_browser_handoff(tmp_path / "s", {})
        assert _http_json(server.server_port, "POST", "/api/mesh/handoff")[0] == 404
        port = server.server_port

        status, body = _http_json(port, "GET", "/api/mesh/nodes")
        assert status == 200
        assert body == {"ok": True, "enabled": False, "nodes": []}

        for path, payload in (
            ("/api/mesh/join-code", {}),
            ("/api/mesh/revoke", {"node_id": "mac-1"}),
            ("/api/mesh/jobs", {"node_id": "mac-1", "op": "list_devices"}),
        ):
            st, resp = _http_json(port, "POST", path, body=payload)
            assert st == 400
            assert resp["ok"] is False
            assert "authentication" in resp["error"].lower()

        for path in ("/mesh/pair", "/mesh/poll"):
            st, resp = _http_json(
                port,
                "POST",
                path,
                body={},
                headers={"Authorization": f"Mesh {'A' * 43}"},
            )
            assert st == 401
            assert resp["ok"] is False


def test_mesh_operator_error_status_mapping_and_validation(tmp_path: Path) -> None:
    auth_token = secrets.token_urlsafe(32)
    worker_paths = SimboxPaths(home=tmp_path / "worker")
    fake_driver = _FakeMacNativeDriver()

    with _live_deploy_server(tmp_path, auth_token=auth_token) as (server, origin):
        port = server.server_port
        hdrs = {
            "Authorization": f"Bearer {auth_token}",
            "X-Simbox-Request": "1",
            "Origin": origin,
        }

        # Input validation errors -> 400 with structured FabricError payload.
        for bad_body in (
            {"node_id": 123},
            {"labels": "not-a-list"},
            {"ttl_seconds": True},
            {"ttl_seconds": 5},
        ):
            st, data = _http_json(port, "POST", "/api/mesh/join-code", body=bad_body, headers=hdrs)
            assert st == 400
            assert data["ok"] is False and data["type"] == "FabricError"

        st_rev, data_rev = _http_json(port, "POST", "/api/mesh/revoke", body={}, headers=hdrs)
        assert st_rev == 400 and data_rev["type"] == "FabricError"

        # Unknown node (even if node_id contains "busy") -> 404 with machine-readable code.
        st_404, data_404 = _http_json(
            port,
            "POST",
            "/api/mesh/jobs",
            body={"node_id": "busy-mac", "op": "list_devices"},
            headers=hdrs,
        )
        assert st_404 == 404 and data_404["code"] == "node_not_enrolled"

        # Enroll node and establish a worker session.
        client = RemoteMeshClient(origin, auth_token)
        code = client.issue_join_code(node_id="mac-status")["code"]
        paired_rec = pair_mesh_worker(
            worker_paths,
            origin=origin,
            code=code,
            driver=fake_driver,
            manifest=fake_driver.probe_capabilities(node_id="mac-status"),
            node_id="mac-status",
        )
        assert server.mesh is not None
        server.mesh.poll(
            paired_rec["key"],
            {
                "protocol_version": 2,
                "action": "establish",
                "session_id": "sess-status-1",
            },
        )
        st_409, data_409 = _http_json(
            port,
            "POST",
            "/api/mesh/join-code",
            body={"node_id": "mac-status"},
            headers=hdrs,
        )
        assert st_409 == 409 and data_409["code"] == "node_already_enrolled"

        # Timed-out job on an online node with no poller -> 504 with wait_timeout + op_id.
        st_504, data_504 = _http_json(
            port,
            "POST",
            "/api/mesh/jobs",
            body={
                "node_id": "mac-status",
                "op": "list_devices",
                "op_id": "op-status50401",
                "timeout_seconds": 1.0,
            },
            headers=hdrs,
            timeout=5.0,
        )
        assert st_504 == 504
        assert data_504["code"] == "wait_timeout"
        assert data_504["op_id"] == "op-status50401"

        # Reusing same op_id with changed op -> permanent 409 op_id_conflict.
        st_conflict, data_conflict = _http_json(
            port,
            "POST",
            "/api/mesh/jobs",
            body={
                "node_id": "mac-status",
                "op": "probe",
                "op_id": "op-status50401",
            },
            headers=hdrs,
        )
        assert st_conflict == 409
        assert data_conflict["code"] == "op_id_conflict"

        # Busy node (at MAX_PENDING_JOBS_PER_NODE) -> 429 node_busy.
        with patch.object(server.mesh, "_active_jobs_for", return_value=MAX_PENDING_JOBS_PER_NODE):
            st_busy, data_busy = _http_json(
                port,
                "POST",
                "/api/mesh/jobs",
                body={"node_id": "mac-status", "op": "list_devices"},
                headers=hdrs,
            )
            assert st_busy == 429 and data_busy["code"] == "node_busy"

        # Offline node -> 503 node_offline.
        with patch.object(server.mesh, "_is_online", return_value=False):
            st_503, data_503 = _http_json(
                port,
                "POST",
                "/api/mesh/jobs",
                body={"node_id": "mac-status", "op": "list_devices"},
                headers=hdrs,
            )
            assert st_503 == 503 and data_503["code"] == "node_offline"


def test_mesh_shutdown_closes_broker_and_legacy_worker_routes_stay_intact(tmp_path: Path) -> None:
    auth_token = secrets.token_urlsafe(32)
    with _live_deploy_server(tmp_path, auth_token=auth_token) as (server, origin):
        port = server.server_port
        hdrs = {
            "Authorization": f"Bearer {auth_token}",
            "X-Simbox-Request": "1",
            "Origin": origin,
        }

        # Existing /healthz and /worker/* routes continue working identically.
        st_h, body_h = _http_json(port, "GET", "/healthz")
        assert st_h == 200 and body_h["ok"] is True

        st_ws, body_ws = _http_json(port, "GET", "/api/worker/status", headers=hdrs)
        assert st_ws == 200 and body_ws["enabled"] is True and body_ws["paired"] is False

        st_wc, body_wc = _http_json(port, "POST", "/api/worker/code", body={}, headers=hdrs)
        assert st_wc == 200 and isinstance(body_wc["code"], str)

        st_wp, body_wp = _http_json(
            port,
            "POST",
            "/worker/pair",
            body=b"{}",
            headers={"Authorization": f"Worker {body_wc['code']}"},
        )
        assert st_wp == 200 and isinstance(body_wp["key"], str)

        st_wr, body_wr = _http_json(port, "POST", "/api/worker/revoke", body={}, headers=hdrs)
        assert st_wr == 200 and body_wr["ok"] is True

        # Issue a mesh join code, then signal shutdown: mesh broker closes and /mesh/pair -> 503.
        client = RemoteMeshClient(origin, auth_token)
        join_code = client.issue_join_code(node_id="mac-shutdown")["code"]
        server.signal_tunnels_shutdown()
        assert server.mesh is not None
        assert server.mesh._closed is True

        st_pair, body_pair = _http_json(
            port,
            "POST",
            "/mesh/pair",
            body={"protocol_version": MESH_PROTOCOL_VERSION, "manifest": {}},
            headers={"Authorization": f"Mesh {join_code}"},
        )
        assert st_pair == 503 and body_pair == {"ok": False, "error": "Restarting"}
        # Give any background socket cleanup a tiny moment before context teardown.
        time.sleep(0.01)


def test_corrupt_mesh_state_keeps_authenticated_gateway_and_legacy_relay_online(
    tmp_path: Path,
) -> None:
    """Thread 5: corrupt SIMBOX_HOME/mesh/nodes.json degrades only mesh routes to 503."""
    mesh_dir = tmp_path / "control-plane" / "mesh"
    mesh_dir.mkdir(mode=0o700, parents=True)
    corrupt_nodes = mesh_dir / "nodes.json"
    corrupt_bytes = b"{not-valid-json"
    corrupt_nodes.write_bytes(corrupt_bytes)

    auth_token = secrets.token_urlsafe(32)
    with _live_deploy_server(tmp_path, auth_token=auth_token) as (server, origin):
        port = server.server_port
        hdrs = {
            "Authorization": f"Bearer {auth_token}",
            "X-Simbox-Request": "1",
            "Origin": origin,
        }
        assert server.mesh is None
        assert server.mesh_init_error is not None

        # Gateway /healthz and legacy /api/worker/status remain healthy!
        st_h, body_h = _http_json(port, "GET", "/healthz")
        assert st_h == 200 and body_h["ok"] is True
        st_ws, body_ws = _http_json(port, "GET", "/api/worker/status", headers=hdrs)
        assert st_ws == 200 and body_ws["enabled"] is True

        # Mesh routes fail closed with 503 mesh_unavailable without wiping nodes.json!
        st_nodes, body_nodes = _http_json(port, "GET", "/api/mesh/nodes", headers=hdrs)
        assert st_nodes == 503 and body_nodes["code"] == "mesh_unavailable"

        st_code, body_code = _http_json(port, "POST", "/api/mesh/join-code", body={}, headers=hdrs)
        assert st_code == 503 and body_code["code"] == "mesh_unavailable"

        st_mp, body_mp = _http_json(
            port,
            "POST",
            "/mesh/pair",
            body={"protocol_version": MESH_PROTOCOL_VERSION, "manifest": {}},
            headers={"Authorization": f"Mesh {'A' * 32}"},
        )
        assert st_mp == 503 and body_mp["code"] == "mesh_unavailable"
        # Unauthenticated /mesh/* error must NOT leak internal exception details or file paths!
        assert body_mp["error"] == "Mesh broker unavailable"
        assert str(corrupt_nodes) not in json.dumps(body_mp)
        assert corrupt_nodes.read_bytes() == corrupt_bytes

    # Also verify deeply nested JSON (RecursionError) keeps gateway online cleanly!
    deep_dir = tmp_path / "deep-test" / "control-plane" / "mesh"
    deep_dir.mkdir(mode=0o700, parents=True)
    deep_nodes = deep_dir / "nodes.json"
    deep_nodes.write_bytes((b"[" * 5000) + (b"]" * 5000))
    with _live_deploy_server(tmp_path / "deep-test", auth_token=auth_token) as (srv2, _orig2):
        assert srv2.mesh is None and srv2.mesh_init_error is not None
        st_h2, body_h2 = _http_json(srv2.server_port, "GET", "/healthz")
        assert st_h2 == 200 and body_h2["ok"] is True


def test_dropped_pair_reply_recoverable_with_same_pair_attempt_id_only(tmp_path: Path) -> None:
    """Thread 6: lost pairing HTTP reply is recoverable by same attempt ID, never replayed."""
    auth_token = secrets.token_urlsafe(32)
    with _live_deploy_server(tmp_path, auth_token=auth_token) as (server, origin):
        port = server.server_port
        client = RemoteMeshClient(origin, auth_token)
        join_code = client.issue_join_code(node_id="mac-pair-rec")["code"]
        driver = _FakeMacNativeDriver()
        manifest = driver.probe_capabilities(node_id="mac-pair-rec").to_dict()
        attempt_id = secrets.token_hex(16)
        pair_body = {
            "protocol_version": MESH_PROTOCOL_VERSION,
            "pair_attempt_id": attempt_id,
            "node_id": "mac-pair-rec",
            "manifest": manifest,
        }
        # First pairing enrolls the node (simulate caller losing the HTTP reply).
        st1, body1 = _http_json(
            port,
            "POST",
            "/mesh/pair",
            body=pair_body,
            headers={"Authorization": f"Mesh {join_code}"},
        )
        assert st1 == 200 and body1["ok"] is True

        # Unrelated caller with different/missing pair_attempt_id CANNOT replay the spent code!
        st_bad1, _ = _http_json(
            port,
            "POST",
            "/mesh/pair",
            body={**pair_body, "pair_attempt_id": secrets.token_hex(16)},
            headers={"Authorization": f"Mesh {join_code}"},
        )
        assert st_bad1 == 401
        st_bad2, _ = _http_json(
            port,
            "POST",
            "/mesh/pair",
            body={"protocol_version": MESH_PROTOCOL_VERSION, "manifest": manifest},
            headers={"Authorization": f"Mesh {join_code}"},
        )
        assert st_bad2 == 401

        # Same attempt retries with exact same (code, pair_attempt_id) -> recovers identical key!
        st2, body2 = _http_json(
            port,
            "POST",
            "/mesh/pair",
            body=pair_body,
            headers={"Authorization": f"Mesh {join_code}"},
        )
        assert st2 == 200 and body2["key"] == body1["key"]
        assert body2["enrollment_id"] == body1["enrollment_id"]

        # Once worker establishes its session, recovery entry is wiped immediately -> 401!
        st_est, _ = _http_json(
            port,
            "POST",
            "/mesh/poll",
            body={
                "protocol_version": MESH_PROTOCOL_VERSION,
                "action": "establish",
                "session_id": "sess-pair-rec-1",
                "expected_generation": body1["lease_generation"],
                "manifest": manifest,
            },
            headers={"Authorization": f"Mesh {body1['key']}"},
        )
        assert st_est == 200
        st_after, _ = _http_json(
            port,
            "POST",
            "/mesh/pair",
            body=pair_body,
            headers={"Authorization": f"Mesh {join_code}"},
        )
        assert st_after == 401


class TestScopedHandoff:
    @pytest.fixture(autouse=True)
    def setup_handoff(self, tmp_path: Path) -> Iterator[None]:
        self.home = tmp_path / "outbound"
        self.home.mkdir()
        self.seed = synthetic_seed(self.home)
        with _live_deploy_server(tmp_path, auth_token="a" * 32) as (server, self.origin):
            assert server.mesh
            self.server = server
            self.broker = server.mesh
            self.node = "linux-test"
            manifest = _FakeMacNativeDriver().probe_capabilities(node_id=self.node)
            pair = self.broker.pair(
                self.broker.issue_join_code(node_id=self.node)["code"],
                dict(protocol_version=MESH_PROTOCOL_VERSION, manifest=manifest.to_dict()),
            )
            assert pair
            self.key = pair["key"]
            self.session: dict[str, Any] = dict(
                protocol_version=MESH_PROTOCOL_VERSION, session_id="session-handoff"
            )
            est = mesh_exchange(
                self.origin, "poll", self.key, dict(self.session, action="establish")
            )
            self.session["lease_generation"] = est["lease_generation"]
            self.a = self.approve("one")
            self.req = self.a.request
            self.poll = dict(
                self.session, action="handoff", request=self.req, credential=self.a.worker
            )
            yield

    def approve(self, name: str) -> HandoffGrant:
        return self.broker.approve_handoff(
            self.node, name, "target-" + name, "a" * 40, self.seed, ttl=60
        )

    def worker(self, grant: HandoffGrant | None = None) -> dict[str, Any]:
        grant = grant or self.a
        return run_handoff_once(
            self.home, self.origin, self.key, self.session, grant.request, grant.worker
        )

    def status(self, after: int = 0) -> dict[str, Any]:
        return self.broker.handoff(self.req, self.a.view, "events", after=after)

    def submit(self) -> None:
        assert self.broker.handoff(self.req, self.a.fork, "fork")["state"] == "queued"

    def cleanup(self) -> None:
        self.broker.handoff(self.req, self.a.control, "cleanup")

    def cli(
        self,
        endpoint: Path,
        action: str,
        secret: str = "",
        *extra: str,
        error: str | None = None,
        op_id: str | None = None,
    ) -> dict[str, Any]:
        argv = [sys.executable, "-m", "simbox", "mesh", "handoff", action]
        if action != "discover":
            argv.extend(["--socket", str(endpoint), "--op-id", op_id or self.req["op_id"], *extra])
        proc = subprocess.run(
            argv,
            input=secret + "\n",
            text=True,
            capture_output=True,
            timeout=12,
            env=dict(
                os.environ,
                LC_ALL="C",
                PYTHONPATH=str(Path(deploy_pkg.__file__).resolve().parents[2]),
            ),
        )
        for key in (self.a.view, self.a.fork, self.a.control, self.a.worker, self.key, secret):
            if key:
                assert key not in proc.stdout + proc.stderr + repr(argv)
        assert not proc.stderr
        body = json.loads(proc.stdout)
        assert proc.returncode == int(error is not None)
        assert body["ok"] is (error is None)
        if error:
            assert body["code"] == error and body["type"] and body["error"]
        return body.get("result", body)

    @contextlib.contextmanager
    def reviewer(self, op_id: str | None = None) -> Iterator[None]:
        with (
            tempfile.TemporaryDirectory(dir="/tmp") as root,
            serve_private_handoff(Path(root) / "s", self.broker, self.req) as private,
            subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "simbox.examples.handoff_reviewer",
                    "--socket",
                    str(private.endpoint),
                    "--op-id",
                    op_id or self.req["op_id"],
                ],
                env=dict(
                    os.environ,
                    LC_ALL="C",
                    PYTHONPATH=str(Path(deploy_pkg.__file__).resolve().parents[2]),
                ),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ) as process,
        ):
            try:
                assert process.stdout and select.select([process.stdout], [], [], 10)[0]
                self.review_origin = process.stdout.readline().strip().removesuffix("/")
                assert self.review_origin.startswith("http://127.0.0.1:")
                yield
            finally:
                process.terminate()
                stdout, stderr = process.communicate(timeout=5)
                assert not stdout and not stderr

    def review(
        self,
        action: str,
        credential: str,
        status: int = 200,
        *,
        headers: dict[str, str] | None = None,
        path: str = "/review",
        raw: bytes | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        body = (
            raw
            if raw is not None
            else json.dumps(dict(action=action, credential=credential, **extra)).encode()
        )
        request_headers = {
            "Origin": self.review_origin,
            "X-Simbox-Request": "1",
            "Content-Type": "application/json",
            **(headers or {}),
        }
        with contextlib.closing(
            http.client.HTTPConnection(self.review_origin.removeprefix("http://"), timeout=10)
        ) as conn:
            conn.request("POST", path, body, request_headers)
            response = conn.getresponse()
            assert response.status == status
            assert response.getheader("Cache-Control") == "no-store"
            assert not response.getheader("Set-Cookie")
            assert not response.getheader("Access-Control-Allow-Origin")
            data = response.read().decode()
            for key in (self.a.view, self.a.fork, self.a.control, self.a.worker, self.key):
                assert key not in data
            reply = json.loads(data)
            assert reply["ok"] is (status == 200)
            return reply.get("result", reply)

    def reviewer_page(self) -> str:
        with contextlib.closing(
            http.client.HTTPConnection(self.review_origin.removeprefix("http://"), timeout=5)
        ) as conn:
            conn.request("GET", "/")
            page = conn.getresponse()
            assert page.status == 200
            assert page.getheader("Referrer-Policy") == "same-origin"
            policy = page.getheader("Content-Security-Policy", "")
            assert "frame-ancestors 'none'" in policy
            html = page.read().decode()
            nonce = html.split('<script nonce="', 1)[1].split('"', 1)[0]
            assert nonce and f"script-src 'nonce-{nonce}'" in policy
            assert f"style-src 'nonce-{nonce}'" in policy and f'<style nonce="{nonce}">' in html
            assert self.req["op_id"] not in html and "/api/" not in html
            return html

    def test_reviewer_script(self) -> None:
        if not NODE:
            pytest.skip("Node.js needed to exercise the reviewer page")
        with self.reviewer():
            page = self.reviewer_page()
            assert page != self.reviewer_page()
        script = page.split("<script ", 1)[1].split(">", 1)[1].split("</script>", 1)[0]
        setup = """
const assert = require("node:assert/strict");
const fields = {key:{}, after:{valueAsNumber:1}, result:{},
                actions:{addEventListener(name, fn){ this[name] = fn; }}};
global.document = {getElementById: id => fields[id]};
let hide, finish;
global.addEventListener = (name, fn) => { if (name === "pagehide") hide = fn; };
global.fetch = (url, options) => {
  assert.equal(url, "/review");
  assert.equal(options.credentials, "omit");
  assert.equal(options.redirect, "error");
  assert.equal(fields.key.value, "");
  assert.equal(JSON.parse(options.body).after, 1);
  return new Promise(resolve => { finish = resolve; });
};
"""
        exercise = """
(async () => {
  const resume = () => {
    fields.key.value = "private";
    return fields.actions.click({target:{dataset:{action:"events"}}});
  };
  const success = {ok:true, status:200, json:async () => ({ok:true,result:{
    request:{op_id:"op-demo",project_id:"demo",target_id:"counter"},
    state:"completed",cleanup:"idle",cursor:3,gap:true,events:[]
  }})};
  const first = resume();
  finish(success);
  await first;
  assert.match(fields.result.textContent, /history gap/);
  assert.equal(fields.after.value, 3);
  const late = resume();
  hide();
  finish(success);
  await late;
  assert.equal(fields.result.textContent, "");
  assert.equal(fields.after.value, "0");
  assert.equal(fields.actions.disabled, false);
  for (const [status, code, expected] of [
    [403, "permission_denied", /permission denied/i],
    [403, "unknown_run", /unknown operation/i],
    [403, "unavailable", /unconfirmed/i],
    [503, "grant_revoked", /unconfirmed/i]
  ]) {
    const pending = resume();
    finish({ok:false,status,json:async () => ({
      ok:false,type:"MeshOperationError",code,error:"private"
    })});
    await pending;
    assert.match(fields.result.textContent, expected);
    assert.doesNotMatch(fields.result.textContent, /private/);
  }
  console.log("passed");
})().catch(error => { console.error(error); process.exitCode = 1; });
"""
        result = subprocess.run(
            [NODE, "-"],
            input=setup + script + exercise,
            capture_output=True,
            text=True,
            timeout=10,
            env={**os.environ, "LC_ALL": "C"},
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == "passed"

    def test_reviewer_lifecycle(self) -> None:
        with self.reviewer():
            self.reviewer_page()
            assert self.review("dry_run", self.a.fork)["cursor"] == 0
            assert self.review("fork", self.a.fork)["state"] == "queued"
            assert self.review("cleanup", self.a.control, 403)["code"] == "still_active"
            assert self.worker()["result"] == "completed"
            snapshot = self.review("events", self.a.view, after=1)
            assert snapshot["request"] == self.req
            assert [e["cursor"] for e in snapshot["events"]] == [2, 3]
            assert self.review("cleanup", self.a.control)["cleanup"] == "queued"
            assert self.worker()["result"] == "completed"
            assert self.review("events", self.a.view, after=0)["gap"]
            final = self.review("events", self.a.view, after=3)
            assert final["cleanup"] == "completed" and final["cursor"] == 6
            assert not list(self.home.rglob("fork.simstate"))

    def test_reviewer_refusals(self) -> None:
        other = self.approve("other")
        with self.reviewer(other.request["op_id"]):
            assert self.review("fork", self.a.fork, 403)["code"] == "unknown_run"
        with self.reviewer():
            for headers in (
                {"Origin": "null"},
                {"Origin": self.origin},
                {"Host": "localhost"},
                {"X-Simbox-Request": ""},
                {"Content-Type": "text/plain"},
                {"Transfer-Encoding": "chunked"},
            ):
                self.review("fork", self.a.fork, 403, headers=headers)
            for path in ("/api/mesh/handoff", "/api/auth/login", "/review?x=1", "//review"):
                self.review("fork", self.a.fork, 403, path=path)
            for action in ("approve", "inspect", "revoke", "poll"):
                self.review(action, self.a.control, 400)
            self.review("fork", self.a.fork, 400, op_id=other.request["op_id"])
            self.review("fork", self.a.fork, 400, request=self.req)
            self.review("fork", self.a.fork, 400, raw=b'{"action":1,"action":2}')
            self.review("fork", self.a.fork, 413, raw=b"x" * 1025)
            for key in (self.a.view, self.a.control, self.a.worker, other.fork):
                assert self.review("fork", key, 403)["code"] == "permission_denied"
            for cursor in (True, -1, 1):
                assert (
                    self.review("events", self.a.view, 403, after=cursor)["code"]
                    == "invalid_cursor"
                )
            assert self.status()["cursor"] == 0
            self.review("fork", self.a.fork)
            assert self.review("cancel", self.a.control)["state"] == "cancelled"
            self.broker.handoff(self.req, self.a.control, "revoke")
            assert self.review("events", self.a.view, 403, after=0)["code"] == "grant_revoked"

    def test_reviewer_expiry(self) -> None:
        with self.reviewer(), patch("time.time", return_value=self.req["expires_at"]):
            assert self.review("fork", self.a.fork, 403)["code"] == "grant_revoked"

    def browser(
        self,
        action: str,
        secret: str,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        payload = dict(action=action, credential=secret, op_id=self.req["op_id"])
        payload.update(extra)
        code, body = _http_json(
            self.server.server_port,
            "POST",
            "/api/mesh/handoff",
            body=payload,
            headers=headers if headers is not None else self.headers,
        )
        assert code == status
        for token in (self.a.view, self.a.control, self.a.fork, self.a.worker, self.key):
            assert token not in json.dumps(body)
        return body["result"] if status == 200 else body

    def login(self) -> None:
        self.headers = {
            "Origin": self.origin,
            "X-Simbox-Request": "1",
            "Cookie": "simbox_session=" + self.server.auth.create_session(),
        }

    def test_browser_shared_cursor(self) -> None:
        self.login()
        self.browser("fork", self.a.fork, status=404)
        with tempfile.TemporaryDirectory(dir="/tmp") as root:
            path = Path(root) / "s"
            self.server.enable_browser_handoff(path, self.req)
            assert self.browser("dry_run", self.a.fork) == self.status()
            assert self.cli(path, "fork", self.a.fork)["state"] == "queued"
            assert self.browser("events", self.a.view, after=0) == self.status()
            self.worker()
            assert self.browser("events", self.a.view, after=1) == self.status(1)
            assert self.browser("cleanup", self.a.control)["cleanup"] == "queued"
            assert self.browser("events", self.a.view, after=0)["gap"]
            self.worker()
            final = self.browser("events", self.a.view, after=3)
            assert final == self.cli(path, "events", self.a.view, "--after", "3")
            assert final["cleanup"] == "completed"

    @pytest.mark.parametrize("absolute", [False, True])
    def test_rejected_handoff_url_is_redacted(
        self, caplog: pytest.LogCaptureFixture, absolute: bool
    ) -> None:
        caplog.set_level("INFO", logger="simbox.deploy")
        target = "/api/mesh/handoff?credential=rejected-query-marker"
        if absolute:
            target = self.origin + target
        status, _ = _http_json(self.server.server_port, "POST", target)
        assert status == 404
        assert "rejected-query-marker" not in caplog.text
        assert "handoff request" in caplog.text

    def test_browser_refusals(self, caplog: pytest.LogCaptureFixture) -> None:
        caplog.set_level("INFO", logger="simbox.deploy")
        self.login()
        with tempfile.TemporaryDirectory(dir="/tmp") as root:
            path = Path(root) / "s"
            self.server.enable_browser_handoff(path, self.req)
            other = self.approve("other")
            with pytest.raises(HostCheckError):
                self.server.enable_browser_handoff(path, other.request)
            for name, value, status in (
                ("Origin", "https://invalid.example", 403),
                ("X-Simbox-Request", "", 403),
                ("Cookie", "", 401),
            ):
                self.browser(
                    "fork", self.a.fork, status=status, headers={**self.headers, name: value}
                )
            for prefix in ("", self.origin):
                status, _ = _http_json(
                    self.server.server_port,
                    "POST",
                    prefix + "/api/mesh/handoff?rejected-query-marker",
                    headers=self.headers,
                )
                assert status == 404
            for secret in (self.a.view, self.a.control, self.a.worker, other.fork, "", "a" * 32):
                self.browser("fork", secret, status=403)
            for extra in (
                {"request": self.req},
                {"endpoint": str(path)},
                {"target": "x"},
                {"op_id": other.request["op_id"]},
                {"after": 0},
            ):
                self.browser("fork", self.a.fork, status=400, **extra)
            bearer = {"Authorization": "Bearer " + "a" * 32}
            for incomplete in ({"Origin": self.origin}, {"X-Simbox-Request": "1"}):
                self.browser("fork", self.a.fork, headers=bearer | incomplete, status=403)
            self.browser("revoke", self.a.control, status=400)
            self.browser("events", self.a.view, after=True, status=403)
            assert self.status()["state"] == "approved"
            assert self.browser("fork", self.a.fork)["state"] == "queued"
            assert self.browser("cancel", self.a.control)["state"] == "cancelled"
            self.broker.handoff(self.req, self.a.control, "revoke")
            denied = self.browser("events", self.a.view, after=0, status=403)
            assert denied["code"] == "grant_revoked"
            conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
            try:
                conn.request("GET", "/")
                markup = conn.getresponse().read().decode()
            finally:
                conn.close()
            assert 'id="handoff-key"' in markup
            assert "handoff request" in caplog.text
            for token in (
                "rejected-query-marker",
                "a" * 32,
                self.headers["Cookie"].split("=")[1],
                self.a.view,
                self.a.fork,
                self.a.control,
                self.a.worker,
                self.key,
                self.req["op_id"],
                self.headers["Cookie"],
                str(path),
            ):
                assert token not in markup + caplog.text

    def test_private_cli_worker_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory(dir="/tmp") as root:
            path = Path(root) / "s"
            schema = self.cli(path, "discover")
            assert schema["fixture"] == "synthetic-counter-v1"
            assert schema["device_restore"] is False
            assert schema["requires_operator_approval"] is True
            assert schema["roles"] == {
                "fork": "fork",
                "dry-run": "fork",
                "events": "view",
                "cleanup": "control",
                "cancel": "control",
            }
            with serve_private_handoff(path, self.broker, self.req) as server:
                assert self.cli(path, "dry-run", self.a.fork) == self.status()
                assert self.cli(path, "fork", self.a.fork)["state"] == "queued"
                assert self.cli(path, "events", self.a.view) == self.status()
                assert self.status()["state"] == "queued"
                assert not list(self.home.rglob("fork.simstate"))
                assert self.worker()["result"] == "completed"
                (fork,) = self.home.rglob("fork.simstate")
                assert fork.read_bytes() == self.seed
            assert not path.exists() and server.thread and not server.thread.is_alive()
            with serve_private_handoff(path, self.broker, self.req):
                page = self.cli(path, "events", self.a.view, "--after", "1")
                assert page == self.status(1) and page["state"] == "completed"
                assert self.cli(path, "cleanup", self.a.control)["cleanup"] == "queued"
                assert fork.exists()
                assert self.cli(path, "events", self.a.view)["gap"] is True
                self.worker()
                assert not fork.exists()
                done = self.cli(path, "events", self.a.view, "--after", str(page["cursor"]))
                assert done == self.status(page["cursor"]) and done["cleanup"] == "completed"

    def test_private_cli_denials(self) -> None:
        with tempfile.TemporaryDirectory(dir="/tmp") as root:
            path = Path(root) / "s"
            with serve_private_handoff(path, self.broker, self.req) as server:
                for key in (
                    self.a.view,
                    self.a.control,
                    self.a.worker,
                    self.approve("two").fork,
                    "z" * 128,
                ):
                    self.cli(path, "fork", key, error="permission_denied")
                self.cli(path, "fork", self.a.fork, op_id="op-" + "0" * 32, error="unknown_run")
                for cursor in ("-1", "1", "true"):
                    self.cli(path, "events", self.a.view, "--after", cursor, error="invalid_cursor")
                for extra in ({"request": self.req}, {"action": "revoke"}, {"after": 0}):
                    payload = dict(action="fork", op_id=self.req["op_id"], credential=self.a.fork)
                    assert not server.dispatch({**payload, **extra})["ok"]
                with patch.object(self.broker, "handoff", side_effect=ValueError(self.a.fork)):
                    self.cli(path, "fork", self.a.fork, error="unavailable")
                assert self.status()["cursor"] == 0
                assert self.cli(path, "cancel", self.a.control)["state"] == "cancelled"
                self.broker.handoff(self.req, self.a.control, "revoke")
                self.cli(path, "events", self.a.view, error="grant_revoked")

    def test_private_cli_rejects_malformed_snapshots(self) -> None:
        self.submit()
        snapshot = self.status()
        event = snapshot["events"][0]
        with tempfile.TemporaryDirectory(dir="/tmp") as root:
            path = Path(root) / "s"
            with serve_private_handoff(path, self.broker, self.req):
                for bad in (
                    {"state": {"debug": self.a.worker}},
                    {"events": [dict(event, state=self.a.worker)]},
                    {"events": [dict(event, cursor=0)]},
                    {"events": []},
                    {"cursor": True},
                    {"cleanup": "approved"},
                    {"gap": "false"},
                ):
                    with patch.object(self.broker, "handoff", return_value={**snapshot, **bad}):
                        self.cli(path, "events", self.a.view, error="invalid_response")

    def test_private_cli_refuses_untrusted_listener(self) -> None:
        with (
            tempfile.TemporaryDirectory(dir="/tmp") as root,
            socket.socket(socket.AF_UNIX) as listener,
        ):
            path = Path(root) / "s"
            listener.bind(str(path))
            listener.listen()
            listener.setblocking(False)
            path.chmod(0o666)
            self.cli(path, "fork", self.a.fork, error="unavailable")
            path.chmod(0o600)
            alias = Path(root) / "alias"
            alias.symlink_to(path)
            self.cli(alias, "fork", self.a.fork, error="unavailable")
            path.parent.chmod(0o755)
            self.cli(path, "fork", self.a.fork, error="unavailable")
            with pytest.raises(BlockingIOError):
                listener.accept()

    def test_private_endpoint_lifetime(self) -> None:
        with tempfile.TemporaryDirectory(dir="/tmp") as root:
            path = Path(root) / "s"
            with pytest.raises(MeshOperationError):
                serve_private_handoff(path, self.broker, dict(self.req, extra=True))
            with serve_private_handoff(path, self.broker, self.req, timeout=0.15) as server:
                for raw in (b"{bad}\n", b"x" * 16384 + b"\n"):
                    with socket.socket(socket.AF_UNIX) as conn:
                        conn.settimeout(2)
                        conn.connect(str(path))
                        conn.sendall(raw)
                        assert (
                            json.loads(conn.makefile("rb").readline(1024))["code"]
                            == "invalid_request"
                        )
                with socket.socket(socket.AF_UNIX) as idle:
                    idle.settimeout(2)
                    idle.connect(str(path))
                    idle.sendall(b"{")
                    assert idle.recv(1) == b""
                path.chmod(0o666)
                self.cli(path, "events", self.a.view, error="unavailable")
                path.chmod(0o600)
                path.parent.chmod(0o755)
                self.cli(path, "events", self.a.view, error="unavailable")
                path.parent.chmod(0o700)
                path.unlink()
                path.write_text("replacement")
            server.close()
            assert path.read_text() == "replacement"
            assert server.thread and not server.thread.is_alive()

    def test_counter_identity_across_versions(self) -> None:
        nightly = "0.1.7.dev1797627805+g" + "a" * 40
        with patch("simbox.fabric.simstate.get_version", return_value="0.1.5"):
            original = synthetic_seed(self.home)
        with patch("simbox.fabric.simstate.get_version", return_value="0.1.6"):
            assert synthetic_seed(self.home) == original
            ordinary = self.home / "ordinary.simstate"
            create_simstate(
                ordinary, name="Counter", bundle_id="org.simbox.counter", state_id="counter-v1"
            )
            assert load_simstate(ordinary).simbox_version == "0.1.6"
            grant = self.approve("cross-version")
            assert grant.request["artifact_id"] == (
                "745eb37c0054d5ff3745ce31d5168ea450817bddfb9dbacb929bb5660301ce4a"
            )
            self.broker.handoff(grant.request, grant.fork, "fork")
        with patch("simbox.fabric.simstate.get_version", return_value=nightly):
            nightly_state = self.home / "nightly.simstate"
            create_simstate(nightly_state, name="Counter", bundle_id="org.simbox.counter")
            assert load_simstate(nightly_state).simbox_version == nightly
            assert synthetic_seed(self.home) == original
            assert self.worker(grant)["result"] == "completed"
            (fork,) = self.home.rglob("fork.simstate")
            assert fork.read_bytes() == original

    def test_worker_rejects_tampered_seed(self) -> None:
        self.submit()

        def tamper(*args: Any, **kwargs: Any) -> Any:
            response = mesh_exchange(*args, **kwargs)
            if "seed" in response:
                response["seed"] = base64.b64encode(self.seed + b"x").decode("ascii")
            return response

        with (
            patch("simbox.deploy.mesh_worker.mesh_exchange", tamper),
            pytest.raises(MeshOperationError, match="invalid_seed"),
        ):
            self.worker()
        assert not list(self.home.rglob("fork.simstate"))

    def test_scope_and_dry_run(self) -> None:
        before = {p: p.stat().st_mtime_ns for p in self.broker.mesh_dir.iterdir()}
        assert self.broker.handoff(self.req, self.a.fork, "dry_run")["state"] == "approved"
        assert before == {p: p.stat().st_mtime_ns for p in self.broker.mesh_dir.iterdir()}
        for field in (
            "target_id",
            "project_id",
            "source_rev",
            "artifact_id",
            "request_digest",
            "version",
            "extra",
        ):
            with pytest.raises(MeshOperationError) as error:
                self.broker.handoff({**self.req, field: "wrong"}, self.a.fork, "fork")
            if field in ("target_id", "project_id"):
                assert error.value.code == field.removesuffix("_id") + "_mismatch"
        changed = dict(self.req, source_rev="b" * 40)
        del changed["request_digest"]
        changed["request_digest"] = request_digest(changed)
        with pytest.raises(MeshOperationError, match="request_mismatch"):
            self.broker.handoff(changed, self.a.fork, "fork")
        for token in (self.key, self.a.view, self.a.control):
            with pytest.raises(MeshOperationError):
                self.broker.handoff(self.req, token, "fork")
        with pytest.raises(MeshOperationError):
            self.broker.approve_handoff(
                self.node, "one", "target-one", "a" * 40, self.seed + b"x", ttl=60
            )
        assert self.status()["cursor"] == 0
        self.submit()
        self.submit()
        assert self.status()["cursor"] == 1

    def test_expiry(self) -> None:
        self.submit()
        with (
            patch("simbox.deploy.handoff.time.time", return_value=self.req["expires_at"]),
            pytest.raises(MeshOperationError),
        ):
            self.broker.poll(self.key, self.poll)
        assert self.broker.inspect_handoff(self.req)["state"] == "cancelled"

    def test_superseded(self) -> None:
        self.submit()
        self.broker.poll(
            self.key,
            dict(
                protocol_version=MESH_PROTOCOL_VERSION,
                action="establish",
                session_id="new-handoff-session",
                expected_generation=self.session["lease_generation"],
            ),
        )
        with pytest.raises(MeshOperationError):
            self.broker.poll(self.key, self.poll)
        assert self.broker.inspect_handoff(self.req)["revoked"]

    def test_cancel(self) -> None:
        self.submit()
        assert self.broker.handoff(self.req, self.a.control, "cancel")["state"] == "cancelled"
        assert self.worker()["phase"] is None
        assert not list(self.home.rglob("fork.simstate"))

    def test_rejected_scope_credentials_and_fence_leave_worker_tree_unchanged(self) -> None:
        def tree() -> set[str]:
            return {path.relative_to(self.home).as_posix() for path in self.home.rglob("*")}

        before = tree()
        for field in ("project_id", "target_id"):
            changed = {**self.req, field: "unapproved"}
            del changed["request_digest"]
            changed["request_digest"] = request_digest(changed)
            with pytest.raises(MeshOperationError) as error:
                run_handoff_once(
                    self.home, self.origin, self.key, self.session, changed, self.a.worker
                )
            assert error.value.code == field.removesuffix("_id") + "_mismatch"
            assert tree() == before

        with pytest.raises(MeshOperationError):
            run_handoff_once(self.home, self.origin, self.key, self.session, self.req, "invalid")
        assert tree() == before

        self.submit()
        self.broker.handoff(self.req, self.a.control, "revoke")
        with pytest.raises(MeshOperationError):
            self.worker()
        assert tree() == before

    def test_competing_poll_cannot_overtake_first_dispatch(self) -> None:
        self.submit()
        attempted = False

        def compete(*args: Any, **kwargs: Any) -> Any:
            nonlocal attempted
            response = mesh_exchange(*args, **kwargs)
            if not attempted and response.get("phase") == "fork":
                attempted = True
                with pytest.raises(BlockingIOError):
                    self.worker()
            return response

        with patch("simbox.deploy.mesh_worker.mesh_exchange", compete):
            assert self.worker()["result"] == "completed"
        assert attempted and self.status()["state"] == "completed"
        (copy,) = self.home.rglob("fork.simstate")
        assert copy.read_bytes() == self.seed

    def test_revoke_grant(self) -> None:
        self.submit()
        self.broker.handoff(self.req, self.a.control, "revoke")
        with pytest.raises(MeshOperationError):
            self.broker.poll(self.key, self.poll)
        assert self.broker.authenticate_worker(self.key) == self.node

    def test_missing_journal(self) -> None:
        self.submit()
        assert self.broker.poll(self.key, self.poll)
        assert self.worker()["result"] == "uncertain"
        assert not list(self.home.rglob("fork.simstate"))

    def test_revoke_node(self) -> None:
        self.submit()
        assert self.broker.poll(self.key, self.poll)
        assert self.broker.revoke_node(self.node)
        assert self.broker.poll(self.key, self.poll) is None
        assert self.broker.poll(self.key, dict(self.poll, phase="fork", result="completed")) is None
        assert self.broker.inspect_handoff(self.req)["state"] == "uncertain"
        with pytest.raises(MeshOperationError):
            self.status()

    def test_isolation(self) -> None:
        self.submit()
        b = self.approve("two")
        self.broker.handoff(b.request, b.fork, "fork")
        for action, token in [("events", self.a.view), ("cleanup", self.a.control)]:
            with pytest.raises(MeshOperationError):
                self.broker.handoff(b.request, token, action)
        with pytest.raises(MeshOperationError):
            self.broker.poll(self.key, dict(self.poll, request=b.request))
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(self.worker, [self.a, b]))
        assert [r["request"] for r in results] == [self.req, b.request]
        assert len(list(self.home.rglob("fork.simstate"))) == 2
        self.cleanup()
        self.worker()
        (other,) = self.home.rglob("fork.simstate")
        assert b.request["op_id"] in other.parts and other.read_bytes() == self.seed
        assert all(e["request"] == self.req for e in self.status(3)["events"])

    @pytest.mark.parametrize("phase", ["fork", "cleanup"])
    @pytest.mark.parametrize("retry", ["duplicate", "poll", "preflight"])
    def test_replay_requires_durable_receipt(self, phase: str, retry: str) -> None:
        self.submit()
        if phase == "cleanup":
            self.worker()
            self.cleanup()
        dispatch = self.broker.poll(self.key, self.poll)
        assert dispatch and dispatch["phase"] == phase
        completion = dict(self.poll, phase=phase, result="completed")
        replay = self.poll.copy()
        if retry == "duplicate":
            replay = completion
        elif retry == "preflight":
            replay["preflight"] = True

        path = self.broker.mesh_dir / (self.req["op_id"] + ".json")

        def fail_sync(directory: Path) -> None:
            assert directory == path.parent
            raise OSError("sync failed")

        # The file replacement is visible even if the directory sync fails.
        with (
            patch("simbox.core.fs.fsync_dir"),
            patch("simbox.deploy.handoff.fsync_dir_strict", side_effect=fail_sync),
        ):
            with pytest.raises(OSError, match="sync failed"):
                self.broker.poll(self.key, completion)
            before = json.loads(path.read_bytes())
            assert before["state" if phase == "fork" else "cleanup"] == "completed"
            with pytest.raises(OSError, match="sync failed"):
                self.broker.poll(self.key, replay)

        response = self.broker.poll(self.key, replay)
        assert response
        receipt = response if retry == "duplicate" else response["receipt"]
        assert receipt["phase"] == phase and receipt["result"] == "completed"
        assert json.loads(path.read_bytes()) == before

    def test_lost_completion(self) -> None:
        self.submit()

        def drop(*args: Any, **kwargs: Any) -> Any:
            if "result" in args[3]:
                raise TimeoutError
            return mesh_exchange(*args, **kwargs)

        with patch("simbox.deploy.mesh_worker.mesh_exchange", drop), pytest.raises(TimeoutError):
            self.worker()
        (path,) = self.home.rglob("fork.simstate")
        inode = path.stat().st_ino
        assert self.worker()["result"] == "completed"
        assert path.stat().st_ino == inode

    def test_interrupted_setup_and_cleanup(self) -> None:
        self.submit()
        with (
            patch("simbox.deploy.mesh_worker._execute_handoff", side_effect=KeyboardInterrupt),
            pytest.raises(KeyboardInterrupt),
        ):
            self.worker()
        self.worker()
        for _ in range(2):
            self.cleanup()
            self.worker()
        result = self.status()
        assert result["gap"] and result["cleanup"] == "completed"
        assert result["state"] == "uncertain" and result["cursor"] == 6

    def test_resume(self) -> None:
        self.submit()
        self.worker()
        self.broker.close()
        self.broker = MeshBroker(self.broker.home)
        try:
            result = self.status(1)
            assert [e["cursor"] for e in result["events"]] == [2, 3]
            assert self.status(1) == result
            assert all(
                token not in json.dumps(result)
                for token in (self.key, self.a.worker, self.a.view, self.a.control, self.a.fork)
            )
            for cursor in (-1, True, 4):
                with pytest.raises(MeshOperationError):
                    self.status(cursor)
        finally:
            self.broker.close()

    def test_cleanup_failure(self) -> None:
        self.submit()
        self.worker()
        self.cleanup()
        with patch("simbox.deploy.mesh_worker._execute_handoff", side_effect=OSError):
            self.worker()
        assert self.status()["cleanup"] == "uncertain" and self.status()["state"] == "completed"

    def test_lost_cleanup_ack(self) -> None:
        self.submit()
        self.worker()
        self.cleanup()

        def lose_response(*args: Any, **kwargs: Any) -> Any:
            response = mesh_exchange(*args, **kwargs)
            if "result" in args[3]:
                raise TimeoutError
            return response

        with (
            patch("simbox.deploy.mesh_worker.mesh_exchange", lose_response),
            pytest.raises(TimeoutError),
        ):
            self.worker()
        assert self.worker()["receipt"] == dict(phase="cleanup", result="completed")
        assert not list(self.home.rglob("fork.simstate"))

    def test_unavailable_seed(self) -> None:
        path = self.broker.mesh_dir / (self.req["op_id"] + ".json")
        record = json.loads(path.read_bytes())
        record["seed"] = ""
        path.write_text(json.dumps(record))
        for action in ("dry_run", "fork"):
            with pytest.raises(MeshOperationError, match="unavailable_seed"):
                self.broker.handoff(self.req, self.a.fork, action)
        assert self.status()["cursor"] == 0

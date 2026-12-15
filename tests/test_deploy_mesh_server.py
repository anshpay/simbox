"""Live loopback integration and security tests for the control-plane mesh HTTP routes."""

from __future__ import annotations

import contextlib
import http.client
import json
import secrets
import socket
import stat
import struct
import threading
import time
import zlib
from collections.abc import Iterator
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
from simbox.deploy.mesh_worker import worker_credential_path
from simbox.errors import FabricError
from simbox.fabric.drivers.remote_mesh import (
    RemoteMeshClient,
    RemoteMeshDriver,
    collect_remote_mesh_manifests,
)
from simbox.fabric.mesh_protocol import (
    MAX_MESH_BODY_BYTES,
    MAX_PENDING_JOBS_PER_NODE,
    MESH_PROTOCOL_VERSION,
    MeshJobRequest,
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
from simbox.paths import SimboxPaths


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

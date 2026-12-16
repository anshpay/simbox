"""Host-isolated unit tests for the outbound mesh worker daemon."""

from __future__ import annotations

import base64
import errno
import json
import stat
import struct
import threading
import zlib
from collections.abc import Iterator
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from simbox.deploy import mesh_worker
from simbox.deploy.mesh_worker import (
    MeshUploadRejected,
    MeshWorkerConfig,
    MeshWorkerRejected,
    execute_mesh_job,
    load_mesh_worker_credentials,
    mesh_exchange,
    pair_mesh_worker,
    run_mesh_worker,
    select_local_worker_driver,
    serve_mesh_worker,
    worker_credential_path,
)
from simbox.errors import FabricError, SimboxError
from simbox.fabric.mesh_protocol import (
    MAX_MESH_BODY_BYTES,
    MAX_MESH_FRAME_BYTES,
    VALID_MESH_OPS,
    MeshJobRequest,
    MeshJobResult,
    decode_and_validate_mesh_png,
)
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    StepKind,
)
from simbox.fabric.protocol import DriverRegistry
from simbox.paths import SimboxPaths

_VALID_JOIN_CODE = "A" * 24
_VALID_WORKER_KEY = "K" * 43
_VALID_JOB_ID = "0123456789abcdef0123456789abcdef"


def _make_valid_png(width: int = 2, height: int = 2) -> bytes:
    """Build a minimal RFC 2083 valid RGB PNG image."""

    def _chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_rows = b"".join(b"\x00" + (b"\x10\x80\xff" * width) for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(raw_rows))
        + _chunk(b"IEND", b"")
    )


class _FakeDriver:
    """In-memory SimboxDriver fake with configurable status, provenance, and hooks."""

    def __init__(
        self,
        backend: BackendKind,
        provenance: HardwareProvenance,
        *,
        node_id: str = "fake-node",
        status: NodeStatus = NodeStatus.READY,
        warnings: tuple[str, ...] = (),
        probe_exc: BaseException | None = None,
        screenshot_bytes: bytes | None = None,
        screenshot_ok: bool = True,
        screenshot_symlink_target: Path | None = None,
        action_exc: BaseException | None = None,
        action_ok: bool = True,
        supported_steps: tuple[StepKind, ...] = (StepKind.BOOT, StepKind.DEV_RUN),
    ) -> None:
        self._backend = backend
        self._provenance = provenance
        self.node_id = node_id
        self.status = status
        self.warnings = warnings
        self.probe_exc = probe_exc
        self.screenshot_bytes = (
            screenshot_bytes if screenshot_bytes is not None else _make_valid_png()
        )
        self.screenshot_ok = screenshot_ok
        self.screenshot_symlink_target = screenshot_symlink_target
        self.action_exc = action_exc
        self.action_ok = action_ok
        self.supported_steps = supported_steps
        self.calls: list[tuple[str, Any]] = []

    @property
    def backend(self) -> BackendKind:
        return self._backend

    @property
    def provenance(self) -> HardwareProvenance:
        return self._provenance

    def probe_capabilities(
        self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
    ) -> NodeCapabilityManifest:
        self.calls.append(("probe", {"node_id": node_id, "labels": labels}))
        if self.probe_exc is not None:
            raise self.probe_exc
        return NodeCapabilityManifest(
            node_id=node_id or self.node_id,
            backend=self._backend,
            provenance=self._provenance,
            status=self.status,
            host_os="darwin" if self._backend == BackendKind.MAC_NATIVE else "linux",
            host_arch="arm64" if self._backend == BackendKind.MAC_NATIVE else "x86_64",
            cpu_cores=8,
            memory_gb=16.0,
            supported_platforms=("ios",),
            supported_runtimes=("iOS 27.2",),
            supported_steps=self.supported_steps,
            labels=("local", *labels),
            warnings=self.warnings,
            probed_at="2026-01-01T00:00:00+00:00",
        )

    def list_devices(self) -> list[dict[str, Any]]:
        self.calls.append(("list_devices", {}))
        if self.action_exc is not None:
            raise self.action_exc
        return [{"name": "iphone-1", "state": "Booted"}]

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        self.calls.append(("ensure_device", {"spec": spec.to_dict(), "dry_run": dry_run}))
        if self.action_exc is not None:
            raise self.action_exc
        return DriverActionResult(
            ok=self.action_ok,
            backend=self._backend,
            node_id=self.node_id,
            action="ensure_device",
            device=spec.name,
            detail="Ensured device" if self.action_ok else "Create failed",
            data={"dry_run": dry_run},
        )

    def boot_device(
        self, device_name: str, *, preset: str | None = None, dry_run: bool = False
    ) -> DriverActionResult:
        self.calls.append(
            ("boot_device", {"device_name": device_name, "preset": preset, "dry_run": dry_run})
        )
        if self.action_exc is not None:
            raise self.action_exc
        return DriverActionResult(
            ok=self.action_ok,
            backend=self._backend,
            node_id=self.node_id,
            action="boot_device",
            device=device_name,
            detail="Booted",
            data={"preset": preset, "dry_run": dry_run},
        )

    def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
        self.calls.append(("stop_device", {"device_name": device_name, "dry_run": dry_run}))
        if self.action_exc is not None:
            raise self.action_exc
        return DriverActionResult(
            ok=self.action_ok,
            backend=self._backend,
            node_id=self.node_id,
            action="stop_device",
            device=device_name,
            detail="Stopped",
            data={"dry_run": dry_run},
        )

    def install_app(
        self, device_name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        self.calls.append(("install_app", {"device_name": device_name, "app_path": str(app_path)}))
        return DriverActionResult(
            ok=True, backend=self._backend, node_id=self.node_id, action="install_app"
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
        if self.action_exc is not None:
            raise self.action_exc
        return DriverActionResult(
            ok=self.action_ok,
            backend=self._backend,
            node_id=self.node_id,
            action="launch_app",
            device=device_name,
            detail=f"Launched {bundle_id}",
            data={"pid": 4242},
        )

    def screenshot(
        self, device_name: str, output_path: Path, *, timeout: float = 30.0
    ) -> DriverActionResult:
        self.calls.append(
            (
                "screenshot",
                {"device_name": device_name, "path": str(output_path), "timeout": timeout},
            )
        )
        if self.action_exc is not None:
            raise self.action_exc
        if self.screenshot_ok:
            if self.screenshot_symlink_target is not None:
                output_path.symlink_to(self.screenshot_symlink_target)
            else:
                output_path.write_bytes(self.screenshot_bytes)
        return DriverActionResult(
            ok=self.screenshot_ok,
            backend=self._backend,
            node_id=self.node_id,
            action="screenshot",
            device=device_name,
            detail="Captured" if self.screenshot_ok else "Display off",
            data={"display": "main"},
        )


def _make_paths(tmp_path: Path) -> SimboxPaths:
    home = tmp_path / "simbox-home"
    home.mkdir(parents=True, exist_ok=True)
    return SimboxPaths(home=home)


@contextmanager
def _loopback_mesh_server(
    handler_fn: Any,
) -> Iterator[tuple[str, list[dict[str, Any]]]]:
    """Run an ephemeral 127.0.0.1 HTTP server capturing requests for ``mesh_exchange`` tests."""
    seen: list[dict[str, Any]] = []

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            seen.append(
                {
                    "path": self.path,
                    "auth": self.headers.get("Authorization"),
                    "content_type": self.headers.get("Content-Type"),
                    "body": raw,
                }
            )
            status, payload = handler_fn(self.path, self.headers, raw)
            body_bytes = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body_bytes)))
            self.end_headers()
            self.wfile.write(body_bytes)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


class TestMeshWorkerConfig:
    def test_valid_config_normalizes_origin_and_strips_local_label(self) -> None:
        cfg = MeshWorkerConfig(
            origin="https://console.example.com/",
            node_id="mac-mini-01",
            backend=BackendKind.MAC_NATIVE,
            labels=("local", "LOCAL", "gpu", "xcode-27", "gpu"),
            once=True,
            heartbeat_refresh_seconds=5.0,
        )
        assert cfg.origin == "https://console.example.com"
        assert cfg.node_id == "mac-mini-01"
        assert cfg.labels == ("gpu", "xcode-27")
        assert "local" not in cfg.labels

    def test_rejects_non_tls_remote_origin_and_bad_refresh(self) -> None:
        with pytest.raises(FabricError, match="non-TLS"):
            MeshWorkerConfig(origin="http://example.com:8080")
        with pytest.raises(FabricError):
            MeshWorkerConfig(heartbeat_refresh_seconds=True)  # type: ignore[arg-type]
        with pytest.raises(FabricError):
            MeshWorkerConfig(heartbeat_refresh_seconds=float("nan"))
        with pytest.raises(FabricError):
            MeshWorkerConfig(heartbeat_refresh_seconds=10**400)


class TestDriverSelection:
    def test_auto_selection_prefers_mac_then_x86sim_then_kvm(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        mac = _FakeDriver(BackendKind.MAC_NATIVE, HardwareProvenance.APPLE_HARDWARE, node_id="m1")
        x86 = _FakeDriver(
            BackendKind.LINUX_X86SIM, HardwareProvenance.LINUX_EMULATED, node_id="x86"
        )
        kvm = _FakeDriver(BackendKind.LINUX_KVM_VM, HardwareProvenance.LINUX_KVM, node_id="kvm")

        reg = DriverRegistry()
        reg.register(kvm)
        reg.register(x86)
        reg.register(mac)

        driver, manifest = select_local_worker_driver(paths, registry=reg)
        assert driver is mac
        assert manifest.provenance == HardwareProvenance.APPLE_HARDWARE

        mac.status = NodeStatus.UNSUPPORTED
        driver, manifest = select_local_worker_driver(paths, registry=reg)
        assert driver is x86
        assert manifest.provenance == HardwareProvenance.LINUX_EMULATED

        x86.status = NodeStatus.OFFLINE
        driver, manifest = select_local_worker_driver(paths, registry=reg)
        assert driver is kvm
        assert manifest.provenance == HardwareProvenance.LINUX_KVM

    def test_auto_selection_prefers_ready_over_degraded_regardless_of_order(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        mac = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            status=NodeStatus.DEGRADED,
        )
        x86 = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            status=NodeStatus.READY,
        )
        reg = DriverRegistry()
        reg.register(mac)
        reg.register(x86)

        driver, manifest = select_local_worker_driver(paths, registry=reg, node_id="custom-node")
        assert driver is x86
        assert manifest.node_id == "custom-node"
        assert manifest.status == NodeStatus.READY

    def test_explicit_backend_passes_node_id_and_fails_closed_when_unusable(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        mac = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            status=NodeStatus.UNSUPPORTED,
            warnings=("Not running on genuine Apple hardware",),
        )
        x86 = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            status=NodeStatus.READY,
        )
        reg = DriverRegistry()
        reg.register(mac)
        reg.register(x86)

        driver, manifest = select_local_worker_driver(
            paths,
            backend=BackendKind.LINUX_X86SIM,
            registry=reg,
            node_id="worker-linux-1",
            labels=("gpu", "local"),
        )
        assert driver is x86
        assert manifest.node_id == "worker-linux-1"
        assert x86.calls[-1] == ("probe", {"node_id": "worker-linux-1", "labels": ("gpu",)})

        with pytest.raises(FabricError, match="unsupported"):
            select_local_worker_driver(paths, backend=BackendKind.MAC_NATIVE, registry=reg)

    def test_explicit_backend_handles_probe_exception_defensively(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        broken = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            probe_exc=OSError(errno.ENOSYS, "not darwin"),
        )
        reg = DriverRegistry()
        reg.register(broken)

        with pytest.raises(FabricError, match="unsupported"):
            select_local_worker_driver(
                paths, backend=BackendKind.MAC_NATIVE, registry=reg, node_id="bad-mac"
            )

    def test_auto_selection_fails_closed_when_none_operational(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        reg = DriverRegistry()
        reg.register(
            _FakeDriver(
                BackendKind.MAC_NATIVE,
                HardwareProvenance.APPLE_HARDWARE,
                status=NodeStatus.UNSUPPORTED,
                warnings=("macOS required",),
            )
        )
        reg.register(
            _FakeDriver(
                BackendKind.LINUX_X86SIM,
                HardwareProvenance.LINUX_EMULATED,
                status=NodeStatus.OFFLINE,
                warnings=("x86sim missing",),
            )
        )
        with pytest.raises(FabricError, match=r"mac-native=unsupported.*linux-x86sim=offline"):
            select_local_worker_driver(paths, registry=reg)


class TestExecuteMeshJob:
    def test_all_valid_mesh_ops_round_trip(self, tmp_path: Path) -> None:
        driver = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="mac-studio",
        )
        work_dir = tmp_path / "work"
        executed_ops: set[str] = set()

        # 1. probe
        res = execute_mesh_job(
            driver,
            MeshJobRequest(node_id="mac-studio", op="probe"),
            work_dir=work_dir,
            node_id="mac-studio",
            labels=("apple-silicon", "local"),
        )
        executed_ops.add("probe")
        assert res.ok is True
        manifest = res.data["manifest"]
        assert manifest["node_id"] == "mac-studio"
        assert manifest["provenance"] == HardwareProvenance.APPLE_HARDWARE.value
        assert "remote" in manifest["labels"]
        assert "local" not in manifest["labels"]
        assert "apple-silicon" in manifest["labels"]

        # 2. list_devices
        res = execute_mesh_job(
            driver,
            MeshJobRequest(node_id="mac-studio", op="list_devices"),
            work_dir=work_dir,
            node_id="mac-studio",
        )
        executed_ops.add("list_devices")
        assert res.ok is True
        assert res.data["devices"] == [{"name": "iphone-1", "state": "Booted"}]

        # 3. ensure_device
        spec = DeviceSpec(name="iphone-1", platform="ios", preset="iphone-16-pro")
        res = execute_mesh_job(
            driver,
            MeshJobRequest(
                node_id="mac-studio",
                op="ensure_device",
                params={"spec": spec.to_dict(), "dry_run": True},
            ),
            work_dir=work_dir,
            node_id="mac-studio",
        )
        executed_ops.add("ensure_device")
        assert res.ok is True
        assert res.data == {"dry_run": True}

        # 4. boot_device
        res = execute_mesh_job(
            driver,
            MeshJobRequest(
                node_id="mac-studio",
                op="boot_device",
                params={"device_name": "iphone-1", "preset": "iphone-16-pro", "dry_run": False},
            ),
            work_dir=work_dir,
            node_id="mac-studio",
        )
        executed_ops.add("boot_device")
        assert res.ok is True
        assert res.data["preset"] == "iphone-16-pro"

        # 5. stop_device
        res = execute_mesh_job(
            driver,
            MeshJobRequest(
                node_id="mac-studio",
                op="stop_device",
                params={"device_name": "iphone-1", "dry_run": False},
            ),
            work_dir=work_dir,
            node_id="mac-studio",
        )
        executed_ops.add("stop_device")
        assert res.ok is True

        # 6. launch_app
        res = execute_mesh_job(
            driver,
            MeshJobRequest(
                node_id="mac-studio",
                op="launch_app",
                params={
                    "device_name": "iphone-1",
                    "bundle_id": "com.example.demo",
                    "args": ("--fast",),
                },
                timeout_seconds=45.0,
            ),
            work_dir=work_dir,
            node_id="mac-studio",
        )
        executed_ops.add("launch_app")
        assert res.ok is True
        assert res.data["pid"] == 4242

        # 7. screenshot
        res = execute_mesh_job(
            driver,
            MeshJobRequest(
                node_id="mac-studio",
                op="screenshot",
                params={"device_name": "iphone-1"},
                timeout_seconds=20.0,
            ),
            work_dir=work_dir,
            node_id="mac-studio",
        )
        executed_ops.add("screenshot")
        assert res.ok is True
        assert res.png_b64 is not None
        decoded = decode_and_validate_mesh_png(res.png_b64)
        assert decoded == driver.screenshot_bytes
        assert res.data["width"] == 2
        assert res.data["height"] == 2
        assert list(work_dir.iterdir()) == []  # temp screenshot dir cleaned up

        # 8. install_app (local CAS cache hit)
        from simbox.fabric.artifacts import ArtifactStore

        cas_paths = SimboxPaths(home=tmp_path / "worker-cas-home")
        demo_app = tmp_path / "Demo.app"
        demo_app.mkdir()
        (demo_app / "Info.plist").write_text("<plist/>", encoding="utf-8")
        stored_app = ArtifactStore(cas_paths).put(demo_app)
        res = execute_mesh_job(
            driver,
            MeshJobRequest(
                node_id="mac-studio",
                op="install_app",
                params={
                    "device_name": "iphone-1",
                    "artifact_id": stored_app.artifact_id,
                    "artifact_name": "Demo.app",
                    "kind": "app-bundle",
                },
            ),
            work_dir=work_dir,
            node_id="mac-studio",
            paths=cas_paths,
        )
        executed_ops.add("install_app")
        assert res.ok is True
        assert res.data["artifact_id"] == stored_app.artifact_id
        assert res.data["cache_hit"] is True

        # 9. run_step (fail closed when allow_remote_exec is not enabled)
        res = execute_mesh_job(
            driver,
            MeshJobRequest(
                node_id="mac-studio",
                op="run_step",
                params={"step_kind": "build", "command": ["swift", "--version"]},
            ),
            work_dir=work_dir,
            node_id="mac-studio",
            paths=cas_paths,
        )
        executed_ops.add("run_step")
        assert res.ok is False
        assert "disabled" in (res.error or "").lower()

        assert executed_ops == VALID_MESH_OPS

    def test_screenshot_rejects_corrupt_oversized_and_symlink(self, tmp_path: Path) -> None:
        work_dir = tmp_path / "work"
        req = MeshJobRequest(node_id="n1", op="screenshot", params={"device_name": "iphone-1"})

        corrupt_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            screenshot_bytes=b"not-a-valid-png",
        )
        res = execute_mesh_job(corrupt_driver, req, work_dir=work_dir, node_id="n1")
        assert res.ok is False
        assert res.error_type == "FabricError"
        assert res.png_b64 is None

        oversized_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            screenshot_bytes=b"\x00" * (MAX_MESH_FRAME_BYTES + 1),
        )
        res = execute_mesh_job(oversized_driver, req, work_dir=work_dir, node_id="n1")
        assert res.ok is False
        assert res.error_type == "OSError"
        assert res.png_b64 is None

        target = tmp_path / "real.png"
        target.write_bytes(_make_valid_png())
        symlink_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            screenshot_symlink_target=target,
        )
        res = execute_mesh_job(symlink_driver, req, work_dir=work_dir, node_id="n1")
        assert res.ok is False
        assert res.png_b64 is None

    def test_driver_exceptions_translated_and_keyboard_interrupt_propagates(
        self, tmp_path: Path
    ) -> None:
        work_dir = tmp_path / "work"
        req = MeshJobRequest(node_id="n1", op="list_devices")

        err_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            action_exc=SimboxError("x86sim daemon crashed"),
        )
        res = execute_mesh_job(err_driver, req, work_dir=work_dir, node_id="n1")
        assert res.ok is False
        assert res.error == "x86sim daemon crashed"
        assert res.error_type == "SimboxError"

        interrupt_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            action_exc=KeyboardInterrupt(),
        )
        with pytest.raises(KeyboardInterrupt):
            execute_mesh_job(interrupt_driver, req, work_dir=work_dir, node_id="n1")


class TestMeshExchangeHttp:
    def test_exchange_handles_200_401_413_500_and_invalid_json(self) -> None:
        responses: list[tuple[int, Any]] = [
            (200, {"key": _VALID_WORKER_KEY, "node_id": "mac-1"}),
            (401, {"error": "revoked"}),
            (413, {"error": "too large"}),
            (500, {"error": "boom"}),
            (200, b"[1, 2, 3]"),
            (200, b'{"x": NaN}'),
        ]

        def _handle(path: str, headers: Any, body: bytes) -> tuple[int, Any]:
            return responses.pop(0)

        with _loopback_mesh_server(_handle) as (origin, seen):
            out = mesh_exchange(origin, "pair", _VALID_JOIN_CODE, {"node_id": "mac-1"})
            assert out == {"key": _VALID_WORKER_KEY, "node_id": "mac-1"}
            assert seen[0]["path"] == "/mesh/pair"
            assert seen[0]["auth"] == f"Mesh {_VALID_JOIN_CODE}"
            assert seen[0]["content_type"] == "application/json"

            with pytest.raises(MeshWorkerRejected):
                mesh_exchange(origin, "poll", _VALID_WORKER_KEY, {})
            with pytest.raises(MeshUploadRejected):
                mesh_exchange(origin, "poll", _VALID_WORKER_KEY, {})
            with pytest.raises(FabricError, match="HTTP 500"):
                mesh_exchange(origin, "poll", _VALID_WORKER_KEY, {})
            with pytest.raises(FabricError, match="non-object"):
                mesh_exchange(origin, "poll", _VALID_WORKER_KEY, {})
            with pytest.raises(FabricError):
                mesh_exchange(origin, "poll", _VALID_WORKER_KEY, {})

    def test_exchange_rejects_oversized_body_and_non_tls_origin(self) -> None:
        with pytest.raises(FabricError, match="non-TLS"):
            mesh_exchange("http://remote.example.com", "poll", _VALID_WORKER_KEY, {})
        with pytest.raises(MeshUploadRejected):
            mesh_exchange(
                "http://127.0.0.1:8080",
                "poll",
                _VALID_WORKER_KEY,
                {"blob": "x" * (MAX_MESH_BODY_BYTES + 10)},
            )


class TestPairingResumeAndServeLoop:
    def test_pair_writes_0600_credentials_and_resume_skips_pairing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = _make_paths(tmp_path)
        driver = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="mac-mini",
        )
        reg = DriverRegistry()
        reg.register(driver)
        manifest = driver.probe_capabilities(node_id="mac-mini", labels=("team-mac",))

        routes_called: list[tuple[str, dict[str, Any]]] = []

        def _fake_exchange(
            origin: str, route: str, token: str, payload: dict[str, Any], **kwargs: Any
        ) -> dict[str, Any]:
            routes_called.append((route, payload))
            if route == "pair":
                assert token == _VALID_JOIN_CODE
                assert "remote" in payload["manifest"]["labels"]
                assert "local" not in payload["manifest"]["labels"]
                return {
                    "key": _VALID_WORKER_KEY,
                    "node_id": "mac-mini",
                    "enrollment_id": "0123456789abcdef",
                    "lease_generation": 1,
                    "labels": ["team-mac"],
                }
            assert route == "poll"
            assert token == _VALID_WORKER_KEY
            if payload.get("action") == "establish":
                return {
                    "ok": True,
                    "action": "establish",
                    "enrollment_id": "0123456789abcdef",
                    "lease_generation": 1,
                }
            return {"ok": True, "action": "lease"}

        monkeypatch.setattr(mesh_worker, "mesh_exchange", _fake_exchange)

        saved = pair_mesh_worker(
            paths,
            origin="https://console.example.com/",
            code=_VALID_JOIN_CODE,
            driver=driver,
            manifest=manifest,
            labels=("team-mac", "local"),
        )
        cred_path = worker_credential_path(paths, "mac-mini")
        assert cred_path.is_file()
        assert stat.S_IMODE(cred_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(cred_path.parent.stat().st_mode) == 0o700
        assert saved["origin"] == "https://console.example.com"
        assert saved["key"] == _VALID_WORKER_KEY

        routes_called.clear()
        summary = run_mesh_worker(
            paths,
            MeshWorkerConfig(resume=True, once=True),
            registry=reg,
        )
        assert [r for r, _ in routes_called] == ["poll", "poll"]
        assert [p["action"] for _, p in routes_called] == ["establish", "lease"]
        assert summary["ok"] is True
        assert summary["resumed"] is True
        assert summary["node_id"] == "mac-mini"
        assert summary["provenance"] == HardwareProvenance.APPLE_HARDWARE.value
        assert "key" not in summary

        # Origin mismatch fails closed on resume.
        with pytest.raises(FabricError, match="No matching saved"):
            load_mesh_worker_credentials(paths, origin="https://other.example.com")

    def test_pair_omits_top_level_node_id_when_unset_to_honor_pinned_join_code(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = _make_paths(tmp_path)
        driver = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
        )
        manifest = driver.probe_capabilities()
        captured: dict[str, Any] = {}

        def _pinned_pair(
            origin: str, route: str, token: str, payload: dict[str, Any], **kwargs: Any
        ) -> dict[str, Any]:
            captured.update(payload)
            return {"key": _VALID_WORKER_KEY, "node_id": "mac-studio-1", "labels": ["remote"]}

        monkeypatch.setattr(mesh_worker, "mesh_exchange", _pinned_pair)
        saved = pair_mesh_worker(
            paths,
            origin="https://console.example.com",
            code=_VALID_JOIN_CODE,
            driver=driver,
            manifest=manifest,
        )
        assert "node_id" not in captured
        assert saved["node_id"] == "mac-studio-1"
        assert worker_credential_path(paths, "mac-studio-1").is_file()

    def test_401_raises_immediately_without_retrying(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = _make_paths(tmp_path)
        driver = _FakeDriver(BackendKind.LINUX_X86SIM, HardwareProvenance.LINUX_EMULATED)
        manifest = driver.probe_capabilities(node_id="linux-1")
        calls = 0

        def _reject(*args: Any, **kwargs: Any) -> dict[str, Any]:
            nonlocal calls
            calls += 1
            raise MeshWorkerRejected("revoked")

        monkeypatch.setattr(mesh_worker, "mesh_exchange", _reject)
        with pytest.raises(MeshWorkerRejected):
            serve_mesh_worker(
                paths,
                origin="https://console.example.com",
                key=_VALID_WORKER_KEY,
                node_id="linux-1",
                driver=driver,
                initial_manifest=manifest,
            )
        assert calls == 1

    def test_413_on_screenshot_converts_to_compact_error_and_resumes_polling(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = _make_paths(tmp_path)
        driver = _FakeDriver(BackendKind.LINUX_X86SIM, HardwareProvenance.LINUX_EMULATED)
        manifest = driver.probe_capabilities(node_id="linux-1")
        stop = threading.Event()
        sent_payloads: list[dict[str, Any]] = []

        shot_req = MeshJobRequest(
            node_id="linux-1",
            op="screenshot",
            op_id="op-shot413001",
            params={"device_name": "iphone-1"},
            timeout_seconds=15.0,
        )

        def _exchange(
            origin: str, route: str, token: str, payload: dict[str, Any], **kwargs: Any
        ) -> dict[str, Any]:
            sent_payloads.append(payload)
            action = payload.get("action")
            if action == "establish":
                return {
                    "ok": True,
                    "action": "establish",
                    "enrollment_id": "0123456789abcdef",
                    "lease_generation": 1,
                }
            if action == "lease":
                if sum(1 for p in sent_payloads if p.get("action") == "lease") == 1:
                    return {
                        "ok": True,
                        "action": "lease",
                        "job_id": _VALID_JOB_ID,
                        "op_id": shot_req.op_id,
                        "lease_generation": 1,
                        "request_digest": shot_req.request_digest,
                        "job": shot_req.to_dict(),
                    }
                stop.set()
                return {"ok": True, "action": "lease"}
            if action == "complete":
                comp_count = sum(1 for p in sent_payloads if p.get("action") == "complete")
                if comp_count == 1:
                    assert "png_b64" in payload["result"]
                    raise MeshUploadRejected("HTTP 413")
                assert payload["job_id"] == _VALID_JOB_ID
                assert payload["result"]["ok"] is False
                assert payload["result"]["error_type"] == "MeshUploadRejected"
                assert "png_b64" not in payload["result"]
                return {
                    "ok": True,
                    "action": "complete",
                    "ack": {
                        "accepted": True,
                        "op_id": payload["op_id"],
                        "job_id": payload["job_id"],
                    },
                }
            return {"ok": True}

        monkeypatch.setattr(mesh_worker, "mesh_exchange", _exchange)
        serve_mesh_worker(
            paths,
            origin="https://console.example.com",
            key=_VALID_WORKER_KEY,
            node_id="linux-1",
            driver=driver,
            initial_manifest=manifest,
            stop_event=stop,
        )
        assert [p["action"] for p in sent_payloads] == [
            "establish",
            "lease",
            "complete",
            "complete",
            "lease",
        ]

    def test_transient_network_error_backs_off_cleanly(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = _make_paths(tmp_path)
        driver = _FakeDriver(BackendKind.LINUX_X86SIM, HardwareProvenance.LINUX_EMULATED)
        manifest = driver.probe_capabilities(node_id="linux-1")
        waits: list[float] = []

        class _RecordingEvent(threading.Event):
            def wait(self, timeout: float | None = None) -> bool:
                if timeout is not None:
                    waits.append(timeout)
                return self.is_set()

        stop = _RecordingEvent()
        attempts = 0

        def _flaky(
            origin: str, route: str, token: str, payload: dict[str, Any], **kwargs: Any
        ) -> dict[str, Any]:
            nonlocal attempts
            attempts += 1
            if attempts <= 3:
                raise FabricError("connection refused")
            if payload.get("action") == "establish":
                stop.set()
                return {
                    "ok": True,
                    "action": "establish",
                    "enrollment_id": "0123456789abcdef",
                    "lease_generation": 1,
                }
            stop.set()
            return {"ok": True, "action": "lease"}

        monkeypatch.setattr(mesh_worker, "mesh_exchange", _flaky)
        serve_mesh_worker(
            paths,
            origin="https://console.example.com",
            key=_VALID_WORKER_KEY,
            node_id="linux-1",
            driver=driver,
            initial_manifest=manifest,
            stop_event=stop,
        )
        assert attempts == 4
        assert waits == [1.0, 2.0, 4.0]

    def test_once_mode_executes_one_leased_job_reports_result_and_exits(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = _make_paths(tmp_path)
        driver = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="mac-once",
        )
        reg = DriverRegistry()
        reg.register(driver)
        poll_payloads: list[dict[str, Any]] = []

        boot_req = MeshJobRequest(
            node_id="mac-once",
            op="boot_device",
            op_id="op-onceboot01",
            params={
                "device_name": "iphone-1",
                "preset": "iphone-16-pro",
                "dry_run": True,
            },
            timeout_seconds=30.0,
        )

        def _exchange(
            origin: str, route: str, token: str, payload: dict[str, Any], **kwargs: Any
        ) -> dict[str, Any]:
            if route == "pair":
                return {
                    "key": _VALID_WORKER_KEY,
                    "node_id": "mac-once",
                    "enrollment_id": "0123456789abcdef",
                    "lease_generation": 1,
                }
            poll_payloads.append(payload)
            action = payload.get("action")
            if action == "establish":
                return {
                    "ok": True,
                    "action": "establish",
                    "enrollment_id": "0123456789abcdef",
                    "lease_generation": 1,
                }
            if action == "lease":
                return {
                    "ok": True,
                    "action": "lease",
                    "job_id": _VALID_JOB_ID,
                    "op_id": boot_req.op_id,
                    "lease_generation": 1,
                    "request_digest": boot_req.request_digest,
                    "job": boot_req.to_dict(),
                }
            return {
                "ok": True,
                "action": "complete",
                "ack": {
                    "accepted": True,
                    "op_id": payload["op_id"],
                    "job_id": payload["job_id"],
                },
            }

        monkeypatch.setattr(mesh_worker, "mesh_exchange", _exchange)
        summary = run_mesh_worker(
            paths,
            MeshWorkerConfig(
                origin="https://console.example.com",
                node_id="mac-once",
                once=True,
            ),
            join_code=_VALID_JOIN_CODE,
            registry=reg,
        )
        assert summary["ok"] is True
        assert summary["once"] is True
        assert [p["action"] for p in poll_payloads] == ["establish", "lease", "complete"]
        assert poll_payloads[2]["job_id"] == _VALID_JOB_ID
        assert poll_payloads[2]["result"]["ok"] is True
        assert poll_payloads[2]["result"]["op"] == "boot_device"
        assert [c[0] for c in driver.calls] == ["probe", "boot_device"]

    def test_mismatched_job_node_id_fails_closed_without_running_driver(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = _make_paths(tmp_path)
        driver = _FakeDriver(BackendKind.LINUX_X86SIM, HardwareProvenance.LINUX_EMULATED)
        manifest = driver.probe_capabilities(node_id="linux-a")
        driver.calls.clear()
        poll_payloads: list[dict[str, Any]] = []
        wrong_req = MeshJobRequest(
            node_id="other-node",
            op="list_devices",
            op_id="op-wrongnode1",
            params={},
            timeout_seconds=30.0,
        )

        def _exchange(
            origin: str, route: str, token: str, payload: dict[str, Any], **kwargs: Any
        ) -> dict[str, Any]:
            poll_payloads.append(payload)
            action = payload.get("action")
            if action == "establish":
                return {
                    "ok": True,
                    "action": "establish",
                    "enrollment_id": "0123456789abcdef",
                    "lease_generation": 1,
                }
            if action == "lease":
                return {
                    "ok": True,
                    "action": "lease",
                    "job_id": _VALID_JOB_ID,
                    "op_id": wrong_req.op_id,
                    "lease_generation": 1,
                    "request_digest": wrong_req.request_digest,
                    "job": wrong_req.to_dict(),
                }
            return {
                "ok": True,
                "action": "complete",
                "ack": {
                    "accepted": True,
                    "op_id": payload["op_id"],
                    "job_id": payload["job_id"],
                },
            }

        monkeypatch.setattr(mesh_worker, "mesh_exchange", _exchange)
        serve_mesh_worker(
            paths,
            origin="https://console.example.com",
            key=_VALID_WORKER_KEY,
            node_id="linux-a",
            driver=driver,
            initial_manifest=manifest,
            once=True,
        )
        assert driver.calls == []
        assert [p["action"] for p in poll_payloads] == ["establish", "lease", "complete"]
        assert poll_payloads[2]["result"]["ok"] is False
        assert "other-node" in poll_payloads[2]["result"]["error"]

    def test_post_replace_journal_fsync_failure_preserves_worker_screenshot_frame(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = _make_paths(tmp_path)
        journal = mesh_worker.WorkerOpJournal(
            paths, origin="https://console.example.com", node_id="shot-fsync"
        )
        try:
            op_id = "op-wfsync0001"
            journal.record_running(
                op_id=op_id,
                job_id=_VALID_JOB_ID,
                op="screenshot",
                request_digest="a" * 64,
                session_id="sess-fsync-1",
                lease_generation=1,
            )
            orig_fsync = mesh_worker._fsync_dir_strict
            monkeypatch.setattr(
                mesh_worker,
                "_fsync_dir_strict",
                lambda d: (
                    orig_fsync(d)
                    if d != journal.dir_path
                    else (_ for _ in ()).throw(OSError("dir fsync EIO"))
                ),
            )
            png_b64 = base64.b64encode(_make_valid_png()).decode("ascii")
            with pytest.raises(mesh_worker._WorkerPostReplaceFsyncError):
                journal.record_finished(
                    op_id,
                    result=MeshJobResult(
                        ok=True,
                        op="screenshot",
                        outcome="completed",
                        detail="ok",
                        png_b64=png_b64,
                    ),
                    exec_ms=12.0,
                )
            monkeypatch.setattr(mesh_worker, "_fsync_dir_strict", orig_fsync)
            assert journal._frame_path(op_id).is_file()
        finally:
            journal.close()

        reloaded = mesh_worker.WorkerOpJournal(
            paths, origin="https://console.example.com", node_id="shot-fsync"
        )
        try:
            entry = reloaded.get(op_id)
            assert entry is not None and entry.frame_stored is True
            recovered_res = reloaded.build_completion_result(entry)
            assert recovered_res.ok is True
            assert recovered_res.png_b64 == png_b64
        finally:
            reloaded.close()

    def test_persistent_413_on_recovered_completion_does_not_block_startup_polling(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = _make_paths(tmp_path)
        driver = _FakeDriver(BackendKind.LINUX_X86SIM, HardwareProvenance.LINUX_EMULATED)
        manifest = driver.probe_capabilities(node_id="linux-413")
        stop = threading.Event()
        op_id = "op-persist413"

        # Seed an unacknowledged screenshot completion from a prior crashed run.
        j_seed = mesh_worker.WorkerOpJournal(
            paths, origin="https://console.example.com", node_id="linux-413"
        )
        try:
            j_seed.record_running(
                op_id=op_id,
                job_id=_VALID_JOB_ID,
                op="screenshot",
                request_digest="b" * 64,
                session_id="sess-prev-413",
                lease_generation=1,
            )
            j_seed.record_finished(
                op_id,
                result=MeshJobResult(
                    ok=True,
                    op="screenshot",
                    outcome="completed",
                    detail="captured",
                    png_b64=base64.b64encode(_make_valid_png()).decode("ascii"),
                ),
                exec_ms=5.0,
            )
        finally:
            j_seed.close()

        actions: list[str] = []

        def _always_413_on_complete(
            origin: str, route: str, token: str, payload: dict[str, Any], **kwargs: Any
        ) -> dict[str, Any]:
            action = str(payload.get("action"))
            actions.append(action)
            if action == "complete":
                raise MeshUploadRejected("HTTP 413 persistent proxy cap")
            if action == "establish":
                return {
                    "ok": True,
                    "action": "establish",
                    "enrollment_id": "0123456789abcdef",
                    "lease_generation": 2,
                }
            if action == "lease":
                stop.set()
                return {"ok": True, "action": "lease"}
            return {"ok": True}

        monkeypatch.setattr(mesh_worker, "mesh_exchange", _always_413_on_complete)
        serve_mesh_worker(
            paths,
            origin="https://console.example.com",
            key=_VALID_WORKER_KEY,
            node_id="linux-413",
            driver=driver,
            initial_manifest=manifest,
            stop_event=stop,
        )
        # Tried original + compacted upload, abandoned delivery without blocking, then
        # established session and resumed lease polling!
        assert actions == ["complete", "complete", "establish", "lease"]
        j_check = mesh_worker.WorkerOpJournal(
            paths, origin="https://console.example.com", node_id="linux-413"
        )
        try:
            saved = j_check.get(op_id)
            assert saved is not None
            assert saved.delivery_abandoned is True
            assert saved.compacted is True
            assert j_check.unacked_entries() == []
        finally:
            j_check.close()

    def test_orphan_frame_reclaimed_on_startup_and_pair_attempt_id_persisted_across_cred_write_fail(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. Orphan frame left after post-replace compaction is reclaimed on startup reconcile.
        paths = _make_paths(tmp_path / "orphan")
        j = mesh_worker.WorkerOpJournal(
            paths, origin="https://console.example.com", node_id="orphan-node"
        )
        try:
            orphan_dir = j.frames_dir / "orphan-node"
            orphan_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            orphan_file = orphan_dir / "op-orphan0001.png"
            orphan_file.write_bytes(_make_valid_png())
            j.reconcile_startup()
            assert not orphan_file.exists()
        finally:
            j.close()

        # 2. Failed credential write retains persisted pair_attempt_id for next join retry,
        #    and cleans it up once credential write succeeds!
        p_paths = _make_paths(tmp_path / "pair-retry")
        driver = _FakeDriver(BackendKind.LINUX_X86SIM, HardwareProvenance.LINUX_EMULATED)
        manifest = driver.probe_capabilities(node_id="retry-pair")
        seen_attempts: list[str] = []

        def _fake_pair(
            _origin: str, _route: str, _token: str, payload: dict[str, Any], **_kw: Any
        ) -> dict[str, Any]:
            # Verify attempt marker is already durably on disk BEFORE contacting broker!
            markers = list((p_paths.home / "mesh").glob(".pair-attempt-*.json"))
            assert len(markers) == 1
            seen_attempts.append(str(payload["pair_attempt_id"]))
            return {"key": _VALID_WORKER_KEY, "node_id": "retry-pair", "labels": ["remote"]}

        monkeypatch.setattr(mesh_worker, "mesh_exchange", _fake_pair)
        orig_atomic = mesh_worker.atomic_write_json

        def _fail_cred_only(path: Path, data: Any, *, mode: int = 0o600) -> None:
            if path.name.startswith("worker-"):
                raise OSError("ENOSPC writing credentials")
            orig_atomic(path, data, mode=mode)

        monkeypatch.setattr(mesh_worker, "atomic_write_json", _fail_cred_only)
        with pytest.raises(FabricError, match="Failed to persist mesh worker credentials"):
            pair_mesh_worker(
                p_paths,
                origin="https://console.example.com",
                code=_VALID_JOIN_CODE,
                driver=driver,
                manifest=manifest,
                node_id="retry-pair",
            )
        monkeypatch.setattr(mesh_worker, "atomic_write_json", orig_atomic)
        saved = pair_mesh_worker(
            p_paths,
            origin="https://console.example.com",
            code=_VALID_JOIN_CODE,
            driver=driver,
            manifest=manifest,
            node_id="retry-pair",
        )
        assert saved["node_id"] == "retry-pair"
        assert len(seen_attempts) == 2 and seen_attempts[0] == seen_attempts[1]
        assert list((p_paths.home / "mesh").glob(".pair-attempt-*.json")) == []

    def test_compute_worker_mesh_features_omits_cas_install_for_tart(self, tmp_path: Path) -> None:
        tart_features = mesh_worker.compute_worker_mesh_features(backend=BackendKind.MAC_TART_VM)
        assert "cas-install" not in tart_features
        tart_exec_features = mesh_worker.compute_worker_mesh_features(
            allow_remote_exec=True,
            exec_root=tmp_path,
            backend=BackendKind.MAC_TART_VM,
        )
        assert "cas-install" not in tart_exec_features
        assert "run-step" in tart_exec_features

        for installable in (
            BackendKind.LINUX_X86SIM,
            BackendKind.MAC_NATIVE,
            BackendKind.ANDROID,
            BackendKind.PHYSICAL_IOS,
        ):
            assert "cas-install" in mesh_worker.compute_worker_mesh_features(backend=installable)

    def test_tart_worker_rejects_build_run_step_on_broker_and_worker_and_accepts_oci_boot_preset(
        self, tmp_path: Path
    ) -> None:
        from simbox.deploy.mesh import MeshBroker
        from simbox.fabric.drivers.remote_mesh import RemoteMeshClient, RemoteMeshDriver
        from simbox.fabric.mesh_protocol import MESH_PROTOCOL_VERSION, MeshOperationError
        from simbox.fabric.models import StepKind

        exec_root = tmp_path / "exec-root"
        exec_root.mkdir()
        tart_drv = _FakeDriver(
            BackendKind.MAC_TART_VM,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="tart-mac-1",
            supported_steps=(StepKind.BOOT, StepKind.DEV_RUN),
        )
        tart_manifest = tart_drv.probe_capabilities(node_id="tart-mac-1")
        assert tart_manifest.supported_steps == (StepKind.BOOT, StepKind.DEV_RUN)

        # 1. Broker rejects BUILD run_step for a Tart node advertising only BOOT + DEV_RUN.
        broker = MeshBroker(tmp_path / "tart-broker")
        try:
            issued = broker.issue_join_code(node_id="tart-mac-1")
            paired = broker.pair(
                issued["code"],
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "node_id": "tart-mac-1",
                    "manifest": tart_manifest.to_dict(),
                    "mesh_features": list(
                        mesh_worker.compute_worker_mesh_features(
                            allow_remote_exec=True,
                            exec_root=exec_root,
                            backend=BackendKind.MAC_TART_VM,
                        )
                    ),
                },
            )
            key = str(paired["key"])
            est = broker.poll(
                key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "establish",
                    "session_id": "s-tart-000001",
                    "manifest": tart_manifest.to_dict(),
                    "mesh_features": ["run-step"],
                },
            )
            assert est is not None and est["lease_generation"] == 1
            with pytest.raises(MeshOperationError) as exc_info:
                broker.submit_job(
                    MeshJobRequest(
                        node_id="tart-mac-1",
                        op="run_step",
                        params={"step_kind": "build", "command": ["swift", "build"]},
                    ).to_dict()
                )
            assert exc_info.value.code == "unsupported_step"

            # DEV_RUN remains eligible for an opted-in Tart worker and is leased cleanly.
            dev_result: list[dict[str, Any]] = []
            dev_errors: list[BaseException] = []

            def _submit_bg(req_obj: MeshJobRequest) -> None:
                try:
                    dev_result.append(broker.submit_job(req_obj.to_dict()))
                except BaseException as exc:  # pragma: no cover - surfaced by test
                    dev_errors.append(exc)

            dev_req1 = MeshJobRequest(
                node_id="tart-mac-1",
                op="run_step",
                op_id="op-tartdev00001",
                params={"step_kind": "dev-run", "command": ["swift", "--version"]},
                timeout_seconds=5.0,
            )
            t1 = threading.Thread(target=_submit_bg, args=(dev_req1,), daemon=True)
            t1.start()
            leased = broker.poll(
                key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": "s-tart-000001",
                    "lease_generation": 1,
                    "manifest": tart_manifest.to_dict(),
                    "timeout_seconds": 5.0,
                },
            )
            assert leased is not None and leased.get("op_id") == "op-tartdev00001"
            broker.poll(
                key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "complete",
                    "session_id": "s-tart-000001",
                    "lease_generation": 1,
                    "job_id": leased["job_id"],
                    "op_id": leased["op_id"],
                    "op": "run_step",
                    "request_digest": leased["request_digest"],
                    "result": {
                        "ok": True,
                        "op": "run_step",
                        "outcome": "completed",
                        "detail": "ok",
                        "data": {"step_kind": "dev-run", "exit_code": 0},
                    },
                },
            )
            t1.join(timeout=5.0)
            assert not dev_errors
            assert dev_result and dev_result[0]["ok"] is True

            # Lease revalidation fails a queued run_step if the node drops that step.
            dev_result2: list[dict[str, Any]] = []
            dev_errors2: list[BaseException] = []

            def _submit_bg2(req_obj: MeshJobRequest) -> None:
                try:
                    dev_result2.append(broker.submit_job(req_obj.to_dict()))
                except BaseException as exc:  # pragma: no cover - surfaced by test
                    dev_errors2.append(exc)

            dev_req2 = MeshJobRequest(
                node_id="tart-mac-1",
                op="run_step",
                op_id="op-tartdev00002",
                params={"step_kind": "dev-run", "command": ["swift", "--version"]},
                timeout_seconds=5.0,
            )
            t2 = threading.Thread(target=_submit_bg2, args=(dev_req2,), daemon=True)
            t2.start()
            # Wait briefly for dev_req2 to enter the broker queue before refreshing manifest.
            import time as _time

            deadline = _time.monotonic() + 2.0
            while _time.monotonic() < deadline:
                with broker._cond:
                    if "op-tartdev00002" in broker._ops:
                        break
                _time.sleep(0.01)
            boot_only_manifest = _FakeDriver(
                BackendKind.MAC_TART_VM,
                HardwareProvenance.APPLE_HARDWARE,
                node_id="tart-mac-1",
                supported_steps=(StepKind.BOOT,),
            ).probe_capabilities(node_id="tart-mac-1")
            revalidated = broker.poll(
                key,
                {
                    "protocol_version": MESH_PROTOCOL_VERSION,
                    "action": "lease",
                    "session_id": "s-tart-000001",
                    "lease_generation": 1,
                    "manifest": boot_only_manifest.to_dict(),
                    "wait_seconds": 0.05,
                },
            )
            assert revalidated is not None and "job_id" not in revalidated
            t2.join(timeout=5.0)
            assert not dev_errors2
            assert dev_result2 and dev_result2[0]["ok"] is False
            assert "does not advertise support for step 'dev-run'" in dev_result2[0]["error"]

            # 2. Mesh boot_device accepts Tart OCI reference presets (matching ensure_device).
            oci_ref = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
            boot_req = MeshJobRequest(
                node_id="tart-mac-1",
                op="boot_device",
                params={"device_name": "tahoe-ci", "preset": oci_ref, "dry_run": True},
            )
            assert MeshJobRequest.from_dict(boot_req.to_dict()).params["preset"] == oci_ref

            submitted_ops: list[dict[str, Any]] = []

            class _StubClient(RemoteMeshClient):
                def submit_job(self, req: MeshJobRequest) -> MeshJobResult:
                    submitted_ops.append(req.to_dict())
                    return MeshJobResult(
                        ok=True,
                        op="boot_device",
                        outcome="completed",
                        detail="ok",
                        data={"action": "boot", "device": "tahoe-ci"},
                    )

            stub_client = _StubClient("https://console.example.com", "a" * 32)
            remote_tart = RemoteMeshDriver(
                stub_client,
                node_id="tart-mac-1",
                backend=BackendKind.MAC_TART_VM,
                provenance=HardwareProvenance.APPLE_HARDWARE,
            )
            res = remote_tart.boot_device("tahoe-ci", preset=oci_ref, dry_run=True)
            assert res.ok is True
            assert submitted_ops[0]["params"]["preset"] == oci_ref

            # Non-Tart RemoteMeshDriver still rejects OCI slash presets on boot_device.
            remote_sim = RemoteMeshDriver(
                stub_client,
                node_id="mac-sim-1",
                backend=BackendKind.MAC_NATIVE,
                provenance=HardwareProvenance.APPLE_HARDWARE,
            )
            with pytest.raises(FabricError):
                remote_sim.boot_device("iphone-18", preset=oci_ref, dry_run=True)
        finally:
            broker.close()

        # 3. Worker-side defense-in-depth rejects BUILD on Tart worker (both explicit and probed).
        build_req = MeshJobRequest(
            node_id="tart-mac-1",
            op="run_step",
            params={"step_kind": "build", "command": ["swift", "build"]},
        )
        res_explicit = execute_mesh_job(
            tart_drv,
            build_req,
            work_dir=tmp_path / "work",
            node_id="tart-mac-1",
            allow_remote_exec=True,
            exec_root=exec_root,
            supported_steps=tart_manifest.supported_steps,
        )
        assert res_explicit.ok is False
        assert "does not support step 'build'" in (res_explicit.error or res_explicit.detail)

        res_probed = execute_mesh_job(
            tart_drv,
            build_req,
            work_dir=tmp_path / "work",
            node_id="tart-mac-1",
            allow_remote_exec=True,
            exec_root=exec_root,
        )
        assert res_probed.ok is False
        assert "does not support step 'build'" in (res_probed.error or res_probed.detail)


@pytest.mark.parametrize(
    "argv",
    [
        ("xcrun", "sh", "-c", "true"),
        ("xcrun", "--run", "sh"),
        ("xcrun", "swift", "-e", "print(1)"),
        ("swift", "-e", "print(1)"),
        ("swift", "test.swift"),
        ("swift", "run", "script"),
        ("swift", "--version", "-e", "1"),
    ],
)
def test_step_dispatchers_reject_unrestricted_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: tuple[str, ...]
) -> None:
    monkeypatch.setattr(mesh_worker.shutil, "which", lambda tool: "/bin/" + tool)
    with pytest.raises(FabricError, match="Disallowed remote"):
        mesh_worker._resolve_allowlisted_tool(argv, exec_root=tmp_path)


def test_step_dispatchers_preserve_build_commands_and_scrub_worker_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mesh_worker.shutil, "which", lambda tool: "/bin/" + tool)
    for argv in (
        ("swift", "test"),
        ("swift", "build"),
        ("xcrun", "swift", "test"),
        ("xcrun", "codesign"),
        ("xcrun", "xcodebuild"),
    ):
        assert mesh_worker._resolve_allowlisted_tool(argv, exec_root=tmp_path) == [
            "/bin/" + argv[0],
            *argv[1:],
        ]
    for name in (
        "SIMBOX_HOME",
        "_JAVA_OPTIONS",
        "JAVA_OPTS",
        "JVM_OPTS",
        "JVM_OPTIONS",
        "JAVA_TOOL_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "GRADLE_OPTS",
        "GRADLE_USER_HOME",
        "GRADLE_HOME",
    ):
        monkeypatch.setenv(name, "/tmp/worker-only")
        assert name not in mesh_worker._build_scrubbed_step_env({})
        with pytest.raises(FabricError, match="disallowed"):
            mesh_worker._build_scrubbed_step_env({name: "override"})


def test_resume_flushes_completed_inventory_with_offline_backend(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    paths = _make_paths(tmp_path)
    origin = "https://console.example.org"
    driver = _FakeDriver(BackendKind.MAC_NATIVE, HardwareProvenance.APPLE_HARDWARE)
    registry = DriverRegistry()
    registry.register(driver)
    calls: list[dict[str, Any]] = []

    def exchange(
        origin: str, route: str, key: str, payload: dict[str, Any], **kwargs: Any
    ) -> dict[str, Any]:
        if route == "pair":
            return {
                "key": _VALID_WORKER_KEY,
                "labels": ["gpu", "remote", "lab"],
                "forced_labels": ["lab"],
            }
        calls.append(payload)
        return {
            "ok": True,
            "ack": {"accepted": True, "op_id": payload["op_id"], "job_id": payload["job_id"]},
        }

    monkeypatch.setattr(mesh_worker, "mesh_exchange", exchange)
    pair_mesh_worker(
        paths,
        origin=origin,
        driver=driver,
        code=_VALID_JOIN_CODE,
        manifest=driver.probe_capabilities(labels=("gpu",)),
        labels=("custom",),
    )
    node = driver.node_id
    devices = [
        {"name": f"phone-{n}", "state": "offline", "model": "simulator"} for n in range(5500)
    ]
    with closing(mesh_worker.WorkerOpJournal(paths, origin=origin, node_id=node)) as journal:
        op_id = "op-recovered-inventory"
        journal.record_running(
            op_id=op_id,
            job_id=_VALID_JOB_ID,
            op="list_devices",
            request_digest="a" * 64,
            session_id="previous",
            lease_generation=3,
        )
        journal.record_finished(
            op_id,
            result=MeshJobResult(
                ok=True,
                op="list_devices",
                outcome="completed",
                detail="inventory",
                data={"devices": devices},
            ),
            exec_ms=0.1,
        )
        assert journal.journal_path.stat().st_size < mesh_worker.MAX_OPS_JOURNAL_BYTES
        assert (
            len(json.dumps(json.loads(journal.journal_path.read_text()), indent=2))
            > mesh_worker.MAX_OPS_JOURNAL_BYTES
        )
    driver.status = NodeStatus.OFFLINE
    with pytest.raises(FabricError, match="offline"):
        run_mesh_worker(paths, MeshWorkerConfig(resume=True, once=True), registry=registry)
    assert set(driver.calls[-1][1]["labels"]) == {"lab", "custom"}
    assert [p["action"] for p in calls] == ["complete"]
    assert calls[0]["session_id"] == "previous" and calls[0]["lease_generation"] == 3
    assert calls[0]["result"]["data"]["devices"] == devices
    with closing(mesh_worker.WorkerOpJournal(paths, origin=origin, node_id=node)) as journal:
        assert not journal.unacked_entries()


def test_overlapping_worker_and_forced_labels_deduplicated_before_limit(
    tmp_path: Path,
) -> None:
    labels = tuple(f"lbl-{i}" for i in range(9))
    # Nine overlapping labels from both sources must deduplicate to 9 (not fail >16 cap).
    merged = mesh_worker._sanitize_worker_labels(tuple(dict.fromkeys((*labels, *labels))))
    assert len(merged) == 9

"""Host-isolated unit tests for simbox.fabric.drivers.remote_mesh."""

from __future__ import annotations

import base64
import http.client
import io
import json
import struct
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

import simbox.fabric as fabric_pkg
import simbox.fabric.drivers as drivers_pkg
from simbox.errors import FabricError
from simbox.fabric.drivers.remote_mesh import (
    RemoteMeshClient,
    RemoteMeshDriver,
    collect_remote_mesh_manifests,
)
from simbox.fabric.mesh_protocol import (
    MAX_MESH_NODES,
    MAX_MESH_TIMEOUT_SECONDS,
    MeshJobRequest,
)
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    HardwareProvenance,
    NodeStatus,
    StepKind,
)
from simbox.fabric.protocol import SimboxDriver


def _make_valid_png(width: int = 2, height: int = 2) -> bytes:
    def _chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_scanlines = b"".join(b"\x00" + (b"\x40\x80\xc0" * width) for _ in range(height))
    idat = zlib.compress(raw_scanlines)
    return (
        b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")
    )


def _sample_manifest_dict(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "node_id": "worker-local-name",
        "backend": BackendKind.MAC_NATIVE.value,
        "provenance": HardwareProvenance.APPLE_HARDWARE.value,
        "status": NodeStatus.READY.value,
        "host_os": "darwin",
        "host_arch": "arm64",
        "cpu_cores": 14,
        "memory_gb": 48.0,
        "gpu_available": True,
        "gpu_name": "Apple M4 Pro",
        "xcode_version": "27.2",
        "supported_platforms": ["ios", "ipados"],
        "supported_runtimes": ["iOS 27.2 (23A100)"],
        "supported_steps": [StepKind.BOOT.value, StepKind.SIGN.value],
        "labels": ["local", "mac-studio"],
        "warnings": [],
        "probed_at": "2026-12-13T00:00:00+00:00",
    }
    base.update(overrides)
    return base


class _FakeResponse:
    def __init__(
        self,
        status: int,
        body: bytes,
        *,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status = status
        self._buf = io.BytesIO(body)
        msg = http.client.HTTPMessage()
        if headers:
            for k, v in headers.items():
                msg[k] = v
        else:
            msg["Content-Length"] = str(len(body))
        self.headers = msg
        self.chunked = False
        self.length: int | None = len(body)

    def read(self, amt: int = -1) -> bytes:
        return self._buf.read(amt)


@dataclass
class _RecordedCall:
    scheme: str
    host: str
    port: int | None
    timeout: float | None
    method: str = ""
    path: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes | None = None
    closed: bool = False


def _install_fake_http(
    monkeypatch: pytest.MonkeyPatch,
    handler: Callable[[_RecordedCall], _FakeResponse],
) -> list[_RecordedCall]:
    calls: list[_RecordedCall] = []

    def _make_conn_cls(scheme: str) -> type[Any]:
        class _FakeConn:
            def __init__(
                self,
                host: str,
                port: int | None = None,
                timeout: float | None = None,
            ) -> None:
                self._rec = _RecordedCall(scheme=scheme, host=host, port=port, timeout=timeout)
                calls.append(self._rec)

            def request(
                self,
                method: str,
                url: str,
                body: bytes | None = None,
                headers: dict[str, str] | None = None,
            ) -> None:
                self._rec.method = method
                self._rec.path = url
                self._rec.body = body
                self._rec.headers = dict(headers or {})

            def getresponse(self) -> _FakeResponse:
                return handler(self._rec)

            def close(self) -> None:
                self._rec.closed = True

        return _FakeConn

    monkeypatch.setattr(http.client, "HTTPConnection", _make_conn_cls("http"))
    monkeypatch.setattr(http.client, "HTTPSConnection", _make_conn_cls("https"))
    return calls


def _json_response(payload: Any, *, status: int = 200) -> _FakeResponse:
    return _FakeResponse(status, json.dumps(payload).encode("utf-8"))


class TestRemoteMeshClientValidation:
    def test_valid_https_and_loopback_http_and_redacted_repr(self) -> None:
        c1 = RemoteMeshClient("https://mesh.example.com:8443/", "secret-token-1234", timeout=15.0)
        assert c1.origin == "https://mesh.example.com:8443"
        assert c1.timeout == 15.0
        assert "secret-token-1234" not in repr(c1)

        c2 = RemoteMeshClient("http://127.0.0.1:8080/", "tok_abc")
        assert c2.origin == "http://127.0.0.1:8080"

        c3 = RemoteMeshClient("http://[::1]:8080", "tok_v6")
        assert c3.origin == "http://[::1]:8080"

    @pytest.mark.parametrize(
        "bad_origin",
        [
            "http://mesh.example.com",
            "https://u:p@mesh.example.com",
            "https://mesh.example.com/path",
        ],
    )
    def test_rejects_bad_origin(self, bad_origin: str) -> None:
        with pytest.raises(FabricError):
            RemoteMeshClient(bad_origin, "valid-token")

    @pytest.mark.parametrize(
        "bad_token",
        [
            "",
            None,
            123,
            "has space",
            "line\nbreak",
            "cr\rbreak",
            "tab\there",
            "null\x00byte",
            "nonascii-\u00e9",
        ],
    )
    def test_rejects_bad_auth_token(self, bad_token: object) -> None:
        with pytest.raises(FabricError):
            RemoteMeshClient("https://mesh.example.com", bad_token)  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "bad_timeout",
        [
            True,
            False,
            0,
            -1,
            float("nan"),
            float("inf"),
            pytest.param(10**5000, id="huge-int-5000"),
        ],
    )
    def test_rejects_bad_timeout(self, bad_timeout: object) -> None:
        with pytest.raises(FabricError):
            RemoteMeshClient("https://mesh.example.com", "valid-token", timeout=bad_timeout)  # type: ignore[arg-type]


class TestRemoteMeshClientHttp:
    def test_headers_connection_scheme_and_close_per_request(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls = _install_fake_http(
            monkeypatch,
            lambda rec: (
                _json_response({"ok": True, "nodes": []})
                if rec.method == "GET"
                else _json_response({"ok": True, "code": "A" * 32, "expires_in": 300})
            ),
        )
        https_client = RemoteMeshClient("https://mesh.example.com:8443/", "tok-xyz", timeout=20.0)
        assert https_client.list_nodes() == []
        join = https_client.issue_join_code(node_id="mac-01", labels=("rack-a",), ttl_seconds=120)
        assert join["code"] == "A" * 32

        loop_client = RemoteMeshClient("http://[::1]:9000", "tok-loop", timeout=10.0)
        assert loop_client.list_nodes() == []

        assert len(calls) == 3
        get_call, post_call, v6_call = calls
        assert get_call.scheme == "https"
        assert get_call.host == "mesh.example.com"
        assert get_call.port == 8443
        assert get_call.headers["Authorization"] == "Bearer tok-xyz"
        assert get_call.headers["Accept"] == "application/json"
        assert "X-Simbox-Request" not in get_call.headers
        assert get_call.closed is True

        assert post_call.scheme == "https"
        assert post_call.path == "/api/mesh/join-code"
        assert post_call.headers["Authorization"] == "Bearer tok-xyz"
        assert post_call.headers["Content-Type"] == "application/json"
        assert post_call.headers["X-Simbox-Request"] == "1"
        assert post_call.headers["Origin"] == "https://mesh.example.com:8443"
        assert json.loads((post_call.body or b"{}").decode("utf-8")) == {
            "labels": ["rack-a"],
            "ttl_seconds": 120,
            "node_id": "mac-01",
        }
        assert post_call.closed is True

        assert v6_call.scheme == "http"
        assert v6_call.host == "::1"
        assert v6_call.port == 9000
        assert v6_call.closed is True

    def test_list_nodes_accepts_both_envelopes_and_rejects_excess(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        node_entry = {
            "node_id": "mac-1",
            "backend": BackendKind.MAC_NATIVE.value,
            "provenance": HardwareProvenance.APPLE_HARDWARE.value,
            "online": True,
            "labels": ["remote"],
            "manifest": _sample_manifest_dict(),
        }
        _install_fake_http(monkeypatch, lambda _rec: _json_response({"nodes": [node_entry]}))
        client = RemoteMeshClient("http://127.0.0.1:8080", "tok-1")
        nodes = client.list_nodes()
        assert len(nodes) == 1
        assert nodes[0].node_id == "mac-1"

        _install_fake_http(
            monkeypatch,
            lambda _rec: _json_response({"ok": True, "nodes": [node_entry] * (MAX_MESH_NODES + 1)}),
        )
        with pytest.raises(FabricError, match="too many nodes"):
            client.list_nodes()

    def test_revoke_node_and_submit_job_timeout_and_envelope(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        call_idx = 0

        def _handler(rec: _RecordedCall) -> _FakeResponse:
            nonlocal call_idx
            call_idx += 1
            if call_idx == 1:
                return _json_response({"ok": True, "revoked": True})
            if call_idx == 2:
                return _json_response({"ok": True, "revoked": False})
            payload = json.loads((rec.body or b"{}").decode("utf-8"))
            req_op_id = payload["op_id"]
            if call_idx == 3:
                return _json_response(
                    {
                        "ok": True,
                        "op": "probe",
                        "op_id": req_op_id,
                        "detail": "ok",
                        "data": {"x": 1},
                    }
                )
            return _json_response(
                {
                    "ok": True,
                    "job_id": "0123456789abcdef",
                    "result": {
                        "ok": True,
                        "op": "probe",
                        "op_id": req_op_id,
                        "detail": "wrapped",
                        "data": {"y": 2},
                    },
                }
            )

        calls = _install_fake_http(monkeypatch, _handler)
        client = RemoteMeshClient("http://127.0.0.1:8080", "tok-1")

        assert client.revoke_node("mac-1") is True
        assert client.revoke_node("mac-2") is False

        res1 = client.submit_job(MeshJobRequest(node_id="mac-1", op="probe", timeout_seconds=45.0))
        assert res1.ok is True
        assert res1.data == {"x": 1}
        assert calls[2].timeout == 55.0

        res2 = client.submit_job(
            MeshJobRequest(node_id="mac-1", op="probe", timeout_seconds=MAX_MESH_TIMEOUT_SECONDS)
        )
        assert res2.ok is True
        assert res2.detail == "wrapped"
        assert res2.data == {"y": 2}
        assert calls[3].timeout == MAX_MESH_TIMEOUT_SECONDS + 10.0

    @pytest.mark.parametrize(
        ("status", "expected_hint_substr"),
        [
            (401, "bearer token"),
            (404, "enrolled"),
            (409, "conflict"),
            (429, "busy"),
            (503, "offline"),
        ],
    )
    def test_http_error_status_translation_and_sanitization(
        self,
        monkeypatch: pytest.MonkeyPatch,
        status: int,
        expected_hint_substr: str,
    ) -> None:
        calls = _install_fake_http(
            monkeypatch,
            lambda _rec: _json_response({"error": f"err\x00line\nstatus-{status}"}, status=status),
        )
        client = RemoteMeshClient("https://mesh.example.com", "tok-1")
        with pytest.raises(FabricError) as exc_info:
            client.list_nodes()
        assert f"HTTP {status}" in exc_info.value.message
        assert "\x00" not in exc_info.value.message
        assert "\n" not in exc_info.value.message
        assert exc_info.value.hint is not None
        assert expected_hint_substr in exc_info.value.hint.lower()
        assert calls[0].closed is True

    def test_server_hint_preserved_on_http_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install_fake_http(
            monkeypatch,
            lambda _rec: _json_response(
                {"error": "Node locked", "hint": "Retry in 5s"}, status=409
            ),
        )
        client = RemoteMeshClient("https://mesh.example.com", "tok-1")
        with pytest.raises(FabricError) as exc_info:
            client.list_nodes()
        assert exc_info.value.hint == "Retry in 5s"

    @pytest.mark.parametrize(
        "exc_to_raise",
        [
            ConnectionRefusedError("connection refused"),
            http.client.BadStatusLine("garbage"),
            http.client.RemoteDisconnected("closed"),
            TimeoutError("timed out"),
        ],
    )
    def test_connection_and_http_exceptions_translated_and_closed(
        self,
        monkeypatch: pytest.MonkeyPatch,
        exc_to_raise: Exception,
    ) -> None:
        def _boom(_rec: _RecordedCall) -> _FakeResponse:
            raise exc_to_raise

        calls = _install_fake_http(monkeypatch, _boom)
        client = RemoteMeshClient("https://mesh.example.com", "tok-1")
        with pytest.raises(FabricError) as exc_info:
            client.list_nodes()
        assert exc_info.value.hint is not None
        assert calls[0].closed is True

    def test_invalid_json_nan_and_oversized_body_rejected(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = RemoteMeshClient("https://mesh.example.com", "tok-1")

        _install_fake_http(monkeypatch, lambda _rec: _FakeResponse(200, b'{"x": NaN}'))
        with pytest.raises(FabricError, match="invalid JSON"):
            client.list_nodes()

        _install_fake_http(monkeypatch, lambda _rec: _FakeResponse(200, b"[]"))
        with pytest.raises(FabricError, match="unexpected JSON payload"):
            client.list_nodes()

        _install_fake_http(
            monkeypatch,
            lambda _rec: _FakeResponse(
                200, b"{}", headers={"Content-Length": str(100 * 1024 * 1024)}
            ),
        )
        with pytest.raises(FabricError):
            client.list_nodes()


class TestRemoteMeshDriverAndManifestCollection:
    def _make_driver(self, client: RemoteMeshClient) -> RemoteMeshDriver:
        return RemoteMeshDriver(
            client,
            node_id="office-mac-1",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            labels=("local", "studio"),
        )

    def test_conforms_to_simbox_driver_protocol_and_properties(self) -> None:
        client = RemoteMeshClient("https://mesh.example.com", "tok-1")
        driver = self._make_driver(client)
        assert isinstance(driver, SimboxDriver)
        assert driver.node_id == "office-mac-1"
        assert driver.backend == BackendKind.MAC_NATIVE
        assert driver.provenance == HardwareProvenance.APPLE_HARDWARE

    def test_probe_capabilities_online_offline_missing_and_unreachable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client = RemoteMeshClient("http://127.0.0.1:8080", "tok-1")
        driver = self._make_driver(client)

        # 1. Online with manifest -> strips local, forces remote, keeps apple-hardware & node_id
        _install_fake_http(
            monkeypatch,
            lambda _rec: _json_response(
                {
                    "ok": True,
                    "nodes": [
                        {
                            "node_id": "office-mac-1",
                            "backend": BackendKind.MAC_NATIVE.value,
                            "provenance": HardwareProvenance.APPLE_HARDWARE.value,
                            "online": True,
                            "labels": ["local", "rack-2"],
                            "manifest": _sample_manifest_dict(node_id="spoofed"),
                        }
                    ],
                }
            ),
        )
        manifest = driver.probe_capabilities(labels=("local", "caller-tag"))
        assert manifest.node_id == "office-mac-1"
        assert manifest.status == NodeStatus.READY
        assert manifest.provenance == HardwareProvenance.APPLE_HARDWARE
        assert "remote" in manifest.labels
        assert "studio" in manifest.labels
        assert "rack-2" in manifest.labels
        assert "caller-tag" in manifest.labels
        assert all(lbl.lower() != "local" for lbl in manifest.labels)

        # 2. Online without cached manifest -> falls back to "probe" job
        def _online_no_manifest(rec: _RecordedCall) -> _FakeResponse:
            if rec.method == "GET":
                return _json_response(
                    {
                        "ok": True,
                        "nodes": [
                            {
                                "node_id": "office-mac-1",
                                "backend": BackendKind.MAC_NATIVE.value,
                                "provenance": HardwareProvenance.APPLE_HARDWARE.value,
                                "online": True,
                                "labels": [],
                                "manifest": None,
                            }
                        ],
                    }
                )
            payload = json.loads((rec.body or b"{}").decode("utf-8"))
            return _json_response(
                {
                    "ok": True,
                    "op": "probe",
                    "op_id": payload["op_id"],
                    "detail": "probed",
                    "data": {"manifest": _sample_manifest_dict()},
                }
            )

        calls = _install_fake_http(monkeypatch, _online_no_manifest)
        probed = driver.probe_capabilities()
        assert probed.status == NodeStatus.READY
        assert probed.node_id == "office-mac-1"
        assert calls[1].path == "/api/mesh/jobs"

        # 3. Offline node -> NodeStatus.OFFLINE preserving identity & provenance
        _install_fake_http(
            monkeypatch,
            lambda _rec: _json_response(
                {
                    "ok": True,
                    "nodes": [
                        {
                            "node_id": "office-mac-1",
                            "backend": BackendKind.MAC_NATIVE.value,
                            "provenance": HardwareProvenance.APPLE_HARDWARE.value,
                            "online": False,
                            "last_seen_age_seconds": 42.5,
                            "labels": ["local", "rack-2"],
                            "manifest": None,
                        }
                    ],
                }
            ),
        )
        off = driver.probe_capabilities()
        assert off.status == NodeStatus.OFFLINE
        assert off.node_id == "office-mac-1"
        assert off.backend == BackendKind.MAC_NATIVE
        assert off.provenance == HardwareProvenance.APPLE_HARDWARE
        assert "remote" in off.labels
        assert all(lbl.lower() != "local" for lbl in off.labels)

        # 4. Missing node -> NodeStatus.OFFLINE (never crashes)
        _install_fake_http(monkeypatch, lambda _rec: _json_response({"ok": True, "nodes": []}))
        missing = driver.probe_capabilities()
        assert missing.status == NodeStatus.OFFLINE
        assert missing.node_id == "office-mac-1"
        assert "remote" in missing.labels

        # 5. Unreachable console -> NodeStatus.OFFLINE (never crashes)
        def _down(_rec: _RecordedCall) -> _FakeResponse:
            raise OSError("network unreachable")

        _install_fake_http(monkeypatch, _down)
        unreachable = driver.probe_capabilities()
        assert unreachable.status == NodeStatus.OFFLINE
        assert unreachable.node_id == "office-mac-1"
        assert "remote" in unreachable.labels

    def test_device_lifecycle_methods(self, monkeypatch: pytest.MonkeyPatch) -> None:
        captured_bodies: list[dict[str, Any]] = []

        def _handler(rec: _RecordedCall) -> _FakeResponse:
            payload = json.loads((rec.body or b"{}").decode("utf-8"))
            captured_bodies.append(payload)
            op = payload["op"]
            if op == "list_devices":
                return _json_response(
                    {
                        "ok": True,
                        "op": op,
                        "op_id": payload["op_id"],
                        "detail": "ok",
                        "data": {"devices": [{"name": "iphone-17", "state": "Booted"}]},
                    }
                )
            return _json_response(
                {
                    "ok": True,
                    "op": op,
                    "op_id": payload["op_id"],
                    "detail": f"{op} ok",
                    "data": {"echo_op": op},
                }
            )

        _install_fake_http(monkeypatch, _handler)
        client = RemoteMeshClient("http://127.0.0.1:8080", "tok-1")
        driver = self._make_driver(client)

        devices = driver.list_devices()
        assert devices == [{"name": "iphone-17", "state": "Booted"}]

        spec = DeviceSpec(name="iphone-17", platform="ios", preset="iphone-17-pro")
        ensure_res = driver.ensure_device(spec, dry_run=True)
        assert ensure_res.ok is True
        assert ensure_res.action == "ensure-device"
        assert ensure_res.device == "iphone-17"
        assert captured_bodies[-1]["params"] == {"spec": spec.to_dict(), "dry_run": True}

        boot_res = driver.boot_device("iphone-17", preset="iphone-17-pro", dry_run=False)
        assert boot_res.ok is True
        assert boot_res.action == "boot-device"
        assert captured_bodies[-1]["params"] == {
            "device_name": "iphone-17",
            "preset": "iphone-17-pro",
            "dry_run": False,
        }

        stop_res = driver.stop_device("iphone-17", dry_run=True)
        assert stop_res.ok is True
        assert stop_res.action == "stop-device"
        assert captured_bodies[-1]["params"] == {"device_name": "iphone-17", "dry_run": True}

        launch_res = driver.launch_app(
            "iphone-17", "com.example.app", args=("--flag", "1"), timeout=40.0
        )
        assert launch_res.ok is True
        assert launch_res.action == "launch-app"
        assert captured_bodies[-1]["params"] == {
            "device_name": "iphone-17",
            "bundle_id": "com.example.app",
            "args": ["--flag", "1"],
        }
        assert captured_bodies[-1]["timeout_seconds"] == 40.0

    def test_list_devices_error_cases(self, monkeypatch: pytest.MonkeyPatch) -> None:
        client = RemoteMeshClient("http://127.0.0.1:8080", "tok-1")
        driver = self._make_driver(client)

        _install_fake_http(
            monkeypatch,
            lambda rec: _json_response(
                {
                    "ok": False,
                    "op": "list_devices",
                    "op_id": json.loads((rec.body or b"{}").decode("utf-8"))["op_id"],
                    "error": "worker busy",
                }
            ),
        )
        with pytest.raises(FabricError, match="worker busy"):
            driver.list_devices()

        _install_fake_http(
            monkeypatch,
            lambda rec: _json_response(
                {
                    "ok": True,
                    "op": "list_devices",
                    "op_id": json.loads((rec.body or b"{}").decode("utf-8"))["op_id"],
                    "data": {"devices": ["bad"]},
                }
            ),
        )
        with pytest.raises(FabricError, match="invalid 'devices'"):
            driver.list_devices()

    def test_screenshot_validates_path_before_network_and_writes_rfc2083_png(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        png = _make_valid_png()
        png_b64 = base64.b64encode(png).decode("ascii")
        calls = _install_fake_http(
            monkeypatch,
            lambda rec: _json_response(
                {
                    "ok": True,
                    "op": "screenshot",
                    "op_id": json.loads((rec.body or b"{}").decode("utf-8"))["op_id"],
                    "detail": "",
                    "data": {},
                    "png_b64": png_b64,
                }
            ),
        )
        client = RemoteMeshClient("http://127.0.0.1:8080", "tok-1")
        driver = self._make_driver(client)

        # Invalid output_path rejected BEFORE any HTTP request
        with pytest.raises(FabricError):
            driver.screenshot("iphone-17", Path("bad\x00path.png"))
        assert calls == []

        # Valid screenshot written atomically
        out_path = tmp_path / "shots" / "screen.png"
        res = driver.screenshot("iphone-17", out_path, timeout=25.0)
        assert res.ok is True
        assert res.action == "screenshot"
        assert res.artifacts == (str(out_path),)
        assert out_path.read_bytes() == png
        assert len(calls) == 1

        # Corrupt PNG from worker fails closed without creating output file
        corrupt_out = tmp_path / "shots" / "corrupt.png"
        _install_fake_http(
            monkeypatch,
            lambda rec: _json_response(
                {
                    "ok": True,
                    "op": "screenshot",
                    "op_id": json.loads((rec.body or b"{}").decode("utf-8"))["op_id"],
                    "detail": "ok",
                    "data": {},
                    "png_b64": base64.b64encode(b"not-a-png").decode("ascii"),
                }
            ),
        )
        bad_res = driver.screenshot("iphone-17", corrupt_out)
        assert bad_res.ok is False
        assert not corrupt_out.exists()

        # OSError during atomic write translates to FabricError
        _install_fake_http(
            monkeypatch,
            lambda rec: _json_response(
                {
                    "ok": True,
                    "op": "screenshot",
                    "op_id": json.loads((rec.body or b"{}").decode("utf-8"))["op_id"],
                    "detail": "ok",
                    "data": {},
                    "png_b64": png_b64,
                }
            ),
        )
        monkeypatch.setattr(
            "simbox.fabric.drivers.remote_mesh.atomic_write_bytes",
            lambda _p, _b: (_ for _ in ()).throw(PermissionError("read-only fs")),
        )
        with pytest.raises(FabricError, match="Failed to write remote screenshot"):
            driver.screenshot("iphone-17", tmp_path / "fail.png")

    def test_install_app_rejects_missing_path_before_network(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        calls = _install_fake_http(monkeypatch, lambda _rec: _json_response({"ok": True}))
        client = RemoteMeshClient("http://127.0.0.1:8080", "tok-1")
        driver = self._make_driver(client)
        with pytest.raises(FabricError, match="does not exist"):
            driver.install_app("iphone-17", tmp_path / "Missing.app")
        assert calls == []

    def test_collect_remote_mesh_manifests(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install_fake_http(
            monkeypatch,
            lambda _rec: _json_response(
                {
                    "ok": True,
                    "nodes": [
                        {
                            "node_id": "mac-online",
                            "backend": BackendKind.MAC_NATIVE.value,
                            "provenance": HardwareProvenance.APPLE_HARDWARE.value,
                            "online": True,
                            "labels": ["local", "ci-mac"],
                            "manifest": _sample_manifest_dict(node_id="wrong-id"),
                        },
                        {
                            "node_id": "linux-online-no-manifest",
                            "backend": BackendKind.LINUX_X86SIM.value,
                            "provenance": HardwareProvenance.LINUX_EMULATED.value,
                            "online": True,
                            "labels": ["gpu"],
                            "manifest": None,
                        },
                        {
                            "node_id": "mac-offline",
                            "backend": BackendKind.MAC_NATIVE.value,
                            "provenance": HardwareProvenance.APPLE_HARDWARE.value,
                            "online": False,
                            "last_seen_age_seconds": 120.0,
                            "labels": ["local", "backup"],
                            "manifest": None,
                        },
                    ],
                }
            ),
        )
        client = RemoteMeshClient("https://mesh.example.com", "tok-1")
        manifests = collect_remote_mesh_manifests(client)
        assert [m.node_id for m in manifests] == [
            "mac-online",
            "linux-online-no-manifest",
            "mac-offline",
        ]

        m_online, m_no_manifest, m_offline = manifests
        assert m_online.status == NodeStatus.READY
        assert m_online.provenance == HardwareProvenance.APPLE_HARDWARE
        assert "remote" in m_online.labels
        assert "ci-mac" in m_online.labels
        assert all(lbl.lower() != "local" for lbl in m_online.labels)

        assert m_no_manifest.status == NodeStatus.OFFLINE
        assert "remote" in m_no_manifest.labels
        assert "gpu" in m_no_manifest.labels

        assert m_offline.status == NodeStatus.OFFLINE
        assert m_offline.backend == BackendKind.MAC_NATIVE
        assert m_offline.provenance == HardwareProvenance.APPLE_HARDWARE
        assert "remote" in m_offline.labels
        assert "backup" in m_offline.labels
        assert all(lbl.lower() != "local" for lbl in m_offline.labels)

    def test_package_reexports(self) -> None:
        for name in ("RemoteMeshClient", "RemoteMeshDriver", "collect_remote_mesh_manifests"):
            assert name in drivers_pkg.__all__
            assert hasattr(drivers_pkg, name)
            assert name in fabric_pkg.__all__
            assert hasattr(fabric_pkg, name)
        for name in (
            "MeshJobRequest",
            "MeshJobResult",
            "MeshNodeRecord",
            "normalize_remote_manifest",
        ):
            assert name in fabric_pkg.__all__
            assert hasattr(fabric_pkg, name)


@pytest.mark.parametrize("backend", [BackendKind.LINUX_X86SIM, BackendKind.MAC_NATIVE])
def test_sweep_cleanup_respects_remote_selector_capabilities(
    monkeypatch: pytest.MonkeyPatch, backend: BackendKind
) -> None:
    from simbox.fabric.mesh_protocol import MeshJobResult
    from simbox.fabric.sweep import _cleanup_booted_devices

    client = RemoteMeshClient("https://mesh.example.com", "fixture")
    driver = RemoteMeshDriver(
        client,
        node_id="test-worker",
        backend=backend,
        provenance=HardwareProvenance.LINUX_EMULATED
        if backend is BackendKind.LINUX_X86SIM
        else HardwareProvenance.APPLE_HARDWARE,
    )
    jobs: list[MeshJobRequest] = []

    def submit(job: MeshJobRequest) -> MeshJobResult:
        jobs.append(job)
        return MeshJobResult(ok=True, op=job.op)

    monkeypatch.setattr(client, "submit_job", submit)
    target = "aaaaaaaa-1111-2222-3333-444444444444"
    warnings = _cleanup_booted_devices({(driver.node_id, "phone"): (driver, target)})
    assert not warnings
    assert len(jobs) == 1
    assert jobs[0].params["device_name"] == target
    if backend is BackendKind.LINUX_X86SIM:
        assert jobs[0].params["by_uuid"] is True
        assert jobs[0].params["allow_ambiguous_cli"] is False
        # A deliberate operator request remains available on the original wire protocol.
        assert driver.stop_device("phone").ok
        assert jobs[1].params == {"device_name": "phone", "dry_run": False}
    else:
        assert jobs[0].params["by_uuid"] is True
        assert jobs[0].params["allow_ambiguous_cli"] is False


@pytest.mark.parametrize("by_uuid", [False, True])
def test_x86sim_forwarder_preserves_stop_intent(by_uuid: bool) -> None:
    from simbox.fabric.protocol import call_driver_stop_device

    class Forwarder:
        backend = BackendKind.LINUX_X86SIM

        def stop_device(self, target_id: str, **kwargs: bool) -> object:
            assert target_id == "aaaaaaaa-1111-2222-3333-444444444444"
            assert kwargs == {"by_uuid": by_uuid, "allow_ambiguous_cli": False}
            raise FabricError("simulated refusal")

    with pytest.raises(FabricError, match="simulated refusal"):
        call_driver_stop_device(
            Forwarder(),
            "aaaaaaaa-1111-2222-3333-444444444444",
            by_uuid=by_uuid,
            allow_ambiguous_cli=False,
        )

"""Host-isolated unit tests for simbox.fabric.mesh_protocol."""

from __future__ import annotations

import base64
import struct
import zlib
from typing import Any

import pytest

from simbox.errors import FabricError
from simbox.fabric.mesh_protocol import (
    DEFAULT_JOIN_CODE_TTL_SECONDS,
    MAX_JOIN_CODE_TTL_SECONDS,
    MAX_MESH_FRAME_BYTES,
    MAX_MESH_LABELS,
    MAX_MESH_TIMEOUT_SECONDS,
    MESH_PROTOCOL_VERSION,
    MIN_JOIN_CODE_TTL_SECONDS,
    VALID_MESH_OPS,
    MeshJobRequest,
    MeshJobResult,
    MeshNodeRecord,
    decode_and_validate_mesh_png,
    normalize_console_origin,
    normalize_remote_manifest,
    validate_console_origin,
    validate_job_id,
    validate_join_code,
    validate_join_ttl,
    validate_mesh_job_request,
    validate_mesh_job_result,
    validate_mesh_labels,
    validate_mesh_timeout,
    validate_worker_token,
)
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    StepKind,
)


def _make_valid_png(width: int = 2, height: int = 2) -> bytes:
    """Build a minimal valid RFC 2083 RGB PNG image."""

    def _chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_scanlines = b"".join(b"\x00" + (b"\x10\x20\x30" * width) for _ in range(height))
    idat = zlib.compress(raw_scanlines)
    return (
        b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")
    )


def _sample_manifest_dict(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "node_id": "worker-claimed-id",
        "backend": BackendKind.MAC_NATIVE.value,
        "provenance": HardwareProvenance.APPLE_HARDWARE.value,
        "status": NodeStatus.READY.value,
        "host_os": "darwin",
        "host_arch": "arm64",
        "cpu_cores": 12,
        "memory_gb": 36.0,
        "gpu_available": True,
        "gpu_name": "Apple M3 Max",
        "xcode_version": "27.2",
        "supported_platforms": ["ios", "watchos"],
        "supported_runtimes": ["iOS 27.2 (23A100)"],
        "supported_steps": [StepKind.BOOT.value, StepKind.SIGN.value],
        "labels": ["local", "LOCAL", "studio-m3", "apple-silicon"],
        "warnings": [],
        "probed_at": "2026-12-13T00:00:00+00:00",
    }
    base.update(overrides)
    return base


class TestOriginValidation:
    @pytest.mark.parametrize(
        ("raw", "expected_tuple", "expected_canonical"),
        [
            (
                "https://simbox.example.com",
                ("https", "simbox.example.com", None),
                "https://simbox.example.com",
            ),
            (
                "https://simbox.example.com/",
                ("https", "simbox.example.com", None),
                "https://simbox.example.com",
            ),
            (
                "https://Simbox.Example.COM:8443/",
                ("https", "simbox.example.com", 8443),
                "https://simbox.example.com:8443",
            ),
            (
                "https://[2001:db8::1]:8443",
                ("https", "2001:db8::1", 8443),
                "https://[2001:db8::1]:8443",
            ),
            ("http://127.0.0.1", ("http", "127.0.0.1", None), "http://127.0.0.1"),
            ("http://127.0.0.1:8080/", ("http", "127.0.0.1", 8080), "http://127.0.0.1:8080"),
            ("http://[::1]:8080", ("http", "::1", 8080), "http://[::1]:8080"),
        ],
    )
    def test_valid_origins(
        self,
        raw: str,
        expected_tuple: tuple[str, str, int | None],
        expected_canonical: str,
    ) -> None:
        assert validate_console_origin(raw) == expected_tuple
        assert normalize_console_origin(raw) == expected_canonical

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            None,
            123,
            "http://example.com",
            "http://localhost:8080",
            "http://10.0.0.1:8080",
            "http://127.0.0.2:8080",
            "ftp://simbox.example.com",
            "https://user:pass@simbox.example.com",
            "https://user@simbox.example.com",
            "https://simbox.example.com/api/mesh",
            "https://simbox.example.com?foo=bar",
            "https://simbox.example.com#frag",
            " https://simbox.example.com",
            "https://simbox.example.com ",
            "https://simbox.example.com\r\n",
            "https://simbox.example.com\x00",
            "https://simbox.example.com:0",
            "https://simbox.example.com:65536",
            "https://simbox.example.com:notaport",
            "https://",
        ],
    )
    def test_invalid_origins_rejected(self, bad: object) -> None:
        with pytest.raises(FabricError):
            validate_console_origin(bad)
        with pytest.raises(FabricError):
            normalize_console_origin(bad)


class TestPrimitiveValidators:
    def test_join_code_worker_token_job_id(self) -> None:
        assert validate_join_code("A" * 24) == "A" * 24
        assert validate_join_code("aB09_-" * 8) == "aB09_-" * 8
        for bad_code in ("short", "A" * 65, "bad code with spaces here!", 123, None):
            with pytest.raises(FabricError):
                validate_join_code(bad_code)

        assert validate_worker_token("t" * 32) == "t" * 32
        assert validate_worker_token("z" * 128) == "z" * 128
        for bad_tok in ("t" * 31, "t" * 129, "t" * 31 + " ", "t" * 31 + "\n", None):
            with pytest.raises(FabricError):
                validate_worker_token(bad_tok)

        assert validate_job_id("0123456789abcdef") == "0123456789abcdef"
        assert validate_job_id("a" * 64) == "a" * 64
        for bad_job in ("0123456789abcde", "A" * 16, "g" * 16, "a" * 65, 999):
            with pytest.raises(FabricError):
                validate_job_id(bad_job)

    def test_validate_mesh_labels(self) -> None:
        assert validate_mesh_labels(["gpu", "mac", "gpu", "zone:us-east"]) == (
            "gpu",
            "mac",
            "zone:us-east",
        )
        with pytest.raises(FabricError):
            validate_mesh_labels("not-a-sequence")
        with pytest.raises(FabricError):
            validate_mesh_labels(b"bytes")  # type: ignore[arg-type]
        with pytest.raises(FabricError):
            validate_mesh_labels([f"lbl-{i}" for i in range(MAX_MESH_LABELS + 1)])
        with pytest.raises(FabricError):
            validate_mesh_labels(["-flag"])
        with pytest.raises(FabricError):
            validate_mesh_labels(["bad..label"])

    @pytest.mark.parametrize(
        "bad_timeout",
        [
            True,
            False,
            float("nan"),
            float("inf"),
            float("-inf"),
            0,
            0.5,
            -10.0,
            MAX_MESH_TIMEOUT_SECONDS + 0.1,
            pytest.param(10**400, id="huge-int-400"),
            pytest.param(10**5000, id="huge-int-5000"),
            "30",
            None,
        ],
    )
    def test_validate_mesh_timeout_rejects_bad_values(self, bad_timeout: object) -> None:
        with pytest.raises(FabricError):
            validate_mesh_timeout(bad_timeout)

    def test_validate_mesh_timeout_valid(self) -> None:
        assert validate_mesh_timeout(1) == 1.0
        assert validate_mesh_timeout(30.5) == 30.5
        assert validate_mesh_timeout(MAX_MESH_TIMEOUT_SECONDS) == MAX_MESH_TIMEOUT_SECONDS

    def test_validate_join_ttl(self) -> None:
        assert validate_join_ttl(MIN_JOIN_CODE_TTL_SECONDS) == MIN_JOIN_CODE_TTL_SECONDS
        assert validate_join_ttl(DEFAULT_JOIN_CODE_TTL_SECONDS) == DEFAULT_JOIN_CODE_TTL_SECONDS
        assert validate_join_ttl(MAX_JOIN_CODE_TTL_SECONDS) == MAX_JOIN_CODE_TTL_SECONDS
        for bad in (
            True,
            False,
            30.0,
            MIN_JOIN_CODE_TTL_SECONDS - 1,
            MAX_JOIN_CODE_TTL_SECONDS + 1,
            "300",
        ):
            with pytest.raises(FabricError):
                validate_join_ttl(bad)


class TestNormalizeRemoteManifest:
    def test_strips_local_forces_remote_and_preserves_apple_hardware_provenance(self) -> None:
        manifest = normalize_remote_manifest(
            _sample_manifest_dict(),
            node_id="office-mac-1",
            forced_labels=("local", "Local", "rack-a"),
        )
        assert isinstance(manifest, NodeCapabilityManifest)
        assert manifest.node_id == "office-mac-1"
        assert manifest.provenance == HardwareProvenance.APPLE_HARDWARE
        assert manifest.backend == BackendKind.MAC_NATIVE
        assert manifest.labels[0] == "remote"
        assert "rack-a" in manifest.labels
        assert "studio-m3" in manifest.labels
        assert all(lbl.lower() != "local" for lbl in manifest.labels)
        assert manifest.xcode_version == "27.2"
        assert StepKind.SIGN in manifest.supported_steps

    def test_rejects_non_mapping_and_invalid_node_id(self) -> None:
        with pytest.raises(FabricError):
            normalize_remote_manifest("not-a-mapping", node_id="office-mac-1")  # type: ignore[arg-type]
        with pytest.raises(FabricError):
            normalize_remote_manifest(_sample_manifest_dict(), node_id="../escape")


class TestMeshJobRequest:
    def test_all_valid_ops_round_trip(self) -> None:
        spec = DeviceSpec(name="iphone-17", platform="ios", preset="iphone-17-pro")
        cases: list[tuple[str, dict[str, Any]]] = [
            ("probe", {}),
            ("list_devices", {}),
            ("ensure_device", {"spec": spec.to_dict(), "dry_run": True}),
            (
                "boot_device",
                {"device_name": "iphone-17", "preset": "iphone-17-pro", "dry_run": False},
            ),
            ("stop_device", {"device_name": "iphone-17", "dry_run": True}),
            (
                "launch_app",
                {
                    "device_name": "iphone-17",
                    "bundle_id": "com.example.app",
                    "args": ("--ui-test",),
                },
            ),
            ("screenshot", {"device_name": "iphone-17"}),
            (
                "install_app",
                {
                    "device_name": "iphone-17",
                    "artifact_id": "a" * 64,
                    "artifact_name": "Demo.app",
                    "kind": "app-bundle",
                    "exec_timeout_seconds": 180.0,
                },
            ),
            (
                "run_step",
                {
                    "step_kind": "build",
                    "command": ["swift", "build"],
                    "cwd": ".",
                    "output_artifact": ".build/Demo.app",
                    "expected_source_rev": "0123456789abcdef",
                    "allow_dirty": False,
                    "exec_timeout_seconds": 600.0,
                    "env": {"CI": "1"},
                },
            ),
        ]
        assert {op for op, _ in cases} == VALID_MESH_OPS
        for op, params in cases:
            req = MeshJobRequest(node_id="mac-node-1", op=op, params=params, timeout_seconds=45.0)
            as_dict = req.to_dict()
            assert as_dict["protocol_version"] == MESH_PROTOCOL_VERSION
            assert as_dict["node_id"] == "mac-node-1"
            assert as_dict["op"] == op
            assert as_dict["timeout_seconds"] == 45.0
            if op != "launch_app":
                reparsed = validate_mesh_job_request(as_dict)
                assert reparsed == req
            else:
                assert as_dict["params"]["args"] == ["--ui-test"]

    def test_rejects_unknown_keys_bad_version_and_invalid_params(self) -> None:
        with pytest.raises(FabricError):
            validate_mesh_job_request({"node_id": "mac-1", "op": "probe", "extra_field": 1})
        with pytest.raises(FabricError):
            validate_mesh_job_request({"protocol_version": 99, "node_id": "mac-1", "op": "probe"})
        with pytest.raises(FabricError):
            validate_mesh_job_request({"protocol_version": 1, "node_id": "mac-1", "op": "probe"})
        with pytest.raises(FabricError):
            validate_mesh_job_request(
                {
                    "node_id": "mac-1",
                    "op": "launch_app",
                    "params": {
                        "device_name": "dev1",
                        "bundle_id": "com.example.app",
                        "args": ["a\x01b"],
                    },
                }
            )
        with pytest.raises(FabricError):
            validate_mesh_job_request({"protocol_version": True, "node_id": "mac-1", "op": "probe"})
        with pytest.raises(FabricError):
            validate_mesh_job_request({"node_id": "mac-1", "op": "exec_shell"})
        with pytest.raises(FabricError):
            validate_mesh_job_request(
                {"node_id": "mac-1", "op": "probe", "params": {"unexpected": 1}}
            )
        with pytest.raises(FabricError):
            validate_mesh_job_request(
                {
                    "node_id": "mac-1",
                    "op": "boot_device",
                    "params": {"device_name": "dev1", "dry_run": "yes"},
                }
            )
        with pytest.raises(FabricError):
            validate_mesh_job_request(
                {
                    "node_id": "mac-1",
                    "op": "screenshot",
                    "params": {"device_name": "dev1", "extra": True},
                }
            )
        with pytest.raises(FabricError):
            validate_mesh_job_request(
                {
                    "node_id": "mac-1",
                    "op": "launch_app",
                    "params": {"device_name": "dev1", "bundle_id": "bad bundle"},
                }
            )
        with pytest.raises(FabricError):
            validate_mesh_job_request({"node_id": "mac-1", "op": "probe", "timeout_seconds": True})
        with pytest.raises(FabricError):
            validate_mesh_job_request(
                {"node_id": "mac-1", "op": "probe", "timeout_seconds": float("nan")}
            )


class TestPngAndJobResult:
    def test_decode_and_validate_mesh_png_valid_and_invalid(self) -> None:
        png = _make_valid_png()
        b64 = base64.b64encode(png).decode("ascii")
        assert decode_and_validate_mesh_png(b64) == png

        # Reject missing, non-str, bad base64, non-PNG, bad CRC, trailing bytes, oversized
        for bad in (
            "",
            None,
            123,
            "not valid base64!!!",
            base64.b64encode(b"not a png").decode("ascii"),
            base64.b64encode(png + b"\x00").decode("ascii"),
            base64.b64encode(png[:-4] + b"\xff\xff\xff\xff").decode("ascii"),
            "A" * (((MAX_MESH_FRAME_BYTES + 2) // 3) * 4 + 4),
        ):
            with pytest.raises(FabricError):
                decode_and_validate_mesh_png(bad)

    def test_mesh_job_result_validation(self) -> None:
        png_b64 = base64.b64encode(_make_valid_png()).decode("ascii")
        shot_res = validate_mesh_job_result(
            "screenshot", {"ok": True, "detail": "ok", "data": {}, "png_b64": png_b64}
        )
        assert shot_res.ok is True
        assert shot_res.png_b64 == png_b64
        assert shot_res.to_dict()["png_b64"] == png_b64

        # Screenshot without png_b64 fails closed
        missing_png = validate_mesh_job_result(
            "screenshot", {"ok": True, "detail": "ok", "data": {}}
        )
        assert missing_png.ok is False
        assert missing_png.error is not None

        # Screenshot with corrupt png_b64 fails closed
        bad_png = validate_mesh_job_result(
            "screenshot",
            {
                "ok": True,
                "detail": "ok",
                "data": {},
                "png_b64": base64.b64encode(b"junk").decode("ascii"),
            },
        )
        assert bad_png.ok is False

        # Non-screenshot op with png_b64 fails closed
        unexpected_png = validate_mesh_job_result(
            "boot_device", {"ok": True, "detail": "booted", "data": {}, "png_b64": png_b64}
        )
        assert unexpected_png.ok is False

        # Non-mapping / bad detail / bad data fail closed
        assert validate_mesh_job_result("probe", "bad").ok is False  # type: ignore[arg-type]
        assert (
            validate_mesh_job_result("probe", {"ok": True, "detail": 123, "data": {}}).ok is False
        )
        assert (
            validate_mesh_job_result("probe", {"ok": True, "detail": "x", "data": []}).ok is False
        )

        with pytest.raises(FabricError):
            MeshJobResult(ok="yes", op="probe")  # type: ignore[arg-type]
        with pytest.raises(FabricError):
            MeshJobResult(ok=True, op="probe", png_b64=png_b64)


class TestMeshNodeRecord:
    def test_round_trip_and_manifest_normalization(self) -> None:
        raw = {
            "node_id": "mac-studio-01",
            "backend": BackendKind.MAC_NATIVE.value,
            "provenance": HardwareProvenance.APPLE_HARDWARE.value,
            "online": True,
            "labels": ["remote", "rack-1"],
            "last_seen_age_seconds": 1.25,
            "active_jobs": 1,
            "manifest": _sample_manifest_dict(node_id="spoofed-id"),
        }
        rec = MeshNodeRecord.from_dict(raw)
        assert rec.node_id == "mac-studio-01"
        assert rec.online is True
        assert rec.manifest is not None
        assert rec.manifest.node_id == "mac-studio-01"
        assert rec.manifest.provenance == HardwareProvenance.APPLE_HARDWARE
        assert "remote" in rec.manifest.labels
        assert all(lbl.lower() != "local" for lbl in rec.manifest.labels)
        dumped = rec.to_dict()
        assert dumped["node_id"] == "mac-studio-01"
        assert MeshNodeRecord.from_dict(dumped) == rec

    def test_rejects_malformed_record_fields(self) -> None:
        base: dict[str, Any] = {
            "node_id": "mac-1",
            "backend": BackendKind.MAC_NATIVE.value,
            "provenance": HardwareProvenance.APPLE_HARDWARE.value,
            "online": True,
        }
        for bad_override in (
            {"online": "true"},
            {"active_jobs": True},
            {"active_jobs": -1},
            {"last_seen_age_seconds": True},
            {"last_seen_age_seconds": -0.5},
            {"last_seen_age_seconds": float("nan")},
            {"last_seen_age_seconds": float("inf")},
            {"last_seen_age_seconds": 10**5000},
            {"backend": "unknown-backend"},
            {"provenance": "unknown-prov"},
            {"manifest": "not-an-object"},
        ):
            payload = {**base, **bad_override}
            with pytest.raises(FabricError):
                MeshNodeRecord.from_dict(payload)

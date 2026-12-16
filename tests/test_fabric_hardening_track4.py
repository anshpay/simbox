"""Deterministic regression tests for Track 4 (Domain 5) fabric hardening."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path
from unittest.mock import patch

import pytest

from simbox._png import parse_and_validate_png_bytes
from simbox.errors import FabricError
from simbox.fabric.models import (
    BackendKind,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    StepKind,
)
from simbox.fabric.protocol import DriverRegistry, sanitize_detail, sanitize_warning
from simbox.fabric.redaction import redact_sensitive_text
from simbox.fabric.sweep import (
    SweepPlan,
    _cleanup_booted_devices,
    audit_accessibility_tree,
    run_visual_sweep,
)
from simbox.fabric.sweep_report import validate_sweep_html_path
from simbox.fabric.verify import VerifyPlan, run_differential_verify
from simbox.fabric.visual_diff import compare_decoded_rgba_images, decode_parsed_png_rgba16
from simbox.paths import SimboxPaths


def _make_solid_png(
    width: int = 2,
    height: int = 2,
    rgba: tuple[int, int, int, int] = (10, 20, 30, 255),
) -> bytes:
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    raw = b"".join(b"\x00" + bytes(rgba) * width for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(raw))
        + _chunk(b"IEND", b"")
    )


def test_protocol_sanitize_detail_and_warning_redact_credentials() -> None:
    raw = "auth failed accessToken=secret-value-12345 ghp_abcdefghijklmnopqrstuvwxyz123456"
    detail = sanitize_detail(raw)
    warn = sanitize_warning(raw)
    assert "secret-value-12345" not in detail
    assert "ghp_abcdefghijklmnopqrstuvwxyz123456" not in detail
    assert "secret-value-12345" not in warn
    assert "ghp_abcdefghijklmnopqrstuvwxyz123456" not in warn


def test_visual_diff_decode_parsed_and_compare_decoded_helpers() -> None:
    png_a = _make_solid_png(rgba=(10, 20, 30, 255))
    png_b = _make_solid_png(rgba=(10, 20, 30, 255))
    parsed_a, err_a = parse_and_validate_png_bytes(png_a)
    parsed_b, err_b = parse_and_validate_png_bytes(png_b)
    assert parsed_a is not None and not err_a
    assert parsed_b is not None and not err_b
    dec_a = decode_parsed_png_rgba16(parsed_a)
    dec_b = decode_parsed_png_rgba16(parsed_b)
    report = compare_decoded_rgba_images(dec_a, dec_b)
    assert report.passed is True
    assert report.diff_ratio == 0.0


def test_sweep_a11y_flags_duplicate_non_empty_identifiers() -> None:
    elements = [
        {
            "role": "button",
            "label": "Continue",
            "identifier": "cta_btn",
            "frame": {"x": 0, "y": 0, "w": 50, "h": 50},
        },
        {
            "role": "button",
            "label": "Continue",
            "identifier": "cta_btn",
            "frame": {"x": 60, "y": 0, "w": 50, "h": 50},
        },
    ]
    report = audit_accessibility_tree(elements, min_touch_target_pt=44.0)
    assert any(v.kind == "duplicate_label" for v in report.violations)


def test_sweep_html_path_rejects_app_bundle_overwrite(tmp_path: Path) -> None:
    app_bundle = tmp_path / "Demo.app"
    app_bundle.mkdir()
    plan = SweepPlan(name="smoke", bundle_id="com.example.App", app_path=app_bundle)
    with pytest.raises(FabricError, match="--app"):
        validate_sweep_html_path(app_bundle / "report.html", plan=plan)


def test_sweep_cleanup_passes_expected_serials_for_android() -> None:
    seen: list[object] = []

    class _FakeAndroidDriver:
        backend = BackendKind.ANDROID
        node_id = "local-android"

        def stop_device(
            self,
            device_name: str,
            *,
            dry_run: bool = False,
            expected_serials: tuple[str, ...] | None = None,
        ) -> DriverActionResult:
            seen.append((device_name, expected_serials))
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self.node_id,
                action="stop-device",
                device=device_name,
            )

    warnings = _cleanup_booted_devices(
        {("local-android", "Pixel_9"): (_FakeAndroidDriver(), "Pixel_9", False, "emulator-5554")}
    )
    assert warnings == ()
    assert seen == [("Pixel_9", ("emulator-5554",))]


class _MinimalSimboxDriver:
    backend = BackendKind.LINUX_X86SIM
    provenance = HardwareProvenance.LINUX_EMULATED
    node_id = "node-a"

    def probe_capabilities(self, *, labels: tuple[str, ...] = ()) -> NodeCapabilityManifest:
        return NodeCapabilityManifest(
            node_id=self.node_id,
            backend=self.backend,
            provenance=self.provenance,
            status=NodeStatus.OFFLINE,
            host_os="linux",
            host_arch="x86_64",
            cpu_cores=4,
            memory_gb=16.0,
            supported_steps=(StepKind.VERIFY,),
        )

    def list_devices(self) -> list[dict[str, object]]:
        return []

    def ensure_device(self, device_name: str, **_kw: object) -> DriverActionResult:
        raise AssertionError("unused")

    def boot_device(self, device_name: str, **_kw: object) -> DriverActionResult:
        raise AssertionError("unused")

    def stop_device(self, device_name: str, **_kw: object) -> DriverActionResult:
        raise AssertionError("unused")

    def install_app(self, device_name: str, app_path: Path, **_kw: object) -> DriverActionResult:
        raise AssertionError("unused")

    def launch_app(self, device_name: str, bundle_id: str, **_kw: object) -> DriverActionResult:
        raise AssertionError("unused")

    def screenshot(self, device_name: str, output_path: Path, **_kw: object) -> DriverActionResult:
        raise AssertionError("unused")


def test_verify_deduplicates_rejected_baseline_run(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    registry = DriverRegistry()
    registry.register(_MinimalSimboxDriver())  # type: ignore[arg-type]
    plan = VerifyPlan(
        device_name="dev",
        platform="ios",
        preset="iphone-18-pro",
        bundle_id="com.example.App",
        baseline_node_id="node-a",
    )
    res = run_differential_verify(paths, plan, registry=registry)
    node_a_runs = [r for r in res.runs if r.node_id == "node-a"]
    assert len(node_a_runs) == 1


def test_sweep_skips_in_memory_png_retention_when_trace_and_report_disabled(
    tmp_path: Path,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    png = _make_solid_png()

    class _FakeSweepDriver(_MinimalSimboxDriver):
        node_id = "local-x86"

        def probe_capabilities(self, *, labels: tuple[str, ...] = ()) -> NodeCapabilityManifest:
            return NodeCapabilityManifest(
                node_id=self.node_id,
                backend=self.backend,
                provenance=self.provenance,
                status=NodeStatus.READY,
                host_os="linux",
                host_arch="x86_64",
                cpu_cores=4,
                memory_gb=16.0,
                supported_platforms=("ios",),
                supported_steps=(StepKind.SWEEP, StepKind.BOOT),
            )

        def ensure_device(self, device_name: object, **_kw: object) -> DriverActionResult:
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self.node_id,
                action="ensure-device",
                device=getattr(device_name, "name", str(device_name)),
                data={"device_id": "11111111-1111-4111-8111-111111111111", "created": False},
            )

        def boot_device(self, device_name: str, **_kw: object) -> DriverActionResult:
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self.node_id,
                action="boot-device",
                device=device_name,
                data={"device_id": "11111111-1111-4111-8111-111111111111", "already_booted": True},
            )

        def launch_app(self, device_name: str, bundle_id: str, **_kw: object) -> DriverActionResult:
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self.node_id,
                action="launch-app",
                device=device_name,
            )

        def screenshot(
            self, device_name: str, output_path: Path, **_kw: object
        ) -> DriverActionResult:
            output_path.write_bytes(png)
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self.node_id,
                action="screenshot",
                device=device_name,
            )

    registry = DriverRegistry()
    registry.register(_FakeSweepDriver())  # type: ignore[arg-type]
    plan = SweepPlan(
        name="smoke",
        bundle_id="com.example.App",
        devices=("dev",),
        platform="ios",
        preset="iphone-18-pro",
        settle_seconds=0.0,
        trace_out=None,
        include_report_images=False,
    )
    with patch("simbox.fabric.sweep.time.sleep"):
        report = run_visual_sweep(paths, plan, registry=registry)
    assert report.ok is True
    assert len(report.cells) == 1


def test_redact_sensitive_text_preserves_benign_worker_and_mesh_phrases() -> None:
    assert redact_sensitive_text("worker busy") == "worker busy"
    assert redact_sensitive_text("mesh node offline") == "mesh node offline"
    assert redact_sensitive_text("basic check failed") == "basic check failed"
    assert redact_sensitive_text("Worker wrk_top_secret_42") == "Worker [REDACTED]"
    assert redact_sensitive_text("Basic dXNlcjpwYXNz") == "Basic [REDACTED]"
    assert redact_sensitive_text("Authorization: Worker busy") == "Authorization: Worker [REDACTED]"

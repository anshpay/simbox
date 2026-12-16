"""Deterministic regression tests for Track 4 (Domain 5) fabric hardening."""

from __future__ import annotations

import struct
import subprocess
import zlib
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

import pytest

from simbox._png import parse_and_validate_png_bytes
from simbox.errors import FabricError
from simbox.fabric.archive_publish import path_contains_source, publish_with_backup
from simbox.fabric.interop import (
    _unquote_yaml_scalar,
    acquire_simlock_lease,
    parse_maestro_flow,
)
from simbox.fabric.models import (
    BackendKind,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    StepKind,
)
from simbox.fabric.protocol import (
    DriverRegistry,
    copy_contained_regular_files,
    is_keychain_artifact,
    sanitize_detail,
    sanitize_warning,
)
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
from simbox.fabric.warm_pool import (
    WarmPoolSlot,
    WarmPoolSnapshot,
    _cool_guard_slug_resources,
    _find_active_simlock_leases,
    _save_snapshot_locked,
    cool_pool_device,
    get_warm_pool_status,
)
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
    assert redact_sensitive_text("Worker exited with status 1") == "Worker exited with status 1"
    assert redact_sensitive_text("worker busy") == "worker busy"
    assert redact_sensitive_text("mesh node offline") == "mesh node offline"
    assert redact_sensitive_text("Basic auth") == "Basic auth"
    assert redact_sensitive_text("Basic authentication") == "Basic authentication"
    assert redact_sensitive_text("basic check failed") == "basic check failed"
    assert redact_sensitive_text("Worker wrk_top_secret_42") == "Worker [REDACTED]"
    assert redact_sensitive_text("Basic dXNlcjpwYXNz") == "Basic [REDACTED]"
    assert redact_sensitive_text("Authorization: Worker busy") == "Authorization: Worker [REDACTED]"


def test_publish_with_backup_preserves_concurrent_replacement_tree(tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    dest = tmp_path / "dest"
    stage.mkdir()
    (stage / "new.txt").write_text("new", encoding="utf-8")
    dest.mkdir()
    (dest / "old.txt").write_text("old", encoding="utf-8")

    concurrent = tmp_path / "concurrent"
    concurrent.mkdir()
    (concurrent / "rival.txt").write_text("rival", encoding="utf-8")

    from simbox.fabric import archive_publish

    real_rename = archive_publish.rename_exclusive
    calls = 0

    def _racy_rename(src: Path, dst: Path) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            # Simulate a concurrent writer replacing dest between lstat and backup rename.
            displaced = tmp_path / "orig_gone"
            src.rename(displaced)
            concurrent.rename(src)
        real_rename(src, dst)

    with (
        patch.object(archive_publish, "rename_exclusive", side_effect=_racy_rename),
        pytest.raises(FabricError, match="displaced directory preserved at"),
    ):
        publish_with_backup(stage, dest, kind="simstate", prefix=".bak-")

    assert (dest / "new.txt").read_text(encoding="utf-8") == "new"
    backups = list(tmp_path.glob(".bak-*"))
    assert len(backups) == 1
    assert (backups[0] / "rival.txt").read_text(encoding="utf-8") == "rival"


def test_maestro_yaml_double_quoted_escapes() -> None:
    assert _unquote_yaml_scalar('"\\x41\\u00e9\\U0001F600"') == "Aé😀"
    assert _unquote_yaml_scalar('"\\0\\a\\b\\t\\n\\v\\f\\r\\e\\ \\"\\/\\\\"') == (
        '\x00\x07\x08\t\n\x0b\x0c\r\x1b "/\\'
    )
    assert _unquote_yaml_scalar('"\\N\\_\\L\\P"') == "\u0085\u00a0\u2028\u2029"
    with pytest.raises(FabricError, match="Invalid escape"):
        _unquote_yaml_scalar('"\\q"')
    with pytest.raises(FabricError, match="Invalid escape"):
        _unquote_yaml_scalar('"\\uD800"')


def test_maestro_frontmatter_invalid_tags_raises_fabric_error() -> None:
    flow = 'appId: com.example.app\ntags: ["unterminated]\n---\n- launchApp\n'
    with pytest.raises(FabricError, match="Invalid Maestro frontmatter tags"):
        parse_maestro_flow(flow)


def test_sanitize_warning_normalizes_whitespace_before_truncating() -> None:
    raw = "\n" * 2000 + "driver warning token=secret123"
    warn = sanitize_warning(raw, max_len=128)
    assert "driver warning" in warn
    assert "secret123" not in warn
    assert "[REDACTED]" in warn


def test_is_keychain_artifact_excludes_backups_and_journals(tmp_path: Path) -> None:
    for name in (
        "keychain-2.db",
        "keychain-2.db.bak",
        "keychain-2.db-wal",
        "keychain-2.db-shm",
        "keychain-2.db-journal",
        "keychain-2.db.bak-wal",
        "login.keychain-db.bak",
    ):
        assert is_keychain_artifact(name) is True, name
    assert is_keychain_artifact("keychain_settings.json") is False
    assert is_keychain_artifact("prefs.plist") is False

    src = tmp_path / "src"
    dst = tmp_path / "dst"
    docs = src / "Documents"
    docs.mkdir(parents=True)
    (docs / "keychain-2.db.bak").write_bytes(b"secret")
    (docs / "keychain-2.db-wal").write_bytes(b"secret")
    (docs / "keychain-2.db-shm").write_bytes(b"secret")
    (docs / "state.json").write_text("{}", encoding="utf-8")
    copied, _ = copy_contained_regular_files(src, dst)
    assert copied == ["Documents/state.json"]


def test_redact_sensitive_text_no_backtracking_on_repeated_hashes() -> None:
    payload = '"--token" ' + "#" * 4000 + ', "secret-val"'
    assert redact_sensitive_text(payload) == payload
    multiline = '"--token" ' + "#" * 4000 + '\n, "secret-val"'
    redacted = redact_sensitive_text(multiline)
    assert "secret-val" not in redacted
    assert "[REDACTED]" in redacted


def test_redact_sensitive_text_mixed_type_and_unclosed_arrays() -> None:
    mixed_json = '{"tokens": ["secret1", 12345, true], "status": "ok"}'
    assert redact_sensitive_text(mixed_json) == '{"tokens": ["[REDACTED]"], "status": "ok"}'
    mixed_toml = 'tokens = [12345, "secret1"]\nmode = "fast"'
    assert redact_sensitive_text(mixed_toml) == 'tokens = ["[REDACTED]"]\nmode = "fast"'
    unclosed = 'tokens = ["secret1", 12345, "secret2"'
    assert redact_sensitive_text(unclosed) == "tokens = [REDACTED]"


def test_redact_sensitive_text_crlf_headers() -> None:
    raw = (
        "Authorization: Bearer topsecret\r\n"
        "Cookie: sid=abc123\r\n"
        "Set-Cookie: session=xyz789; HttpOnly\r\n"
        "Host: example.com\r\n"
    )
    redacted = redact_sensitive_text(raw)
    assert "topsecret" not in redacted
    assert "abc123" not in redacted
    assert "xyz789" not in redacted
    assert "Authorization: Bearer [REDACTED]\r\n" in redacted
    assert "Cookie: [REDACTED]\r\n" in redacted
    assert "Set-Cookie: [REDACTED]\r\n" in redacted
    assert "Host: example.com\r\n" in redacted


def test_redact_sensitive_text_cli_flags_before_freeform_auth() -> None:
    assert redact_sensitive_text("worker --token sample-value") == "worker --token [REDACTED]"
    assert redact_sensitive_text("worker --verbose") == "worker --verbose"
    assert redact_sensitive_text("worker --token=sample-value") == "worker --token=[REDACTED]"


def test_path_contains_source_detects_same_inode_alias(tmp_path: Path) -> None:
    real_dir = tmp_path / "RealDir"
    real_dir.mkdir()
    bundle = real_dir / "app.simstate"
    bundle.write_bytes(b"x")
    alias_dir = tmp_path / "alias_dir"
    alias_dir.symlink_to(real_dir)
    # Even if lexical containment is bypassed (as on case-insensitive APFS), inode identity matches.
    with patch.object(Path, "is_relative_to", return_value=False):
        assert path_contains_source(alias_dir, bundle) is True
        assert path_contains_source(tmp_path / "unrelated", bundle) is False


def test_sweep_clears_diff_png_when_retain_images_false(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "home")
    base_png = _make_solid_png(2, 2, (10, 20, 30, 255))
    cand_png = _make_solid_png(2, 2, (200, 10, 10, 255))
    baselines_dir = tmp_path / "baselines"
    baselines_dir.mkdir()
    diff_out_dir = tmp_path / "diffs"

    class _DiffDriver(_MinimalSimboxDriver):
        node_id = "local-linux-x86sim"
        backend = BackendKind.LINUX_X86SIM
        provenance = HardwareProvenance.LINUX_EMULATED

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
            output_path.write_bytes(cand_png)
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self.node_id,
                action="screenshot",
                device=device_name,
            )

    registry = DriverRegistry()
    registry.register(_DiffDriver())  # type: ignore[arg-type]

    plan_no_retain = SweepPlan(
        name="diff-check",
        bundle_id="com.example.App",
        devices=("dev",),
        platform="ios",
        preset="iphone-18-pro",
        settle_seconds=0.0,
        baselines_dir=baselines_dir,
        diff_out_dir=diff_out_dir,
        trace_out=None,
        include_report_images=False,
    )
    from simbox.fabric.sweep import expand_sweep_matrix

    cell_id = expand_sweep_matrix(plan_no_retain)[0].cell_id
    (baselines_dir / f"{cell_id}.png").write_bytes(base_png)

    with patch("simbox.fabric.sweep.time.sleep"):
        report = run_visual_sweep(paths, plan_no_retain, registry=registry)
    assert len(report.cells) == 1
    vdiff = report.cells[0].visual_diff
    assert vdiff is not None
    assert vdiff.passed is False
    assert vdiff.differing_pixels == 4
    assert vdiff.diff_png is None
    assert (diff_out_dir / f"{cell_id}.diff.png").is_file()

    plan_retain = SweepPlan(
        name="diff-check",
        bundle_id="com.example.App",
        devices=("dev",),
        platform="ios",
        preset="iphone-18-pro",
        settle_seconds=0.0,
        baselines_dir=baselines_dir,
        diff_out_dir=diff_out_dir,
        trace_out=None,
        include_report_images=True,
    )
    with patch("simbox.fabric.sweep.time.sleep"):
        report_retained = run_visual_sweep(paths, plan_retain, registry=registry)
    assert report_retained.cells[0].visual_diff is not None
    assert report_retained.cells[0].visual_diff.diff_png is not None


def test_compare_decoded_rgba_images_enforces_max_pixels() -> None:
    parsed_big, _ = parse_and_validate_png_bytes(_make_solid_png(4, 4))
    assert parsed_big is not None
    big_img = decode_parsed_png_rgba16(parsed_big)
    parsed_small, _ = parse_and_validate_png_bytes(_make_solid_png(2, 2))
    assert parsed_small is not None
    small_img = decode_parsed_png_rgba16(parsed_small)

    with pytest.raises(FabricError, match="Baseline image exceeds maximum pixel budget"):
        compare_decoded_rgba_images(big_img, small_img, max_pixels=10)
    with pytest.raises(FabricError, match="Candidate image exceeds maximum pixel budget"):
        compare_decoded_rgba_images(small_img, big_img, max_pixels=10)


def test_warm_pool_serial_shaped_avd_name_keeps_simlock_protection(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "home")
    acquire_simlock_lease(paths, "emulator-5554", owner="owner-avd", ttl_seconds=60)
    acquire_simlock_lease(paths, "emulator-5558", owner="owner-stale", ttl_seconds=60)

    matched = _find_active_simlock_leases(
        paths,
        aliases=("emulator-5554", "emulator-5558"),
        backend=BackendKind.ANDROID,
        now=datetime.now(UTC),
        extra_live_aliases=("emulator-5556",),
        durable_selector="emulator-5554",
    )
    assert [lease.resource for lease in matched] == ["emulator-5554"]

    slugs = _cool_guard_slug_resources(
        ("emulator-5554", "emulator-5558"),
        backend=BackendKind.ANDROID,
        extra_live_aliases=("emulator-5556",),
        durable_selector="emulator-5554",
    )
    assert "emulator-5554" in slugs
    assert "emulator-5556" in slugs
    assert "emulator-5558" not in slugs


def test_cool_pool_device_timeout_commits_cold_not_warm(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "home")
    now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    slot = WarmPoolSlot(
        slot_id="linux-x86sim:dev-timeout",
        backend=BackendKind.LINUX_X86SIM,
        device_name="dev-timeout",
        state="warm",
        updated_at=now_iso,
    )
    _save_snapshot_locked(paths, WarmPoolSnapshot(slots=(slot,), updated_at=now_iso))

    class _StubX86SimDriver:
        backend = BackendKind.LINUX_X86SIM

        def list_devices(self) -> list[dict[str, object]]:
            return [{"name": "dev-timeout", "state": "booted"}]

        def stop_device(self, device_name: str, **_kw: object) -> DriverActionResult:
            raise subprocess.TimeoutExpired(cmd=["x86sim", "stop"], timeout=5.0)

    with patch(
        "simbox.fabric.warm_pool._execute_backend_cool",
        side_effect=subprocess.TimeoutExpired(cmd=["x86sim", "stop"], timeout=5.0),
    ):
        res = cool_pool_device(
            paths,
            device_name="dev-timeout",
            backend=BackendKind.LINUX_X86SIM,
            driver=_StubX86SimDriver(),  # type: ignore[arg-type]
            allow_stop=True,
        )

    assert res.ok is False
    assert res.state == "cold"
    assert res.transition == "failed"
    snap = get_warm_pool_status(paths)
    persisted = snap.get_slot(BackendKind.LINUX_X86SIM, "dev-timeout")
    assert persisted is not None
    assert persisted.state == "cold"

"""Offline acceptance contracts. No test submits evidence to a live host."""

from __future__ import annotations

import hashlib
import json
import plistlib
import zipfile
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from apk_fixtures import apk_bytes

from simbox.cli import main
from simbox.errors import FabricError
from simbox.fabric import acceptance
from simbox.fabric.acceptance import PROVENANCE, ProbeTarget, acceptance_matrix, run_probe
from simbox.fabric.artifacts import fingerprint_artifact
from simbox.fabric.models import (
    BackendKind,
    DriverActionResult,
    NodeCapabilityManifest,
    NodeStatus,
    StepKind,
)
from simbox.fabric.visual_diff import encode_rgba8_png
from simbox.paths import SimboxPaths

REV = "0123456789abcdef" * 2 + "87654321"
UUID = "11111111-aaaa-4bbb-8ccc-111111111111"


def frame() -> bytes:
    raw = bytearray(160 * 200 * 4)
    for x, digit in enumerate(REV):
        for y, bit in enumerate(f"{int(digit, 16):04b}"):
            pixel = (160 * (85 + 10 * y) + x * 4 + 2) * 4
            raw[pixel : pixel + 4] = bytes((255, 0, 0, 255) if bit == "0" else (0, 0, 255, 255))
    return encode_rgba8_png(160, 200, raw)


@pytest.mark.parametrize("backend", list(PROVENANCE))
def test_revision_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: BackendKind
) -> None:
    paths = SimboxPaths(home=tmp_path / "home")
    if backend is BackendKind.PHYSICAL_IOS:
        phone = Mock(
            return_value=dict(
                ok=True,
                installed=True,
                verified=True,
                evidence="app-stdio",
                sha256="a" * 64,
                bundle="org.example.test",
                revision=REV,
                provenance="physical-device",
            )
        )
        monkeypatch.setattr(acceptance, "device_action", phone)
        target = ProbeTarget(backend, tmp_path / "test.ipa", "a" * 64, "org.example.test")
        assert run_probe(paths, REV, target, confirm=True)["status"] == "live"
        assert phone.call_args.kwargs["require_probe_revision"] is True
        phone.return_value["verified"] = False
        assert run_probe(paths, REV, target, confirm=True)["status"] == "failed"
        return
    android = backend is BackendKind.ANDROID
    if android:
        app = tmp_path / "probe.apk"
        app.write_bytes(apk_bytes())
        with zipfile.ZipFile(app, "a") as z:
            z.writestr("assets/revision", REV)
    else:
        app = tmp_path / "Probe.app"
        app.mkdir()
        (app / "Info.plist").write_bytes(
            plistlib.dumps(
                dict(
                    CFBundleIdentifier="com.ex.demo",
                    CFBundleSupportedPlatforms=["iPhoneSimulator"],
                    SimboxRevision=REV,
                )
            )
        )
    digest = fingerprint_artifact(app).artifact_id
    target = ProbeTarget(backend, app, digest, "com.ex.demo", "tester")
    driver = Mock(backend=backend, node_id="test", provenance=PROVENANCE[backend])
    driver.probe_capabilities.return_value = NodeCapabilityManifest(
        node_id="test",
        backend=backend,
        provenance=PROVENANCE[backend],
        status=NodeStatus.READY,
        host_os="linux" if android or backend.value.startswith("linux") else "darwin",
        host_arch="x86_64",
        cpu_cores=4,
        memory_gb=8,
        supported_platforms=("android" if android else "ios",),
        supported_steps=(StepKind.VERIFY,),
    )
    registry = Mock()
    registry.get.return_value = driver
    monkeypatch.setattr(acceptance, "build_default_registry", lambda _: registry)
    monkeypatch.setattr(acceptance.time, "sleep", lambda _: None)
    png = frame()
    guest = backend is BackendKind.LINUX_KVM_VM
    if guest:
        target = replace(target, guest_simulator=UUID)
        driver.list_devices.return_value = [dict(name="tester", running=True)]
        monkeypatch.setattr(
            acceptance,
            "get_vm_record",
            lambda *_: SimpleNamespace(ssh_port=2222, ssh_user="dev", ssh_identity=None),
        )
        bridge = Mock()
        bridge.list_devices.return_value = [
            SimpleNamespace(udid=UUID, state="Booted", is_available=True)
        ]

        def capture(_: str, dest: Path) -> Path:
            dest.write_bytes(png)
            return dest

        bridge.screenshot.side_effect = capture

        def connect(client: object) -> Mock:
            assert client.config.require_known_host and not client.config.multiplex
            return bridge

        monkeypatch.setattr(acceptance, "IphoneBridge", connect)
    else:
        result = DriverActionResult(
            ok=True,
            backend=backend,
            node_id="test",
            action="test",
            data={"lifecycle_transition": "started", "udid": UUID},
        )
        for op in ("ensure_device", "boot_device", "install_app", "launch_app"):
            getattr(driver, op).return_value = result
        driver.ensure_device.return_value = replace(result, data={})

        def screenshot(_: str, dest: Path, **kwargs: object) -> DriverActionResult:
            dest.write_bytes(png)
            return result

        driver.screenshot.side_effect = screenshot
    with pytest.raises(FabricError, match="approved"):
        run_probe(paths, REV, target, confirm=False)
    assert run_probe(paths, "1" + "0" * 39, target, confirm=True)["status"] == "failed"
    assert (
        run_probe(paths, REV, replace(target, digest="b" * 64), confirm=True)["status"] == "failed"
    )
    registry.get.assert_not_called()
    receipt = run_probe(paths, REV, target, confirm=True)
    assert receipt["status"] == "live"
    assert receipt["frame_sha256"] == hashlib.sha256(png).hexdigest()
    assert receipt["provenance"] == PROVENANCE[backend]
    assert UUID not in str(receipt)
    if guest:
        bridge.launch_app.assert_called_once_with(UUID, "com.ex.demo", auto_unwedge=False)
        driver.list_devices.return_value = []
        assert run_probe(paths, REV, target, confirm=True)["status"] == "failed"
        bridge.install_app.assert_called_once()
    else:
        driver.install_app.assert_called_once()
        driver.stop_device.assert_not_called()


def test_matrix_and_mismatch(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(FabricError, match="revision"):
        acceptance.check_frame(frame(), "a" * 40)
    with pytest.raises(FabricError, match="frame"):
        acceptance.check_frame(frame(), "1" + REV[1:])
    mock = dict(backend="android", status="mocked", revision=REV)
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(mock))
    assert main(["acceptance", "--revision", REV, "--receipt", str(path), "--json"]) == 1
    matrix = json.loads(capsys.readouterr().out)["matrix"]
    assert matrix["android"]["status"] == "mocked"
    assert matrix["linux-kvm-vm"]["status"] == "unavailable"
    assert matrix["linux-kvm-vm"]["apple_signing"] == "legally-unsupported"
    assert len(matrix) == 5
    for records in ([mock, mock], [dict(mock, revision="0" * 40)], [dict(mock, status="live")]):
        with pytest.raises(FabricError):
            acceptance_matrix(REV, records)


def test_fixture_revision_never_reaches_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    invoke = Mock()
    monkeypatch.setattr(acceptance, "device_action", invoke)
    target = ProbeTarget(
        BackendKind.PHYSICAL_IOS, tmp_path / "app.ipa", "b" * 64, "org.example.test"
    )
    with pytest.raises(FabricError, match="revision"):
        run_probe(SimboxPaths(home=tmp_path), "0" * 40, target, confirm=True)
    invoke.assert_not_called()


def test_reject_ambiguous_receipt(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "receipt.json"
    path.write_text(
        '{"status":"mocked","status":"live","backend":"android","revision":"'
        + REV
        + '","provenance":"android-host","artifact":"'
        + "a" * 64
        + '","frame_sha256":"'
        + "b" * 64
        + '","evidence":"revision-frame","bundle":"org.example.test"}'
    )
    assert main(["acceptance", "--revision", REV, "--receipt", str(path), "--json"]) != 0
    assert "error" in json.loads(capsys.readouterr().out)


def test_reject_symlink_revision_stamp(tmp_path: Path) -> None:
    app = tmp_path / "probe.apk"
    app.write_bytes(apk_bytes())
    with zipfile.ZipFile(app, "a") as archive:
        stamp = zipfile.ZipInfo("assets/revision")
        stamp.external_attr = 0o120777 << 16
        archive.writestr(stamp, REV)
    with app.open("rb") as stream, pytest.raises(FabricError, match="revision"):
        acceptance.inspect_apk_package(stream.fileno(), probe_revision=REV)

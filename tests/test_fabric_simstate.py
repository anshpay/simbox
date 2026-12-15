"""Unit and end-to-end tests for Slice 3 portable ``.simstate`` fixtures."""

from __future__ import annotations

import errno
import gc
import gzip
import hashlib
import io
import json
import os
import plistlib
import stat
import struct
import subprocess
import sys
import tarfile
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from simbox.cli import main as cli_main
from simbox.core.fs import try_rename_noreplace
from simbox.errors import FabricError
from simbox.fabric.drivers.linux_kvm_vm import LinuxKvmVmDriver
from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver
from simbox.fabric.drivers.mac_native import MacNativeDriver
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    StepKind,
)
from simbox.fabric.protocol import (
    MAX_SIMSTATE_DATA_BYTES,
    MAX_SIMSTATE_FILES,
    capture_app_preferences_defaults,
    copy_contained_regular_files,
    decode_plist_defaults,
    encode_plist_defaults,
    reconcile_boot_ownership,
    restore_contained_regular_files,
    serialize_plist_defaults,
    validate_encoded_plist_defaults,
)
from simbox.fabric.simstate import (
    MAX_SIMSTATE_MEMBERS,
    MAX_SIMSTATE_UNCOMPRESSED_BYTES,
    SimstateEnvironment,
    SimstateFixture,
    SyntheticKeychainItem,
    capture_device_state,
    create_simstate,
    diff_simstates,
    extract_simstate,
    load_simstate,
    restore_device_state,
)
from simbox.paths import SimboxPaths


class _FakeStateDriver:
    """In-memory StateCapableDriver simulating live app-container state."""

    backend = BackendKind.LINUX_X86SIM
    provenance = HardwareProvenance.LINUX_EMULATED

    def __init__(self, node_id: str = "local-x86sim") -> None:
        self.node_id = node_id
        self.stored_files: dict[str, bytes] = {
            "Documents/seed.json": b'{"user":"alice"}\n',
        }
        self.stored_defaults: dict[str, Any] = {
            "theme": "dark",
            "auth_token": "super-secret-token-123",
        }
        self.restored_calls: list[dict[str, Any]] = []

    def probe_capabilities(self) -> NodeCapabilityManifest:
        return NodeCapabilityManifest(
            node_id=self.node_id,
            backend=self.backend,
            provenance=self.provenance,
            status=NodeStatus.READY,
            host_os="linux",
            host_arch="x86_64",
            cpu_cores=8,
            memory_gb=16.0,
            supported_platforms=("ios",),
            supported_steps=(StepKind.DEV_RUN, StepKind.TEST),
            labels=("local",),
        )

    def list_devices(self) -> list[dict[str, Any]]:
        return [{"name": "sim1", "state": "booted"}]

    def ensure_device(self, spec: DeviceSpec) -> DriverActionResult:
        return DriverActionResult(
            ok=True,
            action="ensure_device",
            node_id=self.node_id,
            backend=self.backend,
            device=spec.name,
        )

    def boot_device(self, name: str, *, preset: str | None = None) -> DriverActionResult:
        return DriverActionResult(
            ok=True, action="boot_device", node_id=self.node_id, backend=self.backend, device=name
        )

    def stop_device(self, name: str) -> DriverActionResult:
        return DriverActionResult(
            ok=True, action="stop_device", node_id=self.node_id, backend=self.backend, device=name
        )

    def install_app(
        self, name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        return DriverActionResult(
            ok=True, action="install_app", node_id=self.node_id, backend=self.backend, device=name
        )

    def launch_app(
        self, name: str, bundle_id: str, *, args: Sequence[str] = (), timeout: float = 60.0
    ) -> DriverActionResult:
        return DriverActionResult(
            ok=True, action="launch_app", node_id=self.node_id, backend=self.backend, device=name
        )

    def screenshot(
        self, name: str, output_path: Path, *, timeout: float = 60.0
    ) -> DriverActionResult:
        return DriverActionResult(
            ok=True, action="screenshot", node_id=self.node_id, backend=self.backend, device=name
        )

    def capture_app_state(
        self, name: str, bundle_id: str, staging_dir: Path, *, timeout: float = 60.0
    ) -> DriverActionResult:
        for rel, payload in self.stored_files.items():
            dst = staging_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(payload)
        return DriverActionResult(
            ok=True,
            action="capture_app_state",
            node_id=self.node_id,
            backend=self.backend,
            device=name,
            data={"defaults": dict(self.stored_defaults), "permissions": {"photos": "grant"}},
        )

    def restore_app_state(
        self,
        name: str,
        bundle_id: str,
        files_root: Path,
        *,
        defaults: Mapping[str, Any] | None = None,
        permissions: Mapping[str, str] | None = None,
        strict_permissions: bool = False,
        timeout: float = 60.0,
    ) -> DriverActionResult:
        actual_root = files_root / "files" if (files_root / "files").is_dir() else files_root
        found_files: dict[str, bytes] = {}
        for p in sorted(actual_root.rglob("*")):
            if p.is_file():
                found_files[p.relative_to(actual_root).as_posix()] = p.read_bytes()
        self.restored_calls.append(
            {
                "name": name,
                "bundle_id": bundle_id,
                "files": found_files,
                "defaults": dict(defaults or {}),
                "permissions": dict(permissions or {}),
                "strict_permissions": strict_permissions,
            }
        )
        return DriverActionResult(
            ok=True,
            action="restore_app_state",
            node_id=self.node_id,
            backend=self.backend,
            device=name,
        )


def _stub_noreplace_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stub ``try_rename_noreplace`` for tests unrelated to host syscall probing."""
    real_rename = os.rename

    def _fake_noreplace(src: Path, dst: Path) -> bool:
        if os.path.lexists(dst):
            return False
        real_rename(src, dst)
        return True

    monkeypatch.setattr("simbox.fabric.simstate.try_rename_noreplace", _fake_noreplace)


def _deep_bplist_bytes(depth: int) -> bytes:
    """Build a valid binary plist nested ``depth`` levels deep to trigger ``RecursionError``."""
    body = bytearray(b"bplist00")
    offsets: list[int] = []
    for idx in range(depth - 1):
        offsets.append(len(body))
        body.append(0xA1)
        body.extend(struct.pack(">H", idx + 1))
    offsets.append(len(body))
    body.extend(b"\x10\x00")
    offset_table_offset = len(body)
    for off in offsets:
        body.extend(struct.pack(">I", off))
    body.extend(struct.pack(">6xBBQQQ", 4, 2, depth, 0, offset_table_offset))
    return bytes(body)


def test_create_load_extract_deterministic_and_secret_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_noreplace_ok(monkeypatch)
    files_dir = tmp_path / "seed"
    (files_dir / "Documents").mkdir(parents=True)
    (files_dir / "Documents" / "db.json").write_text('{"ok":true}\n', encoding="utf-8")
    (files_dir / "Library" / "Preferences").mkdir(parents=True)
    (files_dir / "Library" / "Preferences" / "prefs.txt").write_text("v=1\n", encoding="utf-8")

    out1 = tmp_path / "a.simstate"
    out2 = tmp_path / "b.simstate"
    kwargs: dict[str, Any] = {
        "name": "logged-in",
        "bundle_id": "com.example.demo",
        "files_dir": files_dir,
        "defaults": {"theme": "dark", "api_key": "sk-live-secret-999"},
        "permissions": {"photos": "grant", "location": "revoke"},
        "keychain_stubs": {"session": "secret-jwt-value"},
        "notes": "Bearer topsecret-token-xyz",
        "state_id": "state-fixed-001",
        "created_at": "2026-01-01T00:00:00Z",
    }
    f1 = create_simstate(out1, **kwargs)
    f2 = create_simstate(out2, **kwargs)
    assert f1 == f2

    # Byte-for-byte deterministic tar.gz output
    assert out1.read_bytes() == out2.read_bytes()
    assert f1.redacted is True
    assert f1.defaults["theme"] == "dark"
    assert f1.defaults["api_key"] == "[REDACTED]"
    assert f1.keychain_stubs["session"] == "[REDACTED]"
    assert "topsecret-token-xyz" not in f1.notes

    loaded = load_simstate(out1)
    assert loaded == f1

    ext_dir = tmp_path / "extracted"
    extracted = extract_simstate(out1, ext_dir)
    assert extracted.state_id == "state-fixed-001"
    assert (ext_dir / "files" / "Documents" / "db.json").read_text(
        encoding="utf-8"
    ) == '{"ok":true}\n'

    # Overwrite safety: refuses without overwrite=True, succeeds with overwrite=True
    with pytest.raises(FabricError, match="already exists"):
        extract_simstate(out1, ext_dir, overwrite=False)
    extract_simstate(out1, ext_dir, overwrite=True)
    gc.collect()


def test_simstate_tamper_symlink_and_path_escape_rejected(tmp_path: Path) -> None:
    state_path = tmp_path / "valid.simstate"
    create_simstate(
        state_path,
        name="clean",
        bundle_id="com.example.demo",
        files_map={"Documents/a.txt": b"hello"},
    )

    # 1. Tamper a file byte inside the tar.gz without updating member_hashes
    tampered_path = tmp_path / "tampered.simstate"
    with (
        tarfile.open(state_path, "r:gz") as src_tf,
        gzip.GzipFile(tampered_path, "wb", mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w|", format=tarfile.PAX_FORMAT) as dst_tf,
    ):
        for m in src_tf.getmembers():
            ef = src_tf.extractfile(m)
            assert ef is not None
            data = ef.read()
            if m.name == "files/Documents/a.txt":
                data = b"TAMPERED"
            info = tarfile.TarInfo(name=m.name)
            info.size = len(data)
            dst_tf.addfile(info, io.BytesIO(data))
    with pytest.raises(FabricError, match="SHA-256 tamper verification failed"):
        load_simstate(tampered_path)

    # 2. Archive containing a symlink member is rejected
    sym_tar = tmp_path / "symlink.simstate"
    with (
        gzip.GzipFile(sym_tar, "wb", mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w|", format=tarfile.PAX_FORMAT) as tf,
    ):
        link = tarfile.TarInfo(name="files/Documents/evil")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tf.addfile(link)
    with pytest.raises(FabricError, match="disallowed symlink"):
        load_simstate(sym_tar)

    # 3. Packing outside allowed app-container subdirs is rejected
    with pytest.raises(FabricError, match="outside allowed app-container subdirs"):
        create_simstate(
            tmp_path / "bad.simstate",
            name="bad",
            bundle_id="com.example.demo",
            files_map={"Library/Caches/big.bin": b"nope"},
        )

    # 4. Symlink destination is refused
    sym_dest = tmp_path / "dest-link.simstate"
    sym_dest.symlink_to(tmp_path / "real.simstate")
    with pytest.raises(FabricError, match="symlink"):
        create_simstate(sym_dest, name="x", bundle_id="com.example.demo")


def test_diff_simstates_reports_files_defaults_and_permissions(tmp_path: Path) -> None:
    left = tmp_path / "left.simstate"
    right = tmp_path / "right.simstate"
    create_simstate(
        left,
        name="v1",
        bundle_id="com.example.demo",
        files_map={
            "Documents/keep.txt": b"1",
            "Documents/edit.txt": b"old",
            "Documents/drop.txt": b"x",
        },
        defaults={"a": 1, "b": "old"},
        permissions={"photos": "grant"},
    )
    create_simstate(
        right,
        name="v2",
        bundle_id="com.example.demo",
        files_map={
            "Documents/keep.txt": b"1",
            "Documents/edit.txt": b"new",
            "Documents/add.txt": b"y",
        },
        defaults={"a": 1, "b": "new", "c": True},
        permissions={"photos": "revoke", "camera": "grant"},
    )
    diff = diff_simstates(left, right)
    assert diff.identical is False
    assert diff.added_files == ("files/Documents/add.txt",)
    assert diff.removed_files == ("files/Documents/drop.txt",)
    assert diff.modified_files == ("files/Documents/edit.txt",)
    assert diff.unchanged_file_count == 1
    assert diff.defaults_added == ("c",)
    assert diff.defaults_changed == ("b",)
    assert diff.permissions_changed["photos"] == ("grant", "revoke")
    assert diff.permissions_changed["camera"] == (None, "grant")

    same = diff_simstates(left, left)
    assert same.identical is True


def test_capture_and_restore_device_state_roundtrip(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    drv = _FakeStateDriver()
    manifest = drv.probe_capabilities()
    out_state = tmp_path / "captured.simstate"

    cap = capture_device_state(
        paths,
        device_name="sim1",
        bundle_id="com.example.demo",
        dest_path=out_state,
        executors={manifest.node_id: (manifest, drv)},
    )
    assert cap.ok is True
    assert cap.fixture.defaults["auth_token"] == "[REDACTED]"
    assert "files/Documents/seed.json" in cap.fixture.member_hashes

    # Bundle ID mismatch fails closed
    with pytest.raises(FabricError, match="does not match requested bundle_id"):
        restore_device_state(
            paths,
            state_path=out_state,
            device_name="sim1",
            bundle_id="com.other.app",
            executors={manifest.node_id: (manifest, drv)},
        )

    rest = restore_device_state(
        paths,
        state_path=out_state,
        device_name="sim1",
        executors={manifest.node_id: (manifest, drv)},
    )
    assert rest.ok is True
    assert len(drv.restored_calls) == 1
    assert drv.restored_calls[0]["files"]["Documents/seed.json"] == b'{"user":"alice"}\n'
    assert drv.restored_calls[0]["permissions"] == {"photos": "grant"}


def test_driver_native_capture_and_restore_app_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")

    # 1. LinuxX86SimDriver local container round-trip
    x86_data = tmp_path / "x86sim-data"
    (x86_data / "devices" / "iphone18").mkdir(parents=True)
    monkeypatch.setenv("X86SIM_DATA", str(x86_data))
    x86 = LinuxX86SimDriver(paths=paths)

    src_stage = tmp_path / "src-stage"
    (src_stage / "files" / "Documents").mkdir(parents=True)
    (src_stage / "files" / "Documents" / "save.dat").write_bytes(b"\x01\x02\x03")
    r_res = x86.restore_app_state(
        "iphone18",
        "com.example.demo",
        src_stage,
        defaults={"onboardingDone": True},
        permissions={"photos": "grant"},
    )
    assert r_res.ok is True

    cap_stage = tmp_path / "cap-stage"
    cap_stage.mkdir()
    c_res = x86.capture_app_state("iphone18", "com.example.demo", cap_stage)
    assert c_res.ok is True
    assert (cap_stage / "files" / "Documents" / "save.dat").read_bytes() == b"\x01\x02\x03"
    assert c_res.data["defaults"] == {"onboardingDone": True}

    # 2. MacNativeDriver capture/restore via mocked simctl container + plist + privacy
    mac = MacNativeDriver()
    container = tmp_path / "mac-container"
    (container / "Documents").mkdir(parents=True)
    (container / "Documents" / "notes.txt").write_text("hi", encoding="utf-8")
    (container / "Library" / "Preferences").mkdir(parents=True)
    plist_file = container / "Library" / "Preferences" / "com.example.demo.plist"
    plist_file.write_bytes(plistlib.dumps({"seenIntro": True}))

    privacy_cmds: list[list[str]] = []

    def _fake_mac_run(
        cmd: Sequence[str], *, timeout: float = 30.0, max_bytes: int = 1024
    ) -> subprocess.CompletedProcess[str]:
        if "get_app_container" in cmd:
            return subprocess.CompletedProcess(list(cmd), 0, stdout=f"{container}\n", stderr="")
        privacy_cmds.append(list(cmd))
        return subprocess.CompletedProcess(list(cmd), 0, stdout="", stderr="")

    monkeypatch.setattr(mac, "_require_binary", lambda name, hint="": "/usr/bin/xcrun")
    monkeypatch.setattr(mac, "_run_tool", _fake_mac_run)
    monkeypatch.setattr(mac, "_resolve_device_udid", lambda name: "UDID-MAC")

    mac_stage = tmp_path / "mac-stage"
    mac_stage.mkdir()
    mc_res = mac.capture_app_state("iPhone18", "com.example.demo", mac_stage)
    assert mc_res.ok is True
    assert mc_res.data["defaults"] == {"seenIntro": True}
    assert (mac_stage / "files" / "Documents" / "notes.txt").read_text(encoding="utf-8") == "hi"

    mr_res = mac.restore_app_state(
        "iPhone18",
        "com.example.demo",
        mac_stage,
        defaults={"seenIntro": False, "count": 7},
        permissions={"photos": "grant"},
    )
    assert mr_res.ok is True
    assert plistlib.loads(plist_file.read_bytes()) == {"seenIntro": False, "count": 7}
    assert any("privacy" in cmd and "grant" in cmd and "photos" in cmd for cmd in privacy_cmds)


def test_cli_state_pack_verify_extract_diff_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stub_noreplace_ok(monkeypatch)
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "simbox-home"))
    seed_dir = tmp_path / "seed"
    (seed_dir / "Documents").mkdir(parents=True)
    (seed_dir / "Documents" / "f.txt").write_text("v1", encoding="utf-8")
    defs_file = tmp_path / "defs.json"
    defs_file.write_text(json.dumps({"flag": True}), encoding="utf-8")
    s1 = tmp_path / "s1.simstate"

    assert (
        cli_main(
            [
                "state",
                "pack",
                str(s1),
                "--name",
                "seed-one",
                "--bundle-id",
                "com.example.demo",
                "--files-dir",
                str(seed_dir),
                "--defaults-json",
                str(defs_file),
                "--permission",
                "photos=grant",
                "--json",
            ]
        )
        == 0
    )
    packed = json.loads(capsys.readouterr().out)
    assert packed["ok"] is True

    assert cli_main(["state", "verify", str(s1), "--json"]) == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified["verified"] is True

    ext_dir = tmp_path / "ext"
    assert cli_main(["state", "extract", str(s1), str(ext_dir), "--json"]) == 0
    capsys.readouterr()
    assert (ext_dir / "files" / "Documents" / "f.txt").read_text(encoding="utf-8") == "v1"

    assert cli_main(["state", "diff", str(s1), str(s1), "--json"]) == 0
    diff_out = json.loads(capsys.readouterr().out)
    assert diff_out["diff"]["identical"] is True

    # P3-02: Parent-level --json before nested subcommand also outputs JSON!
    assert cli_main(["state", "--json", "verify", str(s1)]) == 0
    parent_json = json.loads(capsys.readouterr().out)
    assert parent_json["verified"] is True


def test_simstate_lossless_plist_types_and_null_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    x86_data = tmp_path / "custom-x86-env"
    (x86_data / "devices" / "iphone18").mkdir(parents=True)
    # P2-08: Pass X86SIM_DATA via driver env_overrides (not os.environ!)
    x86 = LinuxX86SimDriver(paths=paths, env_overrides={"X86SIM_DATA": str(x86_data)})

    # P1-08: Reject None/null in defaults upfront before mutating anything
    with pytest.raises(FabricError, match="null/None"):
        create_simstate(
            tmp_path / "bad-null.simstate",
            name="bad",
            bundle_id="com.example.demo",
            defaults={"broken": None},
        )

    long_str = "x" * 20_000
    when = datetime(2026, 6, 15, 12, 30, 0, tzinfo=UTC)
    raw_blob = b"\x00\x01\xfe\xffhello-plist"
    rich_defaults = {
        "blob": raw_blob,
        "timestamp": when,
        "longText": long_str,
        "flag": True,
        "count": 42,
        "nested": {"items": [1, "two", raw_blob]},
    }
    state_file = tmp_path / "rich.simstate"
    create_simstate(
        state_file,
        name="rich",
        bundle_id="com.example.demo",
        files_map={"Documents/fresh.txt": b"new-data"},
        defaults=rich_defaults,
        permissions={"photos": "grant"},
        redact=False,
    )

    # Seed a stale leftover file in the container to prove replace semantics remove it!
    stale = (
        x86_data
        / "devices"
        / "iphone18"
        / "app-state"
        / "com.example.demo"
        / "Documents"
        / "stale.txt"
    )
    stale.parent.mkdir(parents=True, exist_ok=True)
    stale.write_text("leftover", encoding="utf-8")

    # P2-05: Ineligible KVM node ahead of x86sim; routing must filter to StateCapableDriver!
    kvm = LinuxKvmVmDriver(paths=paths)
    kvm_manifest = NodeCapabilityManifest(
        node_id=kvm.node_id,
        backend=BackendKind.LINUX_KVM_VM,
        provenance=HardwareProvenance.LINUX_KVM,
        status=NodeStatus.READY,
        host_os="linux",
        host_arch="x86_64",
        cpu_cores=16,
        memory_gb=64.0,
        supported_platforms=("ios", "macos"),
        supported_steps=(StepKind.DEV_RUN,),
        labels=("local",),
    )
    x86_manifest = NodeCapabilityManifest(
        node_id=x86.node_id,
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        status=NodeStatus.READY,
        host_os="linux",
        host_arch="x86_64",
        cpu_cores=8,
        memory_gb=16.0,
        supported_platforms=("ios",),
        supported_steps=(StepKind.DEV_RUN,),
        labels=("local",),
    )

    # P2-06: strict_permissions=True fails closed on x86sim's unsupported TCC permissions
    with pytest.raises(FabricError, match="could not apply TCC permissions"):
        restore_device_state(
            paths,
            state_path=state_file,
            device_name="iphone18",
            strict_permissions=True,
            executors={
                kvm_manifest.node_id: (kvm_manifest, kvm),
                x86_manifest.node_id: (x86_manifest, x86),
            },
        )

    # Non-strict restore reports 0/1 permissions honestly, replaces stale files, preserves plist!
    rest = restore_device_state(
        paths,
        state_path=state_file,
        device_name="iphone18",
        executors={
            kvm_manifest.node_id: (kvm_manifest, kvm),
            x86_manifest.node_id: (x86_manifest, x86),
        },
    )
    assert rest.node_id == x86.node_id
    assert "0/1 permission(s)" in rest.detail
    assert any("TCC permissions" in w for w in rest.warnings)
    assert not stale.exists()

    # Re-capture from x86sim and verify EVERY plist type & 20k string survived intact!
    recap_file = tmp_path / "recaptured.simstate"
    cap = capture_device_state(
        paths,
        device_name="iphone18",
        bundle_id="com.example.demo",
        dest_path=recap_file,
        redact=False,
        executors={x86_manifest.node_id: (x86_manifest, x86)},
    )
    assert any("does not automatically observe TCC" in w for w in cap.warnings)
    plist_on_disk = (
        x86_data
        / "devices"
        / "iphone18"
        / "app-state"
        / "com.example.demo"
        / "Library"
        / "Preferences"
        / "com.example.demo.plist"
    )
    reloaded = plistlib.loads(plist_on_disk.read_bytes())
    assert reloaded["blob"] == raw_blob
    assert reloaded["longText"] == long_str
    assert reloaded["flag"] is True
    assert reloaded["count"] == 42
    assert reloaded["nested"]["items"][2] == raw_blob
    assert isinstance(reloaded["timestamp"], datetime)


def test_simstate_transactional_restore_rollback_and_type_aware_diff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # P1-07: Injected failure during second subdir swap rolls back first subdir!
    dst = tmp_path / "container"
    (dst / "Documents").mkdir(parents=True)
    (dst / "Documents" / "orig.txt").write_text("original-doc", encoding="utf-8")
    (dst / "Library" / "Preferences").mkdir(parents=True)
    (dst / "Library" / "Preferences" / "orig.plist").write_text("original-pref", encoding="utf-8")

    src = tmp_path / "incoming"
    (src / "Documents").mkdir(parents=True)
    (src / "Documents" / "new.txt").write_text("new-doc", encoding="utf-8")
    (src / "Library" / "Preferences").mkdir(parents=True)
    (src / "Library" / "Preferences" / "new.plist").write_text("new-pref", encoding="utf-8")

    call_count = 0

    def _fail_on_second(a: Path, b: Path) -> bool:
        nonlocal call_count
        call_count += 1
        if call_count == 2:
            raise KeyboardInterrupt("simulated interrupt mid-publish")
        swap_tmp = a.parent / f".sim-swap-second-{call_count}"
        os.rename(a, swap_tmp)
        os.rename(b, a)
        os.rename(swap_tmp, b)
        return True

    monkeypatch.setattr("simbox.fabric.protocol.try_atomic_dir_exchange", _fail_on_second)
    with pytest.raises(KeyboardInterrupt):
        restore_contained_regular_files(src, dst, replace_subdirs=True)

    # First subdir was rolled back cleanly to its original content!
    assert (dst / "Documents" / "orig.txt").read_text(encoding="utf-8") == "original-doc"
    assert not (dst / "Documents" / "new.txt").exists()
    assert (dst / "Library" / "Preferences" / "orig.plist").read_text(
        encoding="utf-8"
    ) == "original-pref"

    # P3-04: Type-aware diff detects bool True vs int 1, platform, and keychain_stubs changes!
    s_bool = tmp_path / "bool.simstate"
    s_int = tmp_path / "int.simstate"
    create_simstate(
        s_bool,
        name="a",
        bundle_id="com.example.demo",
        platform="ios",
        defaults={"flag": True},
        keychain_stubs={"k": "v1"},
        redact=False,
    )
    create_simstate(
        s_int,
        name="b",
        bundle_id="com.example.demo",
        platform="ipados",
        defaults={"flag": 1},
        keychain_stubs={"k": "v2"},
        redact=False,
    )
    diff = diff_simstates(s_bool, s_int)
    assert diff.identical is False
    assert diff.defaults_changed == ("flag",)
    assert diff.platform_changed is True
    assert diff.keychain_stubs_changed == ("k",)


def test_reconcile_boot_ownership_preserves_prior_running_over_created_flag() -> None:
    drv = _FakeStateDriver()
    drv.last_boot_transition = {  # type: ignore[attr-defined]
        "did_transition": False,
        "prior_state": "running",
        "attempted": True,
        "cleanup_succeeded": False,
    }
    assert reconcile_boot_ownership(
        drv,  # type: ignore[arg-type]
        boot_res=None,
        boot_exc=None,
        created_by_ensure=True,
    ) == (False, True, False, False)

    # Absent prior state with attempted boot and no cleanup still reports started_by_us=True.
    drv.last_boot_transition["prior_state"] = "absent"  # type: ignore[attr-defined]
    assert reconcile_boot_ownership(
        drv,  # type: ignore[arg-type]
        boot_res=None,
        boot_exc=None,
        created_by_ensure=True,
    ) == (True, False, False, False)

    # did_transition=True preserves cleanup_succeeded semantics.
    drv.last_boot_transition = {  # type: ignore[attr-defined]
        "did_transition": True,
        "prior_state": "stopped",
        "attempted": True,
        "cleanup_succeeded": True,
    }
    assert reconcile_boot_ownership(
        drv,  # type: ignore[arg-type]
        boot_res=None,
        boot_exc=None,
        created_by_ensure=False,
    ) == (False, False, False, False)


def test_os_walk_traversal_errors_fail_closed_in_copy_and_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src"
    (src / "Documents" / "secret").mkdir(parents=True)
    (src / "Documents" / "ok.txt").write_text("ok", encoding="utf-8")
    dst = tmp_path / "dst"
    (dst / "Documents").mkdir(parents=True)
    (dst / "Documents" / "keep.txt").write_text("keep", encoding="utf-8")

    def _failing_walk(
        top: Any,
        topdown: bool = True,
        onerror: Any = None,
        followlinks: bool = False,
    ) -> Any:
        _ = (topdown, followlinks)
        err = PermissionError(errno.EACCES, "Permission denied", str(Path(top) / "secret"))
        if onerror is not None:
            onerror(err)
        return iter(())

    monkeypatch.setattr("simbox.fabric.protocol.os.walk", _failing_walk)

    with pytest.raises(FabricError, match="Failed to traverse app state directory"):
        copy_contained_regular_files(src, tmp_path / "copied")

    with pytest.raises(FabricError, match="Failed to traverse app state directory"):
        restore_contained_regular_files(src, dst, replace_subdirs=True)

    # Live destination remains completely untouched when traversal fails.
    assert (dst / "Documents" / "keep.txt").read_text(encoding="utf-8") == "keep"

    # Merge walk (replace_subdirs=False with src_root=None) also fails closed on traversal error.
    with pytest.raises(FabricError, match="Failed to traverse app state directory"):
        restore_contained_regular_files(
            None,
            dst,
            extra_writes={"Documents/new.txt": b"x"},
            replace_subdirs=False,
        )
    assert (dst / "Documents" / "keep.txt").read_text(encoding="utf-8") == "keep"


@pytest.mark.parametrize(
    "bad_path",
    [
        "Library/Preferences//a.plist",
        "Library/Preferences/./a.plist",
        "Library/Preferences/../a.plist",
        "Library/Preferences/\\a.plist",
        "/Library/Preferences/a.plist",
        "Library/Preferences/a.plist/",
        "Library/Preferences/a\x00.plist",
    ],
)
def test_restore_rejects_noncanonical_extra_writes_paths(tmp_path: Path, bad_path: str) -> None:
    dst = tmp_path / "container"
    with pytest.raises(FabricError, match="extra_writes path"):
        restore_contained_regular_files(None, dst, extra_writes={bad_path: b"payload"})


def test_literal_plist_marker_dict_roundtrip_and_non_dict_root_rejection(
    tmp_path: Path,
) -> None:
    literal_marker = {"__simbox_plist_type__": "data", "base64": "YWJj"}
    nested_raw = {
        "literal": literal_marker,
        "real_bytes": b"abc",
        "nested_dict_marker": {"__simbox_plist_type__": "dict", "entries": {"k": 1}},
    }

    encoded = encode_plist_defaults(nested_raw)
    assert encoded["literal"]["__simbox_plist_type__"] == "dict"
    assert encoded["real_bytes"] == {"__simbox_plist_type__": "data", "base64": "YWJj"}
    validated = validate_encoded_plist_defaults(encoded)
    assert validated == encoded
    decoded = decode_plist_defaults(validated)
    assert decoded == nested_raw
    assert isinstance(decoded["literal"], dict)
    assert decoded["literal"] == literal_marker
    assert isinstance(decoded["real_bytes"], bytes)
    assert decoded["real_bytes"] == b"abc"
    assert decoded["nested_dict_marker"] == {"__simbox_plist_type__": "dict", "entries": {"k": 1}}

    # Root itself literally containing __simbox_plist_type__ also round-trips as a plain dict.
    enc_root = encode_plist_defaults(literal_marker)
    assert enc_root["__simbox_plist_type__"] == "dict"
    assert validate_encoded_plist_defaults(enc_root) == enc_root
    assert decode_plist_defaults(enc_root) == literal_marker
    assert plistlib.loads(serialize_plist_defaults(enc_root)) == literal_marker

    # Non-dict encoded scalar markers at root are rejected instead of silently returning {}.
    with pytest.raises(FabricError, match="Decoded plist defaults root must be a dictionary"):
        decode_plist_defaults({"__simbox_plist_type__": "data", "base64": "YWJj"})
    with pytest.raises(FabricError, match="Decoded plist defaults root must be a dictionary"):
        decode_plist_defaults({"__simbox_plist_type__": "date", "iso": "2026-06-15T12:30:00Z"})
    with pytest.raises(FabricError, match="Decoded plist defaults root must be a dictionary"):
        validate_encoded_plist_defaults({"__simbox_plist_type__": "data", "base64": "YWJj"})
    with pytest.raises(FabricError, match="Decoded plist defaults root must be a dictionary"):
        SimstateFixture.from_dict(
            {
                "schema_version": 1,
                "state_id": "state-bad-root",
                "name": "bad",
                "bundle_id": "com.example.demo",
                "platform": "ios",
                "created_at": "2026-01-01T00:00:00Z",
                "simbox_version": "0.1.0",
                "redacted": True,
                "defaults": {"__simbox_plist_type__": "data", "base64": "YWJj"},
                "member_hashes": {},
            }
        )

    # End-to-end capture -> pack -> load -> restore preserves literal dict without double-escaping.
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    x86_data = tmp_path / "x86-data"
    (x86_data / "devices" / "sim1").mkdir(parents=True)
    x86 = LinuxX86SimDriver(paths=paths, env_overrides={"X86SIM_DATA": str(x86_data)})
    manifest = NodeCapabilityManifest(
        node_id=x86.node_id,
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        status=NodeStatus.READY,
        host_os="linux",
        host_arch="x86_64",
        cpu_cores=4,
        memory_gb=8.0,
        supported_platforms=("ios",),
        supported_steps=(StepKind.DEV_RUN,),
        labels=("local",),
    )
    seed_stage = tmp_path / "seed-stage"
    seed_stage.mkdir()
    x86.restore_app_state("sim1", "com.example.demo", seed_stage, defaults=encoded)
    captured_path = tmp_path / "captured-literal.simstate"
    capture_device_state(
        paths,
        device_name="sim1",
        bundle_id="com.example.demo",
        dest_path=captured_path,
        redact=False,
        executors={manifest.node_id: (manifest, x86)},
    )
    reloaded = load_simstate(captured_path)
    assert decode_plist_defaults(reloaded.defaults) == nested_raw


def test_fractional_plist_dates_roundtrip_across_x86sim_and_mac_native(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    when = datetime(2026, 6, 15, 12, 30, 0, 125000, tzinfo=UTC)
    encoded_defaults = encode_plist_defaults({"precise": when, "nested": [when]})

    # 1. LinuxX86SimDriver
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    x86_data = tmp_path / "x86-data"
    (x86_data / "devices" / "iphone18").mkdir(parents=True)
    x86 = LinuxX86SimDriver(paths=paths, env_overrides={"X86SIM_DATA": str(x86_data)})
    x86_stage = tmp_path / "x86-stage"
    x86_stage.mkdir()
    x86.restore_app_state("iphone18", "com.example.demo", x86_stage, defaults=encoded_defaults)
    x86_plist = (
        x86_data
        / "devices"
        / "iphone18"
        / "app-state"
        / "com.example.demo"
        / "Library"
        / "Preferences"
        / "com.example.demo.plist"
    )
    x86_raw = x86_plist.read_bytes()
    assert x86_raw.startswith(b"bplist00")
    x86_loaded = plistlib.loads(x86_raw)
    assert x86_loaded["precise"].microsecond == 125000
    assert x86_loaded["nested"][0].microsecond == 125000

    x86_cap = tmp_path / "x86-cap"
    x86_cap.mkdir()
    x86_cap_res = x86.capture_app_state("iphone18", "com.example.demo", x86_cap)
    assert decode_plist_defaults(x86_cap_res.data["defaults"])["precise"] == when

    # 2. MacNativeDriver
    mac = MacNativeDriver()
    mac_container = tmp_path / "mac-container"
    mac_container.mkdir()
    monkeypatch.setattr(mac, "_require_binary", lambda name, hint="": "/usr/bin/xcrun")
    monkeypatch.setattr(mac, "_resolve_device_udid", lambda name: "UDID-FRAC")
    monkeypatch.setattr(
        mac,
        "_run_tool",
        lambda cmd, *, timeout=30.0, max_bytes=1024: subprocess.CompletedProcess(
            list(cmd), 0, stdout=f"{mac_container}\n", stderr=""
        ),
    )
    mac_stage = tmp_path / "mac-stage"
    mac_stage.mkdir()
    mac.restore_app_state("iPhone18", "com.example.demo", mac_stage, defaults=encoded_defaults)
    mac_plist = mac_container / "Library" / "Preferences" / "com.example.demo.plist"
    mac_raw = mac_plist.read_bytes()
    assert mac_raw.startswith(b"bplist00")
    mac_loaded = plistlib.loads(mac_raw)
    assert mac_loaded["precise"].microsecond == 125000

    mac_cap = tmp_path / "mac-cap"
    mac_cap.mkdir()
    mac_cap_res = mac.capture_app_state("iPhone18", "com.example.demo", mac_cap)
    assert decode_plist_defaults(mac_cap_res.data["defaults"])["precise"] == when


def test_restore_fallback_preserves_backup_and_exchange_interrupt_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A. Non-exchange fallback: both publication AND rollback fail -> backup preserved & reported.
    dst_a = tmp_path / "container-a"
    (dst_a / "Documents").mkdir(parents=True)
    (dst_a / "Documents" / "orig.txt").write_text("precious", encoding="utf-8")
    src_a = tmp_path / "src-a"
    (src_a / "Documents").mkdir(parents=True)
    (src_a / "Documents" / "new.txt").write_text("incoming", encoding="utf-8")

    monkeypatch.setattr("simbox.fabric.protocol.try_atomic_dir_exchange", lambda a, b: False)
    real_replace = os.replace

    def _flaky_replace(src_p: Any, dst_p: Any) -> None:
        src_name = Path(src_p).name
        if src_name.startswith(".simstate-stage-"):
            raise OSError(errno.ENOSPC, "No space left during publish")
        if src_name.startswith(".simstate-bak-"):
            raise OSError(errno.EIO, "Rollback I/O failure")
        real_replace(src_p, dst_p)

    monkeypatch.setattr("simbox.fabric.protocol.os.replace", _flaky_replace)
    with pytest.raises(FabricError, match="preserved at:") as exc_info:
        restore_contained_regular_files(src_a, dst_a, replace_subdirs=True)

    bak_dirs = list(dst_a.glob(".simstate-bak-*"))
    assert len(bak_dirs) == 1
    assert str(bak_dirs[0]) in str(exc_info.value)
    assert (bak_dirs[0] / "orig.txt").read_text(encoding="utf-8") == "precious"

    # B. Interrupt right AFTER try_atomic_dir_exchange completes swaps original subtree back.
    monkeypatch.undo()
    dst_b = tmp_path / "container-b"
    (dst_b / "Documents").mkdir(parents=True)
    (dst_b / "Documents" / "orig.txt").write_text("must-survive", encoding="utf-8")
    src_b = tmp_path / "src-b"
    (src_b / "Documents").mkdir(parents=True)
    (src_b / "Documents" / "new.txt").write_text("aborted", encoding="utf-8")

    ex_calls = 0

    def _interrupt_right_after_exchange(a: Path, b: Path) -> bool:
        nonlocal ex_calls
        ex_calls += 1
        swap_tmp = a.parent / f".sim-swap-interrupt-{ex_calls}"
        os.rename(a, swap_tmp)
        os.rename(b, a)
        os.rename(swap_tmp, b)
        if ex_calls == 1:
            raise KeyboardInterrupt("interrupted right after simulated directory exchange")
        return True

    monkeypatch.setattr(
        "simbox.fabric.protocol.try_atomic_dir_exchange",
        _interrupt_right_after_exchange,
    )
    with pytest.raises(KeyboardInterrupt):
        restore_contained_regular_files(src_b, dst_b, replace_subdirs=True)

    assert ex_calls == 2
    assert (dst_b / "Documents" / "orig.txt").read_text(encoding="utf-8") == "must-survive"
    assert not (dst_b / "Documents" / "new.txt").exists()


def test_x86sim_symlink_parent_malformed_stage_strict_permissions_and_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_noreplace_ok(monkeypatch)
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    x86_data = tmp_path / "x86-data"
    dev_dir = x86_data / "devices" / "sim1"
    dev_dir.mkdir(parents=True)
    x86 = LinuxX86SimDriver(paths=paths, env_overrides={"X86SIM_DATA": str(x86_data)})

    # 1. Symlinked app-state parent rejected on both capture and restore.
    outside = tmp_path / "outside-app-state"
    outside.mkdir()
    (dev_dir / "app-state").symlink_to(outside)
    stage = tmp_path / "stage"
    stage.mkdir()
    with pytest.raises(FabricError, match="app-state parent"):
        x86.capture_app_state("sim1", "com.example.demo", stage)
    with pytest.raises(FabricError, match="app-state parent"):
        x86.restore_app_state("sim1", "com.example.demo", stage)

    # Restore real app-state directory with live container files.
    (dev_dir / "app-state").unlink()
    live_container = dev_dir / "app-state" / "com.example.demo"
    (live_container / "Documents").mkdir(parents=True)
    (live_container / "Documents" / "existing.txt").write_text("original", encoding="utf-8")
    (live_container / "Library" / "Preferences").mkdir(parents=True)
    (live_container / "Library" / "Preferences" / "com.example.demo.plist").write_bytes(
        plistlib.dumps(
            {"theme": "dark", "api_key": "sk-super-secret-value"}, fmt=plistlib.FMT_BINARY
        )
    )

    # 2. Malformed staging_dir/files (regular file and symlink) rejected BEFORE touching live data.
    bad_file_stage = tmp_path / "bad-file-stage"
    bad_file_stage.mkdir()
    (bad_file_stage / "files").write_text("not-a-dir", encoding="utf-8")
    with pytest.raises(FabricError, match="real directory"):
        x86.restore_app_state("sim1", "com.example.demo", bad_file_stage)
    assert (live_container / "Documents" / "existing.txt").read_text(encoding="utf-8") == "original"

    bad_sym_stage = tmp_path / "bad-sym-stage"
    bad_sym_stage.mkdir()
    (bad_sym_stage / "files").symlink_to(outside)
    with pytest.raises(FabricError, match="real directory"):
        x86.restore_app_state("sim1", "com.example.demo", bad_sym_stage)
    assert (live_container / "Documents" / "existing.txt").read_text(encoding="utf-8") == "original"

    # 3. strict_permissions=True fails BEFORE touching container files.
    incoming_stage = tmp_path / "incoming-stage"
    (incoming_stage / "files" / "Documents").mkdir(parents=True)
    (incoming_stage / "files" / "Documents" / "replacement.txt").write_text("new", encoding="utf-8")
    with pytest.raises(FabricError, match="could not apply TCC permissions"):
        x86.restore_app_state(
            "sim1",
            "com.example.demo",
            incoming_stage,
            permissions={"photos": "grant"},
            strict_permissions=True,
        )
    assert (live_container / "Documents" / "existing.txt").read_text(encoding="utf-8") == "original"
    assert not (live_container / "Documents" / "replacement.txt").exists()

    # 4. capture_device_state(..., redact=True) excludes raw prefs plist & redacts defaults.
    manifest = NodeCapabilityManifest(
        node_id=x86.node_id,
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        status=NodeStatus.READY,
        host_os="linux",
        host_arch="x86_64",
        cpu_cores=4,
        memory_gb=8.0,
        supported_platforms=("ios",),
        supported_steps=(StepKind.DEV_RUN,),
        labels=("local",),
    )
    cap_path = tmp_path / "redacted-capture.simstate"
    cap_res = capture_device_state(
        paths,
        device_name="sim1",
        bundle_id="com.example.demo",
        dest_path=cap_path,
        redact=True,
        executors={manifest.node_id: (manifest, x86)},
    )
    assert "files/Library/Preferences/com.example.demo.plist" not in cap_res.fixture.member_hashes
    assert cap_res.fixture.defaults["api_key"] == "[REDACTED]"
    assert b"sk-super-secret-value" not in gzip.decompress(cap_path.read_bytes())

    # 5. Direct create_simstate(..., files_dir=..., redact=True) redacts embedded prefs plist too.
    direct_path = tmp_path / "direct-redacted.simstate"
    create_simstate(
        direct_path,
        name="direct",
        bundle_id="com.example.demo",
        files_dir=live_container,
        redact=True,
    )
    direct_ext = tmp_path / "direct-ext"
    extract_simstate(direct_path, direct_ext)
    packed_plist = plistlib.loads(
        (direct_ext / "files" / "Library" / "Preferences" / "com.example.demo.plist").read_bytes()
    )
    assert packed_plist["api_key"] == "[REDACTED]"
    assert packed_plist["theme"] == "dark"
    assert b"sk-super-secret-value" not in gzip.decompress(direct_path.read_bytes())

    # Unparseable prefs plist under redact=True fails closed instead of leaking raw bytes.
    bad_plist_dir = tmp_path / "bad-plist-files"
    (bad_plist_dir / "Library" / "Preferences").mkdir(parents=True)
    (bad_plist_dir / "Library" / "Preferences" / "com.example.demo.plist").write_bytes(
        b"not-a-valid-plist-secret-token"
    )
    with pytest.raises(FabricError, match="Cannot redact unparseable preferences plist"):
        create_simstate(
            tmp_path / "bad-plist.simstate",
            name="bad-plist",
            bundle_id="com.example.demo",
            files_dir=bad_plist_dir,
            redact=True,
        )


def test_mac_native_a11y_slug_locale_rollback_and_partial_permission_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mac = MacNativeDriver()

    # 1. capture_accessibility_tree accepts valid display names with spaces via slug conversion.
    a11y = mac.capture_accessibility_tree("iPhone 18")
    assert a11y.ok is False
    assert a11y.data["supported"] is False
    assert a11y.device == "iPhone-18"

    # 2. configure_ui rolls back AppleLocale to prior value when AppleLanguages write fails.
    seen_cmds: list[list[str]] = []

    def _fail_languages(
        cmd: Sequence[str], *, timeout: float = 30.0, max_bytes: int = 1024
    ) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(list(cmd))
        if "read" in cmd and "AppleLocale" in cmd:
            return subprocess.CompletedProcess(list(cmd), 0, stdout="en_US\n", stderr="")
        if "AppleLanguages" in cmd:
            return subprocess.CompletedProcess(list(cmd), 1, stdout="", stderr="write failed")
        return subprocess.CompletedProcess(list(cmd), 0, stdout="", stderr="")

    monkeypatch.setattr(mac, "_require_binary", lambda name, hint="": "/usr/bin/xcrun")
    monkeypatch.setattr(mac, "_resolve_device_udid", lambda name: "UDID-MAC-1")
    monkeypatch.setattr(mac, "_run_tool", _fail_languages)
    with pytest.raises(FabricError, match="AppleLanguages failed"):
        mac.configure_ui("iPhone 18", locale="ja_JP")

    assert any(
        cmd[-3:] == ["AppleLocale", "-string", "en_US"] and "write" in cmd for cmd in seen_cmds
    )

    # Also deletes AppleLocale on rollback when no prior AppleLocale existed.
    seen_cmds.clear()

    def _fail_languages_no_prior(
        cmd: Sequence[str], *, timeout: float = 30.0, max_bytes: int = 1024
    ) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(list(cmd))
        if "read" in cmd and "AppleLocale" in cmd:
            return subprocess.CompletedProcess(list(cmd), 1, stdout="", stderr="does not exist")
        if "AppleLanguages" in cmd:
            raise FabricError("AppleLanguages timed out")
        return subprocess.CompletedProcess(list(cmd), 0, stdout="", stderr="")

    monkeypatch.setattr(mac, "_run_tool", _fail_languages_no_prior)
    with pytest.raises(FabricError, match="timed out"):
        mac.configure_ui("iPhone 18", locale="ja_JP")
    assert any(cmd[-3:] == ["delete", ".GlobalPreferences", "AppleLocale"] for cmd in seen_cmds)

    # 3. restore_app_state rejects malformed staging_dir/files before calling xcrun.
    bad_stage = tmp_path / "mac-bad-stage"
    bad_stage.mkdir()
    (bad_stage / "files").write_text("nope", encoding="utf-8")
    with pytest.raises(FabricError, match="real directory"):
        mac.restore_app_state("iPhone 18", "com.example.demo", bad_stage)

    # 4. restore_app_state catches permission timeouts/errors & preserves partial state.
    mac_container = tmp_path / "mac-cont"
    (mac_container / "Documents").mkdir(parents=True)
    good_stage = tmp_path / "mac-good-stage"
    (good_stage / "files" / "Documents").mkdir(parents=True)
    (good_stage / "files" / "Documents" / "a.txt").write_text("ok", encoding="utf-8")

    def _partial_privacy(
        cmd: Sequence[str], *, timeout: float = 30.0, max_bytes: int = 1024
    ) -> subprocess.CompletedProcess[str]:
        if "get_app_container" in cmd:
            return subprocess.CompletedProcess(list(cmd), 0, stdout=f"{mac_container}\n", stderr="")
        if "photos" in cmd:
            raise FabricError("simctl privacy photos timed out")
        return subprocess.CompletedProcess(list(cmd), 0, stdout="", stderr="")

    monkeypatch.setattr(mac, "_run_tool", _partial_privacy)
    res = mac.restore_app_state(
        "iPhone 18",
        "com.example.demo",
        good_stage,
        permissions={"camera": "grant", "photos": "grant"},
    )
    assert res.ok is False
    assert res.data["files"] == ["Documents/a.txt"]
    assert res.data["permissions_applied"] == {"camera": "grant"}
    assert "timed out" in res.data["permissions_failed"]["photos"]


def test_try_rename_noreplace_syscall_smoke(tmp_path: Path) -> None:
    """Host filesystem smoke test for ``try_rename_noreplace`` (skipped only if unsupported)."""
    d1 = tmp_path / "d1"
    d2 = tmp_path / "d2"
    d1.mkdir()
    res = try_rename_noreplace(d1, d2)
    if res is None:
        pytest.skip("Host filesystem does not support atomic no-replace rename")
    assert res is True
    assert d2.is_dir() and not d1.exists()
    d3 = tmp_path / "d3"
    d3.mkdir()
    assert try_rename_noreplace(d3, d2) is False
    assert d3.is_dir() and d2.is_dir()


def test_extract_simstate_overwrite_false_atomic_noreplace_outcomes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deterministic unit coverage for try_rename_noreplace returning True, False, and None."""
    bundle = tmp_path / "fixture.simstate"
    create_simstate(
        bundle,
        name="noreplace",
        bundle_id="com.example.demo",
        files_map={"Documents/x.txt": b"from-archive"},
    )

    real_rename = os.rename

    # 1. try_rename_noreplace -> True publishes atomically.
    dest_ok = tmp_path / "dest-ok"

    def _fake_noreplace_ok(src: Path, dst: Path) -> bool:
        real_rename(src, dst)
        return True

    monkeypatch.setattr("simbox.fabric.simstate.try_rename_noreplace", _fake_noreplace_ok)
    extracted = extract_simstate(bundle, dest_ok, overwrite=False)
    assert extracted.name == "noreplace"
    assert (dest_ok / "files" / "Documents" / "x.txt").read_bytes() == b"from-archive"

    # 2. try_rename_noreplace -> False refuses without clobbering concurrently created dest.
    dest_race = tmp_path / "dest-race"
    real_verify = __import__(
        "simbox.fabric.simstate", fromlist=["_stream_verify_simstate"]
    )._stream_verify_simstate

    def _verify_then_race(path: Path, *, stage_dir: Path | None = None) -> SimstateFixture:
        fix = real_verify(path, stage_dir=stage_dir)
        dest_race.mkdir(exist_ok=True)
        (dest_race / "concurrent.txt").write_text("keep-me", encoding="utf-8")
        return fix

    monkeypatch.setattr("simbox.fabric.simstate._stream_verify_simstate", _verify_then_race)
    monkeypatch.setattr("simbox.fabric.simstate.try_rename_noreplace", lambda s, d: False)
    with pytest.raises(FabricError, match="already exists"):
        extract_simstate(bundle, dest_race, overwrite=False)
    assert (dest_race / "concurrent.txt").read_text(encoding="utf-8") == "keep-me"
    assert not (dest_race / "files").exists()

    # 3. try_rename_noreplace -> None fails closed and NEVER calls os.rename.
    monkeypatch.setattr("simbox.fabric.simstate._stream_verify_simstate", real_verify)
    monkeypatch.setattr("simbox.fabric.simstate.try_rename_noreplace", lambda s, d: None)

    def _forbid_os_rename(src: Any, dst: Any) -> None:
        raise AssertionError(
            f"os.rename must not be called when noreplace is None ({src} -> {dst})"
        )

    monkeypatch.setattr("simbox.fabric.simstate.os.rename", _forbid_os_rename)
    dest_none = tmp_path / "dest-none"
    with pytest.raises(FabricError, match="Atomic no-replace rename is unsupported") as exc_info:
        extract_simstate(bundle, dest_none, overwrite=False)
    assert "--overwrite" in (exc_info.value.hint or "")
    assert not dest_none.exists()
    assert list(tmp_path.glob(".simstate-extract-*")) == []


def test_simstate_file_vs_directory_conflicts_and_shared_size_caps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Shared limits stay aligned between simstate.py and protocol.py.
    assert MAX_SIMSTATE_UNCOMPRESSED_BYTES == MAX_SIMSTATE_DATA_BYTES
    assert MAX_SIMSTATE_MEMBERS == MAX_SIMSTATE_FILES

    # 1. Pack rejects file-vs-directory conflicts in both orders.
    with pytest.raises(FabricError, match="path conflict"):
        create_simstate(
            tmp_path / "conflict1.simstate",
            name="c1",
            bundle_id="com.example.demo",
            files_map={
                "Documents/save": b"file",
                "Documents/save/slot.json": b"nested",
            },
        )
    with pytest.raises(FabricError, match="path conflict"):
        create_simstate(
            tmp_path / "conflict2.simstate",
            name="c2",
            bundle_id="com.example.demo",
            files_map={
                "Documents/save/slot.json": b"nested",
                "Documents/save": b"file",
            },
        )

    # Sibling paths with shared string prefix remain valid.
    ok_state = tmp_path / "siblings.simstate"
    create_simstate(
        ok_state,
        name="ok",
        bundle_id="com.example.demo",
        files_map={
            "Documents/save": b"file",
            "Documents/save2/slot.json": b"nested",
        },
    )
    assert len(load_simstate(ok_state).member_hashes) == 2

    # 2. Stream verifier rejects hand-crafted tar with file-vs-directory conflict in both orders.
    for idx, names in enumerate(
        [
            ("files/Documents/save", "files/Documents/save/slot.json"),
            ("files/Documents/save/slot.json", "files/Documents/save"),
        ]
    ):
        bad_tar = tmp_path / f"conflict-tar-{idx}.simstate"
        manifest = {
            "schema_version": 1,
            "state_id": f"state-conflict-{idx}",
            "name": "conflict",
            "bundle_id": "com.example.demo",
            "platform": "ios",
            "created_at": "2026-01-01T00:00:00Z",
            "simbox_version": "0.1.0",
            "redacted": True,
            "defaults": {},
            "permissions": {},
            "keychain_stubs": {},
            "member_hashes": {n: hashlib.sha256(b"x").hexdigest() for n in names},
            "notes": "",
        }
        manifest_bytes = json.dumps(manifest).encode("utf-8")
        with (
            gzip.GzipFile(bad_tar, "wb", mtime=0) as gz,
            tarfile.open(fileobj=gz, mode="w|", format=tarfile.PAX_FORMAT) as tf,
        ):
            for name, payload in [("state.json", manifest_bytes), *[(n, b"x") for n in names]]:
                info = tarfile.TarInfo(name=name)
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
        with pytest.raises(FabricError, match="path conflict"):
            load_simstate(bad_tar)

    # 3. Restore payload budget (files + generated plist) enforced consistently against data cap.
    monkeypatch.setattr("simbox.fabric.simstate.MAX_SIMSTATE_DATA_BYTES", 512)
    monkeypatch.setattr("simbox.fabric.simstate.MAX_SIMSTATE_UNCOMPRESSED_BYTES", 4096)
    with pytest.raises(FabricError, match="MAX_SIMSTATE_DATA_BYTES"):
        create_simstate(
            tmp_path / "over-cap.simstate",
            name="over",
            bundle_id="com.example.demo",
            files_map={"Documents/blob.bin": b"a" * 450},
            defaults={"k": "v" * 100},
            redact=False,
        )


def test_cli_state_diff_text_metadata_and_deep_defaults_json_recursion_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "simbox-home"))

    # 1. Text diff surfaces bundle_id, platform, and keychain stub count without leaking values.
    left = tmp_path / "left.simstate"
    right = tmp_path / "right.simstate"
    create_simstate(
        left,
        name="l",
        bundle_id="com.example.left",
        platform="ios",
        keychain_stubs={"oauth_secret": "ultra-secret-left"},
        redact=False,
    )
    create_simstate(
        right,
        name="r",
        bundle_id="com.example.right",
        platform="ipados",
        keychain_stubs={"oauth_secret": "ultra-secret-right"},
        redact=False,
    )
    assert cli_main(["state", "diff", str(left), str(right)]) == 0
    out = capsys.readouterr().out
    assert "bundle_id changed (com.example.left -> com.example.right)" in out
    assert "platform changed" in out
    assert "1 keychain stub change(s)" in out
    assert "ultra-secret-left" not in out
    assert "ultra-secret-right" not in out
    assert "oauth_secret" not in out

    # 2. Deeply nested --defaults-json triggering RecursionError emits structured JSON error.
    deep_json = tmp_path / "deep.json"
    depth = 1500
    deep_json.write_text('{"a":' * depth + "1" + "}" * depth, encoding="utf-8")
    rc = cli_main(
        [
            "state",
            "pack",
            str(tmp_path / "deep.simstate"),
            "--name",
            "deep",
            "--bundle-id",
            "com.example.demo",
            "--defaults-json",
            str(deep_json),
            "--json",
        ]
    )
    assert rc != 0
    captured = capsys.readouterr()
    err_payload = json.loads(captured.out or captured.err)
    assert err_payload["ok"] is False
    assert "nesting depth" in err_payload["error"]


def _build_raw_simstate_tar(
    dest: Path,
    *,
    bundle_id: str = "com.example.demo",
    defaults: Mapping[str, Any] | None = None,
    files: Mapping[str, bytes],
) -> None:
    manifest = {
        "schema_version": 1,
        "state_id": "state-crafted-01",
        "name": "crafted",
        "bundle_id": bundle_id,
        "platform": "ios",
        "created_at": "2026-01-01T00:00:00Z",
        "simbox_version": "0.1.0",
        "redacted": True,
        "defaults": dict(defaults or {}),
        "permissions": {},
        "keychain_stubs": {},
        "member_hashes": {k: hashlib.sha256(v).hexdigest() for k, v in files.items()},
        "notes": "",
    }
    manifest_bytes = json.dumps(manifest).encode("utf-8")
    with (
        gzip.GzipFile(dest, "wb", mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w|", format=tarfile.PAX_FORMAT) as tf,
    ):
        for member_name, payload in [("state.json", manifest_bytes), *files.items()]:
            info = tarfile.TarInfo(name=member_name)
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))


def test_simstate_case_insensitive_path_collisions_pack_and_verify(tmp_path: Path) -> None:
    # 1. File case-only collision rejected on pack and verify.
    with pytest.raises(FabricError, match="case-insensitive path collision"):
        create_simstate(
            tmp_path / "case-file.simstate",
            name="case-file",
            bundle_id="com.example.demo",
            files_map={
                "Documents/Settings.json": b"{}",
                "Documents/settings.json": b"{}",
            },
        )
    tar_file = tmp_path / "tar-case-file.simstate"
    _build_raw_simstate_tar(
        tar_file,
        files={
            "files/Documents/Settings.json": b"{}",
            "files/Documents/settings.json": b"{}",
        },
    )
    with pytest.raises(FabricError, match="case-insensitive path collision"):
        load_simstate(tar_file)

    # 2. Ancestor directory case-only collision rejected on pack and verify.
    with pytest.raises(FabricError, match="case-insensitive directory path collision"):
        create_simstate(
            tmp_path / "case-dir.simstate",
            name="case-dir",
            bundle_id="com.example.demo",
            files_map={
                "Documents/Sub/a.txt": b"1",
                "Documents/sub/b.txt": b"2",
            },
        )
    tar_dir = tmp_path / "tar-case-dir.simstate"
    _build_raw_simstate_tar(
        tar_dir,
        files={
            "files/Documents/Sub/a.txt": b"1",
            "files/Documents/sub/b.txt": b"2",
        },
    )
    with pytest.raises(FabricError, match="case-insensitive directory path collision"):
        load_simstate(tar_dir)

    # 3. File-vs-directory case-only conflicts rejected in BOTH orders on pack and verify.
    for idx, pairs in enumerate(
        [
            [("Documents/Save", b"f"), ("Documents/save/slot.json", b"n")],
            [("Documents/save/slot.json", b"n"), ("Documents/Save", b"f")],
        ]
    ):
        with pytest.raises(FabricError, match="file/directory path conflict"):
            create_simstate(
                tmp_path / f"case-fd-{idx}.simstate",
                name=f"case-fd-{idx}",
                bundle_id="com.example.demo",
                files_map=dict(pairs),
            )
        tar_fd = tmp_path / f"tar-case-fd-{idx}.simstate"
        _build_raw_simstate_tar(
            tar_fd,
            files={f"files/{k}": v for k, v in pairs},
        )
        with pytest.raises(FabricError, match="file/directory path conflict"):
            load_simstate(tar_fd)

    # 4. Exact-same ancestor spellings with non-colliding siblings remain valid & preserve case.
    ok_bundle = tmp_path / "preserve-case.simstate"
    fixture = create_simstate(
        ok_bundle,
        name="preserve-case",
        bundle_id="com.example.demo",
        files_map={
            "Documents/Sub/Alpha.txt": b"a",
            "Documents/Sub/Beta.txt": b"b",
        },
    )
    assert sorted(fixture.member_hashes.keys()) == [
        "files/Documents/Sub/Alpha.txt",
        "files/Documents/Sub/Beta.txt",
    ]
    assert load_simstate(ok_bundle) == fixture


def test_simstate_rejects_symlinked_intermediate_subdirs(tmp_path: Path) -> None:
    # 1. Symlinked Library pointing outside files_dir is rejected.
    outside = tmp_path / "outside-lib"
    (outside / "Preferences").mkdir(parents=True)
    (outside / "Preferences" / "secret.txt").write_text("leaked", encoding="utf-8")

    files_dir = tmp_path / "seed-sym"
    files_dir.mkdir()
    (files_dir / "Library").symlink_to(outside)

    with pytest.raises(FabricError, match="symlink"):
        create_simstate(
            tmp_path / "sym-lib.simstate",
            name="sym-lib",
            bundle_id="com.example.demo",
            files_dir=files_dir,
        )
    with pytest.raises(FabricError, match="symlink"):
        copy_contained_regular_files(files_dir, tmp_path / "copy-out")

    # 2. Symlinked Library pointing inside files_dir is ALSO rejected.
    internal_seed = tmp_path / "seed-internal-sym"
    (internal_seed / "Documents" / "Preferences").mkdir(parents=True)
    (internal_seed / "Documents" / "Preferences" / "x.txt").write_text("x", encoding="utf-8")
    (internal_seed / "Library").symlink_to(internal_seed / "Documents")
    with pytest.raises(FabricError, match="symlink"):
        create_simstate(
            tmp_path / "sym-internal.simstate",
            name="sym-internal",
            bundle_id="com.example.demo",
            files_dir=internal_seed,
        )

    # 3. Regular file at intermediate Library component is rejected.
    file_lib_seed = tmp_path / "seed-file-lib"
    file_lib_seed.mkdir()
    (file_lib_seed / "Library").write_text("not-a-dir", encoding="utf-8")
    with pytest.raises(FabricError, match="non-directory"):
        create_simstate(
            tmp_path / "file-lib.simstate",
            name="file-lib",
            bundle_id="com.example.demo",
            files_dir=file_lib_seed,
        )

    # 4. Ordinary real Library/Preferences directory continues to pack cleanly.
    ok_seed = tmp_path / "seed-ok"
    (ok_seed / "Library" / "Preferences").mkdir(parents=True)
    (ok_seed / "Library" / "Preferences" / "note.txt").write_text("ok", encoding="utf-8")
    ok_fix = create_simstate(
        tmp_path / "ok-lib.simstate",
        name="ok-lib",
        bundle_id="com.example.demo",
        files_dir=ok_seed,
    )
    assert "files/Library/Preferences/note.txt" in ok_fix.member_hashes


def test_case_insensitive_prefs_plist_capture_redaction_ambiguity_and_empty_dict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    x86_data = tmp_path / "x86-data"
    (x86_data / "devices" / "sim1").mkdir(parents=True)
    x86 = LinuxX86SimDriver(paths=paths, env_overrides={"X86SIM_DATA": str(x86_data)})
    x86_manifest = NodeCapabilityManifest(
        node_id=x86.node_id,
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        status=NodeStatus.READY,
        host_os="linux",
        host_arch="x86_64",
        cpu_cores=4,
        memory_gb=8.0,
        supported_platforms=("ios",),
        supported_steps=(StepKind.DEV_RUN,),
        labels=("local",),
    )

    # 1. Mixed-case plist in x86sim container is captured, excluded from files/, and redacted.
    x86_container = x86_data / "devices" / "sim1" / "app-state" / "com.example.demo"
    (x86_container / "Documents").mkdir(parents=True)
    (x86_container / "Documents" / "d.txt").write_text("ok", encoding="utf-8")
    (x86_container / "Library" / "Preferences").mkdir(parents=True)
    (x86_container / "Library" / "Preferences" / "Com.Example.Demo.plist").write_bytes(
        plistlib.dumps(
            {"theme": "dark", "api_key": "sk-mixed-case-secret"}, fmt=plistlib.FMT_BINARY
        )
    )
    cap_state = tmp_path / "mixed-case-cap.simstate"
    cap_res = capture_device_state(
        paths,
        device_name="sim1",
        bundle_id="com.example.demo",
        dest_path=cap_state,
        redact=True,
        executors={x86_manifest.node_id: (x86_manifest, x86)},
    )
    assert cap_res.fixture.defaults == {"theme": "dark", "api_key": "[REDACTED]"}
    assert "files/Library/Preferences/Com.Example.Demo.plist" not in cap_res.fixture.member_hashes
    assert b"sk-mixed-case-secret" not in gzip.decompress(cap_state.read_bytes())

    # 2. Ambiguous case-colliding plists fail closed in BOTH x86sim and MacNativeDriver
    #    (use a scoped os.scandir double so this runs identically on case-insensitive APFS).
    prefs_dir_resolved = (x86_container / "Library" / "Preferences").resolve(strict=True)
    real_scandir = os.scandir

    class _FakeDirEntry:
        def __init__(self, parent: Path, name: str) -> None:
            self.name = name
            self.path = str(parent / name)

    class _FakeScandirCtx:
        def __init__(self, entries: list[_FakeDirEntry]) -> None:
            self._entries = entries

        def __enter__(self) -> list[_FakeDirEntry]:
            return self._entries

        def __exit__(self, *_exc: object) -> None:
            return None

    def _ambiguous_scandir(path: Any = ".") -> Any:
        try:
            resolved = Path(os.fspath(path)).resolve(strict=False)
        except (TypeError, OSError):
            return real_scandir(path)
        if resolved == prefs_dir_resolved:
            return _FakeScandirCtx(
                [
                    _FakeDirEntry(prefs_dir_resolved, "com.example.demo.plist"),
                    _FakeDirEntry(prefs_dir_resolved, "Com.Example.Demo.plist"),
                ]
            )
        return real_scandir(path)

    amb_stage = tmp_path / "amb-stage"
    amb_stage.mkdir()

    mac = MacNativeDriver()
    monkeypatch.setattr(mac, "_require_binary", lambda name, hint="": "/usr/bin/xcrun")
    monkeypatch.setattr(mac, "_resolve_device_udid", lambda name: "UDID-CASE")
    monkeypatch.setattr(
        mac,
        "_run_tool",
        lambda cmd, *, timeout=30.0, max_bytes=1024: subprocess.CompletedProcess(
            list(cmd), 0, stdout=f"{x86_container}\n", stderr=""
        ),
    )

    with monkeypatch.context() as amb_mp:
        amb_mp.setattr("simbox.fabric.protocol.os.scandir", _ambiguous_scandir)
        with pytest.raises(FabricError, match="Ambiguous preferences plist"):
            x86.capture_app_state("sim1", "com.example.demo", amb_stage)
        with pytest.raises(FabricError, match="Ambiguous preferences plist"):
            mac.capture_app_state("iPhone 18", "com.example.demo", amb_stage)

    # Without the ambiguity double, MacNativeDriver captures the mixed-case plist cleanly.
    mac_stage = tmp_path / "mac-mixed-stage"
    mac_stage.mkdir()
    mac_cap = mac.capture_app_state("iPhone 18", "com.example.demo", mac_stage)
    assert mac_cap.data["defaults"] == {"theme": "dark", "api_key": "sk-mixed-case-secret"}
    assert "Library/Preferences/Com.Example.Demo.plist" not in mac_cap.data["files"]

    # 3. Direct create_simstate(..., redact=True) redacts mixed-case preferences plist in files_dir.
    direct_out = tmp_path / "direct-mixed.simstate"
    create_simstate(
        direct_out,
        name="direct-mixed",
        bundle_id="com.example.demo",
        files_dir=x86_container,
        redact=True,
    )
    assert b"sk-mixed-case-secret" not in gzip.decompress(direct_out.read_bytes())
    direct_ext = tmp_path / "direct-mixed-ext"
    with monkeypatch.context() as ext_mp:
        _stub_noreplace_ok(ext_mp)
        extract_simstate(direct_out, direct_ext)
    redacted_plist = plistlib.loads(
        (direct_ext / "files" / "Library" / "Preferences" / "Com.Example.Demo.plist").read_bytes()
    )
    assert redacted_plist == {"theme": "dark", "api_key": "[REDACTED]"}

    # Unparseable mixed-case plist under redact=True fails closed.
    bad_dir = tmp_path / "bad-mixed"
    (bad_dir / "Library" / "Preferences").mkdir(parents=True)
    (bad_dir / "Library" / "Preferences" / "Com.Example.Demo.plist").write_bytes(b"corrupt")
    with pytest.raises(FabricError, match="Cannot redact unparseable preferences plist"):
        create_simstate(
            tmp_path / "bad-mixed.simstate",
            name="bad-mixed",
            bundle_id="com.example.demo",
            files_dir=bad_dir,
            redact=True,
        )

    # Non-dict mixed-case plist under redact=True fails closed.
    list_dir = tmp_path / "list-mixed"
    (list_dir / "Library" / "Preferences").mkdir(parents=True)
    (list_dir / "Library" / "Preferences" / "Com.Example.Demo.plist").write_bytes(
        plistlib.dumps(["not", "a", "dict"])
    )
    with pytest.raises(FabricError, match="Cannot redact non-dictionary preferences plist"):
        create_simstate(
            tmp_path / "list-mixed.simstate",
            name="list-mixed",
            bundle_id="com.example.demo",
            files_dir=list_dir,
            redact=True,
        )

    # 4. Observed empty {} preferences plist is preserved (distinct from absent plist).
    (x86_container / "Library" / "Preferences" / "Com.Example.Demo.plist").unlink()
    empty_plist = x86_container / "Library" / "Preferences" / "com.example.demo.plist"
    empty_plist.write_bytes(plistlib.dumps({}, fmt=plistlib.FMT_BINARY))

    empty_stage_mac = tmp_path / "mac-empty-stage"
    empty_stage_mac.mkdir()
    mac_empty = mac.capture_app_state("iPhone 18", "com.example.demo", empty_stage_mac)
    assert mac_empty.data["defaults"] == {}
    assert "Library/Preferences/com.example.demo.plist" in mac_empty.data["files"]

    empty_state_path = tmp_path / "empty-plist.simstate"
    empty_cap = capture_device_state(
        paths,
        device_name="sim1",
        bundle_id="com.example.demo",
        dest_path=empty_state_path,
        redact=True,
        executors={x86_manifest.node_id: (x86_manifest, x86)},
    )
    assert empty_cap.fixture.defaults == {}
    assert "files/Library/Preferences/com.example.demo.plist" in empty_cap.fixture.member_hashes

    # Absent plist produces NO preferences plist member.
    empty_plist.unlink()
    absent_state_path = tmp_path / "absent-plist.simstate"
    absent_cap = capture_device_state(
        paths,
        device_name="sim1",
        bundle_id="com.example.demo",
        dest_path=absent_state_path,
        redact=True,
        executors={x86_manifest.node_id: (x86_manifest, x86)},
    )
    assert absent_cap.fixture.defaults == {}
    assert (
        "files/Library/Preferences/com.example.demo.plist" not in absent_cap.fixture.member_hashes
    )

    # Restoring empty-plist fixture recreates empty {}; restoring absent fixture leaves no plist.
    restore_device_state(
        paths,
        state_path=empty_state_path,
        device_name="sim1",
        executors={x86_manifest.node_id: (x86_manifest, x86)},
    )
    assert empty_plist.is_file()
    assert plistlib.loads(empty_plist.read_bytes()) == {}

    restore_device_state(
        paths,
        state_path=absent_state_path,
        device_name="sim1",
        executors={x86_manifest.node_id: (x86_manifest, x86)},
    )
    assert not empty_plist.exists()


def test_generated_prefs_plist_path_validated_against_file_tree(tmp_path: Path) -> None:
    # 1. Conflicting directory entries for generated prefs plist fail at pack & verify.
    for idx, conflicting_path in enumerate(
        [
            "Library/Preferences/com.example.demo.plist/child.txt",
            "Library/Preferences/Com.Example.Demo.plist/child.txt",
        ]
    ):
        with pytest.raises(FabricError, match="file/directory path conflict"):
            create_simstate(
                tmp_path / f"gen-conflict-{idx}.simstate",
                name=f"gen-conflict-{idx}",
                bundle_id="com.example.demo",
                files_map={conflicting_path: b"nested"},
                defaults={"theme": "dark"},
            )
        bad_tar = tmp_path / f"tar-gen-conflict-{idx}.simstate"
        _build_raw_simstate_tar(
            bad_tar,
            bundle_id="com.example.demo",
            defaults={"theme": "dark"},
            files={f"files/{conflicting_path}": b"nested"},
        )
        with pytest.raises(FabricError, match="file/directory path conflict"):
            load_simstate(bad_tar)

    # 2. Existing regular file at exact or case-equivalent prefs plist path remains allowed.
    for idx, regular_path in enumerate(
        [
            "Library/Preferences/com.example.demo.plist",
            "Library/Preferences/Com.Example.Demo.plist",
        ]
    ):
        ok_path = tmp_path / f"gen-regular-{idx}.simstate"
        fix = create_simstate(
            ok_path,
            name=f"gen-regular-{idx}",
            bundle_id="com.example.demo",
            files_map={regular_path: plistlib.dumps({"old": 1})},
            defaults={"theme": "dark"},
        )
        assert load_simstate(ok_path) == fix


def test_restore_device_state_preserves_partial_permission_failure_details(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    state_file = tmp_path / "partial.simstate"
    create_simstate(
        state_file,
        name="partial",
        bundle_id="com.example.demo",
        files_map={"Documents/a.txt": b"hello"},
        defaults={"flag": True},
        permissions={"camera": "grant", "photos": "grant"},
    )

    mac = MacNativeDriver()
    mac_container = tmp_path / "mac-cont-partial"
    (mac_container / "Documents").mkdir(parents=True)

    def _partial_run(
        cmd: Sequence[str], *, timeout: float = 30.0, max_bytes: int = 1024
    ) -> subprocess.CompletedProcess[str]:
        if "get_app_container" in cmd:
            return subprocess.CompletedProcess(list(cmd), 0, stdout=f"{mac_container}\n", stderr="")
        if "photos" in cmd:
            raise FabricError("simctl privacy photos timed out")
        return subprocess.CompletedProcess(list(cmd), 0, stdout="", stderr="")

    monkeypatch.setattr(mac, "_require_binary", lambda name, hint="": "/usr/bin/xcrun")
    monkeypatch.setattr(mac, "_resolve_device_udid", lambda name: "UDID-PARTIAL")
    monkeypatch.setattr(mac, "_run_tool", _partial_run)

    mac_manifest = NodeCapabilityManifest(
        node_id=mac.node_id,
        backend=BackendKind.MAC_NATIVE,
        provenance=mac.provenance,
        status=NodeStatus.READY,
        host_os="darwin",
        host_arch="arm64",
        cpu_cores=8,
        memory_gb=16.0,
        supported_platforms=("ios",),
        supported_steps=(StepKind.DEV_RUN,),
        labels=("local",),
    )

    with pytest.raises(FabricError) as exc_info:
        restore_device_state(
            paths,
            state_path=state_file,
            device_name="iPhone-18",
            executors={mac_manifest.node_id: (mac_manifest, mac)},
        )
    err_msg = exc_info.value.message
    err_hint = exc_info.value.hint or ""
    assert "2 container file(s) restored" in err_msg
    assert "defaults written" in err_msg
    assert "camera=grant" in err_msg
    assert "photos" in err_msg
    assert "timed out" in err_msg
    assert "privacy" in err_hint.lower()
    assert "app is installed" not in err_hint.lower()
    assert (mac_container / "Documents" / "a.txt").read_bytes() == b"hello"
    assert plistlib.loads(
        (mac_container / "Library" / "Preferences" / "com.example.demo.plist").read_bytes()
    ) == {"flag": True}

    # Alternate structured result keys (restored_file_count / files_restored) also surface clearly.
    class _PartialCustomDriver(_FakeStateDriver):
        def restore_app_state(
            self,
            name: str,
            bundle_id: str,
            files_root: Path,
            *,
            defaults: Mapping[str, Any] | None = None,
            permissions: Mapping[str, str] | None = None,
            strict_permissions: bool = False,
            timeout: float = 60.0,
        ) -> DriverActionResult:
            return DriverActionResult(
                ok=False,
                action="restore_app_state",
                node_id=self.node_id,
                backend=self.backend,
                device=name,
                detail="partial failure",
                data={
                    "restored_file_count": 3,
                    "permissions_applied": {"camera": "grant"},
                    "permissions_failed": {"photos": "exit 1: denied"},
                },
            )

    partial_drv = _PartialCustomDriver()
    partial_manifest = partial_drv.probe_capabilities()
    with pytest.raises(FabricError) as custom_exc:
        restore_device_state(
            paths,
            state_path=state_file,
            device_name="sim1",
            executors={partial_manifest.node_id: (partial_manifest, partial_drv)},
        )
    assert "3 container file(s) restored" in custom_exc.value.message
    assert "camera=grant" in custom_exc.value.message
    assert "photos (exit 1: denied)" in custom_exc.value.message
    assert "app is installed" not in (custom_exc.value.hint or "").lower()

    # Non-partial failure (no permissions_failed) retains the generic install hint.
    class _FailingStateDriver(_FakeStateDriver):
        def restore_app_state(
            self,
            name: str,
            bundle_id: str,
            files_root: Path,
            *,
            defaults: Mapping[str, Any] | None = None,
            permissions: Mapping[str, str] | None = None,
            strict_permissions: bool = False,
            timeout: float = 60.0,
        ) -> DriverActionResult:
            return DriverActionResult(
                ok=False,
                action="restore_app_state",
                node_id=self.node_id,
                backend=self.backend,
                device=name,
                detail="container missing",
            )

    fail_drv = _FailingStateDriver()
    fail_manifest = fail_drv.probe_capabilities()
    with pytest.raises(FabricError) as generic_exc:
        restore_device_state(
            paths,
            state_path=state_file,
            device_name="sim1",
            executors={fail_manifest.node_id: (fail_manifest, fail_drv)},
        )
    assert "app is installed" in (generic_exc.value.hint or "")


def test_mac_native_locale_unknown_read_fail_closed_and_failed_rollback_reporting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mac = MacNativeDriver()
    monkeypatch.setattr(mac, "_require_binary", lambda name, hint="": "/usr/bin/xcrun")
    monkeypatch.setattr(mac, "_resolve_device_udid", lambda name: "UDID-LOC")

    # 1. Nonzero defaults read WITHOUT "does not exist" fails closed BEFORE writing AppleLocale.
    seen_cmds: list[list[str]] = []

    def _unknown_read_exit(
        cmd: Sequence[str], *, timeout: float = 30.0, max_bytes: int = 1024
    ) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(list(cmd))
        return subprocess.CompletedProcess(list(cmd), 1, stdout="", stderr="device is shutdown")

    monkeypatch.setattr(mac, "_run_tool", _unknown_read_exit)
    with pytest.raises(FabricError, match="Failed to read prior AppleLocale"):
        mac.configure_ui("iPhone 18", locale="ja_JP")
    assert len(seen_cmds) == 1
    assert not any("write" in cmd for cmd in seen_cmds)

    # 2. Tool exception during defaults read also fails closed BEFORE writing AppleLocale.
    seen_cmds.clear()

    def _unknown_read_exc(
        cmd: Sequence[str], *, timeout: float = 30.0, max_bytes: int = 1024
    ) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(list(cmd))
        raise FabricError("defaults read timed out")

    monkeypatch.setattr(mac, "_run_tool", _unknown_read_exc)
    with pytest.raises(FabricError, match="Failed to read prior AppleLocale"):
        mac.configure_ui("iPhone 18", locale="ja_JP")
    assert len(seen_cmds) == 1

    # 3. AppleLanguages nonzero exit + AppleLocale rollback nonzero exit reports BOTH errors.
    def _lang_and_rollback_nonzero(
        cmd: Sequence[str], *, timeout: float = 30.0, max_bytes: int = 1024
    ) -> subprocess.CompletedProcess[str]:
        if "read" in cmd and "AppleLocale" in cmd:
            return subprocess.CompletedProcess(list(cmd), 0, stdout="en_US\n", stderr="")
        if "write" in cmd and "AppleLocale" in cmd and "en_US" in cmd:
            return subprocess.CompletedProcess(list(cmd), 2, stdout="", stderr="rollback disk full")
        if "AppleLanguages" in cmd:
            return subprocess.CompletedProcess(list(cmd), 1, stdout="", stderr="lang write failed")
        return subprocess.CompletedProcess(list(cmd), 0, stdout="", stderr="")

    monkeypatch.setattr(mac, "_run_tool", _lang_and_rollback_nonzero)
    with pytest.raises(FabricError) as rb_exc1:
        mac.configure_ui("iPhone 18", locale="ja_JP")
    assert "AppleLanguages failed" in rb_exc1.value.message
    assert "lang write failed" in rb_exc1.value.message
    assert "rollback also failed" in rb_exc1.value.message
    assert "exit 2" in rb_exc1.value.message
    assert "rollback disk full" in rb_exc1.value.message

    # 4. AppleLanguages exception + AppleLocale delete rollback exception reports BOTH errors.
    def _lang_and_rollback_exc(
        cmd: Sequence[str], *, timeout: float = 30.0, max_bytes: int = 1024
    ) -> subprocess.CompletedProcess[str]:
        if "read" in cmd and "AppleLocale" in cmd:
            return subprocess.CompletedProcess(list(cmd), 1, stdout="", stderr="does not exist")
        if "delete" in cmd and "AppleLocale" in cmd:
            raise FabricError("delete rollback timed out")
        if "AppleLanguages" in cmd:
            raise FabricError("AppleLanguages RPC aborted")
        return subprocess.CompletedProcess(list(cmd), 0, stdout="", stderr="")

    monkeypatch.setattr(mac, "_run_tool", _lang_and_rollback_exc)
    with pytest.raises(FabricError) as rb_exc2:
        mac.configure_ui("iPhone 18", locale="ja_JP")
    assert "AppleLanguages RPC aborted" in rb_exc2.value.message
    assert "rollback also failed" in rb_exc2.value.message
    assert "delete rollback timed out" in rb_exc2.value.message


def test_cli_state_pack_defaults_json_raw_default_and_encoded_opt_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "simbox-home"))
    marker_payload = {"__simbox_plist_type__": "data", "base64": "YWJj"}
    defs_file = tmp_path / "defs.json"
    defs_file.write_text(json.dumps({"entry": marker_payload}), encoding="utf-8")

    # 1. Default (--defaults-json without --encoded-defaults) treats payload as raw UserDefaults.
    raw_out = tmp_path / "raw.simstate"
    assert (
        cli_main(
            [
                "state",
                "pack",
                str(raw_out),
                "--name",
                "raw-defs",
                "--bundle-id",
                "com.example.demo",
                "--defaults-json",
                str(defs_file),
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()
    raw_fix = load_simstate(raw_out)
    assert raw_fix.defaults["entry"]["__simbox_plist_type__"] == "dict"
    raw_decoded = decode_plist_defaults(raw_fix.defaults)
    assert isinstance(raw_decoded["entry"], dict)
    assert raw_decoded["entry"] == marker_payload

    # 2. Opt-in --encoded-defaults interprets marker JSON as encoded plist data.
    enc_out = tmp_path / "enc.simstate"
    assert (
        cli_main(
            [
                "state",
                "pack",
                str(enc_out),
                "--name",
                "enc-defs",
                "--bundle-id",
                "com.example.demo",
                "--defaults-json",
                str(defs_file),
                "--encoded-defaults",
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()
    enc_fix = load_simstate(enc_out)
    assert enc_fix.defaults["entry"] == marker_payload
    enc_decoded = decode_plist_defaults(enc_fix.defaults)
    assert isinstance(enc_decoded["entry"], bytes)
    assert enc_decoded["entry"] == b"abc"


def test_x86sim_configure_ui_posture_default_unsupported_and_omitted_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    x86 = LinuxX86SimDriver(paths=paths)
    fold_calls: list[tuple[str, str]] = []

    class _FakeClient:
        def fold(self, name: str, *, posture: str, timeout: float = 30.0) -> None:
            fold_calls.append((name, posture))

    monkeypatch.setattr(x86, "_get_client", lambda: _FakeClient())

    # 1. Explicitly requesting posture="default" reports unsupported without claiming applied.
    res_default = x86.configure_ui("duo", posture="default")
    assert res_default.ok is True
    assert "posture" not in res_default.data["applied"]
    assert "posture" in res_default.data["unsupported_axes"]
    assert "default" in res_default.data["unsupported_axes"]["posture"]
    assert fold_calls == []

    # 2. Omitting posture (posture=None) remains a no-op.
    res_none = x86.configure_ui("duo")
    assert res_none.ok is True
    assert res_none.data["applied"] == {}
    assert res_none.data["unsupported_axes"] == {}
    assert fold_calls == []

    # 3. Supported explicit foldable postures still delegate to client.fold().
    res_folded = x86.configure_ui("duo", posture="folded")
    assert res_folded.ok is True
    assert res_folded.data["applied"] == {"posture": "folded"}
    assert res_folded.data["unsupported_axes"] == {}
    assert fold_calls == [("duo", "folded")]


def test_mac_native_locale_truncated_read_rejected_before_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mac = MacNativeDriver()
    monkeypatch.setattr(mac, "_require_binary", lambda name, hint="": "/usr/bin/xcrun")
    monkeypatch.setattr(mac, "_resolve_device_udid", lambda name: "UDID-TRUNC")

    # 1. Prefix-truncated defaults read output fails closed BEFORE writing AppleLocale.
    seen_cmds: list[list[str]] = []

    def _prefix_truncated_read(
        cmd: Sequence[str], *, timeout: float = 30.0, max_bytes: int = 1024
    ) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(list(cmd))
        return subprocess.CompletedProcess(
            list(cmd), 0, stdout="[output truncated]\nen_US\n", stderr=""
        )

    monkeypatch.setattr(mac, "_run_tool", _prefix_truncated_read)
    with pytest.raises(FabricError, match="truncated"):
        mac.configure_ui("iPhone 18", locale="ja_JP")
    assert len(seen_cmds) == 1
    assert not any("write" in cmd for cmd in seen_cmds)

    # 2. Attribute-flagged stdout_truncated=True also fails closed BEFORE writing AppleLocale.
    seen_cmds.clear()

    class _TruncatedProc(subprocess.CompletedProcess[str]):
        stdout_truncated = True

    def _flag_truncated_read(
        cmd: Sequence[str], *, timeout: float = 30.0, max_bytes: int = 1024
    ) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(list(cmd))
        return _TruncatedProc(list(cmd), 0, stdout="en_US\n", stderr="")

    monkeypatch.setattr(mac, "_run_tool", _flag_truncated_read)
    with pytest.raises(FabricError, match="truncated"):
        mac.configure_ui("iPhone 18", locale="ja_JP")
    assert len(seen_cmds) == 1
    assert not any("write" in cmd for cmd in seen_cmds)

    # 3. Complete read and confirmed-absent read both continue succeeding.
    for read_proc in (
        subprocess.CompletedProcess(["xcrun"], 0, stdout="en_US\n", stderr=""),
        subprocess.CompletedProcess(
            ["xcrun"], 1, stdout="", stderr="The domain/default pair does not exist"
        ),
    ):
        seen_cmds.clear()

        def _ok_run(
            cmd: Sequence[str],
            *,
            timeout: float = 30.0,
            max_bytes: int = 1024,
            _rp: subprocess.CompletedProcess[str] = read_proc,
        ) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(cmd))
            if "read" in cmd and "AppleLocale" in cmd:
                return _rp
            return subprocess.CompletedProcess(list(cmd), 0, stdout="", stderr="")

        monkeypatch.setattr(mac, "_run_tool", _ok_run)
        ok_res = mac.configure_ui("iPhone 18", locale="ja_JP")
        assert ok_res.ok is True
        assert ok_res.data["applied"]["locale"] == "ja_JP"
        assert any("write" in cmd and "AppleLocale" in cmd for cmd in seen_cmds)
        assert any("write" in cmd and "AppleLanguages" in cmd for cmd in seen_cmds)


def test_deeply_nested_plist_recursion_error_translated_to_fabric_error(tmp_path: Path) -> None:
    deep_bytes = _deep_bplist_bytes(min(sys.getrecursionlimit() + 100, 65000))
    container = tmp_path / "deep-container"
    prefs = container / "Library" / "Preferences"
    prefs.mkdir(parents=True)
    (prefs / "com.example.demo.plist").write_bytes(deep_bytes)

    # 1. capture_app_preferences_defaults translates RecursionError to FabricError.
    with pytest.raises(
        FabricError, match="Preferences plist exceeds maximum nesting depth"
    ) as cap_exc:
        capture_app_preferences_defaults(container, "com.example.demo")
    assert cap_exc.value.hint

    # 2. create_simstate(..., redact=True) translates RecursionError to FabricError.
    with pytest.raises(
        FabricError, match="Preferences plist exceeds maximum nesting depth"
    ) as pack_exc:
        create_simstate(
            tmp_path / "deep.simstate",
            name="deep",
            bundle_id="com.example.demo",
            files_dir=container,
            redact=True,
        )
    assert pack_exc.value.hint

    # 3. Parseable-but-deep plists (> max_depth=32) still hit encode_plist_defaults depth guard.
    nested: dict[str, Any] = {"leaf": "v"}
    for _ in range(40):
        nested = {"nested": nested}
    (prefs / "com.example.demo.plist").write_bytes(plistlib.dumps(nested, fmt=plistlib.FMT_BINARY))
    with pytest.raises(FabricError, match="exceeds maximum nesting depth"):
        capture_app_preferences_defaults(container, "com.example.demo")
    with pytest.raises(FabricError, match="exceeds maximum nesting depth"):
        create_simstate(
            tmp_path / "deep40.simstate",
            name="deep40",
            bundle_id="com.example.demo",
            files_dir=container,
            redact=True,
        )


def test_create_simstate_publishes_owner_only_0600_archive(tmp_path: Path) -> None:
    bundle = tmp_path / "private.simstate"
    create_simstate(
        bundle,
        name="private-demo",
        bundle_id="com.example.demo",
        defaults={"token": "raw-secret"},
        redact=False,
    )
    assert stat.S_IMODE(bundle.stat().st_mode) == 0o600


def test_restore_contained_regular_files_merge_respects_volume_case_sensitivity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Case-sensitive merge mode (controlled): preserves Save.json alongside save.json while
    #    still replacing case-variant Library/Preferences plists from extra_writes.
    monkeypatch.setattr("simbox.fabric.protocol._dir_is_case_insensitive", lambda _d: False)
    cs_dst = tmp_path / "cs-dst"
    (cs_dst / "Documents").mkdir(parents=True)
    (cs_dst / "Documents" / "Save.json").write_bytes(b"upper-existing")
    (cs_dst / "Documents" / "keep.txt").write_bytes(b"stay")
    (cs_dst / "Library" / "Preferences").mkdir(parents=True)
    (cs_dst / "Library" / "Preferences" / "Com.Example.Demo.plist").write_bytes(
        plistlib.dumps({"old": 1}, fmt=plistlib.FMT_BINARY)
    )
    (cs_dst / "Library" / "Preferences" / "other.plist").write_bytes(
        plistlib.dumps({"keep": True}, fmt=plistlib.FMT_BINARY)
    )

    cs_src = tmp_path / "cs-src"
    (cs_src / "Documents").mkdir(parents=True)
    (cs_src / "Documents" / "save.json").write_bytes(b"lower-new")

    # On a host case-insensitive volume, Save.json and save.json cannot coexist in one real dir,
    # so capture what files were written into the staging tree during cs merge via copy tracking.
    written_stage_relpaths: dict[str, set[str]] = {}
    real_atomic_write = __import__(
        "simbox.fabric.protocol", fromlist=["atomic_write_bytes"]
    ).atomic_write_bytes

    def _track_write(path: Path, content: bytes, *, mode: int | None = None) -> None:
        for parent in path.parents:
            if parent.name.startswith(".simstate-stage-"):
                rel = path.relative_to(parent).as_posix()
                written_stage_relpaths.setdefault(parent.parent.name, set()).add(rel)
                break
        real_atomic_write(path, content, mode=mode)

    monkeypatch.setattr("simbox.fabric.protocol.atomic_write_bytes", _track_write)
    new_prefs = plistlib.dumps({"fresh": True}, fmt=plistlib.FMT_BINARY)
    restore_contained_regular_files(
        cs_src,
        cs_dst,
        extra_writes={"Library/Preferences/com.example.demo.plist": new_prefs},
        replace_subdirs=False,
    )
    # In case-sensitive mode, BOTH existing Save.json and incoming save.json are staged,
    # while case-variant Com.Example.Demo.plist is replaced by com.example.demo.plist.
    assert {"Save.json", "keep.txt", "save.json"} == written_stage_relpaths["cs-dst"]
    assert {"com.example.demo.plist", "other.plist"} == written_stage_relpaths["Library"]
    assert plistlib.loads(
        (cs_dst / "Library" / "Preferences" / "com.example.demo.plist").read_bytes()
    ) == {"fresh": True}
    assert plistlib.loads((cs_dst / "Library" / "Preferences" / "other.plist").read_bytes()) == {
        "keep": True
    }

    # 2. Case-insensitive merge mode (controlled): skips case-colliding Save.json cleanly.
    written_stage_relpaths.clear()
    ci_dst = tmp_path / "ci-dst"
    (ci_dst / "Documents").mkdir(parents=True)
    (ci_dst / "Documents" / "Save.json").write_bytes(b"upper-existing")
    (ci_dst / "Documents" / "keep.txt").write_bytes(b"stay")

    ci_src = tmp_path / "ci-src"
    (ci_src / "Documents").mkdir(parents=True)
    (ci_src / "Documents" / "save.json").write_bytes(b"lower-new")

    monkeypatch.setattr("simbox.fabric.protocol._dir_is_case_insensitive", lambda _d: True)
    restore_contained_regular_files(ci_src, ci_dst, replace_subdirs=False)
    assert {"keep.txt", "save.json"} == written_stage_relpaths["ci-dst"]
    assert (ci_dst / "Documents" / "save.json").read_bytes() == b"lower-new"
    assert (ci_dst / "Documents" / "keep.txt").read_bytes() == b"stay"

    # 3. Mismatched case-lookup semantics between target_sub and sibling stage_dir fails closed
    #    BEFORE publishing so target_sub is untouched!
    mm_dst = tmp_path / "mm-dst"
    (mm_dst / "Documents").mkdir(parents=True)
    (mm_dst / "Documents" / "Save.json").write_bytes(b"untouched")
    mm_src = tmp_path / "mm-src"
    (mm_src / "Documents").mkdir(parents=True)
    (mm_src / "Documents" / "save.json").write_bytes(b"incoming")

    monkeypatch.setattr(
        "simbox.fabric.protocol._dir_is_case_insensitive",
        lambda d: d.name == "Documents",
    )
    with pytest.raises(FabricError, match="target directory case-lookup semantics"):
        restore_contained_regular_files(mm_src, mm_dst, replace_subdirs=False)
    assert (mm_dst / "Documents" / "Save.json").read_bytes() == b"untouched"
    assert [p.name for p in (mm_dst / "Documents").iterdir()] == ["Save.json"]

    # 4. Nested directory with differing case-lookup semantics also fails closed BEFORE publishing
    nested_dst = tmp_path / "nested-dst"
    (nested_dst / "Documents" / "Saves").mkdir(parents=True)
    (nested_dst / "Documents" / "Saves" / "Save.json").write_bytes(b"nested-untouched")
    nested_src = tmp_path / "nested-src"
    (nested_src / "Documents" / "Saves").mkdir(parents=True)
    (nested_src / "Documents" / "Saves" / "save.json").write_bytes(b"nested-incoming")

    monkeypatch.setattr(
        "simbox.fabric.protocol._dir_is_case_insensitive",
        lambda d: d.name == "Saves",
    )
    with pytest.raises(FabricError, match=r"nested directory .* case-lookup semantics"):
        restore_contained_regular_files(nested_src, nested_dst, replace_subdirs=False)
    assert (nested_dst / "Documents" / "Saves" / "Save.json").read_bytes() == b"nested-untouched"
    assert [p.name for p in (nested_dst / "Documents" / "Saves").iterdir()] == ["Save.json"]


def test_dir_is_case_insensitive_host_probe_cleans_up(tmp_path: Path) -> None:
    from simbox.fabric.protocol import _dir_is_case_insensitive

    probe_dir = tmp_path / "probe-dir"
    probe_dir.mkdir()
    result = _dir_is_case_insensitive(probe_dir)
    assert isinstance(result, bool)
    assert list(probe_dir.glob(".simbox-ci-*")) == []


def test_restore_device_state_succeeds_when_noreplace_unsupported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    x86_data = tmp_path / "x86-data"
    (x86_data / "devices" / "sim1").mkdir(parents=True)
    x86 = LinuxX86SimDriver(paths=paths, env_overrides={"X86SIM_DATA": str(x86_data)})
    x86_manifest = NodeCapabilityManifest(
        node_id=x86.node_id,
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        status=NodeStatus.READY,
        host_os="linux",
        host_arch="x86_64",
        cpu_cores=4,
        memory_gb=8.0,
        supported_platforms=("ios",),
        supported_steps=(StepKind.DEV_RUN,),
        labels=("local",),
    )

    state_file = tmp_path / "ok.simstate"
    create_simstate(
        state_file,
        name="ok-restore",
        bundle_id="com.example.demo",
        files_map={"Documents/hello.txt": b"world"},
        defaults={"mode": "pro"},
    )

    noreplace_calls: list[tuple[Path, Path]] = []

    def _unsupported_noreplace(src: Path, dst: Path) -> None:
        noreplace_calls.append((src, dst))
        return None

    monkeypatch.setattr("simbox.fabric.simstate.try_rename_noreplace", _unsupported_noreplace)

    res = restore_device_state(
        paths,
        state_path=state_file,
        device_name="sim1",
        executors={x86_manifest.node_id: (x86_manifest, x86)},
    )
    assert res.ok is True
    assert noreplace_calls == []
    container = x86_data / "devices" / "sim1" / "app-state" / "com.example.demo"
    assert (container / "Documents" / "hello.txt").read_bytes() == b"world"
    assert plistlib.loads(
        (container / "Library" / "Preferences" / "com.example.demo.plist").read_bytes()
    ) == {"mode": "pro"}

    # Tampered archive still fails verification BEFORE invoking the driver.
    tampered = tmp_path / "tampered.simstate"
    with (
        tarfile.open(state_file, "r:gz") as src_tf,
        gzip.GzipFile(tampered, "wb", mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w|", format=tarfile.PAX_FORMAT) as dst_tf,
    ):
        for m in src_tf.getmembers():
            ef = src_tf.extractfile(m)
            assert ef is not None
            data = ef.read()
            if m.name == "files/Documents/hello.txt":
                data = b"tampered"
            info = tarfile.TarInfo(name=m.name)
            info.size = len(data)
            info.mode = 0o644
            dst_tf.addfile(info, io.BytesIO(data))

    driver_called = False

    class _SpyDriver(_FakeStateDriver):
        def restore_app_state(self, *args: Any, **kwargs: Any) -> DriverActionResult:
            nonlocal driver_called
            driver_called = True
            return super().restore_app_state(*args, **kwargs)

    spy = _SpyDriver()
    spy_manifest = spy.probe_capabilities()
    with pytest.raises(FabricError, match="SHA-256 tamper verification failed"):
        restore_device_state(
            paths,
            state_path=tampered,
            device_name="sim1",
            executors={spy_manifest.node_id: (spy_manifest, spy)},
        )
    assert driver_called is False
    assert noreplace_calls == []


def test_restore_device_state_unconfirmed_file_outcome_does_not_infer_from_manifest(
    tmp_path: Path,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    state_file = tmp_path / "with-files.simstate"
    create_simstate(
        state_file,
        name="unconfirmed",
        bundle_id="com.example.demo",
        files_map={"Documents/a.txt": b"hello"},
        permissions={"camera": "grant", "photos": "grant"},
    )

    class _ConfigurablePermFailDriver(_FakeStateDriver):
        def __init__(self, payload: dict[str, Any]) -> None:
            super().__init__()
            self._payload = payload

        def restore_app_state(
            self,
            name: str,
            bundle_id: str,
            files_root: Path,
            *,
            defaults: Mapping[str, Any] | None = None,
            permissions: Mapping[str, str] | None = None,
            strict_permissions: bool = False,
            timeout: float = 60.0,
        ) -> DriverActionResult:
            return DriverActionResult(
                ok=False,
                action="restore_app_state",
                node_id=self.node_id,
                backend=self.backend,
                device=name,
                detail="permission error",
                data=self._payload,
            )

    # 1. No file-write confirmation and no applied permissions: never claims files were restored.
    drv_unknown = _ConfigurablePermFailDriver({"permissions_failed": {"photos": "exit 1: denied"}})
    m_unknown = drv_unknown.probe_capabilities()
    with pytest.raises(FabricError) as exc_unknown:
        restore_device_state(
            paths,
            state_path=state_file,
            device_name="sim1",
            executors={m_unknown.node_id: (m_unknown, drv_unknown)},
        )
    msg_unknown = exc_unknown.value.message
    assert "app container files restored" not in msg_unknown
    assert "container file(s) restored" not in msg_unknown
    assert not msg_unknown.startswith("Partially restored")
    assert (
        "app container state may have been modified (driver did not confirm file write outcome)"
        in msg_unknown
    )
    assert "photos (exit 1: denied)" in msg_unknown

    # 2. Applied permission present + unconfirmed file write outcome reports BOTH honestly.
    drv_mixed = _ConfigurablePermFailDriver(
        {
            "permissions_applied": {"camera": "grant"},
            "permissions_failed": {"photos": "exit 1: denied"},
        }
    )
    m_mixed = drv_mixed.probe_capabilities()
    with pytest.raises(FabricError) as exc_mixed:
        restore_device_state(
            paths,
            state_path=state_file,
            device_name="sim1",
            executors={m_mixed.node_id: (m_mixed, drv_mixed)},
        )
    msg_mixed = exc_mixed.value.message
    assert msg_mixed.startswith("Partially restored")
    assert "permissions applied: camera=grant" in msg_mixed
    assert (
        "app container state may have been modified (driver did not confirm file write outcome)"
        in msg_mixed
    )
    assert "container file(s) restored" not in msg_mixed

    # 3. Driver explicitly confirming 0 files written does not claim partial restore or unknown.
    drv_zero = _ConfigurablePermFailDriver(
        {
            "restored_file_count": 0,
            "permissions_failed": {"photos": "exit 1: denied"},
        }
    )
    m_zero = drv_zero.probe_capabilities()
    with pytest.raises(FabricError) as exc_zero:
        restore_device_state(
            paths,
            state_path=state_file,
            device_name="sim1",
            executors={m_zero.node_id: (m_zero, drv_zero)},
        )
    msg_zero = exc_zero.value.message
    assert "container file(s) restored" not in msg_zero
    assert "driver did not confirm file write outcome" not in msg_zero
    assert not msg_zero.startswith("Partially restored")
    assert "photos (exit 1: denied)" in msg_zero


def test_legacy_v1_has_no_overrides(tmp_path: Path) -> None:
    archive = tmp_path / "legacy.simstate"
    _build_raw_simstate_tar(archive, files={"files/Documents/a": b"legacy"})
    fixture = load_simstate(archive)
    assert fixture.schema_version == 1
    assert not fixture.synthetic_keychain and fixture.environment is None
    assert not {"synthetic_keychain", "environment", "fixture_hashes"} & fixture.to_dict().keys()
    assert diff_simstates(archive, archive).identical
    driver = _FakeStateDriver()
    result = restore_device_state(
        SimboxPaths(home=tmp_path),
        state_path=archive,
        device_name="sim1",
        executors={driver.node_id: (driver.probe_capabilities(), driver)},
    )
    assert not result.applied and not result.skipped and not result.warnings
    assert "applied" not in result.to_dict()
    assert driver.restored_calls[0]["files"] == {"Documents/a": b"legacy"}


def test_rich_simstate_inspection_and_diff(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    first, second = tmp_path / "a.simstate", tmp_path / "b.simstate"
    item = SyntheticKeychainItem("demo", "alice", "unique-test-value")
    other = SyntheticKeychainItem("demo", "bob", "another-test-value")
    environment = SimstateEnvironment(
        locale="en_US",
        languages=("en-US", "ja"),
        timezone="Asia/Kolkata",
        appearance="dark",
        content_size_category="AX2",
        launch_env={"API_TOKEN": "hidden-env-value", "MOCK_PUSH": "yes"},
        feature_flags={"beta": True},
    )
    args: dict[str, Any] = dict(
        name="demo",
        bundle_id="com.example.demo",
        state_id="demo",
        created_at="2026-01-01T00:00:00Z",
        redact=False,
    )
    fixture = create_simstate(
        first, **args, synthetic_keychain=(other, item), environment=environment
    )
    create_simstate(second, **args, synthetic_keychain=(item, other), environment=environment)
    assert first.read_bytes() == second.read_bytes()
    assert load_simstate(first) == fixture
    assert diff_simstates(first, second).identical
    assert item.value not in repr(fixture)
    assert cli_main(["state", "inspect", str(first), "--json"]) == 0
    display = capsys.readouterr().out
    assert item.value not in display and other.value not in display
    view = json.loads(display)["fixture"]
    assert (
        view["synthetic_keychain"][0]["value_sha256"]
        == hashlib.sha256(item.value.encode()).hexdigest()
    )
    assert view["environment"]["launch_env"] == {"API_TOKEN": "[REDACTED]", "MOCK_PUSH": "yes"}
    assert view["environment"]["languages"] == ["en-US", "ja"]
    extracted = tmp_path / "extracted"
    assert extract_simstate(first, extracted, overwrite=True) == fixture
    for member in ("environment.json", "synthetic_keychain.json"):
        assert stat.S_IMODE((extracted / member).stat().st_mode) == 0o600
    assert b"hidden-env-value" not in (extracted / "environment.json").read_bytes()
    assert item.value not in (extracted / "state.json").read_text()
    assert (
        json.loads((extracted / "synthetic_keychain.json").read_bytes())[0]["value"] == item.value
    )
    create_simstate(
        second,
        **args,
        synthetic_keychain=(
            SyntheticKeychainItem("demo", "alice", "changed-value"),
            SyntheticKeychainItem("demo", "carol", "added-value"),
        ),
        environment=SimstateEnvironment(appearance="light"),
    )
    diff = diff_simstates(first, second)
    assert not diff.identical and not diff.modified_files
    assert diff.synthetic_keychain_added == (("demo", "carol"),)
    assert diff.synthetic_keychain_removed == (("demo", "bob"),)
    assert diff.synthetic_keychain_changed == (("demo", "alice"),)
    assert set(diff.environment_changed) == set(environment.to_dict())
    assert cli_main(["state", "diff", str(first), str(second), "--json"]) == 0
    output = capsys.readouterr().out
    assert json.loads(output)["diff"] == diff.to_dict()
    for secret in (item.value, other.value, "changed-value", "added-value"):
        assert secret not in output + repr(diff)


@pytest.mark.parametrize(
    "invalid",
    [
        {"synthetic": False},
        {"synthetic": 1},
        {"service": "bad\n"},
        {"account": "bad\ud800"},
        {"value": "é" * 2049},
        {"value": "bad\x00"},
        {"item_class": "certificate"},
        {"accessibility": "always"},
        {"value": "Bearer test-stub-only"},
        {"value": "-----BEGIN PRIVATE KEY-----"},
        {"value": "eyJfake.payload.signature"},
    ],
)
def test_synthetic_item_validation(invalid: dict[str, Any]) -> None:
    args: dict[str, Any] = {
        "service": "svc",
        "account": "a",
        "value": "private-sentinel",
        **invalid,
    }
    with pytest.raises(FabricError) as error:
        SyntheticKeychainItem(**args)
    assert args["value"] not in str(error.value)


@pytest.mark.parametrize(
    "invalid",
    [
        {"locale": "../en"},
        {"languages": ("en\n",)},
        {"timezone": "Europe/../Paris"},
        {"appearance": "automatic"},
        {"content_size_category": "giant"},
        {"launch_env": {"BAD=KEY": "x"}},
        {"launch_env": {"DYLD_INSERT_LIBRARIES": "x"}},
        {"launch_env": {"TEST": "x" * 4097}},
        {"feature_flags": {"feature": 1}},
        {"feature_flags": {f"a{i}": True for i in range(65)}},
    ],
)
def test_environment_validation(invalid: dict[str, Any]) -> None:
    with pytest.raises(FabricError):
        SimstateEnvironment(**invalid)


def test_synthetic_item_count_and_duplicates(tmp_path: Path) -> None:
    items = tuple(SyntheticKeychainItem("test", str(i), "stub") for i in range(65))
    for bad in (items, (items[0], items[0])):
        with pytest.raises(FabricError):
            create_simstate(
                tmp_path / "bad", name="demo", bundle_id="com.example.demo", synthetic_keychain=bad
            )


@pytest.mark.parametrize("member", ["synthetic_keychain.json", "environment.json"])
@pytest.mark.parametrize(
    "mode",
    [
        "payload",
        "digest",
        "missing",
        "unlisted",
        "invalid-rehashed",
        "duplicate-digest",
        "duplicate-field",
    ],
)
def test_override_integrity(tmp_path: Path, member: str, mode: str) -> None:
    path = tmp_path / "rich"
    create_simstate(
        path,
        name="demo",
        bundle_id="com.example.demo",
        synthetic_keychain=(SyntheticKeychainItem("demo", "alice", "sentinel-value"),),
        environment=SimstateEnvironment(locale="en_US"),
    )
    with tarfile.open(path) as archive:
        entries = {
            m.name: stream.read() for m in archive if (stream := archive.extractfile(m)) is not None
        }
    manifest = json.loads(entries["state.json"])
    if mode == "digest":
        manifest["fixture_hashes"][member] = "0" * 64
    elif mode == "payload":
        entries[member] += b" "
    elif mode == "missing":
        del entries[member]
    elif mode == "unlisted":
        del manifest["fixture_hashes"][member]
    elif mode == "duplicate-field":
        entries[member] = entries[member].replace(
            b"{",
            b'{"locale": "en_US",' if member == "environment.json" else b'{"synthetic": false,',
            1,
        )
        manifest["fixture_hashes"][member] = hashlib.sha256(entries[member]).hexdigest()
    elif mode == "invalid-rehashed":
        data = json.loads(entries[member])
        if member == "environment.json":
            data["locale"] = "../"
        else:
            del data[0]["synthetic"]
        entries[member] = json.dumps(data).encode()
        manifest["fixture_hashes"][member] = hashlib.sha256(entries[member]).hexdigest()
    entries["state.json"] = json.dumps(manifest).encode()
    if mode == "duplicate-digest":
        key = json.dumps(member).encode()
        entries["state.json"] = entries["state.json"].replace(key, key + b': "invalid", ' + key, 1)
    with tarfile.open(path, "w:gz") as archive:
        for name, payload in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))
    with pytest.raises(FabricError) as error:
        load_simstate(path)
    assert "sentinel-value" not in str(error.value)


def test_capture_excludes_keychain_before_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    driver = _FakeStateDriver()
    blocked = (
        "Documents/Keychains/hidden",
        "Library/Application Support/KEYCHAIN-2.DB",
        "Library/Preferences/keychain-2.db-wal",
        "Documents/login.keychain-db",
    )
    source = tmp_path / "source"
    for rel in blocked:
        driver.stored_files[rel] = b"do-not-read"
        path = source / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"do-not-read")
    original_open = os.open

    def guard(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        assert not any(str(path).endswith(rel) for rel in blocked)
        return original_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", guard)
    assert copy_contained_regular_files(source, tmp_path / "copy") == ([], 0)
    result = capture_device_state(
        SimboxPaths(home=tmp_path),
        device_name="sim1",
        bundle_id="com.example.demo",
        dest_path=tmp_path / "capture",
        executors={driver.node_id: (driver.probe_capabilities(), driver)},
    )
    assert not result.fixture.synthetic_keychain and result.fixture.environment is None
    assert list(result.fixture.member_hashes) == ["files/Documents/seed.json"]


def test_restore_optional_sections(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path)
    path = tmp_path / "rich"
    item = SyntheticKeychainItem("test", "alice", "private-stub-value")
    environment = SimstateEnvironment(locale="fr_FR", feature_flags={"mock_push": True})
    legacy = _FakeStateDriver()
    capture_device_state(
        paths,
        device_name="sim1",
        bundle_id="com.example.demo",
        dest_path=path,
        synthetic_keychain=(item,),
        environment=environment,
        executors={legacy.node_id: (legacy.probe_capabilities(), legacy)},
    )
    sections = ("synthetic_keychain", "environment_overrides")
    skipped = restore_device_state(
        paths,
        state_path=path,
        device_name="sim1",
        executors={legacy.node_id: (legacy.probe_capabilities(), legacy)},
    )
    assert skipped.ok and skipped.skipped == sections and not skipped.applied
    assert skipped.warnings == tuple(f"{s}_unsupported" for s in sections)
    assert item.value not in repr(skipped) + json.dumps(skipped.to_dict())
    assert legacy.restored_calls[0]["files"] == legacy.stored_files

    calls: list[tuple[str, str, object, float]] = []

    class RichDriver(_FakeStateDriver):
        def restore_app_state(
            self, name: str, bundle_id: str, files_root: Path, **kwargs: Any
        ) -> DriverActionResult:
            assert {f.name for f in files_root.iterdir()} == {"state.json", "files"}
            return super().restore_app_state(name, bundle_id, files_root, **kwargs)

        def restore_synthetic_keychain(
            self,
            device_name: str,
            bundle_id: str,
            items: tuple[SyntheticKeychainItem, ...],
            *,
            timeout: float,
        ) -> DriverActionResult:
            calls.append((device_name, bundle_id, items, timeout))
            return DriverActionResult(
                True,
                self.backend,
                self.node_id,
                "restore_synthetic_keychain",
                detail=items[0].value,
                data={"warnings": [items[0].value]},
            )

        def restore_environment_overrides(
            self,
            device_name: str,
            bundle_id: str,
            environment: SimstateEnvironment,
            *,
            timeout: float,
        ) -> DriverActionResult:
            calls.append((device_name, bundle_id, environment, timeout))
            return DriverActionResult(
                True, self.backend, self.node_id, "restore_environment_overrides"
            )

    rich = RichDriver()
    applied = restore_device_state(
        paths,
        state_path=path,
        device_name="sim1",
        executors={rich.node_id: (rich.probe_capabilities(), rich)},
        timeout_seconds=45,
    )
    assert calls == [
        ("sim1", "com.example.demo", payload, 45) for payload in ((item,), environment)
    ]
    assert applied.applied == sections and not applied.skipped and not applied.warnings
    assert item.value not in repr(applied) + json.dumps(applied.to_dict())

    class FailingDriver(RichDriver):
        def restore_synthetic_keychain(
            self,
            device_name: str,
            bundle_id: str,
            items: tuple[SyntheticKeychainItem, ...],
            *,
            timeout: float,
        ) -> DriverActionResult:
            raise ValueError(items[0].value)

    failing = FailingDriver()
    with pytest.raises(FabricError, match="synthetic_keychain") as error:
        restore_device_state(
            paths,
            state_path=path,
            device_name="sim1",
            executors={failing.node_id: (failing.probe_capabilities(), failing)},
        )
    assert item.value not in str(error.value)
    assert error.value.__context__ is None


def test_diff_only_synthetic_metadata_or_environment(tmp_path: Path) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    item = SyntheticKeychainItem("test", "alice", "test-only")
    updated = SyntheticKeychainItem("test", "alice", "test-only", accessibility="when-unlocked")
    create_simstate(first, name="demo", bundle_id="com.example.demo", synthetic_keychain=(item,))
    create_simstate(
        second, name="demo", bundle_id="com.example.demo", synthetic_keychain=(updated,)
    )
    diff = diff_simstates(first, second)
    assert not diff.identical and diff.synthetic_keychain_changed == (item.key,)
    assert not diff.environment_changed
    create_simstate(
        second,
        name="demo",
        bundle_id="com.example.demo",
        synthetic_keychain=(item,),
        environment=SimstateEnvironment(timezone="Etc/GMT+1"),
    )
    diff = diff_simstates(first, second)
    assert not diff.identical and diff.environment_changed == ("timezone",)
    assert not diff.synthetic_keychain_changed

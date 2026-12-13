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
import subprocess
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
    SimstateFixture,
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


def test_create_load_extract_deterministic_and_secret_redaction(tmp_path: Path) -> None:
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

    real_exchange = __import__(
        "simbox.fabric.protocol", fromlist=["try_atomic_dir_exchange"]
    ).try_atomic_dir_exchange
    call_count = 0

    def _fail_on_second(a: Path, b: Path) -> bool:
        nonlocal call_count
        call_count += 1
        if call_count == 2:
            raise KeyboardInterrupt("simulated interrupt mid-publish")
        return bool(real_exchange(a, b))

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

    real_exchange = __import__(
        "simbox.core.fs", fromlist=["try_atomic_dir_exchange"]
    ).try_atomic_dir_exchange
    ex_calls = 0

    def _interrupt_right_after_exchange(a: Path, b: Path) -> bool:
        nonlocal ex_calls
        ex_calls += 1
        swapped = bool(real_exchange(a, b))
        if ex_calls == 1:
            assert swapped is True
            raise KeyboardInterrupt("interrupted right after kernel renameat2 exchange")
        return swapped

    monkeypatch.setattr(
        "simbox.fabric.protocol.try_atomic_dir_exchange",
        _interrupt_right_after_exchange,
    )
    with pytest.raises(KeyboardInterrupt):
        restore_contained_regular_files(src_b, dst_b, replace_subdirs=True)

    assert (dst_b / "Documents" / "orig.txt").read_text(encoding="utf-8") == "must-survive"
    assert not (dst_b / "Documents" / "new.txt").exists()


def test_x86sim_symlink_parent_malformed_stage_strict_permissions_and_redaction(
    tmp_path: Path,
) -> None:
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
    assert any(
        cmd[-2:] == ["delete", ".GlobalPreferences"]
        or cmd[-3:] == ["delete", ".GlobalPreferences", "AppleLocale"]
        for cmd in seen_cmds
    )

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


def test_extract_simstate_overwrite_false_atomic_noreplace_and_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Direct try_rename_noreplace smoke check
    d1 = tmp_path / "d1"
    d2 = tmp_path / "d2"
    d1.mkdir()
    assert try_rename_noreplace(d1, d2) is True
    assert d2.is_dir() and not d1.exists()
    d3 = tmp_path / "d3"
    d3.mkdir()
    assert try_rename_noreplace(d3, d2) is False
    assert d3.is_dir() and d2.is_dir()

    bundle = tmp_path / "fixture.simstate"
    create_simstate(
        bundle,
        name="noreplace",
        bundle_id="com.example.demo",
        files_map={"Documents/x.txt": b"from-archive"},
    )

    # Simulate concurrent creation of dest right after verification completes (overwrite=False).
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
    with pytest.raises(FabricError, match="already exists"):
        extract_simstate(bundle, dest_race, overwrite=False)
    assert (dest_race / "concurrent.txt").read_text(encoding="utf-8") == "keep-me"
    assert not (dest_race / "files").exists()

    # Fallback when try_rename_noreplace returns None also refuses existing dest without clobbering.
    dest_fallback = tmp_path / "dest-fallback"
    monkeypatch.setattr("simbox.fabric.simstate.try_rename_noreplace", lambda s, d: None)

    def _verify_then_race_fb(path: Path, *, stage_dir: Path | None = None) -> SimstateFixture:
        fix = real_verify(path, stage_dir=stage_dir)
        dest_fallback.mkdir(exist_ok=True)
        (dest_fallback / "concurrent.txt").write_text("keep-fb", encoding="utf-8")
        return fix

    monkeypatch.setattr("simbox.fabric.simstate._stream_verify_simstate", _verify_then_race_fb)
    with pytest.raises(FabricError, match="already exists"):
        extract_simstate(bundle, dest_fallback, overwrite=False)
    assert (dest_fallback / "concurrent.txt").read_text(encoding="utf-8") == "keep-fb"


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

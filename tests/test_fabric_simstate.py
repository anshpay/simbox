"""Unit and end-to-end tests for Slice 3 portable ``.simstate`` fixtures."""

from __future__ import annotations

import gc
import gzip
import io
import json
import plistlib
import subprocess
import tarfile
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from simbox.cli import main as cli_main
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
from simbox.fabric.protocol import restore_contained_regular_files
from simbox.fabric.simstate import (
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

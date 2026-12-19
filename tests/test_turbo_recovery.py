"""Deterministic procfs transitions during Turbo freeze, retry and failed thaw."""

from __future__ import annotations

import fcntl
import json
import os
import plistlib
import signal
import subprocess
from pathlib import Path
from typing import Any

import pytest

from simbox.errors import HostCheckError, IphoneBridgeError
from simbox.native import models
from simbox.paths import SimboxPaths
from simbox.turbo import FrozenDeviceRecord, NativeTurboClient, freeze, inspect_app_bundle, pool

UUID = "11111111-aaaa-4bbb-8ccc-111111111111"


class Device:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        self.paths = SimboxPaths(home=tmp_path / "box")
        self.proc = tmp_path / "proc"
        self.signals: list[tuple[int, int]] = []
        self.timeouts: list[float] = []
        self.fd_pid: dict[int, int] = {}
        self.client = NativeTurboClient(paths=self.paths, list_devices_fn=self.inventory)
        monkeypatch.setattr(self.client, "ps", lambda *_a, **_kw: {})
        monkeypatch.setattr(pool, "_open_verified_pidfd", self.open_pid)
        monkeypatch.setattr(pool, "pidfd_send_signal", self.send)
        monkeypatch.setattr(freeze, "_probe_pid_liveness_independent", lambda _pid: "live")
        monkeypatch.setattr(os, "getpid", lambda: 1001)
        monkeypatch.setattr(os, "getppid", lambda: 1000)
        self.process(101)

    def inventory(self, *, timeout: float = 30.0) -> list[dict[str, str]]:
        self.timeouts.append(timeout)
        return [{"name": "phone", "id": UUID}]

    def process(self, pid: int, state: str = "S", *, helper: bool = False) -> None:
        directory = self.proc / str(pid)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "status").write_text(f"Uid:\t{os.geteuid()}\n")
        (directory / "stat").write_text(f"{pid} (sim) {state} " + "0 " * 18 + str(pid))
        (directory / "cgroup").write_text("0::/x86sim.slice/x86sim-101.scope\n")
        command = b"/opt/x86sim/linux/simaudio" if helper else b"/var/device-a64-phone/simhost"
        (directory / "cmdline").write_bytes(command + b"\0")
        if not helper:
            (directory / "environ").write_bytes(f"SIMULATOR_UDID={UUID}\0".encode())

    def open_pid(self, pid: int, *_args: Any, **_kw: Any) -> int:
        fd = os.open(os.devnull, os.O_RDONLY)
        self.fd_pid[fd] = pid
        return fd

    def send(self, fd: int, sig: int) -> None:
        pid = self.fd_pid[fd]
        self.signals.append((pid, sig))
        self.process(pid, "T" if sig == signal.SIGSTOP else "S")

    def freeze(self) -> FrozenDeviceRecord:
        return self.client.freeze_device("phone", proc_root=self.proc, pin_inventory_uuid=True)


@pytest.fixture
def device(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Device:
    return Device(tmp_path, monkeypatch)


@pytest.mark.parametrize("failure", ["read", "guard", "resume"])
def test_late_stop_survives_interrupted_retry_and_failed_rollback(
    device: Device, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    def fault(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("rollback fault")

    def interrupt(fd: int, sig: int) -> None:
        if sig == signal.SIGCONT and failure == "resume":
            raise PermissionError
        device.send(fd, sig)
        if device.fd_pid[fd] == 101:
            device.process(102)
        elif sig == signal.SIGSTOP:
            if failure == "read":
                mp.setattr(pool, "read_regular_file_bytes_bounded", fault)
            elif failure == "guard":
                mp.setattr(pool, "_write_thaw_intent", fault)
            raise KeyboardInterrupt

    with monkeypatch.context() as mp:
        mp.setattr(pool, "pidfd_send_signal", interrupt)
        with pytest.raises(KeyboardInterrupt):
            device.freeze()
    saved = json.loads((device.paths.native_freeze_dir / "phone.json").read_bytes())
    assert [p["pid"] for p in saved["pids"]] == [101, 102]
    assert device.client.thaw_device("phone", proc_root=device.proc)["resumed_processes"] == 2


def test_name_only_retry_accepts_clean_final_sweep_at_deadline(
    device: Device, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [1.0]
    monkeypatch.setattr(pool.time, "monotonic", lambda: now[0])
    verify = device.client._verify_pinned_freeze_membership

    def sweep(**kwargs: Any) -> list[tuple[int, int]]:
        if kwargs["retry_deadline"] is None:
            device.process(102)
        result = verify(**kwargs)
        if not result:
            now[0] += 1.0
        return result

    monkeypatch.setattr(device.client, "_verify_pinned_freeze_membership", sweep)
    record = device.freeze()
    assert record.device_uuid == UUID and record.pids == ((101, 101), (102, 102))
    assert 0 < device.timeouts[-1] <= 0.5


@pytest.mark.parametrize("state", ["T", "t"])
def test_no_ownership_of_preexisting_stop(device: Device, state: str) -> None:
    device.process(101, state)
    with pytest.raises(freeze.FreezeIdentityMismatchError, match="already stopped"):
        device.freeze()
    assert device.signals == []
    assert device.client.list_frozen_devices() == []


def test_rejected_scope_with_only_unnamed_helper_and_zombie_control(device: Device) -> None:
    device.process(102, helper=True)
    with pytest.raises(freeze.FreezeIdentityMismatchError):
        device.freeze()
    assert not device.signals
    device.process(102, "Z", helper=True)
    device.process(103, helper=True)
    (device.proc / "103/environ").write_bytes(b"")
    assert device.freeze().pids == ((101, 101), (103, 103))


def test_zombie_exiting_during_post_freeze_verification(
    device: Device, monkeypatch: pytest.MonkeyPatch
) -> None:
    device.process(102)
    original = pool.verify_pids_uuid_binding

    def verify(*args: Any, **kwargs: Any) -> None:
        original(*args, **kwargs)
        if device.signals:
            device.process(102, "Z")

    monkeypatch.setattr(pool, "verify_pids_uuid_binding", verify)
    assert device.freeze().device_uuid == UUID


@pytest.mark.parametrize("unmarked", [False, True])
def test_failed_thaw_recaptures_spawned_child_before_retiring_intent(
    device: Device, monkeypatch: pytest.MonkeyPatch, unmarked: bool
) -> None:
    device.process(102)
    device.freeze()

    def spawn(fd: int, sig: int) -> None:
        if sig == signal.SIGCONT:
            if device.fd_pid[fd] == 102:
                raise PermissionError
            device.process(103)
            if unmarked:
                (device.proc / "103/cmdline").write_bytes(b"guest-app")
                parent_task = device.proc / "101/task/101"
                parent_task.mkdir(parents=True)
                (parent_task / "children").write_text("103 ")
        device.send(fd, sig)

    with monkeypatch.context() as mp:
        mp.setattr(pool, "pidfd_send_signal", spawn)
        with pytest.raises(IphoneBridgeError, match="Failed to resume PID"):
            device.client.thaw_device("phone", proc_root=device.proc)
    assert device.signals[-1] == (103, signal.SIGSTOP)
    (record,) = device.client.list_frozen_devices(strict=True)
    assert not record.thaw_recovery_needed and record.pids[-1] == (103, 103)
    assert device.client.thaw_device("phone", proc_root=device.proc)["resumed_processes"] == 3


def test_oversized_journal_refused_before_signaling(
    device: Device, monkeypatch: pytest.MonkeyPatch
) -> None:
    pids = [(i, i) for i in range(2, 4000)]
    monkeypatch.setattr(pool, "_discover_device_pids", lambda *_a, **_k: pids)
    monkeypatch.setattr(pool, "verify_pids_uuid_binding", lambda *_a, **_k: None)
    with pytest.raises(IphoneBridgeError, match="maximum size"):
        device.freeze()
    assert not device.signals


@pytest.mark.parametrize("strict", [True, False])
def test_listing_scans_guards_once(
    device: Device, monkeypatch: pytest.MonkeyPatch, strict: bool
) -> None:
    root = device.paths.native_freeze_dir
    root.mkdir(parents=True)
    for i in range(16):
        rec = FrozenDeviceRecord(f"sim{i}", "sigstop", "now", pids=((101 + i, 1),))
        (root / f"sim{i}.json").write_text(json.dumps(rec.to_dict()))
    scans = []
    real = os.scandir

    def scan(path: Path) -> Any:
        scans.append(path)
        return real(path)

    monkeypatch.setattr(os, "scandir", scan)
    assert len(device.client.list_frozen_devices(strict=strict)) == 16
    assert len(scans) <= 2


def test_smart_install_tracks_bundle_id_links_and_holds_lock(
    device: Device, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = tmp_path / "Demo.app"
    app.mkdir()
    (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "org.example.demo"}))
    (app / "a").write_bytes(b"a" * 300000)
    (app / "b").write_bytes(b"b")
    (app / "link").symlink_to("a")
    calls = []

    def install(args: list[str], **_kw: Any) -> str:
        with (
            (device.paths.app_aot_cache_dir / ".cache.lock").open() as lock,
            pytest.raises(BlockingIOError),
        ):
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        calls.append(args)
        return ""

    monkeypatch.setattr(device.client, "_run", install)
    monkeypatch.setattr(device.client, "_is_app_installed_on_device", lambda *_a, **_kw: True)

    def skipped(path: Path) -> bool:
        return device.client.install_app_smart("phone", path, if_changed=True)["skipped"]

    assert not skipped(app)
    renamed = app.rename(tmp_path / "Renamed.app")
    assert skipped(renamed)
    (renamed / "link").unlink()
    (renamed / "link").symlink_to("b")
    assert not skipped(renamed)
    assert len(calls) == 2

    reads = []
    real_read = os.pread

    def pread(fd: int, size: int, offset: int) -> bytes:
        data = real_read(fd, size, offset)
        if os.fstat(fd).st_size == 300000:
            reads.append(len(data))
        return data

    monkeypatch.setattr(os, "pread", pread)
    inspect_app_bundle(renamed)
    assert sum(reads) == 300000


def test_wait_ready_after_transient_hung_inventory(
    device: Device, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from simbox.cli import main

    device.freeze()
    now = [1.0]
    monkeypatch.setattr(pool.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(pool.time, "sleep", lambda delay: now.__setitem__(0, now[0] + delay))
    ready = {
        "name": "phone",
        "id": UUID,
        "state": "running",
        "responsive": True,
        "home": True,
        "hung": False,
    }
    rows = iter(
        [
            {**ready, "state": "unresponsive", "hung": True, "hung_reason": "input down"},
            {**ready, "responsive": False},
            ready,
        ]
    )
    budgets: list[float] = []

    def inventory(*, timeout: float) -> list[dict[str, Any]]:
        if (101, signal.SIGCONT) not in device.signals:
            return device.inventory(timeout=timeout)
        budgets.append(timeout)
        return [next(rows)]

    monkeypatch.setattr(device.client, "_list_devices_fn", inventory)
    thaw = device.client.thaw_device
    monkeypatch.setattr(
        device.client, "thaw_device", lambda name, **kw: thaw(name, proc_root=device.proc, **kw)
    )
    monkeypatch.setattr("simbox.cli.NativeTurboClient", lambda **kw: device.client)
    assert main(["turbo", "thaw", "phone", "--wait-ready", "5", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] and result["ready"] and result["ready_ms"] > result["wake_ms"]
    assert len(budgets) == 3 and 0 < budgets[2] < budgets[1] < budgets[0] <= 5
    assert device.signals.count((101, signal.SIGCONT)) == 1


@pytest.mark.parametrize("fault", ["changed", "duplicate", "timeout", "late", "invalid"])
def test_thaw_readiness_fails_closed(
    device: Device, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    device.freeze()
    now = [1.0]
    monkeypatch.setattr(pool.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(pool.time, "sleep", lambda delay: now.__setitem__(0, now[0] + delay))

    def inventory(*, timeout: float) -> list[dict[str, Any]]:
        if (101, signal.SIGCONT) not in device.signals:
            return device.inventory(timeout=timeout)
        row = {
            "name": "phone",
            "id": UUID,
            "home": True,
            "state": "running",
            "responsive": True,
            "hung": fault == "timeout",
        }
        if fault == "changed":
            row["id"] = "22222222-aaaa-4bbb-8ccc-111111111111"
        if fault == "late":
            now[0] += timeout + 1
        return [row, row] if fault == "duplicate" else [row]

    monkeypatch.setattr(device.client, "_list_devices_fn", inventory)
    thaw = device.client.thaw_device
    monkeypatch.setattr(
        device.client, "thaw_device", lambda name, **kw: thaw(name, proc_root=device.proc, **kw)
    )
    with pytest.raises((IphoneBridgeError, HostCheckError)):
        device.client.thaw_and_wait("phone", timeout=float("nan") if fault == "invalid" else 1)
    assert device.signals.count((101, signal.SIGCONT)) == (0 if fault == "invalid" else 1)
    assert bool(device.client.list_frozen_devices()) == (fault == "invalid")


def test_appimage_probe_and_retry_share_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = tmp_path / "x86sim.AppImage"
    exe.touch(mode=0o700)
    now = [1.0]
    timeouts = []
    monkeypatch.delenv("APPIMAGE_EXTRACT_AND_RUN", raising=False)
    monkeypatch.setattr(models.time, "monotonic", lambda: now[0])

    def fuse(*, timeout: float) -> bool:
        timeouts.append(timeout)
        now[0] += 0.1
        return True

    def run(cmd: list[str], *, timeout: float, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        timeouts.append(timeout)
        now[0] += 0.2
        return subprocess.CompletedProcess(cmd, 0 if len(timeouts) == 3 else 1, "", "libfuse.so.2")

    monkeypatch.setattr(models, "has_usable_fuse", fuse)
    monkeypatch.setattr(models, "run_bounded", run)
    models.run_x86sim(exe, ["ps"], timeout=0.5)
    assert timeouts == pytest.approx([0.125, 0.4, 0.2])


def test_tailnet_maximum_hold_includes_setup_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    exe = tmp_path / "x86sim"
    exe.touch(mode=0o700)
    timeouts = []

    def run(cmd: list[str], *, timeout: float, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        timeouts.append(timeout)
        return subprocess.CompletedProcess(cmd, 0, "ok", "")

    monkeypatch.setattr(models, "run_bounded", run)
    assert NativeTurboClient(binary_path=exe).dev_device_tailnet("localhost", hold=86400) == "ok"
    assert timeouts == [86460.0]


@pytest.mark.parametrize(
    "outcome",
    ["exited", "live", "permission_denied", "unknown", "reuse", "churn", "early", "replaced"],
)
def test_exit_during_uuid_verification(
    device: Device, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    device.process(102)
    (device.proc / "101/cgroup").unlink()
    bind = freeze._pid_uuid_binding
    vanished: list[int] = []

    def disappear(pid: int, *args: Any, **kwargs: Any) -> str:
        if (pid == 102 and not vanished) or (pid == 103 and outcome == "churn"):
            (device.proc / str(pid)).rename(device.proc.parent / str(pid))
            vanished.append(pid)
            device.process(pid + 1)
            return "unknown"
        return bind(pid, *args, **kwargs)

    def probe(pid: int) -> str:
        assert pid in vanished
        if outcome == "reuse":
            device.process(pid)
        if outcome == "replaced":
            (device.proc / "101/stat").write_text("101 (sim) S " + "0 " * 18 + "999")
        return "exited" if outcome in {"reuse", "churn", "early", "replaced"} else outcome

    if outcome == "early":
        monkeypatch.setattr(freeze, "_pid_uuid_binding", disappear)
    else:
        monkeypatch.setattr(pool, "pid_uuid_binding", disappear)
    monkeypatch.setattr(pool, "probe_pid_liveness_independent", probe)
    if outcome in {"exited", "early"}:
        assert device.freeze().pids == ((101, 101), (103, 103))
        assert device.signals == [(101, signal.SIGSTOP), (103, signal.SIGSTOP)]
    else:
        with pytest.raises(freeze.FreezeIdentityMismatchError):
            device.freeze()
        assert not device.signals
    assert vanished == ([102, 103] if outcome == "churn" else [102])

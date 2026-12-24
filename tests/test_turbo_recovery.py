"""Deterministic procfs transitions during Turbo freeze, retry and failed thaw."""

from __future__ import annotations

import fcntl
import json
import os
import plistlib
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

from simbox.errors import IphoneBridgeError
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

    def open_pid(self, pid: int, *_args: Any, **_kw: Any) -> int | None:
        info = freeze.read_proc_uid_state_and_starttime(pid, proc_root=self.proc)
        if info is None or info[1] == "Z":
            return None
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


def set_exited(monkeypatch: pytest.MonkeyPatch, *exited: int) -> None:
    """Make the kernel report only these PIDs as ended."""

    def open_pid(pid: int, _flags: int = 0) -> int:
        if pid in exited:
            raise ProcessLookupError
        return os.eventfd(0)

    monkeypatch.setattr(freeze, "_pidfd_open", open_pid)

    def probe(pid: int) -> str:
        return "exited" if pid in exited else "live"

    monkeypatch.setattr(freeze, "_probe_pid_liveness_independent", probe)
    monkeypatch.setattr(pool, "probe_pid_liveness_independent", probe)


@pytest.mark.parametrize("ended", [True, False])
@pytest.mark.parametrize("moment", ["before_stop", "late_check", "late_stop"])
def test_helper_that_exits_during_freeze_is_skipped_only_when_confirmed(
    device: Device, monkeypatch: pytest.MonkeyPatch, moment: str, ended: bool
) -> None:
    def vanish() -> None:
        (device.proc / "102").rename(device.proc.parent / "gone")
        device.process(103)  # forked just before the helper ended

    def bind(pid: int, *args: Any, **kwargs: Any) -> str:
        if pid == 102 and moment == "before_stop":
            vanish()
            return "unknown"
        return freeze.pid_uuid_binding(pid, *args, **kwargs)

    def verify(pids: Any, **kwargs: Any) -> frozenset[str]:
        scopes = freeze.verify_pids_uuid_binding(pids, **kwargs)
        if moment == "late_check" and (102, 102) in pids:
            vanish()
        return scopes

    def open_pid(pid: int, *args: Any, **kwargs: Any) -> int | None:
        if pid == 102:
            if moment == "late_stop":
                vanish()
            return None
        return device.open_pid(pid)

    def send(fd: int, sig: int) -> None:
        device.send(fd, sig)
        if sig == signal.SIGSTOP and moment != "before_stop" and device.fd_pid[fd] == 101:
            device.process(102)

    if moment == "before_stop":
        device.process(102)
    set_exited(monkeypatch, *([102] if ended else []))
    monkeypatch.setattr(pool, "pid_uuid_binding", bind)
    monkeypatch.setattr(pool, "verify_pids_uuid_binding", verify)
    monkeypatch.setattr(pool, "_open_verified_pidfd", open_pid)
    monkeypatch.setattr(pool, "pidfd_send_signal", send)
    if ended:
        assert device.freeze().pids == ((101, 101), (103, 103))
    else:
        with pytest.raises(freeze.FreezeIdentityMismatchError):
            device.freeze()
    assert not (device.proc / "102").exists()


def test_freeze_is_refused_when_its_only_process_ends_during_the_check(
    device: Device, monkeypatch: pytest.MonkeyPatch
) -> None:
    def verify(pids: Any, **kwargs: Any) -> frozenset[str]:
        scopes = freeze.verify_pids_uuid_binding(pids, **kwargs)
        if device.signals:
            (device.proc / "101").rename(device.proc.parent / "gone")
        return scopes

    set_exited(monkeypatch, 101)
    monkeypatch.setattr(pool, "verify_pids_uuid_binding", verify)
    with pytest.raises(freeze.FreezeIdentityMismatchError, match="no frozen Linux processes"):
        device.freeze()


def test_child_of_a_process_that_ends_while_processes_are_listed_is_frozen(
    device: Device, monkeypatch: pytest.MonkeyPatch
) -> None:
    read = freeze._read_proc_cmdline_args

    def send(fd: int, sig: int) -> None:
        device.send(fd, sig)
        if device.fd_pid[fd] == 101:
            device.process(102)

    def end_after_listing(pid: int, *args: Any, **kwargs: Any) -> Any:
        if pid == 102 and (device.proc / "102").exists():
            (device.proc / "102").rename(device.proc.parent / "gone")
            device.process(103)
        return read(pid, *args, **kwargs)

    set_exited(monkeypatch, 102)
    monkeypatch.setattr(pool, "pidfd_send_signal", send)
    monkeypatch.setattr(freeze, "_read_proc_cmdline_args", end_after_listing)
    assert device.freeze().pids == ((101, 101), (103, 103))


def test_freeze_is_refused_when_its_processes_keep_ending_before_they_are_read(
    device: Device, monkeypatch: pytest.MonkeyPatch
) -> None:
    read = freeze._read_proc_uid_and_starttime
    ended: set[int] = set()

    def send(fd: int, sig: int) -> None:
        device.send(fd, sig)
        if device.fd_pid[fd] == 101 and sig == signal.SIGSTOP:
            device.process(102)

    def replace_when_read(pid: int, *args: Any, **kwargs: Any) -> Any:
        if pid > 101 and (device.proc / str(pid)).exists():
            (device.proc / str(pid)).rename(device.proc.parent / f"gone{pid}")
            device.process(pid + 1)
            ended.add(pid)
            set_exited(monkeypatch, *ended)
        return read(pid, *args, **kwargs)

    monkeypatch.setattr(pool, "pidfd_send_signal", send)
    monkeypatch.setattr(freeze, "_read_proc_uid_and_starttime", replace_when_read)
    with pytest.raises(freeze.FreezeIdentityMismatchError, match="kept ending"):
        device.freeze()
    assert (device.proc / "101" / "stat").read_text().split()[2] == "S"


def test_freeze_works_while_other_programs_keep_starting(
    device: Device, monkeypatch: pytest.MonkeyPatch
) -> None:
    listed = Path.iterdir

    def always_one_more(path: Path) -> Any:
        if path == device.proc:
            pid = str(200 + len(list(listed(path))))
            device.process(int(pid))
            (path / pid / "cmdline").write_bytes(b"/usr/bin/cc\0")
            (path / pid / "environ").write_bytes(b"")
            (path / pid / "cgroup").write_text("0::/build.scope\n")
        return listed(path)

    monkeypatch.setattr(Path, "iterdir", always_one_more)
    assert device.freeze().pids == ((101, 101),)


@pytest.mark.parametrize("ended", [True, False])
@pytest.mark.parametrize("moment", ["before_membership", "during_check"])
def test_cgroup_freeze_skips_an_ended_helper_only_when_confirmed(
    device: Device, monkeypatch: pytest.MonkeyPatch, moment: str, ended: bool
) -> None:
    cgroups = device.proc.parent / "cgroup"
    leaf = cgroups / "simbox" / "x86sim-phone"
    leaf.mkdir(parents=True)
    (leaf / "cgroup.procs").write_text("101\n102\n")
    (leaf / "cgroup.freeze").write_text("0\n")
    (leaf / "cgroup.events").write_text("populated 1\nfrozen 1\n")
    device.process(102)
    for pid in ("101", "102"):
        (device.proc / pid / "cgroup").write_text("0::/simbox/x86sim-phone\n")

    def end_helper() -> None:
        if (device.proc / "102").exists() and (leaf / "cgroup.freeze").read_text().strip() == "1":
            (device.proc / "102").rename(device.proc.parent / "gone")
            (leaf / "cgroup.procs").write_text("101\n")

    def membership(*args: Any, **kwargs: Any) -> None:
        if moment == "before_membership":
            end_helper()
        freeze.verify_cgroup_frozen_membership(*args, **kwargs)

    def binding(pids: Any, **kwargs: Any) -> frozenset[str]:
        scopes = freeze.verify_pids_uuid_binding(pids, **kwargs)
        end_helper()
        return scopes

    set_exited(monkeypatch, *([102] if ended else []))
    # A group freeze signals no process, so it must work where pidfds are not permitted.
    monkeypatch.setattr(pool, "_open_verified_pidfd", Mock(side_effect=PermissionError))
    monkeypatch.setattr(pool, "verify_cgroup_frozen_membership", membership)
    monkeypatch.setattr(pool, "verify_pids_uuid_binding", binding)

    def run() -> FrozenDeviceRecord:
        return device.client.freeze_device(
            "phone",
            proc_root=device.proc,
            cgroup_root=cgroups,
            pin_inventory_uuid=True,
            exclusive_cgroup=True,
        )

    if ended:
        assert run().method == "cgroup_v2"
    else:
        with pytest.raises(freeze.FreezeIdentityMismatchError):
            run()
        assert not (device.paths.native_freeze_dir / "phone.json").exists()
    assert (leaf / "cgroup.freeze").read_text().strip() == ("1" if ended else "0")
    assert not (device.proc / "102").exists()


@pytest.mark.parametrize("pidfd_allowed", [True, False])
def test_process_with_a_running_thread_has_not_exited(
    monkeypatch: pytest.MonkeyPatch, pidfd_allowed: bool
) -> None:
    if not pidfd_allowed:
        monkeypatch.setattr(freeze, "_pidfd_open", Mock(side_effect=PermissionError))
    code = """import ctypes, os, threading
libc = ctypes.CDLL(None)
first = ctypes.c_void_p(threading.get_ident())
def work():
    libc.pthread_join(first, None)
    os.write(1, b"x")
    os.read(0, 1)
threading.Thread(target=work).start()
libc.pthread_exit(None)
"""
    with subprocess.Popen(
        [sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as child:
        assert child.stdout and child.stdout.read(1) == b"x"
        assert not freeze.process_has_exited(child.pid, Path("/proc"))
        child.kill()
        os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT)
        assert freeze.process_has_exited(child.pid, Path("/proc"))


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

    set_exited(monkeypatch, 102)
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

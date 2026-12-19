"""Offline orchestration checks only. No x86sim or host cgroup access."""

from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path
from unittest.mock import create_autospec

import linux_lifecycle as live
import pytest
from test_fabric_drivers_linux import _make_x86sim_device

from simbox.errors import IphoneBridgeError
from simbox.native.models import NativeBootResult

UID = "00000000-1111-2222-3333-444444444444"


@pytest.fixture
def safe_pids() -> tuple[int, int, int]:
    excluded = {1, os.getpid(), os.getppid()}
    candidates = (pid for pid in range(70001, 70006) if pid not in excluded)
    return next(candidates), next(candidates), next(candidates)


@pytest.mark.parametrize(
    "fault",
    [
        "",
        "boot",
        "freeze",
        "thaw",
        "double-error",
        "stop",
        "reboot",
        "signal-record",
        "foreign",
        "stuck",
        "cleanup-stuck",
        "transient",
        "replacement",
        "no-group",
        "leaf",
        "unreadable",
        "private",
        "unexpected",
        "missing",
        "busy",
        "sibling",
        "changed",
        "unready",
        "events",
        "helper-before",
        "helper-reboot",
        "helper-after",
    ],
)
def test_offline_lifecycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    fault: str,
    capsys: pytest.CaptureFixture[str],
    safe_pids: tuple[int, int, int],
) -> None:
    primary, _, _ = safe_pids
    native = create_autospec(live.NativeSimulatorClient, instance=True)
    turbo = create_autospec(live.NativeTurboClient, instance=True)
    native.status.return_value.ready = fault != "unready"
    native.status.return_value.can_boot_now = True
    folder = tmp_path / "device-a64-test"
    folder.mkdir()
    (folder / "sim.env").write_text(f"SIMULATOR_UDID={UID}\n")
    stopped = replace(
        _make_x86sim_device(live.NAME, "stopped"), path=str(folder), id=folder.name, processes=0
    )
    running = replace(stopped, state="running", home=True, processes=1, responsive=True)
    native.list_devices.return_value = {
        "missing": [],
        "busy": [running],
        "sibling": [stopped, _make_x86sim_device()],
    }.get(fault, [stopped])
    control = tmp_path / "cgroup.freeze"
    events = tmp_path / "cgroup.events"
    events.write_text("populated 1\nfrozen 0\n")
    helper_stop = {"helper-before": 0, "helper-reboot": 1, "helper-after": 2}.get(fault)
    discover = live.discover_device_pids
    if helper_stop is not None:
        pid = primary
        helper = tmp_path / "proc" / str(pid)
        helper.mkdir(parents=True)
        owner = os.geteuid()
        (helper / "status").write_text(f"Uid:\t{owner}\t{owner}\t{owner}\t{owner}\n")
        (helper / "stat").write_text(f"{pid} (x86sim) S " + "0 " * 18 + "777 0 0\n")
        (helper / "cmdline").write_bytes(b"/usr/bin/x86sim\0--helper\0")
        (helper / "environ").write_bytes(f"SIMULATOR_UDID={UID}\0".encode())
        assert discover(live.NAME, proc_root=helper.parent) == []
        assert discover(live.NAME, proc_root=helper.parent, expected_uuid=UID) == [(pid, 777)]

    def scan(name: str, *, expected_uuid: str | None = None) -> list[tuple[int, int]]:
        if native.list_devices.return_value == [running]:
            return [(primary, 1)]
        if actions.count("stop") == helper_stop:
            return discover(name, proc_root=tmp_path / "proc", expected_uuid=expected_uuid)
        return []

    monkeypatch.setattr(live, "discover_device_pids", scan)
    monkeypatch.setattr(
        live,
        "find_dedicated_cgroup",
        lambda *a, required: None if fault == "no-group" else (control, stat.st_dev, stat.st_ino),
    )
    stat = tmp_path.stat()
    record = live.FrozenDeviceRecord(
        live.NAME, "cgroup_v2", "now", str(control), ((primary, 1),), stat.st_dev, stat.st_ino, UID
    )
    turbo.list_frozen_devices.return_value = []
    actions: list[str] = []

    def step(action: str) -> None:
        actions.append(action)
        if fault == action and actions.count(action) == 1:
            raise KeyboardInterrupt

    def start(name: str, **kwargs: object) -> NativeBootResult:
        assert name == live.NAME and kwargs["expected_uuid"] == UID
        assert kwargs["device_path"] == folder
        native.list_devices.return_value = [running]
        if fault == "changed":
            native.list_devices.return_value = [replace(running, name="other")]
        if actions:
            # The first boot's scope can disappear before the new boot.
            events.unlink()
        step("reboot" if actions else "boot")
        return NativeBootResult(name, 1, True, "running")

    def stop(name: str, **kwargs: object) -> None:
        assert name == live.NAME
        native.list_devices.return_value = [stopped]
        step("stop")

    def freeze(name: str, **kwargs: object) -> live.FrozenDeviceRecord:
        assert name == live.NAME and kwargs["expected_uuid"] == UID
        assert kwargs["exclusive_cgroup"] is True
        assert kwargs["require_cgroup"] is True
        assert kwargs["expected_cgroup"] == (control, stat.st_dev, stat.st_ino)
        if fault == "signal-record":
            turbo.list_frozen_devices.return_value = [
                live.FrozenDeviceRecord(
                    live.NAME, "sigstop", "now", None, ((primary, 1),), device_uuid=UID
                )
            ]
            raise KeyboardInterrupt
        if fault == "foreign":
            turbo.list_frozen_devices.return_value = [
                replace(record, cgroup_freeze_file=str(tmp_path / "other" / "cgroup.freeze"))
            ]
            raise KeyboardInterrupt
        if fault == "replacement" and "thaw" in actions:
            other = replace(record, cgroup_ino=stat.st_ino + 1)
            turbo.list_frozen_devices.return_value = [other]
            return other
        turbo.list_frozen_devices.return_value = [record]
        if fault != "events":
            events.write_text("populated 1\nfrozen 1\n")
        if fault == "cleanup-stuck":
            raise RuntimeError("freeze interrupted")
        step("freeze")
        return record

    def thaw(name: str, **kwargs: object) -> dict[str, bool]:
        assert name == live.NAME and kwargs == {
            "expected_uuid": UID,
            "expected_record": record,
            "expected_cgroup": (control, stat.st_dev, stat.st_ino),
        }
        if fault == "double-error":
            raise RuntimeError(f"/private/{primary}/secret")
        turbo.list_frozen_devices.return_value = []
        if fault != "cleanup-stuck" and (fault != "stuck" or actions.count("freeze") != 3):
            events.write_text("populated 1\nfrozen 0\n")
        step("thaw")
        return {"cgroup_unfrozen": True}

    native.start_device.side_effect = start
    native.stop_device.side_effect = stop
    turbo.freeze_device.side_effect = freeze
    turbo.thaw_device.side_effect = thaw
    if fault in {"leaf", "unreadable", "private", "unexpected"}:
        from unittest.mock import Mock

        leaf = "Dedicated cgroup required: leaf does not match device name"
        unreadable = "Dedicated cgroup required: unreadable process cgroup"
        message = {"leaf": leaf, "unreadable": unreadable}.get(fault)
        error = (
            RuntimeError(leaf)
            if fault == "unexpected"
            else IphoneBridgeError(message or f"{leaf} /private/{primary}/secret")
        )
        lookup = Mock(side_effect=error)
        monkeypatch.setattr(live, "find_dedicated_cgroup", lookup)
        with pytest.raises(type(error)) as caught:
            live.exercise(native, turbo, folder, UID)
        assert caught.value is error
        lookup.assert_called_once_with([(primary, 1)], live.NAME, required=True)
        output = capsys.readouterr()
        assert all(
            value not in output.out for value in ("Dedicated", "/private", str(primary), "secret")
        )
        expected = [message] if message else []
        assert output.err.splitlines() == [*expected, "Lifecycle failed during scope discovery"]
        assert actions == ["boot", "stop"]
        return
    if fault == "double-error":
        with pytest.raises(RuntimeError):
            live.exercise(native, turbo, folder, UID)
        assert capsys.readouterr().err.splitlines() == [
            "Lifecycle failed during first thaw",
            "Cleanup failed during thaw, quarantine host",
        ]
        assert turbo.thaw_device.call_count == 2
        native.stop_device.assert_not_called()
        return
    if fault == "transient":
        observe = live.observe
        attempts = 0

        def interrupted(pin: tuple[Path, int, int], frozen: bool) -> None:
            nonlocal attempts
            if not frozen and actions.count("thaw") == 2:
                attempts += 1
                if attempts == 1:
                    raise RuntimeError("observation failed")
            observe(pin, frozen)

        monkeypatch.setattr(live, "observe", interrupted)
        with pytest.raises(RuntimeError, match="observation failed"):
            live.exercise(native, turbo, folder, UID)
        assert attempts == 2
        assert actions[-1] == "stop"
        return
    if fault in {"events", "stuck", "cleanup-stuck"}:
        from types import SimpleNamespace

        ticks = iter(range(0, 1000, 10))
        monkeypatch.setattr(live, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    if fault == "signal-record":
        with pytest.raises(RuntimeError, match="signal freeze record"):
            live.exercise(native, turbo, folder, UID)
        turbo.thaw_device.assert_not_called()
        assert actions == ["boot"]
        return
    if fault in {"foreign", "replacement", "stuck", "cleanup-stuck"}:
        with pytest.raises(RuntimeError, match=r"scope|frozen"):
            live.exercise(native, turbo, folder, UID)
        native.stop_device.assert_not_called()
        assert (
            turbo.thaw_device.call_count
            == {"foreign": 0, "replacement": 1, "stuck": 3, "cleanup-stuck": 1}[fault]
        )
        if fault.endswith("stuck"):
            assert "quarantine host" in capsys.readouterr().err
        return
    if helper_stop is not None:
        with pytest.raises(RuntimeError, match="processes"):
            live.exercise(native, turbo, folder, UID)
        assert actions.count("boot") == int(helper_stop > 0)
        assert actions.count("stop") == helper_stop
        assert actions.count("reboot") == int(helper_stop == 2)
    elif fault in {"missing", "busy", "sibling", "unready", "changed", "no-group", "events"}:
        with pytest.raises(
            RuntimeError,
            match={"events": "frozen", "no-group": "cgroup", "changed": "identity"}.get(
                fault, "disposable|unavailable"
            ),
        ):
            live.exercise(native, turbo, folder, UID)
        if fault == "changed":
            assert actions == ["boot"]
        elif fault not in {"no-group", "events"}:
            assert not actions
    elif fault:
        with pytest.raises(KeyboardInterrupt):
            live.exercise(native, turbo, folder, UID)
    else:
        observe = live.observe

        def trace(pin: tuple[Path, int, int], frozen: bool) -> None:
            actions.append("observed frozen" if frozen else "observed thawed")
            observe(pin, frozen)

        monkeypatch.setattr(live, "observe", trace)
        live.exercise(native, turbo, folder, UID)
        assert actions[:2] == ["boot", "observed thawed"]
        assert actions[2:9] == [
            "freeze",
            "observed frozen",
            "thaw",
            "freeze",
            "observed frozen",
            "thaw",
            "observed thawed",
        ]
        cycle = ["freeze", "observed frozen", "thaw", "observed thawed"]
        assert actions[9:13] == cycle
        assert actions[13:17] == cycle
        assert actions[17:] == ["stop", "reboot", "stop"]
    if actions and fault != "changed":
        assert actions[-1] == "stop"
        assert not turbo.list_frozen_devices.return_value
        assert native.list_devices.return_value == [stopped]


@pytest.mark.parametrize("fault", ["consent", "shared", "outside", "state"])
def test_reject_unsafe_launch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str) -> None:
    home = tmp_path / "simbox-lifecycle-run"
    home.mkdir(mode=0o700)
    root = home / ".local/share/x86sim"
    binary = root / "cli/x86sim"
    binary.parent.mkdir(parents=True)
    binary.touch(mode=0o700)
    folder = (tmp_path if fault == "outside" else root) / "device-a64-test"
    folder.mkdir()
    (folder / "sim.env").write_text(f"SIMULATOR_UDID={UID}\n")
    (home / "cache").mkdir()
    state = home / "state"
    if fault == "state":
        state.mkdir()
    for key, value in {
        "HOME": home,
        "SIMBOX_HOME": state,
        "X86SIM_ROOT": root,
        "SIMBOX_X86SIM_BIN": binary,
        "X86SIM_SCRATCH": tmp_path if fault == "shared" else home / "cache",
    }.items():
        monkeypatch.setenv(key, str(value))
    args = [
        "linux_lifecycle.py",
        "--home",
        str(home),
        "--device-folder",
        str(folder),
        "--uuid",
        UID,
    ]
    if fault != "consent":
        args.append("--exclusive-disposable-host")
    monkeypatch.setattr(live.sys, "argv", args)
    monkeypatch.setattr(live.sys, "platform", "linux")
    monkeypatch.setattr(live.os, "geteuid", lambda: home.stat().st_uid or 1)
    monkeypatch.setattr(live, "NativeSimulatorClient", lambda **kw: pytest.fail("engine accessed"))
    if home.stat().st_uid == 0:
        # Model an unprivileged owner even in root CI containers.
        from types import SimpleNamespace

        real_stat = Path.stat
        monkeypatch.setattr(
            Path,
            "stat",
            lambda path, **kw: (
                SimpleNamespace(st_uid=1, st_mode=real_stat(path).st_mode)
                if path == home
                else real_stat(path, **kw)
            ),
        )
    real_file = Path.is_file
    monkeypatch.setattr(
        Path,
        "is_file",
        lambda path: path == Path("/sys/fs/cgroup/cgroup.controllers") or real_file(path),
    )
    with pytest.raises({"consent": SystemExit, "state": FileExistsError}.get(fault, RuntimeError)):
        live.main()


@pytest.mark.parametrize(
    "change",
    [
        "numeric",
        "timeout",
        "child",
        "missing",
        "disabled",
        "default",
        "late",
        "valid",
        "replaced",
        "moved",
        "uncertain",
    ],
)
def test_freeze_after_preflight(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str, safe_pids: tuple[int, int, int]
) -> None:
    from unittest.mock import Mock

    from simbox.errors import HostCheckError
    from simbox.turbo import pool

    primary, secondary, foreign = safe_pids

    proc = tmp_path / "proc"
    cg = tmp_path / "cg"
    pid = proc / str(primary)
    pid.mkdir(parents=True)
    group = cg / f"x86sim-{live.NAME}.scope"
    group.mkdir(parents=True)
    control = group / "cgroup.freeze"
    control.write_text("0")
    members = group / "cgroup.procs"
    members.write_text(f"{primary}\n")
    path = pid / "cgroup"
    path.write_text(f"0::/{group.name}\n")
    pairs = [(primary, 555)]
    pin = live.find_dedicated_cgroup(
        pairs, live.NAME, proc_root=proc, cgroup_root=cg, required=True
    )
    assert pin == (control, group.stat().st_dev, group.stat().st_ino)

    paths = live.SimboxPaths(tmp_path / "home")
    client = live.NativeTurboClient(paths=paths)
    monkeypatch.setattr(client, "_probe_device_uuid", Mock(return_value=UID))
    monkeypatch.setattr(
        client, "_discover_freeze_targets", Mock(return_value=(pairs, set(), {UID}))
    )
    monkeypatch.setattr(client, "_verify_pinned_freeze_membership", Mock(return_value=[]))
    stop = Mock(side_effect=AssertionError("signal fallback"))
    write = Mock(return_value=(123, 456))
    monkeypatch.setattr(pool, "_stop_verified_pids", stop)
    monkeypatch.setattr(pool, "_write_cgroup_freeze_value", write)

    def freeze() -> live.FrozenDeviceRecord:
        return client.freeze_device(
            live.NAME,
            proc_root=proc,
            cgroup_root=cg,
            expected_uuid=UID,
            exclusive_cgroup=change != "disabled",
            require_cgroup=change != "default",
            expected_cgroup=pin if change in {"replaced", "moved", "uncertain"} else None,
        )

    if change == "replaced":
        group.rename(cg / "old")
        group.mkdir()
        control.write_text("0")
        members.write_text(f"{primary}\n")
        monkeypatch.setattr(pool, "_write_cgroup_freeze_value", pool.write_cgroup_freeze_value)
        with pytest.raises(IphoneBridgeError, match="identity changed"):
            freeze()
        assert control.read_text() == "0"
        stop.assert_not_called()
        return
    if change == "moved":
        other = cg / "other" / group.name
        other.parent.mkdir()
        group.rename(other)
        path.write_text(f"0::/other/{group.name}\n")
        with pytest.raises(IphoneBridgeError, match="path changed"):
            freeze()
        write.assert_not_called()
        stop.assert_not_called()
        return
    if change == "uncertain":
        from simbox.turbo.freeze import CgroupFreezeUncertainError

        write.side_effect = CgroupFreezeUncertainError(
            "uncertain", cgroup_dev=pin[1], cgroup_ino=pin[2]
        )
        with pytest.raises(IphoneBridgeError, match="Uncertain freeze recorded"):
            freeze()
        (record,) = client.list_frozen_devices(strict=True)
        assert record.device_uuid == UID and record.thaw_recovery_needed
        monkeypatch.setattr(
            pool, "read_proc_uid_state_and_starttime", Mock(return_value=(os.geteuid(), "S", 555))
        )
        monkeypatch.setattr(pool, "_write_cgroup_freeze_value", pool.write_cgroup_freeze_value)
        client.thaw_device(
            live.NAME,
            expected_uuid=UID,
            expected_record=record,
            expected_cgroup=pin,
            proc_root=proc,
            cgroup_root=cg,
        )
        assert control.read_text() == "0\n"
        assert not client.list_frozen_devices(strict=True)
        stop.assert_not_called()
        return
    if change == "late":
        monkeypatch.setattr(
            client, "_verify_pinned_freeze_membership", Mock(return_value=[(secondary, 556)])
        )
        with pytest.raises(IphoneBridgeError, match="late processes"):
            freeze()
        assert [call.args[1] for call in write.call_args_list] == ["1", "0"]
        stop.assert_not_called()
        return
    if change == "valid":
        assert freeze().method == "cgroup_v2"
        write.assert_called_once()
        stop.assert_not_called()
        return
    if change == "numeric":
        group.rename(cg / "x86sim-717.scope")
        path.write_text("0::/x86sim-717.scope\n")
    elif change == "child":
        (group / "child.scope").mkdir()
    elif change == "missing":
        path.unlink()
    else:
        members.write_text(f"{primary}\n{foreign}\n")
    if change == "disabled":
        with pytest.raises(HostCheckError, match="exclusive"):
            freeze()
    elif change == "default":
        with pytest.raises(AssertionError, match="signal fallback"):
            freeze()
        stop.assert_called_once()
    else:
        reason = {
            "numeric": "leaf does not match",
            "timeout": "unverified cgroup member",
            "child": "child cgroup",
            "missing": "unreadable process cgroup",
        }[change]
        with pytest.raises(IphoneBridgeError, match=reason) as exc:
            freeze()
        assert str(foreign) not in str(exc.value) and "717" not in str(exc.value)
    if change != "default":
        stop.assert_not_called()
    write.assert_not_called()
    assert not (paths.native_freeze_dir / f"{live.NAME}.json").exists()


@pytest.mark.parametrize(
    "fault",
    [
        "member",
        "child",
        "reuse",
        "gone",
        "unlink",
        "valid",
        "zombie",
        "live",
        "dead",
        "uid",
        "path",
        "alias",
        "ambiguous",
        "lost",
        "missing",
        "all",
        "listed",
        "recovery",
        "swap",
        "moved-live",
        "z-unlink",
        "unreadable",
        "threads",
        "duplicate",
        "intent",
        "late-loss",
        "refreeze",
        "reaped",
        "signal",
    ],
)
def test_pinned_thaw(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str, safe_pids: tuple[int, int, int]
) -> None:
    import json

    from simbox.turbo import pool

    primary, secondary, foreign = safe_pids

    group = tmp_path / f"x86sim-{live.NAME}.scope"
    group.mkdir()
    control = group / "cgroup.freeze"
    control.write_text("1\n")
    members = group / "cgroup.procs"
    members.write_text(f"{foreign}\n" if fault == "member" else f"{primary}\n")
    if fault == "child":
        (group / "child").mkdir()
    st = group.stat()
    pin = (control, st.st_dev, st.st_ino)
    record = live.FrozenDeviceRecord(
        live.NAME,
        "cgroup_v2",
        "now",
        str(control),
        ((primary, 555), (secondary, 666)),
        st.st_dev,
        st.st_ino,
        UID,
        thaw_recovery_needed=fault == "recovery",
    )
    paths = live.SimboxPaths(tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True)
    state = paths.native_freeze_dir / f"{live.NAME}.json"
    if fault == "signal":
        record = replace(
            record, method="sigstop", cgroup_freeze_file=None, cgroup_dev=None, cgroup_ino=None
        )
    state.write_text(json.dumps(record.to_dict()))
    client = live.NativeTurboClient(paths=paths)
    proc = tmp_path / "proc"
    for pid, start in record.pids:
        folder = proc / str(pid)
        folder.mkdir(parents=True)
        zombie = pid == secondary
        uid = os.geteuid() + int(zombie and fault == "uid")
        (folder / "status").write_text(f"Uid: {uid}\t{os.geteuid()}\t0\t0\n")
        mode = "Z" if zombie or fault == "all" else "S"
        if zombie:
            mode = {"live": "S", "dead": "X", "valid": "S", "unlink": "S"}.get(fault, mode)
            start += int(fault == "reuse")
        threads = 2 if zombie and fault == "threads" else 1
        (folder / "stat").write_text(f"{pid} (fake) {mode} " + "0 " * 16 + f"{threads} 0 {start}")
        rel = f"0::/{group.name}"
        if zombie:
            rel = {
                "path": f"0::/other/{group.name}",
                "alias": rel + " ",
                "ambiguous": rel + "\n0::/other",
            }.get(fault, rel)
        elif fault == "moved-live":
            rel = "0::/other"
        (folder / "cgroup").write_text(rel + "\n")
    if fault in {"valid", "unlink", "listed"}:
        members.write_text(f"{primary}\n{secondary}\n")
    if fault == "intent":
        intent = pool._write_thaw_intent(
            paths.native_freeze_dir,
            clean_dev=live.NAME,
            state_file=state,
            record_sha256=pool.hash_freeze_record_bytes(state.read_bytes()),
            record_fingerprint=pool.freeze_record_fingerprint(record),
            device_uuid=UID,
        )
    if fault == "duplicate":
        members.write_text(f"{primary}\n{primary}\n")
    if fault == "swap":
        members.write_text(f"{primary}\n{foreign}\n")
    if fault == "all":
        members.write_text("")
    if fault == "missing":
        (folder / "stat").unlink()
    if fault == "unreadable":
        (folder / "cgroup").unlink()
    if fault in {"lost", "late-loss"}:
        original_open = os.open

        def lose_identity(path: Path, *args: object, **kwargs: object) -> int:
            fd = original_open(path, *args, **kwargs)
            if path == (folder / "cgroup" if fault == "lost" else "cgroup.procs"):
                (folder / "stat").unlink(missing_ok=True)
            return fd

        monkeypatch.setattr(os, "open", lose_identity)
    if fault == "gone":
        group.rename(tmp_path / "old")
        group.mkdir()
        control.write_text("1\n")
    if fault in {"unlink", "z-unlink"}:
        unlink = Path.unlink

        def fail(path: Path, **kw: bool) -> None:
            if path == state:
                if fault == "unlink":
                    members.write_text(f"{foreign}\n")
                raise PermissionError
            unlink(path, **kw)

        monkeypatch.setattr(Path, "unlink", fail)
        monkeypatch.setattr(
            pool, "_finalize_in_place_invalidation", lambda *a, **kw: ("failed", PermissionError())
        )

    def thaw() -> None:
        client.thaw_device(
            live.NAME,
            expected_uuid=UID,
            expected_record=record,
            cgroup_root=tmp_path,
            proc_root=tmp_path / "proc",
            expected_cgroup=pin,
        )

    if fault in {"refreeze", "reaped"}:
        from unittest.mock import Mock

        (group / "cgroup.events").write_text("populated 1\nfrozen 1\n")
        survivor = proc / str(primary)
        (survivor / "cmdline").write_bytes(b"/usr/bin/x86sim\0--helper\0")
        (survivor / "environ").write_bytes(f"SIMULATOR_UDID={UID}\0".encode())
        monkeypatch.setattr(client, "_probe_device_uuid", Mock(return_value=UID))
        monkeypatch.setattr(
            client,
            "_collect_ps_discovery_hints",
            Mock(return_value=([primary, secondary], frozenset({UID}), dict(record.pids))),
        )
        thaw()
        if fault == "reaped":
            folder.rename(tmp_path / "reaped")
        second = client.freeze_device(
            live.NAME,
            proc_root=proc,
            cgroup_root=tmp_path,
            expected_uuid=UID,
            exclusive_cgroup=True,
            require_cgroup=True,
            expected_cgroup=pin,
        )
        assert second.pids == record.pids[:1]
        assert control.read_text() == "1\n"
        assert client.list_frozen_devices(strict=True) == [second]
        return
    if fault in {"valid", "zombie"}:
        thaw()
        assert not state.exists()
    else:
        with pytest.raises(IphoneBridgeError):
            thaw()
        assert state.exists()
        if fault == "intent":
            assert intent.exists()
        if fault not in {"unlink", "z-unlink"}:
            assert json.loads(state.read_text()) == record.to_dict()
        if fault in {"unlink", "z-unlink"}:
            assert client.list_frozen_devices(strict=True)[0].thaw_recovery_needed
    assert control.read_text() == (
        "0\n" if fault in {"valid", "unlink", "zombie", "z-unlink"} else "1\n"
    )

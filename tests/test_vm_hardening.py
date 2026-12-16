"""VM lifecycle races and protocol deadlines using local fixtures only."""

from __future__ import annotations

import contextlib
import os
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from simbox import benchmark, macos27, qmp
from simbox.core.fs import vm_lifecycle_lock
from simbox.errors import QmpError, VmError
from simbox.optimize import orchestrator, pinning, toml_config
from simbox.paths import SimboxPaths
from simbox.vm import VmManager


@pytest.fixture
def manager(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> VmManager:
    mgr = VmManager(SimboxPaths(tmp_path / "home"))
    monkeypatch.setattr(mgr, "vm_dir", lambda _: tmp_path)
    monkeypatch.setattr(mgr, "_require_reims_ctl", lambda: tmp_path / "reims-ctl")
    return mgr


def test_eacs_does_not_stop_competing_start(
    manager: VmManager, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stop = MagicMock()
    monkeypatch.setattr(manager, "stop_vm", stop)
    monkeypatch.setattr(manager, "set_logs", MagicMock())
    with (
        vm_lifecycle_lock(tmp_path, action="competing start"),
        pytest.raises(VmError, match="in progress"),
    ):
        macos27.orchestrate_eacs_first_boot(manager, "test", take_snapshots=False)
    stop.assert_not_called()


def test_all_vm_config_writers_share_the_start_lock(
    manager: VmManager, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "vm.toml"
    original = 'profile = "q35-x86_64"\n[q35]\ncpu_flags = ""\n'
    path.write_text(original)
    runner = MagicMock()
    monkeypatch.setattr(manager, "_run_cmd", runner)
    with vm_lifecycle_lock(tmp_path, action="competing update"):
        with pytest.raises(VmError, match="in progress"):
            toml_config.update_vm_toml_cpu_flags(tmp_path, ["+rdpid"])
        with pytest.raises(VmError, match="in progress"):
            toml_config.update_vm_toml_extra_env(tmp_path, {"A": "B"})
        with pytest.raises(VmError, match="in progress"):
            manager.set_vm_options("test", env_vars={"A": "B"})
        with pytest.raises(VmError, match="in progress"):
            manager.set_logs("test")
    runner.assert_not_called()
    assert path.read_text() == original
    assert toml_config.update_vm_toml_cpu_flags(tmp_path, ["+rdpid"])[0]
    toml_config.update_vm_toml_extra_env(tmp_path, {"A": "B"})
    assert "+rdpid" in path.read_text() and 'A = "B"' in path.read_text()


def test_optimizer_rechecks_liveness_under_lock(
    manager: VmManager, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "vm.toml"
    original = 'profile = "q35-x86_64"\n[q35]\n'
    path.write_text(original)
    checks = []

    def live(*args: Any, **kwargs: Any) -> int | None:
        checks.append(1)
        if len(checks) == 1:
            return None
        with (
            pytest.raises(VmError, match="in progress"),
            vm_lifecycle_lock(tmp_path, action="start"),
        ):
            pytest.fail("offline check ran outside lock")
        return 100

    runner = MagicMock()
    monkeypatch.setattr(manager, "_run_cmd", runner)
    monkeypatch.setattr(orchestrator, "resolve_live_vm_pid", live)
    with pytest.raises(VmError, match="running"):
        orchestrator.optimize_vm(manager, "test", cpus=2, mounts_path=tmp_path / "mounts")
    runner.assert_not_called()
    assert path.read_text() == original


@pytest.mark.parametrize("elapsed", [0.75, 1.25])
def test_initial_pinning_shares_handshake_budget(
    manager: VmManager, monkeypatch: pytest.MonkeyPatch, elapsed: float
) -> None:
    now = [10.0]
    session = MagicMock(timeout=1.0)
    session.query_cpus.return_value = []

    @contextlib.contextmanager
    def connect(_name: str, *, timeout: float) -> Iterator[Any]:
        assert timeout == 1.0
        now[0] += elapsed
        yield session

    monkeypatch.setattr(pinning.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(pinning, "resolve_live_vm_pid", lambda *_a, **_kw: 101)
    monkeypatch.setattr(manager, "qmp_session", connect)
    with pytest.raises(VmError, match="timed out" if elapsed > 1 else "no guest vCPUs"):
        pinning.pin_vm_threads(manager, "test", qmp_timeout=1.0)
    if elapsed > 1:
        session.query_cpus.assert_not_called()
    else:
        assert session.timeout == 0.25


def test_out_of_range_pid_never_reaches_kill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "qemu.pid").write_text("9" * 40)
    kill = MagicMock()
    monkeypatch.setattr(os, "kill", kill)
    assert not macos27.is_vm_process_running(tmp_path)
    assert pinning.resolve_live_vm_pid(tmp_path) is None
    kill.assert_not_called()


@pytest.mark.parametrize("option", ["-enable-kvm", "-accel kvm", "-machine vmapple,accel=kvm"])
def test_arm64_kvm_does_not_report_emulation(option: str) -> None:
    arch, accel = benchmark._detect_arch_and_accel_from_qemu_log(f"qemu-system-aarch64 {option}")
    assert (arch, accel) == ("arm64", "kvm")
    gpu = benchmark.GpuTelemetry(gpu_name="GPU")
    verdict, notes = benchmark.classify_smooth_verdict("arm64", 350, 620, gpu, accel=accel)
    assert verdict == "degraded" and all("TCG" not in note for note in notes)


def test_arm64_enable_kvm_inside_disk_filename_not_detected_as_kvm() -> None:
    arch, accel = benchmark._detect_arch_and_accel_from_qemu_log(
        "qemu-system-aarch64 -drive file=/vm/test-enable-kvm.img"
    )
    assert (arch, accel) == ("arm64", None)
    gpu = benchmark.GpuTelemetry(gpu_name="GPU")
    verdict, notes = benchmark.classify_smooth_verdict("arm64", 350, 620, gpu, accel=accel)
    assert verdict == "slow_tcg" and any("TCG" in note for note in notes)


def test_interrupted_and_oversize_numeric_qmp_replies_close_session(tmp_path: Path) -> None:
    client = qmp.QmpClient(tmp_path / "sock")
    prev_limit = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(4300)
    try:
        for response, error in [
            (KeyboardInterrupt(), KeyboardInterrupt),
            (b'{"return":' + b"9" * 10000 + b"}\n", QmpError),
        ]:
            sock = MagicMock()
            sock.send.side_effect = len
            sock.recv.side_effect = [response]
            client._sock = sock
            with pytest.raises(error):
                client.execute("query-status")
            assert not client.connected
            sock.close.assert_called_once()
    finally:
        sys.set_int_max_str_digits(prev_limit)


def test_click_interrupt_releases_button(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = qmp.QmpClient(tmp_path / "sock")
    execute = MagicMock()
    monkeypatch.setattr(client, "execute", execute)
    monkeypatch.setattr(qmp.time, "sleep", MagicMock(side_effect=KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        client.mouse_click()
    assert [call.args[1]["events"][0]["data"]["down"] for call in execute.call_args_list] == [
        True,
        False,
    ]


def test_screendump_protects_links_and_previous_file_on_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target, victim = tmp_path / "capture", tmp_path / "victim"
    victim.write_bytes(b"safe")
    target.symlink_to(victim)
    client = qmp.QmpClient(tmp_path / "sock", timeout=1.0)
    now = [1.0]
    monkeypatch.setattr(qmp.time, "monotonic", lambda: now[0])

    def dump(_cmd: str, args: dict[str, Any]) -> None:
        Path(args["filename"]).write_bytes(b"frame")
        now[0] += 2

    monkeypatch.setattr(client, "execute", dump)
    with pytest.raises(QmpError, match="Unsafe"):
        client.screendump(target)
    assert victim.read_bytes() == b"safe"
    target.unlink()
    target.write_bytes(b"old")
    with pytest.raises(QmpError, match="timed out"):
        client.screendump(target)
    assert target.read_bytes() == b"old"
    assert client.timeout == 1.0 and not list(tmp_path.glob(".simbox-stage*"))

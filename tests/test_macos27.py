from __future__ import annotations

import math
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from simbox.errors import VmError
from simbox.macos27 import (
    _LOG_CHUNK_BYTES,
    EacsMonitorResult,
    _AttemptLogState,
    detect_eacs_reset,
    is_vm_process_running,
    orchestrate_eacs_first_boot,
)
from simbox.paths import SimboxPaths
from simbox.vm import EacsResult, VmManager


class TestDetectEacsReset:
    def test_single_boot_double_ambrosia_version_does_not_trigger(self) -> None:
        serial = (
            "Ambrosia 0.1.3: early console\n"
            "Ambrosia 0.1.3 booting macOS 27.2.1 (26B131)\n"
            "ambrosia: entering the kernel at 0x103aa0480\n"
        )
        qemu_log = (
            "exec qemu-system-aarch64 \\\n"
            "  -trace qemu_system_shutdown_request \\\n"
            "  -display none\n"
        )
        detected, reason = detect_eacs_reset(serial, qemu_log, vm_running=True)
        assert detected is False
        assert reason == ""

    def test_vm_exited_triggers_first(self) -> None:
        detected, reason = detect_eacs_reset("", "", vm_running=False)
        assert (detected, reason) == (True, "vm_exited")

    def test_second_ambrosia_early_console_triggers_across_versions(self) -> None:
        serial = (
            "Ambrosia 0.1.4: early console\n"
            "ambrosia: entering the kernel\n"
            "Ambrosia 0.1.4: early console\n"
        )
        detected, reason = detect_eacs_reset(serial, "", vm_running=True)
        assert (detected, reason) == (True, "second_ambrosia_boot")

    @pytest.mark.parametrize(
        "marker",
        [
            "LocalPolicy holds no single policy",
            "can't read the boot objects",
            "boot failed: missing preboot manifest",
        ],
    )
    def test_eacs_boot_markers_trigger(self, marker: str) -> None:
        serial = f"Ambrosia 0.1.3: early console\n{marker}\n"
        detected, reason = detect_eacs_reset(serial, "", vm_running=True)
        assert (detected, reason) == (True, "eacs_boot_marker")

    def test_timestamped_and_untimestamped_qemu_shutdown_trace_triggers(self) -> None:
        qemu_log = (
            "  -trace qemu_system_shutdown_request \\\n"
            "----\n"
            "48291@1765200100.412345:qemu_system_shutdown_request reason=guest-reset\n"
        )
        detected, reason = detect_eacs_reset("Ambrosia 0.1.3: early console\n", qemu_log, True)
        assert (detected, reason) == (True, "qemu_shutdown_trace")

        untimestamped = (
            "exec qemu-system-aarch64 -trace qemu_system_shutdown_request\n"
            "----\n"
            "qemu_system_shutdown_request reason=guest-reset\n"
        )
        detected2, reason2 = detect_eacs_reset("", untimestamped, True)
        assert (detected2, reason2) == (True, "qemu_shutdown_trace")

        header_only = (
            "exec qemu-system-aarch64 -trace qemu_system_shutdown_request reason=ignored\n"
            "----\n"
            "normal qemu runtime line\n"
        )
        detected3, reason3 = detect_eacs_reset("", header_only, True)
        assert (detected3, reason3) == (False, "")


class TestOrchestrateEacsFirstBoot:
    def _make_vm_dir(self, tmp_path: Path, name: str = "macos27") -> tuple[VmManager, Path]:
        paths = SimboxPaths(home=tmp_path / "simbox")
        mgr = VmManager(paths)
        vm_dir = tmp_path / "vms" / name
        (vm_dir / "logs").mkdir(parents=True, exist_ok=True)
        return mgr, vm_dir

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"max_attempts": True},
            {"max_attempts": 0},
            {"timeout_seconds": True},
            {"timeout_seconds": 0.0},
            {"timeout_seconds": math.nan},
            {"timeout_seconds": math.inf},
            {"poll_interval": False},
            {"poll_interval": -1.0},
            {"poll_interval": math.nan},
            {"take_snapshots": 1},  # type: ignore[dict-item]
        ],
    )
    def test_validates_numeric_and_bool_parameters(
        self, tmp_path: Path, kwargs: dict[str, object]
    ) -> None:
        mgr, vm_dir = self._make_vm_dir(tmp_path)
        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            pytest.raises(VmError),
        ):
            orchestrate_eacs_first_boot(mgr, "macos27", **kwargs)  # type: ignore[arg-type]

    def test_single_attempt_success_with_snapshots(self, tmp_path: Path) -> None:
        mgr, vm_dir = self._make_vm_dir(tmp_path)
        serial_log = vm_dir / "logs" / "serial.log"
        qemu_log = vm_dir / "logs" / "qemu.log"

        tick = {"n": 0, "now": 100.0}

        def fake_clock() -> float:
            return tick["now"]

        def fake_sleep(dt: float) -> None:
            tick["now"] += dt
            tick["n"] += 1
            # After first sleep, guest resets and writes second Ambrosia early console
            serial_log.write_text(
                "Ambrosia 0.1.3: early console\n"
                "Ambrosia 0.1.3: early console\n"
                "LocalPolicy holds no single policy\n",
                encoding="utf-8",
            )

        def fake_start(name: str, *, headless: bool = False) -> str:
            assert headless is True
            serial_log.write_text("Ambrosia 0.1.3: early console\n", encoding="utf-8")
            qemu_log.write_text("  -trace qemu_system_shutdown_request \\\n", encoding="utf-8")
            return "started"

        snapshots_taken: list[str] = []

        def fake_snap_list(_name: str) -> str:
            if not snapshots_taken:
                return "macos27 has no snapshots: disk.img\n"
            rows = "\n".join(f"{s}  2026-12-08 19:00:00  1.0 GiB" for s in snapshots_taken)
            return f"name  taken  space\n{rows}\n"

        def fake_snap_take(_name: str, snap_name: str) -> str:
            snapshots_taken.append(snap_name)
            return f"took {snap_name}"

        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(mgr, "set_logs", return_value="") as mock_logs,
            patch.object(mgr, "snapshot_list", side_effect=fake_snap_list),
            patch.object(mgr, "snapshot_take", side_effect=fake_snap_take),
            patch.object(mgr, "start_vm", side_effect=fake_start),
            patch.object(mgr, "stop_vm", return_value="stopped") as mock_stop,
            patch.object(
                mgr,
                "finish_eacs",
                return_value=EacsResult("macos27", True, False, "EACS done"),
            ),
            patch("simbox.macos27.is_vm_process_running", return_value=True),
        ):
            res = orchestrate_eacs_first_boot(
                mgr,
                "macos27",
                max_attempts=3,
                timeout_seconds=60.0,
                poll_interval=2.0,
                take_snapshots=True,
                sleep_fn=fake_sleep,
                clock_fn=fake_clock,
            )

        assert isinstance(res, EacsMonitorResult)
        assert res.completed is True
        assert res.attempts == 1
        assert res.snapshot_taken is True
        assert res.elapsed_seconds == 2.0
        assert "LocalPolicy holds no single policy" in res.serial_tail
        assert res.to_dict()["completed"] is True
        mock_logs.assert_called_once_with("macos27", enabled=True)
        mock_stop.assert_called_once_with("macos27", force=True)
        assert snapshots_taken == ["post-restore", "post-eacs"]

    def test_retries_when_finish_eacs_needs_another_boot(self, tmp_path: Path) -> None:
        mgr, vm_dir = self._make_vm_dir(tmp_path)
        serial_log = vm_dir / "logs" / "serial.log"
        attempt_counter = {"n": 0}

        def fake_start(_name: str, *, headless: bool = False) -> str:
            attempt_counter["n"] += 1
            # Simulate log rotation / fresh serial output on each boot attempt.
            serial_log.write_text(
                f"attempt {attempt_counter['n']}\n"
                "Ambrosia 0.1.4: early console\n"
                "Ambrosia 0.1.4: early console\n",
                encoding="utf-8",
            )
            return "started"

        finish_results = [
            EacsResult("macos27", False, True, "boot it once more"),
            EacsResult("macos27", True, False, "done on second boot"),
        ]

        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(mgr, "set_logs", return_value=""),
            patch.object(mgr, "start_vm", side_effect=fake_start) as mock_start,
            patch.object(mgr, "stop_vm", return_value="stopped") as mock_stop,
            patch.object(mgr, "finish_eacs", side_effect=finish_results),
            patch("simbox.macos27.is_vm_process_running", return_value=True),
        ):
            res = orchestrate_eacs_first_boot(
                mgr,
                "macos27",
                max_attempts=3,
                timeout_seconds=60.0,
                poll_interval=1.0,
                take_snapshots=False,
                sleep_fn=lambda _dt: None,
                clock_fn=lambda: 0.0,
            )

        assert res.completed is True
        assert res.attempts == 2
        assert res.snapshot_taken is False
        assert mock_start.call_count == 2
        assert mock_stop.call_count == 2

    def test_stale_preexisting_serial_log_does_not_false_trigger(self, tmp_path: Path) -> None:
        mgr, vm_dir = self._make_vm_dir(tmp_path)
        serial_log = vm_dir / "logs" / "serial.log"
        serial_log.write_text(
            "Ambrosia 0.1.3: early console\n"
            "Ambrosia 0.1.3: early console\n"
            "LocalPolicy holds no single policy\n",
            encoding="utf-8",
        )
        now = {"t": 0.0}

        def clock() -> float:
            return now["t"]

        def sleeper(dt: float) -> None:
            now["t"] += dt

        mock_stop = MagicMock(return_value="stopped")
        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(mgr, "set_logs", return_value=""),
            patch.object(mgr, "start_vm", return_value="started"),
            patch.object(mgr, "stop_vm", mock_stop),
            patch("simbox.macos27.is_vm_process_running", return_value=True),
            pytest.raises(VmError, match="Timed out after 5s"),
        ):
            orchestrate_eacs_first_boot(
                mgr,
                "macos27",
                max_attempts=1,
                timeout_seconds=5.0,
                poll_interval=2.0,
                take_snapshots=False,
                sleep_fn=sleeper,
                clock_fn=clock,
            )
        mock_stop.assert_called_once_with("macos27", force=True)

    def test_keyboard_interrupt_stops_started_vm(self, tmp_path: Path) -> None:
        mgr, vm_dir = self._make_vm_dir(tmp_path)
        mock_stop = MagicMock(return_value="stopped")

        def interrupt_sleep(_dt: float) -> None:
            raise KeyboardInterrupt

        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(mgr, "set_logs", return_value=""),
            patch.object(mgr, "start_vm", return_value="started"),
            patch.object(mgr, "stop_vm", mock_stop),
            patch("simbox.macos27.is_vm_process_running", return_value=True),
            pytest.raises(KeyboardInterrupt),
        ):
            orchestrate_eacs_first_boot(
                mgr,
                "macos27",
                max_attempts=1,
                timeout_seconds=60.0,
                poll_interval=1.0,
                take_snapshots=False,
                sleep_fn=interrupt_sleep,
                clock_fn=lambda: 0.0,
            )
        mock_stop.assert_called_once_with("macos27", force=True)

    def test_snapshot_taken_is_false_when_post_eacs_already_exists(self, tmp_path: Path) -> None:
        mgr, vm_dir = self._make_vm_dir(tmp_path)
        existing_snaps = (
            "name  taken  space\n"
            "post-restore  2026-12-08 19:00:00  1.0 GiB\n"
            "post-eacs  2026-12-08 19:05:00  1.0 GiB\n"
        )

        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(mgr, "set_logs", return_value=""),
            patch.object(mgr, "snapshot_list", return_value=existing_snaps),
            patch.object(mgr, "snapshot_take") as mock_take,
            patch.object(mgr, "start_vm", return_value="started"),
            patch.object(mgr, "stop_vm", return_value="stopped"),
            patch.object(
                mgr,
                "finish_eacs",
                return_value=EacsResult("macos27", True, False, "done"),
            ),
            patch("simbox.macos27.is_vm_process_running", return_value=False),
        ):
            res = orchestrate_eacs_first_boot(
                mgr,
                "macos27",
                max_attempts=1,
                timeout_seconds=60.0,
                poll_interval=1.0,
                take_snapshots=True,
                sleep_fn=lambda _dt: None,
                clock_fn=lambda: 0.0,
            )
        assert res.completed is True
        assert res.snapshot_taken is False
        mock_take.assert_not_called()

    def test_stop_after_reset_suppresses_already_stopped_when_process_gone(
        self, tmp_path: Path
    ) -> None:
        mgr, vm_dir = self._make_vm_dir(tmp_path)
        serial_log = vm_dir / "logs" / "serial.log"
        running_states = iter([True, False])

        def fake_start(_name: str, *, headless: bool = False) -> str:
            serial_log.write_text(
                "Ambrosia 0.1.4: early console\nAmbrosia 0.1.4: early console\n",
                encoding="utf-8",
            )
            return "started"

        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(mgr, "set_logs", return_value=""),
            patch.object(mgr, "start_vm", side_effect=fake_start),
            patch.object(mgr, "stop_vm", side_effect=VmError("VM is not running")),
            patch.object(
                mgr,
                "finish_eacs",
                return_value=EacsResult("macos27", True, False, "done"),
            ),
            patch(
                "simbox.macos27.is_vm_process_running",
                side_effect=lambda _d: next(running_states),
            ),
        ):
            res = orchestrate_eacs_first_boot(
                mgr,
                "macos27",
                max_attempts=1,
                timeout_seconds=60.0,
                poll_interval=1.0,
                take_snapshots=False,
                sleep_fn=lambda _dt: None,
                clock_fn=lambda: 0.0,
            )
        assert res.completed is True

    def test_exhausted_attempts_raises_vm_error(self, tmp_path: Path) -> None:
        mgr, vm_dir = self._make_vm_dir(tmp_path)
        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(mgr, "set_logs", return_value=""),
            patch.object(mgr, "start_vm", return_value="started"),
            patch.object(mgr, "stop_vm", return_value="stopped"),
            patch.object(
                mgr,
                "finish_eacs",
                return_value=EacsResult("macos27", False, True, "boot it once more"),
            ),
            patch("simbox.macos27.is_vm_process_running", return_value=False),
            pytest.raises(VmError, match="after 2 attempt"),
        ):
            orchestrate_eacs_first_boot(
                mgr,
                "macos27",
                max_attempts=2,
                timeout_seconds=60.0,
                poll_interval=1.0,
                take_snapshots=False,
                sleep_fn=lambda _dt: None,
                clock_fn=lambda: 0.0,
            )

    def test_hard_failure_raises_vm_error(self, tmp_path: Path) -> None:
        mgr, vm_dir = self._make_vm_dir(tmp_path)
        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(mgr, "set_logs", return_value=""),
            patch.object(mgr, "start_vm", return_value="started"),
            patch.object(mgr, "stop_vm", side_effect=VmError("VM is not running")),
            patch.object(
                mgr,
                "finish_eacs",
                return_value=EacsResult("macos27", False, False, "restore the vm again"),
            ),
            patch("simbox.macos27.is_vm_process_running", return_value=False),
            pytest.raises(VmError, match="restore the vm again"),
        ):
            orchestrate_eacs_first_boot(
                mgr,
                "macos27",
                max_attempts=2,
                timeout_seconds=60.0,
                poll_interval=1.0,
                take_snapshots=False,
                sleep_fn=lambda _dt: None,
                clock_fn=lambda: 0.0,
            )

    def test_timeout_stops_vm_and_raises_vm_error(self, tmp_path: Path) -> None:
        mgr, vm_dir = self._make_vm_dir(tmp_path)
        now = {"t": 0.0}

        def clock() -> float:
            return now["t"]

        def sleeper(dt: float) -> None:
            now["t"] += dt

        mock_stop = MagicMock(return_value="stopped")
        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(mgr, "set_logs", return_value=""),
            patch.object(mgr, "start_vm", return_value="started"),
            patch.object(mgr, "stop_vm", mock_stop),
            patch("simbox.macos27.is_vm_process_running", return_value=True),
            pytest.raises(VmError, match="Timed out after 10s"),
        ):
            orchestrate_eacs_first_boot(
                mgr,
                "macos27",
                max_attempts=1,
                timeout_seconds=10.0,
                poll_interval=4.0,
                take_snapshots=False,
                sleep_fn=sleeper,
                clock_fn=clock,
            )

        mock_stop.assert_called_once_with("macos27", force=True)

    def test_is_vm_process_running_checks_pidfile_proc_stat_and_cmdline(
        self, tmp_path: Path
    ) -> None:
        vm_dir = tmp_path / "vm"
        vm_dir.mkdir()
        pid_file = vm_dir / "qemu.pid"
        assert is_vm_process_running(vm_dir) is False
        pid_file.write_text("not-a-pid\n", encoding="utf-8")
        assert is_vm_process_running(vm_dir) is False
        pid_file.write_text("-5\n", encoding="utf-8")
        assert is_vm_process_running(vm_dir) is False

        pid_file.write_text("424242\n", encoding="utf-8")
        with patch("simbox.macos27.os.kill", side_effect=ProcessLookupError):
            assert is_vm_process_running(vm_dir) is False

        # PermissionError (PID reused by another user/root) -> False
        with patch("simbox.macos27.os.kill", side_effect=PermissionError):
            assert is_vm_process_running(vm_dir) is False

        real_read_text = Path.read_text
        real_read_bytes = Path.read_bytes

        def _mock_proc(stat_content: str | None, cmdline_content: bytes | None):
            def fake_read_text(self: Path, *args: object, **kwargs: object) -> str:
                if str(self) == "/proc/424242/stat":
                    if stat_content is None:
                        raise FileNotFoundError("gone")
                    return stat_content
                return real_read_text(self, *args, **kwargs)  # type: ignore[arg-type]

            def fake_read_bytes(self: Path) -> bytes:
                if str(self) == "/proc/424242/cmdline":
                    if cmdline_content is None:
                        raise FileNotFoundError("gone")
                    return cmdline_content
                return real_read_bytes(self)

            return fake_read_text, fake_read_bytes

        # Zombie process -> False
        ft, fb = _mock_proc(
            "424242 (qemu-system-aa) Z 1 1 1",
            b"qemu\x00-pidfile\x00" + str(pid_file).encode(),
        )
        with (
            patch("simbox.macos27.os.kill", return_value=None),
            patch.object(Path, "read_text", ft),
            patch.object(Path, "read_bytes", fb),
        ):
            assert is_vm_process_running(vm_dir) is False

        # Missing /proc/pid/stat -> False
        ft, fb = _mock_proc(None, b"qemu\x00-pidfile\x00" + str(pid_file).encode())
        with (
            patch("simbox.macos27.os.kill", return_value=None),
            patch.object(Path, "read_text", ft),
            patch.object(Path, "read_bytes", fb),
        ):
            assert is_vm_process_running(vm_dir) is False

        # PID reused by non-QEMU or different VM -> False
        ft, fb = _mock_proc("424242 (python3) S 1 1 1", b"/usr/bin/python3\x00script.py\x00")
        with (
            patch("simbox.macos27.os.kill", return_value=None),
            patch.object(Path, "read_text", ft),
            patch.object(Path, "read_bytes", fb),
        ):
            assert is_vm_process_running(vm_dir) is False

        other_pid = str(tmp_path / "vm2" / "qemu.pid").encode()
        ft, fb = _mock_proc(
            "424242 (qemu) S 1 1 1",
            b"qemu-system-aarch64\x00-pidfile\x00" + other_pid,
        )
        with (
            patch("simbox.macos27.os.kill", return_value=None),
            patch.object(Path, "read_text", ft),
            patch.object(Path, "read_bytes", fb),
        ):
            assert is_vm_process_running(vm_dir) is False

        # Matching live QEMU process -> True
        ft, fb = _mock_proc(
            "424242 (qemu) S 1 1 1",
            b"/opt/qemu/bin/qemu-system-aarch64\x00-pidfile\x00" + str(pid_file).encode() + b"\x00",
        )
        with (
            patch("simbox.macos27.os.kill", return_value=None),
            patch.object(Path, "read_text", ft),
            patch.object(Path, "read_bytes", fb),
        ):
            assert is_vm_process_running(vm_dir) is True

    def test_incremental_log_retains_first_ambrosia_past_max_log_cap_and_split_lines(
        self, tmp_path: Path
    ) -> None:
        mgr, vm_dir = self._make_vm_dir(tmp_path)
        serial_log = vm_dir / "logs" / "serial.log"
        poll_step = {"n": 0}

        def fake_start(_name: str, *, headless: bool = False) -> str:
            # Start with a partial first banner (no trailing newline yet)
            serial_log.write_text("Ambrosia 0.1.4: early ", encoding="utf-8")
            return "started"

        now = {"t": 0.0}

        def fake_clock() -> float:
            return now["t"]

        def fake_sleep(dt: float) -> None:
            now["t"] += dt
            poll_step["n"] += 1
            if poll_step["n"] == 1:
                # Finish the first banner line, then append >4 MiB of filler so the first
                # banner scrolls completely past _MAX_LOG_READ_BYTES (2 MiB).
                with serial_log.open("a", encoding="utf-8") as fh:
                    fh.write("console\n")
                    fh.write(("filler log line padding 0123456789abcdef\n") * 110_000)
            elif poll_step["n"] == 2:
                # Confirm a single banner + >4 MiB filler has NOT false-triggered yet,
                # then append the second boot banner.
                with serial_log.open("a", encoding="utf-8") as fh:
                    fh.write("Ambrosia 0.1.4: early console\n")

        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(mgr, "set_logs", return_value=""),
            patch.object(mgr, "start_vm", side_effect=fake_start),
            patch.object(mgr, "stop_vm", return_value="stopped"),
            patch.object(
                mgr,
                "finish_eacs",
                return_value=EacsResult("macos27", True, False, "done"),
            ),
            patch("simbox.macos27.is_vm_process_running", return_value=True),
        ):
            res = orchestrate_eacs_first_boot(
                mgr,
                "macos27",
                max_attempts=1,
                timeout_seconds=60.0,
                poll_interval=1.0,
                take_snapshots=False,
                sleep_fn=fake_sleep,
                clock_fn=fake_clock,
            )

        assert res.completed is True
        assert poll_step["n"] == 2
        assert res.elapsed_seconds == 2.0
        assert serial_log.stat().st_size > 4 * 1024 * 1024
        assert "second_ambrosia_boot" in res.message
        assert "Ambrosia 0.1.4: early console" in res.serial_tail
        assert len(res.serial_tail) <= 2000

        # Direct pure helper remains backwards-compatible with prior accumulated counts
        assert detect_eacs_reset("", "", True, ambrosia_early_console_count=2) == (
            True,
            "second_ambrosia_boot",
        )
        assert detect_eacs_reset(
            "Ambrosia 0.1.4: early console\n", "", True, ambrosia_early_console_count=1
        ) == (True, "second_ambrosia_boot")

    def test_partial_lines_spanning_over_4kib_spaces_preserve_ambrosia_and_qemu_matches(
        self, tmp_path: Path
    ) -> None:
        serial_log = tmp_path / "serial.log"
        qemu_log = tmp_path / "qemu.log"
        state = _AttemptLogState.from_paths(serial_log, qemu_log)

        # 1. Ambrosia prefix separated by >4 KiB spaces across multiple chunk polls
        serial_log.write_text("Ambrosia " + (" " * 5000), encoding="utf-8")
        assert state.poll(serial_log, qemu_log) is False
        assert state.ambrosia_early_console_count == 0
        assert state.serial_cursor.pending_ambrosia_prefix

        with serial_log.open("a", encoding="utf-8") as fh:
            fh.write("0.1.4:" + (" " * 5000))
        assert state.poll(serial_log, qemu_log) is False
        assert state.ambrosia_early_console_count == 0
        assert state.serial_cursor.pending_ambrosia_prefix

        with serial_log.open("a", encoding="utf-8") as fh:
            fh.write("early console\n")
        assert state.poll(serial_log, qemu_log) is False
        assert state.ambrosia_early_console_count == 1
        assert state.serial_cursor.pending_ambrosia_prefix == ""

        # 2. A >4 KiB non-separator line ending in '----' must NOT falsely trigger separator,
        #    while a real post-separator qemu_system_shutdown_request + >4 KiB spaces + reason=
        #    MUST be detected cleanly across chunk polls.
        qemu_log.write_text(
            "exec qemu-system-aarch64 -trace qemu_system_shutdown_request reason=ignored\n"
            + ("x" * 5000),
            encoding="utf-8",
        )
        assert state.poll(serial_log, qemu_log) is False
        with qemu_log.open("a", encoding="utf-8") as fh:
            fh.write("----\n")
        assert state.poll(serial_log, qemu_log) is False
        assert state.qemu_cursor.saw_qemu_separator is False

        with qemu_log.open("a", encoding="utf-8") as fh:
            fh.write("----\n")
            fh.write("qemu_system_shutdown_request" + (" " * 5000))
        assert state.poll(serial_log, qemu_log) is False
        assert state.qemu_cursor.saw_qemu_separator is True
        assert state.shutdown_trace_seen is False
        assert state.qemu_cursor.pending_qemu_shutdown_prefix

        with qemu_log.open("a", encoding="utf-8") as fh:
            fh.write("reason=guest-reset\n")
        assert state.poll(serial_log, qemu_log) is False
        assert state.shutdown_trace_seen is True
        assert state.qemu_cursor.pending_qemu_shutdown_prefix == ""

    def test_poll_stops_cleanly_on_deadline_between_chunks_and_orchestrator_enforces_deadline(
        self, tmp_path: Path
    ) -> None:
        # 1. Multi-chunk log stops mid-file when deadline expires, preserving cursor offset
        serial_log = tmp_path / "serial-big.log"
        qemu_log = tmp_path / "qemu-big.log"
        state = _AttemptLogState.from_paths(serial_log, qemu_log)

        filler_chunk = ("a" * 1023 + "\n") * ((_LOG_CHUNK_BYTES // 1024) + 1)
        serial_log.write_text(
            filler_chunk + filler_chunk + "Ambrosia 0.1.4: early console\n",
            encoding="utf-8",
        )
        total_size = serial_log.stat().st_size
        assert total_size > 2 * _LOG_CHUNK_BYTES

        ticks = {"n": 0}

        def expiring_clock() -> float:
            # First two checks (entry + chunk 1) are before deadline; chunk 2 hits deadline!
            ticks["n"] += 1
            return 1.0 if ticks["n"] <= 2 else 10.0

        timed_out = state.poll(serial_log, qemu_log, deadline=10.0, clock_fn=expiring_clock)
        assert timed_out is True
        assert 0 < state.serial_cursor.offset < total_size
        assert state.ambrosia_early_console_count == 0

        # Resuming with no deadline finishes from the intact cursor offset and sees the banner
        assert state.poll(serial_log, qemu_log, deadline=None) is False
        assert state.serial_cursor.offset == total_size
        assert state.ambrosia_early_console_count == 1

        # 2. orchestrate_eacs_first_boot must NOT accept a reset once deadline has expired
        mgr, vm_dir = self._make_vm_dir(tmp_path)
        vm_serial = vm_dir / "logs" / "serial.log"
        now = {"t": 0.0}

        def fake_start(_name: str, *, headless: bool = False) -> str:
            vm_serial.write_text(
                filler_chunk + filler_chunk + "Ambrosia 0.1.4: early console\n"
                "Ambrosia 0.1.4: early console\n",
                encoding="utf-8",
            )
            return "started"

        clock_calls = {"n": 0}

        def orch_clock() -> float:
            clock_calls["n"] += 1
            # Advance past deadline during chunked polling of the huge serial log
            if clock_calls["n"] >= 5:
                now["t"] = 20.0
            return now["t"]

        mock_stop = MagicMock(return_value="stopped")
        with (
            patch.object(mgr, "vm_dir", return_value=vm_dir),
            patch.object(mgr, "set_logs", return_value=""),
            patch.object(mgr, "start_vm", side_effect=fake_start),
            patch.object(mgr, "stop_vm", mock_stop),
            patch("simbox.macos27.is_vm_process_running", return_value=True),
            pytest.raises(VmError, match="Timed out after 10s"),
        ):
            orchestrate_eacs_first_boot(
                mgr,
                "macos27",
                max_attempts=1,
                timeout_seconds=10.0,
                poll_interval=1.0,
                take_snapshots=False,
                sleep_fn=lambda dt: now.__setitem__("t", now["t"] + dt),
                clock_fn=orch_clock,
            )
        mock_stop.assert_called_once_with("macos27", force=True)

    def test_ambrosia_poll_stays_linear_on_large_spaces_and_preserves_split_eacs_marker(
        self, tmp_path: Path
    ) -> None:
        import time

        serial_log = tmp_path / "serial.log"
        qemu_log = tmp_path / "qemu.log"
        serial_log.write_text("", encoding="utf-8")
        qemu_log.write_text("", encoding="utf-8")
        state = _AttemptLogState.from_paths(serial_log, qemu_log)

        # 1. Pathological 30 KiB spaces after "Ambrosia " must stay linear (<250ms, no ReDoS)
        t0 = time.perf_counter()
        with serial_log.open("a", encoding="utf-8") as fh:
            fh.write("Ambrosia " + (" " * 30_000) + "boot failed")
        state.poll(serial_log, qemu_log)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 250.0, f"Regex stalled for {elapsed_ms:.1f} ms"
        assert state.ambrosia_early_console_count == 0

        # 2. Completing pending Ambrosia across the boundary must also detect split "boot failed:"
        with serial_log.open("a", encoding="utf-8") as fh:
            fh.write(": early console\n")
        state.poll(serial_log, qemu_log)
        assert state.ambrosia_early_console_count == 1
        assert state.eacs_marker_seen is True

        # 3. Repeated "Ambrosia " prefixes (with early console, trailing \r, or ': nope\r')
        #    must all complete in strictly linear time (<250ms each) through poll().
        for idx, payload in enumerate(
            [
                "Ambrosia " * 10_000 + "early console\n",
                "Ambrosia " * 10_000 + ": nope early console\n",
                "Ambrosia " * 5_000 + "0.1\r",
                "Ambrosia " * 10_000 + ": nope\r",
                "Ambrosia " * 4_000 + "x\rfoo: early",
            ]
        ):
            s_path = tmp_path / f"rep-serial-{idx}.log"
            q_path = tmp_path / f"rep-qemu-{idx}.log"
            s_path.write_text("", encoding="utf-8")
            q_path.write_text("", encoding="utf-8")
            rep_state = _AttemptLogState.from_paths(s_path, q_path)
            s_path.write_text(payload, encoding="utf-8")
            t_start = time.perf_counter()
            rep_state.poll(s_path, q_path)
            dt_ms = (time.perf_counter() - t_start) * 1000.0
            assert dt_ms < 250.0, f"Repeated Ambrosia case {idx} stalled for {dt_ms:.1f} ms"
            assert rep_state.ambrosia_early_console_count == 0

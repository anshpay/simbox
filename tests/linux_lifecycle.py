"""Manual integration test. See docs/engineering/linux-lifecycle.md."""

from __future__ import annotations

import argparse
import logging
import os
import sys
import time
from pathlib import Path
from uuid import UUID

from simbox.errors import IphoneBridgeError
from simbox.native.client import NativeSimulatorClient
from simbox.native.models import (
    X86SimDevice,
    read_x86sim_device_udid_from_path,
    resolve_x86sim_device_uuid,
)
from simbox.paths import SimboxPaths
from simbox.turbo.client import NativeTurboClient
from simbox.turbo.freeze import (
    FrozenDeviceRecord,
    discover_device_pids,
    find_dedicated_cgroup,
)

NAME = "simbox-lifecycle"

# Only these exact lookup diagnostics are safe to publish in the run log.
SCOPE_REFUSALS = (
    "Dedicated cgroup required: no selected processes",
    "Dedicated cgroup required: unreadable process cgroup",
    "Dedicated cgroup required: multiple process cgroups",
    "Dedicated cgroup required: unavailable cgroup root",
    "Dedicated cgroup required: leaf does not match device name",
    "Dedicated cgroup required: child cgroup present",
    "Dedicated cgroup required: unverified cgroup member",
    "Dedicated cgroup required: membership or writable control validation failed",
)


def check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def observe(pin: tuple[Path, int, int], frozen: bool) -> None:
    deadline = time.monotonic() + 5
    while True:
        directory = os.open(pin[0].parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            st = os.fstat(directory)
            check((st.st_dev, st.st_ino) == pin[1:], "Changed event scope")
            with os.fdopen(
                os.open("cgroup.events", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
            ) as stream:
                events = stream.read().splitlines()
        finally:
            os.close(directory)
        if "populated 1" in events and f"frozen {int(frozen)}" in events:
            return
        check(time.monotonic() < deadline, f"Expected frozen={frozen}, got {events}")
        time.sleep(0.05)


def exercise(
    native: NativeSimulatorClient, turbo: NativeTurboClient, folder: Path, uid: str
) -> None:
    def inventory() -> X86SimDevice:
        rows = native.list_devices(timeout=10)
        check(len(rows) == 1, "Expected only the disposable device")
        row = rows[0]
        check(
            row.name == NAME
            and Path(row.path) == folder
            and folder.resolve(strict=True) == folder
            and read_x86sim_device_udid_from_path(folder) == uid
            and resolve_x86sim_device_uuid(row) == uid,
            "Disposable identity changed",
        )
        return row

    def wait(running: bool) -> None:
        deadline = time.monotonic() + 45
        while True:
            row = inventory()
            if running:
                if (
                    row.state.lower() in {"running", "booted"}
                    and row.home
                    and not row.hung
                    and row.responsive is not False
                ):
                    return
            elif (
                row.state.lower() in {"shutdown", "stopped", "off"}
                and not row.processes
                and not row.home
            ):
                return
            check(time.monotonic() < deadline, f"Expected running={running}, got {row.state}")
            time.sleep(0.2)

    def require_idle(stage: str) -> None:
        # Helpers can carry SIMULATOR_UDID without the device name.
        check(not discover_device_pids(NAME), f"Named device processes {stage}")
        check(not discover_device_pids(NAME, expected_uuid=uid), f"UUID-bound processes {stage}")

    def boot() -> None:
        started = time.monotonic()
        result = native.start_device(NAME, expected_uuid=uid, device_path=folder, home_timeout=240)
        result.require_ready()
        ready = time.monotonic()
        wait(True)
        sys.stdout.write(
            f"Boot API Home {ready - started:.2f}s, inventory Home "
            f"{time.monotonic() - started:.2f}s from start\n"
        )

    pin: tuple[Path, int, int] | None = None
    pending = False

    def verify_scope(record: FrozenDeviceRecord) -> None:
        check(record.device == NAME and record.device_uuid == uid, "Foreign freeze record")
        check(record.method == "cgroup_v2", "Unexpected signal freeze record")
        check(
            pin is not None
            and bool(record.pids)
            and (record.cgroup_freeze_file, record.cgroup_dev, record.cgroup_ino)
            == (str(pin[0]), *pin[1:]),
            "Unverified freeze scope",
        )

    def freeze() -> FrozenDeviceRecord:
        nonlocal pending
        if pin is None:
            raise RuntimeError("Missing preflight scope")
        pending = True
        record = turbo.freeze_device(
            NAME, exclusive_cgroup=True, require_cgroup=True, expected_uuid=uid, expected_cgroup=pin
        )
        verify_scope(record)
        check(
            turbo.list_frozen_devices(strict=True) == [record],
            "Missing dedicated freeze evidence",
        )
        observe(pin, True)
        return record

    def thaw(record: FrozenDeviceRecord) -> None:
        nonlocal pending
        verify_scope(record)
        check(pending, "Unexpected freeze scope during cleanup")
        result = turbo.thaw_device(
            NAME, expected_uuid=uid, expected_record=record, expected_cgroup=pin
        )
        check(result.get("cgroup_unfrozen") is True, "Thaw write not acknowledged")
        pending = False

    status = native.status(timeout=45)
    check(status.ready and status.can_boot_now, "Engine unavailable")
    initial = inventory()
    check(
        initial.installed
        and initial.state.lower() in {"stopped", "shutdown", "off"}
        and not initial.processes
        and not initial.home,
        "Device unavailable or active",
    )
    check(not turbo.list_frozen_devices(strict=True), "Existing freeze state")
    require_idle("before boot")
    stage = "boot"
    try:
        boot()
        stage = "scope discovery"
        pids = discover_device_pids(NAME, expected_uuid=uid)
        try:
            pin = find_dedicated_cgroup(pids, NAME, required=True)
        except IphoneBridgeError as exc:
            for refusal in SCOPE_REFUSALS:
                if exc.args == (refusal,):
                    sys.stderr.write(f"{refusal}\n")
                    break
            raise
        if pin is None:
            raise RuntimeError("No dedicated writable cgroup")
        observe(pin, False)
        stage = "first freeze"
        first = freeze()
        stage = "first thaw"
        thaw(first)
        # Regression #MAIN-2: no polling, inventory call or delay before refreeze.
        stage = "immediate refreeze"
        second = freeze()
        stage = "second thaw"
        thaw(second)
        stage = "second thaw observation"
        observe(pin, False)
        sys.stdout.write(
            "Immediate thaw write acknowledged and refreeze requested without polling\n"
        )
        # The immediate pair proves write ordering only. Observe both edges separately.
        for cycle in (1, 2):
            stage = f"cycle {cycle} freeze"
            record = freeze()
            stage = f"cycle {cycle} thaw"
            thaw(record)
            stage = f"cycle {cycle} observation"
            observe(pin, False)
            sys.stdout.write(f"Cycle {cycle} observed populated kernel frozen 1 then 0\n")
        stage = "Home check"
        wait(True)
        stage = "stop"
        native.stop_device(NAME, timeout=60)
        wait(False)
        stage = "reboot"
        require_idle("before reboot")
        # The next boot has no freezer writes and can have a different scope.
        pin = None
        boot()
    except BaseException:
        sys.stderr.write(f"Lifecycle failed during {stage}\n")
        raise
    finally:
        cleanup_stage = "inventory"
        try:
            inventory()
            records = turbo.list_frozen_devices(strict=True)
            check(len(records) <= 1, "Ambiguous freeze scope")
            for record in records:
                cleanup_stage = "thaw"
                thaw(record)
            cleanup_stage = "stop and verification"
            row = inventory()
            if row.state.lower() not in {"stopped", "shutdown", "off"} or row.processes:
                if pin is not None:
                    cleanup_stage = "thaw observation"
                    observe(pin, False)
                    cleanup_stage = "stop and verification"
                native.stop_device(NAME, timeout=60)
            wait(False)
            check(not turbo.list_frozen_devices(strict=True), "Freeze state remains")
            require_idle("after cleanup")
        except BaseException:
            sys.stderr.write(f"Cleanup failed during {cleanup_stage}, quarantine host\n")
            raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--exclusive-disposable-host", action="store_true", required=True)
    parser.add_argument("--home", type=Path, required=True)
    parser.add_argument("--device-folder", type=Path, required=True)
    parser.add_argument("--uuid", type=UUID, required=True)
    args = parser.parse_args()
    home, folder = args.home, args.device_folder
    check(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
    check(
        home.name.startswith("simbox-lifecycle-")
        and home.resolve(strict=True) == home
        and home.stat().st_uid == os.geteuid()
        and not home.stat().st_mode & 0o077,
        "Expected private disposable home",
    )
    root = home / ".local/share/x86sim"
    state = home / "state"
    binary = root / "cli/x86sim"
    for key, path in {
        "HOME": home,
        "SIMBOX_HOME": state,
        "X86SIM_ROOT": root,
        "X86SIM_SCRATCH": home / "cache",
    }.items():
        check(
            os.getenv(key) == str(path) and path.resolve() == path,
            f"Invalid isolated {key}",
        )
    check(
        os.getenv("SIMBOX_X86SIM_BIN") == str(binary)
        and binary.resolve(strict=True).is_relative_to(root)
        and binary.is_file()
        and os.access(binary, os.X_OK),
        "Invalid isolated engine",
    )
    check((home / "cache").is_dir(), "Missing scratch directory")
    check(
        folder.is_relative_to(root)
        and folder.resolve(strict=True) == folder
        and (folder / "sim.env").is_file(),
        "Expected disposable folder",
    )
    check(Path("/sys/fs/cgroup/cgroup.controllers").is_file(), "Requires cgroup v2")
    state.mkdir(mode=0o700)
    paths = SimboxPaths(home=state)
    native = NativeSimulatorClient(paths=paths, binary_path=binary)
    turbo = NativeTurboClient(paths=paths, binary_path=binary, list_devices_fn=native.list_devices)
    exercise(native, turbo, folder, str(args.uuid))
    sys.stdout.write("PASS linux-emulated x86sim lifecycle and cleanup\n")


if __name__ == "__main__":
    # Library warnings and tracebacks can carry host paths and process details.
    logging.disable(logging.CRITICAL)
    try:
        main()
    except (Exception, KeyboardInterrupt):
        raise SystemExit("Lifecycle aborted") from None

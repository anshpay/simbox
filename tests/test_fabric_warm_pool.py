"""Host-isolated tests for the cross-process warm pool scheduler."""

from __future__ import annotations

import fcntl
import json
import os
import socket
import stat
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from simbox.errors import FabricError
from simbox.fabric.drivers.linux_kvm_vm import LinuxKvmVmDriver
from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver
from simbox.fabric.interop import (
    SimlockLease,
    acquire_simlock_lease,
    release_simlock_lease,
)
from simbox.fabric.models import (
    MAX_DETAIL_LENGTH,
    BackendKind,
    DriverActionResult,
    HardwareProvenance,
)
from simbox.fabric.protocol import DriverRegistry, utc_now_iso
from simbox.fabric.warm_pool import (
    WARM_POOL_SCHEMA_VERSION,
    WarmPoolActionResult,
    WarmPoolSlot,
    WarmPoolSnapshot,
    acquire_warm_slot,
    canonical_slot_id,
    cool_pool_device,
    get_warm_pool_status,
    reconcile_warm_pool,
    release_warm_slot,
    validate_slot_id,
    warm_pool_device,
    warm_pool_lock,
    warm_pool_lock_path,
    warm_pool_state_path,
)
from simbox.paths import SimboxPaths
from simbox.turbo.freeze import FrozenDeviceRecord
from simbox.vm import VmWakeResult


class _FakeDriver:
    """In-memory configurable driver fake for warm pool backend tests."""

    def __init__(
        self,
        backend: BackendKind,
        *,
        devices: dict[str, dict[str, Any]] | None = None,
        provenance: HardwareProvenance = HardwareProvenance.LINUX_EMULATED,
        fail_boot: bool = False,
        fail_cool: bool = False,
        on_boot: Any = None,
        on_cool: Any = None,
    ) -> None:
        self._backend = backend
        self._provenance = provenance
        self._node_id = f"local-{backend.value}"
        self.devices: dict[str, dict[str, Any]] = dict(devices or {})
        self.calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []
        self.fail_boot = fail_boot
        self.fail_cool = fail_cool
        self.on_boot = on_boot
        self.on_cool = on_cool

    @property
    def backend(self) -> BackendKind:
        return self._backend

    @property
    def provenance(self) -> HardwareProvenance:
        return self._provenance

    @property
    def node_id(self) -> str:
        return self._node_id

    def list_devices(self) -> list[dict[str, Any]]:
        self.calls.append(("list_devices", (), {}))
        return [dict(v) for v in self.devices.values()]

    def boot_device(
        self, device_name: str, *, preset: str | None = None, dry_run: bool = False
    ) -> DriverActionResult:
        self.calls.append(("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run}))
        if self.on_boot is not None:
            self.on_boot(device_name)
        if self.fail_boot:
            return DriverActionResult(
                ok=False,
                backend=self._backend,
                node_id=self._node_id,
                action="boot-device",
                device=device_name,
                detail="Simulated boot failure",
            )
        prior = self.devices.get(device_name, {}).get("state", "Stopped")
        self.devices[device_name] = {"name": device_name, "state": "Running"}
        transition = "thawed" if str(prior).lower() == "frozen" else "started"
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="boot-device",
            device=device_name,
            detail=f"Booted {device_name}",
            data={"lifecycle_transition": transition},
        )

    def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
        self.calls.append(("stop_device", (device_name,), {"dry_run": dry_run}))
        if self.on_cool is not None:
            self.on_cool(device_name)
        if self.fail_cool:
            return DriverActionResult(
                ok=False,
                backend=self._backend,
                node_id=self._node_id,
                action="stop-device",
                device=device_name,
                detail="Simulated stop failure",
            )
        self.devices[device_name] = {"name": device_name, "state": "Stopped"}
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="stop-device",
            device=device_name,
            detail=f"Stopped {device_name}",
        )


class _FakeX86SimDriverWithThaw(_FakeDriver):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(BackendKind.LINUX_X86SIM, **kwargs)

    def freeze_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
        self.calls.append(("freeze_device", (device_name,), {"dry_run": dry_run}))
        if self.on_cool is not None:
            self.on_cool(device_name)
        if self.fail_cool:
            return DriverActionResult(
                ok=False,
                backend=self._backend,
                node_id=self._node_id,
                action="freeze-device",
                device=device_name,
                detail="Simulated freeze failure",
            )
        self.devices[device_name] = {"name": device_name, "state": "frozen", "frozen": True}
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="freeze-device",
            device=device_name,
            detail=f"Frozen {device_name}",
        )

    def thaw_device(self, device_name: str) -> DriverActionResult:
        self.calls.append(("thaw_device", (device_name,), {}))
        if self.on_boot is not None:
            self.on_boot(device_name)
        self.devices[device_name] = {"name": device_name, "state": "Running", "frozen": False}
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="thaw-device",
            device=device_name,
            detail=f"Thawed {device_name}",
        )


class _FakeX86SimDriverNoThaw(_FakeDriver):
    """Exposes freeze_device but NOT thaw_device, verifying boot_device fallback."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(BackendKind.LINUX_X86SIM, **kwargs)

    def freeze_device(self, device_name: str) -> DriverActionResult:
        self.calls.append(("freeze_device", (device_name,), {}))
        self.devices[device_name] = {"name": device_name, "state": "frozen", "frozen": True}
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="freeze-device",
            device=device_name,
            detail=f"Frozen {device_name}",
        )


class _FakeKvmDriverWithStandby(_FakeDriver):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(
            BackendKind.LINUX_KVM_VM,
            provenance=HardwareProvenance.LINUX_KVM,
            **kwargs,
        )

    def standby_device(self, device_name: str) -> DriverActionResult:
        self.calls.append(("standby_device", (device_name,), {}))
        self.devices[device_name] = {"name": device_name, "state": "paused"}
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="standby-device",
            device=device_name,
            detail=f"Standby {device_name}",
        )

    def wake_device(self, device_name: str, *, allow_start: bool = False) -> DriverActionResult:
        self.calls.append(("wake_device", (device_name,), {"allow_start": allow_start}))
        self.devices[device_name] = {"name": device_name, "state": "running"}
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="wake-device",
            device=device_name,
            detail=f"Woke {device_name}",
        )


class _FakeKvmDriverStopStandbyKwarg(_FakeDriver):
    """Exposes stop_device(..., standby=True) without standby_device/wake_device."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(
            BackendKind.LINUX_KVM_VM,
            provenance=HardwareProvenance.LINUX_KVM,
            **kwargs,
        )

    def stop_device(
        self,
        device_name: str,
        *,
        dry_run: bool = False,
        standby: bool | None = None,
    ) -> DriverActionResult:
        self.calls.append(("stop_device", (device_name,), {"dry_run": dry_run, "standby": standby}))
        new_state = "paused" if standby else "stopped"
        self.devices[device_name] = {"name": device_name, "state": new_state}
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="stop-device",
            device=device_name,
            detail=f"Transitioned {device_name} to {new_state}",
        )


class _FakeTartDriverWithSuspend(_FakeDriver):
    def __init__(self, **kwargs: Any) -> None:
        super().__init__(
            BackendKind.MAC_TART_VM,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            **kwargs,
        )

    def suspend_device(self, device_name: str) -> DriverActionResult:
        self.calls.append(("suspend_device", (device_name,), {}))
        self.devices[device_name] = {"name": device_name, "state": "suspended"}
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="suspend-device",
            device=device_name,
            detail=f"Suspended {device_name}",
        )


class TestWarmPoolModels:
    def test_slot_snapshot_action_roundtrip_and_canonical_id(self) -> None:
        slot_id = canonical_slot_id(BackendKind.LINUX_X86SIM, "iphone18")
        assert slot_id == "linux-x86sim:iphone18"
        assert validate_slot_id("custom-slot-1") == "custom-slot-1"

        future = (datetime.now(UTC) + timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
        slot = WarmPoolSlot(
            slot_id=slot_id,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            preset="iphone-18-pro",
            state="leased",
            lease_owner="ci-runner",
            lease_id="wpl-abcdef01",
            lease_expires_at=future,
            pending_op=None,
            updated_at=utc_now_iso(),
            last_error=None,
        )
        assert slot.has_active_lease() is True
        assert slot.is_protected_from_cooling() is True
        assert WarmPoolSlot.from_dict(slot.to_dict()) == slot

        snap = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(slot,),
            warnings=("sample warning",),
        )
        assert snap.get_slot(BackendKind.LINUX_X86SIM, "iphone18") == slot
        assert snap.get_slot_by_id(slot_id) == slot
        assert WarmPoolSnapshot.from_dict(snap.to_dict()) == snap

        result = WarmPoolActionResult(
            ok=True,
            action="warm",
            slot_id=slot_id,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            state="leased",
            previous_state="cold",
            transition="booted",
            detail="Warmed and leased",
            slot=slot,
            duration_ms=12.5,
            warnings=("heads up",),
            data={"preset": "iphone-18-pro"},
        )
        assert WarmPoolActionResult.from_dict(result.to_dict()) == result

    def test_strict_validation_rejects_bad_types_bools_overflow_and_traversal(self) -> None:
        with pytest.raises(FabricError):
            validate_slot_id("../escape")
        with pytest.raises(FabricError):
            validate_slot_id("-leading-dash")
        with pytest.raises(FabricError):
            validate_slot_id("mac-native:iphone18", backend=BackendKind.LINUX_X86SIM)
        with pytest.raises(FabricError):
            WarmPoolSlot(
                slot_id="linux-x86sim:iphone18",
                device_name="iphone18",
                backend=BackendKind.LINUX_X86SIM,
                state="bogus",
            )
        with pytest.raises(FabricError):
            WarmPoolSlot(
                slot_id="linux-x86sim:iphone18",
                device_name="iphone18",
                backend=BackendKind.LINUX_X86SIM,
                pending_op="deleting",
            )
        with pytest.raises(FabricError):
            WarmPoolSlot(
                slot_id="linux-x86sim:iphone18",
                device_name="iphone18",
                backend=BackendKind.LINUX_X86SIM,
                updated_at="2026-12-13T00:00:00",  # naive timestamp rejected
            )
        with pytest.raises(FabricError):
            WarmPoolSnapshot(schema_version=True)
        with pytest.raises(FabricError):
            WarmPoolActionResult(
                ok=True,
                action="warm",
                slot_id="linux-x86sim:iphone18",
                device_name="iphone18",
                backend=BackendKind.LINUX_X86SIM,
                state="warm",
                duration_ms=True,
            )
        with pytest.raises(FabricError, match="out of float range"):
            WarmPoolActionResult(
                ok=True,
                action="warm",
                slot_id="linux-x86sim:iphone18",
                device_name="iphone18",
                backend=BackendKind.LINUX_X86SIM,
                state="warm",
                duration_ms=10**5000,
            )
        with pytest.raises(FabricError):
            WarmPoolActionResult(
                ok=True,
                action="warm",
                slot_id="linux-x86sim:iphone18",
                device_name="iphone18",
                backend=BackendKind.LINUX_X86SIM,
                state="warm",
                duration_ms=float("nan"),
            )


class TestWarmPoolLockingAndPersistence:
    def test_permissions_0700_dir_and_0600_state_and_lock(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeX86SimDriverWithThaw()

        res = warm_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            preset="iphone-18-pro",
            driver=drv,
        )
        assert res.ok is True
        assert res.state == "warm"

        state_file = warm_pool_state_path(paths)
        lock_file = warm_pool_lock_path(paths)
        fabric_dir = state_file.parent
        assert state_file.is_file()
        assert lock_file.is_file()
        assert stat.S_IMODE(fabric_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(state_file.stat().st_mode) == 0o600
        assert stat.S_IMODE(lock_file.stat().st_mode) == 0o600

    def test_lock_does_not_swallow_body_oserror(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        with pytest.raises(OSError, match="body_failure_sentinel"), warm_pool_lock(paths):
            raise OSError("body_failure_sentinel")

    def test_symlink_lock_and_state_files_fail_closed(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        fabric_dir = paths.home / "fabric"
        fabric_dir.mkdir(mode=0o700, parents=True)
        decoy = tmp_path / "decoy"
        decoy.write_text("decoy", encoding="utf-8")

        lock_file = warm_pool_lock_path(paths)
        lock_file.symlink_to(decoy)
        with pytest.raises(FabricError, match="symlink"), warm_pool_lock(paths):
            pass
        lock_file.unlink()

        fifo_lock = warm_pool_lock_path(paths)
        os.mkfifo(fifo_lock)
        with pytest.raises(FabricError, match="non-regular"), warm_pool_lock(paths):
            pass
        fifo_lock.unlink()

        state_file = warm_pool_state_path(paths)
        state_file.symlink_to(decoy)
        with pytest.raises(FabricError, match="symlink"):
            get_warm_pool_status(paths)

    def test_cross_process_flock_blocks_until_holder_releases(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        lock_file = warm_pool_lock_path(paths)
        lock_file.parent.mkdir(mode=0o700, parents=True)
        ready_file = tmp_path / "lock-ready"
        release_file = tmp_path / "lock-release"

        holder_script = (
            "import fcntl, os, pathlib, time\n"
            f"lock_path = pathlib.Path({str(lock_file)!r})\n"
            f"ready = pathlib.Path({str(ready_file)!r})\n"
            f"rel = pathlib.Path({str(release_file)!r})\n"
            "fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)\n"
            "fcntl.flock(fd, fcntl.LOCK_EX)\n"
            "tmp = ready.with_suffix('.tmp')\n"
            "tmp.write_text('1')\n"
            "os.replace(tmp, ready)\n"
            "deadline = time.monotonic() + 10.0\n"
            "while not rel.exists() and time.monotonic() < deadline:\n"
            "    time.sleep(0.02)\n"
            "fcntl.flock(fd, fcntl.LOCK_UN)\n"
            "os.close(fd)\n"
        )
        proc = subprocess.Popen([sys.executable, "-c", holder_script])
        try:
            deadline = time.monotonic() + 5.0
            while not ready_file.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert ready_file.exists()

            entering_flock = threading.Event()
            acquired = threading.Event()
            real_flock = fcntl.flock

            def _tracked_flock(fd: int, operation: int) -> None:
                if operation == fcntl.LOCK_EX:
                    entering_flock.set()
                real_flock(fd, operation)

            def _worker() -> None:
                with warm_pool_lock(paths):
                    acquired.set()

            with patch("simbox.fabric.warm_pool.fcntl.flock", side_effect=_tracked_flock):
                t = threading.Thread(target=_worker, daemon=True)
                t.start()
                assert entering_flock.wait(timeout=5.0) is True
                assert acquired.wait(timeout=0.05) is False

                release_file.write_text("go", encoding="utf-8")
                assert acquired.wait(timeout=5.0) is True
                t.join(timeout=2.0)
        finally:
            release_file.write_text("go", encoding="utf-8")
            proc.wait(timeout=5.0)

    def test_concurrent_mutations_preserve_all_slots(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")

        def _warm_one(idx: int) -> WarmPoolActionResult:
            drv = _FakeX86SimDriverWithThaw()
            return warm_pool_device(
                paths,
                device_name=f"iphone-{idx}",
                backend=BackendKind.LINUX_X86SIM,
                preset="iphone-18-pro",
                driver=drv,
            )

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(_warm_one, range(6)))

        assert all(r.ok for r in results)
        status = get_warm_pool_status(paths)
        assert {s.device_name for s in status.slots} == {f"iphone-{i}" for i in range(6)}
        assert all(s.state == "warm" and s.pending_op is None for s in status.slots)


class TestWarmPoolBackendDispatch:
    def test_x86sim_warm_freeze_thaw_and_boot_fallback(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeX86SimDriverWithThaw()

        res_warm = warm_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            preset="iphone-18-pro",
            driver=drv,
        )
        assert res_warm.ok is True
        assert res_warm.state == "warm"
        assert res_warm.transition == "booted"

        res_cool = cool_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
        )
        assert res_cool.ok is True
        assert res_cool.state == "frozen"
        assert res_cool.transition == "frozen"
        assert any(call[0] == "freeze_device" for call in drv.calls)

        drv.calls.clear()
        res_thaw = warm_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
        )
        assert res_thaw.ok is True
        assert res_thaw.state == "warm"
        assert res_thaw.transition == "thawed"
        assert any(call[0] == "thaw_device" for call in drv.calls)
        assert not any(call[0] == "boot_device" for call in drv.calls)

        # Fallback when driver does NOT expose thaw_device.
        drv_no_thaw = _FakeX86SimDriverNoThaw(
            devices={"iphone18": {"name": "iphone18", "state": "frozen", "frozen": True}}
        )
        res_fallback = warm_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv_no_thaw,
        )
        assert res_fallback.ok is True
        assert res_fallback.state == "warm"
        assert res_fallback.transition == "thawed"
        assert any(call[0] == "boot_device" for call in drv_no_thaw.calls)

    def test_x86sim_builtin_turbo_freeze_fallback(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        fake_record = FrozenDeviceRecord(
            device="iphone18",
            method="cgroup_v2",
            frozen_at=utc_now_iso(),
            cgroup_freeze_file="/sys/fs/cgroup/simbox/iphone18/cgroup.freeze",
            pids=((1234, 99999),),
        )
        with (
            patch.object(LinuxX86SimDriver, "freeze_device", None),
            patch("simbox.fabric.warm_pool.NativeTurboClient") as mock_turbo_cls,
        ):
            mock_turbo_cls.return_value.freeze_device.return_value = fake_record
            res = cool_pool_device(
                paths,
                device_name="iphone18",
                backend=BackendKind.LINUX_X86SIM,
            )
        assert res.ok is True
        assert res.state == "frozen"
        mock_turbo_cls.return_value.freeze_device.assert_called_once_with("iphone18")

    def test_kvm_vm_standby_wake_and_vm_manager_fallback(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeKvmDriverWithStandby()

        res_warm = warm_pool_device(
            paths,
            device_name="macos26",
            backend=BackendKind.LINUX_KVM_VM,
            preset="macos26-x64",
            driver=drv,
        )
        assert res_warm.ok is True
        assert res_warm.state == "warm"

        res_cool = cool_pool_device(
            paths,
            device_name="macos26",
            backend=BackendKind.LINUX_KVM_VM,
            driver=drv,
        )
        assert res_cool.ok is True
        assert res_cool.state == "standby"
        assert any(call[0] == "standby_device" for call in drv.calls)

        drv.calls.clear()
        res_wake = warm_pool_device(
            paths,
            device_name="macos26",
            backend=BackendKind.LINUX_KVM_VM,
            driver=drv,
        )
        assert res_wake.ok is True
        assert res_wake.state == "warm"
        assert res_wake.transition == "woken"
        assert ("wake_device", ("macos26",), {"allow_start": False}) in drv.calls

        # Driver using stop_device(..., standby=True) kwarg.
        drv_kw = _FakeKvmDriverStopStandbyKwarg(
            devices={"macos26": {"name": "macos26", "state": "running"}}
        )
        res_cool_kw = cool_pool_device(
            paths,
            device_name="macos26",
            backend=BackendKind.LINUX_KVM_VM,
            driver=drv_kw,
        )
        assert res_cool_kw.ok is True
        assert res_cool_kw.state == "standby"
        assert ("stop_device", ("macos26",), {"dry_run": False, "standby": True}) in drv_kw.calls

        # Default built-in LinuxKvmVmDriver path invokes VmManager.standby_vm / wake_vm.
        wake_result = VmWakeResult(
            vm_name="macos26",
            action="resumed",
            status={"running": True, "status": "running"},
            elapsed_ms=42.0,
            ssh_ready_ms=None,
            pinned=False,
        )
        with (
            patch.object(
                LinuxKvmVmDriver,
                "list_devices",
                return_value=[{"name": "macos26", "state": "paused"}],
            ),
            patch("simbox.fabric.warm_pool.VmManager") as mock_vm_cls,
        ):
            mock_vm_cls.return_value.wake_vm.return_value = wake_result
            mock_vm_cls.return_value.standby_vm.return_value = {"status": "paused"}

            res_builtin_wake = warm_pool_device(
                paths,
                device_name="macos26",
                backend=BackendKind.LINUX_KVM_VM,
            )
            assert res_builtin_wake.ok is True
            assert res_builtin_wake.state == "warm"
            assert res_builtin_wake.transition == "woken"
            mock_vm_cls.return_value.wake_vm.assert_called_once_with("macos26", allow_start=False)

            res_builtin_cool = cool_pool_device(
                paths,
                device_name="macos26",
                backend=BackendKind.LINUX_KVM_VM,
            )
            assert res_builtin_cool.ok is True
            assert res_builtin_cool.state == "standby"
            mock_vm_cls.return_value.standby_vm.assert_called_once_with("macos26")

    def test_mac_native_keeps_warm_by_default_and_stops_when_allowed(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )
        res_warm = warm_pool_device(
            paths,
            device_name="mac-sim",
            backend=BackendKind.MAC_NATIVE,
            preset="iphone-18-pro",
            driver=drv,
        )
        assert res_warm.ok is True
        assert res_warm.state == "warm"

        drv.calls.clear()
        res_keep = cool_pool_device(
            paths,
            device_name="mac-sim",
            backend=BackendKind.MAC_NATIVE,
            driver=drv,
            allow_stop=False,
        )
        assert res_keep.ok is True
        assert res_keep.state == "warm"
        assert res_keep.transition == "noop"
        assert "allow_stop=True" in res_keep.detail
        assert drv.calls == []

        res_stop = cool_pool_device(
            paths,
            device_name="mac-sim",
            backend=BackendKind.MAC_NATIVE,
            driver=drv,
            allow_stop=True,
        )
        assert res_stop.ok is True
        assert res_stop.state == "cold"
        assert res_stop.transition == "stopped"
        assert any(call[0] == "stop_device" for call in drv.calls)

    def test_android_quick_boot_and_clean_stop(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        res_warm = warm_pool_device(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            preset="pixel-9",
            driver=drv,
        )
        assert res_warm.ok is True
        assert res_warm.state == "warm"

        res_cool = cool_pool_device(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv,
        )
        assert res_cool.ok is True
        assert res_cool.state == "cold"
        assert res_cool.transition == "stopped"
        assert any(call[0] == "stop_device" for call in drv.calls)

    def test_mac_tart_vm_suspend_and_stop_paths(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv_suspend = _FakeTartDriverWithSuspend()

        res_warm = warm_pool_device(
            paths,
            device_name="tart-sonoma",
            backend=BackendKind.MAC_TART_VM,
            driver=drv_suspend,
        )
        assert res_warm.ok is True
        assert res_warm.state == "warm"

        res_suspend = cool_pool_device(
            paths,
            device_name="tart-sonoma",
            backend=BackendKind.MAC_TART_VM,
            driver=drv_suspend,
        )
        assert res_suspend.ok is True
        assert res_suspend.state == "standby"
        assert any(call[0] == "suspend_device" for call in drv_suspend.calls)

        # Without suspend_device: refuses when allow_stop=False, stops when allow_stop=True.
        drv_plain = _FakeDriver(
            BackendKind.MAC_TART_VM,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )
        res_refused = cool_pool_device(
            paths,
            device_name="tart-plain",
            backend=BackendKind.MAC_TART_VM,
            driver=drv_plain,
            allow_stop=False,
        )
        assert res_refused.ok is False
        assert drv_plain.calls == []

        res_stopped = cool_pool_device(
            paths,
            device_name="tart-plain",
            backend=BackendKind.MAC_TART_VM,
            driver=drv_plain,
            allow_stop=True,
        )
        assert res_stopped.ok is True
        assert res_stopped.state == "cold"
        assert res_stopped.transition == "stopped"

    def test_physical_ios_fails_closed_for_warm_cool_and_acquire(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeDriver(
            BackendKind.PHYSICAL_IOS,
            provenance=HardwareProvenance.PHYSICAL_DEVICE,
        )
        for res in (
            warm_pool_device(
                paths, device_name="my-iphone", backend=BackendKind.PHYSICAL_IOS, driver=drv
            ),
            cool_pool_device(
                paths,
                device_name="my-iphone",
                backend=BackendKind.PHYSICAL_IOS,
                driver=drv,
                allow_stop=True,
            ),
            acquire_warm_slot(
                paths,
                device_name="my-iphone",
                backend=BackendKind.PHYSICAL_IOS,
                owner="ci-1",
                driver=drv,
            ),
        ):
            assert res.ok is False
            assert res.transition == "unsupported"
            assert res.warnings
        assert drv.calls == []


class TestWarmPoolLeaseProtectionAndSimlock:
    def test_never_cools_actively_leased_slot_until_released(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeX86SimDriverWithThaw()

        acq = acquire_warm_slot(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            owner="worker-a",
            ttl_seconds=300,
            preset="iphone-18-pro",
            driver=drv,
        )
        assert acq.ok is True
        assert acq.state == "leased"
        assert acq.slot is not None
        lease_id = acq.slot.lease_id
        assert lease_id is not None

        # Second owner cannot steal active lease.
        steal = acquire_warm_slot(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            owner="worker-b",
            driver=drv,
        )
        assert steal.ok is False
        assert steal.state == "leased"
        assert steal.transition == "refused_leased"

        # Cooling must refuse (both live and dry-run) without calling freeze_device!
        drv.calls.clear()
        cool_refused = cool_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
        )
        assert cool_refused.ok is False
        assert cool_refused.state == "leased"
        assert cool_refused.transition == "refused_leased"
        assert cool_refused.warnings
        assert "leased" in cool_refused.detail.lower()
        assert drv.calls == []

        cool_dry_refused = cool_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            dry_run=True,
        )
        assert cool_dry_refused.ok is False
        assert cool_dry_refused.state == "leased"

        # Wrong owner / lease_id cannot release without force.
        bad_rel = release_warm_slot(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            owner="worker-b",
        )
        assert bad_rel.ok is False
        assert bad_rel.transition == "owner_mismatch"

        bad_id = release_warm_slot(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            lease_id="wpl-wrongid",
        )
        assert bad_id.ok is False
        assert bad_id.transition == "lease_mismatch"

        # Proper release transitions back to warm and unlocks cooling.
        rel = release_warm_slot(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            owner="worker-a",
            lease_id=lease_id,
        )
        assert rel.ok is True
        assert rel.state == "warm"
        assert rel.slot is not None
        assert rel.slot.lease_owner is None
        assert rel.slot.lease_id is None

        cool_ok = cool_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
        )
        assert cool_ok.ok is True
        assert cool_ok.state == "frozen"
        assert any(call[0] == "freeze_device" for call in drv.calls)

    def test_never_cools_device_with_active_simlock_lease(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeX86SimDriverWithThaw()

        warm_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
        )
        simlock_lease = acquire_simlock_lease(
            paths,
            "iphone18",
            owner="external-agent",
            ttl_seconds=300,
            prefer_builtin=True,
        )
        assert simlock_lease.active is True

        drv.calls.clear()
        refused = cool_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
        )
        assert refused.ok is False
        assert refused.state == "leased"
        assert refused.transition == "refused_simlock"
        assert refused.warnings
        assert "simlock" in refused.detail.lower()
        assert drv.calls == []

        release_simlock_lease(
            paths,
            "iphone18",
            lease_id=simlock_lease.lease_id,
            prefer_builtin=True,
        )
        allowed = cool_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
        )
        assert allowed.ok is True
        assert allowed.state == "frozen"

    def test_expired_simlock_lease_does_not_block_cooling_and_slot_id_lease_blocks(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeX86SimDriverWithThaw()
        warm_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
        )

        # Canonical slot_id active simlock lease blocks cooling.
        active_slot_lease = SimlockLease(
            lease_id="lease-slot01",
            resource="linux-x86sim:iphone18",
            owner="ci-slot",
            acquired_at=utc_now_iso(),
            expires_at=(datetime.now(UTC) + timedelta(minutes=5))
            .isoformat()
            .replace("+00:00", "Z"),
            ttl_seconds=300,
            backend_mode="builtin",
            active=True,
            expired=False,
        )
        with patch(
            "simbox.fabric.warm_pool.list_simlock_leases", return_value=(active_slot_lease,)
        ):
            drv.calls.clear()
            refused = cool_pool_device(
                paths,
                device_name="iphone18",
                backend=BackendKind.LINUX_X86SIM,
                driver=drv,
            )
            assert refused.ok is False
            assert refused.state == "leased"
            assert refused.transition == "refused_simlock"
            assert drv.calls == []

        # Expired simlock lease does not block cooling.
        expired_lease = SimlockLease(
            lease_id="lease-old01",
            resource="iphone18",
            owner="ci-old",
            acquired_at="2020-01-01T00:00:00Z",
            expires_at="2020-01-01T00:05:00Z",
            ttl_seconds=300,
            backend_mode="builtin",
            active=True,
            expired=False,
        )
        with patch("simbox.fabric.warm_pool.list_simlock_leases", return_value=(expired_lease,)):
            res = cool_pool_device(
                paths,
                device_name="iphone18",
                backend=BackendKind.LINUX_X86SIM,
                driver=drv,
            )
            assert res.ok is True
            assert res.state == "frozen"

    def test_reentrant_acquire_and_release_with_cool_after(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeX86SimDriverWithThaw()

        warm_pool_device(
            paths, device_name="iphone18", backend=BackendKind.LINUX_X86SIM, driver=drv
        )
        drv.calls.clear()

        # Already warm slot acquired directly without re-booting.
        acq1 = acquire_warm_slot(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            owner="agent-a",
            ttl_seconds=60,
            driver=drv,
        )
        assert acq1.ok is True
        assert acq1.transition == "acquired"
        assert drv.calls == []

        # Re-entrant renewal by same owner succeeds.
        acq2 = acquire_warm_slot(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            owner="agent-a",
            ttl_seconds=600,
            reentrant=True,
            driver=drv,
        )
        assert acq2.ok is True
        assert acq2.transition == "renewed"
        assert acq2.slot is not None and acq1.slot is not None
        assert acq2.slot.lease_id == acq1.slot.lease_id

        # Release with cool_after=True releases lease and immediately freezes.
        rel = release_warm_slot(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            owner="agent-a",
            cool_after=True,
            driver=drv,
        )
        assert rel.ok is True
        assert rel.state == "frozen"
        assert any(call[0] == "freeze_device" for call in drv.calls)


class TestWarmPoolCrashReconciliation:
    def test_pending_op_persisted_before_driver_call_and_reconciled_after_crash(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        observed_pending_on_disk: list[str | None] = []

        def _crash_after_recording_warm(name: str) -> None:
            raw = json.loads(warm_pool_state_path(paths).read_text(encoding="utf-8"))
            observed_pending_on_disk.append(raw["slots"][0]["pending_op"])
            drv_warm.devices[name] = {"name": name, "state": "Running"}
            raise RuntimeError("simulated sudden crash mid-warm")

        drv_warm = _FakeX86SimDriverWithThaw(on_boot=_crash_after_recording_warm)
        with pytest.raises(RuntimeError, match="simulated sudden crash"):
            warm_pool_device(
                paths,
                device_name="iphone18",
                backend=BackendKind.LINUX_X86SIM,
                driver=drv_warm,
            )

        assert observed_pending_on_disk == ["warming"]
        crashed_status = get_warm_pool_status(paths)
        slot_crashed = crashed_status.get_slot(BackendKind.LINUX_X86SIM, "iphone18")
        assert slot_crashed is not None
        assert slot_crashed.pending_op == "warming"
        assert slot_crashed.state == "warming"

        # Reconcile against live driver reporting Running -> transitions to warm, pending_op=None.
        reconciled = reconcile_warm_pool(
            paths,
            drivers={BackendKind.LINUX_X86SIM: drv_warm},
        )
        slot_ok = reconciled.get_slot(BackendKind.LINUX_X86SIM, "iphone18")
        assert slot_ok is not None
        assert slot_ok.state == "warm"
        assert slot_ok.pending_op is None
        assert slot_ok.last_error is None

        # Simulate crash during cooling where device stayed Running.
        observed_cool_pending: list[str | None] = []

        def _crash_mid_cool(_name: str) -> None:
            raw = json.loads(warm_pool_state_path(paths).read_text(encoding="utf-8"))
            observed_cool_pending.append(raw["slots"][0]["pending_op"])
            raise RuntimeError("simulated sudden crash mid-cool")

        drv_cool = _FakeX86SimDriverWithThaw(
            devices={"iphone18": {"name": "iphone18", "state": "Running"}},
            on_cool=_crash_mid_cool,
        )
        with pytest.raises(RuntimeError, match="simulated sudden crash mid-cool"):
            cool_pool_device(
                paths,
                device_name="iphone18",
                backend=BackendKind.LINUX_X86SIM,
                driver=drv_cool,
            )
        assert observed_cool_pending == ["cooling"]

        reconciled2 = reconcile_warm_pool(
            paths,
            drivers={BackendKind.LINUX_X86SIM: drv_cool},
        )
        slot_after_cool_crash = reconciled2.get_slot(BackendKind.LINUX_X86SIM, "iphone18")
        assert slot_after_cool_crash is not None
        assert slot_after_cool_crash.state == "warm"
        assert slot_after_cool_crash.pending_op is None
        assert slot_after_cool_crash.last_error is not None
        assert "interrupted cooling" in slot_after_cool_crash.last_error.lower()

    def test_reconcile_multi_backend_and_isolates_probe_errors(self, tmp_path: Path) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(mode=0o700, parents=True)

        seeded = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="linux-x86sim:iphone18",
                    device_name="iphone18",
                    backend=BackendKind.LINUX_X86SIM,
                    state="cooling",
                    pending_op="cooling",
                ),
                WarmPoolSlot(
                    slot_id="linux-kvm-vm:macos26",
                    device_name="macos26",
                    backend=BackendKind.LINUX_KVM_VM,
                    state="cooling",
                    pending_op="cooling",
                ),
                WarmPoolSlot(
                    slot_id="android:pixel9",
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="warming",
                    pending_op="warming",
                ),
            ),
        )
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        x86_drv = _FakeX86SimDriverWithThaw(
            devices={"iphone18": {"name": "iphone18", "state": "frozen", "frozen": True}}
        )
        kvm_drv = _FakeKvmDriverWithStandby(
            devices={"macos26": {"name": "macos26", "state": "paused"}}
        )

        class _FailingAndroidDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                raise FabricError("adb daemon offline")

        android_drv = _FailingAndroidDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )

        reconciled = reconcile_warm_pool(
            paths,
            drivers={
                BackendKind.LINUX_X86SIM: x86_drv,
                BackendKind.LINUX_KVM_VM: kvm_drv,
                BackendKind.ANDROID: android_drv,
            },
        )
        s_x86 = reconciled.get_slot(BackendKind.LINUX_X86SIM, "iphone18")
        s_kvm = reconciled.get_slot(BackendKind.LINUX_KVM_VM, "macos26")
        s_and = reconciled.get_slot(BackendKind.ANDROID, "pixel9")
        assert s_x86 is not None and s_x86.state == "frozen" and s_x86.pending_op is None
        assert s_kvm is not None and s_kvm.state == "standby" and s_kvm.pending_op is None
        # Failing backend kept untouched with warning recorded.
        assert s_and is not None and s_and.pending_op == "warming"
        assert any("android" in w.lower() for w in reconciled.warnings)

        # Status filtering by backend works.
        kvm_only = get_warm_pool_status(paths, backend=BackendKind.LINUX_KVM_VM)
        assert len(kvm_only.slots) == 1
        assert kvm_only.slots[0].device_name == "macos26"

    def test_acquire_not_warm_with_auto_warm_false_and_registry_lookup(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeX86SimDriverWithThaw()
        # Verify DriverRegistry-based lookup works too via explicit driver override.
        res_not_warm = acquire_warm_slot(
            paths,
            device_name="cold-phone",
            backend=BackendKind.LINUX_X86SIM,
            owner="agent-1",
            auto_warm=False,
            driver=drv,
        )
        assert res_not_warm.ok is False
        assert res_not_warm.transition == "not_warm"

        # Empty registry fails closed cleanly on warm/cool.
        empty_reg = DriverRegistry()
        res_missing = warm_pool_device(
            paths,
            device_name="cold-phone",
            backend=BackendKind.ANDROID,
            registry=empty_reg,
        )
        assert res_missing.ok is False
        assert res_missing.transition == "unsupported"


class TestWarmPoolReviewRegressions:
    def test_live_cool_blocks_concurrent_acquire_and_warm_until_finished(
        self, tmp_path: Path
    ) -> None:
        """Astra #4 + CodeRabbit 1514: slot reservation prevents cool/acquire race."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        cool_entered = threading.Event()
        release_cool = threading.Event()

        def _pause_in_stop(_name: str) -> None:
            cool_entered.set()
            assert release_cool.wait(timeout=5.0) is True

        drv = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
            on_cool=_pause_in_stop,
        )
        warm_res = warm_pool_device(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv,
        )
        assert warm_res.ok is True

        cool_holder: list[WarmPoolActionResult] = []

        def _run_cool() -> None:
            cool_holder.append(
                cool_pool_device(
                    paths,
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    driver=drv,
                )
            )

        t = threading.Thread(target=_run_cool, daemon=True)
        t.start()
        try:
            assert cool_entered.wait(timeout=5.0) is True

            # Concurrent acquire and warm MUST be rejected while live cool owns slot.
            acq = acquire_warm_slot(
                paths,
                device_name="pixel9",
                backend=BackendKind.ANDROID,
                owner="agent-a",
                auto_warm=True,
                driver=drv,
            )
            assert acq.ok is False
            assert acq.transition == "cooling_in_progress"

            warm_conflict = warm_pool_device(
                paths,
                device_name="pixel9",
                backend=BackendKind.ANDROID,
                driver=drv,
            )
            assert warm_conflict.ok is False
            assert warm_conflict.transition == "cooling_in_progress"

            cool_conflict = cool_pool_device(
                paths,
                device_name="pixel9",
                backend=BackendKind.ANDROID,
                driver=drv,
            )
            assert cool_conflict.ok is False
            assert cool_conflict.transition == "cooling_in_progress"
        finally:
            release_cool.set()
            t.join(timeout=5.0)

        assert len(cool_holder) == 1
        assert cool_holder[0].ok is True
        assert cool_holder[0].state == "cold"

        # After cool completes cleanly, acquire now succeeds cleanly!
        acq_after = acquire_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="agent-a",
            auto_warm=True,
            driver=drv,
        )
        assert acq_after.ok is True
        assert acq_after.state == "leased"

    def test_warm_does_not_restore_lease_released_during_warming(self, tmp_path: Path) -> None:
        """CodeRabbit 1589: release during same-owner warm must stay released on commit."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeX86SimDriverWithThaw()

        acq = acquire_warm_slot(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            owner="owner-a",
            ttl_seconds=300,
            driver=drv,
        )
        assert acq.ok is True
        assert acq.slot is not None and acq.slot.lease_id is not None
        orig_lease_id = acq.slot.lease_id

        # 1. Without a concurrent release, same-owner warm reuses orig_lease_id.
        same_warm = warm_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            lease_owner="owner-a",
            lease_ttl_seconds=300,
            driver=drv,
        )
        assert same_warm.ok is True
        assert same_warm.state == "leased"
        assert same_warm.slot is not None
        assert same_warm.slot.lease_id == orig_lease_id

        # 2. If release_warm_slot runs while warm is in driver I/O, lease must NOT be restored.
        def _release_mid_warm(_name: str) -> None:
            rel = release_warm_slot(
                paths,
                device_name="iphone18",
                backend=BackendKind.LINUX_X86SIM,
                lease_id=orig_lease_id,
                owner="owner-a",
            )
            assert rel.ok is True

        drv_rel = _FakeX86SimDriverWithThaw(
            devices={"iphone18": {"name": "iphone18", "state": "Running"}},
            on_boot=_release_mid_warm,
        )
        warm_after_rel = warm_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            lease_owner="owner-a",
            lease_ttl_seconds=300,
            driver=drv_rel,
        )
        assert warm_after_rel.ok is False
        assert warm_after_rel.transition == "lease_changed"
        assert warm_after_rel.state == "warm"
        assert warm_after_rel.slot is not None
        assert warm_after_rel.slot.lease_id is None
        assert warm_after_rel.slot.lease_owner is None

        persisted = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "iphone18")
        assert persisted is not None
        assert persisted.state == "warm"
        assert persisted.lease_id is None
        assert persisted.lease_owner is None

    def test_concurrent_non_reentrant_same_owner_acquisitions_never_both_succeed(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit 2106: two reentrant=False same-owner cold acquires cannot both acquire."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        boot_entered = threading.Event()
        allow_boot_finish = threading.Event()

        def _slow_boot(_name: str) -> None:
            boot_entered.set()
            assert allow_boot_finish.wait(timeout=5.0) is True

        drv = _FakeX86SimDriverWithThaw(on_boot=_slow_boot)
        first_results: list[WarmPoolActionResult] = []

        def _first() -> None:
            first_results.append(
                acquire_warm_slot(
                    paths,
                    device_name="iphone18",
                    backend=BackendKind.LINUX_X86SIM,
                    owner="agent-a",
                    auto_warm=True,
                    reentrant=False,
                    driver=drv,
                )
            )

        t = threading.Thread(target=_first, daemon=True)
        t.start()
        try:
            assert boot_entered.wait(timeout=5.0) is True
            # Attempt while first acquire is mid-boot -> refused (warming_in_progress).
            second_mid = acquire_warm_slot(
                paths,
                device_name="iphone18",
                backend=BackendKind.LINUX_X86SIM,
                owner="agent-a",
                auto_warm=True,
                reentrant=False,
                driver=drv,
            )
            assert second_mid.ok is False
            assert second_mid.transition == "warming_in_progress"
        finally:
            allow_boot_finish.set()
            t.join(timeout=5.0)

        assert len(first_results) == 1
        assert first_results[0].ok is True
        assert first_results[0].transition == "acquired"

        # Immediate second non-reentrant acquire by the SAME owner after commit -> refused!
        second_after = acquire_warm_slot(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            owner="agent-a",
            auto_warm=True,
            reentrant=False,
            driver=drv,
        )
        assert second_after.ok is False
        assert second_after.transition == "refused_leased"

    def test_reconcile_preserves_live_pending_op_and_recovers_dead_pid(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit 2476: reconcile preserves live pending_op and recovers dead owner."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        cool_entered = threading.Event()
        release_cool = threading.Event()

        def _pause_cool(_name: str) -> None:
            cool_entered.set()
            assert release_cool.wait(timeout=5.0) is True

        drv = _FakeX86SimDriverWithThaw(
            devices={"iphone18": {"name": "iphone18", "state": "Running"}},
            on_cool=_pause_cool,
        )
        warm_pool_device(
            paths, device_name="iphone18", backend=BackendKind.LINUX_X86SIM, driver=drv
        )

        t = threading.Thread(
            target=cool_pool_device,
            kwargs={
                "paths": paths,
                "device_name": "iphone18",
                "backend": BackendKind.LINUX_X86SIM,
                "driver": drv,
            },
            daemon=True,
        )
        t.start()
        try:
            assert cool_entered.wait(timeout=5.0) is True
            # Live cooling op owns the slot while device still reports Running:
            # reconcile MUST NOT clear pending_op!
            rec_live = reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
            live_slot = rec_live.get_slot(BackendKind.LINUX_X86SIM, "iphone18")
            assert live_slot is not None
            assert live_slot.pending_op == "cooling"
            assert live_slot.pending_op_id is not None
            assert live_slot.state == "cooling"
        finally:
            release_cool.set()
            t.join(timeout=5.0)

        # Now seed an abandoned pending_op owned by a dead external PID -> reconcile recovers it!
        state_file = warm_pool_state_path(paths)
        abandoned = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="linux-x86sim:dead-phone",
                    device_name="dead-phone",
                    backend=BackendKind.LINUX_X86SIM,
                    state="cooling",
                    pending_op="cooling",
                    pending_op_id="wpop-dead1234",
                    pending_op_pid=999_999,
                    pending_op_host=socket.gethostname(),
                ),
            ),
        )
        state_file.write_text(json.dumps(abandoned.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        drv_check = _FakeX86SimDriverWithThaw(
            devices={"dead-phone": {"name": "dead-phone", "state": "Running"}}
        )
        with patch("simbox.fabric.warm_pool.os.kill", side_effect=ProcessLookupError):
            rec_dead = reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv_check})
        recovered = rec_dead.get_slot(BackendKind.LINUX_X86SIM, "dead-phone")
        assert recovered is not None
        assert recovered.pending_op is None
        assert recovered.pending_op_id is None
        assert recovered.state == "warm"

        # If another live external PID owns it (os.kill returns None or PermissionError), preserve!
        state_file.write_text(json.dumps(abandoned.to_dict()), encoding="utf-8")
        with patch("simbox.fabric.warm_pool.os.kill", side_effect=PermissionError):
            rec_eperm = reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv_check})
        kept = rec_eperm.get_slot(BackendKind.LINUX_X86SIM, "dead-phone")
        assert kept is not None
        assert kept.pending_op == "cooling"
        assert kept.pending_op_id == "wpop-dead1234"

    def test_reconcile_skips_slot_modified_or_added_during_probe(self, tmp_path: Path) -> None:
        """CodeRabbit 2406-2411: stale inventory probe never overwrites newer state."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(mode=0o700, parents=True)
        seeded = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="linux-x86sim:race-phone",
                    device_name="race-phone",
                    backend=BackendKind.LINUX_X86SIM,
                    state="cold",
                    revision=1,
                ),
                WarmPoolSlot(
                    slot_id="linux-x86sim:steady-phone",
                    device_name="steady-phone",
                    backend=BackendKind.LINUX_X86SIM,
                    state="warming",
                    pending_op="warming",
                    revision=1,
                ),
            ),
        )
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        warm_drv = _FakeX86SimDriverWithThaw()

        class _RacingProbeDriver(_FakeX86SimDriverWithThaw):
            def list_devices(self) -> list[dict[str, Any]]:
                # Return stale Stopped for race-phone, then complete a concurrent warm
                # AND add a brand-new slot BEFORE reconcile_warm_pool commits!
                stale = [
                    {"name": "race-phone", "state": "Stopped"},
                    {"name": "steady-phone", "state": "Running"},
                ]
                res1 = warm_pool_device(
                    paths,
                    device_name="race-phone",
                    backend=BackendKind.LINUX_X86SIM,
                    driver=warm_drv,
                )
                assert res1.ok is True
                res2 = warm_pool_device(
                    paths,
                    device_name="brand-new",
                    backend=BackendKind.LINUX_X86SIM,
                    driver=warm_drv,
                )
                assert res2.ok is True
                return stale

        reconciled = reconcile_warm_pool(
            paths,
            drivers={BackendKind.LINUX_X86SIM: _RacingProbeDriver()},
        )
        race_slot = reconciled.get_slot(BackendKind.LINUX_X86SIM, "race-phone")
        new_slot = reconciled.get_slot(BackendKind.LINUX_X86SIM, "brand-new")
        steady_slot = reconciled.get_slot(BackendKind.LINUX_X86SIM, "steady-phone")
        # Modified & newly added slots preserved as warm; unchanged slot reconciled!
        assert race_slot is not None and race_slot.state == "warm"
        assert new_slot is not None and new_slot.state == "warm"
        assert steady_slot is not None and steady_slot.state == "warm"
        assert steady_slot.pending_op is None

    def test_warm_with_lease_owner_respects_simlock_lease(self, tmp_path: Path) -> None:
        """Astra P1 #5: warm_pool_device(..., lease_owner=...) must check simlock."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeX86SimDriverWithThaw()
        acquire_simlock_lease(
            paths,
            "iphone18",
            owner="other-agent",
            ttl_seconds=300,
            prefer_builtin=True,
        )

        refused = warm_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            lease_owner="my-agent",
            lease_ttl_seconds=300,
            driver=drv,
        )
        assert refused.ok is False
        assert refused.state == "leased"
        assert refused.transition == "refused_simlock"
        assert refused.warnings
        assert not any(call[0] == "boot_device" for call in drv.calls)

    def test_mac_native_name_vs_udid_aliases_enforce_lease_and_simlock_protection(
        self, tmp_path: Path
    ) -> None:
        """Astra P1 #6: leasing by name and cooling/acquiring by UDID (or vice versa) refuses."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid = "11111111-2222-3333-4444-555555555555"
        udid_lower = udid.lower()

        class _FakeMacNativeAliasDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                    devices={
                        "phone": {"name": "phone", "udid": udid, "state": "Booted"},
                    },
                )

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                self.devices["phone"] = {"name": "phone", "udid": udid, "state": "Booted"}
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail="Booted mac-native phone",
                    data={"device": {"name": "phone", "udid": udid, "state": "Booted"}},
                )

        mac_drv = _FakeMacNativeAliasDriver()

        # Subcase A: Acquire by name "phone", then try to cool by UDID (and lowercase UDID).
        acq = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="agent-a",
            driver=mac_drv,
        )
        assert acq.ok is True
        assert acq.slot is not None
        assert udid in acq.slot.aliases

        mac_drv.calls.clear()
        cool_by_udid = cool_pool_device(
            paths,
            device_name=udid,
            backend=BackendKind.MAC_NATIVE,
            driver=mac_drv,
            allow_stop=True,
        )
        assert cool_by_udid.ok is False
        assert cool_by_udid.state == "leased"
        assert cool_by_udid.transition == "refused_leased"
        assert not any(call[0] == "stop_device" for call in mac_drv.calls)

        # Foreign acquire by lowercase UDID is also blocked!
        steal_by_udid = acquire_warm_slot(
            paths,
            device_name=udid_lower,
            backend=BackendKind.MAC_NATIVE,
            owner="agent-b",
            driver=mac_drv,
        )
        assert steal_by_udid.ok is False
        assert steal_by_udid.transition == "refused_leased"

        # Release by name, then acquire by UDID and try to cool by name.
        rel = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="agent-a",
        )
        assert rel.ok is True

        acq_udid = acquire_warm_slot(
            paths,
            device_name=udid,
            backend=BackendKind.MAC_NATIVE,
            owner="agent-b",
            driver=mac_drv,
        )
        assert acq_udid.ok is True
        mac_drv.calls.clear()
        cool_by_name = cool_pool_device(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            driver=mac_drv,
            allow_stop=True,
        )
        assert cool_by_name.ok is False
        assert cool_by_name.state == "leased"
        assert cool_by_name.transition == "refused_leased"
        assert not any(call[0] == "stop_device" for call in mac_drv.calls)

        # Subcase C: External simlock lease on "phone" (with clean pool state) blocks cool by UDID.
        paths_simlock = SimboxPaths(home=tmp_path / "simbox-simlock-alias")
        acquire_simlock_lease(
            paths_simlock,
            "phone",
            owner="simlock-agent",
            ttl_seconds=300,
            prefer_builtin=True,
        )
        mac_drv.calls.clear()
        cool_simlock_udid = cool_pool_device(
            paths_simlock,
            device_name=udid,
            backend=BackendKind.MAC_NATIVE,
            driver=mac_drv,
            allow_stop=True,
        )
        assert cool_simlock_udid.ok is False
        assert cool_simlock_udid.state == "leased"
        assert cool_simlock_udid.transition == "refused_simlock"
        assert not any(call[0] == "stop_device" for call in mac_drv.calls)

        # Subcase D: Legacy warm_pool.json with aliases=() leased under "phone" blocks cool by UDID.
        paths_legacy = SimboxPaths(home=tmp_path / "simbox-legacy-alias")
        legacy_file = warm_pool_state_path(paths_legacy)
        legacy_file.parent.mkdir(mode=0o700, parents=True)
        legacy_snap = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="mac-native:phone",
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="legacy-owner",
                    lease_id="wpl-legacy01",
                    aliases=(),
                ),
            ),
        )
        legacy_file.write_text(json.dumps(legacy_snap.to_dict()), encoding="utf-8")
        os.chmod(legacy_file, 0o600)
        mac_drv.calls.clear()
        cool_legacy_udid = cool_pool_device(
            paths_legacy,
            device_name=udid,
            backend=BackendKind.MAC_NATIVE,
            driver=mac_drv,
            allow_stop=True,
        )
        assert cool_legacy_udid.ok is False
        assert cool_legacy_udid.state == "leased"
        assert cool_legacy_udid.transition == "refused_leased"
        assert not any(call[0] == "stop_device" for call in mac_drv.calls)

    def test_lease_ttl_starts_at_commit_time_after_slow_boot(self, tmp_path: Path) -> None:
        """Astra P2 #9 + CodeRabbit 1509: 6s boot with 5s TTL grants a full 5s lease at commit."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        clock = [datetime(2026, 12, 13, 18, 0, 0, tzinfo=UTC)]

        class _FakeDatetime(datetime):
            @classmethod
            def now(cls, tz: Any = None) -> _FakeDatetime:
                cur = clock[0] if tz is not None else clock[0].replace(tzinfo=None)
                return cls(
                    cur.year,
                    cur.month,
                    cur.day,
                    cur.hour,
                    cur.minute,
                    cur.second,
                    cur.microsecond,
                    tzinfo=cur.tzinfo,
                )

        def _advance_clock_during_boot(_name: str) -> None:
            # Simulate a 6-second cold boot exceeding the 5-second TTL.
            clock[0] = clock[0] + timedelta(seconds=6)

        drv = _FakeX86SimDriverWithThaw(on_boot=_advance_clock_during_boot)
        with patch("simbox.fabric.warm_pool.datetime", _FakeDatetime):
            acq = acquire_warm_slot(
                paths,
                device_name="slow-phone",
                backend=BackendKind.LINUX_X86SIM,
                owner="agent-a",
                ttl_seconds=5,
                auto_warm=True,
                driver=drv,
            )
            assert acq.ok is True
            assert acq.slot is not None
            assert acq.slot.lease_expires_at == "2026-12-13T18:00:11Z"
            assert acq.slot.is_lease_expired(now=clock[0]) is False

            # 1 second after commit, second owner MUST still be refused!
            clock[0] = clock[0] + timedelta(seconds=1)
            steal = acquire_warm_slot(
                paths,
                device_name="slow-phone",
                backend=BackendKind.LINUX_X86SIM,
                owner="agent-b",
                ttl_seconds=5,
                driver=drv,
            )
            assert steal.ok is False
            assert steal.transition == "refused_leased"

    def test_untracked_mac_native_cool_noop_does_not_fabricate_warm_slot(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit 1240: cooling an unknown stopped mac-native device does not mark it warm."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={"ghost-sim": {"name": "ghost-sim", "state": "Shutdown"}},
        )
        res = cool_pool_device(
            paths,
            device_name="ghost-sim",
            backend=BackendKind.MAC_NATIVE,
            driver=drv,
            allow_stop=False,
        )
        assert res.ok is True
        assert res.transition == "noop"
        assert res.state == "cold"
        assert res.slot is None
        assert get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "ghost-sim") is None

        # Subsequent acquire with auto_warm=False must NOT falsely treat ghost-sim as warm.
        acq = acquire_warm_slot(
            paths,
            device_name="ghost-sim",
            backend=BackendKind.MAC_NATIVE,
            owner="agent-a",
            auto_warm=False,
            driver=drv,
        )
        assert acq.ok is False
        assert acq.transition == "not_warm"

    def test_release_cool_after_retry_finishes_cooling_and_protects_replacement_lease(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit 2186: failed cool_after release retry cools instead of false ok no-op."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
            fail_cool=True,
        )
        acq = acquire_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="agent-a",
            driver=drv,
        )
        assert acq.ok is True and acq.slot is not None and acq.slot.lease_id is not None
        orig_lease_id = acq.slot.lease_id

        # First release(cool_after=True): clears lease, cool fails -> ok=False with clear status.
        rel_fail = release_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            lease_id=orig_lease_id,
            owner="agent-a",
            cool_after=True,
            driver=drv,
        )
        assert rel_fail.ok is False
        assert rel_fail.data["released"] is True
        assert rel_fail.data["cool_failed"] is True
        assert "cooling failed" in rel_fail.detail.lower()

        # Retrying release(cool_after=True) after driver recovers MUST invoke stop_device!
        drv.fail_cool = False
        drv.calls.clear()
        rel_retry = release_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            lease_id=orig_lease_id,
            owner="agent-a",
            cool_after=True,
            driver=drv,
        )
        assert rel_retry.ok is True
        assert rel_retry.state == "cold"
        assert rel_retry.transition == "stopped"
        assert any(call[0] == "stop_device" for call in drv.calls)

        # If a replacement lease was acquired before a stale retry, stale lease_id is rejected!
        acq_new = acquire_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="agent-b",
            driver=drv,
        )
        assert acq_new.ok is True
        stale_retry = release_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            lease_id=orig_lease_id,
            owner="agent-a",
            cool_after=True,
            driver=drv,
        )
        assert stale_retry.ok is False
        assert stale_retry.transition == "lease_mismatch"

    def test_dry_run_cool_matches_backend_policy_for_external_interop(self, tmp_path: Path) -> None:
        """CodeRabbit 1793: dry-run cool rejects external-interop when allow_stop=False."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeDriver(
            BackendKind.EXTERNAL_INTEROP,
            provenance=HardwareProvenance.EXTERNAL_PROVIDER,
        )
        res_unsupported = cool_pool_device(
            paths,
            device_name="ext-dev",
            backend=BackendKind.EXTERNAL_INTEROP,
            driver=drv,
            allow_stop=False,
            dry_run=True,
        )
        assert res_unsupported.ok is False
        assert res_unsupported.transition == "unsupported"
        assert drv.calls == []

        res_allowed = cool_pool_device(
            paths,
            device_name="ext-dev",
            backend=BackendKind.EXTERNAL_INTEROP,
            driver=drv,
            allow_stop=True,
            dry_run=True,
        )
        assert res_allowed.ok is True
        assert res_allowed.state == "cold"
        assert res_allowed.transition == "dry_run"
        assert not any(call[0] == "stop_device" for call in drv.calls)

    def test_overflowing_utc_timestamp_raises_fabric_error_and_valid_offset_accepted(self) -> None:
        """CodeRabbit 144: UTC astimezone overflow translates to FabricError."""
        for bad_ts in ("0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"):
            with pytest.raises(FabricError, match="ISO-8601"):
                WarmPoolSlot(
                    slot_id="linux-x86sim:iphone18",
                    device_name="iphone18",
                    backend=BackendKind.LINUX_X86SIM,
                    updated_at=bad_ts,
                )

        valid_slot = WarmPoolSlot(
            slot_id="linux-x86sim:iphone18",
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            updated_at="2026-12-13T12:00:00+05:30",
        )
        assert valid_slot.updated_at == "2026-12-13T12:00:00+05:30"

    def test_release_cool_after_bounds_max_length_detail(self, tmp_path: Path) -> None:
        """CodeRabbit 2276: MAX_DETAIL_LENGTH stop detail does not overflow combined result."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        long_detail = "x" * MAX_DETAIL_LENGTH

        class _VerboseStopDriver(_FakeDriver):
            def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
                self.devices[device_name] = {"name": device_name, "state": "Stopped"}
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=device_name,
                    detail=long_detail,
                )

        drv = _VerboseStopDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        acq = acquire_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="agent-a",
            driver=drv,
        )
        assert acq.ok is True

        rel = release_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="agent-a",
            cool_after=True,
            driver=drv,
        )
        assert rel.ok is True
        assert rel.state == "cold"
        assert len(rel.detail) <= MAX_DETAIL_LENGTH
        assert rel.data["cool_result"]["detail"] == long_detail

    def test_save_snapshot_enforces_max_state_bytes_before_writing(self, tmp_path: Path) -> None:
        """CodeRabbit 681: oversized snapshot fails before overwriting readable state file."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeX86SimDriverWithThaw()
        first = warm_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
        )
        assert first.ok is True
        before_bytes = warm_pool_state_path(paths).read_bytes()

        with (
            patch(
                "simbox.fabric.warm_pool.MAX_WARM_POOL_STATE_BYTES",
                len(before_bytes) + 32,
            ),
            pytest.raises(FabricError, match="exceeds maximum allowed size"),
        ):
            warm_pool_device(
                paths,
                device_name="iphone19",
                backend=BackendKind.LINUX_X86SIM,
                driver=drv,
            )

        # Existing readable state file remains intact and unmodified.
        assert warm_pool_state_path(paths).read_bytes() == before_bytes
        status = get_warm_pool_status(paths)
        assert status.get_slot(BackendKind.LINUX_X86SIM, "iphone18") is not None
        assert status.get_slot(BackendKind.LINUX_X86SIM, "iphone19") is None

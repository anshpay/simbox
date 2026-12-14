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
from collections.abc import Collection
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from simbox.errors import FabricError
from simbox.fabric.drivers.android import AndroidDriver
from simbox.fabric.drivers.linux_kvm_vm import LinuxKvmVmDriver
from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver
from simbox.fabric.interop import (
    SimlockLease,
    acquire_simlock_lease,
    list_simlock_leases,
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

    def stop_device(
        self,
        device_name: str,
        *,
        dry_run: bool = False,
        allow_ambiguous_cli: bool = True,
        expected_serials: Collection[str] | None = None,
    ) -> DriverActionResult:
        call_kwargs: dict[str, Any] = {"dry_run": dry_run}
        if expected_serials is not None:
            call_kwargs["expected_serials"] = frozenset(s.lower() for s in expected_serials)
        self.calls.append(("stop_device", (device_name,), call_kwargs))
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
        expected_serials: Collection[str] | None = None,
        standby: bool | None = None,
    ) -> DriverActionResult:
        del expected_serials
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

    @pytest.mark.parametrize("cool", [True, False])
    @pytest.mark.parametrize("fail", [True, False])
    def test_release_during_boot_keeps_exact_retry_until_replacement(
        self, tmp_path: Path, cool: bool, fail: bool
    ) -> None:
        paths = SimboxPaths(home=tmp_path)
        backend = BackendKind.LINUX_X86SIM
        driver = _FakeX86SimDriverWithThaw()
        prior = acquire_warm_slot(
            paths, backend=backend, device_name="phone", driver=driver, owner="alice"
        ).slot
        assert prior is not None and prior.lease_id is not None

        def release(name: str) -> None:
            result = release_warm_slot(
                paths,
                backend=backend,
                device_name=name,
                owner="alice",
                lease_id=prior.lease_id,
                driver=driver,
                cool_after=cool,
            )
            assert result.data["released"]
            if cool:
                assert result.transition == "warming_in_progress"

        driver.on_boot = release
        driver.fail_boot = fail
        result = warm_pool_device(
            paths, backend=backend, device_name="phone", driver=driver, lease_owner="alice"
        )
        assert not result.ok
        current = get_warm_pool_status(paths).slots[0]
        assert current.lease_id is None and current.lease_generation == prior.lease_generation + 1
        assert current.last_released_lease_id == prior.lease_id
        assert current.last_released_owner == "alice"
        assert (current.cooling_pending, current.late_cool_eligible) == (cool, not cool)

        driver.on_boot = None
        driver.fail_boot = False
        next_lease = acquire_warm_slot(
            paths, backend=backend, device_name="phone", driver=driver, owner="bob"
        ).slot
        assert next_lease is not None and next_lease.lease_id not in (None, prior.lease_id)
        assert next_lease.last_released_lease_id is None
        driver.calls.clear()
        retry = release_warm_slot(
            paths,
            backend=backend,
            device_name="phone",
            owner="alice",
            lease_id=prior.lease_id,
            driver=driver,
            cool_after=True,
        )
        assert not retry.ok and get_warm_pool_status(paths).slots[0] == next_lease
        assert not any(call[0] in {"freeze_device", "stop_device"} for call in driver.calls)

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
        udid = "A1B2C3D4-E5F6-4789-ABCD-EF0123456789"
        udid_lower = udid.lower()
        assert udid_lower != udid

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
            def stop_device(
                self,
                device_name: str,
                *,
                dry_run: bool = False,
                expected_serials: Collection[str] | None = None,
            ) -> DriverActionResult:
                del dry_run, expected_serials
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


class TestWarmPoolRound2Regressions:
    """Direct regression tests for every Round 2 CodeRabbit and Astra 6.3 High finding."""

    def test_same_owner_simlock_never_masks_foreign_simlock_on_other_alias(
        self, tmp_path: Path
    ) -> None:
        """Astra P1 #5: same-owner simlock on UDID must NOT mask foreign simlock on display name."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid = "A1B2C3D4-E5F6-4789-ABCD-EF0123456789"
        mac_drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={"phone": {"name": "phone", "udid": udid, "state": "Booted"}},
        )

        # Owner A holds a simlock on the UDID while foreign owner B holds a simlock on "phone".
        acquire_simlock_lease(
            paths,
            udid,
            owner="owner-a",
            ttl_seconds=300,
            prefer_builtin=True,
        )
        acquire_simlock_lease(
            paths,
            "phone",
            owner="owner-b",
            ttl_seconds=300,
            prefer_builtin=True,
        )

        acq = acquire_warm_slot(
            paths,
            device_name=udid,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            driver=mac_drv,
        )
        assert acq.ok is False
        assert acq.state == "leased"
        assert acq.transition == "refused_simlock"
        assert acq.data["simlock_lease"]["owner"] == "owner-b"
        assert len(acq.data["matching_simlock_leases"]) == 2
        assert not any(call[0] == "boot_device" for call in mac_drv.calls)

        warm_res = warm_pool_device(
            paths,
            device_name=udid,
            backend=BackendKind.MAC_NATIVE,
            lease_owner="owner-a",
            lease_ttl_seconds=300,
            driver=mac_drv,
        )
        assert warm_res.ok is False
        assert warm_res.transition == "refused_simlock"
        assert not any(call[0] == "boot_device" for call in mac_drv.calls)

    def test_list_devices_error_fails_closed_when_simlock_or_leased_slot_exists(
        self, tmp_path: Path
    ) -> None:
        """Astra P1 #6: list_devices() failure while active simlocks exist MUST fail closed."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid = "C0FFEE12-3456-4789-ABCD-EF0123456789"
        acquire_simlock_lease(
            paths,
            udid,
            owner="foreign-agent",
            ttl_seconds=300,
            prefer_builtin=True,
        )

        class _BrokenInventoryMacDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                raise FabricError("xcrun simctl list devices failed: CoreSimulator unavailable")

        broken_drv = _BrokenInventoryMacDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )

        cool_res = cool_pool_device(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            driver=broken_drv,
            allow_stop=True,
        )
        assert cool_res.ok is False
        assert cool_res.state == "leased"
        assert cool_res.transition == "refused_simlock"
        assert not any(call[0] == "stop_device" for call in broken_drv.calls)

        acq_res = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="agent-a",
            driver=broken_drv,
        )
        assert acq_res.ok is False
        assert acq_res.state == "leased"
        assert acq_res.transition == "refused_simlock"
        assert not any(call[0] == "boot_device" for call in broken_drv.calls)

    def test_legacy_slot_without_aliases_probes_inventory_before_granting_acquire(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit 2119 + Astra #6: legacy warm slot without aliases resolves UDID first."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid = "D1E2F3A4-B5C6-4789-ABCD-EF0123456789"

        # Seed a legacy warm mac-native slot keyed by display name with empty aliases=().
        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(mode=0o700, parents=True)
        seeded = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="mac-native:phone",
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=(),
                    revision=1,
                ),
            ),
        )
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        # Foreign owner holds an active simlock on the simulator's UDID.
        acquire_simlock_lease(
            paths,
            udid,
            owner="foreign-agent",
            ttl_seconds=300,
            prefer_builtin=True,
        )

        mac_drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={"phone": {"name": "phone", "udid": udid, "state": "Booted"}},
        )

        # Direct acquire MUST NOT bypass inventory lookup and grant on the legacy slot!
        acq = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="agent-a",
            auto_warm=False,
            driver=mac_drv,
        )
        assert acq.ok is False
        assert acq.state == "leased"
        assert acq.transition == "refused_simlock"
        assert any(call[0] == "list_devices" for call in mac_drv.calls)

        # Persisted slot must remain unleased (not prematurely granted before inventory check).
        persisted = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert persisted is not None
        assert persisted.lease_owner is None
        assert persisted.state == "warm"

        # Even cool_pool_device(..., allow_stop=False) on the legacy slot must refuse!
        cool_noop = cool_pool_device(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            driver=mac_drv,
            allow_stop=False,
        )
        assert cool_noop.ok is False
        assert cool_noop.transition == "refused_simlock"

    def test_duplicate_display_name_simulators_never_merge_or_cross_block_distinct_udids(
        self, tmp_path: Path
    ) -> None:
        """Astra P1 New #1 (iOS): duplicate 'iPhone 16' sims with distinct UDIDs stay disjoint."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid_a = "AAAA1111-2222-4333-8444-555555555555"
        udid_b = "BBBB1111-2222-4333-8444-666666666666"

        class _DuplicateNameMacDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                )
                self.inventory: list[dict[str, Any]] = [
                    {"name": "iPhone 16", "udid": udid_a, "state": "Booted"},
                    {"name": "iPhone 16", "udid": udid_b, "state": "Shutdown"},
                    {
                        "name": "iphone-shared",
                        "udid": "CCCC1111-2222-4333-8444-777777777777",
                        "state": "Booted",
                    },
                    {
                        "name": "iphone-shared",
                        "udid": "DDDD1111-2222-4333-8444-888888888888",
                        "state": "Shutdown",
                    },
                ]

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [dict(item) for item in self.inventory]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                for item in self.inventory:
                    if item["udid"].lower() == device_name.lower() or item["name"] == device_name:
                        item["state"] = "Booted"
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail=f"Booted {device_name}",
                )

            def stop_device(
                self,
                device_name: str,
                *,
                dry_run: bool = False,
                expected_serials: Collection[str] | None = None,
            ) -> DriverActionResult:
                del expected_serials
                self.calls.append(("stop_device", (device_name,), {"dry_run": dry_run}))
                for item in self.inventory:
                    if item["udid"].lower() == device_name.lower() or item["name"] == device_name:
                        item["state"] = "Shutdown"
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=device_name,
                    detail=f"Stopped {device_name}",
                )

        mac_drv = _DuplicateNameMacDriver()

        # Acquire UDID-A and also hold a simlock on UDID-A.
        acq_a = acquire_warm_slot(
            paths,
            device_name=udid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            driver=mac_drv,
        )
        assert acq_a.ok is True
        assert acq_a.slot is not None
        # Ambiguous display name MUST NOT be stored as a persistent alias!
        assert "iPhone 16" not in acq_a.slot.aliases
        assert udid_a in acq_a.slot.aliases

        acquire_simlock_lease(
            paths,
            udid_a,
            owner="owner-a",
            ttl_seconds=300,
            prefer_builtin=True,
        )

        # Locking UDID-A MUST NOT block acquiring or cooling UDID-B!
        acq_b = acquire_warm_slot(
            paths,
            device_name=udid_b,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-b",
            driver=mac_drv,
        )
        assert acq_b.ok is True
        assert acq_b.slot is not None
        assert "iPhone 16" not in acq_b.slot.aliases
        assert udid_b in acq_b.slot.aliases

        rel_b = release_warm_slot(
            paths,
            device_name=udid_b,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-b",
        )
        assert rel_b.ok is True
        cool_b = cool_pool_device(
            paths,
            device_name=udid_b,
            backend=BackendKind.MAC_NATIVE,
            driver=mac_drv,
            allow_stop=True,
        )
        assert cool_b.ok is True
        assert cool_b.state == "cold"

        # Slug duplicate display name: leasing UDID-C does NOT block UDID-D, while cooling the
        # ambiguous display name "iphone-shared" itself MUST fail closed!
        udid_c = "CCCC1111-2222-4333-8444-777777777777"
        udid_d = "DDDD1111-2222-4333-8444-888888888888"
        acq_c = acquire_warm_slot(
            paths,
            device_name=udid_c,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-c",
            driver=mac_drv,
        )
        assert acq_c.ok is True
        assert acq_c.slot is not None
        assert "iphone-shared" not in acq_c.slot.aliases

        acq_d = acquire_warm_slot(
            paths,
            device_name=udid_d,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-d",
            driver=mac_drv,
        )
        assert acq_d.ok is True
        assert acq_d.slot is not None
        assert "iphone-shared" not in acq_d.slot.aliases

        mac_drv.calls.clear()
        cool_ambig = cool_pool_device(
            paths,
            device_name="iphone-shared",
            backend=BackendKind.MAC_NATIVE,
            driver=mac_drv,
            allow_stop=True,
        )
        assert cool_ambig.ok is False
        assert cool_ambig.transition in {"refused_leased", "refused_simlock"}
        assert not any(call[0] == "stop_device" for call in mac_drv.calls)

    def test_android_transient_emulator_serial_never_collides_distinct_avds(
        self, tmp_path: Path
    ) -> None:
        """Astra P1 New #1 (Android): transient emulator-5554 serial never aliases distinct AVDs."""
        paths = SimboxPaths(home=tmp_path / "simbox")

        class _SerialReuseAndroidDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self.inventory: dict[str, dict[str, Any]] = {
                    "avd-a": {
                        "name": "avd-a",
                        "device_id": "avd-a",
                        "id": "emulator-5554",
                        "serial": "emulator-5554",
                        "state": "running",
                    },
                    "avd-b": {
                        "name": "avd-b",
                        "device_id": "avd-b",
                        "serial": None,
                        "state": "stopped",
                    },
                }

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [dict(v) for v in self.inventory.values()]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                self.inventory[device_name]["state"] = "running"
                self.inventory[device_name]["serial"] = "emulator-5554"
                self.inventory[device_name]["id"] = "emulator-5554"
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail=f"Booted {device_name}",
                    data={"name": device_name, "serial": "emulator-5554", "id": "emulator-5554"},
                )

        android_drv = _SerialReuseAndroidDriver()

        # Acquire avd-a while it runs on emulator-5554.
        acq_a = acquire_warm_slot(
            paths,
            device_name="avd-a",
            backend=BackendKind.ANDROID,
            owner="owner-a",
            driver=android_drv,
        )
        assert acq_a.ok is True
        assert acq_a.slot is not None
        assert "emulator-5554" not in acq_a.slot.aliases
        assert acq_a.slot.aliases == ("avd-a",)

        # Later, avd-b boots and gets reassigned the exact same transient port emulator-5554!
        android_drv.inventory["avd-a"]["serial"] = None
        android_drv.inventory["avd-a"]["id"] = None
        android_drv.inventory["avd-b"]["serial"] = "emulator-5554"
        android_drv.inventory["avd-b"]["id"] = "emulator-5554"
        android_drv.inventory["avd-b"]["state"] = "running"

        acq_b = acquire_warm_slot(
            paths,
            device_name="avd-b",
            backend=BackendKind.ANDROID,
            owner="owner-b",
            driver=android_drv,
        )
        assert acq_b.ok is True
        assert acq_b.slot is not None
        assert acq_b.slot.device_name == "avd-b"
        assert "emulator-5554" not in acq_b.slot.aliases
        assert acq_b.slot.aliases == ("avd-b",)

        # Releasing and cooling avd-b must NOT collide with avd-a's active lease!
        assert release_warm_slot(
            paths, device_name="avd-b", backend=BackendKind.ANDROID, owner="owner-b"
        ).ok
        cool_b = cool_pool_device(
            paths, device_name="avd-b", backend=BackendKind.ANDROID, driver=android_drv
        )
        assert cool_b.ok is True
        assert cool_b.state == "cold"

        # avd-a's lease remains completely untouched.
        slot_a = get_warm_pool_status(paths).get_slot(BackendKind.ANDROID, "avd-a")
        assert slot_a is not None
        assert slot_a.state == "leased"
        assert slot_a.lease_owner == "owner-a"

    def test_failed_renewal_refused_simlock_preserves_existing_active_pool_lease(
        self, tmp_path: Path
    ) -> None:
        """Astra P1 New #2: failed renewal (refused_simlock) keeps original pool lease intact."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeX86SimDriverWithThaw()

        # Owner A acquires an active warm-pool lease.
        acq = acquire_warm_slot(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            owner="owner-a",
            ttl_seconds=300,
            driver=drv,
        )
        assert acq.ok is True and acq.slot is not None
        orig_lease_id = acq.slot.lease_id
        orig_expires = acq.slot.lease_expires_at
        assert orig_lease_id is not None and orig_expires is not None

        # Subcase A: Foreign simlock appears DURING Phase 2 of same-owner warm renewal!
        def _inject_foreign_simlock_mid_warm(_name: str) -> None:
            acquire_simlock_lease(
                paths,
                "iphone18",
                owner="foreign-agent",
                ttl_seconds=300,
                prefer_builtin=True,
            )

        mid_warm_drv = _FakeX86SimDriverWithThaw(on_boot=_inject_foreign_simlock_mid_warm)
        mid_warm_drv.devices["iphone18"] = {"name": "iphone18", "state": "Running"}

        renew_warm = warm_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            lease_owner="owner-a",
            lease_ttl_seconds=600,
            driver=mid_warm_drv,
        )
        assert renew_warm.ok is False
        assert renew_warm.transition == "refused_simlock"
        assert renew_warm.state == "leased"

        # Original active pool lease MUST be preserved intact, with pending_op cleanly cleared!
        after_warm = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "iphone18")
        assert after_warm is not None
        assert after_warm.state == "leased"
        assert after_warm.lease_owner == "owner-a"
        assert after_warm.lease_id == orig_lease_id
        assert after_warm.lease_expires_at == orig_expires
        assert after_warm.pending_op is None
        assert after_warm.pending_op_id is None
        assert after_warm.pending_op_pid is None

        # Subcase B: Reentrant acquire renewal while foreign simlock exists also preserves lease!
        renew_acq = acquire_warm_slot(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            owner="owner-a",
            ttl_seconds=600,
            reentrant=True,
            driver=drv,
        )
        assert renew_acq.ok is False
        assert renew_acq.transition == "refused_simlock"
        after_acq = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "iphone18")
        assert after_acq is not None
        assert after_acq.state == "leased"
        assert after_acq.lease_owner == "owner-a"
        assert after_acq.lease_id == orig_lease_id
        assert after_acq.lease_expires_at == orig_expires

    def test_simlock_read_delay_does_not_consume_new_lease_ttl(self, tmp_path: Path) -> None:
        """Astra P2 New #3 + CodeRabbit 1829: TTL starts AFTER the final simlock check finishes."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        clock = [datetime(2026, 12, 13, 19, 0, 0, tzinfo=UTC)]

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

        def _slow_list_simlock_leases(*, paths: SimboxPaths) -> list[SimlockLease]:
            # Advance clock by 6 seconds (longer than the 5-second TTL!) DURING simlock read.
            clock[0] = clock[0] + timedelta(seconds=6)
            return []

        drv = _FakeX86SimDriverWithThaw()
        with (
            patch("simbox.fabric.warm_pool.datetime", _FakeDatetime),
            patch(
                "simbox.fabric.warm_pool.list_simlock_leases", side_effect=_slow_list_simlock_leases
            ),
        ):
            # 1. Post-boot commit path (cold -> warm + lease with 5s TTL):
            acq_cold = acquire_warm_slot(
                paths,
                device_name="phone-cold",
                backend=BackendKind.LINUX_X86SIM,
                owner="agent-a",
                ttl_seconds=5,
                driver=drv,
            )
            assert acq_cold.ok is True and acq_cold.slot is not None
            assert acq_cold.slot.lease_expires_at is not None
            exp_cold = datetime.fromisoformat(acq_cold.slot.lease_expires_at.replace("Z", "+00:00"))
            assert exp_cold == clock[0] + timedelta(seconds=5)
            assert acq_cold.slot.is_lease_expired(now=clock[0]) is False

            # 2. Direct reentrant renewal path (leased -> renewed with 5s TTL):
            renew = acquire_warm_slot(
                paths,
                device_name="phone-cold",
                backend=BackendKind.LINUX_X86SIM,
                owner="agent-a",
                ttl_seconds=5,
                reentrant=True,
                driver=drv,
            )
            assert renew.ok is True and renew.slot is not None
            assert renew.transition == "renewed"
            assert renew.slot.lease_expires_at is not None
            exp_renew = datetime.fromisoformat(renew.slot.lease_expires_at.replace("Z", "+00:00"))
            assert exp_renew == clock[0] + timedelta(seconds=5)
            assert renew.slot.is_lease_expired(now=clock[0]) is False

            # 3. Direct acquire on already-warm slot path (warm -> leased with 5s TTL):
            warm_pool_device(
                paths,
                device_name="phone-warm",
                backend=BackendKind.LINUX_X86SIM,
                driver=drv,
            )
            acq_direct = acquire_warm_slot(
                paths,
                device_name="phone-warm",
                backend=BackendKind.LINUX_X86SIM,
                owner="agent-b",
                ttl_seconds=5,
                driver=drv,
            )
            assert acq_direct.ok is True and acq_direct.slot is not None
            assert acq_direct.transition == "acquired"
            assert acq_direct.slot.lease_expires_at is not None
            exp_direct = datetime.fromisoformat(
                acq_direct.slot.lease_expires_at.replace("Z", "+00:00")
            )
            assert exp_direct == clock[0] + timedelta(seconds=5)
            assert acq_direct.slot.is_lease_expired(now=clock[0]) is False

    def test_reentrant_acquire_checks_all_matching_slots_before_renewing(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit 1813: conflicting second alias slot blocks reentrant renewal on first slot."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid = "E1F2A3B4-C5D6-4789-ABCD-EF0123456789"
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        # Seed a snapshot with TWO slots for the SAME device: "phone" leased by owner-a and
        # its UDID leased by owner-b!
        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(mode=0o700, parents=True)
        seeded = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="mac-native:phone",
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-ownera01",
                    lease_expires_at=future_exp,
                    aliases=("phone", udid),
                    revision=1,
                ),
                WarmPoolSlot(
                    slot_id=f"mac-native:{udid}",
                    device_name=udid,
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-b",
                    lease_id="wpl-ownerb02",
                    lease_expires_at=future_exp,
                    aliases=(udid, "phone"),
                    revision=1,
                ),
            ),
        )
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        mac_drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={"phone": {"name": "phone", "udid": udid, "state": "Booted"}},
        )

        # Reentrant acquire by owner-a MUST inspect BOTH slots and refuse because owner-b holds
        # the UDID slot!
        res = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            reentrant=True,
            driver=mac_drv,
        )
        assert res.ok is False
        assert res.transition == "refused_leased"
        assert res.data["lease_owner"] == "owner-b"

    def test_android_cool_excludes_concurrent_builtin_simlock_grants_until_stop_finishes(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit 3089: direct simlock grant cannot race with an in-flight Android cool."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        cool_entered = threading.Event()
        allow_cool_finish = threading.Event()

        def _pause_during_stop(_name: str) -> None:
            cool_entered.set()
            assert allow_cool_finish.wait(timeout=5.0)

        android_drv = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
            on_cool=_pause_during_stop,
        )
        assert warm_pool_device(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=android_drv,
        ).ok

        cool_out: list[WarmPoolActionResult] = []
        t = threading.Thread(
            target=lambda: cool_out.append(
                cool_pool_device(
                    paths,
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    driver=android_drv,
                )
            )
        )
        t.start()
        try:
            assert cool_entered.wait(timeout=5.0)
            # While cool_pool_device is stopping pixel9, a direct built-in simlock acquire MUST
            # be rejected by the active process-scoped cooling guard lease!
            with pytest.raises(FabricError, match="already leased"):
                acquire_simlock_lease(
                    paths,
                    "pixel9",
                    owner="racer-agent",
                    ttl_seconds=300,
                    prefer_builtin=True,
                )
        finally:
            allow_cool_finish.set()
            t.join(timeout=5.0)

        assert len(cool_out) == 1
        assert cool_out[0].ok is True
        assert cool_out[0].state == "cold"

        # Once cool_pool_device completes, the cooling guard lease is cleanly released and a
        # direct built-in simlock acquire succeeds immediately!
        post_lease = acquire_simlock_lease(
            paths,
            "pixel9",
            owner="racer-agent",
            ttl_seconds=300,
            prefer_builtin=True,
        )
        assert post_lease.active is True
        release_simlock_lease(
            paths,
            "pixel9",
            lease_id=post_lease.lease_id,
            owner="racer-agent",
            prefer_builtin=True,
        )

    def test_release_warm_slot_requires_lease_id_owner_or_force_and_checks_owner_only_mismatch(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit 3280: bare release_warm_slot raises FabricError without mutating state."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeX86SimDriverWithThaw()
        acq = acquire_warm_slot(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            owner="agent-a",
            driver=drv,
        )
        assert acq.ok is True and acq.slot is not None
        orig_lease_id = acq.slot.lease_id

        with pytest.raises(FabricError, match="without lease_id, owner, or force=True"):
            release_warm_slot(
                paths,
                device_name="iphone18",
                backend=BackendKind.LINUX_X86SIM,
            )

        # Active lease remains completely untouched!
        still_leased = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "iphone18")
        assert still_leased is not None
        assert still_leased.state == "leased"
        assert still_leased.lease_id == orig_lease_id

        # Explicit force=True still releases cleanly.
        forced = release_warm_slot(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            force=True,
        )
        assert forced.ok is True
        assert forced.transition == "released"

        # Owner-only lease (lease_id=None) must reject a mismatched lease_id credential!
        state_file = warm_pool_state_path(paths)
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        seeded = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="linux-x86sim:iphone18",
                    device_name="iphone18",
                    backend=BackendKind.LINUX_X86SIM,
                    state="leased",
                    lease_owner="agent-a",
                    lease_id=None,
                    lease_expires_at=future_exp,
                    revision=2,
                ),
            ),
        )
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        mismatch = release_warm_slot(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            lease_id="wpl-wrong999",
        )
        assert mismatch.ok is False
        assert mismatch.transition == "lease_mismatch"
        after_mismatch = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "iphone18")
        assert after_mismatch is not None
        assert after_mismatch.lease_owner == "agent-a"

    def test_owner_only_lease_released_during_warm_is_not_recreated(self, tmp_path: Path) -> None:
        """CodeRabbit 2399: owner-only active lease released mid-warm stays released."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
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
                    state="leased",
                    lease_owner="agent-a",
                    lease_id=None,
                    lease_expires_at=future_exp,
                    revision=1,
                    lease_generation=1,
                ),
            ),
        )
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        def _release_mid_warm(_name: str) -> None:
            rel = release_warm_slot(
                paths,
                device_name="iphone18",
                backend=BackendKind.LINUX_X86SIM,
                owner="agent-a",
            )
            assert rel.ok is True

        drv = _FakeX86SimDriverWithThaw(on_boot=_release_mid_warm)
        res = warm_pool_device(
            paths,
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            lease_owner="agent-a",
            lease_ttl_seconds=300,
            driver=drv,
        )
        assert res.ok is False
        assert res.transition == "lease_changed"
        assert res.state == "warm"
        assert res.slot is not None
        assert res.slot.lease_owner is None
        assert res.slot.lease_id is None

        persisted = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "iphone18")
        assert persisted is not None
        assert persisted.state == "warm"
        assert persisted.lease_owner is None
        assert persisted.lease_id is None

    def test_mac_tart_dry_run_cool_predicts_cold_without_suspend_and_standby_with_suspend(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit 3024: Tart dry-run cool predicts 'cold' when falling back to stop_device."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv_no_suspend = _FakeDriver(
            BackendKind.MAC_TART_VM,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )
        dry_stop = cool_pool_device(
            paths,
            device_name="macos-27-tart",
            backend=BackendKind.MAC_TART_VM,
            driver=drv_no_suspend,
            allow_stop=True,
            dry_run=True,
        )
        assert dry_stop.ok is True
        assert dry_stop.transition == "dry_run"
        assert dry_stop.state == "cold"
        assert dry_stop.data["selected_op"] == "stop"
        assert not any(call[0] == "stop_device" for call in drv_no_suspend.calls)

        drv_suspend = _FakeTartDriverWithSuspend()
        dry_suspend = cool_pool_device(
            paths,
            device_name="macos-27-tart",
            backend=BackendKind.MAC_TART_VM,
            driver=drv_suspend,
            allow_stop=True,
            dry_run=True,
        )
        assert dry_suspend.ok is True
        assert dry_suspend.transition == "dry_run"
        assert dry_suspend.state == "standby"
        assert dry_suspend.data["selected_op"] == "suspend"
        assert not any(call[0] == "suspend_device" for call in drv_suspend.calls)

    def test_pending_op_pid_above_pid_t_max_rejected_with_fabric_error(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit 171: pending_op_pid beyond signed int32 pid_t raises FabricError."""
        for bad_pid in (0, -5, (1 << 31), 10**20):
            with pytest.raises(FabricError, match="pid_t"):
                WarmPoolSlot(
                    slot_id="linux-x86sim:iphone18",
                    device_name="iphone18",
                    backend=BackendKind.LINUX_X86SIM,
                    state="warming",
                    pending_op="warming",
                    pending_op_pid=bad_pid,
                )

        # Persisted JSON with huge pending_op_pid fails closed (FabricError, not OverflowError).
        paths = SimboxPaths(home=tmp_path / "simbox")
        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(mode=0o700, parents=True)
        payload = {
            "schema_version": WARM_POOL_SCHEMA_VERSION,
            "updated_at": utc_now_iso(),
            "slots": [
                {
                    "slot_id": "linux-x86sim:iphone18",
                    "device_name": "iphone18",
                    "backend": "linux-x86sim",
                    "state": "warming",
                    "pending_op": "warming",
                    "pending_op_id": "wpop-hugepid1",
                    "pending_op_pid": 100_000_000_000_000_000_000,
                    "updated_at": utc_now_iso(),
                }
            ],
            "warnings": [],
        }
        state_file.write_text(json.dumps(payload), encoding="utf-8")
        os.chmod(state_file, 0o600)
        with pytest.raises(FabricError, match="pid_t"):
            get_warm_pool_status(paths)

        # Valid maximum signed 32-bit PID is accepted cleanly.
        valid_slot = WarmPoolSlot(
            slot_id="linux-x86sim:iphone18",
            device_name="iphone18",
            backend=BackendKind.LINUX_X86SIM,
            state="warming",
            pending_op="warming",
            pending_op_pid=(1 << 31) - 1,
        )
        assert valid_slot.pending_op_pid == (1 << 31) - 1


class TestWarmPoolRound3Regressions:
    """Direct regression tests for every PR #66 Round 3 CodeRabbit finding and follow-up."""

    def test_reconcile_never_uses_different_uuid_reusing_display_name(self, tmp_path: Path) -> None:
        """CodeRabbit R3 #1: known UUID A must NEVER reconcile from running UUID B named 'phone'."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid_a = "AAAA1111-2222-4333-8444-555555555555"
        udid_b = "BBBB1111-2222-4333-8444-666666666666"

        # Seed both a UUID-keyed slot for A and a display-name slot bound to A.
        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(mode=0o700, parents=True)
        seeded = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id=f"mac-native:{udid_a}",
                    device_name=udid_a,
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=(udid_a, "phone"),
                    revision=1,
                ),
                WarmPoolSlot(
                    slot_id="mac-native:phone",
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=("phone", udid_a),
                    revision=1,
                ),
            ),
        )
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        # UUID A disappeared; a DIFFERENT running device UUID B now uses display name "phone"!
        mac_drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={"phone": {"name": "phone", "udid": udid_b, "state": "Booted"}},
        )

        # Pass 1 AND Pass 2 must BOTH keep A cold (never adopting B's Booted state).
        for _ in range(2):
            reconciled = reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: mac_drv})
            slot_a = reconciled.get_slot(BackendKind.MAC_NATIVE, udid_a)
            slot_phone = reconciled.get_slot(BackendKind.MAC_NATIVE, "phone")
            assert slot_a is not None
            assert slot_a.state == "cold"
            assert udid_b not in slot_a.aliases
            assert slot_phone is not None
            assert slot_phone.state == "cold"
            assert udid_a in slot_phone.aliases
            assert udid_b not in slot_phone.aliases

        # Subsequent auto_warm=False acquire on A MUST return not_warm without booting!
        acq_a = acquire_warm_slot(
            paths,
            device_name=udid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="agent-a",
            auto_warm=False,
            driver=mac_drv,
        )
        assert acq_a.ok is False
        assert acq_a.transition == "not_warm"
        assert not any(call[0] == "boot_device" for call in mac_drv.calls)

    def test_probe_error_blocks_non_reentrant_same_owner_acquisition(self, tmp_path: Path) -> None:
        """CodeRabbit R3 #2: failed alias probe blocks non-reentrant same-owner acquire."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid_a = "AAAA1111-2222-4333-8444-555555555555"
        udid_b = "BBBB1111-2222-4333-8444-666666666666"
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        # (a) With a UUID-bound active lease on "phone" (udid_b), a non-reentrant same-owner
        # acquire of "other" (by display name) is refused while list_devices() fails and SUCCEEDS
        # once list_devices() recovers and proves "other" is udid_a != udid_b!
        paths_bound = SimboxPaths(home=tmp_path / "simbox-bound")
        state_bound = warm_pool_state_path(paths_bound)
        state_bound.parent.mkdir(mode=0o700, parents=True)
        seeded_bound = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="mac-native:phone",
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-bound01",
                    lease_expires_at=future_exp,
                    aliases=("phone", udid_b),
                    revision=1,
                ),
            ),
        )
        state_bound.write_text(json.dumps(seeded_bound.to_dict()), encoding="utf-8")
        os.chmod(state_bound, 0o600)

        # (b) With a legacy UUID-less active lease on "phone" (aliases=()), acquiring udid_a stays
        # refused BOTH while list_devices() fails AND after list_devices() maps "phone" -> udid_b
        # (CodeRabbit R15 #8: a reassigned current display name never excludes a legacy lease!).
        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(mode=0o700, parents=True)
        seeded = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="mac-native:phone",
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-legacy01",
                    lease_expires_at=future_exp,
                    aliases=(),
                    revision=1,
                ),
            ),
        )
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        class _ToggleInventoryMacDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                )
                self.broken = True

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if self.broken:
                    raise FabricError("simctl list failed")
                return [
                    {"name": "phone", "udid": udid_b, "state": "Booted"},
                    {"name": "other", "udid": udid_a, "state": "Shutdown"},
                ]

        drv_bound = _ToggleInventoryMacDriver()
        refused_bound = acquire_warm_slot(
            paths_bound,
            device_name="other",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            reentrant=False,
            driver=drv_bound,
        )
        assert refused_bound.ok is False
        assert refused_bound.transition == "refused_leased"
        assert not any(call[0] == "boot_device" for call in drv_bound.calls)
        assert get_warm_pool_status(paths_bound).get_slot(BackendKind.MAC_NATIVE, "other") is None

        drv_bound.broken = False
        allowed_bound = acquire_warm_slot(
            paths_bound,
            device_name="other",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            reentrant=False,
            driver=drv_bound,
        )
        assert allowed_bound.ok is True
        assert allowed_bound.state == "leased"

        drv = _ToggleInventoryMacDriver()
        # While list_devices() fails, non-reentrant acquire by SAME owner-a on UDID-A MUST refuse!
        refused = acquire_warm_slot(
            paths,
            device_name=udid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            reentrant=False,
            driver=drv,
        )
        assert refused.ok is False
        assert refused.transition == "refused_leased"
        assert not any(call[0] == "boot_device" for call in drv.calls)
        assert get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, udid_a) is None

        # Even after list_devices() maps "phone" -> udid_b, the legacy UUID-less lease MUST still
        # refuse udid_a (because a current display-name mapping cannot prove "phone" wasn't A!).
        drv.broken = False
        still_refused = acquire_warm_slot(
            paths,
            device_name=udid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            reentrant=False,
            driver=drv,
        )
        assert still_refused.ok is False
        assert still_refused.transition == "refused_leased"
        assert not any(call[0] == "boot_device" for call in drv.calls)

    def test_lease_check_identifiers_never_truncated_at_storage_limit(self, tmp_path: Path) -> None:
        """CodeRabbit R3 #3: 32-entry alias cap never drops live UUID from lease checks."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid = "F1E2D3C4-B5A6-4789-ABCD-EF0123456789"
        filler_aliases = tuple(f"legacy-alias-{idx:02d}" for idx in range(1, 32))
        assert len(("phone", *filler_aliases)) == 32

        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(mode=0o700, parents=True)
        seeded = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="mac-native:phone",
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=("phone", *filler_aliases),
                    revision=1,
                ),
            ),
        )
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        # Foreign owner holds active simlock on the simulator's live UUID.
        acquire_simlock_lease(
            paths,
            udid,
            owner="foreign-agent",
            ttl_seconds=300,
            prefer_builtin=True,
        )

        mac_drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={"phone": {"name": "phone", "udid": udid, "state": "Booted"}},
        )

        # Acquire MUST discover UDID without truncating it and refuse!
        acq = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            driver=mac_drv,
        )
        assert acq.ok is False
        assert acq.transition == "refused_simlock"
        assert acq.data["simlock_lease"]["owner"] == "foreign-agent"

        # Cool MUST also discover UDID without truncating it and refuse!
        cool = cool_pool_device(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            driver=mac_drv,
            allow_stop=True,
        )
        assert cool.ok is False
        assert cool.transition == "refused_simlock"
        assert not any(call[0] == "stop_device" for call in mac_drv.calls)

    def test_cooling_uuid_guards_shared_display_name_while_keeping_sibling_uuid_independent(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R3 #4: cooling UUID B excludes shared name grants while UUID A stays free."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid_a = "AAAA1111-2222-4333-8444-555555555555"
        udid_b = "BBBB1111-2222-4333-8444-666666666666"
        cool_entered = threading.Event()
        allow_cool_finish = threading.Event()

        class _SharedNameSlowCoolMacDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                )
                self.inventory: list[dict[str, Any]] = [
                    {"name": "iphone-shared", "udid": udid_a, "state": "Booted"},
                    {"name": "iphone-shared", "udid": udid_b, "state": "Booted"},
                ]

            def list_devices(self) -> list[dict[str, Any]]:
                return [dict(item) for item in self.inventory]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                for item in self.inventory:
                    if item["udid"].lower() == device_name.lower():
                        item["state"] = "Booted"
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail=f"Booted {device_name}",
                )

            def stop_device(
                self,
                device_name: str,
                *,
                dry_run: bool = False,
                expected_serials: Collection[str] | None = None,
            ) -> DriverActionResult:
                del dry_run, expected_serials
                if device_name.lower() == udid_b.lower():
                    cool_entered.set()
                    assert allow_cool_finish.wait(timeout=5.0)
                for item in self.inventory:
                    if item["udid"].lower() == device_name.lower():
                        item["state"] = "Shutdown"
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=device_name,
                    detail=f"Stopped {device_name}",
                )

        mac_drv = _SharedNameSlowCoolMacDriver()
        assert warm_pool_device(
            paths, device_name=udid_a, backend=BackendKind.MAC_NATIVE, driver=mac_drv
        ).ok
        assert warm_pool_device(
            paths, device_name=udid_b, backend=BackendKind.MAC_NATIVE, driver=mac_drv
        ).ok

        cool_out: list[WarmPoolActionResult] = []
        t = threading.Thread(
            target=lambda: cool_out.append(
                cool_pool_device(
                    paths,
                    device_name=udid_b,
                    backend=BackendKind.MAC_NATIVE,
                    driver=mac_drv,
                    allow_stop=True,
                )
            )
        )
        t.start()
        try:
            assert cool_entered.wait(timeout=5.0)

            # 1. Direct built-in simlock acquire on shared name "iphone-shared" MUST be rejected!
            with pytest.raises(FabricError, match="already leased"):
                acquire_simlock_lease(
                    paths,
                    "iphone-shared",
                    owner="racer",
                    ttl_seconds=300,
                    prefer_builtin=True,
                )

            # 2. Warm-pool acquire on ambiguous "iphone-shared" MUST also be rejected!
            ambig_acq = acquire_warm_slot(
                paths,
                device_name="iphone-shared",
                backend=BackendKind.MAC_NATIVE,
                owner="racer",
                driver=mac_drv,
            )
            assert ambig_acq.ok is False
            assert ambig_acq.transition == "refused_simlock"

            # 3. Direct built-in simlock acquire on sibling UUID A MUST SUCCEED independently!
            simlock_a = acquire_simlock_lease(
                paths,
                udid_a,
                owner="owner-a",
                ttl_seconds=300,
                prefer_builtin=True,
            )
            assert simlock_a.active is True

            # 4. Warm-pool acquire on sibling UUID A by owner-a MUST SUCCEED independently!
            acq_a = acquire_warm_slot(
                paths,
                device_name=udid_a,
                backend=BackendKind.MAC_NATIVE,
                owner="owner-a",
                driver=mac_drv,
            )
            assert acq_a.ok is True
            assert acq_a.state == "leased"
            assert acq_a.slot is not None
            assert "iphone-shared" not in acq_a.slot.aliases
        finally:
            allow_cool_finish.set()
            t.join(timeout=5.0)

        assert len(cool_out) == 1
        assert cool_out[0].ok is True
        assert cool_out[0].state == "cold"

        # After UUID B finishes cooling, "iphone-shared" guard is cleanly released.
        post_shared = acquire_simlock_lease(
            paths,
            "iphone-shared",
            owner="racer",
            ttl_seconds=300,
            prefer_builtin=True,
        )
        assert post_shared.active is True
        release_simlock_lease(
            paths,
            "iphone-shared",
            lease_id=post_shared.lease_id,
            owner="racer",
            prefer_builtin=True,
        )

    def test_android_live_serial_guarded_during_cool_and_simlock_checked_without_persisting(
        self, tmp_path: Path
    ) -> None:
        """Follow-up PRRC_kwDOWLcHvc8AAAABJGQo6w: guard live emulator-5554 without persisting it."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        cool_entered = threading.Event()
        allow_cool_finish = threading.Event()

        class _LiveSerialAndroidDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self.broken = False
                self.serial: str | None = "emulator-5554"

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if self.broken:
                    raise FabricError("adb failed")
                return [
                    {
                        "name": "pixel9",
                        "device_id": "pixel9",
                        "serial": self.serial,
                        "state": "running" if self.serial else "stopped",
                    }
                ]

            def stop_device(
                self,
                device_name: str,
                *,
                dry_run: bool = False,
                expected_serials: Collection[str] | None = None,
            ) -> DriverActionResult:
                del expected_serials
                self.calls.append(("stop_device", (device_name,), {"dry_run": dry_run}))
                cool_entered.set()
                assert allow_cool_finish.wait(timeout=5.0)
                self.serial = None
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=device_name,
                    detail="Stopped pixel9",
                )

        android_drv = _LiveSerialAndroidDriver()
        assert warm_pool_device(
            paths, device_name="pixel9", backend=BackendKind.ANDROID, driver=android_drv
        ).ok

        # 1. Active simlock on live transient serial emulator-5554 blocks BOTH acquire AND cool!
        serial_lease = acquire_simlock_lease(
            paths,
            "emulator-5554",
            owner="foreign-agent",
            ttl_seconds=300,
            prefer_builtin=True,
        )
        acq_refused = acquire_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="owner-a",
            driver=android_drv,
        )
        assert acq_refused.ok is False
        assert acq_refused.transition == "refused_simlock"

        cool_refused = cool_pool_device(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=android_drv,
        )
        assert cool_refused.ok is False
        assert cool_refused.transition == "refused_simlock"
        assert not any(call[0] == "stop_device" for call in android_drv.calls)

        # Broken list_devices() while active emulator-5554 simlock exists ALSO fails closed!
        android_drv.broken = True
        cool_broken = cool_pool_device(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=android_drv,
        )
        assert cool_broken.ok is False
        assert cool_broken.transition == "refused_simlock"
        android_drv.broken = False

        # Release emulator-5554 simlock and cool pixel9 -> cooling guard MUST lock emulator-5554!
        release_simlock_lease(
            paths,
            "emulator-5554",
            lease_id=serial_lease.lease_id,
            owner="foreign-agent",
            prefer_builtin=True,
        )

        cool_out: list[WarmPoolActionResult] = []
        t = threading.Thread(
            target=lambda: cool_out.append(
                cool_pool_device(
                    paths,
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    driver=android_drv,
                )
            )
        )
        t.start()
        try:
            assert cool_entered.wait(timeout=5.0)
            with pytest.raises(FabricError, match="already leased"):
                acquire_simlock_lease(
                    paths,
                    "emulator-5554",
                    owner="racer",
                    ttl_seconds=300,
                    prefer_builtin=True,
                )
        finally:
            allow_cool_finish.set()
            t.join(timeout=5.0)

        assert len(cool_out) == 1
        assert cool_out[0].ok is True
        assert cool_out[0].state == "cold"

        # Transient serial MUST NEVER be persisted into warm_pool.json aliases!
        slot = get_warm_pool_status(paths).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot is not None
        assert slot.aliases == ("pixel9",)
        assert "emulator-5554" not in slot.aliases

        # Guard on emulator-5554 is cleanly released after cooling completes.
        post_serial = acquire_simlock_lease(
            paths,
            "emulator-5554",
            owner="racer",
            ttl_seconds=300,
            prefer_builtin=True,
        )
        assert post_serial.active is True
        release_simlock_lease(
            paths,
            "emulator-5554",
            lease_id=post_serial.lease_id,
            owner="racer",
            prefer_builtin=True,
        )

    def test_cool_guard_heartbeat_renews_lease_across_slow_stop_and_stops_cleanly(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R3 #5: heartbeat renews cooling simlock guard during slow stop & cleans up."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        cool_entered = threading.Event()
        allow_cool_finish = threading.Event()

        def _slow_stop(_name: str) -> None:
            cool_entered.set()
            assert allow_cool_finish.wait(timeout=5.0)

        android_drv = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
            on_cool=_slow_stop,
        )
        assert warm_pool_device(
            paths, device_name="pixel9", backend=BackendKind.ANDROID, driver=android_drv
        ).ok

        cool_out: list[WarmPoolActionResult] = []
        with (
            patch("simbox.fabric.warm_pool._COOL_GUARD_TTL_SECONDS", 5),
            patch("simbox.fabric.warm_pool._COOL_GUARD_RENEW_INTERVAL_SECONDS", 0.05),
        ):
            t = threading.Thread(
                target=lambda: cool_out.append(
                    cool_pool_device(
                        paths,
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        driver=android_drv,
                    )
                )
            )
            t.start()
            try:
                assert cool_entered.wait(timeout=5.0)
                initial_leases = [
                    lease
                    for lease in list_simlock_leases(paths=paths)
                    if lease.resource == "pixel9"
                ]
                assert len(initial_leases) == 1
                initial_expires = datetime.fromisoformat(
                    initial_leases[0].expires_at.replace("Z", "+00:00")
                )

                # Wait deterministically until the heartbeat advances expires_at!
                deadline = time.monotonic() + 2.0
                advanced_expires = initial_expires
                while time.monotonic() < deadline:
                    cur_leases = [
                        lease
                        for lease in list_simlock_leases(paths=paths)
                        if lease.resource == "pixel9"
                    ]
                    if cur_leases:
                        cur_exp = datetime.fromisoformat(
                            cur_leases[0].expires_at.replace("Z", "+00:00")
                        )
                        if cur_exp > initial_expires:
                            advanced_expires = cur_exp
                            break
                    time.sleep(0.03)
                assert advanced_expires > initial_expires

                # Guard remains exclusive after renewal.
                with pytest.raises(FabricError, match="already leased"):
                    acquire_simlock_lease(
                        paths,
                        "pixel9",
                        owner="racer",
                        ttl_seconds=300,
                        prefer_builtin=True,
                    )
            finally:
                allow_cool_finish.set()
                t.join(timeout=5.0)

        assert len(cool_out) == 1
        assert cool_out[0].ok is True

        # Wait past two heartbeat intervals to verify thread stopped and never resurrected guard!
        time.sleep(0.12)
        assert [
            lease for lease in list_simlock_leases(paths=paths) if lease.resource == "pixel9"
        ] == []

    def test_reconcile_skips_cooling_slot_whose_owner_exits_after_phase2_inventory_read(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R3 #6: never commit stale 'warm' from inventory predating owner exit."""
        from simbox.fabric import warm_pool as wp_mod

        paths = SimboxPaths(home=tmp_path / "simbox")
        op_id = "wpop-livecool01"
        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(mode=0o700, parents=True)
        seeded = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="android:pixel9",
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="cooling",
                    pending_op="cooling",
                    pending_op_id=op_id,
                    pending_op_pid=os.getpid(),
                    pending_op_host=socket.gethostname(),
                    revision=2,
                ),
                WarmPoolSlot(
                    slot_id="android:steady-pixel",
                    device_name="steady-pixel",
                    backend=BackendKind.ANDROID,
                    state="warming",
                    pending_op="warming",
                    pending_op_id="wpop-deadold1",
                    pending_op_pid=None,
                    pending_op_host=None,
                    revision=1,
                ),
            ),
        )
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        # Register op_id as ALIVE before Pass 1 starts. During Phase 2 list_devices(), return
        # stale "running" for pixel9 and simulate cooling stopping pixel9 + crashing before commit!
        pixel9_stopped = [False]

        class _CrashDuringProbeAndroidDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                if not pixel9_stopped[0]:
                    stale = [
                        {"name": "pixel9", "state": "running"},
                        {"name": "steady-pixel", "state": "running"},
                    ]
                    # Simulate cooling finishing stop_device and dying before Phase 3 commit!
                    pixel9_stopped[0] = True
                    wp_mod._unregister_local_op(op_id)
                    return stale
                return [
                    {"name": "pixel9", "state": "stopped"},
                    {"name": "steady-pixel", "state": "running"},
                ]

        drv = _CrashDuringProbeAndroidDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )

        wp_mod._register_local_op(op_id)
        try:
            # Pass 1: pixel9's owner was alive BEFORE Phase 2 read -> MUST skip pixel9 instead
            # of committing stale "warm"! (steady-pixel whose owner was already dead recovers.)
            pass1 = reconcile_warm_pool(paths, drivers={BackendKind.ANDROID: drv})
        finally:
            wp_mod._unregister_local_op(op_id)

        slot_p1 = pass1.get_slot(BackendKind.ANDROID, "pixel9")
        steady_p1 = pass1.get_slot(BackendKind.ANDROID, "steady-pixel")
        assert slot_p1 is not None
        assert slot_p1.state == "cooling"
        assert slot_p1.pending_op == "cooling"
        assert steady_p1 is not None
        assert steady_p1.state == "warm"
        assert steady_p1.pending_op is None

        # Pass 2: owner is now ALREADY dead before Phase 2 read -> fresh "stopped" commits "cold"!
        pass2 = reconcile_warm_pool(paths, drivers={BackendKind.ANDROID: drv})
        slot_p2 = pass2.get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_p2 is not None
        assert slot_p2.state == "cold"
        assert slot_p2.pending_op is None

    def test_dry_run_cool_and_warm_reject_missing_driver_consistently(self, tmp_path: Path) -> None:
        """CodeRabbit R3 #7: dry-run cool & warm reject unregistered backends like real runs."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        empty_registry = DriverRegistry()

        for bk, allow_stop in (
            (BackendKind.ANDROID, False),
            (BackendKind.MAC_TART_VM, True),
            (BackendKind.LINUX_X86SIM, False),
        ):
            dry_cool = cool_pool_device(
                paths,
                device_name="dev-1",
                backend=bk,
                registry=empty_registry,
                allow_stop=allow_stop,
                dry_run=True,
            )
            real_cool = cool_pool_device(
                paths,
                device_name="dev-1",
                backend=bk,
                registry=empty_registry,
                allow_stop=allow_stop,
                dry_run=False,
            )
            assert dry_cool.ok is False
            assert dry_cool.transition == "unsupported"
            assert real_cool.ok is False
            assert real_cool.transition == "unsupported"

        dry_warm = warm_pool_device(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            registry=empty_registry,
            dry_run=True,
        )
        assert dry_warm.ok is False
        assert dry_warm.transition == "unsupported"

    def test_release_warm_slot_selects_leased_alias_row_by_lease_id_and_checks_owner(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R3 #8: release by 'phone' with UUID row's lease_id releases the UUID row."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid = "A1B2C3D4-E5F6-4789-ABCD-EF0123456789"
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        # Exact-name row "phone" is unleased; alias UUID row holds the active lease!
        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(mode=0o700, parents=True)
        seeded = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="mac-native:phone",
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=("phone", udid),
                    revision=1,
                ),
                WarmPoolSlot(
                    slot_id=f"mac-native:{udid}",
                    device_name=udid,
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-uuid0001",
                    lease_expires_at=future_exp,
                    aliases=(udid,),
                    revision=1,
                ),
            ),
        )
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        # Wrong owner with valid UUID lease_id MUST return owner_mismatch on the UUID row!
        wrong_owner = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-uuid0001",
            owner="owner-wrong",
        )
        assert wrong_owner.ok is False
        assert wrong_owner.transition == "owner_mismatch"

        # Matching lease_id + owner releases the UUID row!
        released = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-uuid0001",
            owner="owner-a",
        )
        assert released.ok is True
        assert released.transition == "released"
        assert released.data["released"] is True
        assert released.slot is not None
        assert released.slot.device_name == udid

        uuid_slot = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, udid)
        assert uuid_slot is not None
        assert uuid_slot.state == "warm"
        assert uuid_slot.lease_id is None

        # Releasing again when no matching slot holds a lease remains a clean no-op.
        noop = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-uuid0001",
        )
        assert noop.ok is True
        assert noop.transition == "noop"
        assert noop.data["released"] is False

    def test_acquire_auto_warm_false_resolves_uuid_to_legacy_warm_name_slot_without_booting(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R3 #9: auto_warm=False resolves UUID -> legacy warm 'phone' without boot."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid = "A1B2C3D4-E5F6-4789-ABCD-EF0123456789"
        udid_other = "FFFF1111-2222-4333-8444-999999999999"

        # Seed a legacy warm mac-native slot keyed by "phone" with empty aliases=().
        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(mode=0o700, parents=True)
        seeded = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="mac-native:phone",
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=(),
                    revision=1,
                ),
            ),
        )
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        mac_drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                "phone": {"name": "phone", "udid": udid, "state": "Booted"},
                "other": {"name": "other", "udid": udid_other, "state": "Shutdown"},
            },
        )

        # Requesting an unrelated UUID with auto_warm=False still returns not_warm without booting!
        not_warm = acquire_warm_slot(
            paths,
            device_name=udid_other,
            backend=BackendKind.MAC_NATIVE,
            owner="agent-a",
            auto_warm=False,
            driver=mac_drv,
        )
        assert not_warm.ok is False
        assert not_warm.transition == "not_warm"
        assert not any(call[0] == "boot_device" for call in mac_drv.calls)

        # Requesting the matching UUID with auto_warm=False resolves "phone" and leases it!
        acq = acquire_warm_slot(
            paths,
            device_name=udid,
            backend=BackendKind.MAC_NATIVE,
            owner="agent-a",
            auto_warm=False,
            driver=mac_drv,
        )
        assert acq.ok is True
        assert acq.transition == "acquired"
        assert acq.state == "leased"
        assert acq.slot is not None
        assert acq.slot.device_name == "phone"
        assert udid in acq.slot.aliases
        assert not any(call[0] == "boot_device" for call in mac_drv.calls)


class TestWarmPoolRound4Regressions:
    """Direct regression tests for every PR #66 Round 4 CodeRabbit finding and follow-up."""

    def test_all_aliases_retains_32nd_stored_uuid_for_reconcile_and_simlock_guard(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R4 #1 + Follow-up PRRC_kwDOWLcHvc8AAAABJGZBgw: keep all 32 stored aliases."""
        udid_a = "AAAA1111-2222-4333-8444-555555555555"
        udid_b = "BBBB1111-2222-4333-8444-666666666666"
        # Exactly 32 stored aliases NOT including device_name="phone", with UUID A as the 32nd!
        stored_32 = (*(f"alias-{idx:02d}" for idx in range(1, 32)), udid_a)
        assert len(stored_32) == 32
        assert "phone" not in stored_32

        slot = WarmPoolSlot(
            slot_id="mac-native:phone",
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            state="warm",
            aliases=stored_32,
            revision=1,
        )
        all_ids = slot.all_aliases()
        assert len(all_ids) == 33
        assert all_ids[0] == "phone"
        assert udid_a in all_ids

        # Subcase A (R4 #1 — reconciliation): UUID A vanishes and running UUID B reuses "phone".
        # Reconciliation MUST retain UUID A from the 32nd alias and NOT adopt UUID B's state!
        paths_rec = SimboxPaths(home=tmp_path / "simbox-rec")
        rec_file = warm_pool_state_path(paths_rec)
        rec_file.parent.mkdir(mode=0o700, parents=True)
        rec_file.write_text(
            json.dumps(
                WarmPoolSnapshot(
                    schema_version=WARM_POOL_SCHEMA_VERSION,
                    updated_at=utc_now_iso(),
                    slots=(slot,),
                ).to_dict()
            ),
            encoding="utf-8",
        )
        os.chmod(rec_file, 0o600)

        drv_reused = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={"phone": {"name": "phone", "udid": udid_b, "state": "Booted"}},
        )
        reconciled = reconcile_warm_pool(paths_rec, drivers={BackendKind.MAC_NATIVE: drv_reused})
        rec_slot = reconciled.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert rec_slot is not None
        assert rec_slot.state == "cold"
        assert udid_a in rec_slot.aliases
        assert udid_b not in rec_slot.aliases

        # Subcase B (Follow-up PRRC_kwDOWLcHvc8AAAABJGZBgw — guard check when inventory is empty):
        # Foreign simlock on the 32nd alias (UUID A) MUST block BOTH acquire AND cool!
        paths_guard = SimboxPaths(home=tmp_path / "simbox-guard")
        guard_file = warm_pool_state_path(paths_guard)
        guard_file.parent.mkdir(mode=0o700, parents=True)
        guard_file.write_text(
            json.dumps(
                WarmPoolSnapshot(
                    schema_version=WARM_POOL_SCHEMA_VERSION,
                    updated_at=utc_now_iso(),
                    slots=(slot,),
                ).to_dict()
            ),
            encoding="utf-8",
        )
        os.chmod(guard_file, 0o600)

        acquire_simlock_lease(
            paths_guard,
            udid_a,
            owner="foreign-agent",
            ttl_seconds=300,
            prefer_builtin=True,
        )
        drv_empty = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={},
        )

        acq = acquire_warm_slot(
            paths_guard,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="agent-a",
            driver=drv_empty,
        )
        assert acq.ok is False
        assert acq.transition == "refused_simlock"
        assert acq.data["simlock_lease"]["owner"] == "foreign-agent"

        cool = cool_pool_device(
            paths_guard,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            driver=drv_empty,
            allow_stop=True,
        )
        assert cool.ok is False
        assert cool.transition == "refused_simlock"
        assert not any(call[0] == "stop_device" for call in drv_empty.calls)

    def test_cooling_by_name_after_rename_stops_verified_uuid_not_other_leased_device(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R4 #2: cooling 'phone' after rename stops verified UUID A, never leased B."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid_a = "AAAA1111-2222-4333-8444-555555555555"
        udid_b = "BBBB1111-2222-4333-8444-666666666666"
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        # Slot "phone" is unleased and stores UUID A; UUID B is actively leased by owner-b!
        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(mode=0o700, parents=True)
        seeded = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="mac-native:phone",
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=("phone", udid_a),
                    revision=1,
                ),
                WarmPoolSlot(
                    slot_id=f"mac-native:{udid_b}",
                    device_name=udid_b,
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-b",
                    lease_id="wpl-ownerb01",
                    lease_expires_at=future_exp,
                    aliases=(udid_b,),
                    revision=1,
                ),
            ),
        )
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        # In CoreSimulator, UUID A was renamed to "phone-old", while leased UUID B took "phone"!
        class _RenameTrackingMacDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                )
                self.stopped_udids: list[str] = []
                self.inventory: list[dict[str, Any]] = [
                    {"name": "phone-old", "udid": udid_a, "state": "Booted"},
                    {"name": "phone", "udid": udid_b, "state": "Booted"},
                ]

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [dict(item) for item in self.inventory]

            def stop_device(
                self,
                device_name: str,
                *,
                dry_run: bool = False,
                expected_serials: Collection[str] | None = None,
            ) -> DriverActionResult:
                del expected_serials
                self.calls.append(("stop_device", (device_name,), {"dry_run": dry_run}))
                # Simulate MacNativeDriver._resolve_device: match UDID first, else display name.
                target = next(
                    (i for i in self.inventory if i["udid"].lower() == device_name.lower()),
                    None,
                )
                if target is None:
                    target = next((i for i in self.inventory if i["name"] == device_name), None)
                assert target is not None
                target["state"] = "Shutdown"
                self.stopped_udids.append(target["udid"])
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=device_name,
                    detail=f"Stopped {target['udid']}",
                )

        mac_drv = _RenameTrackingMacDriver()

        # Subcase A (mac-native): stop MUST be bound to UUID A, NEVER stopping leased UUID B!
        cool_res = cool_pool_device(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            driver=mac_drv,
            allow_stop=True,
        )
        assert cool_res.ok is True
        assert cool_res.state == "cold"
        assert mac_drv.stopped_udids == [udid_a]
        assert any(call[0] == "stop_device" and call[1] == (udid_a,) for call in mac_drv.calls)
        # Leased UUID B remains Booted and leased!
        assert mac_drv.inventory[1]["state"] == "Booted"
        slot_b = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, udid_b)
        assert slot_b is not None and slot_b.state == "leased"

        # Subcase B (non-UUID backend linux-x86sim): refuses with name_mismatch instead of freezing!
        paths_x86 = SimboxPaths(home=tmp_path / "simbox-x86")
        x86_file = warm_pool_state_path(paths_x86)
        x86_file.parent.mkdir(mode=0o700, parents=True)
        x86_file.write_text(
            json.dumps(
                WarmPoolSnapshot(
                    schema_version=WARM_POOL_SCHEMA_VERSION,
                    updated_at=utc_now_iso(),
                    slots=(
                        WarmPoolSlot(
                            slot_id="linux-x86sim:phone",
                            device_name="phone",
                            backend=BackendKind.LINUX_X86SIM,
                            state="warm",
                            aliases=("phone", udid_a),
                            revision=1,
                        ),
                    ),
                ).to_dict()
            ),
            encoding="utf-8",
        )
        os.chmod(x86_file, 0o600)

        class _RenameX86Driver(_FakeX86SimDriverWithThaw):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [
                    {"name": "phone-old", "udid": udid_a, "state": "Running"},
                    {"name": "phone", "udid": udid_b, "state": "Running"},
                ]

        x86_drv = _RenameX86Driver()
        x86_cool = cool_pool_device(
            paths_x86,
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            driver=x86_drv,
        )
        assert x86_cool.ok is False
        assert x86_cool.transition == "name_mismatch"
        assert not any(call[0] in {"freeze_device", "stop_device"} for call in x86_drv.calls)

    def test_cooling_guard_renewal_failures_and_exclusivity_loss_are_recorded_and_reported(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R4 #3: record renewal failures and fail visibly on lost guard exclusivity."""
        from simbox.fabric import warm_pool as wp_mod

        # Subcase A: Guard renewal fails AND another owner takes over while stop is in flight!
        paths_lost = SimboxPaths(home=tmp_path / "simbox-lost")
        cool_entered = threading.Event()
        allow_finish = threading.Event()
        real_acquire = wp_mod.acquire_simlock_lease
        renewal_attempt = [0]

        def _failing_renewal_acquire(*args: Any, **kwargs: Any) -> SimlockLease:
            # Let Phase 1 initial acquire and pre-dispatch verify succeed; fail in-flight Phase 2
            # heartbeat renewals once stop_device has started!
            if (
                cool_entered.is_set()
                and not allow_finish.is_set()
                and kwargs.get("reentrant") is True
                and str(kwargs.get("owner", "")).startswith("simbox-cool-")
            ):
                renewal_attempt[0] += 1
                raise OSError("simulated disk write failure during guard renewal")
            return real_acquire(*args, **kwargs)

        def _slow_stop_with_takeover(_name: str) -> None:
            cool_entered.set()
            assert allow_finish.wait(timeout=5.0)

        drv_lost = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
            on_cool=_slow_stop_with_takeover,
        )
        assert warm_pool_device(
            paths_lost, device_name="pixel9", backend=BackendKind.ANDROID, driver=drv_lost
        ).ok

        cool_out: list[WarmPoolActionResult] = []
        with (
            patch("simbox.fabric.warm_pool._COOL_GUARD_TTL_SECONDS", 5),
            patch("simbox.fabric.warm_pool._COOL_GUARD_RENEW_INTERVAL_SECONDS", 0.03),
            patch(
                "simbox.fabric.warm_pool.acquire_simlock_lease",
                side_effect=_failing_renewal_acquire,
            ),
        ):
            t = threading.Thread(
                target=lambda: cool_out.append(
                    cool_pool_device(
                        paths_lost,
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        driver=drv_lost,
                    )
                )
            )
            t.start()
            try:
                assert cool_entered.wait(timeout=5.0)
                # Wait for at least one recorded heartbeat renewal failure.
                deadline = time.monotonic() + 2.0
                while renewal_attempt[0] < 1 and time.monotonic() < deadline:
                    time.sleep(0.02)
                assert renewal_attempt[0] >= 1

                # Simulate guard expiry / external takeover by foreign owner "racer"!
                release_simlock_lease(paths_lost, "pixel9", force=True, prefer_builtin=True)
                racer_lease = real_acquire(
                    paths_lost,
                    "pixel9",
                    owner="racer",
                    ttl_seconds=300,
                    prefer_builtin=True,
                )
                assert racer_lease.active is True
            finally:
                allow_finish.set()
                t.join(timeout=5.0)

        assert len(cool_out) == 1
        res_lost = cool_out[0]
        assert res_lost.ok is False
        assert res_lost.transition == "guard_lost"
        assert res_lost.data["guard_exclusivity_lost"] is True
        assert res_lost.data["guard_renewal_failures"]
        assert any("exclusivity" in w.lower() for w in res_lost.warnings)
        assert res_lost.slot is not None and res_lost.slot.last_error is not None

        # Cleanup MUST NOT delete the foreign owner's replacement simlock lease!
        active_after = [
            lease for lease in list_simlock_leases(paths=paths_lost) if lease.resource == "pixel9"
        ]
        assert len(active_after) == 1
        assert active_after[0].owner == "racer"

        # Subcase B: Single transient renewal failure that recovers BEFORE expiry is still recorded!
        paths_transient = SimboxPaths(home=tmp_path / "simbox-transient")
        transient_entered = threading.Event()
        transient_recovered = threading.Event()
        transient_calls = [0]

        def _transient_fail_acquire(*args: Any, **kwargs: Any) -> SimlockLease:
            if (
                transient_entered.is_set()
                and kwargs.get("reentrant") is True
                and str(kwargs.get("owner", "")).startswith("simbox-cool-")
            ):
                transient_calls[0] += 1
                if transient_calls[0] == 1:
                    raise OSError("transient EAGAIN on guard renewal")
                res = real_acquire(*args, **kwargs)
                transient_recovered.set()
                return res
            return real_acquire(*args, **kwargs)

        def _wait_until_recovered(_name: str) -> None:
            transient_entered.set()
            assert transient_recovered.wait(timeout=3.0)

        drv_transient = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
            on_cool=_wait_until_recovered,
        )
        assert warm_pool_device(
            paths_transient, device_name="pixel9", backend=BackendKind.ANDROID, driver=drv_transient
        ).ok

        with (
            patch("simbox.fabric.warm_pool._COOL_GUARD_TTL_SECONDS", 5),
            patch("simbox.fabric.warm_pool._COOL_GUARD_RENEW_INTERVAL_SECONDS", 0.03),
            patch(
                "simbox.fabric.warm_pool.acquire_simlock_lease",
                side_effect=_transient_fail_acquire,
            ),
        ):
            res_transient = cool_pool_device(
                paths_transient,
                device_name="pixel9",
                backend=BackendKind.ANDROID,
                driver=drv_transient,
            )

        assert res_transient.ok is True
        assert res_transient.transition == "stopped"
        assert res_transient.data["guard_renewal_failures"]
        assert any(
            "transient EAGAIN" in msg for msg in res_transient.data["guard_renewal_failures"]
        )
        assert res_transient.warnings

    def test_probe_error_refuses_same_owner_reentrant_grant_preventing_duplicate_lease(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R4 #4: probe error blocks same-owner reentrant grant on unresolved lease."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid_a = "AAAA1111-2222-4333-8444-555555555555"
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        state_file = warm_pool_state_path(paths)
        # (a) UUID-bound active lease on udid_a (without display name "phone" yet): while
        # list_devices() fails, reentrant acquire by SAME owner-a on "phone" MUST refuse without
        # creating a second row; once inventory recovers and maps "phone" -> udid_a, reentrant
        # renewal renews the existing udid_a row cleanly!
        paths_bound = SimboxPaths(home=tmp_path / "simbox-bound")
        state_bound = warm_pool_state_path(paths_bound)
        state_bound.parent.mkdir(mode=0o700, parents=True)
        seeded_bound = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, udid_a),
                    device_name=udid_a,
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-orig0001",
                    lease_expires_at=future_exp,
                    aliases=(udid_a,),
                    revision=1,
                ),
            ),
        )
        state_bound.write_text(json.dumps(seeded_bound.to_dict()), encoding="utf-8")
        os.chmod(state_bound, 0o600)

        # (b) Legacy UUID-less active lease on "phone" (aliases=()): stays refused BOTH while
        # list_devices() fails AND after inventory returns "phone" -> udid_a (CodeRabbit R16 #7:
        # never renew a UUID-less legacy simulator lease using readiness from a mutable name!).
        state_file.parent.mkdir(mode=0o700, parents=True)
        seeded = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="mac-native:phone",
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-orig0001",
                    lease_expires_at=future_exp,
                    aliases=(),
                    revision=1,
                ),
            ),
        )
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        class _ToggleDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                )
                self.broken = True

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if self.broken:
                    raise FabricError("simctl list failed")
                return [{"name": "phone", "udid": udid_a, "state": "Booted"}]

        drv_bound = _ToggleDriver()
        refused_bound = acquire_warm_slot(
            paths_bound,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            reentrant=True,
            driver=drv_bound,
        )
        assert refused_bound.ok is False
        assert refused_bound.transition == "refused_leased"
        assert not any(call[0] == "boot_device" for call in drv_bound.calls)
        snap_b = get_warm_pool_status(paths_bound)
        assert len(snap_b.slots) == 1
        assert snap_b.get_slot(BackendKind.MAC_NATIVE, "phone") is None

        drv_bound.broken = False
        renewed_bound = acquire_warm_slot(
            paths_bound,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            reentrant=True,
            driver=drv_bound,
        )
        assert renewed_bound.ok is True
        assert renewed_bound.transition == "renewed"
        assert renewed_bound.slot is not None
        assert renewed_bound.slot.device_name == udid_a
        assert renewed_bound.slot.lease_id == "wpl-orig0001"
        assert len(get_warm_pool_status(paths_bound).slots) == 1

        drv = _ToggleDriver()

        # Reentrant acquire by SAME owner-a on UDID A while probe fails MUST refuse!
        refused = acquire_warm_slot(
            paths,
            device_name=udid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            reentrant=True,
            driver=drv,
        )
        assert refused.ok is False
        assert refused.transition == "refused_leased"
        assert not any(call[0] == "boot_device" for call in drv.calls)
        # Must NOT create a second active lease row for UDID A!
        snap = get_warm_pool_status(paths)
        assert len(snap.slots) == 1
        assert snap.get_slot(BackendKind.MAC_NATIVE, udid_a) is None

        # Even after inventory returns "phone" -> udid_a, legacy UUID-less lease refuses renewal
        # cleanly without extending expiry or creating a second active lease row!
        drv.broken = False
        refused_legacy = acquire_warm_slot(
            paths,
            device_name=udid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            reentrant=True,
            driver=drv,
        )
        assert refused_legacy.ok is False
        assert refused_legacy.transition == "identity_unresolved"
        assert len(get_warm_pool_status(paths).slots) == 1

    def test_cold_name_row_does_not_hide_warm_uuid_row_on_auto_warm_false(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R4 #5: cold 'alpha' row does not hide warm UUID row on auto_warm=False."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid_a = "AAAA1111-2222-4333-8444-555555555555"
        udid_beta = "BBBB1111-2222-4333-8444-666666666666"

        # Seed a COLD row for "alpha" (no UUID) AND a WARM row for UDID A (without "alpha")!
        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(mode=0o700, parents=True)
        seeded = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="mac-native:alpha",
                    device_name="alpha",
                    backend=BackendKind.MAC_NATIVE,
                    state="cold",
                    aliases=(),
                    revision=1,
                ),
                WarmPoolSlot(
                    slot_id=f"mac-native:{udid_a}",
                    device_name=udid_a,
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=(udid_a,),
                    revision=1,
                ),
                WarmPoolSlot(
                    slot_id="mac-native:beta",
                    device_name="beta",
                    backend=BackendKind.MAC_NATIVE,
                    state="cold",
                    aliases=(),
                    revision=1,
                ),
            ),
        )
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        mac_drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                "alpha": {"name": "alpha", "udid": udid_a, "state": "Shutdown"},
                "beta": {"name": "beta", "udid": udid_beta, "state": "Shutdown"},
            },
        )

        # CodeRabbit R5 #4 & #7: When inventory reports UUID A as Shutdown, cached warm UUID A
        # MUST NOT be leased on auto_warm=False (returns not_warm, writes no lease, no boot!).
        stopped_res = acquire_warm_slot(
            paths,
            device_name="alpha",
            backend=BackendKind.MAC_NATIVE,
            owner="agent-a",
            auto_warm=False,
            driver=mac_drv,
        )
        assert stopped_res.ok is False
        assert stopped_res.transition == "not_warm"
        assert stopped_res.state == "cold"
        assert not any(call[0] == "boot_device" for call in mac_drv.calls)
        cached_uuid_slot = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, udid_a)
        assert cached_uuid_slot is not None and cached_uuid_slot.lease_owner is None

        # Switch UUID A to Booted (success control) and verify beta still returns not_warm.
        mac_drv.devices["alpha"] = {"name": "alpha", "udid": udid_a, "state": "Booted"}

        # Unrelated cold device "beta" still returns not_warm without booting.
        beta_res = acquire_warm_slot(
            paths,
            device_name="beta",
            backend=BackendKind.MAC_NATIVE,
            owner="agent-a",
            auto_warm=False,
            driver=mac_drv,
        )
        assert beta_res.ok is False
        assert beta_res.transition == "not_warm"
        assert not any(call[0] == "boot_device" for call in mac_drv.calls)

        # "alpha" resolves via inventory to booted warm UDID A and acquires it WITHOUT booting!
        alpha_res = acquire_warm_slot(
            paths,
            device_name="alpha",
            backend=BackendKind.MAC_NATIVE,
            owner="agent-a",
            auto_warm=False,
            driver=mac_drv,
        )
        assert alpha_res.ok is True
        assert alpha_res.transition == "acquired"
        assert alpha_res.state == "leased"
        assert alpha_res.slot is not None
        assert alpha_res.slot.device_name == udid_a
        assert not any(call[0] == "boot_device" for call in mac_drv.calls)

        # Now that UDID A is leased by agent-a, another owner acquiring cold "alpha" with
        # auto_warm=False MUST check all matching rows and refuse with refused_leased!
        conflict_res = acquire_warm_slot(
            paths,
            device_name="alpha",
            backend=BackendKind.MAC_NATIVE,
            owner="agent-b",
            auto_warm=False,
            driver=mac_drv,
        )
        assert conflict_res.ok is False
        assert conflict_res.transition == "refused_leased"
        assert not any(call[0] == "boot_device" for call in mac_drv.calls)


class TestWarmPoolRound5Regressions:
    """Direct regression tests for every PR #66 Round 5 CodeRabbit finding."""

    def test_probe_error_retains_verified_uuid_for_dispatch_and_refuses_if_unknown(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R5 #1: probe error dispatches stored UUID A, or refuses if UUID unknown."""
        udid_a = "AAAA1111-2222-4333-8444-555555555555"
        udid_b = "BBBB1111-2222-4333-8444-666666666666"
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        # Subcase A: "phone" is bound to UUID A while distinct UUID B is leased, and list_devices()
        # raises! Cool MUST dispatch stop_device(UUID A), NEVER stop_device("phone")!
        paths_bound = SimboxPaths(home=tmp_path / "simbox-bound")
        bound_file = warm_pool_state_path(paths_bound)
        bound_file.parent.mkdir(mode=0o700, parents=True)
        bound_file.write_text(
            json.dumps(
                WarmPoolSnapshot(
                    schema_version=WARM_POOL_SCHEMA_VERSION,
                    updated_at=utc_now_iso(),
                    slots=(
                        WarmPoolSlot(
                            slot_id="mac-native:phone",
                            device_name="phone",
                            backend=BackendKind.MAC_NATIVE,
                            state="warm",
                            aliases=("phone", udid_a),
                            revision=1,
                        ),
                        WarmPoolSlot(
                            slot_id=f"mac-native:{udid_b}",
                            device_name=udid_b,
                            backend=BackendKind.MAC_NATIVE,
                            state="leased",
                            lease_owner="owner-b",
                            lease_id="wpl-ownerb01",
                            lease_expires_at=future_exp,
                            aliases=(udid_b,),
                            revision=1,
                        ),
                    ),
                ).to_dict()
            ),
            encoding="utf-8",
        )
        os.chmod(bound_file, 0o600)

        class _FailingListMacDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                raise FabricError("xcrun simctl list failed")

        drv_bound = _FailingListMacDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )
        cool_bound = cool_pool_device(
            paths_bound,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            driver=drv_bound,
            allow_stop=True,
        )
        assert cool_bound.ok is True
        assert cool_bound.state == "cold"
        stop_calls = [call[1][0] for call in drv_bound.calls if call[0] == "stop_device"]
        assert stop_calls == [udid_a]

        # Subcase B: "phone" has NO stored UUID (aliases=()) and list_devices() fails -> MUST
        # refuse dispatch rather than falling back to mutable name-based stop_device("phone")!
        paths_unknown = SimboxPaths(home=tmp_path / "simbox-unknown")
        drv_unknown = _FailingListMacDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )
        cool_unknown = cool_pool_device(
            paths_unknown,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            driver=drv_unknown,
            allow_stop=True,
        )
        assert cool_unknown.ok is False
        assert cool_unknown.transition == "name_mismatch"
        assert not any(call[0] == "stop_device" for call in drv_unknown.calls)

    def test_storage_alias_trimming_reserves_space_for_canonical_uuid(self, tmp_path: Path) -> None:
        """CodeRabbit R5 #2: trimming saved aliases to 32 entries always retains canonical UUID."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid_a = "AAAA1111-2222-4333-8444-555555555555"
        # 31 secondary aliases followed by UUID A (32 entries without "phone").
        stored_32 = (*(f"alias-{idx:02d}" for idx in range(1, 32)), udid_a)
        assert len(stored_32) == 32

        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(mode=0o700, parents=True)
        state_file.write_text(
            json.dumps(
                WarmPoolSnapshot(
                    schema_version=WARM_POOL_SCHEMA_VERSION,
                    updated_at=utc_now_iso(),
                    slots=(
                        WarmPoolSlot(
                            slot_id="mac-native:phone",
                            device_name="phone",
                            backend=BackendKind.MAC_NATIVE,
                            state="warm",
                            aliases=stored_32,
                            revision=1,
                        ),
                    ),
                ).to_dict()
            ),
            encoding="utf-8",
        )
        os.chmod(state_file, 0o600)

        mac_drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={"phone": {"name": "phone", "udid": udid_a, "state": "Booted"}},
        )

        # Uncontested acquire prepends "phone" and trims to 32 entries; UUID A MUST survive!
        acq = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="agent-a",
            driver=mac_drv,
        )
        assert acq.ok is True
        assert acq.slot is not None
        assert len(acq.slot.aliases) == 32
        assert "phone" in acq.slot.aliases
        assert udid_a in acq.slot.aliases

        persisted = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert persisted is not None
        assert len(persisted.aliases) == 32
        assert persisted.canonical_uuid() == udid_a.lower()

    def test_reentrant_acquire_never_issues_second_lease_when_active_alias_row_is_cold(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R5 #3: cold active leased row + warm sibling never issues a second lease."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid_a = "AAAA1111-2222-4333-8444-555555555555"
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        # Seed a COLD row holding an active lease for owner-a AND an unleased WARM sibling row!
        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(mode=0o700, parents=True)
        seeded = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(
                WarmPoolSlot(
                    slot_id="mac-native:phone",
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="cold",
                    lease_owner="owner-a",
                    lease_id="wpl-orig0001",
                    lease_expires_at=future_exp,
                    aliases=("phone", udid_a),
                    revision=1,
                    lease_generation=1,
                ),
                WarmPoolSlot(
                    slot_id=f"mac-native:{udid_a}",
                    device_name=udid_a,
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=(udid_a, "phone"),
                    revision=1,
                ),
            ),
        )
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        mac_drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={"phone": {"name": "phone", "udid": udid_a, "state": "Booted"}},
        )

        # Subcase A (auto_warm=False): MUST return not_warm and NEVER lease the sibling row!
        no_boot = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            reentrant=True,
            auto_warm=False,
            driver=mac_drv,
        )
        assert no_boot.ok is False
        assert no_boot.transition == "not_warm"
        snap_a = get_warm_pool_status(paths)
        uuid_row_a = snap_a.get_slot(BackendKind.MAC_NATIVE, udid_a)
        assert uuid_row_a is not None and uuid_row_a.lease_id is None

        # Subcase B (auto_warm=True): recovers ON the existing leased row retaining wpl-orig0001!
        recovered = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            reentrant=True,
            auto_warm=True,
            driver=mac_drv,
        )
        assert recovered.ok is True
        assert recovered.slot is not None
        assert recovered.slot.device_name == "phone"
        assert recovered.slot.lease_id == "wpl-orig0001"

        snap_b = get_warm_pool_status(paths)
        leased_rows = [s for s in snap_b.slots if s.is_actively_leased()]
        assert len(leased_rows) == 1
        assert leased_rows[0].slot_id == "mac-native:phone"
        assert leased_rows[0].lease_id == "wpl-orig0001"

    def test_reservation_save_never_overwrites_different_uuid_active_lease_row(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R5 #5: reservation redirects to UUID key instead of clobbering B's lease."""
        udid_a = "AAAA1111-2222-4333-8444-555555555555"
        udid_b = "BBBB1111-2222-4333-8444-666666666666"
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        def _seed_b_lease_under_phone(target_paths: SimboxPaths) -> None:
            st = warm_pool_state_path(target_paths)
            st.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            st.write_text(
                json.dumps(
                    WarmPoolSnapshot(
                        schema_version=WARM_POOL_SCHEMA_VERSION,
                        updated_at=utc_now_iso(),
                        slots=(
                            WarmPoolSlot(
                                slot_id="mac-native:phone",
                                device_name="phone",
                                backend=BackendKind.MAC_NATIVE,
                                state="leased",
                                lease_owner="owner-b",
                                lease_id="wpl-uuidb001",
                                lease_expires_at=future_exp,
                                aliases=("phone", udid_b),
                                revision=1,
                            ),
                        ),
                    ).to_dict()
                ),
                encoding="utf-8",
            )
            os.chmod(st, 0o600)

        # Subcase A: Cooling path rename race (probe sees A as "phone", then B takes "phone"!).
        paths_cool = SimboxPaths(home=tmp_path / "simbox-cool-race")

        class _RacingRenameDriver(_FakeDriver):
            def __init__(self, target_paths: SimboxPaths) -> None:
                super().__init__(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                )
                self._target_paths = target_paths
                self.raced = False

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                result = [{"name": "phone", "udid": udid_a, "state": "Booted"}]
                if not self.raced:
                    self.raced = True
                    # Before Phase 1 acquires lock, another process acquires UUID B under "phone"!
                    _seed_b_lease_under_phone(self._target_paths)
                return result

        drv_cool = _RacingRenameDriver(paths_cool)
        res_cool = cool_pool_device(
            paths_cool,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            driver=drv_cool,
            allow_stop=True,
        )
        assert res_cool.ok is True
        assert res_cool.device_name == udid_a
        assert any(call[0] == "stop_device" and call[1] == (udid_a,) for call in drv_cool.calls)

        # UUID B's active lease on mac-native:phone MUST remain 100% intact!
        snap_cool = get_warm_pool_status(paths_cool)
        row_b_cool = snap_cool.get_slot(BackendKind.MAC_NATIVE, "phone")
        row_a_cool = snap_cool.get_slot(BackendKind.MAC_NATIVE, udid_a)
        assert row_b_cool is not None
        assert row_b_cool.state == "leased"
        assert row_b_cool.lease_owner == "owner-b"
        assert row_b_cool.lease_id == "wpl-uuidb001"
        assert row_b_cool.canonical_uuid() == udid_b.lower()
        assert row_a_cool is not None and row_a_cool.state == "cold"

        # Subcase B: Warm/acquire path rename race uses the exact same storage protection!
        paths_warm = SimboxPaths(home=tmp_path / "simbox-warm-race")
        drv_warm = _RacingRenameDriver(paths_warm)
        res_warm = acquire_warm_slot(
            paths_warm,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            driver=drv_warm,
        )
        assert res_warm.ok is True
        assert res_warm.device_name == udid_a

        snap_warm = get_warm_pool_status(paths_warm)
        row_b_warm = snap_warm.get_slot(BackendKind.MAC_NATIVE, "phone")
        row_a_warm = snap_warm.get_slot(BackendKind.MAC_NATIVE, udid_a)
        assert row_b_warm is not None
        assert row_b_warm.state == "leased"
        assert row_b_warm.lease_owner == "owner-b"
        assert row_b_warm.lease_id == "wpl-uuidb001"
        assert row_a_warm is not None
        assert row_a_warm.state == "leased"
        assert row_a_warm.lease_owner == "owner-a"

    def test_cooling_refuses_stop_dispatch_if_guard_expires_or_replaced_before_phase2(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R5 #6: pre-dispatch guard check refuses stop if guard lost before Phase 2."""
        from simbox.fabric import warm_pool as wp_mod

        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        assert warm_pool_device(
            paths, device_name="pixel9", backend=BackendKind.ANDROID, driver=drv
        ).ok
        drv.calls.clear()

        real_save = wp_mod._save_snapshot_locked
        injected_takeover = [False]

        def _steal_guard_right_after_phase1_save(
            save_paths: SimboxPaths, snapshot: WarmPoolSnapshot
        ) -> None:
            real_save(save_paths, snapshot)
            slot = snapshot.get_slot(BackendKind.ANDROID, "pixel9")
            if not injected_takeover[0] and slot is not None and slot.pending_op == "cooling":
                injected_takeover[0] = True
                # Simulate stall past guard TTL + foreign holder taking over simlock BEFORE Phase 2!
                release_simlock_lease(paths, "pixel9", force=True, prefer_builtin=True)
                acquire_simlock_lease(
                    paths,
                    "pixel9",
                    owner="racer",
                    ttl_seconds=300,
                    prefer_builtin=True,
                )

        with patch(
            "simbox.fabric.warm_pool._save_snapshot_locked",
            side_effect=_steal_guard_right_after_phase1_save,
        ):
            res = cool_pool_device(
                paths,
                device_name="pixel9",
                backend=BackendKind.ANDROID,
                driver=drv,
            )

        assert injected_takeover[0] is True
        assert res.ok is False
        assert res.transition == "guard_lost"
        assert res.data["guard_exclusivity_lost"] is True
        assert res.data["dispatched"] is False
        # Backend stop MUST NEVER have been dispatched!
        assert not any(call[0] == "stop_device" for call in drv.calls)

        # Pending op cleanly cleared and foreign holder's simlock lease remains untouched!
        slot_after = get_warm_pool_status(paths).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_after is not None
        assert slot_after.pending_op is None
        active_simlocks = [
            lease for lease in list_simlock_leases(paths=paths) if lease.resource == "pixel9"
        ]
        assert len(active_simlocks) == 1
        assert active_simlocks[0].owner == "racer"

    def test_cooling_heartbeat_uses_preflight_refreshed_deadline_after_original_expiry(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R6 #3/#4: heartbeat uses preflight-refreshed deadline without false loss."""
        from simbox.fabric import warm_pool as wp_mod

        paths = SimboxPaths(home=tmp_path / "simbox")
        clock_lock = threading.Lock()
        t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
        now_box = [t0]

        class _VirtualDatetime(datetime):
            @classmethod
            def now(cls, tz: Any = None) -> _VirtualDatetime:
                with clock_lock:
                    cur = now_box[0]
                dt = cur.astimezone(tz) if tz is not None else cur.replace(tzinfo=None)
                return cls(
                    dt.year,
                    dt.month,
                    dt.day,
                    dt.hour,
                    dt.minute,
                    dt.second,
                    dt.microsecond,
                    tzinfo=dt.tzinfo,
                )

        def _set_clock(dt: datetime) -> None:
            with clock_lock:
                now_box[0] = dt

        heartbeat_renewed = threading.Event()
        observed_lease_ids: list[str] = []
        heartbeat_call_timestamps: list[datetime] = []
        acquire_calls = [0]
        advanced_for_preflight = [False]

        real_save = wp_mod._save_snapshot_locked
        real_acquire_simlock = wp_mod.acquire_simlock_lease
        real_hb_start = wp_mod._CoolGuardHeartbeat.start

        def _advance_clock_after_phase1_save(
            save_paths: SimboxPaths, snapshot: WarmPoolSnapshot
        ) -> None:
            real_save(save_paths, snapshot)
            slot = snapshot.get_slot(BackendKind.ANDROID, "pixel9")
            if not advanced_for_preflight[0] and slot is not None and slot.pending_op == "cooling":
                advanced_for_preflight[0] = True
                # Advance to t0 + 4s (1s before original t0 + 5s expiry) so preflight renews
                # the same lease ID and extends deadline to t0 + 9s!
                _set_clock(t0 + timedelta(seconds=4))

        def _advance_clock_before_heartbeat_start(hb_self: Any) -> None:
            # Advance to t0 + 6s: STRICTLY AFTER original deadline (t0 + 5s), BEFORE
            # preflight-refreshed deadline (t0 + 9s)! A heartbeat initialized with stale
            # original deadlines would falsely declare exclusivity lost on its first tick.
            _set_clock(t0 + timedelta(seconds=6))
            real_hb_start(hb_self)

        def _tracked_acquire_simlock(*args: Any, **kwargs: Any) -> SimlockLease:
            with clock_lock:
                call_idx = acquire_calls[0]
                acquire_calls[0] += 1
                cur_time = now_box[0]
            lease = real_acquire_simlock(*args, **kwargs)
            with clock_lock:
                observed_lease_ids.append(lease.lease_id)
                if call_idx >= 2:
                    heartbeat_call_timestamps.append(cur_time)
                    heartbeat_renewed.set()
            return lease

        def _on_cool(_name: str) -> None:
            assert heartbeat_renewed.wait(timeout=5.0) is True

        drv = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
            on_cool=_on_cool,
        )

        with (
            patch("simbox.fabric.warm_pool.datetime", _VirtualDatetime),
            patch("simbox.fabric.interop.datetime", _VirtualDatetime),
            patch("simbox.fabric.warm_pool._COOL_GUARD_TTL_SECONDS", 5),
            patch("simbox.fabric.warm_pool._COOL_GUARD_RENEW_INTERVAL_SECONDS", 0.01),
            patch(
                "simbox.fabric.warm_pool._save_snapshot_locked",
                side_effect=_advance_clock_after_phase1_save,
            ),
            patch.object(
                wp_mod._CoolGuardHeartbeat,
                "start",
                autospec=True,
                side_effect=_advance_clock_before_heartbeat_start,
            ),
            patch(
                "simbox.fabric.warm_pool.acquire_simlock_lease",
                side_effect=_tracked_acquire_simlock,
            ),
        ):
            assert warm_pool_device(
                paths, device_name="pixel9", backend=BackendKind.ANDROID, driver=drv
            ).ok
            drv.calls.clear()

            res = cool_pool_device(
                paths,
                device_name="pixel9",
                backend=BackendKind.ANDROID,
                driver=drv,
            )

        assert advanced_for_preflight[0] is True
        assert heartbeat_renewed.is_set() is True
        # Original deadline was t0 + 5s; preflight refreshed to t0 + 9s; heartbeat ran at t0 + 6s.
        assert heartbeat_call_timestamps
        assert heartbeat_call_timestamps[0] == t0 + timedelta(seconds=6)
        # Phase 1 + preflight + >=1 heartbeat renewal (+ Phase 3 verify) kept the EXACT same ID!
        assert len(observed_lease_ids) >= 3
        assert set(observed_lease_ids) == {observed_lease_ids[0]}
        assert res.ok is True
        assert res.state == "cold"
        assert res.transition == "stopped"
        assert any(call[0] == "stop_device" and call[1] == ("pixel9",) for call in drv.calls)


class TestWarmPoolRound6Regressions:
    """Direct regression tests for all CodeRabbit Round 6 findings."""

    def test_reentrant_renewal_honors_live_state_for_shutdown_and_booted_device(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R6 #1: reentrant renewal checks live state when probed."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid_a = "AA11BB22-CC33-44DD-EE55-FF6677889900"
        udid_b = "BB22CC33-DD44-45EE-8F66-001122334455"
        orig_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        # Seed a cached leased mac-native row plus a second mac-native row so acquire probes
        # live inventory (matching real multi-simulator pools).
        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "other-sim"),
                    device_name="other-sim",
                    backend=BackendKind.MAC_NATIVE,
                    state="cold",
                    aliases=("other-sim", udid_b),
                    updated_at=utc_now_iso(),
                ),
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-orig0001",
                    lease_expires_at=orig_exp,
                    aliases=("phone", udid_a),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        state_file.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(state_file, 0o600)

        sim_state = ["Shutdown"]

        class _ToggleMacDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [
                    {"name": "phone", "udid": udid_a, "state": sim_state[0]},
                    {"name": "other-sim", "udid": udid_b, "state": "Shutdown"},
                ]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                sim_state[0] = "Booted"
                return super().boot_device(device_name, preset=preset, dry_run=dry_run)

        drv = _ToggleMacDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )

        # 1. Shutdown + auto_warm=False -> MUST return not_warm without extending lease or booting!
        res_not_warm = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            ttl_seconds=900,
            reentrant=True,
            auto_warm=False,
            driver=drv,
        )
        assert res_not_warm.ok is False
        assert res_not_warm.transition == "not_warm"
        assert res_not_warm.state == "cold"
        assert res_not_warm.data["live_state"] == "cold"
        assert not any(call[0] == "boot_device" for call in drv.calls)
        slot_unchanged = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_unchanged is not None
        assert slot_unchanged.lease_id == "wpl-orig0001"
        assert slot_unchanged.lease_expires_at == orig_exp

        # 2. Shutdown + auto_warm=True -> recovers device on existing row & retains exact lease_id!
        drv.calls.clear()
        res_recover = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            ttl_seconds=600,
            reentrant=True,
            auto_warm=True,
            driver=drv,
        )
        assert res_recover.ok is True
        assert res_recover.state == "leased"
        assert res_recover.slot_id == canonical_slot_id(BackendKind.MAC_NATIVE, "phone")
        assert res_recover.slot is not None
        assert res_recover.slot.lease_id == "wpl-orig0001"
        assert any(call[0] == "boot_device" and call[1] == (udid_a,) for call in drv.calls)
        all_slots = get_warm_pool_status(paths).slots
        assert [s.slot_id for s in all_slots] == [
            canonical_slot_id(BackendKind.MAC_NATIVE, "other-sim"),
            canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
        ]

        # 3. Booted + auto_warm=False -> renews immediately with ZERO boot_device calls!
        drv.calls.clear()
        res_renew = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            ttl_seconds=1200,
            reentrant=True,
            auto_warm=False,
            driver=drv,
        )
        assert res_renew.ok is True
        assert res_renew.transition == "renewed"
        assert res_renew.state == "leased"
        assert res_renew.slot is not None
        assert res_renew.slot.lease_id == "wpl-orig0001"
        assert not any(call[0] == "boot_device" for call in drv.calls)

    def test_priority_alias_overflow_resolves_live_uuid_or_refuses_without_mutating_row(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R6 #2: >32 required identifiers resolve live UUID or fail closed."""
        from simbox.fabric import warm_pool as wp_mod

        uuids = [f"{i:08x}-aaaa-4bbb-8ccc-{i:012x}" for i in range(1, 33)]
        target_uuid = uuids[-1]  # 32nd UUID — would have been silently dropped before R6 #2!

        def _seed_overflow_pool(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                        device_name="phone",
                        backend=BackendKind.MAC_NATIVE,
                        state="warm",
                        aliases=tuple(uuids),  # 32 distinct UUIDs, NOT including "phone"!
                        updated_at=utc_now_iso(),
                    ),
                ),
                updated_at=utc_now_iso(),
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        # Subcase A: Inventory cannot resolve which UUID identifies "phone" -> refuse without
        # mutating the row on disk!
        paths_unresolved = _seed_overflow_pool(tmp_path / "simbox-unresolved")
        raw_before = warm_pool_state_path(paths_unresolved).read_bytes()

        class _EmptyInventoryDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return []

        empty_drv = _EmptyInventoryDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )
        with pytest.raises(FabricError, match="exceed maximum"):
            acquire_warm_slot(
                paths_unresolved,
                device_name="phone",
                backend=BackendKind.MAC_NATIVE,
                owner="owner-a",
                driver=empty_drv,
            )
        with pytest.raises(FabricError, match="exceed maximum"):
            cool_pool_device(
                paths_unresolved,
                device_name="phone",
                backend=BackendKind.MAC_NATIVE,
                allow_stop=True,
                driver=empty_drv,
            )
        assert warm_pool_state_path(paths_unresolved).read_bytes() == raw_before

        # Subcase B: Inventory resolves "phone" to the 32nd UUID -> retains BOTH "phone" and
        # target_uuid, and subsequent acquire by target_uuid (even after rename) hits the lease!
        paths_resolved = _seed_overflow_pool(tmp_path / "simbox-resolved")
        live_name = ["phone"]

        class _ResolvedInventoryDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [{"name": live_name[0], "udid": target_uuid, "state": "Booted"}]

        resolved_drv = _ResolvedInventoryDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )
        res_acq = acquire_warm_slot(
            paths_resolved,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            driver=resolved_drv,
        )
        assert res_acq.ok is True
        assert res_acq.state == "leased"
        assert res_acq.slot is not None
        # CodeRabbit R7 #1 & Body: Excluded stale UUIDs from storage fill so reloaded slot
        # resolves cleanly to target_uuid as its unique canonical identity!
        reloaded_slot = get_warm_pool_status(paths_resolved).get_slot(
            BackendKind.MAC_NATIVE, "phone"
        )
        assert reloaded_slot is not None
        assert reloaded_slot.aliases == ("phone", target_uuid)
        assert reloaded_slot.canonical_uuid() == target_uuid
        assert res_acq.slot.canonical_uuid() == target_uuid

        # Even if simulator is later renamed in inventory, foreign acquire by target_uuid is
        # refused instead of creating a second lease!
        live_name[0] = "renamed-phone"
        res_foreign = acquire_warm_slot(
            paths_resolved,
            device_name=target_uuid,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-b",
            driver=resolved_drv,
        )
        assert res_foreign.ok is False
        assert res_foreign.transition == "refused_leased"

        # Subcase C: Secondary aliases are still trimmed normally when priority set fits in 32.
        trimmed = wp_mod._merge_aliases(
            ("phone",),
            (f"secondary-{i}" for i in range(40)),
            (target_uuid,),
            backend=BackendKind.MAC_NATIVE,
            preserve_primary="phone",
        )
        assert len(trimmed) == 32
        assert "phone" in trimmed
        assert target_uuid in trimmed

    def test_mac_native_unavailable_inventory_fails_closed_without_stored_uuid(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R6 verification reply: missing/non-sequence list_devices fails closed."""
        udid_a = "AA11BB22-CC33-44DD-EE55-FF6677889900"

        class _NoListDevicesDriver:
            backend = BackendKind.MAC_NATIVE
            provenance = HardwareProvenance.APPLE_HARDWARE

            def __init__(self) -> None:
                self.calls: list[tuple[str, str]] = []

            def boot_device(
                self, device_name: str, *, preset: str | None = None
            ) -> DriverActionResult:
                self.calls.append(("boot_device", device_name))
                return DriverActionResult(
                    ok=True,
                    action="boot-device",
                    backend=self.backend,
                    node_id="local-mac",
                    device=device_name,
                    detail="booted",
                    duration_ms=1.0,
                )

            def stop_device(self, device_name: str) -> DriverActionResult:
                self.calls.append(("stop_device", device_name))
                return DriverActionResult(
                    ok=True,
                    action="stop-device",
                    backend=self.backend,
                    node_id="local-mac",
                    device=device_name,
                    detail="stopped",
                    duration_ms=1.0,
                )

        class _NonSequenceListDriver(_NoListDevicesDriver):
            def __init__(self, bad_return: Any) -> None:
                super().__init__()
                self._bad_return = bad_return

            def list_devices(self) -> Any:
                return self._bad_return

        # Subcase A: No stored UUID & no leased rows -> BOTH missing list_devices and non-sequence
        # returns (None, str, dict) MUST fail closed without dispatching stop_device/boot_device!
        for idx, drv in enumerate(
            [
                _NoListDevicesDriver(),
                _NonSequenceListDriver(None),
                _NonSequenceListDriver("not-a-sequence"),
                _NonSequenceListDriver({"bad": "mapping"}),
            ]
        ):
            p = SimboxPaths(home=tmp_path / f"simbox-unavail-{idx}")
            res_cool = cool_pool_device(
                p,
                device_name="phone",
                backend=BackendKind.MAC_NATIVE,
                allow_stop=True,
                driver=drv,
            )
            assert res_cool.ok is False
            assert res_cool.transition == "name_mismatch"
            assert drv.calls == []

            res_warm = warm_pool_device(
                p,
                device_name="phone",
                backend=BackendKind.MAC_NATIVE,
                driver=drv,
            )
            assert res_warm.ok is False
            assert res_warm.transition == "name_mismatch"
            assert drv.calls == []

        # Subcase B: A device is actively leased under its UUID while another caller tries to
        # cool by display name "phone" with unavailable inventory -> MUST refuse and never stop!
        paths_leased = SimboxPaths(home=tmp_path / "simbox-leased-uuid")
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        leased_snap = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, udid_a),
                    device_name=udid_a,
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-b",
                    lease_id="wpl-uuid0001",
                    lease_expires_at=future_exp,
                    aliases=(udid_a,),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf_leased = warm_pool_state_path(paths_leased)
        sf_leased.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_leased.write_text(json.dumps(leased_snap.to_dict()), encoding="utf-8")
        os.chmod(sf_leased, 0o600)

        drv_leased = _NonSequenceListDriver(None)
        res_leased = cool_pool_device(
            paths_leased,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            allow_stop=True,
            driver=drv_leased,
        )
        assert res_leased.ok is False
        assert res_leased.transition == "refused_leased"
        assert drv_leased.calls == []

        # Subcase C (control): When "phone" DOES store a verified unique UUID and no leases exist,
        # unavailable list_devices still dispatches the stored UUID (never the display name).
        paths_stored = SimboxPaths(home=tmp_path / "simbox-stored-uuid")
        stored_snap = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=("phone", udid_a),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf_stored = warm_pool_state_path(paths_stored)
        sf_stored.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_stored.write_text(json.dumps(stored_snap.to_dict()), encoding="utf-8")
        os.chmod(sf_stored, 0o600)

        drv_stored = _NoListDevicesDriver()
        res_stored = cool_pool_device(
            paths_stored,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            allow_stop=True,
            driver=drv_stored,
        )
        assert res_stored.ok is True
        assert res_stored.state == "cold"
        assert drv_stored.calls == [("stop_device", udid_a)]


class TestWarmPoolRound7Regressions:
    """Direct regression tests for all CodeRabbit Round 7 findings."""

    def test_overflow_narrowing_excludes_discarded_uuids_from_fill_but_keeps_in_guard(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R7 #1: overflow narrowing excludes discarded UUIDs from storage fill."""
        from simbox.fabric import warm_pool as wp_mod

        uuids = [f"{i:08x}-aaaa-4bbb-8ccc-{i:012x}" for i in range(1, 33)]
        target_uuid = uuids[-1]
        discarded_uuid = uuids[0]

        # Non-UUID secondary aliases remain eligible for storage fill, while discarded UUIDs are
        # excluded so canonical_uuid() uniquely resolves to target_uuid!
        narrowed = wp_mod._merge_aliases(
            ("phone", "custom-label"),
            uuids,
            backend=BackendKind.MAC_NATIVE,
            preserve_primary="phone",
            preferred_uuid=target_uuid,
        )
        assert narrowed == ("phone", "custom-label", target_uuid)

        # End-to-end: discarded UUIDs MUST stay in the unbounded guard set for the current op!
        paths = SimboxPaths(home=tmp_path / "simbox")
        snap = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=tuple(uuids),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        installed_during_probe = [False]

        class _ResolvedMacDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                # CodeRabbit R8 #11: Install foreign simlock on discarded_uuid AFTER the fast-path
                # check so this test genuinely exercises the post-probe guard set!
                if not installed_during_probe[0]:
                    installed_during_probe[0] = True
                    acquire_simlock_lease(
                        paths,
                        discarded_uuid,
                        owner="foreign-holder",
                        ttl_seconds=300,
                        prefer_builtin=True,
                    )
                return [{"name": "phone", "udid": target_uuid, "state": "Booted"}]

        drv = _ResolvedMacDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )
        res = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            driver=drv,
        )
        assert installed_during_probe[0] is True
        assert any(call[0] == "list_devices" for call in drv.calls)
        assert res.ok is False
        assert res.transition == "refused_simlock"

    def test_tart_oci_preset_accepted_and_persisted_only_for_mac_tart_vm(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R7 #2: Tart OCI presets containing '/' allowed only for MAC_TART_VM."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        oci_preset = "ghcr.io/cirruslabs/macos-sequoia-xcode:latest"

        tart_drv = _FakeDriver(
            BackendKind.MAC_TART_VM,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )
        res_warm = warm_pool_device(
            paths,
            device_name="tart-ci",
            backend=BackendKind.MAC_TART_VM,
            preset=oci_preset,
            driver=tart_drv,
        )
        assert res_warm.ok is True
        assert res_warm.slot is not None
        assert res_warm.slot.preset == oci_preset
        assert any(
            call[0] == "boot_device"
            and call[1] == ("tart-ci",)
            and call[2].get("preset") == oci_preset
            for call in tart_drv.calls
        )

        # Reload persisted slot from disk to verify WarmPoolSlot.from_dict/__post_init__ roundtrip!
        reloaded = get_warm_pool_status(paths).get_slot(BackendKind.MAC_TART_VM, "tart-ci")
        assert reloaded is not None
        assert reloaded.preset == oci_preset

        res_acq = acquire_warm_slot(
            paths,
            device_name="tart-ci-2",
            backend=BackendKind.MAC_TART_VM,
            preset=oci_preset,
            owner="ci-runner",
            driver=tart_drv,
        )
        assert res_acq.ok is True
        assert res_acq.slot is not None
        assert res_acq.slot.preset == oci_preset

        # Non-Tart backends MUST still reject presets containing '/' at pool & slot boundaries!
        for other_backend, prov in (
            (BackendKind.MAC_NATIVE, HardwareProvenance.APPLE_HARDWARE),
            (BackendKind.LINUX_X86SIM, HardwareProvenance.LINUX_EMULATED),
            (BackendKind.ANDROID, HardwareProvenance.ANDROID_HOST),
        ):
            other_drv = _FakeDriver(other_backend, provenance=prov)
            with pytest.raises(FabricError, match="preset"):
                warm_pool_device(
                    paths,
                    device_name="dev-1",
                    backend=other_backend,
                    preset=oci_preset,
                    driver=other_drv,
                )
            with pytest.raises(FabricError, match="preset"):
                WarmPoolSlot(
                    slot_id=canonical_slot_id(other_backend, "dev-1"),
                    device_name="dev-1",
                    backend=other_backend,
                    preset=oci_preset,
                )

    def test_post_boot_alias_overflow_resolves_boot_uuid_or_clears_reservation_cleanly(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R7 #3: post-boot alias overflow uses boot UUID or clears reservation."""
        uuids_31 = [f"{i:08x}-aaaa-4bbb-8ccc-{i:012x}" for i in range(1, 32)]
        boot_uuid_1 = "00000020-aaaa-4bbb-8ccc-000000000020"
        boot_uuid_2 = "00000021-aaaa-4bbb-8ccc-000000000021"
        initial_aliases = ("phone", *uuids_31)  # 32 valid entries (fits on disk)

        def _seed_31_uuid_slot(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                        device_name="phone",
                        backend=BackendKind.MAC_NATIVE,
                        state="cold",
                        aliases=initial_aliases,
                        updated_at=utc_now_iso(),
                    ),
                ),
                updated_at=utc_now_iso(),
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        class _BootDataMacDriver(_FakeDriver):
            def __init__(self, boot_data: dict[str, Any]) -> None:
                super().__init__(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                )
                self._boot_data = boot_data

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return []

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail=f"Booted {device_name}",
                    data=dict(self._boot_data),
                )

        # Subcase A: Boot result establishes ONE verified UUID -> resolves overflow cleanly!
        paths_ok = _seed_31_uuid_slot(tmp_path / "simbox-boot-resolved")
        drv_ok = _BootDataMacDriver({"lifecycle_transition": "started", "udid": boot_uuid_1})
        res_ok = acquire_warm_slot(
            paths_ok,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            driver=drv_ok,
        )
        assert res_ok.ok is True
        assert res_ok.state == "leased"
        reloaded_ok = get_warm_pool_status(paths_ok).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert reloaded_ok is not None
        assert reloaded_ok.pending_op is None
        assert reloaded_ok.state == "leased"
        assert reloaded_ok.lease_owner == "owner-a"
        assert len(reloaded_ok.aliases) == 2
        assert set(reloaded_ok.aliases) == {"phone", boot_uuid_1}
        assert reloaded_ok.canonical_uuid() == boot_uuid_1

        # Subcase B: Boot result returns TWO conflicting UUIDs -> cannot establish one identity!
        # Must NOT raise uncaught FabricError or leave pending_op stuck; clears reservation,
        # grants NO lease, preserves ALL existing identifiers, and reports device started!
        paths_ambig = _seed_31_uuid_slot(tmp_path / "simbox-boot-ambig")
        drv_ambig = _BootDataMacDriver(
            {
                "lifecycle_transition": "started",
                "udid": boot_uuid_1,
                "device": {"udid": boot_uuid_2},
            }
        )
        res_ambig = acquire_warm_slot(
            paths_ambig,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            driver=drv_ambig,
        )
        assert res_ambig.ok is False
        assert res_ambig.transition == "alias_overflow"
        assert res_ambig.state == "warm"
        assert res_ambig.data["device_started"] is True
        assert res_ambig.data["alias_overflow"] is True
        assert res_ambig.data["lease_id"] is None
        assert "started" in res_ambig.detail.lower()

        reloaded_ambig = get_warm_pool_status(paths_ambig).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert reloaded_ambig is not None
        assert reloaded_ambig.pending_op is None
        assert reloaded_ambig.state == "warm"
        assert reloaded_ambig.lease_owner is None
        assert reloaded_ambig.lease_id is None
        assert reloaded_ambig.aliases == initial_aliases

    def test_cooling_aborts_dispatch_if_refreshed_guard_lapses_after_renewal_or_before_dispatch(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R7 #4: refreshed guard deadline checked after final renewal & pre-dispatch."""
        from simbox.fabric import warm_pool as wp_mod

        # Subcase A: Multi-resource guard where the first resource's refreshed deadline lapses
        # while a later resource's renewal finishes inside _verify_cool_guard_exclusivity!
        paths_multi = SimboxPaths(home=tmp_path / "simbox-multi-guard")
        udid_a = "aa11bb22-cc33-44dd-ee55-ff6677889900"
        t0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
        clock_lock = threading.Lock()
        now_box = [t0]

        class _VirtualDatetime(datetime):
            @classmethod
            def now(cls, tz: Any = None) -> _VirtualDatetime:
                with clock_lock:
                    cur = now_box[0]
                dt = cur.astimezone(tz) if tz is not None else cur.replace(tzinfo=None)
                return cls(
                    dt.year,
                    dt.month,
                    dt.day,
                    dt.hour,
                    dt.minute,
                    dt.second,
                    dt.microsecond,
                    tzinfo=dt.tzinfo,
                )

        def _set_clock(dt: datetime) -> None:
            with clock_lock:
                now_box[0] = dt

        class _MultiAliasMacDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [{"name": "phone", "udid": udid_a, "state": "Booted"}]

        drv_multi = _MultiAliasMacDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )
        real_save = wp_mod._save_snapshot_locked
        real_acquire_simlock = wp_mod.acquire_simlock_lease
        in_preflight = [False]
        preflight_calls = [0]

        def _enter_preflight_on_cool_save(
            save_paths: SimboxPaths, snapshot: WarmPoolSnapshot
        ) -> None:
            real_save(save_paths, snapshot)
            slot = snapshot.get_slot(BackendKind.MAC_NATIVE, "phone")
            if not in_preflight[0] and slot is not None and slot.pending_op == "cooling":
                in_preflight[0] = True
                _set_clock(t0 + timedelta(seconds=4))

        def _slow_second_guard_renewal(*args: Any, **kwargs: Any) -> SimlockLease:
            lease = real_acquire_simlock(*args, **kwargs)
            if in_preflight[0]:
                preflight_calls[0] += 1
                if preflight_calls[0] == 2:
                    # 1st guard was renewed at t0 + 4s (deadline t0 + 9s); 2nd guard renewal
                    # finishes at t0 + 10s so 1st guard's refreshed deadline has ALREADY passed!
                    _set_clock(t0 + timedelta(seconds=10))
            return lease

        with (
            patch("simbox.fabric.warm_pool.datetime", _VirtualDatetime),
            patch("simbox.fabric.interop.datetime", _VirtualDatetime),
            patch("simbox.fabric.warm_pool._COOL_GUARD_TTL_SECONDS", 5),
            patch(
                "simbox.fabric.warm_pool._save_snapshot_locked",
                side_effect=_enter_preflight_on_cool_save,
            ),
            patch(
                "simbox.fabric.warm_pool.acquire_simlock_lease",
                side_effect=_slow_second_guard_renewal,
            ),
        ):
            assert warm_pool_device(
                paths_multi, device_name="phone", backend=BackendKind.MAC_NATIVE, driver=drv_multi
            ).ok
            drv_multi.calls.clear()

            res_multi = cool_pool_device(
                paths_multi,
                device_name="phone",
                backend=BackendKind.MAC_NATIVE,
                allow_stop=True,
                driver=drv_multi,
            )

        assert preflight_calls[0] == 2
        assert res_multi.ok is False
        assert res_multi.transition == "guard_lost"
        assert res_multi.data["dispatched"] is False
        assert not any(call[0] == "stop_device" for call in drv_multi.calls)
        slot_multi = get_warm_pool_status(paths_multi).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_multi is not None and slot_multi.pending_op is None
        assert list_simlock_leases(paths=paths_multi) == ()

        # Subcase B: Refreshed guard lapses between preflight lock release / heartbeat.start()
        # and immediate pre-dispatch check right before _execute_backend_cool!
        paths_gap = SimboxPaths(home=tmp_path / "simbox-pre-dispatch-gap")
        _set_clock(t0)
        real_hb_start = wp_mod._CoolGuardHeartbeat.start
        gap_preflight = [False]

        def _advance_for_gap_preflight(save_paths: SimboxPaths, snapshot: WarmPoolSnapshot) -> None:
            real_save(save_paths, snapshot)
            slot = snapshot.get_slot(BackendKind.ANDROID, "pixel9")
            if not gap_preflight[0] and slot is not None and slot.pending_op == "cooling":
                gap_preflight[0] = True
                _set_clock(t0 + timedelta(seconds=4))

        def _stall_past_refreshed_deadline_before_dispatch(hb_self: Any) -> None:
            real_hb_start(hb_self)
            # Refreshed deadline is t0 + 9s; advance to t0 + 10s BEFORE _execute_backend_cool!
            _set_clock(t0 + timedelta(seconds=10))

        drv_gap = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        with (
            patch("simbox.fabric.warm_pool.datetime", _VirtualDatetime),
            patch("simbox.fabric.interop.datetime", _VirtualDatetime),
            patch("simbox.fabric.warm_pool._COOL_GUARD_TTL_SECONDS", 5),
            patch("simbox.fabric.warm_pool._COOL_GUARD_RENEW_INTERVAL_SECONDS", 60.0),
            patch(
                "simbox.fabric.warm_pool._save_snapshot_locked",
                side_effect=_advance_for_gap_preflight,
            ),
            patch.object(
                wp_mod._CoolGuardHeartbeat,
                "start",
                autospec=True,
                side_effect=_stall_past_refreshed_deadline_before_dispatch,
            ),
        ):
            assert warm_pool_device(
                paths_gap, device_name="pixel9", backend=BackendKind.ANDROID, driver=drv_gap
            ).ok
            drv_gap.calls.clear()

            res_gap = cool_pool_device(
                paths_gap,
                device_name="pixel9",
                backend=BackendKind.ANDROID,
                driver=drv_gap,
            )

        assert res_gap.ok is False
        assert res_gap.transition == "guard_lost"
        assert res_gap.data["dispatched"] is False
        assert not any(call[0] == "stop_device" for call in drv_gap.calls)
        slot_gap = get_warm_pool_status(paths_gap).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_gap is not None and slot_gap.pending_op is None
        assert list_simlock_leases(paths=paths_gap) == ()

    def test_reconcile_preserves_leased_slot_aliases_on_multi_candidate_match(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R7 #5: reconcile keeps stored aliases on multi-match even when <= 32."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid_1 = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_2 = "22222222-aaaa-4bbb-8ccc-222222222222"
        future_exp = (datetime.now(UTC) + timedelta(minutes=15)).isoformat().replace("+00:00", "Z")

        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-multi001",
                    lease_expires_at=future_exp,
                    aliases=("phone", udid_1, udid_2),  # Only 3 entries — well below cap of 32!
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        live_entries: list[dict[str, Any]] = [
            {"name": "renamed-1", "udid": udid_1, "state": "Booted"},
            {"name": "renamed-2", "udid": udid_2, "state": "Booted"},
        ]

        class _SwitchableMacDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [dict(item) for item in live_entries]

        drv = _SwitchableMacDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )

        # 1. Both renamed UUIDs exist in inventory -> ambiguous multi-candidate match MUST
        # preserve stored aliases ("phone", udid_1, udid_2) intact!
        reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: drv})
        slot_multi = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_multi is not None
        assert slot_multi.state == "leased"
        assert slot_multi.lease_id == "wpl-multi001"
        assert slot_multi.aliases == ("phone", udid_1, udid_2)

        # Foreign acquires targeting either renamed UUID MUST still hit the existing lease!
        for candidate_uuid in (udid_1, udid_2):
            res_foreign = acquire_warm_slot(
                paths,
                device_name=candidate_uuid,
                backend=BackendKind.MAC_NATIVE,
                owner="owner-b",
                driver=drv,
            )
            assert res_foreign.ok is False
            assert res_foreign.transition == "refused_leased"

        # 2. CodeRabbit R8 #7: While the ambiguous lease is STILL ACTIVE, udid_1 temporarily
        # disappearing from inventory MUST NOT rebind the lease solely to udid_2!
        live_entries[:] = [{"name": "renamed-2", "udid": udid_2, "state": "Booted"}]
        reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: drv})
        slot_still_ambig = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_still_ambig is not None
        assert slot_still_ambig.state == "leased"
        assert slot_still_ambig.lease_id == "wpl-multi001"
        assert slot_still_ambig.aliases == ("phone", udid_1, udid_2)

        # When udid_1 returns under another name, foreign acquire by udid_1 is STILL blocked!
        live_entries[:] = [
            {"name": "returned-1", "udid": udid_1, "state": "Booted"},
            {"name": "renamed-2", "udid": udid_2, "state": "Booted"},
        ]
        res_returned = acquire_warm_slot(
            paths,
            device_name=udid_1,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-b",
            driver=drv,
        )
        assert res_returned.ok is False
        assert res_returned.transition == "refused_leased"

        # 3. Once the lease ends and inventory shows only udid_2, reconciliation cleanly narrows
        # the ended ambiguous row to the unique verified identity!
        rel = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-multi001",
            owner="owner-a",
        )
        assert rel.ok is True
        live_entries[:] = [{"name": "renamed-2", "udid": udid_2, "state": "Booted"}]
        reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: drv})
        slot_unique = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_unique is not None
        assert slot_unique.state == "warm"
        assert slot_unique.canonical_uuid() == udid_2
        assert udid_1 not in slot_unique.aliases
        assert udid_2 in slot_unique.aliases

        # 4. Control: an active lease that ALREADY has a single verified UUID still refreshes its
        # display name aliases normally during reconciliation!
        acq_verified = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-c",
            driver=drv,
        )
        assert acq_verified.ok is True
        live_entries[:] = [{"name": "renamed-2-fresh", "udid": udid_2, "state": "Booted"}]
        reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: drv})
        slot_refreshed = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_refreshed is not None
        assert slot_refreshed.state == "leased"
        assert slot_refreshed.canonical_uuid() == udid_2
        assert "renamed-2-fresh" in slot_refreshed.aliases


class TestWarmPoolRound8Regressions:
    """Direct regression tests for all CodeRabbit Round 8 findings."""

    def test_overflow_row_requires_identity_resolution_before_retry_can_lease(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R8 #5: post-boot overflow row stays ineligible for cached grants on retry."""
        uuids_31 = [f"{i:08x}-aaaa-4bbb-8ccc-{i:012x}" for i in range(1, 32)]
        boot_uuid_1 = "00000020-aaaa-4bbb-8ccc-000000000020"
        boot_uuid_2 = "00000021-aaaa-4bbb-8ccc-000000000021"
        initial_aliases = ("phone", *uuids_31)

        paths = SimboxPaths(home=tmp_path / "simbox")
        snap = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="cold",
                    aliases=initial_aliases,
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        live_entries: list[dict[str, Any]] = []
        boot_data: dict[str, Any] = {
            "lifecycle_transition": "started",
            "udid": boot_uuid_1,
            "device": {"udid": boot_uuid_2},
        }

        class _OverflowRetryDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [dict(item) for item in live_entries]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail=f"Booted {device_name}",
                    data=dict(boot_data),
                )

        drv = _OverflowRetryDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )

        # 1. Boot succeeds with 2 conflicting UUIDs -> alias_overflow, warm outcome preserved,
        # reservation cleared, identity_unresolved=True!
        res1 = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            driver=drv,
        )
        assert res1.ok is False
        assert res1.transition == "alias_overflow"
        assert res1.state == "warm"
        assert res1.data["device_started"] is True
        assert res1.data["identity_unresolved"] is True
        slot1 = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot1 is not None
        assert slot1.state == "warm"
        assert slot1.pending_op is None
        assert slot1.lease_owner is None
        assert slot1.identity_unresolved is True
        assert slot1.aliases == initial_aliases

        # 2. Retry with NO other slots, NO simlocks, and inventory still empty -> MUST probe
        # inventory and refuse lease (NEVER take fast-path cached grant)!
        drv.calls.clear()
        res2 = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            driver=drv,
        )
        assert any(call[0] == "list_devices" for call in drv.calls)
        assert not any(call[0] == "boot_device" for call in drv.calls)
        assert res2.ok is False
        assert res2.transition == "identity_unresolved"
        assert res2.state == "warm"
        slot2 = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot2 is not None
        assert slot2.lease_owner is None
        assert slot2.identity_unresolved is True

        # 3. Retry with no driver (registry has no mac-native driver) -> still refuses!
        empty_registry = DriverRegistry()
        res3 = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            registry=empty_registry,
        )
        assert res3.ok is False
        assert res3.transition == "identity_unresolved"

        # 4. Once inventory resolves "phone" to a verified UUID (uuids_31[0]), retry resolves
        # identity cleanly, prunes stale UUIDs, clears identity_unresolved, and grants lease!
        resolved_uuid = uuids_31[0]
        live_entries[:] = [{"name": "phone", "udid": resolved_uuid, "state": "Booted"}]
        drv.calls.clear()
        res4 = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            driver=drv,
        )
        assert res4.ok is True
        assert res4.transition == "acquired"
        assert res4.state == "leased"
        slot4 = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot4 is not None
        assert slot4.identity_unresolved is False
        assert slot4.canonical_uuid() == resolved_uuid
        assert slot4.aliases == ("phone", resolved_uuid)

    def test_post_boot_commit_rechecks_pool_leases_and_reservations_on_boot_uuid(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R8 #6: Phase 3 rechecks pool leases & reservations for boot-reported UUID."""
        uuids_31 = [f"{i:08x}-aaaa-4bbb-8ccc-{i:012x}" for i in range(1, 32)]
        uuid_32 = "00000020-aaaa-4bbb-8ccc-000000000020"
        future_exp = (datetime.now(UTC) + timedelta(minutes=15)).isoformat().replace("+00:00", "Z")

        class _BootUuid32Driver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return []

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail=f"Booted {device_name}",
                    data={"lifecycle_transition": "started", "udid": uuid_32},
                )

        # Subcase A: Separate row keyed by uuid_32 already holds an active pool lease!
        paths_leased = SimboxPaths(home=tmp_path / "simbox-pool-lease")
        seeded_leased = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_32),
                    device_name=uuid_32,
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-b",
                    lease_id="wpl-uuid32",
                    lease_expires_at=future_exp,
                    aliases=(uuid_32,),
                    updated_at=utc_now_iso(),
                ),
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="cold",
                    aliases=("phone", *uuids_31),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf_leased = warm_pool_state_path(paths_leased)
        sf_leased.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_leased.write_text(json.dumps(seeded_leased.to_dict()), encoding="utf-8")
        os.chmod(sf_leased, 0o600)

        drv_a = _BootUuid32Driver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )
        res_a = acquire_warm_slot(
            paths_leased,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            driver=drv_a,
        )
        assert res_a.ok is False
        assert res_a.transition == "refused_leased"
        assert res_a.state == "warm"
        assert res_a.data["device_started"] is True
        assert res_a.data["conflicting_slot"] == canonical_slot_id(BackendKind.MAC_NATIVE, uuid_32)
        assert res_a.data["lease_owner"] == "owner-b"

        snap_a = get_warm_pool_status(paths_leased)
        phone_a = snap_a.get_slot(BackendKind.MAC_NATIVE, "phone")
        uuid_a = snap_a.get_slot(BackendKind.MAC_NATIVE, uuid_32)
        assert phone_a is not None
        assert phone_a.pending_op is None
        assert phone_a.lease_owner is None
        assert phone_a.lease_id is None
        assert uuid_a is not None
        assert uuid_a.state == "leased"
        assert uuid_a.lease_owner == "owner-b"
        assert uuid_a.lease_id == "wpl-uuid32"

        # Subcase B: Separate row keyed by uuid_32 holds a live in-flight reservation!
        from simbox.fabric import warm_pool as wp_mod

        paths_busy = SimboxPaths(home=tmp_path / "simbox-pool-busy")
        seeded_busy = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_32),
                    device_name=uuid_32,
                    backend=BackendKind.MAC_NATIVE,
                    state="warming",
                    pending_op="warming",
                    pending_op_id="wpop-live0001",
                    pending_op_pid=os.getpid(),
                    pending_op_host=socket.gethostname(),
                    aliases=(uuid_32,),
                    updated_at=utc_now_iso(),
                ),
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="cold",
                    aliases=("phone", *uuids_31),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf_busy = warm_pool_state_path(paths_busy)
        sf_busy.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_busy.write_text(json.dumps(seeded_busy.to_dict()), encoding="utf-8")
        os.chmod(sf_busy, 0o600)

        drv_b = _BootUuid32Driver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )
        wp_mod._register_local_op("wpop-live0001")
        try:
            res_b = acquire_warm_slot(
                paths_busy,
                device_name="phone",
                backend=BackendKind.MAC_NATIVE,
                owner="owner-a",
                driver=drv_b,
            )
        finally:
            wp_mod._unregister_local_op("wpop-live0001")
        assert res_b.ok is False
        assert res_b.transition == "busy"
        assert res_b.state == "warm"
        assert res_b.data["device_started"] is True
        assert res_b.data["conflicting_slot"] == canonical_slot_id(BackendKind.MAC_NATIVE, uuid_32)
        snap_b = get_warm_pool_status(paths_busy)
        phone_b = snap_b.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert phone_b is not None
        assert phone_b.pending_op is None
        assert phone_b.lease_owner is None

    def test_abandoned_cooling_abort_uses_confirmed_live_state_not_stale_warm(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R8 #9: abandoned cooling abort uses live state (cold on stopped/unknown)."""
        from simbox.fabric import warm_pool as wp_mod

        def _seed_abandoned_cooling(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        state="cooling",
                        pending_op="cooling",
                        pending_op_id="wpop-deadcool",
                        pending_op_pid=None,
                        pending_op_host=None,
                        aliases=("pixel9",),
                        updated_at=utc_now_iso(),
                    ),
                ),
                updated_at=utc_now_iso(),
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        def _run_aborted_cool(p: SimboxPaths, drv: Any) -> WarmPoolActionResult:
            real_save = wp_mod._save_snapshot_locked
            stolen = [False]

            def _steal_after_save(save_paths: SimboxPaths, snapshot: WarmPoolSnapshot) -> None:
                real_save(save_paths, snapshot)
                slot = snapshot.get_slot(BackendKind.ANDROID, "pixel9")
                if not stolen[0] and slot is not None and slot.pending_op == "cooling":
                    stolen[0] = True
                    release_simlock_lease(p, "pixel9", force=True, prefer_builtin=True)
                    acquire_simlock_lease(
                        p,
                        "pixel9",
                        owner="racer",
                        ttl_seconds=300,
                        prefer_builtin=True,
                    )

            with (
                patch("simbox.fabric.warm_pool._is_pending_op_owner_alive", return_value=False),
                patch(
                    "simbox.fabric.warm_pool._save_snapshot_locked",
                    side_effect=_steal_after_save,
                ),
            ):
                res = cool_pool_device(
                    p,
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    driver=drv,
                )
            assert stolen[0] is True
            return res

        # Subcase A: Emulator is confirmed Stopped -> abort saves "cold" (NOT "warm"!) and
        # acquire(auto_warm=False) refuses cached grant!
        paths_stopped = _seed_abandoned_cooling(tmp_path / "simbox-stopped")
        drv_stopped = _FakeDriver(
            BackendKind.ANDROID,
            devices={"pixel9": {"name": "pixel9", "state": "Stopped"}},
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        res_stopped = _run_aborted_cool(paths_stopped, drv_stopped)
        assert res_stopped.ok is False
        assert res_stopped.transition == "guard_lost"
        assert res_stopped.state == "cold"
        slot_stopped = get_warm_pool_status(paths_stopped).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_stopped is not None
        assert slot_stopped.state == "cold"
        assert slot_stopped.pending_op is None

        release_simlock_lease(paths_stopped, "pixel9", force=True, prefer_builtin=True)
        res_acq_stopped = acquire_warm_slot(
            paths_stopped,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="owner-a",
            auto_warm=False,
            driver=drv_stopped,
        )
        assert res_acq_stopped.ok is False
        assert res_acq_stopped.transition == "not_warm"

        # Subcase B: Live state is unknown (driver exposes no list_devices) -> abort saves "cold"
        # so row stays ineligible for cached grants until reconciled!
        class _NoListAndroidDriver:
            backend = BackendKind.ANDROID
            provenance = HardwareProvenance.ANDROID_HOST

            def stop_device(
                self,
                device_name: str,
                *,
                expected_serials: Collection[str] | None = None,
            ) -> DriverActionResult:
                del expected_serials
                return DriverActionResult(
                    ok=True,
                    backend=self.backend,
                    node_id="local-android",
                    action="stop-device",
                    device=device_name,
                    detail="stopped",
                )

        paths_unknown = _seed_abandoned_cooling(tmp_path / "simbox-unknown")
        res_unknown = _run_aborted_cool(paths_unknown, _NoListAndroidDriver())
        assert res_unknown.ok is False
        assert res_unknown.transition == "guard_lost"
        assert res_unknown.state == "cold"
        slot_unknown = get_warm_pool_status(paths_unknown).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_unknown is not None
        assert slot_unknown.state == "cold"
        assert slot_unknown.pending_op is None

        # Subcase C (control): Live inventory confirms emulator is Running -> preserves "warm"!
        paths_running = _seed_abandoned_cooling(tmp_path / "simbox-running")
        drv_running = _FakeDriver(
            BackendKind.ANDROID,
            devices={"pixel9": {"name": "pixel9", "state": "Running"}},
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        res_running = _run_aborted_cool(paths_running, drv_running)
        assert res_running.ok is False
        assert res_running.transition == "guard_lost"
        assert res_running.state == "warm"
        slot_running = get_warm_pool_status(paths_running).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_running is not None
        assert slot_running.state == "warm"
        assert slot_running.pending_op is None


class TestWarmPoolRound9Regressions:
    """Direct regression tests for all CodeRabbit Round 9 findings."""

    def test_reentrant_renewal_preserves_all_candidate_uuids_on_active_ambiguous_lease(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R9 #5: reentrant renewal never prunes candidate UUIDs on an active lease."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        orig_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-ambig01",
                    lease_expires_at=orig_exp,
                    aliases=("phone", uuid_a, uuid_b),
                    identity_unresolved=True,
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        live_entries: list[dict[str, Any]] = [
            {"name": "sim-b", "udid": uuid_b, "state": "Booted"},
        ]

        class _LiveMacDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [dict(item) for item in live_entries]

        drv = _LiveMacDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )

        # 1. Holder requests reentrant renewal by uuid_b while only uuid_b is visible ->
        # MUST refuse renewal and leave active lease + BOTH candidate UUIDs intact!
        res_renew = acquire_warm_slot(
            paths,
            device_name=uuid_b,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            reentrant=True,
            driver=drv,
        )
        assert res_renew.ok is False
        assert res_renew.transition == "identity_unresolved"

        slot_after = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_after is not None
        assert slot_after.state == "leased"
        assert slot_after.lease_id == "wpl-ambig01"
        assert slot_after.lease_expires_at == orig_exp
        assert slot_after.identity_unresolved is True
        assert slot_after.aliases == ("phone", uuid_a, uuid_b)

        # 2. When uuid_a returns under a different name, foreign acquire by uuid_a MUST still
        # collide with the active lease!
        live_entries[:] = [
            {"name": "renamed-a", "udid": uuid_a, "state": "Booted"},
            {"name": "sim-b", "udid": uuid_b, "state": "Booted"},
        ]
        res_foreign = acquire_warm_slot(
            paths,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-b",
            driver=drv,
        )
        assert res_foreign.ok is False
        assert res_foreign.transition == "refused_leased"

        # 3. Control: an active lease with an already verified unique UUID still renews normally!
        paths_verified = SimboxPaths(home=tmp_path / "simbox-verified")
        seeded_verified = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-verif01",
                    lease_expires_at=orig_exp,
                    aliases=("phone", uuid_b),
                    identity_unresolved=False,
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf_ver = warm_pool_state_path(paths_verified)
        sf_ver.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_ver.write_text(json.dumps(seeded_verified.to_dict()), encoding="utf-8")
        os.chmod(sf_ver, 0o600)

        live_entries[:] = [{"name": "sim-b", "udid": uuid_b, "state": "Booted"}]
        res_ok = acquire_warm_slot(
            paths_verified,
            device_name=uuid_b,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            ttl_seconds=1200,
            reentrant=True,
            driver=drv,
        )
        assert res_ok.ok is True
        assert res_ok.transition == "renewed"
        assert res_ok.slot is not None
        assert res_ok.slot.lease_id == "wpl-verif01"
        assert res_ok.slot.canonical_uuid() == uuid_b

    def test_cached_android_grant_refuses_when_foreign_serial_simlock_cannot_be_checked(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R9 #6: refuse cached Android grant without driver if foreign serial locked."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="warm",
                    aliases=("pixel9",),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        acquire_simlock_lease(
            paths,
            "emulator-5554",
            owner="other-agent",
            ttl_seconds=300,
            prefer_builtin=True,
        )

        # 1. Empty DriverRegistry cannot inspect live Android serials -> MUST refuse!
        empty_reg = DriverRegistry()
        res_refused = acquire_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="owner-a",
            registry=empty_reg,
        )
        assert res_refused.ok is False
        assert res_refused.transition == "refused_simlock"
        assert res_refused.data["missing_driver"] == "android"
        assert res_refused.data["simlock_resource"] == "emulator-5554"
        slot_unchanged = get_warm_pool_status(paths).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_unchanged is not None
        assert slot_unchanged.state == "warm"
        assert slot_unchanged.lease_owner is None

        # 2. Control: once no foreign serial simlock exists, cached grant succeeds without driver!
        release_simlock_lease(paths, "emulator-5554", force=True, prefer_builtin=True)
        res_cached = acquire_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="owner-a",
            registry=empty_reg,
        )
        assert res_cached.ok is True
        assert res_cached.transition == "acquired"
        assert res_cached.state == "leased"

    def test_failed_probe_requested_uuid_cannot_clear_unresolved_identity_on_cached_grant(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R9 #7: requested UUID after failed list_devices() is not inventory proof."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        uuids_31 = [f"{i:08x}-aaaa-4bbb-8ccc-{i:012x}" for i in range(1, 32)]
        requested_uuid = uuids_31[0]
        initial_aliases = ("phone", *uuids_31)

        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=initial_aliases,
                    identity_unresolved=True,
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        should_fail = [True]
        other_uuid = uuids_31[1]
        visible_uuid = [requested_uuid]

        class _FlakyMacDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if should_fail[0]:
                    raise FabricError("simctl list timed out")
                return [{"name": "phone", "udid": visible_uuid[0], "state": "Booted"}]

        drv = _FlakyMacDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )

        # 1. Requesting one of the stored UUIDs while list_devices() fails MUST refuse and MUST
        # NOT clear identity_unresolved or prune aliases!
        res_fail = acquire_warm_slot(
            paths,
            device_name=requested_uuid,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            driver=drv,
        )
        assert any(call[0] == "list_devices" for call in drv.calls)
        assert res_fail.ok is False
        assert res_fail.transition == "identity_unresolved"
        slot_after_fail = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_after_fail is not None
        assert slot_after_fail.state == "warm"
        assert slot_after_fail.lease_owner is None
        assert slot_after_fail.identity_unresolved is True
        assert slot_after_fail.aliases == initial_aliases

        # 2. CodeRabbit R10 nitpick: requesting requested_uuid while inventory shows ONLY another
        # stored candidate (other_uuid) as Booted MUST NOT grant other_uuid or drop requested_uuid!
        should_fail[0] = False
        visible_uuid[0] = other_uuid
        res_wrong_uuid = acquire_warm_slot(
            paths,
            device_name=requested_uuid,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            auto_warm=False,
            driver=drv,
        )
        assert res_wrong_uuid.ok is False
        assert res_wrong_uuid.transition == "identity_unresolved"
        slot_after_wrong = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_after_wrong is not None
        assert slot_after_wrong.lease_owner is None
        assert slot_after_wrong.identity_unresolved is True
        assert requested_uuid in slot_after_wrong.aliases
        assert slot_after_wrong.aliases == initial_aliases

        # 3. Control: once list_devices() succeeds and uniquely confirms requested_uuid, cached
        # grant clears identity_unresolved and persists canonical identity cleanly!
        visible_uuid[0] = requested_uuid
        res_ok = acquire_warm_slot(
            paths,
            device_name=requested_uuid,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            driver=drv,
        )
        assert res_ok.ok is True
        assert res_ok.transition == "acquired"
        assert res_ok.state == "leased"
        slot_ok = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_ok is not None
        assert slot_ok.identity_unresolved is False
        assert slot_ok.canonical_uuid() == requested_uuid
        assert set(slot_ok.aliases) == {"phone", requested_uuid}

    def test_cooling_abort_does_not_restore_warm_from_inventory_predating_completed_stop(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R9 #8: stale pre-stop 'running' probe never overwrites newer 'cold' state."""
        from simbox.fabric import warm_pool as wp_mod

        paths = SimboxPaths(home=tmp_path / "simbox")
        drv_b = _FakeDriver(
            BackendKind.ANDROID,
            devices={"pixel9": {"name": "pixel9", "state": "Running"}},
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        assert warm_pool_device(
            paths, device_name="pixel9", backend=BackendKind.ANDROID, driver=drv_b
        ).ok

        cool_b_started = [False]
        cool_b_done = [False]

        class _StaleProbeCoolADriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if not cool_b_started[0]:
                    # Attempt 0: Cool A reads "Running" BEFORE Cool B runs to completion -> "cold"!
                    snapshot_before_stop = [dict(drv_b.devices["pixel9"])]
                    cool_b_started[0] = True
                    res_b = cool_pool_device(
                        paths,
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        driver=drv_b,
                    )
                    assert res_b.ok is True
                    assert res_b.state == "cold"
                    cool_b_done[0] = True
                    return snapshot_before_stop
                # Retry probe after revision mismatch observes the real stopped emulator state!
                return [dict(drv_b.devices["pixel9"])]

        drv_a = _StaleProbeCoolADriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        real_save = wp_mod._save_snapshot_locked
        stolen_a = [False]

        def _steal_cool_a_guard_after_save(
            save_paths: SimboxPaths, snapshot: WarmPoolSnapshot
        ) -> None:
            real_save(save_paths, snapshot)
            slot = snapshot.get_slot(BackendKind.ANDROID, "pixel9")
            # Only steal Cool A's guard (AFTER Cool B already finished!).
            if (
                cool_b_done[0]
                and not stolen_a[0]
                and slot is not None
                and slot.pending_op == "cooling"
            ):
                stolen_a[0] = True
                release_simlock_lease(paths, "pixel9", force=True, prefer_builtin=True)
                acquire_simlock_lease(
                    paths,
                    "pixel9",
                    owner="racer",
                    ttl_seconds=300,
                    prefer_builtin=True,
                )

        with patch(
            "simbox.fabric.warm_pool._save_snapshot_locked",
            side_effect=_steal_cool_a_guard_after_save,
        ):
            res_a = cool_pool_device(
                paths,
                device_name="pixel9",
                backend=BackendKind.ANDROID,
                driver=drv_a,
            )

        assert cool_b_done[0] is True
        assert stolen_a[0] is True
        assert sum(1 for call in drv_a.calls if call[0] == "list_devices") >= 2
        assert res_a.ok is False
        assert res_a.transition == "guard_lost"
        assert res_a.data["dispatched"] is False
        # Cool A MUST preserve the newer committed "cold" state (NEVER revert to "warm"!)
        assert res_a.state == "cold"
        slot_after = get_warm_pool_status(paths).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_after is not None
        assert slot_after.state == "cold"
        assert slot_after.pending_op is None

        # After racer's simlock is released, cached acquire MUST NOT lease the stopped emulator!
        release_simlock_lease(paths, "pixel9", force=True, prefer_builtin=True)
        res_acq = acquire_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="owner-a",
            auto_warm=False,
            driver=drv_b,
        )
        assert res_acq.ok is False
        assert res_acq.transition == "not_warm"


class TestWarmPoolRound10Regressions:
    """Direct regression tests for all 3 CodeRabbit Round 10 invariants."""

    @pytest.mark.parametrize("action", ["acquire", "warm", "cool"])
    @pytest.mark.parametrize(
        ("requested", "visible"),
        [
            (
                "11111111-1111-4111-8111-111111111111",
                "11111111-1111-4111-8111-111111111111",
            ),
            (
                "11111111-1111-4111-8111-111111111111",
                "22222222-2222-4222-8222-222222222222",
            ),
            (
                "22222222-2222-4222-8222-222222222222",
                "11111111-1111-4111-8111-111111111111",
            ),
            (
                "22222222-2222-4222-8222-222222222222",
                "22222222-2222-4222-8222-222222222222",
            ),
        ],
        ids=["AA", "AB", "BA", "BB"],
    )
    def test_explicit_uuid_selector_never_substitutes_other_stored_uuid_matrix(
        self,
        tmp_path: Path,
        action: str,
        requested: str,
        visible: str,
    ) -> None:
        """CodeRabbit R10 #1 + oversight reproducer: full 3x4 matrix across acquire/warm/cool."""
        uuid_a = "11111111-1111-4111-8111-111111111111"
        uuid_b = "22222222-2222-4222-8222-222222222222"
        paths = SimboxPaths(home=tmp_path / "simbox")
        now = utc_now_iso()
        slot = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            state="warm",
            aliases=("phone", uuid_a, uuid_b),
            identity_unresolved=True,
            updated_at=now,
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(
            json.dumps(WarmPoolSnapshot(slots=(slot,), updated_at=now).to_dict()),
            encoding="utf-8",
        )
        os.chmod(sf, 0o600)

        drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={visible: {"name": "phone", "udid": visible, "state": "Booted"}},
        )

        if action == "acquire":
            res = acquire_warm_slot(
                paths,
                device_name=requested,
                backend=BackendKind.MAC_NATIVE,
                owner="caller",
                auto_warm=False,
                driver=drv,
            )
        elif action == "warm":
            res = warm_pool_device(
                paths,
                device_name=requested,
                backend=BackendKind.MAC_NATIVE,
                driver=drv,
            )
        else:
            res = cool_pool_device(
                paths,
                device_name=requested,
                backend=BackendKind.MAC_NATIVE,
                allow_stop=True,
                driver=drv,
            )

        dispatch_calls = [
            (op, args[0]) for op, args, _ in drv.calls if op in ("boot_device", "stop_device")
        ]
        after = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        resolved = after.canonical_uuid() if after is not None else None

        # NEVER dispatch boot_device or stop_device to a different UUID!
        assert all(target == requested for _, target in dispatch_calls)

        if requested == visible:
            # All 6 positive controls (AA, BB across acquire/warm/cool) MUST succeed!
            assert res.ok is True
            assert after is not None
            assert requested in after.aliases
        else:
            # Mismatch cases (AB, BA): acquire MUST refuse without dropping requested UUID or
            # promoting visible UUID; warm/cool MUST NOT promote visible UUID or drop requested!
            if action == "acquire":
                assert res.ok is False
                assert res.transition == "identity_unresolved"
            assert after is not None
            assert requested in after.aliases
            assert visible in after.aliases
            assert resolved != visible

    def test_active_leased_32_uuid_row_retains_all_candidates_and_refuses_overflow_dispatch(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R10 #2: active lease with 32 UUIDs keeps all candidates on warm & acquire."""
        uuids_32 = tuple(f"{i:08x}-aaaa-4bbb-8ccc-{i:012x}" for i in range(1, 33))
        future_exp = (datetime.now(UTC) + timedelta(minutes=15)).isoformat().replace("+00:00", "Z")

        def _seed_32_uuid_leased(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                        device_name="phone",
                        backend=BackendKind.MAC_NATIVE,
                        state="leased",
                        lease_owner="owner-a",
                        lease_id="wpl-32uuids",
                        lease_expires_at=future_exp,
                        aliases=uuids_32,  # 32 UUIDs separately from "phone"!
                        updated_at=utc_now_iso(),
                    ),
                ),
                updated_at=utc_now_iso(),
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        # Subcase A: Owner calls warm_pool_device(..., lease_owner="owner-a") while inventory
        # returns [] -> MUST refuse BEFORE dispatch and preserve all 32 UUIDs untouched!
        paths_owned = _seed_32_uuid_leased(tmp_path / "simbox-owned-warm")
        drv_owned = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={},
            fail_boot=True,
        )
        res_owned = warm_pool_device(
            paths_owned,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_owner="owner-a",
            driver=drv_owned,
        )
        assert res_owned.ok is False
        assert res_owned.transition == "identity_unresolved"
        assert not any(call[0] == "boot_device" for call in drv_owned.calls)
        slot_owned = get_warm_pool_status(paths_owned).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_owned is not None
        assert slot_owned.lease_id == "wpl-32uuids"
        assert slot_owned.aliases == uuids_32

        # Subcase B: Unowned warm_pool_device(..., lease_owner=None) with boot failure returning
        # no UUIDs -> reservation AND post-failure state retain ALL 32 stored UUIDs verbatim!
        paths_unowned = _seed_32_uuid_leased(tmp_path / "simbox-unowned-warm")
        observed_pending_aliases: list[tuple[str, ...]] = []

        def _capture_pending_aliases(_name: str) -> None:
            pending_slot = get_warm_pool_status(paths_unowned).get_slot(
                BackendKind.MAC_NATIVE, "phone"
            )
            assert pending_slot is not None
            observed_pending_aliases.append(pending_slot.aliases)

        drv_unowned = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={},
            fail_boot=True,
            on_boot=_capture_pending_aliases,
        )
        res_unowned = warm_pool_device(
            paths_unowned,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            driver=drv_unowned,
        )
        assert res_unowned.ok is False
        assert observed_pending_aliases == [uuids_32]
        slot_unowned = get_warm_pool_status(paths_unowned).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_unowned is not None
        assert slot_unowned.state == "leased"
        assert slot_unowned.lease_id == "wpl-32uuids"
        assert slot_unowned.aliases == uuids_32

        # Subcase C (control): Ordinary active lease whose identifiers fit within 32 renews cleanly!
        paths_fit = SimboxPaths(home=tmp_path / "simbox-fit")
        uuid_a, uuid_b = uuids_32[0], uuids_32[1]
        snap_fit = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-fit01",
                    lease_expires_at=future_exp,
                    aliases=("phone", uuid_a, uuid_b),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf_fit = warm_pool_state_path(paths_fit)
        sf_fit.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_fit.write_text(json.dumps(snap_fit.to_dict()), encoding="utf-8")
        os.chmod(sf_fit, 0o600)

        drv_fit = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_a: {"name": "phone", "udid": uuid_a, "state": "Booted"}},
        )
        res_fit = acquire_warm_slot(
            paths_fit,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            reentrant=True,
            driver=drv_fit,
        )
        assert res_fit.ok is True
        assert res_fit.transition == "renewed"
        slot_fit = get_warm_pool_status(paths_fit).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_fit is not None
        assert {uuid_a, uuid_b}.issubset(set(slot_fit.aliases))

    def test_cooling_rechecks_android_serial_on_replacement_and_concurrent_mutation(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R10 #3: replacement Android emulator serial triggers retry/refusal."""
        from simbox.fabric import warm_pool as wp_mod

        # Subcase A: Cool A reads pixel9 on emulator-5554; while unlocked, Cool B completes,
        # Warm C starts replacement on emulator-5556, and foreign caller leases emulator-5556!
        # Cool A detects revision change, retries probe, sees emulator-5556, refuses with
        # refused_simlock and NEVER calls stop_device!
        paths_a = SimboxPaths(home=tmp_path / "simbox-replace-during-probe")
        live_serial = ["emulator-5554"]
        live_state = ["Running"]

        class _SerialAndroidDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if live_state[0] == "Stopped":
                    return [{"name": "pixel9", "state": "Stopped"}]
                return [{"name": "pixel9", "state": live_state[0], "serial": live_serial[0]}]

            def stop_device(
                self,
                device_name: str,
                *,
                dry_run: bool = False,
                expected_serials: Collection[str] | None = None,
            ) -> DriverActionResult:
                live_state[0] = "Stopped"
                return super().stop_device(
                    device_name,
                    dry_run=dry_run,
                    expected_serials=expected_serials,
                )

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                live_state[0] = "Running"
                return super().boot_device(device_name, preset=preset, dry_run=dry_run)

        drv_helper = _SerialAndroidDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        assert warm_pool_device(
            paths_a, device_name="pixel9", backend=BackendKind.ANDROID, driver=drv_helper
        ).ok

        raced = [False]

        class _CoolARacingDriver(_SerialAndroidDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if not raced[0]:
                    raced[0] = True
                    # Snapshot old emulator-5554 BEFORE concurrent stop+replace happens!
                    stale_snapshot = [
                        {"name": "pixel9", "state": "Running", "serial": "emulator-5554"}
                    ]
                    assert cool_pool_device(
                        paths_a,
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        driver=drv_helper,
                    ).ok
                    live_serial[0] = "emulator-5556"
                    assert warm_pool_device(
                        paths_a,
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        driver=drv_helper,
                    ).ok
                    acquire_simlock_lease(
                        paths_a,
                        "emulator-5556",
                        owner="foreign-holder",
                        ttl_seconds=300,
                        prefer_builtin=True,
                    )
                    return stale_snapshot
                return [{"name": "pixel9", "state": live_state[0], "serial": live_serial[0]}]

        drv_a = _CoolARacingDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        res_a = cool_pool_device(
            paths_a,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv_a,
        )
        assert raced[0] is True
        assert sum(1 for call in drv_a.calls if call[0] == "list_devices") >= 2
        assert res_a.ok is False
        assert res_a.transition == "refused_simlock"
        assert not any(call[0] == "stop_device" for call in drv_a.calls)
        # Replacement emulator on emulator-5556 MUST remain running and warm!
        assert live_state[0] == "Running"
        assert live_serial[0] == "emulator-5556"

        # Subcase B: Replacement serial appears AFTER Cool A reserves cooling on emulator-5554
        # and BEFORE stop_device dispatches -> pre-dispatch Android serial recheck aborts cleanly!
        paths_b = SimboxPaths(home=tmp_path / "simbox-replace-before-dispatch")
        live_serial[0] = "emulator-5554"
        live_state[0] = "Running"
        drv_b = _SerialAndroidDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        assert warm_pool_device(
            paths_b, device_name="pixel9", backend=BackendKind.ANDROID, driver=drv_b
        ).ok
        drv_b.calls.clear()

        real_save = wp_mod._save_snapshot_locked
        swapped_serial = [False]

        def _swap_serial_after_reservation(
            save_paths: SimboxPaths, snapshot: WarmPoolSnapshot
        ) -> None:
            real_save(save_paths, snapshot)
            slot = snapshot.get_slot(BackendKind.ANDROID, "pixel9")
            if not swapped_serial[0] and slot is not None and slot.pending_op == "cooling":
                swapped_serial[0] = True
                live_serial[0] = "emulator-5558"

        with patch(
            "simbox.fabric.warm_pool._save_snapshot_locked",
            side_effect=_swap_serial_after_reservation,
        ):
            res_b = cool_pool_device(
                paths_b,
                device_name="pixel9",
                backend=BackendKind.ANDROID,
                driver=drv_b,
            )

        assert swapped_serial[0] is True
        assert res_b.ok is False
        assert res_b.transition == "guard_lost"
        assert res_b.data["dispatched"] is False
        assert not any(call[0] == "stop_device" for call in drv_b.calls)
        assert list_simlock_leases(paths=paths_b) == ()

        # Subcase C: Control — unchanged running Android instance on emulator-5554 cools cleanly!
        paths_c = SimboxPaths(home=tmp_path / "simbox-unchanged-android")
        live_serial[0] = "emulator-5554"
        live_state[0] = "Running"
        drv_c = _SerialAndroidDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        assert warm_pool_device(
            paths_c, device_name="pixel9", backend=BackendKind.ANDROID, driver=drv_c
        ).ok
        drv_c.calls.clear()

        res_c = cool_pool_device(
            paths_c,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv_c,
        )
        assert res_c.ok is True
        assert res_c.state == "cold"
        assert any(call[0] == "stop_device" and call[1] == ("pixel9",) for call in drv_c.calls)

        # Subcase D: Slot mutates on every probe attempt -> fails closed with 'slot_changed'!
        paths_d = SimboxPaths(home=tmp_path / "simbox-slot-churn")
        live_serial[0] = "emulator-5554"
        live_state[0] = "Running"
        drv_d_plain = _SerialAndroidDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        assert warm_pool_device(
            paths_d, device_name="pixel9", backend=BackendKind.ANDROID, driver=drv_d_plain
        ).ok

        class _AlwaysMutatingDriver(_SerialAndroidDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                acq = acquire_warm_slot(
                    paths_d,
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    owner="churner",
                    driver=drv_d_plain,
                )
                assert acq.ok is True
                rel = release_warm_slot(
                    paths_d,
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    owner="churner",
                )
                assert rel.ok is True
                return [{"name": "pixel9", "state": "Running", "serial": "emulator-5554"}]

        drv_d = _AlwaysMutatingDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        res_d = cool_pool_device(
            paths_d,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv_d,
        )
        assert res_d.ok is False
        assert res_d.transition == "slot_changed"
        assert res_d.data["slot_changed"] is True
        assert res_d.data["dispatched"] is False
        assert not any(call[0] == "stop_device" for call in drv_d.calls)

    def test_cooling_abort_after_lease_round_trip_and_emulator_exit_saves_cold(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R10 #4: lease acquire+release during probe + emulator exit -> saves cold."""
        from simbox.fabric import warm_pool as wp_mod

        paths = SimboxPaths(home=tmp_path / "simbox")
        emulator_state = ["Running"]

        class _RoundTripAndroidDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self.round_trip_done = False

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if not self.round_trip_done:
                    self.round_trip_done = True
                    # Another caller acquires and releases without cooling (revision increments,
                    # state returns to 'warm'), THEN the emulator exits before Cool A's read!
                    acq = acquire_warm_slot(
                        paths,
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        owner="quick-user",
                        driver=drv_plain,
                    )
                    assert acq.ok is True
                    rel = release_warm_slot(
                        paths,
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        owner="quick-user",
                    )
                    assert rel.ok is True
                    emulator_state[0] = "Stopped"
                return [{"name": "pixel9", "state": emulator_state[0]}]

        drv_plain = _FakeDriver(
            BackendKind.ANDROID,
            devices={"pixel9": {"name": "pixel9", "state": "Running"}},
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        assert warm_pool_device(
            paths, device_name="pixel9", backend=BackendKind.ANDROID, driver=drv_plain
        ).ok

        drv_cool = _RoundTripAndroidDriver()
        real_save = wp_mod._save_snapshot_locked
        stolen = [False]

        def _steal_guard_after_cool_save(
            save_paths: SimboxPaths, snapshot: WarmPoolSnapshot
        ) -> None:
            real_save(save_paths, snapshot)
            slot = snapshot.get_slot(BackendKind.ANDROID, "pixel9")
            if (
                drv_cool.round_trip_done
                and not stolen[0]
                and slot is not None
                and slot.pending_op == "cooling"
            ):
                stolen[0] = True
                release_simlock_lease(paths, "pixel9", force=True, prefer_builtin=True)
                acquire_simlock_lease(
                    paths,
                    "pixel9",
                    owner="racer",
                    ttl_seconds=300,
                    prefer_builtin=True,
                )

        with patch(
            "simbox.fabric.warm_pool._save_snapshot_locked",
            side_effect=_steal_guard_after_cool_save,
        ):
            res = cool_pool_device(
                paths,
                device_name="pixel9",
                backend=BackendKind.ANDROID,
                driver=drv_cool,
            )

        assert drv_cool.round_trip_done is True
        assert stolen[0] is True
        assert res.ok is False
        assert res.transition == "guard_lost"
        assert res.data["dispatched"] is False
        # Stopped emulator MUST be saved as 'cold', NEVER stale cached 'warm'!
        assert res.state == "cold"
        slot_after = get_warm_pool_status(paths).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_after is not None
        assert slot_after.state == "cold"
        assert slot_after.pending_op is None

        # A subsequent cached acquire MUST NOT grant the stopped emulator!
        release_simlock_lease(paths, "pixel9", force=True, prefer_builtin=True)
        res_acq = acquire_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="owner-a",
            auto_warm=False,
            driver=drv_cool,
        )
        assert res_acq.ok is False
        assert res_acq.transition == "not_warm"


class TestWarmPoolRound11Regressions:
    """Direct regression tests for all 4 CodeRabbit Round 11 cooling fixes."""

    @pytest.mark.parametrize(
        "admission_serial",
        [None, "emulator-5554"],
        ids=["empty_guarded_serials", "guarded_serial"],
    )
    def test_android_cool_final_inventory_error_fails_closed_regardless_of_guarded_serials(
        self, tmp_path: Path, admission_serial: str | None
    ) -> None:
        """CodeRabbit R11 #1: ANY final Android probe error refuses dispatch (even empty set)."""
        paths = SimboxPaths(home=tmp_path / "simbox")

        class _FailSecondProbeAndroidDriver(_FakeDriver):
            def __init__(self, *, fail_second_probe: bool) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._fail_second_probe = fail_second_probe
                self._probe_count = 0

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                self._probe_count += 1
                if self._fail_second_probe and self._probe_count >= 2:
                    raise FabricError("adb devices timed out")
                entry: dict[str, Any] = {"name": "pixel9", "state": "Running"}
                if admission_serial is not None:
                    entry["serial"] = admission_serial
                return [entry]

        # Seed a warm Android slot directly so admission probe is call #1 and final check is #2.
        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="warm",
                    aliases=("pixel9",),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        drv_fail = _FailSecondProbeAndroidDriver(fail_second_probe=True)
        res_fail = cool_pool_device(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv_fail,
        )
        assert res_fail.ok is False
        assert res_fail.transition == "guard_lost"
        assert res_fail.data["dispatched"] is False
        assert not any(call[0] == "stop_device" for call in drv_fail.calls)
        assert list_simlock_leases(paths=paths) == ()
        slot_after = get_warm_pool_status(paths).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_after is not None and slot_after.pending_op is None

        # Inverse control: when final inventory succeeds, cooling dispatches cleanly!
        drv_ok = _FailSecondProbeAndroidDriver(fail_second_probe=False)
        res_ok = cool_pool_device(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv_ok,
        )
        assert res_ok.ok is True
        assert res_ok.state == "cold"
        assert any(call[0] == "stop_device" and call[1] == ("pixel9",) for call in drv_ok.calls)

    @pytest.mark.parametrize(
        ("case_name", "entries", "expect_cached_warm"),
        [
            (
                "ambiguous_two_sims",
                [
                    {
                        "name": "phone",
                        "udid": "11111111-1111-4111-8111-111111111111",
                        "state": "Booted",
                    },
                    {
                        "name": "phone",
                        "udid": "22222222-2222-4222-8222-222222222222",
                        "state": "Shutdown",
                    },
                ],
                False,
            ),
            (
                "running_without_uuid",
                [{"name": "phone", "state": "Booted"}],
                False,
            ),
            (
                "unique_verified_sim",
                [
                    {
                        "name": "phone",
                        "udid": "11111111-1111-4111-8111-111111111111",
                        "state": "Booted",
                    },
                ],
                True,
            ),
        ],
        ids=["ambiguous_two_sims", "running_without_uuid", "unique_verified_sim"],
    )
    def test_mac_native_keep_warm_caches_only_unique_verified_running_simulator(
        self,
        tmp_path: Path,
        case_name: str,
        entries: list[dict[str, Any]],
        expect_cached_warm: bool,
    ) -> None:
        """CodeRabbit R11 #2: ambiguous/unverified mac-native name keeps no-stop without caching."""
        paths = SimboxPaths(home=tmp_path / f"simbox-{case_name}")

        class _StaticListMacDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [dict(item) for item in entries]

        drv = _StaticListMacDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
        )
        res = cool_pool_device(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            allow_stop=False,
            driver=drv,
        )
        assert res.ok is True
        assert res.transition == "noop"
        assert not any(call[0] == "stop_device" for call in drv.calls)

        persisted = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        if expect_cached_warm:
            assert res.data["kept_warm"] is True
            assert res.state == "warm"
            assert persisted is not None
            assert persisted.state == "warm"
            assert persisted.canonical_uuid() == "11111111-1111-4111-8111-111111111111"
        else:
            assert res.data["kept_warm"] is False
            assert res.slot is None
            assert persisted is None
            # Cached acquire MUST NOT grant an ambiguous/unverified untracked simulator!
            acq = acquire_warm_slot(
                paths,
                device_name="phone",
                backend=BackendKind.MAC_NATIVE,
                owner="caller",
                auto_warm=False,
                driver=drv,
            )
            assert acq.ok is False
            assert acq.transition == "not_warm"

    def test_cooling_failed_stop_keeps_identity_unresolved_when_multiple_uuids_remain(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R11 #3: cooling reservation clears unresolved ONLY when 1 UUID remains."""
        uuid_a = "11111111-1111-4111-8111-111111111111"
        uuid_b = "22222222-2222-4222-8222-222222222222"

        # Subcase A: Ambiguous row ("phone", A, B) with identity_unresolved=True cooled by A
        # whose stop fails -> MUST retain identity_unresolved=True so B cannot get cached grant!
        paths_multi = SimboxPaths(home=tmp_path / "simbox-multi")
        seeded_multi = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=("phone", uuid_a, uuid_b),
                    identity_unresolved=True,
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf_multi = warm_pool_state_path(paths_multi)
        sf_multi.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_multi.write_text(json.dumps(seeded_multi.to_dict()), encoding="utf-8")
        os.chmod(sf_multi, 0o600)

        drv_multi = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_a: {"name": "phone", "udid": uuid_a, "state": "Booted"}},
            fail_cool=True,
        )
        res_cool = cool_pool_device(
            paths_multi,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            allow_stop=True,
            driver=drv_multi,
        )
        assert res_cool.ok is False
        assert res_cool.state == "warm"
        slot_after_fail = get_warm_pool_status(paths_multi).get_slot(
            BackendKind.MAC_NATIVE, "phone"
        )
        assert slot_after_fail is not None
        assert slot_after_fail.identity_unresolved is True
        assert {uuid_a, uuid_b}.issubset(set(slot_after_fail.aliases))

        # Cached acquire by B (with no other rows or simlocks) MUST refuse!
        res_acq_b = acquire_warm_slot(
            paths_multi,
            device_name=uuid_b,
            backend=BackendKind.MAC_NATIVE,
            owner="caller",
            auto_warm=False,
            driver=drv_multi,
        )
        assert res_acq_b.ok is False
        assert res_acq_b.transition == "identity_unresolved"

        # Subcase B (inverse control): row with ONLY single UUID ("phone", A) confirmed by
        # inventory DOES clear identity_unresolved cleanly!
        paths_single = SimboxPaths(home=tmp_path / "simbox-single")
        seeded_single = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=("phone", uuid_a),
                    identity_unresolved=True,
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf_single = warm_pool_state_path(paths_single)
        sf_single.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_single.write_text(json.dumps(seeded_single.to_dict()), encoding="utf-8")
        os.chmod(sf_single, 0o600)

        drv_single = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_a: {"name": "phone", "udid": uuid_a, "state": "Booted"}},
            fail_cool=True,
        )
        res_single = cool_pool_device(
            paths_single,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            allow_stop=True,
            driver=drv_single,
        )
        assert res_single.ok is False
        slot_single = get_warm_pool_status(paths_single).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_single is not None
        assert slot_single.identity_unresolved is False
        assert slot_single.canonical_uuid() == uuid_a

    @pytest.mark.parametrize(
        ("admission_serial", "final_serial", "serial_at_stop_call", "expect_ok"),
        [
            ("emulator-5554", "emulator-5554", "emulator-5554", True),
            ("emulator-5554", "emulator-5554", "emulator-5556", False),
            (None, None, "emulator-5556", False),
            ("emulator-5554", None, "emulator-5554", False),
        ],
        ids=[
            "matching_serial",
            "replaced_serial_in_dispatch_window",
            "empty_validated_serial",
            "exited_between_admission_and_final",
        ],
    )
    def test_android_cool_binds_stop_dispatch_strictly_to_validated_expected_serials(
        self,
        tmp_path: Path,
        admission_serial: str | None,
        final_serial: str | None,
        serial_at_stop_call: str,
        expect_ok: bool,
    ) -> None:
        """CodeRabbit R11 #4 & R12 BODY #2: stop_device receives exact final validated set."""
        paths = SimboxPaths(home=tmp_path / "simbox")

        class _SerialBoundAndroidDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self.received_expected_serials: list[frozenset[str] | None] = []
                self.live_serial_at_dispatch = serial_at_stop_call
                self.stopped_serials: list[str] = []
                self._list_calls = 0

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                self._list_calls += 1
                if self._list_calls == 1:
                    entry: dict[str, Any] = {"name": "pixel9", "state": "Running"}
                    if admission_serial is not None:
                        entry["serial"] = admission_serial
                    return [entry]
                if admission_serial is not None and final_serial is None:
                    # Device present at admission is absent at the final pre-dispatch read!
                    return []
                final_entry: dict[str, Any] = {"name": "pixel9", "state": "Running"}
                if final_serial is not None:
                    final_entry["serial"] = final_serial
                return [final_entry]

            def stop_device(
                self,
                device_name: str,
                *,
                expected_serials: Collection[str] | None = None,
                dry_run: bool = False,
            ) -> DriverActionResult:
                normalized = (
                    frozenset(s.lower() for s in expected_serials)
                    if expected_serials is not None
                    else None
                )
                self.received_expected_serials.append(normalized)
                self.calls.append(
                    (
                        "stop_device",
                        (device_name,),
                        {"expected_serials": normalized, "dry_run": dry_run},
                    )
                )
                if normalized is not None and self.live_serial_at_dispatch not in normalized:
                    return DriverActionResult(
                        ok=False,
                        backend=self._backend,
                        node_id=self._node_id,
                        action="stop-device",
                        device=device_name,
                        detail=(
                            f"Refusing to stop replacement {self.live_serial_at_dispatch!r}; "
                            f"expected one of {sorted(normalized)!r}"
                        ),
                        data={
                            "action": "serial_mismatch",
                            "expected_serials": sorted(normalized),
                            "unexpected_serials": [self.live_serial_at_dispatch],
                        },
                    )
                self.stopped_serials.append(self.live_serial_at_dispatch)
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=device_name,
                    detail=f"Stopped {device_name} ({self.live_serial_at_dispatch})",
                )

        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="warm",
                    aliases=("pixel9",),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        drv = _SerialBoundAndroidDriver()
        res = cool_pool_device(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv,
        )

        # Must forward the FINAL validated set (NOT the earlier admission set)!
        expected_frozenset = frozenset({final_serial}) if final_serial is not None else frozenset()
        assert drv.received_expected_serials == [expected_frozenset]
        assert res.ok is expect_ok
        if expect_ok:
            assert res.state == "cold"
            assert drv.stopped_serials == [serial_at_stop_call]
        else:
            # Replacement instance MUST NEVER have been stopped, and warm cache MUST be invalidated!
            assert drv.stopped_serials == []
            assert res.state == "cold"


class TestWarmPoolRound12Regressions:
    """Direct regression tests for all CodeRabbit Round 12 findings."""

    @pytest.mark.parametrize(
        "admission_serial",
        [None, "emulator-5554"],
        ids=["no_admission_serial", "with_admission_serial"],
    )
    def test_android_cool_failed_final_inventory_blocks_cached_acquire_until_restored(
        self,
        tmp_path: Path,
        admission_serial: str | None,
    ) -> None:
        """CodeRabbit R12 #1: failed final Android probe saves 'cold' (not cache-eligible warm)."""
        paths = SimboxPaths(home=tmp_path / "simbox")

        class _FailFinalProbeAndroidDriver(_FakeDriver):
            def __init__(self, *, fail_second: bool) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._fail_second = fail_second
                self._probes = 0

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                self._probes += 1
                if self._fail_second and self._probes >= 2:
                    raise FabricError("adb daemon unreachable")
                entry: dict[str, Any] = {"name": "pixel9", "state": "Running"}
                if admission_serial is not None:
                    entry["serial"] = admission_serial
                return [entry]

        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="warm",
                    aliases=("pixel9",),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        drv_fail = _FailFinalProbeAndroidDriver(fail_second=True)
        res_cool = cool_pool_device(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv_fail,
        )
        assert res_cool.ok is False
        assert res_cool.transition == "guard_lost"
        assert res_cool.state == "cold"
        assert res_cool.data["dispatched"] is False
        assert not any(call[0] == "stop_device" for call in drv_fail.calls)
        assert list_simlock_leases(paths=paths) == ()

        slot_after = get_warm_pool_status(paths).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_after is not None
        assert slot_after.state == "cold"
        assert slot_after.pending_op is None

        # Subsequent acquire with auto_warm=False MUST NOT take the cached grant path!
        acq_no_driver = acquire_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-a",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq_no_driver.ok is False
        assert acq_no_driver.transition == "not_warm"

        # Reconciling with a healthy inventory observation restores 'warm' cache eligibility!
        drv_healthy = _FailFinalProbeAndroidDriver(fail_second=False)
        reconciled = reconcile_warm_pool(
            paths,
            drivers={BackendKind.ANDROID: drv_healthy},
        )
        rec_slot = reconciled.get_slot(BackendKind.ANDROID, "pixel9")
        assert rec_slot is not None
        assert rec_slot.state == "warm"

        acq_restored = acquire_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-a",
            auto_warm=False,
            driver=drv_healthy,
        )
        assert acq_restored.ok is True
        assert acq_restored.state == "leased"

    def test_cool_reservation_marks_multi_uuid_row_unresolved_even_when_flag_started_false(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R12 #2: unleased multi-UUID row with flag=False flips unresolved on cool."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"

        # Seed a valid legacy/preexisting unleased multi-UUID row with identity_unresolved=False!
        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=("phone", uuid_a, uuid_b),
                    identity_unresolved=False,
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        class _FailingMacCoolDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                    fail_cool=True,
                )

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [{"name": "phone", "udid": uuid_a, "state": "Booted"}]

        drv = _FailingMacCoolDriver()
        res_cool = cool_pool_device(
            paths,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            allow_stop=True,
            driver=drv,
        )
        assert res_cool.ok is False
        assert [c[1][0] for c in drv.calls if c[0] == "stop_device"] == [uuid_a]

        slot_after = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_after is not None
        assert slot_after.state == "warm"
        assert slot_after.identity_unresolved is True
        assert uuid_a in slot_after.aliases and uuid_b in slot_after.aliases

        # Cached acquire for B MUST be refused rather than inheriting A's running observation!
        acq_b = acquire_warm_slot(
            paths,
            device_name=uuid_b,
            backend=BackendKind.MAC_NATIVE,
            owner="caller-b",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq_b.ok is False
        assert acq_b.transition == "identity_unresolved"

        # Inverse control: verified single-UUID row stays identity_unresolved=False & cacheable!
        paths_single = SimboxPaths(home=tmp_path / "simbox-single")
        seeded_single = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=("phone", uuid_a),
                    identity_unresolved=False,
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf_single = warm_pool_state_path(paths_single)
        sf_single.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_single.write_text(json.dumps(seeded_single.to_dict()), encoding="utf-8")
        os.chmod(sf_single, 0o600)

        drv_single = _FailingMacCoolDriver()
        res_single = cool_pool_device(
            paths_single,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            allow_stop=True,
            driver=drv_single,
        )
        assert res_single.ok is False
        slot_single = get_warm_pool_status(paths_single).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_single is not None
        assert slot_single.identity_unresolved is False

        acq_a = acquire_warm_slot(
            paths_single,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="caller-a",
            auto_warm=False,
            driver=drv_single,
        )
        assert acq_a.ok is True
        assert acq_a.state == "leased"

    @pytest.mark.parametrize(
        "driver_kind",
        ["name_only", "var_kwargs"],
        ids=["name_only_stop_device", "bare_var_kwargs_stop_device"],
    )
    @pytest.mark.parametrize("dry_run", [False, True], ids=["real", "dry_run"])
    def test_android_cool_refuses_driver_without_declared_expected_serials(
        self,
        tmp_path: Path,
        driver_kind: str,
        dry_run: bool,
    ) -> None:
        """CodeRabbit R12 BODY #3: Android cooling fails closed without expected_serials support."""
        from simbox.fabric import warm_pool as wp_mod

        paths = SimboxPaths(home=tmp_path / f"simbox-{driver_kind}-{dry_run}")

        class _NameOnlyAndroidDriver:
            backend = BackendKind.ANDROID
            provenance = HardwareProvenance.ANDROID_HOST

            def __init__(self) -> None:
                self.stop_calls: list[str] = []

            def list_devices(self) -> list[dict[str, Any]]:
                return [{"name": "pixel9", "state": "Running", "serial": "emulator-5554"}]

            def stop_device(self, device_name: str) -> DriverActionResult:
                self.stop_calls.append(device_name)
                return DriverActionResult(
                    ok=True,
                    backend=self.backend,
                    node_id="local-android",
                    action="stop-device",
                    device=device_name,
                    detail="stopped by name",
                )

        class _VarKwargsAndroidDriver:
            backend = BackendKind.ANDROID
            provenance = HardwareProvenance.ANDROID_HOST

            def __init__(self) -> None:
                self.stop_calls: list[str] = []

            def list_devices(self) -> list[dict[str, Any]]:
                return [{"name": "pixel9", "state": "Running", "serial": "emulator-5554"}]

            def stop_device(self, device_name: str, **kwargs: Any) -> DriverActionResult:
                del kwargs
                self.stop_calls.append(device_name)
                return DriverActionResult(
                    ok=True,
                    backend=self.backend,
                    node_id="local-android",
                    action="stop-device",
                    device=device_name,
                    detail="stopped ignoring kwargs",
                )

        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="warm",
                    aliases=("pixel9",),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        drv: _NameOnlyAndroidDriver | _VarKwargsAndroidDriver = (
            _NameOnlyAndroidDriver() if driver_kind == "name_only" else _VarKwargsAndroidDriver()
        )
        res = cool_pool_device(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv,
            dry_run=dry_run,
        )
        assert res.ok is False
        assert res.transition == "unsupported"
        assert res.data["dispatched"] is False
        assert res.data["missing_expected_serials"] is True
        assert drv.stop_calls == []
        assert list_simlock_leases(paths=paths) == ()
        slot = get_warm_pool_status(paths).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot is not None
        assert slot.state == "warm"
        assert slot.pending_op is None

        # Direct _execute_backend_cool guard also refuses without calling stop_device!
        ok_direct, st_direct, tr_direct, _det, _warns, data_direct = wp_mod._execute_backend_cool(
            paths,
            op_kind="stop",
            backend=BackendKind.ANDROID,
            device_name="pixel9",
            driver=drv,
            previous_state="warm",
            expected_android_serials=frozenset({"emulator-5554"}),
        )
        assert ok_direct is False
        assert st_direct == "warm"
        assert tr_direct == "unsupported"
        assert data_direct["dispatched"] is False
        assert data_direct["missing_expected_serials"] is True
        assert drv.stop_calls == []

        # Production AndroidDriver.stop_device explicitly declares expected_serials!
        assert (
            wp_mod._callable_declares_kwarg(AndroidDriver.stop_device, "expected_serials") is True
        )


class TestWarmPoolRound13Regressions:
    """Direct regression tests for all 3 CodeRabbit Round 13 findings."""

    def test_direct_lease_refuses_merged_ambiguous_uuid_rows_without_mutating_either_row(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R13 #1: two warm UUID rows sharing 'phone' refuse ambiguous direct lease."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"

        def _seed_two_warm_rows(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_a),
                        device_name=uuid_a,
                        backend=BackendKind.MAC_NATIVE,
                        state="warm",
                        aliases=(uuid_a, "phone"),
                        identity_unresolved=False,
                        updated_at=now_iso,
                    ),
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_b),
                        device_name=uuid_b,
                        backend=BackendKind.MAC_NATIVE,
                        state="warm",
                        aliases=(uuid_b, "phone"),
                        identity_unresolved=False,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        def _assert_both_unmodified(p: SimboxPaths) -> None:
            st = get_warm_pool_status(p)
            sa = st.get_slot(BackendKind.MAC_NATIVE, uuid_a)
            sb = st.get_slot(BackendKind.MAC_NATIVE, uuid_b)
            assert sa is not None and sb is not None
            assert sa.state == "warm" and sa.revision == 0 and sa.lease_owner is None
            assert sb.state == "warm" and sb.revision == 0 and sb.lease_owner is None
            assert sa.aliases == (uuid_a, "phone") and sa.identity_unresolved is False
            assert sb.aliases == (uuid_b, "phone") and sb.identity_unresolved is False

        class _FailingListMacDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                )

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                raise FabricError("simctl unavailable")

        class _StaticListMacDriver(_FakeDriver):
            def __init__(self, entries: list[dict[str, Any]]) -> None:
                super().__init__(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                )
                self._entries = entries

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [dict(e) for e in self._entries]

        # 1. Inventory fails -> refuses direct lease on 'phone' without modifying either row!
        paths_fail = _seed_two_warm_rows(tmp_path / "simbox-inv-fail")
        res_fail = acquire_warm_slot(
            paths_fail,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="caller-a",
            auto_warm=False,
            driver=_FailingListMacDriver(),
        )
        assert res_fail.ok is False
        assert res_fail.transition == "identity_unresolved"
        _assert_both_unmodified(paths_fail)

        # 2. Inventory reports both simulators named 'phone' -> refuses without modifying either!
        paths_ambig = _seed_two_warm_rows(tmp_path / "simbox-inv-ambig")
        drv_ambig = _StaticListMacDriver(
            [
                {"name": "phone", "udid": uuid_a, "state": "Booted"},
                {"name": "phone", "udid": uuid_b, "state": "Booted"},
            ]
        )
        res_ambig = acquire_warm_slot(
            paths_ambig,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="caller-a",
            auto_warm=False,
            driver=drv_ambig,
        )
        assert res_ambig.ok is False
        assert res_ambig.transition == "identity_unresolved"
        _assert_both_unmodified(paths_ambig)

        # 3. No driver supplied -> refuses immediately without modifying either row!
        paths_nodrv = _seed_two_warm_rows(tmp_path / "simbox-nodrv")
        res_nodrv = acquire_warm_slot(
            paths_nodrv,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="caller-a",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert res_nodrv.ok is False
        assert res_nodrv.transition == "identity_unresolved"
        _assert_both_unmodified(paths_nodrv)

        # 4. Inverse control A: explicit unique UUID request succeeds even when inventory fails!
        paths_uuid = _seed_two_warm_rows(tmp_path / "simbox-unique-uuid")
        res_uuid = acquire_warm_slot(
            paths_uuid,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="caller-a",
            auto_warm=False,
            driver=_FailingListMacDriver(),
        )
        assert res_uuid.ok is True
        assert res_uuid.transition == "acquired"
        assert res_uuid.slot is not None
        assert res_uuid.slot.device_name == uuid_a
        assert res_uuid.slot.state == "leased"
        assert res_uuid.slot.identity_unresolved is False
        row_b_untouched = get_warm_pool_status(paths_uuid).get_slot(BackendKind.MAC_NATIVE, uuid_b)
        assert row_b_untouched is not None
        assert row_b_untouched.state == "warm" and row_b_untouched.revision == 0

        # 5. Inverse control B: inventory uniquely identifies uuid_b for 'phone' -> grants uuid_b!
        paths_unique = _seed_two_warm_rows(tmp_path / "simbox-unique-inv")
        drv_only_b = _StaticListMacDriver([{"name": "phone", "udid": uuid_b, "state": "Booted"}])
        res_unique = acquire_warm_slot(
            paths_unique,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="caller-b",
            auto_warm=False,
            driver=drv_only_b,
        )
        assert res_unique.ok is True
        assert res_unique.transition == "acquired"
        assert res_unique.slot is not None
        assert res_unique.slot.device_name == uuid_b
        assert res_unique.slot.state == "leased"
        row_a_untouched = get_warm_pool_status(paths_unique).get_slot(
            BackendKind.MAC_NATIVE, uuid_a
        )
        assert row_a_untouched is not None
        assert row_a_untouched.state == "warm" and row_a_untouched.revision == 0

    def test_android_cool_replacement_rejection_invalidates_warm_cache_until_ready(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R13 #2: bound Android stop rejecting replacement invalidates warm cache."""

        def _seed_warm_pixel(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        state="warm",
                        aliases=("pixel9",),
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        # Subcase A: AndroidDriver-style data["action"] == "serial_mismatch" invalidates cache
        # immediately even before inventory refreshes!
        class _MismatchDataAndroidDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self.inventory_entries: list[dict[str, Any]] = [
                    {"name": "pixel9", "state": "Running", "serial": "emulator-5554"}
                ]

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [dict(e) for e in self.inventory_entries]

            def stop_device(
                self,
                device_name: str,
                *,
                dry_run: bool = False,
                expected_serials: Collection[str] | None = None,
            ) -> DriverActionResult:
                del dry_run
                return DriverActionResult(
                    ok=False,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=device_name,
                    detail="Refusing to stop replacement emulator-5556",
                    data={
                        "action": "serial_mismatch",
                        "expected_serials": sorted(expected_serials or ()),
                        "unexpected_serials": ["emulator-5556"],
                    },
                )

        paths_a = _seed_warm_pixel(tmp_path / "simbox-mismatch-data")
        drv_a = _MismatchDataAndroidDriver()
        res_a = cool_pool_device(
            paths_a,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv_a,
        )
        assert res_a.ok is False
        assert res_a.state == "cold"
        slot_a = get_warm_pool_status(paths_a).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_a is not None and slot_a.state == "cold"

        # Replacement MUST NOT inherit old instance's warm state via cached acquire!
        acq_blocked = acquire_warm_slot(
            paths_a,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-a",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq_blocked.ok is False
        assert acq_blocked.transition == "not_warm"

        # Once replacement establishes its own readiness via reconcile, cached acquire succeeds!
        drv_a.inventory_entries = [
            {"name": "pixel9", "state": "Running", "serial": "emulator-5556"}
        ]
        reconcile_warm_pool(paths_a, drivers={BackendKind.ANDROID: drv_a})
        acq_ready = acquire_warm_slot(
            paths_a,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-a",
            auto_warm=False,
            driver=drv_a,
        )
        assert acq_ready.ok is True
        assert acq_ready.state == "leased"

        # Subcase B: Custom driver rejects replacement with empty data={} while live inventory
        # switches to replacement serial emulator-5556 -> post-stop check invalidates to 'cold'!
        class _CustomReplacementAndroidDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self.live_serial = "emulator-5554"

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [{"name": "pixel9", "state": "Running", "serial": self.live_serial}]

            def stop_device(
                self,
                device_name: str,
                *,
                dry_run: bool = False,
                expected_serials: Collection[str] | None = None,
            ) -> DriverActionResult:
                del dry_run, expected_serials
                self.live_serial = "emulator-5556"
                return DriverActionResult(
                    ok=False,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=device_name,
                    detail="Replacement serial detected",
                )

        paths_b = _seed_warm_pixel(tmp_path / "simbox-mismatch-custom")
        res_b = cool_pool_device(
            paths_b,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_CustomReplacementAndroidDriver(),
        )
        assert res_b.ok is False
        assert res_b.state == "cold"
        acq_b = acquire_warm_slot(
            paths_b,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-b",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq_b.ok is False
        assert acq_b.transition == "not_warm"

        # Inverse control C: transient stop failure on the SAME verified running serial preserves
        # 'warm' so retry cooling still works!
        class _SameInstanceStopFailureDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                    fail_cool=True,
                )

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [{"name": "pixel9", "state": "Running", "serial": "emulator-5554"}]

        paths_c = _seed_warm_pixel(tmp_path / "simbox-same-instance-fail")
        res_c = cool_pool_device(
            paths_c,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_SameInstanceStopFailureDriver(),
        )
        assert res_c.ok is False
        assert res_c.state == "warm"

    def test_reconcile_does_not_cache_ambiguous_simulator_name_as_warm(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R13 #3: reconcile never promotes ambiguous shared-name simulator to warm."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"

        live_entries: list[dict[str, Any]] = [
            {"name": "phone", "udid": uuid_a, "state": "Booted"},
            {"name": "phone", "udid": uuid_b, "state": "Shutdown"},
        ]

        class _DynamicMacDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                )

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [dict(e) for e in live_entries]

        drv = _DynamicMacDriver()

        # 1. Unleased 'phone' row (both starting 'cold' and starting 'warm') MUST become
        # non-cacheable ('cold' + identity_unresolved=True) while retaining aliases=('phone',)
        # when two simulators share 'phone' (one Booted, one Shutdown)!
        for initial_state in ("cold", "warm"):
            paths = SimboxPaths(home=tmp_path / f"simbox-ambig-{initial_state}")
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                        device_name="phone",
                        backend=BackendKind.MAC_NATIVE,
                        state=initial_state,
                        aliases=("phone",),
                        identity_unresolved=False,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(paths)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)

            reconciled = reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: drv})
            slot = reconciled.get_slot(BackendKind.MAC_NATIVE, "phone")
            assert slot is not None
            assert slot.state == "cold"
            assert slot.identity_unresolved is True
            assert slot.aliases == ("phone",)

            # Cached acquire without reading inventory MUST be refused!
            acq_nodrv = acquire_warm_slot(
                paths,
                device_name="phone",
                backend=BackendKind.MAC_NATIVE,
                owner="caller-a",
                auto_warm=False,
                registry=DriverRegistry(),
            )
            assert acq_nodrv.ok is False
            assert acq_nodrv.transition in {"identity_unresolved", "not_warm"}

        # 2. Inverse control A: once inventory confirms a unique booted simulator for 'phone',
        # reconcile promotes cleanly to 'warm' with identity_unresolved=False and grants cache!
        paths_unique = SimboxPaths(home=tmp_path / "simbox-ambig-cold")
        live_entries[:] = [{"name": "phone", "udid": uuid_a, "state": "Booted"}]
        reconciled_unique = reconcile_warm_pool(paths_unique, drivers={BackendKind.MAC_NATIVE: drv})
        slot_unique = reconciled_unique.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_unique is not None
        assert slot_unique.state == "warm"
        assert slot_unique.identity_unresolved is False
        assert slot_unique.canonical_uuid() == uuid_a

        acq_unique = acquire_warm_slot(
            paths_unique,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="caller-a",
            auto_warm=False,
            driver=drv,
        )
        assert acq_unique.ok is True
        assert acq_unique.state == "leased"

        # 3. Inverse control B: active UUID-bound lease on 'phone' stays 'leased' and preserves
        # uuid_a when a second simulator joins under 'phone'.
        live_entries[:] = [
            {"name": "phone", "udid": uuid_a, "state": "Booted"},
            {"name": "phone", "udid": uuid_b, "state": "Shutdown"},
        ]
        reconciled_leased = reconcile_warm_pool(paths_unique, drivers={BackendKind.MAC_NATIVE: drv})
        slot_leased = reconciled_leased.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_leased is not None
        assert slot_leased.state == "leased"
        assert slot_leased.lease_owner == "caller-a"
        assert uuid_a in slot_leased.aliases

        # 4. Inverse control C (CodeRabbit R14 #15): active NAME-ONLY lease (no UUID!) matching
        # BOTH simulators under 'phone' preserves lease_id, owner, and aliases untouched!
        paths_nameonly = SimboxPaths(home=tmp_path / "simbox-ambig-nameonly-lease")
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        snap_nameonly = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="caller-nameonly",
                    lease_id="wpl-nameonly01",
                    lease_expires_at=future_exp,
                    aliases=("phone",),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf_no = warm_pool_state_path(paths_nameonly)
        sf_no.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_no.write_text(json.dumps(snap_nameonly.to_dict()), encoding="utf-8")
        os.chmod(sf_no, 0o600)

        rec_nameonly = reconcile_warm_pool(paths_nameonly, drivers={BackendKind.MAC_NATIVE: drv})
        slot_no = rec_nameonly.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_no is not None
        assert slot_no.state == "leased"
        assert slot_no.lease_id == "wpl-nameonly01"
        assert slot_no.lease_owner == "caller-nameonly"
        assert slot_no.aliases == ("phone",)


class TestWarmPoolRound14Regressions:
    """Direct regression tests for all CodeRabbit Round 14 findings."""

    def test_ambiguous_display_name_refuses_lease_renewal_while_explicit_uuid_renews(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R14 #3: ambiguous 'phone' refuses renewal; explicit UUID A still renews."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        orig_exp = (datetime.now(UTC) + timedelta(minutes=5)).isoformat().replace("+00:00", "Z")

        def _seed_leased_a_warm_b(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_a),
                        device_name=uuid_a,
                        backend=BackendKind.MAC_NATIVE,
                        state="leased",
                        lease_owner="owner-a",
                        lease_id="wpl-renew01",
                        lease_expires_at=orig_exp,
                        aliases=(uuid_a, "phone"),
                        identity_unresolved=False,
                        updated_at=now_iso,
                    ),
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_b),
                        device_name=uuid_b,
                        backend=BackendKind.MAC_NATIVE,
                        state="warm",
                        aliases=(uuid_b, "phone"),
                        identity_unresolved=False,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        class _AmbiguousPhoneMacDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                )

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [
                    {"name": "phone", "udid": uuid_a, "state": "Booted"},
                    {"name": "phone", "udid": uuid_b, "state": "Booted"},
                ]

        paths = _seed_leased_a_warm_b(tmp_path / "simbox-renew-ambig")
        drv = _AmbiguousPhoneMacDriver()

        # 1. Reentrant acquire via ambiguous display name 'phone' MUST NOT extend A's lease!
        res_acq = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            reentrant=True,
            ttl_seconds=600,
            driver=drv,
        )
        assert res_acq.ok is False
        assert res_acq.transition == "identity_unresolved"
        slot_a = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert slot_a is not None
        assert slot_a.lease_expires_at == orig_exp
        assert slot_a.revision == 0

        # 2. Reentrant warm --lease-owner via ambiguous 'phone' MUST ALSO refuse without booting!
        res_warm = warm_pool_device(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_owner="owner-a",
            lease_ttl_seconds=600,
            driver=drv,
        )
        assert res_warm.ok is False
        assert res_warm.transition == "identity_unresolved"
        assert not any(call[0] == "boot_device" for call in drv.calls)
        slot_a_after_warm = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert slot_a_after_warm is not None
        assert slot_a_after_warm.lease_expires_at == orig_exp
        assert slot_a_after_warm.revision == 0

        # 3. Driverless reentrant acquire via ambiguous 'phone' MUST refuse cleanly!
        res_nodrv = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            reentrant=True,
            registry=DriverRegistry(),
        )
        assert res_nodrv.ok is False
        assert res_nodrv.transition == "identity_unresolved"

        # 4. Inverse control: explicit UUID A request renews A cleanly even while both 'phone'
        # simulators exist in live inventory!
        res_uuid = acquire_warm_slot(
            paths,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-a",
            reentrant=True,
            ttl_seconds=900,
            driver=drv,
        )
        assert res_uuid.ok is True
        assert res_uuid.transition == "renewed"
        assert res_uuid.slot is not None
        assert res_uuid.slot.device_name == uuid_a
        assert res_uuid.slot.lease_id == "wpl-renew01"
        assert res_uuid.slot.lease_expires_at != orig_exp

    def test_android_reconcile_and_acquire_clear_identity_unresolved_when_single_serial_confirmed(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R14 #4: Android clears identity_unresolved on one running AVD + serial."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        live_entries: list[dict[str, Any]] = [
            {"name": "pixel9", "state": "Running", "serial": "emulator-5554"},
            {"name": "pixel9", "state": "Running", "serial": "emulator-5556"},
        ]

        class _SwitchableAndroidDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [dict(e) for e in live_entries]

        drv = _SwitchableAndroidDriver()
        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="warm",
                    aliases=("pixel9",),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        # 1. Two matching pixel9 entries -> reconcile marks cold + identity_unresolved=True.
        rec_ambig = reconcile_warm_pool(paths, drivers={BackendKind.ANDROID: drv})
        slot_ambig = rec_ambig.get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_ambig is not None
        assert slot_ambig.state == "cold"
        assert slot_ambig.identity_unresolved is True

        # 2. Single running entry WITHOUT a serial -> identity_unresolved stays True!
        live_entries[:] = [{"name": "pixel9", "state": "Running"}]
        rec_noserial = reconcile_warm_pool(paths, drivers={BackendKind.ANDROID: drv})
        slot_noserial = rec_noserial.get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_noserial is not None
        assert slot_noserial.identity_unresolved is True
        acq_noserial = acquire_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-a",
            auto_warm=False,
            driver=drv,
        )
        assert acq_noserial.ok is False
        assert acq_noserial.transition == "identity_unresolved"

        # 3. Single running entry WITH one live serial -> reconcile clears identity_unresolved!
        live_entries[:] = [{"name": "pixel9", "state": "Running", "serial": "emulator-5554"}]
        rec_clear = reconcile_warm_pool(paths, drivers={BackendKind.ANDROID: drv})
        slot_clear = rec_clear.get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_clear is not None
        assert slot_clear.state == "warm"
        assert slot_clear.identity_unresolved is False

        acq_ok = acquire_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-a",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq_ok.ok is True
        assert acq_ok.state == "leased"

        # 4. Direct acquire on an unresolved warm Android row also clears flag once driver proves
        # one running AVD with one live serial!
        paths_direct = SimboxPaths(home=tmp_path / "simbox-direct")
        seeded_unresolved = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="warm",
                    aliases=("pixel9",),
                    identity_unresolved=True,
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf_d = warm_pool_state_path(paths_direct)
        sf_d.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_d.write_text(json.dumps(seeded_unresolved.to_dict()), encoding="utf-8")
        os.chmod(sf_d, 0o600)

        acq_direct = acquire_warm_slot(
            paths_direct,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-b",
            auto_warm=False,
            driver=drv,
        )
        assert acq_direct.ok is True
        assert acq_direct.slot is not None
        assert acq_direct.slot.identity_unresolved is False

    def test_simulator_name_lease_records_uuid_and_blocks_uuid_acquire_after_rename(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R14 #5: display-name simulator lease records UUID and survives rename."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"

        # Subcase A: Warm name-only row -> Owner 1 acquires by 'phone' -> records uuid_a ->
        # B joins as 'phone' -> reconcile -> A renamed -> Owner 2 requesting uuid_a is REFUSED,
        # while Owner 2 requesting uuid_b SUCCEEDS!
        paths_a = SimboxPaths(home=tmp_path / "simbox-warm-rename")
        live_a: list[dict[str, Any]] = [{"name": "phone", "udid": uuid_a, "state": "Booted"}]

        class _MutableMacDriver(_FakeDriver):
            def __init__(
                self, entries: list[dict[str, Any]], *, create_on_boot: bool = False
            ) -> None:
                super().__init__(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                )
                self._entries = entries
                self._create_on_boot = create_on_boot

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [dict(e) for e in self._entries]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                if self._create_on_boot and not self._entries:
                    self._entries.append({"name": "phone", "udid": uuid_a, "state": "Booted"})
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail=f"Booted {device_name}",
                )

        # Seed warm name-only slot with aliases=("phone",) (no UUID yet!).
        seeded_warm = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=("phone",),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf_a = warm_pool_state_path(paths_a)
        sf_a.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_a.write_text(json.dumps(seeded_warm.to_dict()), encoding="utf-8")
        os.chmod(sf_a, 0o600)

        drv_a = _MutableMacDriver(live_a)
        acq_1 = acquire_warm_slot(
            paths_a,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-1",
            auto_warm=False,
            driver=drv_a,
        )
        assert acq_1.ok is True
        assert acq_1.slot is not None
        assert acq_1.slot.canonical_uuid() == uuid_a

        # Simulator B starts as 'phone', reconcile runs, then A is renamed to 'phone-renamed'.
        live_a.append({"name": "phone", "udid": uuid_b, "state": "Booted"})
        reconcile_warm_pool(paths_a, drivers={BackendKind.MAC_NATIVE: drv_a})
        live_a[0]["name"] = "phone-renamed"

        # Owner 2 requesting A by UUID MUST be refused (active lease on A blocks second grant)!
        acq_2_a = acquire_warm_slot(
            paths_a,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-2",
            driver=drv_a,
        )
        assert acq_2_a.ok is False
        assert acq_2_a.transition == "refused_leased"

        # Inverse control: Owner 2 requesting B by UUID MUST succeed!
        acq_2_b = acquire_warm_slot(
            paths_a,
            device_name=uuid_b,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-2",
            driver=drv_a,
        )
        assert acq_2_b.ok is True
        assert acq_2_b.slot is not None
        assert acq_2_b.slot.canonical_uuid() == uuid_b

        # Subcase B: Cold boot creates Simulator A without returning udid in boot_device data ->
        # post-boot probe captures uuid_a so rename STILL blocks Owner 2!
        paths_b = SimboxPaths(home=tmp_path / "simbox-cold-boot-rename")
        live_b: list[dict[str, Any]] = []
        drv_b = _MutableMacDriver(live_b, create_on_boot=True)
        acq_boot = acquire_warm_slot(
            paths_b,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-1",
            driver=drv_b,
        )
        assert acq_boot.ok is True
        assert acq_boot.slot is not None
        assert acq_boot.slot.canonical_uuid() == uuid_a

        live_b[0]["name"] = "phone-renamed"
        acq_boot_2 = acquire_warm_slot(
            paths_b,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-2",
            driver=drv_b,
        )
        assert acq_boot_2.ok is False
        assert acq_boot_2.transition == "refused_leased"

        # Subcase C: Pre-existing legacy active name-only lease (zero UUIDs) whose simulator was
        # renamed away (leaving 'phone' absent from inventory) blocks UUID acquire AND cooling!
        paths_c = SimboxPaths(home=tmp_path / "simbox-legacy-unanchored")
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        snap_legacy = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-1",
                    lease_id="wpl-legacy-nameonly",
                    lease_expires_at=future_exp,
                    aliases=("phone",),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf_c = warm_pool_state_path(paths_c)
        sf_c.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_c.write_text(json.dumps(snap_legacy.to_dict()), encoding="utf-8")
        os.chmod(sf_c, 0o600)

        # Subcase C: Pre-existing legacy active name-only lease (zero UUIDs) whose simulator A was
        # renamed to 'phone-renamed' while simulator B took 'phone' STILL blocks UUID acquire AND
        # cooling on A; a UUID-bound lease on B does NOT block A (CodeRabbit R15 #8)!
        drv_c = _MutableMacDriver(
            [
                {"name": "phone-renamed", "udid": uuid_a, "state": "Booted"},
                {"name": "phone", "udid": uuid_b, "state": "Booted"},
            ]
        )
        acq_legacy_2 = acquire_warm_slot(
            paths_c,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-2",
            driver=drv_c,
        )
        assert acq_legacy_2.ok is False
        assert acq_legacy_2.transition == "refused_leased"
        cool_legacy = cool_pool_device(
            paths_c,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            allow_stop=True,
            driver=drv_c,
        )
        assert cool_legacy.ok is False
        assert cool_legacy.transition == "refused_leased"
        assert not any(c[0] in {"boot_device", "stop_device"} for c in drv_c.calls)

        # Inverse control: active lease bound to uuid_b does NOT block acquire or cool on uuid_a!
        paths_d = SimboxPaths(home=tmp_path / "simbox-bound-b-allows-a")
        snap_bound_b = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-1",
                    lease_id="wpl-bound-b",
                    lease_expires_at=future_exp,
                    aliases=("phone", uuid_b),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf_d = warm_pool_state_path(paths_d)
        sf_d.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_d.write_text(json.dumps(snap_bound_b.to_dict()), encoding="utf-8")
        os.chmod(sf_d, 0o600)

        drv_d = _MutableMacDriver(
            [
                {"name": "phone-renamed", "udid": uuid_a, "state": "Booted"},
                {"name": "phone", "udid": uuid_b, "state": "Booted"},
            ]
        )
        cool_a_ok = cool_pool_device(
            paths_d,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            allow_stop=True,
            driver=drv_d,
        )
        assert cool_a_ok.ok is True
        assert any(c[0] == "stop_device" and c[1] == (uuid_a,) for c in drv_d.calls)
        acq_a_ok = acquire_warm_slot(
            paths_d,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-2",
            driver=drv_d,
        )
        assert acq_a_ok.ok is True
        assert acq_a_ok.slot is not None
        assert acq_a_ok.slot.canonical_uuid() == uuid_a

    def test_android_failed_stop_without_verified_serial_invalidates_warm_cache(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R14 #11: empty validated_android_serials cannot preserve warm after fail."""
        paths = SimboxPaths(home=tmp_path / "simbox")

        class _SerialLessFailStopDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                    fail_cool=True,
                )

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [{"name": "pixel9", "state": "Running"}]

        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="warm",
                    aliases=("pixel9",),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        drv_serial_less = _SerialLessFailStopDriver()
        res = cool_pool_device(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv_serial_less,
        )
        stop_calls = [c for c in drv_serial_less.calls if c[0] == "stop_device"]
        assert len(stop_calls) == 1
        assert stop_calls[0][1] == ("pixel9",)
        assert stop_calls[0][2]["expected_serials"] == frozenset()
        assert res.ok is False
        assert res.state == "cold"

        acq = acquire_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-a",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq.ok is False
        assert acq.transition == "not_warm"

    def test_reconcile_preserves_interrupted_cooling_warning_when_ambiguous_candidate_still_running(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R14 #12: abandoned cooling keeps last_error if an ambiguous sim still runs."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"

        def _seed_abandoned_cooling(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                        device_name="phone",
                        backend=BackendKind.MAC_NATIVE,
                        state="cooling",
                        pending_op="cooling",
                        pending_op_id="wpop-dead001",
                        pending_op_pid=None,
                        pending_op_host=None,
                        aliases=("phone", uuid_a, uuid_b),
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        class _StaticMacDriver(_FakeDriver):
            def __init__(self, entries: list[dict[str, Any]]) -> None:
                super().__init__(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                )
                self._entries = entries

            def list_devices(self) -> list[dict[str, Any]]:
                return [dict(e) for e in self._entries]

        # Case A: One of two 'phone' simulators is STILL Booted -> non-cacheable 'cold' +
        # identity_unresolved=True, AND interrupted-cooling last_error MUST be preserved!
        paths_run = _seed_abandoned_cooling(tmp_path / "simbox-ambig-still-running")
        drv_run = _StaticMacDriver(
            [
                {"name": "phone", "udid": uuid_a, "state": "Booted"},
                {"name": "phone", "udid": uuid_b, "state": "Shutdown"},
            ]
        )
        rec_run = reconcile_warm_pool(paths_run, drivers={BackendKind.MAC_NATIVE: drv_run})
        slot_run = rec_run.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_run is not None
        assert slot_run.state == "cold"
        assert slot_run.pending_op is None
        assert slot_run.identity_unresolved is True
        assert slot_run.last_error is not None
        assert "interrupted cooling" in slot_run.last_error.lower()

        # Case B (control): Both 'phone' simulators are Shutdown -> error cleared cleanly!
        paths_stop = _seed_abandoned_cooling(tmp_path / "simbox-ambig-both-shutdown")
        drv_stop = _StaticMacDriver(
            [
                {"name": "phone", "udid": uuid_a, "state": "Shutdown"},
                {"name": "phone", "udid": uuid_b, "state": "Shutdown"},
            ]
        )
        rec_stop = reconcile_warm_pool(paths_stop, drivers={BackendKind.MAC_NATIVE: drv_stop})
        slot_stop = rec_stop.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_stop is not None
        assert slot_stop.state == "cold"
        assert slot_stop.pending_op is None
        assert slot_stop.identity_unresolved is True
        assert slot_stop.last_error is None


class TestWarmPoolRound15Regressions:
    """Direct regression tests for all Round 15 CodeRabbit & oversight findings."""

    @pytest.mark.parametrize(
        "intervening_op",
        ["reconcile", "renew_acquire", "renew_warm"],
        ids=["reuse_during_reconcile", "reuse_during_acquire_renewal", "reuse_during_warm_renewal"],
    )
    @pytest.mark.parametrize("target_op", ["acquire", "cool"], ids=["acquire_a", "cool_a"])
    def test_legacy_name_only_lease_never_rebinds_uuid_during_reconcile_or_renewal(
        self,
        tmp_path: Path,
        intervening_op: str,
        target_op: str,
    ) -> None:
        """CodeRabbit R15 #8: reconcile/renewal never rebind legacy lease to reused name."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = SimboxPaths(home=tmp_path / "simbox")
        now_iso = utc_now_iso()
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-1",
                    lease_id="wpl-legacy-rebind",
                    lease_expires_at=future_exp,
                    aliases=("phone",),
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "phone-renamed", "udid": uuid_a, "state": "Booted"},
                uuid_b: {"name": "phone", "udid": uuid_b, "state": "Booted"},
            },
        )

        if intervening_op == "reconcile":
            reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: drv})
        elif intervening_op == "renew_acquire":
            acquire_warm_slot(
                paths,
                device_name="phone",
                backend=BackendKind.MAC_NATIVE,
                owner="owner-1",
                reentrant=True,
                driver=drv,
            )
        else:
            warm_pool_device(
                paths,
                device_name="phone",
                backend=BackendKind.MAC_NATIVE,
                lease_owner="owner-1",
                driver=drv,
            )

        # Simulator B is removed after the intervening op; legacy lease MUST still have NO UUID!
        drv.devices.pop(uuid_b)
        drv.calls.clear()
        prior = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert prior is not None
        assert prior.canonical_uuid() is None
        assert prior.lease_id == "wpl-legacy-rebind"
        assert prior.lease_owner == "owner-1"

        if target_op == "acquire":
            res = acquire_warm_slot(
                paths,
                device_name=uuid_a,
                backend=BackendKind.MAC_NATIVE,
                owner="owner-2",
                driver=drv,
            )
        else:
            res = cool_pool_device(
                paths,
                device_name=uuid_a,
                backend=BackendKind.MAC_NATIVE,
                allow_stop=True,
                driver=drv,
            )
        assert res.ok is False
        assert res.transition == "refused_leased"
        assert not any(c[0] in {"boot_device", "stop_device"} for c in drv.calls)

    def test_android_active_lease_renewal_defers_unresolved_refusal_until_probe(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R15 #9: active unresolved Android lease probes inventory before refusing."""
        future_exp = (datetime.now(UTC) + timedelta(minutes=5)).isoformat().replace("+00:00", "Z")

        def _seed_unresolved_leased(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        state="leased",
                        lease_owner="owner-a",
                        lease_id="wpl-andr01",
                        lease_expires_at=future_exp,
                        aliases=("pixel9",),
                        identity_unresolved=True,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        class _AndroidListDriver(_FakeDriver):
            def __init__(self, entries: list[dict[str, Any]] | None) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._entries = entries

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if self._entries is None:
                    raise FabricError("adb list failed")
                return [dict(e) for e in self._entries]

        # 1. With a driver confirming one running serial, reentrant renewal succeeds, preserves
        # exact lease_id, and clears identity_unresolved=False!
        paths_ok = _seed_unresolved_leased(tmp_path / "simbox-ok")
        drv_ok = _AndroidListDriver(
            [{"name": "pixel9", "state": "Running", "serial": "emulator-5554"}]
        )
        res_ok = acquire_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="owner-a",
            reentrant=True,
            ttl_seconds=600,
            driver=drv_ok,
        )
        assert res_ok.ok is True
        assert res_ok.transition == "renewed"
        assert res_ok.slot is not None
        assert res_ok.slot.lease_id == "wpl-andr01"
        assert res_ok.slot.identity_unresolved is False
        assert any(c[0] == "list_devices" for c in drv_ok.calls)

        # 2. Inverse controls: driverless, probe error, and ambiguous inventory ALL keep refusal!
        paths_nodrv = _seed_unresolved_leased(tmp_path / "simbox-nodrv")
        res_nodrv = acquire_warm_slot(
            paths_nodrv,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="owner-a",
            reentrant=True,
            registry=DriverRegistry(),
        )
        assert res_nodrv.ok is False
        assert res_nodrv.transition == "identity_unresolved"

        paths_err = _seed_unresolved_leased(tmp_path / "simbox-err")
        res_err = acquire_warm_slot(
            paths_err,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="owner-a",
            reentrant=True,
            driver=_AndroidListDriver(None),
        )
        assert res_err.ok is False
        assert res_err.transition == "identity_unresolved"

        paths_ambig = _seed_unresolved_leased(tmp_path / "simbox-ambig")
        res_ambig = acquire_warm_slot(
            paths_ambig,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="owner-a",
            reentrant=True,
            driver=_AndroidListDriver(
                [
                    {"name": "pixel9", "state": "Running", "serial": "emulator-5554"},
                    {"name": "pixel9", "state": "Running", "serial": "emulator-5556"},
                ]
            ),
        )
        assert res_ambig.ok is False
        assert res_ambig.transition == "identity_unresolved"

    def test_android_cold_auto_warm_uses_post_boot_evidence_to_complete_lease(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R15 #10: cold unresolved Android boot uses post-boot serial/inventory."""

        def _seed_cold_unresolved(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        state="cold",
                        aliases=("pixel9",),
                        identity_unresolved=True,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        class _PostBootAndroidDriver(_FakeDriver):
            def __init__(
                self,
                *,
                pre_entries: list[dict[str, Any]],
                post_entries: list[dict[str, Any]],
                boot_serial: str | None = None,
                fail_boot: bool = False,
            ) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                    fail_boot=fail_boot,
                )
                self._pre_entries = pre_entries
                self._post_entries = post_entries
                self._boot_serial = boot_serial
                self._booted = False

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                src = self._post_entries if self._booted else self._pre_entries
                return [dict(e) for e in src]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                if self.fail_boot:
                    return DriverActionResult(
                        ok=False,
                        backend=self._backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=device_name,
                        detail="boot failed",
                    )
                self._booted = True
                data: dict[str, Any] = {"lifecycle_transition": "started"}
                if self._boot_serial is not None:
                    data["serial"] = self._boot_serial
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail=f"Booted {device_name}",
                    data=data,
                )

        # Subcase A: Cold boot succeeds with verified serial (even with a superseded pre-boot
        # serial on a stopped entry!) -> clears identity_unresolved and completes lease grant!
        paths_a = _seed_cold_unresolved(tmp_path / "simbox-boot-serial")
        drv_a = _PostBootAndroidDriver(
            pre_entries=[{"name": "pixel9", "state": "Stopped", "serial": "emulator-5554"}],
            post_entries=[{"name": "pixel9", "state": "Running", "serial": "emulator-5556"}],
            boot_serial="emulator-5556",
        )
        res_a = acquire_warm_slot(
            paths_a,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-a",
            auto_warm=True,
            driver=drv_a,
        )
        assert res_a.ok is True
        assert res_a.state == "leased"
        assert res_a.slot is not None
        assert res_a.slot.identity_unresolved is False

        # Subcase B: Boot result omits serial, but fresh post-boot inventory confirms 1 running
        # serial -> completes lease grant cleanly!
        paths_b = _seed_cold_unresolved(tmp_path / "simbox-post-inv")
        drv_b = _PostBootAndroidDriver(
            pre_entries=[],
            post_entries=[{"name": "pixel9", "state": "Running", "serial": "emulator-5558"}],
            boot_serial=None,
        )
        res_b = acquire_warm_slot(
            paths_b,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-b",
            auto_warm=True,
            driver=drv_b,
        )
        assert res_b.ok is True
        assert res_b.state == "leased"
        assert res_b.slot is not None
        assert res_b.slot.identity_unresolved is False

        # Subcase C (inverse): Post-boot inventory reports two running instances -> refuses!
        paths_c = _seed_cold_unresolved(tmp_path / "simbox-post-ambig")
        drv_c = _PostBootAndroidDriver(
            pre_entries=[],
            post_entries=[
                {"name": "pixel9", "state": "Running", "serial": "emulator-5554"},
                {"name": "pixel9", "state": "Running", "serial": "emulator-5556"},
            ],
            boot_serial="emulator-5556",
        )
        res_c = acquire_warm_slot(
            paths_c,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-c",
            auto_warm=True,
            driver=drv_c,
        )
        assert res_c.ok is False
        assert res_c.transition == "identity_unresolved"
        slot_c = get_warm_pool_status(paths_c).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_c is not None and slot_c.lease_owner is None
        assert slot_c.identity_unresolved is True

        # Subcase D (inverse): Boot fails -> refuses and preserves identity_unresolved=True!
        paths_d = _seed_cold_unresolved(tmp_path / "simbox-boot-fail")
        drv_d = _PostBootAndroidDriver(pre_entries=[], post_entries=[], fail_boot=True)
        res_d = acquire_warm_slot(
            paths_d,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-d",
            auto_warm=True,
            driver=drv_d,
        )
        assert res_d.ok is False
        slot_d = get_warm_pool_status(paths_d).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_d is not None and slot_d.identity_unresolved is True

    def test_release_cool_after_tracks_cooling_pending_across_pre_dispatch_refusal(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R15 #11: pre-dispatch cool refusal keeps cooling_pending=True for retry."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="cold",
                    lease_owner="agent-a",
                    lease_id="wpl-rel01",
                    lease_expires_at=future_exp,
                    aliases=("pixel9",),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        # 1. Release with cool_after=True and empty registry (no Android driver): cooling refuses
        # pre-dispatch with 'unsupported', leaving state='cold' and last_error=None, BUT sets
        # cooling_pending=True!
        rel_fail = release_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            lease_id="wpl-rel01",
            owner="agent-a",
            cool_after=True,
            registry=DriverRegistry(),
        )
        assert rel_fail.ok is False
        assert rel_fail.transition == "unsupported"
        slot_mid = get_warm_pool_status(paths).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_mid is not None
        assert slot_mid.state == "cold"
        assert slot_mid.last_error is None
        assert slot_mid.cooling_pending is True
        assert WarmPoolSlot.from_dict(slot_mid.to_dict()) == slot_mid
        assert slot_mid.to_dict().get("cooling_pending") is True

        # 2. Retry with same lease_id and a working Android driver MUST invoke stop_device and
        # clear cooling_pending=False!
        drv = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
            devices={"pixel9": {"name": "pixel9", "state": "Running", "serial": "emulator-5554"}},
        )
        rel_retry = release_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            lease_id="wpl-rel01",
            owner="agent-a",
            cool_after=True,
            driver=drv,
        )
        assert rel_retry.ok is True
        assert rel_retry.transition == "stopped"
        assert any(c[0] == "stop_device" for c in drv.calls)
        slot_done = get_warm_pool_status(paths).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_done is not None
        assert slot_done.cooling_pending is False
        assert "cooling_pending" not in slot_done.to_dict()

        # 3. Subsequent retry after completed cooldown returns noop with ZERO stop_device calls!
        drv.calls.clear()
        rel_noop = release_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            lease_id="wpl-rel01",
            owner="agent-a",
            cool_after=True,
            driver=drv,
        )
        assert rel_noop.ok is True
        assert rel_noop.transition == "noop"
        assert not any(c[0] == "stop_device" for c in drv.calls)

    def test_reconcile_keeps_interrupted_cooling_error_when_any_ambiguous_candidate_is_unknown(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R15 #12: mixed Shutdown + Starting preserves interrupted-cooling error."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"

        def _seed_abandoned_cooling(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                        device_name="phone",
                        backend=BackendKind.MAC_NATIVE,
                        state="cooling",
                        pending_op="cooling",
                        pending_op_id="wpop-dead-unk",
                        pending_op_pid=None,
                        pending_op_host=None,
                        aliases=("phone", uuid_a, uuid_b),
                        cooling_pending=True,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        class _StaticMacDriver(_FakeDriver):
            def __init__(self, entries: list[dict[str, Any]]) -> None:
                super().__init__(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                )
                self._entries = entries

            def list_devices(self) -> list[dict[str, Any]]:
                return [dict(e) for e in self._entries]

        # Case A: Shutdown + Starting -> ('cold', 'unknown') -> NOT all cooled!
        paths_unk = _seed_abandoned_cooling(tmp_path / "simbox-mixed-unknown")
        drv_unk = _StaticMacDriver(
            [
                {"name": "phone", "udid": uuid_a, "state": "Shutdown"},
                {"name": "phone", "udid": uuid_b, "state": "Starting"},
            ]
        )
        rec_unk = reconcile_warm_pool(paths_unk, drivers={BackendKind.MAC_NATIVE: drv_unk})
        slot_unk = rec_unk.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_unk is not None
        assert slot_unk.state == "cold"
        assert slot_unk.pending_op is None
        assert slot_unk.identity_unresolved is True
        assert slot_unk.cooling_pending is True
        assert slot_unk.last_error is not None
        assert "interrupted cooling" in slot_unk.last_error.lower()

        # Case B (control): Both Shutdown -> all cooled -> clears error & cooling_pending!
        paths_all_off = _seed_abandoned_cooling(tmp_path / "simbox-both-shutdown")
        drv_all_off = _StaticMacDriver(
            [
                {"name": "phone", "udid": uuid_a, "state": "Shutdown"},
                {"name": "phone", "udid": uuid_b, "state": "Shutdown"},
            ]
        )
        rec_off = reconcile_warm_pool(paths_all_off, drivers={BackendKind.MAC_NATIVE: drv_all_off})
        slot_off = rec_off.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_off is not None
        assert slot_off.state == "cold"
        assert slot_off.pending_op is None
        assert slot_off.identity_unresolved is True
        assert slot_off.cooling_pending is False
        assert slot_off.last_error is None


class TestWarmPoolRound16Regressions:
    """Direct regression tests for all 5 CodeRabbit Round 16 findings."""

    def test_reconcile_retains_cooling_pending_when_mutable_display_name_vanishes(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R16 #6: missing mutable display name does not prove cooling finished."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"

        def _seed_pending_cool(
            home: Path, *, aliases: tuple[str, ...], pending_op: str | None = "cooling"
        ) -> SimboxPaths:
            p = SimboxPaths(home=home)
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                        device_name="phone",
                        backend=BackendKind.MAC_NATIVE,
                        state="cooling" if pending_op == "cooling" else "cold",
                        pending_op=pending_op,
                        pending_op_id="wpop-dead-ren" if pending_op == "cooling" else None,
                        pending_op_pid=None,
                        pending_op_host=None,
                        aliases=aliases,
                        cooling_pending=True,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        # 1. UUID-less 'phone' row with cooling_pending=True; simulator renamed while running!
        paths_missing = _seed_pending_cool(tmp_path / "simbox-renamed", aliases=("phone",))
        drv_renamed = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_a: {"name": "phone-renamed", "udid": uuid_a, "state": "Booted"}},
        )
        rec_missing = reconcile_warm_pool(
            paths_missing, drivers={BackendKind.MAC_NATIVE: drv_renamed}
        )
        slot_missing = rec_missing.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_missing is not None
        assert slot_missing.cooling_pending is True
        assert slot_missing.last_error is not None
        assert "interrupted cooling" in slot_missing.last_error.lower()

        # 2. Control A: UUID-bound 'phone' row whose recorded uuid_a is confirmed Shutdown ->
        # clears cooling_pending & interrupted-cooling error cleanly!
        paths_uuid_shut = _seed_pending_cool(
            tmp_path / "simbox-uuid-shutdown", aliases=("phone", uuid_a)
        )
        drv_shutdown = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_a: {"name": "phone", "udid": uuid_a, "state": "Shutdown"}},
        )
        rec_shut = reconcile_warm_pool(
            paths_uuid_shut, drivers={BackendKind.MAC_NATIVE: drv_shutdown}
        )
        slot_shut = rec_shut.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_shut is not None
        assert slot_shut.cooling_pending is False
        assert slot_shut.last_error is None

        # 3. Control B: UUID-bound 'phone' row when uuid_a is absent from inventory -> stable UUID
        # confirms absence and clears cooling_pending & interrupted-cooling error!
        paths_uuid_absent = _seed_pending_cool(
            tmp_path / "simbox-uuid-absent", aliases=("phone", uuid_a)
        )
        drv_empty = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={},
        )
        rec_absent = reconcile_warm_pool(
            paths_uuid_absent, drivers={BackendKind.MAC_NATIVE: drv_empty}
        )
        slot_absent = rec_absent.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_absent is not None
        assert slot_absent.cooling_pending is False
        assert slot_absent.last_error is None

    def test_legacy_uuid_less_simulator_lease_refuses_reused_name_renewal_and_recovery(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R16 #7: legacy UUID-less lease refuses reused-name renewal/recovery."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        orig_exp = (datetime.now(UTC) + timedelta(minutes=5)).isoformat().replace("+00:00", "Z")

        def _seed_lease(home: Path, *, state: str, aliases: tuple[str, ...]) -> SimboxPaths:
            p = SimboxPaths(home=home)
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                        device_name="phone",
                        backend=BackendKind.MAC_NATIVE,
                        state=state,
                        lease_owner="owner-1",
                        lease_id="wpl-leg01",
                        lease_expires_at=orig_exp,
                        aliases=aliases,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        # Simulator A renamed to 'phone-new'; Simulator B now holds 'phone' (Booted).
        drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "phone-new", "udid": uuid_a, "state": "Booted"},
                uuid_b: {"name": "phone", "udid": uuid_b, "state": "Booted"},
            },
        )

        # 1. Reentrant renewal on leased legacy row MUST refuse and leave lease/expiry untouched!
        paths_leased = _seed_lease(
            tmp_path / "simbox-leg-leased", state="leased", aliases=("phone",)
        )
        res_renew = acquire_warm_slot(
            paths_leased,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-1",
            reentrant=True,
            ttl_seconds=900,
            driver=drv,
        )
        assert res_renew.ok is False
        assert res_renew.transition == "identity_unresolved"
        slot_l = get_warm_pool_status(paths_leased).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_l is not None
        assert slot_l.state == "leased"
        assert slot_l.lease_id == "wpl-leg01"
        assert slot_l.lease_expires_at == orig_exp
        assert slot_l.aliases == ("phone",)
        assert slot_l.revision == 0

        # 2. Lease-backed recovery (auto_warm=True on cold legacy leased row) MUST also refuse!
        drv.calls.clear()
        paths_cold = _seed_lease(tmp_path / "simbox-leg-cold", state="cold", aliases=("phone",))
        res_recover = acquire_warm_slot(
            paths_cold,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            owner="owner-1",
            reentrant=True,
            auto_warm=True,
            ttl_seconds=900,
            driver=drv,
        )
        assert res_recover.ok is False
        assert res_recover.transition == "identity_unresolved"
        assert not any(c[0] == "boot_device" for c in drv.calls)
        slot_c = get_warm_pool_status(paths_cold).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_c is not None
        assert slot_c.state == "cold"
        assert slot_c.lease_expires_at == orig_exp
        assert slot_c.aliases == ("phone",)
        assert slot_c.revision == 0

        # 3. warm_pool_device(..., lease_owner="owner-1") on legacy leased row MUST also refuse!
        res_warm = warm_pool_device(
            paths_leased,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_owner="owner-1",
            driver=drv,
        )
        assert res_warm.ok is False
        assert res_warm.transition == "identity_unresolved"
        assert not any(c[0] == "boot_device" for c in drv.calls)

        # 4. Inverse control: verified UUID-bound active lease (bound to uuid_a) renews cleanly!
        paths_bound = _seed_lease(
            tmp_path / "simbox-bound-a", state="leased", aliases=("phone", uuid_a)
        )
        res_bound = acquire_warm_slot(
            paths_bound,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-1",
            reentrant=True,
            ttl_seconds=900,
            driver=drv,
        )
        assert res_bound.ok is True
        assert res_bound.transition == "renewed"
        assert res_bound.slot is not None
        assert res_bound.slot.lease_id == "wpl-leg01"
        assert res_bound.slot.lease_expires_at != orig_exp

    def test_android_post_boot_cold_inventory_refuses_lease_even_for_resolved_slot(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R16 #8: post-boot cold inventory refuses lease even for resolved slot."""

        def _seed_resolved_cold(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        state="cold",
                        aliases=("pixel9",),
                        identity_unresolved=False,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        class _PostBootProbeAndroidDriver(_FakeDriver):
            def __init__(self, post_entries: list[dict[str, Any]]) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._post_entries = post_entries
                self._booted = False

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if not self._booted:
                    return [{"name": "pixel9", "state": "Stopped"}]
                return [dict(e) for e in self._post_entries]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                self._booted = True
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail="Booted without serial",
                )

        # Subcase A: Follow-up inventory confirms emulator exited (cold) -> refuses lease!
        paths_cold = _seed_resolved_cold(tmp_path / "simbox-post-cold")
        res_cold = acquire_warm_slot(
            paths_cold,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-a",
            auto_warm=True,
            driver=_PostBootProbeAndroidDriver([{"name": "pixel9", "state": "Stopped"}]),
        )
        assert res_cold.ok is False
        assert res_cold.transition == "not_warm"
        assert res_cold.state == "cold"
        slot_cold = get_warm_pool_status(paths_cold).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_cold is not None
        assert slot_cold.state == "cold"
        assert slot_cold.pending_op is None
        assert slot_cold.lease_owner is None
        assert slot_cold.lease_id is None

        # Subcase B: Follow-up inventory confirms multiple running instances -> refuses!
        paths_ambig = _seed_resolved_cold(tmp_path / "simbox-post-ambig")
        res_ambig = acquire_warm_slot(
            paths_ambig,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-b",
            auto_warm=True,
            driver=_PostBootProbeAndroidDriver(
                [
                    {"name": "pixel9", "state": "Running", "serial": "emulator-5554"},
                    {"name": "pixel9", "state": "Running", "serial": "emulator-5556"},
                ]
            ),
        )
        assert res_ambig.ok is False
        assert res_ambig.transition == "identity_unresolved"
        slot_ambig = get_warm_pool_status(paths_ambig).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_ambig is not None
        assert slot_ambig.lease_owner is None
        assert slot_ambig.identity_unresolved is True

        # Inverse control C: Follow-up inventory confirms 1 running serial -> grants lease!
        paths_ok = _seed_resolved_cold(tmp_path / "simbox-post-ok")
        res_ok = acquire_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-c",
            auto_warm=True,
            driver=_PostBootProbeAndroidDriver(
                [{"name": "pixel9", "state": "Running", "serial": "emulator-5554"}]
            ),
        )
        assert res_ok.ok is True
        assert res_ok.state == "leased"

        # Inverse control D: Driver without list_devices (unverified, NOT negative) still grants
        # on an already-resolved slot!
        class _NoListBootAndroidDriver:
            backend = BackendKind.ANDROID
            provenance = HardwareProvenance.ANDROID_HOST

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                del preset, dry_run
                return DriverActionResult(
                    ok=True,
                    backend=self.backend,
                    node_id="local-android",
                    action="boot-device",
                    device=device_name,
                    detail="Booted",
                )

        paths_unver = _seed_resolved_cold(tmp_path / "simbox-post-unverified")
        res_unver = acquire_warm_slot(
            paths_unver,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-d",
            auto_warm=True,
            driver=_NoListBootAndroidDriver(),
        )
        assert res_unver.ok is True
        assert res_unver.state == "leased"

    @pytest.mark.parametrize("renamed", [False, True])
    def test_release_cool_after_retry_binds_to_exact_released_uuid_row(
        self, tmp_path: Path, renamed: bool
    ) -> None:
        """CodeRabbit R16 #9: release(cool_after=True) retry targets exact released UUID row."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        paths = SimboxPaths(home=tmp_path / "simbox")
        now_iso = utc_now_iso()
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        # Separate cold 'phone' row AND actively leased UUID row (both sharing 'phone'!).
        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="cold",
                    aliases=("phone",),
                    updated_at=now_iso,
                ),
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_a),
                    device_name=uuid_a,
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-uuid01",
                    lease_expires_at=future_exp,
                    aliases=(uuid_a, "phone"),
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        # 1. Release by display name 'phone' + lease_id with empty registry -> releases UUID row,
        # records cooling_pending=True and last_released_lease_id='wpl-uuid01', and fails cooling.
        rel_fail = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-uuid01",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            registry=DriverRegistry(),
        )
        assert rel_fail.ok is False
        assert rel_fail.transition == "unsupported"
        row_uuid = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert row_uuid is not None
        assert row_uuid.lease_id is None
        assert row_uuid.cooling_pending is True
        assert row_uuid.last_released_lease_id == "wpl-uuid01"
        assert WarmPoolSlot.from_dict(row_uuid.to_dict()) == row_uuid

        # 2. Retry with SAME credentials ('phone' + 'wpl-uuid01') and a working driver -> MUST
        # bind to the UUID row (NOT the cold 'phone' row!) and dispatch stop_device(uuid_a)!
        drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_a: {"name": "phone", "udid": uuid_a, "state": "Booted"}},
        )
        if renamed:
            # Another simulator took the name while cooling was pending.
            uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
            drv.devices[uuid_a]["name"] = "renamed"
            drv.devices[uuid_b] = {"name": "phone", "udid": uuid_b, "state": "Booted"}
            reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: drv})
            original = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, uuid_a)
            assert original is not None and "phone" not in original.all_aliases()
            drv.calls.clear()
            for name, lease in (("phone", "wrong-lease"), ("unrelated", "wpl-uuid01")):
                release_warm_slot(
                    paths,
                    device_name=name,
                    backend=BackendKind.MAC_NATIVE,
                    lease_id=lease,
                    cool_after=True,
                    allow_stop=True,
                    driver=drv,
                )
            assert not any(call[0] == "stop_device" for call in drv.calls)
        rel_retry = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-uuid01",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv,
        )
        assert rel_retry.ok is True
        assert rel_retry.transition == "stopped"
        assert [c[1] for c in drv.calls if c[0] == "stop_device"] == [(uuid_a,)]
        row_uuid_cooled = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert row_uuid_cooled is not None
        assert row_uuid_cooled.state == "cold"
        assert row_uuid_cooled.cooling_pending is False
        assert row_uuid_cooled.last_released_lease_id == "wpl-uuid01"

        # 3. Third retry after cooldown completed -> returns idempotent noop without stopping!
        drv.calls.clear()
        rel_noop = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-uuid01",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv,
        )
        assert rel_noop.ok is True
        assert rel_noop.transition == "noop"
        assert not any(c[0] == "stop_device" for c in drv.calls)

        # 4. Brand-new lease on uuid_a clears last_released_lease_id; stale retry hits mismatch!
        acq_new = acquire_warm_slot(
            paths,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="owner-b",
            driver=drv,
        )
        assert acq_new.ok is True
        assert acq_new.slot is not None
        assert acq_new.slot.last_released_lease_id is None
        stale = release_warm_slot(
            paths,
            device_name=uuid_a if renamed else "phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-uuid01",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv,
        )
        assert stale.ok is False
        assert stale.transition == "lease_mismatch"

    def test_reconcile_preserves_readiness_on_active_uuid_less_simulator_lease(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R16 #10: reconcile preserves readiness on active UUID-less simulator lease."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        # 1. Active legacy UUID-less lease on 'phone'; A is running as 'phone-new', while stopped
        # simulator B now holds 'phone' (Shutdown)!
        paths_leg = SimboxPaths(home=tmp_path / "simbox-leg-readiness")
        snap_leg = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-1",
                    lease_id="wpl-leg-readiness",
                    lease_expires_at=future_exp,
                    aliases=("phone",),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf_l = warm_pool_state_path(paths_leg)
        sf_l.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_l.write_text(json.dumps(snap_leg.to_dict()), encoding="utf-8")
        os.chmod(sf_l, 0o600)

        drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "phone-new", "udid": uuid_a, "state": "Booted"},
                uuid_b: {"name": "phone", "udid": uuid_b, "state": "Shutdown"},
            },
        )
        rec_leg = reconcile_warm_pool(paths_leg, drivers={BackendKind.MAC_NATIVE: drv})
        slot_leg = rec_leg.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_leg is not None
        assert slot_leg.state == "leased"
        assert slot_leg.aliases == ("phone",)
        assert slot_leg.lease_id == "wpl-leg-readiness"
        assert slot_leg.lease_owner == "owner-1"
        assert any("canonical uuid" in w.lower() for w in rec_leg.warnings)

        # 2. Inverse control: UUID-bound active lease (uuid_a) updates readiness to 'cold' when A
        # itself actually shuts down!
        paths_bound = SimboxPaths(home=tmp_path / "simbox-bound-readiness")
        snap_bound = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-1",
                    lease_id="wpl-bound-readiness",
                    lease_expires_at=future_exp,
                    aliases=("phone", uuid_a),
                    updated_at=utc_now_iso(),
                ),
            ),
            updated_at=utc_now_iso(),
        )
        sf_b = warm_pool_state_path(paths_bound)
        sf_b.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_b.write_text(json.dumps(snap_bound.to_dict()), encoding="utf-8")
        os.chmod(sf_b, 0o600)

        drv.devices[uuid_a]["state"] = "Shutdown"
        rec_bound = reconcile_warm_pool(paths_bound, drivers={BackendKind.MAC_NATIVE: drv})
        slot_bound = rec_bound.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_bound is not None
        assert slot_bound.state == "cold"
        assert slot_bound.lease_id == "wpl-bound-readiness"


class TestWarmPoolRound17Regressions:
    """Direct regression tests for all 5 CodeRabbit Round 17 findings."""

    def test_reused_display_name_shutdown_does_not_complete_uuid_less_cooldown(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R17 #4: reused display name in Shutdown never completes UUID-less cool."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"

        # 1. UUID-less 'phone' row has cooling_pending=True; original sim A renamed & still Booted,
        # while different sim B took 'phone' and reports Shutdown!
        paths_unanchored = SimboxPaths(home=tmp_path / "simbox-reused-shutdown")
        now_iso = utc_now_iso()
        snap = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="cooling",
                    pending_op="cooling",
                    pending_op_id="wpop-abandoned-r17",
                    pending_op_pid=None,
                    pending_op_host=None,
                    aliases=("phone",),
                    cooling_pending=True,
                    last_released_lease_id="wpl-orig01",
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf = warm_pool_state_path(paths_unanchored)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        drv_reused = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "phone-renamed", "udid": uuid_a, "state": "Booted"},
                uuid_b: {"name": "phone", "udid": uuid_b, "state": "Shutdown"},
            },
        )
        # Reconcile TWICE: first reconcile MUST NOT bind uuid_b onto the UUID-less row, so even
        # a second reconcile cannot falsely clear cooling_pending or last_error!
        for _ in range(2):
            rec = reconcile_warm_pool(
                paths_unanchored, drivers={BackendKind.MAC_NATIVE: drv_reused}
            )
            slot = rec.get_slot(BackendKind.MAC_NATIVE, "phone")
            assert slot is not None
            assert slot.cooling_pending is True
            assert slot.aliases == ("phone",)
            assert slot.identity_unresolved is True
            assert slot.last_error is not None
            assert "interrupted cooling" in slot.last_error.lower()

        # Release retry refuses cooling (identity_unresolved, NOT false ok=True noop!).
        retry_no_drv = release_warm_slot(
            paths_unanchored,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-orig01",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            registry=DriverRegistry(),
        )
        assert retry_no_drv.ok is False
        assert retry_no_drv.transition == "identity_unresolved"

        # 2. Inverse control: UUID-bound 'phone' row whose recorded uuid_a IS confirmed Shutdown
        # (even if renamed!) clears cooling_pending and interrupted-cooling error cleanly!
        paths_bound = SimboxPaths(home=tmp_path / "simbox-bound-shutdown")
        snap_bound = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="cooling",
                    pending_op="cooling",
                    pending_op_id="wpop-abandoned-bound",
                    pending_op_pid=None,
                    pending_op_host=None,
                    aliases=("phone", uuid_a),
                    cooling_pending=True,
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_b = warm_pool_state_path(paths_bound)
        sf_b.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_b.write_text(json.dumps(snap_bound.to_dict()), encoding="utf-8")
        os.chmod(sf_b, 0o600)

        drv_bound = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "phone-renamed", "udid": uuid_a, "state": "Shutdown"},
                uuid_b: {"name": "phone", "udid": uuid_b, "state": "Booted"},
            },
        )
        rec_bound = reconcile_warm_pool(paths_bound, drivers={BackendKind.MAC_NATIVE: drv_bound})
        slot_bound = rec_bound.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_bound is not None
        assert slot_bound.state == "cold"
        assert slot_bound.cooling_pending is False
        assert slot_bound.last_error is None

    def test_ownerless_android_warm_fails_when_post_boot_inventory_confirms_stopped_or_ambiguous(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R17 #5: ownerless warm_pool_device fails on confirmed post-boot cold."""

        class _PostBootOwnerlessAndroidDriver(_FakeDriver):
            def __init__(self, post_entries: list[dict[str, Any]]) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._post_entries = post_entries
                self._booted = False

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if not self._booted:
                    return [{"name": "pixel9", "state": "Stopped"}]
                return [dict(e) for e in self._post_entries]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                self._booted = True
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail="Booted without serial",
                )

        # Subcase A: Ownerless warm_pool_device -> follow-up reports Stopped -> ok=False, not_warm!
        paths_cold = SimboxPaths(home=tmp_path / "simbox-ownerless-cold")
        res_cold = warm_pool_device(
            paths_cold,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_PostBootOwnerlessAndroidDriver([{"name": "pixel9", "state": "Stopped"}]),
        )
        assert res_cold.ok is False
        assert res_cold.transition == "not_warm"
        assert res_cold.state == "cold"
        slot_cold = get_warm_pool_status(paths_cold).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_cold is not None
        assert slot_cold.state == "cold"
        assert slot_cold.pending_op is None
        assert slot_cold.last_error is not None

        # Subcase B: Ownerless warm_pool_device -> follow-up reports multiple instances -> fails!
        paths_ambig = SimboxPaths(home=tmp_path / "simbox-ownerless-ambig")
        res_ambig = warm_pool_device(
            paths_ambig,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_PostBootOwnerlessAndroidDriver(
                [
                    {"name": "pixel9", "state": "Running", "serial": "emulator-5554"},
                    {"name": "pixel9", "state": "Running", "serial": "emulator-5556"},
                ]
            ),
        )
        assert res_ambig.ok is False
        assert res_ambig.transition == "identity_unresolved"
        assert res_ambig.state == "cold"
        slot_ambig = get_warm_pool_status(paths_ambig).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_ambig is not None
        assert slot_ambig.identity_unresolved is True
        assert slot_ambig.last_error is not None

        # Subcase C (inverse control): Follow-up confirms 1 running serial -> ok=True, booted!
        paths_ok = SimboxPaths(home=tmp_path / "simbox-ownerless-ok")
        res_ok = warm_pool_device(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_PostBootOwnerlessAndroidDriver(
                [{"name": "pixel9", "state": "Running", "serial": "emulator-5554"}]
            ),
        )
        assert res_ok.ok is True
        assert res_ok.transition == "booted"
        assert res_ok.state == "warm"
        slot_ok = get_warm_pool_status(paths_ok).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_ok is not None
        assert slot_ok.state == "warm"
        assert slot_ok.last_error is None

    def test_release_retry_commits_cooldown_on_released_uuid_row_sorting_after_alpha(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R17 #6: release retry cools/commits on exact UUID row past 'alpha'."""
        uuid_f = "f1111111-aaaa-4bbb-8ccc-111111111111"
        paths = SimboxPaths(home=tmp_path / "simbox-alpha-uuid")
        now_iso = utc_now_iso()
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        # Separate unleased 'alpha' row (sorts alphabetically BEFORE 'f1111111-...'!) and actively
        # leased UUID row sharing alias 'alpha'.
        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "alpha"),
                    device_name="alpha",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=("alpha",),
                    updated_at=now_iso,
                ),
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_f),
                    device_name=uuid_f,
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-f001",
                    lease_expires_at=future_exp,
                    aliases=("alpha", uuid_f),
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        # 1. Initial release(cool_after=True) with empty registry releases UUID row and leaves
        # cooling_pending=True on uuid_f.
        rel_fail = release_warm_slot(
            paths,
            device_name="alpha",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-f001",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            registry=DriverRegistry(),
        )
        assert rel_fail.ok is False
        assert rel_fail.transition == "unsupported"
        row_f = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, uuid_f)
        assert row_f is not None
        assert row_f.cooling_pending is True
        assert row_f.last_released_lease_id == "wpl-f001"

        # 2. Retry with real driver: stops uuid_f AND commits cooling_pending=False on uuid_f
        # (NOT on the alphabetically earlier 'alpha' row!).
        drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_f: {"name": "alpha", "udid": uuid_f, "state": "Booted"}},
        )
        rel_retry = release_warm_slot(
            paths,
            device_name="alpha",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-f001",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv,
        )
        assert rel_retry.ok is True
        assert rel_retry.slot_id == canonical_slot_id(BackendKind.MAC_NATIVE, uuid_f)
        assert rel_retry.transition == "stopped"
        assert any(c[0] == "stop_device" and c[1] == (uuid_f,) for c in drv.calls)
        snap_after = get_warm_pool_status(paths)
        row_f_after = snap_after.get_slot(BackendKind.MAC_NATIVE, uuid_f)
        row_alpha_after = snap_after.get_slot(BackendKind.MAC_NATIVE, "alpha")
        assert row_f_after is not None
        assert row_f_after.state == "cold"
        assert row_f_after.cooling_pending is False
        assert row_alpha_after is not None
        assert row_alpha_after.state == "warm"

        # 3. Subsequent retry returns idempotent noop with ZERO stop_device calls!
        drv.calls.clear()
        rel_noop = release_warm_slot(
            paths,
            device_name="alpha",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-f001",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv,
        )
        assert rel_noop.ok is True
        assert rel_noop.transition == "noop"
        assert not any(c[0] == "stop_device" for c in drv.calls)

        # 4. Inverse control: if the sibling 'alpha' row holds an active lease during retry,
        # alias conflict checking STILL blocks cooling uuid_f!
        paths_conflict = SimboxPaths(home=tmp_path / "simbox-alpha-leased")
        seeded_conflict = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "alpha"),
                    device_name="alpha",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="other-owner",
                    lease_id="wpl-other",
                    lease_expires_at=future_exp,
                    aliases=("alpha",),
                    updated_at=now_iso,
                ),
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_f),
                    device_name=uuid_f,
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=("alpha", uuid_f),
                    cooling_pending=True,
                    last_released_lease_id="wpl-f001",
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_c = warm_pool_state_path(paths_conflict)
        sf_c.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_c.write_text(json.dumps(seeded_conflict.to_dict()), encoding="utf-8")
        os.chmod(sf_c, 0o600)

        drv_conflict = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_f: {"name": "alpha", "udid": uuid_f, "state": "Booted"}},
        )
        rel_blocked = release_warm_slot(
            paths_conflict,
            device_name="alpha",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-f001",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv_conflict,
        )
        assert rel_blocked.ok is False
        assert rel_blocked.transition == "refused_leased"
        assert not any(c[0] == "stop_device" for c in drv_conflict.calls)

    def test_reconcile_clears_interrupted_cooling_error_when_later_probe_confirms_shutdown(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R17 #10: later reconcile confirming shutdown clears cooling error."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        now_iso = utc_now_iso()

        # Case A: cooling_pending=True + abandoned pending_op="cooling":
        # Reconcile #1 sees Booted (clears pending_op, writes error, keeps cooling_pending=True);
        # Reconcile #2 sees Shutdown -> clears BOTH cooling_pending=False AND last_error=None!
        paths_a = SimboxPaths(home=tmp_path / "simbox-r17-err-pending")
        snap_a = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="cooling",
                    pending_op="cooling",
                    pending_op_id="wpop-abandoned-a",
                    pending_op_pid=None,
                    pending_op_host=None,
                    aliases=("phone", uuid_a),
                    cooling_pending=True,
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_a = warm_pool_state_path(paths_a)
        sf_a.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_a.write_text(json.dumps(snap_a.to_dict()), encoding="utf-8")
        os.chmod(sf_a, 0o600)

        drv_a = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_a: {"name": "phone", "udid": uuid_a, "state": "Booted"}},
        )
        rec1 = reconcile_warm_pool(paths_a, drivers={BackendKind.MAC_NATIVE: drv_a})
        s1 = rec1.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert s1 is not None
        assert s1.state == "warm"
        assert s1.pending_op is None
        assert s1.cooling_pending is True
        assert s1.last_error is not None
        assert "interrupted cooling" in s1.last_error.lower()

        drv_a.devices[uuid_a]["state"] = "Shutdown"
        rec2 = reconcile_warm_pool(paths_a, drivers={BackendKind.MAC_NATIVE: drv_a})
        s2 = rec2.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert s2 is not None
        assert s2.state == "cold"
        assert s2.cooling_pending is False
        assert s2.last_error is None

        # Case B: Direct abandoned cooling (cooling_pending=False) still clears its interrupted
        # cooling error once a later probe confirms Shutdown!
        paths_b = SimboxPaths(home=tmp_path / "simbox-r17-err-direct")
        snap_b = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="cooling",
                    pending_op="cooling",
                    pending_op_id="wpop-abandoned-b",
                    pending_op_pid=None,
                    pending_op_host=None,
                    aliases=("phone", uuid_a),
                    cooling_pending=False,
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_b = warm_pool_state_path(paths_b)
        sf_b.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_b.write_text(json.dumps(snap_b.to_dict()), encoding="utf-8")
        os.chmod(sf_b, 0o600)

        drv_b = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_a: {"name": "phone", "udid": uuid_a, "state": "Booted"}},
        )
        rec_b1 = reconcile_warm_pool(paths_b, drivers={BackendKind.MAC_NATIVE: drv_b})
        sb1 = rec_b1.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert sb1 is not None and sb1.last_error is not None
        drv_b.devices[uuid_a]["state"] = "Shutdown"
        rec_b2 = reconcile_warm_pool(paths_b, drivers={BackendKind.MAC_NATIVE: drv_b})
        sb2 = rec_b2.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert sb2 is not None
        assert sb2.state == "cold"
        assert sb2.last_error is None

        # Case C (inverse control): Unrelated non-cooling error on a cold slot is NOT wiped!
        paths_c = SimboxPaths(home=tmp_path / "simbox-r17-unrelated-err")
        snap_c = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="cold",
                    aliases=("phone", uuid_a),
                    cooling_pending=False,
                    last_error="Boot timed out waiting for simulator",
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_c = warm_pool_state_path(paths_c)
        sf_c.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_c.write_text(json.dumps(snap_c.to_dict()), encoding="utf-8")
        os.chmod(sf_c, 0o600)

        rec_c = reconcile_warm_pool(paths_c, drivers={BackendKind.MAC_NATIVE: drv_b})
        sc = rec_c.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert sc is not None
        assert sc.last_error == "Boot timed out waiting for simulator"


class TestWarmPoolRound18Regressions:
    """Direct regression tests for all 3 CodeRabbit Round 18 inline findings."""

    def test_confirmed_not_running_android_warm_persists_cold_with_active_lease_intact(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R18 #4: confirmed-stopped Android warm saves cold while keeping lease."""
        orig_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        def _seed_leased_android(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        state="leased",
                        lease_owner="holder",
                        lease_id="wpl-hold01",
                        lease_expires_at=orig_exp,
                        aliases=("pixel9",),
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        class _PostBootLeaseAndroidDriver(_FakeDriver):
            def __init__(self, post_entries: list[dict[str, Any]]) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._post_entries = post_entries
                self._booted = False

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if not self._booted:
                    return [{"name": "pixel9", "state": "Stopped"}]
                return [dict(e) for e in self._post_entries]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                self._booted = True
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail="Booted without serial",
                )

        # 1. Ownerless warm while active lease exists; follow-up inventory confirms Stopped ->
        # saves state="cold" AND retains active lease credentials intact!
        paths_cold = _seed_leased_android(tmp_path / "simbox-r18-cold-lease")
        warm_res = warm_pool_device(
            paths_cold,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_PostBootLeaseAndroidDriver([{"name": "pixel9", "state": "Stopped"}]),
        )
        assert warm_res.ok is False
        assert warm_res.transition == "not_warm"
        assert warm_res.state == "cold"
        slot_after_warm = get_warm_pool_status(paths_cold).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_after_warm is not None
        assert slot_after_warm.state == "cold"
        assert slot_after_warm.lease_owner == "holder"
        assert slot_after_warm.lease_id == "wpl-hold01"
        assert slot_after_warm.lease_expires_at == orig_exp
        assert slot_after_warm.pending_op is None

        # 2. Holder releases without cooling -> MUST keep state="cold" (NOT "warm")!
        rel = release_warm_slot(
            paths_cold,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            lease_id="wpl-hold01",
            owner="holder",
            cool_after=False,
        )
        assert rel.ok is True
        assert rel.state == "cold"
        slot_after_rel = get_warm_pool_status(paths_cold).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_after_rel is not None
        assert slot_after_rel.state == "cold"
        assert slot_after_rel.lease_owner is None
        assert slot_after_rel.lease_id is None

        # 3. Cached auto_warm=False acquire MUST refuse with not_warm!
        acq_cached = acquire_warm_slot(
            paths_cold,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="next-caller",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq_cached.ok is False
        assert acq_cached.transition == "not_warm"

        # 4. Inverse control: when follow-up inventory confirms 1 running serial -> keeps
        # state="leased", release transitions to "warm", and cached auto_warm=False succeeds!
        paths_ok = _seed_leased_android(tmp_path / "simbox-r18-running-lease")
        warm_ok = warm_pool_device(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_PostBootLeaseAndroidDriver(
                [{"name": "pixel9", "state": "Running", "serial": "emulator-5554"}]
            ),
        )
        assert warm_ok.ok is True
        assert warm_ok.state == "leased"
        rel_ok = release_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            lease_id="wpl-hold01",
            owner="holder",
            cool_after=False,
        )
        assert rel_ok.ok is True
        assert rel_ok.state == "warm"
        acq_ok = acquire_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="next-caller",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq_ok.ok is True
        assert acq_ok.state == "leased"

    def test_release_cool_after_refuses_uuid_less_sim_and_stops_renamed_uuid_bound_sim(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R18 #5: release-driven cool refuses UUID-less sim and pins UUID-bound."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        now_iso = utc_now_iso()
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        # Subcase A: Legacy UUID-less 'phone' lease released with cool_after=True; then A is
        # renamed and running sim B takes 'phone' -> retry MUST refuse without stopping B!
        paths_leg = SimboxPaths(home=tmp_path / "simbox-r18-uuidless-rel")
        snap_leg = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-leg-r18",
                    lease_expires_at=future_exp,
                    aliases=("phone",),
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_l = warm_pool_state_path(paths_leg)
        sf_l.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_l.write_text(json.dumps(snap_leg.to_dict()), encoding="utf-8")
        os.chmod(sf_l, 0o600)

        rel1 = release_warm_slot(
            paths_leg,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-leg-r18",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            registry=DriverRegistry(),
        )
        assert rel1.ok is False
        assert rel1.transition == "identity_unresolved"
        assert rel1.data["released"] is True
        assert rel1.data["dispatched"] is False
        row_leg1 = get_warm_pool_status(paths_leg).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert row_leg1 is not None
        assert row_leg1.cooling_pending is True
        assert row_leg1.last_released_lease_id == "wpl-leg-r18"

        # A is renamed; running simulator B takes 'phone'.
        drv_swap = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "phone-renamed", "udid": uuid_a, "state": "Booted"},
                uuid_b: {"name": "phone", "udid": uuid_b, "state": "Booted"},
            },
        )
        rel_retry = release_warm_slot(
            paths_leg,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-leg-r18",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv_swap,
        )
        assert rel_retry.ok is False
        assert rel_retry.transition == "identity_unresolved"
        assert rel_retry.data["dispatched"] is False
        assert not any(c[0] == "stop_device" for c in drv_swap.calls)
        row_leg2 = get_warm_pool_status(paths_leg).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert row_leg2 is not None
        assert row_leg2.cooling_pending is True
        assert row_leg2.last_released_lease_id == "wpl-leg-r18"

        # Subcase B (inverse control): UUID-bound 'phone' row (aliases=("phone", uuid_a)) retried
        # AFTER A is renamed and B takes 'phone' -> stops A (uuid_a) ONLY and clears marker!
        paths_bnd = SimboxPaths(home=tmp_path / "simbox-r18-bound-rel")
        snap_bnd = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-bnd-r18",
                    lease_expires_at=future_exp,
                    aliases=("phone", uuid_a),
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_b = warm_pool_state_path(paths_bnd)
        sf_b.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_b.write_text(json.dumps(snap_bnd.to_dict()), encoding="utf-8")
        os.chmod(sf_b, 0o600)

        rel_b1 = release_warm_slot(
            paths_bnd,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-bnd-r18",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            registry=DriverRegistry(),
        )
        assert rel_b1.ok is False
        assert rel_b1.transition == "unsupported"

        drv_swap.calls.clear()
        rel_b2 = release_warm_slot(
            paths_bnd,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-bnd-r18",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv_swap,
        )
        assert rel_b2.ok is True
        assert rel_b2.transition == "stopped"
        stop_targets = [c[1][0] for c in drv_swap.calls if c[0] == "stop_device"]
        assert stop_targets == [uuid_a]
        row_bnd = get_warm_pool_status(paths_bnd).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert row_bnd is not None
        assert row_bnd.state == "cold"
        assert row_bnd.cooling_pending is False

        # Third retry is an idempotent noop with zero stop_device calls.
        drv_swap.calls.clear()
        rel_b3 = release_warm_slot(
            paths_bnd,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-bnd-r18",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv_swap,
        )
        assert rel_b3.ok is True
        assert rel_b3.transition == "noop"
        assert not any(c[0] == "stop_device" for c in drv_swap.calls)

    def test_reconcile_keeps_direct_interrupted_cooldown_unanchored_across_three_passes(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R18 #6: direct interrupted cool (cooling_pending=False) stays unanchored."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        now_iso = utc_now_iso()

        # 1. Direct interrupted cooldown (cooling_pending=False) on UUID-less 'phone' row.
        paths_direct = SimboxPaths(home=tmp_path / "simbox-r18-direct-3pass")
        snap_direct = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="cooling",
                    pending_op="cooling",
                    pending_op_id="wpop-direct-r18",
                    pending_op_pid=None,
                    pending_op_host=None,
                    aliases=("phone",),
                    cooling_pending=False,
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_d = warm_pool_state_path(paths_direct)
        sf_d.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_d.write_text(json.dumps(snap_direct.to_dict()), encoding="utf-8")
        os.chmod(sf_d, 0o600)

        drv_reused = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "phone-renamed", "udid": uuid_a, "state": "Booted"},
                uuid_b: {"name": "phone", "udid": uuid_b, "state": "Shutdown"},
            },
        )
        # Run 3 reconciliation passes with B in Shutdown + 4th pass with B Booted:
        # row MUST stay unanchored (never binding uuid_b) and retain interrupted-cooling error!
        for pass_num in range(1, 5):
            if pass_num == 4:
                drv_reused.devices[uuid_b]["state"] = "Booted"
            rec = reconcile_warm_pool(paths_direct, drivers={BackendKind.MAC_NATIVE: drv_reused})
            slot = rec.get_slot(BackendKind.MAC_NATIVE, "phone")
            assert slot is not None
            assert slot.pending_op is None
            assert slot.state == "cold"
            assert slot.aliases == ("phone",)
            assert slot.identity_unresolved is True
            assert slot.last_error is not None
            assert "interrupted cooling" in slot.last_error.lower()

        # 2. Inverse control: UUID-bound direct interrupted cooldown (cooling_pending=False)
        # clears its error once uuid_a is confirmed Shutdown on a later pass!
        paths_bound = SimboxPaths(home=tmp_path / "simbox-r18-direct-bound")
        snap_bound = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="cooling",
                    pending_op="cooling",
                    pending_op_id="wpop-direct-bound",
                    pending_op_pid=None,
                    pending_op_host=None,
                    aliases=("phone", uuid_a),
                    cooling_pending=False,
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_b = warm_pool_state_path(paths_bound)
        sf_b.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_b.write_text(json.dumps(snap_bound.to_dict()), encoding="utf-8")
        os.chmod(sf_b, 0o600)

        drv_bound = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_a: {"name": "phone-renamed", "udid": uuid_a, "state": "Booted"}},
        )
        rec_b1 = reconcile_warm_pool(paths_bound, drivers={BackendKind.MAC_NATIVE: drv_bound})
        sb1 = rec_b1.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert sb1 is not None and sb1.last_error is not None
        drv_bound.devices[uuid_a]["state"] = "Shutdown"
        rec_b2 = reconcile_warm_pool(paths_bound, drivers={BackendKind.MAC_NATIVE: drv_bound})
        sb2 = rec_b2.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert sb2 is not None
        assert sb2.state == "cold"
        assert sb2.last_error is None


class TestWarmPoolRound19Regressions:
    """Direct regression tests for all 3 CodeRabbit Round 19 review-body findings."""

    def test_android_single_row_ambiguous_inventory_blocks_cached_grant_and_preserves_serials(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R19 #1: single-row Android ambiguity blocks cache and guards all serials."""
        orig_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        def _seed_leased_android(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        state="leased",
                        lease_owner="holder",
                        lease_id="wpl-r19-and",
                        lease_expires_at=orig_exp,
                        aliases=("pixel9",),
                        identity_unresolved=False,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        class _TransientThenSingleRowAndroidDriver(_FakeDriver):
            def __init__(self, post_rows: list[dict[str, Any]], *, fail_first: bool = True) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._post_rows = post_rows
                self._fail_first = fail_first
                self._list_calls = 0

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                self._list_calls += 1
                if self._fail_first and self._list_calls == 1:
                    raise FabricError("transient adb failure")
                return [dict(row) for row in self._post_rows]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail="Booted",
                )

        # 1. Exact built-in AndroidDriver single-row ambiguity shape:
        # {"name": "pixel9", "state": "offline", "ambiguous": True, "serials": [5554, 5556]}
        ambiguous_row = {
            "name": "pixel9",
            "state": "offline",
            "ambiguous": True,
            "serials": ["emulator-5554", "emulator-5556"],
        }
        paths_ambig = _seed_leased_android(tmp_path / "simbox-r19-single-row-ambig")
        warm_res = warm_pool_device(
            paths_ambig,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_TransientThenSingleRowAndroidDriver([ambiguous_row]),
        )
        assert warm_res.ok is False
        assert warm_res.transition == "identity_unresolved"
        assert warm_res.state == "cold"
        slot_mid = get_warm_pool_status(paths_ambig).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_mid is not None
        assert slot_mid.state == "cold"
        assert slot_mid.identity_unresolved is True
        assert slot_mid.lease_owner == "holder"
        assert slot_mid.lease_id == "wpl-r19-and"
        assert slot_mid.lease_expires_at == orig_exp

        # Release keeps state="cold" + identity_unresolved=True; auto_warm=False acquire fails!
        rel = release_warm_slot(
            paths_ambig,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            lease_id="wpl-r19-and",
            owner="holder",
            cool_after=False,
        )
        assert rel.ok is True
        assert rel.state == "cold"
        acq_cached = acquire_warm_slot(
            paths_ambig,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="other-caller",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq_cached.ok is False
        assert acq_cached.transition in {"identity_unresolved", "not_warm"}

        # 2. All serials from the single ambiguous row remain guarded in simlock checks!
        acquire_simlock_lease(
            paths_ambig,
            "emulator-5556",
            owner="foreign-simlock",
            ttl_seconds=300,
            prefer_builtin=True,
        )
        drv_guard = _TransientThenSingleRowAndroidDriver([ambiguous_row], fail_first=False)
        cool_refused = cool_pool_device(
            paths_ambig,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv_guard,
        )
        assert cool_refused.ok is False
        assert cool_refused.transition == "refused_simlock"
        assert not any(c[0] == "stop_device" for c in drv_guard.calls)

        # 3. Inverse control: single running serial -> ownerless warm succeeds, release saves
        # "warm", and auto_warm=False cached acquisition succeeds!
        single_row = {"name": "pixel9", "state": "running", "serial": "emulator-5554"}
        paths_ok = _seed_leased_android(tmp_path / "simbox-r19-single-row-ok")
        warm_ok = warm_pool_device(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_TransientThenSingleRowAndroidDriver([single_row]),
        )
        assert warm_ok.ok is True
        assert warm_ok.state == "leased"
        rel_ok = release_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            lease_id="wpl-r19-and",
            owner="holder",
            cool_after=False,
        )
        assert rel_ok.ok is True
        assert rel_ok.state == "warm"
        acq_ok = acquire_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="other-caller",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq_ok.ok is True
        assert acq_ok.state == "leased"

    def test_mac_native_release_cool_after_allows_keep_warm_noop_without_uuid_but_refuses_stop(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R19 #5: UUID-less mac-native release allows keep_warm, refuses stop."""
        now_iso = utc_now_iso()
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        def _seed_name_only_lease(home: Path, lease_id: str) -> SimboxPaths:
            p = SimboxPaths(home=home)
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                        device_name="phone",
                        backend=BackendKind.MAC_NATIVE,
                        state="leased",
                        lease_owner="owner-a",
                        lease_id=lease_id,
                        lease_expires_at=future_exp,
                        aliases=("phone",),
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        # Subcase A: cool_after=True with default allow_stop=False -> completes keep_warm no-op!
        paths_keep = _seed_name_only_lease(tmp_path / "simbox-r19-keep-warm", "wpl-keep01")
        drv_keep = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={"phone": {"name": "phone", "state": "Booted"}},
        )
        rel_keep = release_warm_slot(
            paths_keep,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-keep01",
            owner="owner-a",
            cool_after=True,
            allow_stop=False,
            driver=drv_keep,
        )
        assert rel_keep.ok is True
        assert rel_keep.transition == "noop"
        assert rel_keep.state == "warm"
        assert not any(c[0] == "stop_device" for c in drv_keep.calls)
        slot_keep = get_warm_pool_status(paths_keep).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_keep is not None
        assert slot_keep.state == "warm"
        assert slot_keep.cooling_pending is False
        assert slot_keep.lease_owner is None

        # Subcase B: cool_after=True with allow_stop=True -> refuses with identity_unresolved!
        paths_stop = _seed_name_only_lease(tmp_path / "simbox-r19-refuse-stop", "wpl-stop01")
        drv_stop = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={"phone": {"name": "phone", "state": "Booted"}},
        )
        rel_stop = release_warm_slot(
            paths_stop,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-stop01",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv_stop,
        )
        assert rel_stop.ok is False
        assert rel_stop.transition == "identity_unresolved"
        assert rel_stop.data["dispatched"] is False
        assert not any(c[0] == "stop_device" for c in drv_stop.calls)
        slot_stop = get_warm_pool_status(paths_stop).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert slot_stop is not None
        assert slot_stop.cooling_pending is True
        assert slot_stop.last_released_lease_id == "wpl-stop01"

    def test_reconcile_keeps_multi_uuid_row_cooldown_pending_on_partial_device_name_probe(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R19 #6: partial UUID probe never clears multi-UUID row's cooling_pending."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        now_iso = utc_now_iso()
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        # 1. Leased row keyed by uuid_a that ALSO stores uuid_b as alias.
        paths_multi = SimboxPaths(home=tmp_path / "simbox-r19-multi-uuid")
        snap_multi = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_a),
                    device_name=uuid_a,
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-multi-r19",
                    lease_expires_at=future_exp,
                    aliases=(uuid_a, uuid_b),
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_m = warm_pool_state_path(paths_multi)
        sf_m.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_m.write_text(json.dumps(snap_multi.to_dict()), encoding="utf-8")
        os.chmod(sf_m, 0o600)

        drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "sim-a", "udid": uuid_a, "state": "Shutdown"},
                uuid_b: {"name": "sim-b", "udid": uuid_b, "state": "Booted"},
            },
        )
        rel1 = release_warm_slot(
            paths_multi,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-multi-r19",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv,
        )
        assert rel1.ok is False
        assert rel1.transition == "identity_unresolved"
        assert not any(c[0] == "stop_device" for c in drv.calls)

        # 2. Reconcile while uuid_a is Shutdown and uuid_b is STILL Booted:
        # MUST keep cooling_pending=True, preserve BOTH UUIDs, and set identity_unresolved=True!
        rec = reconcile_warm_pool(paths_multi, drivers={BackendKind.MAC_NATIVE: drv})
        slot_after_rec = rec.get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert slot_after_rec is not None
        assert slot_after_rec.cooling_pending is True
        assert slot_after_rec.identity_unresolved is True
        assert set(slot_after_rec.all_aliases()) == {uuid_a, uuid_b}

        # 3. Retry with same lease ID MUST still fail (identity_unresolved), NOT return noop!
        rel_retry = release_warm_slot(
            paths_multi,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-multi-r19",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv,
        )
        assert rel_retry.ok is False
        assert rel_retry.transition == "identity_unresolved"
        assert not any(c[0] == "stop_device" for c in drv.calls)

        # 4. Inverse control: uniquely bound simulator row (ONLY uuid_a) clears cooling_pending
        # once uuid_a is confirmed Shutdown, and subsequent release retry returns noop!
        paths_single = SimboxPaths(home=tmp_path / "simbox-r19-single-uuid")
        snap_single = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_a),
                    device_name=uuid_a,
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=("sim-a", uuid_a),
                    cooling_pending=True,
                    last_released_lease_id="wpl-single-r19",
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_s = warm_pool_state_path(paths_single)
        sf_s.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_s.write_text(json.dumps(snap_single.to_dict()), encoding="utf-8")
        os.chmod(sf_s, 0o600)

        rec_s = reconcile_warm_pool(paths_single, drivers={BackendKind.MAC_NATIVE: drv})
        slot_s = rec_s.get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert slot_s is not None
        assert slot_s.state == "cold"
        assert slot_s.cooling_pending is False
        rel_noop = release_warm_slot(
            paths_single,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-single-r19",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv,
        )
        assert rel_noop.ok is True
        assert rel_noop.transition == "noop"
        assert not any(c[0] == "stop_device" for c in drv.calls)


class TestWarmPoolRound20Regressions:
    """Direct regression tests for all 4 CodeRabbit Round 20 review-body findings."""

    def test_android_admission_ambiguity_failed_boot_invalidates_cache_while_preserving_lease(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R20 #2 & #8: duplicate-boot refusal marks cold+unresolved, keeps lease."""
        orig_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        ambiguous_row = {
            "name": "pixel9",
            "state": "offline",
            "ambiguous": True,
            "serials": ["emulator-5554", "emulator-5556"],
        }
        single_row = {"name": "pixel9", "state": "running", "serial": "emulator-5554"}

        def _seed_leased_android(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        state="leased",
                        lease_owner="holder",
                        lease_id="wpl-r20-dup",
                        lease_expires_at=orig_exp,
                        aliases=("pixel9",),
                        identity_unresolved=False,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        class _DuplicateBootAndroidDriver(_FakeDriver):
            def __init__(
                self,
                *,
                boot_ok: bool,
                post_rows: list[dict[str, Any]],
            ) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._boot_ok = boot_ok
                self._post_rows = post_rows
                self._booted = False

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if not self._booted:
                    return [dict(ambiguous_row)]
                return [dict(r) for r in self._post_rows]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                self._booted = True
                return DriverActionResult(
                    ok=self._boot_ok,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail=(
                        "Booted"
                        if self._boot_ok
                        else "Refusing boot: multiple running instances of pixel9"
                    ),
                )

        # 1. Built-in duplicate-boot refusal: admission probe reports single-row duplicate entry,
        # boot_device returns ok=False -> saves state="cold" + identity_unresolved=True while
        # retaining active lease credentials!
        paths_refuse = _seed_leased_android(tmp_path / "simbox-r20-dup-refuse")
        warm_fail = warm_pool_device(
            paths_refuse,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_DuplicateBootAndroidDriver(boot_ok=False, post_rows=[ambiguous_row]),
        )
        assert warm_fail.ok is False
        assert warm_fail.state == "cold"
        slot_mid = get_warm_pool_status(paths_refuse).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_mid is not None
        assert slot_mid.state == "cold"
        assert slot_mid.identity_unresolved is True
        assert slot_mid.lease_owner == "holder"
        assert slot_mid.lease_id == "wpl-r20-dup"
        assert slot_mid.lease_expires_at == orig_exp

        # Release without cooling leaves row non-cacheable (cold + identity_unresolved=True).
        rel_fail = release_warm_slot(
            paths_refuse,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            lease_id="wpl-r20-dup",
            owner="holder",
            cool_after=False,
        )
        assert rel_fail.ok is True
        assert rel_fail.state == "cold"
        slot_rel = get_warm_pool_status(paths_refuse).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_rel is not None
        assert slot_rel.state == "cold"
        assert slot_rel.identity_unresolved is True

        # Cached auto_warm=False acquire with empty registry MUST refuse!
        acq_cached = acquire_warm_slot(
            paths_refuse,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="next-caller",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq_cached.ok is False
        assert acq_cached.transition in {"identity_unresolved", "not_warm"}

        # 2. Inverse control: admission saw duplicate row, boot succeeded, AND post-boot probe
        # confirmed ONE running serial -> clears ambiguity and keeps state="leased"!
        paths_resolved = _seed_leased_android(tmp_path / "simbox-r20-dup-resolved")
        warm_ok = warm_pool_device(
            paths_resolved,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_DuplicateBootAndroidDriver(boot_ok=True, post_rows=[single_row]),
        )
        assert warm_ok.ok is True
        assert warm_ok.state == "leased"
        slot_ok = get_warm_pool_status(paths_resolved).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_ok is not None
        assert slot_ok.state == "leased"
        assert slot_ok.identity_unresolved is False
        rel_ok = release_warm_slot(
            paths_resolved,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            lease_id="wpl-r20-dup",
            owner="holder",
            cool_after=False,
        )
        assert rel_ok.ok is True
        assert rel_ok.state == "warm"
        acq_ok = acquire_warm_slot(
            paths_resolved,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="next-caller",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq_ok.ok is True
        assert acq_ok.state == "leased"

    def test_direct_cool_does_not_clear_cooling_pending_on_multi_uuid_row(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R20 #3: direct cool of 1 UUID keeps cooling_pending on multi-UUID row."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        now_iso = utc_now_iso()
        future_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        # 1. Multi-UUID row keyed by uuid_a also storing uuid_b.
        paths_multi = SimboxPaths(home=tmp_path / "simbox-r20-direct-multi")
        snap_multi = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_a),
                    device_name=uuid_a,
                    backend=BackendKind.MAC_NATIVE,
                    state="leased",
                    lease_owner="owner-a",
                    lease_id="wpl-r20-multi",
                    lease_expires_at=future_exp,
                    aliases=(uuid_a, uuid_b),
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_m = warm_pool_state_path(paths_multi)
        sf_m.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_m.write_text(json.dumps(snap_multi.to_dict()), encoding="utf-8")
        os.chmod(sf_m, 0o600)

        drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "sim-a", "udid": uuid_a, "state": "Booted"},
                uuid_b: {"name": "sim-b", "udid": uuid_b, "state": "Booted"},
            },
        )
        rel1 = release_warm_slot(
            paths_multi,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-r20-multi",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv,
        )
        assert rel1.ok is False
        assert rel1.transition == "identity_unresolved"

        # 2. Direct cool_pool_device by uuid_a stops ONLY uuid_a while uuid_b stays Booted:
        # MUST keep cooling_pending=True, identity_unresolved=True, and BOTH UUIDs!
        direct_cool = cool_pool_device(
            paths_multi,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            allow_stop=True,
            driver=drv,
        )
        assert direct_cool.ok is True
        assert direct_cool.state == "cold"
        row_after = get_warm_pool_status(paths_multi).get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert row_after is not None
        assert row_after.cooling_pending is True
        assert row_after.identity_unresolved is True
        assert {uuid_a, uuid_b}.issubset(set(row_after.all_aliases()))
        stop_targets = [c[1][0] for c in drv.calls if c[0] == "stop_device"]
        assert stop_targets == [uuid_a]
        assert drv.devices[uuid_b]["state"] == "Booted"

        # 3. Retry with original release lease ID STILL refuses (NOT noop!) while uuid_b runs!
        drv.calls.clear()
        rel_retry = release_warm_slot(
            paths_multi,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-r20-multi",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv,
        )
        assert rel_retry.ok is False
        assert rel_retry.transition == "identity_unresolved"
        assert not any(c[0] == "stop_device" for c in drv.calls)

        # 4. Inverse control: direct cool on sole-UUID row clears cooling_pending -> retry noop!
        paths_solo = SimboxPaths(home=tmp_path / "simbox-r20-direct-solo")
        snap_solo = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_a),
                    device_name=uuid_a,
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=("sim-a", uuid_a),
                    cooling_pending=True,
                    last_released_lease_id="wpl-r20-solo",
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_s = warm_pool_state_path(paths_solo)
        sf_s.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_s.write_text(json.dumps(snap_solo.to_dict()), encoding="utf-8")
        os.chmod(sf_s, 0o600)

        drv_solo = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_a: {"name": "sim-a", "udid": uuid_a, "state": "Booted"}},
        )
        solo_cool = cool_pool_device(
            paths_solo,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            allow_stop=True,
            driver=drv_solo,
        )
        assert solo_cool.ok is True
        row_solo = get_warm_pool_status(paths_solo).get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert row_solo is not None
        assert row_solo.state == "cold"
        assert row_solo.cooling_pending is False
        drv_solo.calls.clear()
        rel_noop = release_warm_slot(
            paths_solo,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-r20-solo",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv_solo,
        )
        assert rel_noop.ok is True
        assert rel_noop.transition == "noop"
        assert not any(c[0] == "stop_device" for c in drv_solo.calls)

    def test_reconcile_marks_actively_leased_ambiguous_android_cold_and_unresolved(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R20 #4: reconcile sets cold+unresolved on leased ambiguous Android row."""
        orig_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        now_iso = utc_now_iso()

        class _StaticAndroidDriver(_FakeDriver):
            def __init__(self, rows: list[dict[str, Any]]) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._rows = rows

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [dict(r) for r in self._rows]

        # 1. Actively leased pixel9 reconciled against built-in duplicate row ->
        # saves state="cold" + identity_unresolved=True while preserving active lease fields!
        paths = SimboxPaths(home=tmp_path / "simbox-r20-rec-ambig")
        snap = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="leased",
                    lease_owner="holder",
                    lease_id="wpl-r20-rec",
                    lease_expires_at=orig_exp,
                    aliases=("pixel9",),
                    identity_unresolved=False,
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        drv_ambig = _StaticAndroidDriver(
            [
                {
                    "name": "pixel9",
                    "state": "offline",
                    "ambiguous": True,
                    "serials": ["emulator-5554", "emulator-5556"],
                }
            ]
        )
        rec_ambig = reconcile_warm_pool(paths, drivers={BackendKind.ANDROID: drv_ambig})
        slot_ambig = rec_ambig.get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_ambig is not None
        assert slot_ambig.state == "cold"
        assert slot_ambig.identity_unresolved is True
        assert slot_ambig.lease_owner == "holder"
        assert slot_ambig.lease_id == "wpl-r20-rec"
        assert slot_ambig.lease_expires_at == orig_exp

        # Release without cooling keeps cold + unresolved; auto_warm=False refuses!
        rel = release_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            lease_id="wpl-r20-rec",
            owner="holder",
            cool_after=False,
        )
        assert rel.ok is True
        assert rel.state == "cold"
        acq_blocked = acquire_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="next-caller",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq_blocked.ok is False
        assert acq_blocked.transition in {"identity_unresolved", "not_warm"}

        # 2. Inverse control: actively leased pixel9 reconciled against ONE running serial ->
        # keeps state="leased" and identity_unresolved=False, and lease release is cacheable!
        paths_ok = SimboxPaths(home=tmp_path / "simbox-r20-rec-ok")
        sf_ok = warm_pool_state_path(paths_ok)
        sf_ok.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_ok.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
        os.chmod(sf_ok, 0o600)

        drv_single = _StaticAndroidDriver(
            [{"name": "pixel9", "state": "running", "serial": "emulator-5554"}]
        )
        rec_ok = reconcile_warm_pool(paths_ok, drivers={BackendKind.ANDROID: drv_single})
        slot_ok = rec_ok.get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_ok is not None
        assert slot_ok.state == "leased"
        assert slot_ok.identity_unresolved is False
        assert slot_ok.lease_owner == "holder"
        assert slot_ok.lease_id == "wpl-r20-rec"
        assert slot_ok.lease_expires_at == orig_exp

        rel_ok = release_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            lease_id="wpl-r20-rec",
            owner="holder",
            cool_after=False,
        )
        assert rel_ok.ok is True
        assert rel_ok.state == "warm"
        acq_ok = acquire_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="next-caller",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq_ok.ok is True
        assert acq_ok.state == "leased"


class TestWarmPoolRound21Regressions:
    """Direct regression tests for all CodeRabbit Round 21 findings."""

    def test_android_boot_refusal_reporting_duplicate_serials_invalidates_cache_and_keeps_lease(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R21 #1: boot_device duplicate serials mark cold+unresolved, keep lease."""
        orig_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        single_row = {"name": "pixel9", "state": "running", "serial": "emulator-5554"}

        def _seed_leased_android(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        state="leased",
                        lease_owner="holder",
                        lease_id="wpl-r21-bootdup",
                        lease_expires_at=orig_exp,
                        aliases=("pixel9",),
                        identity_unresolved=False,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        class _BootTimeDupAndroidDriver(_FakeDriver):
            def __init__(
                self,
                *,
                boot_ok: bool,
                boot_data: dict[str, Any],
                post_fail_list: bool = False,
            ) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._boot_ok = boot_ok
                self._boot_data = boot_data
                self._post_fail_list = post_fail_list
                self._booted = False

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if self._booted and self._post_fail_list:
                    raise FabricError("post-boot list failed")
                return [dict(single_row)]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                self._booted = True
                return DriverActionResult(
                    ok=self._boot_ok,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail=(
                        "Booted"
                        if self._boot_ok
                        else "Ambiguous pre-existing Android emulator serials for AVD 'pixel9'"
                    ),
                    data=dict(self._boot_data),
                )

        # 1. Admission sees ONLY emulator-5554; boot_device detects second instance, refuses, and
        # returns both serials -> saves state="cold" + identity_unresolved=True while preserving
        # active lease credentials!
        paths_refuse = _seed_leased_android(tmp_path / "simbox-r21-bootdup-fail")
        warm_fail = warm_pool_device(
            paths_refuse,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_BootTimeDupAndroidDriver(
                boot_ok=False,
                boot_data={
                    "device_id": "pixel9",
                    "serials": ["emulator-5554", "emulator-5556"],
                    "lifecycle_transition": "noop",
                },
            ),
        )
        assert warm_fail.ok is False
        assert warm_fail.state == "cold"
        slot_mid = get_warm_pool_status(paths_refuse).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_mid is not None
        assert slot_mid.state == "cold"
        assert slot_mid.identity_unresolved is True
        assert slot_mid.lease_owner == "holder"
        assert slot_mid.lease_id == "wpl-r21-bootdup"
        assert slot_mid.lease_expires_at == orig_exp

        # Release without cooling keeps state="cold" + identity_unresolved=True!
        rel = release_warm_slot(
            paths_refuse,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            lease_id="wpl-r21-bootdup",
            owner="holder",
            cool_after=False,
        )
        assert rel.ok is True
        assert rel.state == "cold"
        acq_cached = acquire_warm_slot(
            paths_refuse,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="next-caller",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq_cached.ok is False
        assert acq_cached.transition in {"identity_unresolved", "not_warm"}

        # 2. Even if boot_device returned ok=True with duplicate serials and post-boot list failed,
        # warm_pool_device refuses with identity_unresolved + state="cold"!
        paths_ok_dup = _seed_leased_android(tmp_path / "simbox-r21-bootdup-ok")
        warm_ok_dup = warm_pool_device(
            paths_ok_dup,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_BootTimeDupAndroidDriver(
                boot_ok=True,
                boot_data={"serials": ["emulator-5554", "emulator-5556"]},
                post_fail_list=True,
            ),
        )
        assert warm_ok_dup.ok is False
        assert warm_ok_dup.transition == "identity_unresolved"
        assert warm_ok_dup.state == "cold"
        slot_ok_dup = get_warm_pool_status(paths_ok_dup).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_ok_dup is not None
        assert slot_ok_dup.identity_unresolved is True
        assert slot_ok_dup.lease_id == "wpl-r21-bootdup"

        # 3. Inverse control: successful boot confirming ONE instance stays eligible!
        paths_ok = _seed_leased_android(tmp_path / "simbox-r21-bootdup-clean")
        warm_ok = warm_pool_device(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_BootTimeDupAndroidDriver(
                boot_ok=True,
                boot_data={"serial": "emulator-5554"},
            ),
        )
        assert warm_ok.ok is True
        assert warm_ok.state == "leased"
        slot_ok = get_warm_pool_status(paths_ok).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_ok is not None
        assert slot_ok.state == "leased"
        assert slot_ok.identity_unresolved is False
        rel_ok = release_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            lease_id="wpl-r21-bootdup",
            owner="holder",
            cool_after=False,
        )
        assert rel_ok.ok is True
        assert rel_ok.state == "warm"
        acq_ok = acquire_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="next-caller",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq_ok.ok is True
        assert acq_ok.state == "leased"

    def test_direct_cool_preserves_all_32_stored_uuids_while_cooling_pending(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R21 #2: direct cool of 1 UUID keeps all 32 stored UUIDs while pending."""
        all_32_uuids = tuple(f"{i:08x}-aaaa-4bbb-8ccc-111111111111" for i in range(1, 33))
        uuid_a = all_32_uuids[0]
        uuid_b = all_32_uuids[31]
        assert len(all_32_uuids) == 32
        now_iso = utc_now_iso()

        paths = SimboxPaths(home=tmp_path / "simbox-r21-32uuids")
        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=all_32_uuids,
                    identity_unresolved=True,
                    cooling_pending=True,
                    last_released_lease_id="wpl-32uuids",
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        mid_stop_aliases: list[tuple[str, ...]] = []

        class _InspectingMacDriver(_FakeDriver):
            def stop_device(self, device_name: str, **kwargs: Any) -> DriverActionResult:
                snap_mid = get_warm_pool_status(paths)
                row_mid = snap_mid.get_slot(BackendKind.MAC_NATIVE, "phone")
                assert row_mid is not None
                mid_stop_aliases.append(row_mid.aliases)
                return super().stop_device(device_name, **kwargs)

        drv = _InspectingMacDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "phone", "udid": uuid_a, "state": "Booted"},
                uuid_b: {"name": "phone-b", "udid": uuid_b, "state": "Booted"},
            },
        )

        # 1. Direct cool by uuid_a stops ONLY uuid_a while preserving ALL 32 stored UUIDs
        # (including uuid_b!) in BOTH reservation and final committed row!
        res = cool_pool_device(
            paths,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            allow_stop=True,
            driver=drv,
        )
        assert res.ok is True
        stop_targets = [c[1][0] for c in drv.calls if c[0] == "stop_device"]
        assert stop_targets == [uuid_a]
        assert drv.devices[uuid_b]["state"] == "Booted"

        assert len(mid_stop_aliases) == 1
        assert set(mid_stop_aliases[0]) == set(all_32_uuids)

        row_after = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert row_after is not None
        assert row_after.cooling_pending is True
        assert row_after.identity_unresolved is True
        assert set(row_after.aliases) == set(all_32_uuids)
        assert uuid_b in row_after.aliases

        # 2. Subsequent reconcile sees uuid_a Shutdown AND uuid_b STILL Booted -> MUST NOT clear
        # cooling_pending and MUST keep all 32 UUIDs!
        rec = reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: drv})
        row_rec = rec.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert row_rec is not None
        assert row_rec.cooling_pending is True
        assert row_rec.identity_unresolved is True
        assert set(row_rec.aliases) == set(all_32_uuids)

        # 3. Release retry still refuses (identity_unresolved, NOT noop!).
        drv.calls.clear()
        retry = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-32uuids",
            owner="owner-a",
            cool_after=True,
            allow_stop=True,
            driver=drv,
        )
        assert retry.ok is False
        assert retry.transition == "identity_unresolved"
        assert not any(c[0] == "stop_device" for c in drv.calls)

        # 4. Inverse control: stopping the SOLE original UUID clears cooling_pending=False!
        paths_solo = SimboxPaths(home=tmp_path / "simbox-r21-sole-uuid")
        seeded_solo = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=("phone", uuid_a),
                    cooling_pending=True,
                    last_released_lease_id="wpl-sole",
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_s = warm_pool_state_path(paths_solo)
        sf_s.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_s.write_text(json.dumps(seeded_solo.to_dict()), encoding="utf-8")
        os.chmod(sf_s, 0o600)
        drv_solo = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_a: {"name": "phone", "udid": uuid_a, "state": "Booted"}},
        )
        res_solo = cool_pool_device(
            paths_solo,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            allow_stop=True,
            driver=drv_solo,
        )
        assert res_solo.ok is True
        row_solo = get_warm_pool_status(paths_solo).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert row_solo is not None
        assert row_solo.cooling_pending is False

    def test_confirmed_post_boot_shutdown_takes_precedence_over_admission_ambiguity(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R21 #3: post-boot confirmed stopped returns not_warm, keeps unresolved."""
        orig_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        ambig_row = {
            "name": "pixel9",
            "state": "offline",
            "ambiguous": True,
            "serials": ["emulator-5554", "emulator-5556"],
        }

        def _seed_leased_android(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        state="leased",
                        lease_owner="holder",
                        lease_id="wpl-r21-shut",
                        lease_expires_at=orig_exp,
                        aliases=("pixel9",),
                        identity_unresolved=False,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        class _AdmitDupThenPostAndroidDriver(_FakeDriver):
            def __init__(self, post_rows: list[dict[str, Any]]) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._post_rows = post_rows
                self._booted = False

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if not self._booted:
                    return [dict(ambig_row)]
                return [dict(r) for r in self._post_rows]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                self._booted = True
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail="Booted without serial",
                )

        # 1. Admission sees duplicate instances; post-boot probe confirms BOTH stopped ->
        # returns not_warm (device_started=False), keeps slot cold + identity_unresolved=True!
        paths_shut = _seed_leased_android(tmp_path / "simbox-r21-post-shut")
        res_shut = warm_pool_device(
            paths_shut,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_AdmitDupThenPostAndroidDriver([{"name": "pixel9", "state": "Stopped"}]),
        )
        assert res_shut.ok is False
        assert res_shut.transition == "not_warm"
        assert res_shut.state == "cold"
        assert res_shut.data["device_started"] is False
        assert "multiple" not in res_shut.detail.lower()
        slot_shut = get_warm_pool_status(paths_shut).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_shut is not None
        assert slot_shut.state == "cold"
        assert slot_shut.identity_unresolved is True
        assert slot_shut.lease_owner == "holder"
        assert slot_shut.lease_id == "wpl-r21-shut"

        # 2. Control: post-boot probe STILL reports duplicates -> reports identity_unresolved!
        paths_dup = _seed_leased_android(tmp_path / "simbox-r21-post-still-dup")
        res_dup = warm_pool_device(
            paths_dup,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_AdmitDupThenPostAndroidDriver([ambig_row]),
        )
        assert res_dup.ok is False
        assert res_dup.transition == "identity_unresolved"
        assert res_dup.data["device_started"] is True
        assert "multiple" in res_dup.detail.lower()

    def test_reentrant_acquire_auto_warm_false_recovers_leased_android_after_ambiguity_clears(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R21 #4: live probe recovers cold unresolved Android lease without boot."""
        orig_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        now_iso = utc_now_iso()

        def _seed_cold_unresolved_leased_android(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        state="cold",
                        lease_owner="holder",
                        lease_id="wpl-r21-rec",
                        lease_expires_at=orig_exp,
                        aliases=("pixel9",),
                        identity_unresolved=True,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        class _ProbeOnlyAndroidDriver(_FakeDriver):
            def __init__(self, rows: list[dict[str, Any]] | None) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._rows = rows

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if self._rows is None:
                    raise FabricError("adb probe failed")
                return [dict(r) for r in self._rows]

        # (a) One duplicate exited -> inventory confirms ONE running serial -> renews SAME lease_id,
        # restores state="leased", clears identity_unresolved=False, NEVER calls boot_device!
        paths_ok = _seed_cold_unresolved_leased_android(tmp_path / "simbox-r21-rec-ok")
        drv_ok = _ProbeOnlyAndroidDriver(
            [{"name": "pixel9", "state": "running", "serial": "emulator-5554"}]
        )
        res_ok = acquire_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="holder",
            reentrant=True,
            auto_warm=False,
            ttl_seconds=900,
            driver=drv_ok,
        )
        assert res_ok.ok is True
        assert res_ok.transition == "renewed"
        assert res_ok.state == "leased"
        assert res_ok.slot is not None
        assert res_ok.slot.lease_id == "wpl-r21-rec"
        assert res_ok.slot.identity_unresolved is False
        assert not any(c[0] == "boot_device" for c in drv_ok.calls)
        assert any(c[0] == "list_devices" for c in drv_ok.calls)

        # (b) Still duplicate -> refuses without booting, preserves existing lease & state!
        paths_dup = _seed_cold_unresolved_leased_android(tmp_path / "simbox-r21-rec-dup")
        drv_dup = _ProbeOnlyAndroidDriver(
            [
                {
                    "name": "pixel9",
                    "state": "offline",
                    "ambiguous": True,
                    "serials": ["emulator-5554", "emulator-5556"],
                }
            ]
        )
        res_dup = acquire_warm_slot(
            paths_dup,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="holder",
            reentrant=True,
            auto_warm=False,
            driver=drv_dup,
        )
        assert res_dup.ok is False
        assert res_dup.transition == "identity_unresolved"
        assert not any(c[0] == "boot_device" for c in drv_dup.calls)
        s_dup = get_warm_pool_status(paths_dup).get_slot(BackendKind.ANDROID, "pixel9")
        assert s_dup is not None
        assert s_dup.state == "cold"
        assert s_dup.identity_unresolved is True
        assert s_dup.lease_id == "wpl-r21-rec"

        # (c) Stopped -> returns not_warm without booting, preserves existing lease & state!
        paths_stop = _seed_cold_unresolved_leased_android(tmp_path / "simbox-r21-rec-stop")
        drv_stop = _ProbeOnlyAndroidDriver([{"name": "pixel9", "state": "Stopped"}])
        res_stop = acquire_warm_slot(
            paths_stop,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="holder",
            reentrant=True,
            auto_warm=False,
            driver=drv_stop,
        )
        assert res_stop.ok is False
        assert res_stop.transition == "not_warm"
        assert not any(c[0] == "boot_device" for c in drv_stop.calls)
        s_stop = get_warm_pool_status(paths_stop).get_slot(BackendKind.ANDROID, "pixel9")
        assert s_stop is not None
        assert s_stop.state == "cold"
        assert s_stop.lease_id == "wpl-r21-rec"

        # (d) Probe error -> refuses without booting, preserves existing lease & state!
        paths_err = _seed_cold_unresolved_leased_android(tmp_path / "simbox-r21-rec-err")
        drv_err = _ProbeOnlyAndroidDriver(None)
        res_err = acquire_warm_slot(
            paths_err,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="holder",
            reentrant=True,
            auto_warm=False,
            driver=drv_err,
        )
        assert res_err.ok is False
        assert res_err.transition == "identity_unresolved"
        assert not any(c[0] == "boot_device" for c in drv_err.calls)
        s_err = get_warm_pool_status(paths_err).get_slot(BackendKind.ANDROID, "pixel9")
        assert s_err is not None
        assert s_err.state == "cold"
        assert s_err.lease_id == "wpl-r21-rec"

        # (e) No driver -> refuses without booting, preserves existing lease & state!
        paths_nodrv = _seed_cold_unresolved_leased_android(tmp_path / "simbox-r21-rec-nodrv")
        res_nodrv = acquire_warm_slot(
            paths_nodrv,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="holder",
            reentrant=True,
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert res_nodrv.ok is False
        assert res_nodrv.transition == "identity_unresolved"
        s_nodrv = get_warm_pool_status(paths_nodrv).get_slot(BackendKind.ANDROID, "pixel9")
        assert s_nodrv is not None
        assert s_nodrv.state == "cold"
        assert s_nodrv.lease_id == "wpl-r21-rec"


class TestWarmPoolRound22Regressions:
    """Direct regression tests for all 5 CodeRabbit Round 22 findings."""

    def test_stale_android_probe_refuses_no_boot_renewal_after_concurrent_revision_change(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R22 #1: concurrent revision bump invalidates stale Android probe renewal."""
        orig_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        now_iso = utc_now_iso()

        def _seed_cold_leased(home: Path, *, identity_unresolved: bool) -> SimboxPaths:
            p = SimboxPaths(home=home)
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        state="cold",
                        lease_owner="holder",
                        lease_id="wpl-r22-stale",
                        lease_expires_at=orig_exp,
                        aliases=("pixel9",),
                        identity_unresolved=identity_unresolved,
                        revision=1,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        class _StaticAndroidDriver(_FakeDriver):
            def __init__(self, rows: list[dict[str, Any]]) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._rows = rows

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [dict(r) for r in self._rows]

        # 1. Racing reconcile commits duplicates (identity_unresolved=True, revision 1 -> 2)
        # while acquire's unlocked probe returns a stale 1-serial observation!
        paths_race = _seed_cold_leased(tmp_path / "simbox-r22-race", identity_unresolved=False)
        raced = [False]

        class _RacingProbeDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if not raced[0]:
                    raced[0] = True
                    dup_drv = _StaticAndroidDriver(
                        [
                            {
                                "name": "pixel9",
                                "state": "offline",
                                "ambiguous": True,
                                "serials": ["emulator-5554", "emulator-5556"],
                            }
                        ]
                    )
                    reconcile_warm_pool(paths_race, drivers={BackendKind.ANDROID: dup_drv})
                return [{"name": "pixel9", "state": "running", "serial": "emulator-5554"}]

        drv_race = _RacingProbeDriver()
        res_race = acquire_warm_slot(
            paths_race,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="holder",
            reentrant=True,
            auto_warm=False,
            driver=drv_race,
        )
        assert res_race.ok is False
        assert res_race.transition == "identity_unresolved"
        assert not any(c[0] == "boot_device" for c in drv_race.calls)
        slot_after = get_warm_pool_status(paths_race).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_after is not None
        assert slot_after.state == "cold"
        assert slot_after.identity_unresolved is True
        assert slot_after.lease_id == "wpl-r22-stale"
        assert slot_after.revision == 2

        # 2. Control: unchanged revision + 1 running serial renews same lease_id without boot!
        paths_ok = _seed_cold_leased(tmp_path / "simbox-r22-unchanged", identity_unresolved=True)
        drv_ok = _StaticAndroidDriver(
            [{"name": "pixel9", "state": "running", "serial": "emulator-5554"}]
        )
        res_ok = acquire_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="holder",
            reentrant=True,
            auto_warm=False,
            driver=drv_ok,
        )
        assert res_ok.ok is True
        assert res_ok.transition == "renewed"
        assert res_ok.state == "leased"
        assert res_ok.slot is not None
        assert res_ok.slot.lease_id == "wpl-r22-stale"
        assert res_ok.slot.identity_unresolved is False
        assert not any(c[0] == "boot_device" for c in drv_ok.calls)

    def test_reentrant_android_renewal_clears_abandoned_pending_op_and_blocks_live_pending_op(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R22 #2: recovered Android renewal clears abandoned pending_op metadata."""
        from simbox.fabric import warm_pool as wp_mod

        orig_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        now_iso = utc_now_iso()

        class _SingleAndroidDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [{"name": "pixel9", "state": "running", "serial": "emulator-5554"}]

        # 1. Abandoned warming reservation + active lease -> renewal clears all pending_op fields!
        paths_abnd = SimboxPaths(home=tmp_path / "simbox-r22-abnd")
        snap_abnd = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="warming",
                    lease_owner="holder",
                    lease_id="wpl-r22-abnd",
                    lease_expires_at=orig_exp,
                    pending_op="warming",
                    pending_op_id="wpop-dead-r22",
                    pending_op_pid=None,
                    pending_op_host=None,
                    aliases=("pixel9",),
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_a = warm_pool_state_path(paths_abnd)
        sf_a.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_a.write_text(json.dumps(snap_abnd.to_dict()), encoding="utf-8")
        os.chmod(sf_a, 0o600)

        drv = _SingleAndroidDriver()
        res = acquire_warm_slot(
            paths_abnd,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="holder",
            reentrant=True,
            auto_warm=False,
            driver=drv,
        )
        assert res.ok is True
        assert res.transition == "renewed"
        assert res.state == "leased"
        assert res.slot is not None
        assert res.slot.lease_id == "wpl-r22-abnd"
        assert res.slot.pending_op is None
        assert res.slot.pending_op_id is None
        assert res.slot.pending_op_pid is None
        assert res.slot.pending_op_host is None
        assert not any(c[0] == "boot_device" for c in drv.calls)
        persisted = get_warm_pool_status(paths_abnd).get_slot(BackendKind.ANDROID, "pixel9")
        assert persisted is not None
        assert persisted.pending_op is None
        assert persisted.pending_op_id is None
        assert persisted.pending_op_pid is None
        assert persisted.pending_op_host is None

        # 2. Control: live reservation owner STILL refuses as busy!
        paths_live = SimboxPaths(home=tmp_path / "simbox-r22-live")
        live_op_id = "wpop-live-r22"
        snap_live = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="warming",
                    lease_owner="holder",
                    lease_id="wpl-r22-abnd",
                    lease_expires_at=orig_exp,
                    pending_op="warming",
                    pending_op_id=live_op_id,
                    pending_op_pid=os.getpid(),
                    pending_op_host=socket.gethostname(),
                    aliases=("pixel9",),
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_l = warm_pool_state_path(paths_live)
        sf_l.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_l.write_text(json.dumps(snap_live.to_dict()), encoding="utf-8")
        os.chmod(sf_l, 0o600)

        wp_mod._register_local_op(live_op_id)
        try:
            res_busy = acquire_warm_slot(
                paths_live,
                device_name="pixel9",
                backend=BackendKind.ANDROID,
                owner="holder",
                reentrant=True,
                auto_warm=False,
                driver=drv,
            )
        finally:
            wp_mod._unregister_local_op(live_op_id)
        assert res_busy.ok is False
        assert res_busy.transition == "warming_in_progress"

    def test_ownerless_android_warm_stays_warm_when_follow_up_resolves_boot_time_ambiguity(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R22 #3: follow-up confirming 1 serial keeps ownerless warm slot warm."""

        class _BootDupThenSingleDriver(_FakeDriver):
            def __init__(self, *, boot_ok: bool) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._boot_ok = boot_ok
                self._booted = False

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if not self._booted:
                    return [{"name": "pixel9", "state": "Stopped"}]
                return [{"name": "pixel9", "state": "running", "serial": "emulator-5554"}]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                self._booted = True
                return DriverActionResult(
                    ok=self._boot_ok,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail="Booted" if self._boot_ok else "Failed with duplicates",
                    data={"serials": ["emulator-5554", "emulator-5556"]},
                )

        # 1. ok=True with two serials, follow-up confirms ONE running serial -> stays warm!
        paths_ok = SimboxPaths(home=tmp_path / "simbox-r22-warm-ok")
        warm_res = warm_pool_device(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_BootDupThenSingleDriver(boot_ok=True),
        )
        assert warm_res.ok is True
        assert warm_res.state == "warm"
        slot_ok = get_warm_pool_status(paths_ok).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_ok is not None
        assert slot_ok.state == "warm"
        assert slot_ok.identity_unresolved is False

        acq = acquire_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-a",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert acq.ok is True
        assert acq.state == "leased"

        # 2. Inverse control: ok=False with two serials still saves state="cold" + unresolved!
        paths_fail = SimboxPaths(home=tmp_path / "simbox-r22-warm-fail")
        fail_res = warm_pool_device(
            paths_fail,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=_BootDupThenSingleDriver(boot_ok=False),
        )
        assert fail_res.ok is False
        assert fail_res.state == "cold"
        slot_fail = get_warm_pool_status(paths_fail).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_fail is not None
        assert slot_fail.state == "cold"
        assert slot_fail.identity_unresolved is True

    def test_direct_cool_32_uuid_cooling_pending_row_without_confirmed_uuid_does_not_raise(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R22 #4: 32-UUID cooling_pending row avoids FabricError when A is absent."""
        all_32_uuids = tuple(f"{i:08x}-aaaa-4bbb-8ccc-111111111111" for i in range(1, 33))
        uuid_a = all_32_uuids[0]
        uuid_b = all_32_uuids[31]
        now_iso = utc_now_iso()

        paths = SimboxPaths(home=tmp_path / "simbox-r22-32-no-a")
        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    aliases=all_32_uuids,
                    identity_unresolved=True,
                    cooling_pending=True,
                    last_released_lease_id="wpl-32-no-a",
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        # Inventory shows ONLY running B (not A), so inventory_confirmed_uuid is None!
        drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_b: {"name": "phone-b", "udid": uuid_b, "state": "Booted"}},
        )
        res = cool_pool_device(
            paths,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            allow_stop=True,
            driver=drv,
        )
        assert isinstance(res, WarmPoolActionResult)
        stop_targets = [c[1][0] for c in drv.calls if c[0] == "stop_device"]
        assert uuid_b not in stop_targets
        assert drv.devices[uuid_b]["state"] == "Booted"
        row = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, "phone")
        assert row is not None
        assert row.cooling_pending is True
        assert row.identity_unresolved is True
        assert set(row.aliases) == set(all_32_uuids)

    def test_reconcile_direct_interrupted_cooldown_preserves_multi_uuid_across_three_passes(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R22 #5: direct interrupted cooldown keeps A & B until both are stopped."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        now_iso = utc_now_iso()

        paths = SimboxPaths(home=tmp_path / "simbox-r22-dir-multi")
        seeded = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    state="cooling",
                    pending_op="cooling",
                    pending_op_id="wpop-dir-r22",
                    pending_op_pid=None,
                    pending_op_host=None,
                    aliases=("phone", uuid_a, uuid_b),
                    cooling_pending=False,
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(seeded.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        # Pass 1: Inventory shows ONLY A running -> preserves BOTH A & B + interrupted error!
        drv_p1 = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_a: {"name": "phone", "udid": uuid_a, "state": "Booted"}},
        )
        rec1 = reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: drv_p1})
        s1 = rec1.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert s1 is not None
        assert s1.pending_op is None
        assert s1.identity_unresolved is True
        assert {uuid_a, uuid_b}.issubset(set(s1.aliases))
        assert s1.last_error is not None
        assert "interrupted cooling" in s1.last_error.lower()

        # Pass 2: A is Shutdown, B is Booted -> keeps interrupted error AND BOTH A & B!
        drv_p2 = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "phone", "udid": uuid_a, "state": "Shutdown"},
                uuid_b: {"name": "phone", "udid": uuid_b, "state": "Booted"},
            },
        )
        rec2 = reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: drv_p2})
        s2 = rec2.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert s2 is not None
        assert {uuid_a, uuid_b}.issubset(set(s2.aliases))
        assert s2.last_error is not None
        assert "interrupted cooling" in s2.last_error.lower()

        # Pass 2b: Only B visible and Booted (state moves from cold -> warm) -> STILL keeps error!
        drv_p2b = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_b: {"name": "phone", "udid": uuid_b, "state": "Booted"}},
        )
        rec2b = reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: drv_p2b})
        s2b = rec2b.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert s2b is not None
        assert {uuid_a, uuid_b}.issubset(set(s2b.aliases))
        assert s2b.last_error is not None
        assert "interrupted cooling" in s2b.last_error.lower()

        # Pass 3: BOTH A & B are Shutdown -> clears interrupted-cooling error cleanly!
        drv_p3 = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "phone", "udid": uuid_a, "state": "Shutdown"},
                uuid_b: {"name": "phone", "udid": uuid_b, "state": "Shutdown"},
            },
        )
        rec3 = reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: drv_p3})
        s3 = rec3.get_slot(BackendKind.MAC_NATIVE, "phone")
        assert s3 is not None
        assert s3.state == "cold"
        assert s3.last_error is None


class TestWarmPoolRound23Regressions:
    """Direct regression tests for all 4 CodeRabbit Round 23 findings."""

    def test_reconcile_bumps_revision_on_already_unresolved_cold_android_duplicates(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R23 #1: reconcile bumps rev on already-cold/unresolved Android duplicates."""
        orig_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        now_iso = utc_now_iso()
        paths = SimboxPaths(home=tmp_path / "simbox-r23-dup-rev")

        # Seed row ALREADY in state="cold" AND identity_unresolved=True (revision=1)!
        snap = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="cold",
                    lease_owner="holder",
                    lease_id="wpl-r23-dup",
                    lease_expires_at=orig_exp,
                    aliases=("pixel9",),
                    identity_unresolved=True,
                    revision=1,
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        class _StaticAndroidDriver(_FakeDriver):
            def __init__(self, rows: list[dict[str, Any]]) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._rows = rows

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [dict(r) for r in self._rows]

        raced = [False]
        reconciled_rev: list[int] = []

        class _RacingProbeDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if not raced[0]:
                    raced[0] = True
                    dup_drv = _StaticAndroidDriver(
                        [
                            {
                                "name": "pixel9",
                                "state": "offline",
                                "ambiguous": True,
                                "serials": ["emulator-5554", "emulator-5556"],
                            }
                        ]
                    )
                    rec = reconcile_warm_pool(paths, drivers={BackendKind.ANDROID: dup_drv})
                    rec_slot = rec.get_slot(BackendKind.ANDROID, "pixel9")
                    assert rec_slot is not None
                    reconciled_rev.append(rec_slot.revision)
                return [{"name": "pixel9", "state": "running", "serial": "emulator-5554"}]

        drv = _RacingProbeDriver()
        res = acquire_warm_slot(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="holder",
            reentrant=True,
            auto_warm=False,
            driver=drv,
        )
        assert reconciled_rev == [2]
        assert res.ok is False
        assert res.transition == "identity_unresolved"
        assert not any(c[0] == "boot_device" for c in drv.calls)
        slot_after = get_warm_pool_status(paths).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_after is not None
        assert slot_after.state == "cold"
        assert slot_after.identity_unresolved is True
        assert slot_after.lease_id == "wpl-r23-dup"
        assert slot_after.revision == 2

    def test_stale_android_probe_refuses_cached_grant_and_renewal_after_replacement_serial(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R23 #2: reject stale Android serials before cached grant or renewal."""
        orig_exp = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        now_iso = utc_now_iso()

        class _StaticAndroidDriver(_FakeDriver):
            def __init__(self, rows: list[dict[str, Any]]) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._rows = rows

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                return [dict(r) for r in self._rows]

        # Subcase A (Step 5 direct warm acquire): unresolved warm slot probed seeing emulator-5554;
        # while unlocked, reconcile sees replacement emulator-5556 (clearing identity_unresolved
        # and bumping revision) AND another owner locks emulator-5556 in simlock!
        paths_acq = SimboxPaths(home=tmp_path / "simbox-r23-stale-acq")
        snap_acq = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="warm",
                    aliases=("pixel9",),
                    identity_unresolved=True,
                    revision=1,
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_a = warm_pool_state_path(paths_acq)
        sf_a.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_a.write_text(json.dumps(snap_acq.to_dict()), encoding="utf-8")
        os.chmod(sf_a, 0o600)

        class _ReplacementRaceDriver(_FakeDriver):
            def __init__(self, target_paths: SimboxPaths) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._target_paths = target_paths
                self._raced = False

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if not self._raced:
                    self._raced = True
                    repl_drv = _StaticAndroidDriver(
                        [{"name": "pixel9", "state": "running", "serial": "emulator-5556"}]
                    )
                    reconcile_warm_pool(self._target_paths, drivers={BackendKind.ANDROID: repl_drv})
                    acquire_simlock_lease(
                        self._target_paths,
                        "emulator-5556",
                        owner="other-ci",
                        ttl_seconds=300,
                        prefer_builtin=True,
                    )
                return [{"name": "pixel9", "state": "running", "serial": "emulator-5554"}]

        drv_acq = _ReplacementRaceDriver(paths_acq)
        res_acq = acquire_warm_slot(
            paths_acq,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-a",
            auto_warm=False,
            driver=drv_acq,
        )
        assert res_acq.ok is False
        assert res_acq.transition == "stale_inventory"
        assert res_acq.data["stale_inventory"] is True
        assert res_acq.data["retryable"] is True
        assert not any(c[0] == "boot_device" for c in drv_acq.calls)
        slot_acq = get_warm_pool_status(paths_acq).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_acq is not None
        assert slot_acq.lease_owner is None
        assert slot_acq.revision == 2

        # Subcase B (Step 4 reentrant renewal): same replacement race during renewal refuses!
        paths_ren = SimboxPaths(home=tmp_path / "simbox-r23-stale-ren")
        snap_ren = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="leased",
                    lease_owner="holder",
                    lease_id="wpl-r23-ren",
                    lease_expires_at=orig_exp,
                    aliases=("pixel9",),
                    identity_unresolved=True,
                    revision=1,
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_r = warm_pool_state_path(paths_ren)
        sf_r.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_r.write_text(json.dumps(snap_ren.to_dict()), encoding="utf-8")
        os.chmod(sf_r, 0o600)

        drv_ren = _ReplacementRaceDriver(paths_ren)
        res_ren = acquire_warm_slot(
            paths_ren,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="holder",
            reentrant=True,
            auto_warm=False,
            driver=drv_ren,
        )
        assert res_ren.ok is False
        assert res_ren.transition == "stale_inventory"
        assert not any(c[0] == "boot_device" for c in drv_ren.calls)

        # Subcase C (Control): unchanged revision + 1 running serial -> direct warm acquire grants!
        paths_ok = SimboxPaths(home=tmp_path / "simbox-r23-fresh-acq")
        sf_o = warm_pool_state_path(paths_ok)
        sf_o.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_o.write_text(json.dumps(snap_acq.to_dict()), encoding="utf-8")
        os.chmod(sf_o, 0o600)

        drv_ok = _StaticAndroidDriver(
            [{"name": "pixel9", "state": "running", "serial": "emulator-5554"}]
        )
        res_ok = acquire_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="caller-a",
            auto_warm=False,
            driver=drv_ok,
        )
        assert res_ok.ok is True
        assert res_ok.state == "leased"

    def test_reconcile_evaluates_all_stored_uuids_for_uuid_keyed_interrupted_cooldown(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R23 #3: UUID-keyed multi-UUID cooldown checks all stored UUIDs."""
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        uuid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        now_iso = utc_now_iso()

        def _seed_uuid_keyed_abandoned_cool(home: Path) -> SimboxPaths:
            p = SimboxPaths(home=home)
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_a),
                        device_name=uuid_a,
                        backend=BackendKind.MAC_NATIVE,
                        state="cooling",
                        pending_op="cooling",
                        pending_op_id="wpop-r23-uuid",
                        pending_op_pid=None,
                        pending_op_host=None,
                        aliases=(uuid_b,),
                        cooling_pending=True,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        paths = _seed_uuid_keyed_abandoned_cool(tmp_path / "simbox-r23-uuid-cool")

        # Pass 1: uuid_a Shutdown, uuid_b Booted -> keeps error, cooling_pending, and both UUIDs!
        drv_p1 = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "sim-a", "udid": uuid_a, "state": "Shutdown"},
                uuid_b: {"name": "sim-b", "udid": uuid_b, "state": "Booted"},
            },
        )
        rec1 = reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: drv_p1})
        s1 = rec1.get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert s1 is not None
        assert s1.pending_op is None
        assert s1.state == "cold"
        assert s1.cooling_pending is True
        assert s1.identity_unresolved is True
        assert {uuid_a, uuid_b}.issubset(set(s1.all_aliases()))
        assert s1.last_error is not None
        assert "interrupted cooling" in s1.last_error.lower()

        # Pass 1b: uuid_a absent, uuid_b Booted -> MUST NOT promote uuid_a to warm from uuid_b!
        drv_p1b = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_b: {"name": "sim-b", "udid": uuid_b, "state": "Booted"}},
        )
        rec1b = reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: drv_p1b})
        s1b = rec1b.get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert s1b is not None
        assert s1b.state == "cold"
        assert s1b.cooling_pending is True
        assert s1b.last_error is not None

        # Pass 2: BOTH uuid_a AND uuid_b Shutdown -> clears error AND cooling_pending cleanly!
        drv_p2 = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "sim-a", "udid": uuid_a, "state": "Shutdown"},
                uuid_b: {"name": "sim-b", "udid": uuid_b, "state": "Shutdown"},
            },
        )
        rec2 = reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: drv_p2})
        s2 = rec2.get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert s2 is not None
        assert s2.state == "cold"
        assert s2.cooling_pending is False
        assert s2.last_error is None
        assert s2.identity_unresolved is False
        assert s2.canonical_uuid() == uuid_a

        # Control: Probe error keeps abandoned cooling state untouched!
        paths_err = _seed_uuid_keyed_abandoned_cool(tmp_path / "simbox-r23-uuid-err")

        class _FailingMacDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                raise FabricError("simctl failed")

        rec_err = reconcile_warm_pool(
            paths_err,
            drivers={
                BackendKind.MAC_NATIVE: _FailingMacDriver(
                    BackendKind.MAC_NATIVE,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                )
            },
        )
        s_err = rec_err.get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert s_err is not None
        assert s_err.pending_op == "cooling"
        assert s_err.cooling_pending is True

    def test_android_boot_explicit_ambiguous_flag_with_one_serial_requires_follow_up_probe(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R23 #4: boot_device ambiguous=True with 1 serial requires fresh probe."""

        class _AmbigFlagOneSerialDriver(_FakeDriver):
            def __init__(
                self,
                *,
                boot_ambiguous: bool,
                post_rows: list[dict[str, Any]] | None,
            ) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._boot_ambiguous = boot_ambiguous
                self._post_rows = post_rows
                self._booted = False

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if not self._booted:
                    return [{"name": "pixel9", "state": "Stopped"}]
                if self._post_rows is None:
                    raise FabricError("post-boot list failed")
                return [dict(r) for r in self._post_rows]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                self._booted = True
                data: dict[str, Any] = {"serial": "emulator-5554"}
                if self._boot_ambiguous:
                    data["ambiguous"] = True
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail="Booted",
                    data=data,
                )

        # (a) ok=True, ambiguous=True, 1 serial + follow-up probe sees 2 serials -> refuses!
        paths_dup = SimboxPaths(home=tmp_path / "simbox-r23-ambig-dup")
        drv_dup = _AmbigFlagOneSerialDriver(
            boot_ambiguous=True,
            post_rows=[
                {
                    "name": "pixel9",
                    "state": "offline",
                    "ambiguous": True,
                    "serials": ["emulator-5554", "emulator-5556"],
                }
            ],
        )
        res_dup = warm_pool_device(
            paths_dup,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv_dup,
        )
        assert res_dup.ok is False
        assert res_dup.transition == "identity_unresolved"
        assert res_dup.state == "cold"
        assert sum(1 for c in drv_dup.calls if c[0] == "list_devices") == 2
        slot_dup = get_warm_pool_status(paths_dup).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_dup is not None
        assert slot_dup.state == "cold"
        assert slot_dup.identity_unresolved is True

        # (b) ok=True, ambiguous=True, 1 serial + follow-up probe errors -> NEVER falls back!
        paths_err = SimboxPaths(home=tmp_path / "simbox-r23-ambig-err")
        drv_err = _AmbigFlagOneSerialDriver(boot_ambiguous=True, post_rows=None)
        res_err = warm_pool_device(
            paths_err,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv_err,
        )
        assert res_err.ok is False
        assert res_err.transition == "identity_unresolved"
        assert res_err.state == "cold"
        assert sum(1 for c in drv_err.calls if c[0] == "list_devices") == 2
        slot_err = get_warm_pool_status(paths_err).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_err is not None
        assert slot_err.state == "cold"
        assert slot_err.identity_unresolved is True

        # (c) ok=True, ambiguous=True, 1 serial + follow-up probe confirms 1 running serial -> warm!
        paths_ok = SimboxPaths(home=tmp_path / "simbox-r23-ambig-resolved")
        drv_ok = _AmbigFlagOneSerialDriver(
            boot_ambiguous=True,
            post_rows=[{"name": "pixel9", "state": "running", "serial": "emulator-5554"}],
        )
        res_ok = warm_pool_device(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv_ok,
        )
        assert res_ok.ok is True
        assert res_ok.state == "warm"
        assert sum(1 for c in drv_ok.calls if c[0] == "list_devices") == 2
        slot_ok = get_warm_pool_status(paths_ok).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_ok is not None
        assert slot_ok.state == "warm"
        assert slot_ok.identity_unresolved is False

        # (d) Fast-path control: clean boot with 1 serial and NO ambiguous flag -> 1 list call!
        paths_fast = SimboxPaths(home=tmp_path / "simbox-r23-fast-clean")
        drv_fast = _AmbigFlagOneSerialDriver(boot_ambiguous=False, post_rows=None)
        res_fast = warm_pool_device(
            paths_fast,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv_fast,
        )
        assert res_fast.ok is True
        assert res_fast.state == "warm"
        assert sum(1 for c in drv_fast.calls if c[0] == "list_devices") == 1


class TestWarmPoolRound24Regressions:
    def test_inventory_generation_model_roundtrip_and_validation(self) -> None:
        """CodeRabbit R24 #1: inventory_generation defaults to 0, roundtrips, and validates."""
        now_iso = utc_now_iso()
        slot = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            state="warm",
            revision=7,
            inventory_generation=3,
            updated_at=now_iso,
        )
        raw = slot.to_dict()
        assert raw["inventory_generation"] == 3
        assert WarmPoolSlot.from_dict(raw) == slot

        # Backwards-compatible legacy payload without inventory_generation defaults to 0.
        legacy = dict(raw)
        legacy.pop("inventory_generation")
        parsed_legacy = WarmPoolSlot.from_dict(legacy)
        assert parsed_legacy.inventory_generation == 0

        # Negative or non-int values are rejected.
        with pytest.raises(FabricError, match="inventory_generation"):
            WarmPoolSlot(
                slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                device_name="pixel9",
                backend=BackendKind.ANDROID,
                state="warm",
                inventory_generation=-1,
                updated_at=now_iso,
            )
        bad_payload = dict(raw, inventory_generation=-2)
        with pytest.raises(FabricError, match="inventory_generation"):
            WarmPoolSlot.from_dict(bad_payload)

    def test_android_reconcile_advances_inventory_generation_and_blocks_stale_acquire(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R24 #1: Unchanged-state Android reconcile invalidates stale serials."""

        def _seed_warm_android(home: Path, *, revision: int = 7, inv_gen: int = 0) -> SimboxPaths:
            p = SimboxPaths(home=home)
            now_iso = utc_now_iso()
            snap = WarmPoolSnapshot(
                slots=(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        state="warm",
                        revision=revision,
                        inventory_generation=inv_gen,
                        aliases=("pixel9",),
                        identity_unresolved=False,
                        updated_at=now_iso,
                    ),
                ),
                updated_at=now_iso,
            )
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        # (a) Exact R24 #1 race: pixel9 starts warm (identity_unresolved=False, rev=7, inv_gen=0);
        # foreign simlock on emulator-5556 forces acquire to probe inventory; acquire observes
        # emulator-5554 while concurrent reconcile_warm_pool observes replacement emulator-5556
        # without changing state, identity_unresolved, or revision -> advances inventory_generation
        # -> Pass 2 refuses with stale_inventory!
        paths_race = _seed_warm_android(tmp_path / "simbox-r24-invgen-race", revision=7, inv_gen=0)
        acquire_simlock_lease(
            paths_race,
            "emulator-5556",
            owner="foreign-ci",
            ttl_seconds=300,
            prefer_builtin=True,
        )

        reconcile_drv = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
            devices={"pixel9": {"name": "pixel9", "state": "running", "serial": "emulator-5556"}},
        )
        reconcile_ran = False

        class _RacingAcquireDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                nonlocal reconcile_ran
                self.calls.append(("list_devices", (), {}))
                if not reconcile_ran:
                    reconcile_ran = True
                    rec = reconcile_warm_pool(
                        paths_race, drivers={BackendKind.ANDROID: reconcile_drv}
                    )
                    rec_slot = rec.get_slot(BackendKind.ANDROID, "pixel9")
                    assert rec_slot is not None
                    assert rec_slot.state == "warm"
                    assert rec_slot.identity_unresolved is False
                    assert rec_slot.revision == 7
                    assert rec_slot.inventory_generation == 1
                return [{"name": "pixel9", "state": "running", "serial": "emulator-5554"}]

        race_drv = _RacingAcquireDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        res_race = acquire_warm_slot(
            paths_race,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="ci-a",
            auto_warm=False,
            driver=race_drv,
        )
        assert reconcile_ran is True
        assert res_race.ok is False
        assert res_race.transition == "stale_inventory"
        assert res_race.data.get("stale_inventory") is True
        assert res_race.data.get("pre_probe_inventory_generation") == 0
        assert res_race.data.get("current_inventory_generation") == 1
        assert [c for c in race_drv.calls if c[0] == "boot_device"] == []
        after_race = get_warm_pool_status(paths_race).get_slot(BackendKind.ANDROID, "pixel9")
        assert after_race is not None
        assert after_race.state == "warm"
        assert after_race.lease_owner is None
        assert after_race.revision == 7
        assert after_race.inventory_generation == 1

        # (b) Sibling race on active leased Android slot (reentrant renewal): reconcile observes
        # replacement emulator-5556 without changing state='leased' or revision -> bumps
        # inventory_generation -> stale_inventory refusal before Step 4 renewal!
        paths_renew = SimboxPaths(home=tmp_path / "simbox-r24-invgen-renew")
        now_iso = utc_now_iso()
        future_iso = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        snap_renew = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="leased",
                    lease_owner="ci-a",
                    lease_id="wpl-r24-active",
                    lease_expires_at=future_iso,
                    revision=7,
                    lease_generation=2,
                    inventory_generation=4,
                    aliases=("pixel9",),
                    identity_unresolved=False,
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_renew = warm_pool_state_path(paths_renew)
        sf_renew.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_renew.write_text(json.dumps(snap_renew.to_dict()), encoding="utf-8")
        os.chmod(sf_renew, 0o600)
        acquire_simlock_lease(
            paths_renew,
            "emulator-5556",
            owner="foreign-ci",
            ttl_seconds=300,
            prefer_builtin=True,
        )
        renew_reconcile_ran = False

        class _RacingRenewDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                nonlocal renew_reconcile_ran
                self.calls.append(("list_devices", (), {}))
                if not renew_reconcile_ran:
                    renew_reconcile_ran = True
                    rec = reconcile_warm_pool(
                        paths_renew, drivers={BackendKind.ANDROID: reconcile_drv}
                    )
                    rec_slot = rec.get_slot(BackendKind.ANDROID, "pixel9")
                    assert rec_slot is not None
                    assert rec_slot.state == "leased"
                    assert rec_slot.revision == 7
                    assert rec_slot.inventory_generation == 5
                return [{"name": "pixel9", "state": "running", "serial": "emulator-5554"}]

        res_renew = acquire_warm_slot(
            paths_renew,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="ci-a",
            reentrant=True,
            auto_warm=False,
            driver=_RacingRenewDriver(
                BackendKind.ANDROID,
                provenance=HardwareProvenance.ANDROID_HOST,
            ),
        )
        assert renew_reconcile_ran is True
        assert res_renew.ok is False
        assert res_renew.transition == "stale_inventory"
        assert res_renew.data.get("pre_probe_inventory_generation") == 4
        assert res_renew.data.get("current_inventory_generation") == 5

        # (c) Positive control: unchanged inventory_generation grants normally AND preserves
        # inventory_generation monotonically across acquire, renew, release, and cool!
        paths_ok = _seed_warm_android(tmp_path / "simbox-r24-invgen-ok", revision=7, inv_gen=5)
        acquire_simlock_lease(
            paths_ok,
            "emulator-5556",
            owner="foreign-ci",
            ttl_seconds=300,
            prefer_builtin=True,
        )
        ok_drv = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
            devices={"pixel9": {"name": "pixel9", "state": "running", "serial": "emulator-5554"}},
        )
        res_ok = acquire_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="ci-a",
            auto_warm=False,
            driver=ok_drv,
        )
        assert res_ok.ok is True
        assert res_ok.transition == "acquired"
        assert res_ok.slot is not None
        assert res_ok.slot.inventory_generation == 5

        res_rel = release_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="ci-a",
            cool_after=False,
        )
        assert res_rel.ok is True
        assert res_rel.slot is not None
        assert res_rel.slot.inventory_generation == 5

        res_cool = cool_pool_device(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=ok_drv,
        )
        assert res_cool.ok is True
        assert res_cool.slot is not None
        assert res_cool.slot.inventory_generation == 5

    def test_reconcile_separates_primary_uuid_readiness_from_multi_uuid_cooldown_coverage(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R24 #2: UUID-keyed multi-UUID row isolates primary A readiness from B."""
        uuid_a = "aaaaaaaa-1111-4222-8333-aaaaaaaaaaaa"
        uuid_b = "bbbbbbbb-1111-4222-8333-bbbbbbbbbbbb"
        now_iso = utc_now_iso()
        future_iso = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        def _seed_slot(home: Path, slot: WarmPoolSlot) -> SimboxPaths:
            p = SimboxPaths(home=home)
            snap = WarmPoolSnapshot(slots=(slot,), updated_at=now_iso)
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        # Case 1: No cooldown pending, A=Booted, B=Shutdown -> reconciles A as warm (NOT cold!),
        # and subsequent auto_warm=False acquire of A succeeds!
        paths_c1 = _seed_slot(
            tmp_path / "simbox-r24-uuid-c1",
            WarmPoolSlot(
                slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_a),
                device_name=uuid_a,
                backend=BackendKind.MAC_NATIVE,
                state="warm",
                aliases=(uuid_b,),
                identity_unresolved=False,
                cooling_pending=False,
                updated_at=now_iso,
            ),
        )
        drv_c1 = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "sim-a", "udid": uuid_a, "state": "Booted"},
                uuid_b: {"name": "sim-b", "udid": uuid_b, "state": "Shutdown"},
            },
        )
        rec_c1 = reconcile_warm_pool(paths_c1, drivers={BackendKind.MAC_NATIVE: drv_c1})
        slot_c1 = rec_c1.get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert slot_c1 is not None
        assert slot_c1.state == "warm"
        assert slot_c1.identity_unresolved is False
        assert slot_c1.canonical_uuid() == uuid_a

        acq_c1 = acquire_warm_slot(
            paths_c1,
            device_name=uuid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="ci-a",
            auto_warm=False,
            driver=drv_c1,
        )
        assert acq_c1.ok is True
        assert acq_c1.transition == "acquired"
        assert acq_c1.slot is not None
        assert acq_c1.slot.canonical_uuid() == uuid_a

        # Case 2: Active lease on A, A=Shutdown, B=Booted -> reconciles A as cold (NEVER tricked
        # by B=Booted into leaving A as 'leased'!), while preserving lease credentials & aliases!
        paths_c2 = _seed_slot(
            tmp_path / "simbox-r24-uuid-c2",
            WarmPoolSlot(
                slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_a),
                device_name=uuid_a,
                backend=BackendKind.MAC_NATIVE,
                state="leased",
                lease_owner="ci-a",
                lease_id="wpl-r24-lease-a",
                lease_expires_at=future_iso,
                aliases=(uuid_b,),
                updated_at=now_iso,
            ),
        )
        drv_c2 = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "sim-a", "udid": uuid_a, "state": "Shutdown"},
                uuid_b: {"name": "sim-b", "udid": uuid_b, "state": "Booted"},
            },
        )
        rec_c2 = reconcile_warm_pool(paths_c2, drivers={BackendKind.MAC_NATIVE: drv_c2})
        slot_c2 = rec_c2.get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert slot_c2 is not None
        assert slot_c2.state == "cold"
        assert slot_c2.lease_owner == "ci-a"
        assert slot_c2.lease_id == "wpl-r24-lease-a"
        assert {uuid_a, uuid_b}.issubset(set(slot_c2.all_aliases()))

        # Case 2 inverse control: Active lease on A, A=Booted, B=Shutdown -> keeps state='leased'!
        rec_c2_inv = reconcile_warm_pool(paths_c2, drivers={BackendKind.MAC_NATIVE: drv_c1})
        slot_c2_inv = rec_c2_inv.get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert slot_c2_inv is not None
        assert slot_c2_inv.state == "leased"
        assert slot_c2_inv.lease_id == "wpl-r24-lease-a"
        assert {uuid_a, uuid_b}.issubset(set(slot_c2_inv.all_aliases()))

        # Case 3 & 4: Interrupted/pending cooldown on A with alias B:
        # Case 3: A=Shutdown, B=Booted -> keeps interrupted error, cooling_pending=True, both UUIDs!
        paths_c34 = _seed_slot(
            tmp_path / "simbox-r24-uuid-c34",
            WarmPoolSlot(
                slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_a),
                device_name=uuid_a,
                backend=BackendKind.MAC_NATIVE,
                state="cooling",
                pending_op="cooling",
                pending_op_id="wpop-r24-cool",
                pending_op_pid=None,
                pending_op_host=None,
                aliases=(uuid_b,),
                cooling_pending=True,
                updated_at=now_iso,
            ),
        )
        rec_c3 = reconcile_warm_pool(paths_c34, drivers={BackendKind.MAC_NATIVE: drv_c2})
        slot_c3 = rec_c3.get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert slot_c3 is not None
        assert slot_c3.pending_op is None
        assert slot_c3.state == "cold"
        assert slot_c3.cooling_pending is True
        assert slot_c3.identity_unresolved is True
        assert slot_c3.last_error is not None
        assert "interrupted cooling" in slot_c3.last_error.lower()
        assert {uuid_a, uuid_b}.issubset(set(slot_c3.all_aliases()))

        # Case 4: Both A=Shutdown and B=Shutdown -> clears error AND cooling_pending!
        drv_c4 = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                uuid_a: {"name": "sim-a", "udid": uuid_a, "state": "Shutdown"},
                uuid_b: {"name": "sim-b", "udid": uuid_b, "state": "Shutdown"},
            },
        )
        rec_c4 = reconcile_warm_pool(paths_c34, drivers={BackendKind.MAC_NATIVE: drv_c4})
        slot_c4 = rec_c4.get_slot(BackendKind.MAC_NATIVE, uuid_a)
        assert slot_c4 is not None
        assert slot_c4.state == "cold"
        assert slot_c4.cooling_pending is False
        assert slot_c4.last_error is None
        assert slot_c4.identity_unresolved is False
        assert slot_c4.canonical_uuid() == uuid_a

    def test_android_post_boot_resolved_serial_excludes_superseded_serial_from_simlock_check(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R24 #3: Verified post-boot Android serial excludes superseded boot serial."""

        class _PostBootResolvedAndroidDriver(_FakeDriver):
            def __init__(self, *, post_rows: list[dict[str, Any]] | None) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._post_rows = post_rows
                self._booted = False

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if not self._booted:
                    return [{"name": "pixel9", "state": "Stopped"}]
                if self._post_rows is None:
                    raise FabricError("adb inventory failed")
                return [dict(r) for r in self._post_rows]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                self._booted = True
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail="Booted (ambiguous transient serial)",
                    data={"ambiguous": True, "serial": "emulator-5554"},
                )

        # (a) Boot reports ambiguous=True with emulator-5554, follow-up confirms pixel9 running
        # ONLY on emulator-5556, foreign simlock exists on superseded emulator-5554 -> SUCCEEDS!
        paths_a = SimboxPaths(home=tmp_path / "simbox-r24-serial-a")
        acquire_simlock_lease(
            paths_a,
            "emulator-5554",
            owner="other-owner",
            ttl_seconds=300,
            prefer_builtin=True,
        )
        drv_a = _PostBootResolvedAndroidDriver(
            post_rows=[{"name": "pixel9", "state": "running", "serial": "emulator-5556"}]
        )
        res_a = acquire_warm_slot(
            paths_a,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="ci-a",
            driver=drv_a,
        )
        assert res_a.ok is True
        assert res_a.state == "leased"
        assert res_a.slot is not None
        assert res_a.slot.lease_owner == "ci-a"
        assert res_a.slot.identity_unresolved is False

        # (b) Same flow, foreign simlock exists on VERIFIED emulator-5556 -> REFUSES!
        paths_b = SimboxPaths(home=tmp_path / "simbox-r24-serial-b")
        acquire_simlock_lease(
            paths_b,
            "emulator-5556",
            owner="other-owner",
            ttl_seconds=300,
            prefer_builtin=True,
        )
        drv_b = _PostBootResolvedAndroidDriver(
            post_rows=[{"name": "pixel9", "state": "running", "serial": "emulator-5556"}]
        )
        res_b = acquire_warm_slot(
            paths_b,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="ci-a",
            driver=drv_b,
        )
        assert res_b.ok is False
        assert res_b.transition == "refused_simlock"
        slot_b = get_warm_pool_status(paths_b).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_b is not None
        assert slot_b.lease_owner is None

        # (c) Same ambiguous boot, follow-up fails to resolve ambiguity -> REFUSES!
        paths_c_dup = SimboxPaths(home=tmp_path / "simbox-r24-serial-c-dup")
        drv_c_dup = _PostBootResolvedAndroidDriver(
            post_rows=[
                {
                    "name": "pixel9",
                    "state": "offline",
                    "ambiguous": True,
                    "serials": ["emulator-5554", "emulator-5556"],
                }
            ]
        )
        res_c_dup = acquire_warm_slot(
            paths_c_dup,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="ci-a",
            driver=drv_c_dup,
        )
        assert res_c_dup.ok is False
        assert res_c_dup.transition == "identity_unresolved"
        slot_c_dup = get_warm_pool_status(paths_c_dup).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_c_dup is not None
        assert slot_c_dup.state == "cold"
        assert slot_c_dup.identity_unresolved is True
        assert slot_c_dup.lease_owner is None

        paths_c_err = SimboxPaths(home=tmp_path / "simbox-r24-serial-c-err")
        drv_c_err = _PostBootResolvedAndroidDriver(post_rows=None)
        res_c_err = acquire_warm_slot(
            paths_c_err,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="ci-a",
            driver=drv_c_err,
        )
        assert res_c_err.ok is False
        assert res_c_err.transition == "identity_unresolved"
        slot_c_err = get_warm_pool_status(paths_c_err).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_c_err is not None
        assert slot_c_err.state == "cold"
        assert slot_c_err.identity_unresolved is True
        assert slot_c_err.lease_owner is None


class TestWarmPoolRound25Regressions:
    def test_android_simlock_narrowing_requires_inventory_identified_serial(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R25 #1: Narrow commit simlock check ONLY when inventory named the serial."""

        class _SerialMoveAndroidDriver(_FakeDriver):
            def __init__(
                self,
                target_paths: SimboxPaths,
                *,
                foreign_simlock_serial: str,
                post_rows: list[dict[str, Any]] | None,
            ) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._target_paths = target_paths
                self._foreign_simlock_serial = foreign_simlock_serial
                self._post_rows = post_rows
                self._booted = False

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if not self._booted:
                    return [{"name": "pixel9", "state": "running", "serial": "emulator-5554"}]
                if self._post_rows is None:
                    raise FabricError("adb follow-up probe failed")
                return [dict(r) for r in self._post_rows]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                self._booted = True
                # Install foreign simlock AFTER admission probe, BEFORE Phase 3 commit.
                acquire_simlock_lease(
                    self._target_paths,
                    self._foreign_simlock_serial,
                    owner="foreign-ci",
                    ttl_seconds=300,
                    prefer_builtin=True,
                )
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail="Booted on emulator-5556",
                    data={"serial": "emulator-5556"},
                )

        # (a) Admission sees emulator-5554, boot reports emulator-5556, follow-up inventory reports
        # running WITHOUT a serial while foreign simlock exists on emulator-5554 -> retains
        # emulator-5554 in commit simlock check and REFUSES with refused_simlock!
        paths_noserial = SimboxPaths(home=tmp_path / "simbox-r25-noserial")
        drv_noserial = _SerialMoveAndroidDriver(
            paths_noserial,
            foreign_simlock_serial="emulator-5554",
            post_rows=[{"name": "pixel9", "state": "running"}],
        )
        res_noserial = acquire_warm_slot(
            paths_noserial,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="ci-a",
            driver=drv_noserial,
        )
        assert sum(1 for c in drv_noserial.calls if c[0] == "boot_device") == 1
        assert sum(1 for c in drv_noserial.calls if c[0] == "list_devices") == 2
        assert res_noserial.ok is False
        assert res_noserial.transition == "refused_simlock"
        slot_noserial = get_warm_pool_status(paths_noserial).get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_noserial is not None
        assert slot_noserial.lease_owner is None

        # (b) Same setup when follow-up inventory explicitly names emulator-5556
        # (serial_from_inventory=True) -> narrows to emulator-5556 and SUCCEEDS even with foreign
        # simlock on superseded emulator-5554!
        paths_named = SimboxPaths(home=tmp_path / "simbox-r25-named-ok")
        drv_named = _SerialMoveAndroidDriver(
            paths_named,
            foreign_simlock_serial="emulator-5554",
            post_rows=[{"name": "pixel9", "state": "running", "serial": "emulator-5556"}],
        )
        res_named = acquire_warm_slot(
            paths_named,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="ci-a",
            driver=drv_named,
        )
        assert sum(1 for c in drv_named.calls if c[0] == "boot_device") == 1
        assert sum(1 for c in drv_named.calls if c[0] == "list_devices") == 2
        assert res_named.ok is True
        assert res_named.state == "leased"
        assert res_named.slot is not None
        assert res_named.slot.lease_owner == "ci-a"
        assert res_named.slot.identity_unresolved is False

        # (b2) Inverse control: follow-up inventory explicitly names emulator-5556 while foreign
        # simlock exists on verified emulator-5556 -> REFUSES with refused_simlock!
        paths_named_blocked = SimboxPaths(home=tmp_path / "simbox-r25-named-blocked")
        drv_named_blocked = _SerialMoveAndroidDriver(
            paths_named_blocked,
            foreign_simlock_serial="emulator-5556",
            post_rows=[{"name": "pixel9", "state": "running", "serial": "emulator-5556"}],
        )
        res_named_blocked = acquire_warm_slot(
            paths_named_blocked,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="ci-a",
            driver=drv_named_blocked,
        )
        assert res_named_blocked.ok is False
        assert res_named_blocked.transition == "refused_simlock"
        slot_named_blocked = get_warm_pool_status(paths_named_blocked).get_slot(
            BackendKind.ANDROID, "pixel9"
        )
        assert slot_named_blocked is not None
        assert slot_named_blocked.lease_owner is None

        # (c) Probe-error fallback control: follow-up inventory fails -> serial_from_inventory is
        # False -> retains emulator-5554 and REFUSES foreign simlock on emulator-5554!
        paths_probe_err = SimboxPaths(home=tmp_path / "simbox-r25-probe-err")
        drv_probe_err = _SerialMoveAndroidDriver(
            paths_probe_err,
            foreign_simlock_serial="emulator-5554",
            post_rows=None,
        )
        res_probe_err = acquire_warm_slot(
            paths_probe_err,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="ci-a",
            driver=drv_probe_err,
        )
        assert res_probe_err.ok is False
        assert res_probe_err.transition == "refused_simlock"

    def test_reconcile_retries_generation_only_mismatch_and_skips_semantic_mutations(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R25 #2: Retry generation-only mismatch; skip semantic changes; warn at cap."""
        now_iso = utc_now_iso()
        uuid_a = "aaaaaaaa-2525-4525-8525-aaaaaaaaaaaa"

        def _seed_pool(home: Path, slots: tuple[WarmPoolSlot, ...]) -> SimboxPaths:
            p = SimboxPaths(home=home)
            snap = WarmPoolSnapshot(slots=slots, updated_at=now_iso)
            sf = warm_pool_state_path(p)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
            os.chmod(sf, 0o600)
            return p

        # (a) Exact overlapping-reconcile race: warm pixel9 + sibling warm mac-native sim-a.
        # During Reconcile B's Pass 0 Android probe (seeing 2 running serials!), Reconcile A sees
        # 1 running serial and commits a generation-only bump (rev=7 unchanged, inv_gen 0 -> 1).
        # B commits sim-a once (NOT re-probed!), detects generation-only mismatch on pixel9,
        # re-probes ONLY Android with fresh baseline, and commits cold + identity_unresolved=True!
        paths_race = _seed_pool(
            tmp_path / "simbox-r25-gen-retry",
            (
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="warm",
                    revision=7,
                    inventory_generation=0,
                    aliases=("pixel9",),
                    identity_unresolved=False,
                    updated_at=now_iso,
                ),
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_a),
                    device_name=uuid_a,
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    revision=1,
                    aliases=(uuid_a, "sim-a"),
                    updated_at=now_iso,
                ),
            ),
        )
        mac_drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_a: {"name": "sim-a", "udid": uuid_a, "state": "Booted"}},
        )
        reconcile_a_drv = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
            devices={"pixel9": {"name": "pixel9", "state": "running", "serial": "emulator-5554"}},
        )
        overlap_injected = False

        class _OverlappingReconcileBDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                nonlocal overlap_injected
                self.calls.append(("list_devices", (), {}))
                if not overlap_injected:
                    overlap_injected = True
                    rec_a = reconcile_warm_pool(
                        paths_race,
                        drivers={BackendKind.ANDROID: reconcile_a_drv},
                        backends=[BackendKind.ANDROID],
                    )
                    slot_a = rec_a.get_slot(BackendKind.ANDROID, "pixel9")
                    assert slot_a is not None
                    assert slot_a.state == "warm"
                    assert slot_a.revision == 7
                    assert slot_a.inventory_generation == 1
                    # First probe returns 1 running instance; retry probe returns 2 duplicates
                    # so the test proves reconciliation actually commits the retry observation!
                    return [{"name": "pixel9", "state": "running", "serial": "emulator-5554"}]
                return [
                    {
                        "name": "pixel9",
                        "state": "offline",
                        "ambiguous": True,
                        "serials": ["emulator-5554", "emulator-5556"],
                    }
                ]

        android_b_drv = _OverlappingReconcileBDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        rec_b = reconcile_warm_pool(
            paths_race,
            drivers={
                BackendKind.ANDROID: android_b_drv,
                BackendKind.MAC_NATIVE: mac_drv,
            },
        )
        assert overlap_injected is True
        # Already-committed MAC_NATIVE backend is NOT re-probed on retry!
        assert sum(1 for c in mac_drv.calls if c[0] == "list_devices") == 1
        assert sum(1 for c in android_b_drv.calls if c[0] == "list_devices") == 2
        slot_b = rec_b.get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_b is not None
        assert slot_b.state == "cold"
        assert slot_b.identity_unresolved is True
        assert slot_b.revision == 8
        assert slot_b.inventory_generation == 2
        assert rec_b.warnings == ()

        # Cached acquire must now refuse because duplicate-instance observation was persisted!
        cached_acq = acquire_warm_slot(
            paths_race,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="ci-a",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert cached_acq.ok is False

        # (b) Semantic mutation control: concurrent acquire bumps revision -> Reconcile B skips
        # WITHOUT retrying and NEVER overwrites the newly granted lease!
        paths_sem = _seed_pool(
            tmp_path / "simbox-r25-semantic-skip",
            (
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="warm",
                    revision=7,
                    inventory_generation=0,
                    aliases=("pixel9",),
                    identity_unresolved=False,
                    updated_at=now_iso,
                ),
            ),
        )
        semantic_mutated = False

        class _SemanticRaceDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                nonlocal semantic_mutated
                self.calls.append(("list_devices", (), {}))
                if not semantic_mutated:
                    semantic_mutated = True
                    granted = acquire_warm_slot(
                        paths_sem,
                        device_name="pixel9",
                        backend=BackendKind.ANDROID,
                        owner="ci-winner",
                        auto_warm=False,
                        registry=DriverRegistry(),
                    )
                    assert granted.ok is True
                    assert granted.slot is not None
                    assert granted.slot.revision == 8
                return [{"name": "pixel9", "state": "Stopped"}]

        sem_drv = _SemanticRaceDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        rec_sem = reconcile_warm_pool(paths_sem, drivers={BackendKind.ANDROID: sem_drv})
        assert semantic_mutated is True
        assert sum(1 for c in sem_drv.calls if c[0] == "list_devices") == 1
        slot_sem = rec_sem.get_slot(BackendKind.ANDROID, "pixel9")
        assert slot_sem is not None
        assert slot_sem.state == "leased"
        assert slot_sem.lease_owner == "ci-winner"
        assert slot_sem.revision == 8

        # (c) Exhausted-retries control: continuous concurrent generation-only bumps on every
        # probe attempt -> stops after 3 total attempts and emits explicit warning!
        paths_exhaust = _seed_pool(
            tmp_path / "simbox-r25-gen-exhaust",
            (
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.ANDROID, "pixel9"),
                    device_name="pixel9",
                    backend=BackendKind.ANDROID,
                    state="warm",
                    revision=7,
                    inventory_generation=0,
                    aliases=("pixel9",),
                    identity_unresolved=False,
                    updated_at=now_iso,
                ),
            ),
        )

        class _PerpetualGenBumpDriver(_FakeDriver):
            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                reconcile_warm_pool(
                    paths_exhaust,
                    drivers={BackendKind.ANDROID: reconcile_a_drv},
                    backends=[BackendKind.ANDROID],
                )
                return [
                    {
                        "name": "pixel9",
                        "state": "offline",
                        "ambiguous": True,
                        "serials": ["emulator-5554", "emulator-5556"],
                    }
                ]

        exhaust_drv = _PerpetualGenBumpDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        rec_exhaust = reconcile_warm_pool(paths_exhaust, drivers={BackendKind.ANDROID: exhaust_drv})
        assert sum(1 for c in exhaust_drv.calls if c[0] == "list_devices") == 3
        assert any(
            "android:pixel9" in w and "reconciliation attempts" in w for w in rec_exhaust.warnings
        )
        persisted_exhaust = get_warm_pool_status(paths_exhaust)
        assert any(
            "android:pixel9" in w and "reconciliation attempts" in w
            for w in persisted_exhaust.warnings
        )


class TestWarmPoolRound26Regressions:
    def test_android_serial_simlock_matching_is_case_insensitive(self, tmp_path: Path) -> None:
        """CodeRabbit R26 #1: Case-insensitive Android serial normalization in simlock matching."""
        now_iso = utc_now_iso()
        future_iso = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        def _seed_qualified_simlock(
            paths: SimboxPaths,
            resource: str,
            *,
            owner: str = "foreign-ci",
            filename: str = "qualified-serial",
        ) -> None:
            leases_dir = paths.home / "interop" / "leases"
            leases_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            lease_path = leases_dir / f"{filename}.json"
            lease_path.write_text(
                json.dumps(
                    {
                        "lease_id": f"slk-r26-{filename}",
                        "resource": resource,
                        "owner": owner,
                        "acquired_at": now_iso,
                        "expires_at": future_iso,
                        "ttl_seconds": 600,
                        "backend_mode": "builtin",
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(lease_path, 0o600)

        class _MixedCaseSerialAndroidDriver(_FakeDriver):
            def __init__(
                self,
                *,
                boot_serial: str,
                post_serial: str,
                boot_ambiguous: bool = True,
            ) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                )
                self._boot_serial = boot_serial
                self._post_serial = post_serial
                self._boot_ambiguous = boot_ambiguous
                self._booted = False

            def list_devices(self) -> list[dict[str, Any]]:
                self.calls.append(("list_devices", (), {}))
                if not self._booted:
                    return [{"name": "pixel9", "state": "Stopped"}]
                return [{"name": "pixel9", "state": "running", "serial": self._post_serial}]

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append(
                    ("boot_device", (device_name,), {"preset": preset, "dry_run": dry_run})
                )
                self._booted = True
                data: dict[str, Any] = {"serial": self._boot_serial}
                if self._boot_ambiguous:
                    data["ambiguous"] = True
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail="Booted",
                    data=data,
                )

        # (a1) Boot reports "emulator-5556", follow-up inventory reports "EMULATOR-5556",
        # foreign simlock holds "android:emulator-5556" -> REFUSES (refused_simlock)!
        paths_qual = SimboxPaths(home=tmp_path / "simbox-r26-qual-lower")
        _seed_qualified_simlock(paths_qual, "android:emulator-5556", filename="android-lower")
        res_qual = acquire_warm_slot(
            paths_qual,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="ci-a",
            driver=_MixedCaseSerialAndroidDriver(
                boot_serial="emulator-5556",
                post_serial="EMULATOR-5556",
            ),
        )
        assert res_qual.ok is False
        assert res_qual.transition == "refused_simlock"

        # (a2) Bare lowercase simlock "emulator-5556" vs uppercase inventory "EMULATOR-5556"
        # -> REFUSES (refused_simlock)!
        paths_bare = SimboxPaths(home=tmp_path / "simbox-r26-bare-lower")
        acquire_simlock_lease(
            paths_bare,
            "emulator-5556",
            owner="foreign-ci",
            ttl_seconds=300,
            prefer_builtin=True,
        )
        res_bare = acquire_warm_slot(
            paths_bare,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="ci-a",
            driver=_MixedCaseSerialAndroidDriver(
                boot_serial="emulator-5556",
                post_serial="EMULATOR-5556",
            ),
        )
        assert res_bare.ok is False
        assert res_bare.transition == "refused_simlock"

        # (a3) Uppercase backend-qualified simlock ("android:EMULATOR-5556" /
        # "ANDROID:emulator-5556") vs lowercase inventory "emulator-5556" -> BOTH REFUSE!
        for label, resource in (
            ("upper-serial", "android:EMULATOR-5556"),
            ("upper-backend", "ANDROID:emulator-5556"),
        ):
            paths_up = SimboxPaths(home=tmp_path / f"simbox-r26-{label}")
            _seed_qualified_simlock(paths_up, resource, filename=label)
            res_up = acquire_warm_slot(
                paths_up,
                device_name="pixel9",
                backend=BackendKind.ANDROID,
                owner="ci-a",
                driver=_MixedCaseSerialAndroidDriver(
                    boot_serial="emulator-5556",
                    post_serial="emulator-5556",
                ),
            )
            assert res_up.ok is False
            assert res_up.transition == "refused_simlock"

        # (a4) Sibling cool check: uppercase inventory "EMULATOR-5556" blocked by lowercase
        # "android:emulator-5556" simlock during cool_pool_device!
        paths_cool = SimboxPaths(home=tmp_path / "simbox-r26-cool-case")
        _seed_qualified_simlock(paths_cool, "android:emulator-5556", filename="cool-lower")
        cool_drv = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
            devices={"pixel9": {"name": "pixel9", "state": "running", "serial": "EMULATOR-5556"}},
        )
        res_cool = cool_pool_device(
            paths_cool,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=cool_drv,
        )
        assert res_cool.ok is False
        assert res_cool.transition == "refused_simlock"
        assert [c for c in cool_drv.calls if c[0] == "stop_device"] == []

        # (b) Positive control: foreign simlock holds "android:emulator-5554" while follow-up
        # inventory confirms "EMULATOR-5556" -> acquire_warm_slot SUCCEEDS!
        paths_ok = SimboxPaths(home=tmp_path / "simbox-r26-other-serial-ok")
        _seed_qualified_simlock(paths_ok, "android:emulator-5554", filename="other-serial")
        res_ok = acquire_warm_slot(
            paths_ok,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            owner="ci-a",
            driver=_MixedCaseSerialAndroidDriver(
                boot_serial="emulator-5556",
                post_serial="EMULATOR-5556",
            ),
        )
        assert res_ok.ok is True
        assert res_ok.state == "leased"
        assert res_ok.slot is not None
        assert res_ok.slot.lease_owner == "ci-a"
        assert res_ok.slot.identity_unresolved is False


class TestWarmPoolRound27Regressions:
    def test_android_cooling_guard_blocks_mixed_case_direct_simlock_and_respects_legacy_file(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R27 #1: Cooling guard & direct built-in simlock contend on one serial key."""
        now_iso = utc_now_iso()
        future_iso = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

        # 1. End-to-end Android cooling on emulator-5556 blocks concurrent EMULATOR-5556 and
        # Emulator-5556 direct built-in simlock grants during in-flight stop, allows emulator-5558
        # concurrently, stores only one canonical emulator-5556.json, and unblocks after cool!
        paths = SimboxPaths(home=tmp_path / "simbox-r27-cool-serial-guard")
        in_flight_checked = False

        class _InFlightContentionAndroidDriver(_FakeDriver):
            def __init__(self, target_paths: SimboxPaths) -> None:
                super().__init__(
                    BackendKind.ANDROID,
                    provenance=HardwareProvenance.ANDROID_HOST,
                    devices={
                        "pixel9": {
                            "name": "pixel9",
                            "state": "running",
                            "serial": "EMULATOR-5556",
                        }
                    },
                )
                self._target_paths = target_paths

            def stop_device(
                self,
                device_name: str,
                *,
                dry_run: bool = False,
                expected_serials: Collection[str] | None = None,
            ) -> DriverActionResult:
                nonlocal in_flight_checked
                leases_dir = self._target_paths.home / "interop" / "leases"
                # Cooling guard uses canonical emulator-5556.json (case-insensitive-FS safe check).
                serial_entries = [
                    p.name for p in leases_dir.iterdir() if p.name.lower() == "emulator-5556.json"
                ]
                assert serial_entries == ["emulator-5556.json"]
                with pytest.raises(FabricError, match="already leased"):
                    acquire_simlock_lease(
                        self._target_paths,
                        "EMULATOR-5556",
                        owner="foreign-ci",
                        ttl_seconds=60,
                        prefer_builtin=True,
                    )
                with pytest.raises(FabricError, match="already leased"):
                    acquire_simlock_lease(
                        self._target_paths,
                        "Emulator-5556",
                        owner="foreign-ci",
                        ttl_seconds=60,
                        prefer_builtin=True,
                    )
                # Distinct serial emulator-5558 remains completely independent during cooling!
                other = acquire_simlock_lease(
                    self._target_paths,
                    "emulator-5558",
                    owner="foreign-ci",
                    ttl_seconds=60,
                    prefer_builtin=True,
                )
                assert other.active is True
                in_flight_checked = True
                return super().stop_device(
                    device_name,
                    dry_run=dry_run,
                    expected_serials=expected_serials,
                )

        drv = _InFlightContentionAndroidDriver(paths)
        res_cool = cool_pool_device(
            paths,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv,
        )
        assert in_flight_checked is True
        assert res_cool.ok is True
        assert res_cool.state == "cold"

        # Once cooling completes and releases its guard, direct EMULATOR-5556 grant succeeds!
        post_lease = acquire_simlock_lease(
            paths,
            "EMULATOR-5556",
            owner="foreign-ci",
            ttl_seconds=60,
            prefer_builtin=True,
        )
        assert post_lease.active is True

        # 2. Pre-existing legacy EMULATOR-5556.json on disk blocks Android cooling of emulator-5556!
        paths_legacy = SimboxPaths(home=tmp_path / "simbox-r27-legacy-cool-block")
        legacy_dir = paths_legacy.home / "interop" / "leases"
        legacy_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        legacy_file = legacy_dir / "EMULATOR-5556.json"
        legacy_file.write_text(
            json.dumps(
                {
                    "lease_id": "lease-legacy-r27",
                    "resource": "EMULATOR-5556",
                    "owner": "foreign-ci",
                    "acquired_at": now_iso,
                    "expires_at": future_iso,
                    "ttl_seconds": 600,
                    "backend_mode": "builtin",
                }
            ),
            encoding="utf-8",
        )
        os.chmod(legacy_file, 0o600)

        drv_legacy = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
            devices={"pixel9": {"name": "pixel9", "state": "running", "serial": "emulator-5556"}},
        )
        res_legacy = cool_pool_device(
            paths_legacy,
            device_name="pixel9",
            backend=BackendKind.ANDROID,
            driver=drv_legacy,
        )
        assert res_legacy.ok is False
        assert res_legacy.transition == "refused_simlock"
        assert [c for c in drv_legacy.calls if c[0] == "stop_device"] == []

    def test_non_android_emulator_named_slots_stay_case_sensitive_while_uuids_fold(
        self, tmp_path: Path
    ) -> None:
        """CodeRabbit R27 #2: Only Android folds emulator-<digits>; non-Android names stay exact."""
        now_iso = utc_now_iso()
        paths = SimboxPaths(home=tmp_path / "simbox-r27-non-android-case")
        warm_upper = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_KVM_VM, "EMULATOR-5556"),
            device_name="EMULATOR-5556",
            backend=BackendKind.LINUX_KVM_VM,
            state="warm",
            revision=2,
            aliases=("EMULATOR-5556",),
            updated_at=now_iso,
        )
        cold_lower = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_KVM_VM, "emulator-5556"),
            device_name="emulator-5556",
            backend=BackendKind.LINUX_KVM_VM,
            state="cold",
            revision=1,
            aliases=("emulator-5556",),
            updated_at=now_iso,
        )
        snap = WarmPoolSnapshot(slots=(warm_upper, cold_lower), updated_at=now_iso)
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
        os.chmod(sf, 0o600)

        # (a) Cached acquire without driver for "emulator-5556" on LINUX_KVM_VM MUST NOT lease
        # the warm "EMULATOR-5556" slot!
        res_no_drv = acquire_warm_slot(
            paths,
            device_name="emulator-5556",
            backend=BackendKind.LINUX_KVM_VM,
            owner="ci-a",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert res_no_drv.ok is False
        assert res_no_drv.transition == "not_warm"
        assert res_no_drv.slot_id == canonical_slot_id(BackendKind.LINUX_KVM_VM, "emulator-5556")
        upper_after = get_warm_pool_status(paths).get_slot(
            BackendKind.LINUX_KVM_VM, "EMULATOR-5556"
        )
        assert upper_after is not None
        assert upper_after.state == "warm"
        assert upper_after.lease_owner is None

        # (b) With live driver reporting EMULATOR-5556 running and emulator-5556 stopped,
        # requesting "emulator-5556" still refuses with not_warm and leaves EMULATOR-5556 warm!
        kvm_drv = _FakeDriver(
            BackendKind.LINUX_KVM_VM,
            provenance=HardwareProvenance.LINUX_KVM,
            devices={
                "EMULATOR-5556": {"name": "EMULATOR-5556", "state": "running"},
                "emulator-5556": {"name": "emulator-5556", "state": "stopped"},
            },
        )
        res_with_drv = acquire_warm_slot(
            paths,
            device_name="emulator-5556",
            backend=BackendKind.LINUX_KVM_VM,
            owner="ci-a",
            auto_warm=False,
            driver=kvm_drv,
        )
        assert res_with_drv.ok is False
        assert res_with_drv.transition == "not_warm"
        assert res_with_drv.slot_id == canonical_slot_id(BackendKind.LINUX_KVM_VM, "emulator-5556")

        # (c) Exact request for "EMULATOR-5556" selects and leases the warm EMULATOR-5556 slot!
        res_exact = acquire_warm_slot(
            paths,
            device_name="EMULATOR-5556",
            backend=BackendKind.LINUX_KVM_VM,
            owner="ci-a",
            auto_warm=False,
            driver=kvm_drv,
        )
        assert res_exact.ok is True
        assert res_exact.transition == "acquired"
        assert res_exact.slot_id == canonical_slot_id(BackendKind.LINUX_KVM_VM, "EMULATOR-5556")
        assert res_exact.slot is not None
        assert res_exact.slot.lease_owner == "ci-a"

        # (d) Backend-qualified simlock on linux-kvm-vm:EMULATOR-5556 stays case-sensitive and
        # does NOT block linux-kvm-vm:emulator-5556!
        paths_qual = SimboxPaths(home=tmp_path / "simbox-r27-non-android-qual-simlock")
        future_iso = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
        leases_dir = paths_qual.home / "interop" / "leases"
        leases_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        qual_file = leases_dir / "kvm-upper.json"
        qual_file.write_text(
            json.dumps(
                {
                    "lease_id": "lease-kvm-upper",
                    "resource": "linux-kvm-vm:EMULATOR-5556",
                    "owner": "foreign-ci",
                    "acquired_at": now_iso,
                    "expires_at": future_iso,
                    "ttl_seconds": 600,
                    "backend_mode": "builtin",
                }
            ),
            encoding="utf-8",
        )
        os.chmod(qual_file, 0o600)
        snap_q = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.LINUX_KVM_VM, "emulator-5556"),
                    device_name="emulator-5556",
                    backend=BackendKind.LINUX_KVM_VM,
                    state="warm",
                    revision=1,
                    aliases=("emulator-5556",),
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_q = warm_pool_state_path(paths_qual)
        sf_q.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_q.write_text(json.dumps(snap_q.to_dict()), encoding="utf-8")
        os.chmod(sf_q, 0o600)
        res_q = acquire_warm_slot(
            paths_qual,
            device_name="emulator-5556",
            backend=BackendKind.LINUX_KVM_VM,
            owner="ci-a",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert res_q.ok is True
        assert res_q.transition == "acquired"

        # (e) UUID matching remains case-insensitive on non-Android backends (e.g. MAC_NATIVE)!
        uuid_lower = "cccccccc-2727-4727-8727-cccccccccccc"
        uuid_upper = uuid_lower.upper()
        paths_uuid = SimboxPaths(home=tmp_path / "simbox-r27-uuid-case-mac")
        snap_u = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uuid_lower),
                    device_name=uuid_lower,
                    backend=BackendKind.MAC_NATIVE,
                    state="warm",
                    revision=1,
                    aliases=(uuid_lower, "sim-c"),
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_u = warm_pool_state_path(paths_uuid)
        sf_u.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_u.write_text(json.dumps(snap_u.to_dict()), encoding="utf-8")
        os.chmod(sf_u, 0o600)
        mac_drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_lower: {"name": "sim-c", "udid": uuid_lower, "state": "Booted"}},
        )
        res_u = acquire_warm_slot(
            paths_uuid,
            device_name=uuid_upper,
            backend=BackendKind.MAC_NATIVE,
            owner="ci-a",
            auto_warm=False,
            driver=mac_drv,
        )
        assert res_u.ok is True
        assert res_u.transition == "acquired"
        assert res_u.slot is not None
        assert res_u.slot.canonical_uuid() == uuid_lower

        # (f) CodeRabbit R28 #7: Exercise live inventory comparison with a driver (bypassing
        # cached KVM rows) — reconcile_warm_pool and unseeded acquire MUST call list_devices()
        # and only match exact non-Android names!
        paths_live = SimboxPaths(home=tmp_path / "simbox-r28-kvm-live-probe")
        snap_cold = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.LINUX_KVM_VM, "EMULATOR-5556"),
                    device_name="EMULATOR-5556",
                    backend=BackendKind.LINUX_KVM_VM,
                    state="cold",
                    revision=1,
                    aliases=("EMULATOR-5556",),
                    updated_at=now_iso,
                ),
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.LINUX_KVM_VM, "emulator-5556"),
                    device_name="emulator-5556",
                    backend=BackendKind.LINUX_KVM_VM,
                    state="cold",
                    revision=1,
                    aliases=("emulator-5556",),
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_live = warm_pool_state_path(paths_live)
        sf_live.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_live.write_text(json.dumps(snap_cold.to_dict()), encoding="utf-8")
        os.chmod(sf_live, 0o600)

        live_kvm_drv = _FakeDriver(
            BackendKind.LINUX_KVM_VM,
            provenance=HardwareProvenance.LINUX_KVM,
            devices={
                "EMULATOR-5556": {"name": "EMULATOR-5556", "state": "running"},
                "emulator-5556": {"name": "emulator-5556", "state": "stopped"},
            },
        )
        rec_live = reconcile_warm_pool(paths_live, drivers={BackendKind.LINUX_KVM_VM: live_kvm_drv})
        assert sum(1 for c in live_kvm_drv.calls if c[0] == "list_devices") == 1
        rec_upper = rec_live.get_slot(BackendKind.LINUX_KVM_VM, "EMULATOR-5556")
        rec_lower = rec_live.get_slot(BackendKind.LINUX_KVM_VM, "emulator-5556")
        assert rec_upper is not None and rec_upper.state == "warm"
        assert rec_lower is not None and rec_lower.state == "cold"

        # Unseeded pool with auto_warm=True must probe list_devices() and boot emulator-5556
        # (never treating running EMULATOR-5556 as already-warm for emulator-5556!).
        paths_unseeded = SimboxPaths(home=tmp_path / "simbox-r28-kvm-unseeded")
        unseeded_drv = _FakeDriver(
            BackendKind.LINUX_KVM_VM,
            provenance=HardwareProvenance.LINUX_KVM,
            devices={
                "EMULATOR-5556": {"name": "EMULATOR-5556", "state": "running"},
                "emulator-5556": {"name": "emulator-5556", "state": "stopped"},
            },
        )
        res_unseeded = acquire_warm_slot(
            paths_unseeded,
            device_name="emulator-5556",
            backend=BackendKind.LINUX_KVM_VM,
            owner="ci-a",
            auto_warm=True,
            driver=unseeded_drv,
        )
        assert res_unseeded.ok is True
        assert sum(1 for c in unseeded_drv.calls if c[0] == "list_devices") == 1
        assert [c[1][0] for c in unseeded_drv.calls if c[0] == "boot_device"] == ["emulator-5556"]
        assert res_unseeded.slot_id == canonical_slot_id(BackendKind.LINUX_KVM_VM, "emulator-5556")

        # (g) CodeRabbit R28 #4: Bare built-in simlock acquired as EMULATOR-5556 and renewed via
        # emulator-5556 (now storing resource="emulator-5556") MUST still block cached
        # acquire_warm_slot on LINUX_KVM_VM slot EMULATOR-5556 with refused_simlock!
        paths_bare_renew = SimboxPaths(home=tmp_path / "simbox-r28-kvm-bare-simlock-renew")
        snap_br = WarmPoolSnapshot(
            slots=(
                WarmPoolSlot(
                    slot_id=canonical_slot_id(BackendKind.LINUX_KVM_VM, "EMULATOR-5556"),
                    device_name="EMULATOR-5556",
                    backend=BackendKind.LINUX_KVM_VM,
                    state="warm",
                    revision=2,
                    aliases=("EMULATOR-5556",),
                    updated_at=now_iso,
                ),
            ),
            updated_at=now_iso,
        )
        sf_br = warm_pool_state_path(paths_bare_renew)
        sf_br.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_br.write_text(json.dumps(snap_br.to_dict()), encoding="utf-8")
        os.chmod(sf_br, 0o600)

        bare_first = acquire_simlock_lease(
            paths_bare_renew,
            "EMULATOR-5556",
            owner="foreign-ci",
            ttl_seconds=300,
            prefer_builtin=True,
        )
        bare_renewed = acquire_simlock_lease(
            paths_bare_renew,
            "emulator-5556",
            owner="foreign-ci",
            ttl_seconds=300,
            reentrant=True,
            prefer_builtin=True,
        )
        assert bare_renewed.lease_id == bare_first.lease_id
        assert bare_renewed.resource == "emulator-5556"

        res_br = acquire_warm_slot(
            paths_bare_renew,
            device_name="EMULATOR-5556",
            backend=BackendKind.LINUX_KVM_VM,
            owner="ci-a",
            auto_warm=False,
            registry=DriverRegistry(),
        )
        assert res_br.ok is False
        assert res_br.transition == "refused_simlock"

    def test_round33_replacement_lease_retires_sibling_pending_cooling_and_blocks_stale_retry(
        self, tmp_path: Path
    ) -> None:
        """Granting a replacement lease on an earlier-sorting warm sibling row retires pending
        cooling and `last_released_lease_id` across sibling rows for the exact same confirmed UUID,
        preventing stale release retries from stopping the simulator after the replacement lease
        ends (both with stable and renamed/reused display names), while preserving original retries
        and different-UUID isolation."""
        backend = BackendKind.MAC_NATIVE
        uuid_late = "f1111111-aaaa-4bbb-8ccc-111111111111"  # sorts AFTER "alpha"
        uuid_other = "22222222-aaaa-4bbb-8ccc-222222222222"
        old_id = "wpl-old-r33"
        other_id = "wpl-other-r33"
        name = "alpha"

        def _seed_pool(paths: SimboxPaths, *, include_other_uuid: bool = False) -> None:
            now = utc_now_iso()
            expires = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
            rows: list[WarmPoolSlot] = [
                WarmPoolSlot(
                    slot_id=canonical_slot_id(backend, name),
                    device_name=name,
                    backend=backend,
                    state="warm",
                    aliases=(name,),
                    updated_at=now,
                ),
                WarmPoolSlot(
                    slot_id=canonical_slot_id(backend, uuid_late),
                    device_name=uuid_late,
                    backend=backend,
                    state="leased",
                    lease_owner="owner-1",
                    lease_id=old_id,
                    lease_expires_at=expires,
                    aliases=(uuid_late, name),
                    updated_at=now,
                ),
            ]
            if include_other_uuid:
                rows.append(
                    WarmPoolSlot(
                        slot_id=canonical_slot_id(backend, uuid_other),
                        device_name=uuid_other,
                        backend=backend,
                        state="warm",
                        aliases=(uuid_other, "beta"),
                        cooling_pending=True,
                        last_released_lease_id=other_id,
                        updated_at=now,
                    )
                )
            sf = warm_pool_state_path(paths)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(
                json.dumps(WarmPoolSnapshot(slots=tuple(rows), updated_at=now).to_dict()),
                encoding="utf-8",
            )
            os.chmod(sf, 0o600)

        # (a) Original retry without replacement lease still stops A cleanly.
        paths_orig = SimboxPaths(home=tmp_path / "r33-orig")
        _seed_pool(paths_orig)
        drv_orig = _FakeDriver(
            backend,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_late: {"name": name, "udid": uuid_late, "state": "Booted"}},
        )
        first_orig = release_warm_slot(
            paths_orig,
            device_name=name,
            backend=backend,
            owner="owner-1",
            lease_id=old_id,
            cool_after=True,
            allow_stop=True,
            registry=DriverRegistry(),
        )
        assert first_orig.transition == "unsupported"
        retry_orig = release_warm_slot(
            paths_orig,
            device_name=name,
            backend=backend,
            owner="owner-1",
            lease_id=old_id,
            cool_after=True,
            allow_stop=True,
            driver=drv_orig,
        )
        assert retry_orig.ok is True
        assert [args[0] for call, args, _ in drv_orig.calls if call == "stop_device"] == [uuid_late]

        # (b) Replacement lease granted on sibling `alpha` row, then released WITHOUT cooling
        #     (both stable name AND renamed+reused name by uuid_other): stale retry of `old_id`
        #     MUST NOT stop A (or B) and MUST NOT mutate either row; distinct UUID B's pending
        #     cooling MUST stay completely isolated and intact!
        for reused in (False, True):
            paths_rep = SimboxPaths(home=tmp_path / f"r33-rep-reused-{reused}")
            _seed_pool(paths_rep, include_other_uuid=True)
            drv_rep = _FakeDriver(
                backend,
                provenance=HardwareProvenance.APPLE_HARDWARE,
                devices={
                    uuid_late: {"name": name, "udid": uuid_late, "state": "Booted"},
                    uuid_other: {"name": "beta", "udid": uuid_other, "state": "Booted"},
                },
            )
            first_rep = release_warm_slot(
                paths_rep,
                device_name=name,
                backend=backend,
                owner="owner-1",
                lease_id=old_id,
                cool_after=True,
                allow_stop=True,
                registry=DriverRegistry(),
            )
            assert first_rep.transition == "unsupported"
            acq_rep = acquire_warm_slot(
                paths_rep,
                device_name=uuid_late,
                backend=backend,
                owner="owner-2",
                driver=drv_rep,
                auto_warm=False,
            )
            assert acq_rep.ok is True
            assert acq_rep.slot is not None
            assert acq_rep.slot.device_name == name
            assert acq_rep.slot.canonical_uuid() == uuid_late
            # Sibling UUID row had its stale cooling_pending + retry ID retired immediately, while
            # distinct UUID B's pending cooling stayed untouched!
            uuid_row_mid = get_warm_pool_status(paths_rep).get_slot(backend, uuid_late)
            other_row_mid = get_warm_pool_status(paths_rep).get_slot(backend, uuid_other)
            assert uuid_row_mid is not None
            assert uuid_row_mid.cooling_pending is False
            assert uuid_row_mid.last_released_lease_id is None
            assert other_row_mid is not None
            assert other_row_mid.cooling_pending is True
            assert other_row_mid.last_released_lease_id == other_id

            done_rep = release_warm_slot(
                paths_rep,
                device_name=uuid_late,
                backend=backend,
                owner="owner-2",
                lease_id=acq_rep.slot.lease_id,
                driver=drv_rep,
            )
            assert done_rep.ok is True
            if reused:
                drv_rep.devices[uuid_late]["name"] = "alpha-renamed"
                drv_rep.devices[uuid_other]["name"] = name
            before_slots = get_warm_pool_status(paths_rep).slots
            drv_rep.calls.clear()
            stale_res = release_warm_slot(
                paths_rep,
                device_name=name,
                backend=backend,
                owner="owner-1",
                lease_id=old_id,
                cool_after=True,
                allow_stop=True,
                driver=drv_rep,
            )
            assert stale_res.transition == "noop"
            assert [args[0] for call, args, _ in drv_rep.calls if call == "stop_device"] == []
            assert get_warm_pool_status(paths_rep).slots == before_slots

            # Distinct UUID B's own original retry STILL stops B cleanly!
            drv_rep.calls.clear()
            other_retry = release_warm_slot(
                paths_rep,
                device_name="beta",
                backend=backend,
                owner="owner-other",
                lease_id=other_id,
                cool_after=True,
                allow_stop=True,
                driver=drv_rep,
            )
            assert other_retry.ok is True
            assert [args[0] for call, args, _ in drv_rep.calls if call == "stop_device"] == [
                uuid_other
            ]

        # (c) Unrelated warm row with `last_released_lease_id=None` MUST NOT be stopped by a stale
        #     `lease_id` with `cool_after=True`!
        paths_unrel = SimboxPaths(home=tmp_path / "r33-stale-fallback-noop")
        now_u = utc_now_iso()
        sf_u = warm_pool_state_path(paths_unrel)
        sf_u.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf_u.write_text(
            json.dumps(
                WarmPoolSnapshot(
                    slots=(
                        WarmPoolSlot(
                            slot_id=canonical_slot_id(backend, uuid_late),
                            device_name=uuid_late,
                            backend=backend,
                            state="warm",
                            aliases=(uuid_late, name),
                            updated_at=now_u,
                        ),
                    ),
                    updated_at=now_u,
                ).to_dict()
            ),
            encoding="utf-8",
        )
        os.chmod(sf_u, 0o600)
        drv_u = _FakeDriver(
            backend,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_late: {"name": name, "udid": uuid_late, "state": "Booted"}},
        )
        res_u = release_warm_slot(
            paths_unrel,
            device_name=name,
            backend=backend,
            owner="owner-1",
            lease_id="wpl-never-held",
            cool_after=True,
            allow_stop=True,
            driver=drv_u,
        )
        assert res_u.ok is True
        assert res_u.transition == "noop"
        assert [args[0] for call, args, _ in drv_u.calls if call == "stop_device"] == []

    @pytest.mark.parametrize("action", ["acquire", "warm"])
    @pytest.mark.parametrize("case", ["absent", "readable", "io-error"])
    def test_round33_simlock_read_eio_refuses_acquire_and_warm_before_dispatch(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        action: str,
        case: str,
    ) -> None:
        """Transient EIO reading a built-in simlock file via `list_simlock_leases` MUST fail
        closed with `refused_simlock` before booting or persisting a lease on BOTH
        `acquire_warm_slot` and `warm_pool_device(lease_owner=...)`."""
        import errno

        from simbox.fabric import interop as interop_mod

        paths = SimboxPaths(home=tmp_path / f"r33-simlock-eio-{action}-{case}")
        drv = _FakeX86SimDriverWithThaw()
        name = "iphone18"
        target = paths.home / "interop" / "leases" / f"{name}.json"
        lock = None
        if case != "absent":
            lock = acquire_simlock_lease(
                paths,
                name,
                owner="owner-one",
                process_scoped=False,
                prefer_builtin=True,
                ttl_seconds=300,
            )
            assert lock.active is True
            assert target.is_file()

        real_read = interop_mod.read_bounded_regular_bytes
        eio_hits: list[Path] = []

        def _flaky_read(path: Path, max_bytes: int) -> bytes:
            if case == "io-error" and path == target:
                eio_hits.append(path)
                raise OSError(errno.EIO, "simulated simlock read EIO")
            return real_read(path, max_bytes)

        with monkeypatch.context() as mp:
            mp.setattr(interop_mod, "read_bounded_regular_bytes", _flaky_read)
            if action == "warm":
                res = warm_pool_device(
                    paths,
                    device_name=name,
                    backend=BackendKind.LINUX_X86SIM,
                    driver=drv,
                    lease_owner="owner-two",
                    lease_ttl_seconds=300,
                )
            else:
                res = acquire_warm_slot(
                    paths,
                    device_name=name,
                    backend=BackendKind.LINUX_X86SIM,
                    driver=drv,
                    owner="owner-two",
                )

        boots = [args[0] for op, args, _ in drv.calls if op == "boot_device"]
        saved = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, name)
        assert bool(eio_hits) == (case == "io-error")
        if case == "absent":
            assert res.ok is True
            assert boots == [name]
            assert saved is not None and saved.lease_owner == "owner-two"
        else:
            assert lock is not None
            assert list_simlock_leases(paths)[0].lease_id == lock.lease_id
            assert res.ok is False
            assert res.transition == "refused_simlock"
            assert boots == []
            assert saved is None or saved.lease_owner is None

    def test_round34_cool_releases_verified_guard_despite_unrelated_simlock_eio(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R34 #1: if an unrelated `.json` file in `interop/leases/` starts returning `EIO`
        while `cool_pool_device` is running `stop_device`, cooling STILL cleans up its positively
        identified UUID guard so another owner is not blocked once reads recover."""
        import errno

        from simbox.fabric import interop as interop_mod
        from simbox.fabric import warm_pool as wp_mod

        fixed_now = datetime(2026, 6, 1, 20, 0, 0, tzinfo=UTC)

        class _FixedDatetime(datetime):
            @classmethod
            def now(cls, tz: Any = None) -> datetime:
                return fixed_now

        monkeypatch.setattr(wp_mod, "datetime", _FixedDatetime)
        monkeypatch.setattr(interop_mod, "datetime", _FixedDatetime)

        backend = BackendKind.MAC_NATIVE
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        paths = SimboxPaths(home=tmp_path / "r34-cool-guard-eio")
        leases_dir = paths.home / "interop" / "leases"
        leases_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        unrelated_file = leases_dir / "unrelated-simlock.json"
        unrelated_file.write_text('{"lease_id":"lease-unrelated"}', encoding="utf-8")
        os.chmod(unrelated_file, 0o600)

        now = fixed_now.isoformat().replace("+00:00", "Z")
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(
            json.dumps(
                WarmPoolSnapshot(
                    slots=(
                        WarmPoolSlot(
                            slot_id=canonical_slot_id(backend, uuid_a),
                            device_name=uuid_a,
                            backend=backend,
                            state="warm",
                            aliases=(uuid_a, "sim-a"),
                            updated_at=now,
                        ),
                    ),
                    updated_at=now,
                ).to_dict()
            ),
            encoding="utf-8",
        )
        os.chmod(sf, 0o600)

        inject_eio = False
        real_read = interop_mod.read_bounded_regular_bytes

        def _flaky_read(path: Path, max_bytes: int) -> bytes:
            if inject_eio and path == unrelated_file:
                raise OSError(errno.EIO, "unrelated simlock EIO during stop")
            return real_read(path, max_bytes)

        class _InjectEioOnStopDriver(_FakeDriver):
            def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
                nonlocal inject_eio
                inject_eio = True
                return super().stop_device(device_name, dry_run=dry_run)

        drv = _InjectEioOnStopDriver(
            backend,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_a: {"name": "sim-a", "udid": uuid_a, "state": "Booted"}},
        )
        with monkeypatch.context() as mp:
            mp.setattr(interop_mod, "read_bounded_regular_bytes", _flaky_read)
            res = cool_pool_device(
                paths,
                device_name=uuid_a,
                backend=backend,
                driver=drv,
                allow_stop=True,
            )
        assert inject_eio is True
        # Post-stop guard verification fails closed on the unrelated EIO, AND cleanup MUST still
        # release the positively identified UUID guard while leaving `unrelated_file` untouched!
        assert res.data["backend_cool_ok"] is True
        assert res.data["guard_exclusivity_lost"] is True
        assert not (leases_dir / f"{uuid_a}.json").exists()
        assert unrelated_file.is_file()
        assert list_simlock_leases(paths) == ()
        # Once reads recover, another owner can immediately acquire the simulator cleanly!
        acq = acquire_warm_slot(
            paths,
            device_name=uuid_a,
            backend=backend,
            owner="owner-next",
            driver=drv,
        )
        assert acq.ok is True
        assert acq.slot is not None
        assert acq.slot.lease_owner == "owner-next"

    def test_round35_cool_heartbeat_and_verify_never_mint_orphan_guard_after_expiry(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R35 outside-diff #1: if a cooling guard G1 expires mid-stop, neither
        `_CoolGuardHeartbeat` nor `_verify_cool_guard_exclusivity` may mint a new guard G2 under
        the cooling owner; exclusivity loss is reported and ZERO cooling-owned leases remain."""
        from simbox.fabric import interop as interop_mod
        from simbox.fabric import warm_pool as wp_mod

        clock = [datetime(2020, 6, 1, 21, 0, 0, tzinfo=UTC)]

        class _ClockDatetime(datetime):
            @classmethod
            def now(cls, tz: Any = None) -> datetime:
                return clock[0]

        monkeypatch.setattr(wp_mod, "datetime", _ClockDatetime)
        monkeypatch.setattr(interop_mod, "datetime", _ClockDatetime)
        monkeypatch.setattr(wp_mod, "_COOL_GUARD_RENEW_INTERVAL_SECONDS", 0.01)

        backend = BackendKind.MAC_NATIVE
        uuid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        paths = SimboxPaths(home=tmp_path / "r35-cool-expired-no-orphan")
        now_iso = clock[0].isoformat().replace("+00:00", "Z")
        sf = warm_pool_state_path(paths)
        sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        sf.write_text(
            json.dumps(
                WarmPoolSnapshot(
                    slots=(
                        WarmPoolSlot(
                            slot_id=canonical_slot_id(backend, uuid_a),
                            device_name=uuid_a,
                            backend=backend,
                            state="warm",
                            aliases=(uuid_a, "sim-a"),
                            updated_at=now_iso,
                        ),
                    ),
                    updated_at=now_iso,
                ).to_dict()
            ),
            encoding="utf-8",
        )
        os.chmod(sf, 0o600)

        initial_expiry = clock[0] + timedelta(seconds=wp_mod._COOL_GUARD_TTL_SECONDS)
        heartbeat_attempted = threading.Event()
        heartbeat_saw_expected_id = False
        heartbeat_exc: BaseException | None = None
        real_acquire_simlock = wp_mod.acquire_simlock_lease

        def _spy_acquire_simlock(*args: Any, **kwargs: Any) -> Any:
            nonlocal heartbeat_saw_expected_id, heartbeat_exc
            is_post_expiry_hb = (
                kwargs.get("expected_lease_id") is not None and clock[0] > initial_expiry
            )
            if is_post_expiry_hb:
                heartbeat_saw_expected_id = True
            try:
                return real_acquire_simlock(*args, **kwargs)
            except BaseException as exc:
                if is_post_expiry_hb and heartbeat_exc is None:
                    heartbeat_exc = exc
                raise
            finally:
                if is_post_expiry_hb:
                    heartbeat_attempted.set()

        monkeypatch.setattr(wp_mod, "acquire_simlock_lease", _spy_acquire_simlock)

        during_same_backend_acq: list[WarmPoolActionResult] = []
        during_cross_backend_acq: list[WarmPoolActionResult] = []
        during_simlock_err: list[BaseException] = []
        during_subproc: list[subprocess.CompletedProcess[str]] = []
        src_dir = str(Path(__file__).resolve().parents[1] / "src")
        subproc_env = {**os.environ, "PYTHONPATH": src_dir}
        subproc_code = (
            "import sys; from pathlib import Path; "
            "from simbox.paths import SimboxPaths; "
            "from simbox.fabric.interop import acquire_simlock_lease; "
            "le = acquire_simlock_lease(SimboxPaths(home=Path(sys.argv[1])), sys.argv[2], "
            "owner='other-proc', ttl_seconds=60, prefer_builtin=True); "
            "print(f'GRANTED:{le.owner}:{le.lease_id}')"
        )
        x86_drv = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
            devices={uuid_a: {"name": "sim-a", "udid": uuid_a, "state": "Booted"}},
        )

        class _ExpireGuardOnStopDriver(_FakeDriver):
            def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
                # Advance clock past the cooling guard TTL while stop is in flight and wait
                # deterministically for `_CoolGuardHeartbeat` to attempt strict renewal!
                clock[0] = clock[0] + timedelta(seconds=wp_mod._COOL_GUARD_TTL_SECONDS + 30)
                assert heartbeat_attempted.wait(timeout=5.0), (
                    "Expected cooling heartbeat to attempt strict renewal after guard expiry"
                )
                # CR R37 #5: While the cooling stop is still in flight after guard expiry,
                # same-backend acquire, cross-backend acquire, direct simlock acquisition,
                # AND a separate OS process (testing the disk-backed flock barrier without
                # `_ACTIVE_COOL_BARRIERS`!) MUST all be refused!
                during_same_backend_acq.append(
                    acquire_warm_slot(
                        paths,
                        device_name=uuid_a,
                        backend=backend,
                        owner="owner-during-stop",
                        driver=self,
                    )
                )
                during_cross_backend_acq.append(
                    acquire_warm_slot(
                        paths,
                        device_name=uuid_a,
                        backend=BackendKind.LINUX_X86SIM,
                        owner="owner-during-stop-x86sim",
                        driver=x86_drv,
                    )
                )
                try:
                    real_acquire_simlock(
                        paths,
                        uuid_a,
                        owner="owner-during-stop-simlock",
                        ttl_seconds=60,
                        prefer_builtin=True,
                    )
                except FabricError as exc:
                    during_simlock_err.append(exc)
                during_subproc.append(
                    subprocess.run(
                        [sys.executable, "-c", subproc_code, str(paths.home), uuid_a],
                        env=subproc_env,
                        capture_output=True,
                        text=True,
                        timeout=15.0,
                        check=False,
                    )
                )
                return super().stop_device(device_name, dry_run=dry_run)

        drv = _ExpireGuardOnStopDriver(
            backend,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_a: {"name": "sim-a", "udid": uuid_a, "state": "Booted"}},
        )
        res = cool_pool_device(
            paths,
            device_name=uuid_a,
            backend=backend,
            driver=drv,
            allow_stop=True,
        )
        assert heartbeat_saw_expected_id is True
        assert isinstance(heartbeat_exc, FabricError)
        assert "expected active lease is no longer held" in str(heartbeat_exc)
        assert len(during_same_backend_acq) == 1
        assert during_same_backend_acq[0].ok is False
        assert during_same_backend_acq[0].transition == "cooling_in_progress"
        assert len(during_cross_backend_acq) == 1
        assert during_cross_backend_acq[0].ok is False
        assert during_cross_backend_acq[0].transition == "cooling_in_progress"
        assert len(during_simlock_err) == 1
        assert "in-flight cooling stop" in str(during_simlock_err[0])
        assert len(during_subproc) == 1
        assert during_subproc[0].returncode != 0
        assert "in-flight cooling stop" in (during_subproc[0].stderr + during_subproc[0].stdout)
        assert res.ok is False
        assert res.data["guard_exclusivity_lost"] is True
        # No orphan guard G2 was minted by heartbeat or final verification, and barrier is freed!
        assert list_simlock_leases(paths) == ()
        assert interop_mod.is_simlock_cooling_barrier_held(paths, uuid_a) is False
        # Separate process control: after cleanup, another process CAN acquire the same UUID!
        after_subproc = subprocess.run(
            [sys.executable, "-c", subproc_code, str(paths.home), uuid_a],
            env=subproc_env,
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        assert after_subproc.returncode == 0, after_subproc.stderr
        assert "GRANTED:other-proc:" in after_subproc.stdout
        release_simlock_lease(paths, uuid_a, owner="other-proc", prefer_builtin=True)
        # A subsequent owner can immediately acquire without being blocked!
        acq = acquire_warm_slot(
            paths,
            device_name=uuid_a,
            backend=backend,
            owner="owner-after-expiry",
            driver=drv,
        )
        assert acq.ok is True
        assert acq.slot is not None
        assert acq.slot.lease_owner == "owner-after-expiry"

    def test_round38_cross_backend_pool_lease_blocks_cool_and_barrier_verifies_guard(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R38 #4 & #5:
        1. Cooling a UUID on mac-native refuses while linux-x86sim holds an active pool lease
           (even with no simlock record), and succeeds once linux-x86sim releases its lease.
        2. Installing the cooling barrier atomically validates guard ownership under the simlock
           registry lock and aborts BEFORE dispatch if a direct simlock caller replaced the guard
           without --force between pre-dispatch verification and barrier installation.
        """
        from simbox.fabric import warm_pool as wp_mod

        # 1. Cross-backend pool lease protection (linux-x86sim lease -> mac-native cool refused).
        uuid_u = "44444444-aaaa-4bbb-8ccc-444444444444"
        paths_xb = SimboxPaths(home=tmp_path / "r38-cross-backend-lease")
        x86_drv = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
            devices={uuid_u: {"name": "sim-u", "udid": uuid_u, "state": "Booted"}},
        )
        mac_drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_u: {"name": "sim-u", "udid": uuid_u, "state": "Booted"}},
        )
        x86_acq = acquire_warm_slot(
            paths_xb,
            device_name=uuid_u,
            backend=BackendKind.LINUX_X86SIM,
            owner="x86-owner",
            driver=x86_drv,
        )
        assert x86_acq.ok is True and x86_acq.slot is not None
        assert list_simlock_leases(paths_xb) == ()
        # Cross-backend acquire on mac-native MUST also be refused!
        mac_acq_blocked = acquire_warm_slot(
            paths_xb,
            device_name=uuid_u,
            backend=BackendKind.MAC_NATIVE,
            owner="mac-owner",
            driver=mac_drv,
        )
        assert mac_acq_blocked.ok is False
        assert mac_acq_blocked.transition == "refused_leased"
        # Cooling UUID on mac-native MUST be refused without dispatching stop_device!
        mac_cool_blocked = cool_pool_device(
            paths_xb,
            device_name=uuid_u,
            backend=BackendKind.MAC_NATIVE,
            driver=mac_drv,
            allow_stop=True,
        )
        assert mac_cool_blocked.ok is False
        assert mac_cool_blocked.transition == "refused_leased"
        assert [c for c in mac_drv.calls if c[0] == "stop_device"] == []
        # After linux-x86sim releases its lease, mac-native cooling succeeds!
        rel = release_warm_slot(
            paths_xb,
            device_name=uuid_u,
            backend=BackendKind.LINUX_X86SIM,
            owner="x86-owner",
            lease_id=x86_acq.slot.lease_id,
        )
        assert rel.ok is True
        mac_cool_ok = cool_pool_device(
            paths_xb,
            device_name=uuid_u,
            backend=BackendKind.MAC_NATIVE,
            driver=mac_drv,
            allow_stop=True,
        )
        assert mac_cool_ok.ok is True
        assert [c[1][0] for c in mac_drv.calls if c[0] == "stop_device"] == [uuid_u]

        # 2. Guard replaced WITHOUT --force between `_verify_cool_guard_exclusivity` and
        #    `acquire_simlock_cooling_barrier` -> barrier install aborts BEFORE stop dispatch!
        uuid_r = "55555555-aaaa-4bbb-8ccc-555555555555"
        paths_race = SimboxPaths(home=tmp_path / "r38-barrier-guard-verify")
        race_drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_r: {"name": "sim-r", "udid": uuid_r, "state": "Booted"}},
        )
        assert warm_pool_device(
            paths_race, device_name=uuid_r, backend=BackendKind.MAC_NATIVE, driver=race_drv
        ).ok
        real_acquire_barrier = wp_mod.acquire_simlock_cooling_barrier
        replaced_before_barrier = [False]

        def _replace_guard_then_install_barrier(*args: Any, **kwargs: Any) -> Any:
            if not replaced_before_barrier[0]:
                replaced_before_barrier[0] = True
                guard_owner = kwargs["expected_owner"]
                guard_lid = kwargs["lease_ids"][uuid_r]
                # Direct simlock release WITHOUT force, then foreign owner acquires UUID!
                release_simlock_lease(
                    paths_race,
                    uuid_r,
                    lease_id=guard_lid,
                    owner=guard_owner,
                    force=False,
                    prefer_builtin=True,
                )
                acquire_simlock_lease(
                    paths_race,
                    uuid_r,
                    owner="foreign-direct",
                    ttl_seconds=300,
                    prefer_builtin=True,
                )
            return real_acquire_barrier(*args, **kwargs)

        monkeypatch.setattr(
            wp_mod, "acquire_simlock_cooling_barrier", _replace_guard_then_install_barrier
        )
        race_res = cool_pool_device(
            paths_race,
            device_name=uuid_r,
            backend=BackendKind.MAC_NATIVE,
            driver=race_drv,
            allow_stop=True,
        )
        assert replaced_before_barrier[0] is True
        assert race_res.ok is False
        assert race_res.transition == "guard_lost"
        assert race_res.data["dispatched"] is False
        assert [c for c in race_drv.calls if c[0] == "stop_device"] == []
        remaining = list_simlock_leases(paths_race)
        assert len(remaining) == 1 and remaining[0].owner == "foreign-direct"

    def test_round39_android_uuid_avd_isolated_and_explicit_uuid_ignores_sibling_candidate(
        self, tmp_path: Path
    ) -> None:
        """CR R39 #3 & #4:
        1. An Android AVD with a UUID-shaped name MUST NOT collide with a mac-native simulator
           holding the same UUID string (in either direction).
        2. An explicit request for UUID A matching a mac-native display-name row with stored
           candidates (A, B) MUST NOT be blocked when linux-x86sim holds a lease on B (across
           acquire, warm with lease_owner, and cool), while unresolved display-name requests
           still fail closed against B.
        """
        # 1. Android AVD with UUID-shaped name vs mac-native simulator UUID (both directions).
        uuid_shared = "77777777-aaaa-4bbb-8ccc-777777777777"
        paths_and = SimboxPaths(home=tmp_path / "r39-android-uuid-avd")
        mac_drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={uuid_shared: {"name": "sim-7", "udid": uuid_shared, "state": "Booted"}},
        )
        and_drv = _FakeDriver(
            BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
        )
        mac_acq = acquire_warm_slot(
            paths_and,
            device_name=uuid_shared,
            backend=BackendKind.MAC_NATIVE,
            owner="mac-owner",
            driver=mac_drv,
        )
        assert mac_acq.ok is True and mac_acq.slot is not None
        # Android acquire for an AVD named `uuid_shared` MUST NOT be blocked by mac-native!
        and_acq = acquire_warm_slot(
            paths_and,
            device_name=uuid_shared,
            backend=BackendKind.ANDROID,
            owner="android-owner",
            driver=and_drv,
        )
        assert and_acq.ok is True and and_acq.slot is not None
        # Releasing mac-native lease and cooling mac-native MUST NOT be blocked by Android lease!
        assert release_warm_slot(
            paths_and,
            device_name=uuid_shared,
            backend=BackendKind.MAC_NATIVE,
            owner="mac-owner",
            lease_id=mac_acq.slot.lease_id,
        ).ok
        mac_cool = cool_pool_device(
            paths_and,
            device_name=uuid_shared,
            backend=BackendKind.MAC_NATIVE,
            driver=mac_drv,
            allow_stop=True,
        )
        assert mac_cool.ok is True

        # 2. Explicit UUID A with stored (A, B) candidates on mac-native while x86sim leases B.
        uuid_a = "88888888-aaaa-4bbb-8ccc-888888888888"
        uuid_b = "99999999-aaaa-4bbb-8ccc-999999999999"
        for op in ("acquire", "warm", "cool"):
            paths_cand = SimboxPaths(home=tmp_path / f"r39-cand-{op}")
            now_iso = utc_now_iso()
            sf = warm_pool_state_path(paths_cand)
            sf.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            sf.write_text(
                json.dumps(
                    WarmPoolSnapshot(
                        slots=(
                            WarmPoolSlot(
                                slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, "phone"),
                                device_name="phone",
                                backend=BackendKind.MAC_NATIVE,
                                state="warm",
                                aliases=("phone", uuid_a, uuid_b),
                                identity_unresolved=True,
                                updated_at=now_iso,
                            ),
                            WarmPoolSlot(
                                slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, uuid_b),
                                device_name=uuid_b,
                                backend=BackendKind.LINUX_X86SIM,
                                state="leased",
                                aliases=(uuid_b,),
                                lease_owner="x86-holder",
                                lease_id="wpl-x86-b",
                                lease_expires_at=(
                                    datetime.now(UTC) + timedelta(minutes=10)
                                ).isoformat(),
                                updated_at=now_iso,
                            ),
                        ),
                        updated_at=now_iso,
                    ).to_dict()
                ),
                encoding="utf-8",
            )
            os.chmod(sf, 0o600)
            cand_drv = _FakeDriver(
                BackendKind.MAC_NATIVE,
                provenance=HardwareProvenance.APPLE_HARDWARE,
                devices={
                    uuid_b: {"name": "phone", "udid": uuid_b, "state": "Booted"},
                    uuid_a: {"name": "phone", "udid": uuid_a, "state": "Booted"},
                },
            )
            # Unresolved "phone" MUST still fail closed because B is leased on x86sim!
            if op == "acquire":
                ambig = acquire_warm_slot(
                    paths_cand,
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    owner="owner-two",
                    driver=cand_drv,
                )
            elif op == "warm":
                ambig = warm_pool_device(
                    paths_cand,
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    lease_owner="owner-two",
                    lease_ttl_seconds=300,
                    driver=cand_drv,
                )
            else:
                ambig = cool_pool_device(
                    paths_cand,
                    device_name="phone",
                    backend=BackendKind.MAC_NATIVE,
                    driver=cand_drv,
                    allow_stop=True,
                )
            assert ambig.ok is False

            # Explicit UUID A MUST succeed (not blocked by x86sim lease on B)!
            if op == "acquire":
                explicit = acquire_warm_slot(
                    paths_cand,
                    device_name=uuid_a,
                    backend=BackendKind.MAC_NATIVE,
                    owner="owner-two",
                    driver=cand_drv,
                )
                assert explicit.ok is True and explicit.slot is not None
                assert explicit.slot.canonical_uuid() == uuid_a
            elif op == "warm":
                explicit = warm_pool_device(
                    paths_cand,
                    device_name=uuid_a,
                    backend=BackendKind.MAC_NATIVE,
                    lease_owner="owner-two",
                    lease_ttl_seconds=300,
                    driver=cand_drv,
                )
                assert explicit.ok is True and explicit.slot is not None
                assert explicit.slot.canonical_uuid() == uuid_a
            else:
                explicit = cool_pool_device(
                    paths_cand,
                    device_name=uuid_a,
                    backend=BackendKind.MAC_NATIVE,
                    driver=cand_drv,
                    allow_stop=True,
                )
                assert explicit.ok is True
                assert [c[1][0] for c in cand_drv.calls if c[0] == "stop_device"] == [uuid_a]

    @pytest.mark.parametrize("window", ["before", "probe", "control"])
    @pytest.mark.parametrize("retry", [False, True], ids=["first", "retry"])
    @pytest.mark.parametrize("by_id", [False, True], ids=["owner_only", "by_id"])
    def test_round49_stale_release_cooling_blocked_across_both_unlocked_windows(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        window: str,
        retry: bool,
        by_id: bool,
    ) -> None:
        """CR R49 #1: Replacement acquire+release without cooling in either unlocked window
        (before ``_cool_pool_device_impl`` OR during ``_probe_live_device``) blocks stale
        release-driven cooling across fresh releases, retries, and owner-only releases."""
        import simbox.fabric.warm_pool as pool_mod

        paths = SimboxPaths(home=tmp_path / "home")
        drv = _FakeDriver(BackendKind.ANDROID, provenance=HardwareProvenance.ANDROID_HOST)

        def _acq(owner: str) -> str:
            res = acquire_warm_slot(
                paths,
                device_name="pixel9",
                backend=BackendKind.ANDROID,
                owner=owner,
                driver=drv,
            )
            assert res.ok and res.slot is not None and res.slot.lease_id is not None
            return res.slot.lease_id

        def _rel(owner: str, lid: str, cool: bool) -> WarmPoolActionResult:
            return release_warm_slot(
                paths,
                device_name="pixel9",
                backend=BackendKind.ANDROID,
                lease_id=lid if by_id else None,
                owner=owner,
                cool_after=cool,
                driver=drv,
            )

        first = _acq("first")
        if retry:
            drv.fail_cool = True
            assert _rel("first", first, True).ok is False
            drv.fail_cool = False
            persisted = get_warm_pool_status(paths).get_slot(BackendKind.ANDROID, "pixel9")
            assert persisted is not None
            assert persisted.state != "leased"
            assert persisted.lease_owner is None
            assert persisted.lease_id is None
            assert persisted.cooling_pending is True
            assert persisted.last_released_lease_id == first

        interleaved_state: list[bytes] = []

        def _interleave() -> None:
            second = _acq("second")
            assert second != first
            assert _rel("second", second, False).ok is True
            interleaved_state.append(warm_pool_state_path(paths).read_bytes())

        hook_name = "_probe_live_device" if window == "probe" else "_cool_pool_device_impl"
        orig_fn = getattr(pool_mod, hook_name)

        def _intercept(*args: Any, **kwargs: Any) -> Any:
            monkeypatch.setattr(pool_mod, hook_name, orig_fn)
            _interleave()
            return orig_fn(*args, **kwargs)

        if window != "control":
            monkeypatch.setattr(pool_mod, hook_name, _intercept)
        drv.calls.clear()
        res = _rel("first", first, True)
        stops = [c[1][0] for c in drv.calls if c[0] == "stop_device"]
        if window == "control":
            assert res.ok is True and stops == ["pixel9"]
        else:
            assert len(interleaved_state) == 1
            assert res.ok is False and not stops
            assert res.data.get("cool_result", {}).get("data", {}).get("stale_release") is True
            assert "cool_pool_device()" not in res.detail
            assert warm_pool_state_path(paths).read_bytes() == interleaved_state[0]

    @pytest.mark.parametrize("platform", ["android", "mac"])
    @pytest.mark.parametrize("retry", [False, True], ids=["first", "retry"])
    @pytest.mark.parametrize("gap", ["current", "B-held", "B-warm", "B-pending", "A-finished"])
    def test_round49_release_cooling_gap_inverse_controls(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        platform: str,
        retry: bool,
        gap: str,
    ) -> None:
        """CR R49 #1 inverse controls: require BOTH matching released lease ID and active
        ``cooling_pending`` before dispatching release-driven stop, with zero stale writes."""
        import simbox.fabric.warm_pool as pool_mod

        paths = SimboxPaths(home=tmp_path / "home")
        if platform == "mac":
            name = "11111111-aaaa-4bbb-8ccc-111111111111"
            backend = BackendKind.MAC_NATIVE
            drv = _FakeDriver(
                backend,
                provenance=HardwareProvenance.APPLE_HARDWARE,
                devices={name: {"name": "phone", "udid": name, "state": "Booted"}},
            )
        else:
            name = "pixel9"
            backend = BackendKind.ANDROID
            drv = _FakeDriver(backend, provenance=HardwareProvenance.ANDROID_HOST)

        def _acq(owner: str) -> str:
            r = acquire_warm_slot(paths, device_name=name, backend=backend, driver=drv, owner=owner)
            assert r.ok and r.slot is not None and r.slot.lease_id is not None
            return r.slot.lease_id

        def _rel(lid: str, *, cool: bool = True, missing: bool = False) -> WarmPoolActionResult:
            r = release_warm_slot(
                paths,
                device_name=name,
                backend=backend,
                driver=None if missing else drv,
                registry=DriverRegistry() if missing else None,
                lease_id=lid,
                cool_after=cool,
                allow_stop=True,
            )
            if missing:
                assert not r.ok and r.transition == "unsupported" and r.data["released"]
            return r

        lease_a = _acq("alice")
        if retry:
            _rel(lease_a, missing=True)

        before_bytes: list[bytes] = []
        nested_stop_counts: list[int] = []
        orig_cool = pool_mod._cool_pool_device_impl

        def _intervene(*args: Any, **kwargs: Any) -> Any:
            monkeypatch.setattr(pool_mod, "_cool_pool_device_impl", orig_cool)
            stops_before_nested = [c[1][0] for c in drv.calls if c[0] == "stop_device"]
            if gap.startswith("B-"):
                lease_b = _acq("bob")
                assert lease_b != lease_a
                if gap == "B-warm":
                    assert _rel(lease_b, cool=False).ok is True
                elif gap == "B-pending":
                    _rel(lease_b, missing=True)
            elif gap == "A-finished":
                assert _rel(lease_a).ok is True
            stops_after_nested = [c[1][0] for c in drv.calls if c[0] == "stop_device"]
            nested_stop_counts.append(len(stops_after_nested) - len(stops_before_nested))
            if gap == "A-finished":
                assert stops_after_nested == [*stops_before_nested, name]
            before_bytes.append(warm_pool_state_path(paths).read_bytes())
            return orig_cool(*args, **kwargs)

        drv.calls.clear()
        monkeypatch.setattr(pool_mod, "_cool_pool_device_impl", _intervene)
        res = _rel(lease_a)
        assert len(before_bytes) == 1
        stops = [c[1][0] for c in drv.calls if c[0] == "stop_device"]
        unchanged = warm_pool_state_path(paths).read_bytes() == before_bytes[0]
        if gap == "current":
            assert res.ok is True and stops == [name]
        elif gap == "A-finished":
            assert res.ok is False and unchanged
            assert nested_stop_counts == [1]
            assert stops == [name]
            assert "cool_pool_device()" not in res.detail
        else:
            assert res.ok is False and not stops and unchanged
            assert nested_stop_counts == [0]
            assert "cool_pool_device()" not in res.detail

    @pytest.mark.parametrize("platform", ["android", "mac"])
    @pytest.mark.parametrize(
        ("mode", "window"),
        [
            ("owner", "same"),
            ("owner", "before"),
            ("owner", "probe"),
            ("force", "same"),
            ("force", "before"),
            ("force", "probe"),
            ("pending_retry", "same"),
            ("pending_retry", "before"),
            ("pending_retry", "probe"),
            ("stop_failed_retry", "same"),
            ("stop_failed_retry", "before"),
            ("stop_failed_retry", "probe"),
            ("wrong_owner", "same"),
        ],
    )
    def test_round50_idless_release_cooling_tracks_lease_generation(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        platform: str,
        mode: str,
        window: str,
    ) -> None:
        """CR R49 follow-up (r4912143336): ID-less owner-only leases and legacy persisted
        ``cooling_pending=True`` retries bind cooling to ``lease_generation`` so current
        releases cool cleanly while newer ID-less generations are blocked at both gates."""
        import simbox.fabric.warm_pool as pool_mod

        paths = SimboxPaths(home=tmp_path / "home")
        if platform == "mac":
            name = "11111111-aaaa-4bbb-8ccc-111111111111"
            backend = BackendKind.MAC_NATIVE
            drv = _FakeDriver(
                backend,
                provenance=HardwareProvenance.APPLE_HARDWARE,
                devices={name: {"name": "phone", "udid": name, "state": "Booted"}},
            )
        else:
            name = "pixel9"
            backend = BackendKind.ANDROID
            drv = _FakeDriver(
                backend,
                provenance=HardwareProvenance.ANDROID_HOST,
                devices={name: {"name": name, "state": "Running"}},
            )

        state = warm_pool_state_path(paths)
        state.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        is_pending = mode == "pending_retry"
        seed_slot = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, name),
            device_name=name,
            backend=backend,
            state="warm" if is_pending else "leased",
            lease_owner=None if is_pending else "alice",
            lease_id=None,
            lease_expires_at=(
                None if is_pending else (datetime.now(UTC) + timedelta(hours=1)).isoformat()
            ),
            aliases=(name,),
            cooling_pending=is_pending,
            updated_at=utc_now_iso(),
        )
        payload = WarmPoolSnapshot(slots=(seed_slot,), updated_at=utc_now_iso()).to_dict()
        # Simulate a legacy snapshot omitting lease_generation (defaults to 0 on load).
        del payload["slots"][0]["lease_generation"]
        state.write_text(json.dumps(payload), encoding="utf-8")
        state.chmod(0o600)

        def _release(*, force_flag: bool = False, owner_name: str | None = "alice") -> Any:
            return release_warm_slot(
                paths,
                device_name=name,
                backend=backend,
                driver=drv,
                owner=None if force_flag else owner_name,
                force=force_flag,
                cool_after=True,
                allow_stop=True,
            )

        def _stops() -> list[str]:
            return [c[1][0] for c in drv.calls if c[0] == "stop_device"]

        if mode == "stop_failed_retry":
            drv.fail_cool = True
            first = _release()
            assert first.ok is False and _stops() == [name]
            assert first.slot is not None and first.slot.cooling_pending is True
            assert first.slot.last_released_lease_id is None
            drv.calls.clear()
            drv.fail_cool = False

        before_bytes: list[bytes] = [state.read_bytes()]
        if window != "same":
            hook_name = "_probe_live_device" if window == "probe" else "_cool_pool_device_impl"
            orig_hook = getattr(pool_mod, hook_name)

            def _intervene(*args: Any, **kwargs: Any) -> Any:
                monkeypatch.setattr(pool_mod, hook_name, orig_hook)
                snap = get_warm_pool_status(paths)
                row = snap.slots[0]
                assert row.cooling_pending is True and row.last_released_lease_id is None
                newer = replace(
                    row,
                    lease_generation=row.lease_generation + 2,
                    revision=row.revision + 2,
                )
                state.write_text(
                    json.dumps(replace(snap, slots=(newer,)).to_dict()),
                    encoding="utf-8",
                )
                before_bytes.append(state.read_bytes())
                return orig_hook(*args, **kwargs)

            monkeypatch.setattr(pool_mod, hook_name, _intervene)

        res = _release(
            force_flag=(mode == "force"),
            owner_name="bob" if mode == "wrong_owner" else "alice",
        )
        if mode == "wrong_owner":
            assert res.ok is False and res.transition == "owner_mismatch"
            assert not _stops() and state.read_bytes() == before_bytes[-1]
        elif window == "same":
            assert res.ok is True and _stops() == [name]
            final_slot = get_warm_pool_status(paths).get_slot(backend, name)
            assert final_slot is not None and final_slot.cooling_pending is False
            # Subsequent retry after cooling completes is a no-op with zero duplicate stops.
            repeat = _release(force_flag=(mode == "force"))
            assert repeat.ok is True and _stops() == [name]
        else:
            assert len(before_bytes) == 2
            assert res.ok is False and not _stops()
            assert state.read_bytes() == before_bytes[-1]
            assert "cool_pool_device()" not in res.detail

    @pytest.mark.parametrize("platform", ["android", "mac"])
    @pytest.mark.parametrize(
        "case",
        ["same", "failed_then_retry", "newer_id", "unqualified_owner", "already_cooled"],
    )
    def test_round50_late_exact_id_cooling_arms_pending_and_blocks_unqualified_owner(
        self,
        tmp_path: Path,
        platform: str,
        case: str,
    ) -> None:
        """CR R50 outside-diff #2: Late exact-ID cooling on a keep-warm row arms
        ``cooling_pending=True`` under lock (persisted across failed stops), while old IDs,
        already-cooled rows, and unqualified owner-only callers on warm rows stay no-ops."""
        paths = SimboxPaths(home=tmp_path / "home")
        if platform == "mac":
            name = "11111111-aaaa-4bbb-8ccc-111111111111"
            backend = BackendKind.MAC_NATIVE
            drv = _FakeDriver(
                backend,
                provenance=HardwareProvenance.APPLE_HARDWARE,
                devices={name: {"name": "phone", "udid": name, "state": "Booted"}},
            )
        else:
            name = "pixel9"
            backend = BackendKind.ANDROID
            drv = _FakeDriver(backend, provenance=HardwareProvenance.ANDROID_HOST)

        def _get() -> WarmPoolSlot | None:
            return get_warm_pool_status(paths).get_slot(backend, name)

        def _acq(owner: str) -> str:
            res = acquire_warm_slot(
                paths, device_name=name, backend=backend, driver=drv, owner=owner
            )
            assert res.ok and res.slot is not None and res.slot.lease_id is not None
            return res.slot.lease_id

        def _rel(
            *,
            lid: str | None = None,
            owner: str | None = None,
            cool: bool = True,
        ) -> WarmPoolActionResult:
            return release_warm_slot(
                paths,
                device_name=name,
                backend=backend,
                driver=drv,
                lease_id=lid,
                owner=owner,
                cool_after=cool,
                allow_stop=True,
            )

        def _stops() -> list[str]:
            return [c[1][0] for c in drv.calls if c[0] == "stop_device"]

        lease_a = _acq("alice")
        assert _rel(lid=lease_a, cool=(case == "already_cooled")).ok is True
        row_after_a = _get()
        assert row_after_a is not None
        assert not row_after_a.has_active_lease()
        assert row_after_a.last_released_lease_id == lease_a
        assert row_after_a.cooling_pending is False

        if case in ("newer_id", "unqualified_owner"):
            lease_b = _acq("bob")
            assert lease_b != lease_a
            assert _rel(lid=lease_b, cool=False).ok is True
            row_after_b = _get()
            assert row_after_b is not None and row_after_b.last_released_lease_id == lease_b

        if case == "failed_then_retry":
            drv.fail_cool = True
            failed = _rel(lid=lease_a, cool=True)
            assert failed.ok is False and _stops() == [name]
            mid = _get()
            assert mid is not None and mid.cooling_pending is True
            drv.fail_cool = False

        stops_before = len(_stops())
        snap_before = warm_pool_state_path(paths).read_bytes()
        if case == "unqualified_owner":
            # Call as Bob (the recorded owner) without lease_id to isolate the exact-ID guard.
            result = _rel(owner="bob", cool=True)
        else:
            result = _rel(lid=lease_a, cool=True)

        if case in ("same", "failed_then_retry"):
            assert result.ok is True
            assert _stops()[stops_before:] == [name]
            final_row = _get()
            assert final_row is not None and final_row.cooling_pending is False
            # Second retry after cooling completes is a no-op with zero extra stops.
            repeat = _rel(lid=lease_a, cool=True)
            assert repeat.ok is True and len(_stops()) == stops_before + 1
        else:
            assert result.ok is True and result.transition == "noop"
            assert len(_stops()) == stops_before
            assert warm_pool_state_path(paths).read_bytes() == snap_before

    def test_round50_late_exact_id_cooling_persists_selector_across_rename(
        self, tmp_path: Path
    ) -> None:
        """Deferred exact-ID cooling via a display name persists ``last_released_selector``
        so renaming/reusing that display name still cools the original released UUID."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                udid_a: {"name": "phone", "udid": udid_a, "state": "Booted"},
                udid_b: {"name": "phone-other", "udid": udid_b, "state": "Booted"},
            },
        )
        # Acquire by canonical UUID (recording display name "phone" as an alias).
        acq = acquire_warm_slot(
            paths,
            device_name=udid_a,
            backend=BackendKind.MAC_NATIVE,
            owner="alice",
            driver=drv,
        )
        assert acq.ok and acq.slot is not None and acq.slot.lease_id is not None
        lease_a = acq.slot.lease_id

        # Initial release via display name "phone" keeps warm (cool_after=False).
        assert (
            release_warm_slot(
                paths,
                device_name="phone",
                backend=BackendKind.MAC_NATIVE,
                lease_id=lease_a,
                cool_after=False,
                driver=drv,
            ).ok
            is True
        )
        # Deferred exact-ID cool via display name "phone" fails pre-dispatch (missing driver)
        # and persists both cooling_pending=True and last_released_selector="phone".
        deferred_fail = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id=lease_a,
            cool_after=True,
            allow_stop=True,
            driver=None,
            registry=DriverRegistry(),
        )
        assert deferred_fail.ok is False and deferred_fail.transition == "unsupported"
        row_a = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, udid_a)
        assert row_a is not None and row_a.cooling_pending is True
        assert row_a.last_released_selector == "phone"

        # Rename original simulator away and reuse display name "phone" on a different UUID.
        drv.devices = {
            udid_a: {"name": "phone-old", "udid": udid_a, "state": "Booted"},
            udid_b: {"name": "phone", "udid": udid_b, "state": "Booted"},
        }
        reconcile_warm_pool(paths, drivers={BackendKind.MAC_NATIVE: drv})
        drv.calls.clear()

        # Wrong lease ID for "phone" must NOT stop either simulator.
        wrong_id = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id="wpl-wrong",
            cool_after=True,
            allow_stop=True,
            driver=drv,
        )
        assert wrong_id.ok is True and wrong_id.transition == "noop"
        assert [c[1][0] for c in drv.calls if c[0] == "stop_device"] == []

        retry = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            lease_id=lease_a,
            cool_after=True,
            allow_stop=True,
            driver=drv,
        )
        assert retry.ok is True
        stops = [c[1][0] for c in drv.calls if c[0] == "stop_device"]
        assert stops == [udid_a]
        final_a = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, udid_a)
        assert final_a is not None and final_a.cooling_pending is False

    @pytest.mark.parametrize("pending", [False, True], ids=["active", "pending"])
    @pytest.mark.parametrize("retry", ["alice", "bob", "wrong_id", "force"])
    def test_round50_pending_cool_retry_enforces_last_released_owner(
        self, tmp_path: Path, pending: bool, retry: str
    ) -> None:
        """Pending cooling retries honor ``--owner`` against ``last_released_owner`` while
        preserving ``force=True`` and legacy rows with ``last_released_owner=None``."""
        paths = SimboxPaths(home=tmp_path / "pool")
        backend = BackendKind.ANDROID
        drv = _FakeDriver(backend, provenance=HardwareProvenance.ANDROID_HOST)
        acq = acquire_warm_slot(
            paths, device_name="pixel9", backend=backend, driver=drv, owner="alice"
        )
        assert acq.ok and acq.slot is not None and acq.slot.lease_id is not None

        if pending:
            drv.fail_cool = True
            first = release_warm_slot(
                paths,
                device_name="pixel9",
                backend=backend,
                driver=drv,
                owner="alice",
                lease_id=acq.slot.lease_id,
                cool_after=True,
            )
            assert first.ok is False and first.data["released"] is True
            mid = get_warm_pool_status(paths).get_slot(backend, "pixel9")
            assert mid is not None and mid.cooling_pending is True
            assert mid.last_released_owner == "alice"

        drv.calls.clear()
        drv.fail_cool = False
        if retry == "force":
            res = release_warm_slot(
                paths,
                device_name="pixel9",
                backend=backend,
                driver=drv,
                force=True,
                cool_after=True,
            )
        elif retry == "wrong_id":
            res = release_warm_slot(
                paths,
                device_name="pixel9",
                backend=backend,
                driver=drv,
                lease_id="wpl-other",
                cool_after=True,
            )
        else:
            res = release_warm_slot(
                paths,
                device_name="pixel9",
                backend=backend,
                driver=drv,
                owner=retry,
                cool_after=True,
            )
        stops = [c[1][0] for c in drv.calls if c[0] == "stop_device"]
        if retry in ("alice", "force"):
            assert res.ok is True and stops == ["pixel9"]
        else:
            assert stops == []
            if pending:
                assert res.ok is True and res.transition == "noop"
            else:
                assert res.ok is False

    @pytest.mark.parametrize("binding", ["absent", "name-bound", "uuid-bound"])
    @pytest.mark.parametrize(
        "selector_kind",
        ["phone", "uuid_a", "uuid_b"],
    )
    def test_round51_late_cooling_binds_release_uuid_and_survives_rename(
        self,
        tmp_path: Path,
        binding: str,
        selector_kind: str,
    ) -> None:
        """CR R51 #2A: Late cooling requires the canonical UUID bound at release time (never
        inferring a rebound simulator B from display-name reconciliation) while preserving
        late cooling of UUID-bound simulator A after rename via its release selector."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "F1111111-AAAA-4BBB-8CCC-111111111111"
        udid_b = "22222222-AAAA-4BBB-8CCC-222222222222"
        lease_id = "wpl-r51-late"
        backend = BackendKind.MAC_NATIVE
        key = udid_a if binding == "uuid-bound" else "phone"
        aliases = ("phone",) if binding == "absent" else ("phone", udid_a)
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        seed_row = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, key),
            device_name=key,
            backend=backend,
            state="leased",
            lease_id=lease_id,
            lease_owner="alice",
            aliases=aliases,
            updated_at=utc_now_iso(),
        )
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(seed_row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        drv = _FakeDriver(
            backend,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={udid_a: {"udid": udid_a, "name": "phone", "state": "Booted"}},
        )
        rel_keep = release_warm_slot(
            paths,
            device_name="phone",
            backend=backend,
            lease_id=lease_id,
            cool_after=False,
            allow_stop=True,
            driver=drv,
        )
        assert rel_keep.ok is True and rel_keep.data["released"] is True

        # Rename A away and assign "phone" to a different running simulator B, then reconcile.
        drv.devices = {
            udid_a: {"udid": udid_a, "name": "renamed", "state": "Booted"},
            udid_b: {"udid": udid_b, "name": "phone", "state": "Booted"},
        }
        reconcile_warm_pool(paths, drivers={backend: drv})
        drv.calls.clear()
        before_bytes = state_path.read_bytes()

        selector = {"phone": "phone", "uuid_a": udid_a, "uuid_b": udid_b}[selector_kind]
        res = release_warm_slot(
            paths,
            device_name=selector,
            backend=backend,
            lease_id=lease_id,
            cool_after=True,
            allow_stop=True,
            driver=drv,
        )
        stops = [c[1][0] for c in drv.calls if c[0] == "stop_device"]
        assert udid_b not in stops
        if binding == "absent" or selector_kind == "uuid_b":
            assert stops == []
            assert state_path.read_bytes() == before_bytes
            if binding == "absent" and selector_kind in ("phone", "uuid_b"):
                assert res.ok is False and res.transition == "identity_unresolved"
        else:
            assert res.ok is True and stops == [udid_a]

    @pytest.mark.parametrize("backend", [BackendKind.ANDROID, BackendKind.MAC_NATIVE])
    @pytest.mark.parametrize(
        "case",
        [
            "success",
            "failure_then_observed_cold",
            "failed_still_warm",
            "never_asked",
            "owner_no_id",
        ],
    )
    def test_round51_completed_cooldown_stays_ineligible_after_external_rewarm(
        self,
        tmp_path: Path,
        backend: BackendKind,
        case: str,
    ) -> None:
        """CR R51 #2B: Completed cooldowns (whether via direct stop or observed cold during
        reconciliation) remain ineligible for late arming even after external restart + reconcile,
        while failed-still-warm retries and never-cooled exact-ID releases still cool."""
        paths = SimboxPaths(home=tmp_path / "home")
        is_mac = backend is BackendKind.MAC_NATIVE
        name = "F1111111-AAAA-4BBB-8CCC-111111111111" if is_mac else "pixel9"
        live = (
            {"udid": name, "name": "phone", "state": "Booted"}
            if is_mac
            else {
                "name": name,
                "state": "Running",
            }
        )
        drv = _FakeDriver(
            backend,
            devices={name: dict(live)},
            provenance=(
                HardwareProvenance.APPLE_HARDWARE if is_mac else HardwareProvenance.ANDROID_HOST
            ),
        )
        acq = acquire_warm_slot(paths, device_name=name, backend=backend, driver=drv, owner="alice")
        assert acq.ok and acq.slot is not None and acq.slot.lease_id is not None
        lid = acq.slot.lease_id

        drv.fail_cool = case.startswith("fail")
        rel = release_warm_slot(
            paths,
            device_name=name,
            backend=backend,
            driver=drv,
            lease_id=lid,
            cool_after=case not in ("never_asked", "owner_no_id"),
            allow_stop=True,
        )
        assert rel.data["released"] is True
        assert rel.ok is (not drv.fail_cool)
        row_mid = get_warm_pool_status(paths).get_slot(backend, name)
        assert row_mid is not None and row_mid.cooling_pending is drv.fail_cool

        drv.fail_cool = False
        if case == "failure_then_observed_cold":
            drv.devices[name] = {**live, "state": "Shutdown" if is_mac else "Stopped"}
            reconcile_warm_pool(paths, drivers={backend: drv})
            row_cold = get_warm_pool_status(paths).get_slot(backend, name)
            assert (
                row_cold is not None and row_cold.state == "cold" and not row_cold.cooling_pending
            )

        # External restart followed by reconciliation restores state="warm".
        drv.devices[name] = dict(live)
        reconcile_warm_pool(paths, drivers={backend: drv})
        row_warm = get_warm_pool_status(paths).get_slot(backend, name)
        assert row_warm is not None and row_warm.state == "warm"

        before_bytes = warm_pool_state_path(paths).read_bytes()
        drv.calls.clear()
        if case == "owner_no_id":
            after = release_warm_slot(
                paths,
                device_name=name,
                backend=backend,
                driver=drv,
                owner="alice",
                cool_after=True,
                allow_stop=True,
            )
        else:
            after = release_warm_slot(
                paths,
                device_name=name,
                backend=backend,
                driver=drv,
                lease_id=lid,
                cool_after=True,
                allow_stop=True,
            )
        stops = [c[1][0] for c in drv.calls if c[0] == "stop_device"]
        if case in ("never_asked", "failed_still_warm"):
            assert after.ok is True and stops == [name]
        else:
            assert after.ok is True and after.transition == "noop"
            assert stops == []
            assert warm_pool_state_path(paths).read_bytes() == before_bytes

    @pytest.mark.parametrize("reverse", [False, True])
    @pytest.mark.parametrize(
        ("force", "key"),
        [(False, None), (True, None), (True, "wpl-wrong"), (True, "wpl-r51-force")],
    )
    def test_round51_force_selects_pending_uuid_sibling_regardless_of_row_order(
        self,
        tmp_path: Path,
        reverse: bool,
        force: bool,
        key: str | None,
    ) -> None:
        """CR R51 #1: ``force=True`` with a mismatched owner selects the pending UUID sibling
        even when an unleased name row (``0phone``) sorts first, keeping exact-ID checks."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "F1111111-AAAA-4BBB-8CCC-111111111111"
        backend = BackendKind.MAC_NATIVE
        name_row = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, "0phone"),
            device_name="0phone",
            backend=backend,
            state="cold",
            aliases=("0phone", udid_a),
            updated_at=utc_now_iso(),
        )
        uuid_row = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, udid_a),
            device_name=udid_a,
            backend=backend,
            state="warm",
            aliases=(udid_a, "0phone"),
            cooling_pending=True,
            last_released_lease_id="wpl-r51-force",
            last_released_owner="alice",
            updated_at=utc_now_iso(),
        )
        rows = (uuid_row, name_row) if reverse else (name_row, uuid_row)
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=rows, updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        drv = _FakeDriver(
            backend,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={udid_a: {"udid": udid_a, "name": "0phone", "state": "Booted"}},
        )
        res = release_warm_slot(
            paths,
            device_name="0phone",
            backend=backend,
            driver=drv,
            owner="bob",
            lease_id=key,
            force=force,
            cool_after=True,
            allow_stop=True,
        )
        stops = [c[1][0] for c in drv.calls if c[0] == "stop_device"]
        expected = [udid_a] if force and key in (None, "wpl-r51-force") else []
        assert stops == expected, (res.transition, stops)

    @pytest.mark.parametrize("prior_pending", [False, True], ids=["late_eligible", "pending"])
    def test_round52_cross_backend_lease_grant_retires_sibling_release_authority(
        self, tmp_path: Path, prior_pending: bool
    ) -> None:
        """CR R52 #1: A replacement lease on another alias-capable backend for the same
        unambiguous UUID retires stale release/cooling authority on sibling backends while
        leaving other UUIDs untouched."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "F1111111-AAAA-4BBB-8CCC-111111111111"
        udid_b = "22222222-AAAA-4BBB-8CCC-222222222222"
        mac_drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                udid_a: {"udid": udid_a, "name": "phone-a", "state": "Booted"},
                udid_b: {"udid": udid_b, "name": "phone-b", "state": "Booted"},
            },
        )
        x86_drv = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
            devices={udid_a: {"udid": udid_a, "name": "phone-a", "state": "Running"}},
        )
        # Seed an already-warm linux-x86sim row for A and a distinct mac-native row for B.
        acq_a = acquire_warm_slot(
            paths, device_name=udid_a, backend=BackendKind.MAC_NATIVE, driver=mac_drv, owner="alice"
        )
        assert acq_a.ok and acq_a.slot is not None and acq_a.slot.lease_id is not None
        lease_a = acq_a.slot.lease_id
        acq_b = acquire_warm_slot(
            paths, device_name=udid_b, backend=BackendKind.MAC_NATIVE, driver=mac_drv, owner="alice"
        )
        assert acq_b.ok and acq_b.slot is not None and acq_b.slot.lease_id is not None
        lease_b = acq_b.slot.lease_id
        assert (
            release_warm_slot(
                paths,
                device_name=udid_b,
                backend=BackendKind.MAC_NATIVE,
                driver=mac_drv,
                lease_id=lease_b,
                cool_after=False,
            ).ok
            is True
        )

        # Release mac-native L1 on A either keep-warm (late_cool_eligible) or failed-cool (pending).
        if prior_pending:
            mac_drv.fail_cool = True
        rel_a = release_warm_slot(
            paths,
            device_name=udid_a,
            backend=BackendKind.MAC_NATIVE,
            driver=mac_drv,
            lease_id=lease_a,
            cool_after=prior_pending,
            allow_stop=True,
        )
        assert rel_a.data["released"] is True and rel_a.ok is (not prior_pending)
        mac_drv.fail_cool = False

        # Grant and release a replacement lease on linux-x86sim for the same UUID A.
        acq_x86 = acquire_warm_slot(
            paths,
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            driver=x86_drv,
            owner="bob",
        )
        assert acq_x86.ok and acq_x86.slot is not None and acq_x86.slot.lease_id is not None
        # mac-native A's release authority must already be retired; B must stay intact.
        mac_row_a = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, udid_a)
        mac_row_b = get_warm_pool_status(paths).get_slot(BackendKind.MAC_NATIVE, udid_b)
        assert mac_row_a is not None
        assert mac_row_a.cooling_pending is False and mac_row_a.late_cool_eligible is False
        assert mac_row_a.last_released_lease_id is None
        assert mac_row_b is not None and mac_row_b.late_cool_eligible is True
        assert mac_row_b.last_released_lease_id == lease_b

        assert (
            release_warm_slot(
                paths,
                device_name=udid_a,
                backend=BackendKind.LINUX_X86SIM,
                driver=x86_drv,
                lease_id=acq_x86.slot.lease_id,
                cool_after=False,
            ).ok
            is True
        )
        mac_drv.calls.clear()
        stale = release_warm_slot(
            paths,
            device_name=udid_a,
            backend=BackendKind.MAC_NATIVE,
            driver=mac_drv,
            lease_id=lease_a,
            cool_after=True,
            allow_stop=True,
        )
        assert stale.ok is True and stale.transition == "noop"
        assert [c[1][0] for c in mac_drv.calls if c[0] == "stop_device"] == []

    @pytest.mark.parametrize("backend_stop_ok", [True, False], ids=["stop_ok", "stop_failed"])
    @pytest.mark.parametrize("direct_cool", [False, True], ids=["release_cool", "direct_cool"])
    def test_round52_guard_lost_retires_cooling_markers_only_when_backend_stop_succeeded(
        self, tmp_path: Path, backend_stop_ok: bool, direct_cool: bool
    ) -> None:
        """CR R52 #2: When post-stop guard verification reports ``guard_lost``, retire
        ``cooling_pending`` and ``late_cool_eligible`` iff the backend stop succeeded and
        covered the target, while keeping failed stops retryable."""
        paths = SimboxPaths(home=tmp_path / "home")
        backend = BackendKind.ANDROID

        class _GuardLosingAndroidDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(backend, provenance=HardwareProvenance.ANDROID_HOST)
                self.inject_loss = False

            def stop_device(
                self,
                device_name: str,
                *,
                dry_run: bool = False,
                expected_serials: Collection[str] | None = None,
            ) -> DriverActionResult:
                if self.inject_loss:
                    self.inject_loss = False
                    for lease in list_simlock_leases(paths=paths):
                        release_simlock_lease(
                            resource=lease.resource,
                            lease_id=lease.lease_id,
                            force=True,
                            paths=paths,
                        )
                return super().stop_device(
                    device_name, dry_run=dry_run, expected_serials=expected_serials
                )

        drv = _GuardLosingAndroidDriver()
        acq = acquire_warm_slot(
            paths, device_name="pixel9", backend=backend, driver=drv, owner="alice"
        )
        assert acq.ok and acq.slot is not None and acq.slot.lease_id is not None
        lid = acq.slot.lease_id

        if direct_cool:
            assert (
                release_warm_slot(
                    paths,
                    device_name="pixel9",
                    backend=backend,
                    driver=drv,
                    lease_id=lid,
                    cool_after=False,
                ).ok
                is True
            )
            drv.inject_loss = True
            drv.fail_cool = not backend_stop_ok
            res = cool_pool_device(paths, device_name="pixel9", backend=backend, driver=drv)
        else:
            drv.inject_loss = True
            drv.fail_cool = not backend_stop_ok
            res = release_warm_slot(
                paths,
                device_name="pixel9",
                backend=backend,
                driver=drv,
                lease_id=lid,
                cool_after=True,
            )

        assert res.ok is False
        cool_payload = res.data["cool_result"] if not direct_cool else res.to_dict()
        assert cool_payload["transition"] == "guard_lost"
        assert cool_payload["data"]["guard_exclusivity_lost"] is True
        assert cool_payload["data"]["backend_cool_ok"] is backend_stop_ok

        row = get_warm_pool_status(paths).get_slot(backend, "pixel9")
        assert row is not None and row.last_error is not None
        if backend_stop_ok:
            assert row.cooling_pending is False and row.late_cool_eligible is False
        elif direct_cool:
            assert row.late_cool_eligible is True
        else:
            assert row.cooling_pending is True

        # Device restarts externally before reconcile records it stopped, then reconcile saves warm.
        drv.fail_cool = False
        drv.devices["pixel9"] = {"name": "pixel9", "state": "Running"}
        reconcile_warm_pool(paths, drivers={backend: drv})
        drv.calls.clear()
        retry = release_warm_slot(
            paths,
            device_name="pixel9",
            backend=backend,
            driver=drv,
            lease_id=lid,
            cool_after=True,
        )
        stops = [c[1][0] for c in drv.calls if c[0] == "stop_device"]
        if backend_stop_ok:
            assert retry.ok is True and retry.transition == "noop" and stops == []
        else:
            assert retry.ok is True and stops == ["pixel9"]

    @pytest.mark.parametrize(
        "case",
        [
            "own_pending",
            "own_pending_no_cool",
            "other_owner",
            "legacy_unowned",
            "wrong_id",
            "force_active",
        ],
    )
    def test_round52_owner_only_retry_selects_own_pending_cooldown_over_foreign_lease(
        self, tmp_path: Path, case: str
    ) -> None:
        """CR R52 #3: Owner-only cooling retries by shared name select an explicitly
        owner-matched pending sibling ahead of a foreign active lease, while preserving
        ``owner_mismatch`` (including ``cool_after=False``), ``lease_mismatch``, legacy
        unattributed safety, and ``force=True`` active release."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "F1111111-AAAA-4BBB-8CCC-111111111111"
        udid_b = "22222222-AAAA-4BBB-8CCC-222222222222"
        backend = BackendKind.MAC_NATIVE
        foreign_row = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, "phone"),
            device_name="phone",
            backend=backend,
            state="leased",
            lease_owner="bob",
            lease_id="wpl-bob-active",
            lease_expires_at=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            aliases=("phone", udid_b),
            updated_at=utc_now_iso(),
        )
        pending_owner = None if case == "legacy_unowned" else "alice"
        pending_row = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, udid_a),
            device_name=udid_a,
            backend=backend,
            state="warm",
            aliases=(udid_a, "phone"),
            cooling_pending=True,
            last_released_lease_id="wpl-alice-pend",
            last_released_owner=pending_owner,
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(
                WarmPoolSnapshot(
                    slots=(foreign_row, pending_row), updated_at=utc_now_iso()
                ).to_dict()
            ),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        drv = _FakeDriver(
            backend,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                udid_a: {"udid": udid_a, "name": "phone-old", "state": "Booted"},
                udid_b: {"udid": udid_b, "name": "phone", "state": "Booted"},
            },
        )
        caller_owner = "charlie" if case == "other_owner" else "alice"
        res = release_warm_slot(
            paths,
            device_name="phone",
            backend=backend,
            driver=drv,
            owner=caller_owner,
            lease_id="wpl-wrong" if case == "wrong_id" else None,
            force=(case == "force_active"),
            cool_after=(case != "own_pending_no_cool"),
            allow_stop=True,
        )
        stops = [c[1][0] for c in drv.calls if c[0] == "stop_device"]
        if case == "own_pending":
            assert res.ok is True and stops == [udid_a]
            bob_after = get_warm_pool_status(paths).get_slot(backend, "phone")
            assert bob_after is not None and bob_after.lease_owner == "bob"
        elif case == "force_active":
            assert res.ok is True and res.data["released"] is True and stops == [udid_b]
        elif case == "wrong_id":
            assert res.ok is False and res.transition == "lease_mismatch" and stops == []
        else:
            assert res.ok is False and res.transition == "owner_mismatch" and stops == []

    @pytest.mark.parametrize(
        "primary_has_uuid", [True, False], ids=["primary_uuid", "primary_name"]
    )
    @pytest.mark.parametrize("sibling_mode", ["pending", "late_eligible"])
    @pytest.mark.parametrize("fail_stop", [False, True], ids=["stop_ok", "stop_failed"])
    def test_round53_direct_stop_retires_inactive_sibling_cooling_authority(
        self,
        tmp_path: Path,
        primary_has_uuid: bool,
        sibling_mode: str,
        fail_stop: bool,
    ) -> None:
        """CR R53 #1: A successful direct stop retires ``cooling_pending`` and
        ``late_cool_eligible`` on inactive unambiguous same-UUID sibling rows under the commit
        lock, while leaving failed stops retryable and other-UUID/unresolved siblings intact."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "F1111111-AAAA-4BBB-8CCC-111111111111"
        udid_b = "22222222-AAAA-4BBB-8CCC-222222222222"
        backend = BackendKind.MAC_NATIVE
        primary_row = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, "phone"),
            device_name="phone",
            backend=backend,
            state="warm",
            aliases=("phone", udid_a) if primary_has_uuid else ("phone",),
            updated_at=utc_now_iso(),
        )
        sibling_a = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, udid_a),
            device_name=udid_a,
            backend=backend,
            state="warm",
            aliases=(udid_a, "phone"),
            cooling_pending=(sibling_mode == "pending"),
            late_cool_eligible=(sibling_mode == "late_eligible"),
            last_released_lease_id="wpl-r53-a",
            last_released_owner="alice",
            last_released_uuid=udid_a,
            last_error="previous cooldown error",
            updated_at=utc_now_iso(),
        )
        sibling_b = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, udid_b),
            device_name=udid_b,
            backend=backend,
            state="warm",
            aliases=(udid_b,),
            cooling_pending=True,
            last_released_lease_id="wpl-r53-b",
            last_released_owner="alice",
            last_released_uuid=udid_b,
            updated_at=utc_now_iso(),
        )
        # Sole UUID matches udid_a on LINUX_X86SIM so only identity_unresolved prevents retirement.
        unresolved_a = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=(udid_a,),
            identity_unresolved=True,
            cooling_pending=True,
            last_released_lease_id="wpl-r53-u",
            last_released_owner="alice",
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(
                WarmPoolSnapshot(
                    slots=(primary_row, sibling_a, sibling_b, unresolved_a),
                    updated_at=utc_now_iso(),
                ).to_dict()
            ),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        drv = _FakeDriver(
            backend,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                udid_a: {"udid": udid_a, "name": "phone", "state": "Booted"},
                udid_b: {"udid": udid_b, "name": "other", "state": "Booted"},
            },
            fail_cool=fail_stop,
        )
        cool_res = cool_pool_device(
            paths, device_name="phone", backend=backend, driver=drv, allow_stop=True
        )
        assert cool_res.ok is (not fail_stop)
        snap = get_warm_pool_status(paths)
        row_a = snap.get_slot(backend, udid_a)
        row_b = snap.get_slot(backend, udid_b)
        row_u = snap.get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert row_a is not None and row_b is not None and row_u is not None
        # Other UUID and unresolved sibling are NEVER modified.
        assert row_b.cooling_pending is True
        assert row_u.cooling_pending is True
        if fail_stop:
            assert row_a.cooling_pending is (sibling_mode == "pending")
            assert row_a.late_cool_eligible is (sibling_mode == "late_eligible")
            assert row_a.last_error == "previous cooldown error"
        else:
            assert row_a.cooling_pending is False and row_a.late_cool_eligible is False
            # CR R54 #2: Clear stale error on pending retirement, keep error on late-only rows.
            if sibling_mode == "pending":
                assert row_a.last_error is None
            else:
                assert row_a.last_error == "previous cooldown error"

        # Restart A and retry the original lease ID: retired sibling must NOT stop A again.
        drv.fail_cool = False
        drv.devices[udid_a] = {"udid": udid_a, "name": "phone", "state": "Booted"}
        drv.calls.clear()
        retry = release_warm_slot(
            paths,
            device_name=udid_a,
            backend=backend,
            driver=drv,
            lease_id="wpl-r53-a",
            cool_after=True,
            allow_stop=True,
        )
        stops = [c[1][0] for c in drv.calls if c[0] == "stop_device"]
        if fail_stop:
            assert retry.ok is True and stops == [udid_a]
        else:
            assert retry.ok is True and retry.transition == "noop" and stops == []

    @pytest.mark.parametrize("reverse", [False, True])
    @pytest.mark.parametrize(
        ("with_foreign", "legacy_unowned"),
        [(False, False), (True, False), (False, True)],
        ids=["owned_no_foreign", "owned_with_foreign", "legacy_no_foreign"],
    )
    def test_round53_ambiguous_owner_only_pending_retry_refused_regardless_of_order(
        self,
        tmp_path: Path,
        reverse: bool,
        with_foreign: bool,
        legacy_unowned: bool,
    ) -> None:
        """CR R53 #2: Multiple matching pending rows under the same display name refuse
        owner-only retries with UUID/lease_id guidance in either snapshot order, while exact
        lease_id and explicit UUID retries still stop only the requested simulator."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "F1111111-AAAA-4BBB-8CCC-111111111111"
        udid_b = "22222222-AAAA-4BBB-8CCC-222222222222"
        udid_c = "33333333-AAAA-4BBB-8CCC-333333333333"
        backend = BackendKind.MAC_NATIVE
        rec_owner = None if legacy_unowned else "alice"
        row_a = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, udid_a),
            device_name=udid_a,
            backend=backend,
            state="warm",
            aliases=(udid_a, "phone"),
            cooling_pending=True,
            last_released_lease_id="wpl-r53-pend-a",
            last_released_owner=rec_owner,
            updated_at=utc_now_iso(),
        )
        row_b = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, udid_b),
            device_name=udid_b,
            backend=backend,
            state="warm",
            aliases=(udid_b, "phone"),
            cooling_pending=True,
            last_released_lease_id="wpl-r53-pend-b",
            last_released_owner=rec_owner,
            updated_at=utc_now_iso(),
        )
        rows: list[WarmPoolSlot] = [row_b, row_a] if reverse else [row_a, row_b]
        if with_foreign:
            rows.insert(
                0,
                WarmPoolSlot(
                    slot_id=canonical_slot_id(backend, "phone"),
                    device_name="phone",
                    backend=backend,
                    state="leased",
                    lease_owner="bob",
                    lease_id="wpl-r53-bob-c",
                    lease_expires_at=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                    aliases=("phone", udid_c),
                    updated_at=utc_now_iso(),
                ),
            )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=tuple(rows), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        drv = _FakeDriver(
            backend,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                udid_a: {"udid": udid_a, "name": "phone-a", "state": "Booted"},
                udid_b: {"udid": udid_b, "name": "phone-b", "state": "Booted"},
                udid_c: {"udid": udid_c, "name": "phone", "state": "Booted"},
            },
        )
        before_bytes = state_path.read_bytes()
        ambig = release_warm_slot(
            paths,
            device_name="phone",
            backend=backend,
            driver=drv,
            owner="alice",
            cool_after=True,
            allow_stop=True,
        )
        assert ambig.ok is False and ambig.transition == "identity_unresolved"
        assert ambig.data.get("ambiguous_pending") is True
        assert "lease_id" in ambig.detail and "UUID" in ambig.detail
        assert [c[1][0] for c in drv.calls if c[0] == "stop_device"] == []
        assert state_path.read_bytes() == before_bytes

        # Disambiguating with exact lease_id stops only A and leaves B pending & Bob leased.
        exact = release_warm_slot(
            paths,
            device_name="phone",
            backend=backend,
            driver=drv,
            owner="alice",
            lease_id="wpl-r53-pend-a",
            cool_after=True,
            allow_stop=True,
        )
        assert exact.ok is True
        assert [c[1][0] for c in drv.calls if c[0] == "stop_device"] == [udid_a]
        snap_after = get_warm_pool_status(paths)
        b_after = snap_after.get_slot(backend, udid_b)
        assert b_after is not None and b_after.cooling_pending is True
        if with_foreign:
            c_after = snap_after.get_slot(backend, "phone")
            assert c_after is not None and c_after.lease_owner == "bob"

    @pytest.mark.parametrize("backend", [BackendKind.ANDROID, BackendKind.MAC_NATIVE])
    @pytest.mark.parametrize("mode", ["fresh", "pending_retry", "late_exact_id"])
    @pytest.mark.parametrize("backend_stop_ok", [True, False], ids=["stop_ok", "stop_failed"])
    def test_round53_guard_lost_release_guidance_distinguishes_completed_vs_unfinished(
        self,
        tmp_path: Path,
        backend: BackendKind,
        mode: str,
        backend_stop_ok: bool,
    ) -> None:
        """CR R53 #3: Release responses omit ``retry cool_pool_device()`` and report
        ``cool_completed=True`` when backend stop succeeded despite post-stop ``guard_lost``,
        while retaining retry guidance when backend stop failed."""
        paths = SimboxPaths(home=tmp_path / "home")
        is_mac = backend is BackendKind.MAC_NATIVE
        name = "F1111111-AAAA-4BBB-8CCC-111111111111" if is_mac else "pixel9"
        live = (
            {"udid": name, "name": "phone", "state": "Booted"}
            if is_mac
            else {"name": name, "state": "Running"}
        )

        class _GuardDropDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    backend,
                    devices={name: dict(live)},
                    provenance=(
                        HardwareProvenance.APPLE_HARDWARE
                        if is_mac
                        else HardwareProvenance.ANDROID_HOST
                    ),
                )
                self.inject_loss = False

            def stop_device(
                self,
                device_name: str,
                *,
                dry_run: bool = False,
                expected_serials: Collection[str] | None = None,
            ) -> DriverActionResult:
                if self.inject_loss:
                    self.inject_loss = False
                    for lease in list_simlock_leases(paths=paths):
                        release_simlock_lease(
                            resource=lease.resource,
                            lease_id=lease.lease_id,
                            force=True,
                            paths=paths,
                        )
                return super().stop_device(
                    device_name, dry_run=dry_run, expected_serials=expected_serials
                )

        drv = _GuardDropDriver()
        acq = acquire_warm_slot(paths, device_name=name, backend=backend, driver=drv, owner="alice")
        assert acq.ok and acq.slot is not None and acq.slot.lease_id is not None
        lid = acq.slot.lease_id

        if mode == "pending_retry":
            drv.fail_cool = True
            first = release_warm_slot(
                paths,
                device_name=name,
                backend=backend,
                driver=drv,
                lease_id=lid,
                cool_after=True,
                allow_stop=True,
            )
            assert first.ok is False and first.data["released"] is True
        elif mode == "late_exact_id":
            keep = release_warm_slot(
                paths,
                device_name=name,
                backend=backend,
                driver=drv,
                lease_id=lid,
                cool_after=False,
                allow_stop=True,
            )
            assert keep.ok is True and keep.data["released"] is True

        drv.inject_loss = True
        drv.fail_cool = not backend_stop_ok
        res = release_warm_slot(
            paths,
            device_name=name,
            backend=backend,
            driver=drv,
            lease_id=lid,
            cool_after=True,
            allow_stop=True,
        )
        assert res.ok is False and res.transition == "guard_lost"
        assert res.data["cool_completed"] is backend_stop_ok
        assert res.data["cool_failed"] is (not backend_stop_ok)
        assert ("cool_pool_device()" in res.detail) is (not backend_stop_ok)

    @pytest.mark.parametrize(
        "freeze_mode",
        [
            "no_uuid",
            "echo_device_name",
            "echo_record_device",
            "conflict",
            "replaced_uuid_b",
            "confirmed_uuid_a",
        ],
    )
    def test_round54_x86sim_name_freeze_retires_sibling_only_for_confirmed_uuid(
        self, tmp_path: Path, freeze_mode: str
    ) -> None:
        """CR R54 #1: An x86sim display-name freeze retires sibling cooldowns ONLY when the
        backend freeze result explicitly confirms a single UUID via udid/uuid/device_uuid;
        echoed device names, conflicting UUIDs, or unconfirmed freezes leave A retryable."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "F1111111-AAAA-4BBB-8CCC-111111111111"
        udid_b = "22222222-AAAA-4BBB-8CCC-222222222222"

        class _X86FreezeDriver(_FakeDriver):
            def __init__(self, mode: str) -> None:
                super().__init__(
                    BackendKind.LINUX_X86SIM,
                    provenance=HardwareProvenance.LINUX_EMULATED,
                    devices={"phone": {"name": "phone", "udid": udid_a, "state": "Running"}},
                )
                self._mode = mode

            def freeze_device(self, device_name: str) -> DriverActionResult:
                self.calls.append(("freeze_device", (device_name,), {}))
                payload: dict[str, Any] = {"method": "cgroup-v2"}
                if self._mode == "confirmed_uuid_a":
                    payload["udid"] = udid_a
                elif self._mode == "replaced_uuid_b":
                    payload["udid"] = udid_b
                elif self._mode == "echo_device_name":
                    payload["device_name"] = udid_a
                elif self._mode == "echo_record_device":
                    payload["record"] = {"device": udid_a, "method": "cgroup-v2"}
                elif self._mode == "conflict":
                    payload["udid"] = udid_a
                    payload["uuid"] = udid_b
                return DriverActionResult(
                    ok=True,
                    backend=BackendKind.LINUX_X86SIM,
                    node_id="local",
                    action="freeze-device",
                    device=device_name,
                    detail=f"Frozen {device_name}",
                    duration_ms=1.0,
                    data=payload,
                )

        x86_row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=("phone", udid_a),
            updated_at=utc_now_iso(),
        )
        mac_a = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, udid_a),
            device_name=udid_a,
            backend=BackendKind.MAC_NATIVE,
            state="warm",
            aliases=(udid_a, "phone"),
            cooling_pending=True,
            last_released_lease_id="wpl-r54-a",
            last_released_owner="alice",
            last_released_uuid=udid_a,
            last_error="previous stop failure",
            updated_at=utc_now_iso(),
        )
        mac_b = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, udid_b),
            device_name=udid_b,
            backend=BackendKind.MAC_NATIVE,
            state="warm",
            aliases=(udid_b,),
            cooling_pending=True,
            last_released_lease_id="wpl-r54-b",
            last_released_owner="alice",
            last_released_uuid=udid_b,
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(
                WarmPoolSnapshot(slots=(x86_row, mac_a, mac_b), updated_at=utc_now_iso()).to_dict()
            ),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        x86_drv = _X86FreezeDriver(freeze_mode)
        cool_res = cool_pool_device(
            paths, device_name="phone", backend=BackendKind.LINUX_X86SIM, driver=x86_drv
        )
        assert cool_res.ok is (freeze_mode == "confirmed_uuid_a")
        if freeze_mode != "confirmed_uuid_a":
            assert cool_res.data.get("backend_cool_ok") is True
            assert cool_res.data.get("cooling_completed") is False
        assert [c[1] for c in x86_drv.calls if c[0] == "freeze_device"] == [("phone",)]

        snap = get_warm_pool_status(paths)
        a_after = snap.get_slot(BackendKind.MAC_NATIVE, udid_a)
        b_after = snap.get_slot(BackendKind.MAC_NATIVE, udid_b)
        assert a_after is not None and b_after is not None
        if freeze_mode == "confirmed_uuid_a":
            assert a_after.cooling_pending is False and a_after.last_error is None
            assert b_after.cooling_pending is True
        elif freeze_mode == "replaced_uuid_b":
            assert a_after.cooling_pending is True
            assert b_after.cooling_pending is False
        else:
            assert a_after.cooling_pending is True
            assert b_after.cooling_pending is True

    @pytest.mark.parametrize("reverse", [False, True])
    def test_round54_unique_explicit_owner_precedes_ownerless_legacy_pending_row(
        self, tmp_path: Path, reverse: bool
    ) -> None:
        """CR R54 #3: One explicitly owner-matched pending row alongside an ownerless legacy
        pending row resolves cleanly to the owner's row without false ambiguity refusal."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "F1111111-AAAA-4BBB-8CCC-111111111111"
        udid_b = "22222222-AAAA-4BBB-8CCC-222222222222"
        backend = BackendKind.MAC_NATIVE
        owned_row = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, udid_a),
            device_name=udid_a,
            backend=backend,
            state="warm",
            aliases=(udid_a, "phone"),
            cooling_pending=True,
            last_released_lease_id="wpl-r54-owned",
            last_released_owner="alice",
            updated_at=utc_now_iso(),
        )
        legacy_row = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, udid_b),
            device_name=udid_b,
            backend=backend,
            state="warm",
            aliases=(udid_b, "phone"),
            cooling_pending=True,
            last_released_lease_id=None,
            last_released_owner=None,
            updated_at=utc_now_iso(),
        )
        rows = (legacy_row, owned_row) if reverse else (owned_row, legacy_row)
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=rows, updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        drv = _FakeDriver(
            backend,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                udid_a: {"udid": udid_a, "name": "phone-a", "state": "Booted"},
                udid_b: {"udid": udid_b, "name": "phone-b", "state": "Booted"},
            },
        )
        res = release_warm_slot(
            paths,
            device_name="phone",
            backend=backend,
            driver=drv,
            owner="alice",
            cool_after=True,
            allow_stop=True,
        )
        assert res.ok is True
        assert [c[1][0] for c in drv.calls if c[0] == "stop_device"] == [udid_a]
        snap_after = get_warm_pool_status(paths)
        leg_after = snap_after.get_slot(backend, udid_b)
        assert leg_after is not None and leg_after.cooling_pending is True

    @pytest.mark.parametrize("reverse", [False, True])
    @pytest.mark.parametrize(
        ("with_foreign", "legacy_unowned", "row_states"),
        [
            (False, False, ("warm", "warm")),
            (True, False, ("warm", "warm")),
            (False, True, ("cold", "cold")),
            (False, False, ("warm", "cold")),
        ],
        ids=["owned_no_foreign", "owned_with_foreign", "legacy_cold", "owned_mixed_states"],
    )
    def test_round54_mac_native_keep_warm_no_stop_bypasses_pending_ambiguity_refusal(
        self,
        tmp_path: Path,
        reverse: bool,
        with_foreign: bool,
        legacy_unowned: bool,
        row_states: tuple[str, str],
    ) -> None:
        """CR R54/R55/R56: With multiple matching pending rows on mac-native (even when one row
        holds an external simlock lease, rows are cold/mixed, or a foreign active lease is
        present), ``allow_stop=False`` returns an immediate order-independent no-stop ``noop``
        with ``slot=None``, zero driver calls, and no false ``warm``/``kept_warm`` claim, while
        ``allow_stop=True`` still refuses with ``identity_unresolved``."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "F1111111-AAAA-4BBB-8CCC-111111111111"
        udid_b = "22222222-AAAA-4BBB-8CCC-222222222222"
        udid_c = "33333333-AAAA-4BBB-8CCC-333333333333"
        backend = BackendKind.MAC_NATIVE
        rec_owner = None if legacy_unowned else "alice"
        triples = (
            ((udid_b, "wpl-r54-kw-b", row_states[1]), (udid_a, "wpl-r54-kw-a", row_states[0]))
            if reverse
            else (
                (udid_a, "wpl-r54-kw-a", row_states[0]),
                (udid_b, "wpl-r54-kw-b", row_states[1]),
            )
        )
        rows = [
            WarmPoolSlot(
                slot_id=canonical_slot_id(backend, uid),
                device_name=uid,
                backend=backend,
                state=row_state,
                aliases=(uid, "phone"),
                cooling_pending=True,
                last_released_lease_id=lid,
                last_released_owner=rec_owner,
                updated_at=utc_now_iso(),
            )
            for uid, lid, row_state in triples
        ]
        if with_foreign:
            rows.insert(
                0,
                WarmPoolSlot(
                    slot_id=canonical_slot_id(backend, udid_c),
                    device_name=udid_c,
                    backend=backend,
                    state="leased",
                    lease_owner="bob",
                    lease_id="wpl-r54-kw-bob",
                    lease_expires_at=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                    aliases=(udid_c, "phone"),
                    updated_at=utc_now_iso(),
                ),
            )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=tuple(rows), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)
        # Lock only UUID A in simlock so arbitrary row selection would diverge by row order.
        lock = acquire_simlock_lease(
            paths, udid_a, owner="outsider", ttl_seconds=300, prefer_builtin=True
        )
        assert lock.active
        before_bytes = state_path.read_bytes()

        drv = _FakeDriver(
            backend,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                udid_a: {"udid": udid_a, "name": "phone-a", "state": "Booted"},
                udid_b: {"udid": udid_b, "name": "phone-b", "state": "Booted"},
                udid_c: {"udid": udid_c, "name": "phone", "state": "Booted"},
            },
        )
        keep_res = release_warm_slot(
            paths,
            device_name="phone",
            backend=backend,
            driver=drv,
            owner="alice",
            cool_after=True,
            allow_stop=False,
        )
        assert keep_res.ok is True and keep_res.transition == "noop"
        assert keep_res.slot is None and keep_res.device_name == "phone"
        assert keep_res.state == "unknown" and keep_res.previous_state is None
        assert keep_res.data.get("kept_warm") is False
        assert keep_res.data.get("no_stop_policy") is True
        assert keep_res.data.get("readiness_observed") is False
        assert "keeping" not in keep_res.detail.lower()
        assert WarmPoolActionResult.from_dict(keep_res.to_dict()).state == "unknown"
        from simbox.cli.fabric import _format_warm_pool_action

        rendered = _format_warm_pool_action(keep_res)
        assert "-> unknown" in rendered and "-> cold" not in rendered and "-> warm" not in rendered
        with pytest.raises(FabricError):
            WarmPoolSlot(
                slot_id=canonical_slot_id(backend, udid_a),
                device_name=udid_a,
                backend=backend,
                state="unknown",
                updated_at=utc_now_iso(),
            )
        assert drv.calls == []
        assert state_path.read_bytes() == before_bytes

        stop_res = release_warm_slot(
            paths,
            device_name="phone",
            backend=backend,
            driver=drv,
            owner="alice",
            cool_after=True,
            allow_stop=True,
        )
        assert stop_res.ok is False and stop_res.transition == "identity_unresolved"
        assert drv.calls == []
        assert state_path.read_bytes() == before_bytes

    @pytest.mark.parametrize("mode", ["pending", "late", "fresh"])
    @pytest.mark.parametrize("outcome", ["missing", "replaced_b", "conflict", "confirmed_a"])
    def test_round55_x86sim_primary_uuid_bound_cooldown_requires_confirmed_uuid(
        self, tmp_path: Path, mode: str, outcome: str
    ) -> None:
        """CR R55 #1: A UUID-bound x86sim primary cooldown clears only when the freeze confirms
        the primary row's UUID; missing, conflicting, or replaced UUIDs preserve state and
        keep the cooldown retryable."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "F1111111-AAAA-4BBB-8CCC-111111111111"
        udid_b = "22222222-AAAA-4BBB-8CCC-222222222222"

        if mode == "fresh":
            primary = WarmPoolSlot(
                slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
                device_name="phone",
                backend=BackendKind.LINUX_X86SIM,
                state="leased",
                lease_owner="alice",
                lease_id="wpl-r55-rel",
                lease_expires_at=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                aliases=("phone", udid_a),
                updated_at=utc_now_iso(),
            )
        else:
            primary = WarmPoolSlot(
                slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
                device_name="phone",
                backend=BackendKind.LINUX_X86SIM,
                state="warm",
                aliases=("phone", udid_a),
                cooling_pending=(mode == "pending"),
                late_cool_eligible=(mode == "late"),
                last_released_lease_id="wpl-r55-rel",
                last_released_owner="alice",
                updated_at=utc_now_iso(),
            )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(primary,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        class _ConfirmFreezeDriver(_FakeX86SimDriverWithThaw):
            def __init__(self, mode_key: str) -> None:
                super().__init__(
                    devices={"phone": {"name": "phone", "udid": udid_a, "state": "Running"}}
                )
                self.mode_key = mode_key

            def freeze_device(
                self, device_name: str, *, dry_run: bool = False
            ) -> DriverActionResult:
                res = super().freeze_device(device_name, dry_run=dry_run)
                payload: dict[str, Any] = {"record": {"device": device_name}}
                if self.mode_key == "confirmed_a":
                    payload["record"]["device_uuid"] = udid_a.upper()
                elif self.mode_key == "replaced_b":
                    payload["udid"] = udid_b
                elif self.mode_key == "conflict":
                    payload["uuid"] = udid_a
                    payload["udid"] = udid_b
                return replace(res, data=payload)

        drv = _ConfirmFreezeDriver(outcome)
        if mode == "late":
            first = cool_pool_device(
                paths, device_name="phone", backend=BackendKind.LINUX_X86SIM, driver=drv
            )
            completed_first = bool(first.data.get("cooling_completed"))
        else:
            first = release_warm_slot(
                paths,
                device_name="phone",
                backend=BackendKind.LINUX_X86SIM,
                driver=drv,
                lease_id="wpl-r55-rel",
                cool_after=True,
            )
            completed_first = bool(first.data.get("cool_completed"))
        assert [c[1] for c in drv.calls if c[0] == "freeze_device"] == [("phone",)]
        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "phone")
        assert after is not None and after.canonical_uuid() == udid_a.lower()

        drv.calls.clear()
        drv.mode_key = "confirmed_a"
        drv.devices["phone"] = {"name": "phone", "udid": udid_a, "state": "Running"}
        second = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            lease_id="wpl-r55-rel",
            cool_after=True,
        )
        if outcome == "confirmed_a":
            assert first.ok is True
            assert completed_first is True
            assert after.state == "frozen"
            assert after.cooling_pending is False and after.late_cool_eligible is False
            assert second.ok is True and second.transition == "noop"
            assert [c[1] for c in drv.calls if c[0] == "freeze_device"] == []
        else:
            assert first.ok is False
            assert completed_first is False
            assert after.state == "cold"
            if mode == "late":
                assert first.data.get("backend_cool_ok") is True
            else:
                assert first.data.get("cool_failed") is True
                assert first.data["cool_result"]["data"].get("backend_cool_ok") is True
            assert after.cooling_pending or after.late_cool_eligible
            assert second.ok is True and second.data.get("cool_completed") is True
            assert [c[1] for c in drv.calls if c[0] == "freeze_device"] == [("phone",)]
            drv.calls.clear()
            third = release_warm_slot(
                paths,
                device_name="phone",
                backend=BackendKind.LINUX_X86SIM,
                driver=drv,
                lease_id="wpl-r55-rel",
                cool_after=True,
            )
            assert third.ok is True and third.transition == "noop"
            assert [c[1] for c in drv.calls if c[0] == "freeze_device"] == []

    @pytest.mark.parametrize("late", [False, True])
    @pytest.mark.parametrize(
        "payload_mode", ["none", "confirmed_a", "other_b", "conflict", "nested_conflict"]
    )
    def test_round55_x86sim_stop_fallback_rejects_conflicting_result_uuids(
        self, tmp_path: Path, late: bool, payload_mode: str
    ) -> None:
        """A UUID-dispatched x86sim ``stop_device`` fallback falls back to the dispatched UUID
        only when backend ``data`` reports zero UUIDs; conflicting UUIDs retire neither primary
        nor any cross-backend sibling."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "F1111111-AAAA-4BBB-8CCC-111111111111"
        udid_b = "22222222-AAAA-4BBB-8CCC-222222222222"
        primary = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=(udid_a,),
            cooling_pending=not late,
            late_cool_eligible=late,
            last_released_lease_id="wpl-r55-stop",
            last_released_owner="alice",
            updated_at=utc_now_iso(),
        )
        mac_a = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, udid_a),
            device_name=udid_a,
            backend=BackendKind.MAC_NATIVE,
            state="warm",
            aliases=(udid_a, "phone"),
            cooling_pending=True,
            last_released_lease_id="wpl-r55-mac-a",
            last_released_owner="alice",
            last_released_uuid=udid_a,
            updated_at=utc_now_iso(),
        )
        mac_b = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, udid_b),
            device_name=udid_b,
            backend=BackendKind.MAC_NATIVE,
            state="warm",
            aliases=(udid_b,),
            cooling_pending=True,
            last_released_lease_id="wpl-r55-mac-b",
            last_released_owner="alice",
            last_released_uuid=udid_b,
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(
                WarmPoolSnapshot(slots=(primary, mac_a, mac_b), updated_at=utc_now_iso()).to_dict()
            ),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        payload_map: dict[str, dict[str, Any]] = {
            "none": {},
            "confirmed_a": {"uuid": udid_a, "udid": udid_a.upper()},
            "other_b": {"uuid": udid_b},
            "conflict": {"uuid": udid_a, "udid": udid_b},
            "nested_conflict": {"uuid": udid_b, "record": {"device_uuid": udid_a}},
        }

        class _StopOnlyX86Driver(_FakeDriver):
            def stop_device(
                self,
                device_name: str,
                *,
                dry_run: bool = False,
                allow_ambiguous_cli: bool = True,
                expected_serials: Collection[str] | None = None,
            ) -> DriverActionResult:
                res = super().stop_device(
                    device_name, dry_run=dry_run, expected_serials=expected_serials
                )
                return replace(res, data=payload_map[payload_mode])

        drv = _StopOnlyX86Driver(
            BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
            devices={udid_a: {"name": udid_a, "udid": udid_a, "state": "Running"}},
        )
        res = cool_pool_device(
            paths,
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            allow_stop=True,
        )
        expected_a = payload_mode in ("none", "confirmed_a")
        expected_b = payload_mode == "other_b"
        assert res.ok is expected_a
        if not expected_a:
            assert res.data.get("backend_cool_ok") is True
        snap = get_warm_pool_status(paths)
        p_after = snap.get_slot(BackendKind.LINUX_X86SIM, udid_a)
        a_after = snap.get_slot(BackendKind.MAC_NATIVE, udid_a)
        b_after = snap.get_slot(BackendKind.MAC_NATIVE, udid_b)
        assert p_after is not None and a_after is not None and b_after is not None
        assert res.data.get("cooling_completed") is expected_a
        assert (p_after.cooling_pending or p_after.late_cool_eligible) is (not expected_a)
        assert a_after.cooling_pending is (not expected_a)
        assert b_after.cooling_pending is (not expected_b)

    @pytest.mark.parametrize("mode", ["stable", "unrelated", "replaced", "lost", "duplicate"])
    def test_round56_builtin_x86sim_freeze_reports_verified_uuid_through_real_record_serializer(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        mode: str,
    ) -> None:
        """CR R56 #1 & nitpick: Real ``LinuxX86SimDriver.freeze_device`` + ``NativeTurboClient``
        + ``FrozenDeviceRecord`` serializer brackets the freeze with pre/post live inventory
        probes, confirming ``device_uuid`` only when the target UUID is stable and unique."""
        import signal as signal_mod
        import subprocess

        from simbox.turbo import pool as turbo_pool
        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "f1111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=("phone", udid_a),
            cooling_pending=True,
            last_released_lease_id="wpl-r56-builtin",
            last_released_owner="alice",
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        fake_bin = tmp_path / "x86sim"
        fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_bin.chmod(0o755)
        sent_signals: list[int] = []

        def fake_run_bounded(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if "ps" in cmd:
                obj: dict[str, Any] = {"processes": [{"linux_pid": 42424, "name": "SpringBoard"}]}
            else:
                devices: list[dict[str, Any]] = [
                    {
                        "id": udid_a.upper(),
                        "name": "phone",
                        "state": "Running",
                        "home": True,
                        "installed": True,
                        "responsive": True,
                        "processes": 1,
                        "path": "/fake/device-a64-phone",
                    }
                ]
                if sent_signals:
                    if mode == "replaced":
                        devices[0]["id"] = udid_b
                    elif mode == "lost":
                        devices = []
                    elif mode == "duplicate":
                        devices.append({"id": udid_b, "name": "phone", "state": "Running"})
                    elif mode == "unrelated":
                        devices.append({"id": udid_b, "name": "another", "state": "Running"})
                obj = {"schema": 1, "phones": devices}
            return subprocess.CompletedProcess(cmd, 0, json.dumps(obj), "")

        def fake_pidfd_send_signal(_fd: int, sig: int, *_args: Any, **_kw: Any) -> None:
            sent_signals.append(int(sig))

        monkeypatch.delenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", raising=False)
        monkeypatch.setattr("simbox.native.models.run_bounded", fake_run_bounded)
        monkeypatch.setattr(
            turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(42424, 98765)]
        )
        monkeypatch.setattr(
            turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: os.open(os.devnull, os.O_RDONLY)
        )
        monkeypatch.setattr(
            turbo_pool.signal, "pidfd_send_signal", fake_pidfd_send_signal, raising=False
        )

        driver = LinuxX86SimDriver(
            paths=paths,
            binary_path=fake_bin,
            env_overrides={"APPIMAGE_EXTRACT_AND_RUN": "1"},
        )
        res = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            driver=driver,
            lease_id="wpl-r56-builtin",
            cool_after=True,
        )
        assert sent_signals == [int(signal_mod.SIGSTOP)]
        disk_doc = json.loads((paths.native_freeze_dir / "phone.json").read_text(encoding="utf-8"))
        rec = FrozenDeviceRecord.from_dict(disk_doc)
        assert rec is not None and rec.to_dict() == disk_doc
        record_payload = res.data["cool_result"]["data"]["record"]
        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "phone")
        assert after is not None

        if mode in ("stable", "unrelated"):
            assert record_payload.get("device_uuid") == udid_a
            assert disk_doc.get("device_uuid") == udid_a
            assert res.ok is True and res.data.get("cool_completed") is True
            assert after.state == "frozen" and after.cooling_pending is False
            retry = release_warm_slot(
                paths,
                device_name="phone",
                backend=BackendKind.LINUX_X86SIM,
                driver=driver,
                lease_id="wpl-r56-builtin",
                cool_after=True,
            )
            assert retry.ok is True and retry.transition == "noop"
            assert sent_signals == [int(signal_mod.SIGSTOP)]
        else:
            assert "device_uuid" not in record_payload
            assert "device_uuid" not in disk_doc
            assert res.ok is False and res.data.get("cool_failed") is True
            assert res.data.get("cool_completed") is False
            assert res.data.get("manual_recovery_required") is True
            assert after.state == "cold" and after.cooling_pending is True
            retry = release_warm_slot(
                paths,
                device_name="phone",
                backend=BackendKind.LINUX_X86SIM,
                driver=driver,
                lease_id="wpl-r56-builtin",
                cool_after=True,
            )
            assert retry.ok is False and retry.data.get("manual_recovery_required") is True
            assert sent_signals == [int(signal_mod.SIGSTOP)]
            for outcome_res in (res, retry):
                guidance = " ".join((outcome_res.detail, *outcome_res.warnings)).lower()
                assert "thaw" in guidance and "manual" in guidance
                assert "retryable" not in guidance and "retry cool_pool_device" not in guidance

    @pytest.mark.parametrize("state", ["cold", "warm", "frozen"])
    @pytest.mark.parametrize("active", [False, True])
    def test_round56_mac_native_intentional_no_stop_detail_and_unconfirmed_cache_grant_refused(
        self, tmp_path: Path, state: str, active: bool
    ) -> None:
        """CR R56 #2 & #4: Intentional ``MAC_NATIVE`` ``allow_stop=False`` releases never
        claim unconfirmed identity or cooling; and an unverified x86sim freeze invalidates
        cached readiness so ``acquire_warm_slot(..., auto_warm=False)`` cannot grant from cache."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "F1111111-AAAA-4BBB-8CCC-111111111111"
        backend = BackendKind.MAC_NATIVE
        if active:
            row = WarmPoolSlot(
                slot_id=canonical_slot_id(backend, udid_a),
                device_name=udid_a,
                backend=backend,
                state=state,
                lease_owner="alice",
                lease_id="wpl-r56-nostop",
                lease_expires_at=(datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                aliases=(udid_a, "phone"),
                updated_at=utc_now_iso(),
            )
        else:
            row = WarmPoolSlot(
                slot_id=canonical_slot_id(backend, udid_a),
                device_name=udid_a,
                backend=backend,
                state=state,
                aliases=(udid_a, "phone"),
                cooling_pending=True,
                last_released_lease_id="wpl-r56-nostop",
                last_released_owner="alice",
                updated_at=utc_now_iso(),
            )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)
        drv = _FakeDriver(
            backend,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={udid_a: {"udid": udid_a, "name": "phone", "state": "Booted"}},
        )
        res = release_warm_slot(
            paths,
            device_name=udid_a,
            backend=backend,
            driver=drv,
            lease_id="wpl-r56-nostop",
            cool_after=True,
            allow_stop=False,
        )
        assert res.ok is True and res.transition == "noop"
        assert [c[1][0] for c in drv.calls if c[0] == "stop_device"] == []
        assert res.data.get("released") is active
        assert res.data.get("cool_failed") is False
        assert res.data.get("cool_completed") is False
        lower_detail = res.detail.lower()
        assert not any(
            term in lower_detail for term in ("identity", "retry", "and cooled", "; cooled")
        )

        # Verify unconfirmed x86sim freeze blocks auto_warm=False cached grant.
        paths_x86 = SimboxPaths(home=tmp_path / "x86-home")
        x86_row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=("phone", udid_a),
            cooling_pending=True,
            last_released_lease_id="wpl-r56-x86",
            last_released_owner="alice",
            updated_at=utc_now_iso(),
        )
        x86_path = warm_pool_state_path(paths_x86)
        x86_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        x86_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(x86_row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        x86_path.chmod(0o600)

        class _UnverifiedFreezeDriver(_FakeX86SimDriverWithThaw):
            def freeze_device(
                self, device_name: str, *, dry_run: bool = False
            ) -> DriverActionResult:
                base = super().freeze_device(device_name, dry_run=dry_run)
                self.devices[device_name].update(udid=udid_a, state="Frozen", frozen=True)
                return replace(base, data={})

        x86_drv = _UnverifiedFreezeDriver(
            devices={"phone": {"name": "phone", "udid": udid_a, "state": "Running"}}
        )
        cool_res = cool_pool_device(
            paths_x86, device_name="phone", backend=BackendKind.LINUX_X86SIM, driver=x86_drv
        )
        assert cool_res.ok is False and cool_res.data.get("backend_cool_ok") is True
        x86_after = get_warm_pool_status(paths_x86).get_slot(BackendKind.LINUX_X86SIM, "phone")
        assert x86_after is not None and x86_after.state == "cold"
        x86_drv.calls.clear()
        acq = acquire_warm_slot(
            paths_x86,
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            driver=x86_drv,
            owner="bob",
            auto_warm=False,
        )
        assert acq.ok is False
        x86_post_acq = get_warm_pool_status(paths_x86).get_slot(BackendKind.LINUX_X86SIM, "phone")
        assert x86_post_acq is not None and x86_post_acq.lease_id is None

    @pytest.mark.parametrize("marker", ["none", "pending", "late"])
    def test_round57_unconfirmed_direct_cool_omits_pending_wording_without_release_markers(
        self, tmp_path: Path, marker: str
    ) -> None:
        """CR R57 #1: Direct unconfirmed x86sim cooling omits pending/retryable wording from
        detail, warnings, and saved ``last_error`` when no release cooldown marker exists."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "f1111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=("phone", udid_a),
            cooling_pending=(marker == "pending"),
            late_cool_eligible=(marker == "late"),
            last_released_lease_id=None if marker == "none" else "wpl-r57-marker",
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)
        drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "udid": udid_a, "state": "Running"}}
        )
        res = cool_pool_device(
            paths, device_name="phone", backend=BackendKind.LINUX_X86SIM, driver=drv
        )
        assert res.ok is False and res.data.get("identity_unconfirmed") is True
        saved = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "phone")
        assert saved is not None and saved.last_error is not None
        assert (saved.cooling_pending, saved.late_cool_eligible) == (
            row.cooling_pending,
            row.late_cool_eligible,
        )
        for text in (res.detail, " ".join(res.warnings), saved.last_error):
            lower = text.lower()
            assert "uuid" in lower
            assert "retryable" not in lower
            if marker == "none":
                assert "pending" not in lower and "late-cool" not in lower
            elif marker == "pending":
                assert "cooldown remains pending" in lower
            else:
                assert "pending" not in lower
                assert "late-cool eligibility remains active" in lower

    @pytest.mark.parametrize("mode", ["confirmed_a", "rebound_b", "unverified_none", "absent"])
    def test_round57_reconcile_requires_matching_uuid_on_x86sim_freeze_record(
        self, tmp_path: Path, mode: str
    ) -> None:
        """Reconciliation treats a persisted x86sim freeze record as frozen completion for a
        UUID-bound row ONLY when ``record.device_uuid`` matches the live UUID; mismatched records
        belong to another UUID and UUID-less records invalidate cached readiness without clearing
        ``cooling_pending``."""

        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "f1111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=("phone", udid_a),
            cooling_pending=True,
            last_released_lease_id="wpl-r57-rec",
            last_released_owner="alice",
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        if mode != "absent":
            paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            rec_uuid = {"confirmed_a": udid_a, "rebound_b": udid_b}.get(mode)
            rec = FrozenDeviceRecord(
                device="phone",
                method="sigstop",
                frozen_at=utc_now_iso(),
                pids=((42424, 98765),),
                device_uuid=rec_uuid,
            )
            (paths.native_freeze_dir / "phone.json").write_text(
                json.dumps(rec.to_dict()), encoding="utf-8"
            )

        drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "udid": udid_a, "state": "Running"}}
        )
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "phone")
        assert after is not None
        if mode == "confirmed_a":
            assert after.state == "frozen" and after.cooling_pending is False
        elif mode == "unverified_none":
            assert after.state == "cold" and after.cooling_pending is True
            acq = acquire_warm_slot(
                paths,
                device_name="phone",
                backend=BackendKind.LINUX_X86SIM,
                driver=drv,
                owner="bob",
                auto_warm=False,
            )
            assert acq.ok is False
        else:
            assert after.state == "warm" and after.cooling_pending is True

    @pytest.mark.parametrize(
        ("extra_bytes", "expect_confirmed"),
        [
            (b"", True),
            (b" ", False),
            (b"!", False),
            (b"x" * 4097, False),
        ],
    )
    @pytest.mark.parametrize("late", [False, True])
    def test_round58_rejects_oversized_x86sim_freeze_record_before_parsing(
        self, tmp_path: Path, extra_bytes: bytes, expect_confirmed: bool, late: bool
    ) -> None:
        """CR R58 #1: Freeze records at exactly 64 KiB parse normally, whereas any byte past
        64 KiB is rejected before JSON parsing so malformed trailing data cannot confirm cooling."""

        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "f1111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=("phone", udid_a),
            cooling_pending=not late,
            late_cool_eligible=late,
            last_released_lease_id="wpl-r58-size",
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        raw = json.dumps(rec.to_dict()).encode("utf-8").ljust(64 * 1024, b" ") + extra_bytes
        (paths.native_freeze_dir / "phone.json").write_bytes(raw)

        drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": udid_a, "state": "Running"}}
        )
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "phone")
        assert after is not None
        assert (after.state == "frozen") is expect_confirmed
        assert (after.cooling_pending or after.late_cool_eligible) is (not expect_confirmed)

    @pytest.mark.parametrize("live_id", [None, "local-1", "f1111111-aaaa-4bbb-8ccc-111111111111"])
    @pytest.mark.parametrize(
        "rec_uuid",
        [
            None,
            "f1111111-aaaa-4bbb-8ccc-111111111111",
            "22222222-aaaa-4bbb-8ccc-222222222222",
            "absent",
        ],
    )
    def test_round58_name_only_x86sim_freeze_record_never_confirms_running_device(
        self, tmp_path: Path, live_id: str | None, rec_uuid: str | None
    ) -> None:
        """CR R58 #2: A freeze file cannot confirm a running x86sim device as frozen when the live
        inventory row has no canonical UUID."""

        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "f1111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=("phone",),
            cooling_pending=True,
            last_released_lease_id="wpl-r58-name",
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        if rec_uuid != "absent":
            paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            rec = FrozenDeviceRecord(
                device="phone",
                method="sigstop",
                frozen_at=utc_now_iso(),
                pids=((42424, 98765),),
                device_uuid=rec_uuid,
            )
            (paths.native_freeze_dir / "phone.json").write_text(
                json.dumps(rec.to_dict()), encoding="utf-8"
            )

        drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": live_id, "state": "Running"}}
        )
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "phone")
        assert after is not None
        expect_frozen = live_id == udid_a and rec_uuid == udid_a
        assert (after.state == "frozen") is expect_frozen
        assert after.cooling_pending is (not expect_frozen)

    @pytest.mark.parametrize("slot_key_mode", ["uuid_primary", "uuid_secondary", "display"])
    @pytest.mark.parametrize("record_mode", ["absent", "verified", "unverified", "malformed"])
    @pytest.mark.parametrize("late", [False, True])
    def test_round58_absent_candidate_unverified_freeze_blocks_all_candidates_cooled(
        self, tmp_path: Path, slot_key_mode: str, record_mode: str, late: bool
    ) -> None:
        """CR R58 #3: An unverified or malformed freeze record for any absent candidate UUID
        (primary, secondary, or display-keyed) prevents ``all_candidates_cooled`` from clearing
        pending/late cooldown markers until resolved."""

        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        if slot_key_mode == "display":
            slot_name = "phone"
            aliases: tuple[str, ...] = ("phone", udid_a, udid_b)
            absent_uuid, present_uuid = udid_b, udid_a
        elif slot_key_mode == "uuid_primary":
            slot_name = udid_a
            aliases = (udid_a, udid_b)
            absent_uuid, present_uuid = udid_a, udid_b
        else:
            slot_name = udid_a
            aliases = (udid_a, udid_b)
            absent_uuid, present_uuid = udid_b, udid_a

        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, slot_name),
            device_name=slot_name,
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=aliases,
            cooling_pending=not late,
            late_cool_eligible=late,
            last_released_lease_id="wpl-r58-abs",
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        rec_path = paths.native_freeze_dir / f"{absent_uuid}.json"
        if record_mode != "absent":
            paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            if record_mode == "malformed":
                rec_path.write_bytes(b"{")
            else:
                rec = FrozenDeviceRecord(
                    device=absent_uuid,
                    method="sigstop",
                    frozen_at=utc_now_iso(),
                    pids=((42424, 98765),),
                    device_uuid=absent_uuid if record_mode == "verified" else None,
                )
                rec_path.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

        drv = _FakeX86SimDriverWithThaw(
            devices={
                present_uuid: {"name": "visible", "id": present_uuid, "state": "Stopped"},
            }
        )
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, slot_name)
        assert after is not None
        should_hold = record_mode in {"unverified", "malformed"}
        assert (after.cooling_pending or after.late_cool_eligible) is should_hold
        if should_hold:
            assert {udid_a, udid_b}.issubset(after.all_aliases())
            rec_path.unlink()
            reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
            cleared = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, slot_name)
            assert cleared is not None
            assert cleared.cooling_pending is False and cleared.late_cool_eligible is False

    @pytest.mark.parametrize("allow_stop", [True, False])
    @pytest.mark.parametrize("reverse_order", [False, True])
    @pytest.mark.parametrize("states", [("warm", "cold"), ("cold", "warm"), ("frozen", "warm")])
    def test_round58_ambiguous_allow_stop_refusal_reports_unknown_state(
        self, tmp_path: Path, allow_stop: bool, reverse_order: bool, states: tuple[str, str]
    ) -> None:
        """CR R58 #5: Ambiguous mac-native release refusals (both ``allow_stop=True`` and
        ``allow_stop=False``) report ``state='unknown'`` and ``previous_state=None``."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        rows = [
            WarmPoolSlot(
                slot_id=canonical_slot_id(BackendKind.MAC_NATIVE, uid),
                device_name=uid,
                backend=BackendKind.MAC_NATIVE,
                state=st,
                aliases=(uid, "phone"),
                cooling_pending=True,
                last_released_lease_id=lid,
                last_released_owner="alice",
                last_released_uuid=uid,
                updated_at=utc_now_iso(),
            )
            for uid, lid, st in [
                (udid_a, "wpl-r58-a", states[0]),
                (udid_b, "wpl-r58-b", states[1]),
            ]
        ]
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        ordered = tuple(rows[::-1] if reverse_order else rows)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=ordered, updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)
        before_bytes = state_path.read_bytes()

        drv = _FakeDriver(
            BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            devices={
                udid_a: {"name": "phone", "udid": udid_a, "state": "Booted"},
                udid_b: {"name": "phone", "udid": udid_b, "state": "Shutdown"},
            },
        )
        res = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.MAC_NATIVE,
            driver=drv,
            owner="alice",
            cool_after=True,
            allow_stop=allow_stop,
        )
        assert res.ok is (not allow_stop)
        assert res.transition == ("identity_unresolved" if allow_stop else "noop")
        assert res.state == "unknown" and res.previous_state is None
        assert res.data.get("readiness_observed") is False
        assert res.slot is None
        assert drv.calls == []
        assert state_path.read_bytes() == before_bytes
        decoded = WarmPoolActionResult.from_dict(res.to_dict())
        assert decoded.state == "unknown" and decoded.previous_state is None

    @pytest.mark.parametrize("record_kind", ["other_uuid", "unbound", "malformed", "absent"])
    @pytest.mark.parametrize("mode", ["failed", "unconfirmed", "stale"])
    def test_round58_release_manual_recovery_ignores_unrelated_freeze_and_stale_release(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        record_kind: str,
        mode: str,
    ) -> None:
        """CR R58 #6: Stop-only x86sim failures and stale non-dispatched releases never infer
        manual thaw recovery from unrelated or stale freeze records on disk."""

        from simbox.fabric import warm_pool as wp
        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=("phone", udid_a),
            cooling_pending=True,
            last_released_lease_id="wpl-r58-stop",
            last_released_owner="alice",
            last_released_uuid=udid_a,
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        if record_kind != "absent":
            paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            rec_path = paths.native_freeze_dir / "phone.json"
            if record_kind == "malformed":
                rec_path.write_bytes(b"{")
            else:
                rec = FrozenDeviceRecord(
                    device="phone",
                    method="sigstop",
                    frozen_at=utc_now_iso(),
                    pids=((42424, 98765),),
                    device_uuid=udid_b if record_kind == "other_uuid" else None,
                )
                rec_path.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

        drv: Any
        if mode == "stale":
            drv = _FakeX86SimDriverWithThaw(
                devices={"phone": {"name": "phone", "udid": udid_a, "state": "Running"}}
            )
            orig_cool = wp._cool_pool_device_impl

            def _supersede(*args: Any, **kwargs: Any) -> WarmPoolActionResult:
                cur = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "phone")
                assert cur is not None
                updated = replace(
                    cur, lease_generation=cur.lease_generation + 1, cooling_pending=False
                )
                state_path.write_text(
                    json.dumps(
                        WarmPoolSnapshot(slots=(updated,), updated_at=utc_now_iso()).to_dict()
                    ),
                    encoding="utf-8",
                )
                return orig_cool(*args, **kwargs)

            monkeypatch.setattr(wp, "_cool_pool_device_impl", _supersede)
        else:
            drv = _FakeDriver(
                BackendKind.LINUX_X86SIM,
                devices={"phone": {"name": "phone", "udid": udid_a, "state": "Running"}},
                fail_cool=(mode == "failed"),
            )

        res = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            lease_id="wpl-r58-stop",
            cool_after=True,
            allow_stop=True,
        )
        assert res.ok is False
        assert not res.data.get("manual_recovery_required")
        assert "thaw" not in res.detail.lower()
        cool_res = res.data["cool_result"]
        if mode == "stale":
            assert cool_res["data"].get("stale_release") is True
            assert drv.calls == []
        elif mode == "failed":
            assert [c[1][0] for c in drv.calls if c[0] == "stop_device"] == ["phone"]
            assert cool_res["ok"] is False and cool_res["transition"] == "failed"
            assert cool_res["data"].get("selected_op") == "stop"
            assert not cool_res["data"].get("backend_cool_ok")
            assert not cool_res["data"].get("identity_unconfirmed")
            assert "retry" in res.detail.lower()
        else:
            assert mode == "unconfirmed"
            assert [c[1][0] for c in drv.calls if c[0] == "stop_device"] == ["phone"]
            assert cool_res["ok"] is False and cool_res["transition"] == "identity_unresolved"
            assert cool_res["data"].get("selected_op") == "stop"
            assert cool_res["data"].get("backend_cool_ok") is True
            assert cool_res["data"].get("identity_unconfirmed") is True

    @pytest.mark.parametrize("late", [False, True])
    @pytest.mark.parametrize("with_unverified_file", [True, False])
    @pytest.mark.parametrize("reverse_inventory", [False, True])
    def test_round58_x86sim_multi_uuid_candidates_preserved_across_reconcile_passes(
        self,
        tmp_path: Path,
        late: bool,
        with_unverified_file: bool,
        reverse_inventory: bool,
    ) -> None:
        """CR R58 #7: Multi-UUID x86sim slots retain all candidate UUIDs across reconciliation
        passes while pending or late-cool-eligible until every candidate is confirmed cooled."""

        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=(udid_a, udid_b),
            cooling_pending=not late,
            late_cool_eligible=late,
            last_released_lease_id="wpl-r58-multi",
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        if with_unverified_file:
            paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            rec = FrozenDeviceRecord(
                device=udid_a,
                method="sigstop",
                frozen_at=utc_now_iso(),
                pids=((42424, 98765),),
                device_uuid=None,
            )
            (paths.native_freeze_dir / f"{udid_a}.json").write_text(
                json.dumps(rec.to_dict()), encoding="utf-8"
            )

        items = [
            (udid_a, {"name": "one", "id": udid_a, "state": "Running"}),
            (udid_b, {"name": "two", "id": udid_b, "state": "Running"}),
        ]
        if reverse_inventory:
            items.reverse()
        drv = _FakeX86SimDriverWithThaw(devices=dict(items))

        # Pass 1: both running -> preserve B and keep marker.
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        pass1 = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert pass1 is not None
        assert (pass1.cooling_pending, pass1.late_cool_eligible) == (not late, late)
        assert {udid_a, udid_b}.issubset(pass1.all_aliases())

        # Pass 2: A stopped, B still running -> MUST NOT clear marker or drop B.
        drv.devices[udid_a]["state"] = "Stopped"
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        pass2 = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert pass2 is not None
        assert (pass2.cooling_pending, pass2.late_cool_eligible) == (not late, late)
        assert {udid_a, udid_b}.issubset(pass2.all_aliases())

        # Pass 3: B also stopped -> when an unverified freeze file still exists for A, R61 #8
        # keeps cooldown markers and candidate UUIDs until the unverified file is cleared.
        drv.devices[udid_b]["state"] = "Stopped"
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        pass3 = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert pass3 is not None
        if with_unverified_file:
            assert (pass3.cooling_pending, pass3.late_cool_eligible) == (not late, late)
            assert {udid_a, udid_b}.issubset(pass3.all_aliases())
            (paths.native_freeze_dir / f"{udid_a}.json").unlink()
            reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
            pass4 = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
            assert pass4 is not None
            assert pass4.cooling_pending is False and pass4.late_cool_eligible is False
            assert udid_b not in pass4.all_aliases()
        else:
            assert pass3.cooling_pending is False and pass3.late_cool_eligible is False
            assert udid_b not in pass3.all_aliases()

    @pytest.mark.parametrize("slot_key_is_uuid", [False, True])
    @pytest.mark.parametrize(
        "rec_uuid",
        [
            "f1111111-aaaa-4bbb-8ccc-111111111111",
            None,
            "22222222-aaaa-4bbb-8ccc-222222222222",
        ],
    )
    def test_round58_renamed_x86sim_freeze_record_survives_repeated_reconcile(
        self, tmp_path: Path, slot_key_is_uuid: bool, rec_uuid: str | None
    ) -> None:
        """A renamed UUID-keyed or name-keyed x86sim simulator keeps its verified frozen status
        (or unverified readiness block) across repeated reconciliation passes without allowing a
        different UUID's freeze file to certify it."""

        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "f1111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        slot_key = udid_a if slot_key_is_uuid else "phone"
        aliases = (udid_a, "phone") if slot_key_is_uuid else ("phone", udid_a)
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, slot_key),
            device_name=slot_key,
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=aliases,
            cooling_pending=True,
            last_released_lease_id="wpl-r58-ren",
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((42424, 98765),),
            device_uuid=rec_uuid,
        )
        (paths.native_freeze_dir / "phone.json").write_text(
            json.dumps(rec.to_dict()), encoding="utf-8"
        )

        drv = _FakeX86SimDriverWithThaw(
            devices={"new": {"name": "new", "udid": udid_a, "state": "Running"}}
        )
        for _pass in range(2):
            reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
            after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, slot_key)
            assert after is not None
            drv.calls.clear()
            acq = acquire_warm_slot(
                paths,
                device_name=slot_key,
                backend=BackendKind.LINUX_X86SIM,
                driver=drv,
                owner="bob",
                auto_warm=False,
            )
            if rec_uuid == udid_a:
                assert after.state == "frozen" and after.cooling_pending is False
                assert acq.ok is False and drv.calls == []
            elif rec_uuid is None:
                assert after.state == "cold" and after.cooling_pending is True
                assert acq.ok is False and drv.calls == []
            else:
                assert rec_uuid == udid_b
                assert after.state == "warm" and after.cooling_pending is True
                assert acq.ok is True
                release_warm_slot(
                    paths,
                    device_name=slot_key,
                    backend=BackendKind.LINUX_X86SIM,
                    lease_id=acq.slot.lease_id if acq.slot is not None else None,
                    cool_after=True,
                    driver=_FakeDriver(
                        BackendKind.LINUX_X86SIM,
                        devices={"new": {"name": "new", "udid": udid_a, "state": "Running"}},
                        fail_cool=True,
                    ),
                )

    @pytest.mark.parametrize("record_name", ["old", "phone"])
    @pytest.mark.parametrize(
        "variant", ["empty", "badpid", "no_path", "no_identity", "sigstop", "cgroup"]
    )
    def test_round59_rejects_targetless_freeze_records_during_reconcile(
        self, tmp_path: Path, record_name: str, variant: str
    ) -> None:
        """CR R59 #1: Targetless sigstop/cgroup_v2 freeze files are rejected as malformed and
        cannot mark a running x86sim device frozen or clear cooldown markers."""

        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=(udid_a, "phone"),
            cooling_pending=True,
            last_released_lease_id="wpl-r59-target",
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        base = FrozenDeviceRecord(
            device=record_name,
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((42424, 98765),),
            device_uuid=udid_a,
        ).to_dict()
        if variant == "empty":
            base["pids"] = []
        elif variant == "badpid":
            base["pids"] = [{"pid": 1, "starttime": 12}, {"pid": True, "starttime": 51}]
        elif variant in {"no_path", "no_identity", "cgroup"}:
            base["method"] = "cgroup_v2"
            base["pids"] = []
            if variant != "no_path":
                base["cgroup_freeze_file"] = "/sys/fs/cgroup/simbox/phone/cgroup.freeze"
            if variant != "no_identity":
                base["cgroup_dev"] = 123
                base["cgroup_ino"] = 321
        (paths.native_freeze_dir / f"{record_name}.json").write_text(
            json.dumps(base), encoding="utf-8"
        )

        drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": udid_a, "state": "Running"}}
        )
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert after is not None
        expect_valid = variant in {"sigstop", "cgroup"}
        assert (after.state == "frozen") is expect_valid
        assert after.cooling_pending is (not expect_valid)
        if record_name == "phone" and not expect_valid:
            assert after.state != "warm"

    @pytest.mark.parametrize("mode", ["limit", "scandir_error", "open_error", "removed", "ok"])
    def test_round59_incomplete_freeze_dir_scan_and_open_error_block_cached_warm(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        """CR R59 #2: Truncated directory scans, scandir errors, and per-file open errors on
        ``native_freeze_dir`` yield an indeterminate probe instead of publishing cached ``warm``
        readiness for a renamed frozen x86sim device, while an exhaustive miss restores ``warm``."""
        import errno as errno_mod

        from simbox.fabric import warm_pool as wp
        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=(udid_a, "phone"),
            cooling_pending=True,
            last_released_lease_id="wpl-r59-scan",
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        rec_path = paths.native_freeze_dir / "phone.json"
        rec_path.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

        drv = _FakeX86SimDriverWithThaw(
            devices={"new": {"name": "new", "id": udid_a, "state": "Running"}}
        )
        # Pass 1 confirms frozen via stored alias "phone" and prunes "phone" to live alias "new".
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        pass1 = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert pass1 is not None and pass1.state == "frozen"
        assert "phone" not in pass1.aliases

        if mode == "removed":
            rec_path.unlink()

        real_scandir = os.scandir
        real_open = os.open

        def _denied_scandir(target: Any) -> Any:
            if not isinstance(target, int) and Path(target) == paths.native_freeze_dir:
                raise PermissionError(errno_mod.EACCES, "simulated scandir error")
            return real_scandir(target)

        def _denied_open(target: Any, *args: Any, **kwargs: Any) -> int:
            if isinstance(target, (str, Path)) and Path(target) == rec_path:
                raise PermissionError(errno_mod.EACCES, "simulated open error")
            return real_open(target, *args, **kwargs)

        with monkeypatch.context() as mp:
            if mode == "limit":
                mp.setattr(wp, "_MAX_X86SIM_FREEZE_DIR_SCAN", 0)
            elif mode == "scandir_error":
                mp.setattr(os, "scandir", _denied_scandir)
            elif mode == "open_error":
                mp.setattr(os, "open", _denied_open)

            reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
            pass2 = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
            assert pass2 is not None
            drv.calls.clear()
            acq = acquire_warm_slot(
                paths,
                device_name=udid_a,
                backend=BackendKind.LINUX_X86SIM,
                driver=drv,
                owner="bob",
                auto_warm=False,
            )
            assert drv.calls == []
            assert acq.ok is (mode == "removed")
            expected_pass2_state = (
                "warm" if mode == "removed" else ("frozen" if mode == "ok" else "cold")
            )
            assert pass2.state == expected_pass2_state

    @pytest.mark.parametrize("inject_flags", [False, True])
    @pytest.mark.parametrize("mode", ["failed", "unconfirmed", "verified"])
    def test_round59_stop_only_driver_cannot_spoof_manual_recovery_or_selected_op(
        self, tmp_path: Path, inject_flags: bool, mode: str
    ) -> None:
        """CR R59 #3: A stop-only x86sim driver returning ``manual_recovery_required=True`` or
        ``selected_op='freeze'`` in its data payload cannot trigger thaw guidance."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=("phone", udid_a),
            cooling_pending=True,
            last_released_lease_id="wpl-r59-flag",
            last_released_owner="alice",
            last_released_uuid=udid_a,
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        class _SpoofingStopDriver(_FakeDriver):
            def stop_device(self, device_name: str, **kw: Any) -> Any:
                ret = super().stop_device(device_name, **kw)
                payload: dict[str, Any] = {"device_uuid": udid_a} if mode == "verified" else {}
                if inject_flags:
                    payload["manual_recovery_required"] = True
                    payload["selected_op"] = "freeze"
                return replace(ret, data=payload)

        drv = _SpoofingStopDriver(
            BackendKind.LINUX_X86SIM,
            devices={"phone": {"name": "phone", "udid": udid_a, "state": "Running"}},
            fail_cool=(mode == "failed"),
        )
        res = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            lease_id="wpl-r59-flag",
            cool_after=True,
            allow_stop=True,
        )
        assert [c[1][0] for c in drv.calls if c[0] == "stop_device"] == ["phone"]
        cool_res = res.data["cool_result"]
        assert cool_res["data"].get("selected_op") == "stop"
        assert "manual_recovery_required" not in cool_res["data"]
        assert res.ok is (mode == "verified")
        assert not res.data.get("manual_recovery_required")
        assert "thaw" not in res.detail.lower()

    @pytest.mark.parametrize("record_mode", ["absent", "unbound", "foreign"])
    @pytest.mark.parametrize("a_present_renamed", [False, True])
    def test_round59_reassigned_name_mismatch_never_infers_thaw_from_unbound_file(
        self, tmp_path: Path, record_mode: str, a_present_renamed: bool
    ) -> None:
        """CR R59 #4: When ``phone`` is reassigned to another UUID and retry returns
        ``name_mismatch`` without a prior unconfirmed freeze on this slot, an unbound or foreign
        ``phone.json`` does not prescribe thawing ``phone``."""

        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=("phone", udid_a),
            cooling_pending=True,
            last_released_lease_id="wpl-r59-reass",
            last_released_owner="alice",
            last_released_uuid=udid_a,
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        if record_mode != "absent":
            paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            rec = FrozenDeviceRecord(
                device="phone",
                method="sigstop",
                frozen_at=utc_now_iso(),
                pids=((42424, 98765),),
                device_uuid=None if record_mode == "unbound" else udid_b,
            )
            (paths.native_freeze_dir / "phone.json").write_text(
                json.dumps(rec.to_dict()), encoding="utf-8"
            )

        devices: dict[str, dict[str, Any]] = {
            "phone": {"name": "phone", "id": udid_b, "state": "Running"}
        }
        if a_present_renamed:
            devices["new"] = {"name": "new", "id": udid_a, "state": "Running"}
        drv = _FakeX86SimDriverWithThaw(devices=devices)
        res = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            lease_id="wpl-r59-reass",
            cool_after=True,
            allow_stop=True,
        )
        assert res.ok is False and res.transition == "name_mismatch"
        assert [op for op, _, _ in drv.calls if op != "list_devices"] == []
        assert not res.data.get("manual_recovery_required")
        assert "thaw" not in res.detail.lower()

    def test_round59_reconcile_reuses_per_pass_freeze_index_across_slots(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R59 #5: Reconciliation parses each freeze file at most once per pass across all
        x86sim slots and refreshes cleanly on subsequent passes."""
        from collections import Counter
        from uuid import UUID

        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        slot_ids = [str(UUID(int=i + 1)) for i in range(20)]
        slots = tuple(
            WarmPoolSlot(
                slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, uid),
                device_name=uid,
                backend=BackendKind.LINUX_X86SIM,
                state="cold",
                aliases=(uid,),
                updated_at=utc_now_iso(),
            )
            for uid in slot_ids
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=slots, updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec_paths: list[Path] = []
        for i in range(20):
            rec = FrozenDeviceRecord(
                device=f"old{i}",
                method="sigstop",
                frozen_at=utc_now_iso(),
                pids=((42424 + i, 98765),),
                device_uuid=str(UUID(int=i + 201)),
            )
            rp = paths.native_freeze_dir / f"old{i}.json"
            rp.write_text(json.dumps(rec.to_dict()), encoding="utf-8")
            rec_paths.append(rp)

        drv = _FakeX86SimDriverWithThaw(
            devices={
                uid: {"name": f"new{i}", "id": uid, "state": "Running"}
                for i, uid in enumerate(slot_ids)
            }
        )
        opens: Counter[str] = Counter()
        real_open = os.open

        def _counted_open(target: Any, *args: Any, **kwargs: Any) -> int:
            if isinstance(target, (str, Path)) and Path(target).parent == paths.native_freeze_dir:
                opens[Path(target).name] += 1
            return real_open(target, *args, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(os, "open", _counted_open)
            reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        snap = get_warm_pool_status(paths)
        assert len(snap.slots) == 20 and all(s.state == "warm" for s in snap.slots)
        json_opens = {name: count for name, count in opens.items() if name.endswith(".json")}
        assert sum(json_opens.values()) == 20 and len(json_opens) == 20
        assert opens.get(".freeze.lock", 0) <= 1

        # Subsequent passes do not reuse stale freeze index across calls.
        updated_rec = FrozenDeviceRecord(
            device="old0",
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((42424, 98765),),
            device_uuid=slot_ids[0],
        )
        rec_paths[0].write_text(json.dumps(updated_rec.to_dict()), encoding="utf-8")
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        first_frozen = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, slot_ids[0])
        assert first_frozen is not None and first_frozen.state == "frozen"
        rec_paths[0].unlink()
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        first_warm = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, slot_ids[0])
        assert first_warm is not None and first_warm.state == "warm"

    @pytest.mark.parametrize("late", [False, True])
    def test_round59_primary_running_state_gates_aggregate_cooldown_completion(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, late: bool
    ) -> None:
        """CR R59 #6: Even if aggregate evaluation observes cooled candidates, a primary
        ``running`` observation cannot clear ``cooling_pending`` or ``late_cool_eligible``."""
        from simbox.fabric import warm_pool as wp

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=(udid_a, udid_b),
            cooling_pending=not late,
            late_cool_eligible=late,
            last_released_lease_id="wpl-r59-split",
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        drv = _FakeX86SimDriverWithThaw(
            devices={
                udid_a: {"name": "one", "id": udid_a, "state": "Running"},
                udid_b: {"name": "two", "id": udid_b, "state": "Stopped"},
            }
        )
        # Simulate stale aggregate returning (True, False, ()) while primary sees running.
        monkeypatch.setattr(
            wp, "_evaluate_all_stored_uuid_candidates", lambda *_a, **_kw: (True, False, ())
        )
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert after is not None
        assert after.state == "warm"
        assert (after.cooling_pending, after.late_cool_eligible) == (not late, late)
        assert {udid_a, udid_b}.issubset(after.all_aliases())

    @pytest.mark.parametrize("live_uid", [None, "11111111-aaaa-4bbb-8ccc-111111111111"])
    @pytest.mark.parametrize("fault", ["access", "io", "missing", "readable"])
    def test_round60_disk_fallback_propagates_read_error_for_uuidless_running_x86sim(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, live_uid: str | None, fault: str
    ) -> None:
        """CR R60 #1: Failed open+lstat on disk fallback propagates ``read_error`` as unverified
        even for UUID-less running x86sim rows, while definite missing files stay ``warm``."""
        import errno as errno_mod

        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=("phone",),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec_path = paths.native_freeze_dir / "phone.json"
        if fault != "missing":
            rec = FrozenDeviceRecord(
                device="phone",
                method="sigstop",
                frozen_at=utc_now_iso(),
                pids=((42424, 98765),),
                device_uuid=udid_a,
            )
            rec_path.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

        drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": live_uid, "state": "Running"}}
        )
        real_scandir, real_open, real_lstat = os.scandir, os.open, os.lstat

        def _scan(target: Any) -> Any:
            if (
                not isinstance(target, int)
                and Path(target) == paths.native_freeze_dir
                and fault != "missing"
            ):
                raise PermissionError(errno_mod.EACCES, "no enumeration")
            return real_scandir(target)

        def _guard(fn: Any) -> Any:
            def _wrapped(target: Any, *args: Any, **kwargs: Any) -> Any:
                if (
                    isinstance(target, (str, Path))
                    and Path(target) == rec_path
                    and fault in {"access", "io"}
                ):
                    err = errno_mod.EACCES if fault == "access" else errno_mod.EIO
                    raise OSError(err, "simulated file read failure")
                return fn(target, *args, **kwargs)

            return _wrapped

        with monkeypatch.context() as mp:
            mp.setattr(os, "scandir", _scan)
            mp.setattr(os, "open", _guard(real_open))
            mp.setattr(os, "lstat", _guard(real_lstat))
            reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})

        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "phone")
        assert after is not None
        # CR R66 F4b: When directory enumeration fails (EACCES), reconciliation cannot prove
        # whether sibling thaw-intent markers exist, so even a readable freeze file fails closed
        # to "cold" (never "warm" and never falsely certifying "frozen").
        expected = "warm" if fault == "missing" else "cold"
        assert after.state == expected

    @pytest.mark.parametrize(
        "where", ["probe", "index", "save", "after", "after_auto_warm", "renew", "none"]
    )
    @pytest.mark.parametrize("record_name", ["phone", "prior"])
    def test_round60_reconcile_and_cached_acquire_synchronize_with_direct_turbo_freeze(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str, record_name: str
    ) -> None:
        """CR R60 #2 / R66 F4b: Reconciliation builds and revalidates its freeze index strictly
        under ``.freeze.lock`` before committing ``warm``, catches a direct Turbo freeze written
        during Phase 2 probing, and cached acquire/renewal also checks ``.freeze.lock``."""
        import fcntl as fcntl_mod

        from simbox.fabric import warm_pool as wp
        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=(udid_a,),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        lock_file = paths.native_freeze_dir / ".freeze.lock"
        lock_file.touch(mode=0o600)

        drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": udid_a, "state": "Running"}},
            on_boot=lambda _dev: (paths.native_freeze_dir / f"{record_name}.json").unlink(
                missing_ok=True
            ),
        )
        writes: list[str] = []

        def _direct_turbo_freeze() -> None:
            if writes:
                return
            with lock_file.open("r+") as fh:
                try:
                    fcntl_mod.flock(fh.fileno(), fcntl_mod.LOCK_EX | fcntl_mod.LOCK_NB)
                except BlockingIOError:
                    writes.append("serialized")
                    return
                writes.append("written")
                rec = FrozenDeviceRecord(
                    device=record_name,
                    method="sigstop",
                    frozen_at=utc_now_iso(),
                    pids=((42424, 98765),),
                    device_uuid=udid_a,
                )
                (paths.native_freeze_dir / f"{record_name}.json").write_text(
                    json.dumps(rec.to_dict()), encoding="utf-8"
                )

        orig_list = drv.list_devices
        orig_build = wp._build_x86sim_freeze_index
        orig_save = wp._save_snapshot_locked

        def _hook_list() -> list[dict[str, Any]]:
            out = orig_list()
            if where == "probe":
                _direct_turbo_freeze()
            return out

        def _hook_build(*args: Any, **kwargs: Any) -> Any:
            idx = orig_build(*args, **kwargs)
            if where == "index":
                _direct_turbo_freeze()
            return idx

        def _hook_save(*args: Any, **kwargs: Any) -> Any:
            if where == "save":
                _direct_turbo_freeze()
            return orig_save(*args, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(drv, "list_devices", _hook_list)
            mp.setattr(wp, "_build_x86sim_freeze_index", _hook_build)
            mp.setattr(wp, "_save_snapshot_locked", _hook_save)
            reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})

        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert after is not None
        if where == "renew":
            first_acq = acquire_warm_slot(
                paths,
                device_name=udid_a,
                backend=BackendKind.LINUX_X86SIM,
                driver=drv,
                owner="bob",
                auto_warm=False,
            )
            assert first_acq.ok is True and first_acq.slot is not None
            initial_lease_id = first_acq.slot.lease_id
            _direct_turbo_freeze()
        elif where in {"after", "after_auto_warm"}:
            _direct_turbo_freeze()

        drv.calls.clear()
        if where == "after_auto_warm":
            recover = acquire_warm_slot(
                paths,
                device_name=udid_a,
                backend=BackendKind.LINUX_X86SIM,
                driver=drv,
                owner="bob",
                auto_warm=True,
            )
            assert writes == ["written"]
            assert recover.ok is True and recover.slot is not None
            assert recover.slot.state == "leased"
            assert not (paths.native_freeze_dir / f"{record_name}.json").exists()
            assert any(call[0] == "thaw_device" for call in drv.calls)
            assert not any(call[0] == "boot_device" for call in drv.calls)
            return

        acq = acquire_warm_slot(
            paths,
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            owner="bob",
            auto_warm=False,
            reentrant=(where == "renew"),
        )
        assert drv.calls == []
        if where in {"index", "save"}:
            assert writes == ["serialized"]
            assert after.state == "warm" and acq.ok is True
        elif where == "none":
            assert after.state == "warm" and acq.ok is True
        else:
            assert writes == ["written"]
            assert acq.ok is False and acq.transition == "not_warm"
            if where == "probe":
                assert after.state == "frozen"
            elif where == "renew":
                kept = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
                assert kept is not None and kept.lease_id == initial_lease_id
                # auto_warm=True recovers via thaw_device while preserving the exact lease_id.
                recover = acquire_warm_slot(
                    paths,
                    device_name=udid_a,
                    backend=BackendKind.LINUX_X86SIM,
                    driver=drv,
                    owner="bob",
                    auto_warm=True,
                    reentrant=True,
                )
                assert recover.ok is True and recover.slot is not None
                assert recover.slot.lease_id == initial_lease_id
                assert not (paths.native_freeze_dir / f"{record_name}.json").exists()
                assert any(call[0] == "thaw_device" for call in drv.calls)
                assert not any(call[0] == "boot_device" for call in drv.calls)
            elif where == "after":
                # Re-seed warm state and verify auto_warm=True thaws cleanly without stale_probe.
                recover = acquire_warm_slot(
                    paths,
                    device_name=udid_a,
                    backend=BackendKind.LINUX_X86SIM,
                    driver=drv,
                    owner="bob",
                    auto_warm=True,
                )
                assert recover.ok is True and recover.slot is not None
                assert recover.slot.state == "leased"
                assert not (paths.native_freeze_dir / f"{record_name}.json").exists()
                assert any(call[0] == "thaw_device" for call in drv.calls)
                assert not any(call[0] == "boot_device" for call in drv.calls)

    @pytest.mark.parametrize("fresh", [True, False])
    @pytest.mark.parametrize("record_uuid_mode", ["foreign", "same", "unbound"])
    def test_round60_unrelated_freeze_record_conflict_guides_operator_without_retry_or_thaw(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        fresh: bool,
        record_uuid_mode: str,
    ) -> None:
        """CR R60 #3: When an x86sim freeze fails because a valid record exists for another UUID,
        both initial and repeated releases tell the operator to resolve the conflicting record
        without recommending retry or thaw, while same-UUID/unbound records keep thaw guidance."""

        from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver
        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        row = (
            WarmPoolSlot(
                slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
                device_name="phone",
                backend=BackendKind.LINUX_X86SIM,
                state="leased",
                lease_owner="alice",
                lease_id="wpl-r60-conf",
                lease_expires_at="2099-01-01T00:00:00Z",
                aliases=("phone", udid_a),
                updated_at=utc_now_iso(),
            )
            if fresh
            else WarmPoolSlot(
                slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
                device_name="phone",
                backend=BackendKind.LINUX_X86SIM,
                state="warm",
                aliases=("phone", udid_a),
                cooling_pending=True,
                last_released_lease_id="wpl-r60-conf",
                last_released_owner="alice",
                last_released_uuid=udid_a,
                updated_at=utc_now_iso(),
            )
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec_uid = {"foreign": udid_b, "same": udid_a, "unbound": None}[record_uuid_mode]
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((42424, 98765),),
            device_uuid=rec_uid,
        )
        rec_path = paths.native_freeze_dir / "phone.json"
        rec_path.write_text(json.dumps(rec.to_dict()), encoding="utf-8")
        before_bytes = rec_path.read_bytes()

        fake_bin = tmp_path / "x86sim"
        fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_bin.chmod(0o755)
        monkeypatch.setattr(
            LinuxX86SimDriver,
            "list_devices",
            lambda self: [{"name": "phone", "id": udid_a, "state": "Running"}],
        )
        monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)
        drv = LinuxX86SimDriver(paths=paths, binary_path=fake_bin)

        first = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            lease_id="wpl-r60-conf",
            cool_after=True,
            allow_stop=True,
        )
        second = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            lease_id="wpl-r60-conf",
            cool_after=True,
            allow_stop=True,
        )
        for res in (first, second):
            lower = res.detail.lower()
            assert res.ok is False
            assert rec_path.read_bytes() == before_bytes
            saved = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "phone")
            assert saved is not None and saved.cooling_pending is True
            if record_uuid_mode == "foreign":
                assert not res.data.get("manual_recovery_required")
                assert res.data.get("unrelated_freeze_record") is True
                assert "already recorded as frozen" in lower
                assert "unrelated" in lower and "operator" in lower and "resolve" in lower
                assert "thaw" not in lower and "retry" not in lower
            else:
                assert res.data.get("manual_recovery_required") is True
                assert "thaw" in lower

    @pytest.mark.parametrize("kind", ["non_json", "symlink", "stat_error", "json"])
    @pytest.mark.parametrize("count", [3, 4, 25])
    def test_round60_freeze_dir_scan_cap_counts_skipped_entries_before_filtering(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, count: int
    ) -> None:
        """CR R60 #4: ``_build_x86sim_freeze_index`` counts every visited directory entry before
        filtering non-JSON files or symlinks and stops as soon as the cap is exceeded."""
        import contextlib as ctxlib

        from simbox.fabric import warm_pool as wp

        paths = SimboxPaths(home=tmp_path / "home")
        visited: list[int] = []

        class _FakeDirEntry:
            def __init__(self, idx: int) -> None:
                self.name = f"entry{idx}" + (".txt" if kind == "non_json" else ".json")
                self.path = str(paths.native_freeze_dir / self.name)

            def is_symlink(self) -> bool:
                if kind == "stat_error":
                    raise OSError("simulated type check failure")
                return kind == "symlink"

        def _gen() -> Any:
            for i in range(count):
                visited.append(i)
                yield _FakeDirEntry(i)

        @ctxlib.contextmanager
        def _fake_scandir(target: Any) -> Any:
            assert Path(target) == paths.native_freeze_dir
            yield _gen()

        with monkeypatch.context() as mp:
            mp.setattr(wp, "_MAX_X86SIM_FREEZE_DIR_SCAN", 3)
            mp.setattr(os, "scandir", _fake_scandir)
            idx = wp._build_x86sim_freeze_index(paths)

        assert len(visited) <= 4
        assert idx.scan_incomplete is (count > 3 or kind == "stat_error")

    @pytest.mark.parametrize("renamed", [False, True])
    @pytest.mark.parametrize(
        "mode", ["valid", "empty", "invalid", "truncated", "removed", "replacement"]
    )
    def test_round60_damaged_renamed_freeze_record_blocks_cached_warm_after_alias_pruning(
        self, tmp_path: Path, renamed: bool, mode: str
    ) -> None:
        """When a renamed frozen x86sim device's freeze record later becomes damaged (empty PIDs,
        invalid PIDs, or truncated JSON), Pass 2 blocks cached warm acquisition without blocking
        on unlink or replacement by another UUID."""

        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=(udid_a, "phone"),
            cooling_pending=True,
            last_released_lease_id="wpl-r60-dmg",
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        rec_path = paths.native_freeze_dir / "phone.json"
        rec_path.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

        live_name = "new" if renamed else "phone"
        drv = _FakeX86SimDriverWithThaw(
            devices={live_name: {"name": live_name, "id": udid_a, "state": "Running"}}
        )
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        pass1 = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert pass1 is not None and pass1.state == "frozen"
        assert pass1.freeze_record_name == "phone"

        if mode == "removed":
            rec_path.unlink()
        elif mode == "replacement":
            repl = FrozenDeviceRecord(
                device="phone",
                method="sigstop",
                frozen_at=utc_now_iso(),
                pids=((42424, 98765),),
                device_uuid=udid_b,
            )
            rec_path.write_text(json.dumps(repl.to_dict()), encoding="utf-8")
        elif mode == "truncated":
            rec_path.write_text("{", encoding="utf-8")
        elif mode in {"empty", "invalid"}:
            doc = json.loads(rec_path.read_text(encoding="utf-8"))
            doc["pids"] = [] if mode == "empty" else [{"pid": 1, "starttime": 1}]
            rec_path.write_text(json.dumps(doc), encoding="utf-8")

        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        pass2 = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert pass2 is not None
        drv.calls.clear()
        acq = acquire_warm_slot(
            paths,
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            owner="bob",
            auto_warm=False,
        )
        assert drv.calls == []
        expect_warm = mode in {"removed", "replacement"}
        assert acq.ok is expect_warm
        if expect_warm:
            assert pass2.state == "warm" and pass2.freeze_record_name is None
        elif mode == "valid":
            assert pass2.state == "frozen" and pass2.freeze_record_name == "phone"
        else:
            assert pass2.state == "cold" and pass2.freeze_record_name == "phone"

    @pytest.mark.parametrize("op", ["reconcile", "acquire"])
    @pytest.mark.parametrize(
        "stems",
        [
            ("phone",),
            ("phone (copy)",),
            (".backup",),
            ("old phone",),
            (".backup", "phone"),
            ("phone", ".backup"),
        ],
    )
    def test_round60_non_device_freeze_filename_preserves_uuid_evidence_without_aborting(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        op: str,
        stems: tuple[str, ...],
    ) -> None:
        """Non-device freeze filenames (spaces, parens, leading dots) still preserve conservative
        UUID freeze evidence without raising FabricError in WarmPoolSlot.__post_init__, and prefer
        a valid filename when both valid and invalid copies exist in either scan order."""
        import contextlib

        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=(udid_a,),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        for stem in stems:
            (paths.native_freeze_dir / f"{stem}.json").write_text(
                json.dumps(rec.to_dict()), encoding="utf-8"
            )

        real_scandir = os.scandir

        @contextlib.contextmanager
        def _ordered_scandir(target: Any) -> Any:
            with real_scandir(target) as entries:
                if not isinstance(target, int) and Path(target) == paths.native_freeze_dir:
                    order = {f"{s}.json": i for i, s in enumerate(stems)}
                    yield sorted(entries, key=lambda e: order.get(e.name, len(order)))
                else:
                    yield entries

        drv = _FakeX86SimDriverWithThaw(
            devices={"new": {"name": "new", "id": udid_a, "state": "Running"}}
        )
        with monkeypatch.context() as mp:
            mp.setattr(os, "scandir", _ordered_scandir)
            if op == "reconcile":
                reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
                saved = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
                assert saved is not None
                assert saved.state == "frozen"
                assert saved.freeze_record_name == ("phone" if "phone" in stems else None)
            else:
                res = acquire_warm_slot(
                    paths,
                    device_name=udid_a,
                    backend=BackendKind.LINUX_X86SIM,
                    driver=drv,
                    owner="bob",
                    auto_warm=False,
                )
                assert res.ok is False and res.state == "frozen"
                assert drv.calls == []
                saved = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
                assert saved is not None
                assert saved.freeze_record_name == ("phone" if "phone" in stems else None)

    @pytest.mark.parametrize("case", ["damaged", "removed", "replaced"])
    def test_round60_refused_renewal_persists_freeze_record_name_without_extending_lease(
        self, tmp_path: Path, case: str
    ) -> None:
        """Refused cache-only renewal persists freeze_record_name while leaving state='leased'
        and lease expiry untouched so subsequent damage blocks renewal while unlink/replacement
        permits renewal."""

        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "new"),
            device_name="new",
            backend=BackendKind.LINUX_X86SIM,
            state="warm",
            aliases=("new", udid_a),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        drv = _FakeX86SimDriverWithThaw(
            devices={"new": {"name": "new", "id": udid_a, "state": "Running"}}
        )
        first = acquire_warm_slot(
            paths,
            device_name="new",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            owner="bob",
            auto_warm=False,
        )
        assert first.ok is True and first.slot is not None
        orig_lease_id = first.slot.lease_id
        orig_expires = first.slot.lease_expires_at
        orig_gen = first.slot.lease_generation

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        rec_path = paths.native_freeze_dir / "phone.json"
        rec_path.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

        drv.calls.clear()
        refused = acquire_warm_slot(
            paths,
            device_name="new",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            owner="bob",
            auto_warm=False,
            reentrant=True,
        )
        assert refused.ok is False and refused.state == "frozen"
        assert drv.calls == []
        saved = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "new")
        assert saved is not None
        assert saved.state == "leased"
        assert saved.freeze_record_name == "phone"
        assert saved.lease_id == orig_lease_id
        assert saved.lease_expires_at == orig_expires
        assert saved.lease_generation == orig_gen

        if case == "damaged":
            rec_path.write_text("{", encoding="utf-8")
        elif case == "removed":
            rec_path.unlink()
        else:
            rec_path.write_text(
                rec_path.read_text(encoding="utf-8").replace(udid_a, udid_b), encoding="utf-8"
            )

        retry = acquire_warm_slot(
            paths,
            device_name="new",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            owner="bob",
            auto_warm=False,
            reentrant=True,
        )
        assert drv.calls == []
        assert retry.ok is (case != "damaged")

    @pytest.mark.parametrize("renamed", [False, True])
    @pytest.mark.parametrize("other_conflict", [False, True])
    def test_round60_auto_warm_refuses_renamed_or_conflicting_x86sim_freeze_records(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        renamed: bool,
        other_conflict: bool,
    ) -> None:
        """Built-in LinuxX86SimDriver + warm_pool auto_warm=True refuses renamed/conflicting
        freeze records before driver effects, preserves foreign UUID B's freeze record, never
        leases on already_running while verified frozen, and still thaws matching records."""
        from unittest.mock import Mock

        from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver
        from simbox.native.models import X86SimDevice
        from simbox.turbo import pool as turbo_pool
        from simbox.turbo.client import NativeTurboClient

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        dev_phone = X86SimDevice(
            udid_a,
            "phone",
            "iPhone",
            "18",
            True,
            "Running",
            True,
            True,
            False,
            0,
            0,
            0,
            1,
            10,
            "/x",
        )
        native = Mock(spec=["list_devices"])
        native.list_devices.return_value = [dev_phone]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=native.list_devices)
        monkeypatch.setattr(
            turbo, "ps", lambda *a, **kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *a, **kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *a, **kw: paths.home / "cgroup.freeze",
        )
        write_mock = Mock(return_value=(10, 20))
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", write_mock)
        driver = LinuxX86SimDriver(paths=paths, client=native, turbo_client=turbo)

        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=(udid_a, "phone"),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        assert turbo.freeze_device("phone").device_uuid == udid_a
        assert write_mock.call_count == 1
        target_name = "new" if renamed else "phone"
        if other_conflict and renamed:
            doc = json.loads((paths.native_freeze_dir / "phone.json").read_text(encoding="utf-8"))
            doc.update(
                device="new",
                device_uuid=udid_b,
                cgroup_freeze_file=str(tmp_path / "other" / "cgroup.freeze"),
            )
            (paths.native_freeze_dir / "new.json").write_text(json.dumps(doc), encoding="utf-8")

        native.list_devices.return_value = [replace(dev_phone, name=target_name)]
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: driver})
        slot_after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert slot_after is not None and slot_after.state == "frozen"

        acq = acquire_warm_slot(
            paths,
            device_name=target_name,
            backend=BackendKind.LINUX_X86SIM,
            driver=driver,
            owner="bob",
            auto_warm=True,
        )
        remaining_uuids = [rec.device_uuid for rec in turbo.list_frozen_devices()]
        if renamed:
            assert acq.ok is False and acq.transition == "freeze_conflict"
            assert write_mock.call_count == 1
            assert udid_a in remaining_uuids
            if other_conflict:
                assert udid_b in remaining_uuids
        else:
            assert acq.ok is True
            assert write_mock.call_count == 2
            assert udid_a not in remaining_uuids

    def test_round60_phase3_refuses_already_running_when_freeze_record_is_damaged_or_active(
        self, tmp_path: Path
    ) -> None:
        """Defense-in-depth: Phase 3 refuses to mark warm or grant a lease when an x86sim driver
        reports already_running while a verified or damaged freeze record exists on disk."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "new"),
            device_name="new",
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=("new", udid_a),
            freeze_record_name="phone",
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        (paths.native_freeze_dir / "phone.json").write_text("{", encoding="utf-8")

        class _AlreadyRunningX86Driver:
            backend = BackendKind.LINUX_X86SIM
            node_id = "local-x86"

            def list_devices(self) -> list[dict[str, Any]]:
                return [{"name": "new", "id": udid_a, "state": "Running"}]

            def boot_device(
                self, device_name: str, *, preset: str | None = None
            ) -> DriverActionResult:
                del preset
                return DriverActionResult(
                    ok=True,
                    backend=self.backend,
                    node_id=self.node_id,
                    action="boot-device",
                    device=device_name,
                    detail="already running",
                    data={"action": "already_running", "lifecycle_transition": "already_running"},
                )

        res = acquire_warm_slot(
            paths,
            device_name="new",
            backend=BackendKind.LINUX_X86SIM,
            driver=_AlreadyRunningX86Driver(),
            owner="bob",
            auto_warm=True,
        )
        assert res.ok is False and res.transition == "not_warm"
        assert res.data.get("already_running_refused") is True
        saved = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "new")
        assert saved is not None and saved.state == "cold" and saved.freeze_record_name == "phone"

    @pytest.mark.parametrize("start_mode", ["already_running", "thawed"])
    @pytest.mark.parametrize("race_when", ["none", "after_driver", "commit"])
    def test_round61_phase3_holds_freeze_lock_across_commit_for_all_warm_transitions(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        start_mode: str,
        race_when: str,
    ) -> None:
        """Phase 3 rechecks freeze evidence and holds .freeze.lock through _save_snapshot_locked
        across all successful x86sim warm transitions (both already_running and thawed)."""
        import fcntl as fcntl_mod
        from unittest.mock import Mock

        from simbox.fabric import warm_pool as wp
        from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver
        from simbox.native.models import X86SimDevice
        from simbox.turbo import pool as turbo_pool
        from simbox.turbo.client import NativeTurboClient

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        dev = X86SimDevice(
            udid_a,
            "phone",
            "iPhone",
            "18",
            True,
            "Running",
            True,
            True,
            False,
            0,
            0,
            0,
            1,
            10,
            "/x",
        )
        native = Mock(spec=["list_devices"])
        native.list_devices.return_value = [dev]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=native.list_devices)
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", Mock(return_value=(10, 20)))
        driver = LinuxX86SimDriver(paths=paths, client=native, turbo_client=turbo)

        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=("phone", udid_a),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        if start_mode == "thawed":
            assert turbo.freeze_device("phone").device_uuid == udid_a

        events: list[str] = []

        def _try_freeze() -> None:
            paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            with (paths.native_freeze_dir / ".freeze.lock").open("a+") as fh:
                try:
                    fcntl_mod.flock(fh.fileno(), fcntl_mod.LOCK_EX | fcntl_mod.LOCK_NB)
                except BlockingIOError:
                    events.append("serialized")
                    return
            assert turbo.freeze_device("phone").device_uuid == udid_a
            events.append("frozen")

        orig_boot = driver.boot_device

        def _wrapped_boot(*args: Any, **kwargs: Any) -> DriverActionResult:
            ret = orig_boot(*args, **kwargs)
            events.append(str(ret.data.get("lifecycle_transition", "")))
            if race_when == "after_driver":
                _try_freeze()
            return ret

        orig_save = wp._save_snapshot_locked

        def _wrapped_save(save_paths: SimboxPaths, snap: WarmPoolSnapshot) -> None:
            slot = snap.get_slot(BackendKind.LINUX_X86SIM, "phone")
            if race_when == "commit" and slot is not None and slot.state == "leased":
                _try_freeze()
            orig_save(save_paths, snap)

        with monkeypatch.context() as mp:
            mp.setattr(driver, "boot_device", _wrapped_boot)
            mp.setattr(wp, "_save_snapshot_locked", _wrapped_save)
            res = acquire_warm_slot(
                paths,
                device_name="phone",
                backend=BackendKind.LINUX_X86SIM,
                driver=driver,
                owner="bob",
                auto_warm=True,
            )

        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "phone")
        assert after is not None
        active = [rec.device_uuid for rec in turbo.list_frozen_devices()]
        assert events[0] == start_mode
        if race_when == "none":
            assert res.ok is True and active == []
        elif race_when == "after_driver":
            assert events[-1] == "frozen"
            assert res.ok is False and after.lease_id is None and after.state == "frozen"
            assert active == [udid_a]
        else:
            assert events[-1] == "serialized"
            assert res.ok is True and active == []

    @pytest.mark.parametrize("stem", ["phone", "old phone", ".backup"])
    @pytest.mark.parametrize(
        "change",
        ["truncated", "symlink", "dangling_symlink", "directory", "removed", "foreign", "valid"],
    )
    def test_round61_non_selector_basename_symlink_and_directory_block_cached_warm(
        self, tmp_path: Path, stem: str, change: str
    ) -> None:
        """CR R61 Outside #1 & #5: Verified freeze basenames (even non-selector stems like
        'old phone.json' or '.backup.json') are persisted separately from driver selectors, and
        subsequent truncation, symlinks, or replacement directories block cached warm across
        repeated reconciliations while definite removal or foreign-UUID replacement allow warm."""
        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=(udid_a, "phone"),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        dest = paths.native_freeze_dir / f"{stem}.json"
        dest.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

        drv = _FakeX86SimDriverWithThaw(
            devices={"new": {"name": "new", "id": udid_a, "state": "Running"}}
        )
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        pass1 = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert pass1 is not None and pass1.state == "frozen"
        assert "phone" not in pass1.aliases
        assert pass1.freeze_record_basename == f"{stem}.json"
        assert pass1.freeze_record_name == ("phone" if stem == "phone" else None)

        if change == "truncated":
            dest.write_text("{", encoding="utf-8")
        elif change == "foreign":
            dest.write_text(
                dest.read_text(encoding="utf-8").replace(udid_a, udid_b), encoding="utf-8"
            )
        elif change in {"removed", "directory", "symlink", "dangling_symlink"}:
            dest.unlink()
            if change == "directory":
                dest.mkdir()
            elif change in {"symlink", "dangling_symlink"}:
                target = tmp_path / "target"
                if change == "symlink":
                    target.write_text("{}", encoding="utf-8")
                dest.symlink_to(target)

        for _ in range(2):
            reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        pass_final = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert pass_final is not None
        drv.calls.clear()
        acq = acquire_warm_slot(
            paths,
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            owner="bob",
            auto_warm=False,
        )
        assert drv.calls == []
        expect_warm = change in {"removed", "foreign"}
        assert acq.ok is expect_warm
        assert (pass_final.state == "warm") is expect_warm

    @pytest.mark.parametrize("with_uuid", [True, False])
    @pytest.mark.parametrize("lock_available", [False, True])
    def test_round61_reconcile_blocks_x86sim_readiness_when_freeze_lock_unavailable(
        self, tmp_path: Path, with_uuid: bool, lock_available: bool
    ) -> None:
        """CR R61 Outside #4: When .freeze.lock cannot be acquired, reconciliation refuses to
        publish x86sim warm readiness even for UUID-less rows."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=("phone", udid_a) if with_uuid else ("phone",),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)
        if not lock_available:
            (paths.native_freeze_dir / ".freeze.lock").mkdir(parents=True)

        dev_entry: dict[str, Any] = {
            "name": "phone",
            "id": udid_a if with_uuid else "local-1",
            "state": "Running",
        }
        drv = _FakeX86SimDriverWithThaw(devices={"phone": dev_entry})
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "phone")
        assert after is not None
        assert (after.state == "warm") is lock_available

    @pytest.mark.parametrize("abort_stage", ["guard", "barrier", "dispatch"])
    def test_round61_pre_dispatch_cool_abort_preserves_freeze_record_refs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, abort_stage: str
    ) -> None:
        """CR R61 Outside #6: Every pre-dispatch cooling abort preserves freeze_record_name and
        freeze_record_basename so subsequent freeze-record damage still blocks cached warm."""
        from simbox.fabric import warm_pool as wp
        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "new"),
            device_name="new",
            backend=BackendKind.LINUX_X86SIM,
            state="frozen",
            aliases=("new", udid_a),
            freeze_record_name="phone",
            freeze_record_basename="phone.json",
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        rec_path = paths.native_freeze_dir / "phone.json"
        rec_path.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

        drv = _FakeX86SimDriverWithThaw(
            devices={"new": {"name": "new", "id": udid_a, "state": "Running"}}
        )

        def _fail(*_args: Any, **_kwargs: Any) -> Any:
            if abort_stage == "barrier":
                raise OSError("simulated barrier failure")
            if abort_stage == "dispatch":
                return True, ["simulated dispatch guard loss"], frozenset(), None
            return True, ["simulated guard loss"], {}

        hook = {
            "guard": "_verify_cool_guard_exclusivity",
            "barrier": "acquire_simlock_cooling_barrier",
            "dispatch": "_verify_cool_pre_dispatch_state",
        }[abort_stage]
        with monkeypatch.context() as mp:
            mp.setattr(wp, hook, _fail)
            res = cool_pool_device(
                paths, device_name="new", backend=BackendKind.LINUX_X86SIM, driver=drv
            )
        assert res.transition == "guard_lost" and res.data.get("dispatched") is False
        saved = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "new")
        assert saved is not None
        assert saved.freeze_record_name == "phone"
        assert saved.freeze_record_basename == "phone.json"

        rec_path.write_text("{", encoding="utf-8")
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "new")
        assert after is not None and after.state != "warm"

    @pytest.mark.parametrize(
        "spoofed",
        [
            {"unrelated_freeze_record": True},
            {"blocking_freeze_uuid": "22222222-aaaa-4bbb-8ccc-222222222222"},
            {
                "unrelated_freeze_record": True,
                "blocking_freeze_uuid": "22222222-aaaa-4bbb-8ccc-222222222222",
            },
        ],
    )
    def test_round61_stop_only_driver_cannot_spoof_unrelated_freeze_conflict_flags(
        self, tmp_path: Path, spoofed: dict[str, Any]
    ) -> None:
        """CR R61 Outside #7: Backend-supplied unrelated_freeze_record and blocking_freeze_uuid
        are stripped so stop-only drivers cannot spoof operator conflict guidance."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="leased",
            lease_owner="alice",
            lease_id="wpl-r61-spoof",
            lease_expires_at="2099-01-01T00:00:00Z",
            aliases=("phone", udid_a),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        class _SpoofStopDriver(_FakeDriver):
            def stop_device(self, device_name: str, **kwargs: Any) -> DriverActionResult:
                base = super().stop_device(device_name, **kwargs)
                return replace(base, data=dict(spoofed))

        drv = _SpoofStopDriver(
            BackendKind.LINUX_X86SIM,
            devices={"phone": {"name": "phone", "id": udid_a, "state": "Running"}},
            fail_cool=True,
        )
        res = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            lease_id="wpl-r61-spoof",
            cool_after=True,
            allow_stop=True,
        )
        assert [c[1][0] for c in drv.calls if c[0] == "stop_device"] == ["phone"]
        assert res.data["cool_result"]["data"]["selected_op"] == "stop"
        assert res.ok is False
        assert "unrelated" not in res.detail.lower()
        for payload in (res.data, res.data["cool_result"]["data"]):
            assert "unrelated_freeze_record" not in payload
            assert "blocking_freeze_uuid" not in payload

    @pytest.mark.parametrize("late", [False, True])
    @pytest.mark.parametrize("record_kind", ["unbound", "malformed", "verified", "foreign", "none"])
    def test_round61_reconcile_stale_stopped_preserves_cooldown_on_unverified_freeze(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        late: bool,
        record_kind: str,
    ) -> None:
        """CR R61 Outside #8: Even when Phase 2 inventory reported Stopped, unverified freeze
        evidence discovered after Phase 3 revalidates the freeze index preserves cooling_pending,
        late_cool_eligible, and interrupted-cooling errors."""
        import contextlib

        from simbox.fabric import warm_pool as wp
        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        interrupted_err = "Reconciled interrupted cooling operation: still pending."
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=(udid_a, "phone"),
            cooling_pending=not late,
            late_cool_eligible=late,
            last_released_lease_id="wpl-r61-cold",
            last_error=interrupted_err,
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": udid_a, "state": "Stopped"}}
        )
        orig_lock = wp.warm_pool_lock
        lock_entries = 0

        @contextlib.contextmanager
        def _inject_between(*args: Any, **kwargs: Any) -> Any:
            nonlocal lock_entries
            lock_entries += 1
            if lock_entries == 2 and record_kind != "none":
                paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                rec_path = paths.native_freeze_dir / "phone.json"
                if record_kind == "malformed":
                    rec_path.write_text("{", encoding="utf-8")
                else:
                    rec_uid = {"verified": udid_a, "foreign": udid_b, "unbound": None}[record_kind]
                    rec = FrozenDeviceRecord(
                        device="phone",
                        method="sigstop",
                        frozen_at=utc_now_iso(),
                        pids=((42424, 98765),),
                        device_uuid=rec_uid,
                    )
                    rec_path.write_text(json.dumps(rec.to_dict()), encoding="utf-8")
            with orig_lock(*args, **kwargs) as lk:
                yield lk

        with monkeypatch.context() as mp:
            mp.setattr(wp, "warm_pool_lock", _inject_between)
            reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})

        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert after is not None
        expect_hold = record_kind in {"unbound", "malformed"}
        if expect_hold:
            assert after.cooling_pending is (not late)
            assert after.late_cool_eligible is late
            assert after.last_error == interrupted_err
        else:
            assert after.cooling_pending is False
            assert after.late_cool_eligible is False
            assert after.last_error is None

    @pytest.mark.parametrize(
        "mode",
        [
            "cgroup_unchanged",
            "cgroup_copied",
            "cgroup_swap_to_b",
            "cgroup_swap_other_unbound",
            "sigstop_unchanged",
            "sigstop_copied",
            "sigstop_swap_pid",
            "sigstop_swap_starttime",
        ],
    )
    def test_round61_followup_unbound_freeze_swap_rejected_during_auto_warm_acquire(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        """Pool auto_warm acquire refuses unbound->bound and unbound->unbound cgroup/SIGSTOP
        record swaps under .freeze.lock before thaw effects while preserving legacy recovery."""
        import fcntl
        import signal as signal_mod
        from unittest.mock import MagicMock

        from simbox.fabric.drivers import LinuxX86SimDriver
        from simbox.native.models import X86SimDevice
        from simbox.turbo import NativeTurboClient
        from simbox.turbo import pool as turbo_pool
        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        dev_a = X86SimDevice(
            id=udid_a,
            name="phone",
            model="iPhone 16 Pro",
            os_version="iOS 27.2",
            installed=True,
            state="Running",
            responsive=True,
            home=True,
            hung=False,
            memory_mb=0,
            gpu_memory_mb=0,
            cpu_pct=0,
            processes=1,
            uptime_ms=10,
            path="/x",
        )
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=mock_client.list_devices)

        orig_cg = str(tmp_path / "cg-a" / "cgroup.freeze")
        other_cg = str(tmp_path / "cg-b" / "cgroup.freeze")
        state_file = paths.native_freeze_dir / "phone.json"
        if mode.startswith("cgroup_"):
            rec = FrozenDeviceRecord(
                device="phone",
                method="cgroup_v2",
                frozen_at=utc_now_iso(),
                cgroup_freeze_file=orig_cg,
                cgroup_dev=10,
                cgroup_ino=20,
                pids=(),
                device_uuid=None,
            )
        else:
            rec = FrozenDeviceRecord(
                device="phone",
                method="sigstop",
                frozen_at=utc_now_iso(),
                cgroup_freeze_file=None,
                pids=((42424, 98765),),
                device_uuid=None,
            )
        state_file.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

        cg_writes: list[str] = []
        pid_calls: list[tuple[int, int]] = []
        monkeypatch.setattr(
            turbo_pool,
            "_write_cgroup_freeze_value",
            lambda path, val, **_kw: cg_writes.append(str(path)) or (10, 20),
        )

        def _fake_pidfd(pid: int, _uid: int, st: int, **_kw: Any) -> int:
            pid_calls.append((pid, st))
            return os.open(os.devnull, os.O_RDONLY)

        monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", _fake_pidfd)
        monkeypatch.setattr(signal_mod, "pidfd_send_signal", lambda *_a, **_kw: None, raising=False)

        orig_thaw = turbo.thaw_device

        def _interpose(*args: Any, **kwargs: Any) -> Any:
            if not mode.endswith("_unchanged"):
                with (paths.native_freeze_dir / ".freeze.lock").open("a+") as fh:
                    fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    doc = json.loads(state_file.read_text(encoding="utf-8"))
                    if mode == "cgroup_swap_to_b":
                        doc.update(device_uuid=udid_b, cgroup_freeze_file=other_cg, cgroup_ino=21)
                    elif mode == "cgroup_swap_other_unbound":
                        doc.update(cgroup_freeze_file=other_cg, cgroup_ino=333)
                    elif mode == "sigstop_swap_pid":
                        doc["pids"][0]["pid"] += 1
                    elif mode == "sigstop_swap_starttime":
                        doc["pids"][0]["starttime"] += 1
                    state_file.write_text(json.dumps(doc), encoding="utf-8")
            return orig_thaw(*args, **kwargs)

        monkeypatch.setattr(turbo, "thaw_device", _interpose)
        driver = LinuxX86SimDriver(paths=paths, client=mock_client, turbo_client=turbo)
        res = acquire_warm_slot(
            paths,
            backend=BackendKind.LINUX_X86SIM,
            device_name="phone",
            owner="alice",
            auto_warm=True,
            driver=driver,
        )

        expect_ok = mode.endswith(("_unchanged", "_copied"))
        assert res.ok is expect_ok
        assert other_cg not in cg_writes
        if expect_ok:
            assert not state_file.exists()
            if mode.startswith("cgroup_"):
                assert cg_writes == [orig_cg]
            else:
                assert pid_calls == [(42424, 98765)]
        else:
            assert state_file.exists()
            assert cg_writes == []
            assert pid_calls == []

    @pytest.mark.parametrize("mid_state", ["Running", "Stopped", "Frozen"])
    @pytest.mark.parametrize("record_file", ["phone.json", "old phone.json"])
    @pytest.mark.parametrize("mode", ["broken", "removed", "valid"])
    def test_round61_followup_reconcile_retains_verified_freeze_refs_across_stopped_and_frozen(
        self,
        tmp_path: Path,
        mid_state: str,
        record_file: str,
        mode: str,
    ) -> None:
        """Reconciling a renamed x86sim device through Stopped or Frozen while its verified
        freeze record remains intact retains freeze_record_name/freeze_record_basename until
        affirmative removal or reassignment, so a later truncation still blocks cached grants."""
        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=(udid_a, "phone"),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec_path = paths.native_freeze_dir / record_file
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        rec_path.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

        dev_running = {"name": "new", "id": udid_a, "state": "Running"}
        reconcile_warm_pool(
            paths,
            drivers={
                BackendKind.LINUX_X86SIM: _FakeX86SimDriverWithThaw(devices={"new": dev_running})
            },
        )
        first = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert first is not None
        assert first.state == "frozen"
        assert "phone" not in first.aliases
        assert first.freeze_record_basename == record_file

        dev_mid = {**dev_running, "state": mid_state}
        reconcile_warm_pool(
            paths,
            drivers={BackendKind.LINUX_X86SIM: _FakeX86SimDriverWithThaw(devices={"new": dev_mid})},
        )
        mid = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert mid is not None
        assert mid.freeze_record_basename == record_file
        if record_file == "phone.json":
            assert mid.freeze_record_name == "phone"
        else:
            assert mid.freeze_record_name is None

        if mode == "broken":
            rec_path.write_text("{", encoding="utf-8")
        elif mode == "removed":
            rec_path.unlink()

        reconcile_warm_pool(
            paths,
            drivers={
                BackendKind.LINUX_X86SIM: _FakeX86SimDriverWithThaw(devices={"new": dev_running})
            },
        )
        probe_drv = _FakeX86SimDriverWithThaw(devices={"new": dev_running})
        acq = acquire_warm_slot(
            paths,
            backend=BackendKind.LINUX_X86SIM,
            device_name=udid_a,
            owner="bob",
            auto_warm=False,
            driver=probe_drv,
        )
        assert not probe_drv.calls
        assert acq.ok is (mode == "removed")

    @pytest.mark.parametrize("filename", [".json", ".backup.json", "old phone.json"])
    def test_round62_unretainable_freeze_filename_never_confirms_or_loses_indeterminate_scan(
        self, tmp_path: Path, filename: str
    ) -> None:
        """CR R62 Inline #3: A file named '.json' cannot be retained as a reference, so it must
        keep the scan indeterminate rather than confirming frozen and turning warm on truncation."""
        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=(udid_a,),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        dest = paths.native_freeze_dir / filename
        dest.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

        drv = _FakeX86SimDriverWithThaw(
            devices={"new": {"name": "new", "id": udid_a, "state": "Running"}}
        )
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        before = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert before is not None
        assert before.state == ("cold" if filename == ".json" else "frozen")

        dest.write_text("{", encoding="utf-8")
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert after is not None and after.state != "warm"
        drv.calls.clear()
        acq = acquire_warm_slot(
            paths,
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            owner="bob",
            auto_warm=False,
        )
        assert not drv.calls and acq.ok is False

    @pytest.mark.parametrize(
        ("original", "copy_name"),
        [("old phone", ".backup"), ("phone", "other"), (".backup", "phone")],
    )
    @pytest.mark.parametrize("mode", ["broken", "removed", "foreign", "copy_broken"])
    def test_round62_valid_copy_retains_unresolved_damaged_freeze_reference(
        self, tmp_path: Path, original: str, copy_name: str, mode: str
    ) -> None:
        """CR R62 Inline #4: A valid copy for the same UUID must not replace or drop a damaged
        freeze reference; removing the valid copy still blocks cached grants until the damaged
        reference is removed or reassigned to another UUID."""
        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=(udid_a,),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        raw = json.dumps(rec.to_dict())
        orig_file = paths.native_freeze_dir / f"{original}.json"
        copy_file = paths.native_freeze_dir / f"{copy_name}.json"
        orig_file.write_text(raw, encoding="utf-8")

        drv = _FakeX86SimDriverWithThaw(
            devices={"new": {"name": "new", "id": udid_a, "state": "Running"}}
        )
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        first = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert first is not None and first.state == "frozen"

        copy_file.write_text(raw, encoding="utf-8")
        orig_file.write_text("{", encoding="utf-8")
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        mid = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert mid is not None and mid.state != "warm"

        if mode == "copy_broken":
            orig_file.unlink()
            copy_file.write_text("{", encoding="utf-8")
        else:
            copy_file.unlink()
            if mode == "removed":
                orig_file.unlink()
            elif mode == "foreign":
                orig_file.write_text(raw.replace(udid_a, udid_b), encoding="utf-8")

        for _ in range(2):
            reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert after is not None
        drv.calls.clear()
        acq = acquire_warm_slot(
            paths,
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            owner="bob",
            auto_warm=False,
        )
        expect_warm = mode in {"removed", "foreign"}
        assert not drv.calls
        assert acq.ok is expect_warm
        assert (after.state == "warm") is expect_warm

    @pytest.mark.parametrize("damage", ["first", "second", "remove", "reassign", "intact"])
    @pytest.mark.parametrize("names", [("aaa", "zzz"), ("old phone", ".backup")])
    def test_round62_simultaneous_valid_freeze_copies_tracked_across_reconcile(
        self, tmp_path: Path, damage: str, names: tuple[str, str]
    ) -> None:
        """All verified freeze basenames observed for a UUID on first reconciliation are tracked
        so removing one copy and damaging the other still blocks cached grants."""
        from simbox.turbo.freeze import FrozenDeviceRecord

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=(udid_a, "phone"),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        raw = json.dumps(rec.to_dict())
        files = [paths.native_freeze_dir / f"{name}.json" for name in names]
        for path in files:
            path.write_text(raw, encoding="utf-8")

        drv = _FakeX86SimDriverWithThaw(
            devices={"new": {"name": "new", "id": udid_a, "state": "Running"}}
        )
        reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        initial = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, udid_a)
        assert initial is not None and initial.state == "frozen"

        files[0 if damage == "second" else 1].unlink()
        rem = files[1 if damage == "second" else 0]
        if damage == "remove":
            rem.unlink()
        elif damage == "reassign":
            rem.write_text(raw.replace(udid_a, udid_b), encoding="utf-8")
        elif damage != "intact":
            rem.write_text("{", encoding="utf-8")

        for _ in range(2):
            reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})
        drv.calls.clear()
        acq = acquire_warm_slot(
            paths,
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            owner="bob",
            auto_warm=False,
        )
        assert not drv.calls
        assert acq.ok is (damage in {"remove", "reassign"})

    @pytest.mark.parametrize("late", [True, False])
    @pytest.mark.parametrize("thaw", [True, False])
    def test_round62_reconcile_does_not_clear_cooldown_after_direct_thaw_between_phases(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, late: bool, thaw: bool
    ) -> None:
        """CR R62 Inline #5: A direct Turbo thaw between Phase 2 (Frozen inventory) and Phase 3
        commit must not retire cooling_pending or late_cool_eligible."""
        import contextlib
        import fcntl
        from unittest.mock import MagicMock

        from simbox.fabric import warm_pool as wp
        from simbox.native.models import X86SimDevice
        from simbox.turbo import NativeTurboClient
        from simbox.turbo import pool as turbo_pool

        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        dev_a = X86SimDevice(
            id=udid_a,
            name="phone",
            model="iPhone 16 Pro",
            os_version="iOS 27.2",
            installed=True,
            state="Running",
            responsive=True,
            home=True,
            hung=False,
            memory_mb=0,
            gpu_memory_mb=0,
            cpu_pct=0,
            processes=1,
            uptime_ms=10,
            path="/x",
        )
        mock_native = MagicMock()
        mock_native.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=mock_native.list_devices)
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        write_mock = MagicMock(return_value=(10, 20))
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", write_mock)
        assert turbo.freeze_device("phone").device_uuid == udid_a

        err = "Reconciled interrupted cooling operation: still pending."
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=("phone", udid_a),
            cooling_pending=not late,
            late_cool_eligible=late,
            last_released_lease_id="wpl-r62-resume",
            last_error=err,
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": udid_a, "state": "Frozen"}}
        )
        orig_lock = wp.warm_pool_lock
        lock_calls = 0
        resumed: list[bool] = []

        @contextlib.contextmanager
        def _between(*args: Any, **kwargs: Any) -> Any:
            nonlocal lock_calls
            lock_calls += 1
            if lock_calls == 2 and thaw:
                with (paths.native_freeze_dir / ".freeze.lock").open("a+") as fh:
                    try:
                        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        pass
                    else:
                        fcntl.flock(fh, fcntl.LOCK_UN)
                        turbo.thaw_device("phone")
                        drv.devices["phone"]["state"] = "Running"
                        resumed.append(True)
            with orig_lock(*args, **kwargs) as lk:
                yield lk

        with monkeypatch.context() as mp:
            mp.setattr(wp, "warm_pool_lock", _between)
            reconcile_warm_pool(paths, drivers={BackendKind.LINUX_X86SIM: drv})

        after = get_warm_pool_status(paths).get_slot(BackendKind.LINUX_X86SIM, "phone")
        assert after is not None
        assert bool(resumed) is thaw
        assert write_mock.call_count == 1 + int(thaw)
        assert (after.cooling_pending, after.late_cool_eligible) == (
            thaw and not late,
            thaw and late,
        )
        if thaw:
            assert after.last_error == err
        else:
            assert after.last_error is None

    @pytest.mark.parametrize("key", ["identity_unconfirmed", "stale_release", "neither"])
    @pytest.mark.parametrize("mode", ["failed", "verified", "unconfirmed"])
    def test_round62_stop_driver_cannot_spoof_stale_release_or_identity_unconfirmed(
        self, tmp_path: Path, key: str, mode: str
    ) -> None:
        """CR R62 Inline #6: Driver payloads cannot spoof stale_release or identity_unconfirmed
        control flags in release_warm_slot or nested cool_result payloads."""
        paths = SimboxPaths(home=tmp_path / "home")
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="leased",
            lease_owner="alice",
            lease_id="wpl-r62-flags",
            lease_expires_at="2099-01-01T00:00:00Z",
            aliases=("phone", udid_a),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        class _SpoofControlStopDriver(_FakeDriver):
            def stop_device(self, device_name: str, **kwargs: Any) -> DriverActionResult:
                base = super().stop_device(device_name, **kwargs)
                payload: dict[str, Any] = {"device_uuid": udid_a} if mode == "verified" else {}
                if key != "neither":
                    payload[key] = True
                return replace(base, data=payload)

        drv = _SpoofControlStopDriver(
            BackendKind.LINUX_X86SIM,
            devices={"phone": {"name": "phone", "udid": udid_a, "state": "Running"}},
            fail_cool=(mode == "failed"),
        )
        res = release_warm_slot(
            paths,
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            driver=drv,
            lease_id="wpl-r62-flags",
            cool_after=True,
            allow_stop=True,
        )
        assert [c[1][0] for c in drv.calls if c[0] == "stop_device"] == ["phone"]
        cool_res = res.data["cool_result"]
        assert cool_res["data"]["selected_op"] == "stop"
        assert res.ok is (mode == "verified")
        assert "skipped cooling" not in res.detail.lower()
        if mode == "failed":
            assert "identity was not confirmed" not in res.detail.lower()
        for data in (res.data, cool_res["data"]):
            assert not data.get("stale_release")
            if mode != "unconfirmed":
                assert not data.get("identity_unconfirmed")
        assert bool(cool_res["data"].get("identity_unconfirmed")) is (mode == "unconfirmed")

    @pytest.mark.parametrize("reconcile_first", [False, True])
    @pytest.mark.parametrize("selector", ["name", "uuid"])
    def test_frozen_inventory_blocks_cached_alias_without_retiring_cooldown(
        self, tmp_path: Path, reconcile_first: bool, selector: str
    ) -> None:
        """CR R63 Outside #1: A driver reporting Frozen without a local Turbo record rules out
        cached warmth without retiring cooldown markers."""
        paths = SimboxPaths(home=tmp_path / "home")
        backend = BackendKind.LINUX_X86SIM
        uid = "11111111-aaaa-4bbb-8ccc-111111111111"
        now = utc_now_iso()
        named = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, "phone"),
            device_name="phone",
            backend=backend,
            aliases=("phone", uid),
            state="cold",
            updated_at=now,
        )
        sibling = replace(
            named,
            slot_id=canonical_slot_id(backend, uid),
            device_name=uid,
            aliases=(uid, "phone"),
            state="warm",
            cooling_pending=True,
            last_released_lease_id="wpl-frozen",
            last_released_uuid=uid,
        )
        snapshot = WarmPoolSnapshot(slots=(named, sibling), updated_at=now)
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, mode=0o700)
        state_path.write_text(json.dumps(snapshot.to_dict()), encoding="utf-8")
        state_path.chmod(0o600)
        driver = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": uid, "state": "Frozen"}}
        )
        if reconcile_first:
            reconcile_warm_pool(paths, drivers={backend: driver})
            after = get_warm_pool_status(paths).get_slot(backend, uid)
            assert after is not None and after.cooling_pending and after.state == "cold"
        # CR R64 T3: Clear driver.calls immediately before acquire so probe assertions measure
        # only acquisition activity (reconcile-first rows are already cold and need no probe).
        driver.calls.clear()
        result = acquire_warm_slot(
            paths,
            device_name="phone" if selector == "name" else uid,
            backend=backend,
            driver=driver,
            owner="bob",
            auto_warm=False,
        )
        assert not result.ok and result.transition == "not_warm"
        assert all(op == "list_devices" for op, _, _ in driver.calls)
        if not reconcile_first:
            assert driver.calls
        assert all(s.lease_id is None for s in get_warm_pool_status(paths).slots)

    @pytest.mark.parametrize("leased", [False, True])
    @pytest.mark.parametrize("mode", ["running", "state", "flag", "verified"])
    def test_round63_frozen_inventory_invalidates_warmth_preserving_lease_credentials(
        self, tmp_path: Path, leased: bool, mode: str
    ) -> None:
        """CR R63 Outside #1: UUID-bound Frozen inventory (state='Frozen' or frozen=True) without
        a Turbo record invalidates cached warmth while preserving active lease credentials; a
        matching record produces 'frozen', and later Running without freeze evidence restores."""
        paths = SimboxPaths(home=tmp_path / "home")
        backend = BackendKind.LINUX_X86SIM
        uid = "11111111-aaaa-4bbb-8ccc-111111111111"
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, uid),
            device_name=uid,
            backend=backend,
            state="cold",
            aliases=(uid, "phone"),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        running_dev = {"name": "phone", "id": uid, "state": "Running"}
        reconcile_warm_pool(
            paths, drivers={backend: _FakeX86SimDriverWithThaw(devices={"phone": running_dev})}
        )
        warm_slot = get_warm_pool_status(paths).get_slot(backend, uid)
        assert warm_slot is not None and warm_slot.state == "warm"
        if leased:
            acq0 = acquire_warm_slot(
                paths,
                device_name=uid,
                backend=backend,
                driver=_FakeX86SimDriverWithThaw(devices={"phone": running_dev}),
                owner="bob",
                auto_warm=False,
            )
            assert acq0.ok is True
        before = get_warm_pool_status(paths).get_slot(backend, uid)
        assert before is not None
        before_lease = (
            before.lease_owner,
            before.lease_id,
            before.lease_generation,
            before.lease_expires_at,
        )

        if mode == "verified":
            paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            rec = FrozenDeviceRecord(
                device="phone",
                method="sigstop",
                frozen_at=utc_now_iso(),
                pids=((4242, 9876),),
                device_uuid=uid,
            )
            (paths.native_freeze_dir / "phone.json").write_text(
                json.dumps(rec.to_dict()), encoding="utf-8"
            )
        probe_dev = {
            "name": "phone",
            "id": uid,
            "state": "Frozen" if mode in {"state", "verified"} else "Running",
            "frozen": mode == "flag",
        }
        reconcile_warm_pool(
            paths, drivers={backend: _FakeX86SimDriverWithThaw(devices={"phone": probe_dev})}
        )
        mid = get_warm_pool_status(paths).get_slot(backend, uid)
        assert mid is not None
        assert (
            mid.lease_owner,
            mid.lease_id,
            mid.lease_generation,
            mid.lease_expires_at,
        ) == before_lease
        if mode == "running":
            assert mid.state == ("leased" if leased else "warm")
        elif mode == "verified":
            assert mid.state == "frozen"
        else:
            assert mid.state == "cold"

        cached_drv = _FakeX86SimDriverWithThaw(devices={"phone": probe_dev})
        acq = acquire_warm_slot(
            paths,
            device_name=uid,
            backend=backend,
            driver=cached_drv,
            owner="bob",
            reentrant=leased,
            auto_warm=False,
        )
        assert not cached_drv.calls
        assert acq.ok is (mode == "running")

        if mode != "running":
            if mode == "verified":
                (paths.native_freeze_dir / "phone.json").unlink()
            reconcile_warm_pool(
                paths, drivers={backend: _FakeX86SimDriverWithThaw(devices={"phone": running_dev})}
            )
            restored = get_warm_pool_status(paths).get_slot(backend, uid)
            assert restored is not None
            assert restored.state == ("leased" if leased else "warm")
            assert (
                restored.lease_owner,
                restored.lease_id,
                restored.lease_generation,
                restored.lease_expires_at,
            ) == before_lease

    @pytest.mark.parametrize("late", [False, True])
    @pytest.mark.parametrize("first_b_present", [True, False])
    @pytest.mark.parametrize("mode", ["damaged", "gone", "reassigned", "valid"])
    def test_round63_reconcile_preserves_secondary_uuid_freeze_references(
        self, tmp_path: Path, late: bool, first_b_present: bool, mode: str
    ) -> None:
        """CR R63 Outside #2: Tracked freeze basenames found for secondary UUID B survive
        reconciliation without perturbing A's primary readiness; damaging old-b.json keeps
        cooldown pending until removed or reassigned."""
        paths = SimboxPaths(home=tmp_path / "home")
        backend = BackendKind.LINUX_X86SIM
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        udid_c = "33333333-aaaa-4bbb-8ccc-333333333333"
        err = "Reconciled interrupted cooling operation: still pending."
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, udid_a),
            device_name=udid_a,
            backend=backend,
            state="cold",
            aliases=(udid_a, udid_b),
            cooling_pending=not late,
            late_cool_eligible=late,
            last_released_lease_id="wpl-r63-sec",
            last_error=err,
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec_b = FrozenDeviceRecord(
            device="old-b",
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((4242, 9876),),
            device_uuid=udid_b,
        )
        old_b_file = paths.native_freeze_dir / "old-b.json"
        old_b_file.write_text(json.dumps(rec_b.to_dict()), encoding="utf-8")

        pass1_devs: dict[str, dict[str, Any]] = {
            "phone": {"name": "phone", "id": udid_a, "state": "Running"}
        }
        if first_b_present:
            pass1_devs["tablet"] = {"name": "tablet", "id": udid_b, "state": "Running"}
        reconcile_warm_pool(paths, drivers={backend: _FakeX86SimDriverWithThaw(devices=pass1_devs)})
        first = get_warm_pool_status(paths).get_slot(backend, udid_a)
        assert first is not None
        assert first.state == "warm"
        assert udid_b in first.all_aliases()
        assert "old-b.json" in first.tracked_freeze_record_basenames

        if mode == "damaged":
            old_b_file.write_text("{", encoding="utf-8")
        elif mode == "gone":
            old_b_file.unlink()
        elif mode == "reassigned":
            old_b_file.write_text(
                json.dumps(replace(rec_b, device_uuid=udid_c).to_dict()), encoding="utf-8"
            )

        stopped_drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": udid_a, "state": "Stopped"}}
        )
        for _ in range(2):
            reconcile_warm_pool(paths, drivers={backend: stopped_drv})
            after = get_warm_pool_status(paths).get_slot(backend, udid_a)
            assert after is not None
            hold = mode == "damaged"
            assert (after.cooling_pending, after.late_cool_eligible, after.last_error) == (
                hold and not late,
                hold and late,
                err if hold else None,
            )
        if mode == "damaged":
            old_b_file.unlink()
            reconcile_warm_pool(paths, drivers={backend: stopped_drv})
            cleared = get_warm_pool_status(paths).get_slot(backend, udid_a)
            assert cleared is not None
            assert not cleared.cooling_pending and not cleared.late_cool_eligible

    @pytest.mark.parametrize("kind", ["basename", "name", "tracked"])
    @pytest.mark.parametrize("mode", ["damaged", "gone", "reassigned"])
    def test_round63_pre_warm_conflict_preserves_legacy_freeze_references(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, mode: str
    ) -> None:
        """CR R63 Outside #3: Pre-warm conflict refusal preserves unresolved legacy standalone
        freeze_record_name/basename when a backup copy verifies the UUID, and drops it on
        confirmed removal or reassignment."""
        from unittest.mock import MagicMock

        from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver
        from simbox.native import X86SimDevice
        from simbox.turbo import NativeTurboClient
        from simbox.turbo import pool as turbo_pool

        paths = SimboxPaths(home=tmp_path / "home")
        backend = BackendKind.LINUX_X86SIM
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        old_stem = "old" if kind == "name" else "old phone"
        old_base = f"{old_stem}.json"
        attrs: dict[str, Any] = {
            "basename": {"freeze_record_basename": old_base},
            "name": {"freeze_record_name": old_stem},
            "tracked": {"tracked_freeze_record_basenames": (old_base,)},
        }[kind]
        row = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, "phone"),
            device_name="phone",
            backend=backend,
            state="frozen",
            aliases=("phone", udid_a),
            updated_at=utc_now_iso(),
            **attrs,
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rec_a = FrozenDeviceRecord(
            device="old",
            method="sigstop",
            frozen_at=utc_now_iso(),
            pids=((4242, 9876),),
            device_uuid=udid_a,
        )
        orig_file = paths.native_freeze_dir / old_base
        backup_file = paths.native_freeze_dir / ".backup.json"
        orig_payload = json.dumps(rec_a.to_dict())
        orig_file.write_text(orig_payload, encoding="utf-8")
        backup_file.write_text(orig_payload, encoding="utf-8")
        if mode == "damaged":
            orig_file.write_text("{", encoding="utf-8")
        elif mode == "gone":
            orig_file.unlink()
        elif mode == "reassigned":
            orig_file.write_text(
                json.dumps(replace(rec_a, device_uuid=udid_b).to_dict()), encoding="utf-8"
            )

        dev_a = X86SimDevice(
            name="phone",
            id=udid_a,
            model="iPhone 18 Pro",
            os_version="iOS 27.2",
            state="Running",
            installed=True,
            responsive=True,
            home=True,
            hung=False,
            memory_mb=256.0,
            gpu_memory_mb=0.0,
            cpu_pct=1.0,
            processes=4,
            uptime_ms=1000,
            path=str(tmp_path / "phone"),
        )
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=mock_client.list_devices)
        write_mock = MagicMock(return_value=(10, 20))
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", write_mock)
        driver = LinuxX86SimDriver(paths=paths, client=mock_client, turbo_client=turbo)

        res = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=backend,
            driver=driver,
            owner="bob",
            auto_warm=True,
        )
        assert res.ok is False and res.transition == "freeze_conflict"
        assert write_mock.call_count == 0
        saved = get_warm_pool_status(paths).get_slot(backend, "phone")
        assert saved is not None
        assert (old_base in saved.tracked_freeze_record_basenames) is (mode == "damaged")

        backup_file.unlink()
        reconcile_warm_pool(
            paths,
            drivers={
                backend: _FakeX86SimDriverWithThaw(
                    devices={"phone": {"name": "phone", "id": udid_a, "state": "Running"}}
                )
            },
        )
        cached = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=backend,
            driver=driver,
            owner="bob",
            auto_warm=False,
        )
        assert cached.ok is (mode != "damaged")

    @pytest.mark.parametrize("mode", ["no_thaw", "removed", "between", "before"])
    @pytest.mark.parametrize("late", [False, True])
    @pytest.mark.parametrize("method", ["cgroup_v2", "sigstop"])
    def test_round63_reconcile_preserves_cooldown_when_thaw_unlink_fails(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        mode: str,
        late: bool,
        method: str,
    ) -> None:
        """CR R62 reply 4916754849: A thaw whose state-file unlink fails must never leave a
        valid freeze record on disk that lets reconciliation clear cooldown for a running device."""
        import contextlib as _contextlib
        import errno as _errno
        import os as _os
        import signal as _signal

        from simbox.errors import SimboxError
        from simbox.fabric import warm_pool as _wp
        from simbox.native import X86SimDevice
        from simbox.turbo import NativeTurboClient
        from simbox.turbo import pool as turbo_pool

        paths = SimboxPaths(home=tmp_path / "home")
        backend = BackendKind.LINUX_X86SIM
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        err = "Reconciled interrupted cooling operation: still pending."
        dev_a = X86SimDevice(
            name="phone",
            id=udid_a,
            model="iPhone 18 Pro",
            os_version="iOS 27.2",
            state="Running",
            installed=True,
            responsive=True,
            home=True,
            hung=False,
            memory_mb=256.0,
            gpu_memory_mb=0.0,
            cpu_pct=1.0,
            processes=4,
            uptime_ms=1000,
            path=str(tmp_path / "phone"),
        )
        turbo = NativeTurboClient(paths=paths, list_devices_fn=lambda: [dev_a])
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        effects: list[str] = []
        if method == "cgroup_v2":
            monkeypatch.setattr(
                turbo_pool,
                "_write_cgroup_freeze_value",
                lambda _p, val, **_kw: effects.append(val) or (10, 20),
            )
            assert turbo.freeze_device("phone").device_uuid == udid_a
        else:
            paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            rec = FrozenDeviceRecord(
                device="phone",
                method="sigstop",
                frozen_at=utc_now_iso(),
                pids=((4242, 123),),
                device_uuid=udid_a,
            )
            (paths.native_freeze_dir / "phone.json").write_text(
                json.dumps(rec.to_dict()), encoding="utf-8"
            )
            monkeypatch.setattr(
                turbo_pool,
                "_open_verified_pidfd",
                lambda *_a, **_kw: _os.open(_os.devnull, _os.O_RDONLY),
            )
            monkeypatch.setattr(
                _signal,
                "pidfd_send_signal",
                lambda _fd, sig: effects.append("0" if sig == _signal.SIGCONT else "1"),
                raising=False,
            )

        row = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, "phone"),
            device_name="phone",
            backend=backend,
            state="cold",
            aliases=("phone", udid_a),
            cooling_pending=not late,
            late_cool_eligible=late,
            last_released_lease_id="wpl-r63-unlink",
            last_error=err,
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(row,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": udid_a, "state": "Frozen"}}
        )
        freeze_file = paths.native_freeze_dir / "phone.json"
        hits: list[bool] = []
        orig_unlink = Path.unlink

        def _blocked_unlink(self_path: Path, *args: object, **kwargs: object) -> None:
            if self_path == freeze_file and mode in {"before", "between"}:
                hits.append(True)
                raise PermissionError(_errno.EACCES, "simulated unlink error")
            orig_unlink(self_path, *args, **kwargs)  # type: ignore[arg-type]

        def _do_thaw() -> None:
            with monkeypatch.context() as mp:
                mp.setattr(Path, "unlink", _blocked_unlink)
                try:
                    turbo.thaw_device("phone")
                except (SimboxError, OSError):
                    assert hits
            if effects and effects[-1] == "0":
                drv.devices["phone"]["state"] = "Running"

        if mode == "before":
            _do_thaw()

        orig_lock = _wp.warm_pool_lock
        entries = 0

        @_contextlib.contextmanager
        def _between(*args: Any, **kwargs: Any) -> Any:
            nonlocal entries
            entries += 1
            if entries == 2 and mode in {"between", "removed"}:
                _do_thaw()
            with orig_lock(*args, **kwargs) as handle:
                yield handle

        observed: list[tuple[bool, bool, str | None]] = []
        with monkeypatch.context() as mp:
            mp.setattr(_wp, "warm_pool_lock", _between)
            for _ in range(2):
                reconcile_warm_pool(paths, drivers={backend: drv})
                after = get_warm_pool_status(paths).get_slot(backend, "phone")
                assert after is not None
                observed.append((after.cooling_pending, after.late_cool_eligible, after.last_error))

        assert bool(hits) is (mode in {"before", "between"})
        resumed = drv.devices["phone"]["state"] == "Running"
        expected = (not late, late, err) if resumed else (False, False, None)
        assert observed == [expected, expected]

    @pytest.mark.parametrize("refreshed_state", ["Stopped", "Running"])
    @pytest.mark.parametrize("replaced", [True, False])
    def test_round64_zero_resume_replacement_refuses_pool_lease(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        refreshed_state: str,
        replaced: bool,
    ) -> None:
        """CR R64 F1: Zero-resume fallback through acquire_warm_slot(auto_warm=True) must never
        start replacement simulator B or grant a lease bound to A."""
        from dataclasses import replace as _replace
        from unittest.mock import MagicMock, Mock

        from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver
        from simbox.native.models import NativeBootResult, X86SimDevice
        from simbox.turbo import FrozenDeviceRecord, NativeTurboClient
        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = SimboxPaths(home=tmp_path / "home")
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        backend = BackendKind.LINUX_X86SIM
        slot = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, "phone"),
            device_name="phone",
            backend=backend,
            state="cold",
            aliases=("phone", udid_a),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(slot,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        dev_a = X86SimDevice(
            id=udid_a,
            name="phone",
            model="iPhone 18 Pro",
            os_version="27.2",
            installed=True,
            state="Running",
            home=True,
            responsive=True,
            hung=False,
            memory_mb=1024.0,
            gpu_memory_mb=256.0,
            cpu_pct=1.0,
            processes=10,
            uptime_ms=1000,
            path="/isolated/a",
            gpu_name="lavapipe",
        )
        native = MagicMock()
        native.list_devices.return_value = [dev_a]
        started_uuids: list[str] = []

        def _fake_start(name: str) -> NativeBootResult:
            cur = next(d for d in native.list_devices.return_value if d.name == name)
            started_uuids.append(cur.id)
            native.list_devices.return_value = [_replace(cur, state="Running", home=True)]
            return NativeBootResult(name, 1.0, True, "Running")

        def _fake_start_by_uuid(uid: str) -> NativeBootResult:
            cur = next(d for d in native.list_devices.return_value if d.id == uid)
            started_uuids.append(cur.id)
            native.list_devices.return_value = [_replace(cur, state="Running", home=True)]
            return NativeBootResult(uid, 1.0, True, "Running")

        native.start_device = Mock(side_effect=_fake_start)
        native.supports_exclusive_uuid_start = True
        native.start_device_by_uuid = Mock(side_effect=_fake_start_by_uuid)
        turbo = NativeTurboClient(paths=paths, list_devices_fn=native.list_devices)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-14T00:00:00Z",
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        (paths.native_freeze_dir / "phone.json").write_text(
            json.dumps(rec.to_dict()), encoding="utf-8"
        )
        monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: None)
        orig_thaw = turbo.thaw_device

        def _thaw_then_swap(*args: Any, **kwargs: Any) -> Any:
            out = orig_thaw(*args, **kwargs)
            assert out["resumed_processes"] == 0
            target_id = udid_b if replaced else udid_a
            home = refreshed_state == "Running"
            native.list_devices.return_value = [
                _replace(dev_a, id=target_id, state=refreshed_state, home=home)
            ]
            return out

        monkeypatch.setattr(turbo, "thaw_device", _thaw_then_swap)
        driver = LinuxX86SimDriver(paths=paths, client=native, turbo_client=turbo)
        res = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=backend,
            owner="bob",
            driver=driver,
            auto_warm=True,
        )
        after = get_warm_pool_status(paths).get_slot(backend, "phone")
        assert after is not None
        if replaced:
            assert res.ok is False
            assert started_uuids == []
            assert after.lease_owner is None and after.lease_id is None
        else:
            assert res.ok is True
            assert after.lease_owner == "bob" and after.state == "leased"
            expected_starts = [udid_a] if refreshed_state == "Stopped" else []
            assert started_uuids == expected_starts

    @pytest.mark.parametrize("late", [False, True])
    @pytest.mark.parametrize("mode", ["running", "interrupt", "refrozen", "rollback_uncertain"])
    def test_round64_surviving_freeze_record_with_thaw_intent_preserves_cooldown(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        mode: str,
        late: bool,
    ) -> None:
        """CR R64 F4: Write-ahead thaw-intent prevents an intact surviving freeze record from
        retiring pending/late cooldown across failed cleanup, KeyboardInterrupt, and freeze
        rollback, while confirmed re-freeze legitimately retires the cooldown."""
        import errno as _errno

        from simbox.errors import IphoneBridgeError
        from simbox.turbo import NativeTurboClient
        from simbox.turbo import pool as turbo_pool
        from simbox.turbo.freeze import (
            hash_freeze_record_bytes,
            parse_thaw_intent,
            thaw_intent_paths,
        )

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        paths = SimboxPaths(home=tmp_path / "home")
        backend = BackendKind.LINUX_X86SIM
        drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": udid_a, "state": "Running"}}
        )
        turbo = NativeTurboClient(paths=paths, list_devices_fn=drv.list_devices)
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        freeze_file = paths.native_freeze_dir / "phone.json"

        def _has_matching_thaw_intent() -> bool:
            if not freeze_file.exists():
                return False
            expected_sha = hash_freeze_record_bytes(freeze_file.read_bytes())
            for cand in thaw_intent_paths(paths.native_freeze_dir, "phone"):
                if not cand.exists():
                    continue
                parsed = parse_thaw_intent(json.loads(cand.read_text(encoding="utf-8")))
                if (
                    parsed is not None
                    and parsed["state_filename"] == "phone.json"
                    and parsed["record_sha256"] == expected_sha
                    and parsed["device_uuid"] == udid_a
                ):
                    return True
            return False

        effects: list[str] = []
        intent_present_at_first_zero: list[bool] = []

        def _cg_write(_p: Path, val: str, **_kw: Any) -> tuple[int, int]:
            if val == "1" and mode == "running" and effects:
                raise OSError(_errno.EIO, "refreeze failed")
            if val == "0" and not intent_present_at_first_zero:
                intent_present_at_first_zero.append(_has_matching_thaw_intent())
            effects.append(val)
            return (10, 20)

        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", _cg_write)

        err = "Reconciled interrupted cooling operation: still pending."
        slot = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, "phone"),
            device_name="phone",
            backend=backend,
            state="cold",
            aliases=("phone", udid_a),
            cooling_pending=not late,
            late_cool_eligible=late,
            last_released_lease_id="wpl-r64",
            last_released_uuid=udid_a,
            last_error=err,
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(slot,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        orig_unlink = Path.unlink
        orig_open = os.open

        def _deny_unlink(self_path: Path, *args: object, **kwargs: object) -> None:
            if self_path == freeze_file:
                if mode == "interrupt":
                    raise KeyboardInterrupt("interrupted at unlink")
                raise PermissionError(_errno.EACCES, "unlink denied")
            orig_unlink(self_path, *args, **kwargs)  # type: ignore[arg-type]

        def _deny_write_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if path == freeze_file and (flags & os.O_WRONLY):
                raise PermissionError(_errno.EACCES, "record read only")
            return orig_open(path, flags, *args, **kwargs)

        if mode == "rollback_uncertain":
            orig_write_json = turbo_pool.atomic_write_json

            def _fail_after_uuid_publish(path: Path, payload: Any) -> None:
                orig_write_json(path, payload)
                if isinstance(payload, dict) and payload.get("device_uuid") == udid_a:
                    raise OSError(_errno.EIO, "post-probe save failed")

            with monkeypatch.context() as mp:
                mp.setattr(turbo_pool, "atomic_write_json", _fail_after_uuid_publish)
                mp.setattr(Path, "unlink", _deny_unlink)
                mp.setattr(os, "open", _deny_write_open)
                with pytest.raises(IphoneBridgeError, match="post-probe save failed"):
                    turbo.freeze_device("phone")
            assert effects == ["1", "0"]
            assert freeze_file.exists()
            assert json.loads(freeze_file.read_text(encoding="utf-8")).get("device_uuid") == udid_a
            assert intent_present_at_first_zero == [True]
            assert _has_matching_thaw_intent() is True
        else:
            assert turbo.freeze_device("phone").device_uuid == udid_a
            effects.clear()
            intent_present_at_first_zero.clear()
            with monkeypatch.context() as mp:
                mp.setattr(Path, "unlink", _deny_unlink)
                if mode in {"running", "refrozen"}:
                    mp.setattr(os, "open", _deny_write_open)
                with pytest.raises(KeyboardInterrupt if mode == "interrupt" else IphoneBridgeError):
                    turbo.thaw_device("phone")
            assert effects == (["0", "1"] if mode == "refrozen" else ["0"])
            assert intent_present_at_first_zero == [True]
            assert turbo.last_thaw_left_running is (mode != "refrozen")

        observed: list[tuple[str, bool, bool, str | None]] = []
        for _ in range(2):
            reconcile_warm_pool(paths, drivers={backend: drv})
            r = get_warm_pool_status(paths).get_slot(backend, "phone")
            assert r is not None
            observed.append((r.state, r.cooling_pending, r.late_cool_eligible, r.last_error))

        if mode == "refrozen":
            assert observed == [("frozen", False, False, None), ("frozen", False, False, None)]
        else:
            expected = ("cold", not late, late, err)
            assert observed == [expected, expected]

    @pytest.mark.parametrize("mode", ["primary", "secondary", "gone", "valid"])
    @pytest.mark.parametrize("late", [False, True])
    def test_round64_retired_secondary_freeze_record_does_not_block_primary_lease(
        self, tmp_path: Path, mode: str, late: bool
    ) -> None:
        """CR R64 F7: Per-UUID tracked freeze ownership drops retired secondary B's basename
        on cooldown completion so damage to B's old record cannot block running primary A, while
        damaged primary A evidence still blocks A."""
        from simbox.turbo import FrozenDeviceRecord

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = SimboxPaths(home=tmp_path / "home")
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        backend = BackendKind.LINUX_X86SIM

        slot = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, udid_a),
            device_name=udid_a,
            backend=backend,
            state="cold",
            aliases=(udid_a, udid_b),
            identity_unresolved=True,
            cooling_pending=not late,
            late_cool_eligible=late,
            last_released_lease_id="wpl-sec",
            last_released_uuid=udid_a,
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(slot,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        owner_uid = udid_a if mode == "primary" else udid_b
        old_rec = FrozenDeviceRecord(
            device="old",
            method="sigstop",
            frozen_at="2026-12-14T00:00:00Z",
            pids=((4242, 123),),
            device_uuid=owner_uid,
        )
        old_file = paths.native_freeze_dir / "old.json"
        old_file.write_text(json.dumps(old_rec.to_dict()), encoding="utf-8")

        # T7: First reconcile with A running so per-basename ownership is persisted before
        # retirement while old.json is still intact.
        running_drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": udid_a, "state": "Running"}}
        )
        reconcile_warm_pool(paths, drivers={backend: running_drv})
        persisted = get_warm_pool_status(paths).get_slot(backend, udid_a)
        assert persisted is not None
        assert persisted.tracked_freeze_record_owners == (("old.json", owner_uid),)

        stopped_drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": udid_a, "state": "Stopped"}}
        )
        reconcile_warm_pool(paths, drivers={backend: stopped_drv})
        first = get_warm_pool_status(paths).get_slot(backend, udid_a)
        assert first is not None
        assert not first.cooling_pending and not first.late_cool_eligible
        assert udid_b not in first.aliases
        if mode == "primary":
            assert first.tracked_freeze_record_basenames == ("old.json",)
            assert first.tracked_freeze_record_owners == (("old.json", udid_a),)
        else:
            assert first.tracked_freeze_record_basenames == ()
            assert first.tracked_freeze_record_owners == ()

        if mode == "gone":
            old_file.unlink()
        elif mode != "valid":
            old_file.write_text("{", encoding="utf-8")

        reconcile_warm_pool(paths, drivers={backend: running_drv})
        after = get_warm_pool_status(paths).get_slot(backend, udid_a)
        assert after is not None
        result = acquire_warm_slot(
            paths,
            device_name=udid_a,
            backend=backend,
            owner="bob",
            driver=running_drv,
            auto_warm=False,
        )
        assert result.ok is (mode != "primary")
        if mode == "primary":
            assert after.state == "cold" and result.transition == "not_warm"
        else:
            assert after.state == "warm" and result.state == "leased"

    def test_round64_pending_secondary_damaged_record_blocks_cooldown_not_primary_readiness(
        self, tmp_path: Path
    ) -> None:
        """CR R64 F7: While secondary B's cooldown is still pending, B's tracked basename stays
        associated with B so damaging it keeps B's cooldown blocked even after A stops, without
        marking running primary A cold."""
        from simbox.turbo import FrozenDeviceRecord

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = SimboxPaths(home=tmp_path / "home")
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        backend = BackendKind.LINUX_X86SIM

        slot = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, udid_a),
            device_name=udid_a,
            backend=backend,
            state="cold",
            aliases=(udid_a, udid_b),
            identity_unresolved=True,
            cooling_pending=True,
            last_released_lease_id="wpl-pend",
            last_released_uuid=udid_a,
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(slot,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        old_b = paths.native_freeze_dir / "old-b.json"
        old_b.write_text(
            json.dumps(
                FrozenDeviceRecord(
                    device="old-b",
                    method="sigstop",
                    frozen_at="2026-12-14T00:00:00Z",
                    pids=((4242, 123),),
                    device_uuid=udid_b,
                ).to_dict()
            ),
            encoding="utf-8",
        )

        # A is running, B is frozen under old-b.json -> cooldown remains pending and old-b.json
        # is recorded with explicit owner B.
        running_drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": udid_a, "state": "Running"}}
        )
        reconcile_warm_pool(paths, drivers={backend: running_drv})
        s1 = get_warm_pool_status(paths).get_slot(backend, udid_a)
        assert s1 is not None
        assert s1.state == "warm"
        assert s1.cooling_pending is True
        assert udid_b in s1.aliases
        assert s1.tracked_freeze_record_basenames == ("old-b.json",)
        assert s1.tracked_freeze_record_owners == (("old-b.json", udid_b),)

        # Damage old-b.json: running A stays 'warm' (not poisoned by B's damaged record), while
        # B's pending cooldown remains blocked even after A stops.
        old_b.write_text("{", encoding="utf-8")
        reconcile_warm_pool(paths, drivers={backend: running_drv})
        s2 = get_warm_pool_status(paths).get_slot(backend, udid_a)
        assert s2 is not None
        assert s2.state == "warm"
        assert s2.cooling_pending is True
        assert s2.tracked_freeze_record_owners == (("old-b.json", udid_b),)

        stopped_drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": udid_a, "state": "Stopped"}}
        )
        reconcile_warm_pool(paths, drivers={backend: stopped_drv})
        s3 = get_warm_pool_status(paths).get_slot(backend, udid_a)
        assert s3 is not None
        assert s3.cooling_pending is True
        assert udid_b in s3.aliases

        # Once damaged old-b.json is removed while A is stopped, cooldown finally retires cleanly.
        old_b.unlink()
        reconcile_warm_pool(paths, drivers={backend: stopped_drv})
        s4 = get_warm_pool_status(paths).get_slot(backend, udid_a)
        assert s4 is not None
        assert s4.cooling_pending is False
        assert udid_b not in s4.aliases
        assert s4.tracked_freeze_record_basenames == ()
        assert s4.tracked_freeze_record_owners == ()

    @pytest.mark.parametrize("mode", ["stable", "create", "late_swap", "late_appear", "missing"])
    def test_round65_zero_resume_fallback_never_grants_stale_uuid_lease(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        """CR R65 F1: Zero-resume fallback through warm-pool acquire must never create or start
        replacement simulator B and grant Bob a lease attributed to stale UUID A."""
        from unittest.mock import MagicMock

        from simbox.errors import IphoneBridgeError
        from simbox.fabric.drivers import LinuxX86SimDriver
        from simbox.native import NativeBootResult, X86SimDevice
        from simbox.turbo import FrozenDeviceRecord, NativeTurboClient
        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = SimboxPaths(home=tmp_path / "home")
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        backend = BackendKind.LINUX_X86SIM
        dev_a = X86SimDevice(
            name="phone",
            id=udid_a,
            model="iPhone 18 Pro",
            os_version="iOS 27.2",
            state="Running",
            installed=True,
            home=True,
            responsive=True,
            hung=False,
            memory_mb=512.0,
            gpu_memory_mb=64.0,
            cpu_pct=0.0,
            processes=1,
            uptime_ms=10,
            path="/fake",
        )
        native = MagicMock()
        native.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=native.list_devices)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-14T00:00:00Z",
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        (paths.native_freeze_dir / "phone.json").write_text(
            json.dumps(rec.to_dict()), encoding="utf-8"
        )
        monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: None)

        orig_thaw = turbo.thaw_device
        calls: list[tuple[str, str]] = []

        def _thaw(*args: Any, **kwargs: Any) -> Any:
            out = orig_thaw(*args, **kwargs)
            assert out["resumed_processes"] == 0
            native.list_devices.return_value = (
                [replace(dev_a, state="Stopped", home=False)]
                if mode in {"stable", "late_swap"}
                else []
            )
            return out

        def _create(name: str, preset: str) -> dict[str, Any]:
            calls.append(("create", preset))
            native.list_devices.return_value = [
                replace(dev_a, id=udid_b, state="Stopped", home=False)
            ]
            return {"name": name, "model": "iPhone 18 Pro"}

        def _start(name: str) -> NativeBootResult:
            if mode in {"late_swap", "late_appear"}:
                native.list_devices.return_value = [
                    replace(dev_a, id=udid_b, state="Stopped", home=False)
                ]
            if not native.list_devices.return_value:
                raise IphoneBridgeError("missing")
            cur = native.list_devices.return_value[0]
            calls.append(("start", cur.id))
            native.list_devices.return_value = [replace(cur, state="Running", home=True)]
            return NativeBootResult(name, 1.0, True, "Running")

        native.create_device = MagicMock(side_effect=_create)
        native.start_device = MagicMock(side_effect=_start)
        native.supports_exclusive_uuid_start = True

        def _start_by_uuid(uid: str) -> NativeBootResult:
            calls.append(("start_by_uuid", uid))
            if mode == "late_swap":
                native.list_devices.return_value = [
                    replace(dev_a, id=udid_b, state="Stopped", home=False)
                ]
            else:
                native.list_devices.return_value = [replace(dev_a, state="Running", home=True)]
            return NativeBootResult(uid, 1.0, True, "Running")

        native.start_device_by_uuid = MagicMock(side_effect=_start_by_uuid)
        monkeypatch.setattr(turbo, "thaw_device", _thaw)

        driver = LinuxX86SimDriver(paths=paths, client=native, turbo_client=turbo)
        res = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=backend,
            owner="bob",
            driver=driver,
            preset="iphone-18-pro" if mode == "create" else None,
        )
        after = get_warm_pool_status(paths).get_slot(backend, "phone")
        assert after is not None
        native.start_device.assert_not_called()
        if mode == "stable":
            assert res.ok is True
            assert calls == [("start_by_uuid", udid_a)]
            assert after.lease_owner == "bob"
        else:
            assert res.ok is False
            assert after.lease_owner is None
            assert after.state == "cold"
            assert ("start", udid_b) not in calls
            if mode in {"missing", "create", "late_appear"}:
                assert calls == []
                native.create_device.assert_not_called()
            else:
                assert calls == [("start_by_uuid", udid_a)]

    @pytest.mark.parametrize(
        "mode", ["stable", "settling", "lost", "concurrent", "normal_cold_no_freeze"]
    )
    def test_round66_non_exclusive_zero_resume_fallback_refuses_before_dispatch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        """CR R66 F1: Without an exclusive UUID start primitive, zero-resume fallback through
        warm-pool acquire must refuse before any start/create side effect (including settling),
        while normal cold boot without a freeze record continues to work."""
        from unittest.mock import MagicMock

        from simbox.fabric.drivers import LinuxX86SimDriver
        from simbox.native import NativeBootResult, X86SimDevice
        from simbox.turbo import FrozenDeviceRecord, NativeTurboClient
        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = SimboxPaths(home=tmp_path / "home")
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        backend = BackendKind.LINUX_X86SIM
        dev_a = X86SimDevice(
            name="phone",
            id=udid_a,
            model="iPhone 18 Pro",
            os_version="iOS 27.2",
            state="Stopped" if mode == "normal_cold_no_freeze" else "Running",
            installed=True,
            home=mode != "normal_cold_no_freeze",
            responsive=True,
            hung=False,
            memory_mb=512.0,
            gpu_memory_mb=64.0,
            cpu_pct=0.0,
            processes=0 if mode == "normal_cold_no_freeze" else 1,
            uptime_ms=10,
            path="/fake",
        )
        native = MagicMock()
        native.supports_exclusive_uuid_start = False
        native.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=native.list_devices)

        if mode != "normal_cold_no_freeze":
            rec = FrozenDeviceRecord(
                device="phone",
                method="sigstop",
                frozen_at="2026-12-14T00:00:00Z",
                pids=((42424, 98765),),
                device_uuid=udid_a,
            )
            (paths.native_freeze_dir / "phone.json").write_text(
                json.dumps(rec.to_dict()), encoding="utf-8"
            )
            monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: None)
            orig_thaw = turbo.thaw_device

            def _thaw(*args: Any, **kwargs: Any) -> Any:
                out = orig_thaw(*args, **kwargs)
                assert out["resumed_processes"] == 0
                if mode == "lost":
                    native.list_devices.return_value = [
                        replace(dev_a, id=udid_b, state="Stopped", home=False)
                    ]
                elif mode == "concurrent":
                    native.list_devices.return_value = [
                        replace(dev_a, state="Stopped", home=False),
                        replace(dev_a, id=udid_b, state="Running", home=True),
                    ]
                else:
                    native.list_devices.return_value = [
                        replace(
                            dev_a,
                            state="Running" if mode == "settling" else "Stopped",
                            home=False,
                        )
                    ]
                return out

            monkeypatch.setattr(turbo, "thaw_device", _thaw)

        effects: list[tuple[str, str]] = []

        def _start(name: str) -> NativeBootResult:
            swapped = mode in {"settling", "lost", "concurrent"}
            target = udid_b if swapped else udid_a
            effects.append(("start", target))
            inventory = [replace(dev_a, id=target, state="Running", home=True)]
            if mode == "concurrent":
                inventory.append(replace(dev_a, name="other", state="Running", home=False))
            native.list_devices.return_value = inventory
            return NativeBootResult(name, 1.0, True, "Running")

        native.start_device = MagicMock(side_effect=_start)
        native.start_device_by_uuid = MagicMock(
            side_effect=AssertionError("start_device_by_uuid must not be called")
        )
        native.create_device = MagicMock(side_effect=AssertionError("create must not be called"))

        driver = LinuxX86SimDriver(paths=paths, client=native, turbo_client=turbo)
        res = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=backend,
            owner="bob",
            driver=driver,
        )
        after = get_warm_pool_status(paths).get_slot(backend, "phone")
        assert after is not None
        native.create_device.assert_not_called()
        native.start_device_by_uuid.assert_not_called()
        if mode == "normal_cold_no_freeze":
            assert res.ok is True
            assert effects == [("start", udid_a)]
            assert after.lease_owner == "bob"
            assert after.state == "leased"
        else:
            assert res.ok is False
            assert effects == []
            native.start_device.assert_not_called()
            assert after.lease_owner is None
            assert driver.last_boot_transition is not None
            assert driver.last_boot_transition.get("rollback_unauthorized") is True
            assert driver.last_boot_transition.get("did_transition") is False

    @pytest.mark.parametrize("late", [False, True])
    @pytest.mark.parametrize(
        "mode", ["retry_error", "corrupt", "denied", "move", "copy", "reformat", "refrozen"]
    )
    def test_round65_interrupted_thaw_journal_faults_and_moves_block_frozen(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, late: bool, mode: str
    ) -> None:
        """CR R65 F4a/F4b: Failed retries, unreadable/corrupt thaw intents, and moved/copied/
        reformatted freeze records cannot regain 'frozen' authority until a real re-freeze."""
        import errno as _errno
        from unittest.mock import MagicMock

        from simbox.errors import IphoneBridgeError
        from simbox.turbo import NativeTurboClient
        from simbox.turbo import pool as turbo_pool
        from simbox.turbo.freeze import thaw_intent_paths

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        paths = SimboxPaths(home=tmp_path / "home")
        backend = BackendKind.LINUX_X86SIM
        drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": udid_a, "state": "Running"}}
        )
        turbo = NativeTurboClient(paths=paths, list_devices_fn=drv.list_devices)
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        cg_mock = MagicMock(return_value=(10, 20))
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", cg_mock)
        assert turbo.freeze_device("phone").device_uuid == udid_a

        freeze_file = paths.native_freeze_dir / "phone.json"
        err = "Reconciled interrupted cooling operation: still pending."
        slot = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, "phone"),
            device_name="phone",
            backend=backend,
            state="cold",
            aliases=("phone", udid_a),
            cooling_pending=not late,
            late_cool_eligible=late,
            last_released_lease_id="wpl-r65",
            last_released_uuid=udid_a,
            last_error=err,
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(slot,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        orig_unlink = Path.unlink

        def _interrupt_unlink(self_path: Path, *args: object, **kwargs: object) -> None:
            if self_path == freeze_file:
                raise KeyboardInterrupt("interrupted at unlink")
            orig_unlink(self_path, *args, **kwargs)  # type: ignore[arg-type]

        with monkeypatch.context() as mp:
            mp.setattr(Path, "unlink", _interrupt_unlink)
            with pytest.raises(KeyboardInterrupt):
                turbo.thaw_device("phone")
        intent = next(p for p in thaw_intent_paths(paths.native_freeze_dir, "phone") if p.exists())

        if mode == "retry_error":
            cg_mock.side_effect = OSError(_errno.EIO, "failed before effect")
            with pytest.raises((OSError, IphoneBridgeError)):
                turbo.thaw_device("phone")
        elif mode == "corrupt":
            intent.write_text("{", encoding="utf-8")
        elif mode == "denied":
            real_open = os.open

            def _deny_intent(path: Any, *a: Any, **kw: Any) -> int:
                if path == intent:
                    raise PermissionError(_errno.EACCES, "intent unreadable")
                return real_open(path, *a, **kw)

            monkeypatch.setattr(os, "open", _deny_intent)
        elif mode == "move":
            freeze_file.rename(freeze_file.with_name("old.json"))
        elif mode == "copy":
            freeze_file.with_name("old.json").write_bytes(freeze_file.read_bytes())
        elif mode == "reformat":
            freeze_file.write_bytes(freeze_file.read_bytes() + b"\n")
        elif mode == "refrozen":
            freeze_file.unlink()
            turbo.freeze_device("phone")

        for _ in range(2):
            reconcile_warm_pool(paths, drivers={backend: drv})
            row_after = get_warm_pool_status(paths).get_slot(backend, "phone")
            assert row_after is not None
            if mode == "refrozen":
                assert row_after.state == "frozen"
                assert not row_after.cooling_pending and not row_after.late_cool_eligible
            else:
                assert row_after.state != "frozen"
                assert (
                    row_after.cooling_pending,
                    row_after.late_cool_eligible,
                    row_after.last_error,
                ) == (not late, late, err)

    @pytest.mark.parametrize("mode", ["uncertain", "removed", "new_record", "same_name"])
    def test_round65_uncertain_empty_record_retains_intent_uuid_across_rename(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        """CR R65 F4f: When an interrupted/failed invalidation leaves an empty freeze record and
        valid thaw intent for A, retain A's UUID tainting even after A is renamed; release it when
        the file is removed or replaced by a valid record for B."""
        import errno as _errno

        from simbox.errors import IphoneBridgeError
        from simbox.turbo import FrozenDeviceRecord, NativeTurboClient
        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = SimboxPaths(home=tmp_path / "home")
        backend = BackendKind.LINUX_X86SIM
        turbo = NativeTurboClient(
            paths=paths,
            list_devices_fn=lambda: [{"name": "phone", "id": udid_a}],
        )
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", lambda *_a, **_kw: (10, 20))
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        assert turbo.freeze_device("phone").device_uuid == udid_a

        phone_file = paths.native_freeze_dir / "phone.json"
        orig_unlink = Path.unlink
        orig_fsync = os.fsync
        sync_failures: list[int] = []

        def _deny_unlink(self_path: Path, *args: object, **kwargs: object) -> None:
            if self_path == phone_file:
                raise PermissionError(_errno.EACCES, "denied")
            orig_unlink(self_path, *args, **kwargs)  # type: ignore[arg-type]

        def _fail_state_sync(fd: int) -> None:
            if phone_file.exists() and os.fstat(fd).st_ino == phone_file.stat().st_ino:
                sync_failures.append(1)
                raise OSError(_errno.EIO, "sync failed")
            orig_fsync(fd)

        with monkeypatch.context() as mp:
            mp.setattr(Path, "unlink", _deny_unlink)
            mp.setattr(os, "fsync", _fail_state_sync)
            with pytest.raises(IphoneBridgeError):
                turbo.thaw_device("phone")

        from simbox.turbo.freeze import parse_thaw_intent, thaw_intent_paths

        assert len(sync_failures) == 2
        assert phone_file.stat().st_size == 0
        intent_files = [
            p for p in thaw_intent_paths(paths.native_freeze_dir, "phone") if p.exists()
        ]
        assert intent_files
        parsed_intent = parse_thaw_intent(json.loads(intent_files[0].read_text(encoding="utf-8")))
        assert parsed_intent is not None and parsed_intent["device_uuid"] == udid_a

        if mode == "removed":
            phone_file.unlink()
        elif mode == "new_record":
            phone_file.write_text(
                json.dumps(
                    FrozenDeviceRecord(
                        device="phone",
                        method="sigstop",
                        frozen_at="2026-12-14T00:00:00Z",
                        pids=((5555, 789),),
                        device_uuid=udid_b,
                    ).to_dict()
                ),
                encoding="utf-8",
            )

        dev_name = "phone" if mode == "same_name" else "new-phone"
        slot = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, udid_a),
            device_name=udid_a,
            backend=backend,
            state="cold",
            aliases=(udid_a, dev_name),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(slot,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        drv = _FakeX86SimDriverWithThaw(
            devices={dev_name: {"name": dev_name, "id": udid_a, "state": "Running"}}
        )
        for _ in range(2):
            reconcile_warm_pool(paths, drivers={backend: drv})
        res = acquire_warm_slot(
            paths,
            device_name=udid_a,
            backend=backend,
            owner="bob",
            driver=drv,
            auto_warm=False,
        )
        assert res.ok is (mode in {"removed", "new_record"})

    @pytest.mark.parametrize("mode", ["collision", "distinct", "reassigned"])
    @pytest.mark.parametrize("late", [False, True])
    def test_round65_reused_live_name_scopes_foreign_damaged_freeze_record(
        self, tmp_path: Path, mode: str, late: bool
    ) -> None:
        """CR R65 F7b: A damaged freeze record owned by secondary B must not mark running primary
        A cold even when A adopts the same live display name, while reassignment to A still marks
        A frozen."""
        from simbox.turbo import FrozenDeviceRecord

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = SimboxPaths(home=tmp_path / "home")
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        backend = BackendKind.LINUX_X86SIM

        slot = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, udid_a),
            device_name=udid_a,
            backend=backend,
            state="cold",
            aliases=(udid_a, udid_b),
            identity_unresolved=True,
            cooling_pending=not late,
            late_cool_eligible=late,
            last_released_lease_id="wpl-f7b",
            last_released_uuid=udid_a,
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(slot,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        stem = "phone" if mode in {"collision", "reassigned"} else "old"
        rec_file = paths.native_freeze_dir / f"{stem}.json"
        rec_file.write_text(
            json.dumps(
                FrozenDeviceRecord(
                    device=stem,
                    method="sigstop",
                    frozen_at="2026-12-14T00:00:00Z",
                    pids=((4242, 123),),
                    device_uuid=udid_b,
                ).to_dict()
            ),
            encoding="utf-8",
        )

        before_drv = _FakeX86SimDriverWithThaw(
            devices={"before": {"name": "before", "id": udid_a, "state": "Running"}}
        )
        reconcile_warm_pool(paths, drivers={backend: before_drv})
        first = get_warm_pool_status(paths).get_slot(backend, udid_a)
        assert first is not None
        assert first.tracked_freeze_record_owners == ((rec_file.name, udid_b),)

        if mode == "reassigned":
            rec_file.write_text(
                json.dumps(
                    FrozenDeviceRecord(
                        device=stem,
                        method="sigstop",
                        frozen_at="2026-12-14T00:00:01Z",
                        pids=((4242, 123),),
                        device_uuid=udid_a,
                    ).to_dict()
                ),
                encoding="utf-8",
            )
        else:
            rec_file.write_text("{", encoding="utf-8")

        live_drv = _FakeX86SimDriverWithThaw(
            devices={"phone": {"name": "phone", "id": udid_a, "state": "Running"}}
        )
        for _ in range(2):
            reconcile_warm_pool(paths, drivers={backend: live_drv})
            cur = get_warm_pool_status(paths).get_slot(backend, udid_a)
            assert cur is not None
            assert cur.state == ("frozen" if mode == "reassigned" else "warm")
            if mode == "collision":
                assert cur.cooling_pending or cur.late_cool_eligible
                assert cur.tracked_freeze_record_owners == (("phone.json", udid_b),)
            elif mode == "reassigned":
                assert cur.tracked_freeze_record_owners == (("phone.json", udid_a),)

    def test_round65_warm_pool_slot_from_dict_validates_owner_keys_before_sorting(self) -> None:
        """CR R65 F8: Non-string keys in ``tracked_freeze_record_owners`` raise ``FabricError``
        rather than ``TypeError`` during sorting."""
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        base_doc = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, udid_a),
            device_name=udid_a,
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=(udid_a, udid_b),
            tracked_freeze_record_basenames=("phone.json", "old.json"),
            updated_at=utc_now_iso(),
        ).to_dict()

        valid_doc = dict(base_doc)
        valid_doc["tracked_freeze_record_owners"] = {"phone.json": udid_a, "old.json": udid_b}
        parsed = WarmPoolSlot.from_dict(valid_doc)
        assert parsed.tracked_freeze_record_owners == (("old.json", udid_b), ("phone.json", udid_a))

        bad_doc = dict(base_doc)
        bad_doc["tracked_freeze_record_owners"] = {"phone.json": udid_a, 3: udid_b}
        with pytest.raises(FabricError, match="must map strings to strings"):
            WarmPoolSlot.from_dict(bad_doc)

    @pytest.mark.parametrize("swap", [True, False])
    def test_round66_boot_identity_mismatch_preserves_cold_state_and_active_lease(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, swap: bool
    ) -> None:
        """CR R66 F1c: Reentrant warm renewal on a cold leased slot whose display name swapped to
        B must save state='cold' (never 'leased') while preserving Alice's lease so releasing with
        cool_after=False cannot flip stopped A to 'warm'."""
        from dataclasses import replace
        from unittest.mock import MagicMock

        from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver
        from simbox.native import NativeBootResult, X86SimDevice
        from simbox.turbo import NativeTurboClient

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = SimboxPaths(home=tmp_path / "home")
        backend = BackendKind.LINUX_X86SIM
        dev_a = X86SimDevice(
            name="phone",
            id=udid_a,
            model="iPhone 18 Pro",
            os_version="iOS 27.2",
            state="Stopped",
            installed=True,
            home=False,
            responsive=True,
            hung=False,
            memory_mb=512.0,
            gpu_memory_mb=64.0,
            cpu_pct=0.0,
            processes=1,
            uptime_ms=10,
            path="/fake",
        )
        native = MagicMock()
        native.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=native.list_devices)
        driver = LinuxX86SimDriver(paths=paths, client=native, turbo_client=turbo)

        slot = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, "phone"),
            device_name="phone",
            backend=backend,
            state="cold",
            aliases=("phone", udid_a),
            lease_owner="alice",
            lease_id="wpl-current",
            lease_generation=9,
            lease_expires_at="2099-01-01T00:00:00Z",
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(slot,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        orig_boot = driver.boot_device

        def _boot(name: str, *args: Any, **kwargs: Any) -> Any:
            if swap:
                native.list_devices.return_value = [
                    replace(dev_a, id=udid_b),
                    replace(dev_a, name="other"),
                ]
            return orig_boot(name, *args, **kwargs)

        def _start(name: str) -> NativeBootResult:
            native.list_devices.return_value = [
                replace(x, state="Running", home=True) if x.name == name else x
                for x in native.list_devices.return_value
            ]
            return NativeBootResult(name, 1.0, True, "Running")

        monkeypatch.setattr(driver, "boot_device", _boot)
        native.start_device = MagicMock(side_effect=_start)

        res = acquire_warm_slot(
            paths,
            backend=backend,
            device_name="phone",
            driver=driver,
            owner="alice",
            reentrant=True,
            auto_warm=True,
        )
        cur = get_warm_pool_status(paths).get_slot(backend, "phone")
        assert cur is not None
        assert cur.lease_owner == "alice" and cur.lease_id == "wpl-current"
        released = release_warm_slot(
            paths,
            backend=backend,
            device_name="phone",
            driver=driver,
            owner="alice",
            lease_id="wpl-current",
            cool_after=False,
        )
        assert released.ok is True
        granted = acquire_warm_slot(
            paths,
            backend=backend,
            device_name=udid_a,
            driver=driver,
            owner="bob",
            auto_warm=False,
        )
        if swap:
            assert res.ok is False and res.transition == "identity_mismatch"
            assert cur.state == "cold"
            assert granted.ok is False
        else:
            assert res.ok is True and granted.ok is True

    @pytest.mark.parametrize(
        "mode", ["move_corrupt", "partial_scan", "lock", "incomplete", "foreign_tombstone"]
    )
    def test_round66_incomplete_scan_dangling_intent_lock_refusal_and_foreign_tombstone(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        """CR R66 F4b/F5d: Dangling corrupt thaw intents after rename, partial scandir faults,
        unavailable .freeze.lock (zero reads), incomplete dir signatures, and foreign-device
        tombstones all fail closed."""
        import contextlib
        import errno as _errno

        from simbox.fabric import warm_pool as wp
        from simbox.turbo import FrozenDeviceRecord, NativeTurboClient
        from simbox.turbo import pool as turbo_pool
        from simbox.turbo.freeze import thaw_intent_paths

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        paths = SimboxPaths(home=tmp_path / "home")
        backend = BackendKind.LINUX_X86SIM
        name = "old" if mode == "incomplete" else "phone"
        err = "Reconciled interrupted cooling operation: still pending."
        slot = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, name),
            device_name=name,
            backend=backend,
            state="cold",
            aliases=(name, udid_a),
            cooling_pending=mode != "foreign_tombstone",
            last_error=err if mode != "foreign_tombstone" else None,
            tracked_freeze_record_basenames=("phone.json",) if mode == "foreign_tombstone" else (),
            tracked_freeze_record_owners=(("phone.json", udid_a),)
            if mode == "foreign_tombstone"
            else (),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(slot,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        drv = _FakeX86SimDriverWithThaw(
            devices={name: {"name": name, "id": udid_a, "state": "Running"}}
        )
        turbo = NativeTurboClient(paths=paths, list_devices_fn=drv.list_devices)
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", lambda *_a, **_kw: (10, 20))
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )

        freeze_file = paths.native_freeze_dir / "phone.json"
        if mode == "foreign_tombstone":
            paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            freeze_file.write_text(
                json.dumps(
                    {"device": "tablet", "thawed": True, "thawed_at": "2026-12-14T00:00:00Z"}
                ),
                encoding="utf-8",
            )
            reconcile_warm_pool(paths, drivers={backend: drv})
            acq = acquire_warm_slot(
                paths,
                backend=backend,
                device_name=udid_a,
                owner="bob",
                driver=drv,
                auto_warm=False,
            )
            assert acq.ok is False
            return

        assert isinstance(
            turbo.freeze_device(name if mode == "incomplete" else "phone"), FrozenDeviceRecord
        )
        if mode not in {"lock", "incomplete"}:
            orig_unlink = Path.unlink

            def _interrupt_unlink(self_path: Path, *args: object, **kwargs: object) -> None:
                if self_path == freeze_file:
                    raise KeyboardInterrupt("interrupted")
                orig_unlink(self_path, *args, **kwargs)  # type: ignore[arg-type]

            with monkeypatch.context() as mp:
                mp.setattr(Path, "unlink", _interrupt_unlink)
                with pytest.raises(KeyboardInterrupt):
                    turbo.thaw_device("phone")
            marker = thaw_intent_paths(paths.native_freeze_dir, "phone")[0]
            if mode == "move_corrupt":
                freeze_file.rename(freeze_file.with_name("old.json"))
                marker.write_text("{", encoding="utf-8")

        reads: list[str] = []
        if mode == "incomplete":
            # Positive control: complete signature with no thaw intent certifies frozen.
            ctrl_paths = SimboxPaths(home=tmp_path / "home_ctrl")
            ctrl_turbo = NativeTurboClient(paths=ctrl_paths, list_devices_fn=drv.list_devices)
            monkeypatch.setattr(
                ctrl_turbo,
                "ps",
                lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]},
            )
            assert isinstance(ctrl_turbo.freeze_device(name), FrozenDeviceRecord)
            ctrl_state = warm_pool_state_path(ctrl_paths)
            ctrl_state.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            ctrl_state.write_text(
                json.dumps(WarmPoolSnapshot(slots=(slot,), updated_at=utc_now_iso()).to_dict()),
                encoding="utf-8",
            )
            ctrl_state.chmod(0o600)
            reconcile_warm_pool(ctrl_paths, drivers={backend: drv})
            ctrl_cur = get_warm_pool_status(ctrl_paths).get_slot(backend, name)
            assert ctrl_cur is not None and ctrl_cur.state == "frozen"

            monkeypatch.setattr(
                wp, "_capture_x86sim_freeze_dir_signature", lambda *_a: ("incomplete", None)
            )
        elif mode == "lock":
            monkeypatch.setattr(
                wp, "_x86sim_freeze_lock", lambda *_a: contextlib.nullcontext(False)
            )
            orig_open = os.open

            def _watch_open(path: Any, *a: Any, **kw: Any) -> int:
                if str(path).endswith("phone.json"):
                    reads.append(str(path))
                return orig_open(path, *a, **kw)

            monkeypatch.setattr(os, "open", _watch_open)
        elif mode == "partial_scan":
            orig_scan = os.scandir

            @contextlib.contextmanager
            def _partial_scan(path: Any) -> Any:
                with orig_scan(path) as real:
                    if path != paths.native_freeze_dir:
                        yield real
                    else:

                        def _items() -> Any:
                            for entry in real:
                                if entry.name == freeze_file.name:
                                    yield entry
                            raise OSError(_errno.EIO, "interrupted scan")

                        yield _items()

            monkeypatch.setattr(os, "scandir", _partial_scan)

        for _ in range(2):
            reconcile_warm_pool(paths, drivers={backend: drv})
            cur = get_warm_pool_status(paths).get_slot(backend, name)
            assert cur is not None
            assert cur.state == "cold"
            assert cur.cooling_pending is True
            assert cur.last_error == err
        assert reads == []
        cached_acq = acquire_warm_slot(
            paths,
            device_name="phone",
            backend=backend,
            owner="alice",
            driver=drv,
            auto_warm=False,
        )
        assert cached_acq.ok is False

    @pytest.mark.parametrize(
        "mode", ["normal", "full", "reassign", "cool", "cached_by_id", "cached_by_name"]
    )
    def test_round66_freeze_owner_overrides_cap_priority_and_cached_renewal(
        self, tmp_path: Path, mode: str
    ) -> None:
        """CR R66 F7c: Authoritative observations override stale prior owners instead of wiping
        them, capping preserves other-owner unresolved refs ahead of verified copies, and cached
        renewal keeps other-alias refs while updating reassigned display-name ownership."""
        import time as _time
        from datetime import UTC, datetime
        from types import SimpleNamespace

        from simbox.fabric import warm_pool as wp
        from simbox.turbo import FrozenDeviceRecord

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = SimboxPaths(home=tmp_path / "home")
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        backend = BackendKind.LINUX_X86SIM

        def _write_rec(stem: str, uid: str) -> None:
            rec = FrozenDeviceRecord(
                device=stem,
                method="sigstop",
                frozen_at="2026-12-14T00:00:00Z",
                pids=((4242, 123),),
                device_uuid=uid,
            )
            (paths.native_freeze_dir / f"{stem}.json").write_text(
                json.dumps(rec.to_dict()), encoding="utf-8"
            )

        if mode in {"cached_by_id", "cached_by_name"}:
            prior = "old.json" if mode == "cached_by_id" else "phone.json"
            slot = WarmPoolSlot(
                slot_id=canonical_slot_id(backend, "phone"),
                device_name="phone",
                backend=backend,
                state="leased",
                aliases=("phone", udid_a, udid_b),
                lease_owner="alice",
                lease_id="wpl-active",
                lease_expires_at="2099-01-01T00:00:00Z",
                tracked_freeze_record_basenames=(prior,),
                tracked_freeze_record_owners=((prior, udid_b),),
                updated_at=utc_now_iso(),
            )
            if mode == "cached_by_id":
                (paths.native_freeze_dir / prior).write_text("{", encoding="utf-8")
            _write_rec("phone", udid_a)
            check = wp._check_x86sim_cached_grant_freeze(
                paths,
                slot,
                clean_name=udid_a if mode == "cached_by_id" else "phone",
                merged_guard=slot.aliases,
                lock_acquired=True,
            )
            blocked = wp._plan_blocked_grant(
                slot,
                check,
                observed_state="frozen",
                observed_at=slot.updated_at,
                renewing=True,
                auto_warm=False,
            )
            owners = dict(blocked.tracked_freeze_record_owners)
            assert owners.get("phone.json") == udid_a
            if mode == "cached_by_id":
                assert owners.get("old.json") == udid_b
            return

        slot = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, udid_a),
            device_name=udid_a,
            backend=backend,
            state="cold",
            aliases=(udid_a, udid_b),
            tracked_freeze_record_basenames=("old.json",),
            tracked_freeze_record_owners=(("old.json", udid_b),),
            updated_at=utc_now_iso(),
        )
        if mode == "cool":
            refs = wp._next_cool_freeze_refs(
                slot,
                clean_backend=backend,
                cool_froze_x86sim=True,
                dispatch_device_name="old",
                dispatched_uuid=udid_a,
            )
            assert dict(refs[-1]).get("old.json") == udid_a
            return

        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(slot,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        _write_rec("phone", udid_b)
        if mode == "reassign":
            _write_rec("old", udid_a)
        else:
            (paths.native_freeze_dir / "old.json").write_text("{", encoding="utf-8")
        for i in range(32 if mode == "full" else 1):
            _write_rec(f"copy{i}", udid_a)

        drv = _FakeX86SimDriverWithThaw(devices={})
        snap = get_warm_pool_status(paths)
        res = wp._check_x86sim_pre_warm_freeze_conflict(
            paths,
            snap,
            action="acquire",
            backend=backend,
            target_slot_id=slot.slot_id,
            target_device_name=udid_a,
            dispatch_device_name="phone",
            existing_slot=slot,
            probe=SimpleNamespace(canonical_uuid=udid_a),  # type: ignore[arg-type]
            resolved_driver=drv,
            now=datetime.now(UTC),
            started=_time.monotonic(),
        )
        assert res is not None and res.transition == "freeze_conflict"
        after = get_warm_pool_status(paths).get_slot(backend, udid_a)
        assert after is not None
        assert dict(after.tracked_freeze_record_owners).get("old.json") == (
            udid_a if mode == "reassign" else udid_b
        )

    @pytest.mark.parametrize("fault", ["lstat", "scandir"])
    def test_round67_pool_acquire_refuses_before_thaw_when_fallback_intent_dir_unreadable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
    ) -> None:
        """CR R67 Outside #1 (F4e): acquire_warm_slot refuses before cgroup thaw when
        .thaw-intents returns EACCES on lstat or scandir."""
        import errno as _errno
        from unittest.mock import MagicMock

        from simbox.fabric.drivers import LinuxX86SimDriver
        from simbox.native import X86SimDevice
        from simbox.turbo import NativeTurboClient
        from simbox.turbo import pool as turbo_pool
        from simbox.turbo.freeze import thaw_intent_paths

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        paths = SimboxPaths(home=tmp_path / "home")
        backend = BackendKind.LINUX_X86SIM
        dev_a = X86SimDevice(
            name="phone",
            id=udid_a,
            model="iPhone 18 Pro",
            os_version="iOS 27.2",
            state="Running",
            installed=True,
            home=True,
            responsive=True,
            hung=False,
            memory_mb=512.0,
            gpu_memory_mb=64.0,
            cpu_pct=0.0,
            processes=1,
            uptime_ms=10,
            path="/fake",
        )
        native = MagicMock()
        native.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=native.list_devices)
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        cg_writes: list[str] = []
        monkeypatch.setattr(
            turbo_pool,
            "_write_cgroup_freeze_value",
            lambda _p, val, **_kw: cg_writes.append(val) or (10, 20),
        )
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        assert turbo.freeze_device("phone").device_uuid == udid_a
        fb = thaw_intent_paths(paths.native_freeze_dir, "phone")[1].parent
        fb.mkdir(parents=True, exist_ok=True)
        orig_fn = getattr(os, fault)

        def _deny(path: object, *a: object, **kw: object) -> Any:
            if path == fb:
                raise PermissionError(_errno.EACCES, "unreadable")
            return orig_fn(path, *a, **kw)

        monkeypatch.setattr(os, fault, _deny)
        drv = LinuxX86SimDriver(paths=paths, client=native, turbo_client=turbo)
        res = acquire_warm_slot(
            paths, device_name="phone", backend=backend, owner="bob", driver=drv
        )
        assert res.ok is False
        assert cg_writes == ["1"]

    @pytest.mark.parametrize("prior_owner", ["other", "same", "none"])
    def test_round67_name_addressed_cool_records_backend_confirmed_owner(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, prior_owner: str
    ) -> None:
        """CR R67 Outside #4 (F7c): Name-addressed x86sim freeze updates tracked owner from the
        single backend-confirmed UUID even when dispatched_uuid is None."""
        from unittest.mock import MagicMock

        from simbox.fabric.drivers import LinuxX86SimDriver
        from simbox.native import X86SimDevice
        from simbox.turbo import NativeTurboClient
        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = SimboxPaths(home=tmp_path / "home")
        backend = BackendKind.LINUX_X86SIM
        dev_a = X86SimDevice(
            name="phone",
            id=udid_a,
            model="iPhone 18 Pro",
            os_version="iOS 27.2",
            state="Running",
            installed=True,
            home=True,
            responsive=True,
            hung=False,
            memory_mb=512.0,
            gpu_memory_mb=64.0,
            cpu_pct=0.0,
            processes=1,
            uptime_ms=10,
            path="/fake",
        )
        native = MagicMock()
        native.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=native.list_devices)
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", lambda *_a, **_kw: (10, 20))
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        drv = LinuxX86SimDriver(paths=paths, client=native, turbo_client=turbo)
        prior_uid = {"other": udid_b, "same": udid_a, "none": None}[prior_owner]
        slot = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, "phone"),
            device_name="phone",
            backend=backend,
            state="warm",
            aliases=("phone", udid_a),
            tracked_freeze_record_basenames=("phone.json",) if prior_uid else (),
            tracked_freeze_record_owners=(("phone.json", prior_uid),) if prior_uid else (),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(slot,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)

        cool_res = cool_pool_device(paths, backend=backend, device_name="phone", driver=drv)
        assert cool_res.ok is True
        cur = get_warm_pool_status(paths).get_slot(backend, "phone")
        assert cur is not None
        assert dict(cur.tracked_freeze_record_owners).get("phone.json") == udid_a
        (paths.native_freeze_dir / "phone.json").write_text("{", encoding="utf-8")
        reconcile_warm_pool(paths, drivers={backend: drv})
        granted = acquire_warm_slot(
            paths, device_name=udid_a, backend=backend, owner="bob", driver=drv, auto_warm=False
        )
        assert granted.ok is False

    @pytest.mark.parametrize("copies", [31, 32, 34])
    def test_round67_reconcile_cap_preserves_secondary_damaged_owner_and_mismatch_retains_refs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, copies: int
    ) -> None:
        """CR R67 F7c & Outside #3 (F1c/F7c): Unresolved secondary freeze refs survive cap
        merging ahead of 32+ verified copies across repeated reconciliations, and refused boot
        commits (identity_mismatch) retain prior tracked freeze references."""
        from unittest.mock import MagicMock

        from simbox.fabric.drivers import LinuxX86SimDriver
        from simbox.native import NativeBootResult, X86SimDevice
        from simbox.turbo import FrozenDeviceRecord, NativeTurboClient

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = SimboxPaths(home=tmp_path / "home")
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        backend = BackendKind.LINUX_X86SIM
        slot = WarmPoolSlot(
            slot_id=canonical_slot_id(backend, udid_a),
            device_name=udid_a,
            backend=backend,
            state="cold",
            aliases=(udid_a, udid_b),
            cooling_pending=True,
            tracked_freeze_record_basenames=("old.json",),
            tracked_freeze_record_owners=(("old.json", udid_b),),
            updated_at=utc_now_iso(),
        )
        state_path = warm_pool_state_path(paths)
        state_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        state_path.write_text(
            json.dumps(WarmPoolSnapshot(slots=(slot,), updated_at=utc_now_iso()).to_dict()),
            encoding="utf-8",
        )
        state_path.chmod(0o600)
        (paths.native_freeze_dir / "old.json").write_text("{", encoding="utf-8")
        for idx in range(copies):
            rec = FrozenDeviceRecord(
                device=f"copy{idx}",
                method="sigstop",
                frozen_at="2026-12-14T00:00:00Z",
                pids=((4242, 123),),
                device_uuid=udid_a,
            )
            (paths.native_freeze_dir / f"copy{idx}.json").write_text(
                json.dumps(rec.to_dict()), encoding="utf-8"
            )
        drv = _FakeX86SimDriverWithThaw(
            devices={
                "phone": {"name": "phone", "id": udid_a, "state": "Running"},
                "other": {"name": "other", "id": udid_b, "state": "Stopped"},
            }
        )
        for _ in range(2):
            reconcile_warm_pool(paths, drivers={backend: drv})
            row_after = get_warm_pool_status(paths).get_slot(backend, udid_a)
            assert row_after is not None
            assert row_after.cooling_pending is True
            assert dict(row_after.tracked_freeze_record_owners).get("old.json") == udid_b

        # Verify boot_identity_mismatch retains tracked freeze references for A on refused commit.
        if copies == 32:
            m_paths = SimboxPaths(home=tmp_path / "mismatch")
            m_paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            dev_a = X86SimDevice(
                name="phone",
                id=udid_a,
                model="iPhone 18 Pro",
                os_version="iOS 27.2",
                state="Stopped",
                installed=True,
                home=False,
                responsive=True,
                hung=False,
                memory_mb=512.0,
                gpu_memory_mb=64.0,
                cpu_pct=0.0,
                processes=0,
                uptime_ms=10,
                path="/fake",
            )
            native = MagicMock()
            native.list_devices.return_value = [dev_a]
            turbo = NativeTurboClient(paths=m_paths, list_devices_fn=native.list_devices)
            real_drv = LinuxX86SimDriver(paths=m_paths, client=native, turbo_client=turbo)
            m_slot = WarmPoolSlot(
                slot_id=canonical_slot_id(backend, "phone"),
                device_name="phone",
                backend=backend,
                state="cold",
                aliases=("phone", udid_a),
                lease_owner="alice",
                lease_id="wpl-current",
                lease_generation=9,
                lease_expires_at="2099-01-01T00:00:00Z",
                freeze_record_name="old",
                freeze_record_basename="old.json",
                tracked_freeze_record_basenames=("old.json",),
                tracked_freeze_record_owners=(("old.json", udid_a),),
                updated_at=utc_now_iso(),
            )
            m_state = warm_pool_state_path(m_paths)
            m_state.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            m_state.write_text(
                json.dumps(WarmPoolSnapshot(slots=(m_slot,), updated_at=utc_now_iso()).to_dict()),
                encoding="utf-8",
            )
            m_state.chmod(0o600)
            orig_boot = real_drv.boot_device

            def _swap_and_damage(name: str, *a: Any, **kw: Any) -> Any:
                native.list_devices.return_value = [
                    replace(dev_a, id=udid_b, state="Stopped", home=False),
                    replace(dev_a, name="other", state="Stopped", home=False),
                ]
                out = orig_boot(name, *a, **kw)
                (m_paths.native_freeze_dir / "old.json").write_text("{", encoding="utf-8")
                return out

            def _start_b(name: str) -> NativeBootResult:
                native.list_devices.return_value = [
                    replace(x, state="Running", home=True) if x.name == name else x
                    for x in native.list_devices.return_value
                ]
                return NativeBootResult(name, 1.0, True, "Running")

            native.start_device = MagicMock(side_effect=_start_b)
            monkeypatch.setattr(real_drv, "boot_device", _swap_and_damage)
            res = acquire_warm_slot(
                m_paths,
                backend=backend,
                device_name="phone",
                driver=real_drv,
                owner="alice",
                reentrant=True,
                auto_warm=True,
            )
            assert res.ok is False and res.transition == "identity_mismatch"
            cur_m = get_warm_pool_status(m_paths).get_slot(backend, "phone")
            assert cur_m is not None
            assert dict(cur_m.tracked_freeze_record_owners).get("old.json") == udid_a
            release_warm_slot(
                m_paths,
                backend=backend,
                device_name="phone",
                driver=real_drv,
                owner="alice",
                lease_id="wpl-current",
                cool_after=False,
            )
            native.list_devices.return_value = [replace(dev_a, state="Running", home=True)]
            reconcile_warm_pool(m_paths, drivers={backend: real_drv})
            bob = acquire_warm_slot(
                m_paths,
                backend=backend,
                device_name=udid_a,
                driver=real_drv,
                owner="bob",
                auto_warm=False,
            )
            assert bob.ok is False

"""Host-isolated tests for the cross-process warm pool scheduler."""

from __future__ import annotations

import json
import os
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
from simbox.fabric.models import BackendKind, DriverActionResult, HardwareProvenance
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

            acquired = threading.Event()
            entered_before_release = False

            def _worker() -> None:
                with warm_pool_lock(paths):
                    acquired.set()

            t = threading.Thread(target=_worker, daemon=True)
            t.start()
            time.sleep(0.1)
            entered_before_release = acquired.is_set()
            assert entered_before_release is False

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

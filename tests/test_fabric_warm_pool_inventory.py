"""Inventory identity conflicts and unready-process revocation tests for the warm pool."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from simbox.core.fs import atomic_write_json
from simbox.fabric.models import BackendKind
from simbox.fabric.warm_pool import (
    WarmPoolSlot,
    WarmPoolSnapshot,
    acquire_warm_slot,
    canonical_slot_id,
    cool_pool_device,
    get_warm_pool_status,
    reconcile_warm_pool,
    warm_pool_state_path,
)
from simbox.paths import SimboxPaths

A = "aaaaaaaa-1111-2222-3333-444444444444"
B = "bbbbbbbb-1111-2222-3333-444444444444"
LINUX = BackendKind.LINUX_X86SIM


def _seed(paths: SimboxPaths, *, pending: bool = False) -> WarmPoolSlot:
    slot = WarmPoolSlot(
        canonical_slot_id(LINUX, "phone"),
        "phone",
        LINUX,
        aliases=("phone", A),
        state="warm",
        cooling_pending=pending,
        tracked_freeze_record_basenames=("old.json",) if pending else (),
        tracked_freeze_record_owners=(("old.json", A),) if pending else (),
    )
    state = warm_pool_state_path(paths)
    state.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(state, WarmPoolSnapshot(slots=(slot,)).to_dict(), mode=0o600)
    return slot


def _driver(tmp_path: Path, case: str) -> Mock:
    folder = tmp_path / "device-a64-alpha"
    folder.mkdir()
    (folder / "data").mkdir()
    if case == "double_env":
        (folder / "sim.env").write_text(
            f"SIMULATOR_UDID={A}\nSIMULATOR_UDID={B}\n", encoding="utf-8"
        )
    elif case == "bad_env":
        (folder / "sim.env").write_text("SIMULATOR_UDID=not-a-uuid\n", encoding="utf-8")
    else:
        (folder / "sim.env").write_text(
            f"SIMULATOR_UDID={B if case == 'path' else A}\n", encoding="utf-8"
        )
    entry: dict[str, object] = {
        "id": folder.name,
        "path": str(folder),
        "name": "renamed",
        "udid": A.upper(),
        "state": "Running",
    }
    if case == "fields":
        entry["device_uuid"] = B
    elif case == "display":
        entry = {"id": "folder", "name": A, "state": "Running"}
    elif case == "folder":
        del entry["udid"]
    elif case == "other":
        entry.update(udid=B, device_uuid=B)
    driver = Mock(spec=["list_devices", "boot_device", "freeze_device", "stop_device"])
    driver.list_devices.return_value = [entry]
    return driver


@pytest.mark.parametrize("case", ["fields", "path", "display", "other", "double_env", "bad_env"])
@pytest.mark.parametrize("action", ["acquire", "cool", "reconcile"])
def test_conflict_cannot_grant_dispatch_or_retire_evidence(
    tmp_path: Path, case: str, action: str
) -> None:
    paths = SimboxPaths(home=tmp_path / "box")
    original = _seed(paths, pending=action == "reconcile")
    driver = _driver(tmp_path, case)
    if action == "reconcile":
        for index in range(2):
            observed = reconcile_warm_pool(paths, drivers={LINUX: driver})
            if index == 0:
                original = replace(
                    original,
                    state="cold",
                    revision=original.revision + 1,
                    updated_at=observed.slots[0].updated_at,
                )
            assert observed.slots == (original,)
            assert any("identity" in message for message in observed.warnings)
    elif action == "cool":
        assert not cool_pool_device(
            paths, device_name="phone", backend=LINUX, driver=driver, allow_stop=True
        ).ok
    else:
        assert not acquire_warm_slot(
            paths, device_name="phone", backend=LINUX, driver=driver, owner="bob", auto_warm=True
        ).ok
    assert get_warm_pool_status(paths).slots == (original,)
    driver.boot_device.assert_not_called()
    driver.stop_device.assert_not_called()
    driver.freeze_device.assert_not_called()


@pytest.mark.parametrize("case", ["folder", "agree"])
def test_renamed_device_accepts_agreeing_evidence_and_ignores_unrelated_conflict(
    tmp_path: Path, case: str
) -> None:
    paths = SimboxPaths(home=tmp_path / "box")
    _seed(paths)
    driver = _driver(tmp_path, case)
    driver.list_devices.return_value.append(
        {"name": "other", "id": B, "udid": "cccccccc-1111-2222-3333-444444444444"}
    )
    result = acquire_warm_slot(
        paths, device_name="phone", backend=LINUX, driver=driver, owner="bob", auto_warm=False
    )
    assert result.ok and result.slot is not None and result.slot.canonical_uuid() == A
    driver.boot_device.assert_not_called()


@pytest.mark.parametrize("case", ["hung", "settling", "unknown"])
@pytest.mark.parametrize("leased", [True, False])
def test_unready_inventory_revokes_readiness_without_proving_cooldown(
    tmp_path: Path, case: str, leased: bool
) -> None:
    paths = SimboxPaths(home=tmp_path / "box")
    original = _seed(paths, pending=not leased)
    driver = _driver(tmp_path, "folder")
    if leased:
        grant = acquire_warm_slot(
            paths, device_name="phone", backend=LINUX, driver=driver, owner="bob", auto_warm=True
        )
        assert grant.ok and grant.slot
        original = grant.slot
    entry = driver.list_devices.return_value[0]
    entry.update(home=case != "settling", hung=case == "hung")
    if case == "unknown":
        entry["state"] = "unknown"
    for _ in range(2):
        slot = reconcile_warm_pool(paths, drivers={LINUX: driver}).slots[0]
        assert slot.state == "cold"
        assert slot.cooling_pending == original.cooling_pending
        assert slot.lease_id == original.lease_id
        assert slot.lease_generation == original.lease_generation
        assert not acquire_warm_slot(
            paths, device_name="phone", backend=LINUX, driver=driver, owner="bob", auto_warm=False
        ).ok
        driver.boot_device.assert_not_called()
    entry.update(state="Running", home=True, hung=False)
    ready = reconcile_warm_pool(paths, drivers={LINUX: driver}).slots[0]
    assert ready.state == ("leased" if leased else "warm")
    assert ready.cooling_pending == original.cooling_pending
    assert ready.lease_id == original.lease_id


@pytest.mark.parametrize("mode", ["fields", "path", "nested", "same", "folder", "invalid", "op"])
def test_boot_action_identity_conflict_refuses_commit_and_preserves_state(
    tmp_path: Path, mode: str
) -> None:
    """Conflicting or malformed boot-result device/transition evidence must fail closed
    without granting a lease, leaving warm state, or dropping freeze-recovery references."""
    from simbox.fabric.models import DriverActionResult

    paths = SimboxPaths(home=tmp_path / "box")
    seeded = WarmPoolSlot(
        canonical_slot_id(LINUX, "phone"),
        "phone",
        LINUX,
        aliases=("phone", A),
        state="cold",
        cooling_pending=False,
        tracked_freeze_record_basenames=("old.json",),
        tracked_freeze_record_owners=(("old.json", A),),
    )
    state = warm_pool_state_path(paths)
    state.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(state, WarmPoolSnapshot(slots=(seeded,)).to_dict(), mode=0o600)

    driver = Mock(spec=["list_devices", "boot_device"])
    driver.list_devices.return_value = [{"name": "phone", "id": A, "state": "Stopped"}]
    target = tmp_path / "device-a64-alpha"
    target.mkdir()
    (target / "data").mkdir()
    uid = B if mode == "path" else A
    (target / "sim.env").write_text(f"SIMULATOR_UDID={uid}\n", encoding="utf-8")
    entry: dict[str, object] = {
        "name": "phone",
        "id": target.name,
        "path": str(target),
        "state": "running",
        "home": True,
    }
    if mode == "fields":
        entry.update(udid=A, device_uuid=B)
    elif mode == "invalid":
        (target / "sim.env").write_text("SIMULATOR_UDID=ugh\n", encoding="utf-8")
    elif mode == "nested":
        entry.update(udid=B)
    data: dict[str, object] = {"lifecycle_transition": "started", "device": entry}
    if mode != "folder":
        data["udid"] = A
    if mode == "op":
        data.update(
            boot_op_id="one",
            boot_transition={"op_id": "two", "udid": B, "did_transition": True},
        )
    driver.boot_device.return_value = DriverActionResult(
        ok=True,
        node_id="local",
        backend=LINUX,
        action="boot-device",
        data=data,
    )

    res = acquire_warm_slot(
        paths, device_name="phone", backend=LINUX, driver=driver, owner="alice", auto_warm=True
    )
    slot = get_warm_pool_status(paths).slots[0]
    assert driver.boot_device.called
    if mode in {"same", "folder"}:
        assert res.ok and slot.lease_owner == "alice" and slot.state == "leased"
    else:
        assert not res.ok and res.transition == "identity_mismatch"
        assert slot.lease_owner is None and slot.state == "cold"
        assert slot.tracked_freeze_record_basenames == ("old.json",)
        assert dict(slot.tracked_freeze_record_owners).get("old.json") == A

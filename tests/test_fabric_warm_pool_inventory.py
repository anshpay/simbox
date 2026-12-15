"""Inventory identity conflicts and unready-process revocation tests for the warm pool."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from simbox.core.fs import atomic_write_json
from simbox.fabric.models import BackendKind, DriverActionResult
from simbox.fabric.warm_pool import (
    WarmPoolSlot,
    WarmPoolSnapshot,
    acquire_warm_slot,
    canonical_slot_id,
    cool_pool_device,
    get_warm_pool_status,
    reconcile_warm_pool,
    warm_pool_device,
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
                    inventory_generation=original.inventory_generation + 1,
                    updated_at=observed.slots[0].updated_at,
                )
            else:
                original = replace(
                    original,
                    inventory_generation=original.inventory_generation + 1,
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


@pytest.mark.parametrize(
    "case",
    [
        "boot",
        "transition",
        "folder",
        "inline",
        "bad-uuid",
        "boot-op",
        "hung",
        "home",
        "stopped",
        "reached",
        "agree",
        "label",
        "mesh-envelope",
    ],
)
def test_round69_nested_boot_identity_readiness_and_mesh_envelope(
    tmp_path: Path, case: str
) -> None:
    """CR R69 F1c & Body ba2aee08: Authoritative nested UUIDs, device_path, malformed UUIDs,
    divergent operation IDs, and unready boot/device states fail closed while mesh envelope
    op_id stays separate from driver boot_op_id."""
    from simbox.fabric.models import DriverActionResult

    paths = SimboxPaths(home=tmp_path / "box")
    driver = Mock(spec=["list_devices", "boot_device"])
    driver.list_devices.return_value = [{"name": "phone", "id": A, "state": "Stopped"}]
    target = tmp_path / "device-a64-alpha"
    target.mkdir()
    (target / "data").mkdir()
    (target / "sim.env").write_text(f"SIMULATOR_UDID={B}\n", encoding="utf-8")
    payloads: dict[str, dict[str, object]] = {
        "boot": {"boot": {"device_uuid": B}},
        "transition": {"boot_transition": {"udid": B, "did_transition": True}},
        "folder": {"boot": {"device_path": str(target)}},
        "inline": {"boot_op_id": "one", "op_id": "two", "did_transition": True},
        "bad-uuid": {"boot": {"device_uuid": "malformed"}},
        "boot-op": {"boot_op_id": "one", "boot": {"op_id": "two"}},
        "hung": {"device": {"hung": True}},
        "home": {"device": {"home": False}},
        "stopped": {"boot": {"state": "Stopped", "reached_home": True}},
        "reached": {"boot": {"state": "Running", "reached_home": False}},
        "agree": {"boot": {"device_uuid": A.upper(), "state": "Running", "reached_home": True}},
        "label": {"boot_transition": {"device": B, "did_transition": True}},
        "mesh-envelope": {"boot_op_id": "one", "op_id": "mesh-envelope-op"},
    }
    driver.boot_device.return_value = DriverActionResult(
        ok=True,
        node_id="local",
        backend=LINUX,
        action="boot-device",
        data={"lifecycle_transition": "started", **payloads[case]},
    )
    result = acquire_warm_slot(
        paths, device_name="phone", backend=LINUX, driver=driver, owner="alice", auto_warm=True
    )
    slot = get_warm_pool_status(paths).slots[0]
    driver.boot_device.assert_called_once()
    if case in {"agree", "label", "mesh-envelope"}:
        assert result.ok and slot.lease_owner == "alice"
    else:
        assert not result.ok and not slot.lease_owner and slot.state == "cold"
    assert slot.canonical_uuid() == A and B not in slot.all_aliases()


@pytest.mark.parametrize(
    "case", ["ready", "duplicate", "conflict", "missing", "unready", "different"]
)
def test_round69_first_grant_verifies_new_x86sim_instance_before_binding(
    tmp_path: Path, case: str
) -> None:
    """Fresh unbound x86sim grants confirm unique ready post-boot inventory before binding."""
    from simbox.fabric.models import DriverActionResult

    paths = SimboxPaths(home=tmp_path / "box")
    driver = Mock(spec=["list_devices", "boot_device"])
    entry: dict[str, object] = {
        "name": "phone",
        "state": "running",
        "home": case != "unready",
        "id": A,
    }
    current = [] if case == "missing" else [entry]
    if case == "duplicate":
        current.append(dict(entry, name="other"))
    elif case == "conflict":
        entry["udid"] = B
    driver.list_devices.side_effect = [[], current]
    driver.boot_device.return_value = DriverActionResult(
        ok=True,
        backend=LINUX,
        node_id="local",
        action="boot-device",
        data={"boot": {"device_uuid": B}} if case == "different" else {},
    )
    result = acquire_warm_slot(
        paths, device_name="phone", driver=driver, backend=LINUX, owner="alice"
    )
    slot = get_warm_pool_status(paths).slots[0]
    if case == "ready":
        assert result.ok and slot.canonical_uuid() == A
    else:
        assert not result.ok and not slot.lease_owner and slot.state == "cold"
        assert B not in slot.all_aliases()


@pytest.mark.parametrize("pending", [True, False])
@pytest.mark.parametrize("outcome", ["refuse", "conflict", "grant", "interrupt"])
def test_round69_rejected_acquisition_preserves_prior_cooldown_and_release_metadata(
    tmp_path: Path, pending: bool, outcome: str
) -> None:
    """Failed, conflicting, or interrupted acquisitions preserve prior cooldown/release evidence."""
    from simbox.fabric.models import DriverActionResult

    paths = SimboxPaths(home=tmp_path / "box")
    original = replace(
        _seed(paths),
        state="cold",
        lease_generation=17,
        cooling_pending=pending,
        late_cool_eligible=not pending,
        last_released_owner="alice",
        last_released_uuid=A,
        last_released_selector="prior",
        last_released_lease_id="wpl-one",
    )
    atomic_write_json(
        warm_pool_state_path(paths), WarmPoolSnapshot(slots=(original,)).to_dict(), mode=0o600
    )
    driver = Mock(spec=["list_devices", "boot_device"])
    driver.list_devices.return_value = [{"name": "phone", "id": A, "state": "Stopped"}]

    def _boot(name: str, **_kwargs: object) -> DriverActionResult:
        if outcome == "interrupt":
            raise KeyboardInterrupt
        return DriverActionResult(
            ok=outcome != "refuse",
            action="boot-device",
            backend=LINUX,
            node_id="local",
            device=name,
            data={"udid": B if outcome == "conflict" else A, "lifecycle_transition": "started"},
        )

    driver.boot_device.side_effect = _boot
    if outcome == "interrupt":
        with pytest.raises(KeyboardInterrupt):
            acquire_warm_slot(
                paths,
                backend=LINUX,
                device_name="phone",
                owner="bob",
                auto_warm=True,
                driver=driver,
            )
    else:
        res = acquire_warm_slot(
            paths, backend=LINUX, device_name="phone", owner="bob", auto_warm=True, driver=driver
        )
        assert res.ok == (outcome == "grant")
    saved = get_warm_pool_status(paths).slots[0]
    if outcome == "grant":
        assert saved.lease_generation == 18 and saved.lease_owner == "bob"
        assert not saved.cooling_pending and not saved.late_cool_eligible
        assert saved.last_released_lease_id is None
    else:
        assert saved.lease_generation == 17 and not saved.lease_owner
        assert saved.cooling_pending == pending and saved.late_cool_eligible != pending
        assert saved.last_released_uuid == A and saved.last_released_owner == "alice"
        assert saved.last_released_selector == "prior" and saved.last_released_lease_id == "wpl-one"


def test_round69_body_overflow_placeholder_alias_cap_explicit_selector_and_list_error(
    tmp_path: Path,
) -> None:
    """CR R69 Body eb93d8dd, 655b7c25, 680bedb0, 5f5db076, 8af48bfa & test_cap70 inverse:
    - Freeze-record cap overflow persists across renames/evictions until all damage clears.
    - Noncanonical device_uuid='unknown' placeholder yields to verified folder UUID.
    - 32-alias unresolved slot returns refused_identity instead of raising on conflict.
    - Automatic acquire refuses on list_devices OSError while cache-only skips list_devices.
    - Explicit UUID acquire on unresolved cold A+B enforces A and retains A+B on mismatch."""
    from simbox.fabric.models import DriverActionResult

    # 1. Freeze-record overflow + inverse retention control.
    p_cap = SimboxPaths(home=tmp_path / "cap")
    p_cap.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    damaged_files = [f"damaged{i:02d}.json" for i in range(32)]
    for fn in damaged_files:
        (p_cap.native_freeze_dir / fn).write_text("{bad", encoding="utf-8")
    (p_cap.native_freeze_dir / "new.json").write_text("{bad", encoding="utf-8")
    cap_slot = replace(
        _seed(p_cap, pending=False),
        state="cold",
        tracked_freeze_record_basenames=tuple(damaged_files),
        tracked_freeze_record_owners=(),
    )
    atomic_write_json(
        warm_pool_state_path(p_cap), WarmPoolSnapshot(slots=(cap_slot,)).to_dict(), mode=0o600
    )
    drv_cap = Mock(spec=["list_devices", "boot_device"])
    drv_cap.list_devices.return_value = [{"name": "new", "id": A, "state": "Running", "home": True}]
    s1 = reconcile_warm_pool(p_cap, drivers={LINUX: drv_cap}).slots[0]
    assert s1.tracked_freeze_records_overflow is True and s1.state == "cold"
    for fn in damaged_files:
        (p_cap.native_freeze_dir / fn).unlink()
    drv_cap.list_devices.return_value = [
        {"name": "again", "id": A, "state": "Running", "home": True}
    ]
    s2 = reconcile_warm_pool(p_cap, drivers={LINUX: drv_cap}).slots[0]
    assert s2.state == "cold" and s2.tracked_freeze_records_overflow is True
    (p_cap.native_freeze_dir / "new.json").unlink()
    s3 = reconcile_warm_pool(p_cap, drivers={LINUX: drv_cap}).slots[0]
    assert s3.state == "warm" and s3.tracked_freeze_records_overflow is False

    # 2. Noncanonical placeholder overridden by verified folder UUID.
    p_ph = SimboxPaths(home=tmp_path / "placeholder")
    _seed(p_ph, pending=True)
    ph_dev_dir = tmp_path / "ph-dev"
    ph_dev_dir.mkdir()
    drv_ph = _driver(ph_dev_dir, "folder")
    drv_ph.list_devices.return_value[0]["device_uuid"] = "unknown"
    reconciled_ph = reconcile_warm_pool(p_ph, drivers={LINUX: drv_ph}).slots[0]
    assert (
        reconciled_ph.cooling_pending is True
        and reconciled_ph.canonical_uuid() == A
        and "renamed" in reconciled_ph.aliases
    )

    # 3. 32-alias unresolved slot against conflicting inventory returns refused_identity cleanly.
    p_cap32 = SimboxPaths(home=tmp_path / "cap32")
    aliases_32 = tuple(f"00000000-0000-4000-8000-{i:012x}" for i in range(32))
    slot_32 = WarmPoolSlot(
        canonical_slot_id(LINUX, "phone"),
        "phone",
        LINUX,
        aliases=aliases_32,
        identity_unresolved=True,
        state="cold",
    )
    warm_pool_state_path(p_cap32).parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(
        warm_pool_state_path(p_cap32), WarmPoolSnapshot(slots=(slot_32,)).to_dict(), mode=0o600
    )
    drv_32 = Mock(spec=["list_devices", "boot_device"])
    drv_32.list_devices.return_value = [{"name": "phone", "id": A, "udid": B, "state": "Running"}]
    res_32 = acquire_warm_slot(
        p_cap32, backend=LINUX, device_name="phone", driver=drv_32, owner="bob", auto_warm=True
    )
    assert res_32.ok is False and res_32.transition == "refused_identity"
    drv_32.boot_device.assert_not_called()

    # 4. Automatic acquire refuses on list_devices OSError; cache-only skips list_devices.
    p_err = SimboxPaths(home=tmp_path / "err")
    _seed(p_err)
    drv_err = Mock(spec=["list_devices", "boot_device"])
    drv_err.list_devices.side_effect = OSError("inventory unavailable")
    assert not acquire_warm_slot(
        p_err, backend=LINUX, device_name=A, driver=drv_err, owner="bob", auto_warm=True
    ).ok
    assert drv_err.list_devices.call_count == 1
    assert acquire_warm_slot(
        p_err, backend=LINUX, device_name=A, driver=drv_err, owner="bob", auto_warm=False
    ).ok
    assert drv_err.list_devices.call_count == 1

    # 5. Explicit UUID acquire on cold unresolved A+B enforces A and preserves A+B on mismatch.
    p_exp = SimboxPaths(home=tmp_path / "exp")
    exp_slot = replace(
        _seed(p_exp), state="cold", aliases=("phone", A, B), identity_unresolved=True
    )
    atomic_write_json(
        warm_pool_state_path(p_exp), WarmPoolSnapshot(slots=(exp_slot,)).to_dict(), mode=0o600
    )
    drv_exp = Mock(spec=["list_devices", "boot_device"])
    drv_exp.list_devices.return_value = []
    drv_exp.boot_device.return_value = DriverActionResult(
        ok=True, backend=LINUX, node_id="local", action="boot-device", data={"udid": B}
    )
    res_exp = acquire_warm_slot(
        p_exp, backend=LINUX, device_name=A, driver=drv_exp, owner="alice", auto_warm=True
    )
    saved_exp = get_warm_pool_status(p_exp).slots[0]
    assert res_exp.ok is False and saved_exp.lease_owner is None
    assert (
        saved_exp.identity_unresolved is True and A in saved_exp.aliases and B in saved_exp.aliases
    )


@pytest.mark.parametrize("bound", [True, False])
@pytest.mark.parametrize(
    "mode", ["ready", "error", "unknown", "blank", "gone", "hung", "away", "stopped", "duplicate"]
)
def test_round69_same_owner_auto_renewal_requires_live_x86sim_readiness(
    tmp_path: Path, bound: bool, mode: str
) -> None:
    """Automatic same-owner reentrant renewal refuses inventory OSError and non-ready live states
    without advancing lease_generation on both UUID-bound and name-only x86sim slots."""
    from simbox.fabric.models import DriverActionResult

    paths = SimboxPaths(home=tmp_path / "box")
    slot = WarmPoolSlot(
        canonical_slot_id(LINUX, "phone"),
        "phone",
        LINUX,
        aliases=("phone", A) if bound else ("phone",),
        state="leased",
        lease_owner="bob",
        lease_id="wpl-live",
        lease_generation=9,
        lease_expires_at="2099-01-01T00:00:00Z",
    )
    state_file = warm_pool_state_path(paths)
    state_file.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(state_file, WarmPoolSnapshot(slots=(slot,)).to_dict(), mode=0o600)

    driver = Mock(spec=["list_devices", "boot_device"])
    entry: dict[str, object] = {
        "name": "phone",
        "id": A,
        "state": {"unknown": "Unknown", "blank": "", "stopped": "Stopped"}.get(mode, "Running"),
        "home": mode != "away",
        "hung": mode == "hung",
    }
    driver.list_devices.return_value = [] if mode == "gone" else [entry]
    if mode == "duplicate":
        driver.list_devices.return_value.append(dict(entry, name="other", state="Stopped"))
    if mode == "error":
        driver.list_devices.side_effect = OSError("inventory")
    driver.boot_device.return_value = DriverActionResult(
        ok=False, node_id="local", backend=LINUX, action="boot-device", detail="boot failed"
    )
    res = acquire_warm_slot(
        paths,
        device_name="phone",
        backend=LINUX,
        driver=driver,
        owner="bob",
        reentrant=True,
        auto_warm=True,
    )
    saved = get_warm_pool_status(paths).slots[0]
    assert saved.lease_id == "wpl-live"
    if mode == "ready":
        assert res.ok and saved.lease_generation == 10
    else:
        assert not res.ok and saved.lease_generation == 9


@pytest.mark.parametrize("second_kind", ["stopped", "absent", "conflict"])
def test_round70_overlapping_x86sim_reconcile_advances_inventory_generation(
    tmp_path: Path, second_kind: str
) -> None:
    """R70 ordering: an older x86sim Running inventory observation that completes after a newer
    cold/absent/conflict reconcile cannot restore warm state or grant a cache-only lease."""
    paths = SimboxPaths(home=tmp_path / "box")
    slot = WarmPoolSlot(
        canonical_slot_id(LINUX, "phone"),
        "phone",
        LINUX,
        aliases=("phone", A),
        state="cold",
    )
    state_file = warm_pool_state_path(paths)
    state_file.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(state_file, WarmPoolSnapshot(slots=(slot,)).to_dict(), mode=0o600)

    def _second_entry() -> list[dict[str, object]]:
        if second_kind == "absent":
            return []
        if second_kind == "conflict":
            return [{"name": "phone", "id": A, "udid": A, "device_uuid": B, "state": "Running"}]
        return [{"name": "phone", "id": A, "udid": A, "state": "Stopped"}]

    inner_driver = Mock(spec=["list_devices"])
    inner_driver.list_devices.side_effect = _second_entry
    calls = [0]

    def _stale_outer_list() -> list[dict[str, object]]:
        calls[0] += 1
        if calls[0] == 1:
            reconcile_warm_pool(paths, drivers={LINUX: inner_driver})
            return [{"name": "phone", "id": A, "udid": A, "state": "Running", "home": True}]
        return _second_entry()

    outer_driver = Mock(spec=["list_devices"])
    outer_driver.list_devices.side_effect = _stale_outer_list

    reconcile_warm_pool(paths, drivers={LINUX: outer_driver})
    saved = get_warm_pool_status(paths).slots[0]
    assert saved.state == "cold"
    assert saved.inventory_generation >= 1
    cache_only = acquire_warm_slot(
        paths, device_name="phone", backend=LINUX, owner="bob", auto_warm=False
    )
    assert not cache_only.ok


@pytest.mark.parametrize("shape", ["top_unready", "transition_conflict", "nested_bad_path"])
def test_round70_action_data_readiness_and_path_veto_plus_overflow_preservation(
    tmp_path: Path, shape: str
) -> None:
    """R70 97af4aad, 8d53518c, F4, b5cffbc9:
    - Top-level/boot_transition/nested unready flags or conflicting device_path veto boot grant.
    - tracked_freeze_records_overflow survives release and failed cool without clearing."""
    from simbox.fabric.models import DriverActionResult
    from simbox.fabric.warm_pool import release_warm_slot

    paths = SimboxPaths(home=tmp_path / "box")
    bad_folder = tmp_path / "device-a64-b"
    bad_folder.mkdir()
    (bad_folder / "data").mkdir()
    (bad_folder / "sim.env").write_text(f"SIMULATOR_UDID={B}\n", encoding="utf-8")

    slot = WarmPoolSlot(
        canonical_slot_id(LINUX, "phone"),
        "phone",
        LINUX,
        aliases=("phone", A),
        state="leased",
        lease_owner="alice",
        lease_id="wpl-overflow",
        lease_generation=3,
        lease_expires_at="2099-01-01T00:00:00Z",
        tracked_freeze_records_overflow=True,
    )
    state_file = warm_pool_state_path(paths)
    state_file.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(state_file, WarmPoolSnapshot(slots=(slot,)).to_dict(), mode=0o600)

    rel = release_warm_slot(
        paths, device_name="phone", backend=LINUX, owner="alice", lease_id="wpl-overflow"
    )
    assert rel.ok
    assert get_warm_pool_status(paths).slots[0].tracked_freeze_records_overflow is True

    # Acquire with contradictory or unready boot result must refuse grant and keep overflow.
    driver = Mock(spec=["list_devices", "boot_device"])
    driver.list_devices.return_value = [{"name": "phone", "id": A, "state": "Stopped"}]
    boot_data: dict[str, object] = {"udid": A, "lifecycle_transition": "started"}
    if shape == "top_unready":
        boot_data["reached_home"] = False
    elif shape == "transition_conflict":
        boot_data["boot_transition"] = {"udid": B, "did_transition": True}
    else:
        boot_data["device"] = {"name": "phone", "device_path": str(bad_folder)}
    driver.boot_device.return_value = DriverActionResult(
        ok=True,
        node_id="local",
        backend=LINUX,
        action="boot-device",
        device="phone",
        data=boot_data,
    )
    acq = acquire_warm_slot(
        paths, device_name="phone", backend=LINUX, driver=driver, owner="bob", auto_warm=True
    )
    assert not acq.ok
    assert driver.boot_device.call_count == 1
    assert acq.transition == "identity_mismatch"
    after = get_warm_pool_status(paths).slots[0]
    assert after.lease_owner is None
    assert after.tracked_freeze_records_overflow is True


def test_round71_blank_path_fallback_unbound_freeze_mismatch_pending_aliases_and_reconcile_retry(
    tmp_path: Path,
) -> None:
    """CR R71 Outside #4, #5, #6, #7, #9:
    - Blank path='' falls back to valid device_path for schema-1 rows.
    - 1-arg freeze_device(device_name) is refused before dispatch on UUID-bound x86sim cool.
    - Pending cooldown slot with 32 stored UUIDs preserves all 32 UUIDs across failed warm.
    - Freeze UUID pin rejection invalidates cached warm -> cold while preserving cooling_pending.
    - Overlapping reconciler committing cold->warm causes newer Stopped reconciler to retry."""
    from simbox.fabric.models import DriverActionResult

    # Outside #4: blank path='' falls back to valid device_path — start cold with different display
    # name so reconciliation must resolve UUID A from sim.env via device_path to warm and rename.
    paths4 = SimboxPaths(home=tmp_path / "box4")
    folder_a = tmp_path / "device-a64-a"
    folder_a.mkdir()
    (folder_a / "data").mkdir()
    (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={A}\n", encoding="utf-8")
    cold_slot4 = WarmPoolSlot(
        canonical_slot_id(LINUX, "phone"),
        "phone",
        LINUX,
        aliases=("phone", A),
        state="cold",
    )
    sf4 = warm_pool_state_path(paths4)
    sf4.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(sf4, WarmPoolSnapshot(slots=(cold_slot4,)).to_dict(), mode=0o600)
    drv4 = Mock(spec=["list_devices"])
    drv4.list_devices.return_value = [
        {
            "id": folder_a.name,
            "name": "phone-renamed",
            "path": "",
            "device_path": str(folder_a),
            "state": "Running",
            "home": True,
        }
    ]
    rec4 = reconcile_warm_pool(paths4, drivers={LINUX: drv4})
    assert rec4.slots[0].state == "warm"
    assert "phone-renamed" in rec4.slots[0].all_aliases()
    assert not rec4.warnings

    # Outside #5 & R72 Outside #2: custom 1-arg freeze_device refused before dry-run, reservation,
    # and dispatch on UUID-bound cool; compatible driver & unpinned dry-run remain predicted.
    paths5 = SimboxPaths(home=tmp_path / "box5")
    _seed(paths5, pending=True)
    freeze_called: list[str] = []

    class _UnboundFreezeDriver:
        def list_devices(self) -> list[dict[str, object]]:
            return [{"name": "phone", "id": A, "state": "Running", "home": True}]

        def freeze_device(self, device_name: str) -> DriverActionResult:
            freeze_called.append(device_name)
            return DriverActionResult(ok=True, backend=LINUX, node_id="local", action="freeze")

    res5_dry = cool_pool_device(
        paths5, device_name="phone", backend=LINUX, driver=_UnboundFreezeDriver(), dry_run=True
    )
    assert not res5_dry.ok
    assert res5_dry.transition == "unsupported"
    res5 = cool_pool_device(
        paths5, device_name="phone", backend=LINUX, driver=_UnboundFreezeDriver()
    )
    assert not res5.ok
    assert res5.transition == "unsupported"
    assert freeze_called == []
    # Unpinned dry-run remains predicted
    paths5_unpinned = SimboxPaths(home=tmp_path / "box5-unpinned")
    unpinned_slot = WarmPoolSlot(
        canonical_slot_id(LINUX, "plain"), "plain", LINUX, aliases=("plain",), state="warm"
    )
    sf5u = warm_pool_state_path(paths5_unpinned)
    sf5u.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(sf5u, WarmPoolSnapshot(slots=(unpinned_slot,)).to_dict(), mode=0o600)

    class _UnpinnedFreezeDriver:
        def list_devices(self) -> list[dict[str, object]]:
            return [{"name": "plain", "id": "plain-legacy", "state": "Running", "home": True}]

        def freeze_device(self, device_name: str) -> DriverActionResult:
            raise AssertionError(f"unpinned dry-run must not invoke freeze_device({device_name!r})")

    assert (
        cool_pool_device(
            paths5_unpinned,
            device_name="plain",
            backend=LINUX,
            driver=_UnpinnedFreezeDriver(),
            dry_run=True,
        ).transition
        == "dry_run"
    )

    # Outside #7: identity_mismatch from freeze invalidates warm -> cold & preserves cooling_pending
    paths7 = SimboxPaths(home=tmp_path / "box7")
    _seed(paths7, pending=True)
    received_expected_uuids: list[str | None] = []

    class _MismatchFreezeDriver:
        def list_devices(self) -> list[dict[str, object]]:
            return [{"name": "phone", "id": A, "state": "Running", "home": True}]

        def freeze_device(
            self, device_name: str, *, expected_uuid: str | None = None
        ) -> DriverActionResult:
            del device_name
            received_expected_uuids.append(expected_uuid)
            return DriverActionResult(
                ok=False,
                backend=LINUX,
                node_id="local",
                action="freeze-device",
                detail="target swapped before freeze",
                data={"identity_mismatch": True, "expected_uuid": expected_uuid},
            )

    assert (
        cool_pool_device(
            paths7, device_name="phone", backend=LINUX, driver=_MismatchFreezeDriver(), dry_run=True
        ).transition
        == "dry_run"
    )
    res7 = cool_pool_device(
        paths7, device_name="phone", backend=LINUX, driver=_MismatchFreezeDriver()
    )
    assert received_expected_uuids == [A]
    assert not res7.ok
    assert res7.transition == "identity_mismatch"
    slot7 = get_warm_pool_status(paths7).slots[0]
    assert slot7.state == "cold"
    assert slot7.cooling_pending is True
    assert not acquire_warm_slot(
        paths7, device_name="phone", backend=LINUX, owner="bob", auto_warm=False
    ).ok

    # Outside #6: 32 stored UUIDs on pending cooldown slot preserved DURING in-flight reservation
    # (verified inside boot_device.side_effect before failure returns), and a 33rd UUID refuses
    # pre-dispatch with alias_limit_exceeded without calling boot_device.
    paths6 = SimboxPaths(home=tmp_path / "box6")
    uuids_32 = tuple(f"11111111-aaaa-4bbb-8ccc-{i:012x}" for i in range(32))
    slot6 = WarmPoolSlot(
        canonical_slot_id(LINUX, "phone"),
        "phone",
        LINUX,
        aliases=uuids_32,
        state="cold",
        cooling_pending=True,
        identity_unresolved=True,
    )
    sf6 = warm_pool_state_path(paths6)
    sf6.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(sf6, WarmPoolSnapshot(slots=(slot6,)).to_dict(), mode=0o600)
    inflight_aliases_seen: list[tuple[str, ...]] = []

    def _boot_check_reservation(*_a: object, **_kw: object) -> DriverActionResult:
        inflight_slot = get_warm_pool_status(paths6).slots[0]
        assert inflight_slot.pending_op is not None
        inflight_aliases_seen.append(inflight_slot.aliases)
        assert set(uuids_32).issubset(set(inflight_slot.aliases))
        return DriverActionResult(
            ok=False, backend=LINUX, node_id="local", action="boot-device", detail="failed"
        )

    drv6 = Mock(spec=["list_devices", "boot_device"])
    drv6.list_devices.return_value = []
    drv6.boot_device.side_effect = _boot_check_reservation
    acq6 = acquire_warm_slot(
        paths6, device_name="phone", backend=LINUX, driver=drv6, owner="bob", auto_warm=True
    )
    assert not acq6.ok
    assert len(inflight_aliases_seen) == 1
    saved6 = get_warm_pool_status(paths6).slots[0]
    assert set(uuids_32).issubset(set(saved6.aliases))
    assert saved6.cooling_pending is True

    # Two pending-cooldown slots sharing 'phone' whose combined stored UUIDs exceed capacity (32)
    # refuse pre-dispatch with alias_limit_exceeded without calling boot_device.
    paths6_over = SimboxPaths(home=tmp_path / "box6-over")
    uuids_a20 = tuple(f"11111111-aaaa-4bbb-8ccc-{i:012x}" for i in range(20))
    uuids_b20 = tuple(f"22222222-aaaa-4bbb-8ccc-{i:012x}" for i in range(20))
    slot6a = WarmPoolSlot(
        canonical_slot_id(LINUX, "phone-a"),
        "phone-a",
        LINUX,
        aliases=("phone", *uuids_a20),
        state="cold",
        cooling_pending=True,
        identity_unresolved=True,
    )
    slot6b = WarmPoolSlot(
        canonical_slot_id(LINUX, "phone-b"),
        "phone-b",
        LINUX,
        aliases=("phone", *uuids_b20),
        state="cold",
        cooling_pending=True,
        identity_unresolved=True,
    )
    sf6o = warm_pool_state_path(paths6_over)
    sf6o.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(sf6o, WarmPoolSnapshot(slots=(slot6a, slot6b)).to_dict(), mode=0o600)
    drv6_overflow = Mock(spec=["list_devices", "boot_device"])
    drv6_overflow.list_devices.return_value = []
    acq6_over = acquire_warm_slot(
        paths6_over,
        device_name="phone",
        backend=LINUX,
        driver=drv6_overflow,
        owner="bob",
        auto_warm=True,
    )
    assert not acq6_over.ok
    assert acq6_over.transition == "alias_limit_exceeded"
    drv6_overflow.boot_device.assert_not_called()

    # Outside #9: older reconciler commits cold->warm first; newer Stopped reconciler retries
    paths9 = SimboxPaths(home=tmp_path / "box9")
    slot9 = WarmPoolSlot(
        canonical_slot_id(LINUX, "phone"), "phone", LINUX, aliases=("phone", A), state="cold"
    )
    sf9 = warm_pool_state_path(paths9)
    sf9.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(sf9, WarmPoolSnapshot(slots=(slot9,)).to_dict(), mode=0o600)
    older_drv = Mock(spec=["list_devices"])
    older_drv.list_devices.return_value = [
        {"name": "phone", "id": A, "state": "Running", "home": True}
    ]
    calls9 = [0]

    def _newer_stopped_list() -> list[dict[str, object]]:
        calls9[0] += 1
        if calls9[0] == 1:
            reconcile_warm_pool(paths9, drivers={LINUX: older_drv})
        return [{"name": "phone", "id": A, "state": "Stopped", "home": False}]

    newer_drv = Mock(spec=["list_devices"])
    newer_drv.list_devices.side_effect = _newer_stopped_list
    reconcile_warm_pool(paths9, drivers={LINUX: newer_drv})
    assert calls9[0] >= 2
    assert get_warm_pool_status(paths9).slots[0].state == "cold"
    assert not acquire_warm_slot(
        paths9, device_name="phone", backend=LINUX, owner="bob", auto_warm=False
    ).ok


def test_round72_abandoned_reservation_reconcile_retries_after_inner_warm_commit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R72 Outside #3: when an outer reconcile snapshots an abandoned pending_op (dead owner),
    an overlapping reconcile clears pending_op and commits warm (advancing inventory_generation),
    and the emulator exits, the outer pass queues a fresh pass and records cold rather than
    keeping warm."""
    import simbox.fabric.warm_pool as warm_pool_mod

    android = BackendKind.ANDROID
    paths = SimboxPaths(home=tmp_path / "android-box")
    abandoned = WarmPoolSlot(
        canonical_slot_id(android, "pixel"),
        "pixel",
        android,
        aliases=("pixel",),
        state="cold",
        pending_op="warming",
        pending_op_id="op-dead-owner",
        pending_op_pid=999999999,
        updated_at="2020-01-01T00:00:00+00:00",
    )
    sf = warm_pool_state_path(paths)
    sf.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(sf, WarmPoolSnapshot(slots=(abandoned,)).to_dict(), mode=0o600)

    liveness_checks: list[int | None] = []

    def _stub_owner_alive(slot: WarmPoolSlot) -> bool:
        liveness_checks.append(slot.pending_op_pid)
        return False

    monkeypatch.setattr(warm_pool_mod, "_is_pending_op_owner_alive", _stub_owner_alive)

    running_row: dict[str, object] = {
        "name": "pixel",
        "avd": "pixel",
        "serial": "emulator-5554",
        "state": "Running",
    }
    inner_drv = Mock(spec=["list_devices"])
    inner_drv.list_devices.return_value = [running_row]
    outer_calls = [0]

    def _outer_list() -> list[dict[str, object]]:
        outer_calls[0] += 1
        if outer_calls[0] == 1:
            reconcile_warm_pool(paths, drivers={android: inner_drv})
            mid = get_warm_pool_status(paths).slots[0]
            assert mid.state == "warm"
            assert mid.pending_op is None
            assert mid.inventory_generation > 0
            return [running_row]
        return []

    outer_drv = Mock(spec=["list_devices"])
    outer_drv.list_devices.side_effect = _outer_list
    reconcile_warm_pool(paths, drivers={android: outer_drv})
    assert outer_calls[0] >= 2
    assert 999999999 in liveness_checks
    slot_after = get_warm_pool_status(paths).slots[0]
    assert slot_after.state == "cold"
    assert slot_after.pending_op is None
    assert not acquire_warm_slot(
        paths, device_name="pixel", backend=android, owner="bob", auto_warm=False
    ).ok


@pytest.mark.parametrize("invalid", ["duplicate", "malformed"])
def test_explicit_uuid_cannot_restore_rejected_folder_evidence(
    tmp_path: Path, invalid: str
) -> None:
    paths = SimboxPaths(home=tmp_path / "box")
    _seed(paths)
    driver = _driver(tmp_path, "agree")
    entry = driver.list_devices.return_value[0]
    entry["id"] = A
    folder = Path(entry["path"])
    other = B if invalid == "duplicate" else "invalid"
    (folder / "sim.env").write_text(
        f"SIMULATOR_UDID={A}\nSIMULATOR_UDID={other}\n", encoding="utf-8"
    )
    assert reconcile_warm_pool(paths, drivers={LINUX: driver}).slots[0].state == "cold"
    assert not acquire_warm_slot(
        paths, device_name="phone", backend=LINUX, driver=driver, owner="bob", auto_warm=True
    ).ok
    driver.boot_device.assert_not_called()


@pytest.mark.parametrize(
    "case", ["fields", "path", "nested", "operation", "transition", "malformed", "same", "folder"]
)
def test_post_boot_conflicts_cannot_grant_or_populate_cache(tmp_path: Path, case: str) -> None:
    paths = SimboxPaths(home=tmp_path / "box")
    driver = _driver(tmp_path, "path" if case == "path" else "folder")
    entry = driver.list_devices.return_value[0]
    driver.list_devices.return_value = [{"name": "phone", "id": A, "state": "Stopped"}]
    entry["name"] = "phone"
    if case == "fields":
        entry.update(udid=A, device_uuid=B)
    if case == "nested":
        entry.update(udid=B)
    if case == "malformed":
        (Path(entry["path"]) / "sim.env").write_text("SIMULATOR_UDID=bad\n", encoding="utf-8")
    data = {"lifecycle_transition": "started", "device": entry}
    if case != "folder":
        data["udid"] = A
    if case in {"operation", "transition"}:
        data.update(
            boot_op_id="first",
            boot_transition={
                "op_id": "second" if case == "operation" else "first",
                "udid": A if case == "operation" else B,
                "did_transition": True,
            },
        )
    driver.boot_device.return_value = DriverActionResult(
        ok=True, backend=LINUX, node_id="local", action="boot-device", data=data
    )
    result = acquire_warm_slot(
        paths, device_name="phone", backend=LINUX, driver=driver, owner="alice", auto_warm=True
    )
    driver.boot_device.assert_called_once()
    slot = get_warm_pool_status(paths).slots[0]
    if case in {"same", "folder"}:
        assert result.ok and slot.lease_owner == "alice" and slot.canonical_uuid() == A
    else:
        assert not result.ok and slot.lease_owner is None and slot.state == "cold"
        assert B not in slot.all_aliases() and not slot.pending_op_id
        assert not acquire_warm_slot(
            paths, device_name="phone", backend=LINUX, driver=driver, owner="bob", auto_warm=False
        ).ok


@pytest.mark.parametrize(
    "case",
    [
        "boot",
        "transition",
        "folder",
        "inline",
        "bad-uuid",
        "boot-op",
        "hung",
        "home",
        "stopped",
        "reached",
        "agree",
        "label",
    ],
)
def test_nested_boot_must_match_the_reserved_slot(tmp_path: Path, case: str) -> None:
    paths = SimboxPaths(home=tmp_path / "box")
    driver = Mock(spec=["list_devices", "boot_device"])
    driver.list_devices.return_value = [{"name": "phone", "id": A, "state": "Stopped"}]
    target = tmp_path / "device-a64-alpha"
    target.mkdir()
    (target / "sim.env").write_text(f"SIMULATOR_UDID={B}\n", encoding="utf-8")
    data = {
        "boot": {"boot": {"device_uuid": B}},
        "transition": {"boot_transition": {"udid": B, "did_transition": True}},
        "folder": {"boot": {"device_path": str(target)}},
        "inline": {"boot_op_id": "one", "op_id": "two", "did_transition": True},
        "bad-uuid": {"boot": {"device_uuid": "malformed"}},
        "boot-op": {"boot_op_id": "one", "boot": {"op_id": "two"}},
        "hung": {"device": {"hung": True}},
        "home": {"device": {"home": False}},
        "stopped": {"boot": {"state": "Stopped", "reached_home": True}},
        "reached": {"boot": {"state": "Running", "reached_home": False}},
        "agree": {"boot": {"device_uuid": A.upper(), "state": "Running", "reached_home": True}},
        "label": {"boot_transition": {"device": B, "did_transition": True}},
    }[case]
    driver.boot_device.return_value = DriverActionResult(
        ok=True,
        node_id="local",
        backend=LINUX,
        action="boot-device",
        data={"lifecycle_transition": "started", **data},
    )
    result = acquire_warm_slot(
        paths, device_name="phone", backend=LINUX, driver=driver, owner="alice", auto_warm=True
    )
    slot = get_warm_pool_status(paths).slots[0]
    driver.boot_device.assert_called_once()
    if case in {"agree", "label"}:
        assert result.ok and slot.lease_owner == "alice"
    else:
        assert not result.ok and not slot.lease_owner and slot.state == "cold"
    assert slot.canonical_uuid() == A and B not in slot.all_aliases()
    assert not slot.pending_op_id


@pytest.mark.parametrize(
    "case", ["ready", "duplicate", "conflict", "missing", "unready", "different"]
)
def test_first_grant_checks_the_new_instance_before_binding(tmp_path: Path, case: str) -> None:
    paths = SimboxPaths(home=tmp_path / "box")
    driver = Mock(spec=["list_devices", "boot_device"])
    entry: dict[str, object] = {
        "name": "phone",
        "state": "running",
        "home": case != "unready",
        "id": A,
    }
    current = [] if case == "missing" else [entry]
    if case == "duplicate":
        current.append(dict(entry, name="other"))
    elif case == "conflict":
        entry["udid"] = B
    driver.list_devices.side_effect = [[], current]
    driver.boot_device.return_value = DriverActionResult(
        ok=True,
        backend=LINUX,
        node_id="local",
        action="boot-device",
        data={"boot": {"device_uuid": B}} if case == "different" else {},
    )
    result = acquire_warm_slot(
        paths, device_name="phone", driver=driver, backend=LINUX, owner="alice"
    )
    slot = get_warm_pool_status(paths).slots[0]
    if case == "ready":
        assert result.ok and slot.canonical_uuid() == A
    else:
        assert not result.ok and not slot.lease_owner and slot.state == "cold"
        assert B not in slot.all_aliases()


@pytest.mark.parametrize("case", ["matching", "different", "foreign", "error", "cache"])
def test_explicit_selector_survives_inventory_gaps(tmp_path: Path, case: str) -> None:
    paths = SimboxPaths(home=tmp_path / "box")
    slot = _seed(paths)
    driver = Mock(spec=["boot_device", "list_devices"])
    if case in {"error", "cache"}:
        driver.list_devices.side_effect = OSError("inventory unavailable")
    else:
        slot = replace(slot, state="cold", aliases=("phone", A, B), identity_unresolved=True)
        atomic_write_json(
            warm_pool_state_path(paths), WarmPoolSnapshot(slots=(slot,)).to_dict(), mode=0o600
        )
        driver.list_devices.return_value = []
        uid = {"matching": A, "different": B, "foreign": "cccccccc-1111-2222-3333-444444444444"}[
            case
        ]
        driver.boot_device.return_value = DriverActionResult(
            ok=True, backend=LINUX, node_id="local", action="boot-device", data={"udid": uid}
        )
    result = acquire_warm_slot(
        paths, backend=LINUX, device_name=A, driver=driver, owner="alice", auto_warm=case != "cache"
    )
    observed = get_warm_pool_status(paths).slots[0]
    if case in {"matching", "cache"}:
        assert result.ok and observed.canonical_uuid() == A
    else:
        assert not result.ok and not observed.lease_owner and A in observed.aliases
        assert observed.identity_unresolved == slot.identity_unresolved
    if case in {"error", "cache"}:
        driver.boot_device.assert_not_called()
        assert driver.list_devices.call_count == int(case == "error")


@pytest.mark.parametrize("pending", [True, False])
@pytest.mark.parametrize("outcome", ["refuse", "conflict", "grant", "interrupt"])
def test_rejected_acquisition_preserves_prior_cooldown(
    tmp_path: Path, pending: bool, outcome: str
) -> None:
    paths = SimboxPaths(home=tmp_path)
    original = replace(
        _seed(paths),
        state="cold",
        lease_generation=17,
        cooling_pending=pending,
        late_cool_eligible=not pending,
        last_released_owner="alice",
        last_released_uuid=A,
        last_released_selector="prior",
        last_released_lease_id="wpl-one",
    )
    atomic_write_json(
        warm_pool_state_path(paths), WarmPoolSnapshot(slots=(original,)).to_dict(), mode=0o600
    )
    driver = Mock(spec=["list_devices", "boot_device"])
    driver.list_devices.return_value = [dict(name="phone", id=A, state="Stopped")]

    def boot(name: str, **kwargs: object) -> DriverActionResult:
        if outcome == "interrupt":
            raise KeyboardInterrupt
        return DriverActionResult(
            ok=outcome != "refuse",
            action="boot-device",
            backend=LINUX,
            node_id="local",
            device=name,
            data={"udid": B if outcome == "conflict" else A, "lifecycle_transition": "started"},
        )

    driver.boot_device.side_effect = boot

    def attempt() -> bool:
        return acquire_warm_slot(
            paths, backend=LINUX, device_name="phone", owner="bob", auto_warm=True, driver=driver
        ).ok

    if outcome == "interrupt":
        with pytest.raises(KeyboardInterrupt):
            attempt()
    else:
        assert attempt() == (outcome == "grant")
    driver.boot_device.assert_called_once()
    saved = get_warm_pool_status(paths).slots[0]
    if outcome == "grant":
        assert saved.lease_generation == 18 and saved.lease_owner == "bob"
        assert not saved.cooling_pending and not saved.late_cool_eligible
        assert saved.last_released_lease_id is None
    else:
        assert saved.lease_generation == 17 and not saved.lease_owner
        assert saved.cooling_pending == pending and saved.late_cool_eligible != pending
        assert saved.last_released_uuid == A and saved.last_released_owner == "alice"
        assert saved.last_released_selector == "prior" and saved.last_released_lease_id == "wpl-one"


@pytest.mark.parametrize("placeholder", ["unknown", "", A, B])
def test_folder_identity_overrides_only_non_uuid_placeholders(
    tmp_path: Path, placeholder: str
) -> None:
    paths = SimboxPaths(home=tmp_path / "pool")
    _seed(paths, pending=True)
    driver = _driver(tmp_path, "folder")
    driver.list_devices.return_value[0]["device_uuid"] = placeholder
    for _ in range(2):
        slot = reconcile_warm_pool(paths, drivers={LINUX: driver}).slots[0]
        assert slot.cooling_pending
        assert slot.canonical_uuid() == A
        assert slot.state == ("cold" if placeholder == B else "warm")
    driver.boot_device.assert_not_called()


@pytest.mark.parametrize("newer", ["stopped", "missing", "conflict", "ready"])
def test_overlapping_linux_inventory_cannot_restore_stale_readiness(
    tmp_path: Path, newer: str
) -> None:
    paths = SimboxPaths(home=tmp_path / "pool")
    old = replace(_seed(paths), state="cold")
    atomic_write_json(
        warm_pool_state_path(paths), WarmPoolSnapshot(slots=(old,)).to_dict(), mode=0o600
    )
    ready = dict(name="phone", id=A, state="Running", home=True, hung=False)
    rows = {
        "stopped": [dict(ready, state="Stopped", home=False)],
        "missing": [],
        "conflict": [dict(ready, udid=B)],
        "ready": [ready],
    }[newer]
    current = Mock(spec=["list_devices"])
    current.list_devices.return_value = rows
    earlier = Mock(spec=["list_devices"])

    def listing() -> list[dict[str, object]]:
        if earlier.list_devices.call_count == 1:
            reconcile_warm_pool(paths, drivers={LINUX: current})
            return [ready]
        return rows

    earlier.list_devices.side_effect = listing
    saved = reconcile_warm_pool(paths, drivers={LINUX: earlier}).slots[0]
    result = acquire_warm_slot(
        paths, backend=LINUX, device_name="phone", owner="bob", auto_warm=False
    )
    assert result.ok == (newer == "ready")
    assert saved.state == ("warm" if newer == "ready" else "cold")
    assert earlier.list_devices.call_count == 2


@pytest.mark.parametrize("leased", [False, True])
@pytest.mark.parametrize("newer", ["stopped", "ready", "error"])
def test_linux_acquire_rechecks_the_inventory_generation(
    tmp_path: Path, leased: bool, newer: str
) -> None:
    paths = SimboxPaths(home=tmp_path / "pool")
    old = _seed(paths)
    if leased:
        old = replace(
            old,
            state="leased",
            lease_id="wpl-live",
            lease_owner="bob",
            lease_generation=9,
            lease_expires_at="2099-01-01T00:00:00Z",
        )
        atomic_write_json(
            warm_pool_state_path(paths), WarmPoolSnapshot(slots=(old,)).to_dict(), mode=0o600
        )
    ready = dict(name="phone", id=A, state="Running", home=True, hung=False)
    stopped = dict(ready, state="Stopped", home=False)
    current = Mock(spec=["list_devices"])
    current.list_devices.return_value = [ready if newer == "ready" else stopped]
    driver = Mock(spec=["list_devices", "boot_device"])

    def listing() -> list[dict[str, object]]:
        if newer == "error":
            raise OSError("inventory unavailable")
        reconcile_warm_pool(paths, drivers={LINUX: current})
        return [stopped if newer == "ready" else ready]

    driver.list_devices.side_effect = listing
    driver.boot_device.return_value = DriverActionResult(
        ok=False, backend=LINUX, node_id="local", action="boot-device"
    )
    result = acquire_warm_slot(
        paths,
        backend=LINUX,
        device_name="phone",
        owner="bob",
        driver=driver,
        reentrant=leased,
        auto_warm=True,
    )
    assert not result.ok
    driver.boot_device.assert_not_called()
    saved = get_warm_pool_status(paths).slots[0]
    assert saved.state == ("cold" if newer == "stopped" else old.state)
    assert (saved.lease_id, saved.lease_generation) == (old.lease_id, old.lease_generation)
    if newer != "error":
        assert result.transition == "stale_inventory"


@pytest.mark.parametrize("action", ["warm", "cool"])
@pytest.mark.parametrize("newer", ["running", "missing", "stopped"])
def test_ownerless_actions_check_inventory_before_dispatch(
    tmp_path: Path, action: str, newer: str
) -> None:
    paths = SimboxPaths(home=tmp_path / "pool")
    old = _seed(paths)
    ready = dict(name="phone", id=A, state="Running", home=True, hung=False)
    current = Mock(spec=["list_devices"])
    current.list_devices.return_value = {
        "running": [ready],
        "missing": [],
        "stopped": [dict(ready, state="Stopped", home=False)],
    }[newer]
    driver = Mock(spec=["list_devices", "boot_device", "freeze_device"])
    observed: list[WarmPoolSlot] = []

    def listing() -> list[dict[str, object]]:
        observed.append(reconcile_warm_pool(paths, drivers={LINUX: current}).slots[0])
        return [ready]

    driver.list_devices.side_effect = listing
    driver.freeze_device.return_value = DriverActionResult(
        ok=True, backend=LINUX, node_id="local", action="freeze-device", data={"udid": A}
    )
    if action == "warm":
        result = warm_pool_device(paths, backend=LINUX, device_name="phone", driver=driver)
        assert not result.ok and result.transition == "stale_inventory"
        driver.list_devices.assert_called_once()
    else:
        result = cool_pool_device(paths, backend=LINUX, device_name="phone", driver=driver)
        assert not result.ok and result.transition == "slot_changed"
    driver.list_devices.assert_called_once()
    driver.freeze_device.assert_not_called()
    driver.boot_device.assert_not_called()
    saved = get_warm_pool_status(paths).slots[0]
    assert saved == observed[0] and saved.inventory_generation == old.inventory_generation + 1


@pytest.mark.parametrize("outcome", ["failure", "interrupt", "grant", "resolved"])
def test_acquisition_retains_pending_candidates_until_grant_or_reconciliation(
    tmp_path: Path, outcome: str
) -> None:
    paths = SimboxPaths(home=tmp_path / "pool")
    slot = replace(
        _seed(paths),
        aliases=("phone", A, B),
        identity_unresolved=True,
        cooling_pending=True,
        state="cold",
        last_released_owner="alice",
        last_released_lease_id="wpl-old",
    )
    atomic_write_json(
        warm_pool_state_path(paths), WarmPoolSnapshot(slots=(slot,)).to_dict(), mode=0o600
    )
    driver = Mock(spec=["list_devices", "boot_device"])
    stopped = dict(name="phone", id=A, state="Stopped", home=False)
    driver.list_devices.return_value = [stopped]

    def boot(*args: object, **kwargs: object) -> DriverActionResult:
        pending = get_warm_pool_status(paths).slots[0]
        assert pending.cooling_pending and pending.identity_unresolved
        assert set(pending.aliases) == {"phone", A, B}
        if outcome == "interrupt":
            raise KeyboardInterrupt
        return DriverActionResult(
            ok=outcome == "grant",
            action="boot-device",
            backend=LINUX,
            node_id="local",
            data={"udid": A, "lifecycle_transition": "started"},
        )

    driver.boot_device.side_effect = boot

    def attempt() -> bool:
        return acquire_warm_slot(
            paths, backend=LINUX, device_name="phone", driver=driver, auto_warm=True, owner="bob"
        ).ok

    if outcome == "interrupt":
        with pytest.raises(KeyboardInterrupt):
            attempt()
    else:
        assert attempt() == (outcome == "grant")
    driver.boot_device.assert_called_once()
    saved = get_warm_pool_status(paths).slots[0]
    if outcome == "grant":
        assert (
            saved.lease_owner == "bob" and not saved.cooling_pending and saved.canonical_uuid() == A
        )
        return
    assert saved.cooling_pending and B in saved.aliases and saved.identity_unresolved
    driver.list_devices.return_value = [
        stopped,
        dict(
            name="other",
            id=B,
            state="Stopped" if outcome == "resolved" else "Running",
            home=outcome != "resolved",
        ),
    ]
    later = reconcile_warm_pool(paths, drivers={LINUX: driver}).slots[0]
    assert later.cooling_pending == (outcome != "resolved")


@pytest.mark.parametrize("ack", [False, True])
def test_cool_stop_reassignment(tmp_path: Path, ack: bool) -> None:
    effects: list[str] = []

    class StopOnly:
        backend = LINUX

        def list_devices(self) -> list[dict[str, str]]:
            return [dict(name="phone", id=A, state="Running")]

        def stop_device(
            self, name: str, *, by_uuid: bool | None = None, allow_ambiguous_cli: bool = True
        ) -> DriverActionResult:
            assert not allow_ambiguous_cli
            # The name was reassigned between the inventory read and the effect.
            actual = name if by_uuid is True else {"phone": B, A: B}[name]
            effects.append(actual)
            return DriverActionResult(
                ok=True,
                backend=LINUX,
                node_id="remote",
                action="stop-device",
                device=name,
                detail="Stopped",
                data={"device_uuid": actual} if ack else {},
            )

    result = cool_pool_device(
        SimboxPaths(home=tmp_path),
        backend=LINUX,
        device_name="phone",
        driver=StopOnly(),
        allow_stop=True,
    )
    assert effects == [A], (effects, result.detail)
    assert result.ok == ack


@pytest.mark.parametrize("dry_run", [False, True])
def test_bound_cooling_refuses_stop_without_uuid_mode(tmp_path: Path, dry_run: bool) -> None:
    paths = SimboxPaths(home=tmp_path)
    old = _seed(paths, pending=True)

    class NameOnly:
        backend = LINUX

        def list_devices(self) -> list[dict[str, str]]:
            return [dict(name="phone", id=A, state="Running")]

        def stop_device(self, name: str, *, allow_ambiguous_cli: bool) -> None:
            pytest.fail("mutable selector dispatched")

    outcome = cool_pool_device(
        paths,
        backend=LINUX,
        device_name="phone",
        driver=NameOnly(),
        allow_stop=True,
        dry_run=dry_run,
    )
    assert not outcome.ok and outcome.data["dispatched"] is False
    assert outcome.data["expected_uuid"] == A
    assert get_warm_pool_status(paths).slots == (old,)

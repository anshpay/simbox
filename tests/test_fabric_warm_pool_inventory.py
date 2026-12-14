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
        boot_data["device_path"] = str(bad_folder)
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
    after = get_warm_pool_status(paths).slots[0]
    assert after.lease_owner is None
    assert after.tracked_freeze_records_overflow is True

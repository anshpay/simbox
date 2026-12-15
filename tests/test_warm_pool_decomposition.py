"""Boundary checks for the warm scheduler's admission, dispatch and commit stages."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import Mock

import pytest

from simbox.errors import FabricError
from simbox.fabric import warm_pool as pool
from simbox.fabric.models import BackendKind
from simbox.fabric.warm_pool_models import LiveDeviceProbe
from simbox.paths import SimboxPaths

_BACKEND = BackendKind.LINUX_KVM_VM


def _request(paths: SimboxPaths, owner: str | None, ttl: int | None) -> pool._WarmRequest:
    return pool._validate_warm_request(
        paths,
        action="warm",
        backend=_BACKEND,
        device_name="studio",
        preset=None,
        lease_owner=owner,
        lease_ttl_seconds=ttl,
        dry_run=True,
        reentrant=True,
        auto_warm=True,
    )


def test_lease_defaults_and_owner_requirement_apply_even_to_dry_runs(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path)
    assert _request(paths, None, None).ttl is None
    assert _request(paths, "builder", None).ttl == pool.DEFAULT_LEASE_TTL_SECONDS
    with pytest.raises(FabricError, match="lease_ttl_seconds requires lease_owner"):
        _request(paths, None, 120)


def test_conflicting_probe_keeps_all_guards_without_persisting_aliases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    request = _request(SimboxPaths(home=tmp_path), "builder", None)
    aliases = tuple(f"vm-{i}" for i in range(40))
    probe = LiveDeviceProbe(
        live_state="cold",
        entry=None,
        persistent_aliases=aliases,
        guard_aliases=aliases,
        canonical_uuid=None,
        ambiguous_display_name=True,
        identity_conflict=True,
    )
    monkeypatch.setattr(pool, "_probe_live_device", Mock(return_value=probe))
    lookup = pool._WarmLookup(None, ("studio", "prior"), {}, {})
    inventory = pool._probe_warm_inventory(request, lookup, object())
    assert inventory.persistent == ()
    assert set(inventory.guards) == {"studio", "prior", *aliases}


@pytest.mark.parametrize("interrupt", [False, True])
def test_dispatch_observes_registered_reservation_and_cleanup(
    tmp_path: Path, interrupt: bool
) -> None:
    paths = SimboxPaths(home=tmp_path)
    operations: list[str] = []

    class Driver:
        def list_devices(self) -> list[dict[str, str]]:
            return []

        def boot_device(self, device_name: str, *, preset: str | None) -> dict[str, bool]:
            # Reading via the public API also verifies that dispatch released the pool lock.
            pending = pool.get_warm_pool_status(paths).get_slot(_BACKEND, device_name)
            assert pending is not None and pending.state == "warming"
            assert pending.pending_op_id is not None
            assert pool._is_local_op_active(pending.pending_op_id)
            operations.append(pending.pending_op_id)
            if interrupt:
                raise KeyboardInterrupt
            return {"ok": True}

    def acquire() -> pool.WarmPoolActionResult:
        return pool.acquire_warm_slot(
            paths, backend=_BACKEND, device_name="studio", owner="builder", driver=Driver()
        )

    if interrupt:
        with pytest.raises(KeyboardInterrupt):
            acquire()
        pending = pool.get_warm_pool_status(paths).get_slot(_BACKEND, "studio")
        assert pending is not None and pending.pending_op_id == operations[0]
        assert pending.lease_id is None
    else:
        result = acquire()
        assert result.ok and result.transition == "acquired"
        assert result.data["warm_transition"] == "booted"
        slot = pool.get_warm_pool_status(paths).get_slot(_BACKEND, "studio")
        assert slot is not None and slot == result.slot
        assert slot.pending_op_id is None
        assert slot.lease_owner == "builder"
        assert slot.lease_id == result.data["lease_id"]
        assert slot.lease_generation == result.data["lease_generation"] == 1
    assert len(operations) == 1
    assert not pool._is_local_op_active(operations[0])


def test_failed_reservation_write_unregisters_before_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path)
    driver = Mock(spec=["list_devices", "boot_device"])
    driver.list_devices.return_value = []
    attempted: list[str] = []

    def fail_save(paths: SimboxPaths, snapshot: pool.WarmPoolSnapshot) -> None:
        op_id = snapshot.slots[0].pending_op_id
        assert op_id is not None and pool._is_local_op_active(op_id)
        attempted.append(op_id)
        raise FabricError("reservation write failed")

    monkeypatch.setattr(pool, "_save_snapshot_locked", fail_save)
    with pytest.raises(FabricError, match="reservation write failed"):
        pool.warm_pool_device(paths, backend=_BACKEND, device_name="studio", driver=driver)
    driver.boot_device.assert_not_called()
    assert len(attempted) == 1
    assert not pool._is_local_op_active(attempted[0])

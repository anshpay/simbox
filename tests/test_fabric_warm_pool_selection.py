"""Check release selection when three simulator UUIDs share a stored alias."""

from __future__ import annotations

from pathlib import Path

import pytest

from simbox.core.fs import atomic_write_json
from simbox.fabric.models import BackendKind, DriverActionResult, HardwareProvenance
from simbox.fabric.warm_pool import (
    WarmPoolSlot,
    WarmPoolSnapshot,
    canonical_slot_id,
    get_warm_pool_status,
    release_warm_slot,
    warm_pool_state_path,
)
from simbox.paths import SimboxPaths

BACKEND = BackendKind.MAC_NATIVE
LIVE = "22222222-aaaa-4bbb-8ccc-222222222222"
FIRST = "33333333-aaaa-4bbb-8ccc-333333333333"
SECOND = "f1111111-aaaa-4bbb-8ccc-111111111111"


class RecordingDriver:
    backend = BACKEND
    provenance = HardwareProvenance.APPLE_HARDWARE
    node_id = "trial-mac"

    def __init__(self) -> None:
        self.stops: list[str] = []

    def list_devices(self) -> list[dict[str, str]]:
        # Only Bob's simulator still has the shared display name.
        return [
            {"udid": uid, "name": name, "state": "Booted"}
            for uid, name in [(LIVE, "phone"), (FIRST, "phone-old"), (SECOND, "phone-older")]
        ]

    def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
        self.stops.append(device_name)
        assert not dry_run
        return DriverActionResult(
            ok=True, backend=BACKEND, node_id=self.node_id, action="stop-device", device=device_name
        )


def pending(uid: str, owner: str) -> WarmPoolSlot:
    return WarmPoolSlot(
        slot_id=canonical_slot_id(BACKEND, uid),
        device_name=uid,
        backend=BACKEND,
        state="warm",
        aliases=(uid, "phone"),
        cooling_pending=True,
        last_released_owner=owner,
        last_released_lease_id=f"wpl-{uid}",
        last_released_uuid=uid,
    )


@pytest.mark.parametrize("reverse", [False, True], ids=["live-first", "live-last"])
@pytest.mark.parametrize(
    "case",
    [
        "unique",
        "ambiguous",
        "exact-id",
        "force-id",
        "force",
        "force-ambiguous",
        "no-cool",
        "wrong-owner",
    ],
)
def test_pending_retry_with_foreign_live_lease(tmp_path: Path, case: str, reverse: bool) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox")
    live = WarmPoolSlot(
        slot_id=canonical_slot_id(BACKEND, "phone"),
        device_name="phone",
        backend=BACKEND,
        state="leased",
        aliases=("phone", LIVE),
        lease_owner="bob",
        lease_id="wpl-bob-live",
        lease_expires_at="2099-01-01T00:00:00Z",
    )
    both_owned = case in {"ambiguous", "exact-id", "force-id", "force-ambiguous"}
    first = pending(FIRST, "alice" if both_owned else "carol")
    second = pending(SECOND, "alice")
    rows = (live, first, second)
    state = warm_pool_state_path(paths)
    state.parent.mkdir(parents=True, mode=0o700)
    snapshot = WarmPoolSnapshot(slots=rows[::-1] if reverse else rows)
    atomic_write_json(state, snapshot.to_dict(), mode=0o600)
    before = state.read_bytes()

    driver = RecordingDriver()
    force = case in {"force", "force-ambiguous"}
    result = release_warm_slot(
        paths,
        device_name="phone",
        backend=BACKEND,
        driver=driver,
        owner="dana" if case == "wrong-owner" else "alice",
        lease_id=second.last_released_lease_id if case in {"exact-id", "force-id"} else None,
        force=force or case == "force-id",
        cool_after=case != "no-cool",
        allow_stop=True,
    )

    if case in {"ambiguous", "no-cool", "wrong-owner"}:
        assert driver.stops == []
        assert state.read_bytes() == before
        assert not result.ok
        if case == "ambiguous":
            assert result.transition == "identity_unresolved"
            assert result.data["ambiguous_pending"] is True
            assert sorted(result.data["matching_slot_ids"]) == sorted(
                [first.slot_id, second.slot_id]
            )
        else:
            assert result.transition == "owner_mismatch"
        return

    target = live if force else second
    assert driver.stops == [LIVE if force else SECOND]
    assert result.ok, result.detail
    assert result.slot_id == target.slot_id
    assert result.data["released"] is force
    assert result.data["cool_result"]["slot_id"] == target.slot_id
    after = get_warm_pool_status(paths)
    assert len(after.slots) == len(rows)
    for row in rows:
        saved = after.get_slot_by_id(row.slot_id)
        if row == target:
            assert saved is not None and saved.state == "cold"
            assert not saved.cooling_pending
            assert saved.lease_id is None and saved.lease_owner is None
        else:
            assert saved == row


def test_cooling_by_live_display_name_dispatches_uuid(tmp_path: Path) -> None:
    from simbox.fabric.warm_pool import cool_pool_device

    driver = RecordingDriver()
    result = cool_pool_device(
        SimboxPaths(home=tmp_path),
        backend=BACKEND,
        device_name="phone",
        driver=driver,
        allow_stop=True,
    )
    assert result.ok, result.detail
    assert driver.stops == [LIVE]


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("force", [False, True])
@pytest.mark.parametrize("kind", ["historical", "active", "mixed"])
def test_duplicate_lease_id_never_selects_by_row_order(
    tmp_path: Path,
    reverse: bool,
    force: bool,
    kind: str,
) -> None:
    from dataclasses import replace

    def claim(uid: str, active: bool) -> WarmPoolSlot:
        row = pending(uid, "alice")
        if active:
            return replace(
                row,
                state="leased",
                lease_owner="alice",
                lease_id="dup",
                last_released_owner=None,
                last_released_lease_id=None,
                last_released_uuid=None,
                cooling_pending=False,
            )
        return replace(row, last_released_lease_id="dup")

    paths = SimboxPaths(home=tmp_path)
    rows = (claim(FIRST, kind != "historical"), claim(SECOND, kind == "active"))
    state = warm_pool_state_path(paths)
    state.parent.mkdir(parents=True, mode=0o700)
    snapshot = WarmPoolSnapshot(slots=rows[::-1] if reverse else rows)
    atomic_write_json(state, snapshot.to_dict(), mode=0o600)
    before = state.read_bytes()
    driver = RecordingDriver()
    result = release_warm_slot(
        paths,
        device_name="phone",
        backend=BACKEND,
        driver=driver,
        owner="alice",
        lease_id="dup",
        force=force,
        cool_after=True,
        allow_stop=True,
    )
    assert not driver.stops
    assert state.read_bytes() == before
    assert not result.ok and result.transition == "identity_unresolved"
    assert result.data["matching_slot_ids"] == sorted(row.slot_id for row in rows)


@pytest.mark.parametrize("force", [False, True])
def test_pending_retry_matches_last_released_selector_after_alias_removal(
    tmp_path: Path, force: bool
) -> None:
    """T12: Both normal and forced lease-ID retries match a pending slot via
    ``last_released_selector`` even after the display name was removed from ``aliases``."""
    from dataclasses import replace

    paths = SimboxPaths(home=tmp_path / "box")
    live = WarmPoolSlot(
        slot_id=canonical_slot_id(BACKEND, "phone"),
        device_name="phone",
        backend=BACKEND,
        state="leased",
        aliases=("phone", LIVE),
        lease_owner="bob",
        lease_id="wpl-live",
        lease_expires_at="2099-01-01T00:00:00Z",
    )
    first = pending(FIRST, "alice")
    second = replace(pending(SECOND, "alice"), aliases=(SECOND,), last_released_selector="phone")
    rows = (live, first, second)
    state = warm_pool_state_path(paths)
    state.parent.mkdir(parents=True, mode=0o700)
    atomic_write_json(state, WarmPoolSnapshot(slots=rows).to_dict(), mode=0o600)

    driver = RecordingDriver()
    result = release_warm_slot(
        paths,
        device_name="phone",
        backend=BACKEND,
        driver=driver,
        owner="alice",
        lease_id=second.last_released_lease_id,
        force=force,
        cool_after=True,
        allow_stop=True,
    )
    assert result.ok, result.detail
    assert result.slot_id == second.slot_id
    assert driver.stops == [SECOND]
    snap_after = get_warm_pool_status(paths)
    assert snap_after.get_slot_by_id(live.slot_id) == live
    assert snap_after.get_slot_by_id(first.slot_id) == first


@pytest.mark.parametrize("force", [True, False])
@pytest.mark.parametrize("rebound", [True, False])
def test_pending_release_stays_bound_to_original_uuid(
    tmp_path: Path, force: bool, rebound: bool
) -> None:
    from dataclasses import replace

    paths = SimboxPaths(home=tmp_path)
    target = SECOND if rebound else FIRST
    slot = replace(pending(target, "alice"), last_released_uuid=FIRST.upper())
    state = warm_pool_state_path(paths)
    state.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(state, WarmPoolSnapshot(slots=(slot,)).to_dict(), mode=0o600)
    before = state.read_bytes()
    driver = RecordingDriver()
    result = release_warm_slot(
        paths,
        backend=BACKEND,
        device_name=target,
        driver=driver,
        owner="alice",
        lease_id=slot.last_released_lease_id,
        cool_after=True,
        allow_stop=True,
        force=force,
    )
    if rebound:
        assert not result.ok and not driver.stops and state.read_bytes() == before
        cool_res = result.data.get("cool_result")
        if isinstance(cool_res, dict):
            assert cool_res["data"]["dispatched"] is False
        else:
            assert result.data.get("dispatched") is False
    else:
        assert result.ok and driver.stops == [FIRST]


@pytest.mark.parametrize("uid", [FIRST, SECOND])
def test_round67_duplicate_lease_advice_distinguishes_overlapping_vs_distinct_uuids(
    tmp_path: Path, uid: str
) -> None:
    """CR R67 F9: Recommend specifying a unique device UUID only when it distinguishes the
    claimants; otherwise direct operators to matching_slot_ids without modifying state."""
    from dataclasses import replace

    paths = SimboxPaths(home=tmp_path / "box")
    first = replace(pending(FIRST, "alice"), last_released_lease_id="dup")
    second = replace(
        first,
        slot_id=canonical_slot_id(BACKEND, "old"),
        device_name="old",
        aliases=("old", "phone", uid),
        last_released_uuid=uid,
    )
    state = warm_pool_state_path(paths)
    state.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    atomic_write_json(state, WarmPoolSnapshot(slots=(first, second)).to_dict(), mode=0o600)
    before = state.read_bytes()
    driver = RecordingDriver()

    by_name = release_warm_slot(
        paths,
        backend=BACKEND,
        driver=driver,
        device_name="phone",
        owner="alice",
        lease_id="dup",
        cool_after=True,
        allow_stop=True,
    )
    assert not by_name.ok and not driver.stops and state.read_bytes() == before
    assert by_name.data.get("matching_slot_ids") == sorted([first.slot_id, second.slot_id])
    if uid == FIRST:
        assert "Specify a unique device UUID" not in by_name.detail
        assert "matching_slot_ids" in by_name.detail
    else:
        assert "Specify a unique device UUID" in by_name.detail

    by_uid = release_warm_slot(
        paths,
        backend=BACKEND,
        driver=driver,
        device_name=FIRST,
        owner="alice",
        lease_id="dup",
        cool_after=True,
        allow_stop=True,
    )
    if uid == FIRST:
        assert not by_uid.ok and not driver.stops and state.read_bytes() == before
        assert "Specify a unique device UUID" not in by_uid.detail
        assert "matching_slot_ids" in by_uid.detail
    else:
        assert by_uid.ok and driver.stops == [FIRST]


def test_repeated_uuid_claim_cannot_be_resolved_by_specifying_that_uuid(tmp_path: Path) -> None:
    from dataclasses import replace

    paths = SimboxPaths(home=tmp_path)
    first = pending(FIRST, "alice")
    second = replace(
        first,
        slot_id=canonical_slot_id(BACKEND, "old"),
        device_name="old",
        aliases=("old", "phone", FIRST),
    )
    state = warm_pool_state_path(paths)
    state.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(state, WarmPoolSnapshot(slots=(first, second)).to_dict(), mode=0o600)
    before = state.read_bytes()
    driver = RecordingDriver()
    result = release_warm_slot(
        paths,
        device_name=FIRST,
        backend=BACKEND,
        driver=driver,
        owner="alice",
        lease_id=first.last_released_lease_id,
        cool_after=True,
        allow_stop=True,
    )
    assert not result.ok and not driver.stops and state.read_bytes() == before
    assert "matching_slot_ids" in result.detail
    assert result.data["matching_slot_ids"] == sorted([first.slot_id, second.slot_id])


@pytest.mark.parametrize("force", [True, False])
@pytest.mark.parametrize("selector", ["phone", FIRST])
def test_pending_release_missing_original_uuid_cannot_stop_current_device(
    tmp_path: Path, force: bool, selector: str
) -> None:
    from dataclasses import replace
    from unittest.mock import Mock

    paths = SimboxPaths(home=tmp_path)
    slot = replace(pending(FIRST, "alice"), last_released_uuid=None)
    state = warm_pool_state_path(paths)
    state.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(state, WarmPoolSnapshot(slots=(slot,)).to_dict(), mode=0o600)
    before = state.read_bytes()
    driver = Mock(spec=RecordingDriver)
    driver.list_devices.return_value = RecordingDriver().list_devices()
    result = release_warm_slot(
        paths,
        backend=BACKEND,
        device_name=selector,
        driver=driver,
        owner="alice",
        lease_id=slot.last_released_lease_id,
        cool_after=True,
        allow_stop=True,
        force=force,
    )
    assert not result.ok and state.read_bytes() == before
    assert "cool_result" not in result.data
    driver.list_devices.assert_not_called()
    driver.stop_device.assert_not_called()

"""Fixed-clock controls for the slot decisions applied after lock revalidation."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from simbox.fabric.models import BackendKind
from simbox.fabric.warm_pool import WarmPoolSlot, canonical_slot_id
from simbox.fabric.warm_pool_cooldown import (
    plan_cool_commit,
    plan_cool_reservation,
    resolve_cool_target,
)
from simbox.fabric.warm_pool_freeze import FreezeRecordRefs
from simbox.fabric.warm_pool_leases import plan_lease_release
from simbox.fabric.warm_pool_models import LiveDeviceProbe
from simbox.fabric.warm_pool_reconciliation import reconcile_slot

NOW = datetime(2026, 12, 15, tzinfo=UTC)
BEFORE = NOW - timedelta(seconds=1)
UID = "aaaaaaaa-1111-2222-3333-444444444444"
RUNNING = LiveDeviceProbe("running", None, ("phone",), (), None, False)


def _slot(backend: BackendKind) -> WarmPoolSlot:
    return WarmPoolSlot(
        canonical_slot_id(backend, "phone"),
        "phone",
        backend,
        state="warm",
        aliases=("phone",),
        updated_at=BEFORE.isoformat(),
        revision=8,
        lease_generation=5,
        inventory_generation=3,
    )


@pytest.mark.parametrize("delta", [-1, 0, 1])
def test_cold_observation_at_expiry(delta: int) -> None:
    expiry = NOW + timedelta(seconds=delta)
    slot = replace(
        _slot(BackendKind.LINUX_X86SIM),
        lease_owner="bob",
        lease_id="l1",
        lease_expires_at=expiry.isoformat(),
        state="leased",
    )
    probe = replace(RUNNING, live_state="cold")
    result, warnings = reconcile_slot(slot, probe, now=NOW)
    assert (result, warnings) == reconcile_slot(slot, probe, now=NOW)
    assert not warnings
    assert result.state == "cold"
    assert result.updated_at == NOW.isoformat()
    assert result.revision == 9
    assert result.lease_generation == (6 if delta <= 0 else 5)
    assert result.lease_owner == (None if delta <= 0 else "bob")
    assert result.inventory_generation == 4


@pytest.mark.parametrize(
    ("error", "ambiguous", "generation", "revision"),
    [
        (None, False, 4, 8),
        ("offline", False, 3, 8),
        (None, True, 4, 9),
    ],
)
def test_android_serial_refresh_is_distinct_from_semantic_revision(
    error: str | None,
    ambiguous: bool,
    generation: int,
    revision: int,
) -> None:
    slot = _slot(BackendKind.ANDROID)
    if ambiguous:
        slot = replace(slot, identity_unresolved=True, state="cold")
    probe = replace(RUNNING, probe_error=error, ambiguous_display_name=ambiguous)
    observed, _ = reconcile_slot(slot, probe, now=NOW)
    assert (observed.inventory_generation, observed.revision) == (generation, revision)
    assert observed.updated_at == (NOW if ambiguous else BEFORE).isoformat()


@pytest.mark.parametrize("completed", [False, True])
def test_release_and_cool_keep_evidence_and_separate_generations(completed: bool) -> None:
    refs = FreezeRecordRefs("old", "old.json", ("old.json",), (("old.json", UID),))
    slot = replace(
        _slot(BackendKind.LINUX_X86SIM),
        state="leased",
        lease_owner="bob",
        lease_id="l1",
        aliases=("phone", UID),
    )
    released = plan_lease_release(
        slot, selector="phone", cool_after=True, allow_stop=False, observed_at=NOW.isoformat()
    )
    assert released.cooling_pending
    assert released.lease_id is None and released.last_released_lease_id == "l1"
    target = resolve_cool_target(slot.backend, released, RUNNING, None)
    assert target.expected_x86sim_uuid == UID
    reserved = plan_cool_reservation(
        released,
        target,
        RUNNING,
        backend=slot.backend,
        slot_id=slot.slot_id,
        device_name=slot.device_name,
        persistent_aliases=slot.aliases,
        op_id="op1",
        pid=12,
        host="worker",
        now_iso=NOW.isoformat(),
    )
    assert reserved.cooling_pending and reserved.pending_op == "cooling"
    assert reserved.last_released_lease_id == "l1"
    cooled = plan_cool_commit(
        reserved,
        state="frozen" if completed else "cold",
        completed=completed,
        refs=refs,
        observed_at=NOW.isoformat(),
        error=None if completed else "uncertain",
    )
    assert cooled.freeze_refs() == refs
    assert cooled.cooling_pending is not completed
    assert cooled.pending_op is None and cooled.pending_op_id is None
    assert cooled.last_released_owner == "bob"
    assert (cooled.revision, cooled.lease_generation, cooled.inventory_generation) == (11, 6, 3)


@pytest.mark.parametrize("delta", [-1, 0, 1])
@pytest.mark.parametrize("blocked", ["cold", "frozen", None])
def test_lease_commit_respects_expiry_and_blocked_readiness(
    delta: int, blocked: str | None
) -> None:
    from simbox.fabric.warm_pool_leases import LeaseCommit, renewable_lease_id

    slot = replace(
        _slot(BackendKind.LINUX_X86SIM),
        lease_owner="alice",
        lease_id="original",
        lease_expires_at=(NOW + timedelta(seconds=delta)).isoformat(),
        state="warming",
    )
    retained = LeaseCommit.retain(slot, at=NOW, observed="warm", blocked=blocked)
    active = delta > 0
    assert retained.state == (blocked or ("leased" if active else "warm"))
    assert retained.owner == ("alice" if active else None)
    assert retained.lease_id == ("original" if active else None)
    assert retained.expires_at == (slot.lease_expires_at if active else None)
    assert retained.generation == slot.lease_generation
    assert (
        renewable_lease_id(slot, reserved_id="original", owner="alice", now=NOW)
        == retained.lease_id
    )
    assert renewable_lease_id(slot, reserved_id="original", owner="bob", now=NOW) is None
    assert renewable_lease_id(slot, reserved_id="other", owner="alice", now=NOW) is None


@pytest.mark.parametrize(
    ("old_overflow", "new_overflow"), [(True, False), (False, True), (False, False)]
)
def test_narrowed_cool_target_preserves_pending_candidates(
    old_overflow: bool, new_overflow: bool
) -> None:
    other = "bbbbbbbb-1111-2222-3333-444444444444"
    prior = replace(
        _slot(BackendKind.LINUX_X86SIM),
        aliases=("phone", UID, other),
        late_cool_eligible=True,
        last_released_lease_id="old",
        last_released_owner="owner",
        last_released_uuid=other,
        tracked_freeze_record_owners=(("other.json", other),),
        tracked_freeze_record_basenames=("other.json",),
        tracked_freeze_records_overflow=old_overflow,
    )
    probe = replace(
        RUNNING, inventory_confirmed_uuid=UID, tracked_freeze_records_overflow=new_overflow
    )
    target = resolve_cool_target(prior.backend, prior, probe, None)
    assert target.stored_uuids == frozenset({UID, other}) and target.expected_x86sim_uuid == UID
    reserved = plan_cool_reservation(
        prior,
        target,
        probe,
        backend=prior.backend,
        slot_id=prior.slot_id,
        device_name=prior.device_name,
        persistent_aliases=("phone", UID),
        op_id="op2",
        pid=12,
        host="worker",
        now_iso=NOW.isoformat(),
    )
    assert reserved == replace(
        prior,
        state="cooling",
        pending_op="cooling",
        pending_op_id="op2",
        pending_op_host="worker",
        pending_op_pid=12,
        revision=9,
        identity_unresolved=True,
        updated_at=NOW.isoformat(),
        tracked_freeze_records_overflow=old_overflow or new_overflow,
    )

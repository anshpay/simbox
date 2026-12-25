"""Compute the next slot from a fixed observation without filesystem or driver effects."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from simbox.fabric.models import BackendKind
from simbox.fabric.protocol import sanitize_single_line, sanitize_warning
from simbox.fabric.warm_pool_freeze import (
    FreezeRecordRefs,
    filter_tracked_owners,
    merge_tracked_freeze_basenames,
)
from simbox.fabric.warm_pool_identity import (
    ALIAS_CAPABLE_BACKENDS,
    MAX_ALIASES_PER_SLOT,
    UUID_SIMULATOR_BACKENDS,
    merge_aliases,
    probe_uniquely_confirms_android_running,
    slot_aliases_have_multiple_uuids,
    slot_aliases_uniquely_identify_uuid,
    uuids_in,
)
from simbox.fabric.warm_pool_models import LiveDeviceProbe, WarmPoolSlot
from simbox.fabric.warm_pool_transitions import COOLED_STATES, INTERRUPTED_COOLING_ERROR_PREFIX


def next_reconciled_freeze_refs(
    slot: WarmPoolSlot,
    probe: LiveDeviceProbe,
    *,
    remaining_uuids: frozenset[str] = frozenset(),
) -> FreezeRecordRefs:
    """Compute persisted freeze-record references after reconciliation."""
    if slot.backend is not BackendKind.LINUX_X86SIM:
        return FreezeRecordRefs()
    prior = FreezeRecordRefs()
    if probe.unverified_freeze_record or probe.ambiguous_display_name:
        prior = slot.freeze_refs()
    name, basename = probe.verified_freeze_record_name, probe.verified_freeze_record_basename
    if name is None and basename is None:
        name = prior.name
    if basename is None:
        basename = prior.basename
    tracked, cut = probe.tracked_freeze_record_basenames, False
    owners = probe.tracked_freeze_record_owners
    if not tracked:
        owners = prior.tracked_owners
        tracked, cut = merge_tracked_freeze_basenames(
            prior.tracked_basenames,
            (f"{prior.name}.json" if prior.name is not None else None, prior.basename),
        )
    return FreezeRecordRefs(
        name,
        basename,
        tracked,
        filter_tracked_owners(owners, tracked),
        probe.tracked_freeze_records_overflow or cut,
    ).scoped(remaining_uuids)


def slot_lifecycle_fingerprint(
    slot: WarmPoolSlot,
) -> tuple[tuple[object, ...], tuple[str | None, str | None]]:
    return (
        (
            slot.lease_generation,
            slot.lease_id,
            slot.lease_owner,
            slot.lease_expires_at,
            slot.cooling_pending,
            slot.late_cool_eligible,
            slot.last_released_lease_id,
            slot.freeze_record_name,
        ),
        (slot.pending_op, slot.pending_op_id),
    )


def should_retry_or_skip_reconcile_slot(
    slot: WarmPoolSlot,
    *,
    expected: tuple[tuple[int, str, str | None], int, tuple[Any, ...]],
    x86sim_freeze_changed: bool,
    owner_alive: bool,
) -> str:
    """Decide whether reconcile should apply, defer for fresh retry, or skip a slot."""
    if owner_alive:
        return "skip"
    semantic, inventory_generation, (settled, pending) = expected
    newer_inventory = slot.inventory_generation != inventory_generation
    if (slot.revision, slot.updated_at, slot.pending_op_id) == semantic:
        freeze_changed = slot.backend is BackendKind.LINUX_X86SIM and x86sim_freeze_changed
        return "retry" if newer_inventory or freeze_changed else "apply"
    now_settled, now_pending = slot_lifecycle_fingerprint(slot)
    finished = pending[0] is not None and now_pending == (None, None)
    if newer_inventory and now_settled == settled and (now_pending == pending or finished):
        return "retry"
    return "skip"


def _reconcile_conflict(
    slot: WarmPoolSlot, probe: LiveDeviceProbe, now: datetime
) -> tuple[WarmPoolSlot, tuple[str, ...]]:
    """Invalidate cached readiness, keeping every lease, pending operation and recovery record."""
    warning = sanitize_warning(f"Cannot reconcile {slot.slot_id!r}: {probe.probe_error}")
    if slot.state in {"warm", "leased"}:
        slot = replace(
            slot,
            state="cold",
            revision=slot.revision + 1,
            updated_at=now.astimezone(UTC).isoformat(),
        )
    if slot.backend in {BackendKind.ANDROID, BackendKind.LINUX_X86SIM}:
        # An older overlapping probe must not overwrite this conflict.
        slot = replace(slot, inventory_generation=slot.inventory_generation + 1)
    return slot, (warning,)


def reconcile_slot(
    slot: WarmPoolSlot, probe: LiveDeviceProbe, *, now: datetime
) -> tuple[WarmPoolSlot, tuple[str, ...]]:
    """Apply the observation at the scheduler clock, keeping readiness separate from ownership."""
    if probe.identity_conflict:
        return _reconcile_conflict(slot, probe, now)
    warnings: tuple[str, ...] = ()
    android = slot.backend is BackendKind.ANDROID
    x86sim = slot.backend is BackendKind.LINUX_X86SIM
    live = probe.live_state
    leased = slot.is_actively_leased(now=now)
    stored_uuids = set() if android else uuids_in(slot.all_aliases())
    # A display name can move to another device, so without a UUID it never proves anything here.
    unanchored = slot.backend in UUID_SIMULATOR_BACKENDS and not stored_uuids
    cool_interrupted = (slot.last_error or "").startswith(INTERRUPTED_COOLING_ERROR_PREFIX)
    cool_unfinished = slot.cooling_pending or slot.pending_op == "cooling" or cool_interrupted
    all_cooled = probe.all_candidates_cooled and not leased
    ambiguous_unleased = probe.ambiguous_display_name and not leased
    android_twins = android and probe.ambiguous_display_name
    unanchored_cooling = unanchored and cool_unfinished and not leased

    if leased and unanchored:
        state = "cold" if slot.state in {"warming", "cooling"} else slot.state
        warnings = (
            sanitize_warning(
                f"Active legacy lease {slot.slot_id!r} has no canonical UUID; "
                "preserving existing readiness and aliases without verifying via "
                "mutable display name."
            ),
        )
    elif android_twins or unanchored_cooling or live == "unready":
        # Android twins lose readiness even while their lease fields are preserved.
        state = "cold"
    elif live == "running":
        state = "leased" if leased else "cold" if ambiguous_unleased else "warm"
    elif live in COOLED_STATES:
        unproven_freeze = (
            x86sim
            and live == "frozen"
            and probe.unverified_freeze_record
            and probe.verified_freeze_record_basename is None
        )
        state = "cold" if unproven_freeze else live
    elif (
        slot.state in {"warming", "cooling"} or ambiguous_unleased or probe.unverified_freeze_record
    ):
        state = "cold"
    else:
        state = slot.state

    error = slot.last_error
    if slot.pending_op == "warming":
        error = None
        if state not in {"warm", "leased"}:
            error = sanitize_single_line(
                f"Reconciled interrupted warming operation: live state is {state!r}."
            )
    elif slot.pending_op == "cooling":
        # Only stable identities prove that every candidate has cooled.
        if probe.all_candidates_cooled:
            error = None
        else:
            seen = live
            if probe.ambiguous_display_name:
                seen = f"ambiguous {live}"
            elif live in COOLED_STATES:
                seen = (
                    "unverified (missing stable UUID)"
                    if unanchored
                    else "incomplete (stored candidate still active)"
                )
            error = sanitize_single_line(
                f"{INTERRUPTED_COOLING_ERROR_PREFIX} live state is {seen!r}."
            )
    elif all_cooled if cool_unfinished else state not in {"cold", slot.state}:
        error = None

    late_cool_armed = slot.late_cool_eligible and (x86sim or slot.last_released_uuid is not None)
    partly_cooled = (
        (cool_unfinished or late_cool_armed)
        and not probe.all_candidates_cooled
        and slot.backend in ALIAS_CAPABLE_BACKENDS
        and len(stored_uuids) > 1
    )
    unresolved = android_twins or unanchored_cooling or partly_cooled or ambiguous_unleased
    if (
        unresolved
        or probe.ambiguous_display_name
        or (leased and unanchored)
        or (leased and not android and (len(stored_uuids) > 1 or slot.identity_unresolved))
        or (x86sim and probe.unverified_freeze_record and not leased)
        or (
            probe.canonical_uuid is None
            and not android
            and len(slot.all_aliases()) > MAX_ALIASES_PER_SLOT
        )
    ):
        aliases = slot.aliases
        unresolved = unresolved or slot.identity_unresolved
    else:
        aliases = merge_aliases(
            probe.persistent_aliases,
            backend=slot.backend,
            preserve_primary=slot.device_name,
            preferred_uuid=probe.canonical_uuid,
            prune_other_uuids=slot.identity_unresolved
            and probe.inventory_confirmed_uuid is not None,
        )
        names = (slot.device_name, *aliases)
        if not leased and slot_aliases_have_multiple_uuids(slot.backend, names):
            unresolved = True
        else:
            unresolved = slot.identity_unresolved and not (
                slot_aliases_uniquely_identify_uuid(
                    slot.backend, names, probe.inventory_confirmed_uuid
                )
                or probe_uniquely_confirms_android_running(
                    slot.backend,
                    probe_error=probe.probe_error,
                    live_state=live,
                    live_ephemeral_aliases=probe.live_ephemeral_aliases,
                )
            )

    updated = replace(
        slot,
        state=state,
        pending_op=None,
        pending_op_id=None,
        pending_op_pid=None,
        pending_op_host=None,
        aliases=aliases,
        identity_unresolved=unresolved,
        cooling_pending=slot.cooling_pending and not all_cooled,
        late_cool_eligible=slot.late_cool_eligible and not all_cooled,
        last_error=error,
        **next_reconciled_freeze_refs(
            slot, probe, remaining_uuids=frozenset(uuids_in((slot.device_name, *aliases)))
        ).slot_fields(),
    )
    if state == "cold" and not slot.has_active_lease(now=now):
        lease = (slot.lease_owner, slot.lease_id, slot.lease_expires_at)
        updated = replace(
            updated,
            lease_owner=None,
            lease_id=None,
            lease_expires_at=None,
            lease_generation=slot.lease_generation + (lease != (None, None, None)),
        )
    if updated != slot or android_twins:
        updated = replace(
            updated, revision=slot.revision + 1, updated_at=now.astimezone(UTC).isoformat()
        )
    if (android or x86sim) and probe.probe_error is None:
        # Live serials are not stored, so even an unchanged row must invalidate an acquire that
        # is still holding older ones.
        updated = replace(updated, inventory_generation=slot.inventory_generation + 1)
    return updated, warnings

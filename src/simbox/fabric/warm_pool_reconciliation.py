"""Compute the next slot from a fixed observation without filesystem or driver effects."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from simbox.fabric.models import (
    BackendKind,
    is_uuid_identifier,
)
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
    extract_uuid,
    merge_aliases,
    probe_uniquely_confirms_android_running,
    slot_aliases_have_multiple_uuids,
    slot_aliases_uniquely_identify_uuid,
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
    keep_prior = probe.unverified_freeze_record or probe.ambiguous_display_name
    raw_name = (
        probe.verified_freeze_record_name
        if probe.verified_freeze_record_name is not None
        else (
            None
            if probe.verified_freeze_record_basename is not None
            else (slot.freeze_record_name if keep_prior else None)
        )
    )
    raw_basename = (
        probe.verified_freeze_record_basename
        if probe.verified_freeze_record_basename is not None
        else (slot.freeze_record_basename if keep_prior else None)
    )
    overflow = False
    if probe.tracked_freeze_record_basenames:
        raw_tracked = probe.tracked_freeze_record_basenames
        raw_owners_map = dict(probe.tracked_freeze_record_owners)
    elif keep_prior:
        raw_tracked, overflow = merge_tracked_freeze_basenames(
            slot.tracked_freeze_record_basenames,
            (
                f"{slot.freeze_record_name}.json" if slot.freeze_record_name is not None else None,
                slot.freeze_record_basename,
            ),
        )
        raw_owners_map = dict(slot.tracked_freeze_record_owners)
    else:
        raw_tracked = ()
        raw_owners_map = {}

    if remaining_uuids:
        next_tracked = tuple(
            b
            for b in raw_tracked
            if (owner := raw_owners_map.get(b)) is None or owner in remaining_uuids
        )
        next_owners = filter_tracked_owners(
            raw_owners_map.items(),
            next_tracked,
            allowed_uuids=remaining_uuids,
        )
        next_name = (
            raw_name
            if (
                raw_name is not None
                and raw_owners_map.get(f"{raw_name}.json") in (None, *remaining_uuids)
            )
            else None
        )
        next_basename = (
            raw_basename
            if (
                raw_basename is not None
                and raw_owners_map.get(raw_basename) in (None, *remaining_uuids)
            )
            else None
        )
    else:
        next_tracked = raw_tracked
        next_owners = filter_tracked_owners(raw_owners_map.items(), next_tracked)
        next_name = raw_name
        next_basename = raw_basename
    return FreezeRecordRefs(
        next_name,
        next_basename,
        next_tracked,
        next_owners,
        probe.tracked_freeze_records_overflow or overflow,
    )


def slot_lifecycle_fingerprint(
    slot: WarmPoolSlot,
) -> tuple[
    tuple[
        int,
        str | None,
        str | None,
        str | None,
        bool,
        bool,
        str | None,
        str | None,
    ],
    tuple[str | None, str | None],
]:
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
    expected_semantic, expected_gen, expected_lifecycle = expected
    current_semantic = (slot.revision, slot.updated_at, slot.pending_op_id)
    if current_semantic != expected_semantic:
        if slot.inventory_generation != expected_gen:
            expected_non_pending, expected_pending = expected_lifecycle
            current_non_pending, current_pending = slot_lifecycle_fingerprint(slot)
            if current_non_pending == expected_non_pending and (
                current_pending == expected_pending
                or (expected_pending[0] is not None and current_pending == (None, None))
            ):
                return "retry"
        return "skip"
    if slot.inventory_generation != expected_gen or (
        slot.backend is BackendKind.LINUX_X86SIM and x86sim_freeze_changed
    ):
        return "retry"
    return "apply"


def reconcile_slot(
    slot: WarmPoolSlot, probe: LiveDeviceProbe, *, now: datetime
) -> tuple[WarmPoolSlot, tuple[str, ...]]:
    """Apply the observation at the scheduler clock, keeping readiness separate from ownership."""
    accumulated_warnings: list[str] = []
    if probe.identity_conflict:
        accumulated_warnings.append(
            sanitize_warning(f"Cannot reconcile {slot.slot_id!r}: {probe.probe_error}")
        )
        # Invalidate cached readiness without retiring any lease generation,
        # holder, pending operation, or tracked recovery evidence; advance
        # inventory_generation so older overlapping probes cannot overwrite
        # this conflict observation.
        bump_conflict_gen = slot.backend in {
            BackendKind.ANDROID,
            BackendKind.LINUX_X86SIM,
        }
        next_conflict_gen = (
            slot.inventory_generation + 1 if bump_conflict_gen else slot.inventory_generation
        )
        if slot.state in {"warm", "leased"}:
            slot = replace(
                slot,
                state="cold",
                revision=slot.revision + 1,
                inventory_generation=next_conflict_gen,
                updated_at=now.astimezone(UTC).isoformat(),
            )
        elif bump_conflict_gen:
            slot = replace(slot, inventory_generation=next_conflict_gen)
        return slot, tuple(accumulated_warnings)
    live_state = probe.live_state

    has_active = slot.has_active_lease(now=now)
    preserve_lease = has_active or (slot.state == "leased" and not slot.is_lease_expired(now=now))
    slot_stored_uuids = (
        {extract_uuid(a) for a in slot.all_aliases() if is_uuid_identifier(a)}
        if slot.backend is not BackendKind.ANDROID
        else set()
    )
    active_ambiguous_lease = (
        slot.backend is not BackendKind.ANDROID
        and preserve_lease
        and (len(slot_stored_uuids) > 1 or slot.identity_unresolved)
    )
    # CodeRabbit R15 #8 addendum, R16 #10, R17 #4, R18 #6, R19 #6 & R23 #3:
    # - For an active legacy UUID-less simulator lease, preserve readiness & aliases.
    # - For a UUID-less simulator row with a pending/interrupted cooldown, preserve
    #   stored aliases, cooling_pending, and interrupted-cooling error instead of
    #   trusting a mutable display name; multi-UUID rows evaluate EVERY stored UUID
    #   via evaluate_all_stored_uuids=True so completion clears once all stop!
    has_interrupted_cool_error = bool(
        slot.last_error is not None and slot.last_error.startswith(INTERRUPTED_COOLING_ERROR_PREFIX)
    )
    has_pending_or_interrupted_cool = (
        slot.cooling_pending or slot.pending_op == "cooling" or has_interrupted_cool_error
    )
    android_confirmed_ambiguous = (
        slot.backend is BackendKind.ANDROID and probe.ambiguous_display_name
    )
    active_unanchored_sim_lease = (
        preserve_lease and slot.backend in UUID_SIMULATOR_BACKENDS and not slot_stored_uuids
    )
    unanchored_sim_cool_pending = (
        not preserve_lease
        and has_pending_or_interrupted_cool
        and slot.backend in UUID_SIMULATOR_BACKENDS
        and not slot_stored_uuids
    )
    if active_unanchored_sim_lease:
        target_state = "cold" if slot.state in {"warming", "cooling"} else slot.state
        accumulated_warnings.append(
            sanitize_warning(
                f"Active legacy lease {slot.slot_id!r} has no canonical UUID; "
                "preserving existing readiness and aliases without verifying via "
                "mutable display name."
            )
        )
    elif android_confirmed_ambiguous:
        # CodeRabbit R20 #4: Confirmed Android ambiguity (e.g. built-in single-row
        # duplicate entry with ambiguous=True) MUST mark state='cold' and
        # identity_unresolved=True even while preserving active lease fields!
        target_state = "cold"
    elif unanchored_sim_cool_pending or live_state == "unready":
        target_state = "cold"
    elif live_state == "running":
        if preserve_lease:
            target_state = "leased"
        elif probe.ambiguous_display_name:
            # CodeRabbit R13 #3: Never cache an ambiguous simulator display name as
            # 'warm' from an aggregate running state across multiple simulators!
            target_state = "cold"
        else:
            target_state = "warm"
    elif live_state in {"frozen", "standby", "cold"}:
        if (
            live_state == "frozen"
            and slot.backend is BackendKind.LINUX_X86SIM
            and probe.unverified_freeze_record
            and probe.verified_freeze_record_basename is None
        ):
            target_state = "cold"
        else:
            target_state = live_state
    else:
        target_state = (
            "cold"
            if (
                slot.state in {"warming", "cooling"}
                or (probe.ambiguous_display_name and not preserve_lease)
                or probe.unverified_freeze_record
            )
            else slot.state
        )

    next_error = slot.last_error
    next_owner = slot.lease_owner
    next_lease_id = slot.lease_id
    next_expires = slot.lease_expires_at
    next_lease_gen = slot.lease_generation
    if target_state == "cold" and not has_active:
        if next_owner is not None or next_lease_id is not None or next_expires is not None:
            next_lease_gen += 1
        next_owner = None
        next_lease_id = None
        next_expires = None

    if slot.pending_op == "warming":
        if target_state in {"warm", "leased"}:
            next_error = None
        else:
            next_error = sanitize_single_line(
                f"Reconciled interrupted warming operation: live state is {target_state!r}."
            )
    elif slot.pending_op == "cooling":
        # CodeRabbit R14 #12, R15 #12, R16 #6 & R17 #4: Clear interrupted-cooling
        # error ONLY when live inventory confirmed with stable identity that EVERY
        # matched candidate is cooled (never when any candidate is running/unknown,
        # or on a UUID-less simulator row matched only by a mutable display name!).
        if probe.all_candidates_cooled:
            next_error = None
        else:
            if probe.ambiguous_display_name:
                observed_desc = f"ambiguous {live_state}"
            elif live_state in COOLED_STATES:
                observed_desc = (
                    "unverified (missing stable UUID)"
                    if (slot.backend in UUID_SIMULATOR_BACKENDS and not slot_stored_uuids)
                    else "incomplete (stored candidate still active)"
                )
            else:
                observed_desc = live_state
            next_error = sanitize_single_line(
                f"{INTERRUPTED_COOLING_ERROR_PREFIX} live state is {observed_desc!r}."
            )
    elif (
        probe.all_candidates_cooled
        and not preserve_lease
        and (slot.cooling_pending or has_interrupted_cool_error)
    ):
        # CodeRabbit R17 #10: Clear interrupted-cooling / pending-cooldown error once
        # a later reconciliation probe confirms with stable identity that cooling
        # completed, even when pending_op was already cleared and target_state=='cold'!
        next_error = None
    elif (
        target_state in {"warm", "frozen", "standby", "leased"}
        and slot.state != target_state
        and not (slot.cooling_pending or has_interrupted_cool_error)
    ):
        next_error = None

    # CodeRabbit R7 #5, R8 #7, R15 #8, R16 #10, R17 #4, R21 #2 & R22 #5: Preserve
    # stored aliases whenever:
    # 1. Live inventory matches multiple candidate devices (ambiguous_display_name),
    # 2. This is an ACTIVE ambiguous lease with >1 stored UUID,
    # 3. This is an ACTIVE legacy UUID-less simulator lease,
    # 4. This is an unanchored/partial-probe simulator row with pending/interrupted
    #    cooling,
    # 5. This is a multi-UUID simulator row with pending OR direct interrupted cooling
    #    whose candidates are not all confirmed cooled,
    # 6. An overflow row has no resolved canonical UUID.
    has_armable_late_cool = slot.late_cool_eligible and (
        slot.backend is BackendKind.LINUX_X86SIM or slot.last_released_uuid is not None
    )
    pending_multi_uuid_incomplete = (
        (has_pending_or_interrupted_cool or has_armable_late_cool)
        and not probe.all_candidates_cooled
        and slot.backend in ALIAS_CAPABLE_BACKENDS
        and len(slot_stored_uuids) > 1
    )
    preserve_unverified_freeze_aliases = (
        probe.unverified_freeze_record
        and not preserve_lease
        and slot.backend is BackendKind.LINUX_X86SIM
    )
    if (
        probe.ambiguous_display_name
        or active_ambiguous_lease
        or active_unanchored_sim_lease
        or unanchored_sim_cool_pending
        or pending_multi_uuid_incomplete
        or preserve_unverified_freeze_aliases
        or (
            probe.canonical_uuid is None
            and slot.backend is not BackendKind.ANDROID
            and len(slot.all_aliases()) > MAX_ALIASES_PER_SLOT
        )
    ):
        merged_aliases = slot.aliases
        # CodeRabbit R13 #3, R17 #4, R19 #6, R20 #4 & R21 #2: Mark confirmed Android
        # ambiguity (regardless of preserve_lease!), unleased ambiguous/pending
        # multi-UUID, or unanchored cooling-pending simulator rows unresolved.
        next_identity_unresolved = (
            True
            if (
                android_confirmed_ambiguous
                or unanchored_sim_cool_pending
                or pending_multi_uuid_incomplete
                or (probe.ambiguous_display_name and not preserve_lease)
            )
            else slot.identity_unresolved
        )
    else:
        merged_aliases = merge_aliases(
            probe.persistent_aliases,
            backend=slot.backend,
            preserve_primary=slot.device_name,
            preferred_uuid=probe.canonical_uuid,
            prune_other_uuids=(
                slot.identity_unresolved and probe.inventory_confirmed_uuid is not None
            ),
        )
        next_identity_unresolved = (
            True
            if (
                not preserve_lease
                and slot_aliases_have_multiple_uuids(
                    slot.backend, (slot.device_name, *merged_aliases)
                )
            )
            else (
                False
                if (
                    slot_aliases_uniquely_identify_uuid(
                        slot.backend,
                        (slot.device_name, *merged_aliases),
                        probe.inventory_confirmed_uuid,
                        ambiguous_display_name=probe.ambiguous_display_name,
                    )
                    or probe_uniquely_confirms_android_running(
                        slot.backend,
                        probe_error=probe.probe_error,
                        ambiguous_display_name=probe.ambiguous_display_name,
                        live_state=probe.live_state,
                        live_ephemeral_aliases=probe.live_ephemeral_aliases,
                    )
                )
                else slot.identity_unresolved
            )
        )
    next_cooling_pending = (
        False if (probe.all_candidates_cooled and not preserve_lease) else slot.cooling_pending
    )
    next_late_cool_eligible = (
        False if (probe.all_candidates_cooled and not preserve_lease) else slot.late_cool_eligible
    )
    # CodeRabbit R23 #1 & R24 #1:
    # - Always bump revision & persist when reconciliation observes duplicate Android
    #   instances (even on an already-cold/unresolved row!).
    # - For ANY reconciled Android slot where live inventory succeeded (probe_error is
    #   None), ALWAYS advance inventory_generation and persist the snapshot even when
    #   no semantic field changed, because ephemeral live serial(s) are not persisted
    #   on the row and a concurrent unlocked acquire may hold a superseded serial!
    remaining_slot_uuids = (
        frozenset(
            u for a in (slot.device_name, *merged_aliases) if (u := extract_uuid(a)) is not None
        )
        if slot.backend is BackendKind.LINUX_X86SIM
        else frozenset()
    )
    refs = next_reconciled_freeze_refs(slot, probe, remaining_uuids=remaining_slot_uuids)
    slot_mutated = (
        slot.pending_op is not None
        or slot.state != target_state
        or slot.last_error != next_error
        or slot.lease_owner != next_owner
        or slot.lease_id != next_lease_id
        or slot.lease_expires_at != next_expires
        or slot.aliases != merged_aliases
        or slot.identity_unresolved != next_identity_unresolved
        or slot.cooling_pending != next_cooling_pending
        or slot.late_cool_eligible != next_late_cool_eligible
        or slot.freeze_record_name != refs.name
        or slot.freeze_record_basename != refs.basename
        or slot.tracked_freeze_record_basenames != refs.tracked_basenames
        or slot.tracked_freeze_record_owners != refs.tracked_owners
        or slot.tracked_freeze_records_overflow != refs.overflow
        or android_confirmed_ambiguous
    )
    inventory_observed = (
        slot.backend in {BackendKind.ANDROID, BackendKind.LINUX_X86SIM}
        and probe.probe_error is None
    )
    next_inventory_generation = (
        slot.inventory_generation + 1 if inventory_observed else slot.inventory_generation
    )
    updated_slot = WarmPoolSlot(
        slot_id=slot.slot_id,
        device_name=slot.device_name,
        backend=slot.backend,
        preset=slot.preset,
        state=target_state,
        lease_owner=next_owner,
        lease_id=next_lease_id,
        lease_expires_at=next_expires,
        pending_op=None,
        pending_op_id=None,
        pending_op_pid=None,
        pending_op_host=None,
        revision=(slot.revision + 1) if slot_mutated else slot.revision,
        lease_generation=next_lease_gen,
        inventory_generation=next_inventory_generation,
        aliases=merged_aliases,
        identity_unresolved=next_identity_unresolved,
        cooling_pending=next_cooling_pending,
        late_cool_eligible=next_late_cool_eligible,
        last_released_lease_id=slot.last_released_lease_id,
        last_released_owner=slot.last_released_owner,
        last_released_uuid=slot.last_released_uuid,
        last_released_selector=slot.last_released_selector,
        freeze_record_name=refs.name,
        freeze_record_basename=refs.basename,
        tracked_freeze_record_basenames=refs.tracked_basenames,
        tracked_freeze_record_owners=refs.tracked_owners,
        tracked_freeze_records_overflow=refs.overflow,
        updated_at=now.astimezone(UTC).isoformat() if slot_mutated else slot.updated_at,
        last_error=next_error,
    )
    return updated_slot, tuple(accumulated_warnings)

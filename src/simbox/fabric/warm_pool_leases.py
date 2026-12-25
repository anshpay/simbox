"""Choose lease and retry targets without driver calls or filesystem effects."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from simbox.errors import FabricError
from simbox.fabric.models import (
    BackendKind,
    is_android_transient_serial,
    is_uuid_identifier,
)
from simbox.fabric.protocol import utc_now_iso
from simbox.fabric.warm_pool_freeze import (
    FreezeRecordRefs,
    X86SimFreezeCheckResult,
    merge_tracked_freeze_basenames,
    override_tracked_freeze_owners,
)
from simbox.fabric.warm_pool_identity import (
    ALIAS_CAPABLE_BACKENDS,
    UUID_SIMULATOR_BACKENDS,
    normalize_alias_key,
    slot_aliases_have_multiple_uuids,
    slot_aliases_uniquely_identify_uuid,
    uuids_in,
)
from simbox.fabric.warm_pool_models import (
    WARM_POOL_SCHEMA_VERSION,
    WarmPoolSlot,
    WarmPoolSnapshot,
    canonical_slot_id,
    format_utc_iso,
)
from simbox.fabric.warm_pool_transitions import COOLED_STATES


def find_cross_backend_uuid_slots(
    snapshot: WarmPoolSnapshot,
    *,
    exclude_backend: BackendKind,
    aliases: Iterable[str],
    target_uuid: str | None = None,
) -> list[WarmPoolSlot]:
    """Return UUID-capable slots on OTHER backends matching the target UUID(s).

    Android AVD names never take part, so a UUID-shaped AVD name cannot collide with a simulator.
    A known ``target_uuid`` wins over unrelated historical UUIDs stored on a shared display name.
    """
    if exclude_backend not in ALIAS_CAPABLE_BACKENDS:
        return []
    uuids = uuids_in(aliases) if target_uuid is None else {target_uuid}
    return [
        slot
        for slot in snapshot.slots
        if slot.backend is not exclude_backend
        and slot.backend in ALIAS_CAPABLE_BACKENDS
        and uuids & uuids_in(slot.all_aliases())
    ]


def find_matching_slots(
    snapshot: WarmPoolSnapshot,
    backend: BackendKind,
    aliases: Iterable[str],
    *,
    target_uuid: str | None = None,
    device_name: str | None = None,
) -> list[WarmPoolSlot]:
    """Find slots for ``backend`` matching ``aliases`` while never merging distinct UUIDs."""
    android = backend is BackendKind.ANDROID
    # Only the explicit AVD selector may match a serial-shaped storage key.
    # Transient ADB serials in the alias set are for simlock guards alone.
    if android and device_name and is_android_transient_serial(device_name):
        exact = snapshot.get_slot(backend, device_name)
        return [exact] if exact is not None else []

    def keys(names: Iterable[str]) -> set[str]:
        return {
            normalize_alias_key(name, backend=backend)
            for name in names
            if isinstance(name, str)
            and name
            and not (android and is_android_transient_serial(name))
        }

    wanted = keys(aliases)
    if not wanted:
        return []
    by_name: list[WarmPoolSlot] = []
    by_alias: list[WarmPoolSlot] = []
    for slot in snapshot.slots:
        if slot.backend is not backend:
            continue
        # Two slots with distinct canonical UUIDs are distinct devices.
        if target_uuid is not None and slot.canonical_uuid() not in (None, target_uuid):
            continue
        if wanted & keys((slot.device_name,)):
            by_name.append(slot)
        elif wanted & keys(slot.aliases):
            by_alias.append(slot)
    return by_name + by_alias


def find_unanchored_simulator_lease_conflict(
    snapshot: WarmPoolSnapshot,
    backend: BackendKind,
    *,
    target_uuid: str | None,
    exclude_slot_ids: Iterable[str],
    now: datetime,
    include_protected: bool = False,
) -> WarmPoolSlot | None:
    """Return any active UUID-less simulator lease that could collide with ``target_uuid``.

    Renaming a simulator and giving its old name to another hides a lease that stores only display
    names. Such a lease therefore always blocks grants and cooling: a current name mapping never
    proves that it is some other device.
    """
    if backend not in UUID_SIMULATOR_BACKENDS or target_uuid is None:
        return None
    excluded = set(exclude_slot_ids)
    for slot in snapshot.slots:
        if slot.backend is not backend or slot.slot_id in excluded:
            continue
        active = slot.is_protected_from_cooling if include_protected else slot.is_actively_leased
        if active(now=now) and not uuids_in(slot.all_aliases()):
            return slot
    return None


def upsert_slot(
    snapshot: WarmPoolSnapshot,
    slot: WarmPoolSlot,
    *,
    warnings: tuple[str, ...] | None = None,
) -> WarmPoolSnapshot:
    others: list[WarmPoolSlot] = []
    for existing in snapshot.slots:
        if existing.backend is not slot.backend or existing.device_name != slot.device_name:
            others.append(existing)
        elif slot.backend is not BackendKind.ANDROID:
            bound, claimed = existing.canonical_uuid(), slot.canonical_uuid()
            if bound is not None and claimed is not None and bound != claimed:
                raise FabricError(
                    f"Refusing to overwrite warm pool slot {existing.slot_id!r} bound to UUID "
                    f"{bound!r} with operation for distinct UUID {claimed!r}."
                )
    return WarmPoolSnapshot(
        schema_version=WARM_POOL_SCHEMA_VERSION,
        updated_at=utc_now_iso(),
        slots=tuple(sorted((*others, slot), key=lambda s: (s.backend.value, s.device_name))),
        warnings=snapshot.warnings if warnings is None else warnings,
    )


def _retire_stale_claims(slot: WarmPoolSlot, *, now_iso: str) -> WarmPoolSlot:
    retired = replace(
        slot,
        state="warm" if slot.state == "leased" else slot.state,
        lease_owner=None,
        lease_id=None,
        lease_expires_at=None,
        cooling_pending=False,
        late_cool_eligible=False,
        last_released_lease_id=None,
        last_released_owner=None,
        last_released_uuid=None,
        last_released_selector=None,
    )
    if retired == slot:
        return slot
    return replace(retired, revision=slot.revision + 1, updated_at=now_iso)


def upsert_lease_grant(
    snapshot: WarmPoolSnapshot,
    granted_slot: WarmPoolSlot,
    *,
    now: datetime,
    now_iso: str,
) -> WarmPoolSnapshot:
    """Upsert a granted/renewed lease and retire stale sibling cooling/retry markers.

    An old release retry on a sibling row of the same confirmed UUID could otherwise stop the
    device after the new lease ends. Rows with another UUID, no UUID, several UUIDs or an active
    lease are never touched.
    """
    next_snap = upsert_slot(snapshot, granted_slot)
    confirmed = _single_uuid(granted_slot)
    if (
        granted_slot.identity_unresolved
        or granted_slot.state != "leased"
        or granted_slot.lease_id is None
        or confirmed is None
    ):
        return next_snap
    slots = tuple(
        _retire_stale_claims(slot, now_iso=now_iso)
        if slot.slot_id != granted_slot.slot_id
        and not slot.is_actively_leased(now=now)
        and _single_uuid(slot) == confirmed
        else slot
        for slot in next_snap.slots
    )
    if slots == next_snap.slots:
        return next_snap
    return replace(next_snap, updated_at=now_iso, slots=slots)


def _single_uuid(slot: WarmPoolSlot) -> str | None:
    """Return the UUID of a slot that can hold aliases and stores exactly one, else None."""
    uuids = uuids_in(slot.all_aliases())
    return uuids.pop() if slot.backend in ALIAS_CAPABLE_BACKENDS and len(uuids) == 1 else None


def resolve_storage_slot_key(
    snapshot: WarmPoolSnapshot,
    *,
    backend: BackendKind,
    clean_name: str,
    existing_slot: WarmPoolSlot | None,
    target_uuid: str | None,
    raw_target_uuid: str | None,
) -> tuple[str, str, bool, str | None]:
    """Resolve a collision-free ``(device_name, slot_id, redirected, conflict_detail)`` key.

    A display name may have moved to another device since it was stored. Never overwrite that
    device's row: use the target's own UUID as the key when it is free, or report the conflict.
    """
    if existing_slot is not None:
        return existing_slot.device_name, existing_slot.slot_id, False, None
    colliding = snapshot.get_slot(backend, clean_name)
    if colliding is not None and backend is BackendKind.ANDROID:
        return clean_name, colliding.slot_id, False, f"Unmatched AVD storage key {clean_name!r}"
    slot_id = canonical_slot_id(backend, clean_name)
    bound = colliding.canonical_uuid() if colliding is not None else None
    if colliding is None or bound is None or target_uuid is None or bound == target_uuid:
        return clean_name, slot_id, False, None
    if raw_target_uuid is not None:
        own_row = snapshot.get_slot(backend, raw_target_uuid)
        if own_row is None or own_row.canonical_uuid() == target_uuid:
            return raw_target_uuid, canonical_slot_id(backend, raw_target_uuid), True, None
    return (
        clean_name,
        slot_id,
        False,
        f"Storage key {colliding.slot_id!r} now belongs to a different device "
        f"(UUID {bound!r}, not {target_uuid!r}); retry with fresh inventory.",
    )


def is_cached_grant_identity_ambiguous(
    clean_backend: BackendKind,
    target_slot: WarmPoolSlot,
    *,
    matched_slots: Sequence[WarmPoolSlot],
    merged_persistent: tuple[str, ...],
    merged_guard: tuple[str, ...],
    inventory_confirmed_uuid: str | None,
    ambiguous_display_name: bool,
    android_identity_confirmed: bool,
    is_renewal: bool,
) -> bool:
    """Unified display-name / multi-UUID ambiguity gate ahead of renewal AND direct warm grants."""
    if ambiguous_display_name:
        return True
    stored = (target_slot.device_name, *merged_persistent)
    guards_differ = slot_aliases_have_multiple_uuids(
        clean_backend, (target_slot.device_name, *merged_guard)
    )
    if is_renewal:
        return len(matched_slots) > 1 and guards_differ and inventory_confirmed_uuid is None
    if slot_aliases_have_multiple_uuids(clean_backend, stored):
        return True
    return (guards_differ or target_slot.identity_unresolved) and not (
        android_identity_confirmed
        or slot_aliases_uniquely_identify_uuid(clean_backend, stored, inventory_confirmed_uuid)
    )


def plan_cached_grant(
    slot: WarmPoolSlot,
    *,
    renewing: bool,
    owner: str | None,
    lease_id: str,
    preset: str | None,
    aliases: tuple[str, ...],
    android_confirmed: bool,
    refs: FreezeRecordRefs,
    now: datetime,
    ttl: int,
) -> WarmPoolSlot:
    """Start one generation and retire retry rights from the previous one."""
    lease = LeaseCommit.grant(slot, owner=owner, lease_id=lease_id, now=now, ttl=ttl)
    return WarmPoolSlot(
        slot_id=slot.slot_id,
        device_name=slot.device_name,
        backend=slot.backend,
        preset=slot.preset if renewing else (preset or slot.preset),
        state=lease.state,
        lease_owner=lease.owner,
        lease_id=lease.lease_id,
        lease_expires_at=lease.expires_at,
        updated_at=format_utc_iso(now),
        revision=slot.revision + 1,
        lease_generation=lease.generation,
        inventory_generation=slot.inventory_generation,
        aliases=aliases,
        identity_unresolved=renewing and not android_confirmed and slot.identity_unresolved,
        **refs.slot_fields(),
    )


def plan_blocked_grant(
    slot: WarmPoolSlot,
    check: X86SimFreezeCheckResult,
    *,
    observed_state: str,
    observed_at: str,
    renewing: bool,
    auto_warm: bool,
) -> WarmPoolSlot:
    """A blocked renewal preserves its lease. Auto-warm gets an uncommitted observation."""
    prior = slot.freeze_refs()
    owners: dict[str, str | None] = dict(prior.tracked_owners)
    expected = uuids_in(slot.all_aliases()) or {uid for _, uid in prior.tracked_owners}
    # The check speaks only for the UUIDs it looked at.
    unchecked = [
        base
        for base in prior.tracked_basenames
        if (owner := owners.get(base)) in expected and owner not in check.checked_uuids
    ]
    tracked, cut = prior.tracked_basenames, False
    if check.tracked_basenames or unchecked:
        tracked, cut = merge_tracked_freeze_basenames(
            unchecked, (check.confirmed_basename,), check.tracked_basenames
        )
    if check.owner_uuid is not None:
        owners |= dict.fromkeys(check.owned_basenames, check.owner_uuid)
    refs = FreezeRecordRefs(
        check.confirmed_name if check.confirmed else prior.name,
        check.confirmed_basename if check.confirmed else prior.basename,
        tracked,
        override_tracked_freeze_owners(tracked, owners, dict(check.observed_owners)),
        check.overflow or cut,
    )
    state = slot.state if renewing and not auto_warm else observed_state
    observed = replace(slot, state=state, **refs.slot_fields())
    if auto_warm or (renewing and observed == slot):
        return observed
    return replace(observed, revision=slot.revision + 1, updated_at=observed_at)


def owner_matches_released_slot(
    slot: WarmPoolSlot | None,
    *,
    owner: str | None,
    force: bool,
) -> bool:
    """Return True if a release-retry caller's owner/force credentials match ``slot``."""
    return (
        force
        or owner is None
        or slot is None
        or slot.last_released_owner is None
        or slot.last_released_owner == owner
    )


@dataclass(frozen=True)
class ReleaseChoice:
    """A retry must name exactly one target before it can reach the driver."""

    target: WarmPoolSlot | None = None
    ambiguous: tuple[WarmPoolSlot, ...] = ()

    @classmethod
    def only(cls, slots: Sequence[WarmPoolSlot]) -> ReleaseChoice:
        return cls(slots[0]) if len(slots) == 1 else cls(ambiguous=tuple(slots))


def select_slot_for_release(
    matched_slots: Sequence[WarmPoolSlot],
    *,
    lease_id: str | None,
    owner: str | None,
    force: bool,
    cool_after: bool,
) -> ReleaseChoice:
    """Resolve current and historical claims together, before checking authorization."""
    if not matched_slots:
        return ReleaseChoice()

    active: list[WarmPoolSlot] = []
    idle: list[WarmPoolSlot] = []
    for slot in matched_slots:
        held = slot.state == "leased" or slot.lease_owner is not None or slot.lease_id is not None
        (active if held else idle).append(slot)
    if lease_id is not None:
        claims = [slot for slot in active if slot.lease_id == lease_id]
        claims += [slot for slot in idle if slot.last_released_lease_id == lease_id]
        if claims:
            return ReleaseChoice.only(claims)
    if owner is not None:
        for slot in active:
            if slot.lease_owner == owner:
                return ReleaseChoice(slot)

    # An owner may finish their own pending cooldown even when the same alias now
    # identifies a foreign lease. Force and explicit IDs have different precedence.
    retry = cool_after and lease_id is None
    if retry and owner is not None and not force:
        owned = [s for s in matched_slots if s.cooling_pending and s.last_released_owner == owner]
        if len(owned) > 1 or (owned and owned[0] in idle):
            return ReleaseChoice.only(owned)
    if active:
        return ReleaseChoice(active[0])

    pending = [
        s
        for s in idle
        if s.cooling_pending
        and (lease_id is None or s.last_released_lease_id == lease_id)
        and owner_matches_released_slot(s, owner=owner, force=force)
    ]
    if len(pending) == 1 or (retry and pending):
        return ReleaseChoice.only(pending)
    return ReleaseChoice(matched_slots[0])


@dataclass(frozen=True, slots=True)
class LeaseCommit:
    """Commit readiness independently of ownership after an unlocked warm operation."""

    state: str
    owner: str | None
    lease_id: str | None
    expires_at: str | None
    generation: int

    @classmethod
    def retain(
        cls, slot: WarmPoolSlot, *, at: datetime, observed: str, blocked: str | None = None
    ) -> LeaseCommit:
        """Keep an unexpired lease without letting it override a negative observation."""
        if slot.is_actively_leased(now=at):
            return cls(
                blocked or "leased",
                slot.lease_owner,
                slot.lease_id,
                slot.lease_expires_at,
                slot.lease_generation,
            )
        return cls(blocked or observed, None, None, None, slot.lease_generation)

    @classmethod
    def grant(
        cls, slot: WarmPoolSlot, *, owner: str | None, lease_id: str, now: datetime, ttl: int
    ) -> LeaseCommit:
        return cls(
            "leased",
            owner,
            lease_id,
            format_utc_iso(now + timedelta(seconds=ttl)),
            slot.lease_generation + 1,
        )


def renewable_lease_id(
    slot: WarmPoolSlot, *, reserved_id: str | None, owner: str | None, now: datetime
) -> str | None:
    """Only a still-live reservation may reuse its token at the final grant clock."""
    if slot.lease_id != reserved_id or slot.lease_owner != owner or slot.is_lease_expired(now=now):
        return None
    return reserved_id


def plan_lease_release(
    slot: WarmPoolSlot, *, selector: str, cool_after: bool, allow_stop: bool, observed_at: str
) -> WarmPoolSlot:
    """Remember a release selector only when it refers to a unique simulator UUID."""
    state = "warm" if slot.state == "leased" else slot.state
    cooling = cool_after and (slot.backend is not BackendKind.MAC_NATIVE or allow_stop)
    uid = None
    if slot.backend in UUID_SIMULATOR_BACKENDS and not slot_aliases_have_multiple_uuids(
        slot.backend, slot.all_aliases()
    ):
        uid = slot.canonical_uuid()
    remember_selector = (
        uid is not None
        and slot.lease_id is not None
        and not is_uuid_identifier(selector)
        and selector != slot.device_name
    )
    return replace(
        slot,
        state=state,
        lease_owner=None,
        lease_id=None,
        lease_expires_at=None,
        revision=slot.revision + 1,
        lease_generation=slot.lease_generation + 1,
        cooling_pending=cooling,
        late_cool_eligible=not cooling and slot.lease_id is not None and state not in COOLED_STATES,
        last_released_lease_id=slot.lease_id,
        last_released_owner=slot.lease_owner,
        last_released_uuid=uid,
        last_released_selector=selector if remember_selector else None,
        updated_at=observed_at,
    )

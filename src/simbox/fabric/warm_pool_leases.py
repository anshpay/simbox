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
from simbox.fabric.protocol import (
    utc_now_iso,
)
from simbox.fabric.warm_pool_freeze import (
    FreezeRecordRefs,
    X86SimFreezeCheckResult,
    merge_tracked_freeze_basenames,
    override_tracked_freeze_owners,
)
from simbox.fabric.warm_pool_identity import (
    ALIAS_CAPABLE_BACKENDS,
    UUID_SIMULATOR_BACKENDS,
    extract_uuid,
    normalize_alias_key,
    slot_aliases_have_multiple_uuids,
    slot_aliases_uniquely_identify_uuid,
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

    Only considers backends in ``_ALIAS_CAPABLE_BACKENDS`` (excluding Android AVD names/aliases on
    both sides so a UUID-shaped AVD name never collides with simulator UUIDs). When an explicit
    ``target_uuid`` is known, matches strictly against ``{target_uuid}`` rather than unrelated
    historical candidate UUIDs stored on a shared display-name row.
    """
    if exclude_backend not in ALIAS_CAPABLE_BACKENDS:
        return []
    if target_uuid is not None:
        uuids: set[str] = {target_uuid}
    else:
        uuids = {u for a in aliases if (u := extract_uuid(a)) is not None}
    if not uuids:
        return []
    return [
        slot
        for slot in snapshot.slots
        if slot.backend is not exclude_backend
        and slot.backend in ALIAS_CAPABLE_BACKENDS
        and any(
            (slot_u := extract_uuid(a)) is not None and slot_u in uuids for a in slot.all_aliases()
        )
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
    # Only the explicit AVD selector may match a serial-shaped storage key.
    # Transient ADB serials in the alias set are for simlock guards alone.
    if backend is BackendKind.ANDROID and device_name and is_android_transient_serial(device_name):
        exact = snapshot.get_slot(backend, device_name)
        return [exact] if exact is not None else []
    target_keys: set[str] = set()
    for alias in aliases:
        if not isinstance(alias, str) or not alias:
            continue
        if backend is BackendKind.ANDROID and is_android_transient_serial(alias):
            continue
        target_keys.add(normalize_alias_key(alias, backend=backend))
    if not target_keys:
        return []
    exact_matches: list[WarmPoolSlot] = []
    alias_matches: list[WarmPoolSlot] = []
    for slot in snapshot.slots:
        if slot.backend is not backend:
            continue
        # Two slots with distinct canonical UUIDs are guaranteed distinct devices!
        slot_uuid = slot.canonical_uuid()
        if target_uuid is not None and slot_uuid is not None and target_uuid != slot_uuid:
            continue
        if normalize_alias_key(slot.device_name, backend=backend) in target_keys:
            exact_matches.append(slot)
            continue
        for stored_alias in slot.aliases:
            if backend is BackendKind.ANDROID and is_android_transient_serial(stored_alias):
                continue
            if normalize_alias_key(stored_alias, backend=backend) in target_keys:
                alias_matches.append(slot)
                break
    return [*exact_matches, *alias_matches]


def find_unanchored_simulator_lease_conflict(
    snapshot: WarmPoolSnapshot,
    backend: BackendKind,
    *,
    target_uuid: str | None,
    exclude_slot_ids: Iterable[str],
    now: datetime,
    include_protected: bool = False,
) -> WarmPoolSlot | None:
    """Return any active UUID-less simulator lease that could collide with ``target_uuid`` (R15 #8).

    If an active simulator lease row stores only display-name aliases (zero UUIDs), renaming that
    simulator and reassigning its old name to another simulator hides it from name lookup. Never
    use a current mutable display-name mapping to exclude an active UUID-less simulator lease:
    always fail closed against ``target_uuid`` grants/cooling unless the lease already stores a
    canonical UUID (which preserves normal isolation for UUID-bound leases).
    """
    if backend not in UUID_SIMULATOR_BACKENDS or target_uuid is None:
        return None
    excluded = set(exclude_slot_ids)
    for slot in snapshot.slots:
        if slot.backend is not backend or slot.slot_id in excluded:
            continue
        is_active = (
            slot.is_protected_from_cooling(now=now)
            if include_protected
            else slot.is_actively_leased(now=now)
        )
        if not is_active:
            continue
        if any(is_uuid_identifier(a) for a in slot.all_aliases()):
            continue
        return slot
    return None


def upsert_slot(
    snapshot: WarmPoolSnapshot,
    slot: WarmPoolSlot,
    *,
    warnings: tuple[str, ...] | None = None,
) -> WarmPoolSnapshot:
    updated: list[WarmPoolSlot] = []
    replaced = False
    slot_uuid = slot.canonical_uuid() if slot.backend is not BackendKind.ANDROID else None
    for existing in snapshot.slots:
        if existing.backend is slot.backend and existing.device_name == slot.device_name:
            # CodeRabbit R5 #5: Structural guardrail — never replace a row bound to a different
            # canonical UUID when writing by backend + device_name!
            existing_uuid = (
                existing.canonical_uuid() if existing.backend is not BackendKind.ANDROID else None
            )
            if existing_uuid is not None and slot_uuid is not None and existing_uuid != slot_uuid:
                raise FabricError(
                    f"Refusing to overwrite warm pool slot {existing.slot_id!r} bound to UUID "
                    f"{existing_uuid!r} with operation for distinct UUID {slot_uuid!r}."
                )
            updated.append(slot)
            replaced = True
        else:
            updated.append(existing)
    if not replaced:
        updated.append(slot)
    updated.sort(key=lambda s: (s.backend.value, s.device_name))
    return WarmPoolSnapshot(
        schema_version=WARM_POOL_SCHEMA_VERSION,
        updated_at=utc_now_iso(),
        slots=tuple(updated),
        warnings=snapshot.warnings if warnings is None else warnings,
    )


def upsert_lease_grant(
    snapshot: WarmPoolSnapshot,
    granted_slot: WarmPoolSlot,
    *,
    now: datetime,
    now_iso: str,
) -> WarmPoolSnapshot:
    """Upsert a granted/renewed lease and retire stale sibling cooling/retry markers.

    When a lease is granted or renewed for a uniquely confirmed UUID on an alias-capable
    backend, any sibling row for the EXACT same confirmed UUID that does not hold an active
    lease has its prior ``cooling_pending``, ``last_released_lease_id``, and any expired
    lease metadata retired atomically so an old release retry from before the replacement
    lease cannot stop the device after the replacement lease ends. Never touches rows with a
    different UUID, unanchored rows, multi-UUID rows, or any row holding an active lease.
    """
    next_snap = upsert_slot(snapshot, granted_slot)
    if (
        granted_slot.backend not in ALIAS_CAPABLE_BACKENDS
        or granted_slot.identity_unresolved
        or granted_slot.state != "leased"
        or granted_slot.lease_id is None
    ):
        return next_snap
    confirmed_uuid = granted_slot.canonical_uuid()
    if confirmed_uuid is None or slot_aliases_have_multiple_uuids(
        granted_slot.backend, granted_slot.all_aliases()
    ):
        return next_snap

    updated_slots: list[WarmPoolSlot] = []
    changed = False
    for slot in next_snap.slots:
        has_stale_sibling_state = (
            slot.cooling_pending
            or slot.late_cool_eligible
            or slot.last_released_lease_id is not None
            or slot.last_released_owner is not None
            or slot.last_released_uuid is not None
            or slot.state == "leased"
            or slot.lease_owner is not None
            or slot.lease_id is not None
            or slot.lease_expires_at is not None
        )
        if (
            slot.slot_id != granted_slot.slot_id
            and slot.backend in ALIAS_CAPABLE_BACKENDS
            and has_stale_sibling_state
            and not slot.is_actively_leased(now=now)
            and not slot_aliases_have_multiple_uuids(slot.backend, slot.all_aliases())
            and slot.canonical_uuid() == confirmed_uuid
        ):
            updated_slots.append(
                replace(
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
                    revision=slot.revision + 1,
                    updated_at=now_iso,
                )
            )
            changed = True
        else:
            updated_slots.append(slot)
    if not changed:
        return next_snap
    return WarmPoolSnapshot(
        schema_version=WARM_POOL_SCHEMA_VERSION,
        updated_at=now_iso,
        slots=tuple(updated_slots),
        warnings=next_snap.warnings,
    )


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

    CodeRabbit R5 #5: Never let a reservation write under ``clean_name`` overwrite an existing
    row that belongs to a DIFFERENT canonical UUID (e.g. after a display-name rename race).
    Redirects to the target's canonical UUID key when available, or refuses cleanly.
    """
    if existing_slot is not None:
        return existing_slot.device_name, existing_slot.slot_id, False, None

    colliding = snapshot.get_slot(backend, clean_name)
    if colliding is not None and backend is BackendKind.ANDROID:
        return clean_name, colliding.slot_id, False, f"Unmatched AVD storage key {clean_name!r}"
    if colliding is None:
        return clean_name, canonical_slot_id(backend, clean_name), False, None

    colliding_uuid = colliding.canonical_uuid()
    if colliding_uuid is not None and target_uuid is not None and colliding_uuid != target_uuid:
        if raw_target_uuid is not None:
            uuid_existing = snapshot.get_slot(backend, raw_target_uuid)
            uuid_existing_uuid = uuid_existing.canonical_uuid() if uuid_existing else None
            if uuid_existing is None or uuid_existing_uuid == target_uuid:
                return (
                    raw_target_uuid,
                    canonical_slot_id(backend, raw_target_uuid),
                    True,
                    None,
                )
        return (
            clean_name,
            canonical_slot_id(backend, clean_name),
            False,
            f"Storage key {colliding.slot_id!r} now belongs to a different device "
            f"(UUID {colliding_uuid!r}, not {target_uuid!r}); retry with fresh inventory.",
        )

    return clean_name, canonical_slot_id(backend, clean_name), False, None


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
    target_persistent = (target_slot.device_name, *merged_persistent)
    target_guard = (target_slot.device_name, *merged_guard)
    if is_renewal:
        return (
            clean_backend is not BackendKind.ANDROID
            and len(matched_slots) > 1
            and slot_aliases_have_multiple_uuids(clean_backend, target_guard)
            and inventory_confirmed_uuid is None
        )
    uniquely_identified = (
        slot_aliases_uniquely_identify_uuid(
            clean_backend,
            target_persistent,
            inventory_confirmed_uuid,
            ambiguous_display_name=ambiguous_display_name,
        )
        or android_identity_confirmed
    )
    return (
        slot_aliases_have_multiple_uuids(clean_backend, target_persistent)
        or (
            slot_aliases_have_multiple_uuids(clean_backend, target_guard)
            and not uniquely_identified
        )
        or (target_slot.identity_unresolved and not uniquely_identified)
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
        freeze_record_name=refs.name,
        freeze_record_basename=refs.basename,
        tracked_freeze_record_basenames=refs.tracked_basenames,
        tracked_freeze_record_owners=refs.tracked_owners,
        tracked_freeze_records_overflow=refs.overflow,
        lease_owner=lease.owner,
        lease_id=lease.lease_id,
        lease_expires_at=lease.expires_at,
        updated_at=format_utc_iso(now),
        revision=slot.revision + 1,
        lease_generation=lease.generation,
        inventory_generation=slot.inventory_generation,
        aliases=aliases,
        identity_unresolved=renewing and not android_confirmed and slot.identity_unresolved,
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
    slot_owners = dict(slot.tracked_freeze_record_owners)
    slot_uuids = {u for a in slot.all_aliases() if (u := extract_uuid(a)) is not None}
    other_tracked = tuple(
        b
        for b in slot.tracked_freeze_record_basenames
        if (owner := slot_owners.get(b)) is not None
        and owner not in check.checked_uuids
        and (not slot_uuids or owner in slot_uuids)
    )
    if check.tracked_basenames or other_tracked:
        tracked, merge_overflow = merge_tracked_freeze_basenames(
            other_tracked,
            (check.confirmed_basename,),
            check.tracked_basenames,
        )
    else:
        tracked = slot.tracked_freeze_record_basenames
        merge_overflow = False
    authoritative_owners: dict[str, str | None] = dict(check.observed_owners)
    if check.owner_uuid is not None and check.owned_basenames:
        for base in check.owned_basenames:
            authoritative_owners.setdefault(base, check.owner_uuid)
    next_owners = override_tracked_freeze_owners(tracked, slot_owners, authoritative_owners)
    observed = replace(
        slot,
        state=slot.state if renewing and not auto_warm else observed_state,
        freeze_record_name=check.confirmed_name if check.confirmed else slot.freeze_record_name,
        freeze_record_basename=(
            check.confirmed_basename if check.confirmed else slot.freeze_record_basename
        ),
        tracked_freeze_record_basenames=tracked,
        tracked_freeze_record_owners=next_owners,
        tracked_freeze_records_overflow=bool(check.overflow or merge_overflow),
    )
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
    for candidate in matched_slots:
        if (
            candidate.state == "leased"
            or candidate.lease_owner is not None
            or candidate.lease_id is not None
        ):
            active.append(candidate)
        else:
            idle.append(candidate)
    if lease_id is not None:
        claims = tuple(slot for slot in active if slot.lease_id == lease_id) + tuple(
            slot for slot in idle if slot.last_released_lease_id == lease_id
        )
        if len(claims) > 1:
            return ReleaseChoice(ambiguous=claims)
        if claims:
            return ReleaseChoice(claims[0])
    if owner is not None:
        for slot in active:
            if slot.lease_owner == owner:
                return ReleaseChoice(slot)

    # An owner may finish their own pending cooldown even when the same alias now
    # identifies a foreign lease. Force and explicit IDs have different precedence.
    retry = cool_after and lease_id is None
    if retry and owner is not None and not force:
        owned = tuple(
            s for s in matched_slots if s.cooling_pending and s.last_released_owner == owner
        )
        if len(owned) > 1:
            return ReleaseChoice(ambiguous=owned)
        if owned and owned[0] in idle:
            return ReleaseChoice(owned[0])
    if active:
        return ReleaseChoice(active[0])

    pending = tuple(
        s
        for s in idle
        if s.cooling_pending
        and (lease_id is None or s.last_released_lease_id == lease_id)
        and owner_matches_released_slot(s, owner=owner, force=force)
    )
    if retry and len(pending) > 1:
        return ReleaseChoice(ambiguous=pending)
    return ReleaseChoice(pending[0] if len(pending) == 1 else matched_slots[0])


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

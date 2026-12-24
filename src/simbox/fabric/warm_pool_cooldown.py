"""Choose backend cooling operations and account for the devices they covered."""

from __future__ import annotations

import inspect
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from simbox.fabric.drivers.linux_kvm_vm import LinuxKvmVmDriver
from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver
from simbox.fabric.models import (
    BackendKind,
    is_uuid_identifier,
)
from simbox.fabric.protocol import (
    sanitize_detail,
    sanitize_warning,
)
from simbox.fabric.warm_pool_freeze import (
    FreezeRecordRefs,
    merge_tracked_freeze_basenames,
    override_tracked_freeze_owners,
    valid_freeze_record_basename,
)
from simbox.fabric.warm_pool_identity import (
    ALIAS_CAPABLE_BACKENDS,
    UUID_SIMULATOR_BACKENDS,
    extract_uuid,
    probe_uniquely_confirms_android_running,
    slot_aliases_have_multiple_uuids,
    slot_aliases_uniquely_identify_uuid,
)
from simbox.fabric.warm_pool_models import (
    LiveDeviceProbe,
    WarmPoolSlot,
    WarmPoolSnapshot,
    canonical_slot_id,
)
from simbox.fabric.warm_pool_transitions import COOLED_STATES

FREEZE_OPS = frozenset({"freeze", "turbo_freeze"})
POOL_OWNED_FIELDS = frozenset(
    {
        "manual_recovery_required",
        "unrelated_freeze_record",
        "blocking_freeze_uuid",
        "stale_release",
        "identity_unconfirmed",
        "backend_cool_ok",
        "guard_exclusivity_lost",
        "guard_renewal_failures",
    }
)


def extract_backend_confirmed_uuids(data: Mapping[str, Any] | None) -> frozenset[str]:
    """Return all canonical UUIDs explicitly confirmed by backend result ``data``."""
    if not isinstance(data, Mapping):
        return frozenset()
    found: set[str] = set()
    mappings: list[Mapping[str, Any]] = [data]
    nested_record = data.get("record")
    if isinstance(nested_record, Mapping):
        mappings.append(nested_record)
    for mapping in mappings:
        for key in ("udid", "uuid", "device_uuid"):
            raw = mapping.get(key)
            if isinstance(raw, str) and is_uuid_identifier(raw):
                extracted = extract_uuid(raw)
                if extracted is not None:
                    found.add(extracted)
    return frozenset(found)


def should_preserve_pending_cool_aliases(
    backend: BackendKind,
    existing_slot: WarmPoolSlot | None,
    *,
    pre_cool_slot_uuids: frozenset[str],
    final_persistent_uuids: frozenset[str],
) -> bool:
    """Preserve original stored UUID candidates across cooling reservation when needed."""
    if existing_slot is None:
        return False
    if backend in UUID_SIMULATOR_BACKENDS:
        return (existing_slot.cooling_pending or len(pre_cool_slot_uuids) > 1) and (
            not pre_cool_slot_uuids or not pre_cool_slot_uuids.issubset(final_persistent_uuids)
        )
    if backend is BackendKind.LINUX_X86SIM:
        return (
            bool(pre_cool_slot_uuids)
            and (
                existing_slot.cooling_pending
                or existing_slot.late_cool_eligible
                or len(pre_cool_slot_uuids) > 1
            )
            and not pre_cool_slot_uuids.issubset(final_persistent_uuids)
        )
    return False


@dataclass(frozen=True)
class CoolEffect:
    """What the backend did, before the pool judges it."""

    ok: bool
    state: str
    transition: str
    detail: str
    warnings: tuple[str, ...]
    data: dict[str, Any]

    @property
    def cooled(self) -> bool:
        return self.ok and self.state in COOLED_STATES


@dataclass(frozen=True)
class CoolCoverage:
    """Whether the effect reached the slot's own device, and which UUID it stopped."""

    complete: bool
    stopped_uuid: str | None = None
    confirmed_uuid: str | None = None


def cool_coverage(
    slot: WarmPoolSlot,
    effect: CoolEffect,
    target: CoolTarget,
    *,
    selected_op: str,
    dispatch_name: str,
) -> CoolCoverage:
    confirmed = extract_backend_confirmed_uuids(effect.data)
    sole = next(iter(confirmed)) if len(confirmed) == 1 else None
    if slot.backend not in ALIAS_CAPABLE_BACKENDS:
        return CoolCoverage(True, confirmed_uuid=sole)
    current = frozenset(u for a in slot.all_aliases() if (u := extract_uuid(a)) is not None)
    dispatched = extract_uuid(dispatch_name)
    if slot.backend in UUID_SIMULATOR_BACKENDS:
        complete = len(current) == 1 and target.stored_uuids == current and dispatched in current
        return CoolCoverage(complete, dispatched, sole)
    stopped = dispatched if not confirmed and selected_op == "stop" else sole
    bound = target.stored_uuids | current
    if slot.cooling_pending or slot.late_cool_eligible:
        released = extract_uuid(slot.last_released_uuid or "")
        bound |= {released} if released is not None else set()
    complete = bound == {stopped} if bound else len(confirmed) <= 1
    return CoolCoverage(complete, stopped, sole)


@dataclass
class CoolReport:
    """The answer being built up while a cooling run is committed."""

    ok: bool
    transition: str
    detail: str
    warnings: list[str]
    data: dict[str, Any]
    effect: CoolEffect
    selected_op: str
    dispatch_device: str

    @classmethod
    def of(cls, effect: CoolEffect, *, selected_op: str, dispatch_device: str) -> CoolReport:
        # A driver may not claim what only the pool decides.
        data = {k: v for k, v in effect.data.items() if k not in POOL_OWNED_FIELDS}
        data.update(selected_op=selected_op, dispatch_device=dispatch_device)
        return cls(
            effect.ok,
            effect.transition,
            sanitize_detail(effect.detail),
            list(effect.warnings),
            data,
            effect,
            selected_op,
            dispatch_device,
        )

    def warn(self, text: str) -> None:
        self.warnings.append(sanitize_warning(text))

    def add_guard_failures(
        self, failures: tuple[str, ...], *, lost: bool, device: str, slot_id: str
    ) -> None:
        if failures:
            self.data["guard_renewal_failures"] = list(failures)
        for failure in failures:
            self.warn(f"Cooling guard renewal issue: {failure}")
        if not lost:
            return
        self.ok = False
        self.transition = "guard_lost"
        self.data.update(guard_exclusivity_lost=True, backend_cool_ok=self.effect.ok)
        self.detail = sanitize_detail(
            f"Cooling guard exclusivity for {device!r} was lost before cooling completed "
            f"({'; '.join(failures) or 'guard expired'}); "
            f"backend outcome was {self.effect.detail!r}."
        )
        self.warn(
            f"Cooling exclusivity for {slot_id!r} was lost during stop; "
            "verify no concurrent simlock holder overlapped."
        )

    def add_unconfirmed_identity(self, slot: WarmPoolSlot, *, guard_lost: bool) -> None:
        """The effect succeeded, but nothing shows that it was on this slot's UUID."""
        frozen = self.selected_op in FREEZE_OPS
        self.data.update(backend_cool_ok=True, identity_unconfirmed=True)
        if frozen:
            self.data["manual_recovery_required"] = True
        if guard_lost:
            return
        left = ""
        if slot.cooling_pending:
            left = "cooldown remains pending"
        elif slot.late_cool_eligible:
            left = "late-cool eligibility remains active"
        check = ""
        if frozen:
            left = f"{left} and requires manual recovery" if left else "manual recovery required"
            check = " (verify device identity before "
        left = f"; {left}" if left else ""
        self.warn(
            f"Cooling for {slot.slot_id!r} did not confirm the target UUID{left}"
            + (f"{check}thawing {self.dispatch_device!r})." if frozen else ".")
        )
        self.ok = False
        self.transition = "identity_unresolved"
        self.detail = sanitize_detail(
            f"Cooling action succeeded for {slot.device_name!r}, but backend did not "
            f"confirm target UUID ({self.effect.detail}){left}"
            + (f"{check}running 'simbox turbo thaw {self.dispatch_device}')." if frozen else ".")
        )

    def add_unrelated_freeze(self, uuid: str, *, slot_id: str, guard_lost: bool) -> None:
        """The device is already frozen under another UUID, which only an operator can sort out."""
        self.data.update(unrelated_freeze_record=True, blocking_freeze_uuid=uuid)
        if guard_lost:
            return
        advice = "an operator must inspect and resolve that record first."
        self.warn(
            f"Cooling for {slot_id!r} is blocked by an unrelated freeze record for "
            f"UUID {uuid}; {advice}"
        )
        self.detail = sanitize_detail(
            f"Native device {self.dispatch_device!r} is already recorded as frozen for another "
            f"UUID ({uuid}); unrelated freeze record blocks cooling for {slot_id!r} — {advice}"
        )


def retire_cooled_siblings(
    snapshot: WarmPoolSnapshot, completed: WarmPoolSlot, *, stopped_uuid: str, now: datetime
) -> WarmPoolSnapshot:
    """Idle rows for the same UUID no longer have a cooling of their own to finish."""

    def settled(slot: WarmPoolSlot) -> WarmPoolSlot:
        if (
            slot.slot_id == completed.slot_id
            or slot.backend not in ALIAS_CAPABLE_BACKENDS
            or not (slot.cooling_pending or slot.late_cool_eligible)
            or slot.identity_unresolved
            or slot.is_actively_leased(now=now)
            or slot_aliases_have_multiple_uuids(slot.backend, slot.all_aliases())
            or slot.canonical_uuid() != stopped_uuid
        ):
            return slot
        return replace(
            slot,
            cooling_pending=False,
            late_cool_eligible=False,
            last_error=None if slot.cooling_pending else slot.last_error,
            revision=slot.revision + 1,
            updated_at=completed.updated_at,
        )

    slots = tuple(settled(slot) for slot in snapshot.slots)
    if slots == snapshot.slots:
        return snapshot
    return replace(snapshot, updated_at=completed.updated_at, slots=slots)


def callable_accepts_kwarg(fn: Any, kwarg_name: str) -> bool:
    if not callable(fn):
        return False
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == kwarg_name and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def callable_declares_kwarg(fn: Any, kwarg_name: str) -> bool:
    """Return True iff ``fn`` explicitly declares ``kwarg_name`` (not bare ``**kwargs``)."""
    if not callable(fn):
        return False
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    param = sig.parameters.get(kwarg_name)
    return param is not None and param.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    )


def select_cool_operation(
    backend: BackendKind,
    *,
    driver: Any | None,
    is_default_builtin: bool,
    allow_stop: bool,
    device_name: str,
) -> tuple[str, str, str, tuple[str, ...]]:
    """Choose the cooling operation, for a dry run and a real one alike.

    Returns ``(op_kind, predicted_state, refusal_detail, refusal_warnings)``.
    """

    def refuse(op: str, detail: str, warning: str) -> tuple[str, str, str, tuple[str, ...]]:
        return op, "cold", detail, (sanitize_warning(warning),)

    if backend is BackendKind.EXTERNAL_INTEROP and not allow_stop:
        return refuse(
            "unsupported",
            f"Cooling is unsupported for backend {backend.value!r} without allow_stop=True.",
            f"Cooling {backend.value!r} requires allow_stop=True for {device_name!r}.",
        )
    if backend is BackendKind.MAC_NATIVE and not allow_stop:
        return "keep_warm", "warm", "", ()
    if backend is BackendKind.PHYSICAL_IOS:
        detail = f"Cooling is unsupported for backend {backend.value!r}"
        return refuse("unsupported", detail, f"{detail}.")
    if driver is None:
        return refuse(
            "missing_driver",
            f"Cannot cool {device_name!r}: no driver available for backend {backend.value!r}.",
            f"No driver registered for backend {backend.value!r}.",
        )
    stop = getattr(driver, "stop_device", None)
    if backend is BackendKind.ANDROID and not callable_declares_kwarg(stop, "expected_serials"):
        return refuse(
            "unsupported_serial_binding",
            f"Cannot cool Android AVD {device_name!r}: driver stop_device does not support "
            "expected_serials binding.",
            f"Android driver for {device_name!r} does not declare expected_serials on "
            "stop_device; refusing unbound AVD-name stop.",
        )
    if backend is BackendKind.LINUX_X86SIM:
        if callable(getattr(driver, "freeze_device", None)):
            return "freeze", "frozen", "", ()
        if is_default_builtin or isinstance(driver, LinuxX86SimDriver):
            return "turbo_freeze", "frozen", "", ()
        if not (allow_stop and callable(stop)):
            return refuse(
                "unsupported",
                f"Cannot freeze x86sim device {device_name!r}: driver does not expose "
                "freeze_device.",
                f"x86sim driver does not expose freeze_device for {device_name!r}.",
            )
    if backend is BackendKind.LINUX_KVM_VM:
        if callable(getattr(driver, "standby_device", None)):
            return "standby", "standby", "", ()
        if is_default_builtin and isinstance(driver, LinuxKvmVmDriver):
            return "vm_manager_standby", "standby", "", ()
        if callable_accepts_kwarg(stop, "standby"):
            return "stop_standby", "standby", "", ()
        if not (allow_stop and callable(stop)):
            return refuse(
                "unsupported",
                f"Cannot place KVM VM {device_name!r} into standby: driver does not expose "
                "standby_device (pass allow_stop=True to stop).",
                f"KVM driver does not expose standby_device for {device_name!r}; pass "
                "allow_stop=True to stop instead.",
            )
    return "stop", "cold", "", ()


def select_cool_primary_slot(
    snapshot: WarmPoolSnapshot,
    matched_slots: list[WarmPoolSlot],
    *,
    clean_backend: BackendKind,
    clean_name: str,
    preferred_slot_id: str | None,
) -> tuple[WarmPoolSlot | None, list[WarmPoolSlot]]:
    """Select the primary cooling target slot while preserving ALL matched slots for guards.

    CodeRabbit R17 #6: When ``release_warm_slot`` retries cooling, bind reservation and commit
    strictly to ``preferred_slot_id`` even if another alias-matched row sorts earlier (e.g.
    ``alpha`` before ``f1111111-...``). Otherwise prefer the exact requested slot ID.
    """
    if preferred_slot_id is not None:
        for slot in matched_slots:
            if slot.slot_id == preferred_slot_id:
                return slot, matched_slots
        for slot in snapshot.slots:
            if slot.backend is clean_backend and slot.slot_id == preferred_slot_id:
                return slot, [slot, *matched_slots]
    exact_id = canonical_slot_id(clean_backend, clean_name)
    for slot in matched_slots:
        if slot.slot_id == exact_id:
            return slot, matched_slots
    return (matched_slots[0] if matched_slots else None), matched_slots


def next_cool_freeze_refs(
    cur_slot: WarmPoolSlot,
    *,
    clean_backend: BackendKind,
    cool_froze_x86sim: bool,
    dispatch_device_name: str,
    dispatched_uuid: str | None,
    confirmed_uuid: str | None = None,
) -> FreezeRecordRefs:
    """Retain prior recovery evidence and record the confirmed owner after cooling."""
    if clean_backend is not BackendKind.LINUX_X86SIM:
        return FreezeRecordRefs()
    if not cool_froze_x86sim:
        return cur_slot.freeze_refs()
    new_basename = valid_freeze_record_basename(f"{dispatch_device_name}.json")
    next_tracked, merge_overflow = merge_tracked_freeze_basenames(
        cur_slot.tracked_freeze_record_basenames,
        (
            f"{cur_slot.freeze_record_name}.json"
            if cur_slot.freeze_record_name is not None
            else None,
            cur_slot.freeze_record_basename,
            new_basename,
        ),
    )
    effective_owner_uuid = confirmed_uuid if confirmed_uuid is not None else dispatched_uuid
    new_owner: dict[str, str | None] = (
        {new_basename: effective_owner_uuid}
        if new_basename is not None and effective_owner_uuid is not None
        else {}
    )
    next_owners = override_tracked_freeze_owners(
        next_tracked,
        dict(cur_slot.tracked_freeze_record_owners),
        new_owner,
    )
    next_overflow = bool(cur_slot.tracked_freeze_records_overflow or merge_overflow)
    return FreezeRecordRefs(
        dispatch_device_name, new_basename, next_tracked, next_owners, next_overflow
    )


def without_reservation(slot: WarmPoolSlot) -> WarmPoolSlot:
    """The next revision of a slot, with no lease and no operation in flight."""
    return replace(
        slot,
        lease_owner=None,
        lease_id=None,
        lease_expires_at=None,
        pending_op=None,
        pending_op_id=None,
        pending_op_pid=None,
        pending_op_host=None,
        revision=slot.revision + 1,
    )


def plan_cool_commit(
    slot: WarmPoolSlot,
    *,
    state: str,
    completed: bool,
    refs: FreezeRecordRefs,
    observed_at: str,
    error: str | None,
) -> WarmPoolSlot:
    """Release the reservation, retaining retry authority until cooling is confirmed."""
    return replace(
        without_reservation(slot),
        state=state,
        identity_unresolved=slot.identity_unresolved
        or slot_aliases_have_multiple_uuids(slot.backend, (slot.device_name, *slot.aliases)),
        cooling_pending=slot.cooling_pending and not completed,
        late_cool_eligible=slot.late_cool_eligible and not completed,
        freeze_record_name=refs.name,
        freeze_record_basename=refs.basename,
        tracked_freeze_record_basenames=refs.tracked_basenames,
        tracked_freeze_record_owners=refs.tracked_owners,
        tracked_freeze_records_overflow=refs.overflow,
        updated_at=observed_at,
        last_error=error,
    )


@dataclass(frozen=True)
class CoolTarget:
    """Keep pre-reservation coverage separate from the UUID used for the effect."""

    stored_uuids: frozenset[str]
    expected_x86sim_uuid: str | None


def resolve_cool_target(
    backend: BackendKind,
    slot: WarmPoolSlot | None,
    probe: LiveDeviceProbe,
    direct_uuid: str | None,
) -> CoolTarget:
    stored = (
        frozenset(u for a in slot.all_aliases() if (u := extract_uuid(a)) is not None)
        if slot is not None and backend in ALIAS_CAPABLE_BACKENDS
        else frozenset()
    )
    expected = None
    if backend is BackendKind.LINUX_X86SIM:
        expected = probe.inventory_confirmed_uuid or (
            next(iter(stored)) if len(stored) == 1 else direct_uuid
        )
    return CoolTarget(stored, expected)


def plan_cool_reservation(
    slot: WarmPoolSlot | None,
    target: CoolTarget,
    probe: LiveDeviceProbe,
    *,
    backend: BackendKind,
    slot_id: str,
    device_name: str,
    persistent_aliases: tuple[str, ...],
    op_id: str,
    pid: int,
    host: str,
    now_iso: str,
) -> WarmPoolSlot:
    """Reserve cooling without consuming release rights or losing journal evidence."""
    final_uuids = (
        frozenset(
            u for a in (device_name, *persistent_aliases) if (u := extract_uuid(a)) is not None
        )
        if backend in ALIAS_CAPABLE_BACKENDS
        else frozenset()
    )
    preserve = should_preserve_pending_cool_aliases(
        backend,
        slot,
        pre_cool_slot_uuids=target.stored_uuids,
        final_persistent_uuids=final_uuids,
    )
    aliases = slot.aliases if preserve and slot is not None else persistent_aliases
    names = (device_name, *aliases)
    unresolved = preserve or slot_aliases_have_multiple_uuids(backend, names)
    if not unresolved and slot is not None and slot.identity_unresolved:
        unresolved = not (
            slot_aliases_uniquely_identify_uuid(
                backend,
                names,
                probe.inventory_confirmed_uuid,
                ambiguous_display_name=probe.ambiguous_display_name,
            )
            or probe_uniquely_confirms_android_running(
                backend,
                probe_error=probe.probe_error,
                ambiguous_display_name=probe.ambiguous_display_name,
                live_state=probe.live_state,
                live_ephemeral_aliases=probe.live_ephemeral_aliases,
            )
        )
    previous = slot or WarmPoolSlot(slot_id, device_name, backend, updated_at=now_iso)
    return replace(
        previous,
        slot_id=slot_id,
        device_name=device_name,
        backend=backend,
        state="cooling",
        lease_owner=None,
        lease_id=None,
        lease_expires_at=None,
        pending_op="cooling",
        pending_op_id=op_id,
        pending_op_pid=pid,
        pending_op_host=host,
        revision=previous.revision + 1,
        aliases=aliases,
        identity_unresolved=unresolved,
        updated_at=now_iso,
        last_error=None,
        tracked_freeze_records_overflow=backend is BackendKind.LINUX_X86SIM
        and (previous.tracked_freeze_records_overflow or probe.tracked_freeze_records_overflow),
    )

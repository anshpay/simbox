"""Choose backend cooling operations and account for the devices they covered."""

from __future__ import annotations

import inspect
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from simbox.fabric.drivers import LinuxKvmVmDriver, LinuxX86SimDriver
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


def cool_covered_primary_slot(
    *,
    backend: BackendKind,
    selected_op: str,
    pre_cool_slot_uuids: frozenset[str],
    cur_slot_uuids: frozenset[str],
    last_released_uuid: str | None,
    has_pending_release_cool: bool,
    dispatched_uuid: str | None,
    backend_data: Mapping[str, Any] | None,
) -> bool:
    """Return True only when the cooling operation covered the primary row's target identity."""
    if backend in UUID_SIMULATOR_BACKENDS:
        return (
            len(pre_cool_slot_uuids) == 1
            and len(cur_slot_uuids) == 1
            and pre_cool_slot_uuids == cur_slot_uuids
            and dispatched_uuid is not None
            and dispatched_uuid in cur_slot_uuids
        )
    if backend is BackendKind.LINUX_X86SIM:
        bound_uuids = set(pre_cool_slot_uuids) | set(cur_slot_uuids)
        if has_pending_release_cool and last_released_uuid is not None:
            extracted = extract_uuid(last_released_uuid)
            if extracted is not None:
                bound_uuids.add(extracted)
        confirmed_uuids = extract_backend_confirmed_uuids(backend_data)
        if not bound_uuids:
            return len(confirmed_uuids) <= 1
        if len(confirmed_uuids) == 1:
            effective_uuid: str | None = next(iter(confirmed_uuids))
        elif not confirmed_uuids and selected_op == "stop":
            effective_uuid = dispatched_uuid
        else:
            effective_uuid = None
        return (
            len(bound_uuids) == 1 and effective_uuid is not None and effective_uuid in bound_uuids
        )
    return True


def resolve_cool_committed_state(
    *,
    backend: BackendKind,
    final_state: str,
    backend_stop_ok: bool,
    cool_covered_primary: bool,
) -> str:
    """Invalidate cached warm readiness when a UUID-bound x86sim cool is unconfirmed."""
    if (
        backend is BackendKind.LINUX_X86SIM
        and backend_stop_ok
        and final_state in COOLED_STATES
        and not cool_covered_primary
    ):
        return "cold"
    return final_state


def apply_unconfirmed_cool_outcome(
    *,
    backend: BackendKind,
    target_device_name: str,
    target_slot_id: str,
    dispatch_device_name: str,
    selected_op: str,
    cooling_pending: bool,
    late_cool_eligible: bool,
    backend_stop_ok: bool,
    final_state: str,
    cool_covered_primary: bool,
    guard_lost: bool,
    backend_detail: str,
    result_ok: bool,
    result_transition: str,
    result_detail: str,
    result_warnings: list[str],
    out_data: dict[str, Any],
) -> tuple[bool, str, str]:
    """Report an incomplete outcome when a UUID-bound x86sim cool did not confirm its target."""
    if not (
        backend is BackendKind.LINUX_X86SIM
        and backend_stop_ok
        and final_state in COOLED_STATES
        and not cool_covered_primary
    ):
        return result_ok, result_transition, result_detail
    manual_recovery = selected_op in {"freeze", "turbo_freeze"}
    out_data["backend_cool_ok"] = True
    out_data["identity_unconfirmed"] = True
    if manual_recovery:
        out_data["manual_recovery_required"] = True
    if guard_lost:
        return result_ok, result_transition, result_detail
    marker_phrase = (
        "cooldown remains pending"
        if cooling_pending
        else ("late-cool eligibility remains active" if late_cool_eligible else "")
    )
    if marker_phrase:
        if manual_recovery:
            warn_text = (
                f"Cooling for {target_slot_id!r} did not confirm the target UUID; "
                f"{marker_phrase} and requires manual recovery "
                f"(verify device identity before thawing {dispatch_device_name!r})."
            )
            detail_text = (
                f"Cooling action succeeded for {target_device_name!r}, but backend did not "
                f"confirm target UUID ({backend_detail}); {marker_phrase} and "
                "requires manual recovery (verify device identity before running "
                f"'simbox turbo thaw {dispatch_device_name}')."
            )
        else:
            warn_text = (
                f"Cooling for {target_slot_id!r} did not confirm the target UUID; {marker_phrase}."
            )
            detail_text = (
                f"Cooling action succeeded for {target_device_name!r}, but backend did not "
                f"confirm target UUID ({backend_detail}); {marker_phrase}."
            )
    elif manual_recovery:
        warn_text = (
            f"Cooling for {target_slot_id!r} did not confirm the target UUID; "
            "manual recovery required "
            f"(verify device identity before thawing {dispatch_device_name!r})."
        )
        detail_text = (
            f"Cooling action succeeded for {target_device_name!r}, but backend did not "
            f"confirm target UUID ({backend_detail}); manual recovery required "
            f"(verify device identity before running 'simbox turbo thaw {dispatch_device_name}')."
        )
    else:
        warn_text = f"Cooling for {target_slot_id!r} did not confirm the target UUID."
        detail_text = (
            f"Cooling action succeeded for {target_device_name!r}, but backend did not "
            f"confirm target UUID ({backend_detail})."
        )
    result_warnings.append(sanitize_warning(warn_text))
    return False, "identity_unresolved", sanitize_detail(detail_text)


def retire_completed_cool_siblings(
    snapshot: WarmPoolSnapshot,
    completed_slot: WarmPoolSlot,
    *,
    backend_stop_ok: bool,
    final_state: str,
    selected_op: str,
    dispatched_uuid: str | None,
    backend_data: Mapping[str, Any] | None,
    now: datetime,
    now_iso: str,
) -> WarmPoolSnapshot:
    """Retire pending/late-cooling authority on inactive siblings for the stopped UUID."""
    backend = completed_slot.backend
    if (
        not backend_stop_ok
        or final_state not in COOLED_STATES
        or backend not in ALIAS_CAPABLE_BACKENDS
    ):
        return snapshot
    stopped_uuid: str | None = None
    if backend in UUID_SIMULATOR_BACKENDS:
        stopped_uuid = dispatched_uuid
    elif backend is BackendKind.LINUX_X86SIM:
        confirmed_uuids = extract_backend_confirmed_uuids(backend_data)
        if len(confirmed_uuids) == 1:
            stopped_uuid = next(iter(confirmed_uuids))
        elif not confirmed_uuids and selected_op == "stop":
            stopped_uuid = dispatched_uuid
    if stopped_uuid is None:
        return snapshot
    updated_slots: list[WarmPoolSlot] = []
    changed = False
    for slot in snapshot.slots:
        if (
            slot.slot_id != completed_slot.slot_id
            and slot.backend in ALIAS_CAPABLE_BACKENDS
            and (slot.cooling_pending or slot.late_cool_eligible)
            and not slot.identity_unresolved
            and not slot.is_actively_leased(now=now)
            and not slot_aliases_have_multiple_uuids(slot.backend, slot.all_aliases())
            and slot.canonical_uuid() == stopped_uuid
        ):
            updated_slots.append(
                replace(
                    slot,
                    cooling_pending=False,
                    late_cool_eligible=False,
                    last_error=None if slot.cooling_pending else slot.last_error,
                    revision=slot.revision + 1,
                    updated_at=now_iso,
                )
            )
            changed = True
        else:
            updated_slots.append(slot)
    if not changed:
        return snapshot
    return replace(
        snapshot,
        updated_at=now_iso,
        slots=tuple(updated_slots),
    )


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
    """Select the single authoritative cooling operation for BOTH dry-run and real dispatch.

    Returns ``(op_kind, predicted_state, refusal_detail, refusal_warnings)``.
    ``op_kind`` is one of ``"freeze"``, ``"turbo_freeze"``, ``"standby"``,
    ``"vm_manager_standby"``, ``"stop_standby"``, ``"suspend"``, ``"stop"``,
    ``"keep_warm"``, ``"missing_driver"``, ``"noop_no_suspend"``, ``"unsupported"``.
    """
    if backend is BackendKind.EXTERNAL_INTEROP:
        if not allow_stop:
            warn = sanitize_warning(
                f"Cooling {backend.value!r} requires allow_stop=True for {device_name!r}."
            )
            return (
                "unsupported",
                "cold",
                f"Cooling is unsupported for backend {backend.value!r} without allow_stop=True.",
                (warn,),
            )
        if driver is None:
            warn = sanitize_warning(f"No driver registered for backend {backend.value!r}.")
            return (
                "missing_driver",
                "cold",
                f"Cannot cool {device_name!r}: no driver available for backend {backend.value!r}.",
                (warn,),
            )
        return "stop", "cold", "", ()

    if backend is BackendKind.MAC_NATIVE:
        if not allow_stop:
            return "keep_warm", "warm", "", ()
        if driver is None:
            warn = sanitize_warning(f"No driver registered for backend {backend.value!r}.")
            return (
                "missing_driver",
                "cold",
                f"Cannot cool {device_name!r}: no driver available for backend {backend.value!r}.",
                (warn,),
            )
        return "stop", "cold", "", ()

    if backend is BackendKind.ANDROID:
        if driver is None:
            warn = sanitize_warning(f"No driver registered for backend {backend.value!r}.")
            return (
                "missing_driver",
                "cold",
                f"Cannot cool {device_name!r}: no driver available for backend {backend.value!r}.",
                (warn,),
            )
        if not callable_declares_kwarg(getattr(driver, "stop_device", None), "expected_serials"):
            warn = sanitize_warning(
                f"Android driver for {device_name!r} does not declare expected_serials on "
                "stop_device; refusing unbound AVD-name stop."
            )
            return (
                "unsupported_serial_binding",
                "cold",
                f"Cannot cool Android AVD {device_name!r}: driver stop_device does not support "
                "expected_serials binding.",
                (warn,),
            )
        return "stop", "cold", "", ()

    if backend is BackendKind.MAC_TART_VM:
        if driver is None:
            warn = sanitize_warning(f"No driver registered for backend {backend.value!r}.")
            return (
                "missing_driver",
                "cold",
                f"Cannot cool {device_name!r}: no driver available for backend {backend.value!r}.",
                (warn,),
            )
        if callable(getattr(driver, "suspend_device", None)):
            return "suspend", "standby", "", ()
        if allow_stop:
            return "stop", "cold", "", ()
        warn = sanitize_warning(
            f"mac-tart-vm driver does not expose suspend_device for {device_name!r}; "
            "pass allow_stop=True to stop instead."
        )
        return (
            "noop_no_suspend",
            "cold",
            f"Cannot suspend Tart VM {device_name!r}: driver does not expose suspend_device "
            "(pass allow_stop=True to stop).",
            (warn,),
        )

    if backend is BackendKind.LINUX_X86SIM:
        if driver is None:
            warn = sanitize_warning(f"No driver registered for backend {backend.value!r}.")
            return (
                "missing_driver",
                "cold",
                f"Cannot cool {device_name!r}: no driver available for backend {backend.value!r}.",
                (warn,),
            )
        if callable(getattr(driver, "freeze_device", None)):
            return "freeze", "frozen", "", ()
        if is_default_builtin or isinstance(driver, LinuxX86SimDriver):
            return "turbo_freeze", "frozen", "", ()
        if allow_stop and callable(getattr(driver, "stop_device", None)):
            return "stop", "cold", "", ()
        warn = sanitize_warning(f"x86sim driver does not expose freeze_device for {device_name!r}.")
        return (
            "unsupported",
            "cold",
            f"Cannot freeze x86sim device {device_name!r}: driver does not expose freeze_device.",
            (warn,),
        )

    if backend is BackendKind.LINUX_KVM_VM:
        if driver is None:
            warn = sanitize_warning(f"No driver registered for backend {backend.value!r}.")
            return (
                "missing_driver",
                "cold",
                f"Cannot cool {device_name!r}: no driver available for backend {backend.value!r}.",
                (warn,),
            )
        if callable(getattr(driver, "standby_device", None)):
            return "standby", "standby", "", ()
        if is_default_builtin and isinstance(driver, LinuxKvmVmDriver):
            return "vm_manager_standby", "standby", "", ()
        stop_fn = getattr(driver, "stop_device", None)
        if callable(stop_fn) and callable_accepts_kwarg(stop_fn, "standby"):
            return "stop_standby", "standby", "", ()
        if allow_stop and callable(stop_fn):
            return "stop", "cold", "", ()
        warn = sanitize_warning(
            f"KVM driver does not expose standby_device for {device_name!r}; pass allow_stop=True "
            "to stop instead."
        )
        return (
            "unsupported",
            "cold",
            f"Cannot place KVM VM {device_name!r} into standby: driver does not expose "
            "standby_device (pass allow_stop=True to stop).",
            (warn,),
        )

    warn = sanitize_warning(f"Cooling is unsupported for backend {backend.value!r}.")
    return "unsupported", "cold", f"Cooling is unsupported for backend {backend.value!r}", (warn,)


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


def apply_x86sim_cool_mismatch_invalidation(
    clean_backend: BackendKind,
    *,
    ok: bool,
    final_state: str,
    transition: str,
    extra_data: Mapping[str, Any],
) -> tuple[str, str]:
    if (
        not ok
        and clean_backend is BackendKind.LINUX_X86SIM
        and (extra_data.get("identity_mismatch") is True or transition == "identity_mismatch")
    ):
        return "cold", "identity_mismatch"
    return final_state, transition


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
        slot,
        state=state,
        lease_owner=None,
        lease_id=None,
        lease_expires_at=None,
        pending_op=None,
        pending_op_id=None,
        pending_op_pid=None,
        pending_op_host=None,
        revision=slot.revision + 1,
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

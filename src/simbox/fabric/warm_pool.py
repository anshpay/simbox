"""Cross-process warm pool scheduler with atomic persistence, crash recovery, and lease guards."""

from __future__ import annotations

import contextlib
import errno
import os
import secrets
import socket
import subprocess
import threading
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import simbox.fabric.warm_pool_index as warm_pool_index
from simbox.core.validate import (
    validate_int_range,
)
from simbox.errors import FabricError, SimboxError
from simbox.fabric.drivers import LinuxKvmVmDriver, LinuxX86SimDriver, build_default_registry
from simbox.fabric.interop import (
    SimlockCoolingBarrier,
    SimlockLease,
    acquire_simlock_cooling_barrier,
    acquire_simlock_lease,
    find_held_simlock_cooling_barriers,
    list_simlock_leases,
    release_simlock_lease,
)
from simbox.fabric.models import (
    MAX_DETAIL_LENGTH,
    BackendKind,
    DriverActionResult,
    canonical_simlock_resource_key,
    is_android_transient_serial,
    is_uuid_identifier,
    validate_fabric_slug,
)
from simbox.fabric.protocol import (
    DriverRegistry,
    SimboxDriver,
    call_driver_stop_device,
    sanitize_detail,
    sanitize_json_data,
    sanitize_warning,
    stop_selector_keywords,
    utc_now_iso,
    validate_driver_device_name,
    validate_driver_preset,
)
from simbox.fabric.warm_pool_cooldown import (
    apply_unconfirmed_cool_outcome as _apply_unconfirmed_cool_outcome,
)
from simbox.fabric.warm_pool_cooldown import (
    apply_x86sim_cool_mismatch_invalidation as _apply_x86sim_cool_mismatch_invalidation,
)
from simbox.fabric.warm_pool_cooldown import callable_accepts_kwarg as _callable_accepts_kwarg
from simbox.fabric.warm_pool_cooldown import callable_declares_kwarg as _callable_declares_kwarg
from simbox.fabric.warm_pool_cooldown import cool_covered_primary_slot as _cool_covered_primary_slot
from simbox.fabric.warm_pool_cooldown import (
    extract_backend_confirmed_uuids as _extract_backend_confirmed_uuids,
)
from simbox.fabric.warm_pool_cooldown import (
    next_cool_freeze_refs,
    plan_cool_commit,
)
from simbox.fabric.warm_pool_cooldown import (
    plan_cool_reservation as _plan_cool_reservation,
)
from simbox.fabric.warm_pool_cooldown import (
    resolve_cool_committed_state as _resolve_cool_committed_state,
)
from simbox.fabric.warm_pool_cooldown import (
    resolve_cool_target as _resolve_cool_target,
)
from simbox.fabric.warm_pool_cooldown import (
    retire_completed_cool_siblings as _retire_completed_cool_siblings,
)
from simbox.fabric.warm_pool_cooldown import select_cool_operation as _select_cool_operation
from simbox.fabric.warm_pool_cooldown import select_cool_primary_slot as _select_cool_primary_slot
from simbox.fabric.warm_pool_freeze import FreezeRecordRefs
from simbox.fabric.warm_pool_freeze import X86SimFreezeCheckResult as _X86SimFreezeCheckResult
from simbox.fabric.warm_pool_freeze import (
    filter_tracked_basenames_for_uuids as _filter_tracked_basenames_for_uuids,
)
from simbox.fabric.warm_pool_freeze import filter_tracked_owners as _filter_tracked_owners
from simbox.fabric.warm_pool_freeze import (
    merge_tracked_freeze_basenames as _merge_tracked_freeze_basenames,
)
from simbox.fabric.warm_pool_freeze import (
    override_tracked_freeze_owners as _override_tracked_freeze_owners,
)
from simbox.fabric.warm_pool_freeze import valid_freeze_record_name as _valid_freeze_record_name
from simbox.fabric.warm_pool_identity import ALIAS_CAPABLE_BACKENDS as _ALIAS_CAPABLE_BACKENDS
from simbox.fabric.warm_pool_identity import MAX_ALIASES_PER_SLOT as _MAX_ALIASES_PER_SLOT
from simbox.fabric.warm_pool_identity import UUID_SIMULATOR_BACKENDS as _UUID_SIMULATOR_BACKENDS
from simbox.fabric.warm_pool_identity import (
    extract_live_android_serials as _extract_live_android_serials,
)
from simbox.fabric.warm_pool_identity import extract_uuid as _extract_uuid
from simbox.fabric.warm_pool_identity import merge_aliases as _merge_aliases
from simbox.fabric.warm_pool_identity import normalize_alias_key as _normalize_alias_key
from simbox.fabric.warm_pool_identity import (
    probe_uniquely_confirms_android_running as _probe_uniquely_confirms_android_running,
)
from simbox.fabric.warm_pool_identity import (
    simlock_resource_is_android_serial as _simlock_resource_is_android_serial,
)
from simbox.fabric.warm_pool_identity import (
    slot_aliases_have_multiple_uuids as _slot_aliases_have_multiple_uuids,
)
from simbox.fabric.warm_pool_identity import (
    slot_aliases_uniquely_identify_uuid as _slot_aliases_uniquely_identify_uuid,
)
from simbox.fabric.warm_pool_index import FreezeDirSig as _FreezeDirSig
from simbox.fabric.warm_pool_index import X86SimFreezeIndex as _X86SimFreezeIndex
from simbox.fabric.warm_pool_index import (
    check_x86sim_freeze_records as _check_x86sim_freeze_records,
)
from simbox.fabric.warm_pool_index import (
    lookup_x86sim_freeze_record_status as _lookup_x86sim_freeze_record_status,
)
from simbox.fabric.warm_pool_index import (
    revalidate_x86sim_freeze_for_reconcile as _revalidate_x86sim_freeze_for_reconcile,
)
from simbox.fabric.warm_pool_index import x86sim_freeze_lock as _x86sim_freeze_lock
from simbox.fabric.warm_pool_leases import LeaseCommit, plan_lease_release, renewable_lease_id
from simbox.fabric.warm_pool_leases import (
    find_cross_backend_uuid_slots as _find_cross_backend_uuid_slots,
)
from simbox.fabric.warm_pool_leases import find_matching_slots as _find_matching_slots
from simbox.fabric.warm_pool_leases import (
    find_unanchored_simulator_lease_conflict as _find_unanchored_simulator_lease_conflict,
)
from simbox.fabric.warm_pool_leases import (
    is_cached_grant_identity_ambiguous as _is_cached_grant_identity_ambiguous,
)
from simbox.fabric.warm_pool_leases import (
    owner_matches_released_slot as _owner_matches_released_slot,
)
from simbox.fabric.warm_pool_leases import plan_blocked_grant as _plan_blocked_grant
from simbox.fabric.warm_pool_leases import plan_cached_grant as _plan_cached_grant
from simbox.fabric.warm_pool_leases import resolve_storage_slot_key as _resolve_storage_slot_key
from simbox.fabric.warm_pool_leases import select_slot_for_release as _select_slot_for_release
from simbox.fabric.warm_pool_leases import upsert_lease_grant as _upsert_lease_grant
from simbox.fabric.warm_pool_leases import upsert_slot as _upsert_slot
from simbox.fabric.warm_pool_models import BACKEND_VALUES as _BACKEND_VALUES
from simbox.fabric.warm_pool_models import MAX_PENDING_OP_PID as _MAX_PENDING_OP_PID
from simbox.fabric.warm_pool_models import (
    VALID_PENDING_OPS,
    VALID_POOL_ACTIONS,
    VALID_RESULT_STATES,
    VALID_SLOT_STATES,
    WARM_POOL_SCHEMA_VERSION,
    WarmPoolActionResult,
    WarmPoolSlot,
    WarmPoolSnapshot,
    canonical_slot_id,
    validate_slot_id,
)
from simbox.fabric.warm_pool_models import LiveDeviceProbe as _LiveDeviceProbe
from simbox.fabric.warm_pool_models import format_utc_iso as _format_utc_iso
from simbox.fabric.warm_pool_models import parse_iso_utc as _parse_iso_utc
from simbox.fabric.warm_pool_models import validate_backend as _validate_backend
from simbox.fabric.warm_pool_models import validate_bool as _validate_bool
from simbox.fabric.warm_pool_persistence import (
    WARM_POOL_LOCK_FILENAME,
    WARM_POOL_STATE_FILENAME,
    load_snapshot_locked,
    save_snapshot_locked,
    warm_pool_lock,
    warm_pool_lock_path,
    warm_pool_state_path,
)
from simbox.fabric.warm_pool_persistence import pool_directory as _fabric_dir
from simbox.fabric.warm_pool_persistence import validate_paths as _validate_paths
from simbox.fabric.warm_pool_probe import InventoryIndex
from simbox.fabric.warm_pool_probe import (
    check_x86sim_cached_grant_freeze as _check_x86sim_cached_grant_freeze,
)
from simbox.fabric.warm_pool_probe import (
    inspect_action_data_identity as _inspect_action_data_identity,
)
from simbox.fabric.warm_pool_probe import (
    inspect_live_device_entries as _inspect_live_device_entries,
)
from simbox.fabric.warm_pool_probe import probe_live_device as _probe_live_device
from simbox.fabric.warm_pool_reconciliation import reconcile_slot
from simbox.fabric.warm_pool_reconciliation import (
    should_retry_or_skip_reconcile_slot as _should_retry_or_skip_reconcile_slot,
)
from simbox.fabric.warm_pool_reconciliation import (
    slot_lifecycle_fingerprint as _slot_lifecycle_fingerprint,
)
from simbox.fabric.warm_pool_transitions import COOLED_STATES as _COOLED_STATES
from simbox.fabric.warm_pool_transitions import (
    INTERRUPTED_COOLING_ERROR_PREFIX as _INTERRUPTED_COOLING_ERROR_PREFIX,
)
from simbox.fabric.warm_pool_transitions import (
    compute_cool_abort_fallback_state as _compute_cool_abort_fallback_state,
)
from simbox.paths import SimboxPaths
from simbox.turbo.client import NativeTurboClient
from simbox.turbo.freeze import (
    FreezeIdentityMismatchError,
    has_unreadable_thaw_intent_dir,
)
from simbox.vm import VmManager

MAX_WARM_POOL_STATE_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_LEASE_TTL_SECONDS = 300
MIN_LEASE_TTL_SECONDS = 5
MAX_LEASE_TTL_SECONDS = 86_400


_COOL_GUARD_OWNER_PREFIX = "simbox-cool-"
_COOL_GUARD_TTL_SECONDS = DEFAULT_LEASE_TTL_SECONDS
_COOL_GUARD_RENEW_INTERVAL_SECONDS = 60.0
_MAX_COOL_PROBE_RETRIES = 3

# In-process registry of currently executing operation IDs so concurrent threads in the
# same PID are recognized as live while aborted/crashed same-PID ops are immediately recoverable.
_ACTIVE_LOCAL_OPS_LOCK = threading.Lock()
_ACTIVE_LOCAL_OP_IDS: set[str] = set()


def _register_local_op(op_id: str) -> None:
    with _ACTIVE_LOCAL_OPS_LOCK:
        _ACTIVE_LOCAL_OP_IDS.add(op_id)


def _unregister_local_op(op_id: str) -> None:
    with _ACTIVE_LOCAL_OPS_LOCK:
        _ACTIVE_LOCAL_OP_IDS.discard(op_id)


def _is_local_op_active(op_id: str) -> bool:
    with _ACTIVE_LOCAL_OPS_LOCK:
        return op_id in _ACTIVE_LOCAL_OP_IDS


def _load_snapshot_locked(paths: SimboxPaths) -> WarmPoolSnapshot:
    return load_snapshot_locked(paths, max_bytes=MAX_WARM_POOL_STATE_BYTES)


def _save_snapshot_locked(paths: SimboxPaths, snapshot: WarmPoolSnapshot) -> None:
    save_snapshot_locked(paths, snapshot, max_bytes=MAX_WARM_POOL_STATE_BYTES)


def _duration_ms(started: float) -> float:
    return round(max(0.0, (time.monotonic() - started) * 1000.0), 2)


# ---------------------------------------------------------------------------
# Operation Ownership & Alias Matching Helpers
# ---------------------------------------------------------------------------


def _abandon_reservation(paths: SimboxPaths, op_id: str) -> None:
    """Release only our operation. Interrupted effects cannot certify readiness."""
    with warm_pool_lock(paths):
        snapshot = _load_snapshot_locked(paths)
        for slot in snapshot.slots:
            if slot.pending_op_id != op_id:
                continue
            error = (
                f"{_INTERRUPTED_COOLING_ERROR_PREFIX} completion unknown."
                if slot.pending_op == "cooling"
                else "Interrupted warming operation."
            )
            recovered = replace(
                slot,
                state="cold",
                pending_op=None,
                pending_op_id=None,
                pending_op_host=None,
                pending_op_pid=None,
                last_error=error,
                updated_at=utc_now_iso(),
                revision=slot.revision + 1,
            )
            _save_snapshot_locked(paths, _upsert_slot(snapshot, recovered))
            return


def _abandon_reservation_safe(
    paths: SimboxPaths,
    op_id: str,
    *,
    reserved: bool,
    heartbeat: Any = None,
) -> None:
    """Stop any active lease heartbeat and best-effort abandon our pending op."""
    if heartbeat is not None:
        heartbeat.stop()
    if reserved:
        with contextlib.suppress(SimboxError, OSError):
            _abandon_reservation(paths, op_id)


def _is_pending_op_owner_alive(slot: WarmPoolSlot) -> bool:
    """Return True if ``slot.pending_op`` is owned by a live process/operation."""
    if slot.pending_op is None:
        return False
    pid = slot.pending_op_pid
    if pid is None or pid < 1 or pid > _MAX_PENDING_OP_PID:
        # Legacy/abandoned marker without a valid owner PID is eligible for recovery.
        return False
    local_host = socket.gethostname()
    if slot.pending_op_host is not None and slot.pending_op_host != local_host:
        # Fail closed for remote-host operations whose PID cannot be probed locally.
        return True
    if pid == os.getpid():
        # Same process: distinguish a concurrent live thread from an aborted/crashed op.
        if slot.pending_op_id is not None:
            return _is_local_op_active(slot.pending_op_id)
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OverflowError:
        return False
    except OSError as exc:
        return exc.errno != errno.ESRCH
    return True


def _apply_unrelated_freeze_conflict(
    paths: SimboxPaths,
    *,
    backend: BackendKind,
    selected_op: str,
    target_slot_id: str,
    dispatch_device_name: str,
    cur_slot: WarmPoolSlot,
    backend_stop_ok: bool,
    guard_lost: bool,
    result_detail: str,
    result_warnings: list[str],
    out_data: dict[str, Any],
) -> str:
    """Clarify detail when an x86sim freeze fails due to a valid freeze record for another UUID."""
    if backend_stop_ok:
        return result_detail
    blocking_uuid = _detect_unrelated_x86sim_freeze_conflict(
        paths,
        backend=backend,
        selected_op=selected_op,
        detail=result_detail,
        target_slot=cur_slot,
        dispatch_name=dispatch_device_name,
    )
    if blocking_uuid is None:
        return result_detail
    out_data["unrelated_freeze_record"] = True
    out_data["blocking_freeze_uuid"] = blocking_uuid
    if guard_lost:
        return result_detail
    warn_text = (
        f"Cooling for {target_slot_id!r} is blocked by an unrelated freeze record for "
        f"UUID {blocking_uuid}; an operator must inspect and resolve that record first."
    )
    detail_text = (
        f"Native device {dispatch_device_name!r} is already recorded as frozen for another "
        f"UUID ({blocking_uuid}); unrelated freeze record blocks cooling for {target_slot_id!r} "
        "— an operator must inspect and resolve that record first."
    )
    result_warnings.append(sanitize_warning(warn_text))
    return sanitize_detail(detail_text)


def _detect_unrelated_x86sim_freeze_conflict(
    paths: SimboxPaths,
    *,
    backend: BackendKind,
    selected_op: object,
    detail: str,
    target_slot: WarmPoolSlot | None,
    dispatch_name: str,
) -> str | None:
    """Return the blocking UUID if a freeze failed due to a valid record for a different UUID."""
    if (
        backend is not BackendKind.LINUX_X86SIM
        or selected_op not in {"freeze", "turbo_freeze"}
        or "already recorded as frozen" not in detail.lower()
    ):
        return None
    target_slot_uuids = (
        frozenset(u for a in target_slot.all_aliases() if (u := _extract_uuid(a)) is not None)
        if target_slot is not None
        else frozenset()
    )
    if not target_slot_uuids:
        return None
    rec_exists, _confirmed_valid, owner_uuid, _read_error = _lookup_x86sim_freeze_record_status(
        paths, dispatch_name
    )
    if rec_exists and owner_uuid is not None and owner_uuid not in target_slot_uuids:
        return owner_uuid
    return None


def _resolve_release_manual_recovery(
    paths: SimboxPaths,
    *,
    backend: BackendKind,
    cool_res: WarmPoolActionResult,
    cool_completed: bool,
    cool_target_slot: WarmPoolSlot | None,
    cool_dispatch_name: str,
) -> bool:
    """Return True only when release-driven x86sim cooling requires manual thaw recovery."""
    if (
        bool(cool_res.data.get("stale_release"))
        or bool(cool_res.data.get("unrelated_freeze_record"))
        or cool_res.ok
        or cool_completed
        or backend is not BackendKind.LINUX_X86SIM
        or cool_res.data.get("selected_op") not in {"freeze", "turbo_freeze"}
    ):
        return False
    if bool(cool_res.data.get("manual_recovery_required")):
        return True
    prior_manual_recovery = bool(
        cool_target_slot is not None
        and cool_target_slot.last_error is not None
        and "manual recovery" in cool_target_slot.last_error.lower()
    )
    already_frozen_hit = "already recorded as frozen" in cool_res.detail.lower()
    if not (prior_manual_recovery or already_frozen_hit):
        return False
    target_slot_uuids = (
        frozenset(u for a in cool_target_slot.all_aliases() if (u := _extract_uuid(a)) is not None)
        if cool_target_slot is not None
        else frozenset()
    )
    dispatch_target = cool_res.data.get("dispatch_device")
    check_name = (
        dispatch_target
        if isinstance(dispatch_target, str) and dispatch_target.strip()
        else cool_dispatch_name
    )
    rec_exists, _confirmed_valid, owner_uuid, _read_error = _lookup_x86sim_freeze_record_status(
        paths, check_name
    )
    return bool(
        rec_exists
        and (owner_uuid is None or (bool(target_slot_uuids) and owner_uuid in target_slot_uuids))
    )


# ---------------------------------------------------------------------------
# Driver Resolution & Live State / Alias Inspection
# ---------------------------------------------------------------------------


def _resolve_driver(
    paths: SimboxPaths,
    backend: BackendKind,
    *,
    driver: SimboxDriver | Any | None = None,
    registry: DriverRegistry | None = None,
) -> tuple[Any | None, bool]:
    """Return ``(resolved_driver, is_default_builtin)`` for ``backend``."""
    if driver is not None:
        return driver, False
    if registry is not None:
        if not isinstance(registry, DriverRegistry):
            raise FabricError(f"registry must be a DriverRegistry, got {type(registry).__name__}")
        if registry.has(backend):
            return registry.get(backend), False
        return None, False
    default_registry = build_default_registry(paths)
    if default_registry.has(backend):
        return default_registry.get(backend), True
    return None, False


def _interpret_driver_outcome(
    raw: Any,
    *,
    default_ok_detail: str,
    default_fail_detail: str,
) -> tuple[bool, str, dict[str, Any]]:
    """Normalize a ``DriverActionResult``, mapping, or backend result object."""
    if isinstance(raw, DriverActionResult):
        return raw.ok, sanitize_detail(raw.detail), dict(raw.data)
    if isinstance(raw, Mapping):
        ok_val = raw.get("ok")
        ok = ok_val is True if isinstance(ok_val, bool) else True
        if raw.get("stale_record_retired") is True or raw.get("stale") is True:
            ok = False
        detail_raw = raw.get("detail") or raw.get("error") or raw.get("message")
        detail = (
            sanitize_detail(str(detail_raw))
            if isinstance(detail_raw, str) and detail_raw.strip()
            else (default_ok_detail if ok else default_fail_detail)
        )
        return ok, detail, sanitize_json_data(dict(raw))
    if hasattr(raw, "to_dict") and callable(raw.to_dict):
        converted = raw.to_dict()
        data = sanitize_json_data(dict(converted)) if isinstance(converted, Mapping) else {}
        return True, default_ok_detail, data
    return True, default_ok_detail, {}


def _normalize_simlock_resource_key(
    resource: str,
    *,
    backend: BackendKind | None = None,
) -> str:
    if ":" in resource:
        prefix, suffix = resource.split(":", 1)
        prefix_lower = prefix.lower()
        if prefix_lower in _BACKEND_VALUES:
            return (
                f"{prefix_lower}:{_normalize_alias_key(suffix, backend=BackendKind(prefix_lower))}"
            )
        return f"{prefix}:{_normalize_alias_key(suffix, backend=backend)}"
    # CodeRabbit R28 #4 & R29 #7: Bare built-in simlock resources always map through the shared
    # canonical_simlock_resource_key helper from simbox.fabric.models!
    return canonical_simlock_resource_key(resource)


def _list_active_simlock_leases(paths: SimboxPaths, *, now: datetime) -> tuple[SimlockLease, ...]:
    """Return all active, non-expired ``simlock`` leases on ``paths``."""
    active: list[SimlockLease] = []
    for lease in list_simlock_leases(paths=paths):
        if lease.expired or not lease.active:
            continue
        exp = _parse_iso_utc(lease.expires_at)
        if exp is not None and exp <= now:
            continue
        active.append(lease)
    return tuple(active)


def _find_active_simlock_leases(
    paths: SimboxPaths,
    *,
    aliases: Iterable[str],
    backend: BackendKind,
    now: datetime,
    active_leases: Sequence[SimlockLease] | None = None,
    extra_live_aliases: Iterable[str] = (),
    durable_selector: str | None = None,
) -> tuple[SimlockLease, ...]:
    """Return ALL active non-expired ``simlock`` leases matching any alias or ``backend:alias``.

    Persisted/stale Android transient serials in ``aliases`` are skipped, whereas live
    current-operation serials supplied via ``extra_live_aliases`` and an explicit
    ``durable_selector`` (e.g. a serial-shaped AVD name) ARE checked.
    """
    candidate_keys: set[str] = set()
    durable_key = (
        _normalize_alias_key(durable_selector, backend=backend)
        if isinstance(durable_selector, str) and durable_selector
        else None
    )
    for alias in aliases:
        if not isinstance(alias, str) or not alias:
            continue
        norm_alias = _normalize_alias_key(alias, backend=backend)
        if (
            backend is BackendKind.ANDROID
            and is_android_transient_serial(alias)
            and norm_alias != durable_key
        ):
            continue
        candidate_keys.add(canonical_simlock_resource_key(alias))
        candidate_keys.add(f"{backend.value}:{norm_alias}")
    if isinstance(durable_selector, str) and durable_selector:
        candidate_keys.add(canonical_simlock_resource_key(durable_selector))
        candidate_keys.add(f"{backend.value}:{durable_key}")
    for live_alias in extra_live_aliases:
        if not isinstance(live_alias, str) or not live_alias:
            continue
        norm_live = _normalize_alias_key(live_alias, backend=backend)
        candidate_keys.add(canonical_simlock_resource_key(live_alias))
        candidate_keys.add(f"{backend.value}:{norm_live}")
    if not candidate_keys:
        return ()
    leases = (
        active_leases if active_leases is not None else _list_active_simlock_leases(paths, now=now)
    )
    matched: list[SimlockLease] = []
    for lease in leases:
        if _normalize_simlock_resource_key(lease.resource, backend=backend) in candidate_keys:
            matched.append(lease)
    return tuple(matched)


def _is_distinct_uuid_cool_guard(
    lease: SimlockLease,
    *,
    snapshot: WarmPoolSnapshot | None,
    backend: BackendKind,
    target_uuid: str | None,
    ambiguous_names: frozenset[str],
) -> bool:
    """Return True if ``lease`` is a cool guard on a shared name for a PROVEN-DISTINCT UUID."""
    if snapshot is None or target_uuid is None or not ambiguous_names:
        return False
    if not lease.owner.startswith(_COOL_GUARD_OWNER_PREFIX):
        return False
    res_key = _normalize_simlock_resource_key(lease.resource, backend=backend)
    if ":" in res_key:
        res_key = res_key.split(":", 1)[1]
        matches_ambiguous = res_key in ambiguous_names
    else:
        matches_ambiguous = res_key in ambiguous_names or res_key in {
            canonical_simlock_resource_key(name) for name in ambiguous_names
        }
    if not matches_ambiguous:
        return False
    op_id = lease.owner.removeprefix(_COOL_GUARD_OWNER_PREFIX)
    if not op_id:
        return False
    for slot in snapshot.slots:
        if slot.backend is backend and slot.pending_op == "cooling" and slot.pending_op_id == op_id:
            slot_uuid = slot.canonical_uuid()
            return slot_uuid is not None and slot_uuid != target_uuid
    return False


def _is_distinct_uuid_cool_barrier(
    resource: str,
    *,
    op_id: str,
    snapshot: WarmPoolSnapshot | None,
    backend: BackendKind,
    target_uuid: str | None,
    ambiguous_names: frozenset[str],
) -> bool:
    """Return True if a held cooling barrier on ``resource`` is for a PROVEN-DISTINCT UUID."""
    if snapshot is None or target_uuid is None or not ambiguous_names or not op_id:
        return False
    if is_uuid_identifier(resource):
        return False
    res_key = _normalize_simlock_resource_key(resource, backend=backend)
    if ":" in res_key:
        res_key = res_key.split(":", 1)[1]
        matches_ambiguous = res_key in ambiguous_names
    else:
        matches_ambiguous = res_key in ambiguous_names or res_key in {
            canonical_simlock_resource_key(name) for name in ambiguous_names
        }
    if not matches_ambiguous:
        return False
    for slot in snapshot.slots:
        if slot.backend is backend and slot.pending_op == "cooling" and slot.pending_op_id == op_id:
            slot_uuid = slot.canonical_uuid()
            return slot_uuid is not None and slot_uuid != target_uuid
    return False


def _cool_guard_slug_resources(
    aliases: Iterable[str],
    *,
    backend: BackendKind,
    extra_live_aliases: Iterable[str] = (),
    durable_selector: str | None = None,
) -> tuple[str, ...]:
    """Return sorted deduplicated valid fabric slugs for built-in simlock cool guarding."""
    slugs: list[str] = []
    seen_canonical: set[str] = set()

    def _add_slug(raw_alias: object, *, allow_android_serial: bool) -> None:
        if not isinstance(raw_alias, str) or not raw_alias:
            return
        if (
            not allow_android_serial
            and backend is BackendKind.ANDROID
            and is_android_transient_serial(raw_alias)
        ):
            return
        try:
            clean = validate_fabric_slug(raw_alias, "resource")
        except FabricError:
            return
        # CodeRabbit R27 #1 & R29 #7: interop.py maps UUIDs (all backends) and emulator-<digits>
        # serials via canonical_simlock_resource_key(); emit the single canonical slug for UUIDs
        # and Android serials and deduplicate by canonical simlock key so cooling never acquires,
        # verifies, or releases the same atomic lock file twice under alternate spellings!
        is_uuid = is_uuid_identifier(clean)
        is_serial = is_android_transient_serial(clean)
        simlock_key = canonical_simlock_resource_key(clean)
        if simlock_key in seen_canonical:
            return
        seen_canonical.add(simlock_key)
        if is_uuid or (backend is BackendKind.ANDROID and is_serial):
            slugs.append(simlock_key)
        else:
            slugs.append(clean)

    durable_key = (
        _normalize_alias_key(durable_selector, backend=backend)
        if isinstance(durable_selector, str) and durable_selector
        else None
    )
    for alias in aliases:
        allow_serial = (
            durable_key is not None
            and isinstance(alias, str)
            and bool(alias)
            and _normalize_alias_key(alias, backend=backend) == durable_key
        )
        _add_slug(alias, allow_android_serial=allow_serial)
    if isinstance(durable_selector, str) and durable_selector:
        _add_slug(durable_selector, allow_android_serial=True)
    for live_alias in extra_live_aliases:
        _add_slug(live_alias, allow_android_serial=True)
    return tuple(sorted(slugs))


def _release_cool_simlock_guards(
    paths: SimboxPaths,
    guard_resources: Sequence[str],
    owner: str,
    *,
    lease_ids: Mapping[str, str] | None = None,
) -> None:
    """Release built-in simlock cooling guard leases cleanly without masking primary errors."""
    for res_slug in reversed(guard_resources):
        with contextlib.suppress(SimboxError, OSError):
            release_simlock_lease(
                paths,
                res_slug,
                lease_id=lease_ids.get(res_slug) if lease_ids is not None else None,
                owner=owner,
                prefer_builtin=True,
            )


def _release_cool_guards_and_barrier(
    paths: SimboxPaths,
    guard_resources: list[str],
    guard_leases: Sequence[SimlockLease],
    guard_owner: str,
    cooling_barrier: SimlockCoolingBarrier | None,
) -> None:
    """Release any acquired cooling simlock guards and in-flight cooling barrier cleanly."""
    if guard_resources:
        _release_cool_simlock_guards(
            paths,
            guard_resources,
            guard_owner,
            lease_ids={guard_lease.resource: guard_lease.lease_id for guard_lease in guard_leases},
        )
        guard_resources.clear()
    if cooling_barrier is not None:
        cooling_barrier.release()


def _check_cooling_barrier_conflict(
    paths: SimboxPaths,
    *,
    action: str,
    slot_id: str,
    device_name: str,
    backend: BackendKind,
    aliases: Iterable[str],
    previous_state: str,
    existing: WarmPoolSlot | None,
    started: float,
    extra_live_aliases: Iterable[str] = (),
    snapshot: WarmPoolSnapshot | None = None,
    target_uuid: str | None = None,
    ambiguous_names: frozenset[str] = frozenset(),
) -> tuple[bool, WarmPoolActionResult | None]:
    """Fail closed if an in-flight cooling barrier is held on any non-exempt candidate resource."""
    barrier_candidates = _cool_guard_slug_resources(
        aliases,
        backend=backend,
        extra_live_aliases=extra_live_aliases,
        durable_selector=device_name,
    )
    if not barrier_candidates:
        return False, None
    try:
        held_barriers = find_held_simlock_cooling_barriers(paths, barrier_candidates)
    except (SimboxError, OSError) as exc:
        warn = sanitize_warning(
            f"Failed to verify cooling barrier state for {device_name!r}: {exc}"
        )
        return (
            True,
            WarmPoolActionResult(
                ok=False,
                action=action,
                slot_id=slot_id,
                device_name=device_name,
                backend=backend,
                state=previous_state,
                previous_state=previous_state,
                transition="refused_simlock",
                detail=sanitize_detail(
                    f"Cannot {action} {device_name!r}: failed to verify in-flight cooling "
                    f"barrier state ({exc})."
                ),
                slot=existing,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={"error_type": type(exc).__name__},
            ),
        )
    blocking_barrier = next(
        (
            res_slug
            for res_slug, barrier_op_id in held_barriers.items()
            if not _is_distinct_uuid_cool_barrier(
                res_slug,
                op_id=barrier_op_id,
                snapshot=snapshot,
                backend=backend,
                target_uuid=target_uuid,
                ambiguous_names=ambiguous_names,
            )
        ),
        None,
    )
    if blocking_barrier is not None:
        warn = sanitize_warning(
            f"Device {device_name!r} has an in-flight cooling stop on {blocking_barrier!r}."
        )
        return (
            True,
            WarmPoolActionResult(
                ok=False,
                action=action,
                slot_id=slot_id,
                device_name=device_name,
                backend=backend,
                state="cooling",
                previous_state=previous_state,
                transition="cooling_in_progress",
                detail=sanitize_detail(
                    f"Cannot {action} {device_name!r}: an in-flight cooling stop is active "
                    f"for {blocking_barrier!r}; retry after stop completes."
                ),
                slot=existing,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={"cooling_barrier_resource": blocking_barrier},
            ),
        )
    return False, None


def _resolve_dispatch_device_target(
    backend: BackendKind,
    clean_name: str,
    probe: _LiveDeviceProbe,
    *,
    existing_slot: WarmPoolSlot | None = None,
) -> tuple[str, str | None]:
    """Bind backend dispatch to the exact device whose lease was verified (R4 #2 & R5 #1).

    - ``mac-native`` supports direct canonical UUID targeting, so bind dispatch to the verified
      canonical UUID whenever known (including from stored identity when ``list_devices()``
      fails!). If ``list_devices()`` failed and no unique UUID can be established, refuse
      name-based dispatch rather than stopping/booting an unverified device.
    - ``android`` always dispatches by AVD name (never UUID).
    - Other backends refuse if a mutable display name was reassigned to a different UUID.
    """
    if backend is BackendKind.ANDROID:
        return clean_name, None
    verified_raw_uuid = probe.raw_canonical_uuid
    if verified_raw_uuid is None and existing_slot is not None:
        slot_uuids = [a for a in existing_slot.all_aliases() if is_uuid_identifier(a)]
        if len({_extract_uuid(u) for u in slot_uuids}) == 1:
            verified_raw_uuid = slot_uuids[0]
    if backend is BackendKind.MAC_NATIVE:
        if verified_raw_uuid is not None:
            return verified_raw_uuid, None
        if probe.probe_error is not None:
            return (
                clean_name,
                f"Cannot dispatch {clean_name!r} on mac-native while driver.list_devices() "
                f"failed ({probe.probe_error}) and no unique verified UUID is known.",
            )
    if probe.name_reassigned_to_other_uuid:
        return (
            clean_name,
            f"Display name {clean_name!r} now resolves to a different device than the verified "
            f"UUID {verified_raw_uuid or probe.canonical_uuid!r}; refusing to dispatch "
            "against the wrong device.",
        )
    if (
        backend is BackendKind.LINUX_X86SIM
        and existing_slot is not None
        and existing_slot.state == "warm"
        and verified_raw_uuid is None
        and probe.entry is None
        and probe.probe_error is None
    ):
        return (
            clean_name,
            f"Warm x86sim slot {existing_slot.slot_id!r} has no verified UUID and is missing "
            "from live inventory; reconcile or confirm identity before recreating or booting.",
        )
    return clean_name, None


class _CoolGuardHeartbeat:
    """Daemon heartbeat renewing cooling simlock guards and tracking exclusivity (R3 #5, R4 #3)."""

    def __init__(
        self,
        paths: SimboxPaths,
        initial_leases: Sequence[SimlockLease],
        *,
        owner: str,
        ttl_seconds: int,
        interval_seconds: float,
        initial_deadlines: Mapping[str, datetime] | None = None,
    ) -> None:
        self._paths = paths
        self._resources = tuple(lease.resource for lease in initial_leases)
        self._initial_lease_ids: dict[str, str] = {
            lease.resource: lease.lease_id for lease in initial_leases
        }
        self._owner = owner
        self._ttl_seconds = ttl_seconds
        self._interval_seconds = max(0.01, interval_seconds)
        self._retry_interval_seconds = max(0.01, min(self._interval_seconds / 4.0, 1.0))
        self._stop_event = threading.Event()
        self._state_lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._deadlines: dict[str, datetime] = {}
        fallback_deadline = datetime.now(UTC) + timedelta(seconds=ttl_seconds)
        for lease in initial_leases:
            # CodeRabbit R6 #3: Prefer deadlines refreshed during pre-dispatch verification while
            # retaining original lease IDs for continuity verification.
            if initial_deadlines is not None and lease.resource in initial_deadlines:
                self._deadlines[lease.resource] = initial_deadlines[lease.resource]
            else:
                parsed_exp = _parse_iso_utc(lease.expires_at)
                self._deadlines[lease.resource] = parsed_exp or fallback_deadline
        self.renew_count = 0
        self._renewal_failures: list[str] = []
        self._exclusivity_lost = False

    def start(self) -> None:
        if not self._resources or self._thread is not None:
            return
        thread = threading.Thread(
            target=self._run,
            name=f"simbox-cool-guard-{self._owner}",
            daemon=True,
        )
        self._thread = thread
        thread.start()

    def _record_failure(self, res_slug: str, detail: str, *, lost: bool) -> None:
        with self._state_lock:
            if len(self._renewal_failures) < 32:
                self._renewal_failures.append(sanitize_detail(f"{res_slug}: {detail}"))
            if lost:
                self._exclusivity_lost = True

    def _run(self) -> None:
        try:
            self._renew_until_stopped()
        except Exception as exc:
            self._record_failure("heartbeat", str(exc), lost=True)

    def _renew_until_stopped(self) -> None:
        wait_seconds = self._interval_seconds
        while not self._stop_event.wait(timeout=wait_seconds):
            round_had_failure = False
            for res_slug in self._resources:
                if self._stop_event.is_set():
                    return
                before_now = datetime.now(UTC)
                with self._state_lock:
                    prior_deadline = self._deadlines.get(res_slug)
                    expected_lease_id = self._initial_lease_ids.get(res_slug)
                try:
                    renewed = acquire_simlock_lease(
                        self._paths,
                        res_slug,
                        owner=self._owner,
                        ttl_seconds=self._ttl_seconds,
                        reentrant=True,
                        process_scoped=True,
                        prefer_builtin=True,
                        expected_lease_id=expected_lease_id,
                    )
                except (SimboxError, OSError) as exc:
                    round_had_failure = True
                    after_now = datetime.now(UTC)
                    expired = prior_deadline is not None and after_now >= prior_deadline
                    err_lower = str(exc).lower()
                    conflict = "already leased" in err_lower or "no longer held" in err_lower
                    self._record_failure(res_slug, str(exc), lost=(expired or conflict))
                    continue

                new_deadline = _parse_iso_utc(renewed.expires_at)
                lost_during_gap = (prior_deadline is not None and before_now >= prior_deadline) or (
                    expected_lease_id is not None and renewed.lease_id != expected_lease_id
                )
                with self._state_lock:
                    self.renew_count += 1
                    if lost_during_gap:
                        self._exclusivity_lost = True
                        if len(self._renewal_failures) < 32:
                            self._renewal_failures.append(
                                sanitize_detail(
                                    f"{res_slug}: guard lease expired or was replaced before "
                                    "renewal completed"
                                )
                            )
                    if new_deadline is not None:
                        self._deadlines[res_slug] = new_deadline
            wait_seconds = (
                self._retry_interval_seconds if round_had_failure else self._interval_seconds
            )

    def stop(self) -> None:
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=1.0)
            if thread.is_alive():
                self._record_failure("heartbeat", "timed out stopping renewal thread", lost=True)
        self._thread = None

    def snapshot_status(self) -> tuple[bool, tuple[str, ...], dict[str, datetime]]:
        with self._state_lock:
            return (
                self._exclusivity_lost,
                tuple(self._renewal_failures),
                dict(self._deadlines),
            )


def _verify_cool_guard_exclusivity(
    paths: SimboxPaths,
    *,
    initial_leases: Sequence[SimlockLease],
    guard_owner: str,
    guard_ttl: int,
    heartbeat: _CoolGuardHeartbeat | None,
    initial_deadlines: Mapping[str, datetime],
    now: datetime,
) -> tuple[bool, tuple[str, ...], dict[str, datetime]]:
    """Atomically verify cooling simlock guard ownership survived uninterrupted (R4 #3, R5 #6)."""
    exclusivity_lost = False
    failures: list[str] = []
    deadlines: dict[str, datetime] = dict(initial_deadlines)

    if heartbeat is not None:
        hb_lost, hb_failures, hb_deadlines = heartbeat.snapshot_status()
        exclusivity_lost = exclusivity_lost or hb_lost
        failures.extend(hb_failures)
        deadlines.update(hb_deadlines)

    if not initial_leases:
        return exclusivity_lost, tuple(failures), deadlines

    # Perform an atomic reentrant verification against each built-in guard lease under
    # _simlock_dir_lock:
    # - Active same-owner guard -> preserves exact initial lease_id (continuous exclusivity!).
    # - Expired or removed guard -> generates a DIFFERENT lease_id -> exclusivity lost!
    # - Foreign owner takeover -> raises FabricError("already leased") -> exclusivity lost!
    for initial_lease in initial_leases:
        res_slug = initial_lease.resource
        deadline = deadlines.get(res_slug)
        check_now = max(now, datetime.now(UTC))
        if deadline is not None and check_now >= deadline:
            exclusivity_lost = True
            failures.append(
                sanitize_detail(f"{res_slug}: cooling guard passed deadline before commit")
            )
            continue
        try:
            verified = acquire_simlock_lease(
                paths,
                res_slug,
                owner=guard_owner,
                ttl_seconds=guard_ttl,
                reentrant=True,
                process_scoped=True,
                prefer_builtin=True,
                expected_lease_id=initial_lease.lease_id,
            )
        except (SimboxError, OSError) as exc:
            exclusivity_lost = True
            failures.append(
                sanitize_detail(
                    f"{res_slug}: cooling guard ownership lost while stop was in flight ({exc})"
                )
            )
            continue
        if verified.lease_id != initial_lease.lease_id:
            exclusivity_lost = True
            failures.append(
                sanitize_detail(
                    f"{res_slug}: cooling guard expired or was removed before stop completed "
                    f"(expected {initial_lease.lease_id!r}, got {verified.lease_id!r})"
                )
            )
            continue
        new_exp = _parse_iso_utc(verified.expires_at)
        if new_exp is not None:
            deadlines[res_slug] = new_exp

    # CodeRabbit R7 #4: Re-check EVERY refreshed guard deadline against current time after the
    # final renewal completes so an early-renewed guard that lapsed during a later renewal fails!
    post_renew_now = max(now, datetime.now(UTC))
    for initial_lease in initial_leases:
        res_slug = initial_lease.resource
        refreshed_deadline = deadlines.get(res_slug)
        if refreshed_deadline is not None and post_renew_now >= refreshed_deadline:
            exclusivity_lost = True
            failures.append(
                sanitize_detail(
                    f"{res_slug}: refreshed cooling guard lapsed before dispatch/commit"
                )
            )

    return exclusivity_lost, tuple(failures), deadlines


def _physical_ios_refusal(
    *,
    action: str,
    device_name: str,
    started: float,
) -> WarmPoolActionResult:
    slot_id = canonical_slot_id(BackendKind.PHYSICAL_IOS, device_name)
    warn = sanitize_warning(
        f"Physical iOS device {device_name!r} is externally managed and cannot be managed "
        "by the warm pool."
    )
    return WarmPoolActionResult(
        ok=False,
        action=action,
        slot_id=slot_id,
        device_name=device_name,
        backend=BackendKind.PHYSICAL_IOS,
        state="cold",
        previous_state=None,
        transition="unsupported",
        detail=(
            f"Refusing warm pool {action!r} for physical-ios device {device_name!r}: "
            "physical devices are non-destructive and externally managed."
        ),
        slot=None,
        duration_ms=_duration_ms(started),
        warnings=(warn,),
        data={"unsupported_backend": BackendKind.PHYSICAL_IOS.value},
    )


def _busy_pending_refusal(
    *,
    action: str,
    slot: WarmPoolSlot,
    started: float,
) -> WarmPoolActionResult:
    op = slot.pending_op or "operation"
    transition = f"{op}_in_progress" if op in VALID_PENDING_OPS else "busy"
    warn = sanitize_warning(
        f"Slot {slot.slot_id!r} already has an active {op} operation "
        f"(op_id={slot.pending_op_id or 'unknown'}, pid={slot.pending_op_pid or 'unknown'})."
    )
    return WarmPoolActionResult(
        ok=False,
        action=action,
        slot_id=slot.slot_id,
        device_name=slot.device_name,
        backend=slot.backend,
        state=slot.state,
        previous_state=slot.state,
        transition=transition,
        detail=(
            f"Cannot {action} {slot.device_name!r}: another live {op} operation "
            f"({slot.pending_op_id or 'unknown'}) currently owns slot {slot.slot_id!r}."
        ),
        slot=slot,
        duration_ms=_duration_ms(started),
        warnings=(warn,),
        data={
            "pending_op": slot.pending_op,
            "pending_op_id": slot.pending_op_id,
            "pending_op_pid": slot.pending_op_pid,
        },
    )


# ---------------------------------------------------------------------------
# Backend-Specific Warm & Cool Executors
# ---------------------------------------------------------------------------


def _execute_backend_warm(
    paths: SimboxPaths,
    *,
    backend: BackendKind,
    device_name: str,
    preset: str | None,
    driver: Any,
    is_default_builtin: bool,
    pre_probed_live_state: str | None = None,
    expected_uuid: str | None = None,
) -> tuple[bool, str, str, str, dict[str, Any]]:
    """Run backend-specific warm dispatch.

    Returns ``(ok, final_state, transition, detail, data)``.
    """
    if backend is BackendKind.LINUX_X86SIM:
        if has_unreadable_thaw_intent_dir(paths.native_freeze_dir):
            return (
                False,
                "cold",
                "failed",
                (
                    f"Refusing to warm x86sim device {device_name!r}: fallback thaw-intent "
                    "directory is unreadable; inspect freeze recovery state first."
                ),
                {"dispatched": False, "manual_recovery_required": True},
            )
        boot_kwargs: dict[str, Any] = {"preset": preset}
        if expected_uuid is not None and (
            isinstance(driver, LinuxX86SimDriver)
            or _callable_declares_kwarg(driver.boot_device, "expected_uuid")
        ):
            boot_kwargs["expected_uuid"] = expected_uuid
        live_state = pre_probed_live_state
        if live_state is None:
            live_state = _probe_live_device(paths, backend, device_name, driver).live_state
        if live_state == "frozen":
            thaw_fn = getattr(driver, "thaw_device", None)
            if callable(thaw_fn):
                raw = thaw_fn(device_name)
                ok, detail, data = _interpret_driver_outcome(
                    raw,
                    default_ok_detail=f"Thawed frozen x86sim device {device_name!r}",
                    default_fail_detail=f"Failed to thaw frozen x86sim device {device_name!r}",
                )
                return (
                    ok,
                    "warm" if ok else "frozen",
                    "thawed" if ok else "failed",
                    detail,
                    data,
                )
            raw = driver.boot_device(device_name, **boot_kwargs)
            ok, detail, data = _interpret_driver_outcome(
                raw,
                default_ok_detail=f"Warmed x86sim device {device_name!r}",
                default_fail_detail=f"Failed to warm x86sim device {device_name!r}",
            )
            lifecycle = str(data.get("lifecycle_transition", "")).lower()
            transition = (
                "thawed" if ok and lifecycle == "thawed" else ("booted" if ok else "failed")
            )
            return ok, ("warm" if ok else "cold"), transition, detail, data

        raw = driver.boot_device(device_name, **boot_kwargs)
        ok, detail, data = _interpret_driver_outcome(
            raw,
            default_ok_detail=f"Warmed x86sim device {device_name!r}",
            default_fail_detail=f"Failed to warm x86sim device {device_name!r}",
        )
        lifecycle = str(data.get("lifecycle_transition", "")).lower()
        if ok:
            if lifecycle == "already_running":
                transition = "already_warm"
            elif lifecycle == "thawed":
                transition = "thawed"
            else:
                transition = "booted"
        else:
            transition = "failed"
        return ok, ("warm" if ok else "cold"), transition, detail, data

    if backend is BackendKind.LINUX_KVM_VM:
        live_state = pre_probed_live_state
        if live_state is None:
            live_state = _probe_live_device(paths, backend, device_name, driver).live_state
        if live_state == "standby":
            wake_fn = getattr(driver, "wake_device", None)
            if callable(wake_fn):
                raw = (
                    wake_fn(device_name, allow_start=False)
                    if _callable_accepts_kwarg(wake_fn, "allow_start")
                    else wake_fn(device_name)
                )
                ok, detail, data = _interpret_driver_outcome(
                    raw,
                    default_ok_detail=f"Woke standby KVM VM {device_name!r}",
                    default_fail_detail=f"Failed to wake standby KVM VM {device_name!r}",
                )
                return (
                    ok,
                    ("warm" if ok else "standby"),
                    ("woken" if ok else "failed"),
                    detail,
                    data,
                )
            if is_default_builtin and isinstance(driver, LinuxKvmVmDriver):
                wake_res = VmManager(paths).wake_vm(device_name, allow_start=False)
                is_running = (
                    wake_res.status.get("running") is True
                    if isinstance(wake_res.status, Mapping)
                    else True
                )
                ok = is_running and wake_res.action in {"resumed", "already_running"}
                transition = (
                    "already_warm"
                    if ok and wake_res.action == "already_running"
                    else ("woken" if ok else "failed")
                )
                detail = f"VM {device_name!r} {wake_res.action} in {wake_res.elapsed_ms:.1f}ms"
                return (
                    ok,
                    ("warm" if ok else "standby"),
                    transition,
                    detail,
                    {"wake": sanitize_json_data(wake_res.to_dict())},
                )
            raw = driver.boot_device(device_name, preset=preset)
            ok, detail, data = _interpret_driver_outcome(
                raw,
                default_ok_detail=f"Woke standby KVM VM {device_name!r}",
                default_fail_detail=f"Failed to wake standby KVM VM {device_name!r}",
            )
            lifecycle = str(data.get("lifecycle_transition", "")).lower()
            transition = (
                "woken"
                if ok and lifecycle in {"woken", "resumed"}
                else ("booted" if ok else "failed")
            )
            return ok, ("warm" if ok else "standby"), transition, detail, data

        raw = driver.boot_device(device_name, preset=preset)
        ok, detail, data = _interpret_driver_outcome(
            raw,
            default_ok_detail=f"Booted KVM VM {device_name!r}",
            default_fail_detail=f"Failed to boot KVM VM {device_name!r}",
        )
        lifecycle = str(data.get("lifecycle_transition", "")).lower()
        if ok:
            if lifecycle == "already_running":
                transition = "already_warm"
            elif lifecycle == "woken":
                transition = "woken"
            else:
                transition = "booted"
        else:
            transition = "failed"
        return ok, ("warm" if ok else "cold"), transition, detail, data

    if backend in (
        BackendKind.MAC_NATIVE,
        BackendKind.ANDROID,
        BackendKind.MAC_TART_VM,
        BackendKind.EXTERNAL_INTEROP,
    ):
        raw = driver.boot_device(device_name, preset=preset)
        ok, detail, data = _interpret_driver_outcome(
            raw,
            default_ok_detail=f"Warmed {backend.value} device {device_name!r}",
            default_fail_detail=f"Failed to warm {backend.value} device {device_name!r}",
        )
        lifecycle = str(data.get("lifecycle_transition", "")).lower()
        transition = (
            "already_warm"
            if ok and lifecycle == "already_running"
            else ("booted" if ok else "failed")
        )
        return ok, ("warm" if ok else "cold"), transition, detail, data

    return (
        False,
        "cold",
        "unsupported",
        f"Unsupported warm pool backend {backend.value!r}",
        {},
    )


def _confirm_post_boot_android_identity(
    paths: SimboxPaths,
    *,
    backend: BackendKind,
    device_name: str,
    driver: Any | None,
    boot_ok: bool,
    pre_probe: _LiveDeviceProbe,
    post_boot_serials: tuple[str, ...],
    reserved_guard_aliases: tuple[str, ...],
    had_unresolved_identity: bool,
    boot_reported_ambiguity: bool = False,
) -> tuple[str, tuple[str, ...], bool]:
    """Verify post-boot Android readiness/identity using ONLY post-boot evidence (R15 #10, R16 #8).

    Returns ``(status, effective_serials, serial_from_inventory)`` where ``status`` is one of:
    - ``"confirmed_running"``: single running Android instance confirmed with a verified serial.
    - ``"confirmed_not_running"``: fresh post-boot inventory affirmatively reported a non-running
      state (``cold``/``frozen``/``standby``).
    - ``"confirmed_ambiguous"``: fresh post-boot inventory reported multiple matching instances.
    - ``"unverified"``: inventory could not be queried (e.g. probe error or driver without
      ``list_devices``) or a single running entry omitted a serial.

    ``serial_from_inventory`` is ``True`` ONLY when the fresh follow-up inventory probe itself
    ran without error, was unambiguous, reported ``live_state == "running"``, and returned a
    single live serial in ``post_probe.live_ephemeral_aliases`` (CodeRabbit R25 #1).
    """
    if not boot_ok or backend is not BackendKind.ANDROID:
        return "unverified", post_boot_serials, False
    pre_serial_set = {
        s.lower() for s in pre_probe.live_ephemeral_aliases if is_android_transient_serial(s)
    }
    boot_serial_set = {s.lower() for s in post_boot_serials if is_android_transient_serial(s)}
    need_probe = (
        pre_probe.ambiguous_display_name
        or pre_probe.probe_error is not None
        or len(boot_serial_set) != 1
        or had_unresolved_identity
        or boot_reported_ambiguity
        or (bool(pre_serial_set) and boot_serial_set != pre_serial_set)
    )
    if need_probe and driver is not None:
        post_probe = _probe_live_device(
            paths,
            backend,
            device_name,
            driver,
            match_aliases=reserved_guard_aliases,
        )
        if post_probe.probe_error is None:
            effective_serials = post_probe.live_ephemeral_aliases or post_boot_serials
            if post_probe.ambiguous_display_name:
                return "confirmed_ambiguous", effective_serials, False
            if post_probe.live_state in _COOLED_STATES:
                return "confirmed_not_running", effective_serials, False
            if _probe_uniquely_confirms_android_running(
                backend,
                probe_error=post_probe.probe_error,
                ambiguous_display_name=post_probe.ambiguous_display_name,
                live_state=post_probe.live_state,
                live_ephemeral_aliases=post_probe.live_ephemeral_aliases,
            ):
                return "confirmed_running", post_probe.live_ephemeral_aliases, True
            if (
                post_probe.live_state == "running"
                and not post_probe.live_ephemeral_aliases
                and len(boot_serial_set) == 1
                and not boot_reported_ambiguity
            ):
                return "confirmed_running", effective_serials, False
            return "unverified", effective_serials, False
        if (
            len(boot_serial_set) == 1
            and not pre_probe.ambiguous_display_name
            and not boot_reported_ambiguity
        ):
            return "confirmed_running", post_boot_serials, False
        return "unverified", post_boot_serials, False
    if len(boot_serial_set) == 1 and not boot_reported_ambiguity:
        return "confirmed_running", post_boot_serials, False
    return "unverified", post_boot_serials, False


def _execute_backend_cool(
    paths: SimboxPaths,
    *,
    op_kind: str,
    backend: BackendKind,
    device_name: str,
    driver: Any,
    previous_state: str,
    expected_android_serials: frozenset[str] | None = None,
    expected_x86sim_uuid: str | None = None,
) -> tuple[bool, str, str, str, tuple[str, ...], dict[str, Any]]:
    """Execute the pre-selected backend cooling operation.

    Contract for ``BackendKind.ANDROID`` stop dispatch:
    - Android cooling drivers MUST declare ``expected_serials`` on ``stop_device`` and honor it;
      when absent (or ``expected_android_serials is None``), cooling fails closed with
      ``transition="unsupported"`` and ``data["dispatched"] = False`` without calling
      ``stop_device``.
    - When declared, pass the exact ``frozenset[str]`` validated by
      ``_verify_cool_pre_dispatch_state`` (including an empty ``frozenset()``) so the stop binds
      strictly to the validated serial(s) and refuses any replacement emulator that started under
      the same AVD name.

    Returns ``(ok, final_state, transition, detail, warnings, data)``.
    """
    if op_kind == "freeze":
        freeze_fn = driver.freeze_device
        if expected_x86sim_uuid is not None:
            if not _callable_declares_kwarg(freeze_fn, "expected_uuid"):
                return (
                    False,
                    previous_state,
                    "unsupported",
                    (
                        f"Refusing UUID-bound x86sim freeze for {device_name!r}: driver "
                        "freeze_device does not declare expected_uuid support."
                    ),
                    (),
                    {"dispatched": False, "expected_uuid": expected_x86sim_uuid},
                )
            raw = freeze_fn(device_name, expected_uuid=expected_x86sim_uuid)
        else:
            raw = freeze_fn(device_name)
        ok, detail, data = _interpret_driver_outcome(
            raw,
            default_ok_detail=f"Frozen x86sim device {device_name!r}",
            default_fail_detail=f"Failed to freeze x86sim device {device_name!r}",
        )
        if not ok and data.get("identity_mismatch") is True:
            return (
                False,
                "cold",
                "identity_mismatch",
                detail,
                (),
                data,
            )
        return (
            ok,
            ("frozen" if ok else previous_state),
            ("frozen" if ok else "failed"),
            detail,
            (),
            data,
        )

    if op_kind == "turbo_freeze":
        turbo_client = NativeTurboClient(paths=paths)
        try:
            record = (
                turbo_client.freeze_device(device_name, expected_uuid=expected_x86sim_uuid)
                if expected_x86sim_uuid is not None
                else turbo_client.freeze_device(device_name)
            )
        except FreezeIdentityMismatchError as exc:
            return (
                False,
                "cold",
                "identity_mismatch",
                sanitize_detail(str(exc)) or f"Freeze identity mismatch for {device_name!r}",
                (),
                {
                    "error_type": type(exc).__name__,
                    "identity_mismatch": True,
                    "expected_uuid": expected_x86sim_uuid,
                },
            )
        return (
            True,
            "frozen",
            "frozen",
            f"Frozen x86sim device {device_name!r} via {record.method}",
            (),
            {"record": sanitize_json_data(record.to_dict())},
        )

    if op_kind == "standby":
        raw = driver.standby_device(device_name)
        ok, detail, data = _interpret_driver_outcome(
            raw,
            default_ok_detail=f"Placed KVM VM {device_name!r} into QMP standby",
            default_fail_detail=f"Failed to place KVM VM {device_name!r} into QMP standby",
        )
        return (
            ok,
            ("standby" if ok else previous_state),
            ("standby" if ok else "failed"),
            detail,
            (),
            data,
        )

    if op_kind == "vm_manager_standby":
        res = VmManager(paths).standby_vm(device_name)
        return (
            True,
            "standby",
            "standby",
            f"Placed KVM VM {device_name!r} into QMP standby "
            f"(status={res.get('status', 'paused')})",
            (),
            {"result": sanitize_json_data(dict(res))},
        )

    if op_kind == "stop_standby":
        raw = driver.stop_device(device_name, standby=True)
        ok, detail, data = _interpret_driver_outcome(
            raw,
            default_ok_detail=f"Placed KVM VM {device_name!r} into QMP standby",
            default_fail_detail=f"Failed to place KVM VM {device_name!r} into QMP standby",
        )
        return (
            ok,
            ("standby" if ok else previous_state),
            ("standby" if ok else "failed"),
            detail,
            (),
            data,
        )

    if op_kind == "suspend":
        raw = driver.suspend_device(device_name)
        ok, detail, data = _interpret_driver_outcome(
            raw,
            default_ok_detail=f"Suspended Tart VM {device_name!r}",
            default_fail_detail=f"Failed to suspend Tart VM {device_name!r}",
        )
        return (
            ok,
            ("standby" if ok else previous_state),
            ("standby" if ok else "failed"),
            detail,
            (),
            data,
        )

    if op_kind == "stop":
        stop_fn = getattr(driver, "stop_device", None)
        if backend is BackendKind.ANDROID:
            if (
                expected_android_serials is None
                or not callable(stop_fn)
                or not _callable_declares_kwarg(stop_fn, "expected_serials")
            ):
                warn = sanitize_warning(
                    f"Refusing unbound Android stop for {device_name!r}: "
                    "driver stop_device must declare expected_serials."
                )
                return (
                    False,
                    previous_state,
                    "unsupported",
                    f"Cannot cool Android AVD {device_name!r}: driver stop_device does not "
                    "support expected_serials binding.",
                    (warn,),
                    {"dispatched": False, "missing_expected_serials": True},
                )
            raw = stop_fn(device_name, expected_serials=expected_android_serials)
        elif backend is BackendKind.LINUX_X86SIM:
            # Pin the effect itself. Keep the original selector for commit, where a
            # name-origin request still needs independent confirmation by the backend.
            raw = call_driver_stop_device(
                driver,
                expected_x86sim_uuid or device_name,
                by_uuid=expected_x86sim_uuid is not None,
                allow_ambiguous_cli=False,
            )
        else:
            raw = driver.stop_device(device_name)
        if backend is BackendKind.ANDROID:
            ok_msg = f"Stopped Android emulator {device_name!r} (Quick Boot snapshot saved)"
        else:
            ok_msg = f"Stopped {backend.value} device {device_name!r}"
        ok, detail, data = _interpret_driver_outcome(
            raw,
            default_ok_detail=ok_msg,
            default_fail_detail=f"Failed to stop {backend.value} device {device_name!r}",
        )
        failed_state = previous_state
        if (
            not ok
            and backend is BackendKind.ANDROID
            and (data.get("action") == "serial_mismatch" or bool(data.get("unexpected_serials")))
        ):
            failed_state = "cold"
        return (
            ok,
            ("cold" if ok else failed_state),
            ("stopped" if ok else "failed"),
            detail,
            (),
            data,
        )

    warn = sanitize_warning(f"Cooling is unsupported for backend {backend.value!r}.")
    return (
        False,
        previous_state,
        "unsupported",
        f"Cooling is unsupported for backend {backend.value!r}",
        (warn,),
        {},
    )


# ---------------------------------------------------------------------------
# Unified Atomic Warm / Acquire Engine
# ---------------------------------------------------------------------------


def _check_simlock_for_owner(
    paths: SimboxPaths,
    *,
    action: str,
    slot_id: str,
    device_name: str,
    backend: BackendKind,
    owner: str,
    aliases: Iterable[str],
    previous_state: str,
    existing: WarmPoolSlot | None,
    now: datetime,
    started: float,
    active_leases: Sequence[SimlockLease] | None = None,
    extra_live_aliases: Iterable[str] = (),
    snapshot: WarmPoolSnapshot | None = None,
    target_uuid: str | None = None,
    ambiguous_names: frozenset[str] = frozenset(),
) -> tuple[bool, WarmPoolActionResult | None]:
    """Fail closed if ANY active simlock lease across ALL aliases belongs to a foreign owner."""
    try:
        matching_leases = _find_active_simlock_leases(
            paths,
            aliases=aliases,
            backend=backend,
            now=now,
            active_leases=active_leases,
            extra_live_aliases=extra_live_aliases,
            durable_selector=device_name,
        )
    except (SimboxError, OSError) as exc:
        warn = sanitize_warning(f"Failed to verify simlock leases for {device_name!r}: {exc}")
        return (
            True,
            WarmPoolActionResult(
                ok=False,
                action=action,
                slot_id=slot_id,
                device_name=device_name,
                backend=backend,
                state=previous_state,
                previous_state=previous_state,
                transition="refused_simlock",
                detail=sanitize_detail(
                    f"Cannot {action} {device_name!r}: failed to verify simlock leases ({exc})."
                ),
                slot=existing,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={"error_type": type(exc).__name__},
            ),
        )

    # Astra P1 #5: Inspect ALL matching active simlock leases across ALL aliases; NEVER
    # short-circuit on a same-owner match that could mask a foreign lease on another alias.
    # CodeRabbit R3 #4: Ignore ONLY a proven-distinct-UUID cooling guard on a shared display name
    # so direct UUID leases on sibling devices remain independent during cooling.
    foreign_lease = next(
        (
            lease
            for lease in matching_leases
            if lease.owner != owner
            and not _is_distinct_uuid_cool_guard(
                lease,
                snapshot=snapshot,
                backend=backend,
                target_uuid=target_uuid,
                ambiguous_names=ambiguous_names,
            )
        ),
        None,
    )
    if foreign_lease is not None:
        warn = sanitize_warning(
            f"Device {device_name!r} is leased in simlock by {foreign_lease.owner!r} "
            f"(resource={foreign_lease.resource!r})."
        )
        return (
            True,
            WarmPoolActionResult(
                ok=False,
                action=action,
                slot_id=slot_id,
                device_name=device_name,
                backend=backend,
                state="leased",
                previous_state=previous_state,
                transition="refused_simlock",
                detail=sanitize_detail(
                    f"Cannot {action} {device_name!r}: held by active simlock lease "
                    f"{foreign_lease.lease_id!r} (resource={foreign_lease.resource!r}, "
                    f"owner={foreign_lease.owner!r}, expires_at={foreign_lease.expires_at!r})."
                ),
                slot=existing,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={
                    "simlock_lease": foreign_lease.to_dict(),
                    "matching_simlock_leases": [lease.to_dict() for lease in matching_leases],
                },
            ),
        )

    # CodeRabbit R37 #5: Also fail closed if an in-flight cooling barrier is held on ANY
    # candidate resource (excluding shared display names proven to belong to a distinct UUID),
    # preventing overlapping grants even if the periodic cooling simlock guard TTL lapsed mid-stop.
    return _check_cooling_barrier_conflict(
        paths,
        action=action,
        slot_id=slot_id,
        device_name=device_name,
        backend=backend,
        aliases=aliases,
        previous_state=previous_state,
        existing=existing,
        started=started,
        extra_live_aliases=extra_live_aliases,
        snapshot=snapshot,
        target_uuid=target_uuid,
        ambiguous_names=ambiguous_names,
    )


def _fail_closed_on_probe_error(
    paths: SimboxPaths,
    snapshot: WarmPoolSnapshot,
    *,
    action: str,
    clean_name: str,
    clean_backend: BackendKind,
    owner: str | None,
    existing: WarmPoolSlot | None,
    probe: _LiveDeviceProbe,
    now: datetime,
    started: float,
) -> WarmPoolActionResult | None:
    """Reject conflicting identities, or inventory failures with unresolved leases."""
    probe_error = probe.probe_error
    if probe_error is None:
        return None
    is_alias_backend = clean_backend in _ALIAS_CAPABLE_BACKENDS
    is_android = clean_backend is BackendKind.ANDROID
    if not is_alias_backend and not is_android:
        return None

    direct_uuid = (
        None
        if is_android
        else (_extract_uuid(clean_name) or (existing.canonical_uuid() if existing else None))
    )
    target_id = (
        existing.slot_id if existing is not None else canonical_slot_id(clean_backend, clean_name)
    )
    target_dev = existing.device_name if existing is not None else clean_name
    prev_state = existing.state if existing is not None else "cold"

    if probe.identity_conflict:
        return WarmPoolActionResult(
            ok=False,
            action=action,
            slot_id=target_id,
            device_name=target_dev,
            backend=clean_backend,
            state=prev_state,
            previous_state=prev_state,
            transition="refused_identity",
            detail=probe_error,
            slot=existing,
            duration_ms=_duration_ms(started),
        )

    # Check if any active simlock lease (any owner on cool; foreign owner on acquire/warm)
    # exists on the host whose alias or live Android serial cannot be ruled out.
    try:
        all_simlocks = _list_active_simlock_leases(paths, now=now)
    except (SimboxError, OSError) as exc:
        warn = sanitize_warning(
            f"Cannot verify alias safety for {clean_name!r}: list_devices() failed and "
            f"simlock inspection failed ({exc})."
        )
        return WarmPoolActionResult(
            ok=False,
            action=action,
            slot_id=target_id,
            device_name=target_dev,
            backend=clean_backend,
            state="leased" if prev_state == "leased" else prev_state,
            previous_state=prev_state,
            transition="refused_simlock",
            detail=sanitize_detail(
                f"Refusing to {action} {clean_name!r}: device alias probe failed ({probe_error}) "
                f"and simlock verification failed ({exc})."
            ),
            slot=existing,
            duration_ms=_duration_ms(started),
            warnings=(warn,),
            data={"probe_error": probe_error},
        )

    candidate_simlocks = (
        all_simlocks
        if is_alias_backend
        else tuple(
            lease for lease in all_simlocks if _simlock_resource_is_android_serial(lease.resource)
        )
    )
    risky_simlocks = (
        candidate_simlocks
        if action == "cool"
        else tuple(
            lease for lease in candidate_simlocks if owner is not None and lease.owner != owner
        )
    )
    if risky_simlocks:
        warn = sanitize_warning(
            f"Refusing to {action} {clean_name!r}: driver.list_devices() failed while active "
            "simlock lease(s) exist; cannot verify device aliases."
        )
        return WarmPoolActionResult(
            ok=False,
            action=action,
            slot_id=target_id,
            device_name=target_dev,
            backend=clean_backend,
            state="leased",
            previous_state=prev_state,
            transition="refused_simlock",
            detail=sanitize_detail(
                f"Refusing to {action} {clean_name!r}: live device alias discovery failed "
                f"({probe_error}) while {len(risky_simlocks)} active simlock lease(s) exist."
            ),
            slot=existing,
            duration_ms=_duration_ms(started),
            warnings=(warn,),
            data={
                "probe_error": probe_error,
                "active_simlock_count": len(risky_simlocks),
            },
        )

    if not is_alias_backend:
        return None

    # Also fail closed if another warm-pool slot for this backend is actively leased or running a
    # live pending op and might be an alias of clean_name (skip slots proven distinct by UUID).
    for slot in snapshot.slots:
        if slot.backend is not clean_backend:
            continue
        if existing is not None and slot.slot_id == existing.slot_id:
            continue
        slot_uuid = slot.canonical_uuid()
        if direct_uuid is not None and slot_uuid is not None and direct_uuid != slot_uuid:
            continue
        if slot.pending_op is not None and _is_pending_op_owner_alive(slot):
            return _busy_pending_refusal(action=action, slot=slot, started=started)
        if action == "cool" and slot.is_protected_from_cooling(now=now):
            warn = sanitize_warning(
                f"Refusing to cool {clean_name!r}: driver.list_devices() failed while leased "
                f"slot {slot.slot_id!r} exists on {clean_backend.value}."
            )
            return WarmPoolActionResult(
                ok=False,
                action="cool",
                slot_id=target_id,
                device_name=target_dev,
                backend=clean_backend,
                state="leased",
                previous_state=prev_state,
                transition="refused_leased",
                detail=sanitize_detail(
                    f"Refusing to cool {clean_name!r}: live device alias discovery failed "
                    f"({probe_error}) while leased slot {slot.slot_id!r} exists."
                ),
                slot=existing,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={"probe_error": probe_error, "conflicting_slot": slot.slot_id},
            )
        # CodeRabbit R3 #2 & R4 #4: Refuse BOTH foreign and same-owner (including reentrant)
        # grants while an unresolved active lease exists so probe failure can never create a
        # second active lease row for the same device!
        if action != "cool" and owner is not None and slot.is_actively_leased(now=now):
            conflict_kind = "foreign leased" if slot.lease_owner != owner else "active leased"
            warn = sanitize_warning(
                f"Refusing to {action} {clean_name!r}: driver.list_devices() failed while "
                f"{conflict_kind} slot {slot.slot_id!r} exists."
            )
            return WarmPoolActionResult(
                ok=False,
                action=action,
                slot_id=target_id,
                device_name=target_dev,
                backend=clean_backend,
                state="leased",
                previous_state=prev_state,
                transition="refused_leased",
                detail=sanitize_detail(
                    f"Refusing to {action} {clean_name!r}: live device alias discovery failed "
                    f"({probe_error}) while {conflict_kind} slot {slot.slot_id!r} exists."
                ),
                slot=existing,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={
                    "probe_error": probe_error,
                    "conflicting_slot": slot.slot_id,
                    "lease_owner": slot.lease_owner,
                },
            )
    return None


def _check_x86sim_pre_warm_freeze_conflict(
    paths: SimboxPaths,
    snapshot: WarmPoolSnapshot,
    *,
    action: str,
    backend: BackendKind,
    target_slot_id: str,
    target_device_name: str,
    dispatch_device_name: str,
    existing_slot: WarmPoolSlot | None,
    probe: _LiveDeviceProbe,
    resolved_driver: Any,
    now: datetime,
    started: float,
) -> WarmPoolActionResult | None:
    """Refuse x86sim warm/acquire before driver dispatch when freeze metadata conflicts or
    cannot be safely thawed under ``dispatch_device_name``."""
    if backend is not BackendKind.LINUX_X86SIM:
        return None
    target_uuid = probe.canonical_uuid or (
        existing_slot.canonical_uuid() if existing_slot is not None else None
    )
    if target_uuid is None:
        return None
    with _x86sim_freeze_lock(paths) as lock_ok:
        if not lock_ok:
            if not paths.native_freeze_dir.exists():
                return None
            detail_text = sanitize_detail(
                f"Refusing to {action} x86sim device {target_device_name!r}: could not acquire "
                "Turbo freeze lock to verify freeze state."
            )
            return WarmPoolActionResult(
                ok=False,
                action=action,
                slot_id=target_slot_id,
                device_name=target_device_name,
                backend=backend,
                state="cold",
                previous_state=existing_slot.state if existing_slot is not None else "cold",
                transition="not_warm",
                detail=detail_text,
                slot=existing_slot,
                duration_ms=_duration_ms(started),
                warnings=(sanitize_warning(detail_text),),
                data={"device_uuid": target_uuid, "freeze_lock_unavailable": True},
            )
        idx = warm_pool_index.build_x86sim_freeze_index(paths)
        disp_entry = idx.by_name.get(dispatch_device_name)
        disp_exists = disp_entry is not None and disp_entry[0]
        disp_valid = disp_entry is not None and disp_entry[1]
        disp_uuid = disp_entry[2] if disp_entry is not None else None
        target_is_frozen = target_uuid in idx.verified_uuids
        verified_name = _valid_freeze_record_name(idx.verified_uuid_names.get(target_uuid))

        def _persist_observed_freeze() -> WarmPoolSlot | None:
            if existing_slot is None:
                return None
            disk_slot = snapshot.get_slot(backend, existing_slot.device_name)
            base_slot = disk_slot if disk_slot is not None else existing_slot
            is_active = base_slot.is_actively_leased(now=now)
            base_owners = dict(base_slot.tracked_freeze_record_owners)
            other_tracked = tuple(
                b
                for b in base_slot.tracked_freeze_record_basenames
                if (owner := base_owners.get(b)) is not None and owner != target_uuid
            )
            scoped_tracked = _filter_tracked_basenames_for_uuids(
                base_slot.tracked_freeze_record_basenames,
                base_owners,
                frozenset({target_uuid}),
            )
            scoped_name = (
                base_slot.freeze_record_name
                if (
                    base_slot.freeze_record_name is not None
                    and base_owners.get(f"{base_slot.freeze_record_name}.json")
                    in (None, target_uuid)
                )
                else None
            )
            scoped_basename = (
                base_slot.freeze_record_basename
                if (
                    base_slot.freeze_record_basename is not None
                    and base_owners.get(base_slot.freeze_record_basename) in (None, target_uuid)
                )
                else None
            )
            slot_check = _check_x86sim_freeze_records(
                paths,
                (),
                frozenset({target_uuid}),
                freeze_index=idx,
                prior_freeze_record_name=scoped_name,
                prior_freeze_record_basename=scoped_basename,
                prior_tracked_freeze_basenames=scoped_tracked,
                prior_tracked_freeze_owners=base_owners,
                prior_tracked_freeze_overflow=base_slot.tracked_freeze_records_overflow,
            )
            next_name = (
                slot_check.confirmed_name
                if slot_check.confirmed_name is not None
                else (
                    None
                    if slot_check.confirmed_basename is not None
                    else (scoped_name if slot_check.unverified else None)
                )
            )
            next_basename = (
                slot_check.confirmed_basename
                if slot_check.confirmed_basename is not None
                else (scoped_basename if slot_check.unverified else None)
            )
            slot_owned = set(slot_check.owned_basenames)
            unresolved_target = tuple(
                b for b in slot_check.tracked_basenames if b not in slot_owned
            )
            next_tracked, overflow = _merge_tracked_freeze_basenames(
                unresolved_target,
                other_tracked,
                (slot_check.confirmed_basename,),
                slot_check.tracked_basenames,
            )
            target_owner_map: dict[str, str | None] = {
                b: (target_uuid if b in slot_owned else None) for b in slot_check.tracked_basenames
            }
            target_owner_map.update(slot_check.observed_owners)
            overflow |= slot_check.overflow
            next_tracked_owners = _override_tracked_freeze_owners(
                next_tracked,
                {b: base_owners[b] for b in other_tracked},
                target_owner_map,
            )
            next_state = (
                base_slot.state
                if is_active
                else ("frozen" if slot_check.confirmed else base_slot.state)
            )
            if (
                next_name == base_slot.freeze_record_name
                and next_basename == base_slot.freeze_record_basename
                and next_tracked == base_slot.tracked_freeze_record_basenames
                and next_tracked_owners == base_slot.tracked_freeze_record_owners
                and overflow == base_slot.tracked_freeze_records_overflow
                and next_state == base_slot.state
            ):
                return base_slot
            updated = replace(
                base_slot,
                state=next_state,
                freeze_record_name=next_name,
                freeze_record_basename=next_basename,
                tracked_freeze_record_basenames=next_tracked,
                tracked_freeze_record_owners=next_tracked_owners,
                tracked_freeze_records_overflow=overflow,
                revision=base_slot.revision + 1,
                updated_at=utc_now_iso(),
            )
            _save_snapshot_locked(paths, _upsert_slot(snapshot, updated))
            return updated

        if disp_exists and disp_valid and disp_uuid is not None and disp_uuid != target_uuid:
            persisted = _persist_observed_freeze()
            reported_state = (
                "frozen"
                if target_is_frozen
                else (existing_slot.state if existing_slot is not None else "cold")
            )
            detail_text = sanitize_detail(
                f"Refusing to {action} x86sim device {target_device_name!r} (UUID {target_uuid}): "
                f"freeze record {dispatch_device_name!r} belongs to another UUID ({disp_uuid}); "
                "resolve the conflicting freeze record first."
            )
            return WarmPoolActionResult(
                ok=False,
                action=action,
                slot_id=target_slot_id,
                device_name=target_device_name,
                backend=backend,
                state=reported_state,
                previous_state=existing_slot.state if existing_slot is not None else "cold",
                transition="freeze_conflict",
                detail=detail_text,
                slot=persisted,
                duration_ms=_duration_ms(started),
                warnings=(sanitize_warning(detail_text),),
                data={
                    "blocking_freeze_uuid": disp_uuid,
                    "device_uuid": target_uuid,
                    **({"freeze_record_name": verified_name} if verified_name is not None else {}),
                },
            )

        disp_matches_target = disp_exists and disp_valid and disp_uuid == target_uuid
        driver_uses_boot_thaw = isinstance(resolved_driver, LinuxX86SimDriver) or not callable(
            getattr(resolved_driver, "thaw_device", None)
        )
        if target_is_frozen and not disp_matches_target and driver_uses_boot_thaw:
            persisted = _persist_observed_freeze()
            rec_desc = f"{verified_name!r}" if verified_name is not None else "another filename"
            detail_text = sanitize_detail(
                f"Refusing to {action} x86sim device {target_device_name!r} (UUID {target_uuid}): "
                f"device is verified frozen under {rec_desc}, not {dispatch_device_name!r}; "
                "verify and thaw that freeze record first."
            )
            return WarmPoolActionResult(
                ok=False,
                action=action,
                slot_id=target_slot_id,
                device_name=target_device_name,
                backend=backend,
                state="frozen",
                previous_state=existing_slot.state if existing_slot is not None else "frozen",
                transition="freeze_conflict",
                detail=detail_text,
                slot=persisted,
                duration_ms=_duration_ms(started),
                warnings=(sanitize_warning(detail_text),),
                data={
                    "device_uuid": target_uuid,
                    **({"freeze_record_name": verified_name} if verified_name is not None else {}),
                },
            )
    return None


def _check_x86sim_post_warm_freeze_locked(
    paths: SimboxPaths,
    *,
    lock_acquired: bool,
    target_device_name: str,
    dispatch_device_name: str,
    merged_post_guard: Sequence[str],
    resolved_post_uuid: str | None,
    prior_freeze_record_name: str | None,
    prior_freeze_record_basename: str | None = None,
    prior_tracked_freeze_basenames: Iterable[str] = (),
    prior_tracked_freeze_owners: Mapping[str, str] | None = None,
    prior_tracked_freeze_overflow: bool = False,
) -> _X86SimFreezeCheckResult:
    """Check freeze evidence under an already-held ``.freeze.lock`` before committing warm/lease."""
    if not lock_acquired:
        prior_tracked, overflow_locked = _merge_tracked_freeze_basenames(
            prior_tracked_freeze_basenames,
            (
                f"{prior_freeze_record_name}.json"
                if prior_freeze_record_name is not None
                else None,
                prior_freeze_record_basename,
            ),
        )
        return _X86SimFreezeCheckResult(
            confirmed=False,
            unverified=True,
            tracked_basenames=prior_tracked,
            overflow=bool(prior_tracked_freeze_overflow or overflow_locked),
        )
    idx = warm_pool_index.build_x86sim_freeze_index(paths)
    check_names = _merge_aliases(
        (target_device_name, dispatch_device_name),
        merged_post_guard,
        backend=BackendKind.LINUX_X86SIM,
        max_items=None,
    )
    expected_uuids = (
        frozenset({resolved_post_uuid})
        if resolved_post_uuid is not None
        else frozenset(u for a in check_names if (u := _extract_uuid(a)) is not None)
    )
    owners_map = dict(prior_tracked_freeze_owners) if prior_tracked_freeze_owners else {}
    scoped_tracked = (
        _filter_tracked_basenames_for_uuids(
            prior_tracked_freeze_basenames, owners_map, expected_uuids
        )
        if expected_uuids
        else prior_tracked_freeze_basenames
    )
    scoped_name = (
        prior_freeze_record_name
        if (
            prior_freeze_record_name is not None
            and (
                not expected_uuids
                or owners_map.get(f"{prior_freeze_record_name}.json") in (None, *expected_uuids)
            )
        )
        else None
    )
    scoped_basename = (
        prior_freeze_record_basename
        if (
            prior_freeze_record_basename is not None
            and (
                not expected_uuids
                or owners_map.get(prior_freeze_record_basename) in (None, *expected_uuids)
            )
        )
        else None
    )
    return _check_x86sim_freeze_records(
        paths,
        check_names,
        expected_uuids,
        freeze_index=idx,
        prior_freeze_record_name=scoped_name,
        prior_freeze_record_basename=scoped_basename,
        prior_tracked_freeze_basenames=scoped_tracked,
        prior_tracked_freeze_owners=owners_map,
        prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
    )


def _grant_cached_slot_locked(
    clean_paths: SimboxPaths,
    snapshot: WarmPoolSnapshot,
    slot: WarmPoolSlot,
    *,
    renewing: bool,
    action: str,
    clean_name: str,
    clean_owner: str | None,
    clean_preset: str | None,
    clean_ttl: int,
    clean_auto_warm: bool,
    clean_dry_run: bool,
    merged_persistent: tuple[str, ...],
    merged_guard: tuple[str, ...],
    effective_android_confirmed: bool,
    started: float,
) -> tuple[WarmPoolActionResult | None, WarmPoolSlot, tuple[str, ...], tuple[str, ...]]:
    """Renew or grant under the same final freeze check and locked commit."""
    with contextlib.ExitStack() as stack:
        grant_refs = FreezeRecordRefs()
        if slot.backend is BackendKind.LINUX_X86SIM:
            lock_ok = stack.enter_context(_x86sim_freeze_lock(clean_paths))
            check = _check_x86sim_cached_grant_freeze(
                clean_paths,
                slot,
                clean_name=clean_name,
                merged_guard=merged_guard,
                lock_acquired=lock_ok,
            )
            if check.confirmed or check.unverified:
                observed_state = "frozen" if check.confirmed else "cold"
                blocked = _plan_blocked_grant(
                    slot,
                    check,
                    observed_state=observed_state,
                    observed_at=utc_now_iso(),
                    renewing=renewing,
                    auto_warm=clean_auto_warm,
                )
                if clean_auto_warm:
                    return None, blocked, merged_persistent, merged_guard
                if not clean_dry_run and blocked.revision != slot.revision:
                    _save_snapshot_locked(clean_paths, _upsert_slot(snapshot, blocked))
                data: dict[str, Any] = {"auto_warm": False, "live_state": observed_state}
                if renewing:
                    data.update(lease_id=slot.lease_id, lease_owner=slot.lease_owner)
                    detail = (
                        f"Active leased slot {slot.slot_id!r} (lease_id={slot.lease_id!r}) "
                        f"is in state {observed_state!r}, not 'warm'. Pass auto_warm=True "
                        "to recover it while retaining the existing lease."
                    )
                else:
                    detail = (
                        f"Slot {slot.slot_id!r} is in state {observed_state!r}, not 'warm'. "
                        "Warm it first or pass auto_warm=True."
                    )
                return (
                    WarmPoolActionResult(
                        ok=False,
                        action="acquire",
                        slot_id=slot.slot_id,
                        device_name=slot.device_name,
                        backend=slot.backend,
                        state=observed_state,
                        previous_state=slot.state,
                        transition="not_warm",
                        detail=detail,
                        slot=blocked,
                        duration_ms=_duration_ms(started),
                        data=data,
                    ),
                    blocked,
                    merged_persistent,
                    merged_guard,
                )
            remaining = frozenset(
                uid for alias in merged_persistent if (uid := _extract_uuid(alias)) is not None
            )
            grant_refs = check.refs_for_commit(slot.freeze_refs(), remaining)
        # Sample time after the last simlock and freeze checks, never before lock contention.
        now = datetime.now(UTC)
        reuse_id = renewable_lease_id(
            slot, reserved_id=slot.lease_id if renewing else None, owner=clean_owner, now=now
        )
        lease_id = reuse_id or f"wpl-{secrets.token_hex(8)}"
        granted = _plan_cached_grant(
            slot,
            renewing=renewing,
            owner=clean_owner,
            lease_id=lease_id,
            preset=clean_preset,
            aliases=merged_persistent,
            android_confirmed=effective_android_confirmed,
            refs=grant_refs,
            now=now,
            ttl=clean_ttl,
        )
        if not clean_dry_run:
            updated = _upsert_lease_grant(snapshot, granted, now=now, now_iso=granted.updated_at)
            _save_snapshot_locked(clean_paths, updated)
    detail = (
        f"Renewed warm pool lease {lease_id} for {slot.device_name!r}"
        if renewing
        else f"Acquired warm slot {slot.slot_id!r} for {clean_owner!r} (lease_id={lease_id})"
    )
    return (
        WarmPoolActionResult(
            ok=True,
            action=action,
            slot_id=slot.slot_id,
            device_name=slot.device_name,
            backend=slot.backend,
            state="leased",
            previous_state=slot.state,
            transition="dry_run" if clean_dry_run else ("renewed" if renewing else "acquired"),
            detail=detail,
            slot=granted,
            duration_ms=_duration_ms(started),
            data={
                "lease_id": lease_id,
                "lease_expires_at": granted.lease_expires_at,
                "lease_generation": granted.lease_generation,
            },
        ),
        granted,
        merged_persistent,
        merged_guard,
    )


def _check_auto_warm_x86sim_cached_readiness(
    *,
    slot: WarmPoolSlot,
    clean_name: str,
    clean_backend: BackendKind,
    allow_fast_grant: bool,
    has_driver: bool,
    clean_auto_warm: bool,
    probe_error: str | None,
    probed_live_state: str | None,
    started: float,
) -> tuple[bool, WarmPoolActionResult | None]:
    """Return ``(defer_to_boot, refusal_result)`` for automatic x86sim cached grants/renewals."""
    if not (
        allow_fast_grant
        and has_driver
        and clean_auto_warm
        and clean_backend is BackendKind.LINUX_X86SIM
    ):
        return False, None
    if probe_error is not None:
        warn = sanitize_warning(
            f"Refusing automatic cached lease for {clean_name!r}: live x86sim "
            f"inventory verification failed ({probe_error})."
        )
        return (
            False,
            WarmPoolActionResult(
                ok=False,
                action="acquire",
                slot_id=slot.slot_id,
                device_name=slot.device_name,
                backend=clean_backend,
                state=slot.state,
                previous_state=slot.state,
                transition="not_warm",
                detail=sanitize_detail(
                    f"Refusing automatic cached lease for {clean_name!r}: live "
                    f"x86sim inventory could not confirm readiness ({probe_error})."
                ),
                slot=slot,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={"probe_error": probe_error},
            ),
        )
    if probed_live_state != "running":
        return True, None
    return False, None


def _preserve_pending_cool_aliases(
    *,
    action: str,
    clean_backend: BackendKind,
    primary_key_name: str,
    matched_slots: Sequence[WarmPoolSlot],
    active_leased_slots: Sequence[WarmPoolSlot],
    target_uuid: str | None,
    inventory_confirmed_uuid: str | None,
    merged_persistent: tuple[str, ...],
    started: float,
) -> tuple[tuple[str, ...], WarmPoolActionResult | None, WarmPoolSlot | None]:
    """Retain every stored UUID alias for slots with pending cooldowns, or refuse pre-dispatch."""
    if clean_backend is BackendKind.ANDROID:
        return merged_persistent, None, None
    pending_cool_slots = [
        slot for slot in matched_slots if slot.cooling_pending or slot.late_cool_eligible
    ]
    if not pending_cool_slots:
        return merged_persistent, None, None
    pending_stored_uuids = {
        _extract_uuid(a)
        for s in pending_cool_slots
        for a in s.all_aliases()
        if is_uuid_identifier(a)
    }
    required_uuids = set(pending_stored_uuids)
    for slot in active_leased_slots:
        for alias in slot.all_aliases():
            if is_uuid_identifier(alias):
                required_uuids.add(_extract_uuid(alias))
    for extra in (target_uuid, inventory_confirmed_uuid):
        if extra is not None and is_uuid_identifier(extra):
            required_uuids.add(_extract_uuid(extra))
    preserved_uuids = {
        _extract_uuid(a) for a in (primary_key_name, *merged_persistent) if is_uuid_identifier(a)
    }
    if pending_stored_uuids.issubset(preserved_uuids):
        return merged_persistent, None, None
    if len(pending_cool_slots) == 1:
        candidate_aliases = pending_cool_slots[0].aliases
        candidate_uuids = {
            _extract_uuid(a)
            for a in (primary_key_name, *candidate_aliases)
            if is_uuid_identifier(a)
        }
        if required_uuids.issubset(candidate_uuids):
            return candidate_aliases, None, None
    ref_slot = pending_cool_slots[0]
    refusal = WarmPoolActionResult(
        ok=False,
        action=action,
        slot_id=ref_slot.slot_id,
        device_name=primary_key_name,
        backend=clean_backend,
        state=ref_slot.state,
        previous_state=ref_slot.state,
        transition="alias_limit_exceeded",
        detail=sanitize_detail(
            f"Refusing {action} for {primary_key_name!r}: preserving all stored "
            "UUID aliases for pending cooldown exceeds alias capacity."
        ),
        duration_ms=_duration_ms(started),
    )
    return ref_slot.aliases, refusal, ref_slot


def _should_force_android_cold_on_unconfirmed_grant(
    clean_backend: BackendKind,
    *,
    allow_fast_grant: bool,
    effective_android_confirmed: bool,
    ambiguous_display_name: bool,
) -> bool:
    return (
        clean_backend is BackendKind.ANDROID
        and allow_fast_grant
        and not effective_android_confirmed
        and not ambiguous_display_name
    )


def _check_stale_cool_release(
    snapshot: WarmPoolSnapshot,
    *,
    preferred_slot_id: str | None,
    selected_op: str,
    released_lease_generation: int | None,
    released_lease_id: str | None,
    clean_backend: BackendKind,
    clean_name: str,
    direct_uuid: str | None,
    started: float,
) -> WarmPoolActionResult | None:
    if preferred_slot_id is None or selected_op == "keep_warm":
        return None
    row = next((s for s in snapshot.slots if s.slot_id == preferred_slot_id), None)
    if (
        row is not None
        and row.lease_generation == released_lease_generation
        and row.cooling_pending
        and row.last_released_lease_id == released_lease_id
        and (
            clean_backend is not BackendKind.MAC_NATIVE
            or (
                direct_uuid is not None
                and row.last_released_uuid is not None
                and _extract_uuid(row.last_released_uuid) == direct_uuid == row.canonical_uuid()
                and not _slot_aliases_have_multiple_uuids(clean_backend, row.all_aliases())
            )
        )
    ):
        return None
    return WarmPoolActionResult(
        ok=False,
        action="cool",
        slot_id=preferred_slot_id,
        device_name=clean_name if row is None else row.device_name,
        backend=clean_backend,
        state="cold" if row is None else row.state,
        previous_state="cold" if row is None else row.state,
        transition="slot_changed",
        detail="This release no longer owns the pending cooling request.",
        slot=row,
        duration_ms=_duration_ms(started),
        data={"stale_release": True, "dispatched": False},
    )


def _should_block_ambiguous_renewal(
    clean_backend: BackendKind,
    rslot: WarmPoolSlot,
    *,
    effective_android_confirmed: bool,
    android_stopped_allows_step4: bool,
    allow_fast_grant: bool,
    has_driver: bool,
    rslot_uuids: set[str | None],
    merged_uuids: set[str | None],
    leased_identity_would_drop: bool,
    renew_identity_ambiguous: bool,
) -> bool:
    unresolved_blocks_renewal = rslot.identity_unresolved and (
        clean_backend is not BackendKind.ANDROID
        or (
            not effective_android_confirmed
            and not android_stopped_allows_step4
            and (allow_fast_grant or not has_driver)
        )
    )
    is_active_legacy_unanchored_sim = clean_backend in _UUID_SIMULATOR_BACKENDS and not rslot_uuids
    return (
        unresolved_blocks_renewal
        or is_active_legacy_unanchored_sim
        or leased_identity_would_drop
        or (len(rslot_uuids) > 1 and not rslot_uuids.issubset(merged_uuids))
        or (renew_identity_ambiguous and (allow_fast_grant or not has_driver))
    )


def _evaluate_warm_or_acquire_locked(
    clean_paths: SimboxPaths,
    snapshot: WarmPoolSnapshot,
    *,
    action: str,
    clean_name: str,
    clean_backend: BackendKind,
    clean_preset: str | None,
    clean_owner: str | None,
    clean_ttl: int | None,
    clean_reentrant: bool,
    clean_auto_warm: bool,
    clean_dry_run: bool,
    persistent_aliases: tuple[str, ...],
    guard_aliases: tuple[str, ...],
    target_uuid: str | None,
    allow_fast_grant: bool,
    has_driver: bool,
    started: float,
    ambiguous_names: frozenset[str] = frozenset(),
    ambiguous_display_name: bool = False,
    extra_live_aliases: tuple[str, ...] = (),
    probed_live_state: str | None = None,
    inventory_confirmed_uuid: str | None = None,
    android_identity_confirmed: bool = False,
    probe_error: str | None = None,
    pre_probe_revisions: Mapping[str, int] | None = None,
    pre_probe_inventory_generations: Mapping[str, int] | None = None,
) -> tuple[WarmPoolActionResult | None, WarmPoolSlot | None, tuple[str, ...], tuple[str, ...]]:
    """Evaluate admission/fast-path under lock.

    Returns ``(immediate_result, matched_slot, merged_persistent_aliases, merged_guard_aliases)``.
    When ``immediate_result`` is ``None``, the caller proceeds to inventory probe / reservation.
    """
    check_now = datetime.now(UTC)
    matched_slots = _find_matching_slots(
        snapshot,
        clean_backend,
        guard_aliases,
        device_name=clean_name,
        target_uuid=target_uuid,
    )
    primary_slot = matched_slots[0] if matched_slots else None
    # On the pre-probe fast path when a driver is available, defer priority-overflow enforcement
    # until live inventory has a chance to identify the single canonical UUID (CodeRabbit R6 #2).
    defer_priority_error = (
        not allow_fast_grant and has_driver and clean_backend in _ALIAS_CAPABLE_BACKENDS
    )
    merged_guard = _merge_aliases(
        guard_aliases,
        persistent_aliases,
        *(slot.all_aliases() for slot in matched_slots),
        backend=clean_backend,
        preserve_primary=primary_slot.device_name if primary_slot is not None else clean_name,
        max_items=None,
    )
    primary_key_name = primary_slot.device_name if primary_slot is not None else clean_name
    priority_overflow = (
        clean_backend is not BackendKind.ANDROID
        and sum(
            1
            for a in merged_guard
            if _normalize_alias_key(a, backend=clean_backend)
            == _normalize_alias_key(primary_key_name, backend=clean_backend)
            or is_uuid_identifier(a)
        )
        > _MAX_ALIASES_PER_SLOT
    )
    slot_has_unresolved_identity = any(
        s.identity_unresolved
        or (
            not s.is_actively_leased(now=check_now)
            and _slot_aliases_have_multiple_uuids(clean_backend, s.all_aliases())
        )
        for s in matched_slots
    )
    # CodeRabbit R9 #5 & R10 #2: Never prune candidate UUIDs on an ACTIVE ambiguous lease (with >1
    # stored UUID or identity_unresolved=True) across acquire OR warm reservations!
    active_leased_slots = [slot for slot in matched_slots if slot.is_actively_leased(now=check_now)]
    has_active_ambiguous_lease = clean_backend is not BackendKind.ANDROID and any(
        slot.identity_unresolved
        or len({_extract_uuid(a) for a in slot.all_aliases() if is_uuid_identifier(a)}) > 1
        for slot in active_leased_slots
    )
    has_pending_ambiguous_cool = clean_backend is not BackendKind.ANDROID and any(
        (slot.cooling_pending or slot.late_cool_eligible)
        and (
            slot.identity_unresolved
            or len({_extract_uuid(a) for a in slot.all_aliases() if is_uuid_identifier(a)}) > 1
        )
        for slot in matched_slots
    )
    preserve_ambiguous_candidates = has_active_ambiguous_lease or has_pending_ambiguous_cool
    merged_persistent = _merge_aliases(
        persistent_aliases,
        *(
            slot.all_aliases()
            for slot in matched_slots
            if not (target_uuid is None and len(matched_slots) > 1)
        ),
        backend=clean_backend,
        preserve_primary=primary_key_name,
        exclude_keys=ambiguous_names,
        preferred_uuid=None if preserve_ambiguous_candidates else inventory_confirmed_uuid,
        strict_priority_limit=not (defer_priority_error or preserve_ambiguous_candidates),
        prune_other_uuids=(
            slot_has_unresolved_identity
            and inventory_confirmed_uuid is not None
            and not preserve_ambiguous_candidates
        ),
    )
    # CodeRabbit R10 #2: If an active lease exists and merging could not retain EVERY stored
    # candidate UUID (e.g. 32 stored UUIDs + device_name = 33), reuse the leased row's stored
    # aliases verbatim for persistence while merged_guard retains ALL identifiers!
    leased_identity_would_drop = False
    if clean_backend is not BackendKind.ANDROID and active_leased_slots:
        leased_target = active_leased_slots[0]
        leased_stored_uuids = {
            _extract_uuid(a) for a in leased_target.all_aliases() if is_uuid_identifier(a)
        }
        merged_persistent_uuids = {
            _extract_uuid(a) for a in merged_persistent if is_uuid_identifier(a)
        }
        if not leased_stored_uuids.issubset(merged_persistent_uuids):
            merged_persistent = leased_target.aliases
            if not (target_uuid is None and len(matched_slots) > 1):
                leased_identity_would_drop = True

    # 1. Reject if ANY alias-matched slot currently has a live in-flight operation.
    for slot in matched_slots:
        if slot.pending_op is not None and _is_pending_op_owner_alive(slot):
            return (
                _busy_pending_refusal(action=action, slot=slot, started=started),
                slot,
                merged_persistent,
                merged_guard,
            )

    # CR R71 Outside #6: Never drop stored UUID aliases from a slot with a pending cooldown
    # during warm/acquire reservation; reuse the pending slot's stored aliases verbatim when all
    # required UUIDs remain covered, or refuse before dispatch if preserving them exceeds capacity.
    merged_persistent, pending_alias_refusal, pending_ref_slot = _preserve_pending_cool_aliases(
        action=action,
        clean_backend=clean_backend,
        primary_key_name=primary_key_name,
        matched_slots=matched_slots,
        active_leased_slots=active_leased_slots,
        target_uuid=target_uuid,
        inventory_confirmed_uuid=inventory_confirmed_uuid,
        merged_persistent=merged_persistent,
        started=started,
    )
    if pending_alias_refusal is not None:
        return (
            pending_alias_refusal,
            pending_ref_slot,
            merged_persistent,
            merged_guard,
        )

    # 1b. CodeRabbit R37 #5 & R38 #4: Also reject if ANY cross-backend slot sharing a canonical
    # UUID currently has a live in-flight operation OR an active pool lease!
    for slot in _find_cross_backend_uuid_slots(
        snapshot,
        exclude_backend=clean_backend,
        aliases=merged_guard,
        target_uuid=target_uuid,
    ):
        if slot.pending_op is not None and _is_pending_op_owner_alive(slot):
            return (
                _busy_pending_refusal(action=action, slot=slot, started=started),
                slot,
                merged_persistent,
                merged_guard,
            )
        if clean_owner is not None and slot.is_actively_leased(now=check_now):
            warn = sanitize_warning(
                f"Cross-backend slot {slot.slot_id!r} is actively leased by "
                f"{slot.lease_owner or 'unknown'!r}."
            )
            cb_slot_id = (
                primary_slot.slot_id
                if primary_slot is not None
                else canonical_slot_id(clean_backend, clean_name)
            )
            cb_device = primary_slot.device_name if primary_slot is not None else clean_name
            return (
                WarmPoolActionResult(
                    ok=False,
                    action=action,
                    slot_id=cb_slot_id,
                    device_name=cb_device,
                    backend=clean_backend,
                    state="leased",
                    previous_state=primary_slot.state if primary_slot is not None else "cold",
                    transition="refused_leased",
                    detail=sanitize_detail(
                        f"UUID is already actively leased on {slot.backend.value} slot "
                        f"{slot.slot_id!r} by {slot.lease_owner!r} "
                        f"(lease_id={slot.lease_id!r}, expires_at={slot.lease_expires_at!r})."
                    ),
                    slot=slot,
                    duration_ms=_duration_ms(started),
                    warnings=(warn,),
                    data={
                        "lease_owner": slot.lease_owner,
                        "lease_id": slot.lease_id,
                        "lease_expires_at": slot.lease_expires_at,
                        "conflicting_slot": slot.slot_id,
                        "conflicting_backend": slot.backend.value,
                    },
                ),
                slot,
                merged_persistent,
                merged_guard,
            )
    if clean_owner is None:
        barrier_err, barrier_res = _check_cooling_barrier_conflict(
            clean_paths,
            action=action,
            slot_id=(
                primary_slot.slot_id
                if primary_slot is not None
                else canonical_slot_id(clean_backend, clean_name)
            ),
            device_name=primary_slot.device_name if primary_slot is not None else clean_name,
            backend=clean_backend,
            aliases=merged_guard,
            previous_state=primary_slot.state if primary_slot is not None else "cold",
            existing=primary_slot,
            started=started,
            extra_live_aliases=extra_live_aliases,
            snapshot=snapshot,
            target_uuid=target_uuid,
            ambiguous_names=ambiguous_names,
        )
        if barrier_err and barrier_res is not None:
            return barrier_res, primary_slot, merged_persistent, merged_guard

    # 2. Check EVERY matching slot for lease conflicts BEFORE any renewal (CodeRabbit 1813).
    renewable_slots: list[WarmPoolSlot] = []
    if clean_owner is not None:
        for slot in matched_slots:
            if not slot.is_actively_leased(now=check_now):
                continue
            if slot.lease_owner != clean_owner:
                warn = sanitize_warning(
                    f"Slot {slot.slot_id!r} is actively leased by "
                    f"{slot.lease_owner or 'unknown'!r}."
                )
                return (
                    WarmPoolActionResult(
                        ok=False,
                        action=action,
                        slot_id=slot.slot_id,
                        device_name=slot.device_name,
                        backend=clean_backend,
                        state="leased",
                        previous_state=slot.state,
                        transition="refused_leased",
                        detail=sanitize_detail(
                            f"Slot {slot.slot_id!r} is already leased by {slot.lease_owner!r} "
                            f"(lease_id={slot.lease_id!r}, expires_at={slot.lease_expires_at!r})."
                        ),
                        slot=slot,
                        duration_ms=_duration_ms(started),
                        warnings=(warn,),
                        data={"lease_owner": slot.lease_owner, "lease_id": slot.lease_id},
                    ),
                    slot,
                    merged_persistent,
                    merged_guard,
                )
            if not clean_reentrant:
                warn = sanitize_warning(
                    f"Slot {slot.slot_id!r} is already leased by {slot.lease_owner!r}; "
                    "pass reentrant=True to renew."
                )
                return (
                    WarmPoolActionResult(
                        ok=False,
                        action=action,
                        slot_id=slot.slot_id,
                        device_name=slot.device_name,
                        backend=clean_backend,
                        state="leased",
                        previous_state=slot.state,
                        transition="refused_leased",
                        detail=sanitize_detail(
                            f"Slot {slot.slot_id!r} is already actively leased by "
                            f"{slot.lease_owner!r} (lease_id={slot.lease_id!r}); pass "
                            "reentrant=True to renew."
                        ),
                        slot=slot,
                        duration_ms=_duration_ms(started),
                        warnings=(warn,),
                        data={"lease_owner": slot.lease_owner, "lease_id": slot.lease_id},
                    ),
                    slot,
                    merged_persistent,
                    merged_guard,
                )
            renewable_slots.append(slot)

        # CodeRabbit R14 #5 & R15 #8: An active UUID-less simulator lease row could refer to
        # target_uuid after a rename (even if another simulator took its old display name); never
        # let a mutable current name mapping exclude an active UUID-less lease!
        unanchored_conflict = (
            _find_unanchored_simulator_lease_conflict(
                snapshot,
                clean_backend,
                target_uuid=target_uuid,
                exclude_slot_ids=(s.slot_id for s in matched_slots),
                now=check_now,
            )
            if (allow_fast_grant or not has_driver)
            else None
        )
        if unanchored_conflict is not None:
            warn = sanitize_warning(
                f"Active name-only simulator lease {unanchored_conflict.slot_id!r} "
                f"(owner={unanchored_conflict.lease_owner or 'unknown'!r}) has no stored UUID and "
                f"may match {clean_name!r} after a rename."
            )
            return (
                WarmPoolActionResult(
                    ok=False,
                    action=action,
                    slot_id=unanchored_conflict.slot_id,
                    device_name=unanchored_conflict.device_name,
                    backend=clean_backend,
                    state="leased",
                    previous_state=unanchored_conflict.state,
                    transition="refused_leased",
                    detail=sanitize_detail(
                        f"Refusing to {action} {clean_name!r}: active simulator lease on "
                        f"{unanchored_conflict.slot_id!r} "
                        f"(owner={unanchored_conflict.lease_owner!r}, "
                        f"lease_id={unanchored_conflict.lease_id!r}) stores no canonical UUID and "
                        "cannot be excluded as a renamed match."
                    ),
                    slot=unanchored_conflict,
                    duration_ms=_duration_ms(started),
                    warnings=(warn,),
                    data={
                        "lease_owner": unanchored_conflict.lease_owner,
                        "lease_id": unanchored_conflict.lease_id,
                        "unanchored_simulator_lease": True,
                    },
                ),
                unanchored_conflict,
                merged_persistent,
                merged_guard,
            )

        # 3. Check ALL active simlock leases across ALL guard aliases (Astra P1 #5 & #6).
        target_name = primary_slot.device_name if primary_slot is not None else clean_name
        target_slot_id = (
            primary_slot.slot_id
            if primary_slot is not None
            else canonical_slot_id(clean_backend, clean_name)
        )
        prev_st = primary_slot.state if primary_slot is not None else "cold"
        try:
            all_active_simlocks = _list_active_simlock_leases(clean_paths, now=check_now)
        except (SimboxError, OSError) as exc:
            warn = sanitize_warning(f"Failed to verify simlock leases for {target_name!r}: {exc}")
            return (
                WarmPoolActionResult(
                    ok=False,
                    action=action,
                    slot_id=target_slot_id,
                    device_name=target_name,
                    backend=clean_backend,
                    state=prev_st,
                    previous_state=prev_st,
                    transition="refused_simlock",
                    detail=sanitize_detail(
                        f"Cannot {action} {target_name!r}: failed to verify simlock leases ({exc})."
                    ),
                    slot=primary_slot,
                    duration_ms=_duration_ms(started),
                    warnings=(warn,),
                    data={"error_type": type(exc).__name__},
                ),
                primary_slot,
                merged_persistent,
                merged_guard,
            )

        simlock_err, simlock_res = _check_simlock_for_owner(
            clean_paths,
            action=action,
            slot_id=target_slot_id,
            device_name=target_name,
            backend=clean_backend,
            owner=clean_owner,
            aliases=merged_guard,
            previous_state=prev_st,
            existing=primary_slot,
            now=check_now,
            started=started,
            active_leases=all_active_simlocks,
            extra_live_aliases=extra_live_aliases,
            snapshot=snapshot,
            target_uuid=target_uuid,
            ambiguous_names=ambiguous_names,
        )
        if simlock_err and simlock_res is not None:
            return simlock_res, primary_slot, merged_persistent, merged_guard

        # CodeRabbit 2119 + Astra #6 + R3 #4 + R8 #5 + R9 #6: Determine whether live inventory is
        # needed BEFORE allowing cached grants/renewals — even when no driver is available!
        needs_inventory_before_grant = False
        unverifiable_foreign_simlock: SimlockLease | None = None
        if not allow_fast_grant:
            if clean_backend in _ALIAS_CAPABLE_BACKENDS:
                foreign_simlock = next(
                    (lease for lease in all_active_simlocks if lease.owner != clean_owner),
                    None,
                )
                has_other_backend_slots = any(
                    s.backend is clean_backend
                    and (primary_slot is None or s.slot_id != primary_slot.slot_id)
                    for s in snapshot.slots
                )
                is_legacy_empty = primary_slot is None or not primary_slot.aliases
                needs_simulator_probe = (
                    has_driver
                    and clean_backend in _UUID_SIMULATOR_BACKENDS
                    and (
                        target_uuid is None
                        or primary_slot is None
                        or primary_slot.canonical_uuid() is None
                    )
                )
                if (
                    foreign_simlock is not None
                    or is_legacy_empty
                    or has_other_backend_slots
                    or priority_overflow
                    or slot_has_unresolved_identity
                    or needs_simulator_probe
                    # Cache-only callers rely on explicit reconcile and the locked
                    # freeze check. Automatic recovery must revalidate live x86sim
                    # readiness for both UUID-bound and name-only warm rows.
                    or (
                        has_driver
                        and clean_auto_warm
                        and clean_backend is BackendKind.LINUX_X86SIM
                        and primary_slot is not None
                    )
                ):
                    needs_inventory_before_grant = True
                    unverifiable_foreign_simlock = foreign_simlock
            elif clean_backend is BackendKind.ANDROID:
                foreign_serial_simlock = next(
                    (
                        lease
                        for lease in all_active_simlocks
                        if lease.owner != clean_owner
                        and _simlock_resource_is_android_serial(lease.resource)
                    ),
                    None,
                )
                if primary_slot is not None or foreign_serial_simlock is not None:
                    needs_inventory_before_grant = True
                    unverifiable_foreign_simlock = foreign_serial_simlock
            elif slot_has_unresolved_identity:
                needs_inventory_before_grant = True

        # CodeRabbit R9 #6: If an active foreign simlock (e.g. Android transient emulator-* serial
        # or alias-capable backend simlock) requires inventory verification that is unavailable
        # because no driver is registered, fail closed instead of granting a cached lease!
        if not has_driver and unverifiable_foreign_simlock is not None:
            warn = sanitize_warning(
                f"Cannot verify foreign simlock on {unverifiable_foreign_simlock.resource!r} "
                f"without a driver for {clean_backend.value!r}."
            )
            return (
                WarmPoolActionResult(
                    ok=False,
                    action=action,
                    slot_id=target_slot_id,
                    device_name=target_name,
                    backend=clean_backend,
                    state="leased",
                    previous_state=prev_st,
                    transition="refused_simlock",
                    detail=sanitize_detail(
                        f"Refusing to {action} {target_name!r}: active foreign simlock on "
                        f"{unverifiable_foreign_simlock.resource!r} "
                        f"(owner={unverifiable_foreign_simlock.owner!r}) cannot be checked "
                        f"without a driver for backend {clean_backend.value!r}."
                    ),
                    slot=primary_slot,
                    duration_ms=_duration_ms(started),
                    warnings=(warn,),
                    data={
                        "missing_driver": clean_backend.value,
                        "simlock_resource": unverifiable_foreign_simlock.resource,
                        "simlock_owner": unverifiable_foreign_simlock.owner,
                    },
                ),
                primary_slot,
                merged_persistent,
                merged_guard,
            )

        # CodeRabbit R5 #4, R6 #1, R8 #5, R9 #7, R14 #4, R21 #4, R22 #1, R23 #2 & R24 #1:
        # - Apply the live-state check to BOTH reentrant renewals AND new warm-slot grants.
        # - Never grant a no-boot Android renewal/acquire or clear identity_unresolved from an
        #   earlier probe if ANY matched slot's revision OR inventory_generation changed while
        #   unlocked (e.g. concurrent reconcile_warm_pool observed a replacement serial or
        #   duplicate-instance ambiguity!).
        # - Never grant a cached lease on a row whose identity is unresolved unless live inventory
        #   ITSELF confirmed a unique canonical UUID (or, for Android, a fresh single running AVD
        #   with one live serial). When Android live inventory affirmatively confirms the emulator
        #   is stopped (not ambiguous), let Step 4 report not_warm (auto_warm=False) or recover it!
        matched_revisions_fresh = (
            pre_probe_revisions is None
            or all(pre_probe_revisions.get(s.slot_id) == s.revision for s in matched_slots)
        ) and (
            pre_probe_inventory_generations is None
            or all(
                pre_probe_inventory_generations.get(s.slot_id) == s.inventory_generation
                for s in matched_slots
            )
        )
        effective_android_confirmed = android_identity_confirmed and matched_revisions_fresh
        live_confirms_not_warm = probed_live_state in {"cold", "frozen", "standby"}
        android_stopped_allows_step4 = (
            clean_backend is BackendKind.ANDROID
            and live_confirms_not_warm
            and not ambiguous_display_name
        )
        live_identity_confirmed = (
            inventory_confirmed_uuid is not None or effective_android_confirmed
        )
        if (
            slot_has_unresolved_identity
            and not android_stopped_allows_step4
            and ((allow_fast_grant and not live_identity_confirmed) or not has_driver)
        ):
            unresolved_slot = next(
                (s for s in matched_slots if s.identity_unresolved),
                primary_slot,
            )
            if unresolved_slot is not None and (
                unresolved_slot.state in {"warm", "leased"} or not clean_auto_warm or not has_driver
            ):
                warn = sanitize_warning(
                    f"Slot {unresolved_slot.slot_id!r} has unresolved alias overflow identity "
                    "and cannot be leased until live inventory establishes its canonical UUID."
                )
                return (
                    WarmPoolActionResult(
                        ok=False,
                        action=action,
                        slot_id=unresolved_slot.slot_id,
                        device_name=unresolved_slot.device_name,
                        backend=clean_backend,
                        state=unresolved_slot.state,
                        previous_state=unresolved_slot.state,
                        transition="identity_unresolved",
                        detail=sanitize_detail(
                            f"Refusing to lease {unresolved_slot.slot_id!r}: prior post-boot "
                            "alias overflow left device identity unresolved; resolve live "
                            "inventory identity before retrying."
                        ),
                        slot=unresolved_slot,
                        duration_ms=_duration_ms(started),
                        warnings=(warn,),
                        data={"identity_unresolved": True},
                    ),
                    unresolved_slot,
                    merged_persistent,
                    merged_guard,
                )

        # CodeRabbit R9 #5, R10 #2 & R14 #3: Before EITHER cached renewal (acquire) OR Phase 1/2
        # warm dispatch (warm --lease-owner), refuse if an active lease has unresolved identity,
        # would drop any stored candidate UUID, or is addressed via an ambiguous display name!
        if clean_reentrant and renewable_slots:
            for rslot in renewable_slots:
                rslot_uuids = (
                    {_extract_uuid(a) for a in rslot.all_aliases() if is_uuid_identifier(a)}
                    if clean_backend is not BackendKind.ANDROID
                    else set()
                )
                merged_uuids = (
                    {_extract_uuid(a) for a in merged_persistent if is_uuid_identifier(a)}
                    if clean_backend is not BackendKind.ANDROID
                    else set()
                )
                renew_identity_ambiguous = _is_cached_grant_identity_ambiguous(
                    clean_backend,
                    rslot,
                    matched_slots=matched_slots,
                    merged_persistent=merged_persistent,
                    merged_guard=merged_guard,
                    inventory_confirmed_uuid=inventory_confirmed_uuid,
                    ambiguous_display_name=ambiguous_display_name,
                    android_identity_confirmed=effective_android_confirmed,
                    is_renewal=True,
                )
                # CodeRabbit R15 #9 & R16 #7:
                # - For an unresolved active Android lease, defer refusal on the pre-probe pass
                #   when a driver is available so live inventory can confirm a single running
                #   serial before renewing.
                # - For an active legacy UUID-less simulator lease, NEVER extend expiry or
                #   dispatch lease-backed recovery using readiness from a mutable/reused display
                #   name — leave the existing lease, expiry, state, and aliases completely intact!
                if _should_block_ambiguous_renewal(
                    clean_backend,
                    rslot,
                    effective_android_confirmed=effective_android_confirmed,
                    android_stopped_allows_step4=android_stopped_allows_step4,
                    allow_fast_grant=allow_fast_grant,
                    has_driver=has_driver,
                    rslot_uuids=rslot_uuids,
                    merged_uuids=merged_uuids,
                    leased_identity_would_drop=leased_identity_would_drop,
                    renew_identity_ambiguous=renew_identity_ambiguous,
                ):
                    warn = sanitize_warning(
                        f"Refusing to {action} ambiguous active lease {rslot.lease_id!r} on "
                        f"{rslot.slot_id!r} without a unique verified identity."
                    )
                    return (
                        WarmPoolActionResult(
                            ok=False,
                            action=action,
                            slot_id=rslot.slot_id,
                            device_name=rslot.device_name,
                            backend=clean_backend,
                            state=rslot.state,
                            previous_state=rslot.state,
                            transition="identity_unresolved",
                            detail=sanitize_detail(
                                f"Refusing to {action} active lease {rslot.lease_id!r} on "
                                f"{rslot.slot_id!r}: identity is ambiguous or cannot proceed "
                                "without altering stored candidate UUIDs; existing lease left "
                                "intact."
                            ),
                            slot=rslot,
                            duration_ms=_duration_ms(started),
                            warnings=(warn,),
                            data={
                                "identity_unresolved": True,
                                "ambiguous_display_name": ambiguous_display_name,
                                "lease_id": rslot.lease_id,
                                "lease_owner": rslot.lease_owner,
                                "candidate_slots": [s.slot_id for s in matched_slots],
                            },
                        ),
                        rslot,
                        merged_persistent,
                        merged_guard,
                    )

        # CodeRabbit R23 #2 & R24 #1: Reject stale Android inventory BEFORE either cached lease
        # path (Step 4 renewal OR Step 5 direct warm acquire) OR Phase 1 boot reservation can act on
        # stale pre-probe serials after any matched slot's revision or inventory_generation changed
        # while unlocked!
        if (
            clean_backend in {BackendKind.ANDROID, BackendKind.LINUX_X86SIM}
            and allow_fast_grant
            and not matched_revisions_fresh
            and matched_slots
        ):
            stale_slot = (
                renewable_slots[0]
                if renewable_slots
                else (primary_slot if primary_slot is not None else matched_slots[0])
            )
            warn = sanitize_warning(
                f"Slot {stale_slot.slot_id!r} changed during live {clean_backend.value} "
                "inventory probe (revision or inventory generation mismatch); refusing "
                "grant/reservation from stale inventory."
            )
            return (
                WarmPoolActionResult(
                    ok=False,
                    action=action,
                    slot_id=stale_slot.slot_id,
                    device_name=stale_slot.device_name,
                    backend=clean_backend,
                    state=stale_slot.state,
                    previous_state=stale_slot.state,
                    transition="stale_inventory",
                    detail=sanitize_detail(
                        f"Refusing to {action} {stale_slot.slot_id!r}: slot revision or inventory "
                        f"generation changed during live {clean_backend.value} inventory probe; "
                        "retry with fresh inventory."
                    ),
                    slot=stale_slot,
                    duration_ms=_duration_ms(started),
                    warnings=(warn,),
                    data={
                        "stale_inventory": True,
                        "retryable": True,
                        "pre_probe_revision": (
                            pre_probe_revisions.get(stale_slot.slot_id)
                            if pre_probe_revisions is not None
                            else None
                        ),
                        "current_revision": stale_slot.revision,
                        "pre_probe_inventory_generation": (
                            pre_probe_inventory_generations.get(stale_slot.slot_id)
                            if pre_probe_inventory_generations is not None
                            else None
                        ),
                        "current_inventory_generation": stale_slot.inventory_generation,
                    },
                ),
                stale_slot,
                merged_persistent,
                merged_guard,
            )

        # Stopped, missing, unreadable and serial-less rows cannot justify a cached grant.
        # Leave ambiguity to the explicit refusal below.
        force_android_cold = _should_force_android_cold_on_unconfirmed_grant(
            clean_backend,
            allow_fast_grant=allow_fast_grant,
            effective_android_confirmed=effective_android_confirmed,
            ambiguous_display_name=ambiguous_display_name,
        )
        live_confirms_not_warm = live_confirms_not_warm or force_android_cold
        probed_live_state = "cold" if force_android_cold else probed_live_state

        # 4. Same-owner reentrant renewal (only AFTER all matching slots & simlocks passed!).
        # CodeRabbit R21 #4 & R22 #1/#2: For an active Android lease parked in 'cold' (e.g. after
        # duplicate detection) or carrying an abandoned reservation, defer not_warm on Pass 1 when
        # a driver is available, and on Pass 2 renew the exact same lease_id without booting ONLY
        # when live inventory confirms 1 running instance AND slot revision did not change during
        # the unlocked probe; clear any abandoned pending_op metadata upon renewal!
        if action == "acquire" and clean_reentrant and renewable_slots and clean_ttl is not None:
            renew_slot = (
                None
                if live_confirms_not_warm
                else next(
                    (
                        s
                        for s in renewable_slots
                        if s.state in {"leased", "warm"}
                        or (clean_backend is BackendKind.ANDROID and effective_android_confirmed)
                    ),
                    None,
                )
            )
            if renew_slot is not None:
                if needs_inventory_before_grant:
                    return None, renew_slot, merged_persistent, merged_guard
                defer_renew, renew_probe_refusal = _check_auto_warm_x86sim_cached_readiness(
                    slot=renew_slot,
                    clean_name=clean_name,
                    clean_backend=clean_backend,
                    allow_fast_grant=allow_fast_grant,
                    has_driver=has_driver,
                    clean_auto_warm=clean_auto_warm,
                    probe_error=probe_error,
                    probed_live_state=probed_live_state,
                    started=started,
                )
                if renew_probe_refusal is not None:
                    return renew_probe_refusal, renew_slot, merged_persistent, merged_guard
                if defer_renew:
                    return None, renew_slot, merged_persistent, merged_guard
                return _grant_cached_slot_locked(
                    clean_paths,
                    snapshot,
                    renew_slot,
                    renewing=True,
                    clean_preset=None,
                    action=action,
                    clean_name=clean_name,
                    clean_owner=clean_owner,
                    clean_ttl=clean_ttl,
                    clean_auto_warm=clean_auto_warm,
                    clean_dry_run=clean_dry_run,
                    merged_persistent=merged_persistent,
                    merged_guard=merged_guard,
                    effective_android_confirmed=effective_android_confirmed,
                    started=started,
                )

            # CodeRabbit R5 #3 & R6 #1: An alias-matched row ALREADY holds an active lease for
            # this owner, but cannot immediately renew (cold row or live inventory reported
            # stopped/frozen/standby). NEVER fall through to Step 5 and issue a second lease!
            active_leased_slot = renewable_slots[0]
            if not clean_auto_warm:
                if clean_backend is BackendKind.ANDROID and not allow_fast_grant and has_driver:
                    return None, active_leased_slot, merged_persistent, merged_guard
                reported_state = (
                    probed_live_state
                    if live_confirms_not_warm and probed_live_state is not None
                    else active_leased_slot.state
                )
                return (
                    WarmPoolActionResult(
                        ok=False,
                        action="acquire",
                        slot_id=active_leased_slot.slot_id,
                        device_name=active_leased_slot.device_name,
                        backend=clean_backend,
                        state=reported_state,
                        previous_state=reported_state,
                        transition="not_warm",
                        detail=(
                            f"Active leased slot {active_leased_slot.slot_id!r} "
                            f"(lease_id={active_leased_slot.lease_id!r}) is in state "
                            f"{reported_state!r}, not 'warm'. Pass auto_warm=True to "
                            "recover it while retaining the existing lease."
                        ),
                        slot=active_leased_slot,
                        duration_ms=_duration_ms(started),
                        data={
                            "auto_warm": False,
                            "lease_id": active_leased_slot.lease_id,
                            "lease_owner": active_leased_slot.lease_owner,
                            **(
                                {"live_state": probed_live_state}
                                if probed_live_state is not None
                                else {}
                            ),
                        },
                    ),
                    active_leased_slot,
                    merged_persistent,
                    merged_guard,
                )
            # Recover/warm ON the existing active leased row (retaining its exact lease_id!).
            return None, active_leased_slot, merged_persistent, merged_guard

        # 5. Direct acquire on an already-warm slot (with fresh post-simlock clock!).
        # CodeRabbit R4 #5 & R5 #4: Select ANY warm slot among alias-matched rows (only AFTER
        # Steps 1-3 checked ALL matching rows & simlocks for conflicts!), EXCEPT when live
        # inventory already confirmed the device is stopped/frozen/standby!
        if action == "acquire" and clean_ttl is not None:
            warm_slot = (
                None
                if live_confirms_not_warm
                else next(
                    (s for s in matched_slots if s.state == "warm" and s.pending_op is None),
                    None,
                )
            )
            if warm_slot is not None:
                direct_identity_ambiguous = _is_cached_grant_identity_ambiguous(
                    clean_backend,
                    warm_slot,
                    matched_slots=matched_slots,
                    merged_persistent=merged_persistent,
                    merged_guard=merged_guard,
                    inventory_confirmed_uuid=inventory_confirmed_uuid,
                    ambiguous_display_name=ambiguous_display_name,
                    android_identity_confirmed=effective_android_confirmed,
                    is_renewal=False,
                )
                # CodeRabbit R13 #1: Defer to live inventory when a driver can still disambiguate,
                # and refuse a direct lease BEFORE mutating or saving any row whenever merged
                # candidate identities remain ambiguous!
                if needs_inventory_before_grant and (has_driver or not direct_identity_ambiguous):
                    return None, warm_slot, merged_persistent, merged_guard
                if direct_identity_ambiguous:
                    warn = sanitize_warning(
                        f"Cannot grant cached lease for {clean_name!r}: identity matches "
                        "multiple candidate devices and could not be uniquely verified."
                    )
                    return (
                        WarmPoolActionResult(
                            ok=False,
                            action="acquire",
                            slot_id=warm_slot.slot_id,
                            device_name=warm_slot.device_name,
                            backend=clean_backend,
                            state=warm_slot.state,
                            previous_state=warm_slot.state,
                            transition="identity_unresolved",
                            detail=sanitize_detail(
                                f"Refusing direct lease for {clean_name!r}: merged identity "
                                "remains ambiguous across multiple candidate devices; resolve "
                                "via unique device UUID or live inventory first."
                            ),
                            slot=warm_slot,
                            duration_ms=_duration_ms(started),
                            warnings=(warn,),
                            data={
                                "identity_unresolved": True,
                                "ambiguous_display_name": ambiguous_display_name,
                                "candidate_slots": [s.slot_id for s in matched_slots],
                            },
                        ),
                        warm_slot,
                        merged_persistent,
                        merged_guard,
                    )
                defer_warm, warm_probe_refusal = _check_auto_warm_x86sim_cached_readiness(
                    slot=warm_slot,
                    clean_name=clean_name,
                    clean_backend=clean_backend,
                    allow_fast_grant=allow_fast_grant,
                    has_driver=has_driver,
                    clean_auto_warm=clean_auto_warm,
                    probe_error=probe_error,
                    probed_live_state=probed_live_state,
                    started=started,
                )
                if warm_probe_refusal is not None:
                    return warm_probe_refusal, warm_slot, merged_persistent, merged_guard
                if defer_warm:
                    return None, warm_slot, merged_persistent, merged_guard
                return _grant_cached_slot_locked(
                    clean_paths,
                    snapshot,
                    warm_slot,
                    renewing=False,
                    action="acquire",
                    effective_android_confirmed=effective_android_confirmed,
                    clean_name=clean_name,
                    clean_owner=clean_owner,
                    clean_preset=clean_preset,
                    clean_ttl=clean_ttl,
                    clean_auto_warm=clean_auto_warm,
                    clean_dry_run=clean_dry_run,
                    merged_persistent=merged_persistent,
                    merged_guard=merged_guard,
                    started=started,
                )
            if not clean_auto_warm:
                # CodeRabbit R3 #9 & R4 #5: Defer not_warm on the pre-probe fast path whenever
                # another warm/leased slot on this alias-capable backend could still resolve to
                # this device (even if an exact-name cold row already exists!).
                matched_ids = {s.slot_id for s in matched_slots}
                effective_uuid = target_uuid or (
                    primary_slot.canonical_uuid() if primary_slot is not None else None
                )
                if (
                    not allow_fast_grant
                    and has_driver
                    and clean_backend in _ALIAS_CAPABLE_BACKENDS
                    and any(
                        s.backend is clean_backend
                        and s.slot_id not in matched_ids
                        and s.state in {"warm", "leased"}
                        and (
                            effective_uuid is None
                            or s.canonical_uuid() is None
                            or s.canonical_uuid() == effective_uuid
                        )
                        for s in snapshot.slots
                    )
                ):
                    return None, primary_slot, merged_persistent, merged_guard
                prev_state = (
                    probed_live_state
                    if live_confirms_not_warm and probed_live_state is not None
                    else (primary_slot.state if primary_slot is not None else "cold")
                )
                target_id = (
                    primary_slot.slot_id
                    if primary_slot is not None
                    else canonical_slot_id(clean_backend, clean_name)
                )
                target_dev = primary_slot.device_name if primary_slot is not None else clean_name
                return (
                    WarmPoolActionResult(
                        ok=False,
                        action="acquire",
                        slot_id=target_id,
                        device_name=target_dev,
                        backend=clean_backend,
                        state=prev_state,
                        previous_state=prev_state,
                        transition="not_warm",
                        detail=(
                            f"Slot {target_id!r} is in state {prev_state!r}, not 'warm'. "
                            "Warm it first or pass auto_warm=True."
                        ),
                        slot=primary_slot,
                        duration_ms=_duration_ms(started),
                        data={
                            "auto_warm": False,
                            **(
                                {"live_state": probed_live_state}
                                if probed_live_state is not None
                                else {}
                            ),
                        },
                    ),
                    primary_slot,
                    merged_persistent,
                    merged_guard,
                )

    if (
        clean_owner is None
        and clean_backend in {BackendKind.ANDROID, BackendKind.LINUX_X86SIM}
        and allow_fast_grant
        and matched_slots
    ):
        warm_revisions_fresh = (
            pre_probe_revisions is None
            or all(pre_probe_revisions.get(s.slot_id) == s.revision for s in matched_slots)
        ) and (
            pre_probe_inventory_generations is None
            or all(
                pre_probe_inventory_generations.get(s.slot_id) == s.inventory_generation
                for s in matched_slots
            )
        )
        if not warm_revisions_fresh:
            stale_slot = primary_slot if primary_slot is not None else matched_slots[0]
            warn = sanitize_warning(
                f"Slot {stale_slot.slot_id!r} changed during live {clean_backend.value} "
                "inventory probe (revision or inventory generation mismatch); refusing "
                "warm reservation from stale inventory."
            )
            return (
                WarmPoolActionResult(
                    ok=False,
                    action=action,
                    slot_id=stale_slot.slot_id,
                    device_name=stale_slot.device_name,
                    backend=clean_backend,
                    state=stale_slot.state,
                    previous_state=stale_slot.state,
                    transition="stale_inventory",
                    detail=sanitize_detail(
                        f"Refusing to {action} {stale_slot.slot_id!r}: slot revision or inventory "
                        f"generation changed during live {clean_backend.value} inventory probe; "
                        "retry with fresh inventory."
                    ),
                    slot=stale_slot,
                    duration_ms=_duration_ms(started),
                    warnings=(warn,),
                    data={
                        "stale_inventory": True,
                        "retryable": True,
                        "pre_probe_revision": (
                            pre_probe_revisions.get(stale_slot.slot_id)
                            if pre_probe_revisions is not None
                            else None
                        ),
                        "current_revision": stale_slot.revision,
                        "pre_probe_inventory_generation": (
                            pre_probe_inventory_generations.get(stale_slot.slot_id)
                            if pre_probe_inventory_generations is not None
                            else None
                        ),
                        "current_inventory_generation": stale_slot.inventory_generation,
                    },
                ),
                stale_slot,
                merged_persistent,
                merged_guard,
            )

    # Prefer an existing active leased row as reservation target for same-owner warm requests too!
    selected_slot = renewable_slots[0] if renewable_slots else primary_slot
    return None, selected_slot, merged_persistent, merged_guard


def _reconcile_post_boot_probe_identity(
    clean_paths: SimboxPaths,
    *,
    clean_backend: BackendKind,
    clean_owner: str | None,
    ok: bool,
    existing_slot: WarmPoolSlot | None,
    direct_uuid: str | None,
    preserve_legacy_unanchored_sim: bool,
    boot_action_identity_conflict: bool,
    probe: _LiveDeviceProbe,
    dispatch_device_name: str,
    target_device_name: str,
    resolved_driver: Any,
    reserved_guard_aliases: tuple[str, ...],
    post_aliases: tuple[str, ...],
    boot_verified_uuid: str | None,
) -> tuple[bool, tuple[str, ...], str | None]:
    """Run optional post-boot live inventory probe for fresh/unanchored simulator grants."""
    if (
        ok
        and clean_owner is not None
        and clean_backend is BackendKind.LINUX_X86SIM
        and existing_slot is None
        and direct_uuid is None
        and not boot_action_identity_conflict
        and probe.inventory_confirmed_uuid is None
        and not probe.ambiguous_display_name
        and callable(getattr(resolved_driver, "list_devices", None))
    ):
        post_boot_probe = _probe_live_device(
            clean_paths,
            clean_backend,
            dispatch_device_name,
            resolved_driver,
            match_aliases=reserved_guard_aliases,
        )
        post_boot_uuid = post_boot_probe.inventory_confirmed_uuid
        if (
            post_boot_probe.probe_error is not None
            or post_boot_probe.identity_conflict
            or post_boot_probe.ambiguous_display_name
            or post_boot_probe.live_state != "running"
            or (
                boot_verified_uuid is not None
                and post_boot_uuid is not None
                and boot_verified_uuid != post_boot_uuid
            )
        ):
            return True, (), None
        if post_boot_uuid is not None:
            merged = _merge_aliases(
                post_aliases,
                post_boot_probe.persistent_aliases,
                backend=clean_backend,
                preserve_primary=target_device_name,
                exclude_keys=post_boot_probe.ambiguous_names,
                preferred_uuid=post_boot_uuid,
            )
            return False, merged, post_boot_uuid
        return False, post_aliases, boot_verified_uuid

    if (
        ok
        and clean_owner is not None
        and clean_backend in _UUID_SIMULATOR_BACKENDS
        and not preserve_legacy_unanchored_sim
        and not boot_action_identity_conflict
        and probe.inventory_confirmed_uuid is None
        and boot_verified_uuid is None
        and not probe.ambiguous_display_name
    ):
        post_boot_probe = _probe_live_device(
            clean_paths,
            clean_backend,
            dispatch_device_name,
            resolved_driver,
            match_aliases=reserved_guard_aliases,
        )
        if (
            post_boot_probe.probe_error is None
            and not post_boot_probe.ambiguous_display_name
            and post_boot_probe.inventory_confirmed_uuid is not None
        ):
            found_uuid = post_boot_probe.inventory_confirmed_uuid
            merged = _merge_aliases(
                post_aliases,
                post_boot_probe.persistent_aliases,
                backend=clean_backend,
                preserve_primary=target_device_name,
                exclude_keys=post_boot_probe.ambiguous_names,
                preferred_uuid=found_uuid,
            )
            return False, merged, found_uuid
    return boot_action_identity_conflict, post_aliases, boot_verified_uuid


@dataclass(frozen=True)
class _WarmRequest:
    """Validated inputs shared by both admission checks and the final commit."""

    paths: SimboxPaths
    action: str
    backend: BackendKind
    name: str
    preset: str | None
    owner: str | None
    ttl: int | None
    dry_run: bool
    reentrant: bool
    auto_warm: bool
    started: float


def _validate_warm_request(
    paths: SimboxPaths,
    *,
    action: str,
    backend: BackendKind,
    device_name: str,
    preset: str | None,
    lease_owner: str | None,
    lease_ttl_seconds: int | None,
    dry_run: bool,
    reentrant: bool,
    auto_warm: bool,
) -> _WarmRequest:
    """Validate all inputs before driver resolution, including for a dry run."""
    started = time.monotonic()
    clean_paths = _validate_paths(paths)
    clean_backend = _validate_backend(backend)
    clean_name = validate_driver_device_name(device_name)
    clean_preset = (
        validate_driver_preset(
            preset,
            allow_oci_ref=(clean_backend is BackendKind.MAC_TART_VM),
        )
        if preset is not None
        else None
    )
    clean_dry_run = _validate_bool(dry_run, "dry_run")
    clean_reentrant = _validate_bool(reentrant, "reentrant")
    clean_auto_warm = _validate_bool(auto_warm, "auto_warm")
    clean_owner = (
        validate_fabric_slug(lease_owner, "lease_owner") if lease_owner is not None else None
    )
    if clean_owner is None and lease_ttl_seconds is not None:
        raise FabricError("lease_ttl_seconds requires lease_owner to be specified")
    clean_ttl = (
        validate_int_range(
            lease_ttl_seconds,
            label="lease_ttl_seconds",
            minimum=MIN_LEASE_TTL_SECONDS,
            maximum=MAX_LEASE_TTL_SECONDS,
            error_cls=FabricError,
        )
        if lease_ttl_seconds is not None
        else (DEFAULT_LEASE_TTL_SECONDS if clean_owner is not None else None)
    )

    return _WarmRequest(
        paths=clean_paths,
        action=action,
        backend=clean_backend,
        name=clean_name,
        preset=clean_preset,
        owner=clean_owner,
        ttl=clean_ttl,
        dry_run=clean_dry_run,
        reentrant=clean_reentrant,
        auto_warm=clean_auto_warm,
        started=started,
    )


def _warm_dry_run(
    request: _WarmRequest, slot: WarmPoolSlot | None, target_id: str, target_dev: str
) -> WarmPoolActionResult:
    """Report the selected storage identity without reserving it."""
    return WarmPoolActionResult(
        ok=True,
        action=request.action,
        slot_id=target_id,
        device_name=target_dev,
        backend=request.backend,
        state="leased" if request.owner is not None else "warm",
        previous_state=slot.state if slot is not None else None,
        transition="dry_run",
        detail=(
            f"Dry-run: would warm {request.backend.value} device {target_dev!r}"
            + (f" and lease to {request.owner!r}" if request.owner else "")
        ),
        slot=slot,
        duration_ms=_duration_ms(request.started),
        data={
            "dry_run": True,
            "preset": request.preset,
            "lease_owner": request.owner,
            "lease_ttl_seconds": request.ttl,
        },
    )


@dataclass(frozen=True)
class _WarmLookup:
    """Snapshot evidence to revalidate after unlocked inventory I/O."""

    slot: WarmPoolSlot | None
    guards: tuple[str, ...]
    revisions: Mapping[str, int]
    generations: Mapping[str, int]


def _lookup_warm_slot_locked(
    request: _WarmRequest, direct_uuid: str | None, resolved_driver: Any | None
) -> _WarmLookup | WarmPoolActionResult:
    """Handle immediate refusals and dry runs before probing inventory."""
    initial_snap = _load_snapshot_locked(request.paths)
    pre_probe_revisions: dict[str, int] = {
        s.slot_id: s.revision for s in initial_snap.slots if s.backend is request.backend
    }
    pre_probe_inventory_generations: dict[str, int] = {
        s.slot_id: s.inventory_generation
        for s in initial_snap.slots
        if s.backend is request.backend
    }
    fast_result, fast_slot, _known_persistent, known_guard = _evaluate_warm_or_acquire_locked(
        request.paths,
        initial_snap,
        action=request.action,
        clean_name=request.name,
        clean_backend=request.backend,
        clean_preset=request.preset,
        clean_owner=request.owner,
        clean_ttl=request.ttl,
        clean_reentrant=request.reentrant,
        clean_auto_warm=request.auto_warm,
        clean_dry_run=request.dry_run,
        persistent_aliases=(request.name,),
        guard_aliases=(request.name,),
        target_uuid=direct_uuid,
        allow_fast_grant=False,
        has_driver=resolved_driver is not None,
        started=request.started,
    )
    if fast_result is not None:
        return fast_result
    if resolved_driver is None:
        slot_id = canonical_slot_id(request.backend, request.name)
        warn = sanitize_warning(f"No driver registered for backend {request.backend.value!r}.")
        return WarmPoolActionResult(
            ok=False,
            action=request.action,
            slot_id=slot_id,
            device_name=request.name,
            backend=request.backend,
            state="cold",
            previous_state=fast_slot.state if fast_slot is not None else None,
            transition="unsupported",
            detail=(
                f"Cannot {request.action} {request.name!r}: no driver available for backend "
                f"{request.backend.value!r}."
            ),
            slot=fast_slot,
            duration_ms=_duration_ms(request.started),
            warnings=(warn,),
            data={"missing_driver": request.backend.value, "dry_run": request.dry_run},
        )
    if request.dry_run and not (
        request.owner is not None
        and (request.backend in _ALIAS_CAPABLE_BACKENDS or request.backend is BackendKind.ANDROID)
    ):
        target_id = (
            fast_slot.slot_id
            if fast_slot is not None
            else canonical_slot_id(request.backend, request.name)
        )
        target_dev = fast_slot.device_name if fast_slot is not None else request.name

        return _warm_dry_run(request, fast_slot, target_id, target_dev)
    return _WarmLookup(fast_slot, known_guard, pre_probe_revisions, pre_probe_inventory_generations)


@dataclass(frozen=True)
class _WarmInventory:
    """Keep bounded storage aliases separate from the full conflict check."""

    probe: _LiveDeviceProbe
    persistent: tuple[str, ...]
    guards: tuple[str, ...]


def _probe_warm_inventory(
    request: _WarmRequest, lookup: _WarmLookup, resolved_driver: Any
) -> _WarmInventory:
    """Probe outside the pool lock, carrying forward Linux recovery evidence."""
    fast_slot = lookup.slot if request.backend is BackendKind.LINUX_X86SIM else None
    probe = _probe_live_device(
        request.paths,
        request.backend,
        request.name,
        resolved_driver,
        match_aliases=lookup.guards,
        prior_freeze_record_name=(fast_slot.freeze_record_name if fast_slot is not None else None),
        prior_freeze_record_basename=(
            fast_slot.freeze_record_basename if fast_slot is not None else None
        ),
        prior_tracked_freeze_basenames=(
            fast_slot.tracked_freeze_record_basenames if fast_slot is not None else ()
        ),
        prior_tracked_freeze_owners=(
            dict(fast_slot.tracked_freeze_record_owners) if fast_slot is not None else None
        ),
        prior_tracked_freeze_overflow=(
            fast_slot.tracked_freeze_records_overflow if fast_slot is not None else False
        ),
    )
    # Handle conflicting inventory before enforcing the persisted alias storage limit so
    # 32-alias unresolved slots still return refused_identity cleanly without raising.
    combined_persistent = (
        ()
        if probe.identity_conflict
        else _merge_aliases(
            probe.persistent_aliases,
            backend=request.backend,
            preserve_primary=request.name,
        )
    )
    # CodeRabbit R3 #3: Put live-probed guard aliases FIRST and pass max_items=None so the
    # 32-entry persisted alias cap can NEVER truncate identifiers from lease/simlock checks!
    combined_guard = _merge_aliases(
        probe.guard_aliases,
        lookup.guards,
        backend=request.backend,
        preserve_primary=request.name,
        max_items=None,
    )

    return _WarmInventory(probe, combined_persistent, combined_guard)


@dataclass(frozen=True)
class _WarmTarget:
    """The dispatch selector can differ from the persistent storage key."""

    existing: WarmPoolSlot | None
    dispatch_name: str
    name: str
    slot_id: str
    aliases: tuple[str, ...]
    guards: tuple[str, ...]


def _select_warm_target_locked(
    request: _WarmRequest,
    snapshot: WarmPoolSnapshot,
    probe: _LiveDeviceProbe,
    existing_slot: WarmPoolSlot | None,
    final_persistent: tuple[str, ...],
    final_guard: tuple[str, ...],
) -> _WarmTarget | WarmPoolActionResult:
    """Reject reassigned names and storage collisions before choosing a key."""
    dispatch_device_name, dispatch_refusal = _resolve_dispatch_device_target(
        request.backend,
        request.name,
        probe,
        existing_slot=existing_slot,
    )
    if dispatch_refusal is not None:
        target_id = (
            existing_slot.slot_id
            if existing_slot is not None
            else canonical_slot_id(request.backend, request.name)
        )
        target_dev = existing_slot.device_name if existing_slot is not None else request.name
        prev_st = existing_slot.state if existing_slot is not None else "cold"
        warn = sanitize_warning(dispatch_refusal)
        return WarmPoolActionResult(
            ok=False,
            action=request.action,
            slot_id=target_id,
            device_name=target_dev,
            backend=request.backend,
            state=prev_st,
            previous_state=prev_st,
            transition="name_mismatch",
            detail=sanitize_detail(dispatch_refusal),
            slot=existing_slot,
            duration_ms=_duration_ms(request.started),
            warnings=(warn,),
            data={"canonical_uuid": probe.raw_canonical_uuid},
        )

    # CodeRabbit R5 #5: Verify storage key does not collide with another device's row!
    (
        target_device_name,
        target_slot_id,
        storage_redirected,
        storage_conflict,
    ) = _resolve_storage_slot_key(
        snapshot,
        backend=request.backend,
        clean_name=request.name,
        existing_slot=existing_slot,
        target_uuid=probe.canonical_uuid,
        raw_target_uuid=probe.raw_canonical_uuid,
    )
    if storage_conflict is not None:
        warn = sanitize_warning(storage_conflict)
        return WarmPoolActionResult(
            ok=False,
            action=request.action,
            slot_id=target_slot_id,
            device_name=target_device_name,
            backend=request.backend,
            state="cold",
            previous_state="cold",
            transition="slot_conflict",
            detail=sanitize_detail(storage_conflict),
            slot=existing_slot,
            duration_ms=_duration_ms(request.started),
            warnings=(warn,),
            data={"canonical_uuid": probe.raw_canonical_uuid},
        )
    if storage_redirected:
        final_persistent = _merge_aliases(
            (target_device_name,),
            (
                a
                for a in final_persistent
                if _normalize_alias_key(a, backend=request.backend)
                != _normalize_alias_key(request.name, backend=request.backend)
            ),
            backend=request.backend,
            preserve_primary=target_device_name,
        )

    if request.dry_run:
        return _warm_dry_run(request, existing_slot, target_slot_id, target_device_name)
    return _WarmTarget(
        existing_slot,
        dispatch_device_name,
        target_device_name,
        target_slot_id,
        final_persistent,
        final_guard,
    )


def _admit_warm_slot_locked(
    request: _WarmRequest,
    snapshot: WarmPoolSnapshot,
    lookup: _WarmLookup,
    inventory: _WarmInventory,
) -> _WarmTarget | WarmPoolActionResult:
    """Revalidate generations and allow cached grants with fresh inventory."""
    probe = inventory.probe
    # Astra P1 #6: Fail closed if list_devices() failed while active leases exist.
    matched_pre = _find_matching_slots(
        snapshot,
        request.backend,
        inventory.guards,
        device_name=request.name,
        target_uuid=probe.canonical_uuid,
    )
    probe_refusal = _fail_closed_on_probe_error(
        request.paths,
        snapshot,
        action=request.action,
        clean_name=request.name,
        clean_backend=request.backend,
        owner=request.owner,
        existing=matched_pre[0] if matched_pre else None,
        probe=probe,
        now=datetime.now(UTC),
        started=request.started,
    )
    if probe_refusal is not None:
        return probe_refusal

    # Re-evaluate admission atomically with all discovered aliases & live state!
    check_result, existing_slot, final_persistent, final_guard = _evaluate_warm_or_acquire_locked(
        request.paths,
        snapshot,
        action=request.action,
        clean_name=request.name,
        clean_backend=request.backend,
        clean_preset=request.preset,
        clean_owner=request.owner,
        clean_ttl=request.ttl,
        clean_reentrant=request.reentrant,
        clean_auto_warm=request.auto_warm,
        clean_dry_run=request.dry_run,
        persistent_aliases=inventory.persistent,
        guard_aliases=inventory.guards,
        target_uuid=probe.canonical_uuid,
        allow_fast_grant=True,
        has_driver=True,
        started=request.started,
        ambiguous_names=probe.ambiguous_names,
        ambiguous_display_name=probe.ambiguous_display_name,
        extra_live_aliases=probe.live_ephemeral_aliases,
        probed_live_state="cold" if probe.live_state == "unready" else probe.live_state,
        inventory_confirmed_uuid=probe.inventory_confirmed_uuid,
        android_identity_confirmed=_probe_uniquely_confirms_android_running(
            request.backend,
            probe_error=probe.probe_error,
            ambiguous_display_name=probe.ambiguous_display_name,
            live_state=probe.live_state,
            live_ephemeral_aliases=probe.live_ephemeral_aliases,
        ),
        probe_error=probe.probe_error,
        pre_probe_revisions=lookup.revisions,
        pre_probe_inventory_generations=lookup.generations,
    )
    if check_result is not None:
        return check_result

    return _select_warm_target_locked(
        request, snapshot, probe, existing_slot, final_persistent, final_guard
    )


@dataclass(frozen=True)
class _WarmReservation:
    """Bind the pending row to its pre-boot identity and renewal rights."""

    pending: WarmPoolSlot
    existing: WarmPoolSlot | None
    probe: _LiveDeviceProbe
    dispatch_name: str
    guard_aliases: tuple[str, ...]
    previous_state: str
    had_prior_lease: bool
    prior_lease_id: str | None
    preserve_legacy: bool


def _plan_warm_reservation_locked(
    request: _WarmRequest,
    snapshot: WarmPoolSnapshot,
    target: _WarmTarget,
    probe: _LiveDeviceProbe,
    resolved_driver: Any,
    *,
    my_op_id: str,
    my_pid: int,
    my_host: str,
) -> _WarmReservation | WarmPoolActionResult:
    """Check freeze conflicts and preserve prior lease and cooldown evidence."""
    existing_slot = target.existing
    now = datetime.now(UTC)
    pre_warm_freeze_refusal = _check_x86sim_pre_warm_freeze_conflict(
        request.paths,
        snapshot,
        action=request.action,
        backend=request.backend,
        target_slot_id=target.slot_id,
        target_device_name=target.name,
        dispatch_device_name=target.dispatch_name,
        existing_slot=existing_slot,
        probe=probe,
        resolved_driver=resolved_driver,
        now=now,
        started=request.started,
    )
    if pre_warm_freeze_refusal is not None:
        return pre_warm_freeze_refusal
    previous_state = existing_slot.state if existing_slot is not None else "cold"
    effective_preset = request.preset or (
        existing_slot.preset if existing_slot is not None else None
    )
    reserved_lease_generation = existing_slot.lease_generation if existing_slot is not None else 0
    existing_active_lease = existing_slot is not None and existing_slot.is_actively_leased(now=now)
    # CodeRabbit 2399: Track prior lease reservation even for owner-only (lease_id=None).
    reserved_had_prior_lease = bool(
        existing_slot is not None
        and existing_active_lease
        and request.owner is not None
        and existing_slot.lease_owner == request.owner
    )
    reserved_lease_id = (
        existing_slot.lease_id if reserved_had_prior_lease and existing_slot is not None else None
    )
    reserved_guard_aliases = target.guards

    # CodeRabbit R15 #8 addendum: Preserve legacy UUID-less active simulator leases'
    # original aliases during warming/recovery so a reused display name never rebinds them.
    preserve_legacy_unanchored_sim = (
        existing_slot is not None
        and existing_active_lease
        and request.backend in _UUID_SIMULATOR_BACKENDS
        and not any(is_uuid_identifier(a) for a in existing_slot.all_aliases())
    )
    pending_slot = WarmPoolSlot(
        slot_id=target.slot_id,
        device_name=target.name,
        backend=request.backend,
        preset=effective_preset,
        state="warming",
        lease_owner=(
            existing_slot.lease_owner
            if existing_slot is not None and existing_active_lease
            else None
        ),
        lease_id=(
            existing_slot.lease_id if existing_slot is not None and existing_active_lease else None
        ),
        lease_expires_at=(
            existing_slot.lease_expires_at
            if existing_slot is not None and existing_active_lease
            else None
        ),
        pending_op="warming",
        pending_op_id=my_op_id,
        pending_op_pid=my_pid,
        pending_op_host=my_host,
        revision=(existing_slot.revision + 1) if existing_slot is not None else 1,
        lease_generation=reserved_lease_generation,
        inventory_generation=(
            existing_slot.inventory_generation if existing_slot is not None else 0
        ),
        cooling_pending=(existing_slot.cooling_pending if existing_slot is not None else False),
        late_cool_eligible=(
            existing_slot.late_cool_eligible if existing_slot is not None else False
        ),
        last_released_lease_id=(
            existing_slot.last_released_lease_id if existing_slot is not None else None
        ),
        last_released_owner=(
            existing_slot.last_released_owner if existing_slot is not None else None
        ),
        last_released_uuid=(
            existing_slot.last_released_uuid if existing_slot is not None else None
        ),
        last_released_selector=(
            existing_slot.last_released_selector if existing_slot is not None else None
        ),
        aliases=(
            existing_slot.aliases
            if (preserve_legacy_unanchored_sim and existing_slot is not None)
            else target.aliases
        ),
        identity_unresolved=(
            (
                not existing_active_lease
                and _slot_aliases_have_multiple_uuids(
                    request.backend,
                    (target.name, *target.aliases),
                )
            )
            or (
                existing_slot.identity_unresolved
                and (
                    existing_active_lease
                    or not (
                        _slot_aliases_uniquely_identify_uuid(
                            request.backend,
                            (target.name, *target.aliases),
                            probe.inventory_confirmed_uuid,
                            ambiguous_display_name=probe.ambiguous_display_name,
                        )
                        or _probe_uniquely_confirms_android_running(
                            request.backend,
                            probe_error=probe.probe_error,
                            ambiguous_display_name=probe.ambiguous_display_name,
                            live_state=probe.live_state,
                            live_ephemeral_aliases=probe.live_ephemeral_aliases,
                        )
                    )
                )
                if existing_slot is not None
                else False
            )
        ),
        updated_at=utc_now_iso(),
        last_error=None,
        freeze_record_name=(
            existing_slot.freeze_record_name if existing_slot is not None else None
        ),
        freeze_record_basename=(
            existing_slot.freeze_record_basename if existing_slot is not None else None
        ),
        tracked_freeze_record_basenames=(
            existing_slot.tracked_freeze_record_basenames if existing_slot is not None else ()
        ),
        tracked_freeze_record_owners=(
            existing_slot.tracked_freeze_record_owners if existing_slot is not None else ()
        ),
        tracked_freeze_records_overflow=(
            bool(
                (
                    existing_slot.tracked_freeze_records_overflow
                    if existing_slot is not None
                    else False
                )
                or probe.tracked_freeze_records_overflow
            )
            if request.backend is BackendKind.LINUX_X86SIM
            else False
        ),
    )

    return _WarmReservation(
        pending=pending_slot,
        existing=existing_slot,
        probe=probe,
        dispatch_name=target.dispatch_name,
        guard_aliases=reserved_guard_aliases,
        previous_state=previous_state,
        had_prior_lease=reserved_had_prior_lease,
        prior_lease_id=reserved_lease_id,
        preserve_legacy=preserve_legacy_unanchored_sim,
    )


@dataclass(frozen=True)
class _WarmBoot:
    """Backend outcome and identity evidence gathered outside the pool lock."""

    ok: bool
    state: str
    transition: str
    detail: str
    data: dict[str, Any]
    aliases: tuple[str, ...]
    live_aliases: tuple[str, ...]
    verified_uuid: str | None
    identity_conflict: bool
    android_ambiguity: bool
    android_ambiguous: bool
    android_confirmed: bool
    android_not_running: bool


def _dispatch_warm_boot(
    request: _WarmRequest,
    reservation: _WarmReservation,
    direct_uuid: str | None,
    resolved_driver: Any,
    is_default_builtin: bool,
) -> tuple[bool, str, str, str, dict[str, Any]]:
    """Bind boot to the selected UUID and translate only expected driver failures."""
    effective_pre_probed_live_state = (
        "frozen"
        if (request.backend is BackendKind.LINUX_X86SIM and reservation.previous_state == "frozen")
        else (
            None
            if (
                request.backend is BackendKind.LINUX_X86SIM
                and reservation.previous_state == "cold"
                and reservation.probe.live_state == "warm"
            )
            else reservation.probe.live_state
        )
    )
    expected_boot_uuid = (
        reservation.probe.inventory_confirmed_uuid
        or (
            reservation.existing.canonical_uuid()
            if reservation.existing is not None and not reservation.existing.identity_unresolved
            else None
        )
        or (direct_uuid if request.backend is BackendKind.LINUX_X86SIM else None)
    )
    try:
        ok, final_state, warm_transition, detail, extra_data = _execute_backend_warm(
            request.paths,
            backend=request.backend,
            device_name=reservation.dispatch_name,
            preset=reservation.pending.preset,
            driver=resolved_driver,
            is_default_builtin=is_default_builtin,
            pre_probed_live_state=effective_pre_probed_live_state,
            expected_uuid=expected_boot_uuid,
        )
    except (SimboxError, OSError, subprocess.TimeoutExpired) as exc:
        ok = False
        final_state = (
            reservation.previous_state
            if reservation.previous_state in {"cold", "frozen", "standby"}
            else "cold"
        )
        warm_transition = "failed"
        detail = sanitize_detail(str(exc)) or f"Failed to warm {request.name!r}"
        extra_data = {"error_type": type(exc).__name__}

    return ok, final_state, warm_transition, detail, extra_data


def _boot_and_verify_warm_slot(
    request: _WarmRequest,
    reservation: _WarmReservation,
    direct_uuid: str | None,
    resolved_driver: Any,
    is_default_builtin: bool,
) -> _WarmBoot:
    """Inspect boot evidence and obtain any required follow-up inventory."""
    ok, final_state, warm_transition, detail, extra_data = _dispatch_warm_boot(
        request, reservation, direct_uuid, resolved_driver, is_default_builtin
    )
    extracted_post_aliases, boot_action_identity_conflict = _inspect_action_data_identity(
        extra_data,
        backend=request.backend,
        ambiguous_names=reservation.probe.ambiguous_names,
        check_readiness=ok,
        driver=resolved_driver,
    )
    post_aliases = (
        ()
        if (reservation.probe.ambiguous_display_name or boot_action_identity_conflict)
        else extracted_post_aliases
    )
    post_live_ephemeral = (
        _extract_live_android_serials(extra_data) if request.backend is BackendKind.ANDROID else ()
    )
    boot_reported_android_ambiguity = request.backend is BackendKind.ANDROID and (
        extra_data.get("ambiguous") is True
        or any(
            isinstance(extra_data.get(k), Mapping) and extra_data[k].get("ambiguous") is True
            for k in ("device", "vm", "simulator")
        )
        or len({s.lower() for s in post_live_ephemeral}) > 1
    )
    (
        post_android_status,
        post_android_serials,
        post_android_serial_from_inventory,
    ) = _confirm_post_boot_android_identity(
        request.paths,
        backend=request.backend,
        device_name=request.name,
        driver=resolved_driver,
        boot_ok=ok,
        pre_probe=reservation.probe,
        post_boot_serials=post_live_ephemeral,
        reserved_guard_aliases=reservation.guard_aliases,
        had_unresolved_identity=bool(
            reservation.existing is not None and reservation.existing.identity_unresolved
        ),
        boot_reported_ambiguity=boot_reported_android_ambiguity,
    )
    post_android_confirmed = post_android_status == "confirmed_running"
    post_android_not_running = post_android_status == "confirmed_not_running"
    post_android_ambiguous = post_android_status == "confirmed_ambiguous"
    if (
        post_android_not_running
        or post_android_ambiguous
        or (boot_reported_android_ambiguity and (not ok or not post_android_confirmed))
    ):
        final_state = "cold"
    # CodeRabbit R24 #3, R25 #1 & R26 #1: Narrow commit-time Android simlock checks to ONLY the
    # verified serial ONLY when fresh follow-up inventory itself identified that single
    # running serial; normalize Android serials case-insensitively on both branches!
    if (
        request.backend is BackendKind.ANDROID
        and post_android_confirmed
        and post_android_serial_from_inventory
        and post_android_serials
    ):
        merged_post_live_ephemeral = tuple(
            dict.fromkeys(
                _normalize_alias_key(s, backend=request.backend) for s in post_android_serials
            )
        )
    else:
        merged_post_live_ephemeral = tuple(
            dict.fromkeys(
                _normalize_alias_key(s, backend=request.backend)
                for s in (
                    *reservation.probe.live_ephemeral_aliases,
                    *post_live_ephemeral,
                    *post_android_serials,
                )
            )
        )

    post_uuids = (
        {_extract_uuid(a) for a in post_aliases if is_uuid_identifier(a)}
        if request.backend is not BackendKind.ANDROID
        else set()
    )
    boot_verified_uuid = next(iter(post_uuids)) if len(post_uuids) == 1 else None

    # CodeRabbit R14 #5: If a simulator boot succeeded for a lease grant without yet capturing
    # its canonical UUID (e.g. device was created on boot or boot result omitted udid), probe
    # live inventory once outside the lock so the active lease records the canonical UUID!
    boot_action_identity_conflict, post_aliases, boot_verified_uuid = (
        _reconcile_post_boot_probe_identity(
            request.paths,
            clean_backend=request.backend,
            clean_owner=request.owner,
            ok=ok,
            existing_slot=reservation.existing,
            direct_uuid=direct_uuid,
            preserve_legacy_unanchored_sim=reservation.preserve_legacy,
            boot_action_identity_conflict=boot_action_identity_conflict,
            probe=reservation.probe,
            dispatch_device_name=reservation.dispatch_name,
            target_device_name=reservation.pending.device_name,
            resolved_driver=resolved_driver,
            reserved_guard_aliases=reservation.guard_aliases,
            post_aliases=post_aliases,
            boot_verified_uuid=boot_verified_uuid,
        )
    )

    return _WarmBoot(
        ok=ok,
        state=final_state,
        transition=warm_transition,
        detail=detail,
        data=extra_data,
        aliases=post_aliases,
        live_aliases=merged_post_live_ephemeral,
        verified_uuid=boot_verified_uuid,
        identity_conflict=boot_action_identity_conflict,
        android_ambiguity=boot_reported_android_ambiguity,
        android_ambiguous=post_android_ambiguous,
        android_confirmed=post_android_confirmed,
        android_not_running=post_android_not_running,
    )


@dataclass(frozen=True)
class _WarmIdentity:
    """Commit-time identity after comparing boot evidence with the current lease."""

    active: bool
    pending_ambiguous_cool: bool
    driver_mismatch: bool
    mismatch: bool
    uuid: str | None
    overflow: str | None
    aliases: tuple[str, ...]
    guards: tuple[str, ...]
    android_unresolved: bool
    unresolved: bool


def _warm_commit_identity(
    request: _WarmRequest,
    reservation: _WarmReservation,
    boot: _WarmBoot,
    cur_slot: WarmPoolSlot,
    check_now: datetime,
    direct_uuid: str | None,
) -> _WarmIdentity:
    """Protect active leases and pending cooldowns from speculative UUID pruning."""
    # CodeRabbit R7 #3, R8 #5, R9 #5 & R9 #7: Use ONLY inventory-confirmed or boot-verified
    # identity to clear identity_unresolved; NEVER prune candidate UUIDs on an active
    # ambiguous lease!
    cur_has_active_lease = cur_slot.is_actively_leased(now=check_now)
    cur_stored_uuids = (
        {_extract_uuid(a) for a in cur_slot.all_aliases() if is_uuid_identifier(a)}
        if request.backend is not BackendKind.ANDROID
        else set()
    )
    cur_active_ambiguous_lease = (
        request.backend is not BackendKind.ANDROID
        and cur_has_active_lease
        and (cur_slot.identity_unresolved or len(cur_stored_uuids) > 1)
    )
    cur_active_legacy_unanchored_sim = (
        cur_has_active_lease
        and request.backend in _UUID_SIMULATOR_BACKENDS
        and not cur_stored_uuids
    )
    explicit_request_uuid = (
        direct_uuid
        if (request.backend is not BackendKind.ANDROID and direct_uuid is not None)
        else None
    )
    explicit_uuid_mismatch = (
        boot.ok
        and request.backend is BackendKind.LINUX_X86SIM
        and explicit_request_uuid is not None
        and boot.verified_uuid is not None
        and boot.verified_uuid != explicit_request_uuid
    )
    driver_reported_identity_mismatch = (
        not boot.ok
        and request.backend is BackendKind.LINUX_X86SIM
        and (
            boot.data.get("identity_mismatch") is True
            or boot.data.get("lifecycle_transition") == "identity_mismatch"
        )
    )
    boot_identity_mismatch = driver_reported_identity_mismatch or (
        boot.ok
        and request.backend is BackendKind.LINUX_X86SIM
        and (
            boot.identity_conflict
            or explicit_uuid_mismatch
            or (
                boot.verified_uuid is not None
                and (
                    (
                        reservation.probe.inventory_confirmed_uuid is not None
                        and boot.verified_uuid != reservation.probe.inventory_confirmed_uuid
                    )
                    or (
                        not cur_slot.identity_unresolved
                        and bool(cur_stored_uuids)
                        and boot.verified_uuid not in cur_stored_uuids
                    )
                )
            )
        )
    )
    confirmed_post_uuid = reservation.probe.inventory_confirmed_uuid or (
        boot.verified_uuid if (boot.ok and not boot_identity_mismatch) else None
    )
    resolved_post_uuid = (
        confirmed_post_uuid
        or (None if cur_slot.identity_unresolved else reservation.probe.canonical_uuid)
        or cur_slot.canonical_uuid()
    )
    cur_pending_ambiguous_cool = (
        request.backend is not BackendKind.ANDROID
        and (cur_slot.cooling_pending or cur_slot.late_cool_eligible)
        and (cur_slot.identity_unresolved or len(cur_stored_uuids) > 1)
    )
    can_prune_pending_cool = (
        boot.ok
        and not boot_identity_mismatch
        and request.action == "acquire"
        and request.owner is not None
        and request.ttl is not None
    )
    alias_overflow_error: str | None = None
    if cur_active_legacy_unanchored_sim or boot_identity_mismatch:
        merged_post_persistent = cur_slot.aliases
    else:
        try:
            merged_post_persistent = _merge_aliases(
                boot.aliases,
                cur_slot.all_aliases(),
                backend=request.backend,
                preserve_primary=reservation.pending.device_name,
                exclude_keys=reservation.probe.ambiguous_names,
                preferred_uuid=(
                    None
                    if (
                        cur_active_ambiguous_lease
                        or (cur_pending_ambiguous_cool and not can_prune_pending_cool)
                    )
                    else resolved_post_uuid
                ),
                prune_other_uuids=(
                    cur_slot.identity_unresolved
                    and confirmed_post_uuid is not None
                    and not cur_active_ambiguous_lease
                    and (not cur_pending_ambiguous_cool or can_prune_pending_cool)
                ),
            )
        except FabricError as alias_exc:
            merged_post_persistent = cur_slot.aliases
            alias_overflow_error = sanitize_detail(str(alias_exc))
    if cur_active_ambiguous_lease and cur_stored_uuids:
        post_merged_uuids = {
            _extract_uuid(a) for a in merged_post_persistent if is_uuid_identifier(a)
        }
        if not cur_stored_uuids.issubset(post_merged_uuids):
            merged_post_persistent = cur_slot.aliases
    merged_post_guard = _merge_aliases(
        reservation.guard_aliases,
        boot.aliases,
        cur_slot.all_aliases(),
        merged_post_persistent,
        backend=request.backend,
        preserve_primary=reservation.pending.device_name,
        max_items=None,
    )
    # CodeRabbit R20 #2 & R21 #1: Carry Android duplicate-instance ambiguity from
    # admission probe, boot_device() result (serials/ambiguous), OR post-boot probe into
    # BOTH successful and failed-boot commits unless newer post-boot evidence confirmed
    # ONE running instance, so duplicate detections never leave an active lease cacheable!
    android_ambiguity_unresolved = request.backend is BackendKind.ANDROID and (
        boot.android_ambiguous
        or (
            (reservation.probe.ambiguous_display_name or boot.android_ambiguity)
            and not boot.android_confirmed
        )
    )
    next_identity_unresolved = cur_slot.identity_unresolved
    if not boot_identity_mismatch:
        if alias_overflow_error is not None or android_ambiguity_unresolved:
            next_identity_unresolved = True
        elif not cur_active_ambiguous_lease:
            aliases = (reservation.pending.device_name, *merged_post_persistent)
            if _slot_aliases_have_multiple_uuids(request.backend, aliases):
                next_identity_unresolved = True
            elif (
                _slot_aliases_uniquely_identify_uuid(
                    request.backend,
                    aliases,
                    confirmed_post_uuid,
                    ambiguous_display_name=reservation.probe.ambiguous_display_name,
                )
                or boot.android_confirmed
            ):
                next_identity_unresolved = False

    return _WarmIdentity(
        active=cur_has_active_lease,
        pending_ambiguous_cool=cur_pending_ambiguous_cool,
        driver_mismatch=driver_reported_identity_mismatch,
        mismatch=boot_identity_mismatch,
        uuid=resolved_post_uuid,
        overflow=alias_overflow_error,
        aliases=merged_post_persistent,
        guards=merged_post_guard,
        android_unresolved=android_ambiguity_unresolved,
        unresolved=next_identity_unresolved,
    )


def _blocked_warm_freeze_refs(
    cur_slot: WarmPoolSlot, identity: _WarmIdentity, post_freeze_check: _X86SimFreezeCheckResult
) -> FreezeRecordRefs:
    """Retain unchecked owners and merge newly observed freeze evidence."""
    post_freeze_basename = post_freeze_check.confirmed_basename
    post_freeze_name = post_freeze_check.confirmed_name
    post_tracked_basenames = post_freeze_check.tracked_basenames
    post_already_running_frozen = post_freeze_check.confirmed
    committed_freeze_record_name = (
        post_freeze_name
        if post_already_running_frozen and post_freeze_basename is not None
        else cur_slot.freeze_record_name
    )
    committed_freeze_record_basename = (
        post_freeze_basename
        if post_already_running_frozen and post_freeze_basename is not None
        else cur_slot.freeze_record_basename
    )
    cur_owners_map = dict(cur_slot.tracked_freeze_record_owners)
    post_slot_uuids = {u for a in identity.aliases if (u := _extract_uuid(a)) is not None}
    checked_post_uuids = post_freeze_check.checked_uuids
    post_other_tracked = tuple(
        b
        for b in cur_slot.tracked_freeze_record_basenames
        if (o := cur_owners_map.get(b)) is not None
        and o not in checked_post_uuids
        and (not post_slot_uuids or o in post_slot_uuids)
    )
    if post_tracked_basenames or post_other_tracked:
        committed_tracked_freeze_basenames, post_merge_overflow = _merge_tracked_freeze_basenames(
            post_other_tracked,
            (post_freeze_basename,),
            post_tracked_basenames,
        )
    else:
        committed_tracked_freeze_basenames = cur_slot.tracked_freeze_record_basenames
        post_merge_overflow = False
    committed_tracked_freeze_overflow = bool(post_freeze_check.overflow or post_merge_overflow)
    post_owner_overrides: dict[str, str | None] = dict(post_freeze_check.observed_owners)
    if (
        post_already_running_frozen
        and post_freeze_basename is not None
        and identity.uuid is not None
    ):
        post_owner_overrides.setdefault(post_freeze_basename, identity.uuid)
    committed_tracked_freeze_owners = _override_tracked_freeze_owners(
        committed_tracked_freeze_basenames,
        cur_owners_map,
        post_owner_overrides,
    )

    return FreezeRecordRefs(
        committed_freeze_record_name,
        committed_freeze_record_basename,
        committed_tracked_freeze_basenames,
        committed_tracked_freeze_owners,
        committed_tracked_freeze_overflow,
    )


@dataclass(frozen=True)
class _WarmDecision:
    """Couple the lease mutation to the result that explains it."""

    lease: LeaseCommit
    ok: bool
    transition: str
    detail: str
    updated_at: str
    warnings: tuple[str, ...] = ()
    data: Mapping[str, Any] = field(default_factory=dict)
    granted_at: datetime | None = None
    blocked_refs: FreezeRecordRefs | None = None


@dataclass(frozen=True)
class _WarmCommit:
    """Evidence for one commit under the pool lock, before the lease grant clock."""

    request: _WarmRequest
    reservation: _WarmReservation
    boot: _WarmBoot
    snapshot: WarmPoolSnapshot
    slot: WarmPoolSlot
    checked_at: datetime
    identity: _WarmIdentity
    transition: str
    detail: str
    updated_at: str

    def retain(self, *, state_override: str | None = None) -> LeaseCommit:
        """Keep ownership only while the original lease is still live."""
        return LeaseCommit.retain(
            self.slot, at=self.checked_at, observed=self.boot.state, blocked=state_override
        )

    def check_freeze(
        self, phase3_freeze_stack: contextlib.ExitStack
    ) -> _X86SimFreezeCheckResult | None:
        """Hold the freeze lock through persistence, nested inside the pool lock."""
        if self.request.backend is BackendKind.LINUX_X86SIM and self.boot.ok:
            phase3_freeze_lock_ok = phase3_freeze_stack.enter_context(
                _x86sim_freeze_lock(self.request.paths)
            )
            return _check_x86sim_post_warm_freeze_locked(
                self.request.paths,
                lock_acquired=phase3_freeze_lock_ok,
                target_device_name=self.reservation.pending.device_name,
                dispatch_device_name=self.reservation.dispatch_name,
                merged_post_guard=self.identity.guards,
                resolved_post_uuid=self.identity.uuid,
                prior_freeze_record_name=self.slot.freeze_record_name,
                prior_freeze_record_basename=self.slot.freeze_record_basename,
                prior_tracked_freeze_basenames=self.slot.tracked_freeze_record_basenames,
                prior_tracked_freeze_owners=dict(self.slot.tracked_freeze_record_owners),
                prior_tracked_freeze_overflow=self.slot.tracked_freeze_records_overflow,
            )

        return None

    def readiness_refusal(self, freeze: _X86SimFreezeCheckResult | None) -> _WarmDecision | None:
        """Apply evidence failures in priority order, even for ownerless warms."""
        pending = self.reservation.pending
        if self.identity.overflow is not None:
            return _WarmDecision(
                lease=self.retain(),
                ok=False,
                transition="alias_overflow",
                detail=sanitize_detail(
                    f"Device {pending.device_name!r} started ({self.boot.transition}), but "
                    "could not persist aliases "
                    f"without a unique verified UUID ({self.identity.overflow}); "
                    "reservation cleared without granting a lease."
                    if self.boot.ok
                    else (
                        f"Failed to warm {pending.device_name!r} and could not persist aliases "
                        f"({self.identity.overflow})."
                    )
                ),
                updated_at=self.updated_at,
                warnings=(
                    sanitize_warning(
                        f"Post-boot alias overflow on {pending.slot_id!r}: {self.identity.overflow}"
                    ),
                ),
                data={
                    "device_started": self.boot.ok,
                    "alias_overflow": True,
                    "identity_unresolved": True,
                    "warm_transition": self.boot.transition,
                },
            )
        if self.boot.ok and self.boot.android_not_running:
            # CodeRabbit R16 #8, R17 #5, R18 #4 & R21 #3: Give confirmed non-running post-boot
            # evidence precedence for the returned result (not_warm, device_started=False),
            # saving state="cold" while retaining active lease fields AND retaining
            # identity_unresolved=True independently if admission saw duplicates!
            return _WarmDecision(
                lease=self.retain(state_override="cold"),
                ok=False,
                transition="not_warm",
                detail=sanitize_detail(
                    f"Android device {pending.device_name!r} booted ({self.boot.transition}), but "
                    "post-boot inventory confirmed it is not running; reservation cleared."
                ),
                updated_at=self.updated_at,
                warnings=(
                    sanitize_warning(
                        f"Post-boot inventory confirmed {pending.slot_id!r} is not running."
                    ),
                ),
                data={
                    "device_started": False,
                    "live_state": "cold",
                    "identity_unresolved": self.identity.unresolved,
                    "warm_transition": self.boot.transition,
                },
            )
        if self.boot.ok and self.identity.android_unresolved:
            # CodeRabbit R16 #8, R17 #5, R19 #1, R20 #2 & R21 #1/#3: Handle confirmed or
            # unresolved Android duplicate-instance ambiguity BEFORE lease-only branches so
            # ownerless warm_pool_device() also fails, saving state="cold" +
            # identity_unresolved=True while preserving active lease!
            lease_commit = self.retain(state_override="cold")
            result_transition = "identity_unresolved"
            if self.boot.android_ambiguous:
                ambig_reason = "post-boot inventory reported multiple matching instances"
            elif self.boot.android_ambiguity:
                ambig_reason = (
                    "boot reported multiple matching instances without confirming a single "
                    "running instance"
                )
            else:
                ambig_reason = "prior duplicate-instance ambiguity could not be resolved after boot"
            return _WarmDecision(
                lease=lease_commit,
                ok=False,
                transition=result_transition,
                detail=sanitize_detail(
                    f"Android device {pending.device_name!r} booted ({self.boot.transition}), but "
                    f"{ambig_reason}; reservation cleared."
                ),
                updated_at=self.updated_at,
                warnings=(
                    sanitize_warning(
                        f"Android ambiguity unresolved for {pending.slot_id!r}: {ambig_reason}."
                    ),
                ),
                data={
                    "device_started": True,
                    "identity_unresolved": True,
                    "warm_transition": self.boot.transition,
                },
            )
        if self.identity.mismatch:
            return _WarmDecision(
                lease=self.retain(state_override="cold"),
                ok=False,
                transition="identity_mismatch",
                detail=sanitize_detail(
                    self.boot.detail
                    if self.identity.driver_mismatch and self.boot.detail
                    else (
                        f"x86sim device {pending.device_name!r} booted with conflicting or "
                        "unverified identity evidence; refusing to attribute it to the bound slot."
                        if self.boot.identity_conflict
                        else (
                            f"x86sim device {pending.device_name!r} booted unexpected UUID "
                            f"{self.boot.verified_uuid!r}; refusing to attribute it "
                            "to the bound slot."
                        )
                    )
                ),
                updated_at=self.updated_at,
                warnings=(
                    sanitize_warning(
                        f"Refused {self.boot.transition} commit for {pending.slot_id!r} due to "
                        f"booted UUID mismatch ({self.boot.verified_uuid!r})."
                    ),
                ),
                data={
                    "device_started": not self.identity.driver_mismatch,
                    "identity_mismatch": True,
                    "boot_verified_uuid": self.boot.verified_uuid,
                    "warm_transition": self.boot.transition,
                },
            )

        if freeze is not None and (freeze.confirmed or freeze.unverified):
            observed_post_state = "frozen" if freeze.confirmed else "cold"
            lease_commit = self.retain(
                state_override=None if self.identity.active else observed_post_state
            )

            refs = _blocked_warm_freeze_refs(self.slot, self.identity, freeze)
            return _WarmDecision(
                lease=lease_commit,
                ok=False,
                transition="not_warm",
                detail=sanitize_detail(
                    f"x86sim device {pending.device_name!r} completed {self.boot.transition}, "
                    "but freeze "
                    f"evidence indicates state {observed_post_state!r}; refusing to mark warm "
                    "or grant a lease."
                ),
                updated_at=self.updated_at,
                warnings=(
                    sanitize_warning(
                        f"Refused {self.boot.transition} commit for {pending.slot_id!r} "
                        f"while freeze evidence reports {observed_post_state!r}."
                    ),
                ),
                data={
                    "device_started": False,
                    "live_state": observed_post_state,
                    "already_running_refused": True,
                    "warm_transition": self.boot.transition,
                },
                blocked_refs=refs,
            )
        return None

    def conflicting_lease(self) -> _WarmDecision | None:
        """Check all matching rows, including cross-backend UUID reservations."""
        pending = self.reservation.pending
        # CodeRabbit R8 #6: Before EITHER commit branch grants a lease, recheck ALL
        # other warm-pool rows for an active lease or live reservation matching the
        # post-boot guard aliases / boot-verified UUID under warm_pool_lock!
        other_matching_slots = [
            s
            for s in (
                *_find_matching_slots(
                    self.snapshot,
                    self.request.backend,
                    self.identity.guards,
                    device_name=self.request.name,
                    target_uuid=self.identity.uuid,
                ),
                *_find_cross_backend_uuid_slots(
                    self.snapshot,
                    exclude_backend=self.request.backend,
                    aliases=self.identity.guards,
                    target_uuid=self.identity.uuid,
                ),
            )
            if s.slot_id != self.slot.slot_id
        ]
        other_pending_conflict = next(
            (
                s
                for s in other_matching_slots
                if s.pending_op is not None and _is_pending_op_owner_alive(s)
            ),
            None,
        )
        other_lease_conflict = next(
            (s for s in other_matching_slots if s.is_actively_leased(now=self.checked_at)),
            None,
        ) or _find_unanchored_simulator_lease_conflict(
            self.snapshot,
            self.request.backend,
            target_uuid=self.identity.uuid,
            exclude_slot_ids=(self.slot.slot_id,),
            now=self.checked_at,
        )
        if other_pending_conflict is not None:
            return _WarmDecision(
                lease=self.retain(),
                ok=False,
                transition="busy",
                detail=sanitize_detail(
                    f"Device {pending.device_name!r} started ({self.boot.transition}), but "
                    f"lease was refused because slot {other_pending_conflict.slot_id!r} "
                    f"already holds an active {other_pending_conflict.pending_op!r} "
                    "reservation."
                ),
                updated_at=self.updated_at,
                warnings=(
                    sanitize_warning(
                        f"Post-boot reservation conflict on {other_pending_conflict.slot_id!r}."
                    ),
                ),
                data={
                    "device_started": True,
                    "conflicting_slot": other_pending_conflict.slot_id,
                    "pending_op": other_pending_conflict.pending_op,
                    "pending_op_id": other_pending_conflict.pending_op_id,
                },
            )
        if other_lease_conflict is not None:
            return _WarmDecision(
                lease=self.retain(),
                ok=False,
                transition="refused_leased",
                detail=sanitize_detail(
                    f"Device {pending.device_name!r} started ({self.boot.transition}), but "
                    f"lease was refused because slot {other_lease_conflict.slot_id!r} "
                    f"already holds an active lease "
                    f"(owner={other_lease_conflict.lease_owner!r}, "
                    f"lease_id={other_lease_conflict.lease_id!r})."
                ),
                updated_at=self.updated_at,
                warnings=(
                    sanitize_warning(
                        f"Post-boot lease conflict: {other_lease_conflict.slot_id!r} "
                        f"is already leased by {other_lease_conflict.lease_owner!r}."
                    ),
                ),
                data={
                    "device_started": True,
                    "conflicting_slot": other_lease_conflict.slot_id,
                    "lease_owner": other_lease_conflict.lease_owner,
                    "conflicting_lease_id": other_lease_conflict.lease_id,
                },
            )

        return None

    def changed_lease(self, owner: str) -> _WarmDecision | None:
        """Never restore a prior lease released or replaced during boot."""
        pending = self.reservation.pending
        if self.identity.active and self.slot.lease_owner != owner:
            return _WarmDecision(
                lease=self.retain(),
                ok=False,
                transition="refused_leased",
                detail=sanitize_detail(
                    f"Cannot lease {pending.device_name!r} to {owner!r}: slot "
                    f"was concurrently leased by {self.slot.lease_owner!r} "
                    f"(lease_id={self.slot.lease_id})."
                ),
                updated_at=self.updated_at,
                warnings=(
                    sanitize_warning(
                        f"Slot {pending.slot_id!r} was concurrently leased by "
                        f"{self.slot.lease_owner!r}."
                    ),
                ),
            )
        if self.reservation.had_prior_lease:
            # CodeRabbit 1589 & 2399: Prior lease (with or without lease_id) was
            # released or replaced during warming: NEVER recreate or restore it!
            return _WarmDecision(
                lease=self.retain(),
                ok=False,
                transition="lease_changed",
                detail=sanitize_detail(
                    f"Device {pending.device_name!r} warmed, but prior lease "
                    f"({self.reservation.prior_lease_id or owner!r}) was concurrently "
                    "released or replaced and was not restored."
                ),
                updated_at=self.updated_at,
                warnings=(
                    sanitize_warning(
                        f"Prior lease on {pending.slot_id!r} changed during warming "
                        "and was not restored."
                    ),
                ),
            )
        if self.identity.active and not self.request.reentrant:
            return _WarmDecision(
                lease=self.retain(),
                ok=False,
                transition="refused_leased",
                detail=sanitize_detail(
                    f"Slot {pending.slot_id!r} already acquired an active lease "
                    f"({self.slot.lease_id!r}) during warming."
                ),
                updated_at=self.updated_at,
                warnings=(
                    sanitize_warning(
                        f"Slot {pending.slot_id!r} was concurrently leased during warming."
                    ),
                ),
            )

        return None

    def grant_or_refuse(self, owner: str, ttl: int) -> _WarmDecision:
        """Recheck conflicts and simlock before sampling the actual grant time."""
        pending = self.reservation.pending
        if self.identity.unresolved:
            return _WarmDecision(
                lease=self.retain(),
                ok=False,
                transition="identity_unresolved",
                detail=sanitize_detail(
                    f"Device {pending.device_name!r} started ({self.boot.transition}), but its "
                    "identity remains unresolved; reservation cleared without granting a lease."
                ),
                updated_at=self.updated_at,
                warnings=(
                    sanitize_warning(
                        f"Slot {pending.slot_id!r} still has unresolved identity after boot."
                    ),
                ),
                data={
                    "device_started": True,
                    "identity_unresolved": True,
                    "warm_transition": self.boot.transition,
                },
            )

        conflict = self.conflicting_lease()
        if conflict is not None:
            return conflict
        lease_gen_unchanged = self.slot.lease_generation == pending.lease_generation

        if not lease_gen_unchanged:
            changed = self.changed_lease(owner)
            if changed is not None:
                return changed

        sl_err, sl_res = _check_simlock_for_owner(
            self.request.paths,
            action=self.request.action,
            slot_id=pending.slot_id,
            device_name=pending.device_name,
            backend=self.request.backend,
            owner=owner,
            aliases=self.identity.guards,
            previous_state=self.reservation.previous_state,
            existing=self.slot,
            now=self.checked_at,
            started=self.request.started,
            extra_live_aliases=self.boot.live_aliases,
            snapshot=self.snapshot,
            target_uuid=self.identity.uuid,
            ambiguous_names=self.reservation.probe.ambiguous_names,
        )
        if sl_err and sl_res is not None:
            # Astra P1 New #2: Preserve active pool lease on failed renewal!
            return _WarmDecision(
                lease=self.retain(),
                ok=False,
                transition=sl_res.transition,
                detail=sl_res.detail,
                updated_at=self.updated_at,
                warnings=sl_res.warnings,
                data=dict(sl_res.data),
            )

        # Astra P2 New #3 + CodeRabbit 2511: Sample fresh clock AFTER simlock!
        grant_now = datetime.now(UTC)
        commit_updated_at = _format_utc_iso(grant_now)
        reuse_id = (
            renewable_lease_id(
                self.slot,
                reserved_id=self.reservation.prior_lease_id,
                owner=owner,
                now=grant_now,
            )
            if lease_gen_unchanged
            else None
        )
        lease_commit = LeaseCommit.grant(
            self.slot,
            owner=owner,
            lease_id=reuse_id or f"wpl-{secrets.token_hex(8)}",
            now=grant_now,
            ttl=ttl,
        )

        return _WarmDecision(
            lease_commit,
            True,
            self.transition,
            self.detail,
            commit_updated_at,
            granted_at=grant_now,
        )

    def decide(self, freeze: _X86SimFreezeCheckResult | None) -> _WarmDecision:
        """Resolve readiness before considering a grant or retaining ownership."""
        refusal = self.readiness_refusal(freeze)
        if refusal is not None:
            return refusal
        if self.boot.ok and self.request.owner is not None and self.request.ttl is not None:
            return self.grant_or_refuse(self.request.owner, self.request.ttl)
        retained_state = (
            (
                "cold"
                if (self.identity.android_unresolved or self.boot.android_not_running)
                else (
                    "leased"
                    if (self.boot.ok or self.reservation.previous_state == "leased")
                    else self.boot.state
                )
            )
            if self.identity.active
            else ("cold" if self.identity.android_unresolved else self.boot.state)
        )
        lease_commit = self.retain(state_override=retained_state)

        return _WarmDecision(
            lease_commit, self.boot.ok, self.transition, self.detail, self.updated_at
        )

    def freeze_refs(self, decision: _WarmDecision) -> FreezeRecordRefs:
        """On success, retire evidence only for the resolved simulator."""
        if not decision.ok:
            return decision.blocked_refs or self.slot.freeze_refs()
        success_other_tracked: tuple[str, ...] = ()
        success_other_owners: tuple[tuple[str, str], ...] = ()
        if self.request.backend is BackendKind.LINUX_X86SIM and self.identity.uuid:
            remaining_post_uuids = {
                u
                for a in self.identity.aliases
                if (u := _extract_uuid(a)) is not None and u != self.identity.uuid
            }
            if remaining_post_uuids:
                cur_owners_ok = dict(self.slot.tracked_freeze_record_owners)
                success_other_tracked = tuple(
                    b
                    for b in self.slot.tracked_freeze_record_basenames
                    if cur_owners_ok.get(b) in remaining_post_uuids
                )
                success_other_owners = _filter_tracked_owners(
                    cur_owners_ok.items(),
                    success_other_tracked,
                    allowed_uuids=frozenset(remaining_post_uuids),
                )

        return FreezeRecordRefs(
            tracked_basenames=success_other_tracked, tracked_owners=success_other_owners
        )

    def final_slot(
        self, decision: _WarmDecision, freeze: _X86SimFreezeCheckResult | None
    ) -> WarmPoolSlot:
        """Clear the pending operation while preserving any surviving retry rights."""
        refs = self.freeze_refs(decision)
        lease_commit = decision.lease
        # A release during unlocked boot or a failed/rejected acquisition without a new lease
        # keeps prior cooldown/release evidence intact; a new lease grant revokes all retry
        # rights.
        keep_release = lease_commit.generation == self.slot.lease_generation and (
            not decision.ok
            or self.slot.lease_generation != self.reservation.pending.lease_generation
        )
        final_post_aliases = (
            self.slot.aliases
            if (keep_release and self.identity.pending_ambiguous_cool)
            else self.identity.aliases
        )
        final_post_unresolved = (
            self.slot.identity_unresolved
            if (keep_release and self.identity.pending_ambiguous_cool)
            else self.identity.unresolved
        )
        return WarmPoolSlot(
            slot_id=self.reservation.pending.slot_id,
            device_name=self.reservation.pending.device_name,
            backend=self.request.backend,
            preset=self.reservation.pending.preset,
            state=lease_commit.state,
            lease_owner=lease_commit.owner,
            lease_id=lease_commit.lease_id,
            lease_expires_at=lease_commit.expires_at,
            pending_op=None,
            pending_op_id=None,
            pending_op_pid=None,
            pending_op_host=None,
            revision=self.slot.revision + 1,
            lease_generation=lease_commit.generation,
            inventory_generation=self.slot.inventory_generation,
            cooling_pending=keep_release and self.slot.cooling_pending,
            late_cool_eligible=keep_release and self.slot.late_cool_eligible,
            last_released_lease_id=self.slot.last_released_lease_id if keep_release else None,
            last_released_owner=self.slot.last_released_owner if keep_release else None,
            last_released_uuid=self.slot.last_released_uuid if keep_release else None,
            last_released_selector=self.slot.last_released_selector if keep_release else None,
            aliases=final_post_aliases,
            identity_unresolved=final_post_unresolved,
            freeze_record_name=refs.name,
            freeze_record_basename=refs.basename,
            tracked_freeze_record_basenames=refs.tracked_basenames,
            tracked_freeze_record_owners=refs.tracked_owners,
            tracked_freeze_records_overflow=refs.overflow,
            updated_at=decision.updated_at,
            last_error=(
                decision.detail
                if (
                    self.identity.overflow is not None
                    or (freeze is not None and freeze.confirmed)
                    or (freeze is not None and freeze.unverified)
                    or self.identity.mismatch
                    or (
                        self.boot.ok
                        and (self.boot.android_not_running or self.identity.android_unresolved)
                    )
                )
                else (None if self.boot.ok else sanitize_detail(self.boot.detail))
            ),
        )

    def persist(self, decision: _WarmDecision, final_slot: WarmPoolSlot) -> None:
        """Publish a grant and retire siblings atomically, or update just this row."""
        next_commit_snap = (
            _upsert_lease_grant(
                self.snapshot,
                final_slot,
                now=decision.granted_at,
                now_iso=decision.updated_at,
            )
            if (
                decision.granted_at is not None
                and decision.lease.state == "leased"
                and decision.lease.lease_id is not None
            )
            else _upsert_slot(self.snapshot, final_slot)
        )
        _save_snapshot_locked(self.request.paths, next_commit_snap)


def _warm_result(
    request: _WarmRequest,
    reservation: _WarmReservation,
    boot: _WarmBoot,
    decision: _WarmDecision,
    final_slot: WarmPoolSlot,
) -> WarmPoolActionResult:
    """Overlay refusal and acquisition fields after unregistering the operation."""
    out_data: dict[str, Any] = dict(boot.data)
    out_data.update(decision.data)
    if request.action == "acquire":
        out_data["warm_transition"] = boot.transition
        out_data["lease_id"] = final_slot.lease_id
        out_data["lease_expires_at"] = final_slot.lease_expires_at
        out_data["lease_generation"] = final_slot.lease_generation
    return WarmPoolActionResult(
        ok=decision.ok,
        action=request.action,
        slot_id=final_slot.slot_id,
        device_name=final_slot.device_name,
        backend=request.backend,
        state=final_slot.state,
        previous_state=reservation.previous_state,
        transition=decision.transition,
        detail=decision.detail,
        slot=final_slot,
        duration_ms=_duration_ms(request.started),
        warnings=decision.warnings,
        data=out_data,
    )


def _warm_or_acquire_slot(
    paths: SimboxPaths,
    *,
    action: str,
    device_name: str,
    backend: BackendKind,
    preset: str | None = None,
    driver: SimboxDriver | Any | None = None,
    registry: DriverRegistry | None = None,
    lease_owner: str | None = None,
    lease_ttl_seconds: int | None = None,
    reentrant: bool = True,
    auto_warm: bool = True,
    dry_run: bool = False,
) -> WarmPoolActionResult:
    """Atomically validate, reserve, warm, and optionally lease a warm pool device slot."""

    request = _validate_warm_request(
        paths,
        action=action,
        backend=backend,
        device_name=device_name,
        preset=preset,
        lease_owner=lease_owner,
        lease_ttl_seconds=lease_ttl_seconds,
        reentrant=reentrant,
        auto_warm=auto_warm,
        dry_run=dry_run,
    )
    if request.backend is BackendKind.PHYSICAL_IOS:
        return _physical_ios_refusal(
            action=request.action, device_name=request.name, started=request.started
        )

    resolved_driver, is_default_builtin = _resolve_driver(
        request.paths,
        request.backend,
        driver=driver,
        registry=registry,
    )
    direct_uuid = (
        _extract_uuid(request.name) if request.backend is not BackendKind.ANDROID else None
    )

    with warm_pool_lock(request.paths):
        lookup = _lookup_warm_slot_locked(request, direct_uuid, resolved_driver)
        if isinstance(lookup, WarmPoolActionResult):
            return lookup

    inventory = _probe_warm_inventory(request, lookup, resolved_driver)
    # Phase 1: Atomic check + exclusive slot reservation under ONE lock acquisition.
    my_op_id = f"wpop-{secrets.token_hex(8)}"
    my_pid = os.getpid()
    my_host = socket.gethostname()
    reserved = False

    try:
        with warm_pool_lock(request.paths):
            snapshot = _load_snapshot_locked(request.paths)
            target = _admit_warm_slot_locked(request, snapshot, lookup, inventory)
            if isinstance(target, WarmPoolActionResult):
                return target
            reservation = _plan_warm_reservation_locked(
                request,
                snapshot,
                target,
                inventory.probe,
                resolved_driver,
                my_op_id=my_op_id,
                my_pid=my_pid,
                my_host=my_host,
            )
            if isinstance(reservation, WarmPoolActionResult):
                return reservation
            _register_local_op(my_op_id)
            reserved = True
            _save_snapshot_locked(request.paths, _upsert_slot(snapshot, reservation.pending))

        # Driver I/O must stay outside the lock. A crash leaves the pending row for recovery.
        boot = _boot_and_verify_warm_slot(
            request, reservation, direct_uuid, resolved_driver, is_default_builtin
        )

        # Keep both locks through the final save, always taking the pool lock first.
        with warm_pool_lock(request.paths), contextlib.ExitStack() as phase3_freeze_stack:
            check_now = datetime.now(UTC)
            current_snapshot = _load_snapshot_locked(request.paths)
            pending = reservation.pending
            cur_slot = current_snapshot.get_slot(request.backend, pending.device_name)
            if cur_slot is None or cur_slot.pending_op_id != my_op_id:
                warn = sanitize_warning(
                    f"Warm reservation {my_op_id!r} for {pending.slot_id!r} was superseded."
                )
                return WarmPoolActionResult(
                    ok=False,
                    action=request.action,
                    slot_id=pending.slot_id,
                    device_name=pending.device_name,
                    backend=request.backend,
                    state=cur_slot.state if cur_slot is not None else "cold",
                    previous_state=reservation.previous_state,
                    transition="reservation_lost",
                    detail=(
                        f"Warm operation {my_op_id!r} for {pending.device_name!r} lost its "
                        "slot reservation before commit."
                    ),
                    slot=cur_slot,
                    duration_ms=_duration_ms(request.started),
                    warnings=(warn,),
                    data={"pending_op_id": my_op_id},
                )

            identity = _warm_commit_identity(
                request, reservation, boot, cur_slot, check_now, direct_uuid
            )
            commit = _WarmCommit(
                request=request,
                reservation=reservation,
                boot=boot,
                snapshot=current_snapshot,
                slot=cur_slot,
                checked_at=check_now,
                identity=identity,
                transition="acquired" if action == "acquire" and boot.ok else boot.transition,
                detail=sanitize_detail(boot.detail),
                updated_at=utc_now_iso(),
            )
            freeze = commit.check_freeze(phase3_freeze_stack)
            decision = commit.decide(freeze)
            final_slot = commit.final_slot(decision, freeze)
            commit.persist(decision, final_slot)
    except BaseException:
        _abandon_reservation_safe(request.paths, my_op_id, reserved=reserved)
        raise
    finally:
        if reserved:
            _unregister_local_op(my_op_id)

    return _warm_result(request, reservation, boot, decision, final_slot)


# ---------------------------------------------------------------------------
# Public Warm Pool Scheduler API
# ---------------------------------------------------------------------------


def warm_pool_device(
    paths: SimboxPaths,
    *,
    device_name: str,
    backend: BackendKind,
    preset: str | None = None,
    driver: SimboxDriver | Any | None = None,
    registry: DriverRegistry | None = None,
    lease_owner: str | None = None,
    lease_ttl_seconds: int | None = None,
    dry_run: bool = False,
) -> WarmPoolActionResult:
    """Warm (thaw, wake, or boot) a device slot with crash-safe state persistence."""
    return _warm_or_acquire_slot(
        paths,
        action="warm",
        device_name=device_name,
        backend=backend,
        preset=preset,
        driver=driver,
        registry=registry,
        lease_owner=lease_owner,
        lease_ttl_seconds=lease_ttl_seconds,
        reentrant=True,
        auto_warm=True,
        dry_run=dry_run,
    )


def _evaluate_cool_guards_locked(
    clean_paths: SimboxPaths,
    snapshot: WarmPoolSnapshot,
    *,
    clean_name: str,
    clean_backend: BackendKind,
    persistent_aliases: tuple[str, ...],
    guard_aliases: tuple[str, ...],
    target_uuid: str | None,
    started: float,
    ambiguous_names: frozenset[str] = frozenset(),
    extra_live_aliases: tuple[str, ...] = (),
    strict_priority_limit: bool = True,
    inventory_confirmed_uuid: str | None = None,
    check_unanchored: bool = True,
    preferred_slot_id: str | None = None,
) -> tuple[WarmPoolActionResult | None, WarmPoolSlot | None, tuple[str, ...], tuple[str, ...]]:
    """Verify warm-pool leases, live pending ops, and simlock leases before cooling."""
    now = datetime.now(UTC)
    matched_slots = _find_matching_slots(
        snapshot,
        clean_backend,
        guard_aliases,
        device_name=clean_name,
        target_uuid=target_uuid,
    )
    primary_slot, matched_slots = _select_cool_primary_slot(
        snapshot,
        matched_slots,
        clean_backend=clean_backend,
        clean_name=clean_name,
        preferred_slot_id=preferred_slot_id,
    )
    # CodeRabbit R21 #2 & R22 #4: Before invoking strict _merge_aliases, check whether the primary
    # UUID-capable simulator slot has cooling_pending active; disable strict priority overflow and
    # preferred_uuid narrowing so a 32-UUID cooling-pending row with inventory_confirmed_uuid=None
    # never raises FabricError and never drops any stored UUID candidate!
    primary_stored_uuids = (
        {u for a in primary_slot.all_aliases() if (u := _extract_uuid(a)) is not None}
        if (primary_slot is not None and clean_backend in _UUID_SIMULATOR_BACKENDS)
        else set()
    )
    primary_has_pending_or_interrupted_cool = primary_slot is not None and (
        primary_slot.cooling_pending
        or primary_slot.pending_op == "cooling"
        or (
            primary_slot.last_error is not None
            and primary_slot.last_error.startswith(_INTERRUPTED_COOLING_ERROR_PREFIX)
        )
    )
    preserve_primary_stored_aliases = (
        primary_slot is not None
        and clean_backend in _UUID_SIMULATOR_BACKENDS
        and primary_has_pending_or_interrupted_cool
    )
    merged_persistent = _merge_aliases(
        persistent_aliases,
        *(
            slot.all_aliases()
            for slot in matched_slots
            if (primary_slot is not None and slot.slot_id == primary_slot.slot_id)
            or not (target_uuid is None and len(matched_slots) > 1)
        ),
        backend=clean_backend,
        preserve_primary=primary_slot.device_name if primary_slot is not None else clean_name,
        exclude_keys=ambiguous_names,
        preferred_uuid=None if preserve_primary_stored_aliases else inventory_confirmed_uuid,
        strict_priority_limit=strict_priority_limit and not preserve_primary_stored_aliases,
    )
    if preserve_primary_stored_aliases and primary_slot is not None:
        merged_stored_uuids = {
            u
            for a in (primary_slot.device_name, *merged_persistent)
            if (u := _extract_uuid(a)) is not None
        }
        if not primary_stored_uuids or not primary_stored_uuids.issubset(merged_stored_uuids):
            merged_persistent = primary_slot.aliases
    merged_guard = _merge_aliases(
        guard_aliases,
        merged_persistent,
        *(slot.all_aliases() for slot in matched_slots),
        backend=clean_backend,
        preserve_primary=primary_slot.device_name if primary_slot is not None else clean_name,
        max_items=None,
    )

    # Guard 1: Never cool a device that is leased on ANY matching slot/alias (including any
    # cross-backend slot matching the same canonical UUID — R38 #4 — or an active UUID-less
    # simulator lease that could refer to target_uuid after a rename — R15 #8).
    cross_backend_uuid_slots = _find_cross_backend_uuid_slots(
        snapshot,
        exclude_backend=clean_backend,
        aliases=merged_guard,
        target_uuid=target_uuid,
    )
    unanchored_cool_conflict = (
        _find_unanchored_simulator_lease_conflict(
            snapshot,
            clean_backend,
            target_uuid=target_uuid,
            exclude_slot_ids=(s.slot_id for s in matched_slots),
            now=now,
            include_protected=True,
        )
        if check_unanchored
        else None
    )
    cool_conflict_slots = (
        (*matched_slots, *cross_backend_uuid_slots, unanchored_cool_conflict)
        if unanchored_cool_conflict is not None
        else (*matched_slots, *cross_backend_uuid_slots)
    )
    for slot in cool_conflict_slots:
        if slot.is_protected_from_cooling(now=now):
            warn = sanitize_warning(
                f"Refusing to cool leased device {slot.device_name!r} "
                f"(owner={slot.lease_owner or 'unknown'}, "
                f"lease_id={slot.lease_id or 'none'})."
            )
            res_slot_id = (
                slot.slot_id
                if slot.backend is clean_backend
                else (
                    primary_slot.slot_id
                    if primary_slot is not None
                    else canonical_slot_id(clean_backend, clean_name)
                )
            )
            res_device = (
                slot.device_name
                if slot.backend is clean_backend
                else (primary_slot.device_name if primary_slot is not None else clean_name)
            )
            res_data: dict[str, Any] = {
                "lease_owner": slot.lease_owner,
                "lease_id": slot.lease_id,
                "lease_expires_at": slot.lease_expires_at,
            }
            if slot.backend is not clean_backend:
                res_data["conflicting_slot"] = slot.slot_id
                res_data["conflicting_backend"] = slot.backend.value
            return (
                WarmPoolActionResult(
                    ok=False,
                    action="cool",
                    slot_id=res_slot_id,
                    device_name=res_device,
                    backend=clean_backend,
                    state="leased",
                    previous_state=slot.state,
                    transition="refused_leased",
                    detail=sanitize_detail(
                        f"Refusing to cool {clean_name!r}: device is leased "
                        f"(slot={slot.slot_id!r}, owner={slot.lease_owner!r}, "
                        f"lease_id={slot.lease_id!r}, expires_at={slot.lease_expires_at!r}). "
                        "Release the lease first."
                    ),
                    slot=slot,
                    duration_ms=_duration_ms(started),
                    warnings=(warn,),
                    data=res_data,
                ),
                slot,
                merged_persistent,
                merged_guard,
            )

    # Guard 2: Reject if another live operation currently owns any matching or cross-backend UUID
    # slot.
    for slot in (*matched_slots, *cross_backend_uuid_slots):
        if slot.pending_op is not None and _is_pending_op_owner_alive(slot):
            return (
                _busy_pending_refusal(action="cool", slot=slot, started=started),
                slot,
                merged_persistent,
                merged_guard,
            )

    # Guard 3: Never cool a device with ANY active non-expired simlock lease on ANY alias.
    target_slot_id = (
        primary_slot.slot_id
        if primary_slot is not None
        else canonical_slot_id(clean_backend, clean_name)
    )
    target_dev = primary_slot.device_name if primary_slot is not None else clean_name
    prev_state = primary_slot.state if primary_slot is not None else "cold"
    try:
        matching_simlocks = _find_active_simlock_leases(
            clean_paths,
            aliases=merged_guard,
            backend=clean_backend,
            now=now,
            extra_live_aliases=extra_live_aliases,
            durable_selector=target_dev,
        )
    except (SimboxError, OSError) as exc:
        warn = sanitize_warning(
            f"Unable to verify simlock leases before cooling {clean_name!r}: {exc}"
        )
        return (
            WarmPoolActionResult(
                ok=False,
                action="cool",
                slot_id=target_slot_id,
                device_name=target_dev,
                backend=clean_backend,
                state="leased" if prev_state == "leased" else prev_state,
                previous_state=prev_state,
                transition="refused_simlock",
                detail=sanitize_detail(
                    f"Refusing to cool {clean_name!r}: failed to verify active simlock leases "
                    f"({exc})."
                ),
                slot=primary_slot,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={"error_type": type(exc).__name__},
            ),
            primary_slot,
            merged_persistent,
            merged_guard,
        )

    if matching_simlocks:
        simlock_lease = matching_simlocks[0]
        warn = sanitize_warning(
            f"Refusing to cool {clean_name!r}: active simlock lease "
            f"{simlock_lease.lease_id!r} held by {simlock_lease.owner!r}."
        )
        return (
            WarmPoolActionResult(
                ok=False,
                action="cool",
                slot_id=target_slot_id,
                device_name=target_dev,
                backend=clean_backend,
                state="leased",
                previous_state=prev_state,
                transition="refused_simlock",
                detail=sanitize_detail(
                    f"Refusing to cool {clean_name!r}: held by active simlock lease "
                    f"{simlock_lease.lease_id!r} (resource={simlock_lease.resource!r}, "
                    f"owner={simlock_lease.owner!r}, expires_at={simlock_lease.expires_at!r}). "
                    "Release the simlock lease first."
                ),
                slot=primary_slot,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={
                    "simlock_lease": simlock_lease.to_dict(),
                    "matching_simlock_leases": [lease.to_dict() for lease in matching_simlocks],
                },
            ),
            primary_slot,
            merged_persistent,
            merged_guard,
        )

    return None, primary_slot, merged_persistent, merged_guard


def _android_failed_stop_invalidates_warm_cache(
    paths: SimboxPaths,
    *,
    device_name: str,
    driver: Any | None,
    final_guard: tuple[str, ...],
    validated_android_serials: frozenset[str],
    stop_data: Mapping[str, Any],
) -> bool:
    """Return True if a failed Android stop must invalidate cached ``warm`` state (R13 #2).

    A serial-mismatch rejection (``data["action"] == "serial_mismatch"`` or
    ``unexpected_serials``) proves the previously validated instance was replaced and MUST
    invalidate cached readiness unconditionally. Any other Android stop failure also invalidates
    ``warm`` unless a fresh inventory read confirms the exact same validated serial(s) are still
    running.
    """
    if stop_data.get("action") == "serial_mismatch" or bool(stop_data.get("unexpected_serials")):
        return True
    if not validated_android_serials or driver is None:
        return True
    post_probe = _probe_live_device(
        paths,
        BackendKind.ANDROID,
        device_name,
        driver,
        match_aliases=final_guard,
    )
    if post_probe.probe_error is not None or post_probe.live_state != "running":
        return True
    post_serials = frozenset(s.lower() for s in post_probe.live_ephemeral_aliases)
    return post_serials != validated_android_serials


def _verify_cool_pre_dispatch_state(
    paths: SimboxPaths,
    *,
    backend: BackendKind,
    device_name: str,
    driver: Any,
    final_guard: tuple[str, ...],
    guarded_android_serials: frozenset[str],
    heartbeat: _CoolGuardHeartbeat,
    acquired_guard_leases: Sequence[SimlockLease],
    initial_guard_deadlines: Mapping[str, datetime],
) -> tuple[bool, tuple[str, ...], frozenset[str], str | None]:
    """Run final pre-dispatch Android serial & guard-deadline checks immediately before stop.

    Returns ``(dispatch_lost, failures, validated_android_serials, state_override)``. Any
    unreadable final Android inventory fails closed even when ``guarded_android_serials`` is
    empty (R11 #1) and sets ``state_override="cold"`` so the aborted cooldown cannot restore a
    stale cache-eligible ``warm`` state (R12 #1).
    """
    dispatch_lost = False
    dispatch_failures: list[str] = []
    validated_android_serials: frozenset[str] = frozenset()
    state_override: str | None = None

    if backend is BackendKind.ANDROID and driver is not None:
        recheck_probe = _probe_live_device(
            paths,
            backend,
            device_name,
            driver,
            match_aliases=final_guard,
        )
        live_serials_now = frozenset(s.lower() for s in recheck_probe.live_ephemeral_aliases)
        if recheck_probe.probe_error is not None:
            dispatch_lost = True
            state_override = "cold"
            dispatch_failures.append(
                sanitize_detail(
                    "Android serial verification failed before dispatch "
                    f"({recheck_probe.probe_error})"
                )
            )
        elif not live_serials_now.issubset(guarded_android_serials):
            unguarded = ", ".join(sorted(live_serials_now - guarded_android_serials))
            dispatch_lost = True
            state_override = "cold"
            dispatch_failures.append(
                sanitize_detail(
                    "Android instance serial changed before dispatch "
                    f"(unguarded serial: {unguarded})"
                )
            )
        else:
            validated_android_serials = live_serials_now
            if recheck_probe.live_state != "running":
                state_override = "cold"

    hb_lost, hb_failures, hb_deadlines = heartbeat.snapshot_status()
    effective_deadlines = {**initial_guard_deadlines, **hb_deadlines}
    dispatch_now = datetime.now(UTC)
    dispatch_lost = dispatch_lost or hb_lost
    dispatch_failures.extend(hb_failures)
    for initial_lease in acquired_guard_leases:
        res_slug = initial_lease.resource
        res_deadline = effective_deadlines.get(res_slug)
        if res_deadline is not None and dispatch_now >= res_deadline:
            dispatch_lost = True
            dispatch_failures.append(
                sanitize_detail(
                    f"{res_slug}: cooling guard deadline passed immediately before dispatch"
                )
            )
    return dispatch_lost, tuple(dispatch_failures), validated_android_serials, state_override


def cool_pool_device(
    paths: SimboxPaths,
    *,
    device_name: str,
    backend: BackendKind,
    driver: SimboxDriver | Any | None = None,
    registry: DriverRegistry | None = None,
    allow_stop: bool = False,
    dry_run: bool = False,
) -> WarmPoolActionResult:
    """Cool (freeze, QMP standby, suspend, or stop) an unleased warm pool device slot."""
    return _cool_pool_device_impl(
        paths,
        device_name=device_name,
        backend=backend,
        driver=driver,
        registry=registry,
        allow_stop=allow_stop,
        dry_run=dry_run,
        preferred_slot_id=None,
    )


def _check_x86sim_cool_pin_support(
    *,
    clean_backend: BackendKind,
    selected_op: str,
    resolved_driver: Any,
    existing_slot: WarmPoolSlot | None,
    expected_uuid: str | None,
    target_slot_id: str,
    target_device_name: str,
    previous_state: str,
    clean_dry_run: bool,
    started: float,
) -> WarmPoolActionResult | None:
    """Check the selected x86sim operation before dry-run or reservation."""
    if selected_op not in {"freeze", "stop"} or clean_backend is not BackendKind.LINUX_X86SIM:
        return None
    if expected_uuid is None:
        return None
    if selected_op == "stop":
        supported = stop_selector_keywords(
            resolved_driver.stop_device,
            x86sim=getattr(resolved_driver, "backend", None) is BackendKind.LINUX_X86SIM,
        )
        if {"by_uuid", "allow_ambiguous_cli"} <= supported:
            return None
        requirement = "stop_device cannot enforce by_uuid and allow_ambiguous_cli"
    else:
        if _callable_declares_kwarg(resolved_driver.freeze_device, "expected_uuid"):
            return None
        requirement = "freeze_device does not declare expected_uuid support"
    return WarmPoolActionResult(
        ok=False,
        action="cool",
        slot_id=target_slot_id,
        device_name=target_device_name,
        backend=clean_backend,
        state=previous_state,
        previous_state=previous_state,
        transition="unsupported",
        detail=(
            f"Refusing UUID-bound x86sim {selected_op} for {target_device_name!r}: driver "
            f"{requirement}."
        ),
        slot=existing_slot,
        duration_ms=_duration_ms(started),
        data={
            "dry_run": clean_dry_run,
            "dispatched": False,
            "selected_op": selected_op,
            "expected_uuid": expected_uuid,
        },
    )


def _cool_pool_device_impl(
    paths: SimboxPaths,
    *,
    device_name: str,
    backend: BackendKind,
    driver: SimboxDriver | Any | None = None,
    registry: DriverRegistry | None = None,
    allow_stop: bool = False,
    dry_run: bool = False,
    preferred_slot_id: str | None = None,
    released_lease_id: str | None = None,
    released_lease_generation: int | None = None,
) -> WarmPoolActionResult:
    """Internal implementation of ``cool_pool_device`` supporting pinned release-retry slot IDs."""
    started = time.monotonic()
    clean_paths = _validate_paths(paths)
    clean_backend = _validate_backend(backend)
    clean_name = validate_driver_device_name(device_name)
    clean_allow_stop = _validate_bool(allow_stop, "allow_stop")
    clean_dry_run = _validate_bool(dry_run, "dry_run")

    if clean_backend is BackendKind.PHYSICAL_IOS:
        return _physical_ios_refusal(action="cool", device_name=clean_name, started=started)

    resolved_driver, is_default_builtin = _resolve_driver(
        clean_paths,
        clean_backend,
        driver=driver,
        registry=registry,
    )
    direct_uuid = _extract_uuid(clean_name) if clean_backend is not BackendKind.ANDROID else None

    # Single authoritative cooling operation selection shared by dry-run and real dispatch!
    selected_op, predicted_state, policy_detail, policy_warnings = _select_cool_operation(
        clean_backend,
        driver=resolved_driver,
        is_default_builtin=is_default_builtin,
        allow_stop=clean_allow_stop,
        device_name=clean_name,
    )

    def stale_release(snapshot: WarmPoolSnapshot) -> WarmPoolActionResult | None:
        return _check_stale_cool_release(
            snapshot,
            preferred_slot_id=preferred_slot_id,
            selected_op=selected_op,
            released_lease_generation=released_lease_generation,
            released_lease_id=released_lease_id,
            clean_backend=clean_backend,
            clean_name=clean_name,
            direct_uuid=direct_uuid,
            started=started,
        )

    # Fast-path guard check under lock (zero driver calls if already refused, policy-rejected,
    # or tracked mac-native allow_stop=False no-op!).
    with warm_pool_lock(clean_paths):
        initial_snap = _load_snapshot_locked(clean_paths)
        if stale := stale_release(initial_snap):
            return stale
        baseline_revisions: dict[str, int] = {
            s.slot_id: s.revision for s in initial_snap.slots if s.backend is clean_backend
        }
        baseline_inventory_generations: dict[str, int] = {
            s.slot_id: s.inventory_generation
            for s in initial_snap.slots
            if s.backend is clean_backend
        }
        refusal, initial_slot, _known_persistent, known_guard = _evaluate_cool_guards_locked(
            clean_paths,
            initial_snap,
            clean_name=clean_name,
            clean_backend=clean_backend,
            persistent_aliases=(clean_name,),
            guard_aliases=(clean_name,),
            target_uuid=direct_uuid,
            started=started,
            strict_priority_limit=False,
            check_unanchored=resolved_driver is None,
            preferred_slot_id=preferred_slot_id,
        )
        if refusal is not None:
            return refusal

        fast_target_dev = initial_slot.device_name if initial_slot is not None else clean_name
        fast_target_id = (
            initial_slot.slot_id
            if initial_slot is not None
            else canonical_slot_id(clean_backend, fast_target_dev)
        )
        fast_prev = initial_slot.state if initial_slot is not None else "cold"

        if selected_op in {"unsupported", "unsupported_serial_binding", "noop_no_suspend"}:
            return WarmPoolActionResult(
                ok=False,
                action="cool",
                slot_id=fast_target_id,
                device_name=fast_target_dev,
                backend=clean_backend,
                state=fast_prev,
                previous_state=fast_prev,
                transition="noop" if selected_op == "noop_no_suspend" else "unsupported",
                detail=sanitize_detail(policy_detail),
                slot=initial_slot,
                duration_ms=_duration_ms(started),
                warnings=policy_warnings,
                data={
                    "allow_stop": clean_allow_stop,
                    "dry_run": clean_dry_run,
                    "dispatched": False,
                    "selected_op": selected_op,
                    **(
                        {"missing_expected_serials": True}
                        if selected_op == "unsupported_serial_binding"
                        else {}
                    ),
                },
            )

        if selected_op == "keep_warm" and initial_slot is not None:
            can_fast_keep_warm = True
            if resolved_driver is not None and clean_backend in _ALIAS_CAPABLE_BACKENDS:
                fast_now = datetime.now(UTC)
                other_leased = any(
                    s.backend is clean_backend
                    and s.slot_id != initial_slot.slot_id
                    and s.is_protected_from_cooling(now=fast_now)
                    for s in initial_snap.slots
                )
                try:
                    any_simlocks = bool(_list_active_simlock_leases(clean_paths, now=fast_now))
                except (SimboxError, OSError):
                    any_simlocks = True
                if other_leased or any_simlocks:
                    can_fast_keep_warm = False
            if can_fast_keep_warm:
                kept_state = (
                    initial_slot.state if initial_slot.state in {"warm", "cold"} else "cold"
                )
                return WarmPoolActionResult(
                    ok=True,
                    action="cool",
                    slot_id=initial_slot.slot_id,
                    device_name=initial_slot.device_name,
                    backend=clean_backend,
                    state=kept_state,
                    previous_state=initial_slot.state,
                    transition="dry_run" if clean_dry_run else "noop",
                    detail=(
                        f"Keeping mac-native simulator {initial_slot.device_name!r} "
                        "pre-booted warm (pass allow_stop=True to shut down)."
                        if kept_state == "warm"
                        else (
                            f"mac-native simulator {initial_slot.device_name!r} is already "
                            f"{kept_state}; no stop requested."
                        )
                    ),
                    slot=initial_slot,
                    duration_ms=_duration_ms(started),
                    data={
                        "kept_warm": kept_state == "warm",
                        "allow_stop": False,
                        "dry_run": clean_dry_run,
                    },
                )

    # Phase 1: Bounded probe + reservation retry loop.
    # Probe live inventory OUTSIDE lock before reserving/cooling so UDID/name aliases and live
    # Android emulator serials cannot bypass warm-pool or simlock lease protection (CodeRabbit
    # 1240, 3089, R3 #4/#5, R10 #3/#4). If the matching slot's revision changed during the
    # unlocked probe (e.g. a replacement Android emulator started on a new serial, or a lease
    # round trip / stop occurred), retry probing and lease admission BEFORE guarding or saving!
    my_op_id = f"wpop-{secrets.token_hex(8)}"
    my_pid = os.getpid()
    my_host = socket.gethostname()
    guard_owner = f"{_COOL_GUARD_OWNER_PREFIX}{my_op_id}"
    acquired_guard_resources: list[str] = []
    acquired_guard_leases: list[SimlockLease] = []
    initial_guard_deadlines: dict[str, datetime] = {}
    guard_ttl = _COOL_GUARD_TTL_SECONDS
    cooling_barrier: SimlockCoolingBarrier | None = None
    heartbeat: _CoolGuardHeartbeat | None = None
    reserved = False
    target_device_name: str = clean_name
    target_slot_id: str = canonical_slot_id(clean_backend, clean_name)
    previous_state: str = "cold"
    dispatch_device_name: str = clean_name
    final_guard: tuple[str, ...] = known_guard
    slot_changed_since_probe = False
    probe: _LiveDeviceProbe | None = None

    try:
        for probe_attempt in range(_MAX_COOL_PROBE_RETRIES + 1):
            probe = _probe_live_device(
                clean_paths,
                clean_backend,
                clean_name,
                resolved_driver,
                match_aliases=known_guard,
                prior_freeze_record_name=(
                    initial_slot.freeze_record_name
                    if initial_slot is not None and clean_backend is BackendKind.LINUX_X86SIM
                    else None
                ),
                prior_freeze_record_basename=(
                    initial_slot.freeze_record_basename
                    if initial_slot is not None and clean_backend is BackendKind.LINUX_X86SIM
                    else None
                ),
                prior_tracked_freeze_basenames=(
                    initial_slot.tracked_freeze_record_basenames
                    if initial_slot is not None and clean_backend is BackendKind.LINUX_X86SIM
                    else ()
                ),
                prior_tracked_freeze_owners=(
                    dict(initial_slot.tracked_freeze_record_owners)
                    if initial_slot is not None and clean_backend is BackendKind.LINUX_X86SIM
                    else None
                ),
                prior_tracked_freeze_overflow=(
                    initial_slot.tracked_freeze_records_overflow
                    if initial_slot is not None and clean_backend is BackendKind.LINUX_X86SIM
                    else False
                ),
            )
            combined_persistent = (
                ()
                if probe.identity_conflict
                else _merge_aliases(
                    probe.persistent_aliases,
                    backend=clean_backend,
                    preserve_primary=clean_name,
                    preferred_uuid=probe.inventory_confirmed_uuid,
                    strict_priority_limit=False,
                )
            )
            combined_guard = _merge_aliases(
                probe.guard_aliases,
                known_guard,
                backend=clean_backend,
                preserve_primary=clean_name,
                max_items=None,
            )

            with warm_pool_lock(clean_paths):
                snapshot = _load_snapshot_locked(clean_paths)
                if stale := stale_release(snapshot):
                    return stale
                matched_pre = _find_matching_slots(
                    snapshot,
                    clean_backend,
                    combined_guard,
                    device_name=clean_name,
                    target_uuid=probe.canonical_uuid,
                )
                primary_pre, _ = _select_cool_primary_slot(
                    snapshot,
                    matched_pre,
                    clean_backend=clean_backend,
                    clean_name=clean_name,
                    preferred_slot_id=preferred_slot_id,
                )
                # Astra P1 #6: Fail closed if list_devices() failed while active leases exist!
                probe_refusal = _fail_closed_on_probe_error(
                    clean_paths,
                    snapshot,
                    action="cool",
                    clean_name=clean_name,
                    clean_backend=clean_backend,
                    owner=None,
                    existing=primary_pre,
                    probe=probe,
                    now=datetime.now(UTC),
                    started=started,
                )
                if probe_refusal is not None:
                    return replace(
                        probe_refusal,
                        data={**probe_refusal.data, "selected_op": selected_op},
                    )

                refusal, existing_slot, final_persistent, final_guard = (
                    _evaluate_cool_guards_locked(
                        clean_paths,
                        snapshot,
                        clean_name=clean_name,
                        clean_backend=clean_backend,
                        persistent_aliases=combined_persistent,
                        guard_aliases=combined_guard,
                        target_uuid=probe.canonical_uuid,
                        started=started,
                        ambiguous_names=probe.ambiguous_names,
                        extra_live_aliases=probe.live_ephemeral_aliases,
                        inventory_confirmed_uuid=probe.inventory_confirmed_uuid,
                        preferred_slot_id=preferred_slot_id,
                    )
                )
                if refusal is not None:
                    return refusal

                target_device_name = (
                    existing_slot.device_name if existing_slot is not None else clean_name
                )
                target_slot_id = (
                    existing_slot.slot_id
                    if existing_slot is not None
                    else canonical_slot_id(clean_backend, target_device_name)
                )
                previous_state = existing_slot.state if existing_slot is not None else "cold"

                # CodeRabbit R10 #3: Do NOT guard a stale serial or reserve cooling when the slot
                # changed during our unlocked probe! Retry inventory & admission on the newer
                # revision; fail closed if the slot keeps mutating past the retry bound.
                slot_changed_since_probe = existing_slot is not None and (
                    baseline_revisions.get(existing_slot.slot_id) != existing_slot.revision
                    or baseline_inventory_generations.get(existing_slot.slot_id)
                    != existing_slot.inventory_generation
                )
                if slot_changed_since_probe:
                    if (
                        clean_backend is not BackendKind.LINUX_X86SIM
                        and probe_attempt < _MAX_COOL_PROBE_RETRIES
                    ):
                        baseline_revisions = {
                            s.slot_id: s.revision
                            for s in snapshot.slots
                            if s.backend is clean_backend
                        }
                        baseline_inventory_generations = {
                            s.slot_id: s.inventory_generation
                            for s in snapshot.slots
                            if s.backend is clean_backend
                        }
                        known_guard = final_guard
                        continue
                    warn = sanitize_warning(
                        f"Refusing to cool {target_device_name!r}: slot {target_slot_id!r} "
                        "changed concurrently during live inventory probing."
                    )
                    return WarmPoolActionResult(
                        ok=False,
                        action="cool",
                        slot_id=target_slot_id,
                        device_name=target_device_name,
                        backend=clean_backend,
                        state=previous_state,
                        previous_state=previous_state,
                        transition="slot_changed",
                        detail=sanitize_detail(
                            f"Refusing to cool {target_device_name!r}: slot {target_slot_id!r} "
                            "changed concurrently across inventory probes; retry after concurrent "
                            "operations settle."
                        ),
                        slot=existing_slot,
                        duration_ms=_duration_ms(started),
                        warnings=(warn,),
                        data={
                            "slot_changed": True,
                            "dispatched": False,
                            "dry_run": clean_dry_run,
                        },
                    )

                # Untracked mac-native device with allow_stop=False (CodeRabbit 1240).
                if selected_op == "keep_warm":
                    if existing_slot is not None:
                        kept_state = (
                            existing_slot.state
                            if existing_slot.state in {"warm", "cold"}
                            else "cold"
                        )
                        return WarmPoolActionResult(
                            ok=True,
                            action="cool",
                            slot_id=target_slot_id,
                            device_name=target_device_name,
                            backend=clean_backend,
                            state=kept_state,
                            previous_state=existing_slot.state,
                            transition="dry_run" if clean_dry_run else "noop",
                            detail=(
                                f"Keeping mac-native simulator {target_device_name!r} pre-booted "
                                "warm (pass allow_stop=True to shut down)."
                                if kept_state == "warm"
                                else (
                                    f"mac-native simulator {target_device_name!r} is already "
                                    f"{kept_state}; no stop requested."
                                )
                            ),
                            slot=existing_slot,
                            duration_ms=_duration_ms(started),
                            data={
                                "kept_warm": kept_state == "warm",
                                "allow_stop": False,
                                "dry_run": clean_dry_run,
                            },
                        )
                    # CodeRabbit R11 #2: Require a unique, verified inventory match before caching
                    # an untracked simulator as 'warm'. Ambiguous display names keep no-stop
                    # behavior without recording an unverified warm row!
                    has_unique_verified_running = (
                        probe.live_state == "running"
                        and not probe.ambiguous_display_name
                        and probe.entry is not None
                        and (
                            clean_backend not in _ALIAS_CAPABLE_BACKENDS
                            or probe.inventory_confirmed_uuid is not None
                        )
                    )
                    if has_unique_verified_running:
                        verified_slot = WarmPoolSlot(
                            slot_id=target_slot_id,
                            device_name=target_device_name,
                            backend=clean_backend,
                            state="warm",
                            revision=1,
                            aliases=final_persistent,
                            updated_at=utc_now_iso(),
                        )
                        if not clean_dry_run:
                            _save_snapshot_locked(
                                clean_paths, _upsert_slot(snapshot, verified_slot)
                            )
                        return WarmPoolActionResult(
                            ok=True,
                            action="cool",
                            slot_id=target_slot_id,
                            device_name=target_device_name,
                            backend=clean_backend,
                            state="warm",
                            previous_state="warm",
                            transition="dry_run" if clean_dry_run else "noop",
                            detail=(
                                f"Verified mac-native simulator {target_device_name!r} is "
                                "running and kept it warm (pass allow_stop=True to shut down)."
                            ),
                            slot=verified_slot,
                            duration_ms=_duration_ms(started),
                            data={
                                "kept_warm": True,
                                "allow_stop": False,
                                "dry_run": clean_dry_run,
                            },
                        )
                    return WarmPoolActionResult(
                        ok=True,
                        action="cool",
                        slot_id=target_slot_id,
                        device_name=target_device_name,
                        backend=clean_backend,
                        state="cold",
                        previous_state="cold",
                        transition="dry_run" if clean_dry_run else "noop",
                        detail=(
                            f"Untracked mac-native simulator {target_device_name!r} matches "
                            "multiple simulators; no-op without caching an ambiguous warm slot."
                            if probe.ambiguous_display_name
                            else (
                                f"Untracked mac-native simulator {target_device_name!r} is not "
                                "verified running with a unique identity; no-op without "
                                "recording a warm slot."
                            )
                        ),
                        slot=None,
                        duration_ms=_duration_ms(started),
                        data={
                            "kept_warm": False,
                            "allow_stop": False,
                            "live_state": probe.live_state,
                            "ambiguous_display_name": probe.ambiguous_display_name,
                            "dry_run": clean_dry_run,
                        },
                    )

                # CodeRabbit R3 #7: Reject missing drivers BEFORE returning a dry-run prediction!
                if selected_op == "missing_driver" or resolved_driver is None:
                    warn = sanitize_warning(
                        f"No driver registered for backend {clean_backend.value!r}."
                    )
                    return WarmPoolActionResult(
                        ok=False,
                        action="cool",
                        slot_id=target_slot_id,
                        device_name=target_device_name,
                        backend=clean_backend,
                        state=previous_state,
                        previous_state=previous_state,
                        transition="unsupported",
                        detail=(
                            f"Cannot cool {target_device_name!r}: no driver available for backend "
                            f"{clean_backend.value!r}."
                        ),
                        slot=existing_slot,
                        duration_ms=_duration_ms(started),
                        warnings=(warn,),
                        data={
                            "missing_driver": clean_backend.value,
                            "dry_run": clean_dry_run,
                            "selected_op": selected_op,
                        },
                    )

                # CodeRabbit R4 #2 & R5 #1: Bind cooling dispatch to the exact verified device
                # (canonical UUID for mac-native, including stored UUID on probe failure; refuse on
                # missing unique UUID during probe failure or name reassignment on non-UUID).
                dispatch_device_name, dispatch_refusal = _resolve_dispatch_device_target(
                    clean_backend,
                    clean_name,
                    probe,
                    existing_slot=existing_slot,
                )
                if dispatch_refusal is not None:
                    warn = sanitize_warning(dispatch_refusal)
                    return WarmPoolActionResult(
                        ok=False,
                        action="cool",
                        slot_id=target_slot_id,
                        device_name=target_device_name,
                        backend=clean_backend,
                        state=previous_state,
                        previous_state=previous_state,
                        transition="name_mismatch",
                        detail=sanitize_detail(dispatch_refusal),
                        slot=existing_slot,
                        duration_ms=_duration_ms(started),
                        warnings=(warn,),
                        data={
                            "canonical_uuid": probe.raw_canonical_uuid,
                            "dry_run": clean_dry_run,
                            "selected_op": selected_op,
                        },
                    )

                # CodeRabbit R5 #5: Verify storage key does not overwrite a different UUID's row!
                (
                    target_device_name,
                    target_slot_id,
                    storage_redirected,
                    storage_conflict,
                ) = _resolve_storage_slot_key(
                    snapshot,
                    backend=clean_backend,
                    clean_name=clean_name,
                    existing_slot=existing_slot,
                    target_uuid=probe.canonical_uuid,
                    raw_target_uuid=probe.raw_canonical_uuid,
                )
                if storage_conflict is not None:
                    warn = sanitize_warning(storage_conflict)
                    return WarmPoolActionResult(
                        ok=False,
                        action="cool",
                        slot_id=target_slot_id,
                        device_name=target_device_name,
                        backend=clean_backend,
                        state=previous_state,
                        previous_state=previous_state,
                        transition="slot_conflict",
                        detail=sanitize_detail(storage_conflict),
                        slot=existing_slot,
                        duration_ms=_duration_ms(started),
                        warnings=(warn,),
                        data={
                            "canonical_uuid": probe.raw_canonical_uuid,
                            "dry_run": clean_dry_run,
                            "selected_op": selected_op,
                        },
                    )
                if storage_redirected:
                    final_persistent = _merge_aliases(
                        (target_device_name,),
                        (
                            a
                            for a in final_persistent
                            if _normalize_alias_key(a, backend=clean_backend)
                            != _normalize_alias_key(clean_name, backend=clean_backend)
                        ),
                        backend=clean_backend,
                        preserve_primary=target_device_name,
                    )

                cool_target = _resolve_cool_target(clean_backend, existing_slot, probe, direct_uuid)
                pin_support_refusal = _check_x86sim_cool_pin_support(
                    clean_backend=clean_backend,
                    selected_op=selected_op,
                    resolved_driver=resolved_driver,
                    existing_slot=existing_slot,
                    expected_uuid=cool_target.expected_x86sim_uuid,
                    target_slot_id=target_slot_id,
                    target_device_name=target_device_name,
                    previous_state=previous_state,
                    clean_dry_run=clean_dry_run,
                    started=started,
                )
                if pin_support_refusal is not None:
                    return pin_support_refusal

                if clean_dry_run:
                    return WarmPoolActionResult(
                        ok=True,
                        action="cool",
                        slot_id=target_slot_id,
                        device_name=target_device_name,
                        backend=clean_backend,
                        state=predicted_state,
                        previous_state=previous_state,
                        transition="dry_run",
                        detail=(
                            f"Dry-run: would cool {clean_backend.value} device "
                            f"{target_device_name!r}"
                        ),
                        slot=existing_slot,
                        duration_ms=_duration_ms(started),
                        data={
                            "dry_run": True,
                            "allow_stop": clean_allow_stop,
                            "selected_op": selected_op,
                            "dispatch_device": dispatch_device_name,
                        },
                    )

                # CodeRabbit 3089 + R3 #4 & #5 + R4 #3: Acquire process-scoped built-in simlock
                # guard lease(s) across ALL live identifiers (including shared display names and
                # live Android serials) BEFORE releasing warm_pool_lock!
                exclude_reassigned_name = storage_redirected or (
                    probe.name_reassigned_to_other_uuid
                    and probe.raw_canonical_uuid is not None
                    and dispatch_device_name == probe.raw_canonical_uuid
                )
                guard_source = (
                    tuple(
                        a
                        for a in final_guard
                        if _normalize_alias_key(a, backend=clean_backend)
                        != _normalize_alias_key(clean_name, backend=clean_backend)
                    )
                    if exclude_reassigned_name
                    else final_guard
                )
                guard_resources = _cool_guard_slug_resources(
                    guard_source,
                    backend=clean_backend,
                    extra_live_aliases=probe.live_ephemeral_aliases,
                    durable_selector=None if exclude_reassigned_name else target_device_name,
                )
                acquired_guard_leases = []
                initial_guard_deadlines = {}
                try:
                    for res_slug in guard_resources:
                        lease = acquire_simlock_lease(
                            clean_paths,
                            res_slug,
                            owner=guard_owner,
                            ttl_seconds=guard_ttl,
                            reentrant=True,
                            process_scoped=True,
                            prefer_builtin=True,
                        )
                        acquired_guard_resources.append(res_slug)
                        acquired_guard_leases.append(lease)
                        parsed_exp = _parse_iso_utc(lease.expires_at)
                        if parsed_exp is not None:
                            initial_guard_deadlines[res_slug] = parsed_exp
                except (SimboxError, OSError) as exc:
                    _release_cool_guards_and_barrier(
                        clean_paths,
                        acquired_guard_resources,
                        acquired_guard_leases,
                        guard_owner,
                        cooling_barrier,
                    )
                    cooling_barrier = None
                    warn = sanitize_warning(
                        f"Refusing to cool {target_device_name!r}: simlock guard rejected ({exc})."
                    )
                    return WarmPoolActionResult(
                        ok=False,
                        action="cool",
                        slot_id=target_slot_id,
                        device_name=target_device_name,
                        backend=clean_backend,
                        state="leased",
                        previous_state=previous_state,
                        transition="refused_simlock",
                        detail=sanitize_detail(
                            f"Refusing to cool {target_device_name!r}: device is leased in "
                            f"simlock ({exc})."
                        ),
                        slot=existing_slot,
                        duration_ms=_duration_ms(started),
                        warnings=(warn,),
                        data={"error_type": type(exc).__name__, "selected_op": selected_op},
                    )

                pending_slot = _plan_cool_reservation(
                    existing_slot,
                    cool_target,
                    probe,
                    backend=clean_backend,
                    slot_id=target_slot_id,
                    device_name=target_device_name,
                    persistent_aliases=final_persistent,
                    op_id=my_op_id,
                    pid=my_pid,
                    host=my_host,
                    now_iso=utc_now_iso(),
                )
                _register_local_op(my_op_id)
                reserved = True
                _save_snapshot_locked(clean_paths, _upsert_slot(snapshot, pending_slot))
                break

        if probe is None:
            raise FabricError(f"Internal error: cooling probe did not complete for {clean_name!r}")
        guarded_android_serials = (
            frozenset(s.lower() for s in probe.live_ephemeral_aliases)
            if clean_backend is BackendKind.ANDROID
            else frozenset()
        )
        validated_android_serials: frozenset[str] = guarded_android_serials
        pre_dispatch_state_override: str | None = None
        fallback_prev = _compute_cool_abort_fallback_state(
            probe.live_state,
            previous_state,
            slot_changed_since_probe=slot_changed_since_probe,
            ambiguous_display_name=probe.ambiguous_display_name,
        )

        # CodeRabbit R5 #6, R7 #4 & R12 #1: Re-verify & renew cooling simlock guard(s) under
        # warm_pool_lock, and check EVERY refreshed deadline against current time after the
        # final renewal AND immediately before dispatching _execute_backend_cool!
        def _abort_pre_dispatch_locked(
            abort_snap: WarmPoolSnapshot,
            abort_slot: WarmPoolSlot | None,
            abort_failures: Sequence[str],
            *,
            abort_state: str | None = None,
        ) -> WarmPoolActionResult:
            resolved_abort_state = abort_state or fallback_prev
            loss_summary = (
                "; ".join(abort_failures) if abort_failures else "guard expired before dispatch"
            )
            pre_detail = sanitize_detail(
                f"Refusing to dispatch cool for {target_device_name!r}: cooling guard "
                f"exclusivity was lost before stop ({loss_summary})."
            )
            saved_slot: WarmPoolSlot | None = abort_slot
            if abort_slot is not None and abort_slot.pending_op_id == my_op_id:
                saved_slot = WarmPoolSlot(
                    slot_id=target_slot_id,
                    device_name=target_device_name,
                    backend=clean_backend,
                    preset=abort_slot.preset,
                    state=resolved_abort_state,
                    lease_owner=None,
                    lease_id=None,
                    lease_expires_at=None,
                    pending_op=None,
                    pending_op_id=None,
                    pending_op_pid=None,
                    pending_op_host=None,
                    revision=abort_slot.revision + 1,
                    lease_generation=abort_slot.lease_generation,
                    inventory_generation=abort_slot.inventory_generation,
                    aliases=abort_slot.aliases,
                    identity_unresolved=abort_slot.identity_unresolved,
                    cooling_pending=abort_slot.cooling_pending,
                    late_cool_eligible=abort_slot.late_cool_eligible,
                    last_released_lease_id=abort_slot.last_released_lease_id,
                    last_released_owner=abort_slot.last_released_owner,
                    last_released_uuid=abort_slot.last_released_uuid,
                    last_released_selector=abort_slot.last_released_selector,
                    freeze_record_name=abort_slot.freeze_record_name,
                    freeze_record_basename=abort_slot.freeze_record_basename,
                    tracked_freeze_record_basenames=abort_slot.tracked_freeze_record_basenames,
                    tracked_freeze_record_owners=abort_slot.tracked_freeze_record_owners,
                    tracked_freeze_records_overflow=abort_slot.tracked_freeze_records_overflow,
                    updated_at=utc_now_iso(),
                    last_error=pre_detail,
                )
                _save_snapshot_locked(clean_paths, _upsert_slot(abort_snap, saved_slot))
            nonlocal cooling_barrier
            _release_cool_guards_and_barrier(
                clean_paths,
                acquired_guard_resources,
                acquired_guard_leases,
                guard_owner,
                cooling_barrier,
            )
            cooling_barrier = None
            pre_warnings = tuple(
                sanitize_warning(f"Cooling guard pre-dispatch check failed: {msg}")
                for msg in (abort_failures or ("guard expired",))
            )
            return WarmPoolActionResult(
                ok=False,
                action="cool",
                slot_id=target_slot_id,
                device_name=target_device_name,
                backend=clean_backend,
                state=saved_slot.state if saved_slot is not None else resolved_abort_state,
                previous_state=previous_state,
                transition="guard_lost",
                detail=pre_detail,
                slot=saved_slot,
                duration_ms=_duration_ms(started),
                warnings=pre_warnings,
                data={
                    "guard_exclusivity_lost": True,
                    "dispatched": False,
                    "selected_op": selected_op,
                    "guard_renewal_failures": list(abort_failures),
                },
            )

        if acquired_guard_leases:
            with warm_pool_lock(clean_paths):
                pre_snap = _load_snapshot_locked(clean_paths)
                pre_slot = pre_snap.get_slot(clean_backend, target_device_name)
                if pre_slot is None or pre_slot.pending_op_id != my_op_id:
                    _release_cool_guards_and_barrier(
                        clean_paths,
                        acquired_guard_resources,
                        acquired_guard_leases,
                        guard_owner,
                        cooling_barrier,
                    )
                    cooling_barrier = None
                    warn = sanitize_warning(
                        f"Cool reservation {my_op_id!r} for {target_slot_id!r} was superseded "
                        "before dispatch."
                    )
                    return WarmPoolActionResult(
                        ok=False,
                        action="cool",
                        slot_id=target_slot_id,
                        device_name=target_device_name,
                        backend=clean_backend,
                        state=pre_slot.state if pre_slot is not None else "cold",
                        previous_state=previous_state,
                        transition="reservation_lost",
                        detail=(
                            f"Cool operation {my_op_id!r} for {target_device_name!r} lost its "
                            "slot reservation before dispatch."
                        ),
                        slot=pre_slot,
                        duration_ms=_duration_ms(started),
                        warnings=(warn,),
                        data={"pending_op_id": my_op_id, "dispatched": False},
                    )

                pre_lost, pre_failures, refreshed_deadlines = _verify_cool_guard_exclusivity(
                    clean_paths,
                    initial_leases=acquired_guard_leases,
                    guard_owner=guard_owner,
                    guard_ttl=guard_ttl,
                    heartbeat=None,
                    initial_deadlines=initial_guard_deadlines,
                    now=datetime.now(UTC),
                )
                if pre_lost:
                    return _abort_pre_dispatch_locked(pre_snap, pre_slot, pre_failures)
                initial_guard_deadlines = refreshed_deadlines
                try:
                    cooling_barrier = acquire_simlock_cooling_barrier(
                        clean_paths,
                        acquired_guard_resources,
                        op_id=my_op_id,
                        lease_ids={
                            guard_lease.resource: guard_lease.lease_id
                            for guard_lease in acquired_guard_leases
                        },
                        expected_owner=guard_owner,
                    )
                except (SimboxError, OSError) as barrier_exc:
                    return _abort_pre_dispatch_locked(
                        pre_snap,
                        pre_slot,
                        (f"cooling barrier unavailable: {barrier_exc}",),
                    )

            # Start renewal heartbeat with freshly verified deadlines for Phase 2 cooling I/O!
            renew_interval = min(guard_ttl / 3.0, _COOL_GUARD_RENEW_INTERVAL_SECONDS)
            heartbeat = _CoolGuardHeartbeat(
                clean_paths,
                acquired_guard_leases,
                owner=guard_owner,
                ttl_seconds=guard_ttl,
                interval_seconds=renew_interval,
                initial_deadlines=initial_guard_deadlines,
            )
            heartbeat.start()

            # CodeRabbit R7 #4, R10 #3, R11 #1, R11 #4 & R12 #1: Re-verify live Android emulator
            # serials (failing closed on ANY probe error and preventing stale cached 'warm'
            # restoration) and every refreshed guard deadline immediately before dispatch!
            (
                dispatch_lost,
                dispatch_failures,
                validated_android_serials,
                pre_dispatch_state_override,
            ) = _verify_cool_pre_dispatch_state(
                clean_paths,
                backend=clean_backend,
                device_name=clean_name,
                driver=resolved_driver,
                final_guard=final_guard,
                guarded_android_serials=guarded_android_serials,
                heartbeat=heartbeat,
                acquired_guard_leases=acquired_guard_leases,
                initial_guard_deadlines=initial_guard_deadlines,
            )
            if dispatch_lost:
                heartbeat.stop()
                heartbeat = None
                with warm_pool_lock(clean_paths):
                    abort_snap = _load_snapshot_locked(clean_paths)
                    abort_slot = abort_snap.get_slot(clean_backend, target_device_name)
                    return _abort_pre_dispatch_locked(
                        abort_snap,
                        abort_slot,
                        dispatch_failures,
                        abort_state=pre_dispatch_state_override,
                    )

        # Phase 2: Execute backend cooling outside warm_pool_lock (holding simlock guard leases!).
        # Android cooling requires stop_device to declare expected_serials and receives the exact
        # final validated_android_serials frozenset (never None) so stop binds strictly to the
        # verified instance(s) and refuses any replacement emulator under the same AVD name.
        effective_cool_prev = pre_dispatch_state_override or fallback_prev
        try:
            ok, final_state, transition, detail, warnings, extra_data = _execute_backend_cool(
                clean_paths,
                op_kind=selected_op,
                backend=clean_backend,
                device_name=dispatch_device_name,
                driver=resolved_driver,
                previous_state=effective_cool_prev,
                expected_android_serials=(
                    validated_android_serials if clean_backend is BackendKind.ANDROID else None
                ),
                expected_x86sim_uuid=cool_target.expected_x86sim_uuid,
            )
        except subprocess.TimeoutExpired as exc:
            ok = False
            final_state = "cold"
            transition = "failed"
            detail = sanitize_detail(str(exc)) or f"Timed out cooling {clean_name!r}"
            warnings = ()
            extra_data = {"error_type": type(exc).__name__}
        except (SimboxError, OSError) as exc:
            ok = False
            final_state = effective_cool_prev
            transition = "failed"
            detail = sanitize_detail(str(exc)) or f"Failed to cool {clean_name!r}"
            warnings = ()
            extra_data = {"error_type": type(exc).__name__}

        # CodeRabbit R13 #2: Never inherit 'warm' readiness from the previous Android instance
        # when a bound stop rejects a replacement or fails without confirming the same serial(s).
        if (
            not ok
            and clean_backend is BackendKind.ANDROID
            and final_state == "warm"
            and _android_failed_stop_invalidates_warm_cache(
                clean_paths,
                device_name=clean_name,
                driver=resolved_driver,
                final_guard=final_guard,
                validated_android_serials=validated_android_serials,
                stop_data=extra_data,
            )
        ):
            final_state = "cold"

        final_state, transition = _apply_x86sim_cool_mismatch_invalidation(
            clean_backend,
            ok=ok,
            final_state=final_state,
            transition=transition,
            extra_data=extra_data,
        )

        # Phase 3: Stop heartbeat, re-acquire lock, verify unbroken guard ownership BEFORE
        # releasing guards, and commit final slot state.
        result_ok = ok
        result_transition = transition
        result_detail = sanitize_detail(detail)
        result_warnings: list[str] = list(warnings)
        out_data: dict[str, Any] = {
            **extra_data,
            "selected_op": selected_op,
            "dispatch_device": dispatch_device_name,
        }
        # CR R61 Outside #7 & R62 Inline #6: Only pool-owned logic may set recovery,
        # conflict, stale-release, or identity-confirmation control fields.
        for _reserved_key in (
            "manual_recovery_required",
            "unrelated_freeze_record",
            "blocking_freeze_uuid",
            "stale_release",
            "identity_unconfirmed",
            "backend_cool_ok",
            "guard_exclusivity_lost",
            "guard_renewal_failures",
        ):
            out_data.pop(_reserved_key, None)

        stopped_heartbeat, heartbeat = heartbeat, None
        if stopped_heartbeat is not None:
            stopped_heartbeat.stop()
        with warm_pool_lock(clean_paths):
            verify_now = datetime.now(UTC)
            guard_lost, guard_failures, _final_deadlines = _verify_cool_guard_exclusivity(
                clean_paths,
                initial_leases=acquired_guard_leases,
                guard_owner=guard_owner,
                guard_ttl=guard_ttl,
                heartbeat=stopped_heartbeat,
                initial_deadlines=initial_guard_deadlines,
                now=verify_now,
            )

            if guard_failures:
                out_data["guard_renewal_failures"] = list(guard_failures)
                for failure_msg in guard_failures:
                    result_warnings.append(
                        sanitize_warning(f"Cooling guard renewal issue: {failure_msg}")
                    )
            if guard_lost:
                result_ok = False
                result_transition = "guard_lost"
                out_data["guard_exclusivity_lost"] = True
                out_data["backend_cool_ok"] = ok
                loss_summary = "; ".join(guard_failures) if guard_failures else "guard expired"
                result_detail = sanitize_detail(
                    f"Cooling guard exclusivity for {target_device_name!r} was lost before "
                    f"cooling completed ({loss_summary}); backend outcome was {detail!r}."
                )
                result_warnings.append(
                    sanitize_warning(
                        f"Cooling exclusivity for {target_slot_id!r} was lost during stop; "
                        "verify no concurrent simlock holder overlapped."
                    )
                )

            current_snapshot = _load_snapshot_locked(clean_paths)
            cur_slot = current_snapshot.get_slot(clean_backend, target_device_name)
            if cur_slot is None or cur_slot.pending_op_id != my_op_id:
                _release_cool_guards_and_barrier(
                    clean_paths,
                    acquired_guard_resources,
                    acquired_guard_leases,
                    guard_owner,
                    cooling_barrier,
                )
                cooling_barrier = None
                warn = sanitize_warning(
                    f"Cool reservation {my_op_id!r} for {target_slot_id!r} was superseded."
                )
                return WarmPoolActionResult(
                    ok=False,
                    action="cool",
                    slot_id=target_slot_id,
                    device_name=target_device_name,
                    backend=clean_backend,
                    state=cur_slot.state if cur_slot is not None else "cold",
                    previous_state=previous_state,
                    transition="reservation_lost",
                    detail=(
                        f"Cool operation {my_op_id!r} for {target_device_name!r} lost its "
                        "slot reservation before commit."
                    ),
                    slot=cur_slot,
                    duration_ms=_duration_ms(started),
                    warnings=(warn, *result_warnings),
                    data={"pending_op_id": my_op_id, **out_data},
                )
            # CodeRabbit R20 #3 & R55 #1: Clear UUID-bound cooldown markers ONLY when the
            # backend cooling operation confirmed the primary row's sole target UUID.
            cur_slot_uuids = (
                frozenset(
                    u
                    for a in (target_device_name, *cur_slot.aliases)
                    if (u := _extract_uuid(a)) is not None
                )
                if clean_backend in _ALIAS_CAPABLE_BACKENDS
                else frozenset()
            )
            dispatched_uuid = (
                _extract_uuid(dispatch_device_name)
                if clean_backend in _ALIAS_CAPABLE_BACKENDS
                else None
            )
            has_pending_release_cool = cur_slot.cooling_pending or cur_slot.late_cool_eligible
            cool_covered_all_stored_candidates = _cool_covered_primary_slot(
                backend=clean_backend,
                selected_op=selected_op,
                pre_cool_slot_uuids=cool_target.stored_uuids,
                cur_slot_uuids=cur_slot_uuids,
                last_released_uuid=cur_slot.last_released_uuid,
                has_pending_release_cool=has_pending_release_cool,
                dispatched_uuid=dispatched_uuid,
                backend_data=extra_data,
            )
            backend_cool_completed = (
                ok and final_state in _COOLED_STATES and cool_covered_all_stored_candidates
            )
            committed_state = _resolve_cool_committed_state(
                backend=clean_backend,
                final_state=final_state,
                backend_stop_ok=ok,
                cool_covered_primary=cool_covered_all_stored_candidates,
            )
            result_ok, result_transition, result_detail = _apply_unconfirmed_cool_outcome(
                backend=clean_backend,
                target_device_name=target_device_name,
                target_slot_id=target_slot_id,
                dispatch_device_name=dispatch_device_name,
                selected_op=selected_op,
                cooling_pending=cur_slot.cooling_pending,
                late_cool_eligible=cur_slot.late_cool_eligible,
                backend_stop_ok=ok,
                final_state=final_state,
                cool_covered_primary=cool_covered_all_stored_candidates,
                guard_lost=guard_lost,
                backend_detail=detail,
                result_ok=result_ok,
                result_transition=result_transition,
                result_detail=result_detail,
                result_warnings=result_warnings,
                out_data=out_data,
            )
            result_detail = _apply_unrelated_freeze_conflict(
                clean_paths,
                backend=clean_backend,
                selected_op=selected_op,
                target_slot_id=target_slot_id,
                dispatch_device_name=dispatch_device_name,
                cur_slot=cur_slot,
                backend_stop_ok=ok,
                guard_lost=guard_lost,
                result_detail=result_detail,
                result_warnings=result_warnings,
                out_data=out_data,
            )
            out_data["cooling_completed"] = backend_cool_completed
            cool_froze_x86sim = (
                clean_backend is BackendKind.LINUX_X86SIM
                and backend_cool_completed
                and final_state == "frozen"
                and selected_op in {"freeze", "turbo_freeze"}
            )
            backend_confirmed_uuids = _extract_backend_confirmed_uuids(extra_data)
            backend_confirmed_uuid = (
                next(iter(backend_confirmed_uuids)) if len(backend_confirmed_uuids) == 1 else None
            )
            cool_refs = next_cool_freeze_refs(
                cur_slot,
                clean_backend=clean_backend,
                cool_froze_x86sim=cool_froze_x86sim,
                dispatch_device_name=dispatch_device_name,
                dispatched_uuid=None,
                confirmed_uuid=backend_confirmed_uuid,
            )
            final_slot = plan_cool_commit(
                cur_slot,
                state=committed_state,
                completed=backend_cool_completed,
                refs=cool_refs,
                observed_at=utc_now_iso(),
                error=None if result_ok else result_detail,
            )
            committed_snap = _retire_completed_cool_siblings(
                _upsert_slot(current_snapshot, final_slot),
                final_slot,
                backend_stop_ok=ok,
                final_state=final_state,
                selected_op=selected_op,
                dispatched_uuid=dispatched_uuid,
                backend_data=extra_data,
                now=verify_now,
                now_iso=final_slot.updated_at,
            )
            _save_snapshot_locked(clean_paths, committed_snap)
            # Release ONLY guards still owned by guard_owner (never force-releasing another
            # owner's replacement lease!) before dropping warm_pool_lock.
            _release_cool_guards_and_barrier(
                clean_paths,
                acquired_guard_resources,
                acquired_guard_leases,
                guard_owner,
                cooling_barrier,
            )
            cooling_barrier = None
    except BaseException:
        _abandon_reservation_safe(clean_paths, my_op_id, reserved=reserved, heartbeat=heartbeat)
        heartbeat = None
        raise
    finally:
        if heartbeat is not None:
            heartbeat.stop()
        _release_cool_guards_and_barrier(
            clean_paths,
            acquired_guard_resources,
            acquired_guard_leases,
            guard_owner,
            cooling_barrier,
        )
        cooling_barrier = None
        if reserved:
            _unregister_local_op(my_op_id)

    return WarmPoolActionResult(
        ok=result_ok,
        action="cool",
        slot_id=final_slot.slot_id,
        device_name=final_slot.device_name,
        backend=clean_backend,
        state=final_slot.state,
        previous_state=previous_state,
        transition=result_transition,
        detail=result_detail,
        slot=final_slot,
        duration_ms=_duration_ms(started),
        warnings=tuple(result_warnings),
        data=out_data,
    )


def acquire_warm_slot(
    paths: SimboxPaths,
    *,
    device_name: str,
    backend: BackendKind,
    owner: str,
    ttl_seconds: int = DEFAULT_LEASE_TTL_SECONDS,
    preset: str | None = None,
    driver: SimboxDriver | Any | None = None,
    registry: DriverRegistry | None = None,
    auto_warm: bool = True,
    reentrant: bool = False,
    dry_run: bool = False,
) -> WarmPoolActionResult:
    """Acquire an exclusive warm pool lease on a device slot, optionally warming it first."""
    return _warm_or_acquire_slot(
        paths,
        action="acquire",
        device_name=device_name,
        backend=backend,
        preset=preset,
        driver=driver,
        registry=registry,
        lease_owner=owner,
        lease_ttl_seconds=ttl_seconds,
        reentrant=reentrant,
        auto_warm=auto_warm,
        dry_run=dry_run,
    )


def release_warm_slot(
    paths: SimboxPaths,
    *,
    device_name: str,
    backend: BackendKind,
    lease_id: str | None = None,
    owner: str | None = None,
    force: bool = False,
    cool_after: bool = False,
    driver: SimboxDriver | Any | None = None,
    registry: DriverRegistry | None = None,
    allow_stop: bool = False,
) -> WarmPoolActionResult:
    """Release an active warm pool lease and optionally cool the slot immediately."""
    started = time.monotonic()
    clean_paths = _validate_paths(paths)
    clean_backend = _validate_backend(backend)
    clean_name = validate_driver_device_name(device_name)
    clean_lease_id = validate_fabric_slug(lease_id, "lease_id") if lease_id is not None else None
    clean_owner = validate_fabric_slug(owner, "owner") if owner is not None else None
    clean_force = _validate_bool(force, "force")
    clean_cool_after = _validate_bool(cool_after, "cool_after")
    clean_allow_stop = _validate_bool(allow_stop, "allow_stop")

    # CodeRabbit 3280: Require lease_id, owner, or explicit force=True before mutating state!
    if clean_lease_id is None and clean_owner is None and not clean_force:
        raise FabricError(
            "Refusing to release warm pool lease without lease_id, owner, or force=True",
            hint="Pass lease_id=..., owner=..., or explicit force=True to release.",
        )

    slot_id = canonical_slot_id(clean_backend, clean_name)

    released_now = False
    target_device_name = clean_name
    target_slot_id = slot_id
    previous_state = "cold"
    prev_lease_id: str | None = None
    prev_owner: str | None = None
    released_slot: WarmPoolSlot | None = None
    cool_target_slot: WarmPoolSlot | None = None

    with warm_pool_lock(clean_paths):
        snapshot = _load_snapshot_locked(clean_paths)
        direct_uuid = (
            _extract_uuid(clean_name) if clean_backend is not BackendKind.ANDROID else None
        )
        matched_slots = _find_matching_slots(
            snapshot,
            clean_backend,
            (clean_name,),
            device_name=clean_name,
            target_uuid=direct_uuid,
        )
        # Expand one hop across canonical UUIDs recorded on matched slots so an unleased display
        # row ("phone" with aliases=("phone", UDID)) still discovers a leased UUID row!
        if matched_slots and clean_backend is not BackendKind.ANDROID:
            expanded_uuids = [u for s in matched_slots if (u := s.canonical_uuid()) is not None]
            if expanded_uuids:
                expanded_target_uuid = direct_uuid or (
                    expanded_uuids[0] if len(set(expanded_uuids)) == 1 else None
                )
                matched_slots = _find_matching_slots(
                    snapshot,
                    clean_backend,
                    (clean_name, *expanded_uuids),
                    device_name=clean_name,
                    target_uuid=expanded_target_uuid,
                )
        # A rename can remove the original selector from live inventory. Only
        # the same selector AND lease ID may identify a previous release here.
        if (
            clean_cool_after
            and clean_lease_id is not None
            and clean_backend in _UUID_SIMULATOR_BACKENDS
            and direct_uuid is None
        ):
            matched_slots.extend(
                slot
                for slot in snapshot.slots
                if slot.backend is clean_backend
                and slot.last_released_lease_id == clean_lease_id
                and (slot.cooling_pending or slot.late_cool_eligible)
                and slot.last_released_selector == clean_name
                and slot not in matched_slots
            )
        choice = _select_slot_for_release(
            matched_slots,
            lease_id=clean_lease_id,
            owner=clean_owner,
            force=clean_force,
            cool_after=clean_cool_after,
        )
        if choice.ambiguous:
            matching_ids = sorted(s.slot_id for s in choice.ambiguous)
            if clean_lease_id is not None:
                claimant_uuid_sets = [
                    {
                        u
                        for a in (s.device_name, *s.aliases, s.last_released_uuid or "")
                        if (u := _extract_uuid(a)) is not None
                    }
                    for s in choice.ambiguous
                ]
                uuid_distinguishes = (
                    direct_uuid is None
                    and all(len(u_set) == 1 for u_set in claimant_uuid_sets)
                    and len(set().union(*claimant_uuid_sets)) == len(choice.ambiguous)
                )
                ambig_detail = (
                    "Multiple slots claim this lease ID. Specify a unique device UUID."
                    if uuid_distinguishes
                    else sanitize_detail(
                        f"Multiple slots ({len(matching_ids)}) claim this lease ID for "
                        "overlapping identities; inspect and resolve the duplicate claims "
                        f"using matching_slot_ids ({', '.join(matching_ids)}).",
                        max_len=MAX_DETAIL_LENGTH,
                    )
                )
                return WarmPoolActionResult(
                    ok=False,
                    action="release",
                    slot_id=slot_id,
                    device_name=clean_name,
                    backend=clean_backend,
                    state="unknown",
                    previous_state=None,
                    transition="identity_unresolved",
                    detail=ambig_detail,
                    slot=None,
                    duration_ms=_duration_ms(started),
                    data={
                        "released": False,
                        "dispatched": False,
                        "ambiguous_lease_id": True,
                        "matching_slot_ids": matching_ids,
                    },
                )
            if clean_backend is BackendKind.MAC_NATIVE and not clean_allow_stop:
                return WarmPoolActionResult(
                    ok=True,
                    action="release",
                    slot_id=slot_id,
                    device_name=clean_name,
                    backend=clean_backend,
                    state="unknown",
                    previous_state=None,
                    transition="noop",
                    detail=(
                        f"No warm pool lease held for {clean_name!r}; no stop requested for "
                        f"{len(matching_ids)} matching mac-native simulator row(s) "
                        "(allow_stop=False)."
                    ),
                    slot=None,
                    duration_ms=_duration_ms(started),
                    data={
                        "released": False,
                        "kept_warm": False,
                        "dispatched": False,
                        "no_stop_policy": True,
                        "readiness_observed": False,
                        "ambiguous_pending": True,
                        "matching_slot_ids": matching_ids,
                    },
                )
            warn = sanitize_warning(
                f"Ambiguous pending cooling retry for {clean_name!r}: "
                f"{len(matching_ids)} pending rows match."
            )
            raw_ambig = (
                f"Refused ambiguous pending cooling retry for {clean_name!r}: "
                f"{len(matching_ids)} matching pending rows ({', '.join(matching_ids)}); "
                "specify an exact lease_id or device UUID."
            )
            return WarmPoolActionResult(
                ok=False,
                action="release",
                slot_id=slot_id,
                device_name=clean_name,
                backend=clean_backend,
                state="unknown",
                previous_state=None,
                transition="identity_unresolved",
                detail=sanitize_detail(raw_ambig, max_len=MAX_DETAIL_LENGTH),
                slot=None,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={
                    "released": False,
                    "cool_failed": True,
                    "dispatched": False,
                    "readiness_observed": False,
                    "ambiguous_pending": True,
                    "matching_slot_ids": matching_ids,
                },
            )
        existing = choice.target
        if existing is None or (
            existing.state != "leased"
            and existing.lease_owner is None
            and existing.lease_id is None
        ):
            cur_state = existing.state if existing is not None else "cold"
            target_device_name = existing.device_name if existing is not None else clean_name
            target_slot_id = existing.slot_id if existing is not None else slot_id
            previous_state = cur_state
            is_mac_keep_warm_noop = clean_backend is BackendKind.MAC_NATIVE and not clean_allow_stop
            owner_matches_release = _owner_matches_released_slot(
                existing, owner=clean_owner, force=clean_force
            )
            can_retry_pending_cool = (
                existing is not None
                and existing.cooling_pending
                and owner_matches_release
                and (clean_lease_id is None or existing.last_released_lease_id == clean_lease_id)
            )
            can_arm_late_cool = (
                existing is not None
                and not existing.cooling_pending
                and existing.late_cool_eligible
                and owner_matches_release
                and clean_lease_id is not None
                and existing.last_released_lease_id == clean_lease_id
            )
            # CodeRabbit 2186, R15 #11, R16 #9, R50 & R51: Retry already-pending cooling
            # (exact ID, owner-only, or legacy persisted ID-less rows) OR arm late cooling when
            # the exact latest released lease ID requests cooling on a release that has never
            # completed a cooldown. Never allow completed cooldowns, UUID-less/rebound simulator
            # rows, or unqualified callers without a matching lease_id to arm late cooling.
            if not (clean_cool_after and (can_retry_pending_cool or can_arm_late_cool)):
                return WarmPoolActionResult(
                    ok=True,
                    action="release",
                    slot_id=target_slot_id,
                    device_name=target_device_name,
                    backend=clean_backend,
                    state=cur_state,
                    previous_state=cur_state,
                    transition="noop",
                    detail=f"No warm pool lease held for {target_slot_id!r}.",
                    slot=existing,
                    duration_ms=_duration_ms(started),
                    data={"released": False},
                )
            if existing is not None and can_arm_late_cool and not is_mac_keep_warm_noop:
                if clean_backend in _UUID_SIMULATOR_BACKENDS:
                    bound_uuid = (
                        _extract_uuid(existing.last_released_uuid)
                        if existing.last_released_uuid is not None
                        else None
                    )
                    current_uuid = existing.canonical_uuid()
                    has_ambig = _slot_aliases_have_multiple_uuids(
                        clean_backend, existing.all_aliases()
                    )
                    if bound_uuid is None or current_uuid != bound_uuid or has_ambig:
                        warn = sanitize_warning(
                            f"Refusing late cool for {target_slot_id!r}: release "
                            f"{clean_lease_id!r} has no unique canonical UUID bound at release."
                        )
                        raw_refuse = (
                            f"Refused late cooling for {target_slot_id!r}: lease "
                            f"{clean_lease_id!r} was not bound to a unique canonical UUID at "
                            "release time."
                        )
                        return WarmPoolActionResult(
                            ok=False,
                            action="release",
                            slot_id=target_slot_id,
                            device_name=target_device_name,
                            backend=clean_backend,
                            state=existing.state,
                            previous_state=previous_state,
                            transition="identity_unresolved",
                            detail=sanitize_detail(raw_refuse, max_len=MAX_DETAIL_LENGTH),
                            slot=existing,
                            duration_ms=_duration_ms(started),
                            warnings=(warn,),
                            data={
                                "released": False,
                                "cool_failed": True,
                                "dispatched": False,
                                "identity_unresolved": True,
                                "previous_lease_id": clean_lease_id,
                                "previous_owner": existing.last_released_owner,
                            },
                        )
                armed_slot = replace(
                    existing,
                    cooling_pending=True,
                    late_cool_eligible=False,
                    revision=existing.revision + 1,
                    lease_generation=existing.lease_generation + 1,
                    last_released_selector=(
                        existing.last_released_selector
                        if existing.last_released_selector is not None
                        else (
                            clean_name
                            if clean_backend in _UUID_SIMULATOR_BACKENDS
                            and direct_uuid is None
                            and clean_name != existing.device_name
                            else None
                        )
                    ),
                    updated_at=utc_now_iso(),
                )
                _save_snapshot_locked(clean_paths, _upsert_slot(snapshot, armed_slot))
                cool_target_slot = armed_slot
            else:
                cool_target_slot = existing
        else:
            target_device_name = existing.device_name
            target_slot_id = existing.slot_id
            if not clean_force:
                if clean_lease_id is not None and existing.lease_id != clean_lease_id:
                    return WarmPoolActionResult(
                        ok=False,
                        action="release",
                        slot_id=target_slot_id,
                        device_name=target_device_name,
                        backend=clean_backend,
                        state=existing.state,
                        previous_state=existing.state,
                        transition="lease_mismatch",
                        detail=(
                            f"Lease ID mismatch for {target_slot_id!r}: held by "
                            f"{existing.lease_id!r}, not {clean_lease_id!r}."
                        ),
                        slot=existing,
                        duration_ms=_duration_ms(started),
                        data={"expected_lease_id": existing.lease_id},
                    )
                if clean_owner is not None and existing.lease_owner != clean_owner:
                    return WarmPoolActionResult(
                        ok=False,
                        action="release",
                        slot_id=target_slot_id,
                        device_name=target_device_name,
                        backend=clean_backend,
                        state=existing.state,
                        previous_state=existing.state,
                        transition="owner_mismatch",
                        detail=(
                            f"Lease owner mismatch for {target_slot_id!r}: held by "
                            f"{existing.lease_owner!r}, not {clean_owner!r}."
                        ),
                        slot=existing,
                        duration_ms=_duration_ms(started),
                        data={"expected_owner": existing.lease_owner},
                    )

            previous_state = existing.state
            prev_lease_id = existing.lease_id
            prev_owner = existing.lease_owner
            released_slot = plan_lease_release(
                existing,
                selector=clean_name,
                cool_after=clean_cool_after,
                allow_stop=clean_allow_stop,
                observed_at=utc_now_iso(),
            )
            _save_snapshot_locked(clean_paths, _upsert_slot(snapshot, released_slot))
            cool_target_slot = released_slot
            released_now = True

    if clean_cool_after:
        cool_dispatch_name = target_device_name
        # CodeRabbit R18 #5 & R19 #5: Require a unique canonical UUID from the released simulator
        # row ONLY when the cooling policy permits stopping (allow_stop=True on mac-native); allow
        # mac-native allow_stop=False to complete its keep_warm no-op without calling stop_device!
        requires_simulator_stop_uuid = (
            clean_backend in _UUID_SIMULATOR_BACKENDS
            and clean_backend is not BackendKind.PHYSICAL_IOS
            and not (clean_backend is BackendKind.MAC_NATIVE and not clean_allow_stop)
        )
        if requires_simulator_stop_uuid:
            stable_uuid = (
                cool_target_slot.canonical_uuid() if cool_target_slot is not None else None
            )
            released_uuid = (
                _extract_uuid(cool_target_slot.last_released_uuid)
                if cool_target_slot is not None and cool_target_slot.last_released_uuid is not None
                else None
            )
            has_ambiguous_uuids = (
                cool_target_slot is not None
                and _slot_aliases_have_multiple_uuids(clean_backend, cool_target_slot.all_aliases())
            )
            missing_or_mismatched_release_uuid = clean_backend is BackendKind.MAC_NATIVE and (
                released_uuid is None or released_uuid != stable_uuid
            )
            if stable_uuid is None or has_ambiguous_uuids or missing_or_mismatched_release_uuid:
                # CodeRabbit R18 #5: Require a unique canonical UUID from the released row before
                # dispatching a simulator release-driven stop, preventing a reused display name
                # from stopping a different simulator while preserving cooling_pending!
                warn = sanitize_warning(
                    f"Refusing to cool {target_slot_id!r} after release: released simulator row "
                    "has no unique canonical UUID."
                )
                raw_refuse = (
                    f"Released lease {prev_lease_id or 'none'} for {target_slot_id!r}, "
                    "but refused release-driven cooling because the simulator row has no "
                    "unique canonical UUID."
                    if released_now
                    else (
                        f"Lease already released for {target_slot_id!r}, but refused "
                        "release-driven cooling because the simulator row has no unique "
                        "canonical UUID."
                    )
                )
                return WarmPoolActionResult(
                    ok=False,
                    action="release",
                    slot_id=target_slot_id,
                    device_name=target_device_name,
                    backend=clean_backend,
                    state=(
                        cool_target_slot.state if cool_target_slot is not None else previous_state
                    ),
                    previous_state=previous_state,
                    transition="identity_unresolved",
                    detail=sanitize_detail(raw_refuse, max_len=MAX_DETAIL_LENGTH),
                    slot=cool_target_slot,
                    duration_ms=_duration_ms(started),
                    warnings=(warn,),
                    data={
                        "released": released_now,
                        "cool_failed": True,
                        "dispatched": False,
                        "identity_unresolved": True,
                        "previous_lease_id": prev_lease_id,
                        "previous_owner": prev_owner,
                    },
                )
            cool_dispatch_name = next(
                (
                    a
                    for a in (
                        cool_target_slot.all_aliases() if cool_target_slot is not None else ()
                    )
                    if is_uuid_identifier(a) and _extract_uuid(a) == stable_uuid
                ),
                stable_uuid,
            )
        cool_res = _cool_pool_device_impl(
            clean_paths,
            device_name=cool_dispatch_name,
            backend=clean_backend,
            driver=driver,
            registry=registry,
            allow_stop=clean_allow_stop,
            preferred_slot_id=target_slot_id,
            released_lease_id=cool_target_slot.last_released_lease_id if cool_target_slot else None,
            released_lease_generation=(
                cool_target_slot.lease_generation if cool_target_slot is not None else None
            ),
        )
        cool_completed = bool(cool_res.data.get("cooling_completed"))
        is_intentional_no_stop = (
            cool_res.ok
            and clean_backend is BackendKind.MAC_NATIVE
            and not clean_allow_stop
            and cool_res.transition == "noop"
        )
        manual_recovery_required = _resolve_release_manual_recovery(
            clean_paths,
            backend=clean_backend,
            cool_res=cool_res,
            cool_completed=cool_completed,
            cool_target_slot=cool_target_slot,
            cool_dispatch_name=cool_dispatch_name,
        )
        if cool_res.data.get("stale_release"):
            raw_detail = (
                f"Released lease {prev_lease_id or 'none'} for {target_slot_id!r}, "
                f"and skipped cooling: {cool_res.detail}"
                if released_now
                else f"Skipped cooling for {target_slot_id!r}: {cool_res.detail}"
            )
        elif is_intentional_no_stop:
            raw_detail = (
                f"Released lease {prev_lease_id or 'none'} for {target_slot_id!r}; "
                f"no stop requested: {cool_res.detail}"
                if released_now
                else (
                    f"Lease already released for {target_slot_id!r}; "
                    f"no stop requested: {cool_res.detail}"
                )
            )
        elif cool_res.ok:
            raw_detail = (
                f"Released lease {prev_lease_id or 'none'} and cooled: {cool_res.detail}"
                if released_now
                else f"Lease already released; cooled {target_slot_id!r}: {cool_res.detail}"
            )
        elif cool_res.data.get("identity_unconfirmed"):
            if manual_recovery_required:
                raw_detail = (
                    f"Released lease {prev_lease_id or 'none'} for {target_slot_id!r}, "
                    f"but cooling target identity was not confirmed ({cool_res.detail}); "
                    "manual recovery required (verify device identity before running "
                    f"'simbox turbo thaw {cool_dispatch_name}')."
                    if released_now
                    else (
                        f"Lease already released for {target_slot_id!r}, but cooling target "
                        f"identity was not confirmed ({cool_res.detail}); manual recovery "
                        "required (verify device identity before running "
                        f"'simbox turbo thaw {cool_dispatch_name}')."
                    )
                )
            else:
                raw_detail = (
                    f"Released lease {prev_lease_id or 'none'} for {target_slot_id!r}, "
                    f"but cooling target identity was not confirmed ({cool_res.detail}); "
                    "cooldown remains pending."
                    if released_now
                    else (
                        f"Lease already released for {target_slot_id!r}, but cooling target "
                        f"identity was not confirmed ({cool_res.detail}); cooldown remains pending."
                    )
                )
        elif cool_completed:
            raw_detail = (
                f"Released lease {prev_lease_id or 'none'} for {target_slot_id!r}; "
                f"cooling completed, but guard verification failed ({cool_res.detail})."
                if released_now
                else (
                    f"Lease already released for {target_slot_id!r}; "
                    f"cooling completed, but guard verification failed ({cool_res.detail})."
                )
            )
        elif manual_recovery_required:
            raw_detail = (
                f"Released lease {prev_lease_id or 'none'} for {target_slot_id!r}, "
                f"but cooling failed ({cool_res.detail}); manual recovery required "
                "(verify device identity before running "
                f"'simbox turbo thaw {cool_dispatch_name}')."
                if released_now
                else (
                    f"Lease already released for {target_slot_id!r}, but cooling failed "
                    f"({cool_res.detail}); manual recovery required (verify device identity "
                    f"before running 'simbox turbo thaw {cool_dispatch_name}')."
                )
            )
        elif cool_res.data.get("unrelated_freeze_record"):
            raw_detail = (
                f"Released lease {prev_lease_id or 'none'} for {target_slot_id!r}, "
                f"but cooling is blocked by an unrelated freeze record ({cool_res.detail}); "
                "an operator must resolve the conflicting record before cooling can proceed."
                if released_now
                else (
                    f"Lease already released for {target_slot_id!r}, but cooling is blocked "
                    f"by an unrelated freeze record ({cool_res.detail}); an operator must "
                    "resolve the conflicting record before cooling can proceed."
                )
            )
        elif released_now:
            raw_detail = (
                f"Released lease {prev_lease_id or 'none'} for {target_slot_id!r}, "
                f"but cooling failed ({cool_res.detail}); retry cool_pool_device() "
                "to complete cooling."
            )
        else:
            raw_detail = (
                f"Lease already released for {target_slot_id!r}, but cooling failed "
                f"({cool_res.detail}); retry cool_pool_device() to complete cooling."
            )
        bounded_detail = sanitize_detail(raw_detail, max_len=MAX_DETAIL_LENGTH)
        rel_data: dict[str, Any] = {
            "released": released_now,
            "cool_failed": not cool_res.ok and not cool_completed,
            "cool_completed": cool_completed,
            "previous_lease_id": prev_lease_id,
            "previous_owner": prev_owner,
            "cool_result": cool_res.to_dict(),
        }
        if manual_recovery_required:
            rel_data["manual_recovery_required"] = True
        if cool_res.data.get("unrelated_freeze_record"):
            rel_data["unrelated_freeze_record"] = True
            if cool_res.data.get("blocking_freeze_uuid") is not None:
                rel_data["blocking_freeze_uuid"] = cool_res.data["blocking_freeze_uuid"]
        return WarmPoolActionResult(
            ok=cool_res.ok,
            action="release",
            slot_id=target_slot_id,
            device_name=target_device_name,
            backend=clean_backend,
            state=cool_res.state,
            previous_state=previous_state,
            transition=cool_res.transition,
            detail=bounded_detail,
            slot=cool_res.slot,
            duration_ms=_duration_ms(started),
            warnings=cool_res.warnings,
            data=rel_data,
        )

    if released_slot is None:
        raise FabricError(f"Internal error: missing released slot state for {target_slot_id!r}")
    return WarmPoolActionResult(
        ok=True,
        action="release",
        slot_id=target_slot_id,
        device_name=target_device_name,
        backend=clean_backend,
        state=released_slot.state,
        previous_state=previous_state,
        transition="released",
        detail=f"Released warm pool lease {prev_lease_id or 'none'} for {target_slot_id!r}.",
        slot=released_slot,
        duration_ms=_duration_ms(started),
        data={
            "released": True,
            "previous_lease_id": prev_lease_id,
            "previous_owner": prev_owner,
        },
    )


def get_warm_pool_status(
    paths: SimboxPaths,
    *,
    backend: BackendKind | None = None,
) -> WarmPoolSnapshot:
    """Return the persisted :class:`WarmPoolSnapshot` (optionally filtered by backend)."""
    clean_paths = _validate_paths(paths)
    clean_backend = _validate_backend(backend) if backend is not None else None
    with warm_pool_lock(clean_paths):
        snapshot = _load_snapshot_locked(clean_paths)
    if clean_backend is None:
        return snapshot
    filtered = tuple(slot for slot in snapshot.slots if slot.backend is clean_backend)
    return WarmPoolSnapshot(
        schema_version=snapshot.schema_version,
        updated_at=snapshot.updated_at,
        slots=filtered,
        warnings=snapshot.warnings,
    )


def _probe_reconcile_slot(
    clean_paths: SimboxPaths,
    slot: WarmPoolSlot,
    entries: InventoryIndex,
    *,
    freeze_index: _X86SimFreezeIndex | None,
    freeze_lock_ok: bool,
) -> _LiveDeviceProbe:
    """Probe a single slot during reconciliation Phase 3 under ``.freeze.lock``."""
    is_x86sim = slot.backend is BackendKind.LINUX_X86SIM
    probe = _probe_live_device(
        clean_paths,
        slot.backend,
        slot.device_name,
        None,
        entries=entries,
        match_aliases=slot.all_aliases(),
        evaluate_all_stored_uuids=True,
        freeze_index=freeze_index if is_x86sim else None,
        prior_freeze_record_name=slot.freeze_record_name if is_x86sim else None,
        prior_freeze_record_basename=slot.freeze_record_basename if is_x86sim else None,
        prior_tracked_freeze_basenames=(slot.tracked_freeze_record_basenames if is_x86sim else ()),
        prior_tracked_freeze_owners=(
            dict(slot.tracked_freeze_record_owners) if is_x86sim else None
        ),
        prior_tracked_freeze_overflow=(
            slot.tracked_freeze_records_overflow if is_x86sim else False
        ),
    )
    if is_x86sim and not freeze_lock_ok:
        return replace(
            probe,
            live_state="unknown",
            all_candidates_cooled=False,
            unverified_freeze_record=True,
            tracked_freeze_records_overflow=slot.tracked_freeze_records_overflow,
        )
    return probe


def _probe_backends_for_reconcile(
    clean_paths: SimboxPaths,
    backends_to_probe: Sequence[BackendKind],
    *,
    driver_map: Mapping[BackendKind, Any],
    registry: DriverRegistry | None,
    accumulated_warnings: list[str],
) -> tuple[dict[BackendKind, InventoryIndex], tuple[str, _FreezeDirSig | None]]:
    """Probe live driver inventories outside lock, capturing pre-probe x86sim freeze signature."""
    live_entries_by_backend: dict[BackendKind, InventoryIndex] = {}
    x86sim_pre_probe_sig: tuple[str, _FreezeDirSig | None] = ("no_stat", None)
    for bk in backends_to_probe:
        if bk is BackendKind.PHYSICAL_IOS:
            continue
        resolved_drv, _ = _resolve_driver(
            clean_paths,
            bk,
            driver=driver_map.get(bk),
            registry=registry,
        )
        if resolved_drv is None:
            accumulated_warnings.append(
                sanitize_warning(f"Cannot reconcile {bk.value}: no driver available.")
            )
            continue
        if bk is BackendKind.LINUX_X86SIM:
            x86sim_pre_probe_sig = warm_pool_index.capture_x86sim_freeze_dir_signature(clean_paths)
        try:
            entries = _inspect_live_device_entries(resolved_drv, bk)
        except (SimboxError, OSError) as exc:
            accumulated_warnings.append(
                sanitize_warning(
                    f"Failed to probe live devices for {bk.value} during reconciliation: {exc}"
                )
            )
            continue
        if entries is None:
            accumulated_warnings.append(
                sanitize_warning(
                    f"Driver for {bk.value} does not expose a usable list_devices() method."
                )
            )
            continue
        live_entries_by_backend[bk] = InventoryIndex(entries, bk)
    return live_entries_by_backend, x86sim_pre_probe_sig


def reconcile_warm_pool(
    paths: SimboxPaths,
    *,
    registry: DriverRegistry | None = None,
    drivers: Mapping[BackendKind, Any] | None = None,
    backends: Sequence[BackendKind] | None = None,
) -> WarmPoolSnapshot:
    """Reconcile persisted warm pool slots (including abandoned pending ops) with live drivers."""
    clean_paths = _validate_paths(paths)
    if registry is not None and not isinstance(registry, DriverRegistry):
        raise FabricError(f"registry must be a DriverRegistry, got {type(registry).__name__}")
    driver_map: dict[BackendKind, Any] = {}
    if drivers is not None:
        if not isinstance(drivers, Mapping):
            raise FabricError(f"drivers must be a Mapping, got {type(drivers).__name__}")
        for k, v in drivers.items():
            driver_map[_validate_backend(k)] = v
    target_backends: set[BackendKind] | None = None
    if backends is not None:
        if isinstance(backends, (str, bytes)) or not isinstance(backends, Sequence):
            raise FabricError("backends must be a sequence of BackendKind")
        target_backends = {_validate_backend(b) for b in backends}

    # CodeRabbit R25 #2: Separate semantic fingerprints (revision, updated_at, pending_op_id) from
    # inventory_generation so a generation-only bump by an overlapping reconciliation re-probes
    # ONLY the conflicted slot(s) with a fresh baseline (bounded to 2 retries = 3 total passes),
    # while semantic mutations still skip cleanly and already-committed slots are never re-probed!
    max_gen_retries = 2
    accumulated_warnings: list[str] = []
    retry_slot_keys: set[tuple[BackendKind, str]] | None = None
    attempt = 0

    while True:
        # Phase 1: Snapshot slots and capture per-slot (semantic_fp, inventory_generation) BEFORE
        # probing drivers.
        # CodeRabbit R3 #6: Skip any slot whose pending_op owner is STILL ALIVE before the Phase 2
        # inventory read! Otherwise, if that owner stops the device and exits after Phase 2 read
        # (leaving fingerprint unchanged), Phase 3 could commit stale pre-exit "running" as "warm".
        baseline_fingerprints: dict[
            tuple[BackendKind, str],
            tuple[tuple[int, str, str | None], int, tuple[Any, ...]],
        ] = {}
        with warm_pool_lock(clean_paths):
            initial_snapshot = _load_snapshot_locked(clean_paths)
            for slot in initial_snapshot.slots:
                slot_key = (slot.backend, slot.device_name)
                if retry_slot_keys is not None and slot_key not in retry_slot_keys:
                    continue
                if target_backends is not None and slot.backend not in target_backends:
                    continue
                if slot.pending_op is not None and _is_pending_op_owner_alive(slot):
                    continue
                baseline_fingerprints[slot_key] = (
                    (slot.revision, slot.updated_at, slot.pending_op_id),
                    slot.inventory_generation,
                    _slot_lifecycle_fingerprint(slot),
                )

        if attempt > 0 and not baseline_fingerprints:
            if accumulated_warnings:
                merged_warns = tuple(
                    dict.fromkeys((*initial_snapshot.warnings, *accumulated_warnings))
                )
                if merged_warns != initial_snapshot.warnings:
                    return replace(initial_snapshot, warnings=merged_warns)
            return initial_snapshot

        backends_to_probe = sorted(
            {bk for bk, _dev in baseline_fingerprints},
            key=lambda b: b.value,
        )

        # Phase 2: Probe live driver inventory outside lock.
        live_entries_by_backend, x86sim_pre_probe_sig = _probe_backends_for_reconcile(
            clean_paths,
            backends_to_probe,
            driver_map=driver_map,
            registry=registry,
            accumulated_warnings=accumulated_warnings,
        )

        # Phase 3: Re-acquire lock and commit ONLY unchanged slots with no live pending_op owner.
        gen_conflicted_keys: set[tuple[BackendKind, str]] = set()
        with warm_pool_lock(clean_paths), contextlib.ExitStack() as freeze_stack:
            effective_x86sim_freeze_index: _X86SimFreezeIndex | None = None
            x86sim_freeze_lock_ok = True
            x86sim_freeze_changed = False
            if BackendKind.LINUX_X86SIM in live_entries_by_backend:
                x86sim_freeze_lock_ok = freeze_stack.enter_context(_x86sim_freeze_lock(clean_paths))
                effective_x86sim_freeze_index, x86sim_freeze_changed = (
                    _revalidate_x86sim_freeze_for_reconcile(
                        clean_paths,
                        None,
                        pre_probe_sig=x86sim_pre_probe_sig,
                        lock_ok=x86sim_freeze_lock_ok,
                    )
                )
            now = datetime.now(UTC)
            current = _load_snapshot_locked(clean_paths)
            reconciled_slots: list[WarmPoolSlot] = []
            changed = False
            inventory_generation_bumped = False
            for slot in current.slots:
                slot_key = (slot.backend, slot.device_name)
                expected = baseline_fingerprints.get(slot_key)
                if expected is None or slot.backend not in live_entries_by_backend:
                    reconciled_slots.append(slot)
                    continue

                fp_action = _should_retry_or_skip_reconcile_slot(
                    slot,
                    owner_alive=slot.pending_op is not None and _is_pending_op_owner_alive(slot),
                    expected=expected,
                    x86sim_freeze_changed=x86sim_freeze_changed,
                )
                if fp_action != "apply":
                    if fp_action == "retry":
                        gen_conflicted_keys.add(slot_key)
                    reconciled_slots.append(slot)
                    continue

                entries = live_entries_by_backend[slot.backend]
                probe = _probe_reconcile_slot(
                    clean_paths,
                    slot,
                    entries,
                    freeze_index=effective_x86sim_freeze_index,
                    freeze_lock_ok=x86sim_freeze_lock_ok,
                )
                updated_slot, warnings = reconcile_slot(slot, probe, now=now)
                accumulated_warnings.extend(warnings)
                changed |= updated_slot.revision != slot.revision
                inventory_generation_bumped |= (
                    updated_slot.inventory_generation != slot.inventory_generation
                )
                reconciled_slots.append(updated_slot)

            if gen_conflicted_keys and attempt >= max_gen_retries:
                for bk, dev in sorted(
                    gen_conflicted_keys,
                    key=lambda item: (item[0].value, item[1]),
                ):
                    accumulated_warnings.append(
                        sanitize_warning(
                            "Could not obtain an uncontested fresh inventory observation for "
                            f"{canonical_slot_id(bk, dev)!r} after {max_gen_retries + 1} "
                            "reconciliation attempts due to concurrent inventory generation "
                            "updates."
                        )
                    )

            reconciled_slots.sort(key=lambda s: (s.backend.value, s.device_name))
            final_warnings = tuple(dict.fromkeys(accumulated_warnings))
            result_snapshot = WarmPoolSnapshot(
                schema_version=WARM_POOL_SCHEMA_VERSION,
                updated_at=(
                    utc_now_iso()
                    if (changed or final_warnings != current.warnings)
                    else current.updated_at
                ),
                slots=tuple(reconciled_slots),
                warnings=final_warnings,
            )
            is_final_pass = not gen_conflicted_keys or attempt >= max_gen_retries
            if (
                changed
                or inventory_generation_bumped
                or final_warnings != current.warnings
                or (
                    is_final_pass
                    and os.path.lexists(_fabric_dir(clean_paths) / WARM_POOL_STATE_FILENAME)
                )
            ):
                _save_snapshot_locked(clean_paths, result_snapshot)

        if is_final_pass:
            return result_snapshot
        retry_slot_keys = gen_conflicted_keys
        attempt += 1


__all__ = [
    "DEFAULT_LEASE_TTL_SECONDS",
    "MAX_LEASE_TTL_SECONDS",
    "MAX_WARM_POOL_STATE_BYTES",
    "MIN_LEASE_TTL_SECONDS",
    "VALID_PENDING_OPS",
    "VALID_POOL_ACTIONS",
    "VALID_RESULT_STATES",
    "VALID_SLOT_STATES",
    "WARM_POOL_LOCK_FILENAME",
    "WARM_POOL_SCHEMA_VERSION",
    "WARM_POOL_STATE_FILENAME",
    "WarmPoolActionResult",
    "WarmPoolSlot",
    "WarmPoolSnapshot",
    "acquire_warm_slot",
    "canonical_slot_id",
    "cool_pool_device",
    "get_warm_pool_status",
    "reconcile_warm_pool",
    "release_warm_slot",
    "validate_slot_id",
    "warm_pool_device",
    "warm_pool_lock",
    "warm_pool_lock_path",
    "warm_pool_state_path",
]

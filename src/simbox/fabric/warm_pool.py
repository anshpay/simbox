"""Cross-process warm pool scheduler with atomic persistence, crash recovery, and lease guards."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import inspect
import json
import math
import os
import re
import secrets
import socket
import stat
import threading
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from simbox.core.fs import atomic_write_json, fsync_dir, read_bounded_regular_bytes
from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
    strict_json_loads,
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
    sanitize_single_line,
    sanitize_warning,
    utc_now_iso,
    validate_driver_device_name,
    validate_driver_preset,
)
from simbox.native import inspect_x86sim_device_udid_from_path, validate_x86sim_device_path
from simbox.paths import SimboxPaths
from simbox.turbo.client import NativeTurboClient
from simbox.turbo.freeze import (
    THAW_INTENT_FALLBACK_DIRNAME,
    THAW_INTENT_SUFFIX,
    FreezeIdentityMismatchError,
    FrozenDeviceRecord,
    check_json_nesting_depth,
    dir_advisory_lock,
    freeze_record_fingerprint,
    has_unreadable_thaw_intent_dir,
    hash_freeze_record_bytes,
    intent_basename_from_filename,
    is_thawed_tombstone,
    is_trusted_repaired_empty_record,
    parse_thaw_intent,
    thaw_intent_guarded_entries,
    thaw_intent_paths,
)
from simbox.vm import VmManager

WARM_POOL_SCHEMA_VERSION = 1
WARM_POOL_STATE_FILENAME = "warm_pool.json"
WARM_POOL_LOCK_FILENAME = "warm_pool.lock"
MAX_WARM_POOL_STATE_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_LEASE_TTL_SECONDS = 300
MIN_LEASE_TTL_SECONDS = 5
MAX_LEASE_TTL_SECONDS = 86_400

VALID_SLOT_STATES: frozenset[str] = frozenset(
    {"cold", "warming", "warm", "frozen", "standby", "cooling", "leased"}
)
VALID_RESULT_STATES: frozenset[str] = VALID_SLOT_STATES | frozenset({"unknown"})
VALID_PENDING_OPS: frozenset[str] = frozenset({"warming", "cooling"})
VALID_POOL_ACTIONS: frozenset[str] = frozenset(
    {"warm", "cool", "acquire", "release", "reconcile", "status"}
)

_MAX_SLOT_ID_LENGTH = 256
_MAX_ALIAS_LENGTH = 256
_MAX_ALIASES_PER_SLOT = 32
_MAX_PENDING_OP_PID = (1 << 31) - 1  # signed 32-bit C pid_t max for os.kill()
_COOL_GUARD_OWNER_PREFIX = "simbox-cool-"
_COOL_GUARD_TTL_SECONDS = DEFAULT_LEASE_TTL_SECONDS
_COOL_GUARD_RENEW_INTERVAL_SECONDS = 60.0
_MAX_COOL_PROBE_RETRIES = 3
_BACKEND_VALUES: frozenset[str] = frozenset(b.value for b in BackendKind)
_SAFE_TRANSITION_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z", re.ASCII)
_NAME_ENTRY_KEYS: tuple[str, ...] = ("name", "device", "device_name", "device_id")
_ALIAS_CAPABLE_BACKENDS: frozenset[BackendKind] = frozenset(
    {BackendKind.MAC_NATIVE, BackendKind.LINUX_X86SIM, BackendKind.PHYSICAL_IOS}
)
_UUID_SIMULATOR_BACKENDS: frozenset[BackendKind] = frozenset(
    {BackendKind.MAC_NATIVE, BackendKind.PHYSICAL_IOS}
)
_COOLED_STATES: frozenset[str] = frozenset({"cold", "frozen", "standby"})
_INTERRUPTED_COOLING_ERROR_PREFIX = "Reconciled interrupted cooling operation:"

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


# ---------------------------------------------------------------------------
# Path & Validation Helpers
# ---------------------------------------------------------------------------


def _fabric_dir(paths: SimboxPaths) -> Path:
    return paths.home / "fabric"


def warm_pool_state_path(paths: SimboxPaths) -> Path:
    """Return the canonical warm pool state path ``SIMBOX_HOME/fabric/warm_pool.json``."""
    clean_paths = _validate_paths(paths)
    return _fabric_dir(clean_paths) / WARM_POOL_STATE_FILENAME


def warm_pool_lock_path(paths: SimboxPaths) -> Path:
    """Return the canonical warm pool lock path ``SIMBOX_HOME/fabric/warm_pool.lock``."""
    clean_paths = _validate_paths(paths)
    return _fabric_dir(clean_paths) / WARM_POOL_LOCK_FILENAME


def _validate_paths(paths: object) -> SimboxPaths:
    if not isinstance(paths, SimboxPaths):
        raise FabricError(f"paths must be a SimboxPaths, got {type(paths).__name__}")
    return paths


def _validate_backend(backend: object, *, field_name: str = "backend") -> BackendKind:
    if isinstance(backend, BackendKind):
        return backend
    raise FabricError(f"{field_name} must be a BackendKind, got {type(backend).__name__}")


def _parse_backend(raw: object, *, field_name: str = "backend") -> BackendKind:
    if isinstance(raw, BackendKind):
        return raw
    if not isinstance(raw, str) or not raw:
        raise FabricError(f"{field_name} must be a BackendKind string, got {type(raw).__name__}")
    try:
        return BackendKind(raw)
    except ValueError as exc:
        valid = ", ".join(sorted(_BACKEND_VALUES))
        raise FabricError(f"Invalid {field_name} {raw!r}; expected one of: {valid}") from exc


def _validate_bool(value: object, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise FabricError(f"{field_name} must be a bool, got {type(value).__name__}")
    return value


def _validate_non_negative_int(value: object, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise FabricError(f"{field_name} must be a non-negative integer")
    return value


def _validate_optional_pid(value: object, field_name: str = "pending_op_pid") -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise FabricError(f"{field_name} must be a valid OS process ID or None")
    if value < 1 or value > _MAX_PENDING_OP_PID:
        raise FabricError(
            f"{field_name} must be between 1 and {_MAX_PENDING_OP_PID} (valid OS pid_t range)"
        )
    return value


def _validate_optional_host(value: object, field_name: str = "pending_op_host") -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value or value != value.strip():
        raise FabricError(f"{field_name} must be a non-empty string or None")
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
    if len(value) > 255:
        raise FabricError(f"{field_name} exceeds maximum length of 255 characters")
    return value


def _validate_alias(value: object, field_name: str = "alias") -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise FabricError(f"{field_name} must be a non-empty string without outer whitespace")
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
    if len(value) > _MAX_ALIAS_LENGTH:
        raise FabricError(f"{field_name} exceeds maximum length of {_MAX_ALIAS_LENGTH}")
    return value


def _is_uuid(value: str) -> bool:
    return is_uuid_identifier(value)


def _extract_uuid(value: str) -> str | None:
    return value.lower() if is_uuid_identifier(value) else None


def _is_android_transient_serial(value: str) -> bool:
    return is_android_transient_serial(value)


def _normalize_alias_key(alias: str, *, backend: BackendKind | None = None) -> str:
    if _is_uuid(alias):
        return alias.lower()
    if backend is BackendKind.ANDROID and _is_android_transient_serial(alias):
        return alias.lower()
    return alias


def _merge_aliases(
    *groups: Iterable[str],
    backend: BackendKind | None = None,
    preserve_primary: str | None = None,
    exclude_keys: frozenset[str] = frozenset(),
    max_items: int | None = _MAX_ALIASES_PER_SLOT,
    preferred_uuid: str | None = None,
    strict_priority_limit: bool = True,
    prune_other_uuids: bool = False,
) -> tuple[str, ...]:
    merged: list[str] = []
    seen: set[str] = set()
    primary_key = (
        _normalize_alias_key(preserve_primary, backend=backend) if preserve_primary else None
    )
    for group in groups:
        for item in group:
            if not isinstance(item, str):
                continue
            cleaned = item.strip()
            if (
                not cleaned
                or "\x00" in cleaned
                or has_control_chars(cleaned)
                or has_surrogates(cleaned)
                or len(cleaned) > _MAX_ALIAS_LENGTH
            ):
                continue
            key = _normalize_alias_key(cleaned, backend=backend)
            if (
                backend is BackendKind.ANDROID
                and _is_android_transient_serial(cleaned)
                and key != primary_key
            ):
                continue
            if exclude_keys and key in exclude_keys and key != primary_key:
                continue
            if key not in seen:
                seen.add(key)
                merged.append(cleaned)
    norm_pref = _extract_uuid(preferred_uuid) if preferred_uuid else None
    if (
        prune_other_uuids
        and norm_pref is not None
        and backend is not BackendKind.ANDROID
        and any(_extract_uuid(val) == norm_pref for val in merged)
    ):
        merged = [
            val
            for val in merged
            if (
                primary_key is not None
                and _normalize_alias_key(val, backend=backend) == primary_key
            )
            or not _is_uuid(val)
            or _extract_uuid(val) == norm_pref
        ]
    if max_items is None or len(merged) <= max_items:
        return tuple(merged)

    # CodeRabbit R5 #2 & R6 #2: Reserve space for preserve_primary and canonical UUID(s) BEFORE
    # trimming secondary aliases to the 32-entry storage limit. If the required priority set
    # itself exceeds max_items, narrow to the verified preferred_uuid when known, or refuse the
    # mutation with FabricError instead of silently discarding a UUID alias!
    priority_indices: set[int] = set()
    for idx, val in enumerate(merged):
        key = _normalize_alias_key(val, backend=backend)
        if (primary_key is not None and key == primary_key) or (
            backend is not BackendKind.ANDROID and _is_uuid(val)
        ):
            priority_indices.add(idx)

    discarded_indices: set[int] = set()
    if len(priority_indices) > max_items:
        norm_pref = _extract_uuid(preferred_uuid) if preferred_uuid else None
        has_pref_in_merged = (
            norm_pref is not None
            and backend is not BackendKind.ANDROID
            and any(_extract_uuid(val) == norm_pref for val in merged)
        )
        if has_pref_in_merged:
            narrowed: set[int] = set()
            for idx, val in enumerate(merged):
                key = _normalize_alias_key(val, backend=backend)
                if (primary_key is not None and key == primary_key) or (
                    _extract_uuid(val) == norm_pref
                ):
                    narrowed.add(idx)
                elif _is_uuid(val):
                    # CodeRabbit R7 #1: Exclude discarded UUIDs from secondary fill so the saved
                    # slot retains a single canonical UUID while unbounded guards keep all UUIDs.
                    discarded_indices.add(idx)
            priority_indices = narrowed
        elif strict_priority_limit:
            raise FabricError(
                f"Cannot persist warm pool aliases for {preserve_primary or 'slot'!r}: "
                f"{len(priority_indices)} required identifiers exceed maximum of {max_items} "
                "stored aliases without a resolved canonical UUID.",
                hint="Resolve live device inventory or prune stale UUID aliases before retrying.",
            )

    selected: list[str] = []
    remaining_secondary = max(0, max_items - len(priority_indices))
    for idx, val in enumerate(merged):
        if idx in discarded_indices:
            continue
        if idx in priority_indices:
            selected.append(val)
        elif remaining_secondary > 0:
            selected.append(val)
            remaining_secondary -= 1
        if len(selected) >= max_items:
            break
    return tuple(selected)


def _validate_iso_timestamp(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise FabricError(f"{field_name} must be a non-empty ISO-8601 timestamp string")
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
    if len(value) > 128:
        raise FabricError(f"{field_name} exceeds maximum timestamp length")
    parsed = _parse_iso_utc(value)
    if parsed is None:
        raise FabricError(f"Invalid timezone-aware ISO-8601 timestamp for {field_name}: {value!r}")
    return value


def _parse_iso_utc(raw: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    try:
        return dt.astimezone(UTC)
    except (OverflowError, ValueError):
        return None


def _format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _validate_optional_detail(value: object, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise FabricError(f"{field_name} must be a string or None, got {type(value).__name__}")
    if "\x00" in value or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain NUL or surrogate characters")
    for ch in value:
        code = ord(ch)
        if code in (0x09, 0x0A, 0x0D):
            continue
        if code < 0x20 or code == 0x7F:
            raise FabricError(f"{field_name} contains disallowed control characters")
    if len(value) > MAX_DETAIL_LENGTH:
        raise FabricError(f"{field_name} exceeds maximum length of {MAX_DETAIL_LENGTH} characters")
    return value


def _validate_non_negative_ms(value: object, field_name: str = "duration_ms") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FabricError(f"{field_name} must be a non-negative finite number")
    try:
        num = float(value)
    except OverflowError as exc:
        raise FabricError(f"{field_name} is out of float range") from exc
    if not math.isfinite(num) or num < 0.0:
        raise FabricError(f"{field_name} must be a non-negative finite number")
    return num


def canonical_slot_id(backend: BackendKind, device_name: str) -> str:
    """Return the canonical warm pool slot identifier ``<backend>:<device_name>``."""
    clean_backend = _validate_backend(backend)
    clean_name = validate_driver_device_name(device_name)
    return f"{clean_backend.value}:{clean_name}"


def validate_slot_id(
    value: object,
    *,
    backend: BackendKind | None = None,
    field_name: str = "slot_id",
) -> str:
    """Validate a canonical ``<backend>:<device_name>`` slot ID or fabric slug."""
    if not isinstance(value, str) or not value:
        raise FabricError(f"{field_name} must be a non-empty string")
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
    if value != value.strip() or value.startswith("-"):
        raise FabricError(f"Invalid {field_name} {value!r}")
    if ".." in value or "/" in value or "\\" in value:
        raise FabricError(f"{field_name} must not contain path traversal or path separators")
    if len(value) > _MAX_SLOT_ID_LENGTH:
        raise FabricError(f"{field_name} exceeds maximum length of {_MAX_SLOT_ID_LENGTH}")
    if ":" in value:
        parts = value.split(":")
        if len(parts) != 2:
            raise FabricError(f"Invalid {field_name} {value!r}: expected '<backend>:<device_name>'")
        prefix, suffix = parts
        if prefix not in _BACKEND_VALUES:
            raise FabricError(f"Invalid {field_name} {value!r}: unknown backend prefix {prefix!r}")
        if backend is not None and prefix != backend.value:
            raise FabricError(
                f"{field_name} prefix {prefix!r} does not match backend {backend.value!r}"
            )
        validate_driver_device_name(suffix)
        return value
    return validate_fabric_slug(value, field_name)


def _duration_ms(started: float) -> float:
    return round(max(0.0, (time.monotonic() - started) * 1000.0), 2)


# ---------------------------------------------------------------------------
# Immutable Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WarmPoolSlot:
    """Persistent state, transition reservation, and lease metadata for one warm pool slot."""

    slot_id: str
    device_name: str
    backend: BackendKind
    preset: str | None = None
    state: str = "cold"
    lease_owner: str | None = None
    lease_id: str | None = None
    lease_expires_at: str | None = None
    pending_op: str | None = None
    updated_at: str = field(default_factory=utc_now_iso)
    last_error: str | None = None
    pending_op_id: str | None = None
    pending_op_pid: int | None = None
    pending_op_host: str | None = None
    revision: int = 0
    lease_generation: int = 0
    inventory_generation: int = 0
    aliases: tuple[str, ...] = ()
    identity_unresolved: bool = False
    cooling_pending: bool = False
    late_cool_eligible: bool = False
    last_released_lease_id: str | None = None
    last_released_owner: str | None = None
    last_released_uuid: str | None = None
    # A historical release selector is not a live device alias.
    last_released_selector: str | None = None
    freeze_record_name: str | None = None
    # Validated single-component freeze record filename (strictly for lookup, never dispatch).
    freeze_record_basename: str | None = None
    # Validated single-component freeze record basenames tracked for this slot (verified copies
    # and unresolved/damaged files) until affirmatively removed or reassigned to another UUID.
    tracked_freeze_record_basenames: tuple[str, ...] = ()
    # Optional per-basename canonical lowercase UUID owners as sorted (basename, uuid) pairs so
    # secondary cooldown references stay separate from primary readiness and drop on retirement.
    tracked_freeze_record_owners: tuple[tuple[str, str], ...] = ()
    # Persisted uncertainty when unresolved freeze references exceeded the tracking cap; blocks
    # cached grants and warm promotion until a complete freeze-dir scan confirms zero damaged files.
    tracked_freeze_records_overflow: bool = False

    def __post_init__(self) -> None:
        _validate_backend(self.backend)
        validate_driver_device_name(self.device_name)
        validate_slot_id(self.slot_id, backend=self.backend)
        if self.preset is not None:
            validate_driver_preset(
                self.preset,
                allow_oci_ref=(self.backend is BackendKind.MAC_TART_VM),
            )
        if not isinstance(self.state, str) or self.state not in VALID_SLOT_STATES:
            valid = ", ".join(sorted(VALID_SLOT_STATES))
            raise FabricError(f"Invalid warm pool slot state {self.state!r}; expected: {valid}")
        if self.lease_owner is not None:
            validate_fabric_slug(self.lease_owner, "lease_owner")
        if self.lease_id is not None:
            validate_fabric_slug(self.lease_id, "lease_id")
        if self.lease_expires_at is not None:
            _validate_iso_timestamp(self.lease_expires_at, "lease_expires_at")
        if self.pending_op is not None and (
            not isinstance(self.pending_op, str) or self.pending_op not in VALID_PENDING_OPS
        ):
            valid_ops = ", ".join(sorted(VALID_PENDING_OPS))
            raise FabricError(
                f"Invalid warm pool pending_op {self.pending_op!r}; expected one of: {valid_ops}"
            )
        if self.pending_op_id is not None:
            validate_fabric_slug(self.pending_op_id, "pending_op_id")
        _validate_optional_pid(self.pending_op_pid, "pending_op_pid")
        _validate_optional_host(self.pending_op_host, "pending_op_host")
        if self.pending_op is None and (
            self.pending_op_id is not None
            or self.pending_op_pid is not None
            or self.pending_op_host is not None
        ):
            raise FabricError("pending_op metadata cannot be set when pending_op is None")
        _validate_non_negative_int(self.revision, "revision")
        _validate_non_negative_int(self.lease_generation, "lease_generation")
        _validate_non_negative_int(self.inventory_generation, "inventory_generation")
        if not isinstance(self.aliases, tuple):
            raise FabricError(f"aliases must be a tuple of str, got {type(self.aliases).__name__}")
        if len(self.aliases) > _MAX_ALIASES_PER_SLOT:
            raise FabricError(f"aliases exceeds maximum of {_MAX_ALIASES_PER_SLOT} entries")
        for idx, alias in enumerate(self.aliases):
            _validate_alias(alias, f"aliases[{idx}]")
        _validate_iso_timestamp(self.updated_at, "updated_at")
        _validate_optional_detail(self.last_error, "last_error")
        _validate_bool(self.identity_unresolved, "identity_unresolved")
        _validate_bool(self.cooling_pending, "cooling_pending")
        _validate_bool(self.late_cool_eligible, "late_cool_eligible")
        _validate_bool(self.tracked_freeze_records_overflow, "tracked_freeze_records_overflow")
        if self.last_released_lease_id is not None:
            validate_fabric_slug(self.last_released_lease_id, "last_released_lease_id")
        if self.last_released_owner is not None:
            validate_fabric_slug(self.last_released_owner, "last_released_owner")
        if self.last_released_uuid is not None and (
            not isinstance(self.last_released_uuid, str) or not _is_uuid(self.last_released_uuid)
        ):
            raise FabricError(
                f"WarmPoolSlot.last_released_uuid must be a UUID string or None, "
                f"got {self.last_released_uuid!r}"
            )
        if self.last_released_selector is not None:
            validate_driver_device_name(self.last_released_selector)
            if self.last_released_lease_id is None:
                raise FabricError("A release selector requires a released lease ID")
        if self.freeze_record_name is not None:
            validate_driver_device_name(self.freeze_record_name)
        if self.freeze_record_basename is not None:
            _validate_freeze_record_basename(self.freeze_record_basename)
        if not isinstance(self.tracked_freeze_record_basenames, tuple):
            raise FabricError(
                "tracked_freeze_record_basenames must be a tuple of str, "
                f"got {type(self.tracked_freeze_record_basenames).__name__}"
            )
        if len(self.tracked_freeze_record_basenames) > _MAX_TRACKED_FREEZE_BASENAMES:
            raise FabricError(
                "tracked_freeze_record_basenames exceeds maximum of "
                f"{_MAX_TRACKED_FREEZE_BASENAMES} entries"
            )
        for tracked_name in self.tracked_freeze_record_basenames:
            _validate_freeze_record_basename(tracked_name)
        if not isinstance(self.tracked_freeze_record_owners, tuple):
            raise FabricError(
                "tracked_freeze_record_owners must be a tuple of (basename, uuid) pairs, "
                f"got {type(self.tracked_freeze_record_owners).__name__}"
            )
        if len(self.tracked_freeze_record_owners) > _MAX_TRACKED_FREEZE_BASENAMES:
            raise FabricError(
                "tracked_freeze_record_owners exceeds maximum of "
                f"{_MAX_TRACKED_FREEZE_BASENAMES} entries"
            )
        tracked_set = set(self.tracked_freeze_record_basenames)
        seen_owner_bases: set[str] = set()
        for pair in self.tracked_freeze_record_owners:
            if (
                not isinstance(pair, tuple)
                or len(pair) != 2
                or not isinstance(pair[0], str)
                or not isinstance(pair[1], str)
            ):
                raise FabricError(
                    "Each tracked_freeze_record_owners entry must be a (basename, uuid) pair"
                )
            owner_base, owner_uuid = pair
            _validate_freeze_record_basename(owner_base)
            if not _is_uuid(owner_uuid):
                raise FabricError(
                    f"tracked_freeze_record_owners UUID must be canonical, got {owner_uuid!r}"
                )
            if owner_base not in tracked_set:
                raise FabricError(
                    f"tracked_freeze_record_owners entry {owner_base!r} is not in "
                    "tracked_freeze_record_basenames"
                )
            if owner_base in seen_owner_bases:
                raise FabricError(
                    f"Duplicate tracked_freeze_record_owners entry for {owner_base!r}"
                )
            seen_owner_bases.add(owner_base)

    def is_lease_expired(self, *, now: datetime | None = None) -> bool:
        """Return True if ``lease_expires_at`` is set and at or before ``now``."""
        if self.lease_expires_at is None:
            return False
        exp = _parse_iso_utc(self.lease_expires_at)
        if exp is None:
            return True
        current = now.astimezone(UTC) if now is not None else datetime.now(UTC)
        return exp <= current

    def has_active_lease(self, *, now: datetime | None = None) -> bool:
        """Return True if this slot holds a non-expired ``lease_owner`` or ``lease_id``."""
        if self.lease_owner is None and self.lease_id is None:
            return False
        return not self.is_lease_expired(now=now)

    def is_actively_leased(self, *, now: datetime | None = None) -> bool:
        """Return True if the slot is currently leased (non-expired lease or ``state='leased'``)."""
        return self.has_active_lease(now=now) or (
            self.state == "leased" and not self.is_lease_expired(now=now)
        )

    def is_protected_from_cooling(self, *, now: datetime | None = None) -> bool:
        """Return True if cooling must be refused (explicitly leased or active lease)."""
        return self.state == "leased" or self.has_active_lease(now=now)

    def canonical_uuid(self) -> str | None:
        """Return this slot's canonical lowercase UUID if uniquely known, else None."""
        direct = _extract_uuid(self.device_name)
        if direct is not None:
            return direct
        uuids = {_extract_uuid(a) for a in self.aliases if _is_uuid(a)}
        if len(uuids) == 1:
            return next(iter(uuids))
        return None

    def all_aliases(self) -> tuple[str, ...]:
        """Return all deduplicated identifiers for this slot including ``device_name``."""
        return _merge_aliases(
            (self.device_name,),
            self.aliases,
            backend=self.backend,
            preserve_primary=self.device_name,
            max_items=None,
        )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "slot_id": self.slot_id,
            "device_name": self.device_name,
            "backend": self.backend.value,
            "preset": self.preset,
            "state": self.state,
            "lease_owner": self.lease_owner,
            "lease_id": self.lease_id,
            "lease_expires_at": self.lease_expires_at,
            "pending_op": self.pending_op,
            "pending_op_id": self.pending_op_id,
            "pending_op_pid": self.pending_op_pid,
            "pending_op_host": self.pending_op_host,
            "revision": self.revision,
            "lease_generation": self.lease_generation,
            "inventory_generation": self.inventory_generation,
            "aliases": list(self.aliases),
            "identity_unresolved": self.identity_unresolved,
            "updated_at": self.updated_at,
            "last_error": self.last_error,
        }
        if self.cooling_pending:
            payload["cooling_pending"] = True
        if self.late_cool_eligible:
            payload["late_cool_eligible"] = True
        if self.last_released_lease_id is not None:
            payload["last_released_lease_id"] = self.last_released_lease_id
        if self.last_released_owner is not None:
            payload["last_released_owner"] = self.last_released_owner
        if self.last_released_uuid is not None:
            payload["last_released_uuid"] = self.last_released_uuid
        if self.last_released_selector is not None:
            payload["last_released_selector"] = self.last_released_selector
        if self.freeze_record_name is not None:
            payload["freeze_record_name"] = self.freeze_record_name
        if self.freeze_record_basename is not None:
            payload["freeze_record_basename"] = self.freeze_record_basename
        if self.tracked_freeze_record_basenames:
            payload["tracked_freeze_record_basenames"] = list(self.tracked_freeze_record_basenames)
        if self.tracked_freeze_record_owners:
            payload["tracked_freeze_record_owners"] = {
                base: uid for base, uid in self.tracked_freeze_record_owners
            }
        if self.tracked_freeze_records_overflow:
            payload["tracked_freeze_records_overflow"] = True
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WarmPoolSlot:
        if not isinstance(data, Mapping):
            raise FabricError(f"WarmPoolSlot payload must be a mapping, got {type(data).__name__}")
        backend = _parse_backend(data.get("backend"))
        raw_device = data.get("device_name")
        if not isinstance(raw_device, str):
            raise FabricError("WarmPoolSlot.device_name must be a string")
        raw_slot_id = data.get("slot_id")
        if not isinstance(raw_slot_id, str):
            raise FabricError("WarmPoolSlot.slot_id must be a string")
        raw_state = data.get("state")
        if not isinstance(raw_state, str):
            raise FabricError("WarmPoolSlot.state must be a string")
        raw_updated = data.get("updated_at")
        if not isinstance(raw_updated, str):
            raise FabricError("WarmPoolSlot.updated_at must be a string")
        raw_aliases = data.get("aliases", [])
        if not isinstance(raw_aliases, (list, tuple)) or not all(
            isinstance(a, str) for a in raw_aliases
        ):
            raise FabricError("WarmPoolSlot.aliases must be a list of strings")
        raw_last_released = data.get("last_released_lease_id")
        if raw_last_released is not None and not isinstance(raw_last_released, str):
            raise FabricError("WarmPoolSlot.last_released_lease_id must be a string or None")
        raw_last_released_owner = data.get("last_released_owner")
        if raw_last_released_owner is not None and not isinstance(raw_last_released_owner, str):
            raise FabricError("WarmPoolSlot.last_released_owner must be a string or None")
        raw_last_released_uuid = data.get("last_released_uuid")
        if raw_last_released_uuid is not None and not isinstance(raw_last_released_uuid, str):
            raise FabricError("WarmPoolSlot.last_released_uuid must be a string or None")
        raw_tracked_freeze = data.get("tracked_freeze_record_basenames", ())
        if not isinstance(raw_tracked_freeze, (list, tuple)) or not all(
            isinstance(item, str) for item in raw_tracked_freeze
        ):
            raise FabricError(
                "WarmPoolSlot.tracked_freeze_record_basenames must be a list of strings"
            )
        dedup_tracked_freeze = tuple(dict.fromkeys(raw_tracked_freeze))
        raw_tracked_owners = data.get("tracked_freeze_record_owners", {})
        if not isinstance(raw_tracked_owners, Mapping):
            raise FabricError(
                "WarmPoolSlot.tracked_freeze_record_owners must be a mapping of basename -> uuid"
            )
        parsed_tracked_owners: list[tuple[str, str]] = []
        for raw_base, raw_uid in raw_tracked_owners.items():
            if not isinstance(raw_base, str) or not isinstance(raw_uid, str):
                raise FabricError(
                    "WarmPoolSlot.tracked_freeze_record_owners must map strings to strings"
                )
            parsed_tracked_owners.append((raw_base, raw_uid.strip().lower()))
        parsed_tracked_owners.sort(key=lambda pair: pair[0])
        return cls(
            slot_id=raw_slot_id,
            device_name=raw_device,
            backend=backend,
            preset=data.get("preset"),
            state=raw_state,
            lease_owner=data.get("lease_owner"),
            lease_id=data.get("lease_id"),
            lease_expires_at=data.get("lease_expires_at"),
            pending_op=data.get("pending_op"),
            updated_at=raw_updated,
            last_error=data.get("last_error"),
            pending_op_id=data.get("pending_op_id"),
            pending_op_pid=data.get("pending_op_pid"),
            pending_op_host=data.get("pending_op_host"),
            revision=_validate_non_negative_int(data.get("revision", 0), "revision"),
            lease_generation=_validate_non_negative_int(
                data.get("lease_generation", 0), "lease_generation"
            ),
            inventory_generation=_validate_non_negative_int(
                data.get("inventory_generation", 0), "inventory_generation"
            ),
            aliases=tuple(raw_aliases),
            identity_unresolved=_validate_bool(
                data.get("identity_unresolved", False),
                "identity_unresolved",
            ),
            cooling_pending=_validate_bool(
                data.get("cooling_pending", False),
                "cooling_pending",
            ),
            late_cool_eligible=_validate_bool(
                data.get("late_cool_eligible", False),
                "late_cool_eligible",
            ),
            last_released_lease_id=raw_last_released,
            last_released_owner=raw_last_released_owner,
            last_released_uuid=raw_last_released_uuid,
            last_released_selector=data.get("last_released_selector"),
            freeze_record_name=data.get("freeze_record_name"),
            freeze_record_basename=data.get("freeze_record_basename"),
            tracked_freeze_record_basenames=dedup_tracked_freeze,
            tracked_freeze_record_owners=tuple(parsed_tracked_owners),
            tracked_freeze_records_overflow=_validate_bool(
                data.get("tracked_freeze_records_overflow", False),
                "tracked_freeze_records_overflow",
            ),
        )


@dataclass(frozen=True)
class WarmPoolSnapshot:
    """Point-in-time persistent state snapshot of the warm pool."""

    schema_version: int = WARM_POOL_SCHEMA_VERSION
    updated_at: str = field(default_factory=utc_now_iso)
    slots: tuple[WarmPoolSlot, ...] = ()
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if isinstance(self.schema_version, bool) or not isinstance(self.schema_version, int):
            raise FabricError("schema_version must be an integer")
        if self.schema_version != WARM_POOL_SCHEMA_VERSION:
            raise FabricError(
                f"Unsupported warm pool schema_version {self.schema_version!r}; "
                f"expected {WARM_POOL_SCHEMA_VERSION}"
            )
        _validate_iso_timestamp(self.updated_at, "updated_at")
        if not isinstance(self.slots, tuple):
            raise FabricError(f"slots must be a tuple of WarmPoolSlot, got {type(self.slots)}")
        seen_ids: set[str] = set()
        seen_keys: set[tuple[BackendKind, str]] = set()
        for idx, slot in enumerate(self.slots):
            if not isinstance(slot, WarmPoolSlot):
                raise FabricError(f"slots[{idx}] must be a WarmPoolSlot, got {type(slot).__name__}")
            if slot.slot_id in seen_ids:
                raise FabricError(f"Duplicate warm pool slot_id {slot.slot_id!r}")
            key = (slot.backend, slot.device_name)
            if key in seen_keys:
                raise FabricError(
                    f"Duplicate warm pool slot for ({slot.backend.value}, {slot.device_name!r})"
                )
            seen_ids.add(slot.slot_id)
            seen_keys.add(key)
        if not isinstance(self.warnings, tuple):
            raise FabricError(f"warnings must be a tuple of str, got {type(self.warnings)}")
        for idx, warn in enumerate(self.warnings):
            if not isinstance(warn, str) or not warn or has_control_chars(warn):
                raise FabricError(f"warnings[{idx}] must be a non-empty single-line string")
            if has_surrogates(warn):
                raise FabricError(f"warnings[{idx}] must not contain surrogate characters")

    def get_slot(self, backend: BackendKind, device_name: str) -> WarmPoolSlot | None:
        clean_backend = _validate_backend(backend)
        clean_name = validate_driver_device_name(device_name)
        for slot in self.slots:
            if slot.backend is clean_backend and slot.device_name == clean_name:
                return slot
        return None

    def get_slot_by_id(self, slot_id: str) -> WarmPoolSlot | None:
        clean_id = validate_slot_id(slot_id)
        for slot in self.slots:
            if slot.slot_id == clean_id:
                return slot
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "updated_at": self.updated_at,
            "slots": [slot.to_dict() for slot in self.slots],
            "warnings": list(self.warnings),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WarmPoolSnapshot:
        if not isinstance(data, Mapping):
            raise FabricError(
                f"WarmPoolSnapshot payload must be a mapping, got {type(data).__name__}"
            )
        raw_version = data.get("schema_version")
        if isinstance(raw_version, bool) or not isinstance(raw_version, int):
            raise FabricError("WarmPoolSnapshot.schema_version must be an integer")
        raw_updated = data.get("updated_at")
        if not isinstance(raw_updated, str):
            raise FabricError("WarmPoolSnapshot.updated_at must be a string")
        raw_slots = data.get("slots")
        if not isinstance(raw_slots, list):
            raise FabricError("WarmPoolSnapshot.slots must be a list")
        slots = tuple(WarmPoolSlot.from_dict(item) for item in raw_slots)
        raw_warnings = data.get("warnings", [])
        if not isinstance(raw_warnings, list) or not all(isinstance(w, str) for w in raw_warnings):
            raise FabricError("WarmPoolSnapshot.warnings must be a list of strings")
        return cls(
            schema_version=raw_version,
            updated_at=raw_updated,
            slots=slots,
            warnings=tuple(raw_warnings),
        )


@dataclass(frozen=True)
class WarmPoolActionResult:
    """Structured outcome of a warm pool lifecycle or lease operation."""

    ok: bool
    action: str
    slot_id: str
    device_name: str
    backend: BackendKind
    state: str
    previous_state: str | None = None
    transition: str = "noop"
    detail: str = ""
    slot: WarmPoolSlot | None = None
    duration_ms: float = 0.0
    warnings: tuple[str, ...] = ()
    data: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _validate_bool(self.ok, "ok")
        if not isinstance(self.action, str) or self.action not in VALID_POOL_ACTIONS:
            valid = ", ".join(sorted(VALID_POOL_ACTIONS))
            raise FabricError(f"Invalid action {self.action!r}; expected one of: {valid}")
        _validate_backend(self.backend)
        validate_driver_device_name(self.device_name)
        validate_slot_id(self.slot_id, backend=self.backend)
        if not isinstance(self.state, str) or self.state not in VALID_RESULT_STATES:
            valid_states = ", ".join(sorted(VALID_RESULT_STATES))
            raise FabricError(f"Invalid state {self.state!r}; expected one of: {valid_states}")
        if self.previous_state is not None and (
            not isinstance(self.previous_state, str)
            or self.previous_state not in VALID_RESULT_STATES
        ):
            raise FabricError(f"Invalid previous_state {self.previous_state!r}")
        if not isinstance(self.transition, str) or not _SAFE_TRANSITION_RE.match(self.transition):
            raise FabricError(f"Invalid transition {self.transition!r}")
        _validate_optional_detail(self.detail, "detail")
        if self.slot is not None and not isinstance(self.slot, WarmPoolSlot):
            raise FabricError(f"slot must be WarmPoolSlot or None, got {type(self.slot).__name__}")
        _validate_non_negative_ms(self.duration_ms, "duration_ms")
        if not isinstance(self.warnings, tuple):
            raise FabricError("warnings must be a tuple of strings")
        for idx, warn in enumerate(self.warnings):
            if not isinstance(warn, str) or not warn or has_control_chars(warn):
                raise FabricError(f"warnings[{idx}] must be a non-empty single-line string")
            if has_surrogates(warn):
                raise FabricError(f"warnings[{idx}] must not contain surrogate characters")
        if not isinstance(self.data, dict):
            raise FabricError(f"data must be a dict, got {type(self.data).__name__}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "action": self.action,
            "slot_id": self.slot_id,
            "device_name": self.device_name,
            "backend": self.backend.value,
            "state": self.state,
            "previous_state": self.previous_state,
            "transition": self.transition,
            "detail": self.detail,
            "slot": self.slot.to_dict() if self.slot is not None else None,
            "duration_ms": self.duration_ms,
            "warnings": list(self.warnings),
            "data": sanitize_json_data(self.data),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WarmPoolActionResult:
        if not isinstance(data, Mapping):
            raise FabricError(
                f"WarmPoolActionResult payload must be a mapping, got {type(data).__name__}"
            )
        raw_ok = data.get("ok")
        if not isinstance(raw_ok, bool):
            raise FabricError("WarmPoolActionResult.ok must be a bool")
        raw_action = data.get("action")
        if not isinstance(raw_action, str):
            raise FabricError("WarmPoolActionResult.action must be a string")
        backend = _parse_backend(data.get("backend"))
        raw_slot_id = data.get("slot_id")
        if not isinstance(raw_slot_id, str):
            raise FabricError("WarmPoolActionResult.slot_id must be a string")
        raw_device = data.get("device_name")
        if not isinstance(raw_device, str):
            raise FabricError("WarmPoolActionResult.device_name must be a string")
        raw_state = data.get("state")
        if not isinstance(raw_state, str):
            raise FabricError("WarmPoolActionResult.state must be a string")
        raw_slot = data.get("slot")
        slot = WarmPoolSlot.from_dict(raw_slot) if raw_slot is not None else None
        raw_warnings = data.get("warnings", [])
        if not isinstance(raw_warnings, list) or not all(isinstance(w, str) for w in raw_warnings):
            raise FabricError("WarmPoolActionResult.warnings must be a list of strings")
        raw_extra = data.get("data", {})
        if not isinstance(raw_extra, Mapping):
            raise FabricError("WarmPoolActionResult.data must be a mapping")
        return cls(
            ok=raw_ok,
            action=raw_action,
            slot_id=raw_slot_id,
            device_name=raw_device,
            backend=backend,
            state=raw_state,
            previous_state=data.get("previous_state"),
            transition=str(data.get("transition", "noop")),
            detail=str(data.get("detail", "")),
            slot=slot,
            duration_ms=_validate_non_negative_ms(data.get("duration_ms", 0.0)),
            warnings=tuple(raw_warnings),
            data=dict(raw_extra),
        )


@dataclass(frozen=True)
class _LiveDeviceProbe:
    """Normalized live device probe result separating safe persistent vs guard aliases."""

    live_state: str
    entry: Mapping[str, Any] | None
    persistent_aliases: tuple[str, ...]
    guard_aliases: tuple[str, ...]
    canonical_uuid: str | None
    ambiguous_display_name: bool
    ambiguous_names: frozenset[str] = frozenset()
    live_ephemeral_aliases: tuple[str, ...] = ()
    raw_canonical_uuid: str | None = None
    name_reassigned_to_other_uuid: bool = False
    probe_error: str | None = None
    inventory_confirmed_uuid: str | None = None
    identity_conflict: bool = False
    all_candidates_cooled: bool = False
    unverified_freeze_record: bool = False
    verified_freeze_record_name: str | None = None
    verified_freeze_record_basename: str | None = None
    tracked_freeze_record_basenames: tuple[str, ...] = ()
    tracked_freeze_record_owners: tuple[tuple[str, str], ...] = ()
    tracked_freeze_records_overflow: bool = False


# ---------------------------------------------------------------------------
# Operation Ownership & Alias Matching Helpers
# ---------------------------------------------------------------------------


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


def _find_cross_backend_uuid_slots(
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
    if exclude_backend not in _ALIAS_CAPABLE_BACKENDS:
        return []
    if target_uuid is not None:
        uuids: set[str] = {target_uuid}
    else:
        uuids = {u for a in aliases if (u := _extract_uuid(a)) is not None}
    if not uuids:
        return []
    return [
        slot
        for slot in snapshot.slots
        if slot.backend is not exclude_backend
        and slot.backend in _ALIAS_CAPABLE_BACKENDS
        and any(
            (slot_u := _extract_uuid(a)) is not None and slot_u in uuids for a in slot.all_aliases()
        )
    ]


def _find_matching_slots(
    snapshot: WarmPoolSnapshot,
    backend: BackendKind,
    aliases: Iterable[str],
    *,
    target_uuid: str | None = None,
) -> list[WarmPoolSlot]:
    """Find slots for ``backend`` matching ``aliases`` while never merging distinct UUIDs."""
    target_keys: set[str] = set()
    for alias in aliases:
        if not isinstance(alias, str) or not alias:
            continue
        if backend is BackendKind.ANDROID and _is_android_transient_serial(alias):
            continue
        target_keys.add(_normalize_alias_key(alias, backend=backend))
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
        if _normalize_alias_key(slot.device_name, backend=backend) in target_keys:
            exact_matches.append(slot)
            continue
        for stored_alias in slot.aliases:
            if backend is BackendKind.ANDROID and _is_android_transient_serial(stored_alias):
                continue
            if _normalize_alias_key(stored_alias, backend=backend) in target_keys:
                alias_matches.append(slot)
                break
    return [*exact_matches, *alias_matches]


def _find_unanchored_simulator_lease_conflict(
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
    if backend not in _UUID_SIMULATOR_BACKENDS or target_uuid is None:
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
        if any(_is_uuid(a) for a in slot.all_aliases()):
            continue
        return slot
    return None


# ---------------------------------------------------------------------------
# Cross-Process Locking & Atomic State Persistence
# ---------------------------------------------------------------------------


def _ensure_fabric_dir(fabric_dir: Path) -> None:
    """Create missing directories up to ``fabric_dir`` with private ``0o700`` permissions."""
    if os.path.lexists(fabric_dir) and (fabric_dir.is_symlink() or not fabric_dir.is_dir()):
        raise FabricError(
            f"Fabric state directory path is not a directory: {fabric_dir}",
            hint="Remove the conflicting file/symlink at SIMBOX_HOME/fabric and retry.",
        )
    missing: list[Path] = []
    cur = fabric_dir
    while not cur.exists():
        missing.append(cur)
        next_parent = cur.parent
        if next_parent == cur:
            break
        cur = next_parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
    st = os.lstat(fabric_dir)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise FabricError(
            f"Fabric state directory path is not a directory: {fabric_dir}",
            hint="Remove the conflicting file/symlink at SIMBOX_HOME/fabric and retry.",
        )
    if stat.S_IMODE(st.st_mode) != 0o700:
        os.chmod(fabric_dir, 0o700)


@contextlib.contextmanager
def warm_pool_lock(paths: SimboxPaths) -> Iterator[None]:
    """Acquire an exclusive advisory flock guarding ``warm_pool.json`` mutations."""
    clean_paths = _validate_paths(paths)
    fabric_dir = _fabric_dir(clean_paths)
    lock_path = fabric_dir / WARM_POOL_LOCK_FILENAME
    flags = (
        os.O_CREAT
        | os.O_RDWR
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        _ensure_fabric_dir(fabric_dir)
        fd = os.open(lock_path, flags, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FabricError(
                f"Refusing to use non-regular warm pool lock file: {lock_path}",
                hint="Remove the unexpected non-regular lock file and retry.",
            )
        if stat.S_IMODE(st.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
    except FabricError:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise
    except OSError as exc:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if exc.errno == errno.ELOOP:
            raise FabricError(
                f"Refusing to use symlink warm pool lock file: {lock_path}",
                hint="Remove the symlink lock file and retry.",
            ) from exc
        raise FabricError(
            f"Failed to acquire warm pool lock {lock_path}: {exc}",
            hint="Verify permissions on SIMBOX_HOME/fabric.",
        ) from exc
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise

    # Never wrap `yield` inside the setup `except OSError` block above.
    try:
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            os.close(fd)


def _load_snapshot_locked(paths: SimboxPaths) -> WarmPoolSnapshot:
    state_path = _fabric_dir(paths) / WARM_POOL_STATE_FILENAME
    if not os.path.lexists(state_path):
        return WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso(),
            slots=(),
        )
    try:
        raw = read_bounded_regular_bytes(state_path, MAX_WARM_POOL_STATE_BYTES)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FabricError(
                f"Refusing to read symlink warm pool state file: {state_path}",
                hint="Remove the symlink at SIMBOX_HOME/fabric/warm_pool.json and retry.",
            ) from exc
        raise FabricError(
            f"Failed to read warm pool state {state_path}: {exc}",
            hint="Inspect permissions or recreate SIMBOX_HOME/fabric/warm_pool.json.",
        ) from exc
    try:
        parsed = strict_json_loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FabricError(
            f"Corrupt warm pool state JSON at {state_path}: {exc}",
            hint="Repair or remove SIMBOX_HOME/fabric/warm_pool.json and retry.",
        ) from exc
    if not isinstance(parsed, Mapping):
        raise FabricError(
            f"Warm pool state at {state_path} must be a JSON object",
            hint="Repair or remove SIMBOX_HOME/fabric/warm_pool.json and retry.",
        )
    return WarmPoolSnapshot.from_dict(parsed)


def _save_snapshot_locked(paths: SimboxPaths, snapshot: WarmPoolSnapshot) -> None:
    fabric_dir = _fabric_dir(paths)
    _ensure_fabric_dir(fabric_dir)
    state_path = fabric_dir / WARM_POOL_STATE_FILENAME
    if os.path.lexists(state_path) and (state_path.is_symlink() or not state_path.is_file()):
        raise FabricError(
            f"Refusing to overwrite non-regular warm pool state path: {state_path}",
            hint="Remove the conflicting symlink or directory at warm_pool.json and retry.",
        )
    payload = snapshot.to_dict()
    try:
        serialized_bytes = (
            json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise FabricError(
            f"Failed to serialize warm pool state {state_path}: {exc}",
            hint="Verify warm pool slot metadata contains valid JSON values.",
        ) from exc
    if len(serialized_bytes) > MAX_WARM_POOL_STATE_BYTES:
        raise FabricError(
            f"Refusing to persist warm pool state ({len(serialized_bytes)} bytes): "
            f"exceeds maximum allowed size of {MAX_WARM_POOL_STATE_BYTES} bytes",
            hint="Prune stale warm pool slots before persisting additional entries.",
        )
    try:
        atomic_write_json(state_path, payload, mode=0o600)
        fsync_dir(fabric_dir)
    except (OSError, ValueError) as exc:
        raise FabricError(
            f"Failed to persist warm pool state {state_path}: {exc}",
            hint="Verify disk space and permissions on SIMBOX_HOME/fabric.",
        ) from exc


def _upsert_slot(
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


def _extract_backend_confirmed_uuids(data: Mapping[str, Any] | None) -> frozenset[str]:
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
            if isinstance(raw, str) and _is_uuid(raw):
                extracted = _extract_uuid(raw)
                if extracted is not None:
                    found.add(extracted)
    return frozenset(found)


def _should_preserve_pending_cool_aliases(
    backend: BackendKind,
    existing_slot: WarmPoolSlot | None,
    *,
    pre_cool_slot_uuids: frozenset[str],
    final_persistent_uuids: frozenset[str],
) -> bool:
    """Preserve original stored UUID candidates across cooling reservation when needed."""
    if existing_slot is None:
        return False
    if backend in _UUID_SIMULATOR_BACKENDS:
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


def _cool_covered_primary_slot(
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
    if backend in _UUID_SIMULATOR_BACKENDS:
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
            extracted = _extract_uuid(last_released_uuid)
            if extracted is not None:
                bound_uuids.add(extracted)
        confirmed_uuids = _extract_backend_confirmed_uuids(backend_data)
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


def _resolve_cool_committed_state(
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
        and final_state in _COOLED_STATES
        and not cool_covered_primary
    ):
        return "cold"
    return final_state


def _apply_unconfirmed_cool_outcome(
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
        and final_state in _COOLED_STATES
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


def _retire_completed_cool_siblings(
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
        or final_state not in _COOLED_STATES
        or backend not in _ALIAS_CAPABLE_BACKENDS
    ):
        return snapshot
    stopped_uuid: str | None = None
    if backend in _UUID_SIMULATOR_BACKENDS:
        stopped_uuid = dispatched_uuid
    elif backend is BackendKind.LINUX_X86SIM:
        confirmed_uuids = _extract_backend_confirmed_uuids(backend_data)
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
            and slot.backend in _ALIAS_CAPABLE_BACKENDS
            and (slot.cooling_pending or slot.late_cool_eligible)
            and not slot.identity_unresolved
            and not slot.is_actively_leased(now=now)
            and not _slot_aliases_have_multiple_uuids(slot.backend, slot.all_aliases())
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


def _upsert_lease_grant(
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
    next_snap = _upsert_slot(snapshot, granted_slot)
    if (
        granted_slot.backend not in _ALIAS_CAPABLE_BACKENDS
        or granted_slot.identity_unresolved
        or granted_slot.state != "leased"
        or granted_slot.lease_id is None
    ):
        return next_snap
    confirmed_uuid = granted_slot.canonical_uuid()
    if confirmed_uuid is None or _slot_aliases_have_multiple_uuids(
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
            and slot.backend in _ALIAS_CAPABLE_BACKENDS
            and has_stale_sibling_state
            and not slot.is_actively_leased(now=now)
            and not _slot_aliases_have_multiple_uuids(slot.backend, slot.all_aliases())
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


def _resolve_storage_slot_key(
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
    if colliding is None or backend is BackendKind.ANDROID:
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


def _callable_accepts_kwarg(fn: Any, kwarg_name: str) -> bool:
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


def _callable_declares_kwarg(fn: Any, kwarg_name: str) -> bool:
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


_MAX_X86SIM_FREEZE_RECORD_BYTES = 64 * 1024
_MAX_X86SIM_FREEZE_DIR_SCAN = 256
_MAX_TRACKED_FREEZE_BASENAMES = 32
_X86SIM_FREEZE_LOCK_NAME = ".freeze.lock"

_FreezeDirSig = frozenset[tuple[str, int, int, int, int, int]]


@dataclass(frozen=True)
class _X86SimFreezeIndex:
    """Single-pass snapshot of ``native_freeze_dir`` for O(N+M) reconciliation and probing."""

    by_name: Mapping[str, tuple[bool, bool, str | None, bool]]
    verified_uuids: frozenset[str]
    verified_uuid_names: Mapping[str, str]
    scan_incomplete: bool
    dir_signature: _FreezeDirSig | None = None
    verified_uuid_basenames: Mapping[str, str] = field(default_factory=dict)
    verified_uuid_all_basenames: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    tainted_uuid_basenames: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    tainted_basename_owners: Mapping[str, frozenset[str]] = field(default_factory=dict)
    intent_scan_incomplete: bool = False


@dataclass(frozen=True)
class _X86SimFreezeCheckResult:
    """Aggregated freeze-record inspection across aliases, prior references, and UUID index."""

    confirmed: bool
    unverified: bool
    confirmed_name: str | None = None
    confirmed_basename: str | None = None
    tracked_basenames: tuple[str, ...] = ()
    unresolved_basenames: tuple[str, ...] = ()
    owned_basenames: tuple[str, ...] = ()
    owner_uuid: str | None = None
    observed_owners: tuple[tuple[str, str], ...] = ()
    checked_uuids: frozenset[str] = frozenset()
    overflow: bool = False


@contextlib.contextmanager
def _x86sim_freeze_lock(paths: SimboxPaths) -> Iterator[bool]:
    """Acquire Turbo's ``.freeze.lock``; yields True if acquired, False if unavailable.

    Callers holding ``warm_pool_lock`` MUST acquire ``.freeze.lock`` strictly after
    ``warm_pool_lock`` to keep lock ordering acyclic.
    """
    lock_cm = dir_advisory_lock(paths.native_freeze_dir, _X86SIM_FREEZE_LOCK_NAME)
    try:
        lock_cm.__enter__()
    except (SimboxError, OSError):
        yield False
        return
    try:
        yield True
    finally:
        with contextlib.suppress(SimboxError, OSError):
            lock_cm.__exit__(None, None, None)


def _inspect_x86sim_freeze_file_with_digest(
    freeze_path: Path,
) -> tuple[bool, bool, str | None, bool, str | None, str | None, bool]:
    """Return ``(exists, valid, verified_uuid, read_error, sha256, fingerprint, cleared)``."""
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(freeze_path, open_flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return True, False, None, False, None, None, False
        chunks: list[bytes] = []
        total = 0
        max_bytes = _MAX_X86SIM_FREEZE_RECORD_BYTES
        while total <= max_bytes:
            chunk = os.read(fd, min(4096, (max_bytes + 1) - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError as exc:
        if exc.errno in {getattr(errno, "ELOOP", -1), errno.EISDIR}:
            return True, False, None, False, None, None, False
        if exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
            try:
                st_l = os.lstat(freeze_path)
                if stat.S_ISLNK(st_l.st_mode) or not stat.S_ISREG(st_l.st_mode):
                    return True, False, None, False, None, None, False
                if stat.S_ISREG(st_l.st_mode):
                    return True, False, None, True, None, None, False
            except OSError:
                pass
            return False, False, None, True, None, None, False
        return False, False, None, False, None, None, False
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
    if total > max_bytes:
        return True, False, None, False, None, None, False
    raw_bytes = b"".join(chunks)
    if raw_bytes == b"" and is_trusted_repaired_empty_record(freeze_path.parent, freeze_path):
        return False, False, None, False, None, None, True
    raw_sha256 = hash_freeze_record_bytes(raw_bytes)
    try:
        raw_text = raw_bytes.decode("utf-8")
        check_json_nesting_depth(raw_text)
        doc = strict_json_loads(raw_text)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return True, False, None, False, raw_sha256, None, False
    if not isinstance(doc, Mapping):
        return True, False, None, False, raw_sha256, None, False
    if is_thawed_tombstone(doc, expected_filename=freeze_path.name):
        return False, False, None, False, None, None, True
    rec = FrozenDeviceRecord.from_dict(doc)
    if rec is None:
        return True, False, None, False, raw_sha256, None, False
    if rec.thaw_recovery_needed:
        return (
            True,
            False,
            rec.device_uuid,
            False,
            raw_sha256,
            freeze_record_fingerprint(rec),
            False,
        )
    return True, True, rec.device_uuid, False, raw_sha256, freeze_record_fingerprint(rec), False


def _inspect_x86sim_freeze_file(freeze_path: Path) -> tuple[bool, bool, str | None, bool]:
    """Return ``(exists, valid, verified_device_uuid, read_error)`` for a freeze JSON file."""
    exists, valid, rec_uuid, read_error, _sha, _fp, _cleared = (
        _inspect_x86sim_freeze_file_with_digest(freeze_path)
    )
    return exists, valid, (rec_uuid if valid else None), read_error


def _read_x86sim_thaw_intent_file(intent_path: Path) -> tuple[dict[str, Any] | None, bool]:
    """Read and parse one thaw-intent journal file; return ``(parsed_or_none, error)``."""
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(intent_path, open_flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, True
        chunks: list[bytes] = []
        total = 0
        while total <= 16384:
            chunk = os.read(fd, 16385 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > 16384:
            return None, True
        raw_text = b"".join(chunks).decode("utf-8")
        check_json_nesting_depth(raw_text)
        doc = strict_json_loads(raw_text)
        parsed = parse_thaw_intent(doc)
        if parsed is None:
            return None, True
        return parsed, False
    except OSError as exc:
        if exc.errno in {errno.ENOENT, errno.ENOTDIR}:
            return None, False
        return None, True
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return None, True
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _capture_x86sim_freeze_dir_signature(paths: SimboxPaths) -> tuple[str, _FreezeDirSig | None]:
    """Capture a zero-open stat signature of ``native_freeze_dir`` and fallback thaw intents."""
    sig_items: list[tuple[str, int, int, int, int, int]] = []
    try:
        with os.scandir(paths.native_freeze_dir) as entries:
            scanned = 0
            for entry in entries:
                scanned += 1
                if scanned > _MAX_X86SIM_FREEZE_DIR_SCAN:
                    return "incomplete", None
                if entry.name == _X86SIM_FREEZE_LOCK_NAME:
                    continue
                stat_fn = getattr(entry, "stat", None)
                if not callable(stat_fn):
                    return "no_stat", None
                st = stat_fn(follow_symlinks=False)
                sig_items.append(
                    (entry.name, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
                )
    except OSError as exc:
        if exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
            return "incomplete", None
    fallback_dir = paths.native_freeze_dir.parent / THAW_INTENT_FALLBACK_DIRNAME
    fallback_is_dir = False
    try:
        fb_st = os.lstat(fallback_dir)
    except OSError as exc:
        if exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
            return "incomplete", None
    else:
        if not stat.S_ISDIR(fb_st.st_mode):
            return "incomplete", None
        fallback_is_dir = True
    if fallback_is_dir:
        try:
            with os.scandir(fallback_dir) as entries:
                for scanned_fb, entry in enumerate(entries, start=1):
                    if scanned_fb > _MAX_X86SIM_FREEZE_DIR_SCAN:
                        return "incomplete", None
                    stat_fn = getattr(entry, "stat", None)
                    if not callable(stat_fn):
                        return "no_stat", None
                    st = stat_fn(follow_symlinks=False)
                    sig_items.append(
                        (
                            f"{THAW_INTENT_FALLBACK_DIRNAME}/{entry.name}",
                            st.st_dev,
                            st.st_ino,
                            st.st_size,
                            st.st_mtime_ns,
                            st.st_ctime_ns,
                        )
                    )
        except OSError as exc:
            if exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
                return "incomplete", None
    return "ok", frozenset(sig_items)


def _validate_freeze_record_basename(raw: object) -> str:
    """Validate a single-component freeze record filename (strictly for lookup, never dispatch)."""
    if (
        not isinstance(raw, str)
        or not raw
        or len(raw) > 255
        or not raw.endswith(".json")
        or raw in {".json", ".", "..", _X86SIM_FREEZE_LOCK_NAME}
        or "/" in raw
        or "\\" in raw
        or "\x00" in raw
        or has_control_chars(raw)
        or has_surrogates(raw)
    ):
        raise FabricError(f"Invalid freeze_record_basename {raw!r}")
    return raw


def _valid_freeze_record_basename(raw: object) -> str | None:
    """Return ``raw`` if it is a valid single-component freeze record basename, else None."""
    try:
        return _validate_freeze_record_basename(raw)
    except FabricError:
        return None


def _valid_freeze_record_name(raw: object) -> str | None:
    """Return ``raw`` if it is a valid warm-pool device name, else None."""
    if not isinstance(raw, str):
        return None
    try:
        return validate_driver_device_name(raw)
    except FabricError:
        return None


def _inspect_x86sim_freeze_record(paths: SimboxPaths, device_name: str) -> tuple[bool, str | None]:
    """Return ``(record_exists, verified_device_uuid)`` for an x86sim freeze metadata file."""
    exists, _valid, rec_uuid, _read_error = _inspect_x86sim_freeze_file(
        paths.native_freeze_dir / f"{device_name}.json"
    )
    return exists, rec_uuid


def _scan_x86sim_fallback_intents(
    fallback_dir: Path,
    *,
    record_intent: Any,
    append_stat_sig: Any,
) -> bool:
    """Scan ``.thaw-intents`` fallback directory; return True iff the scan was incomplete."""
    try:
        fb_st = os.lstat(fallback_dir)
    except OSError as exc:
        return exc.errno not in {errno.ENOENT, errno.ENOTDIR}
    if not stat.S_ISDIR(fb_st.st_mode):
        return True
    try:
        with os.scandir(fallback_dir) as entries:
            for scanned_fb, entry in enumerate(entries, start=1):
                if scanned_fb > _MAX_X86SIM_FREEZE_DIR_SCAN:
                    return True
                append_stat_sig(entry, f"{THAW_INTENT_FALLBACK_DIRNAME}/{entry.name}")
                if entry.name.startswith(".") and entry.name.endswith(THAW_INTENT_SUFFIX):
                    record_intent(Path(entry.path))
    except OSError as exc:
        return exc.errno not in {errno.ENOENT, errno.ENOTDIR}
    return False


def _build_x86sim_freeze_index(paths: SimboxPaths) -> _X86SimFreezeIndex:
    """Scan ``native_freeze_dir`` once, preserving exhaustive-miss vs incomplete-scan status."""
    by_name: dict[str, tuple[bool, bool, str | None, bool]] = {}
    verified_uuids: set[str] = set()
    verified_uuid_names: dict[str, str] = {}
    verified_uuid_basenames: dict[str, str] = {}
    verified_uuid_all_basenames_lists: dict[str, list[str]] = {}
    tainted_uuid_basenames_lists: dict[str, list[str]] = {}
    tainted_basename_owners_sets: dict[str, set[str]] = {}
    tainted_digests: dict[str, set[str]] = {}
    tainted_fingerprints: dict[str, set[str]] = {}
    intent_uuids_by_filename: dict[str, set[str]] = {}
    intent_uuidless_filenames: set[str] = set()
    unreadable_intent_basenames: set[str] = set()
    has_unscoped_intent_error = False
    parsed_json_records: list[
        tuple[str, str, bool, bool, str | None, bool, str | None, str | None, bool]
    ] = []
    scan_incomplete = False
    intent_scan_incomplete = False
    sig_items: list[tuple[str, int, int, int, int, int]] = []
    sig_valid = True

    def _record_intent(entry_path: Path) -> None:
        nonlocal scan_incomplete, has_unscoped_intent_error, intent_scan_incomplete
        parsed, had_err = _read_x86sim_thaw_intent_file(entry_path)
        if had_err:
            scan_incomplete = True
            has_unscoped_intent_error = True
            intent_scan_incomplete = True
            mapped = intent_basename_from_filename(entry_path.name)
            if mapped is not None:
                unreadable_intent_basenames.add(mapped)
            return
        if parsed is None:
            return
        fname = str(parsed["state_filename"])
        fname_uuids = intent_uuids_by_filename.setdefault(fname, set())
        for entry_fp, entry_sha, entry_uuid in thaw_intent_guarded_entries(parsed):
            if isinstance(entry_uuid, str):
                fname_uuids.add(entry_uuid)
            else:
                intent_uuidless_filenames.add(fname)
            if isinstance(entry_sha, str):
                sha_uuids = tainted_digests.setdefault(entry_sha, set())
                if isinstance(entry_uuid, str):
                    sha_uuids.add(entry_uuid)
            if isinstance(entry_fp, str):
                fp_uuids = tainted_fingerprints.setdefault(entry_fp, set())
                if isinstance(entry_uuid, str):
                    fp_uuids.add(entry_uuid)

    def _append_stat_sig(entry: Any, key_name: str) -> None:
        nonlocal sig_valid
        if not sig_valid:
            return
        stat_fn = getattr(entry, "stat", None)
        if not callable(stat_fn):
            sig_valid = False
            return
        try:
            st = stat_fn(follow_symlinks=False)
            sig_items.append(
                (key_name, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
            )
        except OSError:
            sig_valid = False

    try:
        with os.scandir(paths.native_freeze_dir) as entries:
            scanned = 0
            for entry in entries:
                scanned += 1
                if scanned > _MAX_X86SIM_FREEZE_DIR_SCAN:
                    scan_incomplete = True
                    intent_scan_incomplete = True
                    sig_valid = False
                    break
                if entry.name != _X86SIM_FREEZE_LOCK_NAME:
                    _append_stat_sig(entry, entry.name)
                if entry.name.startswith(".") and entry.name.endswith(THAW_INTENT_SUFFIX):
                    _record_intent(Path(entry.path))
                    continue
                if not entry.name.endswith(".json"):
                    continue
                valid_basename = _valid_freeze_record_basename(entry.name)
                if valid_basename is None:
                    # CR R62 Inline #3: Reject unretainable filenames (e.g. ".json") from
                    # confirming a freeze and keep the scan indeterminate while present.
                    scan_incomplete = True
                    continue
                stem = entry.name[:-5]
                try:
                    if entry.is_symlink():
                        parsed_json_records.append(
                            (stem, valid_basename, True, False, None, False, None, None, False)
                        )
                        continue
                    is_file_fn = getattr(entry, "is_file", None)
                    if callable(is_file_fn) and not is_file_fn(follow_symlinks=False):
                        parsed_json_records.append(
                            (stem, valid_basename, True, False, None, False, None, None, False)
                        )
                        continue
                except OSError:
                    scan_incomplete = True
                    continue
                exists, valid, rec_uuid, read_error, raw_sha256, rec_fp, is_cleared = (
                    _inspect_x86sim_freeze_file_with_digest(Path(entry.path))
                )
                parsed_json_records.append(
                    (
                        stem,
                        valid_basename,
                        exists,
                        valid,
                        rec_uuid,
                        read_error,
                        raw_sha256,
                        rec_fp,
                        is_cleared,
                    )
                )
    except OSError as exc:
        if exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
            scan_incomplete = True
            intent_scan_incomplete = True
            sig_valid = False

    fallback_dir = paths.native_freeze_dir.parent / THAW_INTENT_FALLBACK_DIRNAME
    if _scan_x86sim_fallback_intents(
        fallback_dir,
        record_intent=_record_intent,
        append_stat_sig=_append_stat_sig,
    ):
        scan_incomplete = True
        intent_scan_incomplete = True
        has_unscoped_intent_error = True
        sig_valid = False

    for (
        stem,
        valid_basename,
        exists,
        valid,
        rec_uuid,
        read_error,
        raw_sha256,
        rec_fp,
        is_cleared,
    ) in parsed_json_records:
        if is_cleared:
            if (
                has_unscoped_intent_error
                or valid_basename in unreadable_intent_basenames
                or valid_basename in intent_uuids_by_filename
            ):
                cleared_taint_uuids = intent_uuids_by_filename.get(valid_basename, set())
                for t_uid in cleared_taint_uuids:
                    t_list = tainted_uuid_basenames_lists.setdefault(t_uid, [])
                    if valid_basename not in t_list:
                        t_list.append(valid_basename)
                if (
                    cleared_taint_uuids
                    and not has_unscoped_intent_error
                    and valid_basename not in unreadable_intent_basenames
                    and valid_basename not in intent_uuidless_filenames
                ):
                    tainted_basename_owners_sets.setdefault(valid_basename, set()).update(
                        cleared_taint_uuids
                    )
                by_name[stem] = (True, False, None, False)
            continue
        digest_taint = exists and raw_sha256 is not None and raw_sha256 in tainted_digests
        fp_taint = exists and rec_fp is not None and rec_fp in tainted_fingerprints
        unreadable_taint = (
            has_unscoped_intent_error or valid_basename in unreadable_intent_basenames
        )
        # F4f: Retain the intent UUID when the corresponding freeze path still exists on disk
        # in a damaged/empty/unreadable state, without tainting a valid replacement record for B.
        damaged_intent_taint = (
            (exists or read_error)
            and ((not valid and rec_fp is None) or read_error)
            and valid_basename in intent_uuids_by_filename
        )
        embedded_recovery_taint = exists and not valid and rec_uuid is not None
        if (
            digest_taint
            or fp_taint
            or unreadable_taint
            or damaged_intent_taint
            or embedded_recovery_taint
        ):
            taint_uuids: set[str] = set()
            if digest_taint and raw_sha256 is not None:
                taint_uuids.update(tainted_digests.get(raw_sha256, ()))
            if fp_taint and rec_fp is not None:
                taint_uuids.update(tainted_fingerprints.get(rec_fp, ()))
            if damaged_intent_taint or unreadable_taint:
                taint_uuids.update(intent_uuids_by_filename.get(valid_basename, ()))
            if rec_uuid is not None:
                taint_uuids.add(rec_uuid)
            for t_uid in taint_uuids:
                t_list = tainted_uuid_basenames_lists.setdefault(t_uid, [])
                if valid_basename not in t_list:
                    t_list.append(valid_basename)
            owner_uuids: set[str] = set()
            if digest_taint and raw_sha256 is not None:
                owner_uuids.update(tainted_digests.get(raw_sha256, ()))
            if fp_taint and rec_fp is not None:
                owner_uuids.update(tainted_fingerprints.get(rec_fp, ()))
            if rec_uuid is not None and not read_error:
                owner_uuids.add(rec_uuid)
            if (
                not owner_uuids
                and rec_fp is None
                and not unreadable_taint
                and valid_basename not in intent_uuidless_filenames
            ):
                owner_uuids.update(intent_uuids_by_filename.get(valid_basename, ()))
            if owner_uuids:
                tainted_basename_owners_sets.setdefault(valid_basename, set()).update(owner_uuids)
            valid = False
            rec_uuid = None
        if read_error:
            scan_incomplete = True
        if exists or read_error:
            by_name[stem] = (exists, valid, rec_uuid, read_error)
            if exists and valid and rec_uuid is not None:
                verified_uuids.add(rec_uuid)
                all_for_uuid = verified_uuid_all_basenames_lists.setdefault(rec_uuid, [])
                if valid_basename not in all_for_uuid:
                    all_for_uuid.append(valid_basename)
                # Retain a validated basename for lookup even when the stem cannot be
                # stored as a warm-pool device selector, preferring valid-selector files.
                valid_stem = _valid_freeze_record_name(stem)
                if valid_stem is not None:
                    verified_uuid_names.setdefault(rec_uuid, valid_stem)
                    verified_uuid_basenames[rec_uuid] = valid_basename
                else:
                    verified_uuid_basenames.setdefault(rec_uuid, valid_basename)
    return _X86SimFreezeIndex(
        by_name=by_name,
        verified_uuids=frozenset(verified_uuids),
        verified_uuid_names=verified_uuid_names,
        scan_incomplete=scan_incomplete,
        dir_signature=frozenset(sig_items) if sig_valid else None,
        verified_uuid_basenames=verified_uuid_basenames,
        verified_uuid_all_basenames={
            uid: tuple(sorted(names)) for uid, names in verified_uuid_all_basenames_lists.items()
        },
        tainted_uuid_basenames={
            uid: tuple(sorted(names)) for uid, names in tainted_uuid_basenames_lists.items()
        },
        tainted_basename_owners={
            base: frozenset(uids) for base, uids in tainted_basename_owners_sets.items()
        },
        intent_scan_incomplete=intent_scan_incomplete,
    )


def _revalidate_x86sim_freeze_index(
    paths: SimboxPaths,
    freeze_index: _X86SimFreezeIndex | None,
) -> _X86SimFreezeIndex:
    """Revalidate ``freeze_index`` under ``.freeze.lock``; reuse if unchanged, rebuild if stale."""
    status, current_sig = _capture_x86sim_freeze_dir_signature(paths)
    if (
        status == "ok"
        and freeze_index is not None
        and freeze_index.dir_signature is not None
        and current_sig == freeze_index.dir_signature
    ):
        return freeze_index
    if status == "incomplete":
        return _X86SimFreezeIndex(
            by_name={},
            verified_uuids=frozenset(),
            verified_uuid_names={},
            scan_incomplete=True,
            dir_signature=None,
            intent_scan_incomplete=True,
        )
    return _build_x86sim_freeze_index(paths)


def _revalidate_x86sim_freeze_for_reconcile(
    paths: SimboxPaths,
    freeze_index: _X86SimFreezeIndex | None,
    *,
    pre_probe_sig: tuple[str, _FreezeDirSig | None],
    lock_ok: bool,
) -> tuple[_X86SimFreezeIndex, bool]:
    """Revalidate x86sim freeze index under ``.freeze.lock`` and report pre-probe dir changes."""
    if not lock_ok:
        return (
            _X86SimFreezeIndex(
                by_name={},
                verified_uuids=frozenset(),
                verified_uuid_names={},
                scan_incomplete=True,
                dir_signature=None,
                intent_scan_incomplete=True,
            ),
            False,
        )
    status, current_sig = _capture_x86sim_freeze_dir_signature(paths)
    pre_status, pre_sig = pre_probe_sig
    freeze_dir_changed = pre_status == "ok" and status == "ok" and current_sig != pre_sig
    if (
        status == "ok"
        and freeze_index is not None
        and freeze_index.dir_signature is not None
        and current_sig == freeze_index.dir_signature
    ):
        return freeze_index, freeze_dir_changed
    if status == "incomplete":
        return (
            _X86SimFreezeIndex(
                by_name={},
                verified_uuids=frozenset(),
                verified_uuid_names={},
                scan_incomplete=True,
                dir_signature=None,
                intent_scan_incomplete=True,
            ),
            False,
        )
    return _build_x86sim_freeze_index(paths), freeze_dir_changed


def _lookup_x86sim_freeze_record_status(
    paths: SimboxPaths,
    device_name: str,
    freeze_index: _X86SimFreezeIndex | None = None,
) -> tuple[bool, bool, str | None, bool]:
    """Return ``(exists, confirmed_valid, owner_uuid, read_error)`` for an x86sim freeze file.

    Keeps parsed owner UUID attribution separate from verified-frozen status so a recovery-needed
    or intent-tainted record for UUID B is never treated as confirmed frozen for B while still
    excluding B's record as recovery evidence for another UUID A. Genuinely UUID-less or
    ambiguous records return ``owner_uuid=None``.
    """
    if freeze_index is not None:
        cached = freeze_index.by_name.get(device_name)
        if cached is None:
            return False, False, None, False
        exists, valid, verified_uuid, read_error = cached
        if valid:
            return exists, True, verified_uuid, read_error
        tainted_owners = freeze_index.tainted_basename_owners.get(f"{device_name}.json")
        owner_uuid = (
            next(iter(tainted_owners))
            if tainted_owners is not None and len(tainted_owners) == 1
            else None
        )
        return exists, False, owner_uuid, read_error
    exists, valid, parsed_uuid, read_error, raw_sha256, rec_fp, is_cleared = (
        _inspect_x86sim_freeze_file_with_digest(paths.native_freeze_dir / f"{device_name}.json")
    )
    if exists or read_error or is_cleared:
        expected_name = f"{device_name}.json"
        intent_present = False
        intent_tainted = False
        intent_had_err = False
        matched_intent_uuids: set[str] = set()
        filename_intent_uuids: set[str] = set()
        filename_intent_has_uuidless = False
        for intent_path in thaw_intent_paths(paths.native_freeze_dir, device_name):
            if not os.path.lexists(intent_path):
                continue
            intent_present = True
            parsed, had_err = _read_x86sim_thaw_intent_file(intent_path)
            if had_err:
                intent_tainted = True
                intent_had_err = True
                continue
            if parsed is None:
                continue
            same_filename = parsed["state_filename"] == expected_name
            entry_matched = False
            for entry_fp, entry_sha, entry_uuid in thaw_intent_guarded_entries(parsed):
                if same_filename:
                    if entry_uuid is not None:
                        filename_intent_uuids.add(entry_uuid)
                    else:
                        filename_intent_has_uuidless = True
                sha_match = (
                    raw_sha256 is not None
                    and same_filename
                    and entry_sha is not None
                    and entry_sha == raw_sha256
                )
                fp_match = rec_fp is not None and entry_fp is not None and entry_fp == rec_fp
                if sha_match or fp_match:
                    entry_matched = True
                    if entry_uuid is not None:
                        matched_intent_uuids.add(entry_uuid)
            if is_cleared or not valid or read_error or entry_matched:
                intent_tainted = True
        if is_cleared:
            if not intent_present:
                return False, False, None, False
            owner_uuid = (
                next(iter(filename_intent_uuids))
                if not intent_had_err
                and not filename_intent_has_uuidless
                and len(filename_intent_uuids) == 1
                else None
            )
            return True, False, owner_uuid, False
        if intent_tainted or not valid:
            owners: set[str] = set()
            if parsed_uuid is not None and not read_error:
                owners.add(parsed_uuid)
            owners.update(matched_intent_uuids)
            if (
                not owners
                and rec_fp is None
                and not intent_had_err
                and not filename_intent_has_uuidless
            ):
                owners.update(filename_intent_uuids)
            owner_uuid = next(iter(owners)) if len(owners) == 1 else None
            return True, False, owner_uuid, read_error
    return (
        exists,
        bool(exists and valid and not read_error),
        (parsed_uuid if valid else None),
        read_error,
    )


def _lookup_x86sim_freeze_record(
    paths: SimboxPaths,
    device_name: str,
    freeze_index: _X86SimFreezeIndex | None = None,
) -> tuple[bool, str | None, bool]:
    """Look up ``(exists, verified_rec_uuid, read_error)`` from a per-pass freeze index or disk."""
    exists, confirmed_valid, owner_uuid, read_error = _lookup_x86sim_freeze_record_status(
        paths, device_name, freeze_index=freeze_index
    )
    return exists, (owner_uuid if confirmed_valid else None), read_error


def _x86sim_freeze_record_matches(
    paths: SimboxPaths,
    device_name: str,
    expected_uuids: frozenset[str] = frozenset(),
    *,
    freeze_index: _X86SimFreezeIndex | None = None,
) -> tuple[bool, bool]:
    """Return ``(confirmed_frozen, unverified_record_present)`` for an x86sim freeze file."""
    exists, confirmed_valid, owner_uuid, read_error = _lookup_x86sim_freeze_record_status(
        paths, device_name, freeze_index=freeze_index
    )
    if read_error:
        return False, True
    if not exists:
        return False, False
    if not expected_uuids:
        return False, True
    if owner_uuid is None:
        return False, True
    if owner_uuid in expected_uuids:
        if confirmed_valid and len(expected_uuids) == 1:
            return True, False
        return False, True
    return False, False


def _merge_tracked_freeze_basenames(
    *groups: Iterable[str | None],
    max_items: int | None = _MAX_TRACKED_FREEZE_BASENAMES,
) -> tuple[tuple[str, ...], bool]:
    """Deduplicate and optionally bound tracked freeze basenames, reporting overflow."""
    ordered: list[str] = []
    seen: set[str] = set()
    overflowed = False
    for group in groups:
        for raw in group:
            valid = _valid_freeze_record_basename(raw)
            if valid is None or valid in seen:
                continue
            if max_items is not None and len(ordered) >= max_items:
                overflowed = True
                continue
            seen.add(valid)
            ordered.append(valid)
    return tuple(ordered), overflowed


def _collect_x86sim_uuid_freeze_evidence(
    idx: _X86SimFreezeIndex,
    expected_uuids: frozenset[str],
    *,
    tracked_verified: list[str],
    tracked_unresolved: list[str],
    owned_by_expected: set[str],
    record_observed_owner: Any,
    confirmed_name: str | None,
    confirmed_basename: str | None,
) -> tuple[bool, bool, str | None, str | None]:
    """Accumulate UUID-indexed verified and tainted freeze records into tracking structures."""
    has_confirmed = False
    has_unverified = False
    if len(expected_uuids) == 1:
        expected_uuid = next(iter(expected_uuids))
        tainted_for_uuid = idx.tainted_uuid_basenames.get(expected_uuid, ())
        if tainted_for_uuid:
            has_unverified = True
            for t_base in tainted_for_uuid:
                if t_base not in tracked_unresolved:
                    tracked_unresolved.append(t_base)
                owned_by_expected.add(t_base)
                record_observed_owner(t_base, expected_uuid)
        if expected_uuid in idx.verified_uuids:
            has_confirmed = True
            idx_name = _valid_freeze_record_name(idx.verified_uuid_names.get(expected_uuid))
            idx_base = _valid_freeze_record_basename(idx.verified_uuid_basenames.get(expected_uuid))
            if idx_name is not None and confirmed_name is None:
                confirmed_name = idx_name
                if idx_base is not None:
                    confirmed_basename = idx_base
            elif confirmed_basename is None and idx_base is not None:
                confirmed_basename = idx_base
            for all_base in idx.verified_uuid_all_basenames.get(expected_uuid, ()):
                if all_base not in tracked_verified:
                    tracked_verified.append(all_base)
                owned_by_expected.add(all_base)
                record_observed_owner(all_base, expected_uuid)
    elif expected_uuids:
        for exp_uid in sorted(expected_uuids):
            tainted_for_uuid = idx.tainted_uuid_basenames.get(exp_uid, ())
            if tainted_for_uuid:
                has_unverified = True
                for t_base in tainted_for_uuid:
                    if t_base not in tracked_unresolved:
                        tracked_unresolved.append(t_base)
                    t_owners = idx.tainted_basename_owners.get(t_base, frozenset())
                    if len(t_owners) == 1 and exp_uid in t_owners:
                        record_observed_owner(t_base, exp_uid)
            for all_base in idx.verified_uuid_all_basenames.get(exp_uid, ()):
                has_unverified = True
                if all_base not in tracked_unresolved:
                    tracked_unresolved.append(all_base)
                record_observed_owner(all_base, exp_uid)
    return has_confirmed, has_unverified, confirmed_name, confirmed_basename


def _check_x86sim_freeze_records(
    paths: SimboxPaths,
    check_names: Iterable[str],
    expected_uuids: frozenset[str],
    *,
    freeze_index: _X86SimFreezeIndex | None = None,
    prior_freeze_record_name: str | None = None,
    prior_freeze_record_basename: str | None = None,
    prior_tracked_freeze_basenames: Iterable[str] = (),
    prior_tracked_freeze_owners: Mapping[str, str] | None = None,
    prior_tracked_freeze_overflow: bool = False,
) -> _X86SimFreezeCheckResult:
    """Check candidate freeze filenames, prior tracked refs, and verified UUID records.

    Evaluates every candidate and prior tracked reference without returning early so a valid
    copy cannot hide or discard an unresolved/damaged freeze record for the same device, and
    records all simultaneously observed verified basenames for the target UUID.
    """
    idx = freeze_index if freeze_index is not None else _build_x86sim_freeze_index(paths)
    owners_map = dict(prior_tracked_freeze_owners) if prior_tracked_freeze_owners else {}
    has_confirmed = False
    has_unverified = False
    confirmed_name: str | None = None
    confirmed_basename: str | None = None
    tracked_verified: list[str] = []
    tracked_unresolved: list[str] = []
    owned_by_expected: set[str] = set()
    observed_owners_map: dict[str, str | None] = {}
    checked_stems: set[str] = set()

    def _record_observed_owner(base: str, owner: str) -> None:
        if base not in observed_owners_map:
            observed_owners_map[base] = owner
        elif observed_owners_map[base] != owner:
            observed_owners_map[base] = None

    def _record_confirmed(stem: str) -> None:
        nonlocal has_confirmed, confirmed_name, confirmed_basename
        has_confirmed = True
        valid_base = _valid_freeze_record_basename(f"{stem}.json")
        valid_sel = _valid_freeze_record_name(stem)
        if valid_base is not None:
            if valid_base not in tracked_verified:
                tracked_verified.append(valid_base)
            if len(expected_uuids) == 1:
                only_uid = next(iter(expected_uuids))
                owned_by_expected.add(valid_base)
                _record_observed_owner(valid_base, only_uid)
        if valid_sel is not None:
            if confirmed_name is None:
                confirmed_name = valid_sel
                confirmed_basename = valid_base
        elif confirmed_basename is None and valid_base is not None:
            confirmed_basename = valid_base

    def _inspect_stem(stem: str) -> None:
        nonlocal has_unverified
        if stem in checked_stems:
            return
        checked_stems.add(stem)
        valid_base = _valid_freeze_record_basename(f"{stem}.json")
        if expected_uuids and valid_base is not None:
            tainted_owners = idx.tainted_basename_owners.get(valid_base)
            if tainted_owners and tainted_owners.isdisjoint(expected_uuids):
                return
            known_owner = owners_map.get(valid_base)
            if known_owner is not None and known_owner not in expected_uuids:
                exists, rec_uuid, read_error = _lookup_x86sim_freeze_record(
                    paths, stem, freeze_index=idx
                )
                # F7b: Scope unresolved/damaged records known to belong to another UUID even when
                # reached via a reused live display name; never skip fresh verified records so
                # reassignment to expected_uuids is still detected.
                if (exists or read_error) and (read_error or rec_uuid is None):
                    return
        confirmed, unverified = _x86sim_freeze_record_matches(
            paths, stem, expected_uuids, freeze_index=idx
        )
        if confirmed:
            _record_confirmed(stem)
        elif unverified:
            has_unverified = True
            if valid_base is not None:
                if valid_base not in tracked_unresolved:
                    tracked_unresolved.append(valid_base)
                exists_u, rec_uuid_u, read_err_u = _lookup_x86sim_freeze_record(
                    paths, stem, freeze_index=idx
                )
                if (
                    exists_u
                    and not read_err_u
                    and rec_uuid_u is not None
                    and rec_uuid_u in expected_uuids
                ):
                    _record_observed_owner(valid_base, rec_uuid_u)
                elif len(expected_uuids) == 1 and owners_map.get(valid_base) in expected_uuids:
                    only_uid = next(iter(expected_uuids))
                    owned_by_expected.add(valid_base)
                    _record_observed_owner(valid_base, only_uid)

    prior_basenames, prior_overflow = _merge_tracked_freeze_basenames(
        (
            f"{prior_freeze_record_name}.json" if prior_freeze_record_name is not None else None,
            prior_freeze_record_basename,
        ),
        prior_tracked_freeze_basenames,
        max_items=None,
    )
    if prior_overflow:
        has_unverified = True
    # Inspect persisted references BEFORE newly discovered live-name references so stored
    # damaged records stay ahead of new ones and are never evicted by the output cap.
    for prior_base in prior_basenames:
        prior_stem = prior_base[:-5]
        # Only deduplicate indexed reads. An earlier live-name miss during a
        # partial scan cannot retire a stored reference to the same file.
        if prior_stem in idx.by_name:
            _inspect_stem(prior_stem)
        elif idx.scan_incomplete:
            has_unverified = True
            if prior_base not in tracked_unresolved:
                tracked_unresolved.append(prior_base)
            if len(expected_uuids) == 1 and owners_map.get(prior_base) in expected_uuids:
                only_uid = next(iter(expected_uuids))
                owned_by_expected.add(prior_base)
                _record_observed_owner(prior_base, only_uid)

    for name in check_names:
        _inspect_stem(name)

    uuid_confirmed, uuid_unverified, confirmed_name, confirmed_basename = (
        _collect_x86sim_uuid_freeze_evidence(
            idx,
            expected_uuids,
            tracked_verified=tracked_verified,
            tracked_unresolved=tracked_unresolved,
            owned_by_expected=owned_by_expected,
            record_observed_owner=_record_observed_owner,
            confirmed_name=confirmed_name,
            confirmed_basename=confirmed_basename,
        )
    )
    if uuid_confirmed:
        has_confirmed = True
    if uuid_unverified:
        has_unverified = True
    if idx.intent_scan_incomplete:
        has_confirmed = False
        confirmed_name = None
        confirmed_basename = None
        has_unverified = True
    elif idx.scan_incomplete and not has_confirmed:
        has_unverified = True

    tracked_basenames, tracked_overflow = _merge_tracked_freeze_basenames(
        tracked_unresolved,
        (confirmed_basename,),
        tracked_verified,
    )
    has_any_damaged_in_dir = any(
        (ex or err) and not val for ex, val, _ruid, err in idx.by_name.values()
    )
    persisted_overflow = bool(
        prior_overflow
        or tracked_overflow
        or (
            prior_tracked_freeze_overflow
            and (idx.scan_incomplete or idx.intent_scan_incomplete or has_any_damaged_in_dir)
        )
    )
    if persisted_overflow:
        has_unverified = True
    observed_owners = tuple(
        sorted(
            (base, uid)
            for base, uid in observed_owners_map.items()
            if uid is not None and base in tracked_basenames
        )
    )
    return _X86SimFreezeCheckResult(
        confirmed=has_confirmed,
        unverified=has_unverified,
        confirmed_name=confirmed_name,
        confirmed_basename=confirmed_basename,
        tracked_basenames=tracked_basenames,
        unresolved_basenames=tuple(b for b in tracked_unresolved if b in tracked_basenames),
        owned_basenames=tuple(b for b in tracked_basenames if b in owned_by_expected),
        owner_uuid=next(iter(expected_uuids)) if len(expected_uuids) == 1 else None,
        observed_owners=observed_owners,
        checked_uuids=expected_uuids,
        overflow=persisted_overflow,
    )


def _has_x86sim_freeze_record(paths: SimboxPaths, device_name: str) -> bool:
    return _inspect_x86sim_freeze_record(paths, device_name)[0]


def _filter_tracked_basenames_for_uuids(
    prior_tracked: Iterable[str],
    prior_owners: Mapping[str, str],
    allowed_uuids: frozenset[str],
) -> tuple[str, ...]:
    """Return prior tracked basenames relevant to ``allowed_uuids`` (unscoped or matching owner)."""
    if not prior_owners:
        return tuple(prior_tracked)
    filtered: list[str] = []
    for base in prior_tracked:
        owner = prior_owners.get(base)
        if owner is None or owner in allowed_uuids:
            filtered.append(base)
    return tuple(filtered)


def _filter_tracked_owners(
    owners: Iterable[tuple[str, str]],
    allowed_basenames: Iterable[str],
    *,
    allowed_uuids: frozenset[str] | None = None,
) -> tuple[tuple[str, str], ...]:
    """Keep valid ``(basename, uuid)`` owner entries present in ``allowed_basenames``."""
    allowed_base_set = set(allowed_basenames)
    dedup: dict[str, str] = {}
    for base, uid in owners:
        if base not in allowed_base_set:
            continue
        norm_uid = uid.strip().lower()
        if not _is_uuid(norm_uid):
            continue
        if allowed_uuids is not None and norm_uid not in allowed_uuids:
            continue
        dedup[base] = norm_uid
    return tuple(sorted(dedup.items()))


def _merge_tracked_freeze_owners(
    basenames: Iterable[str],
    *owner_maps: Mapping[str, str | None],
) -> tuple[tuple[str, str], ...]:
    """Merge per-basename UUID owners for ``basenames``; conflicting owners become unscoped."""
    allowed = set(basenames)
    merged: dict[str, str | None] = {}
    for mapping in owner_maps:
        for base, raw_uid in mapping.items():
            if base not in allowed:
                continue
            uid = (
                raw_uid.strip().lower() if isinstance(raw_uid, str) and _is_uuid(raw_uid) else None
            )
            if base not in merged:
                merged[base] = uid
            elif merged[base] != uid:
                merged[base] = None
    return tuple(sorted((base, uid) for base, uid in merged.items() if uid is not None))


def _override_tracked_freeze_owners(
    basenames: Iterable[str],
    prior_owners: Mapping[str, str | None],
    authoritative_owners: Mapping[str, str | None],
) -> tuple[tuple[str, str], ...]:
    """Overlay fresh authoritative basename owners onto stale prior owners."""
    allowed = set(basenames)
    resolved: dict[str, str] = {}
    for base in allowed:
        if base in authoritative_owners:
            raw_uid = authoritative_owners[base]
        else:
            raw_uid = prior_owners.get(base)
        if isinstance(raw_uid, str) and _is_uuid(raw_uid):
            resolved[base] = raw_uid.strip().lower()
    return tuple(sorted(resolved.items()))


def _normalize_live_device_state(raw_state: object, *, frozen: bool = False) -> str:
    """Map driver-reported live device state to ``running``/``frozen``/``standby``/``cold``."""
    if frozen:
        return "frozen"
    if not isinstance(raw_state, str) or not raw_state.strip():
        return "unknown"
    lower = raw_state.strip().lower()
    if lower in {"running", "booted", "started", "warm"}:
        return "running"
    if lower == "frozen":
        return "frozen"
    if lower in {"paused", "standby", "suspended", "prelaunch"}:
        return "standby"
    if lower in {"stopped", "shutdown", "off", "poweroff", "created", "cold", "missing"}:
        return "cold"
    return "unknown"


def _extract_entry_identity(
    entry: Mapping[str, Any],
    *,
    backend: BackendKind,
) -> tuple[str | None, str | None, tuple[str, ...]]:
    """Return ``(raw_uuid, normalized_uuid, non_uuid_names)`` for an inventory entry."""
    raw_uuid: str | None = None
    norm_uuid: str | None = None
    names: list[str] = []

    if backend is not BackendKind.ANDROID:
        for uuid_key in ("udid", "device_uuid", "uuid", "id", "device_id"):
            val = entry.get(uuid_key)
            if isinstance(val, str) and val.strip() and _is_uuid(val.strip()):
                raw_uuid = val.strip()
                norm_uuid = raw_uuid.lower()
                break

    for key in _NAME_ENTRY_KEYS:
        val = entry.get(key)
        if not isinstance(val, str):
            continue
        cleaned = val.strip()
        if not cleaned:
            continue
        if backend is BackendKind.ANDROID and _is_android_transient_serial(cleaned):
            continue
        if backend is not BackendKind.ANDROID and _is_uuid(cleaned):
            if raw_uuid is None and backend is not BackendKind.LINUX_X86SIM:
                raw_uuid = cleaned
                norm_uuid = cleaned.lower()
            continue
        names.append(cleaned)

    return raw_uuid, norm_uuid, _merge_aliases(names, backend=backend, max_items=None)


def _collect_inline_boot_op_id(driver: Any, data: Mapping[str, Any], op_ids: set[str]) -> bool:
    """Record inline boot ``op_id`` (distinguishing mesh job IDs); return True on conflict."""
    resolve_inline_fn = (
        getattr(driver, "resolve_boot_inline_op_id", None) if driver is not None else None
    )
    remote_inline = resolve_inline_fn(data) if callable(resolve_inline_fn) else None
    if (
        isinstance(remote_inline, tuple)
        and len(remote_inline) == 3
        and isinstance(remote_inline[0], bool)
        and isinstance(remote_inline[2], bool)
    ):
        worker_op_present, worker_op_id, pre_overwrite_conflict = remote_inline
        if pre_overwrite_conflict:
            return True
        if "did_transition" in data and worker_op_present and isinstance(worker_op_id, str):
            cleaned = worker_op_id.strip()
            if cleaned:
                op_ids.add(cleaned)
        return False
    if "did_transition" in data:
        raw_op = data.get("op_id")
        if isinstance(raw_op, str) and raw_op.strip():
            op_ids.add(raw_op.strip())
    return False


def _inspect_action_data_identity(
    data: Mapping[str, Any],
    *,
    backend: BackendKind,
    ambiguous_names: frozenset[str] = frozenset(),
    check_readiness: bool = False,
    driver: Any = None,
) -> tuple[tuple[str, ...], bool]:
    """Extract safe persistent aliases from action ``data``, reporting any identity conflict.

    For ``LINUX_X86SIM``, returns ``((), True)`` when any top-level or nested device/boot/
    transition mapping reports contradictory or malformed UUIDs, invalid/conflicting ``sim.env``
    or ``device_path`` evidence, conflicting boot operation IDs, or (when ``check_readiness``
    is True) explicit unready state (``reached_home=False``, ``home=False``, ``hung=True``, or
    non-running ``state``/``status``).
    """
    collected: list[str] = []
    if backend is not BackendKind.LINUX_X86SIM:

        def _collect_simple(mapping: Mapping[str, Any]) -> None:
            raw_uuid, _norm_uuid, names = _extract_entry_identity(mapping, backend=backend)
            if raw_uuid is not None:
                collected.append(raw_uuid)
            for name in names:
                if _normalize_alias_key(name, backend=backend) not in ambiguous_names:
                    collected.append(name)

        _collect_simple(data)
        for nested_key in ("device", "vm", "simulator"):
            nested = data.get(nested_key)
            if isinstance(nested, Mapping):
                _collect_simple(nested)
        return _merge_aliases(collected, backend=backend, max_items=None), False

    claimed_uuids: set[str] = set()
    op_ids: set[str] = set()

    def _record_op_id(raw_val: object) -> None:
        if isinstance(raw_val, str) and raw_val.strip():
            op_ids.add(raw_val.strip())

    def _collect_strict_uuid_fields(mapping: Mapping[str, Any]) -> bool:
        for uuid_key in ("udid", "device_uuid", "uuid"):
            val = mapping.get(uuid_key)
            if val is None or (isinstance(val, str) and not val.strip()):
                continue
            if not isinstance(val, str):
                return False
            uid = _extract_uuid(val.strip())
            if uid is None:
                return False
            claimed_uuids.add(uid)
        for id_key in ("id", "device_id"):
            val = mapping.get(id_key)
            if isinstance(val, str) and (uid := _extract_uuid(val.strip())) is not None:
                claimed_uuids.add(uid)
        return True

    def _has_unready_claim(mapping: Mapping[str, Any]) -> bool:
        if mapping.get("reached_home") is False:
            return True
        if mapping.get("home") is False or mapping.get("hung") is True:
            return True
        for st_key in ("state", "status"):
            raw_st = mapping.get(st_key)
            if raw_st is not None and _normalize_live_device_state(raw_st) != "running":
                return True
        return False

    def _inspect_path_fields(mapping: Mapping[str, Any]) -> bool:
        raw_id = mapping.get("id")
        expected_id = raw_id if isinstance(raw_id, str) else None
        for path_key in ("device_path", "path"):
            raw_p = mapping.get(path_key)
            if raw_p is None or (isinstance(raw_p, str) and not raw_p.strip()):
                continue
            p_status, p_uid = inspect_x86sim_device_udid_from_path(raw_p, expected_id=expected_id)
            if p_status == "invalid":
                return False
            if p_status == "ok" and p_uid is not None:
                claimed_uuids.add(p_uid)
        return True

    _record_op_id(data.get("boot_op_id"))
    if _collect_inline_boot_op_id(driver, data, op_ids):
        return (), True
    if not _collect_strict_uuid_fields(data) or not _inspect_path_fields(data):
        return (), True
    if check_readiness and _has_unready_claim(data):
        return (), True

    raw_bt = data.get("boot_transition")
    if isinstance(raw_bt, Mapping):
        _record_op_id(raw_bt.get("op_id"))
        if not _collect_strict_uuid_fields(raw_bt) or not _inspect_path_fields(raw_bt):
            return (), True
        if check_readiness and _has_unready_claim(raw_bt):
            return (), True

    raw_boot = data.get("boot")
    if isinstance(raw_boot, Mapping):
        _record_op_id(raw_boot.get("op_id"))
        if not _collect_strict_uuid_fields(raw_boot) or not _inspect_path_fields(raw_boot):
            return (), True
        if check_readiness and _has_unready_claim(raw_boot):
            return (), True

    if len(op_ids) > 1:
        return (), True

    mappings_to_check: list[Mapping[str, Any]] = [data]
    for nested_key in ("device", "vm", "simulator"):
        nested = data.get(nested_key)
        if isinstance(nested, Mapping):
            if not _collect_strict_uuid_fields(nested) or not _inspect_path_fields(nested):
                return (), True
            if check_readiness and _has_unready_claim(nested):
                return (), True
            mappings_to_check.append(nested)

    for mapping in mappings_to_check:
        normalized = _inventory_entry(mapping, backend)
        if isinstance(normalized, _InventoryConflict):
            return (), True
        raw_uuid, norm_uuid, names = _extract_entry_identity(normalized, backend=backend)
        if norm_uuid is not None:
            claimed_uuids.add(norm_uuid)
        if raw_uuid is not None:
            collected.append(raw_uuid)
        for name in names:
            if _normalize_alias_key(name, backend=backend) not in ambiguous_names:
                collected.append(name)

    if len(claimed_uuids) > 1:
        return (), True
    if len(claimed_uuids) == 1:
        only_claimed = next(iter(claimed_uuids))
        if not any(_extract_uuid(a) == only_claimed for a in collected):
            collected.append(only_claimed)
    return _merge_aliases(collected, backend=backend, max_items=None), False


def _extract_aliases_from_action_data(
    data: Mapping[str, Any],
    *,
    backend: BackendKind,
    ambiguous_names: frozenset[str] = frozenset(),
) -> tuple[str, ...]:
    """Extract safe persistent aliases from a driver action's ``data`` dict."""
    aliases, _conflict = _inspect_action_data_identity(
        data, backend=backend, ambiguous_names=ambiguous_names
    )
    return aliases


@dataclass(frozen=True)
class _InventoryConflict:
    """An inconsistent observation can block its claimants but cannot prove readiness."""

    aliases: frozenset[str]


type _InventoryEntry = Mapping[str, Any] | _InventoryConflict


def _inventory_entry(item: Mapping[str, Any], backend: BackendKind) -> _InventoryEntry:
    # Capture folder evidence once per inventory snapshot, before taking pool/freeze locks.
    row = dict(item)
    if backend is not BackendKind.LINUX_X86SIM:
        return row
    claims = {
        uid
        for key in ("udid", "device_uuid", "uuid", "id", "device_id")
        if isinstance(value := row.get(key), str) and (uid := _extract_uuid(value.strip()))
    }
    raw_id = row.get("id")
    expected_id = raw_id if isinstance(raw_id, str) else None
    env_status: str = "absent"
    folder_uid: str | None = None
    path_values = [
        val
        for key in ("path", "device_path")
        if (val := row.get(key)) is not None and (not isinstance(val, str) or val.strip())
    ]
    for raw_p in path_values:
        st_p, uid_p = inspect_x86sim_device_udid_from_path(raw_p, expected_id=expected_id)
        if st_p == "invalid":
            env_status = "invalid"
        elif st_p == "ok" and uid_p is not None:
            claims.add(uid_p)
            if env_status != "invalid":
                env_status = "ok"
                folder_uid = uid_p
    names = {
        _normalize_alias_key(value.strip(), backend=backend)
        for key in _NAME_ENTRY_KEYS
        if isinstance(value := row.get(key), str) and value.strip()
    }
    is_schema1_folder = isinstance(raw_id, str) and raw_id.startswith("device-a64-")
    primary_path = path_values[0] if path_values else None
    validated_folder = (
        validate_x86sim_device_path(primary_path, expected_id=raw_id) if is_schema1_folder else None
    )
    unverified_folder = is_schema1_folder and (
        validated_folder is None or (env_status != "ok" and bool(claims))
    )
    if (
        env_status == "invalid"
        or len(claims) > 1
        or unverified_folder
        or (not claims and any(_extract_uuid(n) for n in names))
    ):
        return _InventoryConflict(frozenset(claims | names))
    existing_dev_uuid = row.get("device_uuid")
    if (
        env_status == "ok"
        and folder_uid
        and not (
            isinstance(existing_dev_uuid, str)
            and _extract_uuid(existing_dev_uuid.strip()) is not None
        )
    ):
        row["device_uuid"] = folder_uid
    return row


def _inspect_live_device_entries(driver: Any, backend: BackendKind) -> list[_InventoryEntry] | None:
    """Call ``driver.list_devices()`` and return normalized mapping entries."""
    list_fn = getattr(driver, "list_devices", None)
    if not callable(list_fn):
        return None
    raw_devices = list_fn()
    if not isinstance(raw_devices, Sequence) or isinstance(raw_devices, (str, bytes)):
        return None
    entries: list[_InventoryEntry] = []
    for item in raw_devices:
        if isinstance(item, Mapping):
            entries.append(_inventory_entry(item, backend))
        elif hasattr(item, "to_dict") and callable(item.to_dict):
            converted = item.to_dict()
            if isinstance(converted, Mapping):
                entries.append(_inventory_entry(converted, backend))
    return entries


def _entry_live_state_with_freeze_info(
    paths: SimboxPaths,
    backend: BackendKind,
    entry: Mapping[str, Any],
    check_names: Iterable[str],
    *,
    freeze_index: _X86SimFreezeIndex | None = None,
    prior_freeze_record_name: str | None = None,
    prior_freeze_record_basename: str | None = None,
    prior_tracked_freeze_basenames: Iterable[str] = (),
    prior_tracked_freeze_owners: Mapping[str, str] | None = None,
    prior_tracked_freeze_overflow: bool = False,
    owned_basenames_out: set[str] | None = None,
    unresolved_basenames_out: set[str] | None = None,
    overflow_out: list[bool] | None = None,
) -> tuple[str, bool, str | None, str | None, tuple[str, ...]]:
    is_frozen_entry = entry.get("frozen") is True
    raw_state = entry.get("state") or entry.get("status")
    if raw_state is None and isinstance(entry.get("running"), bool):
        raw_state = "running" if entry["running"] else "stopped"
    normalized = _normalize_live_device_state(raw_state, frozen=is_frozen_entry)
    if backend is BackendKind.LINUX_X86SIM:
        entry_uuid = _extract_entry_identity(entry, backend=backend)[1]
        expected_uuids = frozenset({entry_uuid}) if entry_uuid is not None else frozenset()
        check = _check_x86sim_freeze_records(
            paths,
            check_names,
            expected_uuids,
            freeze_index=freeze_index,
            prior_freeze_record_name=prior_freeze_record_name,
            prior_freeze_record_basename=prior_freeze_record_basename,
            prior_tracked_freeze_basenames=prior_tracked_freeze_basenames,
            prior_tracked_freeze_owners=prior_tracked_freeze_owners,
            prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
        )
        if owned_basenames_out is not None and check.owned_basenames:
            owned_basenames_out.update(check.owned_basenames)
        if unresolved_basenames_out is not None and check.unresolved_basenames:
            unresolved_basenames_out.update(check.unresolved_basenames)
        if overflow_out is not None and check.overflow:
            overflow_out.append(True)
        if normalized == "cold":
            return (
                "cold",
                check.unverified,
                check.confirmed_name if check.confirmed else None,
                check.confirmed_basename if check.confirmed else None,
                check.tracked_basenames,
            )
        if normalized == "frozen":
            if check.confirmed:
                return (
                    "frozen",
                    check.unverified,
                    check.confirmed_name,
                    check.confirmed_basename,
                    check.tracked_basenames,
                )
            # CR R63 Outside #1: Driver-reported Frozen rules out a cached warm lease.
            # For a UUID-bound device without a matching local Turbo record, mark as
            # unverified so cooldowns cannot retire and reconciliation saves a non-cacheable state.
            return (
                "frozen",
                entry_uuid is not None or check.unverified,
                None,
                None,
                check.tracked_basenames,
            )
        if check.confirmed:
            return (
                "frozen",
                check.unverified,
                check.confirmed_name,
                check.confirmed_basename,
                check.tracked_basenames,
            )
        # A live but unready process neither confirms a stopped device nor
        # permits a cached grant. Legacy adapters may omit both readiness fields.
        if normalized == "unknown" or (
            normalized == "running"
            and (entry.get("home", True) is not True or entry.get("hung", False) is not False)
        ):
            return "unready", check.unverified, None, None, check.tracked_basenames
        if check.unverified:
            return "unknown", True, None, None, check.tracked_basenames
    return normalized, False, None, None, ()


def _evaluate_all_stored_uuid_candidates(
    paths: SimboxPaths,
    backend: BackendKind,
    *,
    all_candidate_uuids: set[str],
    raw_search_uuids: Sequence[str],
    non_uuid_search_terms: Sequence[str],
    parsed_entries: Sequence[tuple[Mapping[str, Any], str | None, str | None, tuple[str, ...]]],
    has_stable_cool_identity: bool,
    freeze_index: _X86SimFreezeIndex | None = None,
    prior_freeze_record_name: str | None = None,
    prior_freeze_record_basename: str | None = None,
    prior_tracked_freeze_basenames: Iterable[str] = (),
    prior_tracked_freeze_owners: Mapping[str, str] | None = None,
    prior_tracked_freeze_overflow: bool = False,
    candidate_owners_out: dict[str, str | None] | None = None,
    candidate_unresolved_out: set[str] | None = None,
    overflow_out: list[bool] | None = None,
) -> tuple[bool, bool, tuple[str, ...]]:
    """Return ``(all_stored_uuids_cooled, any_unverified_freeze, tracked_basenames)``."""
    uuid_to_entries: dict[
        str, list[tuple[Mapping[str, Any], str | None, str | None, tuple[str, ...]]]
    ] = {}
    for item in parsed_entries:
        if item[2] is not None and item[2] in all_candidate_uuids:
            uuid_to_entries.setdefault(item[2], []).append(item)
    raw_uuids_by_norm: dict[str, list[str]] = {}
    for raw_u in raw_search_uuids:
        norm_u = _extract_uuid(raw_u)
        if norm_u is not None:
            raw_uuids_by_norm.setdefault(norm_u, []).append(raw_u)

    owners_map = dict(prior_tracked_freeze_owners) if prior_tracked_freeze_owners else {}
    all_cooled = has_stable_cool_identity
    any_unverified = False
    unresolved_groups: list[tuple[str, ...]] = []
    verified_groups: list[tuple[str, ...]] = []
    for cand_uuid in sorted(all_candidate_uuids):
        cand_allowed = frozenset({cand_uuid})
        cand_prior_tracked = _filter_tracked_basenames_for_uuids(
            prior_tracked_freeze_basenames, owners_map, cand_allowed
        )
        cand_prior_name = (
            prior_freeze_record_name
            if (
                prior_freeze_record_name is not None
                and owners_map.get(f"{prior_freeze_record_name}.json") in (None, cand_uuid)
            )
            else None
        )
        cand_prior_basename = (
            prior_freeze_record_basename
            if (
                prior_freeze_record_basename is not None
                and owners_map.get(prior_freeze_record_basename) in (None, cand_uuid)
            )
            else None
        )
        cand_entries = uuid_to_entries.get(cand_uuid, ())
        if cand_entries:
            for entry_c, raw_u_c, _norm_u_c, names_c in cand_entries:
                entry_ids_c: list[str] = [*([] if raw_u_c is None else [raw_u_c]), *names_c]
                if backend is BackendKind.LINUX_X86SIM:
                    entry_ids_c.extend(raw_uuids_by_norm.get(cand_uuid, ()))
                    entry_ids_c.append(cand_uuid)
                    entry_ids_c.extend(non_uuid_search_terms)
                entry_owned_c: set[str] = set()
                entry_unres_c: set[str] = set()
                st_c, unv_c, _name_c, _base_c, tracked_c = _entry_live_state_with_freeze_info(
                    paths,
                    backend,
                    entry_c,
                    entry_ids_c,
                    freeze_index=freeze_index,
                    prior_freeze_record_name=cand_prior_name,
                    prior_freeze_record_basename=cand_prior_basename,
                    prior_tracked_freeze_basenames=cand_prior_tracked,
                    prior_tracked_freeze_owners=owners_map,
                    prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
                    owned_basenames_out=entry_owned_c,
                    unresolved_basenames_out=entry_unres_c,
                    overflow_out=overflow_out,
                )
                if tracked_c:
                    if entry_unres_c:
                        unresolved_groups.append(tuple(b for b in tracked_c if b in entry_unres_c))
                        if candidate_unresolved_out is not None:
                            candidate_unresolved_out.update(entry_unres_c)
                    verified_groups.append(tuple(b for b in tracked_c if b not in entry_unres_c))
                    if candidate_owners_out is not None:
                        for base_c in tracked_c:
                            cand_owner = cand_uuid if base_c in entry_owned_c else None
                            if base_c not in candidate_owners_out:
                                candidate_owners_out[base_c] = cand_owner
                            elif candidate_owners_out[base_c] != cand_owner:
                                candidate_owners_out[base_c] = None
                if unv_c:
                    any_unverified = True
                if st_c not in _COOLED_STATES:
                    all_cooled = False
        elif backend is BackendKind.LINUX_X86SIM:
            absent_names = [
                *raw_uuids_by_norm.get(cand_uuid, ()),
                cand_uuid,
                *non_uuid_search_terms,
            ]
            absent_check = _check_x86sim_freeze_records(
                paths,
                absent_names,
                frozenset({cand_uuid}),
                freeze_index=freeze_index,
                prior_freeze_record_name=cand_prior_name,
                prior_freeze_record_basename=cand_prior_basename,
                prior_tracked_freeze_basenames=cand_prior_tracked,
                prior_tracked_freeze_owners=owners_map,
                prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
            )
            if absent_check.overflow and overflow_out is not None:
                overflow_out.append(True)
            if absent_check.tracked_basenames:
                absent_unres = set(absent_check.unresolved_basenames)
                if absent_unres:
                    unresolved_groups.append(
                        tuple(b for b in absent_check.tracked_basenames if b in absent_unres)
                    )
                    if candidate_unresolved_out is not None:
                        candidate_unresolved_out.update(absent_unres)
                verified_groups.append(
                    tuple(b for b in absent_check.tracked_basenames if b not in absent_unres)
                )
                if candidate_owners_out is not None:
                    absent_owned = set(absent_check.owned_basenames)
                    for base_a in absent_check.tracked_basenames:
                        cand_owner = cand_uuid if base_a in absent_owned else None
                        if base_a not in candidate_owners_out:
                            candidate_owners_out[base_a] = cand_owner
                        elif candidate_owners_out[base_a] != cand_owner:
                            candidate_owners_out[base_a] = None
            if absent_check.unverified:
                any_unverified = True
                all_cooled = False
    merged_tracked, tracked_overflow = _merge_tracked_freeze_basenames(
        *unresolved_groups,
        *verified_groups,
    )
    if tracked_overflow:
        any_unverified = True
        all_cooled = False
        if overflow_out is not None:
            overflow_out.append(True)
    return all_cooled and not any_unverified, any_unverified, merged_tracked


def _entry_live_state(
    paths: SimboxPaths,
    backend: BackendKind,
    entry: Mapping[str, Any],
    check_names: Iterable[str],
) -> str:
    return _entry_live_state_with_freeze_info(paths, backend, entry, check_names)[0]


def _extract_live_android_serials(mapping: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract live transient Android serials (e.g. ``emulator-5554``) for current-op guarding."""
    serials: list[str] = []
    seen: set[str] = set()

    def _add(val: object) -> None:
        if not isinstance(val, str):
            return
        cleaned = val.strip()
        if not cleaned or not _is_android_transient_serial(cleaned):
            return
        key = cleaned.lower()
        if key not in seen:
            seen.add(key)
            serials.append(cleaned)

    for key in ("serial", "id", "device_id", "adb_serial"):
        _add(mapping.get(key))
    raw_serials = mapping.get("serials")
    if isinstance(raw_serials, Sequence) and not isinstance(raw_serials, (str, bytes)):
        for item in raw_serials:
            _add(item)
    for nested_key in ("device", "vm", "simulator"):
        nested = mapping.get(nested_key)
        if isinstance(nested, Mapping):
            for key in ("serial", "id", "device_id", "adb_serial"):
                _add(nested.get(key))
            nested_serials = nested.get("serials")
            if isinstance(nested_serials, Sequence) and not isinstance(
                nested_serials, (str, bytes)
            ):
                for item in nested_serials:
                    _add(item)
    return tuple(serials)


def _simlock_resource_is_android_serial(resource: str) -> bool:
    suffix = resource.split(":", 1)[1] if ":" in resource else resource
    return _is_android_transient_serial(suffix)


def _check_x86sim_cached_grant_freeze(
    paths: SimboxPaths,
    slot: WarmPoolSlot,
    *,
    clean_name: str,
    merged_guard: Sequence[str],
    lock_acquired: bool,
) -> _X86SimFreezeCheckResult:
    """Check x86sim freeze evidence under ``.freeze.lock`` before granting a cached lease."""
    if not lock_acquired:
        return _X86SimFreezeCheckResult(
            confirmed=False,
            unverified=True,
            tracked_basenames=slot.tracked_freeze_record_basenames,
            overflow=slot.tracked_freeze_records_overflow,
        )
    idx = _build_x86sim_freeze_index(paths)
    check_names = _merge_aliases(
        (clean_name,),
        slot.all_aliases(),
        merged_guard,
        backend=BackendKind.LINUX_X86SIM,
        max_items=None,
    )
    direct_uuid = _extract_uuid(clean_name)
    expected_uuids = (
        frozenset({direct_uuid})
        if direct_uuid is not None
        else frozenset(u for a in check_names if (u := _extract_uuid(a)) is not None)
    )
    owners_map = dict(slot.tracked_freeze_record_owners)
    scoped_tracked = (
        _filter_tracked_basenames_for_uuids(
            slot.tracked_freeze_record_basenames, owners_map, expected_uuids
        )
        if expected_uuids
        else slot.tracked_freeze_record_basenames
    )
    scoped_name = (
        slot.freeze_record_name
        if (
            slot.freeze_record_name is not None
            and (
                not expected_uuids
                or owners_map.get(f"{slot.freeze_record_name}.json") in (None, *expected_uuids)
            )
        )
        else None
    )
    scoped_basename = (
        slot.freeze_record_basename
        if (
            slot.freeze_record_basename is not None
            and (
                not expected_uuids
                or owners_map.get(slot.freeze_record_basename) in (None, *expected_uuids)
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
        prior_tracked_freeze_overflow=slot.tracked_freeze_records_overflow,
    )


def _match_parsed_inventory_entries(
    parsed_entries: Sequence[tuple[Mapping[str, Any], str | None, str | None, tuple[str, ...]]],
    *,
    backend: BackendKind,
    direct_uuid: str | None,
    search_uuids: set[str | None],
    search_keys: set[str],
) -> list[tuple[Mapping[str, Any], str | None, str | None, tuple[str, ...]]]:
    """Select inventory rows matching the requested UUID or display-name search terms."""
    matched: list[tuple[Mapping[str, Any], str | None, str | None, tuple[str, ...]]] = []
    if direct_uuid is not None and backend is not BackendKind.ANDROID:
        for item in parsed_entries:
            if item[2] is not None and item[2] == direct_uuid:
                matched.append(item)
    elif search_uuids and backend is not BackendKind.ANDROID:
        for item in parsed_entries:
            if item[2] is not None and item[2] in search_uuids:
                matched.append(item)
    else:
        for item in parsed_entries:
            _entry, _ruuid, nuuid, names = item
            if nuuid is not None and nuuid in search_keys:
                matched.append(item)
                continue
            if any(_normalize_alias_key(n, backend=backend) in search_keys for n in names):
                matched.append(item)
    return matched


def _probe_live_device(
    paths: SimboxPaths,
    backend: BackendKind,
    device_name: str,
    driver: Any,
    *,
    entries: Sequence[_InventoryEntry] | None = None,
    match_aliases: Iterable[str] = (),
    evaluate_all_stored_uuids: bool = False,
    freeze_index: _X86SimFreezeIndex | None = None,
    prior_freeze_record_name: str | None = None,
    prior_freeze_record_basename: str | None = None,
    prior_tracked_freeze_basenames: Iterable[str] = (),
    prior_tracked_freeze_owners: Mapping[str, str] | None = None,
    prior_tracked_freeze_overflow: bool = False,
) -> _LiveDeviceProbe:
    """Probe live driver inventory with disambiguated display-name and Android-serial handling."""
    direct_uuid = _extract_uuid(device_name) if backend is not BackendKind.ANDROID else None
    raw_direct_uuid = device_name if direct_uuid is not None else None
    search_terms = _merge_aliases(
        (device_name,),
        match_aliases,
        backend=backend,
        max_items=None,
    )
    raw_search_uuids = (
        [t for t in search_terms if _is_uuid(t)] if backend is not BackendKind.ANDROID else []
    )
    non_uuid_search_terms = (
        tuple(t for t in search_terms if not _is_uuid(t))
        if backend is not BackendKind.ANDROID
        else ()
    )
    search_uuids = {_extract_uuid(t) for t in raw_search_uuids}
    # CodeRabbit R5 #1: Retain a uniquely verified UUID from stored aliases even when live
    # inventory probing fails or driver omits list_devices().
    stored_unique_uuid = direct_uuid or (
        next(iter(search_uuids)) if len(search_uuids) == 1 else None
    )
    stored_raw_unique_uuid = raw_direct_uuid or (
        raw_search_uuids[0] if len(search_uuids) == 1 and raw_search_uuids else None
    )
    error_guard = _merge_aliases(
        (device_name,),
        raw_search_uuids,
        backend=backend,
        preserve_primary=device_name,
        max_items=None,
    )

    raw_entries = entries
    if raw_entries is None and driver is not None:
        try:
            raw_entries = _inspect_live_device_entries(driver, backend)
        except (SimboxError, OSError) as exc:
            error_persistent = _merge_aliases(
                (device_name,),
                raw_search_uuids,
                backend=backend,
                preserve_primary=device_name,
                preferred_uuid=stored_unique_uuid,
                strict_priority_limit=False,
            )
            return _LiveDeviceProbe(
                live_state="unknown",
                entry=None,
                persistent_aliases=error_persistent,
                guard_aliases=error_guard,
                canonical_uuid=stored_unique_uuid,
                ambiguous_display_name=False,
                raw_canonical_uuid=stored_raw_unique_uuid,
                probe_error=sanitize_detail(str(exc)) or type(exc).__name__,
            )

    x86_freeze_index = (
        freeze_index
        if freeze_index is not None
        else (_build_x86sim_freeze_index(paths) if backend is BackendKind.LINUX_X86SIM else None)
    )

    if raw_entries is None:
        raw_owners_map = dict(prior_tracked_freeze_owners) if prior_tracked_freeze_owners else {}
        primary_expected_uuids = (
            frozenset({direct_uuid})
            if direct_uuid is not None
            else frozenset(u for u in search_uuids if u is not None)
        )
        raw_prior_tracked = (
            _filter_tracked_basenames_for_uuids(
                prior_tracked_freeze_basenames, raw_owners_map, primary_expected_uuids
            )
            if primary_expected_uuids
            else prior_tracked_freeze_basenames
        )
        raw_prior_name = (
            prior_freeze_record_name
            if (
                prior_freeze_record_name is not None
                and (
                    not primary_expected_uuids
                    or raw_owners_map.get(f"{prior_freeze_record_name}.json")
                    in (None, *primary_expected_uuids)
                )
            )
            else None
        )
        raw_prior_basename = (
            prior_freeze_record_basename
            if (
                prior_freeze_record_basename is not None
                and (
                    not primary_expected_uuids
                    or raw_owners_map.get(prior_freeze_record_basename)
                    in (None, *primary_expected_uuids)
                )
            )
            else None
        )
        raw_check = (
            _check_x86sim_freeze_records(
                paths,
                (device_name, *non_uuid_search_terms),
                primary_expected_uuids,
                freeze_index=x86_freeze_index,
                prior_freeze_record_name=raw_prior_name,
                prior_freeze_record_basename=raw_prior_basename,
                prior_tracked_freeze_basenames=raw_prior_tracked,
                prior_tracked_freeze_owners=raw_owners_map,
                prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
            )
            if backend is BackendKind.LINUX_X86SIM
            else _X86SimFreezeCheckResult(confirmed=False, unverified=False)
        )
        raw_owners_out = _override_tracked_freeze_owners(
            raw_check.tracked_basenames,
            raw_owners_map,
            dict(raw_check.observed_owners),
        )
        frozen_state = "frozen" if raw_check.confirmed else "unknown"
        error_persistent = _merge_aliases(
            (device_name,),
            raw_search_uuids,
            backend=backend,
            preserve_primary=device_name,
            preferred_uuid=stored_unique_uuid,
            strict_priority_limit=False,
        )
        # CodeRabbit R6 verification reply (PRRC_kwDOWLcHvc8AAAABJGjVSg): When list_devices() is
        # missing or returns a non-sequence, mark probe_error so mac-native fails closed without a
        # verified UUID instead of falling back to display-name dispatch!
        return _LiveDeviceProbe(
            live_state=frozen_state,
            entry=None,
            persistent_aliases=error_persistent,
            guard_aliases=error_guard,
            canonical_uuid=stored_unique_uuid,
            ambiguous_display_name=False,
            raw_canonical_uuid=stored_raw_unique_uuid,
            unverified_freeze_record=raw_check.unverified,
            verified_freeze_record_name=raw_check.confirmed_name,
            verified_freeze_record_basename=raw_check.confirmed_basename,
            tracked_freeze_record_basenames=raw_check.tracked_basenames,
            tracked_freeze_record_owners=raw_owners_out,
            tracked_freeze_records_overflow=raw_check.overflow,
            probe_error="inventory unavailable (driver does not expose a usable list_devices())",
        )

    parsed_entries: list[tuple[Mapping[str, Any], str | None, str | None, tuple[str, ...]]] = []
    name_to_ids: dict[str, set[str]] = {}
    search_keys = {_normalize_alias_key(t, backend=backend) for t in search_terms}
    for idx, entry in enumerate(raw_entries):
        if isinstance(entry, _InventoryConflict):
            if entry.aliases.isdisjoint(search_keys):
                continue
            return _LiveDeviceProbe(
                live_state="unknown",
                entry=None,
                persistent_aliases=error_guard,
                guard_aliases=search_terms,
                canonical_uuid=None,
                ambiguous_display_name=True,
                identity_conflict=True,
                probe_error="conflicting or unverified x86sim inventory identity",
            )
        raw_uuid, norm_uuid, names = _extract_entry_identity(entry, backend=backend)
        parsed_entries.append((entry, raw_uuid, norm_uuid, names))
        distinct_id = norm_uuid or f"__entry_{idx}"
        for name in names:
            name_to_ids.setdefault(_normalize_alias_key(name, backend=backend), set()).add(
                distinct_id
            )

    ambiguous_names = frozenset(k for k, ids in name_to_ids.items() if len(ids) > 1)

    # CodeRabbit R3 #1, R10 #1, R23 #3 & R24 #2:
    # - When the caller explicitly requests a UUID (direct_uuid is not None, non-Android), ALWAYS
    #   derive the row's primary live_state, entry, canonical_uuid, inventory_confirmed_uuid,
    #   persistent_aliases, and ambiguous_display_name strictly from direct_uuid ONLY! Never mix
    #   another stored candidate UUID B's state into A's readiness.
    # - SEPARATELY, when evaluate_all_stored_uuids=True (reconciliation only), compute
    #   all_candidates_cooled across EVERY stored candidate UUID (search_uuids | {direct_uuid})
    #   from the same inventory snapshot so pending/interrupted cooldowns clear iff ALL stored
    #   candidates are cooled.
    # - When a display-name slot already has stored UUID(s), search only those stored UUIDs so
    #   display-name reuse never hijacks a different UUID.
    all_candidate_uuids: set[str] = (
        {u for u in search_uuids if u is not None}
        | ({direct_uuid} if direct_uuid is not None else set())
        if backend is not BackendKind.ANDROID
        else set()
    )
    eval_all_uuids = (
        evaluate_all_stored_uuids
        and backend is not BackendKind.ANDROID
        and bool(all_candidate_uuids)
    )
    matched = _match_parsed_inventory_entries(
        parsed_entries,
        backend=backend,
        direct_uuid=direct_uuid,
        search_uuids=search_uuids,
        search_keys=search_keys,
    )

    # Detect whether caller addressed a mutable display name that now belongs to a DIFFERENT
    # UUID in live inventory (CodeRabbit R4 #2).
    name_reassigned_to_other_uuid = False
    if direct_uuid is None and search_uuids and backend is not BackendKind.ANDROID:
        dev_key = _normalize_alias_key(device_name, backend=backend)
        for _entry, _ruuid, nuuid, names in parsed_entries:
            if (
                nuuid is not None
                and nuuid not in search_uuids
                and any(_normalize_alias_key(n, backend=backend) == dev_key for n in names)
            ):
                name_reassigned_to_other_uuid = True
                break

    # CodeRabbit R16 #6, R17 #4, R19 #6, R23 #3 & R24 #2:
    # - On UUID-capable simulator backends, a mutable display name alone (neither explicit UUID
    #   nor recorded slot UUID) CANNOT prove cooling completed.
    # - When an explicit-UUID slot ALSO stores additional candidate UUIDs and ONLY direct_uuid
    #   was probed (not eval_all_uuids), remaining stored candidates were unchecked and MUST NOT
    #   mark all_candidates_cooled=True!
    # - When eval_all_uuids is True, evaluate cooldown completion independently across ALL stored
    #   candidate UUIDs without altering primary direct_uuid readiness.
    has_stable_cool_identity = (
        backend not in _UUID_SIMULATOR_BACKENDS or direct_uuid is not None or bool(search_uuids)
    )
    probe_missed_stored_uuids = (
        not eval_all_uuids
        and direct_uuid is not None
        and backend is not BackendKind.ANDROID
        and bool(search_uuids - {direct_uuid})
    )
    has_complete_cool_coverage = has_stable_cool_identity and not probe_missed_stored_uuids
    prior_owners_map = dict(prior_tracked_freeze_owners) if prior_tracked_freeze_owners else {}
    all_stored_uuids_cooled: bool | None = None
    any_candidate_unverified_freeze = False
    candidate_tracked_basenames: tuple[str, ...] = ()
    candidate_owners_out: dict[str, str | None] = {}
    candidate_unresolved_out: set[str] = set()
    candidate_overflow_flags: list[bool] = []
    if eval_all_uuids:
        (
            all_stored_uuids_cooled,
            any_candidate_unverified_freeze,
            candidate_tracked_basenames,
        ) = _evaluate_all_stored_uuid_candidates(
            paths,
            backend,
            all_candidate_uuids=all_candidate_uuids,
            raw_search_uuids=raw_search_uuids,
            non_uuid_search_terms=non_uuid_search_terms,
            parsed_entries=parsed_entries,
            has_stable_cool_identity=has_stable_cool_identity,
            freeze_index=x86_freeze_index,
            prior_freeze_record_name=prior_freeze_record_name,
            prior_freeze_record_basename=prior_freeze_record_basename,
            prior_tracked_freeze_basenames=prior_tracked_freeze_basenames,
            prior_tracked_freeze_owners=prior_owners_map,
            prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
            candidate_owners_out=candidate_owners_out,
            candidate_unresolved_out=candidate_unresolved_out,
            overflow_out=candidate_overflow_flags,
        )

    if not matched:
        absent_primary_owners: dict[str, str | None] = {}
        if eval_all_uuids and direct_uuid is None and len(all_candidate_uuids) > 1:
            # Every stored candidate UUID and display alias was already evaluated per-UUID in
            # _evaluate_all_stored_uuid_candidates; do not treat one candidate's verified freeze
            # file as unverified against the combined multi-UUID set.
            absent_primary_check = _X86SimFreezeCheckResult(confirmed=False, unverified=False)
        else:
            primary_expected_uuids = (
                frozenset({direct_uuid})
                if direct_uuid is not None
                else frozenset(u for u in search_uuids if u is not None)
            )
            absent_prior_tracked = (
                _filter_tracked_basenames_for_uuids(
                    prior_tracked_freeze_basenames, prior_owners_map, primary_expected_uuids
                )
                if primary_expected_uuids
                else prior_tracked_freeze_basenames
            )
            absent_prior_name = (
                prior_freeze_record_name
                if (
                    prior_freeze_record_name is not None
                    and (
                        not primary_expected_uuids
                        or prior_owners_map.get(f"{prior_freeze_record_name}.json")
                        in (None, *primary_expected_uuids)
                    )
                )
                else None
            )
            absent_prior_basename = (
                prior_freeze_record_basename
                if (
                    prior_freeze_record_basename is not None
                    and (
                        not primary_expected_uuids
                        or prior_owners_map.get(prior_freeze_record_basename)
                        in (None, *primary_expected_uuids)
                    )
                )
                else None
            )
            absent_primary_names: list[str] = [device_name]
            if direct_uuid is not None:
                absent_primary_names.extend(
                    u for u in raw_search_uuids if _extract_uuid(u) == direct_uuid
                )
                absent_primary_names.append(direct_uuid)
            else:
                absent_primary_names.extend(raw_search_uuids)
            absent_primary_names.extend(non_uuid_search_terms)
            absent_primary_check = (
                _check_x86sim_freeze_records(
                    paths,
                    absent_primary_names,
                    primary_expected_uuids,
                    freeze_index=x86_freeze_index,
                    prior_freeze_record_name=absent_prior_name,
                    prior_freeze_record_basename=absent_prior_basename,
                    prior_tracked_freeze_basenames=absent_prior_tracked,
                    prior_tracked_freeze_owners=prior_owners_map,
                    prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
                )
                if backend is BackendKind.LINUX_X86SIM
                else _X86SimFreezeCheckResult(confirmed=False, unverified=False)
            )
            if len(primary_expected_uuids) == 1:
                only_primary_uid = next(iter(primary_expected_uuids))
                absent_owned = set(absent_primary_check.owned_basenames)
                for base_p in absent_primary_check.tracked_basenames:
                    absent_primary_owners[base_p] = (
                        only_primary_uid if base_p in absent_owned else None
                    )
        absent_primary_unres = set(absent_primary_check.unresolved_basenames)
        combined_absent_tracked, absent_tracked_overflow = _merge_tracked_freeze_basenames(
            tuple(b for b in absent_primary_check.tracked_basenames if b in absent_primary_unres),
            tuple(b for b in candidate_tracked_basenames if b in candidate_unresolved_out),
            tuple(
                b for b in absent_primary_check.tracked_basenames if b not in absent_primary_unres
            ),
            tuple(b for b in candidate_tracked_basenames if b not in candidate_unresolved_out),
        )
        combined_absent_owners = _merge_tracked_freeze_owners(
            combined_absent_tracked,
            absent_primary_owners,
            candidate_owners_out,
        )
        unverified_freeze = (
            absent_primary_check.unverified
            or any_candidate_unverified_freeze
            or absent_tracked_overflow
        )
        frozen_state = "frozen" if absent_primary_check.confirmed else "cold"
        preserved_uuids = raw_search_uuids if backend is not BackendKind.ANDROID else []
        fallback_persistent = _merge_aliases(
            (device_name,),
            preserved_uuids,
            backend=backend,
            preserve_primary=device_name,
            preferred_uuid=stored_unique_uuid,
            strict_priority_limit=False,
        )
        # If caller addressed a display name (not a UUID) whose old UUID vanished, include any
        # live device currently reusing that display name ONLY in guard_aliases so cooling by
        # display name still checks leases on the current bearer without contaminating state!
        reused_name_ids: list[str] = []
        if direct_uuid is None and search_uuids and backend is not BackendKind.ANDROID:
            dev_key = _normalize_alias_key(device_name, backend=backend)
            for _entry, ruuid, _nuuid, names in parsed_entries:
                if any(_normalize_alias_key(n, backend=backend) == dev_key for n in names):
                    if ruuid is not None:
                        reused_name_ids.append(ruuid)
                    reused_name_ids.extend(names)
        fallback_guard = _merge_aliases(
            (device_name,),
            search_terms,
            preserved_uuids,
            reused_name_ids,
            backend=backend,
            preserve_primary=device_name,
            max_items=None,
        )
        fallback_uuid = (
            direct_uuid
            if reused_name_ids
            else (direct_uuid or (next(iter(search_uuids)) if len(search_uuids) == 1 else None))
        )
        fallback_raw_uuid = raw_direct_uuid or (
            preserved_uuids[0] if len(search_uuids) == 1 and preserved_uuids else None
        )
        return _LiveDeviceProbe(
            live_state=frozen_state,
            entry=None,
            persistent_aliases=fallback_persistent,
            guard_aliases=fallback_guard,
            canonical_uuid=fallback_uuid,
            ambiguous_display_name=False,
            ambiguous_names=ambiguous_names,
            raw_canonical_uuid=fallback_raw_uuid,
            name_reassigned_to_other_uuid=name_reassigned_to_other_uuid,
            all_candidates_cooled=(
                not unverified_freeze
                and (
                    all_stored_uuids_cooled
                    if all_stored_uuids_cooled is not None
                    else has_complete_cool_coverage
                )
            ),
            unverified_freeze_record=unverified_freeze,
            verified_freeze_record_name=absent_primary_check.confirmed_name,
            verified_freeze_record_basename=absent_primary_check.confirmed_basename,
            tracked_freeze_record_basenames=combined_absent_tracked,
            tracked_freeze_record_owners=combined_absent_owners,
            tracked_freeze_records_overflow=bool(
                absent_primary_check.overflow
                or absent_tracked_overflow
                or bool(candidate_overflow_flags)
            ),
        )

    if len(matched) == 1:
        _first_entry, _first_raw_uuid, _first_norm_uuid, _first_names = matched[0]
        if (
            _first_norm_uuid is not None
            and backend is not BackendKind.ANDROID
            and sum(1 for item in parsed_entries if item[2] == _first_norm_uuid) > 1
        ):
            matched = [item for item in parsed_entries if item[2] == _first_norm_uuid]

    if len(matched) == 1:
        entry, raw_uuid, norm_uuid, names = matched[0]
        canonical_uuid = norm_uuid or direct_uuid
        raw_canonical_uuid = raw_uuid or raw_direct_uuid
        live_ephemeral = (
            _extract_live_android_serials(entry) if backend is BackendKind.ANDROID else ()
        )
        # CodeRabbit R19 #1: AndroidDriver.list_devices() reports multiple running instances of an
        # AVD in ONE row with ambiguous=True, state="offline", and serials=[...]. Recognize that
        # single-row ambiguity report while preserving ALL reported serials for lease checks!
        android_row_ambiguous = backend is BackendKind.ANDROID and (
            entry.get("ambiguous") is True or len(live_ephemeral) > 1
        )
        effective_ambiguous_names = (
            ambiguous_names
            | {
                _normalize_alias_key(device_name, backend=backend),
                *(_normalize_alias_key(n, backend=backend) for n in names),
            }
            if android_row_ambiguous
            else ambiguous_names
        )
        safe_persistent: list[str] = [device_name]
        if raw_uuid is not None:
            safe_persistent.append(raw_uuid)
        for name in names:
            if _normalize_alias_key(name, backend=backend) not in effective_ambiguous_names:
                safe_persistent.append(name)
        persistent_aliases = _merge_aliases(
            safe_persistent,
            backend=backend,
            preserve_primary=device_name,
        )
        guard_aliases = _merge_aliases(
            safe_persistent,
            names,
            backend=backend,
            preserve_primary=device_name,
            max_items=None,
        )
        freeze_check_names: Iterable[str] = (
            _merge_aliases(
                guard_aliases,
                non_uuid_search_terms,
                backend=backend,
                preserve_primary=device_name,
                max_items=None,
            )
            if backend is BackendKind.LINUX_X86SIM
            else guard_aliases
        )
        primary_allowed = frozenset({canonical_uuid}) if canonical_uuid is not None else frozenset()
        primary_prior_tracked = (
            _filter_tracked_basenames_for_uuids(
                prior_tracked_freeze_basenames, prior_owners_map, primary_allowed
            )
            if primary_allowed
            else prior_tracked_freeze_basenames
        )
        primary_prior_name = (
            prior_freeze_record_name
            if (
                prior_freeze_record_name is not None
                and (
                    not primary_allowed
                    or prior_owners_map.get(f"{prior_freeze_record_name}.json")
                    in (None, canonical_uuid)
                )
            )
            else None
        )
        primary_prior_basename = (
            prior_freeze_record_basename
            if (
                prior_freeze_record_basename is not None
                and (
                    not primary_allowed
                    or prior_owners_map.get(prior_freeze_record_basename) in (None, canonical_uuid)
                )
            )
            else None
        )
        primary_owned_basenames: set[str] = set()
        primary_unresolved_basenames: set[str] = set()
        primary_overflow_flags: list[bool] = []
        (
            live_state,
            primary_unverified_freeze,
            confirmed_record_name,
            confirmed_record_basename,
            tracked_record_basenames,
        ) = _entry_live_state_with_freeze_info(
            paths,
            backend,
            entry,
            freeze_check_names,
            freeze_index=x86_freeze_index,
            prior_freeze_record_name=primary_prior_name,
            prior_freeze_record_basename=primary_prior_basename,
            prior_tracked_freeze_basenames=primary_prior_tracked,
            prior_tracked_freeze_owners=prior_owners_map,
            prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
            owned_basenames_out=primary_owned_basenames,
            unresolved_basenames_out=primary_unresolved_basenames,
            overflow_out=primary_overflow_flags,
        )
        primary_owners: dict[str, str | None] = {}
        if canonical_uuid is not None:
            for base_p in tracked_record_basenames:
                primary_owners[base_p] = (
                    canonical_uuid if base_p in primary_owned_basenames else None
                )
        combined_tracked_basenames, combined_tracked_overflow = _merge_tracked_freeze_basenames(
            tuple(b for b in tracked_record_basenames if b in primary_unresolved_basenames),
            tuple(b for b in candidate_tracked_basenames if b in candidate_unresolved_out),
            tuple(b for b in tracked_record_basenames if b not in primary_unresolved_basenames),
            tuple(b for b in candidate_tracked_basenames if b not in candidate_unresolved_out),
        )
        combined_tracked_owners = _merge_tracked_freeze_owners(
            combined_tracked_basenames,
            primary_owners,
            candidate_owners_out,
        )
        unverified_freeze = (
            primary_unverified_freeze
            or any_candidate_unverified_freeze
            or combined_tracked_overflow
        )
        return _LiveDeviceProbe(
            live_state=live_state,
            entry=entry,
            persistent_aliases=persistent_aliases,
            guard_aliases=guard_aliases,
            canonical_uuid=canonical_uuid,
            ambiguous_display_name=android_row_ambiguous,
            ambiguous_names=effective_ambiguous_names,
            live_ephemeral_aliases=live_ephemeral,
            raw_canonical_uuid=raw_canonical_uuid,
            name_reassigned_to_other_uuid=name_reassigned_to_other_uuid,
            inventory_confirmed_uuid=norm_uuid,
            all_candidates_cooled=(
                not unverified_freeze
                and (
                    all_stored_uuids_cooled
                    if all_stored_uuids_cooled is not None and live_state in _COOLED_STATES
                    else (
                        not android_row_ambiguous
                        and has_complete_cool_coverage
                        and live_state in _COOLED_STATES
                    )
                )
            ),
            unverified_freeze_record=unverified_freeze,
            verified_freeze_record_name=confirmed_record_name,
            verified_freeze_record_basename=confirmed_record_basename,
            tracked_freeze_record_basenames=combined_tracked_basenames,
            tracked_freeze_record_owners=combined_tracked_owners,
            tracked_freeze_records_overflow=bool(
                bool(primary_overflow_flags)
                or combined_tracked_overflow
                or bool(candidate_overflow_flags)
            ),
        )

    # Ambiguous display name matching multiple distinct devices: NEVER merge their UUIDs into
    # persistent_aliases, while keeping ALL candidate identifiers in guard_aliases (untruncated)
    # so cool / acquire fail closed if any candidate is leased!
    all_guard: list[str] = [device_name]
    all_ephemeral: list[str] = []
    observed_states: list[str] = []
    any_row_marked_ambiguous = False
    ambig_unverified_freeze = any_candidate_unverified_freeze
    ambig_unresolved_groups: list[tuple[str, ...]] = (
        [tuple(b for b in candidate_tracked_basenames if b in candidate_unresolved_out)]
        if candidate_unresolved_out
        else []
    )
    ambig_verified_groups: list[tuple[str, ...]] = (
        [tuple(b for b in candidate_tracked_basenames if b not in candidate_unresolved_out)]
        if candidate_tracked_basenames
        else []
    )
    ambig_owner_maps: list[Mapping[str, str | None]] = [candidate_owners_out]
    for entry, raw_uuid, norm_uuid, names in matched:
        entry_ids = [*([] if raw_uuid is None else [raw_uuid]), *names]
        all_guard.extend(entry_ids)
        if backend is BackendKind.ANDROID:
            if entry.get("ambiguous") is True:
                any_row_marked_ambiguous = True
            all_ephemeral.extend(_extract_live_android_serials(entry))
        entry_allowed = frozenset({norm_uuid}) if norm_uuid is not None else frozenset()
        entry_prior_tracked = (
            _filter_tracked_basenames_for_uuids(
                prior_tracked_freeze_basenames, prior_owners_map, entry_allowed
            )
            if entry_allowed
            else prior_tracked_freeze_basenames
        )
        entry_prior_name = (
            prior_freeze_record_name
            if (
                prior_freeze_record_name is not None
                and (
                    not entry_allowed
                    or prior_owners_map.get(f"{prior_freeze_record_name}.json") in (None, norm_uuid)
                )
            )
            else None
        )
        entry_prior_basename = (
            prior_freeze_record_basename
            if (
                prior_freeze_record_basename is not None
                and (
                    not entry_allowed
                    or prior_owners_map.get(prior_freeze_record_basename) in (None, norm_uuid)
                )
            )
            else None
        )
        entry_owned_m: set[str] = set()
        entry_unres_m: set[str] = set()
        entry_overflow_m: list[bool] = []
        st_m, unv_m, _name_m, _base_m, tracked_m = _entry_live_state_with_freeze_info(
            paths,
            backend,
            entry,
            (*entry_ids, *non_uuid_search_terms)
            if backend is BackendKind.LINUX_X86SIM
            else entry_ids,
            freeze_index=x86_freeze_index,
            prior_freeze_record_name=entry_prior_name,
            prior_freeze_record_basename=entry_prior_basename,
            prior_tracked_freeze_basenames=entry_prior_tracked,
            prior_tracked_freeze_owners=prior_owners_map,
            prior_tracked_freeze_overflow=prior_tracked_freeze_overflow,
            owned_basenames_out=entry_owned_m,
            unresolved_basenames_out=entry_unres_m,
            overflow_out=entry_overflow_m,
        )
        if entry_overflow_m:
            candidate_overflow_flags.append(True)
        if tracked_m:
            if entry_unres_m:
                ambig_unresolved_groups.append(tuple(b for b in tracked_m if b in entry_unres_m))
            ambig_verified_groups.append(tuple(b for b in tracked_m if b not in entry_unres_m))
            if norm_uuid is not None:
                ambig_owner_maps.append(
                    {b: norm_uuid if b in entry_owned_m else None for b in tracked_m}
                )
        if unv_m:
            ambig_unverified_freeze = True
        observed_states.append(st_m)

    ambig_tracked_basenames, ambig_tracked_overflow = _merge_tracked_freeze_basenames(
        *ambig_unresolved_groups,
        *ambig_verified_groups,
    )
    ambig_tracked_owners = _merge_tracked_freeze_owners(
        ambig_tracked_basenames,
        *ambig_owner_maps,
    )
    if ambig_tracked_overflow:
        ambig_unverified_freeze = True
    all_cooled = not ambig_unverified_freeze and (
        all_stored_uuids_cooled
        if (
            all_stored_uuids_cooled is not None
            and bool(observed_states)
            and all(st in _COOLED_STATES for st in observed_states)
        )
        else (
            has_complete_cool_coverage
            and not any_row_marked_ambiguous
            and bool(observed_states)
            and all(st in _COOLED_STATES for st in observed_states)
        )
    )
    if "unready" in observed_states:
        agg_state = "unready"
    elif "running" in observed_states:
        agg_state = "running"
    elif "unknown" in observed_states:
        agg_state = "unknown"
    elif "frozen" in observed_states:
        agg_state = "frozen"
    elif "standby" in observed_states:
        agg_state = "standby"
    else:
        agg_state = "cold"

    return _LiveDeviceProbe(
        live_state=agg_state,
        entry=matched[0][0],
        persistent_aliases=(device_name,),
        guard_aliases=_merge_aliases(
            all_guard,
            backend=backend,
            preserve_primary=device_name,
            max_items=None,
        ),
        canonical_uuid=None,
        ambiguous_display_name=True,
        ambiguous_names=ambiguous_names,
        live_ephemeral_aliases=tuple(dict.fromkeys(all_ephemeral)),
        all_candidates_cooled=all_cooled,
        unverified_freeze_record=ambig_unverified_freeze,
        tracked_freeze_record_basenames=ambig_tracked_basenames,
        tracked_freeze_record_owners=ambig_tracked_owners,
        tracked_freeze_records_overflow=bool(
            ambig_tracked_overflow or bool(candidate_overflow_flags)
        ),
    )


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
) -> tuple[SimlockLease, ...]:
    """Return ALL active non-expired ``simlock`` leases matching any alias or ``backend:alias``.

    Persisted/stale Android transient serials in ``aliases`` are skipped, whereas live
    current-operation serials supplied via ``extra_live_aliases`` ARE checked.
    """
    candidate_keys: set[str] = set()
    for alias in aliases:
        if not isinstance(alias, str) or not alias:
            continue
        if backend is BackendKind.ANDROID and _is_android_transient_serial(alias):
            continue
        norm_alias = _normalize_alias_key(alias, backend=backend)
        candidate_keys.add(canonical_simlock_resource_key(alias))
        candidate_keys.add(f"{backend.value}:{norm_alias}")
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
    if _is_uuid(resource):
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
            and _is_android_transient_serial(raw_alias)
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
        is_uuid = _is_uuid(clean)
        is_serial = _is_android_transient_serial(clean)
        simlock_key = canonical_simlock_resource_key(clean)
        if simlock_key in seen_canonical:
            return
        seen_canonical.add(simlock_key)
        if is_uuid or (backend is BackendKind.ANDROID and is_serial):
            slugs.append(simlock_key)
        else:
            slugs.append(clean)

    for alias in aliases:
        _add_slug(alias, allow_android_serial=False)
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
        slot_uuids = [a for a in existing_slot.all_aliases() if _is_uuid(a)]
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
            thread.join()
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


def _select_cool_operation(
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
        if not _callable_declares_kwarg(getattr(driver, "stop_device", None), "expected_serials"):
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
        if callable(stop_fn) and _callable_accepts_kwarg(stop_fn, "standby"):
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


def _slot_aliases_have_multiple_uuids(
    backend: BackendKind,
    aliases: Iterable[str],
) -> bool:
    """Return True when a non-Android alias set contains more than one distinct UUID."""
    if backend is BackendKind.ANDROID:
        return False
    return len({_extract_uuid(a) for a in aliases if _is_uuid(a)}) > 1


def _slot_aliases_uniquely_identify_uuid(
    backend: BackendKind,
    aliases: Iterable[str],
    confirmed_uuid: str | None,
    *,
    ambiguous_display_name: bool = False,
) -> bool:
    """Return True iff ``aliases`` uniquely identify ``confirmed_uuid`` (never >1 UUID)."""
    if ambiguous_display_name or confirmed_uuid is None or backend is BackendKind.ANDROID:
        return False
    norm_confirmed = _extract_uuid(confirmed_uuid)
    if norm_confirmed is None:
        return False
    stored_uuids = {_extract_uuid(a) for a in aliases if _is_uuid(a)}
    return stored_uuids == {norm_confirmed}


def _probe_uniquely_confirms_android_running(
    backend: BackendKind,
    *,
    probe_error: str | None = None,
    ambiguous_display_name: bool = False,
    live_state: str | None = None,
    live_ephemeral_aliases: Iterable[str] = (),
) -> bool:
    """Return True iff live inventory confirmed one running Android AVD with one serial (R14 #4)."""
    if backend is not BackendKind.ANDROID:
        return False
    if probe_error is not None or ambiguous_display_name or live_state != "running":
        return False
    serials = {s.lower() for s in live_ephemeral_aliases if _is_android_transient_serial(s)}
    return len(serials) == 1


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
        s.lower() for s in pre_probe.live_ephemeral_aliases if _is_android_transient_serial(s)
    }
    boot_serial_set = {s.lower() for s in post_boot_serials if _is_android_transient_serial(s)}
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


def _is_cached_grant_identity_ambiguous(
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
            and _slot_aliases_have_multiple_uuids(clean_backend, target_guard)
            and inventory_confirmed_uuid is None
        )
    uniquely_identified = (
        _slot_aliases_uniquely_identify_uuid(
            clean_backend,
            target_persistent,
            inventory_confirmed_uuid,
            ambiguous_display_name=ambiguous_display_name,
        )
        or android_identity_confirmed
    )
    return (
        _slot_aliases_have_multiple_uuids(clean_backend, target_persistent)
        or (
            _slot_aliases_have_multiple_uuids(clean_backend, target_guard)
            and not uniquely_identified
        )
        or (target_slot.identity_unresolved and not uniquely_identified)
    )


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
            if expected_x86sim_uuid is not None:
                if not callable(stop_fn) or not (
                    _callable_declares_kwarg(stop_fn, "by_uuid")
                    and _callable_declares_kwarg(stop_fn, "allow_ambiguous_cli")
                ):
                    return (
                        False,
                        previous_state,
                        "unsupported",
                        (
                            f"Refusing UUID-bound x86sim stop for {device_name!r}: driver "
                            "stop_device does not declare by_uuid and allow_ambiguous_cli support."
                        ),
                        (),
                        {"dispatched": False, "expected_uuid": expected_x86sim_uuid},
                    )
                raw = call_driver_stop_device(
                    driver,
                    expected_x86sim_uuid,
                    by_uuid=True,
                    allow_ambiguous_cli=False,
                )
            else:
                raw = call_driver_stop_device(driver, device_name, allow_ambiguous_cli=False)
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
        idx = _build_x86sim_freeze_index(paths)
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
            next_tracked, _ = _merge_tracked_freeze_basenames(
                unresolved_target,
                other_tracked,
                (slot_check.confirmed_basename,),
                slot_check.tracked_basenames,
            )
            target_owner_map: dict[str, str | None] = {
                b: (target_uuid if b in slot_owned else None) for b in slot_check.tracked_basenames
            }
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
    idx = _build_x86sim_freeze_index(paths)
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


def _plan_cached_grant(
    slot: WarmPoolSlot,
    *,
    renewing: bool,
    owner: str | None,
    lease_id: str,
    preset: str | None,
    aliases: tuple[str, ...],
    android_confirmed: bool,
    now: datetime,
    ttl: int,
) -> WarmPoolSlot:
    """Start one generation and retire all retry and recovery state from the previous one."""
    return WarmPoolSlot(
        slot_id=slot.slot_id,
        device_name=slot.device_name,
        backend=slot.backend,
        preset=slot.preset if renewing else (preset or slot.preset),
        state="leased",
        lease_owner=owner,
        lease_id=lease_id,
        lease_expires_at=_format_utc_iso(now + timedelta(seconds=ttl)),
        updated_at=_format_utc_iso(now),
        revision=slot.revision + 1,
        lease_generation=slot.lease_generation + 1,
        inventory_generation=slot.inventory_generation,
        aliases=aliases,
        identity_unresolved=renewing and not android_confirmed and slot.identity_unresolved,
    )


def _plan_blocked_grant(
    slot: WarmPoolSlot,
    check: _X86SimFreezeCheckResult,
    *,
    observed_state: str,
    observed_at: str,
    renewing: bool,
    auto_warm: bool,
) -> WarmPoolSlot:
    """A blocked renewal preserves its lease. Auto-warm gets an uncommitted observation."""
    slot_owners = dict(slot.tracked_freeze_record_owners)
    slot_uuids = {u for a in slot.all_aliases() if (u := _extract_uuid(a)) is not None}
    other_tracked = tuple(
        b
        for b in slot.tracked_freeze_record_basenames
        if (owner := slot_owners.get(b)) is not None
        and owner not in check.checked_uuids
        and (not slot_uuids or owner in slot_uuids)
    )
    if check.tracked_basenames or other_tracked:
        tracked, merge_overflow = _merge_tracked_freeze_basenames(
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
    next_owners = _override_tracked_freeze_owners(tracked, slot_owners, authoritative_owners)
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
        # Sample time after the last simlock and freeze checks, never before lock contention.
        now = datetime.now(UTC)
        lease_id = slot.lease_id if renewing and slot.lease_id else f"wpl-{secrets.token_hex(8)}"
        granted = _plan_cached_grant(
            slot,
            renewing=renewing,
            owner=clean_owner,
            lease_id=lease_id,
            preset=clean_preset,
            aliases=merged_persistent,
            android_confirmed=effective_android_confirmed,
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
        _extract_uuid(a) for s in pending_cool_slots for a in s.all_aliases() if _is_uuid(a)
    }
    required_uuids = set(pending_stored_uuids)
    for slot in active_leased_slots:
        for alias in slot.all_aliases():
            if _is_uuid(alias):
                required_uuids.add(_extract_uuid(alias))
    for extra in (target_uuid, inventory_confirmed_uuid):
        if extra is not None and _is_uuid(extra):
            required_uuids.add(_extract_uuid(extra))
    preserved_uuids = {
        _extract_uuid(a) for a in (primary_key_name, *merged_persistent) if _is_uuid(a)
    }
    if pending_stored_uuids.issubset(preserved_uuids):
        return merged_persistent, None, None
    if len(pending_cool_slots) == 1:
        candidate_aliases = pending_cool_slots[0].aliases
        candidate_uuids = {
            _extract_uuid(a) for a in (primary_key_name, *candidate_aliases) if _is_uuid(a)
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
            or _is_uuid(a)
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
        or len({_extract_uuid(a) for a in slot.all_aliases() if _is_uuid(a)}) > 1
        for slot in active_leased_slots
    )
    has_pending_ambiguous_cool = clean_backend is not BackendKind.ANDROID and any(
        (slot.cooling_pending or slot.late_cool_eligible)
        and (
            slot.identity_unresolved
            or len({_extract_uuid(a) for a in slot.all_aliases() if _is_uuid(a)}) > 1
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
        leased_stored_uuids = {_extract_uuid(a) for a in leased_target.all_aliases() if _is_uuid(a)}
        merged_persistent_uuids = {_extract_uuid(a) for a in merged_persistent if _is_uuid(a)}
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
                if foreign_serial_simlock is not None or slot_has_unresolved_identity:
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
                    {_extract_uuid(a) for a in rslot.all_aliases() if _is_uuid(a)}
                    if clean_backend is not BackendKind.ANDROID
                    else set()
                )
                merged_uuids = (
                    {_extract_uuid(a) for a in merged_persistent if _is_uuid(a)}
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
                unresolved_blocks_renewal = rslot.identity_unresolved and (
                    clean_backend is not BackendKind.ANDROID
                    or (
                        not effective_android_confirmed
                        and not android_stopped_allows_step4
                        and (allow_fast_grant or not has_driver)
                    )
                )
                is_active_legacy_unanchored_sim = (
                    clean_backend in _UUID_SIMULATOR_BACKENDS and not rslot_uuids
                )
                if (
                    unresolved_blocks_renewal
                    or is_active_legacy_unanchored_sim
                    or leased_identity_would_drop
                    or (len(rslot_uuids) > 1 and not rslot_uuids.issubset(merged_uuids))
                    or (renew_identity_ambiguous and (allow_fast_grant or not has_driver))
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
                    effective_android_confirmed=False,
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

    if clean_backend is BackendKind.PHYSICAL_IOS:
        return _physical_ios_refusal(action=action, device_name=clean_name, started=started)

    resolved_driver, is_default_builtin = _resolve_driver(
        clean_paths,
        clean_backend,
        driver=driver,
        registry=registry,
    )
    direct_uuid = _extract_uuid(clean_name) if clean_backend is not BackendKind.ANDROID else None

    # Fast-path check under lock: handles early refusals and complete-identity direct acquire /
    # renew with zero driver calls; defers incomplete-identity slots to live inventory lookup.
    with warm_pool_lock(clean_paths):
        initial_snap = _load_snapshot_locked(clean_paths)
        pre_probe_revisions: dict[str, int] = {
            s.slot_id: s.revision for s in initial_snap.slots if s.backend is clean_backend
        }
        pre_probe_inventory_generations: dict[str, int] = {
            s.slot_id: s.inventory_generation
            for s in initial_snap.slots
            if s.backend is clean_backend
        }
        fast_result, fast_slot, _known_persistent, known_guard = _evaluate_warm_or_acquire_locked(
            clean_paths,
            initial_snap,
            action=action,
            clean_name=clean_name,
            clean_backend=clean_backend,
            clean_preset=clean_preset,
            clean_owner=clean_owner,
            clean_ttl=clean_ttl,
            clean_reentrant=clean_reentrant,
            clean_auto_warm=clean_auto_warm,
            clean_dry_run=clean_dry_run,
            persistent_aliases=(clean_name,),
            guard_aliases=(clean_name,),
            target_uuid=direct_uuid,
            allow_fast_grant=False,
            has_driver=resolved_driver is not None,
            started=started,
        )
        if fast_result is not None:
            return fast_result
        if resolved_driver is None:
            slot_id = canonical_slot_id(clean_backend, clean_name)
            warn = sanitize_warning(f"No driver registered for backend {clean_backend.value!r}.")
            return WarmPoolActionResult(
                ok=False,
                action=action,
                slot_id=slot_id,
                device_name=clean_name,
                backend=clean_backend,
                state="cold",
                previous_state=fast_slot.state if fast_slot is not None else None,
                transition="unsupported",
                detail=(
                    f"Cannot {action} {clean_name!r}: no driver available for backend "
                    f"{clean_backend.value!r}."
                ),
                slot=fast_slot,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={"missing_driver": clean_backend.value, "dry_run": clean_dry_run},
            )
        if clean_dry_run and not (
            clean_owner is not None
            and (clean_backend in _ALIAS_CAPABLE_BACKENDS or clean_backend is BackendKind.ANDROID)
        ):
            target_id = (
                fast_slot.slot_id
                if fast_slot is not None
                else canonical_slot_id(clean_backend, clean_name)
            )
            target_dev = fast_slot.device_name if fast_slot is not None else clean_name
            return WarmPoolActionResult(
                ok=True,
                action=action,
                slot_id=target_id,
                device_name=target_dev,
                backend=clean_backend,
                state="leased" if clean_owner is not None else "warm",
                previous_state=fast_slot.state if fast_slot is not None else None,
                transition="dry_run",
                detail=(
                    f"Dry-run: would warm {clean_backend.value} device {target_dev!r}"
                    + (f" and lease to {clean_owner!r}" if clean_owner else "")
                ),
                slot=fast_slot,
                duration_ms=_duration_ms(started),
                data={
                    "dry_run": True,
                    "preset": clean_preset,
                    "lease_owner": clean_owner,
                    "lease_ttl_seconds": clean_ttl,
                },
            )

    # Probe live inventory OUTSIDE lock to resolve aliases and live state safely.
    probe = _probe_live_device(
        clean_paths,
        clean_backend,
        clean_name,
        resolved_driver,
        match_aliases=known_guard,
        prior_freeze_record_name=(
            fast_slot.freeze_record_name
            if fast_slot is not None and clean_backend is BackendKind.LINUX_X86SIM
            else None
        ),
        prior_freeze_record_basename=(
            fast_slot.freeze_record_basename
            if fast_slot is not None and clean_backend is BackendKind.LINUX_X86SIM
            else None
        ),
        prior_tracked_freeze_basenames=(
            fast_slot.tracked_freeze_record_basenames
            if fast_slot is not None and clean_backend is BackendKind.LINUX_X86SIM
            else ()
        ),
        prior_tracked_freeze_owners=(
            dict(fast_slot.tracked_freeze_record_owners)
            if fast_slot is not None and clean_backend is BackendKind.LINUX_X86SIM
            else None
        ),
        prior_tracked_freeze_overflow=(
            fast_slot.tracked_freeze_records_overflow
            if fast_slot is not None and clean_backend is BackendKind.LINUX_X86SIM
            else False
        ),
    )
    # Handle conflicting inventory before enforcing the persisted alias storage limit so
    # 32-alias unresolved slots still return refused_identity cleanly without raising.
    combined_persistent = (
        ()
        if probe.identity_conflict
        else _merge_aliases(
            probe.persistent_aliases,
            backend=clean_backend,
            preserve_primary=clean_name,
        )
    )
    # CodeRabbit R3 #3: Put live-probed guard aliases FIRST and pass max_items=None so the
    # 32-entry persisted alias cap can NEVER truncate identifiers from lease/simlock checks!
    combined_guard = _merge_aliases(
        probe.guard_aliases,
        known_guard,
        backend=clean_backend,
        preserve_primary=clean_name,
        max_items=None,
    )

    # Phase 1: Atomic check + exclusive slot reservation under ONE lock acquisition.
    my_op_id = f"wpop-{secrets.token_hex(8)}"
    my_pid = os.getpid()
    my_host = socket.gethostname()
    reserved = False
    target_device_name: str
    target_slot_id: str
    previous_state: str
    effective_preset: str | None
    reserved_lease_generation: int
    reserved_had_prior_lease: bool
    reserved_lease_id: str | None
    reserved_guard_aliases: tuple[str, ...]

    try:
        with warm_pool_lock(clean_paths):
            snapshot = _load_snapshot_locked(clean_paths)
            # Astra P1 #6: Fail closed if list_devices() failed while active leases exist.
            matched_pre = _find_matching_slots(
                snapshot,
                clean_backend,
                combined_guard,
                target_uuid=probe.canonical_uuid,
            )
            probe_refusal = _fail_closed_on_probe_error(
                clean_paths,
                snapshot,
                action=action,
                clean_name=clean_name,
                clean_backend=clean_backend,
                owner=clean_owner,
                existing=matched_pre[0] if matched_pre else None,
                probe=probe,
                now=datetime.now(UTC),
                started=started,
            )
            if probe_refusal is not None:
                return probe_refusal

            # Re-evaluate admission atomically with all discovered aliases & live state!
            check_result, existing_slot, final_persistent, final_guard = (
                _evaluate_warm_or_acquire_locked(
                    clean_paths,
                    snapshot,
                    action=action,
                    clean_name=clean_name,
                    clean_backend=clean_backend,
                    clean_preset=clean_preset,
                    clean_owner=clean_owner,
                    clean_ttl=clean_ttl,
                    clean_reentrant=clean_reentrant,
                    clean_auto_warm=clean_auto_warm,
                    clean_dry_run=clean_dry_run,
                    persistent_aliases=combined_persistent,
                    guard_aliases=combined_guard,
                    target_uuid=probe.canonical_uuid,
                    allow_fast_grant=True,
                    has_driver=True,
                    started=started,
                    ambiguous_names=probe.ambiguous_names,
                    ambiguous_display_name=probe.ambiguous_display_name,
                    extra_live_aliases=probe.live_ephemeral_aliases,
                    probed_live_state="cold" if probe.live_state == "unready" else probe.live_state,
                    inventory_confirmed_uuid=probe.inventory_confirmed_uuid,
                    android_identity_confirmed=_probe_uniquely_confirms_android_running(
                        clean_backend,
                        probe_error=probe.probe_error,
                        ambiguous_display_name=probe.ambiguous_display_name,
                        live_state=probe.live_state,
                        live_ephemeral_aliases=probe.live_ephemeral_aliases,
                    ),
                    probe_error=probe.probe_error,
                    pre_probe_revisions=pre_probe_revisions,
                    pre_probe_inventory_generations=pre_probe_inventory_generations,
                )
            )
            if check_result is not None:
                return check_result

            dispatch_device_name, dispatch_refusal = _resolve_dispatch_device_target(
                clean_backend,
                clean_name,
                probe,
                existing_slot=existing_slot,
            )
            if dispatch_refusal is not None:
                target_id = (
                    existing_slot.slot_id
                    if existing_slot is not None
                    else canonical_slot_id(clean_backend, clean_name)
                )
                target_dev = existing_slot.device_name if existing_slot is not None else clean_name
                prev_st = existing_slot.state if existing_slot is not None else "cold"
                warn = sanitize_warning(dispatch_refusal)
                return WarmPoolActionResult(
                    ok=False,
                    action=action,
                    slot_id=target_id,
                    device_name=target_dev,
                    backend=clean_backend,
                    state=prev_st,
                    previous_state=prev_st,
                    transition="name_mismatch",
                    detail=sanitize_detail(dispatch_refusal),
                    slot=existing_slot,
                    duration_ms=_duration_ms(started),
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
                    action=action,
                    slot_id=target_slot_id,
                    device_name=target_device_name,
                    backend=clean_backend,
                    state="cold",
                    previous_state="cold",
                    transition="slot_conflict",
                    detail=sanitize_detail(storage_conflict),
                    slot=existing_slot,
                    duration_ms=_duration_ms(started),
                    warnings=(warn,),
                    data={"canonical_uuid": probe.raw_canonical_uuid},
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

            if clean_dry_run:
                return WarmPoolActionResult(
                    ok=True,
                    action=action,
                    slot_id=target_slot_id,
                    device_name=target_device_name,
                    backend=clean_backend,
                    state="leased" if clean_owner is not None else "warm",
                    previous_state=existing_slot.state if existing_slot is not None else None,
                    transition="dry_run",
                    detail=(
                        f"Dry-run: would warm {clean_backend.value} device {target_device_name!r}"
                        + (f" and lease to {clean_owner!r}" if clean_owner else "")
                    ),
                    slot=existing_slot,
                    duration_ms=_duration_ms(started),
                    data={
                        "dry_run": True,
                        "preset": clean_preset,
                        "lease_owner": clean_owner,
                        "lease_ttl_seconds": clean_ttl,
                    },
                )

            now = datetime.now(UTC)
            pre_warm_freeze_refusal = _check_x86sim_pre_warm_freeze_conflict(
                clean_paths,
                snapshot,
                action=action,
                backend=clean_backend,
                target_slot_id=target_slot_id,
                target_device_name=target_device_name,
                dispatch_device_name=dispatch_device_name,
                existing_slot=existing_slot,
                probe=probe,
                resolved_driver=resolved_driver,
                now=now,
                started=started,
            )
            if pre_warm_freeze_refusal is not None:
                return pre_warm_freeze_refusal
            previous_state = existing_slot.state if existing_slot is not None else "cold"
            effective_preset = clean_preset or (
                existing_slot.preset if existing_slot is not None else None
            )
            reserved_lease_generation = (
                existing_slot.lease_generation if existing_slot is not None else 0
            )
            existing_active_lease = existing_slot is not None and existing_slot.is_actively_leased(
                now=now
            )
            # CodeRabbit 2399: Track prior lease reservation even for owner-only (lease_id=None).
            reserved_had_prior_lease = bool(
                existing_slot is not None
                and existing_active_lease
                and clean_owner is not None
                and existing_slot.lease_owner == clean_owner
            )
            reserved_lease_id = (
                existing_slot.lease_id
                if reserved_had_prior_lease and existing_slot is not None
                else None
            )
            reserved_guard_aliases = final_guard

            # CodeRabbit R15 #8 addendum: Preserve legacy UUID-less active simulator leases'
            # original aliases during warming/recovery so a reused display name never rebinds them.
            preserve_legacy_unanchored_sim = (
                existing_slot is not None
                and existing_active_lease
                and clean_backend in _UUID_SIMULATOR_BACKENDS
                and not any(_is_uuid(a) for a in existing_slot.all_aliases())
            )
            pending_slot = WarmPoolSlot(
                slot_id=target_slot_id,
                device_name=target_device_name,
                backend=clean_backend,
                preset=effective_preset,
                state="warming",
                lease_owner=(
                    existing_slot.lease_owner
                    if existing_slot is not None and existing_active_lease
                    else None
                ),
                lease_id=(
                    existing_slot.lease_id
                    if existing_slot is not None and existing_active_lease
                    else None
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
                cooling_pending=(
                    existing_slot.cooling_pending if existing_slot is not None else False
                ),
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
                    else final_persistent
                ),
                identity_unresolved=(
                    (
                        not existing_active_lease
                        and _slot_aliases_have_multiple_uuids(
                            clean_backend,
                            (target_device_name, *final_persistent),
                        )
                    )
                    or (
                        existing_slot.identity_unresolved
                        and (
                            existing_active_lease
                            or not (
                                _slot_aliases_uniquely_identify_uuid(
                                    clean_backend,
                                    (target_device_name, *final_persistent),
                                    probe.inventory_confirmed_uuid,
                                    ambiguous_display_name=probe.ambiguous_display_name,
                                )
                                or _probe_uniquely_confirms_android_running(
                                    clean_backend,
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
                    existing_slot.tracked_freeze_record_basenames
                    if existing_slot is not None
                    else ()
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
                    if clean_backend is BackendKind.LINUX_X86SIM
                    else False
                ),
            )
            _register_local_op(my_op_id)
            reserved = True
            _save_snapshot_locked(clean_paths, _upsert_slot(snapshot, pending_slot))

        # Phase 2: Execute driver I/O outside lock. Unexpected crashes unregister local op
        # in `finally:` while leaving pending_op on disk for reconcile_warm_pool().
        effective_pre_probed_live_state = (
            "frozen"
            if (clean_backend is BackendKind.LINUX_X86SIM and previous_state == "frozen")
            else (
                None
                if (
                    clean_backend is BackendKind.LINUX_X86SIM
                    and previous_state == "cold"
                    and probe.live_state == "warm"
                )
                else probe.live_state
            )
        )
        expected_boot_uuid = (
            probe.inventory_confirmed_uuid
            or (
                existing_slot.canonical_uuid()
                if existing_slot is not None and not existing_slot.identity_unresolved
                else None
            )
            or (direct_uuid if clean_backend is BackendKind.LINUX_X86SIM else None)
        )
        try:
            ok, final_state, warm_transition, detail, extra_data = _execute_backend_warm(
                clean_paths,
                backend=clean_backend,
                device_name=dispatch_device_name,
                preset=effective_preset,
                driver=resolved_driver,
                is_default_builtin=is_default_builtin,
                pre_probed_live_state=effective_pre_probed_live_state,
                expected_uuid=expected_boot_uuid,
            )
        except (SimboxError, OSError) as exc:
            ok = False
            final_state = (
                previous_state if previous_state in {"cold", "frozen", "standby"} else "cold"
            )
            warm_transition = "failed"
            detail = sanitize_detail(str(exc)) or f"Failed to warm {clean_name!r}"
            extra_data = {"error_type": type(exc).__name__}

        extracted_post_aliases, boot_action_identity_conflict = _inspect_action_data_identity(
            extra_data,
            backend=clean_backend,
            ambiguous_names=probe.ambiguous_names,
            check_readiness=ok,
            driver=resolved_driver,
        )
        post_aliases = (
            ()
            if (probe.ambiguous_display_name or boot_action_identity_conflict)
            else extracted_post_aliases
        )
        post_live_ephemeral = (
            _extract_live_android_serials(extra_data)
            if clean_backend is BackendKind.ANDROID
            else ()
        )
        boot_reported_android_ambiguity = clean_backend is BackendKind.ANDROID and (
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
            clean_paths,
            backend=clean_backend,
            device_name=clean_name,
            driver=resolved_driver,
            boot_ok=ok,
            pre_probe=probe,
            post_boot_serials=post_live_ephemeral,
            reserved_guard_aliases=reserved_guard_aliases,
            had_unresolved_identity=bool(
                existing_slot is not None and existing_slot.identity_unresolved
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
            clean_backend is BackendKind.ANDROID
            and post_android_confirmed
            and post_android_serial_from_inventory
            and post_android_serials
        ):
            merged_post_live_ephemeral = tuple(
                dict.fromkeys(
                    _normalize_alias_key(s, backend=clean_backend) for s in post_android_serials
                )
            )
        else:
            merged_post_live_ephemeral = tuple(
                dict.fromkeys(
                    _normalize_alias_key(s, backend=clean_backend)
                    for s in (
                        *probe.live_ephemeral_aliases,
                        *post_live_ephemeral,
                        *post_android_serials,
                    )
                )
            )

        post_uuids = (
            {_extract_uuid(a) for a in post_aliases if _is_uuid(a)}
            if clean_backend is not BackendKind.ANDROID
            else set()
        )
        boot_verified_uuid = next(iter(post_uuids)) if len(post_uuids) == 1 else None

        # CodeRabbit R14 #5: If a simulator boot succeeded for a lease grant without yet capturing
        # its canonical UUID (e.g. device was created on boot or boot result omitted udid), probe
        # live inventory once outside the lock so the active lease records the canonical UUID!
        boot_action_identity_conflict, post_aliases, boot_verified_uuid = (
            _reconcile_post_boot_probe_identity(
                clean_paths,
                clean_backend=clean_backend,
                clean_owner=clean_owner,
                ok=ok,
                existing_slot=existing_slot,
                direct_uuid=direct_uuid,
                preserve_legacy_unanchored_sim=preserve_legacy_unanchored_sim,
                boot_action_identity_conflict=boot_action_identity_conflict,
                probe=probe,
                dispatch_device_name=dispatch_device_name,
                target_device_name=target_device_name,
                resolved_driver=resolved_driver,
                reserved_guard_aliases=reserved_guard_aliases,
                post_aliases=post_aliases,
                boot_verified_uuid=boot_verified_uuid,
            )
        )

        # Phase 3: Re-acquire lock, verify reservation & lease_generation, check simlock, and
        # ONLY THEN sample fresh clock for lease_expires_at (Astra P2 New #3 + CodeRabbit 1829)!
        with warm_pool_lock(clean_paths), contextlib.ExitStack() as phase3_freeze_stack:
            check_now = datetime.now(UTC)
            current_snapshot = _load_snapshot_locked(clean_paths)
            cur_slot = current_snapshot.get_slot(clean_backend, target_device_name)
            if cur_slot is None or cur_slot.pending_op_id != my_op_id:
                warn = sanitize_warning(
                    f"Warm reservation {my_op_id!r} for {target_slot_id!r} was superseded."
                )
                return WarmPoolActionResult(
                    ok=False,
                    action=action,
                    slot_id=target_slot_id,
                    device_name=target_device_name,
                    backend=clean_backend,
                    state=cur_slot.state if cur_slot is not None else "cold",
                    previous_state=previous_state,
                    transition="reservation_lost",
                    detail=(
                        f"Warm operation {my_op_id!r} for {target_device_name!r} lost its "
                        "slot reservation before commit."
                    ),
                    slot=cur_slot,
                    duration_ms=_duration_ms(started),
                    warnings=(warn,),
                    data={"pending_op_id": my_op_id},
                )

            # CodeRabbit R7 #3, R8 #5, R9 #5 & R9 #7: Use ONLY inventory-confirmed or boot-verified
            # identity to clear identity_unresolved; NEVER prune candidate UUIDs on an active
            # ambiguous lease!
            cur_has_active_lease = cur_slot.is_actively_leased(now=check_now)
            cur_stored_uuids = (
                {_extract_uuid(a) for a in cur_slot.all_aliases() if _is_uuid(a)}
                if clean_backend is not BackendKind.ANDROID
                else set()
            )
            cur_active_ambiguous_lease = (
                clean_backend is not BackendKind.ANDROID
                and cur_has_active_lease
                and (cur_slot.identity_unresolved or len(cur_stored_uuids) > 1)
            )
            cur_active_legacy_unanchored_sim = (
                cur_has_active_lease
                and clean_backend in _UUID_SIMULATOR_BACKENDS
                and not cur_stored_uuids
            )
            explicit_request_uuid = (
                direct_uuid
                if (clean_backend is not BackendKind.ANDROID and direct_uuid is not None)
                else None
            )
            explicit_uuid_mismatch = (
                ok
                and clean_backend is BackendKind.LINUX_X86SIM
                and explicit_request_uuid is not None
                and boot_verified_uuid is not None
                and boot_verified_uuid != explicit_request_uuid
            )
            driver_reported_identity_mismatch = (
                not ok
                and clean_backend is BackendKind.LINUX_X86SIM
                and (
                    extra_data.get("identity_mismatch") is True
                    or extra_data.get("lifecycle_transition") == "identity_mismatch"
                )
            )
            boot_identity_mismatch = driver_reported_identity_mismatch or (
                ok
                and clean_backend is BackendKind.LINUX_X86SIM
                and (
                    boot_action_identity_conflict
                    or explicit_uuid_mismatch
                    or (
                        not cur_slot.identity_unresolved
                        and boot_verified_uuid is not None
                        and (
                            (
                                probe.inventory_confirmed_uuid is not None
                                and boot_verified_uuid != probe.inventory_confirmed_uuid
                            )
                            or (
                                bool(cur_stored_uuids)
                                and boot_verified_uuid not in cur_stored_uuids
                            )
                        )
                    )
                )
            )
            confirmed_post_uuid = probe.inventory_confirmed_uuid or (
                boot_verified_uuid if (ok and not boot_identity_mismatch) else None
            )
            resolved_post_uuid = (
                confirmed_post_uuid
                or (None if cur_slot.identity_unresolved else probe.canonical_uuid)
                or cur_slot.canonical_uuid()
            )
            cur_pending_ambiguous_cool = (
                clean_backend is not BackendKind.ANDROID
                and (cur_slot.cooling_pending or cur_slot.late_cool_eligible)
                and (cur_slot.identity_unresolved or len(cur_stored_uuids) > 1)
            )
            can_prune_pending_cool = (
                ok
                and not boot_identity_mismatch
                and action == "acquire"
                and clean_owner is not None
                and clean_ttl is not None
            )
            alias_overflow_error: str | None = None
            if cur_active_legacy_unanchored_sim or boot_identity_mismatch:
                merged_post_persistent = cur_slot.aliases
            else:
                try:
                    merged_post_persistent = _merge_aliases(
                        post_aliases,
                        cur_slot.all_aliases(),
                        backend=clean_backend,
                        preserve_primary=target_device_name,
                        exclude_keys=probe.ambiguous_names,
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
                    _extract_uuid(a) for a in merged_post_persistent if _is_uuid(a)
                }
                if not cur_stored_uuids.issubset(post_merged_uuids):
                    merged_post_persistent = cur_slot.aliases
            merged_post_guard = _merge_aliases(
                reserved_guard_aliases,
                post_aliases,
                cur_slot.all_aliases(),
                merged_post_persistent,
                backend=clean_backend,
                preserve_primary=target_device_name,
                max_items=None,
            )
            lease_gen_unchanged = cur_slot.lease_generation == reserved_lease_generation
            # CodeRabbit R20 #2 & R21 #1: Carry Android duplicate-instance ambiguity from
            # admission probe, boot_device() result (serials/ambiguous), OR post-boot probe into
            # BOTH successful and failed-boot commits unless newer post-boot evidence confirmed
            # ONE running instance, so duplicate detections never leave an active lease cacheable!
            android_ambiguity_unresolved = clean_backend is BackendKind.ANDROID and (
                post_android_ambiguous
                or (
                    (probe.ambiguous_display_name or boot_reported_android_ambiguity)
                    and not post_android_confirmed
                )
            )
            next_identity_unresolved = (
                cur_slot.identity_unresolved
                if boot_identity_mismatch
                else (
                    True
                    if (alias_overflow_error is not None or android_ambiguity_unresolved)
                    else (
                        cur_slot.identity_unresolved
                        if cur_active_ambiguous_lease
                        else (
                            True
                            if _slot_aliases_have_multiple_uuids(
                                clean_backend,
                                (target_device_name, *merged_post_persistent),
                            )
                            else (
                                False
                                if (
                                    _slot_aliases_uniquely_identify_uuid(
                                        clean_backend,
                                        (target_device_name, *merged_post_persistent),
                                        confirmed_post_uuid,
                                        ambiguous_display_name=probe.ambiguous_display_name,
                                    )
                                    or post_android_confirmed
                                )
                                else cur_slot.identity_unresolved
                            )
                        )
                    )
                )
            )

            result_ok = ok
            result_transition = "acquired" if (action == "acquire" and ok) else warm_transition
            result_detail = sanitize_detail(detail)
            result_warnings: tuple[str, ...] = ()
            refusal_extra_data: dict[str, Any] = {}
            commit_updated_at = utc_now_iso()
            granted_lease_now: datetime | None = None

            def _preserve_or_clear_lease(
                *, state_override: str | None = None
            ) -> tuple[str, str | None, str | None, str | None, int]:
                """Preserve an existing valid active pool lease on failed renewal (Astra New #2)."""
                if cur_has_active_lease:
                    return (
                        state_override or "leased",
                        cur_slot.lease_owner,
                        cur_slot.lease_id,
                        cur_slot.lease_expires_at,
                        cur_slot.lease_generation,
                    )
                return (
                    state_override or final_state,
                    None,
                    None,
                    None,
                    cur_slot.lease_generation,
                )

            post_already_running_frozen = False
            post_already_running_unverified = False
            post_freeze_name: str | None = None
            post_freeze_basename: str | None = None
            post_tracked_basenames: tuple[str, ...] = ()
            post_freeze_check: _X86SimFreezeCheckResult | None = None
            if clean_backend is BackendKind.LINUX_X86SIM and ok:
                phase3_freeze_lock_ok = phase3_freeze_stack.enter_context(
                    _x86sim_freeze_lock(clean_paths)
                )
                post_freeze_check = _check_x86sim_post_warm_freeze_locked(
                    clean_paths,
                    lock_acquired=phase3_freeze_lock_ok,
                    target_device_name=target_device_name,
                    dispatch_device_name=dispatch_device_name,
                    merged_post_guard=merged_post_guard,
                    resolved_post_uuid=resolved_post_uuid,
                    prior_freeze_record_name=cur_slot.freeze_record_name,
                    prior_freeze_record_basename=cur_slot.freeze_record_basename,
                    prior_tracked_freeze_basenames=cur_slot.tracked_freeze_record_basenames,
                    prior_tracked_freeze_owners=dict(cur_slot.tracked_freeze_record_owners),
                    prior_tracked_freeze_overflow=cur_slot.tracked_freeze_records_overflow,
                )
                post_already_running_frozen = post_freeze_check.confirmed
                post_already_running_unverified = post_freeze_check.unverified
                post_freeze_name = post_freeze_check.confirmed_name
                post_freeze_basename = post_freeze_check.confirmed_basename
                post_tracked_basenames = post_freeze_check.tracked_basenames
            committed_freeze_record_name: str | None = cur_slot.freeze_record_name
            committed_freeze_record_basename: str | None = cur_slot.freeze_record_basename
            committed_tracked_freeze_basenames: tuple[str, ...] = (
                cur_slot.tracked_freeze_record_basenames
            )
            committed_tracked_freeze_owners: tuple[tuple[str, str], ...] = (
                cur_slot.tracked_freeze_record_owners
            )
            committed_tracked_freeze_overflow: bool = cur_slot.tracked_freeze_records_overflow
            if alias_overflow_error is not None:
                (
                    committed_state,
                    committed_owner,
                    committed_lease_id,
                    committed_expires,
                    committed_lease_gen,
                ) = _preserve_or_clear_lease()
                result_ok = False
                result_transition = "alias_overflow"
                result_detail = sanitize_detail(
                    f"Device {target_device_name!r} started ({warm_transition}), but could not "
                    f"persist aliases without a unique verified UUID ({alias_overflow_error}); "
                    "reservation cleared without granting a lease."
                    if ok
                    else (
                        f"Failed to warm {target_device_name!r} and could not persist aliases "
                        f"({alias_overflow_error})."
                    )
                )
                result_warnings = (
                    sanitize_warning(
                        f"Post-boot alias overflow on {target_slot_id!r}: {alias_overflow_error}"
                    ),
                )
                refusal_extra_data = {
                    "device_started": ok,
                    "alias_overflow": True,
                    "identity_unresolved": True,
                    "warm_transition": warm_transition,
                }
            elif ok and post_android_not_running:
                # CodeRabbit R16 #8, R17 #5, R18 #4 & R21 #3: Give confirmed non-running post-boot
                # evidence precedence for the returned result (not_warm, device_started=False),
                # saving state="cold" while retaining active lease fields AND retaining
                # identity_unresolved=True independently if admission saw duplicates!
                (
                    committed_state,
                    committed_owner,
                    committed_lease_id,
                    committed_expires,
                    committed_lease_gen,
                ) = _preserve_or_clear_lease(state_override="cold")
                result_ok = False
                result_transition = "not_warm"
                result_detail = sanitize_detail(
                    f"Android device {target_device_name!r} booted ({warm_transition}), but "
                    "post-boot inventory confirmed it is not running; reservation cleared."
                )
                result_warnings = (
                    sanitize_warning(
                        f"Post-boot inventory confirmed {target_slot_id!r} is not running."
                    ),
                )
                refusal_extra_data = {
                    "device_started": False,
                    "live_state": "cold",
                    "identity_unresolved": next_identity_unresolved,
                    "warm_transition": warm_transition,
                }
            elif ok and android_ambiguity_unresolved:
                # CodeRabbit R16 #8, R17 #5, R19 #1, R20 #2 & R21 #1/#3: Handle confirmed or
                # unresolved Android duplicate-instance ambiguity BEFORE lease-only branches so
                # ownerless warm_pool_device() also fails, saving state="cold" +
                # identity_unresolved=True while preserving active lease!
                (
                    committed_state,
                    committed_owner,
                    committed_lease_id,
                    committed_expires,
                    committed_lease_gen,
                ) = _preserve_or_clear_lease(state_override="cold")
                result_ok = False
                result_transition = "identity_unresolved"
                if post_android_ambiguous:
                    ambig_reason = "post-boot inventory reported multiple matching instances"
                elif boot_reported_android_ambiguity:
                    ambig_reason = (
                        "boot reported multiple matching instances without confirming a single "
                        "running instance"
                    )
                else:
                    ambig_reason = (
                        "prior duplicate-instance ambiguity could not be resolved after boot"
                    )
                result_detail = sanitize_detail(
                    f"Android device {target_device_name!r} booted ({warm_transition}), but "
                    f"{ambig_reason}; reservation cleared."
                )
                result_warnings = (
                    sanitize_warning(
                        f"Android ambiguity unresolved for {target_slot_id!r}: {ambig_reason}."
                    ),
                )
                refusal_extra_data = {
                    "device_started": True,
                    "identity_unresolved": True,
                    "warm_transition": warm_transition,
                }
            elif boot_identity_mismatch:
                (
                    committed_state,
                    committed_owner,
                    committed_lease_id,
                    committed_expires,
                    committed_lease_gen,
                ) = _preserve_or_clear_lease(state_override="cold")
                result_ok = False
                result_transition = "identity_mismatch"
                result_detail = sanitize_detail(
                    detail
                    if driver_reported_identity_mismatch and detail
                    else (
                        f"x86sim device {target_device_name!r} booted with conflicting or "
                        "unverified identity evidence; refusing to attribute it to the bound slot."
                        if boot_action_identity_conflict
                        else (
                            f"x86sim device {target_device_name!r} booted unexpected UUID "
                            f"{boot_verified_uuid!r}; refusing to attribute it to the bound slot."
                        )
                    )
                )
                result_warnings = (
                    sanitize_warning(
                        f"Refused {warm_transition} commit for {target_slot_id!r} due to "
                        f"booted UUID mismatch ({boot_verified_uuid!r})."
                    ),
                )
                refusal_extra_data = {
                    "device_started": not driver_reported_identity_mismatch,
                    "identity_mismatch": True,
                    "boot_verified_uuid": boot_verified_uuid,
                    "warm_transition": warm_transition,
                }
            elif post_already_running_frozen or post_already_running_unverified:
                observed_post_state = "frozen" if post_already_running_frozen else "cold"
                (
                    committed_state,
                    committed_owner,
                    committed_lease_id,
                    committed_expires,
                    committed_lease_gen,
                ) = _preserve_or_clear_lease(
                    state_override=None if cur_has_active_lease else observed_post_state
                )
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
                post_slot_uuids = {
                    u for a in merged_post_persistent if (u := _extract_uuid(a)) is not None
                }
                checked_post_uuids = (
                    post_freeze_check.checked_uuids
                    if post_freeze_check is not None
                    else frozenset()
                )
                post_other_tracked = tuple(
                    b
                    for b in cur_slot.tracked_freeze_record_basenames
                    if (o := cur_owners_map.get(b)) is not None
                    and o not in checked_post_uuids
                    and (not post_slot_uuids or o in post_slot_uuids)
                )
                if post_tracked_basenames or post_other_tracked:
                    committed_tracked_freeze_basenames, post_merge_overflow = (
                        _merge_tracked_freeze_basenames(
                            post_other_tracked,
                            (post_freeze_basename,),
                            post_tracked_basenames,
                        )
                    )
                else:
                    committed_tracked_freeze_basenames = cur_slot.tracked_freeze_record_basenames
                    post_merge_overflow = False
                committed_tracked_freeze_overflow = bool(
                    (post_freeze_check.overflow if post_freeze_check is not None else False)
                    or post_merge_overflow
                )
                post_owner_overrides: dict[str, str | None] = (
                    dict(post_freeze_check.observed_owners) if post_freeze_check is not None else {}
                )
                if (
                    post_already_running_frozen
                    and post_freeze_basename is not None
                    and resolved_post_uuid is not None
                ):
                    post_owner_overrides[post_freeze_basename] = resolved_post_uuid
                committed_tracked_freeze_owners = _override_tracked_freeze_owners(
                    committed_tracked_freeze_basenames,
                    cur_owners_map,
                    post_owner_overrides,
                )
                result_ok = False
                result_transition = "not_warm"
                result_detail = sanitize_detail(
                    f"x86sim device {target_device_name!r} completed {warm_transition}, but freeze "
                    f"evidence indicates state {observed_post_state!r}; refusing to mark warm "
                    "or grant a lease."
                )
                result_warnings = (
                    sanitize_warning(
                        f"Refused {warm_transition} commit for {target_slot_id!r} while freeze "
                        f"evidence reports {observed_post_state!r}."
                    ),
                )
                refusal_extra_data = {
                    "device_started": False,
                    "live_state": observed_post_state,
                    "already_running_refused": True,
                    "warm_transition": warm_transition,
                }
            elif ok and clean_owner is not None and clean_ttl is not None:
                # CodeRabbit R8 #5: If slot entered Phase 2 with unresolved overflow identity and
                # boot still did not establish a unique verified UUID, refuse to grant a lease!
                if next_identity_unresolved:
                    (
                        committed_state,
                        committed_owner,
                        committed_lease_id,
                        committed_expires,
                        committed_lease_gen,
                    ) = _preserve_or_clear_lease()
                    result_ok = False
                    result_transition = "identity_unresolved"
                    result_detail = sanitize_detail(
                        f"Device {target_device_name!r} started ({warm_transition}), but its "
                        "identity remains unresolved; reservation cleared without granting a lease."
                    )
                    result_warnings = (
                        sanitize_warning(
                            f"Slot {target_slot_id!r} still has unresolved identity after boot."
                        ),
                    )
                    refusal_extra_data = {
                        "device_started": True,
                        "identity_unresolved": True,
                        "warm_transition": warm_transition,
                    }
                else:
                    # CodeRabbit R8 #6: Before EITHER commit branch grants a lease, recheck ALL
                    # other warm-pool rows for an active lease or live reservation matching the
                    # post-boot guard aliases / boot-verified UUID under warm_pool_lock!
                    other_matching_slots = [
                        s
                        for s in (
                            *_find_matching_slots(
                                current_snapshot,
                                clean_backend,
                                merged_post_guard,
                                target_uuid=resolved_post_uuid,
                            ),
                            *_find_cross_backend_uuid_slots(
                                current_snapshot,
                                exclude_backend=clean_backend,
                                aliases=merged_post_guard,
                                target_uuid=resolved_post_uuid,
                            ),
                        )
                        if s.slot_id != cur_slot.slot_id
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
                        (s for s in other_matching_slots if s.is_actively_leased(now=check_now)),
                        None,
                    ) or _find_unanchored_simulator_lease_conflict(
                        current_snapshot,
                        clean_backend,
                        target_uuid=resolved_post_uuid,
                        exclude_slot_ids=(cur_slot.slot_id,),
                        now=check_now,
                    )
                    if other_pending_conflict is not None:
                        (
                            committed_state,
                            committed_owner,
                            committed_lease_id,
                            committed_expires,
                            committed_lease_gen,
                        ) = _preserve_or_clear_lease()
                        result_ok = False
                        result_transition = "busy"
                        result_detail = sanitize_detail(
                            f"Device {target_device_name!r} started ({warm_transition}), but "
                            f"lease was refused because slot {other_pending_conflict.slot_id!r} "
                            f"already holds an active {other_pending_conflict.pending_op!r} "
                            "reservation."
                        )
                        result_warnings = (
                            sanitize_warning(
                                "Post-boot reservation conflict on "
                                f"{other_pending_conflict.slot_id!r}."
                            ),
                        )
                        refusal_extra_data = {
                            "device_started": True,
                            "conflicting_slot": other_pending_conflict.slot_id,
                            "pending_op": other_pending_conflict.pending_op,
                            "pending_op_id": other_pending_conflict.pending_op_id,
                        }
                    elif other_lease_conflict is not None:
                        (
                            committed_state,
                            committed_owner,
                            committed_lease_id,
                            committed_expires,
                            committed_lease_gen,
                        ) = _preserve_or_clear_lease()
                        result_ok = False
                        result_transition = "refused_leased"
                        result_detail = sanitize_detail(
                            f"Device {target_device_name!r} started ({warm_transition}), but "
                            f"lease was refused because slot {other_lease_conflict.slot_id!r} "
                            f"already holds an active lease "
                            f"(owner={other_lease_conflict.lease_owner!r}, "
                            f"lease_id={other_lease_conflict.lease_id!r})."
                        )
                        result_warnings = (
                            sanitize_warning(
                                f"Post-boot lease conflict: {other_lease_conflict.slot_id!r} "
                                f"is already leased by {other_lease_conflict.lease_owner!r}."
                            ),
                        )
                        refusal_extra_data = {
                            "device_started": True,
                            "conflicting_slot": other_lease_conflict.slot_id,
                            "lease_owner": other_lease_conflict.lease_owner,
                            "conflicting_lease_id": other_lease_conflict.lease_id,
                        }
                    elif not lease_gen_unchanged:
                        # Another operation released or replaced the lease during driver I/O.
                        if cur_has_active_lease and cur_slot.lease_owner != clean_owner:
                            (
                                committed_state,
                                committed_owner,
                                committed_lease_id,
                                committed_expires,
                                committed_lease_gen,
                            ) = _preserve_or_clear_lease()
                            result_ok = False
                            result_transition = "refused_leased"
                            result_detail = sanitize_detail(
                                f"Cannot lease {target_device_name!r} to {clean_owner!r}: slot "
                                f"was concurrently leased by {cur_slot.lease_owner!r} "
                                f"(lease_id={cur_slot.lease_id})."
                            )
                            result_warnings = (
                                sanitize_warning(
                                    f"Slot {target_slot_id!r} was concurrently leased by "
                                    f"{cur_slot.lease_owner!r}."
                                ),
                            )
                        elif reserved_had_prior_lease:
                            # CodeRabbit 1589 & 2399: Prior lease (with or without lease_id) was
                            # released or replaced during warming: NEVER recreate or restore it!
                            (
                                committed_state,
                                committed_owner,
                                committed_lease_id,
                                committed_expires,
                                committed_lease_gen,
                            ) = _preserve_or_clear_lease()
                            result_ok = False
                            result_transition = "lease_changed"
                            result_detail = sanitize_detail(
                                f"Device {target_device_name!r} warmed, but prior lease "
                                f"({reserved_lease_id or clean_owner!r}) was concurrently "
                                "released or replaced and was not restored."
                            )
                            result_warnings = (
                                sanitize_warning(
                                    f"Prior lease on {target_slot_id!r} changed during warming "
                                    "and was not restored."
                                ),
                            )
                        elif cur_has_active_lease and not clean_reentrant:
                            (
                                committed_state,
                                committed_owner,
                                committed_lease_id,
                                committed_expires,
                                committed_lease_gen,
                            ) = _preserve_or_clear_lease()
                            result_ok = False
                            result_transition = "refused_leased"
                            result_detail = sanitize_detail(
                                f"Slot {target_slot_id!r} already acquired an active lease "
                                f"({cur_slot.lease_id!r}) during warming."
                            )
                            result_warnings = (
                                sanitize_warning(
                                    f"Slot {target_slot_id!r} was concurrently leased during "
                                    "warming."
                                ),
                            )
                        else:
                            # Concurrent release cleared an unrelated stale lease; re-check simlock.
                            sl_err, sl_res = _check_simlock_for_owner(
                                clean_paths,
                                action=action,
                                slot_id=target_slot_id,
                                device_name=target_device_name,
                                backend=clean_backend,
                                owner=clean_owner,
                                aliases=merged_post_guard,
                                previous_state=previous_state,
                                existing=cur_slot,
                                now=check_now,
                                started=started,
                                extra_live_aliases=merged_post_live_ephemeral,
                                snapshot=current_snapshot,
                                target_uuid=resolved_post_uuid,
                                ambiguous_names=probe.ambiguous_names,
                            )
                            if sl_err and sl_res is not None:
                                (
                                    committed_state,
                                    committed_owner,
                                    committed_lease_id,
                                    committed_expires,
                                    committed_lease_gen,
                                ) = _preserve_or_clear_lease()
                                result_ok = False
                                result_transition = sl_res.transition
                                result_detail = sl_res.detail
                                result_warnings = sl_res.warnings
                                refusal_extra_data = dict(sl_res.data)
                            else:
                                # Fresh clock AFTER final simlock check!
                                grant_now = datetime.now(UTC)
                                granted_lease_now = grant_now
                                commit_updated_at = _format_utc_iso(grant_now)
                                committed_state = "leased"
                                committed_owner = clean_owner
                                committed_lease_id = f"wpl-{secrets.token_hex(8)}"
                                committed_expires = _format_utc_iso(
                                    grant_now + timedelta(seconds=clean_ttl)
                                )
                                committed_lease_gen = cur_slot.lease_generation + 1
                    else:
                        # Lease generation unchanged during boot: re-verify simlock across ALL
                        # aliases BEFORE sampling fresh grant_now for TTL!
                        sl_err, sl_res = _check_simlock_for_owner(
                            clean_paths,
                            action=action,
                            slot_id=target_slot_id,
                            device_name=target_device_name,
                            backend=clean_backend,
                            owner=clean_owner,
                            aliases=merged_post_guard,
                            previous_state=previous_state,
                            existing=cur_slot,
                            now=check_now,
                            started=started,
                            extra_live_aliases=merged_post_live_ephemeral,
                            snapshot=current_snapshot,
                            target_uuid=resolved_post_uuid,
                            ambiguous_names=probe.ambiguous_names,
                        )
                        if sl_err and sl_res is not None:
                            # Astra P1 New #2: Preserve active pool lease on failed renewal!
                            (
                                committed_state,
                                committed_owner,
                                committed_lease_id,
                                committed_expires,
                                committed_lease_gen,
                            ) = _preserve_or_clear_lease()
                            result_ok = False
                            result_transition = sl_res.transition
                            result_detail = sl_res.detail
                            result_warnings = sl_res.warnings
                            refusal_extra_data = dict(sl_res.data)
                        else:
                            # Astra P2 New #3 + CodeRabbit 2511: Sample fresh clock AFTER simlock!
                            grant_now = datetime.now(UTC)
                            granted_lease_now = grant_now
                            commit_updated_at = _format_utc_iso(grant_now)
                            reuse_id = (
                                reserved_lease_id
                                if (
                                    reserved_lease_id is not None
                                    and cur_slot.lease_id == reserved_lease_id
                                    and cur_slot.lease_owner == clean_owner
                                )
                                else None
                            )
                            committed_state = "leased"
                            committed_owner = clean_owner
                            committed_lease_id = reuse_id or f"wpl-{secrets.token_hex(8)}"
                            committed_expires = _format_utc_iso(
                                grant_now + timedelta(seconds=clean_ttl)
                            )
                            committed_lease_gen = cur_slot.lease_generation + 1
            elif cur_has_active_lease:
                committed_state = (
                    "cold"
                    if (android_ambiguity_unresolved or post_android_not_running)
                    else ("leased" if (ok or previous_state == "leased") else final_state)
                )
                committed_owner = cur_slot.lease_owner
                committed_lease_id = cur_slot.lease_id
                committed_expires = cur_slot.lease_expires_at
                committed_lease_gen = cur_slot.lease_generation
            else:
                committed_state = "cold" if android_ambiguity_unresolved else final_state
                committed_owner = None
                committed_lease_id = None
                committed_expires = None
                committed_lease_gen = cur_slot.lease_generation

            success_other_tracked: tuple[str, ...] = ()
            success_other_owners: tuple[tuple[str, str], ...] = ()
            if result_ok and clean_backend is BackendKind.LINUX_X86SIM and resolved_post_uuid:
                remaining_post_uuids = {
                    u
                    for a in merged_post_persistent
                    if (u := _extract_uuid(a)) is not None and u != resolved_post_uuid
                }
                if remaining_post_uuids:
                    cur_owners_ok = dict(cur_slot.tracked_freeze_record_owners)
                    success_other_tracked = tuple(
                        b
                        for b in cur_slot.tracked_freeze_record_basenames
                        if cur_owners_ok.get(b) in remaining_post_uuids
                    )
                    success_other_owners = _filter_tracked_owners(
                        cur_owners_ok.items(),
                        success_other_tracked,
                        allowed_uuids=frozenset(remaining_post_uuids),
                    )
            # A release during unlocked boot or a failed/rejected acquisition without a new lease
            # keeps prior cooldown/release evidence intact; a new lease grant revokes all retry
            # rights.
            keep_release = committed_lease_gen == cur_slot.lease_generation and (
                not result_ok or cur_slot.lease_generation != reserved_lease_generation
            )
            final_post_aliases = (
                cur_slot.aliases
                if (keep_release and cur_pending_ambiguous_cool)
                else merged_post_persistent
            )
            final_post_unresolved = (
                cur_slot.identity_unresolved
                if (keep_release and cur_pending_ambiguous_cool)
                else next_identity_unresolved
            )
            final_slot = WarmPoolSlot(
                slot_id=target_slot_id,
                device_name=target_device_name,
                backend=clean_backend,
                preset=effective_preset,
                state=committed_state,
                lease_owner=committed_owner,
                lease_id=committed_lease_id,
                lease_expires_at=committed_expires,
                pending_op=None,
                pending_op_id=None,
                pending_op_pid=None,
                pending_op_host=None,
                revision=cur_slot.revision + 1,
                lease_generation=committed_lease_gen,
                inventory_generation=cur_slot.inventory_generation,
                cooling_pending=keep_release and cur_slot.cooling_pending,
                late_cool_eligible=keep_release and cur_slot.late_cool_eligible,
                last_released_lease_id=cur_slot.last_released_lease_id if keep_release else None,
                last_released_owner=cur_slot.last_released_owner if keep_release else None,
                last_released_uuid=cur_slot.last_released_uuid if keep_release else None,
                last_released_selector=cur_slot.last_released_selector if keep_release else None,
                aliases=final_post_aliases,
                identity_unresolved=final_post_unresolved,
                freeze_record_name=(None if result_ok else committed_freeze_record_name),
                freeze_record_basename=(None if result_ok else committed_freeze_record_basename),
                tracked_freeze_record_basenames=(
                    success_other_tracked if result_ok else committed_tracked_freeze_basenames
                ),
                tracked_freeze_record_owners=(
                    success_other_owners if result_ok else committed_tracked_freeze_owners
                ),
                tracked_freeze_records_overflow=(
                    False if result_ok else committed_tracked_freeze_overflow
                ),
                updated_at=commit_updated_at,
                last_error=(
                    result_detail
                    if (
                        alias_overflow_error is not None
                        or post_already_running_frozen
                        or post_already_running_unverified
                        or boot_identity_mismatch
                        or (ok and (post_android_not_running or android_ambiguity_unresolved))
                    )
                    else (None if ok else sanitize_detail(detail))
                ),
            )
            next_commit_snap = (
                _upsert_lease_grant(
                    current_snapshot,
                    final_slot,
                    now=granted_lease_now,
                    now_iso=commit_updated_at,
                )
                if (
                    granted_lease_now is not None
                    and committed_state == "leased"
                    and committed_lease_id is not None
                )
                else _upsert_slot(current_snapshot, final_slot)
            )
            _save_snapshot_locked(clean_paths, next_commit_snap)
    finally:
        if reserved:
            _unregister_local_op(my_op_id)

    out_data: dict[str, Any] = dict(extra_data)
    out_data.update(refusal_extra_data)
    if action == "acquire":
        out_data["warm_transition"] = warm_transition
        out_data["lease_id"] = final_slot.lease_id
        out_data["lease_expires_at"] = final_slot.lease_expires_at
        out_data["lease_generation"] = final_slot.lease_generation
    return WarmPoolActionResult(
        ok=result_ok,
        action=action,
        slot_id=final_slot.slot_id,
        device_name=final_slot.device_name,
        backend=clean_backend,
        state=final_slot.state,
        previous_state=previous_state,
        transition=result_transition,
        detail=result_detail,
        slot=final_slot,
        duration_ms=_duration_ms(started),
        warnings=result_warnings,
        data=out_data,
    )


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


def _select_cool_primary_slot(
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


def _compute_cool_abort_fallback_state(
    probe_live_state: str,
    previous_state: str,
    *,
    slot_changed_since_probe: bool,
    ambiguous_display_name: bool = False,
) -> str:
    """Select the safest slot state when a cooling attempt aborts before dispatch."""
    # CodeRabbit R8 #9, R9 #8, R10 #4 & R11 #2:
    # - Confirmed non-running observations ('cold', 'frozen', 'standby') always win over stale
    #   cached 'warm' state.
    # - If the row changed after a 'running' probe or the display name is ambiguous, preserve the
    #   newer committed state instead of fabricating 'warm'.
    if probe_live_state == "unready":
        return "cold"
    if probe_live_state in {"cold", "frozen", "standby"}:
        return probe_live_state
    if slot_changed_since_probe or ambiguous_display_name:
        return "cold" if previous_state in {"cooling", "warming"} else previous_state
    if probe_live_state == "running":
        return "warm"
    if previous_state in {"cooling", "warming"}:
        return "cold"
    return previous_state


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


def _next_cool_freeze_refs_with_overflow(
    cur_slot: WarmPoolSlot,
    *,
    clean_backend: BackendKind,
    cool_froze_x86sim: bool,
    dispatch_device_name: str,
    dispatched_uuid: str | None,
    confirmed_uuid: str | None = None,
) -> tuple[str | None, str | None, tuple[str, ...], tuple[tuple[str, str], ...], bool]:
    """Compute persisted x86sim freeze refs, per-basename UUID owners, and overflow after cool."""
    if clean_backend is not BackendKind.LINUX_X86SIM:
        return None, None, (), (), False
    if not cool_froze_x86sim:
        return (
            cur_slot.freeze_record_name,
            cur_slot.freeze_record_basename,
            cur_slot.tracked_freeze_record_basenames,
            cur_slot.tracked_freeze_record_owners,
            cur_slot.tracked_freeze_records_overflow,
        )
    new_basename = _valid_freeze_record_basename(f"{dispatch_device_name}.json")
    next_tracked, merge_overflow = _merge_tracked_freeze_basenames(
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
    next_owners = _override_tracked_freeze_owners(
        next_tracked,
        dict(cur_slot.tracked_freeze_record_owners),
        new_owner,
    )
    next_overflow = bool(cur_slot.tracked_freeze_records_overflow or merge_overflow)
    return dispatch_device_name, new_basename, next_tracked, next_owners, next_overflow


def _next_cool_freeze_refs(
    cur_slot: WarmPoolSlot,
    *,
    clean_backend: BackendKind,
    cool_froze_x86sim: bool,
    dispatch_device_name: str,
    dispatched_uuid: str | None,
    confirmed_uuid: str | None = None,
) -> tuple[str | None, str | None, tuple[str, ...], tuple[tuple[str, str], ...]]:
    """Compute persisted x86sim freeze references and per-basename UUID owners after cool."""
    name, basename, tracked, owners, _overflow = _next_cool_freeze_refs_with_overflow(
        cur_slot,
        clean_backend=clean_backend,
        cool_froze_x86sim=cool_froze_x86sim,
        dispatch_device_name=dispatch_device_name,
        dispatched_uuid=dispatched_uuid,
        confirmed_uuid=confirmed_uuid,
    )
    return name, basename, tracked, owners


def _resolve_expected_cool_x86sim_uuid(
    clean_backend: BackendKind,
    *,
    inventory_confirmed_uuid: str | None,
    pre_cool_slot_uuids: frozenset[str],
    direct_uuid: str | None,
) -> str | None:
    if clean_backend is not BackendKind.LINUX_X86SIM:
        return None
    return (
        inventory_confirmed_uuid
        or (next(iter(pre_cool_slot_uuids)) if len(pre_cool_slot_uuids) == 1 else None)
        or direct_uuid
    )


def _check_x86sim_freeze_pin_support(
    *,
    clean_backend: BackendKind,
    selected_op: str,
    resolved_driver: Any,
    existing_slot: WarmPoolSlot | None,
    inventory_confirmed_uuid: str | None,
    direct_uuid: str | None,
    target_slot_id: str,
    target_device_name: str,
    previous_state: str,
    clean_dry_run: bool,
    started: float,
) -> WarmPoolActionResult | None:
    """Refuse UUID-bound x86sim cool before dry-run or reservation if driver lacks pin support."""
    if selected_op not in {"freeze", "stop"} or clean_backend is not BackendKind.LINUX_X86SIM:
        return None
    slot_uuids = (
        frozenset(u for a in existing_slot.all_aliases() if (u := _extract_uuid(a)) is not None)
        if existing_slot is not None
        else frozenset()
    )
    expected_uuid = _resolve_expected_cool_x86sim_uuid(
        clean_backend,
        inventory_confirmed_uuid=inventory_confirmed_uuid,
        pre_cool_slot_uuids=slot_uuids,
        direct_uuid=direct_uuid,
    )
    if expected_uuid is None:
        return None
    if selected_op == "freeze":
        if _callable_declares_kwarg(resolved_driver.freeze_device, "expected_uuid"):
            return None
        refusal_detail = (
            f"Refusing UUID-bound x86sim freeze for {target_device_name!r}: driver "
            "freeze_device does not declare expected_uuid support."
        )
    else:
        stop_fn = getattr(resolved_driver, "stop_device", None)
        if _callable_declares_kwarg(stop_fn, "by_uuid") and _callable_declares_kwarg(
            stop_fn, "allow_ambiguous_cli"
        ):
            return None
        refusal_detail = (
            f"Refusing UUID-bound x86sim stop for {target_device_name!r}: driver "
            "stop_device does not declare by_uuid and allow_ambiguous_cli support."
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
        detail=refusal_detail,
        slot=existing_slot,
        duration_ms=_duration_ms(started),
        data={
            "dry_run": clean_dry_run,
            "dispatched": False,
            "selected_op": selected_op,
            "expected_uuid": expected_uuid,
        },
    )


def _apply_x86sim_cool_mismatch_invalidation(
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
    pre_cool_slot_uuids: frozenset[str] = frozenset()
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

                pin_support_refusal = _check_x86sim_freeze_pin_support(
                    clean_backend=clean_backend,
                    selected_op=selected_op,
                    resolved_driver=resolved_driver,
                    existing_slot=existing_slot,
                    inventory_confirmed_uuid=probe.inventory_confirmed_uuid,
                    direct_uuid=direct_uuid,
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

                pre_cool_slot_uuids = (
                    frozenset(
                        u
                        for a in existing_slot.all_aliases()
                        if (u := _extract_uuid(a)) is not None
                    )
                    if (existing_slot is not None and clean_backend in _ALIAS_CAPABLE_BACKENDS)
                    else frozenset()
                )
                final_persistent_uuids = (
                    frozenset(
                        u
                        for a in (target_device_name, *final_persistent)
                        if (u := _extract_uuid(a)) is not None
                    )
                    if clean_backend in _ALIAS_CAPABLE_BACKENDS
                    else frozenset()
                )
                # CodeRabbit R20 #3, R21 #2 & R55 #1: Preserve original stored UUID candidates
                # across reservation and final commit while a UUID-bound cooldown is pending.
                preserve_pending_cool_aliases = _should_preserve_pending_cool_aliases(
                    clean_backend,
                    existing_slot,
                    pre_cool_slot_uuids=pre_cool_slot_uuids,
                    final_persistent_uuids=final_persistent_uuids,
                )
                pending_aliases = (
                    existing_slot.aliases
                    if (preserve_pending_cool_aliases and existing_slot is not None)
                    else final_persistent
                )
                pending_slot = WarmPoolSlot(
                    slot_id=target_slot_id,
                    device_name=target_device_name,
                    backend=clean_backend,
                    preset=existing_slot.preset if existing_slot is not None else None,
                    state="cooling",
                    lease_owner=None,
                    lease_id=None,
                    lease_expires_at=None,
                    pending_op="cooling",
                    pending_op_id=my_op_id,
                    pending_op_pid=my_pid,
                    pending_op_host=my_host,
                    revision=(existing_slot.revision + 1) if existing_slot is not None else 1,
                    lease_generation=(
                        existing_slot.lease_generation if existing_slot is not None else 0
                    ),
                    inventory_generation=(
                        existing_slot.inventory_generation if existing_slot is not None else 0
                    ),
                    aliases=pending_aliases,
                    # CodeRabbit R11 #3, R12 #2, R20 #3 & R21 #2: Mark identity_unresolved=True
                    # whenever the saved reservation aliases contain >1 distinct UUID (or preserve
                    # an unanchored/multi-UUID pending cooldown), and clear an existing True flag
                    # ONLY when the saved aliases uniquely identify the inventory-confirmed UUID.
                    identity_unresolved=preserve_pending_cool_aliases
                    or _slot_aliases_have_multiple_uuids(
                        clean_backend,
                        (target_device_name, *pending_aliases),
                    )
                    or (
                        existing_slot.identity_unresolved
                        and not (
                            _slot_aliases_uniquely_identify_uuid(
                                clean_backend,
                                (target_device_name, *pending_aliases),
                                probe.inventory_confirmed_uuid,
                                ambiguous_display_name=probe.ambiguous_display_name,
                            )
                            or _probe_uniquely_confirms_android_running(
                                clean_backend,
                                probe_error=probe.probe_error,
                                ambiguous_display_name=probe.ambiguous_display_name,
                                live_state=probe.live_state,
                                live_ephemeral_aliases=probe.live_ephemeral_aliases,
                            )
                        )
                        if existing_slot is not None
                        else False
                    ),
                    updated_at=utc_now_iso(),
                    last_error=None,
                    cooling_pending=(
                        existing_slot.cooling_pending if existing_slot is not None else False
                    ),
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
                    freeze_record_name=(
                        existing_slot.freeze_record_name if existing_slot is not None else None
                    ),
                    freeze_record_basename=(
                        existing_slot.freeze_record_basename if existing_slot is not None else None
                    ),
                    tracked_freeze_record_basenames=(
                        existing_slot.tracked_freeze_record_basenames
                        if existing_slot is not None
                        else ()
                    ),
                    tracked_freeze_record_owners=(
                        existing_slot.tracked_freeze_record_owners
                        if existing_slot is not None
                        else ()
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
                        if clean_backend is BackendKind.LINUX_X86SIM
                        else False
                    ),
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
        expected_cool_x86sim_uuid = _resolve_expected_cool_x86sim_uuid(
            clean_backend,
            inventory_confirmed_uuid=probe.inventory_confirmed_uuid,
            pre_cool_slot_uuids=pre_cool_slot_uuids,
            direct_uuid=direct_uuid,
        )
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
                expected_x86sim_uuid=expected_cool_x86sim_uuid,
            )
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

        # Phase 3: Re-acquire lock, stop heartbeat, verify unbroken guard ownership BEFORE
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

        with warm_pool_lock(clean_paths):
            if heartbeat is not None:
                heartbeat.stop()
            verify_now = datetime.now(UTC)
            guard_lost, guard_failures, _final_deadlines = _verify_cool_guard_exclusivity(
                clean_paths,
                initial_leases=acquired_guard_leases,
                guard_owner=guard_owner,
                guard_ttl=guard_ttl,
                heartbeat=heartbeat,
                initial_deadlines=initial_guard_deadlines,
                now=verify_now,
            )
            heartbeat = None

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
                pre_cool_slot_uuids=pre_cool_slot_uuids,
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
            (
                next_cool_freeze_name,
                next_cool_freeze_basename,
                next_cool_tracked_basenames,
                next_cool_tracked_owners,
                next_cool_tracked_overflow,
            ) = _next_cool_freeze_refs_with_overflow(
                cur_slot,
                clean_backend=clean_backend,
                cool_froze_x86sim=cool_froze_x86sim,
                dispatch_device_name=dispatch_device_name,
                dispatched_uuid=None,
                confirmed_uuid=backend_confirmed_uuid,
            )
            final_slot = WarmPoolSlot(
                slot_id=target_slot_id,
                device_name=target_device_name,
                backend=clean_backend,
                preset=cur_slot.preset,
                state=committed_state,
                lease_owner=None,
                lease_id=None,
                lease_expires_at=None,
                pending_op=None,
                pending_op_id=None,
                pending_op_pid=None,
                pending_op_host=None,
                revision=cur_slot.revision + 1,
                lease_generation=cur_slot.lease_generation,
                inventory_generation=cur_slot.inventory_generation,
                aliases=cur_slot.aliases,
                identity_unresolved=(
                    _slot_aliases_have_multiple_uuids(
                        clean_backend, (target_device_name, *cur_slot.aliases)
                    )
                    or cur_slot.identity_unresolved
                ),
                cooling_pending=(False if backend_cool_completed else cur_slot.cooling_pending),
                late_cool_eligible=(
                    False if backend_cool_completed else cur_slot.late_cool_eligible
                ),
                last_released_lease_id=cur_slot.last_released_lease_id,
                last_released_owner=cur_slot.last_released_owner,
                last_released_uuid=cur_slot.last_released_uuid,
                last_released_selector=cur_slot.last_released_selector,
                freeze_record_name=next_cool_freeze_name,
                freeze_record_basename=next_cool_freeze_basename,
                tracked_freeze_record_basenames=next_cool_tracked_basenames,
                tracked_freeze_record_owners=next_cool_tracked_owners,
                tracked_freeze_records_overflow=next_cool_tracked_overflow,
                updated_at=utc_now_iso(),
                last_error=None if result_ok else result_detail,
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


def _owner_matches_released_slot(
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
class _ReleaseChoice:
    """A retry must name exactly one target before it can reach the driver."""

    target: WarmPoolSlot | None = None
    ambiguous: tuple[WarmPoolSlot, ...] = ()


def _select_slot_for_release(
    matched_slots: Sequence[WarmPoolSlot],
    *,
    lease_id: str | None,
    owner: str | None,
    force: bool,
    cool_after: bool,
) -> _ReleaseChoice:
    """Resolve current and historical claims together, before checking authorization."""
    if not matched_slots:
        return _ReleaseChoice()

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
            return _ReleaseChoice(ambiguous=claims)
        if claims:
            return _ReleaseChoice(claims[0])
    if owner is not None:
        for slot in active:
            if slot.lease_owner == owner:
                return _ReleaseChoice(slot)

    # An owner may finish their own pending cooldown even when the same alias now
    # identifies a foreign lease. Force and explicit IDs have different precedence.
    retry = cool_after and lease_id is None
    if retry and owner is not None and not force:
        owned = tuple(
            s for s in matched_slots if s.cooling_pending and s.last_released_owner == owner
        )
        if len(owned) > 1:
            return _ReleaseChoice(ambiguous=owned)
        if owned and owned[0] in idle:
            return _ReleaseChoice(owned[0])
    if active:
        return _ReleaseChoice(active[0])

    pending = tuple(
        s
        for s in idle
        if s.cooling_pending
        and (lease_id is None or s.last_released_lease_id == lease_id)
        and _owner_matches_released_slot(s, owner=owner, force=force)
    )
    if retry and len(pending) > 1:
        return _ReleaseChoice(ambiguous=pending)
    return _ReleaseChoice(pending[0] if len(pending) == 1 else matched_slots[0])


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
            next_state = "warm" if existing.state == "leased" else existing.state
            is_mac_keep_warm_noop = clean_backend is BackendKind.MAC_NATIVE and not clean_allow_stop
            is_cooling_requested = clean_cool_after and not is_mac_keep_warm_noop
            released_unique_uuid: str | None = None
            if clean_backend in _UUID_SIMULATOR_BACKENDS:
                cand_uuid = existing.canonical_uuid()
                if cand_uuid is not None and not _slot_aliases_have_multiple_uuids(
                    clean_backend, existing.all_aliases()
                ):
                    released_unique_uuid = cand_uuid
            released_slot = WarmPoolSlot(
                slot_id=existing.slot_id,
                device_name=existing.device_name,
                backend=existing.backend,
                preset=existing.preset,
                state=next_state,
                lease_owner=None,
                lease_id=None,
                lease_expires_at=None,
                pending_op=existing.pending_op,
                pending_op_id=existing.pending_op_id,
                pending_op_pid=existing.pending_op_pid,
                pending_op_host=existing.pending_op_host,
                revision=existing.revision + 1,
                lease_generation=existing.lease_generation + 1,
                inventory_generation=existing.inventory_generation,
                aliases=existing.aliases,
                identity_unresolved=existing.identity_unresolved,
                cooling_pending=is_cooling_requested,
                late_cool_eligible=(
                    (not is_cooling_requested)
                    and (existing.lease_id is not None)
                    and (next_state not in _COOLED_STATES)
                ),
                last_released_lease_id=existing.lease_id,
                last_released_owner=existing.lease_owner,
                last_released_uuid=released_unique_uuid,
                last_released_selector=(
                    clean_name
                    if clean_backend in _UUID_SIMULATOR_BACKENDS
                    and existing.lease_id is not None
                    and released_unique_uuid is not None
                    and direct_uuid is None
                    and clean_name != existing.device_name
                    else None
                ),
                freeze_record_name=existing.freeze_record_name,
                freeze_record_basename=existing.freeze_record_basename,
                tracked_freeze_record_basenames=existing.tracked_freeze_record_basenames,
                tracked_freeze_record_owners=existing.tracked_freeze_record_owners,
                tracked_freeze_records_overflow=existing.tracked_freeze_records_overflow,
                updated_at=utc_now_iso(),
                last_error=existing.last_error,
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
                    if _is_uuid(a) and _extract_uuid(a) == stable_uuid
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
    entries: Sequence[_InventoryEntry],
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


def _next_reconciled_freeze_refs(
    slot: WarmPoolSlot,
    probe: _LiveDeviceProbe,
    *,
    remaining_uuids: frozenset[str] = frozenset(),
) -> tuple[str | None, str | None, tuple[str, ...], tuple[tuple[str, str], ...]]:
    """Compute persisted freeze-record references after reconciliation."""
    if slot.backend is not BackendKind.LINUX_X86SIM:
        return None, None, (), ()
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
    if probe.tracked_freeze_record_basenames:
        raw_tracked = probe.tracked_freeze_record_basenames
        raw_owners_map = dict(probe.tracked_freeze_record_owners)
    elif keep_prior:
        raw_tracked, _overflow = _merge_tracked_freeze_basenames(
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
        next_owners = _filter_tracked_owners(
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
        next_owners = _filter_tracked_owners(raw_owners_map.items(), next_tracked)
        next_name = raw_name
        next_basename = raw_basename
    return next_name, next_basename, next_tracked, next_owners


def _probe_backends_for_reconcile(
    clean_paths: SimboxPaths,
    backends_to_probe: Sequence[BackendKind],
    *,
    driver_map: Mapping[BackendKind, Any],
    registry: DriverRegistry | None,
    accumulated_warnings: list[str],
) -> tuple[dict[BackendKind, list[_InventoryEntry]], tuple[str, _FreezeDirSig | None]]:
    """Probe live driver inventories outside lock, capturing pre-probe x86sim freeze signature."""
    live_entries_by_backend: dict[BackendKind, list[_InventoryEntry]] = {}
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
            x86sim_pre_probe_sig = _capture_x86sim_freeze_dir_signature(clean_paths)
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
        live_entries_by_backend[bk] = entries
    return live_entries_by_backend, x86sim_pre_probe_sig


def _slot_lifecycle_fingerprint(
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


def _should_retry_or_skip_reconcile_slot(
    slot: WarmPoolSlot,
    *,
    expected: tuple[tuple[int, str, str | None], int, tuple[Any, ...]],
    x86sim_freeze_changed: bool,
) -> str:
    """Decide whether reconcile should apply, defer for fresh retry, or skip a slot."""
    if slot.pending_op is not None and _is_pending_op_owner_alive(slot):
        return "skip"
    expected_semantic, expected_gen, expected_lifecycle = expected
    current_semantic = (slot.revision, slot.updated_at, slot.pending_op_id)
    if current_semantic != expected_semantic:
        if slot.inventory_generation != expected_gen:
            expected_non_pending, expected_pending = expected_lifecycle
            current_non_pending, current_pending = _slot_lifecycle_fingerprint(slot)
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
                        slot.inventory_generation + 1
                        if bump_conflict_gen
                        else slot.inventory_generation
                    )
                    if slot.state in {"warm", "leased"}:
                        slot = replace(
                            slot,
                            state="cold",
                            revision=slot.revision + 1,
                            inventory_generation=next_conflict_gen,
                            updated_at=now.astimezone(UTC).isoformat(),
                        )
                        changed = True
                    elif bump_conflict_gen:
                        slot = replace(slot, inventory_generation=next_conflict_gen)
                    if bump_conflict_gen:
                        inventory_generation_bumped = True
                    reconciled_slots.append(slot)
                    continue
                live_state = probe.live_state

                has_active = slot.has_active_lease(now=now)
                preserve_lease = has_active or (
                    slot.state == "leased" and not slot.is_lease_expired(now=now)
                )
                slot_stored_uuids = (
                    {_extract_uuid(a) for a in slot.all_aliases() if _is_uuid(a)}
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
                    slot.last_error is not None
                    and slot.last_error.startswith(_INTERRUPTED_COOLING_ERROR_PREFIX)
                )
                has_pending_or_interrupted_cool = (
                    slot.cooling_pending
                    or slot.pending_op == "cooling"
                    or has_interrupted_cool_error
                )
                android_confirmed_ambiguous = (
                    slot.backend is BackendKind.ANDROID and probe.ambiguous_display_name
                )
                active_unanchored_sim_lease = (
                    preserve_lease
                    and slot.backend in _UUID_SIMULATOR_BACKENDS
                    and not slot_stored_uuids
                )
                unanchored_sim_cool_pending = (
                    not preserve_lease
                    and has_pending_or_interrupted_cool
                    and slot.backend in _UUID_SIMULATOR_BACKENDS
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
                    if (
                        next_owner is not None
                        or next_lease_id is not None
                        or next_expires is not None
                    ):
                        next_lease_gen += 1
                    next_owner = None
                    next_lease_id = None
                    next_expires = None

                if slot.pending_op == "warming":
                    if target_state in {"warm", "leased"}:
                        next_error = None
                    else:
                        next_error = sanitize_single_line(
                            f"Reconciled interrupted warming operation: live state is "
                            f"{target_state!r}."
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
                        elif live_state in _COOLED_STATES:
                            observed_desc = (
                                "unverified (missing stable UUID)"
                                if (
                                    slot.backend in _UUID_SIMULATOR_BACKENDS
                                    and not slot_stored_uuids
                                )
                                else "incomplete (stored candidate still active)"
                            )
                        else:
                            observed_desc = live_state
                        next_error = sanitize_single_line(
                            f"{_INTERRUPTED_COOLING_ERROR_PREFIX} live state is {observed_desc!r}."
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
                    and slot.backend in _ALIAS_CAPABLE_BACKENDS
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
                        and len(slot.all_aliases()) > _MAX_ALIASES_PER_SLOT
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
                    merged_aliases = _merge_aliases(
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
                            and _slot_aliases_have_multiple_uuids(
                                slot.backend, (slot.device_name, *merged_aliases)
                            )
                        )
                        else (
                            False
                            if (
                                _slot_aliases_uniquely_identify_uuid(
                                    slot.backend,
                                    (slot.device_name, *merged_aliases),
                                    probe.inventory_confirmed_uuid,
                                    ambiguous_display_name=probe.ambiguous_display_name,
                                )
                                or _probe_uniquely_confirms_android_running(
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
                    False
                    if (probe.all_candidates_cooled and not preserve_lease)
                    else slot.cooling_pending
                )
                next_late_cool_eligible = (
                    False
                    if (probe.all_candidates_cooled and not preserve_lease)
                    else slot.late_cool_eligible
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
                        u
                        for a in (slot.device_name, *merged_aliases)
                        if (u := _extract_uuid(a)) is not None
                    )
                    if slot.backend is BackendKind.LINUX_X86SIM
                    else frozenset()
                )
                (
                    next_freeze_record_name,
                    next_freeze_record_basename,
                    next_tracked_freeze_basenames,
                    next_tracked_freeze_owners,
                ) = _next_reconciled_freeze_refs(slot, probe, remaining_uuids=remaining_slot_uuids)
                next_tracked_freeze_overflow = (
                    bool(probe.tracked_freeze_records_overflow)
                    if slot.backend is BackendKind.LINUX_X86SIM
                    else False
                )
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
                    or slot.freeze_record_name != next_freeze_record_name
                    or slot.freeze_record_basename != next_freeze_record_basename
                    or slot.tracked_freeze_record_basenames != next_tracked_freeze_basenames
                    or slot.tracked_freeze_record_owners != next_tracked_freeze_owners
                    or slot.tracked_freeze_records_overflow != next_tracked_freeze_overflow
                    or android_confirmed_ambiguous
                )
                inventory_observed = (
                    slot.backend in {BackendKind.ANDROID, BackendKind.LINUX_X86SIM}
                    and probe.probe_error is None
                )
                next_inventory_generation = (
                    slot.inventory_generation + 1
                    if inventory_observed
                    else slot.inventory_generation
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
                    freeze_record_name=next_freeze_record_name,
                    freeze_record_basename=next_freeze_record_basename,
                    tracked_freeze_record_basenames=next_tracked_freeze_basenames,
                    tracked_freeze_record_owners=next_tracked_freeze_owners,
                    tracked_freeze_records_overflow=next_tracked_freeze_overflow,
                    updated_at=utc_now_iso() if slot_mutated else slot.updated_at,
                    last_error=next_error,
                )
                if slot_mutated:
                    changed = True
                if next_inventory_generation != slot.inventory_generation:
                    inventory_generation_bumped = True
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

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
from simbox.fabric.interop import SimlockLease, list_simlock_leases
from simbox.fabric.models import (
    MAX_DETAIL_LENGTH,
    BackendKind,
    DriverActionResult,
    validate_fabric_slug,
)
from simbox.fabric.protocol import (
    DriverRegistry,
    SimboxDriver,
    sanitize_detail,
    sanitize_json_data,
    sanitize_single_line,
    sanitize_warning,
    utc_now_iso,
    validate_driver_device_name,
    validate_driver_preset,
)
from simbox.paths import SimboxPaths
from simbox.turbo.client import NativeTurboClient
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
VALID_PENDING_OPS: frozenset[str] = frozenset({"warming", "cooling"})
VALID_POOL_ACTIONS: frozenset[str] = frozenset(
    {"warm", "cool", "acquire", "release", "reconcile", "status"}
)

_MAX_SLOT_ID_LENGTH = 256
_MAX_ALIAS_LENGTH = 256
_MAX_ALIASES_PER_SLOT = 32
_BACKEND_VALUES: frozenset[str] = frozenset(b.value for b in BackendKind)
_SAFE_TRANSITION_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z", re.ASCII)
_UUID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\Z",
    re.ASCII,
)
_ALIAS_ENTRY_KEYS: tuple[str, ...] = (
    "name",
    "udid",
    "device_id",
    "device",
    "device_name",
    "serial",
)
_COOLED_STATES: frozenset[str] = frozenset({"cold", "frozen", "standby"})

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
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise FabricError(f"{field_name} must be a positive integer or None")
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


def _normalize_alias_key(alias: str) -> str:
    if _UUID_RE.match(alias):
        return alias.lower()
    return alias


def _merge_aliases(*groups: Iterable[str]) -> tuple[str, ...]:
    merged: list[str] = []
    seen: set[str] = set()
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
            key = _normalize_alias_key(cleaned)
            if key not in seen:
                seen.add(key)
                merged.append(cleaned)
                if len(merged) >= _MAX_ALIASES_PER_SLOT:
                    return tuple(merged)
    return tuple(merged)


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
    aliases: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _validate_backend(self.backend)
        validate_driver_device_name(self.device_name)
        validate_slot_id(self.slot_id, backend=self.backend)
        if self.preset is not None:
            validate_driver_preset(self.preset)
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
        if not isinstance(self.aliases, tuple):
            raise FabricError(f"aliases must be a tuple of str, got {type(self.aliases).__name__}")
        if len(self.aliases) > _MAX_ALIASES_PER_SLOT:
            raise FabricError(f"aliases exceeds maximum of {_MAX_ALIASES_PER_SLOT} entries")
        for idx, alias in enumerate(self.aliases):
            _validate_alias(alias, f"aliases[{idx}]")
        _validate_iso_timestamp(self.updated_at, "updated_at")
        _validate_optional_detail(self.last_error, "last_error")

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

    def all_aliases(self) -> tuple[str, ...]:
        """Return deduplicated identifiers for this slot including ``device_name``."""
        return _merge_aliases((self.device_name,), self.aliases)

    def to_dict(self) -> dict[str, Any]:
        return {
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
            "aliases": list(self.aliases),
            "updated_at": self.updated_at,
            "last_error": self.last_error,
        }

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
            aliases=tuple(raw_aliases),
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
        if not isinstance(self.state, str) or self.state not in VALID_SLOT_STATES:
            valid_states = ", ".join(sorted(VALID_SLOT_STATES))
            raise FabricError(f"Invalid state {self.state!r}; expected one of: {valid_states}")
        if self.previous_state is not None and (
            not isinstance(self.previous_state, str) or self.previous_state not in VALID_SLOT_STATES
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


# ---------------------------------------------------------------------------
# Operation Ownership & Alias Matching Helpers
# ---------------------------------------------------------------------------


def _is_pending_op_owner_alive(slot: WarmPoolSlot) -> bool:
    """Return True if ``slot.pending_op`` is owned by a live process/operation."""
    if slot.pending_op is None:
        return False
    pid = slot.pending_op_pid
    if pid is None:
        # Legacy/abandoned marker without an owner PID is eligible for recovery.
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
    except OSError as exc:
        return exc.errno != errno.ESRCH
    return True


def _find_matching_slots(
    snapshot: WarmPoolSnapshot,
    backend: BackendKind,
    aliases: Iterable[str],
) -> list[WarmPoolSlot]:
    """Find all slots for ``backend`` matching any normalized alias in ``aliases``."""
    target_keys = {_normalize_alias_key(a) for a in aliases if isinstance(a, str) and a}
    if not target_keys:
        return []
    exact_matches: list[WarmPoolSlot] = []
    alias_matches: list[WarmPoolSlot] = []
    for slot in snapshot.slots:
        if slot.backend is not backend:
            continue
        if _normalize_alias_key(slot.device_name) in target_keys:
            exact_matches.append(slot)
        elif any(_normalize_alias_key(a) in target_keys for a in slot.aliases):
            alias_matches.append(slot)
    return [*exact_matches, *alias_matches]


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
    for existing in snapshot.slots:
        if existing.backend is slot.backend and existing.device_name == slot.device_name:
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


def _has_x86sim_freeze_record(paths: SimboxPaths, device_name: str) -> bool:
    freeze_path = paths.native_freeze_dir / f"{device_name}.json"
    try:
        st = os.lstat(freeze_path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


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


def _extract_entry_aliases(entry: Mapping[str, Any]) -> tuple[str, ...]:
    raw_values: list[str] = []
    for key in _ALIAS_ENTRY_KEYS:
        val = entry.get(key)
        if isinstance(val, str) and val.strip():
            raw_values.append(val.strip())
    return _merge_aliases(raw_values)


def _extract_aliases_from_action_data(data: Mapping[str, Any]) -> tuple[str, ...]:
    collected: list[str] = []
    for key in _ALIAS_ENTRY_KEYS:
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            collected.append(val.strip())
    for nested_key in ("device", "vm", "simulator"):
        nested = data.get(nested_key)
        if isinstance(nested, Mapping):
            collected.extend(_extract_entry_aliases(nested))
    return _merge_aliases(collected)


def _inspect_live_device_entries(driver: Any) -> list[Mapping[str, Any]] | None:
    """Call ``driver.list_devices()`` and return normalized mapping entries."""
    list_fn = getattr(driver, "list_devices", None)
    if not callable(list_fn):
        return None
    raw_devices = list_fn()
    if not isinstance(raw_devices, Sequence) or isinstance(raw_devices, (str, bytes)):
        return None
    entries: list[Mapping[str, Any]] = []
    for item in raw_devices:
        if isinstance(item, Mapping):
            entries.append(item)
        elif hasattr(item, "to_dict") and callable(item.to_dict):
            converted = item.to_dict()
            if isinstance(converted, Mapping):
                entries.append(converted)
    return entries


def _resolve_live_entry_and_aliases(
    paths: SimboxPaths,
    backend: BackendKind,
    device_name: str,
    driver: Any,
    *,
    entries: Sequence[Mapping[str, Any]] | None = None,
) -> tuple[str, Mapping[str, Any] | None, tuple[str, ...]]:
    """Probe live driver inventory for ``device_name`` and return ``(state, entry, aliases)``."""
    raw_entries = entries
    if raw_entries is None and driver is not None:
        try:
            raw_entries = _inspect_live_device_entries(driver)
        except (SimboxError, OSError):
            raw_entries = None

    target_key = _normalize_alias_key(device_name)
    matched_entry: Mapping[str, Any] | None = None
    discovered_aliases: list[str] = [device_name]
    if raw_entries is not None:
        for entry in raw_entries:
            entry_aliases = _extract_entry_aliases(entry)
            if any(_normalize_alias_key(a) == target_key for a in entry_aliases):
                if matched_entry is None:
                    matched_entry = entry
                discovered_aliases.extend(entry_aliases)

    aliases = _merge_aliases(discovered_aliases)
    if matched_entry is None:
        if backend is BackendKind.LINUX_X86SIM and _has_x86sim_freeze_record(paths, device_name):
            return "frozen", None, aliases
        return ("cold" if raw_entries is not None else "unknown"), None, aliases

    is_frozen_entry = matched_entry.get("frozen") is True
    raw_state = matched_entry.get("state") or matched_entry.get("status")
    if raw_state is None and isinstance(matched_entry.get("running"), bool):
        raw_state = "running" if matched_entry["running"] else "stopped"
    normalized = _normalize_live_device_state(raw_state, frozen=is_frozen_entry)
    if backend is BackendKind.LINUX_X86SIM and normalized != "cold":
        for alias in aliases:
            if _has_x86sim_freeze_record(paths, alias):
                return "frozen", matched_entry, aliases
    return normalized, matched_entry, aliases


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


def _normalize_simlock_resource_key(resource: str) -> str:
    if ":" in resource:
        prefix, suffix = resource.split(":", 1)
        return f"{prefix}:{_normalize_alias_key(suffix)}"
    return _normalize_alias_key(resource)


def _find_active_simlock_lease(
    paths: SimboxPaths,
    *,
    aliases: Iterable[str],
    backend: BackendKind,
    now: datetime,
) -> SimlockLease | None:
    """Return an active non-expired ``simlock`` lease matching any alias or ``backend:alias``."""
    candidate_keys: set[str] = set()
    for alias in aliases:
        if not isinstance(alias, str) or not alias:
            continue
        norm = _normalize_alias_key(alias)
        candidate_keys.add(norm)
        candidate_keys.add(f"{backend.value}:{norm}")
    if not candidate_keys:
        return None
    leases = list_simlock_leases(paths=paths)
    for lease in leases:
        if lease.expired or not lease.active:
            continue
        exp = _parse_iso_utc(lease.expires_at)
        if exp is not None and exp <= now:
            continue
        if _normalize_simlock_resource_key(lease.resource) in candidate_keys:
            return lease
    return None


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


def _check_cool_backend_policy(
    backend: BackendKind,
    *,
    allow_stop: bool,
    driver: Any | None,
    device_name: str,
) -> tuple[bool, str, str, tuple[str, ...]]:
    """Return ``(supported, transition, detail, warnings)`` shared by dry-run and real cool."""
    if backend is BackendKind.EXTERNAL_INTEROP and not allow_stop:
        warn = sanitize_warning(
            f"Cooling {backend.value!r} requires allow_stop=True for {device_name!r}."
        )
        return (
            False,
            "unsupported",
            f"Cooling is unsupported for backend {backend.value!r} without allow_stop=True.",
            (warn,),
        )
    if (
        backend is BackendKind.MAC_TART_VM
        and not allow_stop
        and driver is not None
        and not callable(getattr(driver, "suspend_device", None))
    ):
        warn = sanitize_warning(
            f"mac-tart-vm driver does not expose suspend_device for {device_name!r}; "
            "pass allow_stop=True to stop instead."
        )
        return (
            False,
            "noop",
            f"Cannot suspend Tart VM {device_name!r}: driver does not expose suspend_device "
            "(pass allow_stop=True to stop).",
            (warn,),
        )
    return True, "ok", "", ()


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
) -> tuple[bool, str, str, str, dict[str, Any]]:
    """Run backend-specific warm dispatch.

    Returns ``(ok, final_state, transition, detail, data)``.
    """
    if backend is BackendKind.LINUX_X86SIM:
        live_state = pre_probed_live_state
        if live_state is None:
            live_state, _entry, _aliases = _resolve_live_entry_and_aliases(
                paths, backend, device_name, driver
            )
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
            raw = driver.boot_device(device_name, preset=preset)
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

        raw = driver.boot_device(device_name, preset=preset)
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
            live_state, _entry, _aliases = _resolve_live_entry_and_aliases(
                paths, backend, device_name, driver
            )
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


def _execute_backend_cool(
    paths: SimboxPaths,
    *,
    backend: BackendKind,
    device_name: str,
    driver: Any,
    is_default_builtin: bool,
    allow_stop: bool,
    previous_state: str,
) -> tuple[bool, str, str, str, tuple[str, ...], dict[str, Any]]:
    """Run backend-specific cool dispatch.

    Returns ``(ok, final_state, transition, detail, warnings, data)``.
    """
    if backend is BackendKind.LINUX_X86SIM:
        freeze_fn = getattr(driver, "freeze_device", None)
        if callable(freeze_fn):
            raw = freeze_fn(device_name)
            ok, detail, data = _interpret_driver_outcome(
                raw,
                default_ok_detail=f"Frozen x86sim device {device_name!r}",
                default_fail_detail=f"Failed to freeze x86sim device {device_name!r}",
            )
            return (
                ok,
                ("frozen" if ok else previous_state),
                ("frozen" if ok else "failed"),
                detail,
                (),
                data,
            )
        if is_default_builtin or isinstance(driver, LinuxX86SimDriver):
            record = NativeTurboClient(paths=paths).freeze_device(device_name)
            return (
                True,
                "frozen",
                "frozen",
                f"Frozen x86sim device {device_name!r} via {record.method}",
                (),
                {"record": sanitize_json_data(record.to_dict())},
            )
        if allow_stop and callable(getattr(driver, "stop_device", None)):
            raw = driver.stop_device(device_name)
            ok, detail, data = _interpret_driver_outcome(
                raw,
                default_ok_detail=f"Stopped x86sim device {device_name!r}",
                default_fail_detail=f"Failed to stop x86sim device {device_name!r}",
            )
            return (
                ok,
                ("cold" if ok else previous_state),
                ("stopped" if ok else "failed"),
                detail,
                (),
                data,
            )
        warn = sanitize_warning(f"x86sim driver does not expose freeze_device for {device_name!r}.")
        return (
            False,
            previous_state,
            "unsupported",
            f"Cannot freeze x86sim device {device_name!r}: driver does not expose freeze_device.",
            (warn,),
            {},
        )

    if backend is BackendKind.LINUX_KVM_VM:
        standby_fn = getattr(driver, "standby_device", None)
        if callable(standby_fn):
            raw = standby_fn(device_name)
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
        if is_default_builtin and isinstance(driver, LinuxKvmVmDriver):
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
        stop_fn = getattr(driver, "stop_device", None)
        if callable(stop_fn) and _callable_accepts_kwarg(stop_fn, "standby"):
            raw = stop_fn(device_name, standby=True)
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
        if allow_stop and callable(stop_fn):
            raw = stop_fn(device_name)
            ok, detail, data = _interpret_driver_outcome(
                raw,
                default_ok_detail=f"Stopped KVM VM {device_name!r}",
                default_fail_detail=f"Failed to stop KVM VM {device_name!r}",
            )
            return (
                ok,
                ("cold" if ok else previous_state),
                ("stopped" if ok else "failed"),
                detail,
                (),
                data,
            )
        warn = sanitize_warning(
            f"KVM driver does not expose standby_device for {device_name!r}; pass allow_stop=True "
            "to stop instead."
        )
        return (
            False,
            previous_state,
            "unsupported",
            f"Cannot place KVM VM {device_name!r} into standby: driver does not expose "
            "standby_device (pass allow_stop=True to stop).",
            (warn,),
            {},
        )

    if backend is BackendKind.MAC_NATIVE:
        if not allow_stop:
            kept_state = previous_state if previous_state in {"warm", "cold"} else "cold"
            return (
                True,
                kept_state,
                "noop",
                f"Keeping mac-native simulator {device_name!r} pre-booted warm "
                "(pass allow_stop=True to shut down).",
                (),
                {"kept_warm": kept_state == "warm", "allow_stop": False},
            )
        raw = driver.stop_device(device_name)
        ok, detail, data = _interpret_driver_outcome(
            raw,
            default_ok_detail=f"Stopped mac-native simulator {device_name!r}",
            default_fail_detail=f"Failed to stop mac-native simulator {device_name!r}",
        )
        return (
            ok,
            ("cold" if ok else previous_state),
            ("stopped" if ok else "failed"),
            detail,
            (),
            data,
        )

    if backend is BackendKind.ANDROID:
        raw = driver.stop_device(device_name)
        ok, detail, data = _interpret_driver_outcome(
            raw,
            default_ok_detail=(
                f"Stopped Android emulator {device_name!r} (Quick Boot snapshot saved)"
            ),
            default_fail_detail=f"Failed to stop Android emulator {device_name!r}",
        )
        return (
            ok,
            ("cold" if ok else previous_state),
            ("stopped" if ok else "failed"),
            detail,
            (),
            data,
        )

    if backend is BackendKind.MAC_TART_VM:
        suspend_fn = getattr(driver, "suspend_device", None)
        if callable(suspend_fn):
            raw = suspend_fn(device_name)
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
        if allow_stop:
            raw = driver.stop_device(device_name)
            ok, detail, data = _interpret_driver_outcome(
                raw,
                default_ok_detail=f"Stopped Tart VM {device_name!r}",
                default_fail_detail=f"Failed to stop Tart VM {device_name!r}",
            )
            return (
                ok,
                ("cold" if ok else previous_state),
                ("stopped" if ok else "failed"),
                detail,
                (),
                data,
            )
        warn = sanitize_warning(
            f"mac-tart-vm driver does not expose suspend_device for {device_name!r}; "
            "pass allow_stop=True to stop instead."
        )
        return (
            False,
            previous_state,
            "noop",
            f"Cannot suspend Tart VM {device_name!r}: driver does not expose suspend_device "
            "(pass allow_stop=True to stop).",
            (warn,),
            {"allow_stop": False},
        )

    if backend is BackendKind.EXTERNAL_INTEROP and allow_stop:
        raw = driver.stop_device(device_name)
        ok, detail, data = _interpret_driver_outcome(
            raw,
            default_ok_detail=f"Stopped external device {device_name!r}",
            default_fail_detail=f"Failed to stop external device {device_name!r}",
        )
        return (
            ok,
            ("cold" if ok else previous_state),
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
    candidate_aliases: tuple[str, ...],
    started: float,
) -> tuple[WarmPoolActionResult | None, WarmPoolSlot | None, tuple[str, ...]]:
    """Evaluate admission/fast-path under lock.

    Returns ``(immediate_result, matched_slot, all_aliases)``. When ``immediate_result``
    is ``None``, the caller should proceed to reserve and execute warming.
    """
    now = datetime.now(UTC)
    matched_slots = _find_matching_slots(snapshot, clean_backend, candidate_aliases)
    primary_slot = matched_slots[0] if matched_slots else None
    all_aliases = _merge_aliases(
        candidate_aliases,
        *(slot.all_aliases() for slot in matched_slots),
    )

    # 1. Reject if any alias-matched slot currently has a live in-flight operation.
    for slot in matched_slots:
        if slot.pending_op is not None and _is_pending_op_owner_alive(slot):
            return (
                _busy_pending_refusal(action=action, slot=slot, started=started),
                slot,
                all_aliases,
            )

    # 2. Enforce warm-pool lease exclusivity when caller requests a lease.
    if clean_owner is not None:
        for slot in matched_slots:
            if not slot.is_actively_leased(now=now):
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
                    all_aliases,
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
                    all_aliases,
                )
            # Same-owner reentrant renewal on acquire_warm_slot (check simlock first).
            if action == "acquire" and clean_ttl is not None:
                simlock_err, simlock_res = _check_simlock_for_owner(
                    clean_paths,
                    action=action,
                    slot_id=slot.slot_id,
                    device_name=slot.device_name,
                    backend=clean_backend,
                    owner=clean_owner,
                    aliases=all_aliases,
                    previous_state=slot.state,
                    existing=slot,
                    now=now,
                    started=started,
                )
                if simlock_err and simlock_res is not None:
                    return simlock_res, slot, all_aliases
                expires_at = _format_utc_iso(now + timedelta(seconds=clean_ttl))
                renewed = replace(
                    slot,
                    state="leased",
                    lease_owner=clean_owner,
                    lease_id=slot.lease_id or f"wpl-{secrets.token_hex(8)}",
                    lease_expires_at=expires_at,
                    updated_at=utc_now_iso(),
                    last_error=None,
                    revision=slot.revision + 1,
                    lease_generation=slot.lease_generation + 1,
                    aliases=all_aliases,
                )
                if not clean_dry_run:
                    _save_snapshot_locked(clean_paths, _upsert_slot(snapshot, renewed))
                return (
                    WarmPoolActionResult(
                        ok=True,
                        action=action,
                        slot_id=renewed.slot_id,
                        device_name=renewed.device_name,
                        backend=clean_backend,
                        state="leased",
                        previous_state=slot.state,
                        transition="dry_run" if clean_dry_run else "renewed",
                        detail=(
                            f"Renewed warm pool lease {renewed.lease_id} "
                            f"for {renewed.device_name!r}"
                        ),
                        slot=renewed,
                        duration_ms=_duration_ms(started),
                        data={
                            "lease_id": renewed.lease_id,
                            "lease_expires_at": expires_at,
                            "lease_generation": renewed.lease_generation,
                        },
                    ),
                    renewed,
                    all_aliases,
                )

        # 3. Check active simlock leases across ALL known aliases (Astra P1 #5 & #6).
        target_name = primary_slot.device_name if primary_slot is not None else clean_name
        target_slot_id = (
            primary_slot.slot_id
            if primary_slot is not None
            else canonical_slot_id(clean_backend, clean_name)
        )
        prev_st = primary_slot.state if primary_slot is not None else "cold"
        simlock_err, simlock_res = _check_simlock_for_owner(
            clean_paths,
            action=action,
            slot_id=target_slot_id,
            device_name=target_name,
            backend=clean_backend,
            owner=clean_owner,
            aliases=all_aliases,
            previous_state=prev_st,
            existing=primary_slot,
            now=now,
            started=started,
        )
        if simlock_err and simlock_res is not None:
            return simlock_res, primary_slot, all_aliases

    # 4. Direct acquire on an already-warm slot (clock read under lock!).
    if action == "acquire" and clean_owner is not None and clean_ttl is not None:
        if (
            primary_slot is not None
            and primary_slot.state == "warm"
            and primary_slot.pending_op is None
        ):
            lease_id = f"wpl-{secrets.token_hex(8)}"
            expires_at = _format_utc_iso(now + timedelta(seconds=clean_ttl))
            leased_slot = WarmPoolSlot(
                slot_id=primary_slot.slot_id,
                device_name=primary_slot.device_name,
                backend=clean_backend,
                preset=clean_preset or primary_slot.preset,
                state="leased",
                lease_owner=clean_owner,
                lease_id=lease_id,
                lease_expires_at=expires_at,
                pending_op=None,
                updated_at=utc_now_iso(),
                last_error=None,
                revision=primary_slot.revision + 1,
                lease_generation=primary_slot.lease_generation + 1,
                aliases=all_aliases,
            )
            if not clean_dry_run:
                _save_snapshot_locked(clean_paths, _upsert_slot(snapshot, leased_slot))
            return (
                WarmPoolActionResult(
                    ok=True,
                    action="acquire",
                    slot_id=leased_slot.slot_id,
                    device_name=leased_slot.device_name,
                    backend=clean_backend,
                    state="leased",
                    previous_state=primary_slot.state,
                    transition="dry_run" if clean_dry_run else "acquired",
                    detail=(
                        f"Acquired warm slot {leased_slot.slot_id!r} for {clean_owner!r} "
                        f"(lease_id={lease_id})"
                    ),
                    slot=leased_slot,
                    duration_ms=_duration_ms(started),
                    data={
                        "lease_id": lease_id,
                        "lease_expires_at": expires_at,
                        "lease_generation": leased_slot.lease_generation,
                    },
                ),
                leased_slot,
                all_aliases,
            )
        if not clean_auto_warm:
            prev_state = primary_slot.state if primary_slot is not None else "cold"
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
                    data={"auto_warm": False},
                ),
                primary_slot,
                all_aliases,
            )

    return None, primary_slot, all_aliases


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
) -> tuple[bool, WarmPoolActionResult | None]:
    """Fail closed if a different owner holds an active simlock lease or inspection fails."""
    try:
        simlock_lease = _find_active_simlock_lease(
            paths,
            aliases=aliases,
            backend=backend,
            now=now,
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
    if simlock_lease is not None and simlock_lease.owner != owner:
        warn = sanitize_warning(
            f"Device {device_name!r} is leased in simlock by {simlock_lease.owner!r}."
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
                    f"{simlock_lease.lease_id!r} (owner={simlock_lease.owner!r}, "
                    f"expires_at={simlock_lease.expires_at!r})."
                ),
                slot=existing,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={"simlock_lease": simlock_lease.to_dict()},
            ),
        )
    return False, None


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
    clean_preset = validate_driver_preset(preset) if preset is not None else None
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

    # Fast-path check under lock: handles already-warm acquire, reentrant renew, active lease
    # rejection, busy pending_op rejection, and stored-alias matches with zero driver calls.
    with warm_pool_lock(clean_paths):
        initial_snap = _load_snapshot_locked(clean_paths)
        fast_result, fast_slot, known_aliases = _evaluate_warm_or_acquire_locked(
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
            candidate_aliases=(clean_name,),
            started=started,
        )
        if fast_result is not None:
            return fast_result
        if clean_dry_run and not (
            clean_owner is not None and resolved_driver is not None and fast_slot is None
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
            previous_state=None,
            transition="unsupported",
            detail=(
                f"Cannot {action} {clean_name!r}: no driver available for backend "
                f"{clean_backend.value!r}."
            ),
            slot=None,
            duration_ms=_duration_ms(started),
            warnings=(warn,),
            data={"missing_driver": clean_backend.value},
        )

    # Probe live aliases + live state OUTSIDE lock before reserving so name/UDID aliases are
    # caught before mutating anything and flock is never held during driver I/O.
    pre_live_state, _entry, live_aliases = _resolve_live_entry_and_aliases(
        clean_paths,
        clean_backend,
        clean_name,
        resolved_driver,
    )
    combined_aliases = _merge_aliases(known_aliases, live_aliases)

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
    reserved_lease_id: str | None

    try:
        with warm_pool_lock(clean_paths):
            snapshot = _load_snapshot_locked(clean_paths)
            # Re-evaluate admission atomically with all discovered aliases!
            check_result, existing_slot, final_aliases = _evaluate_warm_or_acquire_locked(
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
                candidate_aliases=combined_aliases,
                started=started,
            )
            if check_result is not None:
                return check_result

            if clean_dry_run:
                target_id = (
                    existing_slot.slot_id
                    if existing_slot is not None
                    else canonical_slot_id(clean_backend, clean_name)
                )
                target_dev = existing_slot.device_name if existing_slot is not None else clean_name
                return WarmPoolActionResult(
                    ok=True,
                    action=action,
                    slot_id=target_id,
                    device_name=target_dev,
                    backend=clean_backend,
                    state="leased" if clean_owner is not None else "warm",
                    previous_state=existing_slot.state if existing_slot is not None else None,
                    transition="dry_run",
                    detail=(
                        f"Dry-run: would warm {clean_backend.value} device {target_dev!r}"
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
            target_device_name = (
                existing_slot.device_name if existing_slot is not None else clean_name
            )
            target_slot_id = (
                existing_slot.slot_id
                if existing_slot is not None
                else canonical_slot_id(clean_backend, target_device_name)
            )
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
            reserved_lease_id = (
                existing_slot.lease_id
                if (
                    existing_slot is not None
                    and existing_active_lease
                    and clean_owner is not None
                    and existing_slot.lease_owner == clean_owner
                )
                else None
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
                aliases=final_aliases,
                updated_at=utc_now_iso(),
                last_error=None,
            )
            _register_local_op(my_op_id)
            reserved = True
            _save_snapshot_locked(clean_paths, _upsert_slot(snapshot, pending_slot))

        # Phase 2: Execute driver I/O outside lock. Unexpected crashes unregister local op
        # in `finally:` while leaving pending_op on disk for reconcile_warm_pool().
        try:
            ok, final_state, warm_transition, detail, extra_data = _execute_backend_warm(
                clean_paths,
                backend=clean_backend,
                device_name=clean_name,
                preset=effective_preset,
                driver=resolved_driver,
                is_default_builtin=is_default_builtin,
                pre_probed_live_state=pre_live_state,
            )
        except (SimboxError, OSError) as exc:
            ok = False
            final_state = (
                previous_state if previous_state in {"cold", "frozen", "standby"} else "cold"
            )
            warm_transition = "failed"
            detail = sanitize_detail(str(exc)) or f"Failed to warm {clean_name!r}"
            extra_data = {"error_type": type(exc).__name__}

        post_aliases = _extract_aliases_from_action_data(extra_data)

        # Phase 3: Re-acquire lock, verify reservation & lease_generation, and compute fresh TTL!
        with warm_pool_lock(clean_paths):
            commit_now = datetime.now(UTC)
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

            merged_post_aliases = _merge_aliases(cur_slot.all_aliases(), post_aliases)
            cur_has_active_lease = cur_slot.is_actively_leased(now=commit_now)
            lease_gen_unchanged = cur_slot.lease_generation == reserved_lease_generation

            result_ok = ok
            result_transition = "acquired" if (action == "acquire" and ok) else warm_transition
            result_detail = sanitize_detail(detail)
            result_warnings: tuple[str, ...] = ()

            if ok and clean_owner is not None and clean_ttl is not None:
                if not lease_gen_unchanged:
                    # Another operation released or replaced the lease during driver I/O.
                    if cur_has_active_lease and cur_slot.lease_owner != clean_owner:
                        committed_state = "leased"
                        committed_owner: str | None = cur_slot.lease_owner
                        committed_lease_id: str | None = cur_slot.lease_id
                        committed_expires: str | None = cur_slot.lease_expires_at
                        committed_lease_gen = cur_slot.lease_generation
                        result_ok = False
                        result_transition = "refused_leased"
                        result_detail = sanitize_detail(
                            f"Cannot lease {target_device_name!r} to {clean_owner!r}: slot was "
                            f"concurrently leased by {cur_slot.lease_owner!r} "
                            f"(lease_id={cur_slot.lease_id})."
                        )
                        result_warnings = (
                            sanitize_warning(
                                f"Slot {target_slot_id!r} was concurrently leased by "
                                f"{cur_slot.lease_owner!r}."
                            ),
                        )
                    elif reserved_lease_id is not None:
                        # Prior lease was released or replaced during warming: NEVER restore it!
                        committed_state = "leased" if cur_has_active_lease else final_state
                        committed_owner = cur_slot.lease_owner if cur_has_active_lease else None
                        committed_lease_id = cur_slot.lease_id if cur_has_active_lease else None
                        committed_expires = (
                            cur_slot.lease_expires_at if cur_has_active_lease else None
                        )
                        committed_lease_gen = cur_slot.lease_generation
                        result_ok = False
                        result_transition = "lease_changed"
                        result_detail = sanitize_detail(
                            f"Device {target_device_name!r} warmed, but prior lease "
                            f"{reserved_lease_id!r} was concurrently released or replaced "
                            "and was not restored."
                        )
                        result_warnings = (
                            sanitize_warning(
                                f"Lease {reserved_lease_id!r} on {target_slot_id!r} changed "
                                "during warming and was not restored."
                            ),
                        )
                    elif cur_has_active_lease and not clean_reentrant:
                        committed_state = "leased"
                        committed_owner = cur_slot.lease_owner
                        committed_lease_id = cur_slot.lease_id
                        committed_expires = cur_slot.lease_expires_at
                        committed_lease_gen = cur_slot.lease_generation
                        result_ok = False
                        result_transition = "refused_leased"
                        result_detail = sanitize_detail(
                            f"Slot {target_slot_id!r} already acquired an active lease "
                            f"({cur_slot.lease_id!r}) during warming."
                        )
                        result_warnings = (
                            sanitize_warning(
                                f"Slot {target_slot_id!r} was concurrently leased during warming."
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
                            aliases=merged_post_aliases,
                            previous_state=previous_state,
                            existing=cur_slot,
                            now=commit_now,
                            started=started,
                        )
                        if sl_err and sl_res is not None:
                            committed_state = final_state
                            committed_owner = None
                            committed_lease_id = None
                            committed_expires = None
                            committed_lease_gen = cur_slot.lease_generation
                            result_ok = False
                            result_transition = sl_res.transition
                            result_detail = sl_res.detail
                            result_warnings = sl_res.warnings
                        else:
                            committed_state = "leased"
                            committed_owner = clean_owner
                            committed_lease_id = f"wpl-{secrets.token_hex(8)}"
                            committed_expires = _format_utc_iso(
                                commit_now + timedelta(seconds=clean_ttl)
                            )
                            committed_lease_gen = cur_slot.lease_generation + 1
                else:
                    # Lease generation unchanged during boot: re-verify simlock with post-boot
                    # aliases and compute fresh TTL starting NOW at commit time!
                    sl_err, sl_res = _check_simlock_for_owner(
                        clean_paths,
                        action=action,
                        slot_id=target_slot_id,
                        device_name=target_device_name,
                        backend=clean_backend,
                        owner=clean_owner,
                        aliases=merged_post_aliases,
                        previous_state=previous_state,
                        existing=cur_slot,
                        now=commit_now,
                        started=started,
                    )
                    if sl_err and sl_res is not None:
                        committed_state = final_state
                        committed_owner = None
                        committed_lease_id = None
                        committed_expires = None
                        committed_lease_gen = cur_slot.lease_generation
                        result_ok = False
                        result_transition = sl_res.transition
                        result_detail = sl_res.detail
                        result_warnings = sl_res.warnings
                    else:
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
                            commit_now + timedelta(seconds=clean_ttl)
                        )
                        committed_lease_gen = cur_slot.lease_generation + 1
            elif cur_has_active_lease:
                committed_state = "leased" if ok else final_state
                committed_owner = cur_slot.lease_owner
                committed_lease_id = cur_slot.lease_id
                committed_expires = cur_slot.lease_expires_at
                committed_lease_gen = cur_slot.lease_generation
            else:
                committed_state = final_state
                committed_owner = None
                committed_lease_id = None
                committed_expires = None
                committed_lease_gen = cur_slot.lease_generation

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
                aliases=merged_post_aliases,
                updated_at=utc_now_iso(),
                last_error=None if ok else sanitize_detail(detail),
            )
            _save_snapshot_locked(clean_paths, _upsert_slot(current_snapshot, final_slot))
    finally:
        if reserved:
            _unregister_local_op(my_op_id)

    out_data: dict[str, Any] = dict(extra_data)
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


def _evaluate_cool_guards_locked(
    clean_paths: SimboxPaths,
    snapshot: WarmPoolSnapshot,
    *,
    clean_name: str,
    clean_backend: BackendKind,
    candidate_aliases: tuple[str, ...],
    started: float,
) -> tuple[WarmPoolActionResult | None, WarmPoolSlot | None, tuple[str, ...]]:
    """Verify warm-pool leases, live pending ops, and simlock leases before cooling."""
    now = datetime.now(UTC)
    matched_slots = _find_matching_slots(snapshot, clean_backend, candidate_aliases)
    primary_slot = matched_slots[0] if matched_slots else None
    all_aliases = _merge_aliases(
        candidate_aliases,
        *(slot.all_aliases() for slot in matched_slots),
    )

    # Guard 1: Never cool a device that is leased on ANY matching slot/alias.
    for slot in matched_slots:
        if slot.is_protected_from_cooling(now=now):
            warn = sanitize_warning(
                f"Refusing to cool leased device {slot.device_name!r} "
                f"(owner={slot.lease_owner or 'unknown'}, "
                f"lease_id={slot.lease_id or 'none'})."
            )
            return (
                WarmPoolActionResult(
                    ok=False,
                    action="cool",
                    slot_id=slot.slot_id,
                    device_name=slot.device_name,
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
                    data={
                        "lease_owner": slot.lease_owner,
                        "lease_id": slot.lease_id,
                        "lease_expires_at": slot.lease_expires_at,
                    },
                ),
                slot,
                all_aliases,
            )

    # Guard 2: Reject if another live operation currently owns any matching slot.
    for slot in matched_slots:
        if slot.pending_op is not None and _is_pending_op_owner_alive(slot):
            return (
                _busy_pending_refusal(action="cool", slot=slot, started=started),
                slot,
                all_aliases,
            )

    # Guard 3: Never cool a device with an active non-expired simlock lease on any alias.
    target_slot_id = (
        primary_slot.slot_id
        if primary_slot is not None
        else canonical_slot_id(clean_backend, clean_name)
    )
    target_dev = primary_slot.device_name if primary_slot is not None else clean_name
    prev_state = primary_slot.state if primary_slot is not None else "cold"
    try:
        simlock_lease = _find_active_simlock_lease(
            clean_paths,
            aliases=all_aliases,
            backend=clean_backend,
            now=now,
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
            all_aliases,
        )

    if simlock_lease is not None:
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
                    f"{simlock_lease.lease_id!r} (owner={simlock_lease.owner!r}, "
                    f"expires_at={simlock_lease.expires_at!r}). Release the simlock lease first."
                ),
                slot=primary_slot,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={"simlock_lease": simlock_lease.to_dict()},
            ),
            primary_slot,
            all_aliases,
        )

    return None, primary_slot, all_aliases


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

    # Fast-path guard check under lock (zero driver calls if already refused or tracked
    # mac-native allow_stop=False no-op!).
    with warm_pool_lock(clean_paths):
        initial_snap = _load_snapshot_locked(clean_paths)
        refusal, initial_slot, known_aliases = _evaluate_cool_guards_locked(
            clean_paths,
            initial_snap,
            clean_name=clean_name,
            clean_backend=clean_backend,
            candidate_aliases=(clean_name,),
            started=started,
        )
        if refusal is not None:
            return refusal

        # Fail closed immediately on unsupported backend policy (e.g. external-interop or
        # mac-tart-vm without suspend_device when allow_stop=False) without invoking the driver.
        fast_target_dev = initial_slot.device_name if initial_slot is not None else clean_name
        fast_target_id = (
            initial_slot.slot_id
            if initial_slot is not None
            else canonical_slot_id(clean_backend, fast_target_dev)
        )
        fast_prev = initial_slot.state if initial_slot is not None else "cold"
        policy_ok, policy_transition, policy_detail, policy_warnings = _check_cool_backend_policy(
            clean_backend,
            allow_stop=clean_allow_stop,
            driver=resolved_driver,
            device_name=fast_target_dev,
        )
        if not policy_ok:
            return WarmPoolActionResult(
                ok=False,
                action="cool",
                slot_id=fast_target_id,
                device_name=fast_target_dev,
                backend=clean_backend,
                state=fast_prev,
                previous_state=fast_prev,
                transition=policy_transition,
                detail=sanitize_detail(policy_detail),
                slot=initial_slot,
                duration_ms=_duration_ms(started),
                warnings=policy_warnings,
                data={"allow_stop": clean_allow_stop, "dry_run": clean_dry_run},
            )

        # Already-tracked mac-native simulator cooled with allow_stop=False is a pure no-op
        # preserving its existing tracked state without touching the driver.
        if (
            clean_backend is BackendKind.MAC_NATIVE
            and not clean_allow_stop
            and initial_slot is not None
        ):
            kept_state = initial_slot.state if initial_slot.state in {"warm", "cold"} else "cold"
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
                    f"Keeping mac-native simulator {initial_slot.device_name!r} pre-booted warm "
                    "(pass allow_stop=True to shut down)."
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

    # Probe live aliases + live state OUTSIDE lock before reserving/cooling so UDID/name
    # aliases cannot bypass warm-pool or simlock lease protection, and untracked mac-native
    # devices are never fabricated as "warm" without live verification (CodeRabbit 1240).
    live_state = "unknown"
    live_aliases: tuple[str, ...] = (clean_name,)
    if resolved_driver is not None:
        live_state, _entry, live_aliases = _resolve_live_entry_and_aliases(
            clean_paths,
            clean_backend,
            clean_name,
            resolved_driver,
        )
    combined_aliases = _merge_aliases(known_aliases, live_aliases)

    # Phase 1: Re-verify all guards with live aliases, check backend policy, and reserve slot.
    my_op_id = f"wpop-{secrets.token_hex(8)}"
    my_pid = os.getpid()
    my_host = socket.gethostname()
    reserved = False
    target_device_name: str
    target_slot_id: str
    previous_state: str

    try:
        with warm_pool_lock(clean_paths):
            snapshot = _load_snapshot_locked(clean_paths)
            refusal, existing_slot, final_aliases = _evaluate_cool_guards_locked(
                clean_paths,
                snapshot,
                clean_name=clean_name,
                clean_backend=clean_backend,
                candidate_aliases=combined_aliases,
                started=started,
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

            # Shared backend policy check applies identically to dry-run and real cool (1793).
            policy_ok, policy_transition, policy_detail, policy_warnings = (
                _check_cool_backend_policy(
                    clean_backend,
                    allow_stop=clean_allow_stop,
                    driver=resolved_driver,
                    device_name=target_device_name,
                )
            )
            if not policy_ok:
                return WarmPoolActionResult(
                    ok=False,
                    action="cool",
                    slot_id=target_slot_id,
                    device_name=target_device_name,
                    backend=clean_backend,
                    state=previous_state,
                    previous_state=previous_state,
                    transition=policy_transition,
                    detail=sanitize_detail(policy_detail),
                    slot=existing_slot,
                    duration_ms=_duration_ms(started),
                    warnings=policy_warnings,
                    data={"allow_stop": clean_allow_stop, "dry_run": clean_dry_run},
                )

            # Untracked mac-native device with allow_stop=False (CodeRabbit 1240):
            # Never fabricate a persisted "warm" record unless live state verified running.
            if clean_backend is BackendKind.MAC_NATIVE and not clean_allow_stop:
                if existing_slot is not None:
                    kept_state = (
                        existing_slot.state if existing_slot.state in {"warm", "cold"} else "cold"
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
                            f"Keeping mac-native simulator {target_device_name!r} pre-booted warm "
                            "(pass allow_stop=True to shut down)."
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
                if live_state == "running":
                    verified_slot = WarmPoolSlot(
                        slot_id=target_slot_id,
                        device_name=target_device_name,
                        backend=clean_backend,
                        state="warm",
                        revision=1,
                        aliases=final_aliases,
                        updated_at=utc_now_iso(),
                    )
                    if not clean_dry_run:
                        _save_snapshot_locked(clean_paths, _upsert_slot(snapshot, verified_slot))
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
                            f"Verified mac-native simulator {target_device_name!r} is running and "
                            "kept it warm (pass allow_stop=True to shut down)."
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
                        f"Untracked mac-native simulator {target_device_name!r} is not verified "
                        "running; no-op without recording a warm slot."
                    ),
                    slot=None,
                    duration_ms=_duration_ms(started),
                    data={
                        "kept_warm": False,
                        "allow_stop": False,
                        "live_state": live_state,
                        "dry_run": clean_dry_run,
                    },
                )

            if clean_dry_run:
                target_state = (
                    "frozen"
                    if clean_backend is BackendKind.LINUX_X86SIM
                    else (
                        "standby"
                        if clean_backend in {BackendKind.LINUX_KVM_VM, BackendKind.MAC_TART_VM}
                        else "cold"
                    )
                )
                return WarmPoolActionResult(
                    ok=True,
                    action="cool",
                    slot_id=target_slot_id,
                    device_name=target_device_name,
                    backend=clean_backend,
                    state=target_state,
                    previous_state=previous_state,
                    transition="dry_run",
                    detail=(
                        f"Dry-run: would cool {clean_backend.value} device {target_device_name!r}"
                    ),
                    slot=existing_slot,
                    duration_ms=_duration_ms(started),
                    data={"dry_run": True, "allow_stop": clean_allow_stop},
                )

            if resolved_driver is None:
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
                    data={"missing_driver": clean_backend.value},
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
                lease_generation=existing_slot.lease_generation if existing_slot is not None else 0,
                aliases=final_aliases,
                updated_at=utc_now_iso(),
                last_error=None,
            )
            _register_local_op(my_op_id)
            reserved = True
            _save_snapshot_locked(clean_paths, _upsert_slot(snapshot, pending_slot))

        # Phase 2: Execute backend cooling outside lock.
        fallback_prev = previous_state if previous_state != "cooling" else "warm"
        try:
            ok, final_state, transition, detail, warnings, extra_data = _execute_backend_cool(
                clean_paths,
                backend=clean_backend,
                device_name=clean_name,
                driver=resolved_driver,
                is_default_builtin=is_default_builtin,
                allow_stop=clean_allow_stop,
                previous_state=fallback_prev,
            )
        except (SimboxError, OSError) as exc:
            ok = False
            final_state = fallback_prev
            transition = "failed"
            detail = sanitize_detail(str(exc)) or f"Failed to cool {clean_name!r}"
            warnings = ()
            extra_data = {"error_type": type(exc).__name__}

        # Phase 3: Re-acquire lock and validate op reservation before committing.
        with warm_pool_lock(clean_paths):
            current_snapshot = _load_snapshot_locked(clean_paths)
            cur_slot = current_snapshot.get_slot(clean_backend, target_device_name)
            if cur_slot is None or cur_slot.pending_op_id != my_op_id:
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
                    warnings=(warn,),
                    data={"pending_op_id": my_op_id},
                )
            final_slot = WarmPoolSlot(
                slot_id=target_slot_id,
                device_name=target_device_name,
                backend=clean_backend,
                preset=cur_slot.preset,
                state=final_state,
                lease_owner=None,
                lease_id=None,
                lease_expires_at=None,
                pending_op=None,
                pending_op_id=None,
                pending_op_pid=None,
                pending_op_host=None,
                revision=cur_slot.revision + 1,
                lease_generation=cur_slot.lease_generation,
                aliases=cur_slot.aliases,
                updated_at=utc_now_iso(),
                last_error=None if ok else sanitize_detail(detail),
            )
            _save_snapshot_locked(clean_paths, _upsert_slot(current_snapshot, final_slot))
    finally:
        if reserved:
            _unregister_local_op(my_op_id)

    return WarmPoolActionResult(
        ok=ok,
        action="cool",
        slot_id=final_slot.slot_id,
        device_name=final_slot.device_name,
        backend=clean_backend,
        state=final_slot.state,
        previous_state=previous_state,
        transition=transition,
        detail=sanitize_detail(detail),
        slot=final_slot,
        duration_ms=_duration_ms(started),
        warnings=warnings,
        data=extra_data,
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

    slot_id = canonical_slot_id(clean_backend, clean_name)

    released_now = False
    target_device_name = clean_name
    target_slot_id = slot_id
    previous_state = "cold"
    prev_lease_id: str | None = None
    prev_owner: str | None = None
    released_slot: WarmPoolSlot | None = None

    with warm_pool_lock(clean_paths):
        snapshot = _load_snapshot_locked(clean_paths)
        matched_slots = _find_matching_slots(snapshot, clean_backend, (clean_name,))
        existing = matched_slots[0] if matched_slots else None

        if existing is None or (
            existing.state != "leased"
            and existing.lease_owner is None
            and existing.lease_id is None
        ):
            cur_state = existing.state if existing is not None else "cold"
            target_device_name = existing.device_name if existing is not None else clean_name
            target_slot_id = existing.slot_id if existing is not None else slot_id
            previous_state = cur_state
            # CodeRabbit 2186: If retrying release(cool_after=True) after lease was already
            # cleared while cooling failed, still cool an unleased non-cooled slot rather than
            # returning a false successful no-op.
            if not (
                clean_cool_after and existing is not None and existing.state not in _COOLED_STATES
            ):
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
        else:
            target_device_name = existing.device_name
            target_slot_id = existing.slot_id
            if not clean_force:
                if (
                    clean_lease_id is not None
                    and existing.lease_id is not None
                    and existing.lease_id != clean_lease_id
                ):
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
                if (
                    clean_owner is not None
                    and existing.lease_owner is not None
                    and existing.lease_owner != clean_owner
                ):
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
                aliases=existing.aliases,
                updated_at=utc_now_iso(),
                last_error=existing.last_error,
            )
            _save_snapshot_locked(clean_paths, _upsert_slot(snapshot, released_slot))
            released_now = True

    if clean_cool_after:
        cool_res = cool_pool_device(
            clean_paths,
            device_name=target_device_name,
            backend=clean_backend,
            driver=driver,
            registry=registry,
            allow_stop=clean_allow_stop,
        )
        if released_now:
            raw_detail = (
                f"Released lease {prev_lease_id or 'none'} and cooled: {cool_res.detail}"
                if cool_res.ok
                else (
                    f"Released lease {prev_lease_id or 'none'} for {target_slot_id!r}, "
                    f"but cooling failed ({cool_res.detail}); retry cool_pool_device() "
                    "to complete cooling."
                )
            )
        else:
            raw_detail = (
                f"Lease already released; cooled {target_slot_id!r}: {cool_res.detail}"
                if cool_res.ok
                else (
                    f"Lease already released for {target_slot_id!r}, but cooling failed "
                    f"({cool_res.detail}); retry cool_pool_device() to complete cooling."
                )
            )
        bounded_detail = sanitize_detail(raw_detail, max_len=MAX_DETAIL_LENGTH)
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
            data={
                "released": released_now,
                "cool_failed": not cool_res.ok,
                "previous_lease_id": prev_lease_id,
                "previous_owner": prev_owner,
                "cool_result": cool_res.to_dict(),
            },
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

    # Phase 1: Snapshot slots and capture per-slot revision fingerprints BEFORE probing drivers.
    with warm_pool_lock(clean_paths):
        initial_snapshot = _load_snapshot_locked(clean_paths)

    baseline_fingerprints: dict[tuple[BackendKind, str], tuple[int, str, str | None]] = {}
    for slot in initial_snapshot.slots:
        if target_backends is not None and slot.backend not in target_backends:
            continue
        baseline_fingerprints[(slot.backend, slot.device_name)] = (
            slot.revision,
            slot.updated_at,
            slot.pending_op_id,
        )

    backends_to_probe = sorted(
        {bk for bk, _dev in baseline_fingerprints},
        key=lambda b: b.value,
    )

    # Phase 2: Probe live driver inventory outside lock.
    live_entries_by_backend: dict[BackendKind, list[Mapping[str, Any]]] = {}
    probe_warnings: list[str] = []
    for bk in backends_to_probe:
        if bk is BackendKind.PHYSICAL_IOS:
            continue
        explicit_drv = driver_map.get(bk)
        resolved_drv, _ = _resolve_driver(
            clean_paths,
            bk,
            driver=explicit_drv,
            registry=registry,
        )
        if resolved_drv is None:
            probe_warnings.append(
                sanitize_warning(f"Cannot reconcile {bk.value}: no driver available.")
            )
            continue
        try:
            entries = _inspect_live_device_entries(resolved_drv)
        except (SimboxError, OSError) as exc:
            probe_warnings.append(
                sanitize_warning(
                    f"Failed to probe live devices for {bk.value} during reconciliation: {exc}"
                )
            )
            continue
        if entries is None:
            probe_warnings.append(
                sanitize_warning(
                    f"Driver for {bk.value} does not expose a usable list_devices() method."
                )
            )
            continue
        live_entries_by_backend[bk] = entries

    # Phase 3: Re-acquire lock and commit ONLY unchanged slots with no live pending_op owner.
    with warm_pool_lock(clean_paths):
        now = datetime.now(UTC)
        current = _load_snapshot_locked(clean_paths)
        reconciled_slots: list[WarmPoolSlot] = []
        changed = False
        for slot in current.slots:
            slot_key = (slot.backend, slot.device_name)
            if slot.backend not in live_entries_by_backend:
                reconciled_slots.append(slot)
                continue

            # CodeRabbit 2406-2411: Skip newly added or concurrently modified slots so stale
            # inventory never overwrites a newer transition.
            expected_fp = baseline_fingerprints.get(slot_key)
            current_fp = (slot.revision, slot.updated_at, slot.pending_op_id)
            if expected_fp is None or current_fp != expected_fp:
                reconciled_slots.append(slot)
                continue

            # CodeRabbit 2476: Never clear or recover a pending_op whose owner is still alive.
            if slot.pending_op is not None and _is_pending_op_owner_alive(slot):
                reconciled_slots.append(slot)
                continue

            entries = live_entries_by_backend[slot.backend]
            live_state = "cold"
            matched_aliases: list[str] = list(slot.all_aliases())
            slot_alias_keys = {_normalize_alias_key(a) for a in matched_aliases}
            matched_entry: Mapping[str, Any] | None = None
            for entry in entries:
                entry_aliases = _extract_entry_aliases(entry)
                if any(_normalize_alias_key(a) in slot_alias_keys for a in entry_aliases):
                    matched_entry = entry
                    matched_aliases.extend(entry_aliases)
                    break

            if matched_entry is not None:
                is_frozen_entry = matched_entry.get("frozen") is True
                raw_state = matched_entry.get("state") or matched_entry.get("status")
                if raw_state is None and isinstance(matched_entry.get("running"), bool):
                    raw_state = "running" if matched_entry["running"] else "stopped"
                live_state = _normalize_live_device_state(raw_state, frozen=is_frozen_entry)
                if slot.backend is BackendKind.LINUX_X86SIM and live_state != "cold":
                    for alias in matched_aliases:
                        if _has_x86sim_freeze_record(clean_paths, alias):
                            live_state = "frozen"
                            break

            has_active = slot.has_active_lease(now=now)
            preserve_lease = has_active or (
                slot.state == "leased" and not slot.is_lease_expired(now=now)
            )
            if live_state == "running":
                target_state = "leased" if preserve_lease else "warm"
            elif live_state in {"frozen", "standby", "cold"}:
                target_state = live_state
            else:
                target_state = "cold" if slot.state in {"warming", "cooling"} else slot.state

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
                if target_state in {"frozen", "standby", "cold"}:
                    next_error = None
                else:
                    next_error = sanitize_single_line(
                        f"Reconciled interrupted cooling operation: live state is {target_state!r}."
                    )
            elif (
                target_state in {"warm", "frozen", "standby", "leased"}
                and slot.state != target_state
            ):
                next_error = None

            merged_aliases = _merge_aliases(matched_aliases)
            slot_mutated = (
                slot.pending_op is not None
                or slot.state != target_state
                or slot.last_error != next_error
                or slot.lease_owner != next_owner
                or slot.lease_id != next_lease_id
                or slot.lease_expires_at != next_expires
                or slot.aliases != merged_aliases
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
                aliases=merged_aliases,
                updated_at=utc_now_iso() if slot_mutated else slot.updated_at,
                last_error=next_error,
            )
            if slot_mutated:
                changed = True
            reconciled_slots.append(updated_slot)

        reconciled_slots.sort(key=lambda s: (s.backend.value, s.device_name))
        final_warnings = tuple(probe_warnings)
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
        if (
            changed
            or final_warnings != current.warnings
            or os.path.lexists(_fabric_dir(clean_paths) / WARM_POOL_STATE_FILENAME)
        ):
            _save_snapshot_locked(clean_paths, result_snapshot)
        return result_snapshot


__all__ = [
    "DEFAULT_LEASE_TTL_SECONDS",
    "MAX_LEASE_TTL_SECONDS",
    "MAX_WARM_POOL_STATE_BYTES",
    "MIN_LEASE_TTL_SECONDS",
    "VALID_PENDING_OPS",
    "VALID_POOL_ACTIONS",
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

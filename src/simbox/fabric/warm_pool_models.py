"""Validated schema-v1 slots, snapshots, probes and action receipts."""

from __future__ import annotations

import math
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import EllipsisType
from typing import Any

from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
)
from simbox.errors import FabricError
from simbox.fabric.models import (
    MAX_DETAIL_LENGTH,
    BackendKind,
    is_uuid_identifier,
    validate_fabric_slug,
)
from simbox.fabric.protocol import (
    sanitize_detail,
    sanitize_json_data,
    sanitize_warning,
    utc_now_iso,
    validate_driver_device_name,
    validate_driver_preset,
)
from simbox.fabric.warm_pool_freeze import (
    FreezeRecordRefs,
)
from simbox.fabric.warm_pool_identity import (
    MAX_ALIASES_PER_SLOT,
    extract_uuid,
    merge_aliases,
    validate_alias,
)

WARM_POOL_SCHEMA_VERSION = 1


VALID_SLOT_STATES: frozenset[str] = frozenset(
    {"cold", "warming", "warm", "frozen", "standby", "cooling", "leased"}
)


VALID_RESULT_STATES: frozenset[str] = VALID_SLOT_STATES | frozenset({"unknown"})


VALID_PENDING_OPS: frozenset[str] = frozenset({"warming", "cooling"})


VALID_POOL_ACTIONS: frozenset[str] = frozenset(
    {"warm", "cool", "acquire", "release", "reconcile", "status"}
)


MAX_SLOT_ID_LENGTH = 256


MAX_PENDING_OP_PID = (1 << 31) - 1  # signed 32-bit C pid_t max for os.kill()


BACKEND_VALUES: frozenset[str] = frozenset(b.value for b in BackendKind)


SAFE_TRANSITION_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z", re.ASCII)


# Stored slot fields in file order. The optional ones are written only when set.
_REQUIRED_SLOT_KEYS = (
    "slot_id",
    "device_name",
    "backend",
    "preset",
    "state",
    "lease_owner",
    "lease_id",
    "lease_expires_at",
    "pending_op",
    "pending_op_id",
    "pending_op_pid",
    "pending_op_host",
    "revision",
    "lease_generation",
    "inventory_generation",
    "aliases",
    "identity_unresolved",
    "updated_at",
    "last_error",
)
_OPTIONAL_SLOT_KEYS = (
    "cooling_pending",
    "late_cool_eligible",
    "last_released_lease_id",
    "last_released_owner",
    "last_released_uuid",
    "last_released_selector",
    "freeze_record_name",
    "freeze_record_basename",
    "tracked_freeze_record_basenames",
    "tracked_freeze_record_owners",
    "tracked_freeze_records_overflow",
)


def _require_mapping(data: object, owner: str) -> None:
    if not isinstance(data, Mapping):
        raise FabricError(f"{owner} payload must be a mapping, got {type(data).__name__}")


def _text(data: Mapping[str, Any], owner: str, key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str):
        raise FabricError(f"{owner}.{key} must be a string")
    return value


def _optional_text(data: Mapping[str, Any], owner: str, key: str) -> str | None:
    value = data.get(key)
    if value is not None and not isinstance(value, str):
        raise FabricError(f"{owner}.{key} must be a string or None")
    return value


def _text_list(
    data: Mapping[str, Any], owner: str, key: str, kinds: tuple[type[Any], ...] = (list,)
) -> tuple[str, ...]:
    values = data.get(key, [])
    if not isinstance(values, kinds) or not all(isinstance(value, str) for value in values):
        raise FabricError(f"{owner}.{key} must be a list of strings")
    return tuple(values)


def _validate_member(
    value: object, allowed: frozenset[str], label: str, *, expected: str = "expected one of"
) -> None:
    if not isinstance(value, str) or value not in allowed:
        raise FabricError(f"Invalid {label} {value!r}; {expected}: {', '.join(sorted(allowed))}")


def _validate_plain_text(value: str, field_name: str) -> None:
    if has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")


def _validate_warnings(warnings: tuple[str, ...]) -> None:
    for idx, warn in enumerate(warnings):
        if not isinstance(warn, str) or not warn or has_control_chars(warn):
            raise FabricError(f"warnings[{idx}] must be a non-empty single-line string")
        if has_surrogates(warn):
            raise FabricError(f"warnings[{idx}] must not contain surrogate characters")


def validate_backend(backend: object, *, field_name: str = "backend") -> BackendKind:
    if isinstance(backend, BackendKind):
        return backend
    raise FabricError(f"{field_name} must be a BackendKind, got {type(backend).__name__}")


def parse_backend(raw: object, *, field_name: str = "backend") -> BackendKind:
    if isinstance(raw, BackendKind):
        return raw
    if not isinstance(raw, str) or not raw:
        raise FabricError(f"{field_name} must be a BackendKind string, got {type(raw).__name__}")
    try:
        return BackendKind(raw)
    except ValueError as exc:
        valid = ", ".join(sorted(BACKEND_VALUES))
        raise FabricError(f"Invalid {field_name} {raw!r}; expected one of: {valid}") from exc


def validate_bool(value: object, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise FabricError(f"{field_name} must be a bool, got {type(value).__name__}")
    return value


def validate_non_negative_int(value: object, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise FabricError(f"{field_name} must be a non-negative integer")
    return value


def validate_optional_pid(value: object, field_name: str = "pending_op_pid") -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise FabricError(f"{field_name} must be a valid OS process ID or None")
    if value < 1 or value > MAX_PENDING_OP_PID:
        raise FabricError(
            f"{field_name} must be between 1 and {MAX_PENDING_OP_PID} (valid OS pid_t range)"
        )
    return value


def validate_optional_host(value: object, field_name: str = "pending_op_host") -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value or value != value.strip():
        raise FabricError(f"{field_name} must be a non-empty string or None")
    _validate_plain_text(value, field_name)
    if len(value) > 255:
        raise FabricError(f"{field_name} exceeds maximum length of 255 characters")
    return value


def validate_iso_timestamp(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise FabricError(f"{field_name} must be a non-empty ISO-8601 timestamp string")
    _validate_plain_text(value, field_name)
    if len(value) > 128:
        raise FabricError(f"{field_name} exceeds maximum timestamp length")
    parsed = parse_iso_utc(value)
    if parsed is None:
        raise FabricError(f"Invalid timezone-aware ISO-8601 timestamp for {field_name}: {value!r}")
    return value


def parse_iso_utc(raw: str) -> datetime | None:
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


def format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def validate_optional_detail(value: object, field_name: str) -> str | None:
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


def validate_non_negative_ms(value: object, field_name: str = "duration_ms") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FabricError(f"{field_name} must be a non-negative finite number")
    try:
        num = float(value)
    except OverflowError as exc:
        raise FabricError(f"{field_name} is out of float range") from exc
    if not math.isfinite(num) or num < 0.0:
        raise FabricError(f"{field_name} must be a non-negative finite number")
    return num


def elapsed_ms(started: float) -> float:
    return round(max(0.0, (time.monotonic() - started) * 1000.0), 2)


def canonical_slot_id(backend: BackendKind, device_name: str) -> str:
    """Return the canonical warm pool slot identifier ``<backend>:<device_name>``."""
    clean_backend = validate_backend(backend)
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
    _validate_plain_text(value, field_name)
    if value != value.strip() or value.startswith("-"):
        raise FabricError(f"Invalid {field_name} {value!r}")
    if ".." in value or "/" in value or "\\" in value:
        raise FabricError(f"{field_name} must not contain path traversal or path separators")
    if len(value) > MAX_SLOT_ID_LENGTH:
        raise FabricError(f"{field_name} exceeds maximum length of {MAX_SLOT_ID_LENGTH}")
    if ":" in value:
        parts = value.split(":")
        if len(parts) != 2:
            raise FabricError(f"Invalid {field_name} {value!r}: expected '<backend>:<device_name>'")
        prefix, suffix = parts
        if prefix not in BACKEND_VALUES:
            raise FabricError(f"Invalid {field_name} {value!r}: unknown backend prefix {prefix!r}")
        if backend is not None and prefix != backend.value:
            raise FabricError(
                f"{field_name} prefix {prefix!r} does not match backend {backend.value!r}"
            )
        validate_driver_device_name(suffix)
        return value
    return validate_fabric_slug(value, field_name)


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
        validate_backend(self.backend)
        validate_driver_device_name(self.device_name)
        validate_slot_id(self.slot_id, backend=self.backend)
        if self.preset is not None:
            validate_driver_preset(self.preset)
        _validate_member(self.state, VALID_SLOT_STATES, "warm pool slot state", expected="expected")
        if self.lease_owner is not None:
            validate_fabric_slug(self.lease_owner, "lease_owner")
        if self.lease_id is not None:
            validate_fabric_slug(self.lease_id, "lease_id")
        if self.lease_expires_at is not None:
            validate_iso_timestamp(self.lease_expires_at, "lease_expires_at")
        if self.pending_op is not None:
            _validate_member(self.pending_op, VALID_PENDING_OPS, "warm pool pending_op")
        if self.pending_op_id is not None:
            validate_fabric_slug(self.pending_op_id, "pending_op_id")
        validate_optional_pid(self.pending_op_pid, "pending_op_pid")
        validate_optional_host(self.pending_op_host, "pending_op_host")
        if self.pending_op is None and (
            self.pending_op_id is not None
            or self.pending_op_pid is not None
            or self.pending_op_host is not None
        ):
            raise FabricError("pending_op metadata cannot be set when pending_op is None")
        validate_non_negative_int(self.revision, "revision")
        validate_non_negative_int(self.lease_generation, "lease_generation")
        validate_non_negative_int(self.inventory_generation, "inventory_generation")
        if not isinstance(self.aliases, tuple):
            raise FabricError(f"aliases must be a tuple of str, got {type(self.aliases).__name__}")
        if len(self.aliases) > MAX_ALIASES_PER_SLOT:
            raise FabricError(f"aliases exceeds maximum of {MAX_ALIASES_PER_SLOT} entries")
        for idx, alias in enumerate(self.aliases):
            validate_alias(alias, f"aliases[{idx}]")
        validate_iso_timestamp(self.updated_at, "updated_at")
        validate_optional_detail(self.last_error, "last_error")
        validate_bool(self.identity_unresolved, "identity_unresolved")
        validate_bool(self.cooling_pending, "cooling_pending")
        validate_bool(self.late_cool_eligible, "late_cool_eligible")
        validate_bool(self.tracked_freeze_records_overflow, "tracked_freeze_records_overflow")
        if self.last_released_lease_id is not None:
            validate_fabric_slug(self.last_released_lease_id, "last_released_lease_id")
        if self.last_released_owner is not None:
            validate_fabric_slug(self.last_released_owner, "last_released_owner")
        if self.last_released_uuid is not None and (
            not isinstance(self.last_released_uuid, str)
            or not is_uuid_identifier(self.last_released_uuid)
        ):
            raise FabricError(
                f"WarmPoolSlot.last_released_uuid must be a UUID string or None, "
                f"got {self.last_released_uuid!r}"
            )
        if self.last_released_selector is not None:
            validate_driver_device_name(self.last_released_selector)
            if self.last_released_lease_id is None:
                raise FabricError("A release selector requires a released lease ID")
        # Check the freeze fields together, including owner membership.
        self.freeze_refs()

    def freeze_refs(self) -> FreezeRecordRefs:
        return FreezeRecordRefs(
            self.freeze_record_name,
            self.freeze_record_basename,
            self.tracked_freeze_record_basenames,
            self.tracked_freeze_record_owners,
            self.tracked_freeze_records_overflow,
        )

    def is_lease_expired(self, *, now: datetime | None = None) -> bool:
        """Return True if ``lease_expires_at`` is set and at or before ``now``."""
        if self.lease_expires_at is None:
            return False
        exp = parse_iso_utc(self.lease_expires_at)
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
        direct = extract_uuid(self.device_name)
        if direct is not None:
            return direct
        uuids = {extract_uuid(a) for a in self.aliases if is_uuid_identifier(a)}
        if len(uuids) == 1:
            return next(iter(uuids))
        return None

    def all_aliases(self) -> tuple[str, ...]:
        """Return all deduplicated identifiers for this slot including ``device_name``."""
        return merge_aliases(
            (self.device_name,),
            self.aliases,
            backend=self.backend,
            preserve_primary=self.device_name,
            max_items=None,
        )

    def to_dict(self) -> dict[str, Any]:
        payload = {key: getattr(self, key) for key in _REQUIRED_SLOT_KEYS}
        payload["backend"] = self.backend.value
        payload["aliases"] = list(self.aliases)
        payload |= {key: value for key in _OPTIONAL_SLOT_KEYS if (value := getattr(self, key))}
        if self.tracked_freeze_record_basenames:
            payload["tracked_freeze_record_basenames"] = list(self.tracked_freeze_record_basenames)
        if self.tracked_freeze_record_owners:
            payload["tracked_freeze_record_owners"] = dict(self.tracked_freeze_record_owners)
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WarmPoolSlot:
        owner = "WarmPoolSlot"
        _require_mapping(data, owner)
        fields: dict[str, Any] = {
            key: data.get(key)
            for key in (
                "preset",
                "lease_owner",
                "lease_id",
                "lease_expires_at",
                "pending_op",
                "last_error",
                "pending_op_id",
                "pending_op_pid",
                "pending_op_host",
                "last_released_selector",
                "freeze_record_name",
                "freeze_record_basename",
            )
        }
        fields["backend"] = parse_backend(data.get("backend"))
        for key in ("device_name", "slot_id", "state", "updated_at"):
            fields[key] = _text(data, owner, key)
        fields["aliases"] = _text_list(data, owner, "aliases", (list, tuple))
        for key in ("last_released_lease_id", "last_released_owner", "last_released_uuid"):
            fields[key] = _optional_text(data, owner, key)
        tracked = _text_list(data, owner, "tracked_freeze_record_basenames", (list, tuple))
        fields["tracked_freeze_record_basenames"] = tuple(dict.fromkeys(tracked))
        owners = data.get("tracked_freeze_record_owners", {})
        if not isinstance(owners, Mapping):
            raise FabricError(
                "WarmPoolSlot.tracked_freeze_record_owners must be a mapping of basename -> uuid"
            )
        if not all(isinstance(text, str) for pair in owners.items() for text in pair):
            raise FabricError(
                "WarmPoolSlot.tracked_freeze_record_owners must map strings to strings"
            )
        fields["tracked_freeze_record_owners"] = tuple(
            sorted((base, uid.strip().lower()) for base, uid in owners.items())
        )
        for key in ("revision", "lease_generation", "inventory_generation"):
            fields[key] = validate_non_negative_int(data.get(key, 0), key)
        for key in (
            "identity_unresolved",
            "cooling_pending",
            "late_cool_eligible",
            "tracked_freeze_records_overflow",
        ):
            fields[key] = validate_bool(data.get(key, False), key)
        return cls(**fields)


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
        validate_iso_timestamp(self.updated_at, "updated_at")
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
        _validate_warnings(self.warnings)

    def get_slot(self, backend: BackendKind, device_name: str) -> WarmPoolSlot | None:
        key = (validate_backend(backend), validate_driver_device_name(device_name))
        return next((slot for slot in self.slots if (slot.backend, slot.device_name) == key), None)

    def get_slot_by_id(self, slot_id: str) -> WarmPoolSlot | None:
        clean_id = validate_slot_id(slot_id)
        return next((slot for slot in self.slots if slot.slot_id == clean_id), None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "updated_at": self.updated_at,
            "slots": [slot.to_dict() for slot in self.slots],
            "warnings": list(self.warnings),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WarmPoolSnapshot:
        owner = "WarmPoolSnapshot"
        _require_mapping(data, owner)
        version = data.get("schema_version")
        if isinstance(version, bool) or not isinstance(version, int):
            raise FabricError("WarmPoolSnapshot.schema_version must be an integer")
        updated_at = _text(data, owner, "updated_at")
        slots = data.get("slots")
        if not isinstance(slots, list):
            raise FabricError("WarmPoolSnapshot.slots must be a list")
        return cls(
            schema_version=version,
            updated_at=updated_at,
            slots=tuple(WarmPoolSlot.from_dict(item) for item in slots),
            warnings=_text_list(data, owner, "warnings"),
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
        validate_bool(self.ok, "ok")
        _validate_member(self.action, VALID_POOL_ACTIONS, "action")
        validate_backend(self.backend)
        validate_driver_device_name(self.device_name)
        validate_slot_id(self.slot_id, backend=self.backend)
        _validate_member(self.state, VALID_RESULT_STATES, "state")
        if self.previous_state is not None and (
            not isinstance(self.previous_state, str)
            or self.previous_state not in VALID_RESULT_STATES
        ):
            raise FabricError(f"Invalid previous_state {self.previous_state!r}")
        if not isinstance(self.transition, str) or not SAFE_TRANSITION_RE.match(self.transition):
            raise FabricError(f"Invalid transition {self.transition!r}")
        validate_optional_detail(self.detail, "detail")
        if self.slot is not None and not isinstance(self.slot, WarmPoolSlot):
            raise FabricError(f"slot must be WarmPoolSlot or None, got {type(self.slot).__name__}")
        validate_non_negative_ms(self.duration_ms, "duration_ms")
        if not isinstance(self.warnings, tuple):
            raise FabricError("warnings must be a tuple of strings")
        _validate_warnings(self.warnings)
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
        owner = "WarmPoolActionResult"
        _require_mapping(data, owner)
        ok = data.get("ok")
        if not isinstance(ok, bool):
            raise FabricError("WarmPoolActionResult.ok must be a bool")
        action = _text(data, owner, "action")
        backend = parse_backend(data.get("backend"))
        slot_id = _text(data, owner, "slot_id")
        device_name = _text(data, owner, "device_name")
        state = _text(data, owner, "state")
        raw_slot = data.get("slot")
        slot = WarmPoolSlot.from_dict(raw_slot) if raw_slot is not None else None
        warnings = _text_list(data, owner, "warnings")
        extra = data.get("data", {})
        if not isinstance(extra, Mapping):
            raise FabricError("WarmPoolActionResult.data must be a mapping")
        return cls(
            ok=ok,
            action=action,
            slot_id=slot_id,
            device_name=device_name,
            backend=backend,
            state=state,
            previous_state=data.get("previous_state"),
            transition=str(data.get("transition", "noop")),
            detail=str(data.get("detail", "")),
            slot=slot,
            duration_ms=validate_non_negative_ms(data.get("duration_ms", 0.0)),
            warnings=warnings,
            data=dict(extra),
        )


@dataclass(frozen=True)
class SlotReply:
    """Builds the results of one request about one slot, filling in what every result repeats."""

    action: str
    backend: BackendKind
    started: float
    slot_id: str
    device_name: str
    slot: WarmPoolSlot | None = None
    previous_state: str | None = None

    @classmethod
    def about(
        cls,
        action: str,
        backend: BackendKind,
        started: float,
        requested_name: str,
        slot: WarmPoolSlot | None,
    ) -> SlotReply:
        """Name the tracked slot, or the requested device while it has none."""
        if slot is None:
            slot_id = canonical_slot_id(backend, requested_name)
            return cls(action, backend, started, slot_id, requested_name, None, "cold")
        return cls(action, backend, started, slot.slot_id, slot.device_name, slot, slot.state)

    def __call__(
        self,
        transition: str,
        detail: str,
        *,
        ok: bool = False,
        state: str | None = None,
        slot: WarmPoolSlot | EllipsisType | None = ...,
        warn: str | None = None,
        warnings: tuple[str, ...] = (),
        data: dict[str, Any] | None = None,
    ) -> WarmPoolActionResult:
        """Refuse unless ``ok``. A newer ``slot`` also sets the state, else it has not changed."""
        if slot is ...:
            slot = self.slot
            state = state or self.previous_state
        elif slot is not None:
            state = state or slot.state
        return WarmPoolActionResult(
            ok=ok,
            action=self.action,
            slot_id=self.slot_id,
            device_name=self.device_name,
            backend=self.backend,
            state=state or "cold",
            previous_state=self.previous_state,
            transition=transition,
            detail=sanitize_detail(detail),
            slot=slot,
            duration_ms=elapsed_ms(self.started),
            warnings=((sanitize_warning(warn),) if warn is not None else ()) + warnings,
            data=data or {},
        )


@dataclass(frozen=True)
class LiveDeviceProbe:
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

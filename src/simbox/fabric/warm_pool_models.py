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
    MAX_TRACKED_FREEZE_BASENAMES,
    FreezeRecordRefs,
    validate_freeze_record_basename,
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
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
    if len(value) > 255:
        raise FabricError(f"{field_name} exceeds maximum length of 255 characters")
    return value


def validate_iso_timestamp(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise FabricError(f"{field_name} must be a non-empty ISO-8601 timestamp string")
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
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
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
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
        if not isinstance(self.state, str) or self.state not in VALID_SLOT_STATES:
            valid = ", ".join(sorted(VALID_SLOT_STATES))
            raise FabricError(f"Invalid warm pool slot state {self.state!r}; expected: {valid}")
        if self.lease_owner is not None:
            validate_fabric_slug(self.lease_owner, "lease_owner")
        if self.lease_id is not None:
            validate_fabric_slug(self.lease_id, "lease_id")
        if self.lease_expires_at is not None:
            validate_iso_timestamp(self.lease_expires_at, "lease_expires_at")
        if self.pending_op is not None and (
            not isinstance(self.pending_op, str) or self.pending_op not in VALID_PENDING_OPS
        ):
            valid_ops = ", ".join(sorted(VALID_PENDING_OPS))
            raise FabricError(
                f"Invalid warm pool pending_op {self.pending_op!r}; expected one of: {valid_ops}"
            )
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
        if self.freeze_record_name is not None:
            validate_driver_device_name(self.freeze_record_name)
        if self.freeze_record_basename is not None:
            validate_freeze_record_basename(self.freeze_record_basename)
        if not isinstance(self.tracked_freeze_record_basenames, tuple):
            raise FabricError(
                "tracked_freeze_record_basenames must be a tuple of str, "
                f"got {type(self.tracked_freeze_record_basenames).__name__}"
            )
        if len(self.tracked_freeze_record_basenames) > MAX_TRACKED_FREEZE_BASENAMES:
            raise FabricError(
                "tracked_freeze_record_basenames exceeds maximum of "
                f"{MAX_TRACKED_FREEZE_BASENAMES} entries"
            )
        for tracked_name in self.tracked_freeze_record_basenames:
            validate_freeze_record_basename(tracked_name)
        if not isinstance(self.tracked_freeze_record_owners, tuple):
            raise FabricError(
                "tracked_freeze_record_owners must be a tuple of (basename, uuid) pairs, "
                f"got {type(self.tracked_freeze_record_owners).__name__}"
            )
        if len(self.tracked_freeze_record_owners) > MAX_TRACKED_FREEZE_BASENAMES:
            raise FabricError(
                "tracked_freeze_record_owners exceeds maximum of "
                f"{MAX_TRACKED_FREEZE_BASENAMES} entries"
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
            validate_freeze_record_basename(owner_base)
            if not is_uuid_identifier(owner_uuid):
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

    def freeze_refs(self) -> FreezeRecordRefs:
        """Validate the schema-v1 fields together, including owner membership."""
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
        backend = parse_backend(data.get("backend"))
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
            revision=validate_non_negative_int(data.get("revision", 0), "revision"),
            lease_generation=validate_non_negative_int(
                data.get("lease_generation", 0), "lease_generation"
            ),
            inventory_generation=validate_non_negative_int(
                data.get("inventory_generation", 0), "inventory_generation"
            ),
            aliases=tuple(raw_aliases),
            identity_unresolved=validate_bool(
                data.get("identity_unresolved", False),
                "identity_unresolved",
            ),
            cooling_pending=validate_bool(
                data.get("cooling_pending", False),
                "cooling_pending",
            ),
            late_cool_eligible=validate_bool(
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
            tracked_freeze_records_overflow=validate_bool(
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
        for idx, warn in enumerate(self.warnings):
            if not isinstance(warn, str) or not warn or has_control_chars(warn):
                raise FabricError(f"warnings[{idx}] must be a non-empty single-line string")
            if has_surrogates(warn):
                raise FabricError(f"warnings[{idx}] must not contain surrogate characters")

    def get_slot(self, backend: BackendKind, device_name: str) -> WarmPoolSlot | None:
        clean_backend = validate_backend(backend)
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
        validate_bool(self.ok, "ok")
        if not isinstance(self.action, str) or self.action not in VALID_POOL_ACTIONS:
            valid = ", ".join(sorted(VALID_POOL_ACTIONS))
            raise FabricError(f"Invalid action {self.action!r}; expected one of: {valid}")
        validate_backend(self.backend)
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
        if not isinstance(self.transition, str) or not SAFE_TRANSITION_RE.match(self.transition):
            raise FabricError(f"Invalid transition {self.transition!r}")
        validate_optional_detail(self.detail, "detail")
        if self.slot is not None and not isinstance(self.slot, WarmPoolSlot):
            raise FabricError(f"slot must be WarmPoolSlot or None, got {type(self.slot).__name__}")
        validate_non_negative_ms(self.duration_ms, "duration_ms")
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
        backend = parse_backend(data.get("backend"))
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
            duration_ms=validate_non_negative_ms(data.get("duration_ms", 0.0)),
            warnings=tuple(raw_warnings),
            data=dict(raw_extra),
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

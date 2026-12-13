"""Cross-process warm pool scheduler with atomic persistence, crash recovery, and lease guards."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import inspect
import math
import os
import re
import secrets
import stat
import time
from collections.abc import Iterator, Mapping, Sequence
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
_BACKEND_VALUES: frozenset[str] = frozenset(b.value for b in BackendKind)
_SAFE_TRANSITION_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z", re.ASCII)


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
    return dt.astimezone(UTC)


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
    """Persistent state and lease metadata for one warm pool device slot."""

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

    def is_protected_from_cooling(self, *, now: datetime | None = None) -> bool:
        """Return True if cooling must be refused (explicitly leased or active lease)."""
        return self.state == "leased" or self.has_active_lease(now=now)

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
    try:
        atomic_write_json(state_path, snapshot.to_dict(), mode=0o600)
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
# Driver Resolution & Live State Inspection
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


def _extract_device_entry_name(entry: Mapping[str, Any]) -> str | None:
    for key in ("name", "device", "device_name"):
        val = entry.get(key)
        if isinstance(val, str) and val:
            return val
    return None


def _inspect_live_devices(driver: Any) -> dict[str, Mapping[str, Any]] | None:
    """Call ``driver.list_devices()`` and return entries indexed by device name."""
    list_fn = getattr(driver, "list_devices", None)
    if not callable(list_fn):
        return None
    raw_devices = list_fn()
    if not isinstance(raw_devices, Sequence) or isinstance(raw_devices, (str, bytes)):
        return None
    by_name: dict[str, Mapping[str, Any]] = {}
    for item in raw_devices:
        entry: Mapping[str, Any] | None = None
        if isinstance(item, Mapping):
            entry = item
        elif hasattr(item, "to_dict") and callable(item.to_dict):
            converted = item.to_dict()
            if isinstance(converted, Mapping):
                entry = converted
        if entry is None:
            continue
        name = _extract_device_entry_name(entry)
        if name is not None:
            by_name[name] = entry
    return by_name


def _probe_single_live_state(
    paths: SimboxPaths,
    backend: BackendKind,
    device_name: str,
    driver: Any,
) -> tuple[str, Mapping[str, Any] | None]:
    """Return ``(live_state, raw_entry)`` where ``live_state`` is normalized."""
    by_name: dict[str, Mapping[str, Any]] | None = None
    try:
        by_name = _inspect_live_devices(driver)
    except (SimboxError, OSError):
        by_name = None

    entry = by_name.get(device_name) if by_name is not None else None
    is_frozen_entry = bool(entry is not None and entry.get("frozen") is True)
    raw_state = (entry.get("state") or entry.get("status")) if entry is not None else None
    if raw_state is None and entry is not None and isinstance(entry.get("running"), bool):
        raw_state = "running" if entry["running"] else "stopped"
    normalized = _normalize_live_device_state(raw_state, frozen=is_frozen_entry)
    if (
        backend is BackendKind.LINUX_X86SIM
        and normalized != "cold"
        and _has_x86sim_freeze_record(paths, device_name)
    ):
        return "frozen", entry
    if entry is None and by_name is not None:
        return "cold", None
    return normalized, entry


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


def _find_active_simlock_lease(
    paths: SimboxPaths,
    *,
    device_name: str,
    slot_id: str,
    now: datetime,
) -> SimlockLease | None:
    """Return an active non-expired ``simlock`` lease matching ``device_name`` or ``slot_id``."""
    leases = list_simlock_leases(paths=paths)
    for lease in leases:
        if lease.expired or not lease.active:
            continue
        exp = _parse_iso_utc(lease.expires_at)
        if exp is not None and exp <= now:
            continue
        if lease.resource in {device_name, slot_id}:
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
) -> tuple[bool, str, str, str, dict[str, Any]]:
    """Run backend-specific warm dispatch.

    Returns ``(ok, final_state, transition, detail, data)``.
    """
    if backend is BackendKind.LINUX_X86SIM:
        live_state, _entry = _probe_single_live_state(paths, backend, device_name, driver)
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
        live_state, _entry = _probe_single_live_state(paths, backend, device_name, driver)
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
            kept_state = previous_state if previous_state in {"warm", "cold"} else "warm"
            return (
                True,
                kept_state,
                "noop",
                f"Keeping mac-native simulator {device_name!r} pre-booted warm "
                "(pass allow_stop=True to shut down).",
                (),
                {"kept_warm": True, "allow_stop": False},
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
    started = time.monotonic()
    clean_paths = _validate_paths(paths)
    clean_backend = _validate_backend(backend)
    clean_name = validate_driver_device_name(device_name)
    clean_preset = validate_driver_preset(preset) if preset is not None else None
    clean_dry_run = _validate_bool(dry_run, "dry_run")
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
        return _physical_ios_refusal(action="warm", device_name=clean_name, started=started)

    slot_id = canonical_slot_id(clean_backend, clean_name)

    if clean_dry_run:
        return WarmPoolActionResult(
            ok=True,
            action="warm",
            slot_id=slot_id,
            device_name=clean_name,
            backend=clean_backend,
            state="leased" if clean_owner is not None else "warm",
            previous_state=None,
            transition="dry_run",
            detail=(
                f"Dry-run: would warm {clean_backend.value} device {clean_name!r}"
                + (f" and lease to {clean_owner!r}" if clean_owner else "")
            ),
            slot=None,
            duration_ms=_duration_ms(started),
            data={
                "dry_run": True,
                "preset": clean_preset,
                "lease_owner": clean_owner,
                "lease_ttl_seconds": clean_ttl,
            },
        )

    resolved_driver, is_default_builtin = _resolve_driver(
        clean_paths,
        clean_backend,
        driver=driver,
        registry=registry,
    )
    if resolved_driver is None:
        warn = sanitize_warning(f"No driver registered for backend {clean_backend.value!r}.")
        return WarmPoolActionResult(
            ok=False,
            action="warm",
            slot_id=slot_id,
            device_name=clean_name,
            backend=clean_backend,
            state="cold",
            previous_state=None,
            transition="unsupported",
            detail=(
                f"Cannot warm {clean_name!r}: no driver available for backend "
                f"{clean_backend.value!r}."
            ),
            slot=None,
            duration_ms=_duration_ms(started),
            warnings=(warn,),
            data={"missing_driver": clean_backend.value},
        )

    # Phase 1: Record durable pending_op="warming" under lock before mutating live device.
    now = datetime.now(UTC)
    existing_slot: WarmPoolSlot | None
    previous_state: str
    tentative_lease_id: str | None = None
    tentative_expires_at: str | None = None
    with warm_pool_lock(clean_paths):
        snapshot = _load_snapshot_locked(clean_paths)
        existing_slot = snapshot.get_slot(clean_backend, clean_name)
        previous_state = existing_slot.state if existing_slot is not None else "cold"
        existing_has_active_lease = existing_slot is not None and (
            existing_slot.has_active_lease(now=now)
            or (existing_slot.state == "leased" and not existing_slot.is_lease_expired(now=now))
        )
        if (
            clean_owner is not None
            and existing_slot is not None
            and existing_has_active_lease
            and existing_slot.lease_owner != clean_owner
        ):
            warn = sanitize_warning(
                f"Slot {slot_id!r} is actively leased by {existing_slot.lease_owner!r}."
            )
            return WarmPoolActionResult(
                ok=False,
                action="warm",
                slot_id=slot_id,
                device_name=clean_name,
                backend=clean_backend,
                state="leased",
                previous_state=previous_state,
                transition="refused_leased",
                detail=(
                    f"Cannot warm and lease {clean_name!r} to {clean_owner!r}: "
                    f"slot is actively leased by {existing_slot.lease_owner!r} "
                    f"(lease_id={existing_slot.lease_id}, "
                    f"expires_at={existing_slot.lease_expires_at})."
                ),
                slot=existing_slot,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={"lease_owner": existing_slot.lease_owner, "lease_id": existing_slot.lease_id},
            )

        if clean_owner is not None and clean_ttl is not None:
            reuse_existing = (
                existing_slot is not None
                and existing_slot.lease_owner == clean_owner
                and existing_slot.lease_id is not None
                and existing_slot.has_active_lease(now=now)
            )
            tentative_lease_id = (
                existing_slot.lease_id
                if reuse_existing and existing_slot is not None
                else f"wpl-{secrets.token_hex(8)}"
            )
            tentative_expires_at = _format_utc_iso(now + timedelta(seconds=clean_ttl))

        effective_preset = clean_preset or (
            existing_slot.preset if existing_slot is not None else None
        )
        pending_slot = WarmPoolSlot(
            slot_id=slot_id,
            device_name=clean_name,
            backend=clean_backend,
            preset=effective_preset,
            state="warming",
            lease_owner=(
                existing_slot.lease_owner
                if existing_slot is not None and existing_slot.has_active_lease(now=now)
                else None
            ),
            lease_id=(
                existing_slot.lease_id
                if existing_slot is not None and existing_slot.has_active_lease(now=now)
                else None
            ),
            lease_expires_at=(
                existing_slot.lease_expires_at
                if existing_slot is not None and existing_slot.has_active_lease(now=now)
                else None
            ),
            pending_op="warming",
            updated_at=utc_now_iso(),
            last_error=None,
        )
        _save_snapshot_locked(clean_paths, _upsert_slot(snapshot, pending_slot))

    # Phase 2: Execute driver I/O outside lock. Unexpected crashes leave pending_op on disk
    # so reconcile_warm_pool() can recover accurately from live driver.list_devices().
    try:
        ok, final_state, transition, detail, extra_data = _execute_backend_warm(
            clean_paths,
            backend=clean_backend,
            device_name=clean_name,
            preset=effective_preset,
            driver=resolved_driver,
            is_default_builtin=is_default_builtin,
        )
    except (SimboxError, OSError) as exc:
        ok = False
        final_state = previous_state if previous_state in {"cold", "frozen", "standby"} else "cold"
        transition = "failed"
        detail = sanitize_detail(str(exc)) or f"Failed to warm {clean_name!r}"
        extra_data = {"error_type": type(exc).__name__}

    # Phase 3: Re-acquire lock and commit final state atomically.
    commit_now = datetime.now(UTC)
    lease_stolen_conflict = False
    conflict_slot: WarmPoolSlot | None = None
    with warm_pool_lock(clean_paths):
        current_snapshot = _load_snapshot_locked(clean_paths)
        cur_slot = current_snapshot.get_slot(clean_backend, clean_name)
        keep_existing_lease = cur_slot is not None and (
            cur_slot.has_active_lease(now=commit_now)
            or (cur_slot.state == "leased" and not cur_slot.is_lease_expired(now=commit_now))
        )
        if (
            ok
            and clean_owner is not None
            and keep_existing_lease
            and cur_slot is not None
            and cur_slot.lease_owner != clean_owner
        ):
            lease_stolen_conflict = True
            conflict_slot = replace(
                cur_slot,
                pending_op=None,
                updated_at=utc_now_iso(),
            )
            _save_snapshot_locked(clean_paths, _upsert_slot(current_snapshot, conflict_slot))
            final_slot = conflict_slot
        else:
            if ok and clean_owner is not None and tentative_lease_id is not None:
                committed_state = "leased"
                committed_owner: str | None = clean_owner
                committed_lease_id: str | None = tentative_lease_id
                committed_expires: str | None = tentative_expires_at
            elif keep_existing_lease and cur_slot is not None:
                committed_state = "leased" if ok else final_state
                committed_owner = cur_slot.lease_owner
                committed_lease_id = cur_slot.lease_id
                committed_expires = cur_slot.lease_expires_at
            else:
                committed_state = final_state
                committed_owner = None
                committed_lease_id = None
                committed_expires = None

            final_slot = WarmPoolSlot(
                slot_id=slot_id,
                device_name=clean_name,
                backend=clean_backend,
                preset=effective_preset,
                state=committed_state,
                lease_owner=committed_owner,
                lease_id=committed_lease_id,
                lease_expires_at=committed_expires,
                pending_op=None,
                updated_at=utc_now_iso(),
                last_error=None if ok else sanitize_detail(detail),
            )
            _save_snapshot_locked(clean_paths, _upsert_slot(current_snapshot, final_slot))

    if lease_stolen_conflict and conflict_slot is not None:
        warn = sanitize_warning(
            f"Slot {slot_id!r} was concurrently leased by {conflict_slot.lease_owner!r}."
        )
        return WarmPoolActionResult(
            ok=False,
            action="warm",
            slot_id=slot_id,
            device_name=clean_name,
            backend=clean_backend,
            state="leased",
            previous_state=previous_state,
            transition="refused_leased",
            detail=(
                f"Cannot lease {clean_name!r} to {clean_owner!r}: slot was concurrently leased by "
                f"{conflict_slot.lease_owner!r} (lease_id={conflict_slot.lease_id})."
            ),
            slot=conflict_slot,
            duration_ms=_duration_ms(started),
            warnings=(warn,),
            data={
                "lease_owner": conflict_slot.lease_owner,
                "lease_id": conflict_slot.lease_id,
            },
        )

    return WarmPoolActionResult(
        ok=ok,
        action="warm",
        slot_id=slot_id,
        device_name=clean_name,
        backend=clean_backend,
        state=final_slot.state,
        previous_state=previous_state,
        transition=transition,
        detail=detail,
        slot=final_slot,
        duration_ms=_duration_ms(started),
        data=extra_data,
    )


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

    slot_id = canonical_slot_id(clean_backend, clean_name)

    # Phase 1: Check warm-pool lease + simlock leases under lock BEFORE cooling anything.
    now = datetime.now(UTC)
    existing_slot: WarmPoolSlot | None
    previous_state: str
    with warm_pool_lock(clean_paths):
        snapshot = _load_snapshot_locked(clean_paths)
        existing_slot = snapshot.get_slot(clean_backend, clean_name)
        previous_state = existing_slot.state if existing_slot is not None else "warm"

        # Guard 1: Never cool a device that is leased in warm pool state.
        if existing_slot is not None and existing_slot.is_protected_from_cooling(now=now):
            warn = sanitize_warning(
                f"Refusing to cool leased device {clean_name!r} "
                f"(owner={existing_slot.lease_owner or 'unknown'}, "
                f"lease_id={existing_slot.lease_id or 'none'})."
            )
            return WarmPoolActionResult(
                ok=False,
                action="cool",
                slot_id=slot_id,
                device_name=clean_name,
                backend=clean_backend,
                state="leased",
                previous_state=previous_state,
                transition="refused_leased",
                detail=(
                    f"Refusing to cool {clean_name!r}: device is leased "
                    f"(owner={existing_slot.lease_owner!r}, lease_id={existing_slot.lease_id!r}, "
                    f"expires_at={existing_slot.lease_expires_at!r}). Release the lease first."
                ),
                slot=existing_slot,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={
                    "lease_owner": existing_slot.lease_owner,
                    "lease_id": existing_slot.lease_id,
                    "lease_expires_at": existing_slot.lease_expires_at,
                },
            )

        # Guard 2: Never cool a device with an active non-expired simlock lease.
        try:
            simlock_lease = _find_active_simlock_lease(
                clean_paths,
                device_name=clean_name,
                slot_id=slot_id,
                now=now,
            )
        except (SimboxError, OSError) as exc:
            warn = sanitize_warning(
                f"Unable to verify simlock leases before cooling {clean_name!r}: {exc}"
            )
            return WarmPoolActionResult(
                ok=False,
                action="cool",
                slot_id=slot_id,
                device_name=clean_name,
                backend=clean_backend,
                state="leased" if previous_state == "leased" else previous_state,
                previous_state=previous_state,
                transition="refused_simlock",
                detail=(
                    f"Refusing to cool {clean_name!r}: failed to verify active simlock leases "
                    f"({sanitize_detail(str(exc))})."
                ),
                slot=existing_slot,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={"error_type": type(exc).__name__},
            )

        if simlock_lease is not None:
            warn = sanitize_warning(
                f"Refusing to cool {clean_name!r}: active simlock lease "
                f"{simlock_lease.lease_id!r} held by {simlock_lease.owner!r}."
            )
            return WarmPoolActionResult(
                ok=False,
                action="cool",
                slot_id=slot_id,
                device_name=clean_name,
                backend=clean_backend,
                state="leased",
                previous_state=previous_state,
                transition="refused_simlock",
                detail=(
                    f"Refusing to cool {clean_name!r}: held by active simlock lease "
                    f"{simlock_lease.lease_id!r} (owner={simlock_lease.owner!r}, "
                    f"expires_at={simlock_lease.expires_at!r}). Release the simlock lease first."
                ),
                slot=existing_slot,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={"simlock_lease": simlock_lease.to_dict()},
            )

        if clean_dry_run:
            target_state = (
                "frozen"
                if clean_backend is BackendKind.LINUX_X86SIM
                else (
                    "standby"
                    if clean_backend in {BackendKind.LINUX_KVM_VM, BackendKind.MAC_TART_VM}
                    else (
                        "cold"
                        if clean_backend is BackendKind.ANDROID or clean_allow_stop
                        else "warm"
                    )
                )
            )
            return WarmPoolActionResult(
                ok=True,
                action="cool",
                slot_id=slot_id,
                device_name=clean_name,
                backend=clean_backend,
                state=target_state,
                previous_state=previous_state,
                transition="dry_run",
                detail=f"Dry-run: would cool {clean_backend.value} device {clean_name!r}",
                slot=existing_slot,
                duration_ms=_duration_ms(started),
                data={"dry_run": True, "allow_stop": clean_allow_stop},
            )

        resolved_driver, is_default_builtin = _resolve_driver(
            clean_paths,
            clean_backend,
            driver=driver,
            registry=registry,
        )
        if resolved_driver is None and not (
            clean_backend is BackendKind.MAC_NATIVE and not clean_allow_stop
        ):
            warn = sanitize_warning(f"No driver registered for backend {clean_backend.value!r}.")
            return WarmPoolActionResult(
                ok=False,
                action="cool",
                slot_id=slot_id,
                device_name=clean_name,
                backend=clean_backend,
                state=previous_state,
                previous_state=previous_state,
                transition="unsupported",
                detail=(
                    f"Cannot cool {clean_name!r}: no driver available for backend "
                    f"{clean_backend.value!r}."
                ),
                slot=existing_slot,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={"missing_driver": clean_backend.value},
            )

        # Persist pending_op="cooling" before releasing lock for driver I/O.
        pending_slot = WarmPoolSlot(
            slot_id=slot_id,
            device_name=clean_name,
            backend=clean_backend,
            preset=existing_slot.preset if existing_slot is not None else None,
            state="cooling",
            lease_owner=None,
            lease_id=None,
            lease_expires_at=None,
            pending_op="cooling",
            updated_at=utc_now_iso(),
            last_error=None,
        )
        _save_snapshot_locked(clean_paths, _upsert_slot(snapshot, pending_slot))

    # Phase 2: Execute backend cooling outside lock.
    try:
        ok, final_state, transition, detail, warnings, extra_data = _execute_backend_cool(
            clean_paths,
            backend=clean_backend,
            device_name=clean_name,
            driver=resolved_driver,
            is_default_builtin=is_default_builtin,
            allow_stop=clean_allow_stop,
            previous_state=previous_state if previous_state != "cooling" else "warm",
        )
    except (SimboxError, OSError) as exc:
        ok = False
        final_state = previous_state if previous_state != "cooling" else "warm"
        transition = "failed"
        detail = sanitize_detail(str(exc)) or f"Failed to cool {clean_name!r}"
        warnings = ()
        extra_data = {"error_type": type(exc).__name__}

    # Phase 3: Re-acquire lock and commit final state atomically.
    with warm_pool_lock(clean_paths):
        current_snapshot = _load_snapshot_locked(clean_paths)
        cur_slot = current_snapshot.get_slot(clean_backend, clean_name)
        final_slot = WarmPoolSlot(
            slot_id=slot_id,
            device_name=clean_name,
            backend=clean_backend,
            preset=cur_slot.preset if cur_slot is not None else None,
            state=final_state,
            lease_owner=None,
            lease_id=None,
            lease_expires_at=None,
            pending_op=None,
            updated_at=utc_now_iso(),
            last_error=None if ok else sanitize_detail(detail),
        )
        _save_snapshot_locked(clean_paths, _upsert_slot(current_snapshot, final_slot))

    return WarmPoolActionResult(
        ok=ok,
        action="cool",
        slot_id=slot_id,
        device_name=clean_name,
        backend=clean_backend,
        state=final_slot.state,
        previous_state=previous_state,
        transition=transition,
        detail=detail,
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
    started = time.monotonic()
    clean_paths = _validate_paths(paths)
    clean_backend = _validate_backend(backend)
    clean_name = validate_driver_device_name(device_name)
    clean_owner = validate_fabric_slug(owner, "owner")
    clean_ttl = validate_int_range(
        ttl_seconds,
        label="ttl_seconds",
        minimum=MIN_LEASE_TTL_SECONDS,
        maximum=MAX_LEASE_TTL_SECONDS,
        error_cls=FabricError,
    )
    clean_preset = validate_driver_preset(preset) if preset is not None else None
    clean_auto_warm = _validate_bool(auto_warm, "auto_warm")
    clean_reentrant = _validate_bool(reentrant, "reentrant")
    clean_dry_run = _validate_bool(dry_run, "dry_run")

    if clean_backend is BackendKind.PHYSICAL_IOS:
        return _physical_ios_refusal(action="acquire", device_name=clean_name, started=started)

    slot_id = canonical_slot_id(clean_backend, clean_name)
    now = datetime.now(UTC)

    with warm_pool_lock(clean_paths):
        snapshot = _load_snapshot_locked(clean_paths)
        existing = snapshot.get_slot(clean_backend, clean_name)
        previous_state = existing.state if existing is not None else "cold"

        if existing is not None and (
            existing.has_active_lease(now=now)
            or (existing.state == "leased" and not existing.is_lease_expired(now=now))
        ):
            if clean_reentrant and existing.lease_owner == clean_owner:
                expires_at = _format_utc_iso(now + timedelta(seconds=clean_ttl))
                renewed = replace(
                    existing,
                    state="leased",
                    lease_owner=clean_owner,
                    lease_id=existing.lease_id or f"wpl-{secrets.token_hex(8)}",
                    lease_expires_at=expires_at,
                    updated_at=utc_now_iso(),
                    last_error=None,
                )
                if not clean_dry_run:
                    _save_snapshot_locked(clean_paths, _upsert_slot(snapshot, renewed))
                return WarmPoolActionResult(
                    ok=True,
                    action="acquire",
                    slot_id=slot_id,
                    device_name=clean_name,
                    backend=clean_backend,
                    state="leased",
                    previous_state=previous_state,
                    transition="dry_run" if clean_dry_run else "renewed",
                    detail=f"Renewed warm pool lease {renewed.lease_id} for {clean_name!r}",
                    slot=renewed,
                    duration_ms=_duration_ms(started),
                    data={"lease_id": renewed.lease_id, "lease_expires_at": expires_at},
                )
            warn = sanitize_warning(
                f"Slot {slot_id!r} is already leased by {existing.lease_owner or 'unknown'!r}."
            )
            return WarmPoolActionResult(
                ok=False,
                action="acquire",
                slot_id=slot_id,
                device_name=clean_name,
                backend=clean_backend,
                state="leased",
                previous_state=previous_state,
                transition="refused_leased",
                detail=(
                    f"Slot {slot_id!r} is already leased by {existing.lease_owner!r} "
                    f"(lease_id={existing.lease_id!r}, expires_at={existing.lease_expires_at!r})."
                ),
                slot=existing,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={"lease_owner": existing.lease_owner, "lease_id": existing.lease_id},
            )

        try:
            simlock_lease = _find_active_simlock_lease(
                clean_paths,
                device_name=clean_name,
                slot_id=slot_id,
                now=now,
            )
        except (SimboxError, OSError) as exc:
            warn = sanitize_warning(f"Failed to verify simlock leases for {clean_name!r}: {exc}")
            return WarmPoolActionResult(
                ok=False,
                action="acquire",
                slot_id=slot_id,
                device_name=clean_name,
                backend=clean_backend,
                state=previous_state,
                previous_state=previous_state,
                transition="refused_simlock",
                detail=f"Cannot acquire {clean_name!r}: failed to verify simlock leases ({exc}).",
                slot=existing,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={"error_type": type(exc).__name__},
            )

        if simlock_lease is not None and simlock_lease.owner != clean_owner:
            warn = sanitize_warning(
                f"Device {clean_name!r} is leased in simlock by {simlock_lease.owner!r}."
            )
            return WarmPoolActionResult(
                ok=False,
                action="acquire",
                slot_id=slot_id,
                device_name=clean_name,
                backend=clean_backend,
                state="leased",
                previous_state=previous_state,
                transition="refused_simlock",
                detail=(
                    f"Cannot acquire {clean_name!r}: held by active simlock lease "
                    f"{simlock_lease.lease_id!r} (owner={simlock_lease.owner!r})."
                ),
                slot=existing,
                duration_ms=_duration_ms(started),
                warnings=(warn,),
                data={"simlock_lease": simlock_lease.to_dict()},
            )

        already_warm = (
            existing is not None and existing.state == "warm" and existing.pending_op is None
        )
        if already_warm:
            lease_id = f"wpl-{secrets.token_hex(8)}"
            expires_at = _format_utc_iso(now + timedelta(seconds=clean_ttl))
            leased_slot = WarmPoolSlot(
                slot_id=slot_id,
                device_name=clean_name,
                backend=clean_backend,
                preset=clean_preset or (existing.preset if existing is not None else None),
                state="leased",
                lease_owner=clean_owner,
                lease_id=lease_id,
                lease_expires_at=expires_at,
                pending_op=None,
                updated_at=utc_now_iso(),
                last_error=None,
            )
            if not clean_dry_run:
                _save_snapshot_locked(clean_paths, _upsert_slot(snapshot, leased_slot))
            return WarmPoolActionResult(
                ok=True,
                action="acquire",
                slot_id=slot_id,
                device_name=clean_name,
                backend=clean_backend,
                state="leased",
                previous_state=previous_state,
                transition="dry_run" if clean_dry_run else "acquired",
                detail=f"Acquired warm slot {slot_id!r} for {clean_owner!r} (lease_id={lease_id})",
                slot=leased_slot,
                duration_ms=_duration_ms(started),
                data={"lease_id": lease_id, "lease_expires_at": expires_at},
            )

        if not clean_auto_warm:
            return WarmPoolActionResult(
                ok=False,
                action="acquire",
                slot_id=slot_id,
                device_name=clean_name,
                backend=clean_backend,
                state=previous_state,
                previous_state=previous_state,
                transition="not_warm",
                detail=(
                    f"Slot {slot_id!r} is in state {previous_state!r}, not 'warm'. "
                    "Warm it first or pass auto_warm=True."
                ),
                slot=existing,
                duration_ms=_duration_ms(started),
                data={"auto_warm": False},
            )

    warm_res = warm_pool_device(
        clean_paths,
        device_name=clean_name,
        backend=clean_backend,
        preset=clean_preset,
        driver=driver,
        registry=registry,
        lease_owner=clean_owner,
        lease_ttl_seconds=clean_ttl,
        dry_run=clean_dry_run,
    )
    return WarmPoolActionResult(
        ok=warm_res.ok,
        action="acquire",
        slot_id=warm_res.slot_id,
        device_name=warm_res.device_name,
        backend=warm_res.backend,
        state=warm_res.state,
        previous_state=warm_res.previous_state,
        transition="dry_run"
        if clean_dry_run
        else ("acquired" if warm_res.ok else warm_res.transition),
        detail=warm_res.detail,
        slot=warm_res.slot,
        duration_ms=_duration_ms(started),
        warnings=warm_res.warnings,
        data={
            **warm_res.data,
            "warm_transition": warm_res.transition,
            "lease_id": warm_res.slot.lease_id if warm_res.slot is not None else None,
            "lease_expires_at": (
                warm_res.slot.lease_expires_at if warm_res.slot is not None else None
            ),
        },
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

    with warm_pool_lock(clean_paths):
        snapshot = _load_snapshot_locked(clean_paths)
        existing = snapshot.get_slot(clean_backend, clean_name)
        if existing is None or (
            existing.state != "leased"
            and existing.lease_owner is None
            and existing.lease_id is None
        ):
            cur_state = existing.state if existing is not None else "cold"
            return WarmPoolActionResult(
                ok=True,
                action="release",
                slot_id=slot_id,
                device_name=clean_name,
                backend=clean_backend,
                state=cur_state,
                previous_state=cur_state,
                transition="noop",
                detail=f"No warm pool lease held for {slot_id!r}.",
                slot=existing,
                duration_ms=_duration_ms(started),
                data={"released": False},
            )

        if not clean_force:
            if (
                clean_lease_id is not None
                and existing.lease_id is not None
                and existing.lease_id != clean_lease_id
            ):
                return WarmPoolActionResult(
                    ok=False,
                    action="release",
                    slot_id=slot_id,
                    device_name=clean_name,
                    backend=clean_backend,
                    state=existing.state,
                    previous_state=existing.state,
                    transition="lease_mismatch",
                    detail=(
                        f"Lease ID mismatch for {slot_id!r}: held by {existing.lease_id!r}, "
                        f"not {clean_lease_id!r}."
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
                    slot_id=slot_id,
                    device_name=clean_name,
                    backend=clean_backend,
                    state=existing.state,
                    previous_state=existing.state,
                    transition="owner_mismatch",
                    detail=(
                        f"Lease owner mismatch for {slot_id!r}: held by {existing.lease_owner!r}, "
                        f"not {clean_owner!r}."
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
            updated_at=utc_now_iso(),
            last_error=existing.last_error,
        )
        _save_snapshot_locked(clean_paths, _upsert_slot(snapshot, released_slot))

    if clean_cool_after:
        cool_res = cool_pool_device(
            clean_paths,
            device_name=clean_name,
            backend=clean_backend,
            driver=driver,
            registry=registry,
            allow_stop=clean_allow_stop,
        )
        return WarmPoolActionResult(
            ok=cool_res.ok,
            action="release",
            slot_id=slot_id,
            device_name=clean_name,
            backend=clean_backend,
            state=cool_res.state,
            previous_state=previous_state,
            transition=cool_res.transition,
            detail=f"Released lease {prev_lease_id or 'none'} and cooled: {cool_res.detail}",
            slot=cool_res.slot,
            duration_ms=_duration_ms(started),
            warnings=cool_res.warnings,
            data={
                "released": True,
                "previous_lease_id": prev_lease_id,
                "previous_owner": prev_owner,
                "cool_result": cool_res.to_dict(),
            },
        )

    return WarmPoolActionResult(
        ok=True,
        action="release",
        slot_id=slot_id,
        device_name=clean_name,
        backend=clean_backend,
        state=released_slot.state,
        previous_state=previous_state,
        transition="released",
        detail=f"Released warm pool lease {prev_lease_id or 'none'} for {slot_id!r}.",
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
    """Reconcile persisted warm pool slots (including crashed pending ops) against live drivers."""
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

    # Phase 1: Snapshot slots to inspect under lock, then release lock during live driver probes.
    with warm_pool_lock(clean_paths):
        initial_snapshot = _load_snapshot_locked(clean_paths)

    backends_to_probe = sorted(
        {
            slot.backend
            for slot in initial_snapshot.slots
            if target_backends is None or slot.backend in target_backends
        },
        key=lambda b: b.value,
    )

    live_inventory: dict[BackendKind, dict[str, Mapping[str, Any]]] = {}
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
            devices_by_name = _inspect_live_devices(resolved_drv)
        except (SimboxError, OSError) as exc:
            probe_warnings.append(
                sanitize_warning(
                    f"Failed to probe live devices for {bk.value} during reconciliation: {exc}"
                )
            )
            continue
        if devices_by_name is None:
            probe_warnings.append(
                sanitize_warning(
                    f"Driver for {bk.value} does not expose a usable list_devices() method."
                )
            )
            continue
        live_inventory[bk] = devices_by_name

    # Phase 2: Re-acquire lock and commit reconciled slot states atomically.
    now = datetime.now(UTC)
    with warm_pool_lock(clean_paths):
        current = _load_snapshot_locked(clean_paths)
        reconciled_slots: list[WarmPoolSlot] = []
        changed = False
        for slot in current.slots:
            if slot.backend not in live_inventory:
                reconciled_slots.append(slot)
                continue
            by_name = live_inventory[slot.backend]
            entry = by_name.get(slot.device_name)
            if entry is None:
                live_state = "cold"
            else:
                is_frozen_entry = entry.get("frozen") is True
                raw_state = entry.get("state") or entry.get("status")
                if raw_state is None and isinstance(entry.get("running"), bool):
                    raw_state = "running" if entry["running"] else "stopped"
                live_state = _normalize_live_device_state(raw_state, frozen=is_frozen_entry)
                if (
                    slot.backend is BackendKind.LINUX_X86SIM
                    and live_state != "cold"
                    and _has_x86sim_freeze_record(clean_paths, slot.device_name)
                ):
                    live_state = "frozen"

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
            if target_state == "cold" and not has_active:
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
                updated_at=utc_now_iso()
                if (
                    slot.pending_op is not None
                    or slot.state != target_state
                    or slot.last_error != next_error
                    or slot.lease_owner != next_owner
                )
                else slot.updated_at,
                last_error=next_error,
            )
            if updated_slot != slot:
                changed = True
            reconciled_slots.append(updated_slot)

        reconciled_slots.sort(key=lambda s: (s.backend.value, s.device_name))
        final_warnings = tuple(probe_warnings)
        result_snapshot = WarmPoolSnapshot(
            schema_version=WARM_POOL_SCHEMA_VERSION,
            updated_at=utc_now_iso()
            if (changed or final_warnings != current.warnings)
            else current.updated_at,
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

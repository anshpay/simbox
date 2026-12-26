"""Shared input, numeric, JSON, path-segment, and ELF binary validators."""

from __future__ import annotations

import json
import math
import os
import re
from pathlib import Path
from typing import Any

from simbox.errors import (
    EngineInstallError,
    HostCheckError,
    IphoneBridgeError,
    SimboxError,
    VmError,
)

MAX_VM_CPUS = 1024
MAX_VM_MEMORY_GB = 4096
VALID_DISK_CONTROLLERS: frozenset[str] = frozenset({"nvme", "virtio", "ahci"})

SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
VM_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
SNAPSHOT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}\Z")
SSH_USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,63}\Z")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_SURROGATES_RE = re.compile(r"[\ud800-\udfff]")

_SAFE_INT_FORMAT_BITS = 1024


def has_control_chars(value: str) -> bool:
    """Return True if value contains any ASCII control character (0x00-0x1F or 0x7F)."""
    return _CONTROL_CHARS_RE.search(value) is not None


def has_surrogates(value: str) -> bool:
    """Return True if value contains lone UTF-16 surrogate code points."""
    return _SURROGATES_RE.search(value) is not None


def safe_int_repr(value: object) -> str:
    """Format value safely without tripping CPython's 4300-digit int-to-str cap."""
    if (
        isinstance(value, int)
        and not isinstance(value, bool)
        and value.bit_length() > _SAFE_INT_FORMAT_BITS
    ):
        return "<oversized integer>"
    return repr(value)


def safe_num_repr(value: object) -> str:
    """Format numeric value safely without tripping CPython's int-to-str digit cap."""
    if (
        isinstance(value, int)
        and not isinstance(value, bool)
        and value.bit_length() > _SAFE_INT_FORMAT_BITS
    ):
        return f"<int({value.bit_length()} bits)>"
    return repr(value)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token!r}")


def _parse_finite_json_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"non-finite float not allowed: {token!r}")
    return value


def strict_json_loads(raw_json: str) -> Any:
    """Parse JSON while rejecting NaN, Infinity, -Infinity, overflowing floats, and deep nesting."""
    try:
        return json.loads(
            raw_json,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_json_float,
        )
    except RecursionError as exc:
        raise ValueError("JSON nesting too deep") from exc


def validate_safe_segment(
    value: str,
    *,
    label: str,
    error_cls: type[SimboxError] = EngineInstallError,
) -> str:
    """Ensure a remote version or asset name is a single safe path segment."""
    if (
        not isinstance(value, str)
        or not value
        or "\x00" in value
        or "/" in value
        or "\\" in value
        or ".." in value
        or not SAFE_SEGMENT_RE.match(value)
    ):
        raise error_cls(f"Unsafe {label}: {value!r}")
    return value


def validate_vm_name(name: str) -> str:
    """Validate a VM name against option injection and path traversal."""
    if not isinstance(name, str) or ".." in name or not VM_NAME_RE.match(name):
        raise VmError(
            f"Invalid VM name {name!r}",
            hint=(
                "VM names must start with an alphanumeric character, be at most 64 chars, "
                "use only letters, digits, '.', '_', '-', and never contain '..'."
            ),
        )
    return name


def validate_snapshot_name(name: str) -> str:
    """Validate a snapshot name against option injection, path traversal, and control chars."""
    if (
        not isinstance(name, str)
        or ".." in name
        or name != name.strip()
        or not SNAPSHOT_NAME_RE.match(name)
    ):
        raise VmError(
            f"Invalid snapshot name {name!r}",
            hint=(
                "Snapshot names must start with an alphanumeric character, be at most 64 chars, "
                "and contain only letters, digits, spaces, '.', '_', '-'."
            ),
        )
    return name


def validate_ssh_user(user: str, *, error_cls: type[SimboxError] = VmError) -> str:
    """Validate a guest SSH username strictly."""
    if not isinstance(user, str) or not SSH_USER_RE.match(user):
        raise error_cls(
            f"Invalid SSH username {user!r}",
            hint="Username must match ^[a-z_][a-z0-9_.-]{0,63}$.",
        )
    return user


def validate_port(
    port: int,
    label: str = "ssh_port",
    *,
    error_cls: type[SimboxError] = VmError,
) -> int:
    """Validate a TCP/UDP port integer in [1, 65535], rejecting booleans."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise error_cls(
            f"{label} must be an integer between 1 and 65535, got {type(port).__name__}"
        )
    if not (1 <= port <= 65535):
        raise error_cls(f"{label} must be an integer between 1 and 65535")
    return port


def validate_bounded_int(
    value: int,
    label: str,
    *,
    minimum: int = 1,
    maximum: int,
    error_cls: type[SimboxError] = VmError,
) -> int:
    """Validate an integer in [minimum, maximum], rejecting booleans."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise error_cls(
            f"{label} must be an integer between {minimum} and {maximum}, "
            f"got {type(value).__name__}"
        )
    if value < minimum or value > maximum:
        raise error_cls(f"{label} must be an integer between {minimum} and {maximum}")
    return value


def validate_vm_cpus(cpus: int) -> int:
    return validate_bounded_int(cpus, "cpus", maximum=MAX_VM_CPUS)


def validate_vm_memory(memory_gb: int) -> int:
    return validate_bounded_int(memory_gb, "memory_gb", maximum=MAX_VM_MEMORY_GB)


def validate_disk_controller(controller: str) -> str:
    if not isinstance(controller, str) or controller not in VALID_DISK_CONTROLLERS:
        raise VmError(
            f"Invalid disk_controller {controller!r}; "
            f"expected one of {sorted(VALID_DISK_CONTROLLERS)}"
        )
    return controller


def validate_positive_timeout(
    value: float,
    label: str,
    *,
    max_value: float | None = None,
    error_cls: type[SimboxError] = VmError,
) -> float:
    """Validate a strictly positive finite float timeout, rejecting booleans and overflows."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise error_cls(f"{label} must be a finite number > 0, got {type(value).__name__}")
    try:
        numeric = float(value)
    except OverflowError as exc:
        raise error_cls(f"{label} is too large to represent as a finite float") from exc
    if not math.isfinite(numeric) or numeric <= 0.0:
        raise error_cls(f"{label} must be a finite number > 0, got {numeric!r}")
    if max_value is not None and numeric > max_value:
        raise error_cls(f"{label} must be <= {max_value:g}, got {numeric!r}")
    return numeric


def validate_non_negative_int(
    value: int,
    *,
    label: str,
    max_value: int | None = None,
    error_cls: type[SimboxError] = HostCheckError,
) -> int:
    """Validate a non-negative integer, rejecting booleans and oversized int repr crashes."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise error_cls(f"{label} must be a non-negative integer, got {safe_num_repr(value)}")
    if max_value is not None and value > max_value:
        raise error_cls(f"{label} must be <= {max_value}, got {safe_num_repr(value)}")
    return value


def validate_int_range(
    value: int,
    *,
    label: str,
    minimum: int | None = None,
    maximum: int | None = None,
    error_cls: type[SimboxError] = IphoneBridgeError,
) -> int:
    """Validate an integer within optional [minimum, maximum] bounds."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise error_cls(f"{label} must be an integer, got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise error_cls(f"{label} must be >= {minimum}, got {safe_num_repr(value)}")
    if maximum is not None and value > maximum:
        raise error_cls(f"{label} must be <= {maximum}, got {safe_num_repr(value)}")
    return value


def validate_finite_float(
    value: float,
    *,
    label: str,
    minimum: float | None = None,
    maximum: float | None = None,
    error_cls: type[SimboxError] = IphoneBridgeError,
) -> float:
    """Validate a finite float within optional [minimum, maximum] bounds."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise error_cls(f"{label} must be a finite number, got {type(value).__name__}")
    try:
        numeric = float(value)
    except OverflowError as exc:
        raise error_cls(f"{label} is too large to represent as a finite float") from exc
    if not math.isfinite(numeric):
        raise error_cls(f"{label} must be a finite number, got {numeric!r}")
    if minimum is not None and numeric < minimum:
        raise error_cls(f"{label} must be >= {minimum:g}, got {numeric!r}")
    if maximum is not None and numeric > maximum:
        raise error_cls(f"{label} must be <= {maximum:g}, got {numeric!r}")
    return numeric


def is_executable_file(path: Path) -> bool:
    """Return True if path is an existing regular file with execute permission."""
    return path.is_file() and os.access(path, os.X_OK)


def read_exact_fd(fd: int, size: int) -> bytes:
    """Read up to size bytes from a raw file descriptor, handling short reads."""
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = os.read(fd, remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)

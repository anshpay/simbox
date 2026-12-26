"""Argument checks and device names shared by the two Xcode drivers."""

from __future__ import annotations

import os
import re
import time
from pathlib import Path

from simbox.core.validate import validate_positive_timeout
from simbox.errors import FabricError

UUID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\Z"
)
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
INVALID_TEXT = re.compile(r"[\x00-\x1f\x7f\ud800-\udfff]")


def validate_dry_run(dry_run: bool) -> None:
    if not isinstance(dry_run, bool):
        raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")


def validate_timeout(timeout: float, field: str = "timeout") -> float:
    return validate_positive_timeout(timeout, field, max_value=86400.0, error_cls=FabricError)


def elapsed(started: float, *, clamp: bool = False) -> float:
    ms = (time.monotonic() - started) * 1000.0
    return round(max(0.0, ms) if clamp else ms, 2)


def validate_device(value: object) -> str:
    if not isinstance(value, str):
        raise FabricError(f"device_name must be a string, got {type(value).__name__}")
    if not value:
        raise FabricError("device_name must not be empty")
    if INVALID_TEXT.search(value):
        raise FabricError("device_name must not contain control or surrogate characters")
    if value != value.strip():
        raise FabricError("device_name must not have leading or trailing whitespace")
    if value.startswith("-"):
        raise FabricError("device_name must not start with '-'")
    if ".." in value or "/" in value or "\\" in value:
        raise FabricError("device_name must not contain path traversal or path separators")
    if len(value) > 128:
        raise FabricError("device_name exceeds maximum length of 128 characters")
    return value


def clean_text(raw: object) -> str:
    text = raw.strip() if isinstance(raw, str) else ""
    return "" if INVALID_TEXT.search(text) else text


def is_safe_token(value: str, *, allow_spaces: bool = True) -> bool:
    if not value or len(value) > 128 or value != value.strip():
        return False
    if not allow_spaces and any(ch.isspace() for ch in value):
        return False
    if INVALID_TEXT.search(value):
        return False
    return not (value.startswith("-") or ".." in value or "/" in value or "\\" in value)


def expand_path(path: object, field_name: str) -> Path:
    """Validate a local path for NUL/CR/LF/control chars/surrogates BEFORE resolve()."""
    if not isinstance(path, (Path, str)):
        raise FabricError(f"{field_name} must be a Path or str, got {type(path).__name__}")
    raw = os.fspath(path)
    if not raw or not raw.strip():
        raise FabricError(f"{field_name} must not be empty")
    if INVALID_TEXT.search(raw):
        raise FabricError(f"{field_name} must not contain NUL, newline, or control characters")
    try:
        expanded = Path(raw).expanduser()
    except (RuntimeError, ValueError, OSError) as exc:
        raise FabricError(f"Invalid {field_name} {raw!r}: {exc}") from exc
    expanded_str = str(expanded)
    if expanded_str.startswith("~"):
        raise FabricError(f"Could not expand user home in {field_name}: {raw!r}")
    if INVALID_TEXT.search(expanded_str):
        raise FabricError(f"Expanded {field_name} contains disallowed control characters")
    return expanded


def resolve_path(expanded: Path, field_name: str, *, physical: bool = False) -> Path:
    """Resolve an already-validated expanded path safely into FabricError."""
    try:
        resolved = expanded.resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise FabricError(f"Failed to resolve {field_name} {expanded}: {exc}") from exc
    resolved_str = str(resolved)
    if physical:
        if INVALID_TEXT.search(resolved_str):
            raise FabricError(f"Resolved {field_name} contains disallowed control characters")
    elif resolved_str.startswith("-"):
        raise FabricError(f"Resolved {field_name} must not start with '-': {resolved_str!r}")
    return resolved


def device_slug(name: str, identifier: str | None = None, *, physical: bool = False) -> str:
    if ".." not in name and SLUG_RE.match(name):
        return name
    if (
        identifier is not None
        and (not physical or ".." not in identifier)
        and SLUG_RE.match(identifier)
    ):
        return identifier
    collapsed = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip(".-_")
    collapsed = re.sub(r"\.\.+", ".", collapsed)[:128]
    if collapsed and SLUG_RE.match(collapsed):
        return collapsed
    return "physical-ios-device" if physical else "mac-simulator"

"""Typed reads from the JSON objects that HTTP and MCP callers send."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from simbox.core.validate import validate_finite_float
from simbox.errors import CarPlayError


def text_field(payload: Mapping[str, Any], key: str, default: str = "") -> str:
    value = payload.get(key, default)
    if not isinstance(value, str):
        raise CarPlayError(f"{key} must be a string")
    return value


def integer_field(payload: Mapping[str, Any], key: str, default: int) -> int:
    value = payload.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise CarPlayError(f"{key} must be an integer")
    return value


def number_field(payload: Mapping[str, Any], key: str) -> float:
    if key not in payload:
        raise CarPlayError(f"{key} is required")
    return validate_finite_float(payload[key], label=key, error_cls=CarPlayError)

"""Portable, deterministic, tamper-evident ``.simtrace`` bundle writer, reader, and extractor."""

from __future__ import annotations

import contextlib
import errno
import gzip
import hashlib
import hmac
import io
import json
import math
import os
import re
import secrets
import stat
import tarfile
import tempfile
import tomllib
import zlib
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, field, fields, replace
from datetime import UTC, date, datetime, time
from enum import Enum
from functools import partial
from pathlib import Path
from typing import Any, ClassVar, Literal, Self
from urllib.parse import urlsplit

from simbox import get_version
from simbox._png import parse_and_validate_png_bytes
from simbox.core.fs import (
    MAX_PNG_FILE_BYTES,
    fsync_dir,
    remove_path_force,
    try_atomic_dir_exchange,
)
from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
    strict_json_loads,
    validate_finite_float,
    validate_int_range,
)
from simbox.errors import FabricError
from simbox.fabric.archive_publish import (
    path_contains_source,
    publish_with_backup,
    rename_exclusive,
)
from simbox.fabric.models import (
    BackendKind,
    DivergenceKind,
    HardwareProvenance,
    validate_fabric_slug,
)
from simbox.fabric.redaction import REDACTED_PLACEHOLDER, is_sensitive_key, redact_sensitive_text
from simbox.fabric.visual_diff import DEFAULT_MAX_DIFF_RATIO

SIMTRACE_SCHEMA_VERSION = 1
MAX_SIMTRACE_WIRE_BYTES = 64 * 1024 * 1024  # 64 MiB
MAX_SIMTRACE_UNCOMPRESSED_BYTES = 128 * 1024 * 1024  # 128 MiB
MAX_SIMTRACE_MEMBERS = 512
MAX_SIMTRACE_CRASH_LOGS = 32
MAX_SIMTRACE_CRASH_LOG_BYTES = 256 * 1024
MAX_SIMTRACE_NETWORK_ENTRIES = 256
_NETWORK_MEMBER = "network/summary.json"
_DIAGNOSTIC_MANIFEST = "manifest.json"
MAX_SIMTRACE_JSON_BYTES = 4 * 1024 * 1024  # 4 MiB

_MAX_JSON_DEPTH = 32
_MAX_REDACT_DEPTH = 64
_MAX_PATH_LEN = 4096
_MAX_SUMMARY_LEN = 16384
_MAX_STATUS_LEN = 128
_MAX_TOKEN_LEN = 256
_MAX_BUNDLE_ID_LEN = 255
_STREAM_CHUNK_BYTES = 64 * 1024
_TAR_HEADER_OVERHEAD_PER_MEMBER = 4096
_TAR_TRAILER_OVERHEAD = 65536

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")
_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}\Z")
_SAFE_TOKEN_FORBIDDEN = frozenset({";", "|", "&", "$", "`", "<", ">"})

_CLI_FLAG_ONLY_RE = re.compile(r"^--[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
_TOML_BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")
_REPLAY_TARGET_SCOPES: frozenset[str] = frozenset({"auto", "explicit"})
_MULTILINE_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class _ArchiveLimitError(FabricError):
    """Internal exception raised when a bounded archive stream exceeds its byte cap."""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _redact_bounded_text(text: str, *, max_len: int) -> str:
    return redact_sensitive_text(text)[:max_len]


def redact_sensitive_data(value: Any, *, _depth: int = 0) -> Any:
    """Recursively redact sensitive keys and credential patterns in JSON-like structures."""
    if _depth > _MAX_REDACT_DEPTH:
        raise FabricError(f"Redaction input exceeds maximum nesting depth of {_MAX_REDACT_DEPTH}")
    if isinstance(value, Mapping):
        redacted_map: dict[Any, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and is_sensitive_key(k):
                redacted_map[k] = None if v is None else REDACTED_PLACEHOLDER
            else:
                redacted_map[k] = redact_sensitive_data(v, _depth=_depth + 1)
        return redacted_map
    if isinstance(value, (list, tuple)):
        redacted_items: list[Any] = []
        redact_next_arg = False
        for item in value:
            if redact_next_arg:
                redact_next_arg = False
                if item is not None and not isinstance(item, (Mapping, list, tuple)):
                    redacted_items.append(REDACTED_PLACEHOLDER)
                    continue
            redacted_item = redact_sensitive_data(item, _depth=_depth + 1)
            redacted_items.append(redacted_item)
            if (
                isinstance(item, str)
                and _CLI_FLAG_ONLY_RE.match(item) is not None
                and is_sensitive_key(item)
            ):
                redact_next_arg = True
        return redacted_items if isinstance(value, list) else tuple(redacted_items)
    if isinstance(value, str):
        return redact_sensitive_text(value)
    return value


def _format_toml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def _format_toml_key(key: str) -> str:
    return key if _TOML_BARE_KEY_RE.match(key) else _format_toml_string(key)


def _sanitize_toml_keys(mapping: Mapping[str, Any]) -> list[tuple[str, Any]]:
    used: set[str] = set()
    items: list[tuple[str, Any]] = []
    for raw_key in sorted(mapping, key=str):
        key_str = str(raw_key)
        clean_key = redact_sensitive_text(key_str)
        if clean_key in used:
            suffix = 1
            while f"{clean_key}-{suffix}" in used:
                suffix += 1
            clean_key = f"{clean_key}-{suffix}"
        used.add(clean_key)
        items.append((clean_key, mapping[raw_key]))
    return items


def _format_toml_value(value: Any, *, _depth: int = 0) -> str:
    if _depth > _MAX_REDACT_DEPTH:
        raise FabricError(f"TOML value exceeds maximum nesting depth of {_MAX_REDACT_DEPTH}")
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if math.isnan(value):
            return "nan"
        if math.isinf(value):
            return "inf" if value > 0 else "-inf"
        return repr(value)
    if isinstance(value, str):
        return _format_toml_string(value)
    if isinstance(value, datetime):
        return value.isoformat().replace("+00:00", "Z")
    if isinstance(value, (date, time)):
        return value.isoformat()
    if isinstance(value, list):
        inner = ", ".join(_format_toml_value(item, _depth=_depth + 1) for item in value)
        return f"[{inner}]"
    if isinstance(value, Mapping):
        entries = _sanitize_toml_keys(value)
        if not entries:
            return "{}"
        inner = ", ".join(
            f"{_format_toml_key(k)} = {_format_toml_value(v, _depth=_depth + 1)}"
            for k, v in entries
        )
        return f"{{ {inner} }}"
    raise FabricError(f"Unsupported TOML value type for serialization: {type(value).__name__}")


def _dump_redacted_toml(mapping: Mapping[str, Any]) -> str:
    """Deterministically serialize a redacted TOML document mapping to valid TOML 1.0."""
    lines: list[str] = []

    def _emit_table(table: Mapping[str, Any], prefix: tuple[str, ...], depth: int) -> None:
        if depth > _MAX_REDACT_DEPTH:
            raise FabricError(f"TOML table exceeds maximum nesting depth of {_MAX_REDACT_DEPTH}")
        entries = _sanitize_toml_keys(table)
        scalars = [(k, v) for k, v in entries if not isinstance(v, Mapping)]
        subtables = [(k, v) for k, v in entries if isinstance(v, Mapping)]
        if prefix and (scalars or not subtables):
            if lines:
                lines.append("")
            header = ".".join(_format_toml_key(part) for part in prefix)
            lines.append(f"[{header}]")
        for k, v in scalars:
            lines.append(f"{_format_toml_key(k)} = {_format_toml_value(v, _depth=depth + 1)}")
        for k, sub in subtables:
            _emit_table(sub, (*prefix, k), depth + 1)

    _emit_table(mapping, (), 0)
    return ("\n".join(lines) + "\n") if lines else ""


def _redact_spec_toml_text(spec_toml_text: str) -> str:
    """Parse, structurally redact, and re-serialize TOML spec text, failing closed if invalid."""
    try:
        parsed = tomllib.loads(spec_toml_text)
    except tomllib.TOMLDecodeError as exc:
        raise FabricError(f"spec_toml_text is not valid TOML: {exc}") from exc
    redacted = redact_sensitive_data(parsed)
    if not isinstance(redacted, Mapping):
        raise FabricError("Redacted spec_toml_text root must be a TOML table")
    emitted = _dump_redacted_toml(redacted)
    try:
        tomllib.loads(emitted)
    except tomllib.TOMLDecodeError as exc:
        raise FabricError(f"Redacted spec_toml_text failed TOML validation: {exc}") from exc
    return emitted


def _validate_str(
    value: object,
    field_name: str,
    *,
    allow_empty: bool = False,
    allow_newlines: bool = False,
    max_len: int = _MAX_TOKEN_LEN,
) -> str:
    if not isinstance(value, str):
        raise FabricError(f"{field_name} must be a string, got {type(value).__name__}")
    if not allow_empty and not value:
        raise FabricError(f"{field_name} must not be empty")
    if "\x00" in value or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain NUL or surrogate characters")
    if allow_newlines:
        if _MULTILINE_CONTROL_RE.search(value):
            raise FabricError(f"{field_name} contains disallowed control characters")
    elif has_control_chars(value):
        raise FabricError(f"{field_name} must not contain control characters")
    if len(value) > max_len:
        raise FabricError(f"{field_name} exceeds maximum length of {max_len} characters")
    return value


def _validate_safe_token(value: object, field_name: str, *, max_len: int = _MAX_TOKEN_LEN) -> str:
    text = _validate_str(value, field_name, allow_empty=False, max_len=max_len)
    if text != text.strip():
        raise FabricError(f"{field_name} must not have leading or trailing whitespace")
    if text.startswith("-"):
        raise FabricError(f"{field_name} must not start with '-'")
    if ".." in text or "/" in text or "\\" in text:
        raise FabricError(f"{field_name} must not contain path traversal or path separators")
    if any(ch in _SAFE_TOKEN_FORBIDDEN for ch in text):
        raise FabricError(f"{field_name} contains disallowed shell metacharacters")
    return text


def _validate_bundle_id(value: object, field_name: str) -> str:
    text = _validate_str(value, field_name, allow_empty=False, max_len=_MAX_BUNDLE_ID_LEN)
    if ".." in text or not _BUNDLE_ID_RE.match(text):
        raise FabricError(f"Invalid {field_name} {text!r}")
    return text


def _validate_sha256(value: object, field_name: str) -> str:
    if not isinstance(value, str):
        raise FabricError(
            f"{field_name} must be a 64-hex SHA-256 string, got {type(value).__name__}"
        )
    if not _SHA256_HEX_RE.match(value):
        raise FabricError(f"{field_name} must be a 64-character lowercase hex SHA-256 digest")
    return value


def _validate_iso_timestamp(value: object, field_name: str) -> str:
    text = _validate_str(value, field_name, allow_empty=False, max_len=64)
    try:
        datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise FabricError(f"{field_name} must be a valid ISO-8601 timestamp, got {text!r}") from exc
    return text


def _validate_bool(value: object, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise FabricError(f"{field_name} must be a bool, got {type(value).__name__}")
    return value


def _validate_target_scope(value: object, field_name: str) -> str:
    if not isinstance(value, str) or value not in _REPLAY_TARGET_SCOPES:
        allowed = ", ".join(sorted(_REPLAY_TARGET_SCOPES))
        raise FabricError(f"Invalid {field_name} {value!r}; expected one of: {allowed}")
    return value


def _validate_member_relpath(
    value: object,
    field_name: str,
    *,
    allow_trace_json: bool = False,
    require_png_suffix: bool = False,
) -> str:
    text = _validate_str(value, field_name, allow_empty=False, max_len=_MAX_PATH_LEN)
    if "\\" in text:
        raise FabricError(f"{field_name} must not contain backslashes: {text!r}")
    if text.startswith("/") or text.endswith("/"):
        raise FabricError(f"{field_name} must be a relative file path without leading/trailing '/'")
    parts = text.split("/")
    if any(part in ("", ".", "..") or len(part) > 255 for part in parts):
        raise FabricError(f"{field_name} contains invalid path segments: {text!r}")
    if not allow_trace_json and text == "trace.json":
        raise FabricError(f"{field_name} must not reference reserved 'trace.json'")
    if require_png_suffix and not text.lower().endswith(".png"):
        raise FabricError(f"{field_name} must end with '.png': {text!r}")
    return text


def _normalize_archive_member_name(name: str) -> str:
    """Validate and normalize a tar member path, rejecting traversal, absolutes, and backslashes."""
    if not isinstance(name, str) or not name:
        raise FabricError(f"Simtrace archive member path is empty: {name!r}")
    for bad, problem in (
        (has_control_chars(name) or has_surrogates(name), "contains control characters"),
        ("\\" in name, "contains disallowed backslash"),
        (name.startswith("/"), "must not be absolute"),
        (name.endswith("/"), "must not end with '/'"),
    ):
        if bad:
            raise FabricError(f"Simtrace archive member path {problem}: {name!r}")
    if len(name) > _MAX_PATH_LEN:
        raise FabricError(f"Simtrace archive member path exceeds {_MAX_PATH_LEN} characters")
    parts = name.split("/")
    for part in parts:
        if part == "":
            raise FabricError(f"Simtrace archive member path contains empty path segment: {name!r}")
        if part == "..":
            raise FabricError(f"Simtrace archive member path contains '..' traversal: {name!r}")
        if len(part) > 255:
            raise FabricError(f"Simtrace archive member component exceeds 255 bytes: {part!r}")
    normalized = "/".join(part for part in parts if part != ".")
    if not normalized:
        raise FabricError(f"Simtrace archive member path resolves to archive root: {name!r}")
    return normalized


def _clone_json_value(value: object, field_name: str, *, _depth: int = 0) -> Any:
    if _depth > _MAX_JSON_DEPTH:
        raise FabricError(f"{field_name} exceeds maximum nesting depth of {_MAX_JSON_DEPTH}")
    if value is None or isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise FabricError(f"{field_name} must not contain non-finite float {value!r}")
        return value
    if isinstance(value, str):
        if "\x00" in value or has_surrogates(value):
            raise FabricError(f"{field_name} must not contain NUL or surrogate characters")
        return value
    if isinstance(value, (list, tuple)):
        return [
            _clone_json_value(item, f"{field_name}[{idx}]", _depth=_depth + 1)
            for idx, item in enumerate(value)
        ]
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise FabricError(f"{field_name} keys must be strings, got {type(k).__name__}")
            if "\x00" in k or has_surrogates(k):
                raise FabricError(f"{field_name} key must not contain NUL or surrogate characters")
            out[k] = _clone_json_value(v, f"{field_name}.{k}", _depth=_depth + 1)
        return out
    raise FabricError(f"{field_name} contains unsupported JSON value type {type(value).__name__}")


def _require_mapping(data: object, label: str, *, noun: str = " data") -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        raise FabricError(f"{label}{noun} must be a mapping, got {type(data).__name__}")
    return data


def _require_type(value: object, expected: type, label: str) -> None:
    if not isinstance(value, expected):
        raise FabricError(f"{label} must be a {expected.__name__}, got {type(value).__name__}")


def _parse_enum[E: (BackendKind, HardwareProvenance, DivergenceKind)](
    enum_cls: type[E],
    value: object,
    field_name: str,
) -> E:
    if isinstance(value, enum_cls):
        return value
    if not isinstance(value, str):
        raise FabricError(
            f"{field_name} must be a {enum_cls.__name__} string, got {type(value).__name__}"
        )
    try:
        return enum_cls(value)
    except ValueError as exc:
        allowed = ", ".join(member.value for member in enum_cls)
        raise FabricError(f"Invalid {field_name} {value!r}; expected one of: {allowed}") from exc


def _require_sequence_items(value: object, field_name: str) -> tuple[Any, ...]:
    if isinstance(value, (list, tuple)):
        return tuple(value)
    raise FabricError(f"{field_name} must be a list or tuple, got {type(value).__name__}")


def _validate_local_path(path: Path | str, label: str) -> Path:
    if not isinstance(path, (Path, str)):
        raise FabricError(f"{label} must be a Path or str, got {type(path).__name__}")
    raw = str(path)
    if not raw or has_control_chars(raw) or has_surrogates(raw):
        raise FabricError(f"Invalid {label}: {raw!r}")
    try:
        return Path(raw).expanduser()
    except (RuntimeError, OSError) as exc:
        raise FabricError(f"Failed to expand {label} {raw!r}: {exc}") from exc


def _number(value: float, label: str, *, maximum: float | None = None) -> float:
    return validate_finite_float(
        value, label=label, minimum=0.0, maximum=maximum, error_cls=FabricError
    )


def _int(value: int, label: str, *, minimum: int = 0, maximum: int) -> int:
    return validate_int_range(
        value, label=label, minimum=minimum, maximum=maximum, error_cls=FabricError
    )


_byte_count = partial(_int, maximum=2**63 - 1)

type _FieldRule = Callable[[Any, str], Any]
type _Rule = _FieldRule | type[BackendKind | HardwareProvenance | DivergenceKind]


@dataclass(frozen=True)
class _Manifest:
    """JSON form of a manifest dataclass. ``_payload`` names fields stored outside trace.json."""

    _payload: ClassVar[frozenset[str]] = frozenset()

    def to_dict(self) -> dict[str, Any]:
        model = type(self).__name__
        return {
            key: _to_json(getattr(self, key), f"{model}.{key}") for key in self._manifest_keys()
        }

    @classmethod
    def _manifest_keys(cls) -> list[str]:
        return [f.name for f in fields(cls) if f.name not in cls._payload]

    @classmethod
    def _known_fields(cls, data: Mapping[str, Any]) -> Mapping[str, Any]:
        model = cls.__name__
        mapping = _require_mapping(data, model)
        known = cls._manifest_keys()
        unknown = sorted(str(k) for k in mapping if k not in known)
        if unknown:
            raise FabricError(f"{model} contains unknown/disallowed field(s): {', '.join(unknown)}")
        return mapping

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        raise NotImplementedError

    @classmethod
    def _coerce(cls, item: object, label: str) -> Self:
        return item if isinstance(item, cls) else cls.from_dict(_require_mapping(item, label))

    def _set(self, key: str, value: object) -> None:
        object.__setattr__(self, key, value)


def _to_json(value: Any, label: str) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, _Manifest):
        return value.to_dict()
    if isinstance(value, tuple):
        return [_to_json(item, label) for item in value]
    return _clone_json_value(value, label) if isinstance(value, dict) else value


def _required(data: Mapping[str, Any], model: str, key: str) -> Any:
    if key not in data:
        raise FabricError(f"Missing required field {key!r} in {model}")
    return data[key]


def _scalars(
    data: Mapping[str, Any], model: str, rules: Mapping[str, _Rule], *, from_json: bool
) -> dict[str, Any]:
    # Check presence and value together so a later missing key never hides an earlier error.
    result: dict[str, Any] = {}
    for key, rule in rules.items():
        value = _required(data, model, key)
        label = f"{model}.{key}"
        if isinstance(rule, type):
            if from_json:
                value = _parse_enum(rule, value, label)
            else:
                _require_type(value, rule, label)
            result[key] = value
        else:
            result[key] = rule(value, label)
    return result


_RUN_FIELDS: dict[str, _Rule] = {
    "run_id": validate_fabric_slug,
    "node_id": validate_fabric_slug,
    "backend": BackendKind,
    "provenance": HardwareProvenance,
    "ok": _validate_bool,
    "status": partial(_validate_str, max_len=_MAX_STATUS_LEN),
}
_DIFF_FIELDS: dict[str, _Rule] = {
    "pair_id": validate_fabric_slug,
    "baseline_run_id": validate_fabric_slug,
    "candidate_run_id": validate_fabric_slug,
    "comparable": _validate_bool,
    "diff_ratio": partial(_number, maximum=1.0),
    "max_channel_delta_8bit": partial(_number, maximum=255.0),
    "mean_abs_error_8bit": partial(_number, maximum=255.0),
    "passed": _validate_bool,
    "reason": _validate_str,
}
_BUNDLE_FIELDS: dict[str, _Rule] = {
    "schema_version": partial(
        _int, minimum=SIMTRACE_SCHEMA_VERSION, maximum=SIMTRACE_SCHEMA_VERSION
    ),
    "trace_id": validate_fabric_slug,
    "created_at": _validate_iso_timestamp,
    "simbox_version": partial(_validate_str, max_len=64),
    "classification": DivergenceKind,
    "summary": partial(_validate_str, allow_newlines=True, max_len=_MAX_SUMMARY_LEN),
    "redacted": _validate_bool,
}
_SPEC_FIELDS: dict[str, _FieldRule] = {
    "spec_sha256": _validate_sha256,
    "spec_member": _validate_member_relpath,
}
_DEVICE_FIELDS: dict[str, _FieldRule] = {
    "device_name": _validate_safe_token,
    "platform": validate_fabric_slug,
    "preset": _validate_safe_token,
    "runtime": _validate_safe_token,
}
_REPLAY_FIELDS: dict[str, _FieldRule] = {
    **_DEVICE_FIELDS,
    "bundle_id": _validate_bundle_id,
    "artifact_id": _validate_sha256,
}
_png_member = partial(_validate_member_relpath, require_png_suffix=True)


def _optional_fields(
    data: Mapping[str, Any], model: str, rules: Mapping[str, _FieldRule]
) -> dict[str, Any]:
    return {
        key: None if data.get(key) is None else rule(data.get(key), f"{model}.{key}")
        for key, rule in rules.items()
    }


def _unique[M](items: Iterable[Any], model: type[M], key: str, label: str) -> Iterator[M]:
    """Yield each item once its type and identity are checked."""
    seen: set[str] = set()
    for idx, item in enumerate(items):
        _require_type(item, model, f"{label}[{idx}]")
        ident = getattr(item, key)
        if ident in seen:
            raise FabricError(f"Duplicate {key} {ident!r} in {label}")
        seen.add(ident)
        yield item


@dataclass(frozen=True)
class SimtraceRun(_Manifest):
    """Recorded execution outcome for a single node/backend run inside a ``.simtrace``."""

    run_id: str
    node_id: str
    backend: BackendKind
    provenance: HardwareProvenance
    ok: bool
    status: str
    exit_code: int | None = None
    duration_ms: float = 0.0
    device_name: str | None = None
    platform: str | None = None
    preset: str | None = None
    runtime: str | None = None
    locale: str | None = None
    appearance: str | None = None
    warnings: tuple[str, ...] = ()
    data: dict[str, Any] = field(default_factory=dict)
    log_member: str | None = None
    screenshot_member: str | None = None
    screenshot_sha256: str | None = None

    def __post_init__(self) -> None:
        model, values = "SimtraceRun", vars(self)
        _scalars(values, model, _RUN_FIELDS, from_json=False)
        exit_code = partial(_int, minimum=-(1 << 31), maximum=(1 << 31) - 1)
        _optional_fields(values, model, {"exit_code": exit_code})
        self._set("duration_ms", _number(self.duration_ms, "SimtraceRun.duration_ms"))
        slugs: dict[str, _FieldRule] = dict.fromkeys(("locale", "appearance"), validate_fabric_slug)
        _optional_fields(values, model, {**_DEVICE_FIELDS, **slugs})
        _require_type(self.warnings, tuple, "SimtraceRun.warnings")
        for idx, warning in enumerate(self.warnings):
            _validate_str(
                warning,
                f"SimtraceRun.warnings[{idx}]",
                allow_newlines=True,
                max_len=_MAX_SUMMARY_LEN,
            )
        _require_type(self.data, dict, "SimtraceRun.data")
        self._set("data", _clone_json_value(self.data, "SimtraceRun.data"))
        members: dict[str, _FieldRule] = {
            "log_member": _validate_member_relpath,
            "screenshot_member": _png_member,
            "screenshot_sha256": _validate_sha256,
        }
        _optional_fields(values, model, members)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        mapping = cls._known_fields(data)
        rest = {key: value for key, value in mapping.items() if key not in _RUN_FIELDS}
        if "warnings" in rest:
            rest["warnings"] = _require_sequence_items(rest["warnings"], "SimtraceRun.warnings")
        if "data" in rest:
            rest["data"] = _clone_json_value(
                _require_mapping(rest["data"], "SimtraceRun.data", noun=""), "SimtraceRun.data"
            )
        return cls(**_scalars(mapping, "SimtraceRun", _RUN_FIELDS, from_json=True), **rest)


@dataclass(frozen=True)
class SimtraceDiff(_Manifest):
    """Pairwise visual comparison summary between two recorded runs in a ``.simtrace``."""

    pair_id: str
    baseline_run_id: str
    candidate_run_id: str
    comparable: bool
    diff_ratio: float
    max_channel_delta_8bit: float
    mean_abs_error_8bit: float
    passed: bool
    reason: str
    diff_png_member: str | None = None

    def __post_init__(self) -> None:
        values = _scalars(vars(self), "SimtraceDiff", _DIFF_FIELDS, from_json=False)
        for key in ("diff_ratio", "max_channel_delta_8bit", "mean_abs_error_8bit"):
            self._set(key, values[key])
        _optional_fields(vars(self), "SimtraceDiff", {"diff_png_member": _png_member})

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        mapping = cls._known_fields(data)
        return cls(
            **_scalars(mapping, "SimtraceDiff", _DIFF_FIELDS, from_json=True),
            diff_png_member=mapping.get("diff_png_member"),
        )


@dataclass(frozen=True)
class SimtraceReplayMetadata(_Manifest):
    """Safe declarative replay descriptor (never stores shell commands, env, or raw paths)."""

    device_name: str | None = None
    platform: str | None = None
    preset: str | None = None
    runtime: str | None = None
    bundle_id: str | None = None
    artifact_id: str | None = None
    max_diff_ratio: float = DEFAULT_MAX_DIFF_RATIO
    target_backends: tuple[BackendKind, ...] = ()
    target_nodes: tuple[str, ...] = ()
    baseline_node_id: str | None = None
    channel_tolerance: int | None = None
    settle_seconds: float | None = None
    launch_args_omitted: bool = False
    target_scope: str | None = None

    def __post_init__(self) -> None:
        model, values = "SimtraceReplayMetadata", vars(self)
        _optional_fields(values, model, _REPLAY_FIELDS)
        ratio = _number(self.max_diff_ratio, f"{model}.max_diff_ratio", maximum=1.0)
        self._set("max_diff_ratio", ratio)
        _require_type(self.target_backends, tuple, f"{model}.target_backends")
        for idx, backend in enumerate(self.target_backends):
            _require_type(backend, BackendKind, f"{model}.target_backends[{idx}]")
        _require_type(self.target_nodes, tuple, f"{model}.target_nodes")
        for idx, node in enumerate(self.target_nodes):
            validate_fabric_slug(node, f"{model}.target_nodes[{idx}]")
        limits: dict[str, _FieldRule] = {
            "baseline_node_id": validate_fabric_slug,
            "channel_tolerance": partial(_int, maximum=255),
            "settle_seconds": partial(_number, maximum=30.0),
        }
        self._set("settle_seconds", _optional_fields(values, model, limits)["settle_seconds"])
        _validate_bool(self.launch_args_omitted, f"{model}.launch_args_omitted")
        _optional_fields(values, model, {"target_scope": _validate_target_scope})

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        model = "SimtraceReplayMetadata"
        mapping = cls._known_fields(data)
        rest = {key: value for key, value in mapping.items() if key not in _REPLAY_FIELDS}
        for key in ("target_backends", "target_nodes"):
            rest[key] = _require_sequence_items(mapping.get(key, ()), f"{model}.{key}")
        checked = _optional_fields(mapping, model, _REPLAY_FIELDS)
        if "max_diff_ratio" in rest:
            _number(rest["max_diff_ratio"], f"{model}.max_diff_ratio", maximum=1.0)
        rest["target_backends"] = tuple(
            _parse_enum(BackendKind, item, f"{model}.target_backends[{idx}]")
            for idx, item in enumerate(rest["target_backends"])
        )
        return cls(**checked, **rest)


# Free-form diagnostics can embed whole headers, URLs or identifiers inside
# messages. Drop the entire affected line, including secondary cookie values.
_DIAGNOSTIC_SECRET = re.compile(
    r"authorization|cookie|bearer|token|secret|passw|api[ _-]?key|apple[ _-]?id|"
    r"private[ _-]?key|@|://|[?&][^\s=?&]+=|(?:request|response)[ _-]?body|"
    r"\b(?:sk-|ghp_|eyJ)[A-Za-z0-9_-]+",
    re.IGNORECASE,
)


# Network libraries sometimes put a response body directly in an exception
# message. Only retain known transport/status descriptions after redaction.
_NETWORK_ERROR = re.compile(
    r"timeout|(?:request |connection |read |connect )?timed out|"
    r"connection (?:reset(?: by peer)?|refused|closed|lost|failed)|"
    r"(?:dns|tls|ssl|certificate|network) (?:error|failure|failed)|"
    r"network unreachable|offline|cancell?ed|http [1-5][0-9]{2}|"
    r"ETIMEDOUT|ECONNRESET|ECONNREFUSED|ENOTFOUND",
    re.IGNORECASE | re.ASCII,
)


def _diagnostic_text(text: str) -> str:
    clean = redact_sensitive_text(text)
    return "".join(
        REDACTED_PLACEHOLDER + line[len(line.rstrip("\r\n")) :]
        if _DIAGNOSTIC_SECRET.search(line)
        else line
        for line in clean.splitlines(keepends=True)
    )


@dataclass(frozen=True)
class SimtraceCrashLog:
    """A redacted UTF-8 crash report. Byte counts refer to the original input."""

    run_id: str
    name: str
    content: str
    truncated: bool = False
    original_bytes: int | None = None

    def __post_init__(self) -> None:
        validate_fabric_slug(self.run_id, "SimtraceCrashLog.run_id")
        validate_fabric_slug(self.name, "SimtraceCrashLog.name")
        _validate_bool(self.truncated, "SimtraceCrashLog.truncated")
        if self.original_bytes is not None:
            _byte_count(self.original_bytes, "original_bytes")
        if not isinstance(self.content, str) or has_surrogates(self.content):
            raise FabricError("Crash content must be UTF-8 text")
        limit = MAX_SIMTRACE_CRASH_LOG_BYTES
        # Count without allocating a second copy of a potentially huge report.
        size = sum(
            len(self.content[i : i + limit].encode()) for i in range(0, len(self.content), limit)
        )
        prefix = self.content[:limit]
        _validate_str(prefix, "crash content", allow_empty=True, allow_newlines=True, max_len=limit)
        clean = _diagnostic_text(prefix).encode()
        if size > limit or len(clean) > limit:
            object.__setattr__(self, "truncated", True)
            if self.original_bytes is None:
                object.__setattr__(self, "original_bytes", size)
        object.__setattr__(self, "content", clean[:limit].decode("utf-8", errors="ignore"))

    @property
    def member(self) -> str:
        return f"crashes/{self.run_id}/{self.name}.log"


def _http_origin(url: str) -> str:
    """Discard the entire path because even an ordinary-looking segment can be a token."""
    _validate_str(url, "network URL", max_len=_MAX_SUMMARY_LEN)
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise FabricError("Invalid network URL") from None
    if parts.scheme not in ("http", "https") or not host or len(host) > 253:
        raise FabricError("Expected an HTTP(S) origin")
    if ":" in host:
        if "%" in host:
            raise FabricError("Scoped network addresses are not supported")
        host = f"[{host}]"
    elif not re.fullmatch(r"[a-z0-9.-]+", host):
        raise FabricError("Invalid network hostname")
    return f"{parts.scheme}://{host}" + (f":{port}" if port is not None else "")


@dataclass(frozen=True)
class SimtraceNetworkEntry:
    """Origin and transfer metrics only. Headers and payloads are never captured."""

    run_id: str
    method: str
    url: str
    status_code: int | None = None
    duration_ms: float = 0.0
    request_bytes: int = 0
    response_bytes: int = 0
    error: str | None = None

    def __post_init__(self) -> None:
        validate_fabric_slug(self.run_id, "SimtraceNetworkEntry.run_id")
        if not isinstance(self.method, str) or not re.fullmatch(
            r"[A-Z][A-Z0-9_-]{0,31}", self.method
        ):
            raise FabricError("Invalid uppercase HTTP method")
        object.__setattr__(self, "url", _http_origin(self.url))
        if self.status_code is not None:
            _int(self.status_code, "status_code", minimum=100, maximum=599)
        object.__setattr__(self, "duration_ms", _number(self.duration_ms, "duration_ms"))
        _byte_count(self.request_bytes, "request_bytes")
        _byte_count(self.response_bytes, "response_bytes")
        if self.error is not None:
            _validate_str(self.error, "network error", allow_newlines=True, max_len=2048)
            clean = redact_sensitive_text(self.error)
            if not _NETWORK_ERROR.fullmatch(clean):
                clean = REDACTED_PLACEHOLDER
            object.__setattr__(self, "error", clean)


def _diagnostic_json(data: object) -> bytes:
    payload = json.dumps(data, sort_keys=True, allow_nan=False, ensure_ascii=False).encode()
    if len(payload) > MAX_SIMTRACE_JSON_BYTES:
        raise FabricError("Diagnostic JSON exceeds MAX_SIMTRACE_JSON_BYTES")
    return payload


def _diagnostic_members(
    logs: Sequence[SimtraceCrashLog],
    entries: Sequence[SimtraceNetworkEntry],
    *,
    source_hashes: Mapping[str, str] | None = None,
) -> dict[str, bytes]:
    """Keep trace.json v1 unchanged. It hashes the diagnostic manifest and each payload."""

    def digest(path: str) -> str:
        if source_hashes is not None:
            return source_hashes[path]
        return hashlib.sha256(members[path]).hexdigest()

    members: dict[str, bytes] = {}
    manifest: dict[str, Any] = {}
    reports = []
    for log in logs:
        payload = log.content.encode()
        members[log.member] = payload
        reports.append(
            dict(
                run_id=log.run_id,
                name=log.name,
                truncated=log.truncated,
                original_bytes=log.original_bytes,
                sha256=digest(log.member),
            )
        )
    if reports:
        manifest["crash_logs"] = reports
    if entries:
        payload = _diagnostic_json([asdict(entry) for entry in entries])
        members[_NETWORK_MEMBER] = payload
        manifest["network"] = {"count": len(entries), "sha256": digest(_NETWORK_MEMBER)}
    if manifest:
        members[_DIAGNOSTIC_MANIFEST] = _diagnostic_json(manifest)
    return members


def _validate_diagnostics(
    logs: Sequence[SimtraceCrashLog], entries: Sequence[SimtraceNetworkEntry], run_ids: set[str]
) -> None:
    for items, limit, expected in (
        (logs, MAX_SIMTRACE_CRASH_LOGS, "MAX_SIMTRACE_CRASH_LOGS crash logs"),
        (entries, MAX_SIMTRACE_NETWORK_ENTRIES, "MAX_SIMTRACE_NETWORK_ENTRIES network entries"),
    ):
        if not isinstance(items, Sequence) or isinstance(items, (str, bytes)) or len(items) > limit:
            raise FabricError(f"Expected at most {expected}")
    seen = set()
    for log in logs:
        if type(log) is not SimtraceCrashLog or log.run_id not in run_ids:
            raise FabricError("Invalid crash log or unknown run_id")
        if log.member in seen:
            raise FabricError("Duplicate crash log member")
        seen.add(log.member)
    for entry in entries:
        if type(entry) is not SimtraceNetworkEntry or entry.run_id not in run_ids:
            raise FabricError("Invalid network entry or unknown run_id")


def _member_hashes(items: Iterable[tuple[str, str]]) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for key, digest in items:
        member = _validate_member_relpath(key, "SimtraceBundle.member_hashes key")
        hashes[member] = _validate_sha256(digest, f"SimtraceBundle.member_hashes[{member!r}]")
    return hashes


@dataclass(frozen=True)
class SimtraceBundle(_Manifest):
    """Top-level manifest stored as ``trace.json`` inside a tamper-evident ``.simtrace`` bundle."""

    schema_version: int
    trace_id: str
    created_at: str
    simbox_version: str
    classification: DivergenceKind
    summary: str
    redacted: bool
    spec_sha256: str | None
    spec_member: str | None
    replay: SimtraceReplayMetadata
    runs: tuple[SimtraceRun, ...]
    diffs: tuple[SimtraceDiff, ...]
    member_hashes: dict[str, str]
    crash_logs: tuple[SimtraceCrashLog, ...] = ()
    network_entries: tuple[SimtraceNetworkEntry, ...] = ()

    _payload = frozenset({"crash_logs", "network_entries"})

    def __post_init__(self) -> None:
        _scalars(vars(self), "SimtraceBundle", _BUNDLE_FIELDS, from_json=False)
        _optional_fields(vars(self), "SimtraceBundle", _SPEC_FIELDS)
        for key, kind in (
            ("replay", SimtraceReplayMetadata),
            ("runs", tuple),
            ("diffs", tuple),
            ("member_hashes", dict),
        ):
            _require_type(getattr(self, key), kind, f"SimtraceBundle.{key}")
        cloned_hashes = _member_hashes(sorted(self.member_hashes.items()))
        self._set("member_hashes", cloned_hashes)

        def require_member(owner: str, name: str, member: str | None) -> None:
            if member is not None and member not in cloned_hashes:
                raise FabricError(f"{owner}{name} {member!r} missing from member_hashes")

        require_member("SimtraceBundle.", "spec_member", self.spec_member)
        if self.spec_member is not None:
            if self.spec_sha256 is None:
                raise FabricError("SimtraceBundle.spec_sha256 is required when spec_member is set")
            if not hmac.compare_digest(cloned_hashes[self.spec_member], self.spec_sha256):
                raise FabricError(
                    "SimtraceBundle.spec_sha256 does not match member_hashes[spec_member]"
                )

        run_ids: set[str] = set()
        for run in _unique(self.runs, SimtraceRun, "run_id", "SimtraceBundle.runs"):
            run_ids.add(run.run_id)
            owner = f"Run {run.run_id!r} "
            require_member(owner, "log_member", run.log_member)
            require_member(owner, "screenshot_member", run.screenshot_member)
            if (
                run.screenshot_member is not None
                and run.screenshot_sha256 is not None
                and not hmac.compare_digest(
                    cloned_hashes[run.screenshot_member], run.screenshot_sha256
                )
            ):
                raise FabricError(
                    f"{owner}screenshot_sha256 does not match "
                    f"member_hashes[{run.screenshot_member!r}]"
                )

        if not isinstance(self.crash_logs, tuple) or not isinstance(self.network_entries, tuple):
            raise FabricError("Bundle diagnostics must be tuples")
        _validate_diagnostics(self.crash_logs, self.network_entries, run_ids)

        for diff in _unique(self.diffs, SimtraceDiff, "pair_id", "SimtraceBundle.diffs"):
            owner = f"Diff {diff.pair_id!r} "
            for key in ("baseline_run_id", "candidate_run_id"):
                if getattr(diff, key) not in run_ids:
                    raise FabricError(f"{owner}{key} {getattr(diff, key)!r} not found in runs")
            require_member(owner, "diff_png_member", diff.diff_png_member)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Self:
        model = "SimtraceBundle"
        mapping = cls._known_fields(data)
        raw_replay = _required(mapping, model, "replay")
        raw_runs = _require_sequence_items(_required(mapping, model, "runs"), f"{model}.runs")
        raw_diffs = _require_sequence_items(_required(mapping, model, "diffs"), f"{model}.diffs")
        raw_hashes = _require_mapping(
            _required(mapping, model, "member_hashes"), f"{model}.member_hashes"
        )
        member_hashes = _member_hashes(raw_hashes.items())
        return cls(
            **_scalars(mapping, model, _BUNDLE_FIELDS, from_json=True),
            **_optional_fields(mapping, model, _SPEC_FIELDS),
            replay=SimtraceReplayMetadata._coerce(raw_replay, f"{model}.replay"),
            runs=tuple(
                SimtraceRun._coerce(item, f"{model}.runs[{idx}]")
                for idx, item in enumerate(raw_runs)
            ),
            diffs=tuple(
                SimtraceDiff._coerce(item, f"{model}.diffs[{idx}]")
                for idx, item in enumerate(raw_diffs)
            ),
            member_hashes=member_hashes,
        )


def _validate_png_payload(payload: object, label: str) -> bytes:
    if not isinstance(payload, bytes):
        raise FabricError(f"{label} must be bytes, got {type(payload).__name__}")
    parsed, err = parse_and_validate_png_bytes(payload)
    if parsed is None:
        reason = err.get("reason", "invalid_png")
        raise FabricError(f"Invalid PNG payload for {label}: {reason}")
    return payload


def _claim_member(
    item: SimtraceRun | SimtraceDiff,
    field_name: str,
    expected: str,
    source: str,
    payloads: Mapping[str, object],
) -> str | None:
    """Return the archive path for a supplied payload; a declared path must agree with it."""
    ident = item.run_id if isinstance(item, SimtraceRun) else item.pair_id
    owner = f"{'Run' if isinstance(item, SimtraceRun) else 'Diff'} {ident!r}"
    declared = getattr(item, field_name)
    if ident not in payloads:
        if declared is not None:
            raise FabricError(
                f"{owner} declares {field_name} {declared!r} without corresponding {source} entry"
            )
        return None
    if declared is not None and declared != expected:
        raise FabricError(f"{owner} {field_name} {declared!r} must match {expected!r}")
    return expected


def create_simtrace(
    dest_path: Path | str,
    *,
    classification: DivergenceKind,
    summary: str,
    runs: Sequence[SimtraceRun],
    diffs: Sequence[SimtraceDiff] = (),
    replay: SimtraceReplayMetadata | None = None,
    spec_toml_text: str | None = None,
    run_logs: Mapping[str, str] | None = None,
    run_screenshots: Mapping[str, bytes] | None = None,
    diff_pngs: Mapping[str, bytes] | None = None,
    trace_id: str | None = None,
    created_at: str | None = None,
    crash_logs: Sequence[SimtraceCrashLog] = (),
    network_entries: Sequence[SimtraceNetworkEntry] = (),
) -> SimtraceBundle:
    """Redact, hash, and atomically write a deterministic tamper-evident ``.simtrace`` bundle."""
    dest = _validate_local_path(dest_path, "dest_path")
    BundleArchive.check_destination(dest)

    _require_type(classification, DivergenceKind, "classification")
    clean_summary = _redact_bounded_text(
        _validate_str(summary, "summary", allow_newlines=True, max_len=_MAX_SUMMARY_LEN),
        max_len=_MAX_SUMMARY_LEN,
    )

    for label, items, model in (("runs", runs, "SimtraceRun"), ("diffs", diffs, "SimtraceDiff")):
        if isinstance(items, (str, bytes)) or not isinstance(items, Sequence):
            raise FabricError(f"{label} must be a sequence of {model}, got {type(items).__name__}")

    logs_map: Mapping[str, str] = {} if run_logs is None else run_logs
    shots_map: Mapping[str, bytes] = {} if run_screenshots is None else run_screenshots
    diff_png_map: Mapping[str, bytes] = {} if diff_pngs is None else diff_pngs
    _require_mapping(logs_map, "run_logs", noun="")
    _require_mapping(shots_map, "run_screenshots", noun="")
    _require_mapping(diff_png_map, "diff_pngs", noun="")

    effective_trace_id = (
        f"trace-{secrets.token_hex(12)}"
        if trace_id is None
        else validate_fabric_slug(trace_id, "trace_id")
    )
    effective_created_at = (
        _utc_now_iso() if created_at is None else _validate_iso_timestamp(created_at, "created_at")
    )
    effective_replay = SimtraceReplayMetadata() if replay is None else replay
    _require_type(effective_replay, SimtraceReplayMetadata, "replay")

    run_id_set = {run.run_id for run in _unique(runs, SimtraceRun, "run_id", "runs")}
    pair_id_set = {diff.pair_id for diff in _unique(diffs, SimtraceDiff, "pair_id", "diffs")}
    for source, payloads, known, id_name in (
        ("run_logs", logs_map, run_id_set, "run_id"),
        ("run_screenshots", shots_map, run_id_set, "run_id"),
        ("diff_pngs", diff_png_map, pair_id_set, "pair_id"),
    ):
        for key in payloads:
            if key not in known:
                raise FabricError(f"{source} contains unknown {id_name} {key!r}")

    _validate_diagnostics(crash_logs, network_entries, run_id_set)
    embedded = _diagnostic_members(crash_logs, network_entries)
    spec_member: str | None = None
    spec_sha256: str | None = None
    if spec_toml_text is not None:
        if not isinstance(spec_toml_text, str):
            raise FabricError(
                f"spec_toml_text must be a string, got {type(spec_toml_text).__name__}"
            )
        if "\x00" in spec_toml_text or has_surrogates(spec_toml_text):
            raise FabricError("spec_toml_text must not contain NUL or surrogate characters")
        spec_bytes = _redact_spec_toml_text(spec_toml_text).encode("utf-8")
        spec_member = "spec/simbox.toml"
        spec_sha256 = hashlib.sha256(spec_bytes).hexdigest()
        embedded[spec_member] = spec_bytes

    final_runs: list[SimtraceRun] = []
    for run in runs:
        redacted_data = redact_sensitive_data(run.data)
        if run.run_id in logs_map:
            raw_log = logs_map[run.run_id]
            if not isinstance(raw_log, str):
                raise FabricError(
                    f"run_logs[{run.run_id!r}] must be a string, got {type(raw_log).__name__}"
                )
            if "\x00" in raw_log or has_surrogates(raw_log):
                raise FabricError(
                    f"run_logs[{run.run_id!r}] must not contain NUL or surrogate characters"
                )
        folder = f"runs/{run.run_id}"
        log_member = _claim_member(run, "log_member", f"{folder}/logs.txt", "run_logs", logs_map)
        if log_member is not None:
            embedded[log_member] = redact_sensitive_text(logs_map[run.run_id]).encode("utf-8")

        screenshot_sha256 = run.screenshot_sha256
        screenshot_member = _claim_member(
            run, "screenshot_member", f"{folder}/screenshot.png", "run_screenshots", shots_map
        )
        if screenshot_member is not None:
            png_bytes = _validate_png_payload(
                shots_map[run.run_id], f"run_screenshots[{run.run_id!r}]"
            )
            computed_sha = hashlib.sha256(png_bytes).hexdigest()
            if screenshot_sha256 is not None and not hmac.compare_digest(
                screenshot_sha256, computed_sha
            ):
                raise FabricError(
                    f"Run {run.run_id!r} screenshot_sha256 does not match provided screenshot bytes"
                )
            screenshot_sha256 = computed_sha
            embedded[screenshot_member] = png_bytes

        final_runs.append(
            replace(
                run,
                status=_redact_bounded_text(run.status, max_len=_MAX_STATUS_LEN),
                warnings=tuple(
                    _redact_bounded_text(w, max_len=_MAX_SUMMARY_LEN) for w in run.warnings
                ),
                data=redacted_data,
                log_member=log_member,
                screenshot_member=screenshot_member,
                screenshot_sha256=screenshot_sha256,
            )
        )

    final_diffs: list[SimtraceDiff] = []
    for diff in diffs:
        diff_png_member = _claim_member(
            diff, "diff_png_member", f"diffs/{diff.pair_id}-diff.png", "diff_pngs", diff_png_map
        )
        if diff_png_member is not None:
            embedded[diff_png_member] = _validate_png_payload(
                diff_png_map[diff.pair_id], f"diff_pngs[{diff.pair_id!r}]"
            )
        reason = _redact_bounded_text(diff.reason, max_len=_MAX_TOKEN_LEN)
        final_diffs.append(replace(diff, reason=reason, diff_png_member=diff_png_member))

    member_hashes = {
        name: hashlib.sha256(payload).hexdigest() for name, payload in sorted(embedded.items())
    }
    bundle = SimtraceBundle(
        schema_version=SIMTRACE_SCHEMA_VERSION,
        trace_id=effective_trace_id,
        created_at=effective_created_at,
        simbox_version=get_version(),
        classification=classification,
        summary=clean_summary,
        redacted=True,
        spec_sha256=spec_sha256,
        spec_member=spec_member,
        replay=effective_replay,
        runs=tuple(final_runs),
        diffs=tuple(final_diffs),
        member_hashes=member_hashes,
        crash_logs=tuple(crash_logs),
        network_entries=tuple(network_entries),
    )

    trace_json_bytes = (
        json.dumps(bundle.to_dict(), indent=2, sort_keys=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    if len(trace_json_bytes) > MAX_SIMTRACE_JSON_BYTES:
        raise FabricError(
            f"Serialized trace.json ({len(trace_json_bytes)} bytes) exceeds "
            f"MAX_SIMTRACE_JSON_BYTES ({MAX_SIMTRACE_JSON_BYTES})"
        )

    archive_entries = {**embedded, "trace.json": trace_json_bytes}
    if len(archive_entries) > MAX_SIMTRACE_MEMBERS:
        raise FabricError(
            f"Simtrace archive has {len(archive_entries)} members, exceeding "
            f"MAX_SIMTRACE_MEMBERS ({MAX_SIMTRACE_MEMBERS})"
        )
    total_uncompressed = sum(len(payload) for payload in archive_entries.values())
    if total_uncompressed > MAX_SIMTRACE_UNCOMPRESSED_BYTES:
        raise FabricError(
            f"Simtrace uncompressed payload ({total_uncompressed} bytes) exceeds "
            f"MAX_SIMTRACE_UNCOMPRESSED_BYTES ({MAX_SIMTRACE_UNCOMPRESSED_BYTES})"
        )

    _archive().write(dest, archive_entries)
    return bundle


class _BoundedStream(io.BufferedIOBase):
    """Read-only stream wrapper enforcing an upper bound on bytes read."""

    def __init__(self, wrapped: Any, max_bytes: int, label: str, error: type[FabricError]) -> None:
        self._wrapped = wrapped
        self._max_bytes = max_bytes
        self._label = label
        self._error = error
        self._total_read = 0

    def readable(self) -> bool:
        return True

    def read(self, size: int | None = -1) -> bytes:
        req = -1 if size is None else size
        remaining = self._max_bytes - self._total_read
        to_read = remaining + 1 if req < 0 or req > remaining + 1 else req
        chunk = self._wrapped.read(to_read)
        if not isinstance(chunk, bytes):
            chunk = bytes(chunk)
        self._total_read += len(chunk)
        if self._total_read > self._max_bytes:
            raise self._error(f"{self._label} exceeds maximum limit of {self._max_bytes} bytes")
        return chunk

    def read1(self, size: int = -1) -> bytes:
        return self.read(size)

    def flush(self) -> None:
        return None

    def close(self) -> None:
        if not self.closed:
            super().close()


@dataclass(frozen=True)
class BundleArchive:
    """Deterministic tar.gz I/O shared by trace and app-state bundles."""

    kind: Literal["simtrace", "simstate"]
    wire_limit: int
    uncompressed_limit: int
    member_limit: int
    limit_error: type[FabricError]
    private_members: frozenset[str] = frozenset()

    def _mode(self, name: str) -> int:
        return 0o600 if name in self.private_members else 0o644

    @staticmethod
    def check_destination(dest: Path) -> None:
        if os.path.lexists(dest):
            if dest.is_symlink():
                raise FabricError(f"Refusing to overwrite symlink destination: {dest}")
            if dest.is_dir():
                raise FabricError(f"Destination path is a directory: {dest}")

    def write(self, dest: Path, archive_entries: Mapping[str, bytes]) -> None:
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise FabricError(f"Failed to create parent directory {dest.parent}: {exc}") from exc

        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=dest.parent,
                prefix=".simbox-" if self.kind == "simtrace" else ".simstate-",
                suffix=".tmp",
                delete=False,
            ) as raw_fh:
                tmp_path = Path(raw_fh.name)
                with (
                    gzip.GzipFile(
                        filename="",
                        mode="wb",
                        fileobj=raw_fh,
                        compresslevel=6,
                        mtime=0,
                    ) as gz_fh,
                    tarfile.open(fileobj=gz_fh, mode="w|", format=tarfile.PAX_FORMAT) as tf,
                ):
                    for member_name, payload in sorted(archive_entries.items()):
                        info = tarfile.TarInfo(name=member_name)
                        info.size = len(payload)
                        info.mode = self._mode(member_name)
                        tf.addfile(info, io.BytesIO(payload))
                raw_fh.flush()
                wire_size = raw_fh.tell()
                if wire_size > self.wire_limit:
                    raise FabricError(
                        f"Compressed {self.kind} archive ({wire_size} bytes) exceeds "
                        f"MAX_{self.kind.upper()}_WIRE_BYTES ({self.wire_limit})"
                    )
                os.fsync(raw_fh.fileno())
            os.chmod(tmp_path, 0o644 if self.kind == "simtrace" else 0o600)
            os.replace(tmp_path, dest)
            tmp_path = None
            fsync_dir(dest.parent)
        except FabricError:
            raise
        except (OSError, tarfile.TarError, zlib.error) as exc:
            raise FabricError(f"Failed to write {self.kind} archive {dest}: {exc}") from exc
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    def _open_staged_member_file(self, stage_dir: Path, rel_path: str) -> int:
        parts = rel_path.split("/")
        cur = stage_dir
        for dirname in parts[:-1]:
            cur = cur / dirname
            if os.path.lexists(cur):
                if cur.is_symlink() or not cur.is_dir():
                    raise FabricError(f"Unsafe staged parent path in {self.kind} extraction: {cur}")
            else:
                os.mkdir(cur, 0o755)
        target = cur / parts[-1]
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        return os.open(target, flags, self._mode(rel_path))

    def _close(self, fd: int) -> None:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                if self.kind == "simstate":
                    raise

    @contextlib.contextmanager
    def open(self, path: Path) -> Iterator[tarfile.TarFile]:
        name = self.kind.capitalize()
        stream_limit = (
            self.uncompressed_limit
            + self.member_limit * _TAR_HEADER_OVERHEAD_PER_MEMBER
            + _TAR_TRAILER_OVERHEAD
        )
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise FabricError(
                    f"Refusing to read {self.kind} through symlink: {path}",
                    hint=f"Pass the real path to a regular .{self.kind} file.",
                ) from exc
            raise FabricError(f"Failed to open {self.kind} archive {path}: {exc}") from exc

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise FabricError(f"{name} archive is not a regular file: {path}")
            if st.st_size > self.wire_limit:
                raise FabricError(
                    f"{name} archive wire size ({st.st_size} bytes) exceeds "
                    f"MAX_{self.kind.upper()}_WIRE_BYTES ({self.wire_limit})"
                )

            with os.fdopen(fd, "rb") as raw:
                fd = -1
                with (
                    _BoundedStream(
                        raw, self.wire_limit, f"{name} wire archive", self.limit_error
                    ) as wire,
                    gzip.GzipFile(fileobj=wire, mode="rb") as gz,
                    _BoundedStream(
                        gz, stream_limit, f"{name} decompressed stream", self.limit_error
                    ) as stream,
                ):
                    with tarfile.open(fileobj=stream, mode="r|") as tf:
                        yield tf
                    # Drain through the gzip trailer to check CRC, length and trailing data.
                    while stream.read(_STREAM_CHUNK_BYTES):
                        pass
        except (tarfile.TarError, zlib.error, EOFError, OSError) as exc:
            reason = "Failed to read" if self.kind == "simtrace" else "Corrupt or unreadable"
            raise FabricError(f"{reason} {self.kind} archive {path}: {exc}") from exc
        finally:
            self._close(fd)

    def members(self, tf: tarfile.TarFile) -> Iterator[tarfile.TarInfo]:
        label = f"{self.kind.capitalize()} archive"
        count = 0
        while (member := tf.next()) is not None:
            count += 1
            if count > self.member_limit:
                raise FabricError(
                    f"{label} exceeds MAX_{self.kind.upper()}_MEMBERS ({self.member_limit})"
                )
            for bad, kind in (
                (member.issym(), "symlink"),
                (member.islnk(), "hardlink"),
                (member.ischr() or member.isblk() or member.isfifo(), "special node"),
            ):
                if bad:
                    raise FabricError(f"{label} contains disallowed {kind}: {member.name!r}")
            if not member.isreg():
                raise FabricError(
                    f"{label} contains disallowed non-regular member "
                    f"{member.name!r} (type={member.type!r})"
                )
            if member.size < 0:
                raise FabricError(f"{label} member {member.name!r} has negative size")
            yield member

    def check_total(self, size: int) -> None:
        if size > self.uncompressed_limit:
            label = (
                "Simtrace archive uncompressed size"
                if self.kind == "simtrace"
                else "Simstate uncompressed payload"
            )
            raise FabricError(
                f"{label} exceeds MAX_{self.kind.upper()}_UNCOMPRESSED_BYTES "
                f"({self.uncompressed_limit})"
            )

    def read_member(
        self,
        tf: tarfile.TarFile,
        member: tarfile.TarInfo,
        path: str,
        stage_dir: Path | None,
        *,
        buffer: bool,
        previous: int,
    ) -> tuple[str, bytes | None]:
        extracted = tf.extractfile(member)
        if extracted is None:
            if self.kind == "simstate":
                raise FabricError(f"Failed to read member {path!r} from simstate")
            raise FabricError(f"Failed to stream member {path!r} from simtrace archive")

        hasher = hashlib.sha256()
        buf = bytearray() if buffer else None
        fd = -1
        size = 0
        try:
            if stage_dir is not None:
                fd = self._open_staged_member_file(stage_dir, path)
            with extracted:
                while chunk := extracted.read(_STREAM_CHUNK_BYTES):
                    size += len(chunk)
                    if size > member.size:
                        raise FabricError(
                            f"{self.kind.capitalize()} member {path!r} exceeded declared size"
                        )
                    self.check_total(previous + size)
                    hasher.update(chunk)
                    if buf is not None:
                        buf.extend(chunk)
                    if fd >= 0:
                        view = memoryview(chunk)
                        while view:
                            written = os.write(fd, view)
                            if written <= 0:
                                raise FabricError(
                                    f"Short write staging {self.kind} member {path!r}"
                                )
                            view = view[written:]
            if size != member.size:
                raise FabricError(
                    f"Truncated {self.kind} member {path!r}: "
                    f"expected {member.size} bytes, got {size}"
                )
            if fd >= 0:
                os.fsync(fd)
        finally:
            self._close(fd)
        return hasher.hexdigest(), bytes(buf) if buf is not None else None


def _archive() -> BundleArchive:
    return BundleArchive(
        "simtrace",
        MAX_SIMTRACE_WIRE_BYTES,
        MAX_SIMTRACE_UNCOMPRESSED_BYTES,
        MAX_SIMTRACE_MEMBERS,
        _ArchiveLimitError,
    )


def _read_diagnostics(
    bundle: SimtraceBundle, members: dict[str, bytes], *, extracting: bool
) -> SimtraceBundle:
    if not members:
        return bundle
    if _DIAGNOSTIC_MANIFEST not in members:
        raise FabricError("Missing diagnostic manifest")
    logs: list[SimtraceCrashLog] = []
    entries: list[SimtraceNetworkEntry] = []
    try:
        manifest = _require_mapping(
            strict_json_loads(members[_DIAGNOSTIC_MANIFEST].decode()), "diagnostic manifest"
        )
        reports = _require_sequence_items(manifest.get("crash_logs", ()), "crash_logs")
        if len(reports) > MAX_SIMTRACE_CRASH_LOGS:
            raise FabricError("Too many crash logs")
        for report in reports:
            item = _require_mapping(report, "crash log")
            run_id = validate_fabric_slug(item.get("run_id"), "crash run_id")
            name = validate_fabric_slug(item.get("name"), "crash name")
            path = f"crashes/{run_id}/{name}.log"
            if path not in members:
                raise FabricError("Missing crash log")
            logs.append(
                SimtraceCrashLog(
                    run_id,
                    name,
                    members[path].decode(),
                    item.get("truncated", False),
                    item.get("original_bytes"),
                )
            )
        if _NETWORK_MEMBER in members:
            rows = strict_json_loads(members[_NETWORK_MEMBER].decode())
            if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_SIMTRACE_NETWORK_ENTRIES:
                raise FabricError("Invalid network entry count")
            for row in rows:
                fields = _require_mapping(row, "network entry")
                entries.append(SimtraceNetworkEntry(**fields))
    except (ValueError, TypeError, RecursionError):
        raise FabricError("Invalid simtrace diagnostic payload") from None

    result = replace(bundle, crash_logs=tuple(logs), network_entries=tuple(entries))
    # Compare metadata against verified source bytes, even when the reader
    # had to scrub sensitive data left behind by a different producer.
    expected = _diagnostic_members(logs, entries, source_hashes=bundle.member_hashes)
    if members.keys() != expected.keys():
        raise FabricError("Unexpected diagnostic members")
    if members[_DIAGNOSTIC_MANIFEST] != expected[_DIAGNOSTIC_MANIFEST]:
        raise FabricError("Diagnostic manifest mismatch")
    if extracting and members != expected:
        raise FabricError("Refusing to extract noncanonical or unredacted diagnostics")
    return result


def _stream_verify_simtrace(
    bundle_path: Path,
    *,
    stage_dir: Path | None = None,
) -> SimtraceBundle:
    """Stream-verify a ``.simtrace`` tar.gz bundle without ever calling ``tar.getmembers()``."""
    archive = _archive()
    json_limit = MAX_SIMTRACE_JSON_BYTES
    trace_json_bytes: bytes | None = None
    diagnostics: dict[str, bytes] = {}
    crash_count = 0
    actual_hashes: dict[str, str] = {}
    seen_paths: set[str] = set()
    total_uncompressed = 0
    with archive.open(bundle_path) as tf:
        for member in archive.members(tf):
            norm_path = _normalize_archive_member_name(member.name)
            if norm_path in seen_paths:
                raise FabricError(
                    f"Simtrace archive contains duplicate normalized path: {norm_path!r}"
                )
            seen_paths.add(norm_path)

            is_trace_json = norm_path == "trace.json"
            is_crash = norm_path.startswith("crashes/")
            is_diagnostic_json = norm_path in (_DIAGNOSTIC_MANIFEST, _NETWORK_MEMBER)
            if is_crash:
                crash_count += 1
                if (
                    crash_count > MAX_SIMTRACE_CRASH_LOGS
                    or member.size > MAX_SIMTRACE_CRASH_LOG_BYTES
                ):
                    raise FabricError("Crash logs exceed count or byte limit")
            if is_diagnostic_json and member.size > json_limit:
                raise FabricError("Diagnostic JSON exceeds MAX_SIMTRACE_JSON_BYTES")
            is_png = norm_path.lower().endswith(".png")
            if is_trace_json and member.size > json_limit:
                raise FabricError(
                    f"Simtrace trace.json ({member.size} bytes) exceeds "
                    f"MAX_SIMTRACE_JSON_BYTES ({json_limit})"
                )
            if is_png and member.size > MAX_PNG_FILE_BYTES:
                raise FabricError(
                    f"Simtrace PNG member {norm_path!r} ({member.size} bytes) "
                    f"exceeds maximum PNG size ({MAX_PNG_FILE_BYTES})"
                )
            archive.check_total(total_uncompressed + member.size)
            digest, data = archive.read_member(
                tf,
                member,
                norm_path,
                stage_dir,
                buffer=is_trace_json or is_png or is_crash or is_diagnostic_json,
                previous=total_uncompressed,
            )
            total_uncompressed += member.size
            if is_trace_json:
                trace_json_bytes = data
            else:
                actual_hashes[norm_path] = digest
                if (is_crash or is_diagnostic_json) and data is not None:
                    diagnostics[norm_path] = data
                if is_png:
                    _validate_png_payload(data, f"simtrace member {norm_path!r}")

    if trace_json_bytes is None:
        raise FabricError("Simtrace archive is missing required 'trace.json'")

    try:
        decoded_json = trace_json_bytes.decode("utf-8")
        parsed_obj = strict_json_loads(decoded_json)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise FabricError(f"Invalid trace.json in simtrace archive: {exc}") from exc

    bundle = SimtraceBundle.from_dict(_require_mapping(parsed_obj, "trace.json"))

    for problem, names in (
        ("contains unhashed extra", actual_hashes.keys() - bundle.member_hashes.keys()),
        ("is missing listed", bundle.member_hashes.keys() - actual_hashes.keys()),
    ):
        if names:
            raise FabricError(f"Simtrace archive {problem} member(s): {', '.join(sorted(names))}")

    for member_name, expected_hex in sorted(bundle.member_hashes.items()):
        actual_hex = actual_hashes[member_name]
        if not hmac.compare_digest(actual_hex, expected_hex):
            raise FabricError(
                f"SHA-256 mismatch for simtrace member {member_name!r}: "
                f"expected {expected_hex}, got {actual_hex}"
            )

    return _read_diagnostics(bundle, diagnostics, extracting=stage_dir is not None)


def load_simtrace(bundle_path: Path | str) -> SimtraceBundle:
    """Stream-validate a ``.simtrace`` bundle (hashes + PNGs) and return its manifest."""
    return _stream_verify_simtrace(_validate_local_path(bundle_path, "bundle_path"))


write_simtrace = create_simtrace
read_simtrace = verify_simtrace = load_simtrace


def inspect_simtrace(bundle_path: Path | str) -> dict[str, int]:
    """Count verified diagnostics. HTTP errors and transport errors count once each."""
    bundle = load_simtrace(bundle_path)
    return {
        "crash_log_count": len(bundle.crash_logs),
        "network_entry_count": len(bundle.network_entries),
        "failed_network_count": sum(
            entry.error is not None or (entry.status_code or 0) >= 400
            for entry in bundle.network_entries
        ),
    }


def _reject_symlinks_along_path(abs_path: Path) -> None:
    cur = Path(abs_path.anchor)
    for part in abs_path.parts[1:]:
        cur = cur / part
        if os.path.lexists(cur) and cur.is_symlink():
            raise FabricError(
                f"Refusing to extract simtrace through symlink path: {cur}",
                hint="Choose a real directory path with no symlink components.",
            )


def extract_simtrace(
    bundle_path: Path | str,
    dest_dir: Path | str,
    *,
    force: bool = False,
) -> tuple[SimtraceBundle, Path]:
    """Verify and atomically extract a ``.simtrace`` bundle into ``dest_dir``."""
    _validate_bool(force, "force")
    clean_bundle = _validate_local_path(bundle_path, "bundle_path")
    clean_dest = _validate_local_path(dest_dir, "dest_dir")

    abs_dest = Path(os.path.abspath(clean_dest))
    if abs_dest == Path(abs_dest.anchor):
        raise FabricError(f"Refusing to extract simtrace into root directory: {abs_dest}")

    _reject_symlinks_along_path(abs_dest)

    dest_existed = os.path.lexists(abs_dest)
    if dest_existed:
        if abs_dest.is_symlink():
            raise FabricError(
                f"Refusing to extract simtrace into symlink: {abs_dest}",
                hint="Choose a real directory path without symlinks.",
            )
        if not abs_dest.is_dir():
            raise FabricError(f"Extraction destination exists and is not a directory: {abs_dest}")
        try:
            non_empty = any(abs_dest.iterdir())
        except OSError as exc:
            raise FabricError(f"Failed to inspect extraction directory {abs_dest}: {exc}") from exc
        if non_empty and not force:
            raise FabricError(
                f"Extraction destination directory is not empty: {abs_dest}",
                hint="Choose an empty/new directory or pass force=True to replace it.",
            )

    try:
        if path_contains_source(abs_dest, clean_bundle):
            raise FabricError(
                f"Refusing to extract simtrace into directory containing source bundle: {abs_dest}",
                hint="Choose a destination directory outside the source .simtrace file.",
            )
    except (OSError, RuntimeError):
        pass

    # Record missing ancestor directories so we can clean them up on verification failure.
    created_parents: list[Path] = []
    missing_ancestors: list[Path] = []
    probe = abs_dest.parent
    while not os.path.lexists(probe) and probe != probe.parent:
        missing_ancestors.append(probe)
        probe = probe.parent
    stage_dir: Path | None = None
    try:
        try:
            for ancestor in reversed(missing_ancestors):
                os.mkdir(ancestor, 0o755)
                created_parents.append(ancestor)
        except OSError as exc:
            raise FabricError(
                f"Failed to create parent directory {abs_dest.parent}: {exc}"
            ) from exc
        stage_dir = Path(tempfile.mkdtemp(prefix=".simbox-trace-stage-", dir=abs_dest.parent))
        bundle = _stream_verify_simtrace(clean_bundle, stage_dir=stage_dir)
        fsync_dir(stage_dir)

        # Re-verify no symlink was swapped onto dest_dir before publication.
        _reject_symlinks_along_path(abs_dest)

        if not dest_existed or not os.path.lexists(abs_dest):
            rename_exclusive(stage_dir, abs_dest)
        elif not abs_dest.is_dir():
            raise FabricError(f"Extraction destination is no longer a directory: {abs_dest}")
        elif not force:
            # POSIX replace succeeds only if the pre-existing directory is still empty.
            try:
                os.replace(stage_dir, abs_dest)
            except OSError as exc:
                if exc.errno in (errno.ENOTEMPTY, errno.EEXIST):
                    raise FabricError(
                        f"Extraction destination directory became non-empty: {abs_dest}",
                        hint="Choose an empty/new directory or pass force=True to replace it.",
                    ) from exc
                raise
        elif not try_atomic_dir_exchange(stage_dir, abs_dest):
            publish_with_backup(stage_dir, abs_dest, kind="simtrace", prefix=".simbox-trace-bak-")
        fsync_dir(abs_dest.parent)
        created_parents.clear()
        return bundle, abs_dest
    except FabricError:
        raise
    except OSError as exc:
        raise FabricError(f"Failed to extract simtrace into {abs_dest}: {exc}") from exc
    finally:
        if stage_dir is not None:
            remove_path_force(stage_dir)
        for ancestor in reversed(created_parents):
            with contextlib.suppress(OSError):
                os.rmdir(ancestor)


__all__ = [
    "MAX_SIMTRACE_CRASH_LOGS",
    "MAX_SIMTRACE_CRASH_LOG_BYTES",
    "MAX_SIMTRACE_JSON_BYTES",
    "MAX_SIMTRACE_MEMBERS",
    "MAX_SIMTRACE_NETWORK_ENTRIES",
    "MAX_SIMTRACE_UNCOMPRESSED_BYTES",
    "MAX_SIMTRACE_WIRE_BYTES",
    "REDACTED_PLACEHOLDER",
    "SIMTRACE_SCHEMA_VERSION",
    "SimtraceBundle",
    "SimtraceCrashLog",
    "SimtraceDiff",
    "SimtraceNetworkEntry",
    "SimtraceReplayMetadata",
    "SimtraceRun",
    "create_simtrace",
    "extract_simtrace",
    "inspect_simtrace",
    "load_simtrace",
    "read_simtrace",
    "redact_sensitive_data",
    "redact_sensitive_text",
    "verify_simtrace",
    "write_simtrace",
]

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
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, date, datetime, time
from pathlib import Path
from typing import Any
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
from simbox.fabric.models import (
    BackendKind,
    DivergenceKind,
    HardwareProvenance,
    validate_fabric_slug,
)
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

REDACTED_PLACEHOLDER = "[REDACTED]"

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

_SENSITIVE_WORD_PARTS: frozenset[str] = frozenset(
    {
        "token",
        "tokens",
        "secret",
        "secrets",
        "password",
        "passwords",
        "passwd",
        "apikey",
        "authorization",
        "cookie",
        "cookies",
    }
)
_SENSITIVE_COMPOUND_PARTS: tuple[str, ...] = (
    "api_key",
    "api_keys",
    "auth_token",
    "auth_tokens",
    "private_key",
    "private_keys",
)

_URL_USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{0,15}://)([^/\s@\"'<>]+)@")
_URL_QUERY_PARAM_RE = re.compile(r"([?&])([A-Za-z0-9_.-]{1,64})=([^&#\s\"'<>]*)")
_AUTH_SCHEME_RE = re.compile(
    r"\b(Bearer|Mesh|Worker|Basic)([ \t]+)(?:\[REDACTED\]|[^\s\"'`,;})\]]+)",
    re.IGNORECASE,
)
_QUOTED_HEADER_RE = re.compile(
    r'"(?P<dh>Authorization|Cookie|Set-Cookie)(?P<ds>[ \t]*:)(?P<dv>(?:\\.|[^"\\\r\n])+)"'
    r"|'(?P<sh>Authorization|Cookie|Set-Cookie)(?P<ss>[ \t]*:)(?P<sv>[^'\r\n]+)'",
    re.IGNORECASE,
)
_CLI_FLAG_ONLY_RE = re.compile(r"^--[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
_CLI_QUOTED_EQ_FLAG_RE = re.compile(
    r'"(?P<df>--[A-Za-z0-9][A-Za-z0-9_-]{0,63}=)(?P<dv>(?:\\.|[^"\\\r\n])*)"'
    r"|'(?P<sf>--[A-Za-z0-9][A-Za-z0-9_-]{0,63}=)(?P<sv>[^'\r\n]*)'"
)
_CLI_QUOTED_PAIR_RE = re.compile(
    r"""(?P<fq>["'])(?P<flag>--[A-Za-z0-9][A-Za-z0-9_-]{0,63})(?P=fq)"""
    r"""(?P<sep>(?:[ \t\r\n]|#[^\r\n]*)*,(?:[ \t\r\n]|#[^\r\n]*)*)"""
    r"""(?P<val>\"\"\"(?:[^\"]|\"(?!\"\"))*\"\"\"|'''(?:[^']|'(?!''))*'''|"""
    r"""\"(?:\\.|[^\"\\\r\n])*\"|'[^'\r\n]*')"""
)
_CLI_SPACE_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(--[A-Za-z0-9][A-Za-z0-9_-]{0,63})([ \t]+)"
    r"(?:\"((?:\\.|[^\"\\\r\n])*)\"|'([^'\r\n]*)'|(\[REDACTED\]|[^\s\"'`,;})\]]+))"
)
_TOML_WS = r"(?:[ \t\r\n]|#[^\r\n]*)*"
_TOML_STR_PAT = (
    r'(?:"""(?:\\.|[^"\\]|"(?!""))*"""|'
    r"'''(?:[^']|'(?!''))*'''|"
    r'"(?:\\.|[^"\\\r\n])*"|'
    r"'[^'\r\n]*')"
)
_STRING_ARRAY_VAL_PAT = (
    rf"\[{_TOML_WS}{_TOML_STR_PAT}"
    rf"(?:{_TOML_WS},{_TOML_WS}{_TOML_STR_PAT})*"
    rf"{_TOML_WS}(?:,{_TOML_WS})?\]"
)
_TOML_BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")
_ASSIGN_KV_RE = re.compile(
    r"(?P<prefix>(?<![A-Za-z0-9_.-])(?:--)?(?:\"|')?)"
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.-]{0,63})"
    r"(?P<kquote>\"|')?"
    r"(?P<sep>[ \t]*=[ \t]*)"
    rf"(?P<val>\[REDACTED\]|{_STRING_ARRAY_VAL_PAT}|"
    r"\"\"\"(?:[^\"]|\"(?!\"\"))*\"\"\"|'''(?:[^']|'(?!''))*'''|"
    r"\"(?:\\.|[^\"\\\r\n])*\"|'[^'\r\n]*'|[^\s\"'&#,;})\]]+)"
)
_HEADER_LINE_RE = re.compile(
    r"(?m)^([ \t]*)(Authorization|Cookie|Set-Cookie)([ \t]*:[ \t]*)([^\r\n]+)$",
    re.IGNORECASE,
)
_COLON_KV_RE = re.compile(
    r"(?P<prefix>(?<![A-Za-z0-9_.-])(?:\"|')?)"
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.-]{0,63})"
    r"(?P<kquote>\"|')?"
    r"(?P<sep>[ \t]*:[ \t]*)"
    rf"(?P<val>\[REDACTED\]|{_STRING_ARRAY_VAL_PAT}|"
    r"\"(?:\\.|[^\"\\\r\n])*\"|'[^'\r\n]*'|[^\s\"'&#,;})\]]+)"
)
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")

_RUN_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "run_id",
        "node_id",
        "backend",
        "provenance",
        "ok",
        "status",
        "exit_code",
        "duration_ms",
        "device_name",
        "platform",
        "preset",
        "runtime",
        "locale",
        "appearance",
        "warnings",
        "data",
        "log_member",
        "screenshot_member",
        "screenshot_sha256",
    }
)
_DIFF_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "pair_id",
        "baseline_run_id",
        "candidate_run_id",
        "comparable",
        "diff_ratio",
        "max_channel_delta_8bit",
        "mean_abs_error_8bit",
        "passed",
        "reason",
        "diff_png_member",
    }
)
_REPLAY_TARGET_SCOPES: frozenset[str] = frozenset({"auto", "explicit"})
_REPLAY_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "device_name",
        "platform",
        "preset",
        "runtime",
        "bundle_id",
        "artifact_id",
        "max_diff_ratio",
        "target_backends",
        "target_nodes",
        "baseline_node_id",
        "channel_tolerance",
        "settle_seconds",
        "launch_args_omitted",
        "target_scope",
    }
)
_BUNDLE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "trace_id",
        "created_at",
        "simbox_version",
        "classification",
        "summary",
        "redacted",
        "spec_sha256",
        "spec_member",
        "replay",
        "runs",
        "diffs",
        "member_hashes",
    }
)


class _ArchiveLimitError(FabricError):
    """Internal exception raised when a bounded archive stream exceeds its byte cap."""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _is_sensitive_key(key: str) -> bool:
    normalized = _NON_ALNUM_RE.sub("_", key.strip().lower()).strip("_")
    if not normalized:
        return False
    parts = normalized.split("_")
    if any(part in _SENSITIVE_WORD_PARTS for part in parts):
        return True
    wrapped = f"_{normalized}_"
    return any(f"_{compound}_" in wrapped for compound in _SENSITIVE_COMPOUND_PARTS)


def _redact_pem_blocks(text: str) -> str:
    if "PRIVATE KEY-----" not in text:
        return text
    out: list[str] = []
    pos = 0
    marker_begin = "-----BEGIN "
    marker_priv = "PRIVATE KEY-----"
    marker_end_prefix = "-----END "
    while True:
        start = text.find(marker_begin, pos)
        if start < 0:
            out.append(text[pos:])
            break
        priv_idx = text.find(marker_priv, start + len(marker_begin), start + 80)
        if priv_idx < 0:
            out.append(text[pos : start + len(marker_begin)])
            pos = start + len(marker_begin)
            continue
        out.append(text[pos:start])
        out.append(REDACTED_PLACEHOLDER)
        after_header = priv_idx + len(marker_priv)
        end_start = text.find(marker_end_prefix, after_header)
        if end_start < 0:
            # Unclosed private key block: redact through end of text to fail closed.
            pos = len(text)
            break
        end_priv = text.find(marker_priv, end_start + len(marker_end_prefix), end_start + 80)
        if end_priv < 0:
            pos = len(text)
            break
        pos = end_priv + len(marker_priv)
    return "".join(out)


def _redact_quoted_value(val: str) -> str:
    if val == REDACTED_PLACEHOLDER:
        return REDACTED_PLACEHOLDER
    if val.startswith("[") and val.endswith("]"):
        return f'["{REDACTED_PLACEHOLDER}"]'
    if val.startswith('"""') and val.endswith('"""') and len(val) >= 6:
        return f'"""{REDACTED_PLACEHOLDER}"""'
    if val.startswith("'''") and val.endswith("'''") and len(val) >= 6:
        return f"'''{REDACTED_PLACEHOLDER}'''"
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        return f'"{REDACTED_PLACEHOLDER}"'
    if val.startswith("'") and val.endswith("'") and len(val) >= 2:
        return f"'{REDACTED_PLACEHOLDER}'"
    return REDACTED_PLACEHOLDER


def _redact_quoted_headers(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        if match.group("dh") is not None:
            quote = '"'
            header = match.group("dh")
            sep = match.group("ds")
            val = match.group("dv")
        else:
            quote = "'"
            header = match.group("sh")
            sep = match.group("ss")
            val = match.group("sv")
        stripped = val.lstrip(" \t")
        leading_ws = val[: len(val) - len(stripped)]
        scheme_match = _AUTH_SCHEME_RE.match(stripped)
        if header.lower() == "authorization" and scheme_match is not None:
            return (
                f"{quote}{header}{sep}{leading_ws}"
                f"{scheme_match.group(1)} {REDACTED_PLACEHOLDER}{quote}"
            )
        return f"{quote}{header}{sep}{leading_ws}{REDACTED_PLACEHOLDER}{quote}"

    return _QUOTED_HEADER_RE.sub(_replace, text)


def _redact_cli_quoted_eq_flags(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        if match.group("df") is not None:
            quote, flag_eq = '"', match.group("df")
        else:
            quote, flag_eq = "'", match.group("sf")
        if not _is_sensitive_key(flag_eq[:-1]):
            return match.group(0)
        return f"{quote}{flag_eq}{REDACTED_PLACEHOLDER}{quote}"

    return _CLI_QUOTED_EQ_FLAG_RE.sub(_replace, text)


def _redact_cli_quoted_pairs(text: str) -> str:
    out: list[str] = []
    pos = 0
    while True:
        match = _CLI_QUOTED_PAIR_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        flag = match.group("flag")
        if not _is_sensitive_key(flag):
            next_pos = match.end("flag") + 1
            out.append(text[pos:next_pos])
            pos = next_pos
            continue
        out.append(text[pos : match.start("val")])
        out.append(_redact_quoted_value(match.group("val")))
        pos = match.end()
    return "".join(out)


def _redact_cli_space_flags(text: str) -> str:
    out: list[str] = []
    pos = 0
    while True:
        match = _CLI_SPACE_FLAG_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        flag, ws = match.group(1), match.group(2)
        if not _is_sensitive_key(flag):
            next_pos = match.end(1)
            out.append(text[pos:next_pos])
            pos = next_pos
            continue
        out.append(text[pos : match.start()])
        if match.group(3) is not None:
            out.append(f'{flag}{ws}"{REDACTED_PLACEHOLDER}"')
        elif match.group(4) is not None:
            out.append(f"{flag}{ws}'{REDACTED_PLACEHOLDER}'")
        else:
            out.append(f"{flag}{ws}{REDACTED_PLACEHOLDER}")
        pos = match.end()
    return "".join(out)


def _redact_bounded_text(text: str, *, max_len: int) -> str:
    redacted = redact_sensitive_text(text)
    if len(redacted) > max_len:
        return redacted[:max_len]
    return redacted


def redact_sensitive_text(text: str) -> str:
    """Redact credentials, tokens, URL userinfo, and private keys from free-form text."""
    if not isinstance(text, str):
        raise FabricError(f"Expected string for redaction, got {type(text).__name__}")
    if not text:
        return text

    result = _redact_pem_blocks(text)
    if "://" in result and "@" in result:
        result = _URL_USERINFO_RE.sub(rf"\1{REDACTED_PLACEHOLDER}@", result)

    if "=" in result and ("?" in result or "&" in result):

        def _replace_query(match: re.Match[str]) -> str:
            prefix, key = match.group(1), match.group(2)
            if _is_sensitive_key(key):
                return f"{prefix}{key}={REDACTED_PLACEHOLDER}"
            return match.group(0)

        result = _URL_QUERY_PARAM_RE.sub(_replace_query, result)

    lowered = result.lower()
    if "bearer" in lowered or "mesh" in lowered or "worker" in lowered or "basic" in lowered:
        result = _AUTH_SCHEME_RE.sub(rf"\1\2{REDACTED_PLACEHOLDER}", result)

    if ":" in result and ('"' in result or "'" in result):
        result = _redact_quoted_headers(result)

    if "--" in result:
        has_quote = '"' in result or "'" in result
        if has_quote and "=" in result:
            result = _redact_cli_quoted_eq_flags(result)
        if has_quote and "," in result:
            result = _redact_cli_quoted_pairs(result)
        result = _redact_cli_space_flags(result)

    if "=" in result:
        out_assign: list[str] = []
        pos_a = 0
        while True:
            match = _ASSIGN_KV_RE.search(result, pos_a)
            if match is None:
                out_assign.append(result[pos_a:])
                break
            key = match.group("key")
            if not _is_sensitive_key(key):
                # Advance only past the '=' separator so nested sensitive assignments like
                # 'detail=token=secret' are still discovered and redacted!
                next_pos = match.end("sep")
                out_assign.append(result[pos_a:next_pos])
                pos_a = next_pos
                continue
            prefix = match.group("prefix") or ""
            kquote = match.group("kquote") or ""
            sep = match.group("sep")
            val = match.group("val")
            out_assign.append(result[pos_a : match.start()])
            out_assign.append(f"{prefix}{key}{kquote}{sep}{_redact_quoted_value(val)}")
            pos_a = match.end()
        result = "".join(out_assign)

    if ":" in result:

        def _replace_header_line(match: re.Match[str]) -> str:
            indent, header, sep, val = (
                match.group(1),
                match.group(2),
                match.group(3),
                match.group(4),
            )
            scheme_match = _AUTH_SCHEME_RE.match(val)
            if header.lower() == "authorization" and scheme_match is not None:
                return f"{indent}{header}{sep}{scheme_match.group(1)} {REDACTED_PLACEHOLDER}"
            return f"{indent}{header}{sep}{REDACTED_PLACEHOLDER}"

        result = _HEADER_LINE_RE.sub(_replace_header_line, result)

        out_colon: list[str] = []
        pos_c = 0
        while True:
            match = _COLON_KV_RE.search(result, pos_c)
            if match is None:
                out_colon.append(result[pos_c:])
                break
            key = match.group("key")
            if not _is_sensitive_key(key):
                next_pos = match.end("sep")
                out_colon.append(result[pos_c:next_pos])
                pos_c = next_pos
                continue
            prefix = match.group("prefix") or ""
            kquote = match.group("kquote") or ""
            sep = match.group("sep")
            val = match.group("val")
            out_colon.append(result[pos_c : match.start()])
            if key.lower() == "authorization" and val.lower() in {
                "bearer",
                "mesh",
                "worker",
                "basic",
            }:
                out_colon.append(match.group(0))
            else:
                out_colon.append(f"{prefix}{key}{kquote}{sep}{_redact_quoted_value(val)}")
            pos_c = match.end()
        result = "".join(out_colon)

    return result


def redact_sensitive_data(value: Any, *, _depth: int = 0) -> Any:
    """Recursively redact sensitive keys and credential patterns in JSON-like structures."""
    if _depth > _MAX_REDACT_DEPTH:
        raise FabricError(f"Redaction input exceeds maximum nesting depth of {_MAX_REDACT_DEPTH}")
    if isinstance(value, Mapping):
        redacted_map: dict[Any, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and _is_sensitive_key(k):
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
                and _is_sensitive_key(item)
            ):
                redact_next_arg = True
        return redacted_items if isinstance(value, list) else tuple(redacted_items)
    if isinstance(value, str):
        return redact_sensitive_text(value)
    return value


def _format_toml_string(value: str) -> str:
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def _format_toml_key(key: str) -> str:
    if _TOML_BARE_KEY_RE.match(key):
        return key
    return _format_toml_string(key)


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
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, time):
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
        scalars: list[tuple[str, Any]] = []
        subtables: list[tuple[str, Mapping[str, Any]]] = []
        for k, v in entries:
            if isinstance(v, Mapping):
                subtables.append((k, v))
            else:
                scalars.append((k, v))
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


def _has_disallowed_multiline_control_chars(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code in (0x09, 0x0A, 0x0D):
            continue
        if code < 0x20 or code == 0x7F:
            return True
    return False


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
        if _has_disallowed_multiline_control_chars(value):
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
    if "\x00" in name or has_control_chars(name) or has_surrogates(name):
        raise FabricError(f"Simtrace archive member path contains control characters: {name!r}")
    if "\\" in name:
        raise FabricError(f"Simtrace archive member path contains disallowed backslash: {name!r}")
    if name.startswith("/"):
        raise FabricError(f"Simtrace archive member path must not be absolute: {name!r}")
    if name.endswith("/"):
        raise FabricError(f"Simtrace archive member path must not end with '/': {name!r}")
    if len(name) > _MAX_PATH_LEN:
        raise FabricError(f"Simtrace archive member path exceeds {_MAX_PATH_LEN} characters")

    raw_parts = name.split("/")
    norm_parts: list[str] = []
    for part in raw_parts:
        if part == "":
            raise FabricError(f"Simtrace archive member path contains empty path segment: {name!r}")
        if part == "..":
            raise FabricError(f"Simtrace archive member path contains '..' traversal: {name!r}")
        if part == ".":
            continue
        if len(part) > 255:
            raise FabricError(f"Simtrace archive member component exceeds 255 bytes: {part!r}")
        norm_parts.append(part)

    if not norm_parts:
        raise FabricError(f"Simtrace archive member path resolves to archive root: {name!r}")
    return "/".join(norm_parts)


def _clone_json_value(value: object, field_name: str, *, _depth: int = 0) -> Any:
    if _depth > _MAX_JSON_DEPTH:
        raise FabricError(f"{field_name} exceeds maximum nesting depth of {_MAX_JSON_DEPTH}")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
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


def _require_mapping(data: object, model_name: str) -> Mapping[str, Any]:
    if not isinstance(data, Mapping):
        raise FabricError(f"{model_name} data must be a mapping, got {type(data).__name__}")
    return data


def _reject_unknown_keys(
    mapping: Mapping[str, Any],
    allowed: frozenset[str],
    model_name: str,
) -> None:
    unknown = sorted(str(k) for k in mapping if k not in allowed)
    if unknown:
        raise FabricError(
            f"{model_name} contains unknown/disallowed field(s): {', '.join(unknown)}"
        )


def _require_field(mapping: Mapping[str, Any], key: str, model_name: str) -> Any:
    if key not in mapping:
        raise FabricError(f"Missing required field {key!r} in {model_name}")
    return mapping[key]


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
    if (
        not raw
        or "\x00" in raw
        or "\n" in raw
        or "\r" in raw
        or has_control_chars(raw)
        or has_surrogates(raw)
    ):
        raise FabricError(f"Invalid {label}: {raw!r}")
    try:
        return Path(raw).expanduser()
    except (RuntimeError, OSError) as exc:
        raise FabricError(f"Failed to expand {label} {raw!r}: {exc}") from exc


@dataclass(frozen=True)
class SimtraceRun:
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
        validate_fabric_slug(self.run_id, "SimtraceRun.run_id")
        validate_fabric_slug(self.node_id, "SimtraceRun.node_id")
        if not isinstance(self.backend, BackendKind):
            raise FabricError(
                f"SimtraceRun.backend must be a BackendKind, got {type(self.backend).__name__}"
            )
        if not isinstance(self.provenance, HardwareProvenance):
            raise FabricError(
                "SimtraceRun.provenance must be a HardwareProvenance, "
                f"got {type(self.provenance).__name__}"
            )
        _validate_bool(self.ok, "SimtraceRun.ok")
        _validate_str(self.status, "SimtraceRun.status", allow_empty=False, max_len=_MAX_STATUS_LEN)
        if self.exit_code is not None:
            validate_int_range(
                self.exit_code,
                label="SimtraceRun.exit_code",
                minimum=-(1 << 31),
                maximum=(1 << 31) - 1,
                error_cls=FabricError,
            )
        duration = validate_finite_float(
            self.duration_ms,
            label="SimtraceRun.duration_ms",
            minimum=0.0,
            error_cls=FabricError,
        )
        object.__setattr__(self, "duration_ms", duration)
        if self.device_name is not None:
            _validate_safe_token(self.device_name, "SimtraceRun.device_name")
        if self.platform is not None:
            validate_fabric_slug(self.platform, "SimtraceRun.platform")
        if self.preset is not None:
            _validate_safe_token(self.preset, "SimtraceRun.preset")
        if self.runtime is not None:
            _validate_safe_token(self.runtime, "SimtraceRun.runtime")
        if self.locale is not None:
            validate_fabric_slug(self.locale, "SimtraceRun.locale")
        if self.appearance is not None:
            validate_fabric_slug(self.appearance, "SimtraceRun.appearance")
        if not isinstance(self.warnings, tuple):
            raise FabricError(
                f"SimtraceRun.warnings must be a tuple, got {type(self.warnings).__name__}"
            )
        for idx, warning in enumerate(self.warnings):
            _validate_str(
                warning,
                f"SimtraceRun.warnings[{idx}]",
                allow_empty=False,
                allow_newlines=True,
                max_len=_MAX_SUMMARY_LEN,
            )
        if not isinstance(self.data, dict):
            raise FabricError(f"SimtraceRun.data must be a dict, got {type(self.data).__name__}")
        object.__setattr__(self, "data", _clone_json_value(self.data, "SimtraceRun.data"))
        if self.log_member is not None:
            _validate_member_relpath(self.log_member, "SimtraceRun.log_member")
        if self.screenshot_member is not None:
            _validate_member_relpath(
                self.screenshot_member,
                "SimtraceRun.screenshot_member",
                require_png_suffix=True,
            )
        if self.screenshot_sha256 is not None:
            _validate_sha256(self.screenshot_sha256, "SimtraceRun.screenshot_sha256")

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "node_id": self.node_id,
            "backend": self.backend.value,
            "provenance": self.provenance.value,
            "ok": self.ok,
            "status": self.status,
            "exit_code": self.exit_code,
            "duration_ms": float(self.duration_ms),
            "device_name": self.device_name,
            "platform": self.platform,
            "preset": self.preset,
            "runtime": self.runtime,
            "locale": self.locale,
            "appearance": self.appearance,
            "warnings": list(self.warnings),
            "data": _clone_json_value(self.data, "SimtraceRun.data"),
            "log_member": self.log_member,
            "screenshot_member": self.screenshot_member,
            "screenshot_sha256": self.screenshot_sha256,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SimtraceRun:
        mapping = _require_mapping(data, "SimtraceRun")
        _reject_unknown_keys(mapping, _RUN_ALLOWED_KEYS, "SimtraceRun")
        raw_warnings = _require_sequence_items(mapping.get("warnings", ()), "SimtraceRun.warnings")
        raw_data = mapping.get("data", {})
        if not isinstance(raw_data, Mapping):
            raise FabricError(f"SimtraceRun.data must be a mapping, got {type(raw_data).__name__}")
        cloned_data: dict[str, Any] = _clone_json_value(raw_data, "SimtraceRun.data")
        raw_exit_code = mapping.get("exit_code")
        return cls(
            run_id=validate_fabric_slug(
                _require_field(mapping, "run_id", "SimtraceRun"), "SimtraceRun.run_id"
            ),
            node_id=validate_fabric_slug(
                _require_field(mapping, "node_id", "SimtraceRun"), "SimtraceRun.node_id"
            ),
            backend=_parse_enum(
                BackendKind,
                _require_field(mapping, "backend", "SimtraceRun"),
                "SimtraceRun.backend",
            ),
            provenance=_parse_enum(
                HardwareProvenance,
                _require_field(mapping, "provenance", "SimtraceRun"),
                "SimtraceRun.provenance",
            ),
            ok=_validate_bool(_require_field(mapping, "ok", "SimtraceRun"), "SimtraceRun.ok"),
            status=_validate_str(
                _require_field(mapping, "status", "SimtraceRun"),
                "SimtraceRun.status",
                allow_empty=False,
                max_len=_MAX_STATUS_LEN,
            ),
            exit_code=(
                None
                if raw_exit_code is None
                else validate_int_range(
                    raw_exit_code,
                    label="SimtraceRun.exit_code",
                    minimum=-(1 << 31),
                    maximum=(1 << 31) - 1,
                    error_cls=FabricError,
                )
            ),
            duration_ms=validate_finite_float(
                mapping.get("duration_ms", 0.0),
                label="SimtraceRun.duration_ms",
                minimum=0.0,
                error_cls=FabricError,
            ),
            device_name=(
                None
                if mapping.get("device_name") is None
                else _validate_safe_token(mapping.get("device_name"), "SimtraceRun.device_name")
            ),
            platform=(
                None
                if mapping.get("platform") is None
                else validate_fabric_slug(mapping.get("platform"), "SimtraceRun.platform")
            ),
            preset=(
                None
                if mapping.get("preset") is None
                else _validate_safe_token(mapping.get("preset"), "SimtraceRun.preset")
            ),
            runtime=(
                None
                if mapping.get("runtime") is None
                else _validate_safe_token(mapping.get("runtime"), "SimtraceRun.runtime")
            ),
            locale=(
                None
                if mapping.get("locale") is None
                else validate_fabric_slug(mapping.get("locale"), "SimtraceRun.locale")
            ),
            appearance=(
                None
                if mapping.get("appearance") is None
                else validate_fabric_slug(mapping.get("appearance"), "SimtraceRun.appearance")
            ),
            warnings=tuple(
                _validate_str(
                    item,
                    f"SimtraceRun.warnings[{idx}]",
                    allow_empty=False,
                    allow_newlines=True,
                    max_len=_MAX_SUMMARY_LEN,
                )
                for idx, item in enumerate(raw_warnings)
            ),
            data=cloned_data,
            log_member=(
                None
                if mapping.get("log_member") is None
                else _validate_member_relpath(mapping.get("log_member"), "SimtraceRun.log_member")
            ),
            screenshot_member=(
                None
                if mapping.get("screenshot_member") is None
                else _validate_member_relpath(
                    mapping.get("screenshot_member"),
                    "SimtraceRun.screenshot_member",
                    require_png_suffix=True,
                )
            ),
            screenshot_sha256=(
                None
                if mapping.get("screenshot_sha256") is None
                else _validate_sha256(
                    mapping.get("screenshot_sha256"), "SimtraceRun.screenshot_sha256"
                )
            ),
        )


@dataclass(frozen=True)
class SimtraceDiff:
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
        validate_fabric_slug(self.pair_id, "SimtraceDiff.pair_id")
        validate_fabric_slug(self.baseline_run_id, "SimtraceDiff.baseline_run_id")
        validate_fabric_slug(self.candidate_run_id, "SimtraceDiff.candidate_run_id")
        _validate_bool(self.comparable, "SimtraceDiff.comparable")
        ratio = validate_finite_float(
            self.diff_ratio,
            label="SimtraceDiff.diff_ratio",
            minimum=0.0,
            maximum=1.0,
            error_cls=FabricError,
        )
        max_delta = validate_finite_float(
            self.max_channel_delta_8bit,
            label="SimtraceDiff.max_channel_delta_8bit",
            minimum=0.0,
            maximum=255.0,
            error_cls=FabricError,
        )
        mae = validate_finite_float(
            self.mean_abs_error_8bit,
            label="SimtraceDiff.mean_abs_error_8bit",
            minimum=0.0,
            maximum=255.0,
            error_cls=FabricError,
        )
        object.__setattr__(self, "diff_ratio", ratio)
        object.__setattr__(self, "max_channel_delta_8bit", max_delta)
        object.__setattr__(self, "mean_abs_error_8bit", mae)
        _validate_bool(self.passed, "SimtraceDiff.passed")
        _validate_str(self.reason, "SimtraceDiff.reason", allow_empty=False, max_len=_MAX_TOKEN_LEN)
        if self.diff_png_member is not None:
            _validate_member_relpath(
                self.diff_png_member,
                "SimtraceDiff.diff_png_member",
                require_png_suffix=True,
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "pair_id": self.pair_id,
            "baseline_run_id": self.baseline_run_id,
            "candidate_run_id": self.candidate_run_id,
            "comparable": self.comparable,
            "diff_ratio": float(self.diff_ratio),
            "max_channel_delta_8bit": float(self.max_channel_delta_8bit),
            "mean_abs_error_8bit": float(self.mean_abs_error_8bit),
            "passed": self.passed,
            "reason": self.reason,
            "diff_png_member": self.diff_png_member,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SimtraceDiff:
        mapping = _require_mapping(data, "SimtraceDiff")
        _reject_unknown_keys(mapping, _DIFF_ALLOWED_KEYS, "SimtraceDiff")
        return cls(
            pair_id=validate_fabric_slug(
                _require_field(mapping, "pair_id", "SimtraceDiff"), "SimtraceDiff.pair_id"
            ),
            baseline_run_id=validate_fabric_slug(
                _require_field(mapping, "baseline_run_id", "SimtraceDiff"),
                "SimtraceDiff.baseline_run_id",
            ),
            candidate_run_id=validate_fabric_slug(
                _require_field(mapping, "candidate_run_id", "SimtraceDiff"),
                "SimtraceDiff.candidate_run_id",
            ),
            comparable=_validate_bool(
                _require_field(mapping, "comparable", "SimtraceDiff"), "SimtraceDiff.comparable"
            ),
            diff_ratio=validate_finite_float(
                _require_field(mapping, "diff_ratio", "SimtraceDiff"),
                label="SimtraceDiff.diff_ratio",
                minimum=0.0,
                maximum=1.0,
                error_cls=FabricError,
            ),
            max_channel_delta_8bit=validate_finite_float(
                _require_field(mapping, "max_channel_delta_8bit", "SimtraceDiff"),
                label="SimtraceDiff.max_channel_delta_8bit",
                minimum=0.0,
                maximum=255.0,
                error_cls=FabricError,
            ),
            mean_abs_error_8bit=validate_finite_float(
                _require_field(mapping, "mean_abs_error_8bit", "SimtraceDiff"),
                label="SimtraceDiff.mean_abs_error_8bit",
                minimum=0.0,
                maximum=255.0,
                error_cls=FabricError,
            ),
            passed=_validate_bool(
                _require_field(mapping, "passed", "SimtraceDiff"), "SimtraceDiff.passed"
            ),
            reason=_validate_str(
                _require_field(mapping, "reason", "SimtraceDiff"),
                "SimtraceDiff.reason",
                allow_empty=False,
                max_len=_MAX_TOKEN_LEN,
            ),
            diff_png_member=(
                None
                if mapping.get("diff_png_member") is None
                else _validate_member_relpath(
                    mapping.get("diff_png_member"),
                    "SimtraceDiff.diff_png_member",
                    require_png_suffix=True,
                )
            ),
        )


@dataclass(frozen=True)
class SimtraceReplayMetadata:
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
        if self.device_name is not None:
            _validate_safe_token(self.device_name, "SimtraceReplayMetadata.device_name")
        if self.platform is not None:
            validate_fabric_slug(self.platform, "SimtraceReplayMetadata.platform")
        if self.preset is not None:
            _validate_safe_token(self.preset, "SimtraceReplayMetadata.preset")
        if self.runtime is not None:
            _validate_safe_token(self.runtime, "SimtraceReplayMetadata.runtime")
        if self.bundle_id is not None:
            _validate_bundle_id(self.bundle_id, "SimtraceReplayMetadata.bundle_id")
        if self.artifact_id is not None:
            _validate_sha256(self.artifact_id, "SimtraceReplayMetadata.artifact_id")
        ratio = validate_finite_float(
            self.max_diff_ratio,
            label="SimtraceReplayMetadata.max_diff_ratio",
            minimum=0.0,
            maximum=1.0,
            error_cls=FabricError,
        )
        object.__setattr__(self, "max_diff_ratio", ratio)
        if not isinstance(self.target_backends, tuple):
            raise FabricError(
                "SimtraceReplayMetadata.target_backends must be a tuple, "
                f"got {type(self.target_backends).__name__}"
            )
        for idx, backend in enumerate(self.target_backends):
            if not isinstance(backend, BackendKind):
                raise FabricError(
                    f"SimtraceReplayMetadata.target_backends[{idx}] must be a BackendKind, "
                    f"got {type(backend).__name__}"
                )
        if not isinstance(self.target_nodes, tuple):
            raise FabricError(
                "SimtraceReplayMetadata.target_nodes must be a tuple, "
                f"got {type(self.target_nodes).__name__}"
            )
        for idx, node in enumerate(self.target_nodes):
            validate_fabric_slug(node, f"SimtraceReplayMetadata.target_nodes[{idx}]")
        if self.baseline_node_id is not None:
            validate_fabric_slug(self.baseline_node_id, "SimtraceReplayMetadata.baseline_node_id")
        if self.channel_tolerance is not None:
            tol = validate_int_range(
                self.channel_tolerance,
                label="SimtraceReplayMetadata.channel_tolerance",
                minimum=0,
                maximum=255,
                error_cls=FabricError,
            )
            object.__setattr__(self, "channel_tolerance", tol)
        if self.settle_seconds is not None:
            settle = validate_finite_float(
                self.settle_seconds,
                label="SimtraceReplayMetadata.settle_seconds",
                minimum=0.0,
                maximum=30.0,
                error_cls=FabricError,
            )
            object.__setattr__(self, "settle_seconds", settle)
        _validate_bool(self.launch_args_omitted, "SimtraceReplayMetadata.launch_args_omitted")
        if self.target_scope is not None:
            _validate_target_scope(self.target_scope, "SimtraceReplayMetadata.target_scope")

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_name": self.device_name,
            "platform": self.platform,
            "preset": self.preset,
            "runtime": self.runtime,
            "bundle_id": self.bundle_id,
            "artifact_id": self.artifact_id,
            "max_diff_ratio": float(self.max_diff_ratio),
            "target_backends": [b.value for b in self.target_backends],
            "target_nodes": list(self.target_nodes),
            "baseline_node_id": self.baseline_node_id,
            "channel_tolerance": self.channel_tolerance,
            "settle_seconds": None if self.settle_seconds is None else float(self.settle_seconds),
            "launch_args_omitted": self.launch_args_omitted,
            "target_scope": self.target_scope,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SimtraceReplayMetadata:
        mapping = _require_mapping(data, "SimtraceReplayMetadata")
        _reject_unknown_keys(mapping, _REPLAY_ALLOWED_KEYS, "SimtraceReplayMetadata")
        raw_backends = _require_sequence_items(
            mapping.get("target_backends", ()), "SimtraceReplayMetadata.target_backends"
        )
        raw_nodes = _require_sequence_items(
            mapping.get("target_nodes", ()), "SimtraceReplayMetadata.target_nodes"
        )
        raw_channel_tolerance = mapping.get("channel_tolerance")
        raw_settle_seconds = mapping.get("settle_seconds")
        return cls(
            device_name=(
                None
                if mapping.get("device_name") is None
                else _validate_safe_token(
                    mapping.get("device_name"), "SimtraceReplayMetadata.device_name"
                )
            ),
            platform=(
                None
                if mapping.get("platform") is None
                else validate_fabric_slug(
                    mapping.get("platform"), "SimtraceReplayMetadata.platform"
                )
            ),
            preset=(
                None
                if mapping.get("preset") is None
                else _validate_safe_token(mapping.get("preset"), "SimtraceReplayMetadata.preset")
            ),
            runtime=(
                None
                if mapping.get("runtime") is None
                else _validate_safe_token(mapping.get("runtime"), "SimtraceReplayMetadata.runtime")
            ),
            bundle_id=(
                None
                if mapping.get("bundle_id") is None
                else _validate_bundle_id(
                    mapping.get("bundle_id"), "SimtraceReplayMetadata.bundle_id"
                )
            ),
            artifact_id=(
                None
                if mapping.get("artifact_id") is None
                else _validate_sha256(
                    mapping.get("artifact_id"), "SimtraceReplayMetadata.artifact_id"
                )
            ),
            max_diff_ratio=validate_finite_float(
                mapping.get("max_diff_ratio", DEFAULT_MAX_DIFF_RATIO),
                label="SimtraceReplayMetadata.max_diff_ratio",
                minimum=0.0,
                maximum=1.0,
                error_cls=FabricError,
            ),
            target_backends=tuple(
                _parse_enum(BackendKind, item, f"SimtraceReplayMetadata.target_backends[{idx}]")
                for idx, item in enumerate(raw_backends)
            ),
            target_nodes=tuple(
                validate_fabric_slug(item, f"SimtraceReplayMetadata.target_nodes[{idx}]")
                for idx, item in enumerate(raw_nodes)
            ),
            baseline_node_id=(
                None
                if mapping.get("baseline_node_id") is None
                else validate_fabric_slug(
                    mapping.get("baseline_node_id"), "SimtraceReplayMetadata.baseline_node_id"
                )
            ),
            channel_tolerance=(
                None
                if raw_channel_tolerance is None
                else validate_int_range(
                    raw_channel_tolerance,
                    label="SimtraceReplayMetadata.channel_tolerance",
                    minimum=0,
                    maximum=255,
                    error_cls=FabricError,
                )
            ),
            settle_seconds=(
                None
                if raw_settle_seconds is None
                else validate_finite_float(
                    raw_settle_seconds,
                    label="SimtraceReplayMetadata.settle_seconds",
                    minimum=0.0,
                    maximum=30.0,
                    error_cls=FabricError,
                )
            ),
            launch_args_omitted=_validate_bool(
                mapping.get("launch_args_omitted", False),
                "SimtraceReplayMetadata.launch_args_omitted",
            ),
            target_scope=(
                None
                if mapping.get("target_scope") is None
                else _validate_target_scope(
                    mapping.get("target_scope"), "SimtraceReplayMetadata.target_scope"
                )
            ),
        )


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
            _validate_byte_count(self.original_bytes, "original_bytes")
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


def _validate_byte_count(value: int, label: str) -> None:
    validate_int_range(value, label=label, minimum=0, maximum=2**63 - 1, error_cls=FabricError)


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
            validate_int_range(
                self.status_code,
                label="status_code",
                minimum=100,
                maximum=599,
                error_cls=FabricError,
            )
        duration = validate_finite_float(
            self.duration_ms, label="duration_ms", minimum=0, error_cls=FabricError
        )
        object.__setattr__(self, "duration_ms", duration)
        _validate_byte_count(self.request_bytes, "request_bytes")
        _validate_byte_count(self.response_bytes, "response_bytes")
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
    if (
        not isinstance(logs, Sequence)
        or isinstance(logs, (str, bytes))
        or len(logs) > MAX_SIMTRACE_CRASH_LOGS
    ):
        raise FabricError("Expected at most MAX_SIMTRACE_CRASH_LOGS crash logs")
    if (
        not isinstance(entries, Sequence)
        or isinstance(entries, (str, bytes))
        or len(entries) > MAX_SIMTRACE_NETWORK_ENTRIES
    ):
        raise FabricError("Expected at most MAX_SIMTRACE_NETWORK_ENTRIES network entries")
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


@dataclass(frozen=True)
class SimtraceBundle:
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

    def __post_init__(self) -> None:
        version = validate_int_range(
            self.schema_version,
            label="SimtraceBundle.schema_version",
            minimum=SIMTRACE_SCHEMA_VERSION,
            maximum=SIMTRACE_SCHEMA_VERSION,
            error_cls=FabricError,
        )
        if version != SIMTRACE_SCHEMA_VERSION:
            raise FabricError(
                f"Unsupported simtrace schema_version {version} "
                f"(expected {SIMTRACE_SCHEMA_VERSION})"
            )
        validate_fabric_slug(self.trace_id, "SimtraceBundle.trace_id")
        _validate_iso_timestamp(self.created_at, "SimtraceBundle.created_at")
        _validate_str(
            self.simbox_version, "SimtraceBundle.simbox_version", allow_empty=False, max_len=64
        )
        if not isinstance(self.classification, DivergenceKind):
            raise FabricError(
                "SimtraceBundle.classification must be a DivergenceKind, "
                f"got {type(self.classification).__name__}"
            )
        _validate_str(
            self.summary,
            "SimtraceBundle.summary",
            allow_empty=False,
            allow_newlines=True,
            max_len=_MAX_SUMMARY_LEN,
        )
        _validate_bool(self.redacted, "SimtraceBundle.redacted")
        if self.spec_sha256 is not None:
            _validate_sha256(self.spec_sha256, "SimtraceBundle.spec_sha256")
        if self.spec_member is not None:
            _validate_member_relpath(self.spec_member, "SimtraceBundle.spec_member")
        if not isinstance(self.replay, SimtraceReplayMetadata):
            raise FabricError(
                "SimtraceBundle.replay must be a SimtraceReplayMetadata, "
                f"got {type(self.replay).__name__}"
            )
        if not isinstance(self.runs, tuple):
            raise FabricError(
                f"SimtraceBundle.runs must be a tuple, got {type(self.runs).__name__}"
            )
        if not isinstance(self.diffs, tuple):
            raise FabricError(
                f"SimtraceBundle.diffs must be a tuple, got {type(self.diffs).__name__}"
            )
        if not isinstance(self.member_hashes, dict):
            raise FabricError(
                "SimtraceBundle.member_hashes must be a dict, "
                f"got {type(self.member_hashes).__name__}"
            )

        cloned_hashes: dict[str, str] = {}
        for raw_member, raw_digest in sorted(self.member_hashes.items()):
            member = _validate_member_relpath(
                raw_member, "SimtraceBundle.member_hashes key", allow_trace_json=False
            )
            digest = _validate_sha256(raw_digest, f"SimtraceBundle.member_hashes[{member!r}]")
            cloned_hashes[member] = digest
        object.__setattr__(self, "member_hashes", cloned_hashes)

        if self.spec_member is not None:
            if self.spec_member not in cloned_hashes:
                raise FabricError(
                    f"SimtraceBundle.spec_member {self.spec_member!r} missing from member_hashes"
                )
            if self.spec_sha256 is None:
                raise FabricError("SimtraceBundle.spec_sha256 is required when spec_member is set")
            if not hmac.compare_digest(cloned_hashes[self.spec_member], self.spec_sha256):
                raise FabricError(
                    "SimtraceBundle.spec_sha256 does not match member_hashes[spec_member]"
                )

        run_ids: set[str] = set()
        for idx, run in enumerate(self.runs):
            if not isinstance(run, SimtraceRun):
                raise FabricError(
                    f"SimtraceBundle.runs[{idx}] must be a SimtraceRun, got {type(run).__name__}"
                )
            if run.run_id in run_ids:
                raise FabricError(f"Duplicate run_id {run.run_id!r} in SimtraceBundle.runs")
            run_ids.add(run.run_id)
            if run.log_member is not None and run.log_member not in cloned_hashes:
                raise FabricError(
                    f"Run {run.run_id!r} log_member {run.log_member!r} missing from member_hashes"
                )
            if run.screenshot_member is not None:
                if run.screenshot_member not in cloned_hashes:
                    raise FabricError(
                        f"Run {run.run_id!r} screenshot_member {run.screenshot_member!r} "
                        "missing from member_hashes"
                    )
                if run.screenshot_sha256 is not None and not hmac.compare_digest(
                    cloned_hashes[run.screenshot_member], run.screenshot_sha256
                ):
                    raise FabricError(
                        f"Run {run.run_id!r} screenshot_sha256 does not match "
                        f"member_hashes[{run.screenshot_member!r}]"
                    )

        if not isinstance(self.crash_logs, tuple) or not isinstance(self.network_entries, tuple):
            raise FabricError("Bundle diagnostics must be tuples")
        _validate_diagnostics(self.crash_logs, self.network_entries, run_ids)

        pair_ids: set[str] = set()
        for idx, diff in enumerate(self.diffs):
            if not isinstance(diff, SimtraceDiff):
                raise FabricError(
                    f"SimtraceBundle.diffs[{idx}] must be a SimtraceDiff, got {type(diff).__name__}"
                )
            if diff.pair_id in pair_ids:
                raise FabricError(f"Duplicate pair_id {diff.pair_id!r} in SimtraceBundle.diffs")
            pair_ids.add(diff.pair_id)
            if diff.baseline_run_id not in run_ids:
                raise FabricError(
                    f"Diff {diff.pair_id!r} baseline_run_id {diff.baseline_run_id!r} "
                    "not found in runs"
                )
            if diff.candidate_run_id not in run_ids:
                raise FabricError(
                    f"Diff {diff.pair_id!r} candidate_run_id {diff.candidate_run_id!r} "
                    "not found in runs"
                )
            if diff.diff_png_member is not None and diff.diff_png_member not in cloned_hashes:
                raise FabricError(
                    f"Diff {diff.pair_id!r} diff_png_member {diff.diff_png_member!r} "
                    "missing from member_hashes"
                )

    def to_dict(self) -> dict[str, Any]:
        """Serialize trace.json only. Diagnostic payloads live in hashed archive members."""
        return {
            "schema_version": self.schema_version,
            "trace_id": self.trace_id,
            "created_at": self.created_at,
            "simbox_version": self.simbox_version,
            "classification": self.classification.value,
            "summary": self.summary,
            "redacted": self.redacted,
            "spec_sha256": self.spec_sha256,
            "spec_member": self.spec_member,
            "replay": self.replay.to_dict(),
            "runs": [run.to_dict() for run in self.runs],
            "diffs": [diff.to_dict() for diff in self.diffs],
            "member_hashes": dict(sorted(self.member_hashes.items())),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SimtraceBundle:
        mapping = _require_mapping(data, "SimtraceBundle")
        _reject_unknown_keys(mapping, _BUNDLE_ALLOWED_KEYS, "SimtraceBundle")
        raw_replay = _require_field(mapping, "replay", "SimtraceBundle")
        raw_runs = _require_sequence_items(
            _require_field(mapping, "runs", "SimtraceBundle"), "SimtraceBundle.runs"
        )
        raw_diffs = _require_sequence_items(
            _require_field(mapping, "diffs", "SimtraceBundle"), "SimtraceBundle.diffs"
        )
        raw_hashes = _require_mapping(
            _require_field(mapping, "member_hashes", "SimtraceBundle"),
            "SimtraceBundle.member_hashes",
        )
        member_hashes: dict[str, str] = {}
        for k, v in raw_hashes.items():
            member = _validate_member_relpath(
                k, "SimtraceBundle.member_hashes key", allow_trace_json=False
            )
            member_hashes[member] = _validate_sha256(v, f"SimtraceBundle.member_hashes[{member!r}]")
        return cls(
            schema_version=validate_int_range(
                _require_field(mapping, "schema_version", "SimtraceBundle"),
                label="SimtraceBundle.schema_version",
                minimum=SIMTRACE_SCHEMA_VERSION,
                maximum=SIMTRACE_SCHEMA_VERSION,
                error_cls=FabricError,
            ),
            trace_id=validate_fabric_slug(
                _require_field(mapping, "trace_id", "SimtraceBundle"), "SimtraceBundle.trace_id"
            ),
            created_at=_validate_iso_timestamp(
                _require_field(mapping, "created_at", "SimtraceBundle"),
                "SimtraceBundle.created_at",
            ),
            simbox_version=_validate_str(
                _require_field(mapping, "simbox_version", "SimtraceBundle"),
                "SimtraceBundle.simbox_version",
                allow_empty=False,
                max_len=64,
            ),
            classification=_parse_enum(
                DivergenceKind,
                _require_field(mapping, "classification", "SimtraceBundle"),
                "SimtraceBundle.classification",
            ),
            summary=_validate_str(
                _require_field(mapping, "summary", "SimtraceBundle"),
                "SimtraceBundle.summary",
                allow_empty=False,
                allow_newlines=True,
                max_len=_MAX_SUMMARY_LEN,
            ),
            redacted=_validate_bool(
                _require_field(mapping, "redacted", "SimtraceBundle"), "SimtraceBundle.redacted"
            ),
            spec_sha256=(
                None
                if mapping.get("spec_sha256") is None
                else _validate_sha256(mapping.get("spec_sha256"), "SimtraceBundle.spec_sha256")
            ),
            spec_member=(
                None
                if mapping.get("spec_member") is None
                else _validate_member_relpath(
                    mapping.get("spec_member"), "SimtraceBundle.spec_member"
                )
            ),
            replay=(
                raw_replay
                if isinstance(raw_replay, SimtraceReplayMetadata)
                else SimtraceReplayMetadata.from_dict(
                    _require_mapping(raw_replay, "SimtraceBundle.replay")
                )
            ),
            runs=tuple(
                item
                if isinstance(item, SimtraceRun)
                else SimtraceRun.from_dict(_require_mapping(item, f"SimtraceBundle.runs[{idx}]"))
                for idx, item in enumerate(raw_runs)
            ),
            diffs=tuple(
                item
                if isinstance(item, SimtraceDiff)
                else SimtraceDiff.from_dict(_require_mapping(item, f"SimtraceBundle.diffs[{idx}]"))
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
    if os.path.lexists(dest):
        if dest.is_symlink():
            raise FabricError(f"Refusing to overwrite symlink destination: {dest}")
        if dest.is_dir():
            raise FabricError(f"Destination path is a directory: {dest}")

    if not isinstance(classification, DivergenceKind):
        raise FabricError(
            f"classification must be a DivergenceKind, got {type(classification).__name__}"
        )
    clean_summary = _redact_bounded_text(
        _validate_str(
            summary,
            "summary",
            allow_empty=False,
            allow_newlines=True,
            max_len=_MAX_SUMMARY_LEN,
        ),
        max_len=_MAX_SUMMARY_LEN,
    )

    if isinstance(runs, (str, bytes)) or not isinstance(runs, Sequence):
        raise FabricError(f"runs must be a sequence of SimtraceRun, got {type(runs).__name__}")
    if isinstance(diffs, (str, bytes)) or not isinstance(diffs, Sequence):
        raise FabricError(f"diffs must be a sequence of SimtraceDiff, got {type(diffs).__name__}")

    logs_map: Mapping[str, str] = {} if run_logs is None else run_logs
    shots_map: Mapping[str, bytes] = {} if run_screenshots is None else run_screenshots
    diff_png_map: Mapping[str, bytes] = {} if diff_pngs is None else diff_pngs
    if not isinstance(logs_map, Mapping):
        raise FabricError(f"run_logs must be a mapping, got {type(logs_map).__name__}")
    if not isinstance(shots_map, Mapping):
        raise FabricError(f"run_screenshots must be a mapping, got {type(shots_map).__name__}")
    if not isinstance(diff_png_map, Mapping):
        raise FabricError(f"diff_pngs must be a mapping, got {type(diff_png_map).__name__}")

    effective_trace_id = (
        f"trace-{secrets.token_hex(12)}"
        if trace_id is None
        else validate_fabric_slug(trace_id, "trace_id")
    )
    effective_created_at = (
        _utc_now_iso() if created_at is None else _validate_iso_timestamp(created_at, "created_at")
    )
    effective_replay = SimtraceReplayMetadata() if replay is None else replay
    if not isinstance(effective_replay, SimtraceReplayMetadata):
        raise FabricError(
            f"replay must be a SimtraceReplayMetadata, got {type(effective_replay).__name__}"
        )

    run_id_set: set[str] = set()
    for idx, run in enumerate(runs):
        if not isinstance(run, SimtraceRun):
            raise FabricError(f"runs[{idx}] must be a SimtraceRun, got {type(run).__name__}")
        if run.run_id in run_id_set:
            raise FabricError(f"Duplicate run_id {run.run_id!r} in runs")
        run_id_set.add(run.run_id)

    pair_id_set: set[str] = set()
    for idx, diff in enumerate(diffs):
        if not isinstance(diff, SimtraceDiff):
            raise FabricError(f"diffs[{idx}] must be a SimtraceDiff, got {type(diff).__name__}")
        if diff.pair_id in pair_id_set:
            raise FabricError(f"Duplicate pair_id {diff.pair_id!r} in diffs")
        pair_id_set.add(diff.pair_id)

    for key in logs_map:
        if key not in run_id_set:
            raise FabricError(f"run_logs contains unknown run_id {key!r}")
    for key in shots_map:
        if key not in run_id_set:
            raise FabricError(f"run_screenshots contains unknown run_id {key!r}")
    for key in diff_png_map:
        if key not in pair_id_set:
            raise FabricError(f"diff_pngs contains unknown pair_id {key!r}")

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
        redacted_spec = _redact_spec_toml_text(spec_toml_text)
        spec_bytes = redacted_spec.encode("utf-8")
        spec_member = "spec/simbox.toml"
        spec_sha256 = hashlib.sha256(spec_bytes).hexdigest()
        embedded[spec_member] = spec_bytes

    final_runs: list[SimtraceRun] = []
    for run in runs:
        redacted_status = _redact_bounded_text(run.status, max_len=_MAX_STATUS_LEN)
        redacted_warnings = tuple(
            _redact_bounded_text(w, max_len=_MAX_SUMMARY_LEN) for w in run.warnings
        )
        redacted_data = redact_sensitive_data(run.data)

        expected_log_member = f"runs/{run.run_id}/logs.txt"
        log_member: str | None = None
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
            if run.log_member is not None and run.log_member != expected_log_member:
                raise FabricError(
                    f"Run {run.run_id!r} log_member {run.log_member!r} must match "
                    f"{expected_log_member!r}"
                )
            redacted_log = redact_sensitive_text(raw_log)
            log_bytes = redacted_log.encode("utf-8")
            log_member = expected_log_member
            embedded[log_member] = log_bytes
        elif run.log_member is not None:
            raise FabricError(
                f"Run {run.run_id!r} declares log_member {run.log_member!r} "
                "without corresponding run_logs entry"
            )

        expected_shot_member = f"runs/{run.run_id}/screenshot.png"
        screenshot_member: str | None = None
        screenshot_sha256: str | None = run.screenshot_sha256
        if run.run_id in shots_map:
            if run.screenshot_member is not None and run.screenshot_member != expected_shot_member:
                raise FabricError(
                    f"Run {run.run_id!r} screenshot_member {run.screenshot_member!r} must match "
                    f"{expected_shot_member!r}"
                )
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
            screenshot_member = expected_shot_member
            screenshot_sha256 = computed_sha
            embedded[screenshot_member] = png_bytes
        elif run.screenshot_member is not None:
            raise FabricError(
                f"Run {run.run_id!r} declares screenshot_member {run.screenshot_member!r} "
                "without corresponding run_screenshots entry"
            )

        final_runs.append(
            replace(
                run,
                status=redacted_status,
                warnings=redacted_warnings,
                data=redacted_data,
                log_member=log_member,
                screenshot_member=screenshot_member,
                screenshot_sha256=screenshot_sha256,
            )
        )

    final_diffs: list[SimtraceDiff] = []
    for diff in diffs:
        expected_diff_member = f"diffs/{diff.pair_id}-diff.png"
        diff_png_member: str | None = None
        if diff.pair_id in diff_png_map:
            if diff.diff_png_member is not None and diff.diff_png_member != expected_diff_member:
                raise FabricError(
                    f"Diff {diff.pair_id!r} diff_png_member {diff.diff_png_member!r} must match "
                    f"{expected_diff_member!r}"
                )
            png_bytes = _validate_png_payload(
                diff_png_map[diff.pair_id], f"diff_pngs[{diff.pair_id!r}]"
            )
            diff_png_member = expected_diff_member
            embedded[diff_png_member] = png_bytes
        elif diff.diff_png_member is not None:
            raise FabricError(
                f"Diff {diff.pair_id!r} declares diff_png_member {diff.diff_png_member!r} "
                "without corresponding diff_pngs entry"
            )
        redacted_reason = _redact_bounded_text(diff.reason, max_len=_MAX_TOKEN_LEN)
        final_diffs.append(replace(diff, reason=redacted_reason, diff_png_member=diff_png_member))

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

    archive_entries: dict[str, bytes] = dict(embedded)
    archive_entries["trace.json"] = trace_json_bytes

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

    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise FabricError(f"Failed to create parent directory {dest.parent}: {exc}") from exc

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=dest.parent,
            prefix=".simbox-",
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
                    info.mtime = 0
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mode = 0o644
                    info.type = tarfile.REGTYPE
                    info.pax_headers = {}
                    tf.addfile(info, io.BytesIO(payload))
            raw_fh.flush()
            wire_size = raw_fh.tell()
            if wire_size > MAX_SIMTRACE_WIRE_BYTES:
                raise FabricError(
                    f"Compressed simtrace archive ({wire_size} bytes) exceeds "
                    f"MAX_SIMTRACE_WIRE_BYTES ({MAX_SIMTRACE_WIRE_BYTES})"
                )
            os.fsync(raw_fh.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, dest)
        tmp_path = None
        fsync_dir(dest.parent)
    except FabricError:
        raise
    except (OSError, tarfile.TarError, zlib.error) as exc:
        raise FabricError(f"Failed to write simtrace archive {dest}: {exc}") from exc
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)

    return bundle


class _BoundedStream(io.BufferedIOBase):
    """Read-only stream wrapper enforcing an upper bound on bytes read."""

    def __init__(self, wrapped: Any, max_bytes: int, *, label: str) -> None:
        self._wrapped = wrapped
        self._max_bytes = max_bytes
        self._label = label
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
            raise _ArchiveLimitError(
                f"Simtrace {self._label} exceeds maximum limit of {self._max_bytes} bytes"
            )
        return chunk

    def read1(self, size: int = -1) -> bytes:
        return self.read(size)

    def flush(self) -> None:
        return None

    def close(self) -> None:
        if not self.closed:
            super().close()


def _open_staged_member_file(stage_dir: Path, rel_path: str) -> int:
    parts = rel_path.split("/")
    cur = stage_dir
    for dirname in parts[:-1]:
        cur = cur / dirname
        if os.path.lexists(cur):
            if cur.is_symlink() or not cur.is_dir():
                raise FabricError(f"Unsafe staged parent path in simtrace extraction: {cur}")
        else:
            os.mkdir(cur, 0o755)
    target = cur / parts[-1]
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    return os.open(target, flags, 0o644)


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
    wire_limit = MAX_SIMTRACE_WIRE_BYTES
    uncompressed_limit = MAX_SIMTRACE_UNCOMPRESSED_BYTES
    member_limit = MAX_SIMTRACE_MEMBERS
    json_limit = MAX_SIMTRACE_JSON_BYTES
    decompressed_stream_limit = (
        uncompressed_limit + member_limit * _TAR_HEADER_OVERHEAD_PER_MEMBER + _TAR_TRAILER_OVERHEAD
    )

    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(bundle_path, open_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FabricError(
                f"Refusing to read simtrace through symlink: {bundle_path}",
                hint="Pass the real path to a regular .simtrace file.",
            ) from exc
        raise FabricError(f"Failed to open simtrace archive {bundle_path}: {exc}") from exc

    trace_json_bytes: bytes | None = None
    diagnostics: dict[str, bytes] = {}
    crash_count = 0
    actual_hashes: dict[str, str] = {}
    validated_pngs: set[str] = set()
    seen_paths: set[str] = set()
    member_count = 0
    total_uncompressed = 0

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FabricError(f"Simtrace archive is not a regular file: {bundle_path}")
        if st.st_size > wire_limit:
            raise FabricError(
                f"Simtrace archive wire size ({st.st_size} bytes) exceeds "
                f"MAX_SIMTRACE_WIRE_BYTES ({wire_limit})"
            )

        with os.fdopen(fd, "rb") as raw_fh:
            fd = -1
            with (
                _BoundedStream(raw_fh, wire_limit, label="wire archive") as bounded_wire,
                gzip.GzipFile(fileobj=bounded_wire, mode="rb") as gz_fh,
                _BoundedStream(
                    gz_fh, decompressed_stream_limit, label="decompressed stream"
                ) as bounded_decomp,
            ):
                with tarfile.open(fileobj=bounded_decomp, mode="r|") as tf:
                    while True:
                        member = tf.next()
                        if member is None:
                            break
                        member_count += 1
                        if member_count > member_limit:
                            raise FabricError(
                                f"Simtrace archive exceeds MAX_SIMTRACE_MEMBERS ({member_limit})"
                            )
                        if member.issym():
                            raise FabricError(
                                f"Simtrace archive contains disallowed symlink: {member.name!r}"
                            )
                        if member.islnk():
                            raise FabricError(
                                f"Simtrace archive contains disallowed hardlink: {member.name!r}"
                            )
                        if member.ischr() or member.isblk() or member.isfifo():
                            raise FabricError(
                                "Simtrace archive contains disallowed special node: "
                                f"{member.name!r}"
                            )
                        if not member.isreg():
                            raise FabricError(
                                "Simtrace archive contains disallowed non-regular member "
                                f"{member.name!r} (type={member.type!r})"
                            )
                        if member.size < 0:
                            raise FabricError(
                                f"Simtrace archive member {member.name!r} has negative size"
                            )

                        norm_path = _normalize_archive_member_name(member.name)
                        if norm_path in seen_paths:
                            raise FabricError(
                                f"Simtrace archive contains duplicate normalized path: "
                                f"{norm_path!r}"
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
                        if total_uncompressed + member.size > uncompressed_limit:
                            raise FabricError(
                                "Simtrace archive uncompressed size exceeds "
                                f"MAX_SIMTRACE_UNCOMPRESSED_BYTES ({uncompressed_limit})"
                            )

                        extracted = tf.extractfile(member)
                        if extracted is None:
                            raise FabricError(
                                f"Failed to stream member {norm_path!r} from simtrace archive"
                            )

                        hasher = hashlib.sha256()
                        mem_buf: bytearray | None = (
                            bytearray()
                            if (is_trace_json or is_png or is_crash or is_diagnostic_json)
                            else None
                        )
                        out_fd = -1
                        member_read = 0
                        try:
                            if stage_dir is not None:
                                out_fd = _open_staged_member_file(stage_dir, norm_path)
                            with extracted:
                                while True:
                                    chunk = extracted.read(_STREAM_CHUNK_BYTES)
                                    if not chunk:
                                        break
                                    member_read += len(chunk)
                                    total_uncompressed += len(chunk)
                                    if member_read > member.size:
                                        raise FabricError(
                                            f"Simtrace member {norm_path!r} exceeded declared size"
                                        )
                                    if total_uncompressed > uncompressed_limit:
                                        raise FabricError(
                                            "Simtrace archive uncompressed size exceeds "
                                            "MAX_SIMTRACE_UNCOMPRESSED_BYTES "
                                            f"({uncompressed_limit})"
                                        )
                                    hasher.update(chunk)
                                    if mem_buf is not None:
                                        mem_buf.extend(chunk)
                                    if out_fd >= 0:
                                        view = memoryview(chunk)
                                        while view:
                                            written = os.write(out_fd, view)
                                            if written <= 0:
                                                raise FabricError(
                                                    f"Short write staging simtrace member "
                                                    f"{norm_path!r}"
                                                )
                                            view = view[written:]
                            if member_read != member.size:
                                raise FabricError(
                                    f"Truncated simtrace member {norm_path!r}: "
                                    f"expected {member.size} bytes, got {member_read}"
                                )
                            if out_fd >= 0:
                                os.fsync(out_fd)
                        finally:
                            if out_fd >= 0:
                                with contextlib.suppress(OSError):
                                    os.close(out_fd)

                        if is_trace_json:
                            trace_json_bytes = bytes(mem_buf) if mem_buf is not None else b""
                        else:
                            actual_hashes[norm_path] = hasher.hexdigest()
                            if (is_crash or is_diagnostic_json) and mem_buf is not None:
                                diagnostics[norm_path] = bytes(mem_buf)
                            if is_png:
                                png_data = bytes(mem_buf) if mem_buf is not None else b""
                                _validate_png_payload(png_data, f"simtrace member {norm_path!r}")
                                validated_pngs.add(norm_path)

                # Drain through gzip EOF trailer to detect truncated/corrupted streams & bombs.
                while bounded_decomp.read(_STREAM_CHUNK_BYTES):
                    pass
    except FabricError:
        raise
    except (tarfile.TarError, gzip.BadGzipFile, zlib.error, EOFError, OSError) as exc:
        raise FabricError(f"Failed to read simtrace archive {bundle_path}: {exc}") from exc
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)

    if trace_json_bytes is None:
        raise FabricError("Simtrace archive is missing required 'trace.json'")

    try:
        decoded_json = trace_json_bytes.decode("utf-8")
        parsed_obj = strict_json_loads(decoded_json)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise FabricError(f"Invalid trace.json in simtrace archive: {exc}") from exc

    bundle = SimtraceBundle.from_dict(_require_mapping(parsed_obj, "trace.json"))

    expected_members = set(bundle.member_hashes.keys())
    actual_members = set(actual_hashes.keys())
    extra_members = sorted(actual_members - expected_members)
    if extra_members:
        raise FabricError(
            "Simtrace archive contains unhashed extra member(s): " + ", ".join(extra_members)
        )
    missing_members = sorted(expected_members - actual_members)
    if missing_members:
        raise FabricError(
            "Simtrace archive is missing listed member(s): " + ", ".join(missing_members)
        )

    for member_name, expected_hex in sorted(bundle.member_hashes.items()):
        actual_hex = actual_hashes[member_name]
        if not hmac.compare_digest(actual_hex, expected_hex):
            raise FabricError(
                f"SHA-256 mismatch for simtrace member {member_name!r}: "
                f"expected {expected_hex}, got {actual_hex}"
            )

    for run in bundle.runs:
        if run.screenshot_member is not None and run.screenshot_member not in validated_pngs:
            raise FabricError(
                f"Run {run.run_id!r} screenshot_member {run.screenshot_member!r} "
                "was not a valid PNG"
            )
    for diff in bundle.diffs:
        if diff.diff_png_member is not None and diff.diff_png_member not in validated_pngs:
            raise FabricError(
                f"Diff {diff.pair_id!r} diff_png_member {diff.diff_png_member!r} "
                "was not a valid PNG"
            )

    return _read_diagnostics(bundle, diagnostics, extracting=stage_dir is not None)


def load_simtrace(bundle_path: Path | str) -> SimtraceBundle:
    """Stream-validate a ``.simtrace`` bundle (hashes + PNGs) and return its manifest."""
    clean_bundle = _validate_local_path(bundle_path, "bundle_path")
    return _stream_verify_simtrace(clean_bundle, stage_dir=None)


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
    dest_was_non_empty = False
    if dest_existed:
        if abs_dest.is_symlink():
            raise FabricError(
                f"Refusing to extract simtrace into symlink: {abs_dest}",
                hint="Choose a real directory path without symlinks.",
            )
        if not abs_dest.is_dir():
            raise FabricError(f"Extraction destination exists and is not a directory: {abs_dest}")
        try:
            dest_was_non_empty = any(abs_dest.iterdir())
        except OSError as exc:
            raise FabricError(f"Failed to inspect extraction directory {abs_dest}: {exc}") from exc
        if dest_was_non_empty and not force:
            raise FabricError(
                f"Extraction destination directory is not empty: {abs_dest}",
                hint="Choose an empty/new directory or pass force=True to replace it.",
            )

    try:
        resolved_bundle = clean_bundle.resolve(strict=False)
        if resolved_bundle.is_relative_to(abs_dest):
            raise FabricError(
                f"Refusing to extract simtrace into directory containing source bundle: {abs_dest}",
                hint="Choose a destination directory outside the source .simtrace file.",
            )
    except OSError:
        pass

    # Record missing ancestor directories so we can clean them up on verification failure.
    created_parents: list[Path] = []
    probe = abs_dest.parent
    missing_ancestors: list[Path] = []
    while not os.path.lexists(probe) and probe != probe.parent:
        missing_ancestors.append(probe)
        probe = probe.parent
    try:
        for ancestor in reversed(missing_ancestors):
            os.mkdir(ancestor, 0o755)
            created_parents.append(ancestor)
    except OSError as exc:
        for ancestor in reversed(created_parents):
            with contextlib.suppress(OSError):
                os.rmdir(ancestor)
        raise FabricError(f"Failed to create parent directory {abs_dest.parent}: {exc}") from exc

    stage_dir: Path | None = None
    backup_dir: Path | None = None
    preserve_backup = False
    try:
        stage_dir = Path(tempfile.mkdtemp(prefix=".simbox-trace-stage-", dir=abs_dest.parent))
        bundle = _stream_verify_simtrace(clean_bundle, stage_dir=stage_dir)
        fsync_dir(stage_dir)

        # Re-verify no symlink was swapped onto dest_dir before publication.
        _reject_symlinks_along_path(abs_dest)

        if not os.path.lexists(abs_dest):
            try:
                os.rename(stage_dir, abs_dest)
                stage_dir = None
            except OSError as exc:
                if not force and exc.errno in (errno.ENOTEMPTY, errno.EEXIST):
                    raise FabricError(
                        f"Extraction destination directory became non-empty: {abs_dest}",
                        hint="Choose an empty/new directory or pass force=True to replace it.",
                    ) from exc
                raise
            fsync_dir(abs_dest.parent)
        else:
            if not abs_dest.is_dir():
                raise FabricError(f"Extraction destination is no longer a directory: {abs_dest}")
            if not force:
                if any(abs_dest.iterdir()):
                    raise FabricError(
                        f"Extraction destination directory became non-empty: {abs_dest}",
                        hint="Choose an empty/new directory or pass force=True to replace it.",
                    )
                try:
                    os.replace(stage_dir, abs_dest)
                    stage_dir = None
                except OSError as exc:
                    if exc.errno in (errno.ENOTEMPTY, errno.EEXIST):
                        raise FabricError(
                            f"Extraction destination directory became non-empty: {abs_dest}",
                            hint="Choose an empty/new directory or pass force=True to replace it.",
                        ) from exc
                    raise
                fsync_dir(abs_dest.parent)
            else:
                if try_atomic_dir_exchange(stage_dir, abs_dest):
                    fsync_dir(abs_dest.parent)
                    remove_path_force(stage_dir)
                    stage_dir = None
                elif not any(abs_dest.iterdir()):
                    try:
                        os.replace(stage_dir, abs_dest)
                        stage_dir = None
                    except OSError as exc:
                        if exc.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                            raise
                    else:
                        fsync_dir(abs_dest.parent)
                if stage_dir is not None:
                    backup_dir = abs_dest.parent / f".simbox-trace-bak-{secrets.token_hex(6)}"
                    preserve_backup = True
                    try:
                        os.rename(abs_dest, backup_dir)
                        os.rename(stage_dir, abs_dest)
                        stage_dir = None
                    except BaseException as commit_exc:
                        if os.path.lexists(backup_dir):
                            try:
                                if os.path.lexists(abs_dest):
                                    with contextlib.suppress(OSError):
                                        remove_path_force(abs_dest)
                                os.rename(backup_dir, abs_dest)
                                backup_dir = None
                                preserve_backup = False
                            except OSError as restore_exc:
                                preserve_backup = True
                                if isinstance(commit_exc, OSError):
                                    raise FabricError(
                                        f"Failed to publish extracted simtrace into {abs_dest}: "
                                        f"{commit_exc}; rollback failed ({restore_exc}); "
                                        f"previous directory preserved at {backup_dir}"
                                    ) from commit_exc
                                raise commit_exc from restore_exc
                            except BaseException:
                                preserve_backup = True
                                raise
                        if isinstance(commit_exc, OSError):
                            raise FabricError(
                                f"Failed to publish extracted simtrace into {abs_dest}: "
                                f"{commit_exc}"
                            ) from commit_exc
                        raise
                    fsync_dir(abs_dest.parent)
                    preserve_backup = False
                    remove_path_force(backup_dir)
                    backup_dir = None

        created_parents.clear()
        return bundle, abs_dest
    except FabricError:
        raise
    except OSError as exc:
        raise FabricError(f"Failed to extract simtrace into {abs_dest}: {exc}") from exc
    finally:
        if stage_dir is not None:
            remove_path_force(stage_dir)
        if backup_dir is not None and not preserve_backup:
            remove_path_force(backup_dir)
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

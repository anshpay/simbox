"""Surgical, atomic vm.toml editors for [q35].cpu_flags and [extra_env]."""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import Any

from simbox.core.fs import (
    MAX_TOML_BYTES,
    atomic_write_text,
    read_bounded_regular_bytes_with_mode,
    vm_config_lock,
)
from simbox.core.validate import has_control_chars, has_surrogates
from simbox.errors import VmError
from simbox.optimize.lock import DEFAULT_Q35_CPU_FLAGS

_MAX_TOML_BYTES = MAX_TOML_BYTES
_has_control_chars = has_control_chars
_has_surrogates = has_surrogates
_read_bounded_regular_bytes_with_mode = read_bounded_regular_bytes_with_mode

_TOML_CPU_FLAGS_LINE_RE = re.compile(
    r'^([ \t]*(?:cpu_flags|"cpu_flags"|\'cpu_flags\')[ \t]*=[ \t]*)'
    r'(?:"(?:\\.|[^"\\])*"|\'[^\']*\')'
    r"([ \t]*(?:#.*)?)\Z"
)
_CPU_FLAG_TOKEN_RE = re.compile(r"^(?:[+-][A-Za-z0-9_.-]+|[A-Za-z0-9_.-]+(?:=[A-Za-z0-9_.-]+)?)\Z")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}\Z")


def _cpu_flag_feature_name(token: str) -> str:
    clean = token.strip()
    if clean.startswith(("+", "-")):
        clean = clean[1:]
    if "=" in clean:
        return clean.split("=", 1)[0].lower()
    return clean.lower()


def _advance_toml_state(
    body: str,
    multiline_delim: str | None,
    bracket_depth: int,
) -> tuple[str | None, int]:
    """Advance TOML multi-line string and array bracket nesting state across one line."""
    i = 0
    n = len(body)
    while i < n:
        if multiline_delim == '"""':
            if body[i] == "\\":
                i += 2
            elif body.startswith('"""', i):
                end = i + 3
                while end < n and end - i < 5 and body[end] == '"':
                    end += 1
                multiline_delim = None
                i = end
            else:
                i += 1
        elif multiline_delim == "'''":
            if body.startswith("'''", i):
                end = i + 3
                while end < n and end - i < 5 and body[end] == "'":
                    end += 1
                multiline_delim = None
                i = end
            else:
                i += 1
        else:
            ch = body[i]
            if ch == "#":
                break
            if body.startswith('"""', i):
                multiline_delim = '"""'
                i += 3
            elif body.startswith("'''", i):
                multiline_delim = "'''"
                i += 3
            elif ch == '"':
                i += 1
                while i < n:
                    if body[i] == "\\":
                        i += 2
                    elif body[i] == '"':
                        i += 1
                        break
                    else:
                        i += 1
            elif ch == "'":
                i += 1
                while i < n:
                    if body[i] == "'":
                        i += 1
                        break
                    i += 1
            elif ch == "[":
                bracket_depth += 1
                i += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
                i += 1
            else:
                i += 1
    return multiline_delim, bracket_depth


def _classify_toml_table_header_name(body: str) -> tuple[bool, str | None]:
    """Return (is_table_header, single_table_name_or_None) for a top-level TOML line."""
    stripped = body.lstrip(" \t")
    if not stripped.startswith("["):
        return False, None
    if stripped.startswith("[["):
        return True, None
    try:
        parsed = tomllib.loads(f"{body}\n")
    except (tomllib.TOMLDecodeError, ValueError, RecursionError):
        return False, None
    if not isinstance(parsed, dict) or len(parsed) != 1:
        return False, None
    key, val = next(iter(parsed.items()))
    if val == {}:
        return True, key
    return True, None


def _classify_toml_table_header(body: str) -> tuple[bool, bool]:
    """Return (is_table_header, is_q35_table) for a top-level TOML line."""
    is_header, table_name = _classify_toml_table_header_name(body)
    return is_header, (is_header and table_name == "q35")


def _update_vm_toml_extra_env_locked(
    vm_dir: Path,
    validated_updates: dict[str, str],
    *,
    preserve_set: set[str],
) -> dict[str, str]:
    toml_path = vm_dir / "vm.toml"
    try:
        raw_bytes, toml_mode = _read_bounded_regular_bytes_with_mode(toml_path, _MAX_TOML_BYTES)
        raw_text = raw_bytes.decode("utf-8")
        doc = tomllib.loads(raw_text)
    except (
        OSError,
        tomllib.TOMLDecodeError,
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise VmError(f"Failed to read or parse {toml_path}: {exc}") from exc

    raw_extra = doc.get("extra_env")
    if raw_extra is None:
        existing_extra: dict[str, Any] = {}
    elif isinstance(raw_extra, dict):
        existing_extra = raw_extra
    else:
        raise VmError(f"Malformed [extra_env] table in {toml_path}: expected table")

    effective_updates: dict[str, str] = {}
    for key, val in validated_updates.items():
        if key in existing_extra:
            if existing_extra[key] == val:
                continue
            if key in preserve_set:
                continue
        effective_updates[key] = val

    if not effective_updates:
        return {}

    key_patterns = {
        key: re.compile(
            rf'^([ \t]*(?:{re.escape(key)}|"{re.escape(key)}"|\'{re.escape(key)}\')[ \t]*=[ \t]*)'
            r'(?:"(?:\\.|[^"\\])*"|\'[^\']*\')'
            r"([ \t]*(?:#.*)?)\Z"
        )
        for key in effective_updates
    }

    lines = raw_text.splitlines(keepends=True)
    default_nl = "\r\n" if "\r\n" in raw_text else "\n"
    in_extra_env = False
    extra_env_header_idx: int | None = None
    extra_env_insert_idx: int | None = None
    replaced_keys: set[str] = set()
    multiline_delim: str | None = None
    bracket_depth = 0

    new_lines: list[str] = []
    for line in lines:
        line_nl = ""
        body = line
        if body.endswith("\r\n"):
            line_nl = "\r\n"
            body = body[:-2]
        elif body.endswith("\n"):
            line_nl = "\n"
            body = body[:-1]

        top_level = multiline_delim is None and bracket_depth == 0
        if top_level:
            is_header, table_name = _classify_toml_table_header_name(body)
            if is_header:
                if in_extra_env and extra_env_insert_idx is None:
                    extra_env_insert_idx = len(new_lines)
                in_extra_env = table_name == "extra_env"
                if in_extra_env and extra_env_header_idx is None:
                    extra_env_header_idx = len(new_lines)
                new_lines.append(line)
                multiline_delim, bracket_depth = _advance_toml_state(
                    body, multiline_delim, bracket_depth
                )
                continue

            if in_extra_env:
                matched_key: str | None = None
                for key, pat in key_patterns.items():
                    if key in replaced_keys:
                        continue
                    key_match = pat.match(body)
                    if key_match:
                        prefix, suffix = key_match.groups()
                        encoded = json.dumps(effective_updates[key], ensure_ascii=False)
                        new_lines.append(f"{prefix}{encoded}{suffix}{line_nl}")
                        replaced_keys.add(key)
                        matched_key = key
                        break
                if matched_key is not None:
                    multiline_delim, bracket_depth = _advance_toml_state(
                        body, multiline_delim, bracket_depth
                    )
                    continue

        new_lines.append(line)
        multiline_delim, bracket_depth = _advance_toml_state(body, multiline_delim, bracket_depth)

    missing_existing = [
        key for key in effective_updates if key in existing_extra and key not in replaced_keys
    ]
    if missing_existing:
        raise VmError(
            f"Could not locate single-line [extra_env].{missing_existing[0]} assignment "
            f"in {toml_path}"
        )

    to_insert = [
        f"{key} = {json.dumps(val, ensure_ascii=False)}{default_nl}"
        for key, val in effective_updates.items()
        if key not in replaced_keys
    ]
    if to_insert:
        if extra_env_header_idx is not None:
            insert_at = extra_env_insert_idx if extra_env_insert_idx is not None else len(new_lines)
            while insert_at > extra_env_header_idx + 1 and not new_lines[insert_at - 1].strip():
                insert_at -= 1
            if insert_at > 0 and not new_lines[insert_at - 1].endswith(("\n", "\r\n")):
                new_lines[insert_at - 1] += default_nl
            for offset, entry_line in enumerate(to_insert):
                new_lines.insert(insert_at + offset, entry_line)
        else:
            if "extra_env" in doc:
                raise VmError(
                    f"Cannot append [extra_env] table to {toml_path}: inline or dotted "
                    "extra_env definition already exists"
                )
            if new_lines and not new_lines[-1].endswith(("\n", "\r\n")):
                new_lines[-1] += default_nl
            if new_lines and new_lines[-1].strip():
                new_lines.append(default_nl)
            new_lines.append(f"[extra_env]{default_nl}")
            new_lines.extend(to_insert)

    new_text = "".join(new_lines)
    try:
        reparsed = tomllib.loads(new_text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError) as exc:
        raise VmError(f"Refusing to write invalid TOML to {toml_path}: {exc}") from exc

    reparsed_extra = reparsed.get("extra_env")
    if not isinstance(reparsed_extra, dict):
        raise VmError(f"TOML validation mismatch after updating [extra_env] in {toml_path}")
    for key, val in effective_updates.items():
        if reparsed_extra.get(key) != val:
            raise VmError(
                f"TOML validation mismatch after updating [extra_env].{key} in {toml_path}"
            )
    for key, orig_val in existing_extra.items():
        if key not in effective_updates and reparsed_extra.get(key) != orig_val:
            raise VmError(f"TOML validation unexpectedly altered [extra_env].{key} in {toml_path}")

    try:
        atomic_write_text(toml_path, new_text, mode=toml_mode)
    except OSError as exc:
        raise VmError(f"Failed to write updated {toml_path}: {exc}") from exc

    return effective_updates


def update_vm_toml_extra_env(
    vm_dir: Path,
    updates: Mapping[str, str],
    *,
    preserve_existing_keys: Collection[str] = (),
) -> dict[str, str]:
    """Atomically upsert string entries in `[extra_env]` of `<vm_dir>/vm.toml`.

    Preserves comments, unrelated tables, file mode, and any existing keys listed in
    ``preserve_existing_keys``. Acquires the shared VM configuration lock.
    Returns a dict of keys/values actually written.
    """
    if not isinstance(updates, Mapping):
        raise VmError("updates must be a mapping of environment variable names to strings")
    if isinstance(preserve_existing_keys, (str, bytes)):
        raise VmError("preserve_existing_keys must be a collection of key names, not a bare string")

    validated_updates: dict[str, str] = {}
    for key, val in updates.items():
        if not isinstance(key, str) or _has_surrogates(key) or not _ENV_KEY_RE.match(key):
            raise VmError(f"Invalid [extra_env] variable name: {key!r}")
        if not isinstance(val, str) or _has_control_chars(val):
            raise VmError(f"Invalid [extra_env] value for {key!r}: control characters not allowed")
        if _has_surrogates(val):
            raise VmError(f"Invalid [extra_env] value for {key!r}: lone surrogates not allowed")
        validated_updates[key] = val

    preserve_set: set[str] = set()
    for pkey in preserve_existing_keys:
        if not isinstance(pkey, str) or _has_surrogates(pkey) or not _ENV_KEY_RE.match(pkey):
            raise VmError(f"Invalid preserve_existing_keys entry: {pkey!r}")
        preserve_set.add(pkey)

    with vm_config_lock(vm_dir, action=f"update [extra_env] in {vm_dir.name!r}"):
        return _update_vm_toml_extra_env_locked(
            vm_dir,
            validated_updates,
            preserve_set=preserve_set,
        )


def update_vm_toml_cpu_flags(vm_dir: Path, extra_flags: Sequence[str]) -> tuple[bool, list[str]]:
    """Append missing QEMU CPUID flags atomically under the VM lifecycle lock."""
    with vm_config_lock(vm_dir, action=f"update CPU flags in {vm_dir.name!r}"):
        return _update_vm_toml_cpu_flags_locked(vm_dir, extra_flags)


def _update_vm_toml_cpu_flags_locked(
    vm_dir: Path, extra_flags: Sequence[str]
) -> tuple[bool, list[str]]:
    if isinstance(extra_flags, (str, bytes)):
        raise VmError("extra_flags must be a sequence of flag strings, not a bare string or bytes")

    toml_path = vm_dir / "vm.toml"
    try:
        raw_bytes, toml_mode = _read_bounded_regular_bytes_with_mode(toml_path, _MAX_TOML_BYTES)
        raw_text = raw_bytes.decode("utf-8")
        doc = tomllib.loads(raw_text)
    except (
        OSError,
        tomllib.TOMLDecodeError,
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise VmError(f"Failed to read or parse {toml_path}: {exc}") from exc

    if doc.get("profile") != "q35-x86_64":
        return False, []
    q35 = doc.get("q35")
    if not isinstance(q35, dict):
        return False, []

    validated_extra: list[str] = []
    for flag in extra_flags:
        if not isinstance(flag, str) or not _CPU_FLAG_TOKEN_RE.match(flag):
            raise VmError(f"Invalid QEMU CPU flag token: {flag!r}")
        validated_extra.append(flag)

    cpu_flags_present = "cpu_flags" in q35
    if not cpu_flags_present:
        raw_existing: Any = DEFAULT_Q35_CPU_FLAGS
    else:
        raw_existing = q35["cpu_flags"]
    if isinstance(raw_existing, str):
        existing_tokens = [tok.strip() for tok in raw_existing.split(",") if tok.strip()]
    else:
        raise VmError(f"Malformed [q35].cpu_flags in {toml_path}: expected string")

    existing_features = {_cpu_flag_feature_name(tok) for tok in existing_tokens}
    has_trailing_check = bool(existing_tokens) and existing_tokens[-1].lower() == "check"
    updated_tokens = existing_tokens[:-1] if has_trailing_check else list(existing_tokens)

    added_flags: list[str] = []
    for flag in validated_extra:
        feat = _cpu_flag_feature_name(flag)
        if feat not in existing_features:
            updated_tokens.append(flag)
            added_flags.append(flag)
            existing_features.add(feat)

    if not added_flags:
        return False, []

    if has_trailing_check:
        updated_tokens.append("check")
    new_cpu_flags = ",".join(updated_tokens)
    encoded_value = json.dumps(new_cpu_flags)

    lines = raw_text.splitlines(keepends=True)
    default_nl = "\r\n" if "\r\n" in raw_text else "\n"
    in_q35 = False
    q35_header_idx: int | None = None
    replaced = False
    multiline_delim: str | None = None
    bracket_depth = 0

    new_lines: list[str] = []
    for line in lines:
        line_nl = ""
        body = line
        if body.endswith("\r\n"):
            line_nl = "\r\n"
            body = body[:-2]
        elif body.endswith("\n"):
            line_nl = "\n"
            body = body[:-1]

        top_level = multiline_delim is None and bracket_depth == 0
        if top_level:
            is_header, is_q35_header = _classify_toml_table_header(body)
            if is_header:
                in_q35 = is_q35_header
                if is_q35_header and q35_header_idx is None:
                    q35_header_idx = len(new_lines)
                new_lines.append(line)
                multiline_delim, bracket_depth = _advance_toml_state(
                    body, multiline_delim, bracket_depth
                )
                continue

            if in_q35 and not replaced:
                flag_match = _TOML_CPU_FLAGS_LINE_RE.match(body)
                if flag_match:
                    prefix, suffix = flag_match.groups()
                    new_lines.append(f"{prefix}{encoded_value}{suffix}{line_nl}")
                    replaced = True
                    multiline_delim, bracket_depth = _advance_toml_state(
                        body, multiline_delim, bracket_depth
                    )
                    continue

        new_lines.append(line)
        multiline_delim, bracket_depth = _advance_toml_state(body, multiline_delim, bracket_depth)

    if not replaced:
        if cpu_flags_present:
            raise VmError(f"Could not locate single-line [q35].cpu_flags assignment in {toml_path}")
        if q35_header_idx is None:
            raise VmError(f"Could not locate [q35] table header in {toml_path}")
        if not new_lines[q35_header_idx].endswith(("\n", "\r\n")):
            new_lines[q35_header_idx] += default_nl
        new_lines.insert(q35_header_idx + 1, f"cpu_flags = {encoded_value}{default_nl}")

    new_text = "".join(new_lines)
    try:
        reparsed = tomllib.loads(new_text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError) as exc:
        raise VmError(f"Refusing to write invalid TOML to {toml_path}: {exc}") from exc

    reparsed_q35 = reparsed.get("q35")
    if not isinstance(reparsed_q35, dict) or reparsed_q35.get("cpu_flags") != new_cpu_flags:
        raise VmError(f"TOML validation mismatch after updating [q35].cpu_flags in {toml_path}")

    try:
        atomic_write_text(toml_path, new_text, mode=toml_mode)
    except OSError as exc:
        raise VmError(f"Failed to write updated {toml_path}: {exc}") from exc

    return True, added_flags

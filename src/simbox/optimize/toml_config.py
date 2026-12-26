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

_CPU_FLAG_TOKEN_RE = re.compile(r"^(?:[+-][A-Za-z0-9_.-]+|[A-Za-z0-9_.-]+(?:=[A-Za-z0-9_.-]+)?)\Z")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
_BASIC_STRING_BODY = r'(?:\\.|[^"\\]++)*'


def _assignment_pattern(key: str) -> re.Pattern[str]:
    return re.compile(
        rf"""[ \t]*(?P<quote>["']?)(?P<key>{key})(?P=quote)[ \t]*=[ \t]*"""
        rf"""(?P<value>"{_BASIC_STRING_BODY}"|'[^']*')[ \t]*(?:#.*)?"""
    )


_TOML_ASSIGNMENT_RE = _assignment_pattern(r"\w+")
_TOML_TOKEN_RE = re.compile(
    rf'#|"""|\'\'\'|"{_BASIC_STRING_BODY}"?|\'[^\']*\'?|[\[\]]',
    re.DOTALL,
)
# A closing delimiter may follow up to two quotes that belong to the string.
_TOML_MULTILINE_END_RE = {
    '"""': re.compile(r'(?:\\.|[^"\\]|"(?!""))*"{3,5}', re.DOTALL),
    "'''": re.compile(r".*?'{3,5}", re.DOTALL),
}


def _advance_toml_state(
    body: str, multiline_delim: str | None, bracket_depth: int
) -> tuple[str | None, int]:
    """Advance TOML multi-line string and array bracket nesting state across one line."""
    pos = 0
    while True:
        if multiline_delim is not None:
            end = _TOML_MULTILINE_END_RE[multiline_delim].match(body, pos)
            if end is None:
                return multiline_delim, bracket_depth
            multiline_delim, pos = None, end.end()
        token = _TOML_TOKEN_RE.search(body, pos)
        if token is None or token[0] == "#":
            return None, bracket_depth
        pos = token.end()
        if token[0] in _TOML_MULTILINE_END_RE:
            multiline_delim = token[0]
        elif token[0] == "[":
            bracket_depth += 1
        elif token[0] == "]":
            bracket_depth = max(0, bracket_depth - 1)


def _classify_toml_table_header(body: str) -> tuple[bool, str | None]:
    """Return (is_table_header, single_table_name_or_None) for a top-level TOML line."""
    stripped = body.lstrip(" \t")
    if not stripped.startswith("["):
        return False, None
    if stripped.startswith("[["):
        return True, None
    try:
        parsed = tomllib.loads(f"{body}\n")
    except (ValueError, RecursionError):
        return False, None
    key, val = next(iter(parsed.items()))
    return True, key if val == {} else None


def read_vm_toml(toml_path: Path) -> tuple[str, int, dict[str, Any]]:
    """Read vm.toml without following links, returning its text, file mode and parsed document."""
    try:
        raw, mode = read_bounded_regular_bytes_with_mode(toml_path, MAX_TOML_BYTES)
        text = raw.decode("utf-8")
        return text, mode, tomllib.loads(text)
    except (OSError, ValueError, RecursionError) as exc:
        raise VmError(f"Failed to read or parse {toml_path}: {exc}") from exc


class _TomlTableEdit:
    """vm.toml lines with the single-line string values of some keys in one table replaced."""

    def __init__(self, text: str, table: str, literals: Mapping[str, str]) -> None:
        self.newline = "\r\n" if "\r\n" in text else "\n"
        self.lines: list[str] = []
        self.header: int | None = None
        self.end: int | None = None
        self.pending = {f"{key}": key for key in literals}
        # Legacy str enums format as APP.MODE. The original matcher allowed one
        # character at the dot (e.g. APP_MODE), even in a quoted assignment.
        self._dotted = {
            name: _assignment_pattern(re.escape(name).replace(r"\.", "."))
            for name in self.pending
            if "." in name
        }
        in_table = False
        multiline_delim: str | None = None
        bracket_depth = 0
        for line in text.splitlines(keepends=True):
            body = line.removesuffix("\n")
            if body != line:
                body = body.removesuffix("\r")
            if multiline_delim is None and bracket_depth == 0:
                is_header, name = _classify_toml_table_header(body)
                if is_header:
                    if in_table and self.end is None:
                        self.end = len(self.lines)
                    in_table = name == table
                    if in_table and self.header is None:
                        self.header = len(self.lines)
                elif in_table and self.pending and (assignment := self._match(body)):
                    name, match = assignment
                    start, end = match.span("value")
                    line = line[:start] + literals[self.pending.pop(name)] + line[end:]
            self.lines.append(line)
            multiline_delim, bracket_depth = _advance_toml_state(
                body, multiline_delim, bracket_depth
            )

    def _match(self, body: str) -> tuple[str, re.Match[str]] | None:
        if (match := _TOML_ASSIGNMENT_RE.fullmatch(body)) and match["key"] in self.pending:
            return match["key"], match
        for name, pattern in self._dotted.items():
            if name in self.pending and (match := pattern.fullmatch(body)):
                return name, match
        return None

    def insert(self, at: int, entries: Sequence[str]) -> None:
        if at and not self.lines[at - 1].endswith("\n"):
            self.lines[at - 1] += self.newline
        self.lines[at:at] = [entry + self.newline for entry in entries]

    def save(
        self,
        toml_path: Path,
        mode: int,
        table: str,
        wanted: Mapping[str, str],
        unchanged: Mapping[str, Any],
    ) -> None:
        """Write the edited lines only if they parse and hold exactly the intended values."""
        text = "".join(self.lines)
        try:
            reparsed = tomllib.loads(text).get(table)
        except (ValueError, RecursionError) as exc:
            raise VmError(f"Refusing to write invalid TOML to {toml_path}: {exc}") from exc
        found = reparsed if isinstance(reparsed, dict) else {}
        for key, value in wanted.items():
            if found.get(key) != value:
                raise VmError(
                    f"TOML validation mismatch after updating [{table}].{key} in {toml_path}"
                )
        for key, value in unchanged.items():
            if found.get(key) != value:
                raise VmError(
                    f"TOML validation unexpectedly altered [{table}].{key} in {toml_path}"
                )
        try:
            atomic_write_text(toml_path, text, mode=mode)
        except OSError as exc:
            raise VmError(f"Failed to write updated {toml_path}: {exc}") from exc


def _is_env_key(key: object) -> bool:
    return isinstance(key, str) and _ENV_KEY_RE.match(key) is not None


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
    for key, val in updates.items():
        if not _is_env_key(key):
            raise VmError(f"Invalid [extra_env] variable name: {key!r}")
        if not isinstance(val, str) or has_control_chars(val):
            raise VmError(f"Invalid [extra_env] value for {key!r}: control characters not allowed")
        if has_surrogates(val):
            raise VmError(f"Invalid [extra_env] value for {key!r}: lone surrogates not allowed")
    preserved = list(preserve_existing_keys)
    for key in preserved:
        if not _is_env_key(key):
            raise VmError(f"Invalid preserve_existing_keys entry: {key!r}")

    with vm_config_lock(vm_dir, action=f"update [extra_env] in {vm_dir.name!r}"):
        toml_path = vm_dir / "vm.toml"
        text, mode, doc = read_vm_toml(toml_path)
        existing = doc.get("extra_env", {})
        if not isinstance(existing, dict):
            raise VmError(f"Malformed [extra_env] table in {toml_path}: expected table")
        wanted = {
            key: val
            for key, val in updates.items()
            if key not in existing or (existing[key] != val and key not in preserved)
        }
        if not wanted:
            return {}

        literals = {key: json.dumps(val, ensure_ascii=False) for key, val in wanted.items()}
        edit = _TomlTableEdit(text, "extra_env", literals)
        added = [f"{key} = {literals[key]}" for key in edit.pending.values()]
        for key in edit.pending.values():
            if key in existing:
                raise VmError(
                    f"Could not locate single-line [extra_env].{key} assignment in {toml_path}"
                )
        if added and edit.header is not None:
            at = len(edit.lines) if edit.end is None else edit.end
            while at > edit.header + 1 and not edit.lines[at - 1].strip():
                at -= 1
            edit.insert(at, added)
        elif added:
            if "extra_env" in doc:
                raise VmError(
                    f"Cannot append [extra_env] table to {toml_path}: inline or dotted "
                    "extra_env definition already exists"
                )
            blank = [""] if edit.lines and edit.lines[-1].strip() else []
            edit.insert(len(edit.lines), [*blank, "[extra_env]", *added])
        unchanged = {key: val for key, val in existing.items() if key not in wanted}
        edit.save(toml_path, mode, "extra_env", wanted, unchanged)
        return wanted


def _cpu_flag_feature_name(token: str) -> str:
    clean = token.strip()
    if clean.startswith(("+", "-")):
        clean = clean[1:]
    return clean.split("=", 1)[0].lower()


def update_vm_toml_cpu_flags(vm_dir: Path, extra_flags: Sequence[str]) -> tuple[bool, list[str]]:
    """Append missing QEMU CPUID flags atomically under the VM lifecycle lock."""
    with vm_config_lock(vm_dir, action=f"update CPU flags in {vm_dir.name!r}"):
        if isinstance(extra_flags, (str, bytes)):
            raise VmError(
                "extra_flags must be a sequence of flag strings, not a bare string or bytes"
            )
        toml_path = vm_dir / "vm.toml"
        text, mode, doc = read_vm_toml(toml_path)
        q35 = doc.get("q35")
        if doc.get("profile") != "q35-x86_64" or not isinstance(q35, dict):
            return False, []
        for flag in extra_flags:
            if not isinstance(flag, str) or not _CPU_FLAG_TOKEN_RE.match(flag):
                raise VmError(f"Invalid QEMU CPU flag token: {flag!r}")

        current = q35.get("cpu_flags", DEFAULT_Q35_CPU_FLAGS)
        if not isinstance(current, str):
            raise VmError(f"Malformed [q35].cpu_flags in {toml_path}: expected string")
        tokens = [tok.strip() for tok in current.split(",") if tok.strip()]
        features = {_cpu_flag_feature_name(tok) for tok in tokens}
        check = ["check"] if tokens and tokens[-1].lower() == "check" else []
        added: list[str] = []
        for flag in extra_flags:
            feature = _cpu_flag_feature_name(flag)
            if feature not in features:
                added.append(flag)
                features.add(feature)
        if not added:
            return False, []

        new_flags = ",".join([*tokens[: len(tokens) - len(check)], *added, *check])
        literal = json.dumps(new_flags)
        edit = _TomlTableEdit(text, "q35", {"cpu_flags": literal})
        if edit.pending:
            if "cpu_flags" in q35:
                raise VmError(
                    f"Could not locate single-line [q35].cpu_flags assignment in {toml_path}"
                )
            if edit.header is None:
                raise VmError(f"Could not locate [q35] table header in {toml_path}")
            edit.insert(edit.header + 1, [f"cpu_flags = {literal}"])
        edit.save(toml_path, mode, "q35", {"cpu_flags": new_flags}, {})
        return True, added

"""Declarative text-table parser builder for ``simbox`` CLI subcommands.

Syntax (one command or argument per line, source lines <= 100 columns):
- Blank lines and ``#`` comments are ignored.
- Command (col 0): ``<path> [>sub_dest] [+parent ...] | <help>``
  ``>sub_dest`` adds a required subparser group; ``+parent`` attaches ``parents[name]``.
- Argument (2 spaces): ``  <spec> | <help>`` (options start with ``-``, comma aliases ok).
  Options: ``!`` (store_true), ``*`` (required), ``[]`` (append, fresh ``[]``).
  Positionals: ``?`` / ``+`` / ``*`` (nargs). Values: ``:int``/``:float``, ``={a|b}``, ``=default``.
- Continuation (4 spaces): ``    | <more help>`` joins to the previous help with a space.

Malformed lines raise ``ValueError`` with the 1-based line number.
"""

from __future__ import annotations

import argparse
import re
from collections.abc import Callable, Mapping
from typing import Any

_CMD_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_OPT_RE = re.compile(r"^-(?:[a-zA-Z0-9]|-[a-zA-Z0-9][a-zA-Z0-9_-]*)$")
_POS_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_ARG_RE = re.compile(
    r"^([^\s:={}\[\]!?+*]+)(!|\[\]|[?+*])?(?::([a-z]+))?"
    r"(?:=\{([^{}]+)\})?(?:=([^\s{}]+))?$"
)
_TYPES: dict[str, Callable[[str], Any]] = {"int": int, "float": float}


def _require(cond: bool, lineno: int, msg: str) -> None:
    if not cond:
        raise ValueError(f"line {lineno}: {msg}")


def _parse_entries(spec: str) -> list[tuple[int, bool, str, str]]:
    entries: list[tuple[int, bool, str, str]] = []
    for lineno, raw in enumerate(spec.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw.startswith("    |"):
            more = raw[5:].strip()
            _require(bool(entries and more), lineno, "invalid help continuation")
            prev_no, is_arg, head, prev_help = entries[-1]
            entries[-1] = (prev_no, is_arg, head, f"{prev_help} {more}")
            continue
        if raw.startswith("  ") and not raw.startswith("   "):
            is_arg, body = True, raw[2:]
        elif not raw[0].isspace():
            is_arg, body = False, raw
        else:
            raise ValueError(f"line {lineno}: unexpected indentation: {raw!r}")
        head, sep, help_text = body.partition(" | ")
        _require(bool(sep and head.strip() and help_text.strip()), lineno, f"malformed: {raw!r}")
        entries.append((lineno, is_arg, head.strip(), help_text.strip()))
    return entries


def _convert(conv: Callable[[str], Any] | None, raw: str, lineno: int, what: str) -> Any:
    try:
        return conv(raw) if conv else raw
    except ValueError as exc:
        raise ValueError(f"line {lineno}: invalid {what} {raw!r}") from exc


def _add_argument(parser: argparse.ArgumentParser, lineno: int, spec: str, help_text: str) -> None:
    match = _ARG_RE.match(spec)
    if match is None:
        raise ValueError(f"line {lineno}: malformed argument spec {spec!r}")
    raw_names, mod, type_name, raw_choices, raw_default = match.groups()
    is_opt = raw_names.startswith("-")
    names = tuple(raw_names.split(",")) if is_opt else (raw_names,)
    valid = all(_OPT_RE.match(n) for n in names) if is_opt else bool(_POS_RE.match(raw_names))
    _require(valid, lineno, f"invalid argument name {raw_names!r}")
    if mod == "!":
        _require(is_opt and not (type_name or raw_choices or raw_default), lineno, f"bad {spec!r}")
        parser.add_argument(*names, action="store_true", help=help_text)
        return
    kwargs: dict[str, Any] = {"help": help_text}
    conv = _TYPES.get(type_name) if type_name is not None else None
    _require(type_name is None or conv is not None, lineno, f"unknown type {type_name!r}")
    if conv is not None:
        kwargs["type"] = conv
    choices: tuple[Any, ...] | None = None
    if raw_choices is not None:
        parts = raw_choices.split("|")
        _require(len(parts) >= 2 and all(parts), lineno, f"invalid choices in {spec!r}")
        choices = tuple(_convert(conv, p, lineno, "choice") for p in parts)
        kwargs["choices"] = choices
    if mod == "[]":
        _require(is_opt and raw_default is None, lineno, f"invalid repeatable {spec!r}")
        kwargs.update(action="append", default=[])
    elif mod == "*" and is_opt:
        _require(raw_default is None, lineno, f"required option cannot have default {spec!r}")
        kwargs["required"] = True
    elif mod in ("?", "+", "*"):
        ok = not is_opt and not (mod == "+" and raw_default is not None)
        _require(ok, lineno, f"invalid nargs in {spec!r}")
        kwargs["nargs"] = mod
        if mod == "?" and raw_default is None:
            kwargs["default"] = None
    if raw_default is not None:
        default = _convert(conv, raw_default, lineno, "default")
        ok = choices is None or default in choices
        _require(ok, lineno, f"default {default!r} not in choices")
        kwargs["default"] = default
    parser.add_argument(*names, **kwargs)


def register_table(
    subparsers: argparse._SubParsersAction[Any],
    spec: str,
    *,
    parents: Mapping[str, argparse.ArgumentParser] | None = None,
) -> None:
    """Register commands and arguments defined in ``spec`` onto ``subparsers``."""
    parent_map = parents or {}
    groups: dict[tuple[str, ...], argparse._SubParsersAction[Any]] = {}
    seen: set[tuple[str, ...]] = set()
    current: argparse.ArgumentParser | None = None
    for lineno, is_arg, head, help_text in _parse_entries(spec):
        if is_arg:
            if current is None:
                raise ValueError(f"line {lineno}: argument before any command")
            _add_argument(current, lineno, head, help_text)
            continue
        path: list[str] = []
        sub_dest: str | None = None
        cmd_parents: list[argparse.ArgumentParser] = []
        for tok in head.split():
            if tok.startswith(">"):
                _require(sub_dest is None and tok[1:].isidentifier(), lineno, f"bad dest {tok!r}")
                sub_dest = tok[1:]
            elif tok.startswith("+"):
                p = parent_map.get(tok[1:])
                if p is None or p in cmd_parents:
                    raise ValueError(f"line {lineno}: invalid parent {tok!r}")
                cmd_parents.append(p)
            else:
                ok = not (sub_dest or cmd_parents) and bool(_CMD_RE.match(tok))
                _require(ok, lineno, f"invalid command token {tok!r}")
                path.append(tok)
        key = tuple(path)
        _require(bool(key) and key not in seen, lineno, f"bad or duplicate command {head!r}")
        seen.add(key)
        target = subparsers if len(key) == 1 else groups.get(key[:-1])
        if target is None:
            raise ValueError(f"line {lineno}: unknown parent command {' '.join(key[:-1])!r}")
        current = target.add_parser(key[-1], parents=cmd_parents, help=help_text)
        if sub_dest is not None:
            groups[key] = current.add_subparsers(dest=sub_dest, required=True)

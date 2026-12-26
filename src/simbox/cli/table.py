"""Build ``argparse`` commands from a text table, one command or argument per line.

Command, at the start of the line:
``path words [+parent] [>dest] [>>tail_dest] [key!|key[:type]=val] | help``.
``>dest`` adds required subcommands; ``>>tail_dest`` sets ``double_dash_tail_dest``;
``key!`` and ``key[:type]=val`` set parser defaults.

Argument, indented by two spaces: ``[^group[*]] spec [<METAVAR[,...]>] | help``, or ``+snippet``
to splice a named argument block in place. ``spec`` is ``names[mark][@const][:type][={a|b}]
[=default][->dest]``. Marks: ``!``/``!?`` (store_true, False/None), ``+-`` (BooleanOptionalAction),
``[]``/``[]?``/``[]*`` (append: [], None, required), ``*`` (required option or positional ``*``),
``?``/``+``/``...`` (nargs). A comma-separated ``<M1,M2,...>`` sets tuple metavar and fixed nargs.

A line starting with four spaces and ``| `` continues the help above it.
"""

from __future__ import annotations

import argparse
import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, cast

from simbox.cli.common import TOP_HELP

_ARGUMENT_RE = re.compile(
    r"(?P<names>[\w,-]+)"
    r"(?P<mark>!\?|\[\][?*]?|\+-|\.\.\.|[!*?+])?"
    r"(?:@(?P<const>\"\"|\$[\w]+|(?:(?!->)[^\s:={}<>])+))?"
    r"(?::(?P<type>[a-z_][a-z0-9_]*))?"
    r"(?:=\{(?P<choices>[^{}]+)\})?"
    r"(?:=(?P<default>\"\"|(?:(?!->)[^\s{}<>])+))?"
    r"(?:->(?P<dest>[a-z_][a-z0-9_]*))?"
)
_DEFAULT_WORD_RE = re.compile(
    r"(?P<key>[a-z_][a-z0-9_]*)(?:(?P<flag>!)|(?::(?P<type>[a-z_][a-z0-9_]*))?=(?P<val>\S+))"
)
_TYPES: dict[str | None, Callable[[str], Any]] = {
    "int": int,
    "float": float,
    "path": Path,
    None: str,
}


def _parse_entries(
    table: str,
    *,
    arguments_only: bool = False,
) -> list[tuple[int, bool, str, str]]:
    entries: list[tuple[int, bool, str, str]] = []
    can_continue = False
    for lineno, raw in enumerate(table.splitlines(), 1):
        if not raw:
            can_continue = False
            continue
        if raw.startswith("    | "):
            if not can_continue or not raw[6:].strip():
                raise ValueError(f"Line {lineno}: invalid help continuation: {raw!r}")
            prev_no, is_arg, head, help_text = entries[-1]
            entries[-1] = (prev_no, is_arg, head, f"{help_text} {raw[6:]}")
            continue
        if raw.startswith("  ") and len(raw) > 2 and not raw[2].isspace():
            is_arg, body = True, raw[2:]
        elif not raw[0].isspace():
            is_arg, body = False, raw
        else:
            raise ValueError(f"Line {lineno}: wrong indentation: {raw!r}")
        if is_arg and not arguments_only and body.startswith("+") and " | " not in body:
            entries.append((lineno, True, body, ""))
            can_continue = False
            continue
        if not is_arg and (arguments_only or body.startswith("-")):
            raise ValueError(f"Line {lineno}: wrong indentation: {raw!r}")
        head, sep, help_text = body.partition(" | ")
        if not sep or not help_text.strip():
            raise ValueError(f"Line {lineno}: missing ' | ' help separator: {raw!r}")
        entries.append((lineno, is_arg, head, help_text))
        can_continue = True
    return entries


def _resolve_type(
    type_name: str | None,
    custom_types: Mapping[str, Callable[[str], Any]],
    lineno: int,
) -> Callable[[str], Any]:
    if type_name is not None and type_name in custom_types:
        return custom_types[type_name]
    if type_name in _TYPES:
        return _TYPES[type_name]
    raise ValueError(f"Line {lineno}: unknown type {type_name!r}")


def register_table(
    subparsers: argparse._SubParsersAction[Any],
    table: str,
    *,
    parents: Mapping[str, argparse.ArgumentParser],
) -> None:
    """Add every command of ``table`` below ``subparsers``."""
    build_table(subparsers, table, parents=parents)


def build_table(
    subparsers: argparse._SubParsersAction[Any],
    table: str,
    *,
    parents: Mapping[str, argparse.ArgumentParser] | None = None,
    snippets: Mapping[str, Callable[[argparse.ArgumentParser], None]] | None = None,
    types: Mapping[str, Callable[[str], Any]] | None = None,
    consts: Mapping[str, Any] | None = None,
    choices: Mapping[str, Sequence[Any]] | None = None,
    allow_abbrev: bool = True,
) -> dict[tuple[str, ...], argparse.ArgumentParser]:
    """Add every command of ``table`` below ``subparsers`` and return them keyed by path."""
    parent_map = parents or {}
    snippet_map = snippets or {}
    type_map = types or {}
    const_map = consts or {}
    choice_map = choices or {}
    groups: dict[tuple[str, ...], argparse._SubParsersAction[Any]] = {(): subparsers}
    created: dict[tuple[str, ...], argparse.ArgumentParser] = {}
    command: argparse.ArgumentParser | None = None
    mutex_groups: dict[str, tuple[bool, argparse._MutuallyExclusiveGroup]] = {}
    for lineno, is_arg, head, help_text in _parse_entries(table):
        if is_arg:
            if command is None:
                raise ValueError(f"Line {lineno}: argument before any command: {head!r}")
            if not help_text:
                snippet = snippet_map.get(head[1:])
                if snippet is None:
                    raise ValueError(f"Line {lineno}: unknown snippet {head!r}")
                snippet(command)
                continue
            _register_argument(
                command, mutex_groups, head, help_text, lineno, type_map, const_map, choice_map
            )
            continue
        words = head.split()
        path: list[str] = []
        shared: list[argparse.ArgumentParser] = []
        destinations: dict[str, str] = {}
        defaults: dict[str, Any] = {}
        for word in words:
            if word.startswith("+"):
                shared.append(parent_map[word[1:]])
            elif word.startswith(">"):
                prefix = ">>" if word.startswith(">>") else ">"
                dest = word.removeprefix(prefix)
                if not re.fullmatch(r"[a-z_][a-z0-9_]*", dest):
                    raise ValueError(f"Line {lineno}: invalid destination {word!r}")
                if prefix in destinations or dest in destinations.values():
                    raise ValueError(f"Line {lineno}: repeated destination {word!r}")
                destinations[prefix] = dest
            elif "=" in word or word.endswith("!"):
                m = _DEFAULT_WORD_RE.fullmatch(word)
                if m is None:
                    raise ValueError(f"Line {lineno}: malformed command default {word!r}")
                if m["key"] in defaults:
                    raise ValueError(f"Line {lineno}: repeated default {word!r}")
                if m["flag"]:
                    defaults[m["key"]] = True
                else:
                    conv = _resolve_type(m["type"], type_map, lineno)
                    defaults[m["key"]] = conv(m["val"])
            else:
                path.append(word)
        if defaults.keys() & destinations.values():
            raise ValueError(f"Line {lineno}: default conflicts with destination in {head!r}")
        if not path:
            raise ValueError(f"Line {lineno}: missing command name in {head!r}")
        key = tuple(path)
        if help_text == "$top":
            if len(key) != 1 or key[0] not in TOP_HELP:
                raise ValueError(f"Line {lineno}: unknown $top help for {key!r}")
            help_text = TOP_HELP[key[0]]
        kwargs: dict[str, Any] = {"parents": shared, "help": help_text}
        if not allow_abbrev:
            kwargs["allow_abbrev"] = False
        command = groups[key[:-1]].add_parser(key[-1], **kwargs)
        created[key] = command
        mutex_groups = {}
        if defaults:
            command.set_defaults(**defaults)
        if ">>" in destinations:
            cast(Any, command).double_dash_tail_dest = destinations[">>"]
        if ">" in destinations:
            groups[key] = command.add_subparsers(dest=destinations[">"], required=True)
    return created


def add_arguments(
    parser: argparse.ArgumentParser,
    table: str,
    *,
    choices: Mapping[str, Sequence[Any]] | None = None,
) -> None:
    """Add a block of argument rows to an existing command."""
    groups: dict[str, tuple[bool, argparse._MutuallyExclusiveGroup]] = {}
    for lineno, _, spec, help_text in _parse_entries(table, arguments_only=True):
        if choices or spec.startswith("^"):
            _register_argument(parser, groups, spec, help_text, lineno, {}, {}, choices or {})
        else:
            _add_argument(parser, spec, help_text)


def _add_argument(command: argparse.ArgumentParser, spec: str, help_text: str) -> None:
    _register_argument(command, {}, spec, help_text, 1, {}, {}, {})


def _register_argument(
    command: argparse.ArgumentParser,
    mutex_groups: dict[str, tuple[bool, argparse._MutuallyExclusiveGroup]],
    head: str,
    help_text: str,
    lineno: int,
    custom_types: Mapping[str, Callable[[str], Any]],
    consts: Mapping[str, Any],
    choice_map: Mapping[str, Sequence[Any]],
) -> None:
    tokens = head.split()
    target: argparse._ActionsContainer = command
    if tokens and tokens[0].startswith("^"):
        raw_group = tokens.pop(0)[1:]
        req = raw_group.endswith("*")
        group_name = raw_group[:-1] if req else raw_group
        if not group_name:
            raise ValueError(f"Line {lineno}: empty mutually exclusive group in {head!r}")
        if group_name in mutex_groups:
            prev_req, target = mutex_groups[group_name]
            if prev_req != req:
                raise ValueError(f"Line {lineno}: group ^{group_name} required mismatch")
        else:
            group = command.add_mutually_exclusive_group(required=req)
            mutex_groups[group_name] = (req, group)
            target = group
    metavar: str | tuple[str, ...] | None = None
    if tokens and tokens[-1].startswith("<") and tokens[-1].endswith(">"):
        inner = tokens.pop()[1:-1]
        if not inner:
            raise ValueError(f"Line {lineno}: empty metavar in {head!r}")
        if "," in inner:
            parts = tuple(inner.split(","))
            if any(not p for p in parts):
                raise ValueError(f"Line {lineno}: empty metavar item in {head!r}")
            metavar = parts
        else:
            metavar = inner
    if len(tokens) != 1:
        raise ValueError(f"Line {lineno}: malformed argument {head!r} for {command.prog!r}")
    spec = tokens[0]
    match = _ARGUMENT_RE.fullmatch(spec)
    if match is None:
        raise ValueError(f"Line {lineno}: malformed argument {spec!r} for {command.prog!r}")
    names, mark, raw_const = match["names"].split(","), match["mark"], match["const"]
    raw_default = match["default"]
    is_option = names[0].startswith("-")
    if any(name.startswith("-") != is_option for name in names) or (
        not is_option and len(names) > 1
    ):
        raise ValueError(f"Line {lineno}: invalid argument names {spec!r}")
    if is_option and (mark in ("+", "...") or (mark == "?" and raw_const is None)):
        raise ValueError(f"Line {lineno}: positional mark {mark!r} on option {spec!r}")
    if not is_option and mark in ("!", "!?", "+-", "[]", "[]?", "[]*"):
        raise ValueError(f"Line {lineno}: option mark {mark!r} on positional {spec!r}")
    if raw_const is not None and (not is_option or mark not in (None, "?")):
        raise ValueError(f"Line {lineno}: const only applies to options or option '?' in {spec!r}")
    if (mark in ("!", "!?", "+-") or (raw_const is not None and mark is None)) and (
        match["type"] or match["choices"] or raw_default is not None
    ):
        raise ValueError(f"Line {lineno}: switch {spec!r} cannot have a type, choices, or default")
    if raw_default is not None and (
        mark in ("[]", "[]?", "[]*", "*", "+", "...") or (not is_option and mark is None)
    ):
        raise ValueError(f"Line {lineno}: default does not fit option kind in {spec!r}")
    if isinstance(metavar, tuple) and (
        not is_option or mark is not None or raw_const is not None or raw_default is not None
    ):
        raise ValueError(f"Line {lineno}: multi-metavar requires plain option in {head!r}")

    convert = _resolve_type(match["type"], custom_types, lineno)
    options: dict[str, Any] = {"help": help_text}
    if mark == "!":
        options["action"] = "store_true"
    elif mark == "!?":
        options.update(action="store_true", default=None)
    elif mark == "+-":
        options.update(action=argparse.BooleanOptionalAction, default=None)
    elif mark == "[]":
        options.update(action="append", default=[])
    elif mark == "[]?":
        options.update(action="append", default=None)
    elif mark == "[]*":
        options.update(action="append", required=True)
    elif mark == "*" and is_option:
        options["required"] = True
    elif raw_const is not None and mark is None:
        options["action"] = "store_const"
    elif mark:
        options["nargs"] = mark
    if isinstance(metavar, tuple):
        options["nargs"] = len(metavar)
    if metavar is not None:
        options["metavar"] = metavar
    if match["dest"]:
        options["dest"] = match["dest"]
    if match["type"]:
        options["type"] = convert
    if match["choices"]:
        raw_choices = match["choices"]
        if raw_choices.startswith("$"):
            key = raw_choices[1:]
            if key not in choice_map:
                raise ValueError(f"Line {lineno}: unknown choices {raw_choices!r}")
            options["choices"] = tuple(choice_map[key])
        else:
            options["choices"] = tuple(convert(choice) for choice in raw_choices.split("|"))
    for field, raw in (("const", raw_const), ("default", raw_default)):
        if raw is None:
            continue
        if field == "const" and raw.startswith("$"):
            if raw[1:] not in consts:
                raise ValueError(f"Line {lineno}: unknown const {raw!r}")
            value = consts[raw[1:]]
        elif raw == '""':
            if match["type"] is not None:
                raise ValueError(f"Line {lineno}: empty string {field} for typed {spec!r}")
            value = ""
        else:
            value = convert(raw)
        if "choices" in options and value not in options["choices"]:
            raise ValueError(f"Line {lineno}: {field} {value!r} not in choices for {spec!r}")
        options[field] = value
    action = target.add_argument(*names, **options)
    if action.dest in command._defaults:
        raise ValueError(f"Line {lineno}: put the default on {spec!r}")
    for other in command._actions:
        if other is action or other.dest != action.dest:
            continue
        if isinstance(target, argparse._MutuallyExclusiveGroup) and other in target._group_actions:
            continue
        raise ValueError(f"Line {lineno}: repeated destination {action.dest!r}")

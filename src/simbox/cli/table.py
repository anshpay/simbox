"""Build ``argparse`` commands from a text table, one command or argument per line.

Command, at the start of the line: ``path words [+parent] [>dest] | help``. ``>dest`` says the
command has subcommands and where the chosen one is stored.

Argument, indented by two spaces: ``--name | help`` or ``name | help``. The name may be followed by
``!`` (switch), ``*`` (required option), ``[]`` (repeatable option) or, for a positional, ``?``,
``*`` or ``+``; then ``:int`` or ``:float``, ``={a|b}`` for choices and ``=value`` for a default.

A line starting with four spaces and ``|`` continues the help above it.
"""

from __future__ import annotations

import argparse
import re
from collections.abc import Mapping
from typing import Any

_ARGUMENT_RE = re.compile(
    r"(?P<names>[\w,-]+)(?P<mark>!|\*|\?|\+|\[\])?(?::(?P<type>int|float))?"
    r"(?:=\{(?P<choices>[^{}]+)\})?(?:=(?P<default>[^\s{}]+))?"
)
_TYPES: dict[str | None, type[int] | type[float] | type[str]] = {
    "int": int,
    "float": float,
    None: str,
}


def register_table(
    subparsers: argparse._SubParsersAction[Any],
    table: str,
    *,
    parents: Mapping[str, argparse.ArgumentParser],
) -> None:
    """Add every command of ``table`` below ``subparsers``."""
    groups: dict[tuple[str, ...], argparse._SubParsersAction[Any]] = {(): subparsers}
    for block in re.split(r"\n(?=\S)", table.replace("\n    |", "").strip()):
        first, *arguments = block.splitlines()
        head, _, help_text = first.partition(" | ")
        words = head.split()
        path = tuple(word for word in words if word[0] not in "+>")
        shared = [parents[word[1:]] for word in words if word[0] == "+"]
        command = groups[path[:-1]].add_parser(path[-1], parents=shared, help=help_text)
        for word in words:
            if word[0] == ">":
                groups[path] = command.add_subparsers(dest=word[1:], required=True)
        for argument in filter(None, arguments):
            spec, _, help_text = argument.partition(" | ")
            _add_argument(command, spec.strip(), help_text)


def _add_argument(command: argparse.ArgumentParser, spec: str, help_text: str) -> None:
    match = _ARGUMENT_RE.fullmatch(spec)
    if match is None:
        raise ValueError(f"Malformed argument {spec!r} for {command.prog!r}")
    names, mark = match["names"].split(","), match["mark"]
    convert = _TYPES[match["type"]]
    options: dict[str, Any] = {"help": help_text}
    if mark == "!":
        options["action"] = "store_true"
    elif mark == "[]":
        options.update(action="append", default=[])
    elif mark == "*" and names[0].startswith("-"):
        options["required"] = True
    elif mark:
        options["nargs"] = mark
    if match["type"]:
        options["type"] = convert
    if match["choices"]:
        options["choices"] = tuple(convert(choice) for choice in match["choices"].split("|"))
    if match["default"]:
        options["default"] = convert(match["default"])
    command.add_argument(*names, **options)

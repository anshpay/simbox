"""Every command, option and default, compared with a saved copy.

``docs/commands.md`` shows most of the help text. This also pins the rest of it, hidden commands and
options, defaults, value types, option conflicts, parsing rules and the order of everything.

After an intended change, run ``python tests/test_cli_surface.py`` and review the diff.
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from simbox.cli import build_parser

SAVED = Path(__file__).parent / "data" / "cli-surface.txt"


def _argument(action: argparse.Action) -> str:
    # Older 3.12 releases call these positionals required, though they accept nothing at all.
    positional_list = not action.option_strings and action.nargs in ("*", "...")
    facts: dict[str, Any] = {
        "action": type(action).__name__.strip("_").removesuffix("Action"),
        "dest": action.dest,
        "nargs": action.nargs,
        "const": repr(action.const),
        "default": repr(action.default),
        "type": action.type and getattr(action.type, "__name__", type(action.type).__name__),
        "metavar": action.metavar,
        "required": action.required and not positional_list,
        "help": action.help,
    }
    if action.choices is not None:
        facts["choices"] = [str(choice) for choice in action.choices]
    # Most facts are the argparse defaults, so leave those out to keep the file readable.
    kept = {k: v for k, v in facts.items() if v not in (None, False, "None") or k == "default"}
    text = re.sub(r" at 0x[0-9a-f]+", "", json.dumps(kept))
    return f"{'/'.join(action.option_strings) or action.dest} {text}"


def _settings(parser: argparse.ArgumentParser) -> dict[str, Any]:
    return {
        "class": type(parser).__name__,
        "exits_on_error": parser.exit_on_error,
        "prog": parser.prog,
        "usage": parser.usage,
        "description": parser.description,
        "epilog": parser.epilog,
        "formatter": parser.formatter_class.__name__,
        "abbreviations": parser.allow_abbrev,
        "prefix": parser.prefix_chars,
        "arguments_from_file": parser.fromfile_prefix_chars,
        "defaults": {name: repr(value) for name, value in sorted(parser._defaults.items())},
        "after_double_dash": getattr(parser, "double_dash_tail_dest", None),
    }


def _lines(parser: argparse.ArgumentParser, path: str) -> Iterator[str]:
    yield f"# {path}"
    yield from (f"{path}: {k} = {json.dumps(v)}" for k, v in _settings(parser).items() if v)
    children: list[tuple[str, argparse.ArgumentParser]] = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            facts = {k: getattr(action, k) for k in ("dest", "required", "metavar", "help")}
            yield f"{path}: subcommands {json.dumps(facts)}"
            summaries = {choice.dest: choice.help for choice in action._choices_actions}
            for name, child in action.choices.items():
                yield f"{path}: subcommand {name} {json.dumps(summaries.get(name, 'HIDDEN'))}"
                children.append((f"{path} {name}", child))
        else:
            yield f"{path}: {_argument(action)}"
    for section in parser._action_groups:
        if (title := section.title) not in ("positional arguments", "options"):
            members = [action.option_strings or action.dest for action in section._group_actions]
            yield f"{path}: section {json.dumps([title, section.description, members])}"
    for group in parser._mutually_exclusive_groups:
        names = [action.option_strings or [action.dest] for action in group._group_actions]
        yield f"{path}: only one of {json.dumps(names)} required={group.required}"
    for child_path, child in children:
        yield from _lines(child, child_path)


def render() -> str:
    parser = build_parser()
    return "\n".join([*_lines(parser, "simbox"), "# simbox --help", parser.format_help()])


def test_command_surface_matches_the_saved_copy() -> None:
    saved, now = SAVED.read_text(encoding="utf-8"), render()
    if now != saved:
        changes = difflib.unified_diff(
            saved.splitlines(), now.splitlines(), "saved", "now", lineterm="", n=0
        )
        pytest.fail(
            "The command line changed. If that is intended, run: "
            "python tests/test_cli_surface.py\n" + "\n".join(changes),
            pytrace=False,
        )


if __name__ == "__main__":
    SAVED.write_text(render(), encoding="utf-8")

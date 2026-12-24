"""Every command, option and default, compared with a saved copy.

``docs/commands.md`` already pins the help text. This pins what the help does not show: hidden
commands and options, defaults, value types, option conflicts and the order of everything.

After an intended change, run ``python tests/test_cli_surface.py`` and review the diff.
"""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from simbox.cli import build_parser

SAVED = Path(__file__).parent / "data" / "cli-surface.txt"


def _argument(action: argparse.Action) -> str:
    facts: dict[str, Any] = {
        "action": type(action).__name__.strip("_").removesuffix("Action"),
        "dest": action.dest,
        "nargs": action.nargs,
        "const": repr(action.const),
        "default": repr(action.default),
        "type": getattr(action.type, "__name__", None),
        "metavar": action.metavar,
        "required": action.required,
        "hidden": action.help == argparse.SUPPRESS,
    }
    if action.choices is not None:
        facts["choices"] = [str(choice) for choice in action.choices]
    # Most facts are the argparse defaults, so leave those out to keep the file readable.
    kept = {k: v for k, v in facts.items() if v not in (None, False, "None") or k == "default"}
    text = re.sub(r" at 0x[0-9a-f]+", "", json.dumps(kept))
    return f"{'/'.join(action.option_strings) or action.dest} {text}"


def _lines(parser: argparse.ArgumentParser, path: str) -> Iterator[str]:
    yield f"# {path} {json.dumps({k: repr(v) for k, v in sorted(parser._defaults.items())})}"
    children: list[tuple[str, argparse.ArgumentParser]] = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            shown = {choice.dest for choice in action._choices_actions}
            hidden = [name for name in action.choices if name not in shown]
            facts = {"dest": action.dest, "required": action.required, "hidden": hidden}
            yield f"{path}: subcommands {json.dumps(facts)}"
            children += [(f"{path} {name}", child) for name, child in action.choices.items()]
        else:
            yield f"{path}: {_argument(action)}"
    for group in parser._mutually_exclusive_groups:
        names = [action.option_strings or [action.dest] for action in group._group_actions]
        yield f"{path}: only one of {json.dumps(names)} required={group.required}"
    for child_path, child in children:
        yield from _lines(child, child_path)


def render() -> str:
    return "\n".join(_lines(build_parser(), "simbox")) + "\n"


def test_command_surface_matches_the_saved_copy() -> None:
    now, saved = render().splitlines(), SAVED.read_text(encoding="utf-8").splitlines()
    gone = [line for line in saved if line not in set(now)]
    new = [line for line in now if line not in set(saved)]
    assert (gone, new) == ([], []), "Command surface changed; see the top of this file."
    assert now == saved, "Commands or options are listed in a different order."


if __name__ == "__main__":
    SAVED.write_text(render(), encoding="utf-8")

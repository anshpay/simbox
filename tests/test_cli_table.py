"""Tests for the declarative CLI text-table parser builder."""

from __future__ import annotations

import argparse

import pytest

from simbox.cli.table import register_table


def _register(
    spec: str, *, parents: dict[str, argparse.ArgumentParser] | None = None
) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="simbox")
    sub = parser.add_subparsers(dest="command", required=True)
    register_table(sub, spec, parents=parents)
    return parser


@pytest.mark.parametrize(
    "bad_spec",
    [
        "host | Help.\n bad | One-space indent.",
        "host | Help.\n   bad | Three-space indent.",
        "host | Help.\n\t--opt | Tab indent.",
        "    | Continuation before any entry.",
        "host | Help.\n    |   ",
        "host without separator",
        "host |   ",
        "  --orphan | Argument before any command.",
        "host >bad-dest | Invalid subparser identifier.",
        "host >a >b | Duplicate subparser dest.",
        "host +missing | Unknown parent parser.",
        "host +json +json | Duplicate parent parser.",
        "host >sub extra | Path token after dest.",
        "host tune | Missing parent group.",
        "host | First.\nhost | Duplicate command.",
        "host | Help.\n  --flag!=x | Flag with default.",
        "host | Help.\n  --flag!:int | Flag with type.",
        "host | Help.\n  pos! | Flag on positional.",
        "host | Help.\n  pos[] | Repeatable positional.",
        "host | Help.\n  --opt[]=a | Repeatable with default.",
        "host | Help.\n  --opt*=a | Required option with default.",
        "host | Help.\n  --opt? | Positional nargs on option.",
        "host | Help.\n  pairs+=a | Plus positional with default.",
        "host | Help.\n  --opt:str | Unknown type converter.",
        "host | Help.\n  --opt:int=nope | Non-integer default.",
        "host | Help.\n  --opt={onlyone} | Single choice.",
        "host | Help.\n  --opt={a||b} | Empty choice item.",
        "host | Help.\n  --opt={a|b}=c | Default outside choices.",
        "host | Help.\n  --opt={unclosed | Unclosed choices.",
        "host | Help.\n  --opt:int={1|bad} | Non-integer choice.",
        "host | Help.\n  -ab | Invalid short option.",
        "host | Help.\n  123bad | Invalid positional name.",
    ],
)
def test_register_table_refuses_malformed_lines(bad_spec: str) -> None:
    json_parent = argparse.ArgumentParser(add_help=False)
    json_parent.add_argument("--json", action="store_true")
    with pytest.raises(ValueError, match=r"^line \d+:"):
        _register(bad_spec, parents={"json": json_parent})


def test_register_table_append_defaults_are_isolated() -> None:
    spec = "env | Env.\n  --grant[] | Grant permission."
    p1 = _register(spec)
    p2 = _register(spec)
    a1 = p1.parse_args(["env", "--grant", "a=1"])
    a1.grant.append("mutated")
    a2 = p1.parse_args(["env", "--grant", "b=2"])
    a3 = p2.parse_args(["env"])
    assert a2.grant == ["b=2"]
    assert a3.grant == []

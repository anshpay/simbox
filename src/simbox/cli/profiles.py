"""CLI registration and handler for ``simbox profiles``."""

from __future__ import annotations

import argparse
from typing import Any

from simbox.cli.common import print_json, resolve_attr
from simbox.cli.table import register_table
from simbox.errors import SimboxError

_PROFILES_TABLE = """
profiles >profiles_cmd | $top
profiles list +json | List available VM profiles.
profiles show +json | Show details of a VM profile.
  name | Profile name.
profiles presets +json | List modern Mac Retina/desktop display presets for macOS 26 & macOS 27
    | VMs.
"""


def register_profiles_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    register_table(subparsers, _PROFILES_TABLE, parents={"json": json_parent})


def handle_profiles_command(args: argparse.Namespace) -> int:
    from simbox.cli.formatting import (
        format_mac_display_presets,
        format_profile_detail,
        format_profile_table,
    )

    if args.profiles_cmd == "list":
        profiles = resolve_attr("list_profiles")()
        if args.json:
            print_json([p.to_dict() for p in profiles])
        else:
            print(format_profile_table(profiles))
        return 0
    if args.profiles_cmd == "show":
        profile = resolve_attr("get_profile")(args.name)
        if args.json:
            print_json(profile.to_dict())
        else:
            print(format_profile_detail(profile))
        return 0
    if args.profiles_cmd == "presets":
        mac_presets = resolve_attr("list_mac_display_presets")()
        if args.json:
            print_json([p.to_dict() for p in mac_presets])
        else:
            print(format_mac_display_presets(mac_presets))
        return 0
    raise SimboxError(f"Unhandled profiles subcommand: {args.profiles_cmd!r}")

"""CLI registration and handler for ``simbox profiles``."""

from __future__ import annotations

import argparse
from typing import Any

from simbox.cli.common import print_json, resolve_attr
from simbox.cli.formatting import (
    format_mac_display_presets,
    format_profile_detail,
    format_profile_table,
)
from simbox.errors import SimboxError


def register_profiles_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    profiles_parser = subparsers.add_parser("profiles", help="List built-in VM configurations.")
    profiles_sub = profiles_parser.add_subparsers(dest="profiles_cmd", required=True)

    profiles_sub.add_parser("list", parents=[json_parent], help="List available VM profiles.")

    profiles_show = profiles_sub.add_parser(
        "show", parents=[json_parent], help="Show details of a VM profile."
    )
    profiles_show.add_argument("name", help="Profile name.")

    profiles_sub.add_parser(
        "presets",
        parents=[json_parent],
        help="List modern Mac Retina/desktop display presets for macOS 26 & macOS 27 VMs.",
    )


def handle_profiles_command(args: argparse.Namespace) -> int:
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

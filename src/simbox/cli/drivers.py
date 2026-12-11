"""CLI registration and handler for ``simbox drivers``."""

from __future__ import annotations

import argparse
from typing import TYPE_CHECKING, Any

from simbox.cli.common import optional_cli_path, print_json, require_cli_path, resolve_attr
from simbox.cli.formatting import format_driver_artifacts, format_driver_manifest
from simbox.errors import DriverError, SimboxError
from simbox.paths import SimboxPaths

if TYPE_CHECKING:
    from simbox.config import SimboxConfig


def register_drivers_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    drivers_p = subparsers.add_parser(
        "drivers",
        help="Inspect and stage reims-vgpu macOS 27 hybrid guest driver overlays.",
    )
    drv_sub = drivers_p.add_subparsers(dest="drivers_cmd", required=True)

    drv_inspect = drv_sub.add_parser(
        "inspect",
        parents=[json_parent],
        help="List discovered reims-vgpu guest driver artifacts (.kext/.rom/.bundle).",
    )
    drv_inspect.add_argument(
        "--reims-src",
        default=None,
        help="Path to reims-vgpu source checkout (default: managed engine source dir).",
    )

    drv_stage = drv_sub.add_parser(
        "stage",
        parents=[json_parent],
        help="Stage a SHA-256 verified OpenCore driver overlay bundle + guest installer.",
    )
    drv_stage.add_argument(
        "--reims-src",
        default=None,
        help="Path to reims-vgpu source checkout (default: managed engine source dir).",
    )
    drv_stage.add_argument(
        "--out",
        required=True,
        help="Destination directory for staged overlay artifacts and installer script.",
    )


def handle_drivers_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    _ = config
    if args.drivers_cmd == "inspect":
        reims_src = optional_cli_path(args.reims_src, "--reims-src", err_cls=DriverError)
        src_dir = resolve_attr("resolve_reims_source_dir")(paths, reims_src)
        artifacts = resolve_attr("inspect_reims_guest_drivers")(src_dir)
        if args.json:
            print_json(
                {
                    "reims_src_dir": str(src_dir),
                    "artifacts": [a.to_dict() for a in artifacts],
                }
            )
        else:
            print(format_driver_artifacts(src_dir, artifacts))
        return 0

    if args.drivers_cmd == "stage":
        out_dir = require_cli_path(args.out, "--out", err_cls=DriverError)
        reims_src = optional_cli_path(args.reims_src, "--reims-src", err_cls=DriverError)
        manifest = resolve_attr("stage_hybrid_driver_overlay")(
            paths,
            out_dir,
            reims_src_dir=reims_src,
        )
        if args.json:
            print_json(manifest.to_dict())
        else:
            print(format_driver_manifest(out_dir.expanduser().resolve(), manifest))
        return 0

    raise SimboxError(f"Unhandled drivers subcommand: {args.drivers_cmd!r}")

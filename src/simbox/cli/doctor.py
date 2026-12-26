"""CLI registration and handler for ``simbox doctor``."""

from __future__ import annotations

import argparse
from typing import TYPE_CHECKING, Any

from simbox.cli.common import print_json, resolve_attr
from simbox.cli.table import register_table

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.paths import SimboxPaths

_DOCTOR_TABLE = """
doctor +json | $top
  --profile <NAME> | Validate disk space and resources against a specific VM profile.
"""


def register_doctor_parser(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    register_table(subparsers, _DOCTOR_TABLE, parents={"json": json_parent})


def handle_doctor_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    from simbox.config import resolve_option

    effective_profile = resolve_option(
        args.profile,
        env_var="SIMBOX_PROFILE",
        config_value=config.profile if config is not None else None,
        default=None,
    )
    report = resolve_attr("run_doctor")(paths, profile_name=effective_profile)
    if args.json:
        print_json(report.to_dict())
    else:
        print(resolve_attr("format_doctor_report")(report))
    return 0 if report.ok else 1

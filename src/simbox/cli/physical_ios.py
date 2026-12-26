"""Registration for explicit local device operations and the Mac export step."""

from __future__ import annotations

import argparse
from functools import partial
from typing import TYPE_CHECKING

from simbox.cli.common import print_json, require_cli_path
from simbox.cli.fabric_common import make_child_json_parent
from simbox.cli.table import add_arguments, build_table

if TYPE_CHECKING:
    from simbox.paths import SimboxPaths

_USB_INSTALL_SNIPPET = """
  --python | Absolute path of the isolated USB helper's Python.
  --bundle-id* | Exact application identifier without team prefix.
  --revision* | Full source commit from the trusted build.
  --ipa* | Unmodified development export.
  --sha256* | Digest supplied by the trusted build.
  ^mode* --confirm-install! | Allow a fresh install.
  ^mode* --dry-run! | Check the IPA without USB access.
"""

_PHYSICAL_IOS_TABLE = """
physical-ios +json >device_action | $top
physical-ios probe +child_json | Check the sole USB iPhone using an existing pairing. No setup
    | or app access.
  --python | Absolute path of the isolated USB helper's Python.
  --pin! | Save this target privately for installs.
physical-ios install +child_json | Install a new development IPA and check its installed build,
    | without launching.
  +usb_install
physical-ios run +child_json | Install, launch and check an app-generated marker via CoreDevice.
  +usb_install
physical-ios manual +child_json | Install and wait for the operator to open the test app
    | (shared Documents).
  +usb_install
physical-ios export +child_json apple_notice! | Archive and export a signed IPA on a prepared Mac
    | without uploading.
  --bundle-id* | Exact application identifier without team prefix.
  --revision* | Full source commit from the trusted build.
  --mac <USER@HOST> | Use a trusted Mac over SSH and retrieve the checked IPA.
  --project* | Tracked .xcodeproj in the current checkout.
  --scheme* | Shared application scheme.
  --team* | Apple Developer team ID.
  --profile* | Installed manual signing profile UUID.
  --method*={debugging|app-store-connect} | Select local device testing or App Store export.
  --dry-run! | Plan offline, without invoking Xcode.
"""


def register_physical_ios_parsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
    json_parent: argparse.ArgumentParser,
) -> None:
    build_table(
        subparsers,
        _PHYSICAL_IOS_TABLE,
        parents={"json": json_parent, "child_json": make_child_json_parent()},
        snippets={"usb_install": partial(add_arguments, table=_USB_INSTALL_SNIPPET)},
        allow_abbrev=False,
    )


def handle_physical_ios(paths: SimboxPaths, args: argparse.Namespace) -> int:
    action = args.device_action
    if action == "export":
        from simbox.fabric.ios.export import export_app

        result = export_app(
            paths.home,
            require_cli_path(args.project, "--project"),
            args.scheme,
            args.bundle_id,
            args.revision,
            args.team,
            args.profile,
            args.method,
            mac=args.mac,
            dry_run=args.dry_run,
        )
    else:
        from simbox.fabric.ios.usb import device_action

        python = require_cli_path(args.python, "--python") if args.python is not None else None
        if action == "probe":
            result = device_action(paths.home, action, python=python, pin=args.pin)
        else:
            result = device_action(
                paths.home,
                action,
                python=python,
                ipa=require_cli_path(args.ipa, "--ipa"),
                bundle=args.bundle_id,
                revision=args.revision,
                digest=args.sha256,
                confirm=args.confirm_install,
                dry_run=args.dry_run,
            )
    if args.json:
        print_json(result)
    else:
        for key, value in result.items():
            print(f"{key.replace('_', ' ')} = {value}")
    return 0 if result["ok"] else 1

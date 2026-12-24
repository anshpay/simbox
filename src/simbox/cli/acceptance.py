"""CLI for the explicitly targeted SimboxProbe and offline evidence matrix."""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path

from simbox.cli.common import print_json
from simbox.core.fs import atomic_write_json, read_bounded_regular_bytes
from simbox.errors import FabricError
from simbox.paths import SimboxPaths


def register_acceptance(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
    json_parent: argparse.ArgumentParser,
) -> None:
    parser = subparsers.add_parser(
        "acceptance",
        parents=[json_parent],
        allow_abbrev=False,
        help="Run one approved SimboxProbe target or summarize trusted receipts offline.",
    )
    parser.add_argument("--revision", required=True, help="Full lowercase Git revision.")
    parser.add_argument(
        "--receipt",
        type=Path,
        action="append",
        help="Trusted receipt to summarize. Repeat per backend.",
    )
    parser.add_argument(
        "--backend",
        help="Run a single approved backend. Omit for the offline matrix.",
        choices=(
            "linux-x86sim",
            "linux-kvm-vm",
            "mac-native",
            "physical-ios",
            "android",
        ),
    )
    parser.add_argument(
        "--app",
        type=Path,
        help="SimboxProbe simulator .app, Android APK or signed development IPA.",
    )
    parser.add_argument("--digest", help="Trusted Simbox CAS ID, or raw SHA-256 for a device IPA.")
    parser.add_argument("--bundle-id", help="Expected probe bundle or package ID.")
    parser.add_argument(
        "--device", help="Dedicated simulator, AVD or running VM name. Omit for pinned USB."
    )
    parser.add_argument("--guest-simulator", help="Booted simulator UUID inside the named VM.")
    parser.add_argument("--manual", action="store_true", help="Use the USB Documents challenge.")
    parser.add_argument(
        "--confirm-install",
        action="store_true",
        help="Allow install and launch. Simulators may be created or booted.",
    )


def _receipt_fields(pairs: list[tuple[str, object]]) -> dict[str, str]:
    fields: dict[str, str] = {}
    for key, value in pairs:
        if key in fields or not isinstance(value, str):
            raise ValueError("Expected unique string fields")
        fields[key] = value
    return fields


def handle_acceptance(paths: SimboxPaths, args: argparse.Namespace) -> int:
    from simbox.fabric.acceptance import ProbeTarget, acceptance_matrix, run_probe
    from simbox.fabric.models import BackendKind

    if args.backend is None:
        if (
            any(
                v is not None
                for v in (
                    args.app,
                    args.device,
                    args.digest,
                    args.bundle_id,
                    args.guest_simulator,
                )
            )
            or args.confirm_install
            or args.manual
        ):
            raise FabricError("Select a backend for probe options")
        if args.receipt and len(args.receipt) > 5:
            raise FabricError("Provide at most one receipt per backend")
        try:
            receipts = [
                json.loads(
                    read_bounded_regular_bytes(p, 8192).decode(), object_pairs_hook=_receipt_fields
                )
                for p in args.receipt or ()
            ]
            matrix = acceptance_matrix(args.revision, receipts)
        except (ValueError, TypeError, OSError, RecursionError) as exc:
            raise FabricError("Invalid acceptance receipt") from exc
        ok = all(row["status"] == "live" for row in matrix.values())
        print_json({"ok": ok, "revision": args.revision, "matrix": matrix})
        return 0 if ok else 1
    if args.receipt or not (args.app and args.digest and args.bundle_id and args.confirm_install):
        raise FabricError("Run separately with --app, --digest, --bundle-id and --confirm-install")
    target = ProbeTarget(
        BackendKind(args.backend),
        args.app,
        args.digest,
        args.bundle_id,
        args.device,
        args.guest_simulator,
        args.manual,
    )
    paths.home.mkdir(parents=True, mode=0o700, exist_ok=True)
    dest = Path(tempfile.mkdtemp(dir=paths.home, prefix="acceptance-")) / "receipt.json"
    result = run_probe(paths, args.revision, target, confirm=args.confirm_install)
    atomic_write_json(dest, result, mode=0o600)
    ok = result["status"] == "live"
    print_json({"ok": ok, "receipt": str(dest), "result": result})
    return 0 if ok else 1

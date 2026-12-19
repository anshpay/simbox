"""PEP 562 lazy CLI registration and handlers for ``simbox state``."""

from __future__ import annotations

import argparse
import sys
from typing import TYPE_CHECKING, Any

from simbox.cli.common import (
    optional_cli_path,
    parse_kv_pairs,
    print_output,
    require_cli_path,
    resolve_attr,
)
from simbox.cli.fabric_common import (
    add_remote_mesh_flags,
    build_optional_remote_client,
    emit_fabric_json,
    load_optional_spec,
    make_child_json_parent,
)
from simbox.core.fs import read_bounded_regular_bytes
from simbox.core.validate import strict_json_loads
from simbox.errors import FabricError
from simbox.paths import SimboxPaths

if TYPE_CHECKING:
    from simbox.config import SimboxConfig

_CHECKPOINT_WARNING = (
    "Simbox v0.1.5 and v0.1.6 reject checkpoints containing parent_sha256 and parent_state_id. "
    "Keep the original archive for rollback."
)
_BACKEND_CHOICES: tuple[str, ...] = ("linux-x86sim", "mac-native")
_MAX_DEFAULTS_JSON_BYTES = 4 * 1024 * 1024


def _add_node_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--spec", default=None, metavar="PATH", help="Path to simbox.toml.")
    parser.add_argument("--target-node", default=None, help="Pin execution to a specific node_id.")
    parser.add_argument(
        "--backend",
        action="append",
        choices=_BACKEND_CHOICES,
        default=[],
        help="Prefer a backend with app state capture and restore (repeatable).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="Operation timeout in seconds (default: 120.0).",
    )
    add_remote_mesh_flags(parser)


def register_state_parsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
    json_parent: argparse.ArgumentParser,
) -> None:
    """Register ``simbox state`` subcommands."""
    child_json = make_child_json_parent()
    state_p = subparsers.add_parser(
        "state",
        parents=[json_parent],
        allow_abbrev=False,
        help="Pack, verify, extract, fork, checkpoint, diff, capture, and restore "
        "portable .simstate fixtures.",
    )
    state_sub = state_p.add_subparsers(dest="state_cmd", required=True)

    pack_p = state_sub.add_parser(
        "pack",
        parents=[child_json],
        allow_abbrev=False,
        help="Pack app-container files, defaults, and permissions into a .simstate fixture.",
    )
    pack_p.add_argument("dest", help="Output .simstate archive path.")
    pack_p.add_argument("--name", required=True, help="Fixture name slug.")
    pack_p.add_argument("--bundle-id", required=True, help="Target app bundle identifier.")
    pack_p.add_argument("--platform", default="ios", help="Target platform (default: ios).")
    pack_p.add_argument(
        "--files-dir",
        default=None,
        metavar="DIR",
        help="Directory containing Documents/, Library/Preferences/, etc.",
    )
    pack_p.add_argument(
        "--defaults-json",
        default=None,
        metavar="PATH",
        help="Optional JSON file containing raw UserDefaults key/value pairs.",
    )
    pack_p.add_argument(
        "--encoded-defaults",
        action="store_true",
        default=False,
        help=(
            "Interpret --defaults-json as already-encoded Simbox plist marker JSON "
            "(for lossless data/date markers)."
        ),
    )
    pack_p.add_argument(
        "--permission",
        action="append",
        default=[],
        metavar="SERVICE=ACTION",
        help="TCC permission mapping (repeatable, e.g. photos=grant).",
    )
    pack_p.add_argument("--notes", default="", help="Optional fixture description.")
    pack_p.add_argument(
        "--no-redact",
        action="store_true",
        help="Disable automatic secret redaction on defaults/notes.",
    )

    insp_p = state_sub.add_parser(
        "inspect",
        parents=[child_json],
        allow_abbrev=False,
        help="Verify and display metadata for a .simstate fixture.",
    )
    insp_p.add_argument("state_file", help="Path to .simstate archive.")

    ver_p = state_sub.add_parser(
        "verify",
        parents=[child_json],
        allow_abbrev=False,
        help="Stream-verify SHA-256 integrity and safety limits of a .simstate fixture.",
    )
    ver_p.add_argument("state_file", help="Path to .simstate archive.")

    ext_p = state_sub.add_parser(
        "extract",
        parents=[child_json],
        allow_abbrev=False,
        help="Verify and atomically extract a .simstate fixture to a directory.",
    )
    ext_p.add_argument("state_file", help="Path to .simstate archive.")
    ext_p.add_argument("dest_dir", help="Destination directory.")
    ext_p.add_argument("--overwrite", action="store_true", help="Replace existing destination.")

    fork_p = state_sub.add_parser(
        "fork",
        parents=[child_json],
        allow_abbrev=False,
        help="Create a private writable workspace from a verified local .simstate fixture.",
    )
    fork_p.add_argument("state_file", help="Path to .simstate archive.")
    fork_p.add_argument(
        "--name", required=True, help="New workspace name under SIMBOX_HOME/state-forks."
    )
    fork_p.add_argument(
        "--parent-sha256", required=True, help="Expected lowercase SHA-256 of the archive bytes."
    )

    checkpoint = state_sub.add_parser(
        "checkpoint",
        description=_CHECKPOINT_WARNING,
        parents=[child_json],
        allow_abbrev=False,
        help="Save a writable fork without replacing existing files. " + _CHECKPOINT_WARNING,
    )
    checkpoint.add_argument("name", help="Workspace name under SIMBOX_HOME/state-forks.")
    checkpoint.add_argument("dest", help="New .simstate archive path outside state-forks.")
    checkpoint.add_argument("--parent", required=True, help="Original parent .simstate archive.")
    checkpoint.add_argument(
        "--parent-sha256", required=True, help="Trusted SHA-256 of the parent archive."
    )

    diff_p = state_sub.add_parser(
        "diff",
        aliases=["compare"],
        parents=[child_json],
        allow_abbrev=False,
        help="Compare two verified .simstate fixtures.",
    )
    diff_p.add_argument("left_state", help="Baseline .simstate archive.")
    diff_p.add_argument("right_state", help="Candidate .simstate archive.")

    diff_p.add_argument(
        "--require-identical",
        action="store_true",
        help="Exit 1 if fixture contents differ. Ignore names, state IDs and timestamps.",
    )

    cap_p = state_sub.add_parser(
        "capture",
        aliases=["save"],
        parents=[child_json],
        allow_abbrev=False,
        help="Capture live app state from a simulator/device into a .simstate fixture.",
    )
    cap_p.add_argument("device", help="Target simulator/device name.")
    cap_p.add_argument("bundle_id", help="Target app bundle identifier.")
    cap_p.add_argument("dest", help="Output .simstate archive path.")
    cap_p.add_argument("--name", default=None, help="Optional fixture name slug.")
    cap_p.add_argument("--platform", default="ios", help="Target platform (default: ios).")
    cap_p.add_argument(
        "--permission",
        action="append",
        default=[],
        metavar="SERVICE=ACTION",
        help="Additional TCC permission metadata to record (repeatable).",
    )
    cap_p.add_argument("--notes", default="", help="Optional fixture notes.")
    cap_p.add_argument(
        "--no-redact",
        action="store_true",
        help="Disable automatic secret redaction on captured defaults/notes.",
    )
    _add_node_flags(cap_p)

    rest_p = state_sub.add_parser(
        "restore",
        parents=[child_json],
        allow_abbrev=False,
        help="Verify and restore a .simstate fixture onto a target simulator/device.",
    )
    rest_p.add_argument("state_file", help="Path to .simstate archive.")
    rest_p.add_argument("device", help="Target simulator/device name.")
    rest_p.add_argument(
        "--bundle-id",
        default=None,
        help="Optional bundle_id assertion (must match fixture bundle_id).",
    )
    rest_p.add_argument(
        "--strict-permissions",
        action="store_true",
        help="Fail closed when the target backend cannot apply fixture TCC permissions.",
    )
    _add_node_flags(rest_p)


def handle_state_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    """Handle ``simbox state`` subcommands."""
    _ = config
    cmd = args.state_cmd
    want_json = bool(getattr(args, "json", False))

    if cmd == "pack":
        dest = require_cli_path(args.dest, "dest", err_cls=FabricError)
        files_dir = optional_cli_path(args.files_dir, "--files-dir", err_cls=FabricError)
        defaults: dict[str, Any] = {}
        if args.defaults_json is not None:
            def_path = require_cli_path(args.defaults_json, "--defaults-json", err_cls=FabricError)
            try:
                raw_bytes = read_bounded_regular_bytes(def_path, _MAX_DEFAULTS_JSON_BYTES)
            except OSError as exc:
                raise FabricError(f"Failed to read {def_path}: {exc}") from exc
            try:
                parsed = strict_json_loads(raw_bytes.decode("utf-8"))
            except RecursionError as exc:
                raise FabricError(
                    "Defaults JSON exceeds maximum nesting depth",
                    hint="Flatten nested structures in --defaults-json to 32 levels or fewer.",
                ) from exc
            except (UnicodeDecodeError, ValueError) as exc:
                raise FabricError(f"Invalid JSON in {def_path}: {exc}") from exc
            if not isinstance(parsed, dict):
                raise FabricError("--defaults-json must contain a JSON object")
            defaults = parsed
        perms = parse_kv_pairs(args.permission or [])
        fixture = resolve_attr("create_simstate")(
            dest,
            name=args.name,
            bundle_id=args.bundle_id,
            platform=args.platform,
            files_dir=files_dir,
            defaults=defaults,
            defaults_encoded=bool(getattr(args, "encoded_defaults", False)),
            permissions=perms,
            notes=args.notes,
            redact=not bool(args.no_redact),
        )
        if want_json:
            emit_fabric_json(
                {"ok": True, "path": str(dest), "fixture": fixture.to_dict()}, domain="state"
            )
        else:
            print_output(
                f"Packed .simstate {fixture.state_id} ({len(fixture.member_hashes)} file(s), "
                f"redacted={fixture.redacted}) -> {dest}"
            )
        return 0

    if cmd in ("inspect", "verify"):
        src = require_cli_path(args.state_file, "state_file", err_cls=FabricError)
        fixture = resolve_attr("load_simstate")(src)
        if want_json:
            emit_fabric_json(
                {"ok": True, "verified": True, "path": str(src), "fixture": fixture.to_dict()},
                domain="state",
            )
        else:
            print_output(
                f"Verified .simstate {fixture.state_id}: name={fixture.name} "
                f"bundle_id={fixture.bundle_id} platform={fixture.platform} "
                f"files={len(fixture.member_hashes)} defaults={len(fixture.defaults)} "
                f"permissions={len(fixture.permissions)} redacted={fixture.redacted}"
            )
        return 0

    if cmd == "extract":
        src = require_cli_path(args.state_file, "state_file", err_cls=FabricError)
        dest_dir = require_cli_path(args.dest_dir, "dest_dir", err_cls=FabricError)
        fixture = resolve_attr("extract_simstate")(src, dest_dir, overwrite=bool(args.overwrite))
        if want_json:
            emit_fabric_json(
                {
                    "ok": True,
                    "path": str(src),
                    "dest_dir": str(dest_dir),
                    "fixture": fixture.to_dict(),
                },
                domain="state",
            )
        else:
            print_output(
                f"Extracted .simstate {fixture.state_id} ({len(fixture.member_hashes)} file(s)) "
                f"-> {dest_dir}"
            )
        return 0

    if cmd == "fork":
        fork = resolve_attr("fork_simstate")(
            paths,
            require_cli_path(args.state_file, "state_file", err_cls=FabricError),
            name=args.name,
            parent_sha256=args.parent_sha256,
        )
        if want_json:
            emit_fabric_json({"ok": True, **fork.to_dict()}, domain="state")
        else:
            print_output(f"Forked .simstate {fork.parent_state_id} -> {fork.workspace}")
        return 0

    if cmd == "checkpoint":
        print(f"Warning: {_CHECKPOINT_WARNING}", file=sys.stderr, flush=True)
        fixture = resolve_attr("checkpoint_simstate")(
            paths,
            require_cli_path(args.dest, "dest", err_cls=FabricError),
            name=args.name,
            parent=require_cli_path(args.parent, "parent", err_cls=FabricError),
            parent_sha256=args.parent_sha256,
        )
        if want_json:
            emit_fabric_json(
                {
                    "ok": True,
                    "state_id": fixture.state_id,
                    "warnings": [_CHECKPOINT_WARNING],
                    "parent_state_id": fixture.parent_state_id,
                    "parent_sha256": fixture.parent_sha256,
                    "dest": str(args.dest),
                },
                domain="state",
            )
        else:
            print_output(f"Checkpointed {args.name} as {fixture.state_id} -> {args.dest}")
        return 0

    if cmd in ("diff", "compare"):
        left = require_cli_path(args.left_state, "left_state", err_cls=FabricError)
        right = require_cli_path(args.right_state, "right_state", err_cls=FabricError)
        diff = resolve_attr("diff_simstates")(left, right)
        mismatch = args.require_identical and not diff.identical
        if want_json:
            payload = {"ok": not mismatch, "diff": diff.to_dict()}
            if mismatch:
                payload.update(type="StateMismatch", error="Verified fixture contents differ")
            emit_fabric_json(payload, domain="state")
        else:
            status = "identical" if diff.identical else "changed"
            summary_parts = [
                f"Simstate diff ({status}): +{len(diff.added_files)} -{len(diff.removed_files)} "
                f"~{len(diff.modified_files)} files",
                f"+{len(diff.defaults_added)} -{len(diff.defaults_removed)} "
                f"~{len(diff.defaults_changed)} defaults",
                f"{len(diff.permissions_changed)} permission change(s)",
            ]
            if diff.bundle_id_changed:
                summary_parts.append(
                    f"bundle_id changed ({diff.left_bundle_id} -> {diff.right_bundle_id})"
                )
            if diff.platform_changed:
                summary_parts.append("platform changed")
            if diff.keychain_stubs_changed:
                summary_parts.append(f"{len(diff.keychain_stubs_changed)} keychain stub change(s)")
            print_output("; ".join(summary_parts) + ".")
        return 1 if mismatch else 0

    if cmd in ("capture", "save"):
        spec, _ = load_optional_spec(getattr(args, "spec", None))
        remote_client = build_optional_remote_client(args)
        backend_enum = resolve_attr("BackendKind")
        preferred_backends = tuple(backend_enum(b) for b in (args.backend or []))
        perms = parse_kv_pairs(args.permission or [])
        result = resolve_attr("capture_device_state")(
            paths,
            device_name=args.device,
            bundle_id=args.bundle_id,
            dest_path=require_cli_path(args.dest, "dest", err_cls=FabricError),
            name=args.name,
            platform=args.platform,
            permissions=perms,
            notes=args.notes,
            redact=not bool(args.no_redact),
            spec=spec,
            remote_client=remote_client,
            target_node_id=args.target_node,
            preferred_backends=preferred_backends,
            timeout_seconds=float(args.timeout),
        )
        if want_json:
            emit_fabric_json(result.to_dict(), domain="state")
        else:
            lines = [result.detail, *(f"  warning: {w}" for w in result.warnings)]
            print_output("\n".join(lines))
        return 0 if result.ok else 1

    if cmd == "restore":
        spec, _ = load_optional_spec(getattr(args, "spec", None))
        remote_client = build_optional_remote_client(args)
        backend_enum = resolve_attr("BackendKind")
        preferred_backends = tuple(backend_enum(b) for b in (args.backend or []))
        result = resolve_attr("restore_device_state")(
            paths,
            state_path=require_cli_path(args.state_file, "state_file", err_cls=FabricError),
            device_name=args.device,
            bundle_id=args.bundle_id,
            strict_permissions=bool(args.strict_permissions),
            spec=spec,
            remote_client=remote_client,
            target_node_id=args.target_node,
            preferred_backends=preferred_backends,
            timeout_seconds=float(args.timeout),
        )
        if want_json:
            emit_fabric_json(result.to_dict(), domain="state")
        else:
            lines = [result.detail, *(f"  warning: {w}" for w in result.warnings)]
            print_output("\n".join(lines))
        return 0 if result.ok else 1

    raise FabricError(f"Unknown state subcommand: {cmd!r}")


__all__ = [
    "handle_state_command",
    "register_state_parsers",
]

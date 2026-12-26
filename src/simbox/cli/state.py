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
from simbox.cli.table import build_table
from simbox.errors import FabricError

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.paths import SimboxPaths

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


_STATE_TABLE = f"""
state +json >state_cmd | $top
state pack +child_json | Pack app-container files, defaults, and permissions into a .simstate
    | fixture.
  dest | Output .simstate archive path.
  --name* | Fixture name slug.
  --bundle-id* | Target app bundle identifier.
  --platform=ios | Target platform (default: ios).
  --files-dir <DIR> | Directory containing Documents/, Library/Preferences/, etc.
  --defaults-json <PATH> | Optional JSON file containing raw UserDefaults key/value pairs.
  --encoded-defaults! | Interpret --defaults-json as already-encoded Simbox plist marker JSON
    | (for lossless data/date markers).
  --permission[] <SERVICE=ACTION> | TCC permission mapping (repeatable, e.g. photos=grant).
  --notes="" | Optional fixture description.
  --no-redact! | Disable automatic secret redaction on defaults/notes.
state inspect +child_json | Verify and display metadata for a .simstate fixture.
  state_file | Path to .simstate archive.
state verify +child_json | Stream-verify SHA-256 integrity and safety limits of a .simstate
    | fixture.
  state_file | Path to .simstate archive.
state extract +child_json | Verify and atomically extract a .simstate fixture to a directory.
  state_file | Path to .simstate archive.
  dest_dir | Destination directory.
  --overwrite! | Replace existing destination.
state fork +child_json | Create a private writable workspace from a verified local .simstate
    | fixture.
  state_file | Path to .simstate archive.
  --name* | New workspace name under SIMBOX_HOME/state-forks.
  --parent-sha256* | Expected lowercase SHA-256 of the archive bytes.
state checkpoint +child_json | Save a writable fork without replacing existing files.
    | {_CHECKPOINT_WARNING}
  name | Workspace name under SIMBOX_HOME/state-forks.
  dest | New .simstate archive path outside state-forks.
  --parent* | Original parent .simstate archive.
  --parent-sha256* | Trusted SHA-256 of the parent archive.
state diff +child_json | Compare two verified .simstate fixtures.
  left_state | Baseline .simstate archive.
  right_state | Candidate .simstate archive.
  --require-identical! | Exit 1 if fixture contents differ. Ignore names, state IDs and
    | timestamps.
state capture +child_json | Capture live app state from a simulator/device into a .simstate
    | fixture.
  device | Target simulator/device name.
  bundle_id | Target app bundle identifier.
  dest | Output .simstate archive path.
  --name | Optional fixture name slug.
  --platform=ios | Target platform (default: ios).
  --permission[] <SERVICE=ACTION> | Additional TCC permission metadata to record (repeatable).
  --notes="" | Optional fixture notes.
  --no-redact! | Disable automatic secret redaction on captured defaults/notes.
  +node
state restore +child_json | Verify and restore a .simstate fixture onto a target
    | simulator/device.
  state_file | Path to .simstate archive.
  device | Target simulator/device name.
  --bundle-id | Optional bundle_id assertion (must match fixture bundle_id).
  --strict-permissions! | Fail closed when the target backend cannot apply fixture TCC
    | permissions.
  +node
"""


def register_state_parsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
    json_parent: argparse.ArgumentParser,
) -> None:
    """Register ``simbox state`` subcommands."""
    parsers = build_table(
        subparsers,
        _STATE_TABLE,
        parents={"json": json_parent, "child_json": make_child_json_parent()},
        snippets={"node": _add_node_flags},
        allow_abbrev=False,
    )
    parsers[("state", "checkpoint")].description = _CHECKPOINT_WARNING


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
            from simbox.core.fs import read_bounded_regular_bytes
            from simbox.core.validate import strict_json_loads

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

    if cmd == "diff":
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

    if cmd == "capture":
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

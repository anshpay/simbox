"""CLI registration and handlers for ``simbox fabric``, ``simbox up``, and ``simbox down``."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.cli.common import (
    TOP_HELP,
    emit_result,
    format_columns,
    optional_cli_path,
    print_json,
    require_cli_path,
    resolve_attr,
)
from simbox.cli.fabric_common import AUTH_ENV_VAR, validate_env_name
from simbox.cli.table import build_table
from simbox.errors import FabricError, SimboxError

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.fabric.drivers.remote_mesh import RemoteMeshClient
    from simbox.fabric.models import (
        ArtifactManifest,
        BackendKind,
        NodeCapabilityManifest,
        SimboxProjectSpec,
        TopologyApplyResult,
    )
    from simbox.fabric.warm_pool import WarmPoolActionResult, WarmPoolSnapshot
    from simbox.paths import SimboxPaths


def _emit_json(payload: Any) -> None:
    """Emit JSON output, translating ValueError/TypeError into structured FabricError."""
    try:
        print_json(payload)
    except FabricError:
        raise
    except (SimboxError, ValueError, TypeError) as exc:
        raise FabricError(
            f"Failed to serialize fabric command output as JSON: {exc}",
            hint=(
                "Inspect persisted fabric state or driver results for non-finite or invalid values."
            ),
        ) from exc


def _emit(use_json: bool, payload: Any, text: Any) -> None:
    emit_result(use_json, payload, text, output=True, json_emitter=_emit_json)


def _optional_non_empty_str(raw: str | None, flag_name: str) -> str | None:
    if raw is None:
        return None
    if not raw or not raw.strip():
        raise FabricError(
            f"Invalid {flag_name} value: cannot be empty",
            hint=f"Provide a non-empty value for {flag_name}.",
        )
    return raw


def _require_non_empty_str(raw: str, label: str) -> str:
    if not raw or not raw.strip():
        raise FabricError(
            f"Invalid {label}: cannot be empty",
            hint=f"Provide a non-empty value for {label}.",
        )
    return raw


def _parse_cli_enum(raw: str, label: str, enum_attr: str) -> Any:
    clean = _require_non_empty_str(raw, label)
    enum_cls = resolve_attr(enum_attr)
    try:
        return enum_cls(clean)
    except ValueError as exc:
        allowed = ", ".join(member.value for member in enum_cls)
        raise FabricError(
            f"Invalid {label} {clean!r}; expected one of: {allowed}",
            hint=f"Choose one of: {allowed}.",
        ) from exc


def _load_optional_spec(spec_path: Path | None) -> SimboxProjectSpec:
    """Load an explicit spec path, discover ``simbox.toml``, or return a default spec."""
    target = spec_path if spec_path is not None else resolve_attr("discover_project_spec")()
    if target is not None:
        spec: SimboxProjectSpec = resolve_attr("load_project_spec")(target)
        return spec
    default_spec: SimboxProjectSpec = resolve_attr("SimboxProjectSpec")()
    return default_spec


def _format_validate_summary(spec: SimboxProjectSpec, warnings: list[str]) -> str:
    def _names(items: Any) -> str:
        return ", ".join(item.name for item in items) or "none"

    lines = [
        f"Valid simbox.toml: {spec.source_path or 'simbox.toml'}",
        f"Project:    {spec.project_name} (schema v{spec.schema_version})",
        f"Devices:    {len(spec.devices)} ({_names(spec.devices)})",
        f"Nodes:      {len(spec.nodes)} ({_names(spec.nodes)})",
        f"Sweeps:     {len(spec.sweeps)} ({_names(spec.sweeps)})",
        f"Workflows:  {len(spec.workflows)} ({_names(spec.workflows)})",
    ]
    if warnings:
        lines.extend(["Warnings:", *(f"  - {warning}" for warning in warnings)])
    return "\n".join(lines)


def _format_nodes_table(manifests: list[NodeCapabilityManifest]) -> str:
    if not manifests:
        return "No fabric nodes discovered."
    headers = ("NODE", "BACKEND", "PROVENANCE", "STATUS", "ARCH", "GPU", "LABELS")
    rows = [
        (
            n.node_id,
            n.backend.value,
            n.provenance.value,
            n.status.value,
            f"{n.host_os}/{n.host_arch}",
            n.gpu_name
            if (n.gpu_available and n.gpu_name)
            else ("yes" if n.gpu_available else "no"),
            ",".join(n.labels) if n.labels else "-",
        )
        for n in manifests
    ]
    lines = format_columns(headers, rows)
    warn_lines = [f"  - [{n.node_id}] {w}" for n in manifests for w in n.warnings]
    if warn_lines:
        lines.extend(["Warnings:", *warn_lines])
    return "\n".join(lines)


def _format_route_explanation(step_value: str, explanation: dict[str, Any]) -> str:
    lines = [
        f"Step:       {step_value}",
        f"Policy:     {explanation.get('policy_rule', 'unknown')}",
    ]
    if explanation.get("matched"):
        lines.append(
            f"Selected:   {explanation['selected_node_id']} (score={explanation['score']})"
        )
        reasons = explanation.get("reasons") or []
        if reasons:
            lines.extend(["Reasons:", *(f"  + {reason}" for reason in reasons)])
    else:
        lines.append("Selected:   none")
        if explanation.get("error"):
            lines.append(f"Error:      {explanation['error']}")
        if explanation.get("hint"):
            lines.append(f"Hint:       {explanation['hint']}")
    rejected = explanation.get("rejected_nodes") or []
    if rejected:
        lines.append("Rejected:")
        lines.extend(
            f"  - {item[0]}: {item[1]}"
            for item in rejected
            if isinstance(item, (list, tuple)) and len(item) == 2
        )
    return "\n".join(lines)


def _format_artifact_manifest(
    manifest: ArtifactManifest,
    *,
    stored: bool,
    stored_path: str | None = None,
) -> str:
    stored_text = (
        f"yes ({stored_path})" if (stored and stored_path) else ("yes" if stored else "no")
    )
    return "\n".join(
        [
            f"Artifact ID: {manifest.artifact_id}",
            f"Name:        {manifest.name}",
            f"Kind:        {manifest.kind}",
            f"Bundle ID:   {manifest.bundle_id or '-'}",
            f"Arch:        {manifest.arch or '-'}",
            f"Files:       {manifest.file_count}",
            f"Total bytes: {manifest.total_bytes}",
            f"Stored:      {stored_text}",
        ]
    )


def _format_artifact_list(manifests: list[ArtifactManifest]) -> str:
    if not manifests:
        return "No stored artifacts."
    headers = ("ARTIFACT_ID", "KIND", "NAME", "ARCH", "FILES", "BYTES", "CREATED_AT")
    rows = [
        (
            m.artifact_id,
            m.kind,
            m.name,
            m.arch or "-",
            str(m.file_count),
            str(m.total_bytes),
            m.created_at or "-",
        )
        for m in manifests
    ]
    return "\n".join(format_columns(headers, rows))


def _format_project_state(
    info: dict[str, Any], default_name: str, *, legacy: bool = False
) -> list[str]:
    lines = [
        f"Project:    {info.get('project_name', default_name)}",
        f"Status:     {info.get('status', 'unknown')}",
    ]
    if info.get("updated_at"):
        lines.append(f"Updated:    {info['updated_at']}")
    if info.get("source_path"):
        lines.append(f"Source:     {info['source_path']}")
    devices = info.get("devices")
    if legacy:
        if not isinstance(devices, dict) or not devices:
            return [*lines, "Devices:    0"]
        lines.append(f"Devices:    {len(devices)}")
        for dev_name, dev in devices.items():
            if isinstance(dev, dict):
                lines.append(
                    f"  - {dev_name}: {dev.get('state', 'unknown')} "
                    f"({dev.get('platform', '?')}/{dev.get('preset', '?')} "
                    f"on {dev.get('node_id', '?')} via {dev.get('backend', '?')})"
                )
            else:
                lines.append(f"  - {dev_name}: {dev}")
        return lines
    if not isinstance(devices, list) or not devices:
        return [*lines, "Devices:    0"]
    lines.append(f"Devices:    {len(devices)}")
    for dev in devices:
        if isinstance(dev, dict):
            dev_name = dev.get("device_name", "?")
            dev_id = dev.get("device_id", dev_name)
            suffix = f" [id={dev_id}]" if dev_id and dev_id != dev_name else ""
            lines.append(
                f"  - {dev_name}{suffix}: {dev.get('state', 'unknown')} "
                f"({dev.get('platform', '?')}/{dev.get('preset', '?')} "
                f"on {dev.get('node_id', '?')} via {dev.get('backend', '?')})"
            )
        else:
            lines.append(f"  - {dev}")
    return lines


def _format_topology_status(state: dict[str, Any]) -> str:
    if not state:
        return "No active fabric topology state found."
    projects = state.get("projects")
    if isinstance(projects, dict):
        if not projects:
            lines = ["Status:     stopped", "Projects:   0"]
            if state.get("updated_at"):
                lines.append(f"Updated:    {state['updated_at']}")
            return "\n".join(lines)
        blocks = [
            "\n".join(_format_project_state(proj_info, proj_name))
            if isinstance(proj_info, dict)
            else f"Project:    {proj_name}: {proj_info}"
            for proj_name, proj_info in projects.items()
        ]
        return "\n\n".join(blocks)
    return "\n".join(_format_project_state(state, "unknown", legacy=True))


def _format_topology_apply(verb: str, result: TopologyApplyResult) -> str:
    mode = " (dry-run)" if result.dry_run else ""
    status = "OK" if result.ok else "FAILED"
    lines = [f"Topology {verb}{mode}: {result.project_name} [{status}]"]
    if result.plan.actions:
        lines.append("Plan:")
        lines.extend(
            f"  - [{a.action}] {a.device_name} -> {a.node_id} ({a.backend.value}): {a.reason}"
            for a in result.plan.actions
        )
    else:
        lines.append("Plan:       (no actions)")
    if result.results:
        lines.append("Results:")
        lines.extend(
            f"  - [{'OK' if r.ok else 'FAIL'}] {r.action} {r.device or '-'} "
            f"on {r.node_id}{f': {r.detail}' if r.detail else ''}"
            for r in result.results
        )
    if result.plan.warnings:
        lines.extend(["Warnings:", *(f"  - {w}" for w in result.plan.warnings)])
    if result.errors:
        lines.extend(["Errors:", *(f"  - {e}" for e in result.errors)])
    return "\n".join(lines)


def _add_mesh_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--console-url",
        "--console",
        metavar="URL",
        help="Include enrolled mesh workers from this console.",
    )
    parser.add_argument(
        "--token-env",
        default=AUTH_ENV_VAR,
        help="Console token environment variable (default SIMBOX_AUTH_TOKEN, '-' for stdin).",
    )
    parser.add_argument(
        "--mesh-timeout",
        type=float,
        default=30.0,
        help="Mesh client timeout in seconds (default 30).",
    )


_TOPOLOGY_TABLE = """
up +json | $top
  +mesh
  --spec <PATH> | Path to simbox.toml (defaults to upward discovery from CWD).
  --dry-run! | Compute and display the topology plan without mutating drivers or state.
  --no-rollback! | Disable best-effort rollback of newly booted devices on mid-apply errors.
down +json | $top
  +mesh
  --spec <PATH> | Path to simbox.toml (defaults to upward discovery from CWD).
  --dry-run! | Preview teardown actions without stopping devices or modifying state.
"""

_FABRIC_TABLE = """
plan +json | Preview topology placement without mutating devices or state.
  --spec <PATH> | Path to simbox.toml.
  +mesh
init +json | Scaffold a starter simbox.toml project specification.
  --output <PATH> | Output path for simbox.toml (default: ./simbox.toml).
  --name <PROJECT> | Project identifier slug (default: my-apple-app).
  --no-mac-node! | Omit the starter local-mac node entry.
  --no-duo! | Omit the foldable iPhone Duo target device and posture sweep.
  --force! | Overwrite an existing simbox.toml file.
validate +json | Load and validate a simbox.toml project specification.
  --spec <PATH> | Path to simbox.toml (defaults to upward discovery from CWD).
nodes +json | Probe local built-in drivers and list configured fabric nodes.
  +mesh
  --spec <PATH> | Optional path to simbox.toml to merge configured [nodes].
route +json | Explain and evaluate policy and capability routing for a workflow step.
  step | Workflow step kind (e.g. dev-run, build, test, xctest, sign, release, verify, boot).
  --platform <PLATFORM> | Required target platform (e.g. ios, macos, watchos).
  --runtime <RUNTIME> | Required runtime version or identifier.
  --arch <ARCH> | Required host CPU architecture (e.g. x86_64, arm64, aarch64).
  --gpu! | Require GPU acceleration on the selected node.
  --prefer[] <BACKEND> | Preferred backend identifier (repeatable in priority order).
  --require-backend[] <BACKEND> | Required backend identifier
    | (hard eligibility filter; repeatable).
  --label[] <LABEL> | Required node label (repeatable).
  --exclude[] <NODE> | Node ID to exclude from candidate selection (repeatable).
  --spec <PATH> | Optional path to simbox.toml for [policy] and [nodes].
artifact >artifact_cmd | Fingerprint, store, list, and verify content-addressed build/test
    | artifacts.
artifact hash +json | Compute a deterministic SHA-256 manifest for a file, bundle, or directory.
  path | Path to an .app, .xctestrun, .apk, .ipa, file, or dir.
  --kind <KIND> | Explicit artifact kind (app-bundle, xctestrun, apk, ipa, file, directory).
  --store! | Store the fingerprinted artifact in the local content-addressed store.
artifact list +json | List stored content-addressed artifacts.
artifact verify +json | Verify a stored artifact's integrity against its SHA-256 manifest.
  artifact_id | 64-character lowercase hex SHA-256 artifact ID.
status +json | Show persisted active fabric topology state.
  +mesh
pool >pool_cmd | Inspect and control the cross-process device warm pool
    | (freeze/standby/Quick Boot).
pool status +json | List warm pool slots and active lease/pending states.
  --backend <BACKEND> | Optional backend filter
    | (e.g. linux-x86sim, linux-kvm-vm, mac-native, android).
pool warm +json | Warm (thaw/wake/boot) a device slot in the local warm pool.
  device | Device or VM name.
  --backend* <BACKEND> | Target backend (linux-x86sim, linux-kvm-vm, mac-native, android).
  --preset <PRESET> | Optional device/VM preset if cold creation is required.
  --lease-owner <OWNER> | Optional lease owner identifier to hold on the warmed slot.
  --lease-ttl:int <SECONDS> | Optional lease TTL in seconds (used with --lease-owner).
  --dry-run! | Preview the warm transition without executing backend mutations.
pool cool +json | Cool (freeze/standby/Quick Boot stop) an unleased warm pool slot.
  device | Device or VM name.
  --backend* <BACKEND> | Target backend (linux-x86sim, linux-kvm-vm, mac-native, android).
  --allow-stop! | Allow shutting down mac-native slots.
  --dry-run! | Preview the cool transition without executing backend mutations.
pool acquire +json | Acquire an exclusive lease on a warm pool slot (optionally warming it).
  device | Device or VM name.
  --backend* <BACKEND> | Target backend.
  --owner* <OWNER> | Lease owner identifier.
  --ttl:int=300 <SECONDS> | Lease TTL in seconds (default: 300).
  --preset <PRESET> | Optional device/VM preset.
  --no-auto-warm! | Acquire lease metadata without warming the device.
  --dry-run! | Preview lease acquisition without mutating pool state.
pool release +json | Release an active warm pool slot lease (optionally cooling afterward).
  device | Device or VM name.
  --backend* <BACKEND> | Target backend.
  --lease-id <LEASE_ID> | Expected lease ID to release.
  --owner <OWNER> | Expected lease owner.
  --force! | Force-release the slot lease regardless of owner or lease ID.
  --cool-after! | Cool the slot immediately after releasing the lease.
  --allow-stop! | Allow shutting down mac-native when used with --cool-after.
pool reconcile +json | Reconcile pending warm pool transitions and expired leases against live
    | drivers.
  --backend[] <BACKEND> | Optional backend filter (repeatable).
"""


def _mesh_client(args: argparse.Namespace) -> RemoteMeshClient | None:
    url = _optional_non_empty_str(args.console_url, "--console-url")
    if url is None:
        return None
    name = validate_env_name(args.token_env, "--token-env", allow_dash=True)
    if name == "-":
        if sys.stdin is None:
            raise FabricError("Cannot read console token without stdin")
        try:
            token = sys.stdin.readline(512).strip()
        except (OSError, ValueError) as exc:
            raise FabricError("Cannot read console token from stdin") from exc
    else:
        token = os.environ.get(name, "").strip()
    if not token:
        raise FabricError(
            "Missing console bearer token",
            hint="Set the variable named by --token-env or use --token-env - for stdin.",
        )
    client: RemoteMeshClient = resolve_attr("RemoteMeshClient")(
        url.strip(), token, timeout=args.mesh_timeout
    )
    return client


def register_fabric_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    """Register ``simbox fabric ...`` CLI subcommands."""
    fabric_p = subparsers.add_parser("fabric", help=TOP_HELP["fabric"])
    fabric_sub = fabric_p.add_subparsers(dest="fabric_cmd", required=True)
    register_topology_parsers(fabric_sub, json_parent)
    build_table(
        fabric_sub,
        _FABRIC_TABLE,
        parents={"json": json_parent},
        snippets={"mesh": _add_mesh_flags},
    )


def register_topology_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    """Register top-level ``simbox up`` and ``simbox down`` declarative topology commands."""
    build_table(
        subparsers,
        _TOPOLOGY_TABLE,
        parents={"json": json_parent},
        snippets={"mesh": _add_mesh_flags},
    )


def _handle_fabric_init(args: argparse.Namespace) -> int:
    output_path = optional_cli_path(args.output, "--output", err_cls=FabricError)
    target = output_path if output_path is not None else Path("simbox.toml")
    project_name = (
        "my-apple-app" if args.name is None else _require_non_empty_str(args.name, "--name")
    )
    written: Path = resolve_attr("init_project_spec")(
        target,
        project_name=project_name,
        force=bool(args.force),
        include_mac_node=not bool(args.no_mac_node),
        include_duo=not bool(args.no_duo),
    )
    text_lines = [f"Created {written} (project: {project_name})"]
    if args.output is None:
        text_lines.append("Run 'simbox workflow run verify-pr' to check the project offline.")
    _emit(
        args.json,
        {"ok": True, "path": str(written), "project_name": project_name},
        "\n".join(text_lines),
    )
    return 0


def _handle_fabric_validate(args: argparse.Namespace) -> int:
    spec_path = optional_cli_path(args.spec, "--spec", err_cls=FabricError)
    spec: SimboxProjectSpec = resolve_attr("load_project_spec")(spec_path)
    warnings: list[str] = resolve_attr("validate_project_spec")(spec)
    _emit(
        args.json,
        lambda: {
            "ok": True,
            "project_name": spec.project_name,
            "schema_version": spec.schema_version,
            "source_path": spec.source_path,
            "policy": spec.policy.to_dict(),
            "devices": [d.to_dict() for d in spec.devices],
            "nodes": [n.to_dict() for n in spec.nodes],
            "sweeps": [s.to_dict() for s in spec.sweeps],
            "workflows": [w.to_dict() for w in spec.workflows],
            "warnings": list(warnings),
        },
        lambda: _format_validate_summary(spec, warnings),
    )
    return 0


def _handle_fabric_nodes(paths: SimboxPaths, args: argparse.Namespace) -> int:
    spec = _load_optional_spec(optional_cli_path(args.spec, "--spec", err_cls=FabricError))
    manifests: list[NodeCapabilityManifest] = resolve_attr("collect_node_manifests")(
        spec, resolve_attr("build_default_registry")(paths), remote_client=_mesh_client(args)
    )
    _emit(
        args.json,
        lambda: {"ok": True, "nodes": [m.to_dict() for m in manifests]},
        lambda: _format_nodes_table(manifests),
    )
    return 0


def _handle_fabric_route(paths: SimboxPaths, args: argparse.Namespace) -> int:
    step = _parse_cli_enum(args.step, "step", "StepKind")
    requirements = resolve_attr("RouteRequirements")(
        step=step,
        platform=_optional_non_empty_str(args.platform, "--platform"),
        runtime=_optional_non_empty_str(args.runtime, "--runtime"),
        required_arch=_optional_non_empty_str(args.arch, "--arch"),
        require_gpu=bool(args.gpu),
        preferred_backends=tuple(
            _parse_cli_backend(raw, "--prefer") for raw in (args.prefer or ())
        ),
        required_backends=tuple(
            _parse_cli_backend(raw, "--require-backend")
            for raw in (getattr(args, "require_backend", None) or ())
        ),
        required_labels=tuple(_require_non_empty_str(raw, "--label") for raw in (args.label or ())),
        exclude_nodes=tuple(
            _require_non_empty_str(raw, "--exclude") for raw in (args.exclude or ())
        ),
    )
    spec = _load_optional_spec(optional_cli_path(args.spec, "--spec", err_cls=FabricError))
    manifests = resolve_attr("collect_node_manifests")(
        spec, resolve_attr("build_default_registry")(paths)
    )
    explanation: dict[str, Any] = resolve_attr("PolicyRouter")(spec.policy).explain_route(
        manifests, requirements
    )
    matched = bool(explanation.get("matched"))
    payload: dict[str, Any] = {"ok": matched, "step": step.value, **explanation}
    if not matched and "error_type" in explanation and "type" not in payload:
        payload["type"] = explanation["error_type"]
    _emit(args.json, payload, lambda: _format_route_explanation(step.value, explanation))
    return 0 if matched else 1


def _handle_fabric_artifact(paths: SimboxPaths, args: argparse.Namespace) -> int:
    if args.artifact_cmd == "hash":
        target = require_cli_path(args.path, "<path>", err_cls=FabricError)
        kind = _optional_non_empty_str(args.kind, "--kind")
        stored = bool(args.store)
        stored_path: str | None = None
        if stored:
            store = resolve_attr("ArtifactStore")(paths)
            manifest: ArtifactManifest = store.put(target, kind=kind)
            stored_path = str(store.payload_path(manifest.artifact_id))
        else:
            manifest = resolve_attr("fingerprint_artifact")(target, kind=kind)
        _emit(
            args.json,
            lambda: {
                "ok": True,
                "stored": stored,
                **manifest.to_dict(),
                **({"stored_path": stored_path} if stored_path is not None else {}),
            },
            lambda: _format_artifact_manifest(manifest, stored=stored, stored_path=stored_path),
        )
        return 0

    if args.artifact_cmd == "list":
        manifests: list[ArtifactManifest] = resolve_attr("ArtifactStore")(paths).list_manifests()
        _emit(
            args.json,
            lambda: {
                "ok": True,
                "count": len(manifests),
                "artifacts": [m.to_dict() for m in manifests],
            },
            lambda: _format_artifact_list(manifests),
        )
        return 0

    if args.artifact_cmd == "verify":
        artifact_id = _require_non_empty_str(args.artifact_id, "artifact_id")
        valid = bool(resolve_attr("ArtifactStore")(paths).verify(artifact_id))
        payload: dict[str, Any] = {"ok": valid, "valid": valid, "artifact_id": artifact_id}
        if not valid:
            payload.update(
                error=f"Artifact verification failed for {artifact_id}", type="FabricError"
            )
        _emit(
            args.json,
            payload,
            f"OK: artifact {artifact_id} verified."
            if valid
            else f"FAIL: artifact {artifact_id} failed verification (missing or modified).",
        )
        return 0 if valid else 1

    raise SimboxError(f"Unhandled fabric artifact subcommand: {args.artifact_cmd!r}")


def _handle_fabric_status(paths: SimboxPaths, args: argparse.Namespace) -> int:
    state: dict[str, Any] = resolve_attr("load_topology_state")(paths)
    client = _mesh_client(args)
    workers = client.list_nodes() if client is not None else []
    projects = state.get("projects") if isinstance(state, dict) else None
    if isinstance(projects, dict):
        active = any(isinstance(p, dict) and bool(p.get("devices")) for p in projects.values())
    else:
        active = bool(state and state.get("status") == "active")
    _emit(
        args.json,
        lambda: {
            "ok": True,
            "active": active,
            "has_state": bool(state),
            **({"mesh_nodes": [w.to_dict() for w in workers]} if client else {}),
            "state": state,
        },
        lambda: "\n".join(
            [
                _format_topology_status(state),
                *(
                    f"{w.node_id} ({w.backend.value}) {'online' if w.online else 'offline'}"
                    for w in workers
                ),
            ]
        ),
    )
    return 0


def _parse_cli_backend(raw: str, flag_name: str) -> BackendKind:
    backend: BackendKind = _parse_cli_enum(raw, flag_name, "BackendKind")
    return backend


def _format_warm_pool_snapshot(snapshot: WarmPoolSnapshot) -> str:
    if not snapshot.slots:
        lines = ["Warm pool: 0 slots"]
    else:
        headers = ("SLOT", "BACKEND", "DEVICE", "STATE", "LEASE", "PENDING")
        rows = [
            (
                s.slot_id,
                s.backend.value,
                s.device_name,
                s.state,
                s.lease_owner or "-",
                s.pending_op or "-",
            )
            for s in snapshot.slots
        ]
        lines = format_columns(headers, rows)
    if snapshot.warnings:
        lines.extend(["Warnings:", *(f"  - {w}" for w in snapshot.warnings)])
    return "\n".join(lines)


def _format_warm_pool_action(result: WarmPoolActionResult, *, dry_run: bool = False) -> str:
    status = "OK" if result.ok else "FAIL"
    mode = " (dry-run)" if (dry_run or bool(result.data.get("dry_run"))) else ""
    lines = [
        f"Warm pool {result.action}{mode}: {result.slot_id} [{status}]",
        f"State:      {result.previous_state or 'none'} -> {result.state}",
    ]
    if result.slot is not None and result.slot.lease_owner:
        lines.append(f"Lease:      {result.slot.lease_owner} ({result.slot.lease_id or '-'})")
    if result.detail:
        lines.append(f"Detail:     {result.detail}")
    return "\n".join(lines)


def _handle_fabric_pool(paths: SimboxPaths, args: argparse.Namespace) -> int:
    sub = args.pool_cmd
    if sub in ("status", "reconcile"):
        if sub == "status":
            backend = (
                _parse_cli_backend(args.backend, "--backend") if args.backend is not None else None
            )
            from simbox.fabric.warm_pool_persistence import read_pool_status

            # Honor the scheduler's configured size limit if the caller already loaded it.
            status = resolve_attr("get_warm_pool_status", if_unloaded=read_pool_status)
            snapshot: WarmPoolSnapshot = status(paths, backend=backend)
        else:
            raw_backends = args.backend or ()
            backends = (
                tuple(_parse_cli_backend(raw, "--backend") for raw in raw_backends)
                if raw_backends
                else None
            )
            snapshot = resolve_attr("reconcile_warm_pool")(paths, backends=backends)
        _emit(
            args.json,
            lambda: {"ok": True, **snapshot.to_dict()},
            lambda: _format_warm_pool_snapshot(snapshot),
        )
        return 0

    if sub not in ("warm", "cool", "acquire", "release"):
        raise SimboxError(f"Unhandled fabric pool subcommand: {sub!r}")

    device = _require_non_empty_str(args.device, "device")
    backend = _parse_cli_backend(args.backend, "--backend")
    if sub == "warm":
        res: WarmPoolActionResult = resolve_attr("warm_pool_device")(
            paths,
            device_name=device,
            backend=backend,
            preset=_optional_non_empty_str(args.preset, "--preset"),
            lease_owner=_optional_non_empty_str(args.lease_owner, "--lease-owner"),
            lease_ttl_seconds=args.lease_ttl,
            dry_run=bool(args.dry_run),
        )
    elif sub == "cool":
        res = resolve_attr("cool_pool_device")(
            paths,
            device_name=device,
            backend=backend,
            allow_stop=bool(args.allow_stop),
            dry_run=bool(args.dry_run),
        )
    elif sub == "acquire":
        res = resolve_attr("acquire_warm_slot")(
            paths,
            device_name=device,
            backend=backend,
            owner=_require_non_empty_str(args.owner, "--owner"),
            ttl_seconds=args.ttl,
            preset=_optional_non_empty_str(args.preset, "--preset"),
            auto_warm=not bool(args.no_auto_warm),
            dry_run=bool(args.dry_run),
        )
    else:
        lease_id = _optional_non_empty_str(args.lease_id, "--lease-id")
        release_owner = _optional_non_empty_str(args.owner, "--owner")
        force_release = bool(args.force)
        if lease_id is None and release_owner is None and not force_release:
            raise FabricError(
                "Refusing to release warm pool lease without --lease-id, --owner, or --force",
                hint="Pass --lease-id <id>, --owner <owner>, or explicit --force to release.",
            )
        res = resolve_attr("release_warm_slot")(
            paths,
            device_name=device,
            backend=backend,
            lease_id=lease_id,
            owner=release_owner,
            force=force_release,
            cool_after=bool(args.cool_after),
            allow_stop=bool(args.allow_stop),
        )

    is_dry_run = bool(getattr(args, "dry_run", False))

    def _pool_payload() -> dict[str, Any]:
        payload: dict[str, Any] = res.to_dict()
        if is_dry_run and "dry_run" not in payload:
            payload["dry_run"] = True
        if not res.ok:
            payload["error"] = res.detail or f"Warm pool {res.action} failed"
            payload["type"] = "FabricError"
        return payload

    _emit(args.json, _pool_payload, lambda: _format_warm_pool_action(res, dry_run=is_dry_run))
    return 0 if res.ok else 1


def handle_fabric_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    """Dispatch ``simbox fabric <subcommand>``."""
    _ = config
    cmd = args.fabric_cmd
    if cmd in ("plan", "up", "down"):
        return handle_topology_command(paths, args)
    if cmd == "init":
        return _handle_fabric_init(args)
    if cmd == "validate":
        return _handle_fabric_validate(args)
    handlers = {
        "nodes": _handle_fabric_nodes,
        "route": _handle_fabric_route,
        "artifact": _handle_fabric_artifact,
        "status": _handle_fabric_status,
        "pool": _handle_fabric_pool,
    }
    handler = handlers.get(cmd)
    if handler is None:
        raise SimboxError(f"Unhandled fabric subcommand: {cmd!r}")
    return handler(paths, args)


def _topology_json_payload(result: TopologyApplyResult) -> dict[str, Any]:
    payload: dict[str, Any] = result.to_dict()
    if not result.ok:
        payload["error"] = "; ".join(result.errors) or "Topology operation failed"
        payload["type"] = "FabricError"
    return payload


def handle_topology_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    """Dispatch top-level ``simbox up`` and ``simbox down`` commands."""
    _ = config
    spec: SimboxProjectSpec = resolve_attr("load_project_spec")(
        optional_cli_path(args.spec, "--spec", err_cls=FabricError)
    )
    verb = args.fabric_cmd if args.command == "fabric" else args.command
    client = _mesh_client(args)
    if verb in ("plan", "up"):
        result: TopologyApplyResult = resolve_attr("apply_topology")(
            spec,
            paths=paths,
            remote_client=client,
            dry_run=verb == "plan" or bool(args.dry_run),
            rollback_on_error=verb == "plan" or not bool(args.no_rollback),
        )
        label = "up"
    elif verb == "down":
        result = resolve_attr("teardown_topology")(
            spec,
            remote_client=client,
            paths=paths,
            dry_run=bool(args.dry_run),
        )
        label = "down"
    else:
        raise SimboxError(f"Unhandled topology command: {args.command!r}")
    _emit(
        args.json,
        lambda: _topology_json_payload(result),
        lambda: _format_topology_apply(label, result),
    )
    return 0 if result.ok else 1

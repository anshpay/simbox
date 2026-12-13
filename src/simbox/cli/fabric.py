"""CLI registration and handlers for ``simbox fabric``, ``simbox up``, and ``simbox down``."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.cli.common import (
    optional_cli_path,
    print_json,
    print_output,
    require_cli_path,
    resolve_attr,
)
from simbox.errors import FabricError, SimboxError
from simbox.paths import SimboxPaths

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.fabric.models import (
        ArtifactManifest,
        NodeCapabilityManifest,
        SimboxProjectSpec,
        TopologyApplyResult,
    )


def _emit_json(payload: Any) -> None:
    """Emit JSON output, translating ValueError/TypeError into structured FabricError."""
    try:
        print_json(payload)
    except (ValueError, TypeError) as exc:
        raise FabricError(
            f"Failed to serialize fabric command output as JSON: {exc}",
            hint=(
                "Inspect persisted fabric state or driver results for non-finite or invalid values."
            ),
        ) from exc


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


def _load_optional_spec(spec_path: Path | None) -> SimboxProjectSpec:
    """Load an explicit spec path, discover ``simbox.toml``, or return a default spec."""
    load_spec = resolve_attr("load_project_spec")
    if spec_path is not None:
        result: SimboxProjectSpec = load_spec(spec_path)
        return result
    discovered = resolve_attr("discover_project_spec")()
    if discovered is not None:
        result = load_spec(discovered)
        return result
    default_spec: SimboxProjectSpec = resolve_attr("SimboxProjectSpec")()
    return default_spec


def _format_validate_summary(spec: SimboxProjectSpec, warnings: list[str]) -> str:
    device_names = ", ".join(d.name for d in spec.devices) or "none"
    node_names = ", ".join(n.name for n in spec.nodes) or "none"
    sweep_names = ", ".join(s.name for s in spec.sweeps) or "none"
    workflow_names = ", ".join(w.name for w in spec.workflows) or "none"
    source = spec.source_path or "simbox.toml"
    lines = [
        f"Valid simbox.toml: {source}",
        f"Project:    {spec.project_name} (schema v{spec.schema_version})",
        f"Devices:    {len(spec.devices)} ({device_names})",
        f"Nodes:      {len(spec.nodes)} ({node_names})",
        f"Sweeps:     {len(spec.sweeps)} ({sweep_names})",
        f"Workflows:  {len(spec.workflows)} ({workflow_names})",
    ]
    if warnings:
        lines.append("Warnings:")
        for warning in warnings:
            lines.append(f"  - {warning}")
    return "\n".join(lines)


def _format_nodes_table(manifests: list[NodeCapabilityManifest]) -> str:
    if not manifests:
        return "No fabric nodes discovered."
    headers = ("NODE", "BACKEND", "PROVENANCE", "STATUS", "ARCH", "GPU", "LABELS")
    rows: list[tuple[str, ...]] = []
    for node in manifests:
        gpu_text = (
            node.gpu_name
            if (node.gpu_available and node.gpu_name)
            else ("yes" if node.gpu_available else "no")
        )
        labels_text = ",".join(node.labels) if node.labels else "-"
        rows.append(
            (
                node.node_id,
                node.backend.value,
                node.provenance.value,
                node.status.value,
                f"{node.host_os}/{node.host_arch}",
                gpu_text,
                labels_text,
            )
        )
    widths = [
        max(len(headers[idx]), *(len(row[idx]) for row in rows)) for idx in range(len(headers))
    ]
    lines = [
        "  ".join(headers[idx].ljust(widths[idx]) for idx in range(len(headers))).rstrip(),
        "  ".join("-" * widths[idx] for idx in range(len(headers))).rstrip(),
    ]
    for row in rows:
        lines.append("  ".join(row[idx].ljust(widths[idx]) for idx in range(len(row))).rstrip())

    warnings_lines: list[str] = []
    for node in manifests:
        for warn in node.warnings:
            warnings_lines.append(f"  - [{node.node_id}] {warn}")
    if warnings_lines:
        lines.append("Warnings:")
        lines.extend(warnings_lines)
    return "\n".join(lines)


def _format_route_explanation(step_value: str, explanation: dict[str, Any]) -> str:
    matched = bool(explanation.get("matched"))
    policy_rule = str(explanation.get("policy_rule", "unknown"))
    lines = [
        f"Step:       {step_value}",
        f"Policy:     {policy_rule}",
    ]
    if matched:
        lines.append(
            f"Selected:   {explanation['selected_node_id']} (score={explanation['score']})"
        )
        reasons = explanation.get("reasons") or []
        if reasons:
            lines.append("Reasons:")
            for reason in reasons:
                lines.append(f"  + {reason}")
    else:
        lines.append("Selected:   none")
        error = explanation.get("error")
        if error:
            lines.append(f"Error:      {error}")
        hint = explanation.get("hint")
        if hint:
            lines.append(f"Hint:       {hint}")

    rejected = explanation.get("rejected_nodes") or []
    if rejected:
        lines.append("Rejected:")
        for item in rejected:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                lines.append(f"  - {item[0]}: {item[1]}")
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
    lines = [
        f"Artifact ID: {manifest.artifact_id}",
        f"Name:        {manifest.name}",
        f"Kind:        {manifest.kind}",
        f"Bundle ID:   {manifest.bundle_id or '-'}",
        f"Arch:        {manifest.arch or '-'}",
        f"Files:       {manifest.file_count}",
        f"Total bytes: {manifest.total_bytes}",
        f"Stored:      {stored_text}",
    ]
    return "\n".join(lines)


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
    widths = [
        max(len(headers[idx]), *(len(row[idx]) for row in rows)) for idx in range(len(headers))
    ]
    lines = [
        "  ".join(headers[idx].ljust(widths[idx]) for idx in range(len(headers))).rstrip(),
        "  ".join("-" * widths[idx] for idx in range(len(headers))).rstrip(),
    ]
    for row in rows:
        lines.append("  ".join(row[idx].ljust(widths[idx]) for idx in range(len(row))).rstrip())
    return "\n".join(lines)


def _format_topology_status(state: dict[str, Any]) -> str:
    if not state:
        return "No active fabric topology state found."
    projects = state.get("projects")
    if isinstance(projects, dict):
        if not projects:
            lines = ["Status:     stopped", "Projects:   0"]
            updated_at = state.get("updated_at")
            if updated_at:
                lines.append(f"Updated:    {updated_at}")
            return "\n".join(lines)
        lines = []
        for idx, (proj_name, proj_info) in enumerate(projects.items()):
            if idx > 0:
                lines.append("")
            if not isinstance(proj_info, dict):
                lines.append(f"Project:    {proj_name}: {proj_info}")
                continue
            lines.append(f"Project:    {proj_info.get('project_name', proj_name)}")
            lines.append(f"Status:     {proj_info.get('status', 'unknown')}")
            updated_at = proj_info.get("updated_at")
            if updated_at:
                lines.append(f"Updated:    {updated_at}")
            source_path = proj_info.get("source_path")
            if source_path:
                lines.append(f"Source:     {source_path}")
            devices = proj_info.get("devices")
            if isinstance(devices, list) and devices:
                lines.append(f"Devices:    {len(devices)}")
                for info in devices:
                    if isinstance(info, dict):
                        dev_name = info.get("device_name", "?")
                        dev_id = info.get("device_id", dev_name)
                        dev_state = info.get("state", "unknown")
                        platform = info.get("platform", "?")
                        preset = info.get("preset", "?")
                        node_id = info.get("node_id", "?")
                        backend = info.get("backend", "?")
                        id_suffix = f" [id={dev_id}]" if dev_id and dev_id != dev_name else ""
                        lines.append(
                            f"  - {dev_name}{id_suffix}: {dev_state} "
                            f"({platform}/{preset} on {node_id} via {backend})"
                        )
                    else:
                        lines.append(f"  - {info}")
            else:
                lines.append("Devices:    0")
        return "\n".join(lines)

    lines = [
        f"Project:    {state.get('project_name', 'unknown')}",
        f"Status:     {state.get('status', 'unknown')}",
    ]
    updated_at = state.get("updated_at")
    if updated_at:
        lines.append(f"Updated:    {updated_at}")
    source_path = state.get("source_path")
    if source_path:
        lines.append(f"Source:     {source_path}")
    devices = state.get("devices")
    if isinstance(devices, dict) and devices:
        lines.append(f"Devices:    {len(devices)}")
        for dev_name, info in devices.items():
            if isinstance(info, dict):
                dev_state = info.get("state", "unknown")
                platform = info.get("platform", "?")
                preset = info.get("preset", "?")
                node_id = info.get("node_id", "?")
                backend = info.get("backend", "?")
                lines.append(
                    f"  - {dev_name}: {dev_state} ({platform}/{preset} on {node_id} via {backend})"
                )
            else:
                lines.append(f"  - {dev_name}: {info}")
    else:
        lines.append("Devices:    0")
    return "\n".join(lines)


def _format_topology_apply(verb: str, result: TopologyApplyResult) -> str:
    mode = " (dry-run)" if result.dry_run else ""
    status = "OK" if result.ok else "FAILED"
    lines = [f"Topology {verb}{mode}: {result.project_name} [{status}]"]
    if result.plan.actions:
        lines.append("Plan:")
        for act in result.plan.actions:
            lines.append(
                f"  - [{act.action}] {act.device_name} -> {act.node_id} ({act.backend.value}): "
                f"{act.reason}"
            )
    else:
        lines.append("Plan:       (no actions)")

    if result.results:
        lines.append("Results:")
        for res in result.results:
            tag = "OK" if res.ok else "FAIL"
            dev_label = res.device or "-"
            detail = f": {res.detail}" if res.detail else ""
            lines.append(f"  - [{tag}] {res.action} {dev_label} on {res.node_id}{detail}")

    if result.plan.warnings:
        lines.append("Warnings:")
        for warn in result.plan.warnings:
            lines.append(f"  - {warn}")

    if result.errors:
        lines.append("Errors:")
        for err in result.errors:
            lines.append(f"  - {err}")

    return "\n".join(lines)


def register_fabric_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    """Register ``simbox fabric ...`` CLI subcommands."""
    fabric_p = subparsers.add_parser(
        "fabric",
        help="Manage declarative simbox.toml specs, fabric nodes, policy routing, and artifacts.",
    )
    fabric_sub = fabric_p.add_subparsers(dest="fabric_cmd", required=True)

    # simbox fabric init
    init_p = fabric_sub.add_parser(
        "init",
        parents=[json_parent],
        help="Scaffold a starter simbox.toml project specification.",
    )
    init_p.add_argument(
        "--output",
        default=None,
        metavar="PATH",
        help="Output path for simbox.toml (default: ./simbox.toml).",
    )
    init_p.add_argument(
        "--name",
        default=None,
        metavar="PROJECT",
        help="Project identifier slug (default: my-apple-app).",
    )
    init_p.add_argument(
        "--no-mac-node",
        action="store_true",
        help="Omit the starter local-mac node entry.",
    )
    init_p.add_argument(
        "--no-duo",
        action="store_true",
        help="Omit the foldable iPhone Duo target device and posture sweep.",
    )
    init_p.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing simbox.toml file.",
    )

    # simbox fabric validate
    val_p = fabric_sub.add_parser(
        "validate",
        parents=[json_parent],
        help="Load and validate a simbox.toml project specification.",
    )
    val_p.add_argument(
        "--spec",
        default=None,
        metavar="PATH",
        help="Path to simbox.toml (defaults to upward discovery from CWD).",
    )

    # simbox fabric nodes
    nodes_p = fabric_sub.add_parser(
        "nodes",
        parents=[json_parent],
        help="Probe local built-in drivers and list configured fabric nodes.",
    )
    nodes_p.add_argument(
        "--spec",
        default=None,
        metavar="PATH",
        help="Optional path to simbox.toml to merge configured [nodes].",
    )

    # simbox fabric route <step>
    route_p = fabric_sub.add_parser(
        "route",
        parents=[json_parent],
        help="Explain and evaluate policy and capability routing for a workflow step.",
    )
    route_p.add_argument(
        "step",
        help="Workflow step kind (e.g. dev-run, build, test, xctest, sign, release, verify, boot).",
    )
    route_p.add_argument(
        "--platform",
        default=None,
        metavar="PLATFORM",
        help="Required target platform (e.g. ios, macos, watchos).",
    )
    route_p.add_argument(
        "--runtime",
        default=None,
        metavar="RUNTIME",
        help="Required runtime version or identifier.",
    )
    route_p.add_argument(
        "--arch",
        default=None,
        metavar="ARCH",
        help="Required host CPU architecture (e.g. x86_64, arm64, aarch64).",
    )
    route_p.add_argument(
        "--gpu",
        action="store_true",
        help="Require GPU acceleration on the selected node.",
    )
    route_p.add_argument(
        "--prefer",
        action="append",
        default=[],
        metavar="BACKEND",
        help="Preferred backend identifier (repeatable in priority order).",
    )
    route_p.add_argument(
        "--label",
        action="append",
        default=[],
        metavar="LABEL",
        help="Required node label (repeatable).",
    )
    route_p.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="NODE",
        help="Node ID to exclude from candidate selection (repeatable).",
    )
    route_p.add_argument(
        "--spec",
        default=None,
        metavar="PATH",
        help="Optional path to simbox.toml for [policy] and [nodes].",
    )

    # simbox fabric artifact {hash,list,verify}
    art_p = fabric_sub.add_parser(
        "artifact",
        help="Fingerprint, store, list, and verify content-addressed build/test artifacts.",
    )
    art_sub = art_p.add_subparsers(dest="artifact_cmd", required=True)

    art_hash = art_sub.add_parser(
        "hash",
        parents=[json_parent],
        help="Compute a deterministic SHA-256 manifest for a file, bundle, or directory.",
    )
    art_hash.add_argument("path", help="Path to an .app, .xctestrun, .apk, .ipa, file, or dir.")
    art_hash.add_argument(
        "--kind",
        default=None,
        metavar="KIND",
        help="Explicit artifact kind (app-bundle, xctestrun, apk, ipa, file, directory).",
    )
    art_hash.add_argument(
        "--store",
        action="store_true",
        help="Store the fingerprinted artifact in the local content-addressed store.",
    )

    art_sub.add_parser(
        "list",
        parents=[json_parent],
        help="List stored content-addressed artifacts.",
    )

    art_verify = art_sub.add_parser(
        "verify",
        parents=[json_parent],
        help="Verify a stored artifact's integrity against its SHA-256 manifest.",
    )
    art_verify.add_argument("artifact_id", help="64-character lowercase hex SHA-256 artifact ID.")

    # simbox fabric status
    fabric_sub.add_parser(
        "status",
        parents=[json_parent],
        help="Show persisted active fabric topology state.",
    )


def register_topology_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    """Register top-level ``simbox up`` and ``simbox down`` declarative topology commands."""
    up_p = subparsers.add_parser(
        "up",
        parents=[json_parent],
        help="Plan and apply declarative device topology from simbox.toml.",
    )
    up_p.add_argument(
        "--spec",
        default=None,
        metavar="PATH",
        help="Path to simbox.toml (defaults to upward discovery from CWD).",
    )
    up_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Compute and display the topology plan without mutating drivers or state.",
    )
    up_p.add_argument(
        "--no-rollback",
        action="store_true",
        help="Disable best-effort rollback of newly booted devices on mid-apply errors.",
    )

    down_p = subparsers.add_parser(
        "down",
        parents=[json_parent],
        help="Tear down active topology devices declared in simbox.toml.",
    )
    down_p.add_argument(
        "--spec",
        default=None,
        metavar="PATH",
        help="Path to simbox.toml (defaults to upward discovery from CWD).",
    )
    down_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview teardown actions without stopping devices or modifying state.",
    )


def _handle_fabric_init(args: argparse.Namespace) -> int:
    output_path = optional_cli_path(args.output, "--output", err_cls=FabricError)
    target = output_path if output_path is not None else Path("simbox.toml")
    if args.name is None:
        project_name = "my-apple-app"
    else:
        project_name = _require_non_empty_str(args.name, "--name")
    written: Path = resolve_attr("init_project_spec")(
        target,
        project_name=project_name,
        force=bool(args.force),
        include_mac_node=not bool(args.no_mac_node),
        include_duo=not bool(args.no_duo),
    )
    if args.json:
        _emit_json({"ok": True, "path": str(written), "project_name": project_name})
    else:
        print_output(f"Created {written} (project: {project_name})")
    return 0


def _handle_fabric_validate(args: argparse.Namespace) -> int:
    spec_path = optional_cli_path(args.spec, "--spec", err_cls=FabricError)
    spec: SimboxProjectSpec = resolve_attr("load_project_spec")(spec_path)
    warnings: list[str] = resolve_attr("validate_project_spec")(spec)
    if args.json:
        _emit_json(
            {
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
            }
        )
    else:
        print_output(_format_validate_summary(spec, warnings))
    return 0


def _handle_fabric_nodes(paths: SimboxPaths, args: argparse.Namespace) -> int:
    spec_path = optional_cli_path(args.spec, "--spec", err_cls=FabricError)
    spec = _load_optional_spec(spec_path)
    registry = resolve_attr("build_default_registry")(paths)
    manifests: list[NodeCapabilityManifest] = resolve_attr("collect_node_manifests")(spec, registry)
    if args.json:
        _emit_json({"ok": True, "nodes": [m.to_dict() for m in manifests]})
    else:
        print_output(_format_nodes_table(manifests))
    return 0


def _handle_fabric_route(paths: SimboxPaths, args: argparse.Namespace) -> int:
    step_kind_cls = resolve_attr("StepKind")
    backend_kind_cls = resolve_attr("BackendKind")
    raw_step = _require_non_empty_str(args.step, "step")
    try:
        step = step_kind_cls(raw_step)
    except ValueError as exc:
        allowed = ", ".join(member.value for member in step_kind_cls)
        raise FabricError(
            f"Invalid step {raw_step!r}; expected one of: {allowed}",
            hint=f"Choose one of: {allowed}.",
        ) from exc

    platform = _optional_non_empty_str(args.platform, "--platform")
    runtime = _optional_non_empty_str(args.runtime, "--runtime")
    required_arch = _optional_non_empty_str(args.arch, "--arch")

    preferred_backends = []
    for raw_backend in args.prefer or ():
        clean_backend = _require_non_empty_str(raw_backend, "--prefer")
        try:
            preferred_backends.append(backend_kind_cls(clean_backend))
        except ValueError as exc:
            allowed_backends = ", ".join(member.value for member in backend_kind_cls)
            raise FabricError(
                f"Invalid --prefer backend {clean_backend!r}; expected one of: {allowed_backends}",
                hint=f"Choose one of: {allowed_backends}.",
            ) from exc

    required_labels = tuple(
        _require_non_empty_str(raw_label, "--label") for raw_label in (args.label or ())
    )
    exclude_nodes = tuple(
        _require_non_empty_str(raw_node, "--exclude") for raw_node in (args.exclude or ())
    )

    requirements = resolve_attr("RouteRequirements")(
        step=step,
        platform=platform,
        runtime=runtime,
        required_arch=required_arch,
        require_gpu=bool(args.gpu),
        preferred_backends=tuple(preferred_backends),
        required_labels=required_labels,
        exclude_nodes=exclude_nodes,
    )

    spec_path = optional_cli_path(args.spec, "--spec", err_cls=FabricError)
    spec = _load_optional_spec(spec_path)
    registry = resolve_attr("build_default_registry")(paths)
    manifests = resolve_attr("collect_node_manifests")(spec, registry)

    router = resolve_attr("PolicyRouter")(spec.policy)
    explanation: dict[str, Any] = router.explain_route(manifests, requirements)
    matched = bool(explanation.get("matched"))

    if args.json:
        payload: dict[str, Any] = {
            "ok": matched,
            "step": step.value,
            **explanation,
        }
        if not matched and "error_type" in explanation and "type" not in payload:
            payload["type"] = explanation["error_type"]
        _emit_json(payload)
    else:
        print_output(_format_route_explanation(step.value, explanation))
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

        if args.json:
            payload: dict[str, Any] = {
                "ok": True,
                "stored": stored,
                **manifest.to_dict(),
            }
            if stored_path is not None:
                payload["stored_path"] = stored_path
            _emit_json(payload)
        else:
            print_output(
                _format_artifact_manifest(manifest, stored=stored, stored_path=stored_path)
            )
        return 0

    if args.artifact_cmd == "list":
        store = resolve_attr("ArtifactStore")(paths)
        manifests: list[ArtifactManifest] = store.list_manifests()
        if args.json:
            _emit_json(
                {
                    "ok": True,
                    "count": len(manifests),
                    "artifacts": [m.to_dict() for m in manifests],
                }
            )
        else:
            print_output(_format_artifact_list(manifests))
        return 0

    if args.artifact_cmd == "verify":
        artifact_id = _require_non_empty_str(args.artifact_id, "artifact_id")
        store = resolve_attr("ArtifactStore")(paths)
        valid = bool(store.verify(artifact_id))
        if args.json:
            verify_payload: dict[str, Any] = {
                "ok": valid,
                "valid": valid,
                "artifact_id": artifact_id,
            }
            if not valid:
                verify_payload["error"] = f"Artifact verification failed for {artifact_id}"
                verify_payload["type"] = "FabricError"
            _emit_json(verify_payload)
        else:
            if valid:
                print_output(f"OK: artifact {artifact_id} verified.")
            else:
                print_output(
                    f"FAIL: artifact {artifact_id} failed verification (missing or modified)."
                )
        return 0 if valid else 1

    raise SimboxError(f"Unhandled fabric artifact subcommand: {args.artifact_cmd!r}")


def _handle_fabric_status(paths: SimboxPaths, args: argparse.Namespace) -> int:
    state: dict[str, Any] = resolve_attr("load_topology_state")(paths)
    if args.json:
        projects = state.get("projects") if isinstance(state, dict) else None
        if isinstance(projects, dict):
            active = any(
                isinstance(proj, dict) and bool(proj.get("devices")) for proj in projects.values()
            )
        else:
            active = bool(state and state.get("status") == "active")
        _emit_json(
            {
                "ok": True,
                "active": active,
                "has_state": bool(state),
                "state": state,
            }
        )
    else:
        print_output(_format_topology_status(state))
    return 0


def handle_fabric_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    """Dispatch ``simbox fabric <subcommand>``."""
    _ = config
    if args.fabric_cmd == "init":
        return _handle_fabric_init(args)
    if args.fabric_cmd == "validate":
        return _handle_fabric_validate(args)
    if args.fabric_cmd == "nodes":
        return _handle_fabric_nodes(paths, args)
    if args.fabric_cmd == "route":
        return _handle_fabric_route(paths, args)
    if args.fabric_cmd == "artifact":
        return _handle_fabric_artifact(paths, args)
    if args.fabric_cmd == "status":
        return _handle_fabric_status(paths, args)
    raise SimboxError(f"Unhandled fabric subcommand: {args.fabric_cmd!r}")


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
    spec_path = optional_cli_path(args.spec, "--spec", err_cls=FabricError)
    spec: SimboxProjectSpec = resolve_attr("load_project_spec")(spec_path)

    if args.command == "up":
        result: TopologyApplyResult = resolve_attr("apply_topology")(
            spec,
            paths=paths,
            dry_run=bool(args.dry_run),
            rollback_on_error=not bool(args.no_rollback),
        )
        if args.json:
            _emit_json(_topology_json_payload(result))
        else:
            print_output(_format_topology_apply("up", result))
        return 0 if result.ok else 1

    if args.command == "down":
        result = resolve_attr("teardown_topology")(
            spec,
            paths=paths,
            dry_run=bool(args.dry_run),
        )
        if args.json:
            _emit_json(_topology_json_payload(result))
        else:
            print_output(_format_topology_apply("down", result))
        return 0 if result.ok else 1

    raise SimboxError(f"Unhandled topology command: {args.command!r}")

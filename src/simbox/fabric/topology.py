"""Declarative topology discovery, planning, execution, and state management."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import inspect
import json
import math
import os
import re
import stat
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from simbox.core.fs import atomic_write_json, read_bounded_regular_bytes
from simbox.core.validate import has_control_chars, has_surrogates, strict_json_loads
from simbox.errors import FabricError, PolicyViolationError, ProfileError, SimboxError
from simbox.fabric.drivers import build_default_registry
from simbox.fabric.drivers.remote_mesh import (
    RemoteMeshClient,
    RemoteMeshDriver,
    build_remote_mesh_executors,
)
from simbox.fabric.mesh_protocol import MeshOperationError, validate_enrollment_id
from simbox.fabric.models import (
    MAX_JSON_DEPTH,
    MAX_SLUG_LENGTH,
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeSpec,
    NodeStatus,
    RouteDecision,
    RouteRequirements,
    SimboxProjectSpec,
    StepKind,
    TopologyAction,
    TopologyApplyResult,
    TopologyPlan,
    is_uuid_identifier,
    validate_android_serials,
    validate_fabric_slug,
    validate_tart_identity,
)
from simbox.fabric.protocol import (
    DriverRegistry,
    SimboxDriver,
    call_driver_boot_device,
    call_driver_stop_device,
    extract_verified_result_device_path,
    inspect_x86sim_boot,
    is_rollback_unauthorized,
    merge_labels,
    resolve_boot_transition_record,
    sanitize_detail,
    sanitize_single_line,
    sanitize_warning,
    utc_now_iso,
)
from simbox.fabric.router import (
    PolicyRouter,
    append_provenance_audit,
    parse_runtime_token,
    runtime_matches,
    tart_source_satisfies_runtime,
)
from simbox.fabric.runner import validate_executor_binding
from simbox.fabric.spec import validate_project_spec
from simbox.paths import SimboxPaths
from simbox.profiles import VmProfile, get_profile

TOPOLOGY_STATE_SCHEMA_VERSION = 2
TOPOLOGY_STATE_FILENAME = "topology-state.json"
PROVENANCE_LOG_FILENAME = "provenance.jsonl"
TOPOLOGY_LOCK_FILENAME = ".topology.lock"
MAX_TOPOLOGY_STATE_BYTES = 2 * 1024 * 1024

_VALID_PLAN_ACTIONS: frozenset[str] = frozenset({"up", "down"})
_OPERATIONAL_NODE_STATUSES: frozenset[NodeStatus] = frozenset(
    {NodeStatus.READY, NodeStatus.DEGRADED}
)
_UNPROBED_CONFIGURED_NODE_WARNING = (
    "Configured node has not been probed; pair/probe a live worker before routing or executing."
)
_ROLLBACK_LIFECYCLE_TRANSITIONS: frozenset[str] = frozenset(
    {
        "started",
        "created_and_started",
        "thawed",
        "woken",
        "partial_boot",
    }
)
_CANONICAL_UUID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\Z",
    re.ASCII,
)
_DeviceRecordKey = tuple[str, str, str, str]

_BACKEND_PROVENANCE: dict[BackendKind, HardwareProvenance] = {
    BackendKind.LINUX_X86SIM: HardwareProvenance.LINUX_EMULATED,
    BackendKind.LINUX_KVM_VM: HardwareProvenance.LINUX_KVM,
    BackendKind.MAC_NATIVE: HardwareProvenance.APPLE_HARDWARE,
    BackendKind.MAC_TART_VM: HardwareProvenance.APPLE_HARDWARE,
    BackendKind.PHYSICAL_IOS: HardwareProvenance.PHYSICAL_DEVICE,
    BackendKind.ANDROID: HardwareProvenance.ANDROID_HOST,
    BackendKind.EXTERNAL_INTEROP: HardwareProvenance.EXTERNAL_PROVIDER,
}

_BACKEND_DEFAULT_HOST: dict[BackendKind, tuple[str, str]] = {
    BackendKind.LINUX_X86SIM: ("linux", "x86_64"),
    BackendKind.LINUX_KVM_VM: ("linux", "x86_64"),
    BackendKind.MAC_NATIVE: ("darwin", "arm64"),
    BackendKind.MAC_TART_VM: ("darwin", "arm64"),
    BackendKind.PHYSICAL_IOS: ("ios", "arm64"),
    BackendKind.ANDROID: ("linux", "x86_64"),
    BackendKind.EXTERNAL_INTEROP: ("unknown", "unknown"),
}


def _fabric_dir(paths: SimboxPaths) -> Path:
    return paths.home / "fabric"


def _topology_state_path(paths: SimboxPaths) -> Path:
    return _fabric_dir(paths) / TOPOLOGY_STATE_FILENAME


def _provenance_log_path(paths: SimboxPaths) -> Path:
    return _fabric_dir(paths) / PROVENANCE_LOG_FILENAME


def _sanitize_error_message(message: str) -> str:
    cleaned = sanitize_detail(message, max_len=4096).strip()
    return cleaned or "Unknown topology orchestration error"


def _sanitize_reason(reason: str) -> str:
    cleaned = sanitize_single_line(reason, max_len=512)
    return cleaned or "Topology reconciliation action"


def _validate_spec_arg(spec: object) -> SimboxProjectSpec:
    if not isinstance(spec, SimboxProjectSpec):
        raise FabricError(f"spec must be a SimboxProjectSpec, got {type(spec).__name__}")
    return spec


def _validate_paths_arg(paths: object) -> SimboxPaths:
    if not isinstance(paths, SimboxPaths):
        raise FabricError(f"paths must be a SimboxPaths, got {type(paths).__name__}")
    return paths


def _validate_registry_arg(registry: object) -> DriverRegistry:
    if not isinstance(registry, DriverRegistry):
        raise FabricError(f"registry must be a DriverRegistry, got {type(registry).__name__}")
    return registry


def _validate_nodes_arg(
    nodes: object,
    *,
    field_name: str = "nodes",
) -> tuple[NodeCapabilityManifest, ...]:
    if isinstance(nodes, (str, bytes)) or not isinstance(nodes, Sequence):
        raise FabricError(
            f"{field_name} must be a sequence of NodeCapabilityManifest, got {type(nodes).__name__}"
        )
    validated: list[NodeCapabilityManifest] = []
    for idx, item in enumerate(nodes):
        if not isinstance(item, NodeCapabilityManifest):
            raise FabricError(
                f"{field_name}[{idx}] must be a NodeCapabilityManifest, got {type(item).__name__}"
            )
        validated.append(item)
    return tuple(validated)


def _validate_bool_arg(value: object, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise FabricError(f"{field_name} must be a bool, got {type(value).__name__}")
    return value


def _ensure_fabric_dir(fabric_dir: Path) -> None:
    """Create missing directories up to ``fabric_dir`` with private ``0o700`` permissions."""
    if os.path.lexists(fabric_dir) and (fabric_dir.is_symlink() or not fabric_dir.is_dir()):
        raise FabricError(
            f"Fabric state directory path is not a directory: {fabric_dir}",
            hint="Remove the conflicting file/symlink at SIMBOX_HOME/fabric and retry.",
        )
    missing: list[Path] = []
    cur = fabric_dir
    while not cur.exists():
        missing.append(cur)
        next_parent = cur.parent
        if next_parent == cur:
            break
        cur = next_parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)


@contextlib.contextmanager
def _topology_state_lock(fabric_dir: Path) -> Iterator[None]:
    """Acquire an exclusive advisory flock guarding topology mutations and state persistence."""
    lock_path = fabric_dir / TOPOLOGY_LOCK_FILENAME
    flags = (
        os.O_CREAT
        | os.O_RDWR
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        _ensure_fabric_dir(fabric_dir)
        fd = os.open(lock_path, flags, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FabricError(
                f"Refusing to use non-regular topology lock file: {lock_path}",
                hint="Remove the unexpected non-regular lock file and retry.",
            )
        if stat.S_IMODE(st.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
    except FabricError:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise
    except OSError as exc:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if exc.errno == errno.ELOOP:
            raise FabricError(
                f"Refusing to use symlink topology lock file: {lock_path}",
                hint="Remove the symlink lock file and retry.",
            ) from exc
        raise FabricError(
            f"Failed to acquire topology state lock {lock_path}: {exc}",
            hint="Verify permissions on SIMBOX_HOME/fabric.",
        ) from exc
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise

    try:
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            os.close(fd)


def _probe_registry_parallel(registry: DriverRegistry) -> list[NodeCapabilityManifest]:
    """Probe registered drivers concurrently via :meth:`DriverRegistry.probe_all`."""
    return list(registry.probe_all())


def _build_bound_local_drivers(
    registry: DriverRegistry,
    local_manifests: Sequence[NodeCapabilityManifest],
) -> dict[tuple[str, BackendKind], tuple[SimboxDriver, NodeCapabilityManifest]]:
    """Map each probed local ``(node_id, backend)`` to ``(driver, local_manifest)``."""
    bound: dict[tuple[str, BackendKind], tuple[SimboxDriver, NodeCapabilityManifest]] = {}
    for manifest in local_manifests:
        if registry.has(manifest.backend):
            driver = registry.get(manifest.backend)
            if isinstance(driver, RemoteMeshDriver):
                raise FabricError("Bind remote workers through remote_client or remote_executors")
            bound[(manifest.node_id, manifest.backend)] = driver, manifest
    return bound


def _validate_local_driver_binding(
    bound_local_drivers: Mapping[
        tuple[str, BackendKind], tuple[SimboxDriver, NodeCapabilityManifest]
    ],
    *,
    node_id: str,
    backend: BackendKind,
    action: str,
    device_name: str,
    selected_node: NodeCapabilityManifest | None = None,
    device: DeviceSpec | None = None,
    configured_remote_node_ids: Collection[str] = (),
    configured_disabled_node_ids: Collection[str] = (),
) -> tuple[SimboxDriver, NodeCapabilityManifest]:
    """Verify a target action binds to a genuine, operational locally probed driver.

    Prevents remote, disabled, or spoofed manifests sharing a local driver's
    ``(node_id, backend)`` from executing locally, and rejects ``OFFLINE`` / ``UNSUPPORTED``
    local drivers upfront.
    """
    if configured_disabled_node_ids and node_id in configured_disabled_node_ids:
        raise FabricError(
            f"Cannot execute {action!r} for device {device_name!r} on node "
            f"{node_id!r} ({backend.value}): node is disabled (enabled=false) in spec",
            hint="Re-enable the node in simbox.toml or remove 'enabled = false' before executing.",
        )

    if configured_remote_node_ids and node_id in configured_remote_node_ids:
        raise FabricError(
            f"Cannot execute {action!r} for device {device_name!r} on node "
            f"{node_id!r} ({backend.value}): node is configured as remote in spec and "
            "cannot bind to a local driver",
            hint=(
                "Remote node execution requires a bound remote executor; a node configured as "
                "remote in simbox.toml cannot execute against a local driver."
            ),
        )

    bound_entry = bound_local_drivers.get((node_id, backend))
    if bound_entry is None:
        raise FabricError(
            f"Cannot execute {action!r} for device {device_name!r} on node "
            f"{node_id!r} ({backend.value}): no local driver is bound to "
            f"({node_id!r}, {backend.value!r})",
            hint=(
                "Remote node execution requires a bound remote executor; local drivers only "
                "execute actions targeting their own probed local node_id."
            ),
        )

    driver, local_manifest = bound_entry
    local_labels_lower = {lbl.strip().lower() for lbl in local_manifest.labels}
    if "local" not in local_manifest.labels or "remote" in local_labels_lower:
        raise FabricError(
            f"Cannot execute {action!r} for device {device_name!r} on node "
            f"{node_id!r} ({backend.value}): probed driver manifest is not local",
            hint="Verify the registered local driver reports a local capability manifest.",
        )

    if selected_node is not None:
        selected_labels_lower = {lbl.strip().lower() for lbl in selected_node.labels}
        if (
            selected_node.node_id != local_manifest.node_id
            or selected_node.backend is not local_manifest.backend
            or selected_node.host_os != local_manifest.host_os
            or "local" not in selected_node.labels
            or "remote" in selected_labels_lower
            or selected_node.provenance is not local_manifest.provenance
        ):
            raise FabricError(
                f"Cannot execute {action!r} for device {device_name!r} on node "
                f"{node_id!r} ({backend.value}): planned node manifest collides with "
                "local driver identity (non-local manifest or provenance mismatch)",
                hint=(
                    "Remote node execution requires a bound remote executor; a remote or "
                    "non-local manifest cannot execute against a local driver."
                ),
            )

    if local_manifest.status not in _OPERATIONAL_NODE_STATUSES:
        raise FabricError(
            f"Cannot execute {action!r} for device {device_name!r} on node "
            f"{node_id!r} ({backend.value}): local driver is not operational "
            f"(status={local_manifest.status.value})",
            hint=(
                "Ensure the local driver is ready/degraded before applying, or route to a "
                "bound remote executor instead of colliding with an offline local driver."
            ),
        )

    if action == "boot":
        if StepKind.BOOT not in local_manifest.supported_steps:
            raise FabricError(
                f"Cannot execute {action!r} for device {device_name!r} on node "
                f"{node_id!r} ({backend.value}): local driver does not support step 'boot'",
                hint="Inspect local driver readiness with 'simbox doctor'.",
            )
        if device is not None:
            if device.platform not in local_manifest.supported_platforms:
                raise FabricError(
                    f"Cannot execute {action!r} for device {device_name!r} on node "
                    f"{node_id!r} ({backend.value}): local driver does not support platform "
                    f"{device.platform!r}",
                    hint=(
                        "Ensure the bound local driver supports the requested platform or "
                        "inspect local driver capabilities with 'simbox doctor'."
                    ),
                )
            if device.runtime is not None:
                req_rt_parsed = parse_runtime_token(device.runtime)
                if (
                    backend is BackendKind.MAC_TART_VM
                    and isinstance(device.preset, str)
                    and "/" in device.preset
                    and (req_rt_parsed is None or req_rt_parsed.normalized != "macos")
                ):
                    local_rt_ok = bool(local_manifest.supported_runtimes) and (
                        tart_source_satisfies_runtime(
                            device.preset,
                            device.runtime,
                            local_manifest.supported_runtimes,
                        )
                    )
                else:
                    local_rt_ok = bool(local_manifest.supported_runtimes) and runtime_matches(
                        device.runtime,
                        local_manifest.supported_runtimes,
                        platform=device.platform,
                    )
                if not local_rt_ok:
                    raise FabricError(
                        f"Cannot execute {action!r} for device {device_name!r} on node "
                        f"{node_id!r} ({backend.value}): local driver does not support runtime "
                        f"{device.runtime!r}",
                        hint=(
                            "Install the requested runtime on the local host or inspect "
                            "available runtimes with 'simbox doctor'."
                        ),
                    )
            kvm_profile_err = _kvm_profile_rejection_reason(device, local_manifest)
            if kvm_profile_err is not None:
                raise FabricError(
                    f"Cannot execute {action!r} for device {device_name!r} on node "
                    f"{node_id!r} ({backend.value}): {kvm_profile_err}",
                    hint=(
                        "Install the matching QEMU architecture binary or choose a compatible "
                        "macOS VM profile preset."
                    ),
                )

    return driver, local_manifest


def _configured_disabled_node_ids(spec: SimboxProjectSpec) -> frozenset[str]:
    """Return node IDs explicitly configured with ``enabled=False`` in ``spec.nodes``."""
    return frozenset(ns.name for ns in spec.nodes if not ns.enabled)


def _resolve_requested_kvm_profile(dev: DeviceSpec) -> VmProfile | None:
    """Resolve ``dev.preset`` to a built-in VM profile when targeting macOS."""
    if dev.platform.lower() != "macos":
        return None
    try:
        return get_profile(dev.preset)
    except ProfileError:
        return None


def _kvm_profile_tokens(profile: VmProfile) -> tuple[str, ...]:
    tokens: list[str] = [profile.name]
    version = profile.macos_version.strip()
    build = profile.macos_build.strip()
    if version:
        if build and build.lower() != "latest":
            tokens.append(f"macOS {version} ({build})")
        else:
            tokens.append(f"macOS {version}")
    return tuple(tokens)


def _kvm_profile_rejection_reason(
    dev: DeviceSpec,
    node: NodeCapabilityManifest,
) -> str | None:
    """Return a rejection reason if ``node`` is KVM and cannot satisfy ``dev``'s VM profile."""
    if node.backend is not BackendKind.LINUX_KVM_VM:
        return None
    profile = _resolve_requested_kvm_profile(dev)
    if profile is None:
        if dev.platform.lower() == "macos":
            return f"node {node.node_id!r} cannot use unknown KVM profile {dev.preset!r}"
        return None
    advertised = {rt.strip().lower() for rt in node.supported_runtimes}
    if profile.name.lower() not in advertised:
        return (
            f"node {node.node_id!r} does not advertise required KVM profile "
            f"{profile.name!r} (arch={profile.arch.value})"
        )
    if dev.runtime is not None and not runtime_matches(
        dev.runtime,
        _kvm_profile_tokens(profile),
        platform="macos",
    ):
        return (
            f"requested runtime {dev.runtime!r} does not match KVM profile "
            f"{profile.name!r} (macOS {profile.macos_version}, build {profile.macos_build})"
        )
    return None


def _is_configured_remote_node(node_spec: NodeSpec) -> bool:
    """Return True if a configured ``[nodes.<name>]`` entry is declared as remote."""
    if node_spec.endpoint is not None or node_spec.ssh_host is not None:
        return True
    return any(label.strip().lower() == "remote" for label in node_spec.labels)


def _configured_remote_node_ids(spec: SimboxProjectSpec) -> frozenset[str]:
    """Return node IDs configured as remote in ``spec.nodes``."""
    return frozenset(ns.name for ns in spec.nodes if _is_configured_remote_node(ns))


def _manifest_from_node_spec(node_spec: NodeSpec) -> NodeCapabilityManifest:
    """Build an unprobed, non-operational manifest from a declared ``[nodes.<name>]`` entry.

    Declared nodes are never granted synthetic ``READY`` status, platforms, or steps until a
    live probe/worker reports verified capabilities.
    """
    provenance = _BACKEND_PROVENANCE[node_spec.backend]
    default_os, default_arch = _BACKEND_DEFAULT_HOST[node_spec.backend]
    lower_labels = {label.lower() for label in node_spec.labels}
    if node_spec.backend in (BackendKind.MAC_NATIVE, BackendKind.MAC_TART_VM) and (
        "x86_64" in lower_labels or "intel" in lower_labels
    ):
        host_arch = "x86_64"
    elif "arm64" in lower_labels or "aarch64" in lower_labels:
        host_arch = "aarch64" if default_os == "linux" else "arm64"
    else:
        host_arch = default_arch

    is_remote = _is_configured_remote_node(node_spec)
    meta_labels: tuple[str, ...] = ("configured", "remote") if is_remote else ("configured",)
    spec_labels = (
        tuple(lbl for lbl in node_spec.labels if lbl.strip().lower() != "local")
        if is_remote
        else node_spec.labels
    )
    warnings: list[str] = []
    if not node_spec.enabled:
        warnings.append(sanitize_warning(f"Configured node {node_spec.name!r} is disabled in spec"))
    warnings.append(_UNPROBED_CONFIGURED_NODE_WARNING)

    return NodeCapabilityManifest(
        node_id=node_spec.name,
        backend=node_spec.backend,
        provenance=provenance,
        status=NodeStatus.OFFLINE,
        host_os=default_os,
        host_arch=host_arch,
        cpu_cores=0,
        memory_gb=0.0,
        gpu_available=False,
        gpu_name=None,
        kvm_available=False,
        supported_platforms=(),
        supported_runtimes=(),
        supported_steps=(),
        labels=merge_labels(spec_labels, meta_labels),
        warnings=tuple(warnings),
        probed_at=utc_now_iso(),
    )


def _apply_spec_node_policies(
    spec: SimboxProjectSpec,
    manifests: Sequence[NodeCapabilityManifest],
) -> list[NodeCapabilityManifest]:
    """Enforce configured ``[nodes.*]`` disabled/remote/label restrictions onto manifests.

    Authoritatively prevents explicit ``nodes`` or ``extra_nodes`` manifests from bypassing
    ``enabled = false`` or stripping remote placement markers on configured remote nodes.
    """
    spec_by_name: dict[str, NodeSpec] = {node_spec.name: node_spec for node_spec in spec.nodes}
    if not spec_by_name:
        return list(manifests)

    enforced: list[NodeCapabilityManifest] = []
    for manifest in manifests:
        node_spec = spec_by_name.get(manifest.node_id)
        if node_spec is None:
            enforced.append(manifest)
            continue

        is_remote = _is_configured_remote_node(node_spec) or any(
            label.strip().lower() == "remote" for label in manifest.labels
        )
        is_disabled = not node_spec.enabled or manifest.backend is not node_spec.backend

        base_labels = manifest.labels
        spec_labels = node_spec.labels if manifest.backend is node_spec.backend else ()
        if is_remote:
            base_labels = tuple(lbl for lbl in base_labels if lbl.strip().lower() != "local")
            spec_labels = tuple(lbl for lbl in spec_labels if lbl.strip().lower() != "local")
            meta_labels: tuple[str, ...] = ("configured", "remote") if is_disabled else ("remote",)
            updated_labels = merge_labels(base_labels, spec_labels, meta_labels)
        elif is_disabled:
            updated_labels = merge_labels(base_labels, spec_labels, ("configured",))
        elif spec_labels:
            updated_labels = merge_labels(base_labels, spec_labels)
        else:
            updated_labels = base_labels

        updated_status = NodeStatus.OFFLINE if is_disabled else manifest.status
        updated_warnings = manifest.warnings
        if is_disabled:
            disabled_warn = sanitize_warning(
                f"Configured node {node_spec.name!r} is disabled in spec"
            )
            if disabled_warn not in updated_warnings:
                updated_warnings = (*updated_warnings, disabled_warn)

        if (
            updated_status is manifest.status
            and updated_labels == manifest.labels
            and updated_warnings == manifest.warnings
        ):
            enforced.append(manifest)
        else:
            enforced.append(
                replace(
                    manifest,
                    status=updated_status,
                    labels=updated_labels,
                    warnings=updated_warnings,
                )
            )
    return enforced


def _merge_node_manifests(
    spec: SimboxProjectSpec,
    local_manifests: Sequence[NodeCapabilityManifest],
    *,
    extra_nodes: Sequence[NodeCapabilityManifest] = (),
) -> list[NodeCapabilityManifest]:
    by_id: dict[str, NodeCapabilityManifest] = {}
    for manifest in local_manifests:
        by_id[manifest.node_id] = manifest

    for node_spec in spec.nodes:
        existing = by_id.get(node_spec.name)
        is_remote = _is_configured_remote_node(node_spec)
        if existing is None or is_remote or node_spec.backend is not existing.backend:
            by_id[node_spec.name] = _manifest_from_node_spec(node_spec)

    for extra in extra_nodes:
        by_id[extra.node_id] = extra

    return _apply_spec_node_policies(spec, list(by_id.values()))


def _discover_mesh(
    spec: SimboxProjectSpec,
    client: RemoteMeshClient | None,
    executors: Mapping[str, RemoteMeshDriver] | None,
    *,
    local: Sequence[NodeCapabilityManifest] = (),
    supplied: Sequence[NodeCapabilityManifest] = (),
    paths: SimboxPaths | None = None,
) -> dict[tuple[str, BackendKind], tuple[SimboxDriver, NodeCapabilityManifest]]:
    """Bind each worker to one live observation, never to caller-supplied capabilities."""
    if client is None and executors is None:
        return {}
    if client is not None:
        if executors is not None:
            raise FabricError("Provide either remote_client or remote_executors")
        drivers, manifests = build_remote_mesh_executors(client, paths=paths)
    else:
        drivers = dict(executors or {})
        manifests = []
        for key, driver in drivers.items():
            if not isinstance(driver, RemoteMeshDriver) or key != driver.node_id:
                raise FabricError(f"Invalid RemoteMeshDriver binding for node {key!r}")
            if driver.enrollment_id is None:
                raise FabricError(f"Missing remote enrollment_id for node {key!r}")
        manifests = RemoteMeshDriver.probe_snapshot(tuple(drivers.values()))

    local_ids = {node.node_id for node in local}
    configured = {node.name: node.backend for node in spec.nodes}
    bound: dict[tuple[str, BackendKind], tuple[SimboxDriver, NodeCapabilityManifest]] = {}
    seen: set[str] = set()
    for node in manifests:
        nid = node.node_id
        if nid in local_ids or nid in seen:
            raise FabricError(f"Remote mesh node_id {nid!r} collides with another node")
        seen.add(nid)
        if configured.get(nid, node.backend) is not node.backend:
            raise FabricError(f"Remote mesh backend mismatch for configured node {nid!r}")
        executor = drivers.get(nid)
        validate_executor_binding(node, executor)
        if not isinstance(executor, RemoteMeshDriver) or executor.enrollment_id is None:
            raise FabricError(f"Missing remote enrollment_id for node {nid!r}")
        bound[nid, node.backend] = executor, node
    for candidate in supplied:
        if candidate.node_id in drivers:
            validate_executor_binding(candidate, drivers[candidate.node_id])
        elif candidate.status in _OPERATIONAL_NODE_STATUSES and any(
            label.strip().lower() == "remote" for label in candidate.labels
        ):
            raise FabricError(f"No bound remote executor for node {candidate.node_id!r}")
    return bound


def _merge_mesh_nodes(
    nodes: Sequence[NodeCapabilityManifest], mesh: _BoundDrivers
) -> list[NodeCapabilityManifest]:
    if not mesh:
        return list(nodes)
    by_id = {node.node_id: node for node in nodes}
    for _, manifest in mesh.values():
        by_id[manifest.node_id] = manifest
    return list(by_id.values())


def collect_node_manifests(
    spec: SimboxProjectSpec,
    registry: DriverRegistry,
    *,
    extra_nodes: Sequence[NodeCapabilityManifest] = (),
    remote_client: RemoteMeshClient | None = None,
    remote_executors: Mapping[str, RemoteMeshDriver] | None = None,
) -> list[NodeCapabilityManifest]:
    """Collect and deduplicate node manifests from local drivers, ``spec.nodes``, and extras.

    Probe local drivers concurrently and merge live mesh workers by node ID. Configured
    nodes without a probe remain offline. Supply a console client or node-keyed executors.
    """
    clean_spec = _validate_spec_arg(spec)
    clean_registry = _validate_registry_arg(registry)
    clean_extras = _validate_nodes_arg(extra_nodes, field_name="extra_nodes")

    local_manifests = _probe_registry_parallel(clean_registry)
    mesh = _discover_mesh(
        clean_spec, remote_client, remote_executors, local=local_manifests, supplied=clean_extras
    )
    return _merge_node_manifests(
        clean_spec, local_manifests, extra_nodes=_merge_mesh_nodes(clean_extras, mesh)
    )


_STRICT_DEVICE_BACKENDS: frozenset[BackendKind] = frozenset(
    {
        BackendKind.PHYSICAL_IOS,
        BackendKind.MAC_TART_VM,
        BackendKind.ANDROID,
    }
)


def _route_requirements_for_device(dev: DeviceSpec) -> RouteRequirements:
    required_backends = (
        (dev.backend,) if dev.backend is not None and dev.backend in _STRICT_DEVICE_BACKENDS else ()
    )
    req_rt_parsed = parse_runtime_token(dev.runtime) if dev.runtime is not None else None
    return RouteRequirements(
        step=StepKind.BOOT,
        platform=dev.platform,
        runtime=dev.runtime,
        preferred_backends=(dev.backend,) if dev.backend is not None else (),
        required_backends=required_backends,
        source_preset=(
            dev.preset
            if (
                dev.backend is BackendKind.MAC_TART_VM
                and (req_rt_parsed is None or req_rt_parsed.normalized != "macos")
            )
            else None
        ),
    )


def _fallback_node_for_teardown(
    dev: DeviceSpec,
    nodes: Sequence[NodeCapabilityManifest],
    *,
    disabled_node_ids: Collection[str] = (),
) -> tuple[str, BackendKind] | None:
    eligible_nodes = [n for n in nodes if n.node_id not in disabled_node_ids]
    if dev.backend is not None:
        for node in eligible_nodes:
            if node.backend is dev.backend:
                return node.node_id, node.backend
        synth_id = f"local-{dev.backend.value}"
        if synth_id in disabled_node_ids:
            return None
        return synth_id, dev.backend
    if eligible_nodes:
        first = eligible_nodes[0]
        return first.node_id, first.backend
    return None


def _resolve_validated_pairs(
    spec: SimboxProjectSpec,
    routed_by_device: Mapping[str, RouteDecision] | None = None,
) -> list[tuple[DeviceSpec, DeviceSpec]]:
    """Validate all ``paired_with`` links (strict 1:1) and normalize to ``(watch, phone)``."""
    device_map = {dev.name: dev for dev in spec.devices}
    emitted_pairs: set[frozenset[str]] = set()
    assigned_partner: dict[str, str] = {}
    resolved: list[tuple[DeviceSpec, DeviceSpec]] = []

    for dev in spec.devices:
        if dev.paired_with is None:
            continue
        if dev.paired_with == dev.name:
            raise FabricError(
                f"Conflicting pairing declaration: device {dev.name!r} cannot pair with itself",
                hint="Set paired_with to a distinct companion device in simbox.toml.",
            )
        partner = device_map.get(dev.paired_with)
        if partner is None:
            raise FabricError(
                f"Device {dev.name!r} references unknown paired_with device {dev.paired_with!r}",
                hint="Define both paired devices under [devices.*] in simbox.toml.",
            )
        if partner.paired_with is not None and partner.paired_with != dev.name:
            raise FabricError(
                f"Conflicting pairing declaration: {dev.name!r} pairs with {partner.name!r}, "
                f"but {partner.name!r} pairs with {partner.paired_with!r}",
                hint="Ensure paired_with references are consistent between paired devices.",
            )

        existing_for_dev = assigned_partner.get(dev.name)
        if existing_for_dev is not None and existing_for_dev != partner.name:
            raise FabricError(
                f"Conflicting pairing declaration: device {dev.name!r} is already paired with "
                f"{existing_for_dev!r} and cannot also pair with {partner.name!r}",
                hint="Each watch and phone may belong to at most one pairing in simbox.toml.",
            )
        existing_for_partner = assigned_partner.get(partner.name)
        if existing_for_partner is not None and existing_for_partner != dev.name:
            raise FabricError(
                f"Conflicting pairing declaration: device {partner.name!r} is already paired with "
                f"{existing_for_partner!r} and cannot also pair with {dev.name!r}",
                hint="Each watch and phone may belong to at most one pairing in simbox.toml.",
            )

        pair_key = frozenset((dev.name, partner.name))
        if pair_key in emitted_pairs:
            continue
        emitted_pairs.add(pair_key)
        assigned_partner[dev.name] = partner.name
        assigned_partner[partner.name] = dev.name

        p1 = dev.platform.lower()
        p2 = partner.platform.lower()
        if {p1, p2} != {"watchos", "ios"}:
            raise FabricError(
                f"Incompatible pairing between {dev.name!r} (platform={dev.platform!r}) and "
                f"{partner.name!r} (platform={partner.platform!r}): pairing requires one "
                "'watchos' device and one 'ios' phone device",
                hint="Pair a watchOS device with an iOS iPhone device in simbox.toml.",
            )

        watch_dev, phone_dev = (dev, partner) if p1 == "watchos" else (partner, dev)
        if "ipad" in phone_dev.preset.lower():
            raise FabricError(
                f"Incompatible pairing between watch {watch_dev.name!r} and non-iPhone device "
                f"{phone_dev.name!r} (preset={phone_dev.preset!r})",
                hint="Pair a watchOS device with an iPhone iOS preset.",
            )

        if routed_by_device is not None:
            watch_node = routed_by_device[watch_dev.name].selected_node
            phone_node = routed_by_device[phone_dev.name].selected_node
            if (watch_node.node_id, watch_node.backend) != (phone_node.node_id, phone_node.backend):
                raise FabricError(
                    f"Paired devices {watch_dev.name!r} "
                    f"({watch_node.node_id}/{watch_node.backend.value}) and {phone_dev.name!r} "
                    f"({phone_node.node_id}/{phone_node.backend.value}) must be placed on the "
                    "same node and backend",
                    hint=(
                        "Pin both paired devices to the same backend/node or adjust "
                        "routing constraints."
                    ),
                )

        resolved.append((watch_dev, phone_dev))

    return resolved


def _ensure_unique_route_provenance(
    decision: RouteDecision,
    seen_payloads: set[str],
) -> RouteDecision:
    """Guarantee distinct fixed provenance records across devices in one topology plan."""
    prov = decision.provenance
    serialized = json.dumps(prov.to_dict(), sort_keys=True, separators=(",", ":"), allow_nan=False)
    if serialized not in seen_payloads:
        seen_payloads.add(serialized)
        return decision

    recorded_at = prov.recorded_at
    if recorded_at:
        try:
            dt = datetime.fromisoformat(recorded_at.replace("Z", "+00:00"))
        except ValueError:
            dt = None
        if dt is not None:
            while serialized in seen_payloads:
                dt = dt + timedelta(microseconds=1)
                prov = replace(
                    prov,
                    recorded_at=dt.isoformat().replace("+00:00", "Z"),
                )
                serialized = json.dumps(
                    prov.to_dict(), sort_keys=True, separators=(",", ":"), allow_nan=False
                )
            seen_payloads.add(serialized)
            return replace(decision, provenance=prov)

    seen_payloads.add(serialized)
    return decision


def _is_node_bound_to_local_driver(
    node: NodeCapabilityManifest,
    driver: SimboxDriver,
) -> bool:
    """Return True when ``node`` targets the locally registered ``driver``."""
    labels_lower = {lbl.strip().lower() for lbl in node.labels}
    if "remote" in labels_lower:
        return False
    if "local" in labels_lower or node.node_id.startswith("local-"):
        return True
    try:
        driver_node_id = getattr(driver, "node_id", None)
    except (SimboxError, OSError, ValueError, RuntimeError, AttributeError):
        driver_node_id = None
    return isinstance(driver_node_id, str) and driver_node_id == node.node_id


def _node_pairing_rejection_reason(
    node: NodeCapabilityManifest,
    registry: DriverRegistry | None,
) -> str | None:
    """Return a rejection reason if ``registry`` proves ``node`` cannot execute ``pair_devices``."""
    if registry is None or not registry.has(node.backend):
        return None
    driver = registry.get(node.backend)
    if not _is_node_bound_to_local_driver(node, driver):
        return None
    if callable(getattr(driver, "pair_devices", None)):
        return None
    return (
        f"driver {type(driver).__name__} for backend '{node.backend.value}' on node "
        f"'{node.node_id}' does not support device pairing (pair_devices)"
    )


_BoundDrivers = Mapping[tuple[str, BackendKind], tuple[SimboxDriver, NodeCapabilityManifest]]


def _select_common_node_for_pair(
    router: PolicyRouter,
    nodes: Sequence[NodeCapabilityManifest],
    watch_dev: DeviceSpec,
    phone_dev: DeviceSpec,
    *,
    registry: DriverRegistry | None = None,
    executors: _BoundDrivers | None = None,
    mesh: _BoundDrivers,
    remote_ids: Collection[str] = (),
) -> tuple[int, NodeCapabilityManifest]:
    """Select the highest-ranked common eligible node satisfying both devices in a pair."""
    if (
        watch_dev.backend is not None
        and phone_dev.backend is not None
        and watch_dev.backend is not phone_dev.backend
    ):
        raise FabricError(
            f"Paired devices {watch_dev.name!r} (backend={watch_dev.backend.value}) and "
            f"{phone_dev.name!r} (backend={phone_dev.backend.value}) must be placed on the "
            "same node and backend",
            hint=(
                "Pin both paired devices to the same backend/node or adjust routing constraints."
            ),
        )

    watch_req = _route_requirements_for_device(watch_dev)
    phone_req = _route_requirements_for_device(phone_dev)

    common_candidates: list[tuple[int, str, int, NodeCapabilityManifest]] = []
    pairing_rejected: list[tuple[str, str]] = []
    for idx, node in enumerate(nodes):
        watch_ok, watch_score, _ = router.evaluate_node(node, watch_req)
        if not watch_ok:
            continue
        phone_ok, phone_score, _ = router.evaluate_node(node, phone_req)
        if not phone_ok:
            continue
        pair_reject_reason = _node_pairing_rejection_reason(node, registry)
        if pair_reject_reason is not None:
            pairing_rejected.append((node.node_id, pair_reject_reason))
            continue
        remote = mesh.get((node.node_id, node.backend))
        if remote is not None:
            if not callable(getattr(remote[0], "pair_devices", None)):
                pairing_rejected.append((node.node_id, "mesh executor lacks pair_devices"))
                continue
        elif executors is not None:
            try:
                for member in (watch_dev, phone_dev):
                    _validate_local_driver_binding(
                        executors,
                        node_id=node.node_id,
                        backend=node.backend,
                        action="boot",
                        device_name=member.name,
                        selected_node=node,
                        device=member,
                        configured_remote_node_ids=remote_ids,
                    )
            except FabricError as exc:
                pairing_rejected.append((node.node_id, exc.message))
                continue
        common_candidates.append((-(watch_score + phone_score), node.node_id, idx, node))

    if common_candidates:
        common_candidates.sort(key=lambda item: (item[0], item[1], item[2]))
        _, _, winner_idx, winner_node = common_candidates[0]
        return winner_idx, winner_node

    if pairing_rejected:
        details = "; ".join(f"{node_id}: {reason}" for node_id, reason in pairing_rejected)
        raise FabricError(
            f"Paired devices {watch_dev.name!r} and {phone_dev.name!r} cannot be placed: "
            f"no common eligible node supports device pairing (pair_devices) ({details})",
            hint=(
                "Use a backend driver that implements pair_devices() or remove "
                "paired_with from simbox.toml."
            ),
        )

    # Surface the exact policy/capability error if either device has no eligible node at all.
    watch_solo = router.select_node(nodes, watch_req)
    phone_solo = router.select_node(nodes, phone_req)
    raise FabricError(
        f"Paired devices {watch_dev.name!r} and {phone_dev.name!r} must be placed on the "
        "same node and backend, but no common eligible node satisfies both devices "
        f"({watch_dev.name!r} matched {watch_solo.selected_node.node_id}/"
        f"{watch_solo.selected_node.backend.value}; {phone_dev.name!r} matched "
        f"{phone_solo.selected_node.node_id}/{phone_solo.selected_node.backend.value})",
        hint=(
            "Ensure at least one ready node supports both paired devices' platforms and "
            "runtimes, or adjust routing constraints in simbox.toml."
        ),
    )


def _route_paired_device_on_node(
    router: PolicyRouter,
    nodes: Sequence[NodeCapabilityManifest],
    *,
    winner_idx: int,
    winner_node: NodeCapabilityManifest,
    req: RouteRequirements,
    partner_req: RouteRequirements,
    partner_name: str,
    registry: DriverRegistry | None = None,
) -> RouteDecision:
    decision = router.select_node((winner_node,), req)
    rejected: list[tuple[str, str]] = []
    for idx, node in enumerate(nodes):
        if idx == winner_idx:
            continue
        eligible, _score, reasons = router.evaluate_node(node, req)
        if not eligible:
            rejected.append((node.node_id, reasons[0] if reasons else "ineligible"))
            continue
        partner_ok, _partner_score, _partner_reasons = router.evaluate_node(node, partner_req)
        if not partner_ok:
            rejected.append(
                (
                    node.node_id,
                    f"node '{node.node_id}' does not satisfy paired companion '{partner_name}'",
                )
            )
            continue
        pair_reject_reason = _node_pairing_rejection_reason(node, registry)
        if pair_reject_reason is not None:
            rejected.append((node.node_id, pair_reject_reason))
    return replace(decision, rejected_nodes=tuple(rejected))


def plan_topology(
    spec: SimboxProjectSpec,
    *,
    nodes: Sequence[NodeCapabilityManifest] = (),
    action: str = "up",
    registry: DriverRegistry | None = None,
    remote_client: RemoteMeshClient | None = None,
    remote_executors: Mapping[str, RemoteMeshDriver] | None = None,
) -> TopologyPlan:
    """Build a declarative :class:`TopologyPlan` for ``action`` (``"up"`` or ``"down"``)."""
    clean_spec = _validate_spec_arg(spec)
    supplied = _validate_nodes_arg(nodes)
    local: Sequence[NodeCapabilityManifest] = ()
    if registry is not None and (remote_client is not None or remote_executors is not None):
        local = _probe_registry_parallel(_validate_registry_arg(registry))
    mesh = _discover_mesh(
        clean_spec, remote_client, remote_executors, local=local, supplied=supplied
    )
    candidates: Sequence[NodeCapabilityManifest] = supplied
    if not supplied and (remote_client is not None or remote_executors is not None):
        candidates = _merge_node_manifests(clean_spec, local)
    return _plan_topology(
        clean_spec,
        nodes=_merge_mesh_nodes(candidates, mesh),
        action=action,
        registry=registry,
        executors=None,
        mesh=mesh,
    )


def _plan_topology(
    spec: SimboxProjectSpec,
    *,
    nodes: Sequence[NodeCapabilityManifest],
    action: str,
    registry: DriverRegistry | None,
    executors: _BoundDrivers | None,
    mesh: _BoundDrivers,
) -> TopologyPlan:
    clean_spec = _validate_spec_arg(spec)
    validated_nodes = _validate_nodes_arg(nodes, field_name="nodes")
    clean_nodes = tuple(_apply_spec_node_policies(clean_spec, validated_nodes))
    clean_registry = _validate_registry_arg(registry) if registry is not None else None
    if not isinstance(action, str) or action not in _VALID_PLAN_ACTIONS:
        raise FabricError(
            f"Unsupported topology action {action!r}",
            hint="Use action='up' or action='down'.",
        )

    warnings: list[str] = [sanitize_warning(w) for w in validate_project_spec(clean_spec) if w]
    router = PolicyRouter(clean_spec.policy)

    actions: list[TopologyAction] = []
    routes: list[RouteDecision] = []

    if action == "up":
        validated_pairs = _resolve_validated_pairs(clean_spec)
        pair_info_by_device: dict[str, tuple[DeviceSpec, DeviceSpec, str]] = {}
        for watch_dev, phone_dev in validated_pairs:
            pair_info_by_device[watch_dev.name] = (watch_dev, phone_dev, phone_dev.name)
            pair_info_by_device[phone_dev.name] = (watch_dev, phone_dev, watch_dev.name)

        pair_node_by_device: dict[str, tuple[int, NodeCapabilityManifest]] = {}
        routed_by_device: dict[str, RouteDecision] = {}
        seen_provenance_payloads: set[str] = set()
        for dev in clean_spec.devices:
            req = _route_requirements_for_device(dev)
            kvm_rejections = [
                (node.node_id, reason)
                for node in clean_nodes
                if (reason := _kvm_profile_rejection_reason(dev, node)) is not None
            ]
            if kvm_rejections:
                kvm_excluded = tuple(nid for nid, _ in kvm_rejections)
                req = replace(
                    req,
                    exclude_nodes=tuple(dict.fromkeys((*req.exclude_nodes, *kvm_excluded))),
                )
            pair_info = pair_info_by_device.get(dev.name)
            if pair_info is not None:
                watch_dev, phone_dev, partner_name = pair_info
                chosen = pair_node_by_device.get(dev.name)
                if chosen is None:
                    chosen = _select_common_node_for_pair(
                        router,
                        clean_nodes,
                        watch_dev,
                        phone_dev,
                        registry=clean_registry,
                        executors=executors,
                        mesh=mesh,
                        remote_ids=_configured_remote_node_ids(clean_spec),
                    )
                    pair_node_by_device[watch_dev.name] = chosen
                    pair_node_by_device[phone_dev.name] = chosen
                winner_idx, winner_node = chosen
                partner_dev = phone_dev if dev.name == watch_dev.name else watch_dev
                raw_decision = _route_paired_device_on_node(
                    router,
                    clean_nodes,
                    winner_idx=winner_idx,
                    winner_node=winner_node,
                    req=req,
                    partner_req=_route_requirements_for_device(partner_dev),
                    partner_name=partner_name,
                    registry=clean_registry,
                )
            else:
                try:
                    raw_decision = router.select_node(clean_nodes, req)
                except FabricError as exc:
                    if kvm_rejections and not isinstance(exc, PolicyViolationError):
                        details = "; ".join(reason for _, reason in kvm_rejections)
                        raise FabricError(
                            f"{exc.message} (KVM profile constraints: {details})",
                            hint=exc.hint,
                        ) from exc
                    raise

            decision = _ensure_unique_route_provenance(
                raw_decision,
                seen_provenance_payloads,
            )
            routes.append(decision)
            routed_by_device[dev.name] = decision
            actions.append(
                TopologyAction(
                    device_name=dev.name,
                    action="boot",
                    node_id=decision.selected_node.node_id,
                    backend=decision.selected_node.backend,
                    reason=_sanitize_reason(
                        f"Boot {dev.name} ({dev.platform}/{dev.preset}) on "
                        f"{decision.selected_node.node_id} (score={decision.score})"
                    ),
                )
            )

        validated_pairs = _resolve_validated_pairs(clean_spec, routed_by_device)
        for watch_dev, phone_dev in validated_pairs:
            watch_decision = routed_by_device[watch_dev.name]
            actions.append(
                TopologyAction(
                    device_name=watch_dev.name,
                    action="pair",
                    node_id=watch_decision.selected_node.node_id,
                    backend=watch_decision.selected_node.backend,
                    reason=_sanitize_reason(
                        f"Pair {watch_dev.name} with {phone_dev.name} on "
                        f"{watch_decision.selected_node.node_id}"
                    ),
                )
            )
    else:
        disabled_node_ids = _configured_disabled_node_ids(clean_spec)
        for dev in reversed(clean_spec.devices):
            req = _route_requirements_for_device(dev)
            try:
                decision = router.select_node(clean_nodes, req)
            except PolicyViolationError:
                raise
            except FabricError:
                fallback = _fallback_node_for_teardown(
                    dev,
                    clean_nodes,
                    disabled_node_ids=disabled_node_ids,
                )
                if fallback is None:
                    raise
                node_id, backend = fallback
                warnings.append(
                    sanitize_warning(
                        f"No ready node matched {dev.name!r} during teardown; "
                        f"falling back to {node_id} ({backend.value})."
                    )
                )
                if backend is BackendKind.PHYSICAL_IOS:
                    actions.append(
                        TopologyAction(
                            device_name=dev.name,
                            action="noop",
                            node_id=node_id,
                            backend=backend,
                            reason=_sanitize_reason(
                                f"Release topology ownership of externally managed physical iOS "
                                f"device {dev.name} on {node_id} without powering it off (fallback)"
                            ),
                        )
                    )
                else:
                    actions.append(
                        TopologyAction(
                            device_name=dev.name,
                            action="stop",
                            node_id=node_id,
                            backend=backend,
                            reason=_sanitize_reason(f"Stop {dev.name} on {node_id} (fallback)"),
                        )
                    )
                continue

            routes.append(decision)
            if decision.selected_node.backend is BackendKind.PHYSICAL_IOS:
                actions.append(
                    TopologyAction(
                        device_name=dev.name,
                        action="noop",
                        node_id=decision.selected_node.node_id,
                        backend=decision.selected_node.backend,
                        reason=_sanitize_reason(
                            f"Release topology ownership of externally managed physical iOS "
                            f"device {dev.name} on {decision.selected_node.node_id} "
                            "without powering it off"
                        ),
                    )
                )
            else:
                actions.append(
                    TopologyAction(
                        device_name=dev.name,
                        action="stop",
                        node_id=decision.selected_node.node_id,
                        backend=decision.selected_node.backend,
                        reason=_sanitize_reason(
                            f"Stop {dev.name} on {decision.selected_node.node_id}"
                        ),
                    )
                )

    return TopologyPlan(
        project_name=clean_spec.project_name,
        actions=tuple(actions),
        routes=tuple(routes),
        warnings=tuple(warnings),
    )


def _validate_json_values_finite(obj: Any, *, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Iteratively reject non-finite floats (e.g. ``1e500``), deep nesting, and surrogates."""
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise FabricError(
                f"Topology state JSON exceeds maximum nesting depth of {max_depth}",
                hint="Remove the corrupted topology-state.json file and re-run 'simbox up'.",
            )
        if isinstance(current, float):
            if not math.isfinite(current):
                raise FabricError(
                    f"Topology state JSON contains non-finite float value {current!r}",
                    hint="Remove the corrupted topology-state.json file and re-run 'simbox up'.",
                )
        elif isinstance(current, str):
            if "\x00" in current or has_surrogates(current):
                raise FabricError(
                    "Topology state JSON contains NUL or surrogate characters",
                    hint="Remove the corrupted topology-state.json file and re-run 'simbox up'.",
                )
        elif isinstance(current, dict):
            for key, val in current.items():
                if not isinstance(key, str) or "\x00" in key or has_surrogates(key):
                    raise FabricError(
                        "Topology state JSON contains invalid object key",
                        hint=(
                            "Remove the corrupted topology-state.json file and re-run 'simbox up'."
                        ),
                    )
                stack.append((val, depth + 1))
        elif isinstance(current, list):
            for item in current:
                stack.append((item, depth + 1))


def _validate_required_state_token(value: object, field_name: str) -> str:
    if value is None:
        raise FabricError(f"Invalid topology state field {field_name}: must not be null")
    if not isinstance(value, str) or not value.strip():
        raise FabricError(
            f"Invalid topology state field {field_name}: expected non-empty string, "
            f"got {type(value).__name__}"
        )
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"Invalid topology state field {field_name}: contains control characters")
    return value


def _validate_optional_state_token(value: object, field_name: str) -> str | None:
    if value is None:
        return None
    return _validate_required_state_token(value, field_name)


def _validate_device_state_entry(
    raw_entry: object,
    *,
    field_prefix: str,
    fallback_name: str | None = None,
    fallback_updated_at: str | None = None,
) -> dict[str, Any]:
    if not isinstance(raw_entry, dict):
        raise FabricError(
            f"Invalid {field_prefix}: expected a JSON object, got {type(raw_entry).__name__}"
        )
    raw_device_name = raw_entry.get("device_name")
    if raw_device_name is None and fallback_name is not None:
        raw_device_name = raw_entry.get("name", fallback_name)
    device_name = validate_fabric_slug(raw_device_name, f"{field_prefix}.device_name")

    raw_device_id = raw_entry.get("device_id")
    raw_udid = raw_entry.get("udid")
    if raw_device_id is not None:
        explicit_id_source: object = raw_device_id
        had_nonempty_explicit_id = isinstance(raw_device_id, str) and bool(raw_device_id.strip())
    elif raw_udid is not None and not isinstance(raw_udid, str):
        explicit_id_source = raw_udid
        had_nonempty_explicit_id = False
    elif isinstance(raw_udid, str) and raw_udid.strip():
        explicit_id_source = raw_udid
        had_nonempty_explicit_id = True
    else:
        explicit_id_source = device_name
        had_nonempty_explicit_id = False
    device_id = _validate_required_state_token(explicit_id_source, f"{field_prefix}.device_id")
    if raw_device_id is not None and raw_udid is not None:
        if not isinstance(raw_udid, str):
            raise FabricError(
                f"Invalid {field_prefix}.udid: expected string, got {type(raw_udid).__name__}"
            )
        if raw_udid.strip():
            clean_udid = _validate_required_state_token(raw_udid, f"{field_prefix}.udid")
            if _normalize_physical_id(device_id) != _normalize_physical_id(clean_udid):
                raise FabricError(
                    f"Contradictory {field_prefix} identifiers: device_id={device_id!r} "
                    f"disagrees with udid={clean_udid!r}"
                )
    if "device_id_kind" not in raw_entry:
        # Only legacy rows lack provenance. Never infer a UUID from a damaged tag.
        device_id_kind = (
            "uuid"
            if had_nonempty_explicit_id
            and device_id != device_name
            and is_uuid_identifier(device_id)
            else "name"
        )
    else:
        raw_kind = raw_entry["device_id_kind"]
        if (
            not isinstance(raw_kind, str)
            or raw_kind not in ("name", "uuid")
            or (
                raw_kind == "uuid"
                and (not had_nonempty_explicit_id or not is_uuid_identifier(device_id))
            )
        ):
            raise FabricError(f"Invalid {field_prefix}.device_id_kind for recorded device ID")
        device_id_kind = raw_kind

    node_id = validate_fabric_slug(raw_entry.get("node_id"), f"{field_prefix}.node_id")
    raw_backend = raw_entry.get("backend")
    if not isinstance(raw_backend, str):
        raise FabricError(
            f"Invalid {field_prefix}.backend: expected backend string, "
            f"got {type(raw_backend).__name__}"
        )
    try:
        backend = BackendKind(raw_backend)
    except ValueError as exc:
        raise FabricError(f"Invalid {field_prefix}.backend: {raw_backend!r}") from exc

    platform = validate_fabric_slug(raw_entry.get("platform"), f"{field_prefix}.platform")
    preset = _validate_required_state_token(raw_entry.get("preset"), f"{field_prefix}.preset")

    runtime = _validate_optional_state_token(raw_entry.get("runtime"), f"{field_prefix}.runtime")
    raw_paired = raw_entry.get("paired_with")
    paired_with = (
        None
        if raw_paired is None
        else validate_fabric_slug(raw_paired, f"{field_prefix}.paired_with")
    )
    raw_state = raw_entry.get("state", "running")
    state_str = _validate_required_state_token(raw_state, f"{field_prefix}.state")
    raw_unconfirmed = raw_entry.get("ownership_unconfirmed", False)
    if not isinstance(raw_unconfirmed, bool):
        raise FabricError(
            f"Invalid {field_prefix}.ownership_unconfirmed: expected boolean, "
            f"got {type(raw_unconfirmed).__name__}"
        )

    raw_updated = raw_entry.get("updated_at")
    if raw_updated is None:
        updated_at = fallback_updated_at or utc_now_iso()
    else:
        if not isinstance(raw_updated, str):
            raise FabricError(
                f"Invalid {field_prefix}.updated_at: expected string, "
                f"got {type(raw_updated).__name__}"
            )
        if "\x00" in raw_updated or has_control_chars(raw_updated) or has_surrogates(raw_updated):
            raise FabricError(f"Invalid {field_prefix}.updated_at: contains control characters")
        cleaned_updated = raw_updated.strip()
        updated_at = cleaned_updated if cleaned_updated else (fallback_updated_at or utc_now_iso())

    entry: dict[str, Any] = {
        "device_name": device_name,
        "device_id": device_id,
        "device_id_kind": device_id_kind,
        "node_id": node_id,
        "backend": backend.value,
        "platform": platform,
        "preset": preset,
        "runtime": runtime,
        "paired_with": paired_with,
        "state": state_str,
        "updated_at": updated_at,
    }
    is_remote = _validate_bool_arg(raw_entry.get("is_remote", False), f"{field_prefix}.is_remote")
    if is_remote:
        try:
            provenance = HardwareProvenance(raw_entry.get("provenance", ""))
        except (TypeError, ValueError) as exc:
            raise FabricError(f"Invalid {field_prefix}.provenance") from exc
        entry.update(
            is_remote=True,
            provenance=provenance.value,
            enrollment_id=validate_enrollment_id(raw_entry.get("enrollment_id")),
        )
    elif "enrollment_id" in raw_entry or "provenance" in raw_entry:
        raise FabricError(f"Missing remote marker for {field_prefix}")
    if "expected_serials" in raw_entry:
        serials = raw_entry["expected_serials"]
        if backend is not BackendKind.ANDROID or not isinstance(serials, list) or len(serials) > 1:
            raise FabricError(f"Invalid {field_prefix}.expected_serials")
        entry["expected_serials"] = sorted(validate_android_serials(serials) or ())
    if "tart_identity" in raw_entry:
        if backend is not BackendKind.MAC_TART_VM:
            raise FabricError(f"Invalid {field_prefix}.tart_identity")
        entry["tart_identity"] = validate_tart_identity(raw_entry["tart_identity"])
    if raw_unconfirmed:
        entry["ownership_unconfirmed"] = True
    return entry


def _validate_and_normalize_topology_state(
    payload: Any,
    state_path: Path,
) -> dict[str, Any]:
    """Validate persisted v1 or v2 topology state and normalize to schema v2."""
    if not isinstance(payload, dict):
        raise FabricError(
            f"Invalid topology state in {state_path}: expected a JSON object, "
            f"got {type(payload).__name__}",
            hint="Remove the malformed topology-state.json file and re-run 'simbox up'.",
        )

    schema_version = payload.get("schema_version")
    if isinstance(schema_version, bool) or not isinstance(schema_version, int):
        raise FabricError(
            f"Invalid topology state in {state_path}: missing or invalid schema_version",
            hint="Remove the malformed topology-state.json file and re-run 'simbox up'.",
        )

    raw_top_updated = payload.get("updated_at")
    if raw_top_updated is not None:
        if not isinstance(raw_top_updated, str):
            raise FabricError(
                f"Invalid topology state in {state_path}: updated_at must be a string",
                hint="Remove the malformed topology-state.json file and re-run 'simbox up'.",
            )
        if (
            "\x00" in raw_top_updated
            or has_control_chars(raw_top_updated)
            or has_surrogates(raw_top_updated)
        ):
            raise FabricError(
                f"Invalid topology state in {state_path}: updated_at contains control characters",
                hint="Remove the malformed topology-state.json file and re-run 'simbox up'.",
            )
    top_updated = raw_top_updated.strip() if isinstance(raw_top_updated, str) else ""

    if schema_version == 1:
        project_name = validate_fabric_slug(
            payload.get("project_name"), f"{state_path}.project_name"
        )
        raw_devices = payload.get("devices")
        if not isinstance(raw_devices, dict):
            raise FabricError(
                f"Invalid v1 topology state in {state_path}: devices must be a JSON object",
                hint="Remove the malformed topology-state.json file and re-run 'simbox up'.",
            )
        migrated_ts = top_updated or utc_now_iso()
        normalized_devices: list[dict[str, Any]] = []
        seen_names: set[str] = set()
        seen_v1_physical_identities: set[tuple[str, str, str]] = set()
        for dev_key, dev_val in raw_devices.items():
            clean_key = validate_fabric_slug(dev_key, f"{state_path}.devices key")
            if clean_key in seen_names:
                raise FabricError(
                    f"Duplicate device {clean_key!r} in topology state {state_path}",
                    hint="Remove the corrupted topology-state.json file and re-run 'simbox up'.",
                )
            seen_names.add(clean_key)
            entry = _validate_device_state_entry(
                dev_val,
                field_prefix=f"devices.{clean_key}",
                fallback_name=clean_key,
                fallback_updated_at=migrated_ts,
            )
            v1_physical_key = (
                entry["node_id"],
                entry["backend"],
                _normalize_physical_id(entry["device_id"]),
            )
            if v1_physical_key in seen_v1_physical_identities:
                raise FabricError(
                    f"Duplicate device {entry['device_name']!r} ({entry['device_id']!r} on "
                    f"{entry['node_id']}/{entry['backend']}) in v1 topology state {state_path}",
                    hint="Remove the corrupted topology-state.json file and re-run 'simbox up'.",
                )
            seen_v1_physical_identities.add(v1_physical_key)
            normalized_devices.append(entry)

        source_path = payload.get("source_path")
        if source_path is not None and not isinstance(source_path, str):
            raise FabricError(
                f"Invalid v1 topology state in {state_path}: source_path must be a string or null"
            )
        raw_status = payload.get("status", "active" if normalized_devices else "stopped")
        if not isinstance(raw_status, str) or not raw_status.strip():
            raise FabricError(
                f"Invalid v1 topology state in {state_path}: status must be a non-empty string"
            )

        projects: dict[str, Any] = {}
        if normalized_devices:
            projects[project_name] = {
                "project_name": project_name,
                "source_path": source_path,
                "status": raw_status,
                "updated_at": migrated_ts,
                "devices": normalized_devices,
            }
        return {
            "schema_version": TOPOLOGY_STATE_SCHEMA_VERSION,
            "updated_at": top_updated,
            "projects": projects,
        }

    if schema_version != TOPOLOGY_STATE_SCHEMA_VERSION:
        raise FabricError(
            f"Unsupported topology state schema_version {schema_version!r} in {state_path}",
            hint="Upgrade simbox or reset topology-state.json.",
        )

    raw_projects = payload.get("projects")
    if not isinstance(raw_projects, dict):
        raise FabricError(
            f"Invalid topology state in {state_path}: 'projects' must be a JSON object",
            hint="Remove the malformed topology-state.json file and re-run 'simbox up'.",
        )

    normalized_projects: dict[str, Any] = {}
    for proj_key, proj_val in raw_projects.items():
        clean_proj = validate_fabric_slug(proj_key, "projects key")
        if not isinstance(proj_val, dict):
            raise FabricError(
                f"Invalid topology state for project {clean_proj!r}: expected a JSON object"
            )
        inner_name = validate_fabric_slug(
            proj_val.get("project_name"), f"projects.{clean_proj}.project_name"
        )
        if inner_name != clean_proj:
            raise FabricError(
                f"Project name mismatch in topology state: key {clean_proj!r} != {inner_name!r}"
            )
        proj_source = proj_val.get("source_path")
        if proj_source is not None and not isinstance(proj_source, str):
            raise FabricError(f"Invalid projects.{clean_proj}.source_path: expected string or null")
        proj_status = proj_val.get("status", "active")
        if not isinstance(proj_status, str) or not proj_status.strip():
            raise FabricError(f"Invalid projects.{clean_proj}.status: expected non-empty string")
        raw_proj_updated = proj_val.get("updated_at")
        if raw_proj_updated is None:
            proj_updated = top_updated or utc_now_iso()
        else:
            if not isinstance(raw_proj_updated, str):
                raise FabricError(f"Invalid projects.{clean_proj}.updated_at: expected string")
            if (
                "\x00" in raw_proj_updated
                or has_control_chars(raw_proj_updated)
                or has_surrogates(raw_proj_updated)
            ):
                raise FabricError(
                    f"Invalid projects.{clean_proj}.updated_at: contains control characters"
                )
            proj_updated = raw_proj_updated.strip() or (top_updated or utc_now_iso())

        raw_proj_devices = proj_val.get("devices")
        if not isinstance(raw_proj_devices, list):
            raise FabricError(
                f"Invalid projects.{clean_proj}.devices: expected a JSON array, "
                f"got {type(raw_proj_devices).__name__}"
            )
        norm_proj_devices: list[dict[str, Any]] = []
        seen_physical_identities: set[tuple[str, str, str]] = set()
        for idx, raw_dev in enumerate(raw_proj_devices):
            entry = _validate_device_state_entry(
                raw_dev,
                field_prefix=f"projects.{clean_proj}.devices[{idx}]",
                fallback_updated_at=proj_updated,
            )
            physical_key = (
                entry["node_id"],
                entry["backend"],
                _normalize_physical_id(entry["device_id"]),
            )
            if physical_key in seen_physical_identities:
                raise FabricError(
                    f"Duplicate device {entry['device_name']!r} ({entry['device_id']!r} on "
                    f"{entry['node_id']}/{entry['backend']}) in projects.{clean_proj}.devices"
                )
            seen_physical_identities.add(physical_key)
            norm_proj_devices.append(entry)

        normalized_projects[clean_proj] = {
            "project_name": clean_proj,
            "source_path": proj_source,
            "status": proj_status,
            "updated_at": proj_updated,
            "devices": norm_proj_devices,
        }

    return {
        "schema_version": TOPOLOGY_STATE_SCHEMA_VERSION,
        "updated_at": top_updated,
        "projects": normalized_projects,
    }


def load_topology_state(paths: SimboxPaths) -> dict[str, Any]:
    """Safely load and validate persisted topology state from ``topology-state.json``.

    Returns ``{}`` if the state file does not exist. Supports schema v2 and backward-reads
    schema v1 (normalizing to schema v2). Rejects non-finite floats (including numeric
    overflow such as ``1e500``), symlinks, oversized files, invalid UTF-8, and schema errors
    as :class:`FabricError`.
    """
    clean_paths = _validate_paths_arg(paths)
    state_path = _topology_state_path(clean_paths)

    try:
        raw_bytes = read_bounded_regular_bytes(
            state_path,
            MAX_TOPOLOGY_STATE_BYTES,
            follow_symlinks=False,
        )
    except FileNotFoundError:
        return {}
    except IsADirectoryError as exc:
        raise FabricError(
            f"Topology state path is a directory, not a regular file: {state_path}",
            hint="Remove the unexpected directory at SIMBOX_HOME/fabric/topology-state.json.",
        ) from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FabricError(
                f"Refusing to read symlink topology state file: {state_path}",
                hint="Replace the symlink with a regular topology-state.json file.",
            ) from exc
        if exc.errno == errno.EFBIG:
            raise FabricError(
                f"Topology state file exceeds maximum size of {MAX_TOPOLOGY_STATE_BYTES} bytes: "
                f"{state_path}",
                hint="Remove or reset the oversized topology-state.json file.",
            ) from exc
        if exc.errno == errno.EINVAL:
            raise FabricError(
                f"Topology state path is not a regular file: {state_path}",
                hint="Ensure SIMBOX_HOME/fabric/topology-state.json is a regular file.",
            ) from exc
        raise FabricError(
            f"Failed to read topology state file {state_path}: {exc}",
            hint="Verify permissions and readability of SIMBOX_HOME/fabric/topology-state.json.",
        ) from exc

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FabricError(
            f"Topology state file {state_path} is not valid UTF-8: {exc}",
            hint="Remove the corrupted topology-state.json file and re-run 'simbox up'.",
        ) from exc

    try:
        payload = strict_json_loads(raw_text)
        _validate_json_values_finite(payload)
        return _validate_and_normalize_topology_state(payload, state_path)
    except FabricError:
        raise
    except (json.JSONDecodeError, ValueError, TypeError, RecursionError) as exc:
        raise FabricError(
            f"Corrupted topology state JSON in {state_path}: {exc}",
            hint="Remove the corrupted topology-state.json file and re-run 'simbox up'.",
        ) from exc


def _check_state_capacity(paths: SimboxPaths, payload: dict[str, Any]) -> None:
    state_path = _topology_state_path(paths)
    try:
        serialized = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
        serialized_size = len(serialized.encode("utf-8"))
    except (ValueError, TypeError) as exc:
        raise FabricError(
            f"Failed to serialize topology state for {state_path}: {exc}",
            hint="Check topology state payload for non-JSON or non-finite values.",
        ) from exc
    if serialized_size > MAX_TOPOLOGY_STATE_BYTES:
        raise FabricError(
            f"Serialized topology state ({serialized_size} bytes) exceeds maximum size of "
            f"{MAX_TOPOLOGY_STATE_BYTES} bytes: {state_path}",
            hint=(
                "Prune or remove stale project entries from topology-state.json "
                "(e.g. via 'simbox down') before retrying."
            ),
        )


def _write_topology_state_unlocked(paths: SimboxPaths, payload: dict[str, Any]) -> None:
    """Persist topology state atomically while the topology lock is held."""
    _check_state_capacity(paths, payload)
    state_path = _topology_state_path(paths)
    try:
        atomic_write_json(state_path, payload, mode=0o600)
    except (OSError, ValueError, TypeError) as exc:
        raise FabricError(
            f"Failed to persist topology state to {state_path}: {exc}",
            hint="Check permissions and available disk space under SIMBOX_HOME/fabric.",
        ) from exc


def _build_device_state_entry(
    dev: DeviceSpec,
    *,
    device_id: str,
    device_id_kind: str = "name",
    node_id: str,
    backend: BackendKind,
    timestamp: str,
    state: str = "running",
    ownership_unconfirmed: bool = False,
    driver: SimboxDriver | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "device_name": dev.name,
        "device_id": device_id,
        "device_id_kind": (
            "uuid" if device_id_kind == "uuid" and is_uuid_identifier(device_id) else "name"
        ),
        "node_id": node_id,
        "backend": backend.value,
        "platform": dev.platform,
        "preset": dev.preset,
        "runtime": dev.runtime,
        "paired_with": dev.paired_with,
        "state": state,
        "updated_at": timestamp,
    }
    if isinstance(driver, RemoteMeshDriver):
        entry.update(
            is_remote=True, provenance=driver.provenance.value, enrollment_id=driver.enrollment_id
        )
    if ownership_unconfirmed:
        entry["ownership_unconfirmed"] = True
    return entry


def _check_recovery_capacity(
    paths: SimboxPaths,
    spec: SimboxProjectSpec,
    actions: Sequence[TopologyAction],
    projects: Mapping[str, Any],
    prior: Mapping[_DeviceRecordKey, dict[str, Any]],
    bindings: _BoundDrivers,
) -> None:
    """Budget for every new boot failing to roll back alongside the prior inventory."""
    devices = {dev.name: dev for dev in spec.devices}
    # The longest generated ISO timestamp includes microseconds. Reserve a full
    # fabric slug for native names, canonical UUIDs and emulator serials.
    stamp = "2000-01-01T00:00:00.000000+00:00"
    planned = [
        _build_device_state_entry(
            devices[act.device_name],
            device_id="x" * MAX_SLUG_LENGTH,
            node_id=act.node_id,
            backend=act.backend,
            driver=bindings[act.node_id, act.backend][0],
            ownership_unconfirmed=True,
            timestamp=stamp,
            state="partial_boot",
        )
        for act in actions
        if act.action == "boot" and act.device_name in devices
    ]
    if not planned:
        return
    for row in planned:
        if row["backend"] == BackendKind.ANDROID.value:
            row["expected_serials"] = ["x" * 128]
        if row["backend"] == BackendKind.MAC_TART_VM.value:
            row["tart_identity"] = "a" * 64
    projected = dict(projects)
    projected[spec.project_name] = {
        "project_name": spec.project_name,
        "source_path": spec.source_path,
        "status": "degraded",
        "updated_at": stamp,
        "devices": [*prior.values(), *planned],
    }
    _check_state_capacity(
        paths,
        {
            "schema_version": TOPOLOGY_STATE_SCHEMA_VERSION,
            "updated_at": stamp,
            "projects": projected,
        },
    )


def _boot_stop_pins(
    backend: BackendKind,
    transition: Mapping[str, Any] | None,
    result: DriverActionResult | None = None,
) -> dict[str, Any]:
    """Only a single consistent, scoped boot identity may authorize a later stop."""
    records = [transition or {}]
    if result is not None:
        records.append(result.data)
        embedded = result.data.get("boot_transition")
        if isinstance(embedded, Mapping):
            records.append(embedded)
    if backend is BackendKind.ANDROID:
        serials = validate_android_serials(
            [rec["serial"] for rec in records if rec.get("serial") is not None]
        )
        return {"expected_serials": sorted(serials) if serials and len(serials) == 1 else []}
    if backend is BackendKind.MAC_TART_VM:
        pins = {
            validate_tart_identity(rec["tart_identity"])
            for rec in records
            if rec.get("tart_identity") is not None
        }
        if len(pins) == 1:
            return {"tart_identity": next(iter(pins))}
    return {}


def _stop_options(backend: BackendKind, rec: Mapping[str, Any] | None) -> dict[str, Any]:
    if backend is BackendKind.ANDROID:
        # An empty allowlist permits confirming absence, never killing a replacement.
        return {"expected_serials": tuple((rec or {}).get("expected_serials", ()))}
    if backend is BackendKind.MAC_TART_VM:
        if not rec or "tart_identity" not in rec:
            raise FabricError(
                "Cannot safely stop Tart VM without a saved TART_HOME and VM identity"
            )
        return {"expected_tart_identity": rec["tart_identity"]}
    return {}


def _normalize_physical_id(raw: str) -> str:
    """Normalize canonical UUIDs to uppercase while preserving non-UUID identifiers verbatim."""
    if _CANONICAL_UUID_RE.match(raw) is not None:
        return raw.upper()
    return raw


def _make_device_record_key(
    dev_name: str,
    node_id: str,
    backend_value: str,
    device_id: str,
) -> _DeviceRecordKey:
    return (dev_name, node_id, backend_value, _normalize_physical_id(device_id))


def _device_record_key(rec: Mapping[str, Any]) -> _DeviceRecordKey:
    dev_name = str(rec["device_name"])
    dev_id = str(rec.get("device_id") or dev_name)
    return _make_device_record_key(dev_name, str(rec["node_id"]), str(rec["backend"]), dev_id)


def _prior_records_for_name(
    prior_owned_devices: Mapping[_DeviceRecordKey, Mapping[str, Any]],
    dev_name: str,
) -> list[Mapping[str, Any]]:
    return [rec for rec in prior_owned_devices.values() if rec["device_name"] == dev_name]


def _clean_transition_token(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned or "\x00" in cleaned or has_control_chars(cleaned) or has_surrogates(cleaned):
        return None
    return cleaned


def _resolve_transition_device_target(
    transition: Mapping[str, Any],
    fallback_id: str,
    *,
    fallback_is_verified_uuid: bool = False,
    embedded_transition: Mapping[str, Any] | None = None,
) -> tuple[str, bool] | None:
    """Resolve ``(target_id, is_verified_uuid)`` from transition metadata, or ``None``."""
    explicit_ids: list[str] = []
    sources: list[Mapping[str, Any]] = [transition]
    if isinstance(embedded_transition, Mapping) and embedded_transition is not transition:
        sources.append(embedded_transition)
    for src in sources:
        for key in ("udid", "device_id", "device_uuid"):
            cleaned = _clean_transition_token(src.get(key))
            if cleaned is not None:
                explicit_ids.append(cleaned)
    if explicit_ids:
        norm_ids = {_normalize_physical_id(tok) for tok in explicit_ids}
        if len(norm_ids) > 1:
            return None
        chosen = explicit_ids[0]
        return chosen, is_uuid_identifier(chosen)
    dev_tok = _clean_transition_token(transition.get("device"))
    if dev_tok is not None:
        return dev_tok, bool(
            fallback_is_verified_uuid
            and _normalize_physical_id(dev_tok) == _normalize_physical_id(fallback_id)
            and is_uuid_identifier(dev_tok)
        )
    return fallback_id, bool(fallback_is_verified_uuid and is_uuid_identifier(fallback_id))


def _extract_result_udid(res: DriverActionResult | None) -> str | None:
    """Extract a physical device ID from ``udid``, ``device_id``, and/or ``device_uuid``.

    Raises :class:`FabricError` if multiple keys are non-empty strings whose normalized
    physical identities disagree.
    """
    if res is None or not isinstance(res.data, dict):
        return None
    found: list[tuple[str, str]] = []
    for key in ("udid", "device_id", "device_uuid"):
        raw = res.data.get(key)
        if isinstance(raw, str) and raw.strip():
            found.append((key, raw.strip()))
    if not found:
        return None
    norm_vals = {_normalize_physical_id(val) for _key, val in found}
    if len(norm_vals) > 1:
        k0, v0 = found[0]
        k1, v1 = next(
            (k, v) for k, v in found[1:] if _normalize_physical_id(v) != _normalize_physical_id(v0)
        )
        raise FabricError(
            f"Driver device identity mismatch in {res.action or 'action'} for "
            f"{res.device or '<unknown>'!r}: {k0}={v0!r} disagrees with {k1}={v1!r}",
            hint="Ensure the driver reports a single consistent physical device identifier.",
        )
    return found[0][1]


def _extract_device_id(
    ensure_res: DriverActionResult | None,
    boot_res: DriverActionResult | None = None,
    fallback_name: str = "",
) -> str:
    boot_id = _extract_result_udid(boot_res)
    ensure_id = _extract_result_udid(ensure_res)
    if (
        boot_id is not None
        and ensure_id is not None
        and _normalize_physical_id(boot_id) != _normalize_physical_id(ensure_id)
    ):
        raise FabricError(
            f"Driver device identity mismatch: ensure-device resolved {ensure_id!r}, "
            f"but boot-device returned {boot_id!r}",
            hint="Ensure ensure_device and boot_device operate on the same physical device.",
        )
    if boot_id is not None:
        return boot_id
    if ensure_id is not None:
        return ensure_id
    return fallback_name


def _is_prior_running(data: Mapping[str, Any]) -> bool:
    raw_prior = data.get("prior_state")
    if isinstance(raw_prior, str) and raw_prior.strip().lower() == "running":
        return True
    return data.get("already_booted") is True


def _is_ensure_already_running(result: DriverActionResult) -> bool:
    """Return True iff ``ensure_device`` reports the device was already running prior to boot."""
    data = result.data if isinstance(result.data, dict) else {}
    if _is_prior_running(data):
        return True
    raw_state = data.get("state")
    return isinstance(raw_state, str) and raw_state.strip().lower() in {"booted", "running"}


def _is_ensure_observed_not_running(result: DriverActionResult) -> bool:
    """Return True iff ``ensure_device`` positively observed a non-running state."""
    if _is_ensure_already_running(result):
        return False
    data = result.data if isinstance(result.data, dict) else {}
    for key in ("state", "prior_state"):
        raw = data.get(key)
        if isinstance(raw, str) and raw.strip().lower() in {
            "shutdown",
            "stopped",
            "absent",
            "frozen",
            "paused",
            "creating",
        }:
            return True
    return False


def _is_partial_boot_result(result: DriverActionResult) -> bool:
    data = result.data if isinstance(result.data, dict) else {}
    if _is_prior_running(data):
        return False
    transition = data.get("lifecycle_transition")
    return data.get("partial_boot") is True or transition == "partial_boot"


def _boot_result_cleaned_up(data: Mapping[str, Any]) -> bool:
    if data.get("cleanup_succeeded") is True:
        return True
    boot_transition = data.get("boot_transition")
    return isinstance(boot_transition, Mapping) and boot_transition.get("cleanup_succeeded") is True


def _forbids_stop_rollback(data: Mapping[str, Any]) -> bool:
    """Return True when rollback via name-based ``stop_device`` is forbidden.

    Covers both failed suspended resumes (where ``tart stop`` would discard saved VM state)
    and live boots whose release publication succeeded or is inconclusive (where another
    caller may have already adopted the running VM).
    """
    if data.get("published_live") is True or data.get("preserve_saved_state") is True:
        return True
    boot_transition = data.get("boot_transition")
    return isinstance(boot_transition, Mapping) and (
        boot_transition.get("published_live") is True
        or boot_transition.get("preserve_saved_state") is True
    )


def _extract_scoped_boot_udid(
    res: DriverActionResult | None,
    transition_rec: Mapping[str, Any] | None = None,
    *,
    top_id: str | None = None,
    top_id_preextracted: bool = False,
) -> str | None:
    """Extract physical device ID from ``res`` and its scoped ``transition_rec``, failing closed."""
    data = res.data if (res is not None and isinstance(res.data, Mapping)) else {}
    if (
        isinstance(transition_rec, Mapping) and transition_rec.get("_op_id_conflict") is True
    ) or data.get("boot_op_id_conflict") is True:
        raise FabricError(
            f"Driver boot transition operation ID mismatch in {res.action if res else 'boot'} "
            f"for {res.device if res else '<unknown>'!r}"
        )
    raw_op_id = data.get("boot_op_id")
    clean_op_id = raw_op_id if isinstance(raw_op_id, str) and raw_op_id else None
    embedded_rec = data.get("boot_transition")
    effective_rec = (
        transition_rec
        if isinstance(transition_rec, Mapping)
        else (embedded_rec if isinstance(embedded_rec, Mapping) else None)
    )
    records_to_check: list[tuple[str, Mapping[str, Any]]] = []
    if isinstance(embedded_rec, Mapping):
        records_to_check.append(("boot_transition", embedded_rec))
    if isinstance(effective_rec, Mapping) and effective_rec is not embedded_rec:
        records_to_check.append(("transition", effective_rec))
    if clean_op_id is not None:
        nested_boot = data.get("boot")
        if isinstance(nested_boot, Mapping):
            boot_op = nested_boot.get("op_id")
            if boot_op is not None and (not isinstance(boot_op, str) or boot_op != clean_op_id):
                raise FabricError(
                    f"Driver boot transition op_id {boot_op!r} disagrees with "
                    f"boot_op_id {clean_op_id!r}"
                )
        for _label, rec in records_to_check:
            rec_op = rec.get("op_id")
            if rec_op is not None and (not isinstance(rec_op, str) or rec_op != clean_op_id):
                raise FabricError(
                    f"Driver boot transition op_id {rec_op!r} disagrees with "
                    f"boot_op_id {clean_op_id!r}"
                )
    resolved_top_id = top_id if top_id_preextracted else _extract_result_udid(res)
    found: list[tuple[str, str]] = []
    if resolved_top_id is not None:
        found.append(("result", resolved_top_id))
    if res is not None and res.backend is BackendKind.LINUX_X86SIM:
        report = inspect_x86sim_boot(data)
        if report.conflict:
            raise FabricError("Driver device identity mismatch in simulator boot result")
        if report.uuid:
            found.append(("boot", report.uuid))
    for label, rec in records_to_check:
        for key in ("udid", "device_id", "device_uuid"):
            raw = rec.get(key)
            if isinstance(raw, str) and raw.strip():
                found.append((f"{label}.{key}", raw.strip()))
    if not found:
        return None
    norm_vals = {_normalize_physical_id(val) for _k, val in found}
    if len(norm_vals) > 1:
        k0, v0 = found[0]
        k1, v1 = next(
            (k, v) for k, v in found[1:] if _normalize_physical_id(v) != _normalize_physical_id(v0)
        )
        raise FabricError(
            f"Driver device identity mismatch in {res.action if res else 'boot'} for "
            f"{res.device if res else '<unknown>'!r}: {k0}={v0!r} disagrees with {k1}={v1!r}",
            hint="Ensure boot result and scoped transition report one consistent device identity.",
        )
    return resolved_top_id if resolved_top_id is not None else found[0][1]


def _should_rollback_boot_result(
    result: DriverActionResult,
    *,
    transition_rec: Mapping[str, Any] | None = None,
    require_affirmative: bool = False,
) -> bool:
    """Return True iff ``result`` and its scoped transition authorize rollback of this run."""
    data = result.data if isinstance(result.data, dict) else {}
    if _is_prior_running(data):
        return False
    if is_rollback_unauthorized(data):
        return False
    if data.get("cleanup_succeeded") is True:
        return False
    if not result.ok and (_boot_result_cleaned_up(data) or _forbids_stop_rollback(data)):
        return False
    transition = data.get("lifecycle_transition")
    if isinstance(transition, str) and transition == "already_running":
        return False
    wake_data = data.get("wake")
    wake_action = wake_data.get("action") if isinstance(wake_data, dict) else None
    if wake_action == "already_running":
        return False
    if "did_transition" in data:
        outer_did = data.get("did_transition")
        if outer_did is None or outer_did is False:
            return False
    try:
        _extract_scoped_boot_udid(result, transition_rec)
    except FabricError:
        return False
    embedded_rec = data.get("boot_transition")
    effective_rec = (
        transition_rec
        if isinstance(transition_rec, Mapping)
        else (embedded_rec if isinstance(embedded_rec, Mapping) else None)
    )
    records_to_check: list[Mapping[str, Any]] = []
    if isinstance(embedded_rec, Mapping):
        records_to_check.append(embedded_rec)
    if isinstance(effective_rec, Mapping) and effective_rec is not embedded_rec:
        records_to_check.append(effective_rec)
    for rec in records_to_check:
        if rec.get("rollback_unauthorized") is True:
            return False
        if rec.get("cleanup_succeeded") is True:
            return False
        if not result.ok and _forbids_stop_rollback(rec):
            return False
        if _is_prior_running(rec):
            return False
        rec_lifecycle = rec.get("lifecycle_transition")
        if isinstance(rec_lifecycle, str) and rec_lifecycle == "already_running":
            return False
        rec_wake = rec.get("wake")
        if isinstance(rec_wake, dict) and rec_wake.get("action") == "already_running":
            return False
        if "did_transition" in rec:
            did_trans = rec.get("did_transition")
            if did_trans is None:
                return False
            rec_is_authoritative = (
                rec is embedded_rec
                or (isinstance(rec.get("op_id"), str) and bool(rec.get("op_id")))
                or rec.get("prior_state") != "unknown"
            )
            if did_trans is False and (
                rec_is_authoritative or data.get("partial_boot") is not True
            ):
                return False
    if isinstance(effective_rec, Mapping):
        if effective_rec.get("did_transition") is True:
            return True
        if effective_rec.get("started_by_us") is True:
            return True
    if data.get("did_transition") is True:
        return True
    if data.get("partial_boot") is True:
        return True
    if data.get("started_by_us") is True or (
        "already_booted" in data and data.get("already_booted") is False
    ):
        return True
    if isinstance(transition, str):
        return transition in _ROLLBACK_LIFECYCLE_TRANSITIONS
    if wake_action in {"started", "resumed", "woken"}:
        return True
    if require_affirmative:
        return False
    return bool(result.ok)


def _failure_data(exc: BaseException) -> dict[str, Any]:
    data: dict[str, Any] = {"error_type": type(exc).__name__}
    if isinstance(exc, MeshOperationError):
        data.update(op_id=exc.op_id, outcome=exc.outcome, code=exc.code)
    return data


def _node_id_mismatch_error(
    result: DriverActionResult,
    *,
    expected_node_id: str,
    action: str,
    device: str,
) -> str | None:
    if result.node_id and result.node_id != expected_node_id:
        return _sanitize_error_message(
            f"Driver node_id mismatch for {action} on {device!r}: "
            f"expected {expected_node_id!r}, got {result.node_id!r}"
        )
    return None


def _execute_pair_action(
    driver: SimboxDriver,
    watch_dev: DeviceSpec,
    phone_dev: DeviceSpec,
    act: TopologyAction,
    *,
    watch_id: str | None = None,
    phone_id: str | None = None,
) -> DriverActionResult:
    pair_fn = getattr(driver, "pair_devices", None)
    if not callable(pair_fn):
        raise FabricError(
            f"Driver {type(driver).__name__} for backend {act.backend.value!r} on node "
            f"{act.node_id!r} does not support device pairing (pair_devices)",
            hint=(
                "Use a backend driver that implements pair_devices() or remove "
                "paired_with from simbox.toml."
            ),
        )
    watch_target = watch_id or watch_dev.name
    phone_target = phone_id or phone_dev.name
    res = pair_fn(watch_target, phone_target, dry_run=False)
    if not isinstance(res, DriverActionResult):
        raise FabricError(
            f"Driver pair_devices() returned invalid result type {type(res).__name__}",
            hint="Ensure driver.pair_devices() returns a DriverActionResult.",
        )
    return res


def _collect_other_project_owners(
    existing_projects: Mapping[str, Any],
    current_project: str,
) -> tuple[dict[tuple[str, str, str], str], dict[tuple[str, str, str], str]]:
    """Collect normalized ``(node_id, backend, name_or_id) -> owner`` maps for other projects."""
    by_name: dict[tuple[str, str, str], str] = {}
    by_id: dict[tuple[str, str, str], str] = {}
    for other_proj, other_entry in existing_projects.items():
        if other_proj == current_project or not isinstance(other_entry, dict):
            continue
        for other_dev in other_entry.get("devices", []):
            node_id = other_dev["node_id"]
            backend = other_dev["backend"]
            dev_name = other_dev["device_name"]
            dev_id = other_dev["device_id"] or dev_name
            norm_name = _normalize_physical_id(dev_name)
            norm_id = _normalize_physical_id(dev_id)
            by_name[(node_id, backend, norm_name)] = other_proj
            by_id[(node_id, backend, norm_id)] = other_proj
            by_id[(node_id, backend, norm_name)] = other_proj
            by_name[(node_id, backend, norm_id)] = other_proj
    return by_name, by_id


def _lookup_other_project_owner(
    *,
    node_id: str,
    backend_value: str,
    token: str,
    other_owners_by_name: Mapping[tuple[str, str, str], str],
    other_owners_by_id: Mapping[tuple[str, str, str], str],
) -> str | None:
    norm_token = _normalize_physical_id(token)
    return other_owners_by_id.get((node_id, backend_value, norm_token)) or other_owners_by_name.get(
        (node_id, backend_value, norm_token)
    )


def _find_same_project_alias(
    *,
    dev_name: str,
    physical_id: str,
    node_id: str,
    backend_value: str,
    prior_owned_devices: Mapping[_DeviceRecordKey, Mapping[str, Any]],
    active_devices_state: Mapping[_DeviceRecordKey, Mapping[str, Any]],
) -> str | None:
    norm_id = _normalize_physical_id(physical_id)
    for other_rec in (*prior_owned_devices.values(), *active_devices_state.values()):
        other_dev_name = str(other_rec["device_name"])
        if other_dev_name == dev_name:
            continue
        other_id = str(other_rec.get("device_id") or other_dev_name)
        if (
            other_rec["node_id"] == node_id
            and other_rec["backend"] == backend_value
            and _normalize_physical_id(other_id) == norm_id
        ):
            return other_dev_name
    return None


def _validate_apply_upfront_conflicts(
    project_name: str,
    actions: Sequence[TopologyAction],
    other_owners_by_name: Mapping[tuple[str, str, str], str],
    other_owners_by_id: Mapping[tuple[str, str, str], str],
    prior_owned_devices: Mapping[_DeviceRecordKey, Mapping[str, Any]] | None = None,
) -> None:
    """Reject upfront if any planned boot conflicts with another project or prior placement."""
    prior_map = prior_owned_devices or {}
    for act in actions:
        if act.action != "boot":
            continue
        conflict_owner = _lookup_other_project_owner(
            node_id=act.node_id,
            backend_value=act.backend.value,
            token=act.device_name,
            other_owners_by_name=other_owners_by_name,
            other_owners_by_id=other_owners_by_id,
        )
        if conflict_owner is not None:
            raise FabricError(
                f"Cannot apply project {project_name!r}: device {act.device_name!r} "
                f"on {act.node_id}/{act.backend.value} is already owned by project "
                f"{conflict_owner!r}",
                hint=(
                    f"Tear down project {conflict_owner!r} first or use a distinct device "
                    "name in simbox.toml."
                ),
            )
        prior_recs = _prior_records_for_name(prior_map, act.device_name)
        if len(prior_recs) > 1:
            owned_ids = ", ".join(
                repr(str(rec.get("device_id") or act.device_name)) for rec in prior_recs
            )
            raise FabricError(
                f"Cannot reapply project {project_name!r}: device {act.device_name!r} has "
                f"multiple persisted owned devices ({owned_ids})",
                hint=(
                    f"Run 'simbox down' for project {project_name!r} first to clear degraded "
                    f"ownership for {act.device_name!r}."
                ),
            )
        for prior_rec in prior_recs:
            old_node_id = str(prior_rec["node_id"])
            old_backend = str(prior_rec["backend"])
            old_id = str(prior_rec.get("device_id") or act.device_name)
            if (old_node_id, old_backend) != (act.node_id, act.backend.value):
                raise FabricError(
                    f"Cannot reapply project {project_name!r}: device {act.device_name!r} "
                    f"is planned for {act.node_id}/{act.backend.value}, which conflicts with "
                    f"active owned device {old_id!r} on {old_node_id}/{old_backend}",
                    hint=(
                        f"Run 'simbox down' for project {project_name!r} first before moving "
                        f"device {act.device_name!r} to a different node or backend."
                    ),
                )


def _validate_resolved_device_ownership(
    *,
    project_name: str,
    dev_name: str,
    resolved_id: str,
    ensure_has_concrete_id: bool,
    node_id: str,
    backend: BackendKind,
    other_owners_by_name: Mapping[tuple[str, str, str], str],
    other_owners_by_id: Mapping[tuple[str, str, str], str],
    prior_owned_devices: Mapping[_DeviceRecordKey, Mapping[str, Any]],
    active_devices_state: Mapping[_DeviceRecordKey, Mapping[str, Any]],
) -> None:
    """Reject cross-project, rebinding, or intra-project physical ``device_id`` conflicts."""
    id_conflict_owner = _lookup_other_project_owner(
        node_id=node_id,
        backend_value=backend.value,
        token=resolved_id,
        other_owners_by_name=other_owners_by_name,
        other_owners_by_id=other_owners_by_id,
    )
    if id_conflict_owner is not None:
        raise FabricError(
            f"Cannot apply project {project_name!r}: device {dev_name!r} resolved to "
            f"{resolved_id!r} on {node_id}/{backend.value}, which is already owned by "
            f"project {id_conflict_owner!r}",
            hint=(
                f"Tear down project {id_conflict_owner!r} first or target a distinct "
                "simulator device."
            ),
        )
    for prior_rec in _prior_records_for_name(prior_owned_devices, dev_name):
        old_node_id = str(prior_rec["node_id"])
        old_backend = str(prior_rec["backend"])
        old_id = str(prior_rec.get("device_id") or dev_name)
        placement_differs = (old_node_id, old_backend) != (node_id, backend.value)
        id_differs = ensure_has_concrete_id and _normalize_physical_id(
            old_id
        ) != _normalize_physical_id(resolved_id)
        if placement_differs or id_differs:
            raise FabricError(
                f"Cannot reapply project {project_name!r}: device {dev_name!r} resolved to "
                f"{resolved_id!r} on {node_id}/{backend.value}, which conflicts with active "
                f"owned device {old_id!r} on {old_node_id}/{old_backend}",
                hint=(
                    f"Run 'simbox down' for project {project_name!r} first before rebinding "
                    f"device {dev_name!r} to a different physical simulator or backend."
                ),
            )
    alias_dev = _find_same_project_alias(
        dev_name=dev_name,
        physical_id=resolved_id,
        node_id=node_id,
        backend_value=backend.value,
        prior_owned_devices=prior_owned_devices,
        active_devices_state=active_devices_state,
    )
    if alias_dev is not None:
        raise FabricError(
            f"Cannot apply project {project_name!r}: device {dev_name!r} resolved to "
            f"{resolved_id!r} on {node_id}/{backend.value}, which aliases already-tracked "
            f"device {alias_dev!r}",
            hint="Use distinct physical simulator devices per spec entry.",
        )


def _append_unwritten_provenance(
    *,
    paths: SimboxPaths,
    executed_routes_by_device: Mapping[str, RouteDecision],
    target_devices: Collection[str] | None,
    appended_provenance_devices: set[str],
    errors: list[str],
    record_errors: bool,
) -> None:
    """Append provenance audit records only for not-yet-appended devices."""
    audit_path = _provenance_log_path(paths)
    for dev_name, route in executed_routes_by_device.items():
        if target_devices is not None and dev_name not in target_devices:
            continue
        if dev_name in appended_provenance_devices:
            continue
        try:
            append_provenance_audit(audit_path, route.provenance)
        except (FabricError, OSError) as exc:
            if record_errors:
                errors.append(
                    _sanitize_error_message(f"Failed to append provenance audit record: {exc}")
                )
            break
        except Exception:
            if record_errors:
                raise
            break
        appended_provenance_devices.add(dev_name)


@dataclass(slots=True)
class _ApplyRollback:
    """A single protected rollback attempt owns all stops and the recovery write."""

    entered: bool = False
    stopped: set[_DeviceRecordKey] = field(default_factory=set)
    failed: set[_DeviceRecordKey] = field(default_factory=set)


def _rollback_and_persist_apply_state(
    *,
    clean_spec: SimboxProjectSpec,
    clean_paths: SimboxPaths,
    bound_local_drivers: _BoundDrivers,
    rollback_on_error: bool,
    record_provenance: bool,
    rollback_targets: Sequence[tuple[str, str, BackendKind, str]],
    rollback: _ApplyRollback,
    active_devices_state: dict[_DeviceRecordKey, dict[str, Any]],
    prior_owned_devices: dict[_DeviceRecordKey, dict[str, Any]],
    prior_owned_initial_keys: set[_DeviceRecordKey],
    existing_projects: Mapping[str, Any],
    executed_routes_by_device: Mapping[str, RouteDecision],
    appended_provenance_devices: set[str],
    results: list[DriverActionResult],
    errors: list[str],
    state_loaded: bool,
    state_publication_attempted: bool,
    record_errors: bool,
    unconfirmed_rollback_keys: Collection[_DeviceRecordKey] = (),
) -> None:
    """Run best-effort rollback, non-duplicating provenance append, and degraded state save."""
    rollback_keys = {
        _make_device_record_key(dev_name, node_id, backend.value, stop_target_id)
        for dev_name, stop_target_id, backend, node_id in rollback_targets
    }
    interrupted = False
    try:
        # If interrupted before entry the caller must still recover. Once here
        # the finally block owns persistence, including an interrupted stop.
        rollback.entered = True
        if rollback_on_error and rollback_targets:
            for dev_name, stop_target_id, backend, node_id in reversed(rollback_targets):
                target_key = _make_device_record_key(
                    dev_name, node_id, backend.value, stop_target_id
                )
                if target_key in rollback.stopped or target_key in rollback.failed:
                    continue
                try:
                    rb_driver, _ = bound_local_drivers[(node_id, backend)]
                    if isinstance(rb_driver, RemoteMeshDriver):
                        rb_driver = rb_driver.for_topology(
                            clean_paths, clean_spec.project_name, dev_name
                        )
                    active_rb_rec = active_devices_state.get(target_key) or prior_owned_devices.get(
                        target_key
                    )
                    if isinstance(active_rb_rec, Mapping) and "device_id_kind" in active_rb_rec:
                        rb_by_uuid = active_rb_rec.get(
                            "device_id_kind"
                        ) == "uuid" and is_uuid_identifier(stop_target_id)
                    else:
                        rb_by_uuid = bool(
                            stop_target_id != dev_name and is_uuid_identifier(stop_target_id)
                        )
                    if target_key in unconfirmed_rollback_keys or (
                        backend is BackendKind.LINUX_X86SIM and not rb_by_uuid
                    ):
                        if record_errors:
                            reason = (
                                "missing confirmed boot transition evidence"
                                if target_key in unconfirmed_rollback_keys
                                else "missing verified simulator UUID provenance"
                            )
                            rb_err = _sanitize_error_message(
                                f"Skipped automatic rollback stop for {backend.value} device "
                                f"{dev_name!r} on {node_id}: {reason}"
                            )
                            results.append(
                                DriverActionResult(
                                    ok=False,
                                    backend=backend,
                                    node_id=node_id,
                                    action="rollback-stop",
                                    device=dev_name,
                                    detail=rb_err,
                                    data={
                                        "rollback": True,
                                        "dispatched": False,
                                        "manual_recovery_required": True,
                                    },
                                )
                            )
                            errors.append(rb_err)
                        rollback.failed.add(target_key)
                        continue
                    rb_res = call_driver_stop_device(
                        rb_driver,
                        stop_target_id,
                        dry_run=False,
                        by_uuid=rb_by_uuid,
                        allow_ambiguous_cli=False,
                        **_stop_options(backend, active_rb_rec),
                    )
                except (SimboxError, OSError) as exc:
                    if record_errors:
                        rb_err = _sanitize_error_message(
                            f"Rollback stop-device failed for {dev_name!r} on {node_id}: {exc}"
                        )
                        results.append(
                            DriverActionResult(
                                ok=False,
                                backend=backend,
                                node_id=node_id,
                                action="rollback-stop",
                                device=dev_name,
                                detail=rb_err,
                                data={"rollback": True, **_failure_data(exc)},
                            )
                        )
                        errors.append(rb_err)
                    rollback.failed.add(target_key)
                    continue
                except Exception:
                    if record_errors:
                        interrupted = True
                        rollback.failed.add(target_key)
                        raise
                    rollback.failed.add(target_key)
                    continue
                except BaseException:
                    interrupted = True
                    rollback.failed.add(target_key)
                    raise

                if record_errors:
                    results.append(rb_res)
                rb_mismatch = _node_id_mismatch_error(
                    rb_res,
                    expected_node_id=node_id,
                    action="rollback-stop",
                    device=dev_name,
                )
                if rb_mismatch is not None:
                    if record_errors:
                        errors.append(rb_mismatch)
                    rollback.failed.add(target_key)
                elif rb_res.ok:
                    rollback.stopped.add(target_key)
                else:
                    if record_errors:
                        errors.append(
                            _sanitize_error_message(
                                f"Rollback stop-device failed for {dev_name!r} on {node_id}: "
                                f"{rb_res.detail or 'driver reported failure'}"
                            )
                        )
                    rollback.failed.add(target_key)
    finally:
        # A confirmed stop is authoritative even if cancellation arrived
        # immediately after the acknowledgement was recorded.
        for stopped_key in rollback.stopped:
            active_devices_state.pop(stopped_key, None)
            prior_owned_devices.pop(stopped_key, None)
        remaining_from_this_run: dict[_DeviceRecordKey, dict[str, Any]] = {}
        if not rollback_on_error:
            remaining_from_this_run = dict(active_devices_state)
        else:
            unconfirmed_keys = rollback.failed | (rollback_keys - rollback.stopped)
            # A later failure may roll back new starts. It cannot restore stale
            # teardown rights after ensure observed the previous run had ended.
            unconfirmed_keys.update(
                key
                for key, entry in active_devices_state.items()
                if entry.get("ownership_unconfirmed") and key in prior_owned_devices
            )
            for key in unconfirmed_keys:
                if key in active_devices_state:
                    remaining_from_this_run[key] = active_devices_state[key]

        effective_record_errors = record_errors and not interrupted
        provenance_interrupted = False
        try:
            if (
                remaining_from_this_run
                and record_provenance
                and clean_spec.policy.require_provenance_audit
            ):
                remaining_device_names = {
                    rec["device_name"] for rec in remaining_from_this_run.values()
                }
                _append_unwritten_provenance(
                    paths=clean_paths,
                    executed_routes_by_device=executed_routes_by_device,
                    target_devices=remaining_device_names,
                    appended_provenance_devices=appended_provenance_devices,
                    errors=errors,
                    record_errors=effective_record_errors,
                )
        except BaseException:
            provenance_interrupted = True
            raise
        finally:
            persist_record_errors = effective_record_errors and not provenance_interrupted
            previous = existing_projects.get(clean_spec.project_name, {}).get("devices", ())
            prior_changed = set(prior_owned_devices.keys()) != prior_owned_initial_keys or any(
                prior_owned_devices.get(_device_record_key(rec)) != rec for rec in previous
            )
            if state_loaded and (
                remaining_from_this_run or prior_changed or state_publication_attempted
            ):
                merged_remaining = dict(prior_owned_devices)
                merged_remaining.update(remaining_from_this_run)
                now_ts = utc_now_iso()
                degraded_projects = dict(existing_projects)
                if merged_remaining:
                    if (
                        not remaining_from_this_run
                        and not prior_changed
                        and clean_spec.project_name in existing_projects
                    ):
                        degraded_projects[clean_spec.project_name] = existing_projects[
                            clean_spec.project_name
                        ]
                    else:
                        degraded_projects[clean_spec.project_name] = {
                            "project_name": clean_spec.project_name,
                            "source_path": clean_spec.source_path,
                            "status": "degraded",
                            "updated_at": now_ts,
                            "devices": list(merged_remaining.values()),
                        }
                else:
                    degraded_projects.pop(clean_spec.project_name, None)

                degraded_payload: dict[str, Any] = {
                    "schema_version": TOPOLOGY_STATE_SCHEMA_VERSION,
                    "updated_at": now_ts,
                    "projects": degraded_projects,
                }
                try:
                    _write_topology_state_unlocked(clean_paths, degraded_payload)
                except (FabricError, OSError) as exc:
                    if persist_record_errors:
                        errors.append(_sanitize_error_message(str(exc)))
                except Exception:
                    if persist_record_errors:
                        raise


def _init_driver_last_boot_transition(driver: Any, resolved_id: str) -> None:
    """Initialize ``driver.last_boot_transition`` to an explicit no-transition record."""
    if hasattr(driver, "last_boot_transition"):
        with contextlib.suppress(AttributeError, TypeError):
            driver.last_boot_transition = {
                "device": resolved_id,
                "prior_state": "unknown",
                "did_transition": False,
                "cleanup_attempted": False,
                "cleanup_succeeded": None,
            }


class _BootProvisionalTracker:
    """Manage provisional rollback and ownership records for one in-flight boot step."""

    def __init__(
        self,
        *,
        dev: DeviceSpec,
        act: TopologyAction,
        route: RouteDecision | None,
        rollback_targets: list[tuple[str, str, BackendKind, str]],
        active_devices_state: dict[_DeviceRecordKey, dict[str, Any]],
        executed_routes_by_device: dict[str, RouteDecision],
        unconfirmed_rollback_keys: set[_DeviceRecordKey] | None = None,
        driver: SimboxDriver | None = None,
    ) -> None:
        self._driver = driver
        self._dev = dev
        self._act = act
        self._route = route
        self._rollback_targets = rollback_targets
        self._active_devices_state = active_devices_state
        self._executed_routes_by_device = executed_routes_by_device
        self._unconfirmed_rollback_keys = unconfirmed_rollback_keys
        self._had_prior_route = dev.name in executed_routes_by_device
        self.stop_pins: dict[str, Any] = {}
        self._rollback_key: _DeviceRecordKey | None = None
        self._active_key: _DeviceRecordKey | None = None

    def remove_rollback(self) -> None:
        if self._rollback_key is not None:
            if self._unconfirmed_rollback_keys is not None:
                self._unconfirmed_rollback_keys.discard(self._rollback_key)
            for idx in range(len(self._rollback_targets) - 1, -1, -1):
                r_name, r_id, r_backend, r_node = self._rollback_targets[idx]
                if (
                    _make_device_record_key(r_name, r_node, r_backend.value, r_id)
                    == self._rollback_key
                ):
                    self._rollback_targets.pop(idx)
                    break
            self._rollback_key = None

    def set_rollback(self, target_id: str, *, confirmed: bool = True) -> None:
        new_key = _make_device_record_key(
            self._dev.name, self._act.node_id, self._act.backend.value, target_id
        )
        if self._unconfirmed_rollback_keys is not None:
            if self._rollback_key is not None:
                self._unconfirmed_rollback_keys.discard(self._rollback_key)
            if confirmed:
                self._unconfirmed_rollback_keys.discard(new_key)
            else:
                self._unconfirmed_rollback_keys.add(new_key)
        if self._rollback_key is not None:
            for idx in range(len(self._rollback_targets) - 1, -1, -1):
                r_name, r_id, r_backend, r_node = self._rollback_targets[idx]
                if (
                    _make_device_record_key(r_name, r_node, r_backend.value, r_id)
                    == self._rollback_key
                ):
                    self._rollback_targets[idx] = (
                        self._dev.name,
                        target_id,
                        self._act.backend,
                        self._act.node_id,
                    )
                    self._rollback_key = new_key
                    return
        self._rollback_key = new_key
        self._rollback_targets.append(
            (self._dev.name, target_id, self._act.backend, self._act.node_id)
        )

    def remove_active(self) -> None:
        if self._active_key is not None:
            self._active_devices_state.pop(self._active_key, None)
            if not self._had_prior_route:
                self._executed_routes_by_device.pop(self._dev.name, None)
            self._active_key = None

    def set_active(
        self,
        target_id: str,
        *,
        state: str = "degraded",
        verified_uuid: bool = False,
        ownership_unconfirmed: bool = False,
    ) -> None:
        self.remove_active()
        key = _make_device_record_key(
            self._dev.name, self._act.node_id, self._act.backend.value, target_id
        )
        entry = _build_device_state_entry(
            self._dev,
            driver=self._driver,
            device_id=target_id,
            device_id_kind="uuid" if verified_uuid else "name",
            node_id=self._act.node_id,
            backend=self._act.backend,
            timestamp=utc_now_iso(),
            state=state,
            ownership_unconfirmed=ownership_unconfirmed,
        )
        entry.update(self.stop_pins)
        self._active_key = key
        self._active_devices_state[key] = entry
        if self._route is not None:
            self._executed_routes_by_device[self._dev.name] = self._route

    def reconcile_boot_exception(
        self,
        *,
        driver: SimboxDriver,
        resolved_id: str,
        resolved_is_verified_uuid: bool = False,
        other_owners_by_name: Mapping[tuple[str, str, str], str],
        other_owners_by_id: Mapping[tuple[str, str, str], str],
        prior_owned_devices: dict[_DeviceRecordKey, dict[str, Any]],
        clear_if_unknown: bool,
        created_by_ensure: bool = False,
        boot_exc: BaseException | None = None,
    ) -> None:
        transition = resolve_boot_transition_record(
            driver,
            boot_res=None,
            boot_exc=boot_exc,
        )
        embedded_exc_rec = (
            getattr(boot_exc, "boot_transition", None) if boot_exc is not None else None
        )
        if isinstance(transition, Mapping) and transition.get("_op_id_conflict") is True:
            self.remove_rollback()
            self.remove_active()
            return
        if isinstance(embedded_exc_rec, Mapping):
            raw_exc_op = getattr(boot_exc, "boot_op_id", None)
            clean_exc_op = raw_exc_op if isinstance(raw_exc_op, str) and raw_exc_op else None
            emb_op = embedded_exc_rec.get("op_id")
            if (
                clean_exc_op is not None
                and emb_op is not None
                and (not isinstance(emb_op, str) or emb_op != clean_exc_op)
            ):
                self.remove_rollback()
                self.remove_active()
                return
            if (
                _forbids_stop_rollback(embedded_exc_rec)
                or is_rollback_unauthorized(embedded_exc_rec)
                or _is_prior_running(embedded_exc_rec)
                or embedded_exc_rec.get("cleanup_succeeded") is True
            ):
                self.remove_rollback()
                self.remove_active()
                if embedded_exc_rec.get("cleanup_succeeded") is True:
                    cleaned_target = _resolve_transition_device_target(
                        transition if isinstance(transition, Mapping) else embedded_exc_rec,
                        resolved_id,
                        fallback_is_verified_uuid=resolved_is_verified_uuid,
                        embedded_transition=embedded_exc_rec,
                    )
                    if cleaned_target is not None:
                        prior_owned_devices.pop(
                            _make_device_record_key(
                                self._dev.name,
                                self._act.node_id,
                                self._act.backend.value,
                                cleaned_target[0],
                            ),
                            None,
                        )
                return
        if isinstance(transition, Mapping):
            if transition.get("_op_id_conflict") is True:
                self.remove_rollback()
                self.remove_active()
                return
            if _forbids_stop_rollback(transition) or is_rollback_unauthorized(transition):
                self.remove_rollback()
                self.remove_active()
                return
            did_transition = transition.get("did_transition")
            attempted = transition.get("attempted") is True
            if did_transition is False:
                if (created_by_ensure or transition.get("prior_state") == "absent") and attempted:
                    # A newly created simulator has no external owner; retain provisional
                    # rollback/degraded tracking on uncertain/timed-out/interrupted boot.
                    did_transition = True
                else:
                    self.remove_rollback()
                    self.remove_active()
                    return
            if did_transition is True:
                resolved_target = _resolve_transition_device_target(
                    transition,
                    resolved_id,
                    fallback_is_verified_uuid=resolved_is_verified_uuid,
                    embedded_transition=(
                        embedded_exc_rec if isinstance(embedded_exc_rec, Mapping) else None
                    ),
                )
                if resolved_target is None:
                    self.remove_rollback()
                    self.remove_active()
                    return
                trans_id, trans_verified = resolved_target
                if (
                    self._act.backend is BackendKind.LINUX_X86SIM
                    and resolved_is_verified_uuid
                    and _normalize_physical_id(trans_id) != _normalize_physical_id(resolved_id)
                ):
                    self.remove_rollback()
                    self.remove_active()
                    return
                if transition.get("cleanup_succeeded") is True:
                    self.remove_rollback()
                    self.remove_active()
                    prior_owned_devices.pop(
                        _make_device_record_key(
                            self._dev.name,
                            self._act.node_id,
                            self._act.backend.value,
                            trans_id,
                        ),
                        None,
                    )
                    return
                trans_other_owner = _lookup_other_project_owner(
                    node_id=self._act.node_id,
                    backend_value=self._act.backend.value,
                    token=trans_id,
                    other_owners_by_name=other_owners_by_name,
                    other_owners_by_id=other_owners_by_id,
                )
                trans_alias = _find_same_project_alias(
                    dev_name=self._dev.name,
                    physical_id=trans_id,
                    node_id=self._act.node_id,
                    backend_value=self._act.backend.value,
                    prior_owned_devices=prior_owned_devices,
                    active_devices_state=self._active_devices_state,
                )
                if trans_other_owner is None and trans_alias is None:
                    self.stop_pins = _boot_stop_pins(self._act.backend, transition)
                    self.set_rollback(trans_id)
                    self.set_active(trans_id, state="degraded", verified_uuid=trans_verified)
                else:
                    self.remove_rollback()
                    self.remove_active()
                return
        if clear_if_unknown:
            self.remove_rollback()
            self.remove_active()

    def reconcile_post_boot_interrupt(
        self,
        *,
        boot_res: DriverActionResult,
        resolved_id: str,
        resolved_is_verified_uuid: bool = False,
        other_owners_by_name: Mapping[tuple[str, str, str], str],
        other_owners_by_id: Mapping[tuple[str, str, str], str],
        prior_owned_devices: Mapping[_DeviceRecordKey, Mapping[str, Any]],
        driver: SimboxDriver | None = None,
        transition_rec: Mapping[str, Any] | None = None,
        transition_resolved: bool = False,
        ensure_already_running: bool = False,
    ) -> None:
        """Reconcile rollback and active ownership from ``boot_res`` on post-boot interrupt."""
        boot_mismatch = _node_id_mismatch_error(
            boot_res,
            expected_node_id=self._act.node_id,
            action="boot-device",
            device=self._dev.name,
        )
        effective_transition = transition_rec
        if not transition_resolved and driver is not None:
            effective_transition = resolve_boot_transition_record(
                driver, boot_res=boot_res, boot_exc=None
            )
        boot_udid: str | None = None
        boot_self_id_conflict = False
        try:
            boot_udid = _extract_scoped_boot_udid(boot_res, effective_transition)
        except FabricError:
            boot_self_id_conflict = True

        if (
            boot_mismatch is not None
            or boot_self_id_conflict
            or (
                self._act.backend is BackendKind.LINUX_X86SIM
                and resolved_is_verified_uuid
                and boot_udid is not None
                and _normalize_physical_id(boot_udid) != _normalize_physical_id(resolved_id)
            )
        ):
            self.remove_rollback()
            self.remove_active()
            return

        target_id = boot_udid if boot_udid is not None else resolved_id
        target_verified = bool(
            (boot_udid is not None or resolved_is_verified_uuid) and is_uuid_identifier(target_id)
        )
        target_key = _make_device_record_key(
            self._dev.name, self._act.node_id, self._act.backend.value, target_id
        )
        prior_entry = prior_owned_devices.get(target_key)
        prior_is_unconfirmed = (
            isinstance(prior_entry, Mapping) and prior_entry.get("ownership_unconfirmed") is True
        )
        self.stop_pins = _boot_stop_pins(self._act.backend, effective_transition, boot_res)
        if boot_res.data.get("outcome") == "uncertain":
            self.set_rollback(target_id, confirmed=False)
            self.set_active(target_id, verified_uuid=target_verified, ownership_unconfirmed=True)
            return
        if not _should_rollback_boot_result(
            boot_res,
            transition_rec=effective_transition,
            require_affirmative=prior_is_unconfirmed or ensure_already_running,
        ):
            self.remove_rollback()
            self.remove_active()
            self._active_devices_state.pop(target_key, None)
            if not self._had_prior_route:
                self._executed_routes_by_device.pop(self._dev.name, None)
            return

        other_owner = _lookup_other_project_owner(
            node_id=self._act.node_id,
            backend_value=self._act.backend.value,
            token=target_id,
            other_owners_by_name=other_owners_by_name,
            other_owners_by_id=other_owners_by_id,
        )
        alias_dev = _find_same_project_alias(
            dev_name=self._dev.name,
            physical_id=target_id,
            node_id=self._act.node_id,
            backend_value=self._act.backend.value,
            prior_owned_devices=prior_owned_devices,
            active_devices_state=self._active_devices_state,
        )
        if other_owner is not None or alias_dev is not None:
            self.remove_rollback()
            self.remove_active()
            self._active_devices_state.pop(target_key, None)
            if not self._had_prior_route:
                self._executed_routes_by_device.pop(self._dev.name, None)
            return

        self.set_rollback(target_id)
        provisional_state = "partial_boot" if _is_partial_boot_result(boot_res) else "degraded"
        self.set_active(target_id, state=provisional_state, verified_uuid=target_verified)


def _execute_apply_boot_step(
    *,
    clean_spec: SimboxProjectSpec,
    dev: DeviceSpec,
    act: TopologyAction,
    driver: SimboxDriver,
    route: RouteDecision | None,
    other_owners_by_name: Mapping[tuple[str, str, str], str],
    other_owners_by_id: Mapping[tuple[str, str, str], str],
    prior_owned_devices: dict[_DeviceRecordKey, dict[str, Any]],
    active_devices_state: dict[_DeviceRecordKey, dict[str, Any]],
    resolved_device_ids: dict[str, str],
    executed_routes_by_device: dict[str, RouteDecision],
    rollback_targets: list[tuple[str, str, BackendKind, str]],
    results: list[DriverActionResult],
    errors: list[str],
    unconfirmed_rollback_keys: set[_DeviceRecordKey] | None = None,
) -> bool:
    """Execute ensure + ownership verification + boot for one device; return True on success."""
    try:
        ensure_res = driver.ensure_device(dev, dry_run=False)
    except (SimboxError, OSError) as exc:
        err_msg = _sanitize_error_message(
            f"ensure-device failed for {dev.name!r} on {act.node_id}: {exc}"
        )
        results.append(
            DriverActionResult(
                ok=False,
                backend=act.backend,
                node_id=act.node_id,
                action="ensure-device",
                device=dev.name,
                detail=err_msg,
                data=_failure_data(exc),
            )
        )
        errors.append(err_msg)
        return False

    results.append(ensure_res)
    ensure_mismatch = _node_id_mismatch_error(
        ensure_res,
        expected_node_id=act.node_id,
        action="ensure-device",
        device=dev.name,
    )
    if ensure_mismatch is not None:
        errors.append(ensure_mismatch)
        return False
    if not ensure_res.ok:
        errors.append(
            _sanitize_error_message(
                f"ensure-device failed for {dev.name!r} on {act.node_id}: "
                f"{ensure_res.detail or 'driver reported failure'}"
            )
        )
        return False

    try:
        ensure_udid = _extract_result_udid(ensure_res)
        ensure_device_path = extract_verified_result_device_path(ensure_res)
    except FabricError as exc:
        errors.append(_sanitize_error_message(str(exc)))
        return False
    resolved_id = ensure_udid if ensure_udid is not None else dev.name
    resolved_is_verified_uuid = bool(ensure_udid is not None and is_uuid_identifier(resolved_id))
    _validate_resolved_device_ownership(
        project_name=clean_spec.project_name,
        dev_name=dev.name,
        resolved_id=resolved_id,
        ensure_has_concrete_id=ensure_udid is not None,
        node_id=act.node_id,
        backend=act.backend,
        other_owners_by_name=other_owners_by_name,
        other_owners_by_id=other_owners_by_id,
        prior_owned_devices=prior_owned_devices,
        active_devices_state=active_devices_state,
    )

    prior_recs = _prior_records_for_name(prior_owned_devices, dev.name)
    prior_same_record = (
        prior_recs[0]
        if (
            len(prior_recs) == 1
            and prior_recs[0]["node_id"] == act.node_id
            and prior_recs[0]["backend"] == act.backend.value
            and _normalize_physical_id(str(prior_recs[0].get("device_id") or dev.name))
            == _normalize_physical_id(resolved_id)
        )
        else None
    )
    ensure_observed_not_running = _is_ensure_observed_not_running(ensure_res)
    if (
        prior_same_record is not None
        and ensure_observed_not_running
        and act.backend is not BackendKind.PHYSICAL_IOS
    ):
        prior_key = _device_record_key(prior_same_record)
        prior_owned_devices[prior_key] = dict(
            prior_same_record, ownership_unconfirmed=True, state="degraded"
        )
    can_write_provisional_active = not prior_recs or (
        prior_same_record is not None
        and (prior_same_record.get("ownership_unconfirmed") is True or ensure_observed_not_running)
    )
    provisional = _BootProvisionalTracker(
        driver=driver,
        dev=dev,
        act=act,
        route=route,
        rollback_targets=rollback_targets,
        active_devices_state=active_devices_state,
        executed_routes_by_device=executed_routes_by_device,
        unconfirmed_rollback_keys=unconfirmed_rollback_keys,
    )

    _init_driver_last_boot_transition(driver, resolved_id)
    created_by_ensure = ensure_res.data.get("created") is True

    boot_res: DriverActionResult | None = None
    boot_transition_rec: Mapping[str, Any] | None = None
    boot_transition_resolved = False
    post_boot_finalized = False
    try:
        try:
            if not _is_ensure_already_running(ensure_res):
                # Prior non-running observations from ensure_device cannot alone authorize an
                # automatic stop after a race; keep provisional tracking unconfirmed until the
                # boot call itself confirms a lifecycle transition.
                provisional.set_rollback(resolved_id, confirmed=False)
                if can_write_provisional_active:
                    provisional.set_active(
                        resolved_id,
                        state="degraded",
                        verified_uuid=resolved_is_verified_uuid,
                        ownership_unconfirmed=True,
                    )
            if act.backend is BackendKind.LINUX_X86SIM:
                captured_boot_fn = driver.boot_device
                try:
                    boot_sig = inspect.signature(captured_boot_fn)
                except (TypeError, ValueError):
                    boot_sig = None
                boot_params = boot_sig.parameters if boot_sig is not None else {}
                x86sim_forwarding = any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in boot_params.values()
                )
                accepts_uuid_pin = x86sim_forwarding or (
                    (uuid_p := boot_params.get("expected_uuid")) is not None
                    and uuid_p.kind
                    in (
                        inspect.Parameter.KEYWORD_ONLY,
                        inspect.Parameter.POSITIONAL_OR_KEYWORD,
                    )
                )
                if (resolved_is_verified_uuid and accepts_uuid_pin) or (
                    ensure_device_path is not None
                ):
                    boot_res = call_driver_boot_device(
                        driver,
                        dev.name,
                        preset=dev.preset,
                        dry_run=False,
                        expected_uuid=(resolved_id if resolved_is_verified_uuid else None),
                        expected_device_path=ensure_device_path,
                        boot_fn=captured_boot_fn,
                    )
                else:
                    boot_res = captured_boot_fn(resolved_id, preset=dev.preset, dry_run=False)
            else:
                boot_res = driver.boot_device(resolved_id, preset=dev.preset, dry_run=False)
        except (SimboxError, OSError) as exc:
            provisional.reconcile_boot_exception(
                driver=driver,
                resolved_id=resolved_id,
                resolved_is_verified_uuid=resolved_is_verified_uuid,
                other_owners_by_name=other_owners_by_name,
                other_owners_by_id=other_owners_by_id,
                prior_owned_devices=prior_owned_devices,
                clear_if_unknown=not isinstance(driver, RemoteMeshDriver),
                created_by_ensure=created_by_ensure,
                boot_exc=exc,
            )
            err_msg = _sanitize_error_message(
                f"boot-device failed for {dev.name!r} on {act.node_id}: {exc}"
            )
            results.append(
                DriverActionResult(
                    ok=False,
                    backend=act.backend,
                    node_id=act.node_id,
                    action="boot-device",
                    device=dev.name,
                    detail=err_msg,
                    data=_failure_data(exc),
                )
            )
            errors.append(err_msg)
            return False
        except BaseException as exc:
            provisional.reconcile_boot_exception(
                driver=driver,
                resolved_id=resolved_id,
                resolved_is_verified_uuid=resolved_is_verified_uuid,
                other_owners_by_name=other_owners_by_name,
                other_owners_by_id=other_owners_by_id,
                prior_owned_devices=prior_owned_devices,
                clear_if_unknown=False,
                created_by_ensure=created_by_ensure,
                boot_exc=exc,
            )
            raise

        results.append(boot_res)
        boot_mismatch = _node_id_mismatch_error(
            boot_res,
            expected_node_id=act.node_id,
            action="boot-device",
            device=dev.name,
        )
        boot_udid: str | None = None
        udid_mismatch: str | None = None
        boot_self_id_conflict = False
        boot_transition_rec = resolve_boot_transition_record(
            driver, boot_res=boot_res, boot_exc=None
        )
        boot_transition_resolved = True
        provisional.stop_pins = _boot_stop_pins(act.backend, boot_transition_rec, boot_res)
        try:
            top_boot_udid = _extract_result_udid(boot_res)
            boot_udid = _extract_scoped_boot_udid(
                boot_res,
                boot_transition_rec,
                top_id=top_boot_udid,
                top_id_preextracted=True,
            )
        except FabricError as exc:
            udid_mismatch = _sanitize_error_message(str(exc))
            boot_self_id_conflict = True

        if (
            udid_mismatch is None
            and ensure_udid is not None
            and boot_udid is not None
            and _normalize_physical_id(boot_udid) != _normalize_physical_id(ensure_udid)
        ):
            udid_mismatch = _sanitize_error_message(
                f"Driver device identity mismatch for boot-device on {dev.name!r}: "
                f"ensure-device resolved {ensure_udid!r}, but boot-device returned {boot_udid!r}"
            )

        device_id = boot_udid if boot_udid is not None else resolved_id
        device_id_is_verified_uuid = bool(
            (boot_udid is not None or ensure_udid is not None) and is_uuid_identifier(device_id)
        )

        if boot_self_id_conflict:
            # Contradictory udid vs device_id leaves physical identity ambiguous: never
            # destructively stop an unconfirmed pre-boot provisional target.
            provisional.remove_rollback()
            provisional.remove_active()
            if boot_mismatch is not None:
                errors.append(boot_mismatch)
                post_boot_finalized = True
                return False
            if udid_mismatch is not None:
                errors.append(udid_mismatch)
            post_boot_finalized = True
            return False

        if boot_udid is not None and ensure_udid is None:
            post_boot_owner = _lookup_other_project_owner(
                node_id=act.node_id,
                backend_value=act.backend.value,
                token=device_id,
                other_owners_by_name=other_owners_by_name,
                other_owners_by_id=other_owners_by_id,
            )
            if post_boot_owner is not None:
                provisional.remove_rollback()
                provisional.remove_active()
                post_boot_finalized = True
                raise FabricError(
                    f"Cannot apply project {clean_spec.project_name!r}: device {dev.name!r} "
                    f"resolved to {device_id!r} on {act.node_id}/{act.backend.value}, which is "
                    f"already owned by project {post_boot_owner!r}",
                    hint=(
                        f"Tear down project {post_boot_owner!r} first or target a distinct "
                        "simulator device."
                    ),
                )
            post_boot_alias = _find_same_project_alias(
                dev_name=dev.name,
                physical_id=device_id,
                node_id=act.node_id,
                backend_value=act.backend.value,
                prior_owned_devices=prior_owned_devices,
                active_devices_state=active_devices_state,
            )
            if post_boot_alias is not None:
                provisional.remove_rollback()
                provisional.remove_active()
                post_boot_finalized = True
                raise FabricError(
                    f"Cannot apply project {clean_spec.project_name!r}: device {dev.name!r} "
                    f"resolved to {device_id!r} on {act.node_id}/{act.backend.value}, which "
                    f"aliases already-tracked device {post_boot_alias!r}",
                    hint="Use distinct physical simulator devices per spec entry.",
                )

        if prior_recs and udid_mismatch is None:
            conflicting_prior: Mapping[str, Any] | None = None
            for rec in prior_recs:
                old_node_id = str(rec["node_id"])
                old_backend = str(rec["backend"])
                old_id = str(rec.get("device_id") or dev.name)
                if (old_node_id, old_backend) != (act.node_id, act.backend.value) or (
                    _normalize_physical_id(old_id) != _normalize_physical_id(device_id)
                ):
                    conflicting_prior = rec
                    break
            if conflicting_prior is not None:
                old_node_id = str(conflicting_prior["node_id"])
                old_backend = str(conflicting_prior["backend"])
                old_id = str(conflicting_prior.get("device_id") or dev.name)
                provisional.remove_rollback()
                provisional.remove_active()
                other_owner = _lookup_other_project_owner(
                    node_id=act.node_id,
                    backend_value=act.backend.value,
                    token=device_id,
                    other_owners_by_name=other_owners_by_name,
                    other_owners_by_id=other_owners_by_id,
                )
                alias_dev = _find_same_project_alias(
                    dev_name=dev.name,
                    physical_id=device_id,
                    node_id=act.node_id,
                    backend_value=act.backend.value,
                    prior_owned_devices=prior_owned_devices,
                    active_devices_state=active_devices_state,
                )
                if (
                    boot_mismatch is None
                    and other_owner is None
                    and alias_dev is None
                    and _should_rollback_boot_result(boot_res, transition_rec=boot_transition_rec)
                ):
                    provisional.set_rollback(device_id)
                    provisional_state = (
                        "partial_boot" if _is_partial_boot_result(boot_res) else "degraded"
                    )
                    provisional.set_active(
                        device_id,
                        state=provisional_state,
                        verified_uuid=device_id_is_verified_uuid,
                    )
                post_boot_finalized = True
                raise FabricError(
                    f"Cannot reapply project {clean_spec.project_name!r}: device {dev.name!r} "
                    f"resolved to {device_id!r} on {act.node_id}/{act.backend.value}, which "
                    f"conflicts with active owned device {old_id!r} on {old_node_id}/{old_backend}",
                    hint=(
                        f"Run 'simbox down' for project {clean_spec.project_name!r} first before "
                        f"rebinding device {dev.name!r} to a different physical simulator or "
                        "backend."
                    ),
                )

        if boot_mismatch is not None:
            provisional.remove_rollback()
            provisional.remove_active()
            errors.append(boot_mismatch)
            post_boot_finalized = True
            return False

        if udid_mismatch is not None:
            provisional.remove_rollback()
            provisional.remove_active()
            if (
                act.backend is not BackendKind.LINUX_X86SIM
                and boot_udid is not None
                and _should_rollback_boot_result(boot_res, transition_rec=boot_transition_rec)
            ):
                boot_other_owner = _lookup_other_project_owner(
                    node_id=act.node_id,
                    backend_value=act.backend.value,
                    token=boot_udid,
                    other_owners_by_name=other_owners_by_name,
                    other_owners_by_id=other_owners_by_id,
                )
                boot_alias = _find_same_project_alias(
                    dev_name=dev.name,
                    physical_id=boot_udid,
                    node_id=act.node_id,
                    backend_value=act.backend.value,
                    prior_owned_devices=prior_owned_devices,
                    active_devices_state=active_devices_state,
                )
                if boot_other_owner is None and boot_alias is None:
                    provisional.set_rollback(boot_udid)
                    provisional_state = (
                        "partial_boot" if _is_partial_boot_result(boot_res) else "degraded"
                    )
                    provisional.set_active(
                        boot_udid,
                        state=provisional_state,
                        verified_uuid=is_uuid_identifier(boot_udid),
                    )
                    resolved_device_ids[dev.name] = boot_udid
            errors.append(udid_mismatch)
            post_boot_finalized = True
            return False

        if isinstance(driver, RemoteMeshDriver) and boot_res.data.get("outcome") == "uncertain":
            # A lost reply cannot authorize stop, even if ensure observed a running device.
            provisional.set_rollback(device_id, confirmed=False)
            provisional.set_active(
                device_id, verified_uuid=device_id_is_verified_uuid, ownership_unconfirmed=True
            )
            errors.append(
                _sanitize_error_message(
                    f"Uncertain remote boot for {dev.name!r} on {act.node_id}: {boot_res.detail}"
                )
            )
            post_boot_finalized = True
            return False

        final_key = _make_device_record_key(dev.name, act.node_id, act.backend.value, device_id)
        prior_entry = prior_owned_devices.get(final_key)
        prior_is_unconfirmed = (
            isinstance(prior_entry, Mapping) and prior_entry.get("ownership_unconfirmed") is True
        )
        did_confirm_transition = _should_rollback_boot_result(
            boot_res,
            transition_rec=boot_transition_rec,
            require_affirmative=prior_is_unconfirmed or _is_ensure_already_running(ensure_res),
        )
        if did_confirm_transition:
            provisional.set_rollback(device_id)
            if not boot_res.ok:
                provisional_state = (
                    "partial_boot" if _is_partial_boot_result(boot_res) else "degraded"
                )
                provisional.set_active(
                    device_id,
                    state=provisional_state,
                    verified_uuid=device_id_is_verified_uuid,
                )
                resolved_device_ids[dev.name] = device_id
                errors.append(
                    _sanitize_error_message(
                        f"boot-device failed for {dev.name!r} on {act.node_id}: "
                        f"{boot_res.detail or 'driver reported failure'}"
                    )
                )
                post_boot_finalized = True
                return False
        else:
            provisional.remove_rollback()
            if not boot_res.ok:
                provisional.remove_active()
                errors.append(
                    _sanitize_error_message(
                        f"boot-device failed for {dev.name!r} on {act.node_id}: "
                        f"{boot_res.detail or 'driver reported failure'}"
                    )
                )
                post_boot_finalized = True
                return False

        provisional.remove_active()
        preserve_unconfirmed = (
            act.backend is not BackendKind.PHYSICAL_IOS
            and not did_confirm_transition
            and (
                prior_entry is None
                or prior_is_unconfirmed
                or ensure_observed_not_running
                or any(prior_entry.get(k) != v for k, v in provisional.stop_pins.items())
            )
        )
        active_devices_state[final_key] = _build_device_state_entry(
            dev,
            driver=driver,
            device_id=device_id,
            device_id_kind="uuid" if device_id_is_verified_uuid else "name",
            node_id=act.node_id,
            backend=act.backend,
            timestamp=utc_now_iso(),
            state="degraded" if preserve_unconfirmed else "running",
            ownership_unconfirmed=preserve_unconfirmed,
        )
        active_devices_state[final_key].update(provisional.stop_pins)
        resolved_device_ids[dev.name] = device_id
        if route is not None:
            executed_routes_by_device[dev.name] = route
        post_boot_finalized = True
        return True
    except BaseException:
        if boot_res is not None and not post_boot_finalized:
            provisional.reconcile_post_boot_interrupt(
                boot_res=boot_res,
                resolved_id=resolved_id,
                resolved_is_verified_uuid=resolved_is_verified_uuid,
                other_owners_by_name=other_owners_by_name,
                other_owners_by_id=other_owners_by_id,
                prior_owned_devices=prior_owned_devices,
                driver=driver,
                transition_rec=boot_transition_rec,
                transition_resolved=boot_transition_resolved,
                ensure_already_running=_is_ensure_already_running(ensure_res),
            )
        raise


def _execute_apply_pair_step(
    *,
    dev: DeviceSpec,
    act: TopologyAction,
    driver: SimboxDriver,
    pair_by_watch: Mapping[str, tuple[DeviceSpec, DeviceSpec]],
    resolved_device_ids: Mapping[str, str],
    results: list[DriverActionResult],
    errors: list[str],
) -> bool:
    """Execute one planned ``pair`` action using resolved device IDs; return True on success."""
    pair_entry = pair_by_watch.get(dev.name)
    if pair_entry is None:
        errors.append(
            _sanitize_error_message(f"Planned pair action references unpaired device {dev.name!r}")
        )
        return False
    watch_dev, phone_dev = pair_entry
    watch_target_id = resolved_device_ids.get(watch_dev.name, watch_dev.name)
    phone_target_id = resolved_device_ids.get(phone_dev.name, phone_dev.name)
    try:
        pair_res = _execute_pair_action(
            driver,
            watch_dev,
            phone_dev,
            act,
            watch_id=watch_target_id,
            phone_id=phone_target_id,
        )
    except (SimboxError, OSError) as exc:
        err_msg = _sanitize_error_message(
            f"pair failed for {watch_dev.name!r} <-> {phone_dev.name!r} on {act.node_id}: {exc}"
        )
        results.append(
            DriverActionResult(
                ok=False,
                backend=act.backend,
                node_id=act.node_id,
                action="pair",
                device=watch_dev.name,
                detail=err_msg,
                data=_failure_data(exc),
            )
        )
        errors.append(err_msg)
        return False

    results.append(pair_res)
    pair_mismatch = _node_id_mismatch_error(
        pair_res,
        expected_node_id=act.node_id,
        action="pair",
        device=watch_dev.name,
    )
    if pair_mismatch is not None:
        errors.append(pair_mismatch)
        return False
    if not pair_res.ok:
        errors.append(
            _sanitize_error_message(
                f"pair failed for {watch_dev.name!r} <-> {phone_dev.name!r} on {act.node_id}: "
                f"{pair_res.detail or 'driver reported failure'}"
            )
        )
        return False
    return True


def apply_topology(
    spec: SimboxProjectSpec,
    *,
    paths: SimboxPaths,
    registry: DriverRegistry | None = None,
    nodes: Sequence[NodeCapabilityManifest] | None = None,
    dry_run: bool = False,
    record_provenance: bool = True,
    rollback_on_error: bool = True,
    remote_client: RemoteMeshClient | None = None,
    remote_executors: Mapping[str, RemoteMeshDriver] | None = None,
) -> TopologyApplyResult:
    """Plan and execute declarative ``simbox up`` topology reconciliation.

    When ``dry_run=True``, performs zero driver mutations and zero filesystem writes.
    When ``dry_run=False``:
    - Validates all planned actions target genuine, operational bound
      ``(node_id, backend)`` drivers (rejecting remote manifest collisions and offline
      drivers upfront) and that any planned ``pair`` action's driver implements
      ``pair_devices()`` upfront before any mutation.
    - Holds an exclusive advisory flock across the entire mutating lifecycle (state load,
      cross-project ownership conflict checks, device ensure/boot/pair, provenance audit,
      rollback, and state persistence), including ``BaseException`` (e.g. ``KeyboardInterrupt``).
    - Retains all previously owned devices for ``spec.project_name`` unless their shutdown
      is confirmed, and preserves all unrelated projects untouched.
    - Rolls back only devices actually started/thawed/woken/partial-booted by this run,
      including on provenance, persistence, or ``KeyboardInterrupt`` failure, never stopping
      pre-existing ``already_running`` / ``prior_state == "running"`` devices.
    """
    clean_spec = _validate_spec_arg(spec)
    clean_paths = _validate_paths_arg(paths)
    _validate_bool_arg(dry_run, "dry_run")
    _validate_bool_arg(record_provenance, "record_provenance")
    _validate_bool_arg(rollback_on_error, "rollback_on_error")

    active_registry = (
        _validate_registry_arg(registry)
        if registry is not None
        else build_default_registry(clean_paths)
    )

    explicit = _validate_nodes_arg(nodes) if nodes is not None else None
    local_manifests = (
        _probe_registry_parallel(active_registry)
        if explicit is None
        or not dry_run
        or remote_client is not None
        or remote_executors is not None
        else []
    )
    if explicit is None:
        active_nodes: Sequence[NodeCapabilityManifest] = _merge_node_manifests(
            clean_spec, local_manifests
        )
    else:
        active_nodes = explicit

    mesh = _discover_mesh(
        clean_spec,
        remote_client,
        remote_executors,
        local=local_manifests,
        supplied=explicit or (),
        paths=clean_paths,
    )
    bindings = _build_bound_local_drivers(active_registry, local_manifests)
    plan = _plan_topology(
        clean_spec,
        nodes=_merge_mesh_nodes(active_nodes, mesh),
        action="up",
        registry=active_registry,
        executors=None if dry_run else bindings,
        mesh=mesh,
    )
    if dry_run:
        return TopologyApplyResult(
            ok=True,
            dry_run=True,
            project_name=clean_spec.project_name,
            plan=plan,
        )

    bindings.update(mesh)
    configured_remotes = _configured_remote_node_ids(clean_spec)
    configured_disabled = _configured_disabled_node_ids(clean_spec)

    device_map = {dev.name: dev for dev in clean_spec.devices}
    route_by_device: dict[str, RouteDecision] = {
        dev.name: route for dev, route in zip(clean_spec.devices, plan.routes, strict=True)
    }
    validated_pairs = _resolve_validated_pairs(clean_spec, route_by_device)
    pair_by_watch: dict[str, tuple[DeviceSpec, DeviceSpec]] = {
        watch_dev.name: (watch_dev, phone_dev) for watch_dev, phone_dev in validated_pairs
    }

    # Upfront fail-closed validation BEFORE acquiring lock or mutating any driver.
    for act in plan.actions:
        if act.action == "noop":
            continue
        planned_route = route_by_device.get(act.device_name)
        selected_node = planned_route.selected_node if planned_route is not None else None
        remote = mesh.get((act.node_id, act.backend))
        if remote is not None:
            driver, live = remote
            if selected_node is None or live.status not in _OPERATIONAL_NODE_STATUSES:
                raise FabricError(f"Remote node {act.node_id!r} is not operational")
            validate_executor_binding(selected_node, driver, step=StepKind.BOOT)
        else:
            driver, _ = _validate_local_driver_binding(
                bindings,
                node_id=act.node_id,
                backend=act.backend,
                action=act.action,
                device_name=act.device_name,
                selected_node=selected_node,
                device=device_map.get(act.device_name),
                configured_remote_node_ids=configured_remotes,
                configured_disabled_node_ids=configured_disabled,
            )
        if act.action == "pair" and not callable(getattr(driver, "pair_devices", None)):
            raise FabricError(
                f"Driver {type(driver).__name__} for backend {act.backend.value!r} on node "
                f"{act.node_id!r} does not support device pairing (pair_devices)",
                hint=(
                    "Use a backend driver that implements pair_devices() or remove "
                    "paired_with from simbox.toml."
                ),
            )

    results: list[DriverActionResult] = []
    errors: list[str] = []
    rollback_targets: list[tuple[str, str, BackendKind, str]] = []
    unconfirmed_rollback_keys: set[_DeviceRecordKey] = set()
    active_devices_state: dict[_DeviceRecordKey, dict[str, Any]] = {}
    resolved_device_ids: dict[str, str] = {}
    executed_routes_by_device: dict[str, RouteDecision] = {}
    appended_provenance_devices: set[str] = set()
    rollback = _ApplyRollback()

    existing_projects: dict[str, Any] = {}
    prior_owned_devices: dict[_DeviceRecordKey, dict[str, Any]] = {}
    prior_owned_initial_keys: set[_DeviceRecordKey] = set()
    state_loaded = False
    state_publication_attempted = False

    def recover(*, record_errors: bool) -> None:
        _rollback_and_persist_apply_state(
            clean_spec=clean_spec,
            clean_paths=clean_paths,
            bound_local_drivers=bindings,
            rollback_on_error=rollback_on_error,
            record_provenance=record_provenance,
            rollback_targets=rollback_targets,
            rollback=rollback,
            active_devices_state=active_devices_state,
            prior_owned_devices=prior_owned_devices,
            prior_owned_initial_keys=prior_owned_initial_keys,
            existing_projects=existing_projects,
            executed_routes_by_device=executed_routes_by_device,
            appended_provenance_devices=appended_provenance_devices,
            results=results,
            errors=errors,
            state_loaded=state_loaded,
            state_publication_attempted=state_publication_attempted,
            record_errors=record_errors,
            unconfirmed_rollback_keys=unconfirmed_rollback_keys,
        )

    fabric_dir = _fabric_dir(clean_paths)
    lock_cm = _topology_state_lock(fabric_dir)
    try:
        lock_cm.__enter__()
    except (FabricError, OSError) as exc:
        return TopologyApplyResult(
            ok=False,
            dry_run=False,
            project_name=clean_spec.project_name,
            plan=plan,
            results=(),
            errors=(_sanitize_error_message(str(exc)),),
        )

    try:
        existing_state = load_topology_state(clean_paths)
        existing_projects = dict(existing_state.get("projects", {})) if existing_state else {}
        existing_proj_entry = existing_projects.get(clean_spec.project_name)
        if isinstance(existing_proj_entry, dict):
            for rec in existing_proj_entry.get("devices", []):
                prior_owned_devices[_device_record_key(rec)] = dict(rec)
        for rec in prior_owned_devices.values():
            if rec["device_name"] in device_map:
                _check_saved_binding(rec, bindings)
        prior_owned_initial_keys = set(prior_owned_devices.keys())
        state_loaded = True

        other_owners_by_name, other_owners_by_id = _collect_other_project_owners(
            existing_projects, clean_spec.project_name
        )
        _validate_apply_upfront_conflicts(
            clean_spec.project_name,
            plan.actions,
            other_owners_by_name,
            other_owners_by_id,
            prior_owned_devices=prior_owned_devices,
        )

        try:
            _check_recovery_capacity(
                clean_paths,
                clean_spec,
                plan.actions,
                existing_projects,
                prior_owned_devices,
                bindings,
            )
        except FabricError as exc:
            errors.append(_sanitize_error_message(str(exc)))

        for act in () if errors else plan.actions:
            if act.action == "noop":
                continue
            dev = device_map.get(act.device_name)
            if dev is None:
                errors.append(
                    _sanitize_error_message(
                        f"Planned action {act.action!r} references unknown device "
                        f"{act.device_name!r}"
                    )
                )
                break

            driver, _ = bindings[(act.node_id, act.backend)]
            if act.action == "boot":
                if isinstance(driver, RemoteMeshDriver):
                    driver = driver.for_topology(clean_paths, clean_spec.project_name, dev.name)
                ok_step = _execute_apply_boot_step(
                    clean_spec=clean_spec,
                    dev=dev,
                    act=act,
                    driver=driver,
                    route=route_by_device.get(dev.name),
                    other_owners_by_name=other_owners_by_name,
                    other_owners_by_id=other_owners_by_id,
                    prior_owned_devices=prior_owned_devices,
                    active_devices_state=active_devices_state,
                    resolved_device_ids=resolved_device_ids,
                    executed_routes_by_device=executed_routes_by_device,
                    rollback_targets=rollback_targets,
                    results=results,
                    errors=errors,
                    unconfirmed_rollback_keys=unconfirmed_rollback_keys,
                )
                if not ok_step:
                    break
            elif act.action == "pair":
                ok_pair = _execute_apply_pair_step(
                    dev=dev,
                    act=act,
                    driver=driver,
                    pair_by_watch=pair_by_watch,
                    resolved_device_ids=resolved_device_ids,
                    results=results,
                    errors=errors,
                )
                if not ok_pair:
                    break

        # Provenance audit and state persistence run INSIDE the rollback-protected block so
        # failures trigger rollback of newly started devices instead of leaving untracked ones.
        if not errors and record_provenance and clean_spec.policy.require_provenance_audit:
            _append_unwritten_provenance(
                paths=clean_paths,
                executed_routes_by_device=executed_routes_by_device,
                target_devices=None,
                appended_provenance_devices=appended_provenance_devices,
                errors=errors,
                record_errors=True,
            )

        if not errors:
            now_ts = utc_now_iso()
            merged_projects = dict(existing_projects)
            merged_project_devices = dict(prior_owned_devices)
            merged_project_devices.update(active_devices_state)
            if merged_project_devices:
                proj_status = (
                    "degraded"
                    if any(
                        rec.get("state") in {"partial_boot", "degraded"}
                        or rec.get("ownership_unconfirmed") is True
                        for rec in merged_project_devices.values()
                    )
                    else "active"
                )
                merged_projects[clean_spec.project_name] = {
                    "project_name": clean_spec.project_name,
                    "source_path": clean_spec.source_path,
                    "status": proj_status,
                    "updated_at": now_ts,
                    "devices": list(merged_project_devices.values()),
                }
            else:
                merged_projects.pop(clean_spec.project_name, None)

            merged_payload: dict[str, Any] = {
                "schema_version": TOPOLOGY_STATE_SCHEMA_VERSION,
                "updated_at": now_ts,
                "projects": merged_projects,
            }
            state_publication_attempted = True
            try:
                _write_topology_state_unlocked(clean_paths, merged_payload)
            except (FabricError, OSError) as exc:
                errors.append(_sanitize_error_message(str(exc)))

        if errors:
            recover(record_errors=True)
    except BaseException:
        if not rollback.entered:
            recover(record_errors=False)
        raise
    finally:
        lock_cm.__exit__(None, None, None)

    return TopologyApplyResult(
        ok=not errors,
        dry_run=False,
        project_name=clean_spec.project_name,
        plan=plan,
        results=tuple(results),
        errors=tuple(errors),
    )


def _check_saved_binding(rec: Mapping[str, Any], bindings: _BoundDrivers) -> None:
    nid = rec["node_id"]
    bound = bindings.get((nid, BackendKind(rec["backend"])))
    if not rec.get("is_remote"):
        if bound and isinstance(bound[0], RemoteMeshDriver):
            raise FabricError(f"Local ownership on {nid!r} cannot transfer to a remote executor")
        return
    if not bound or not isinstance(bound[0], RemoteMeshDriver):
        raise FabricError(f"Remote node {nid!r} requires --console-url or a bound remote executor")
    driver, manifest = bound
    validate_executor_binding(manifest, driver, expected_enrollment_id=rec["enrollment_id"])
    if manifest.provenance.value != rec["provenance"]:
        raise FabricError(f"Saved remote provenance mismatch on {nid!r}")
    if manifest.status not in _OPERATIONAL_NODE_STATUSES:
        raise FabricError(f"Remote node {nid!r} is not operational")


def _plan_teardown_from_state(
    spec: SimboxProjectSpec,
    existing_state: dict[str, Any],
    bindings: _BoundDrivers,
    *,
    supplied_nodes: Sequence[NodeCapabilityManifest] | None = None,
) -> tuple[TopologyPlan, list[dict[str, Any]]]:
    """Validate persisted ownership and build a teardown plan directly from recorded state."""
    projects: dict[str, Any] = dict(existing_state.get("projects", {})) if existing_state else {}
    project_entry = projects.get(spec.project_name)
    owned_devices: list[dict[str, Any]] = (
        list(project_entry.get("devices", [])) if isinstance(project_entry, dict) else []
    )

    other_project_owners: dict[str, str] = {}
    other_project_identities: dict[tuple[str, str, str], str] = {}
    for other_proj, other_entry in projects.items():
        if other_proj == spec.project_name or not isinstance(other_entry, dict):
            continue
        for other_dev in other_entry.get("devices", []):
            other_name = other_dev["device_name"]
            other_id = other_dev["device_id"] or other_name
            other_project_owners[_normalize_physical_id(other_name)] = other_proj
            other_project_identities[
                (
                    other_dev["node_id"],
                    other_dev["backend"],
                    _normalize_physical_id(other_id),
                )
            ] = other_proj

    if not owned_devices:
        for dev in spec.devices:
            norm_dev_name = _normalize_physical_id(dev.name)
            if norm_dev_name in other_project_owners:
                owner = other_project_owners[norm_dev_name]
                raise FabricError(
                    f"Refusing teardown for project {spec.project_name!r}: device {dev.name!r} "
                    f"is owned by project {owner!r}",
                    hint=f"Run teardown using the spec for project {owner!r} instead.",
                )
        if spec.devices:
            raise FabricError(
                f"Refusing teardown for project {spec.project_name!r}: no persisted active "
                "devices are recorded as owned by this project",
                hint="Run 'simbox fabric status' to inspect active topology ownership.",
            )
        return TopologyPlan(project_name=spec.project_name, actions=(), routes=()), []

    supplied_by_key: dict[tuple[str, BackendKind], NodeCapabilityManifest] = {}
    if supplied_nodes is not None:
        for manifest in supplied_nodes:
            supplied_by_key[(manifest.node_id, manifest.backend)] = manifest

    # Refuse ambiguous shared device identity across projects and unbound/offline/colliding nodes.
    actions: list[TopologyAction] = []
    warnings: list[str] = []
    ordered_targets = list(reversed(owned_devices))
    for rec in ordered_targets:
        dev_name = rec["device_name"]
        dev_id = rec["device_id"] or dev_name
        node_id = rec["node_id"]
        backend = BackendKind(rec["backend"])

        shared_owner = other_project_identities.get(
            (node_id, backend.value, _normalize_physical_id(dev_id))
        )
        if shared_owner is not None:
            raise FabricError(
                f"Refusing teardown for project {spec.project_name!r}: device {dev_name!r} "
                f"({dev_id} on {node_id}/{backend.value}) has ambiguous ownership shared with "
                f"project {shared_owner!r}",
                hint=(
                    "Resolve the duplicate device ownership in topology-state.json before stopping."
                ),
            )

        selected_supplied = supplied_by_key.get((node_id, backend))
        if rec.get("ownership_unconfirmed") is True:
            if node_id in _configured_disabled_node_ids(spec):
                raise FabricError(
                    f"Cannot execute 'stop' for device {dev_name!r} on node "
                    f"{node_id!r} ({backend.value}): node is disabled (enabled=false) in spec",
                    hint=(
                        "Re-enable the node in simbox.toml or remove 'enabled = false' "
                        "before executing."
                    ),
                )
            if not rec.get("is_remote") and node_id in _configured_remote_node_ids(spec):
                raise FabricError(
                    f"Cannot execute 'stop' for device {dev_name!r} on node "
                    f"{node_id!r} ({backend.value}): node is configured as remote in spec",
                    hint=(
                        "Use remote mesh teardown or remove remote configuration "
                        "for local teardown."
                    ),
                )
            warnings.append(
                sanitize_warning(
                    f"Excluding {dev_name!r} (id={dev_id}) on {node_id} from automatic teardown "
                    "because boot transition ownership is unconfirmed."
                )
            )
            actions.append(
                TopologyAction(
                    device_name=dev_name,
                    action="noop",
                    node_id=node_id,
                    backend=backend,
                    reason=_sanitize_reason(
                        f"Skip automatic stop for {dev_name} (id={dev_id}) on {node_id}: "
                        "boot transition ownership is unconfirmed and requires manual verification"
                    ),
                )
            )
            continue

        if backend is BackendKind.PHYSICAL_IOS:
            # Externally managed physical iOS devices are never powered off by teardown;
            # validate disabled/remote policy only and release persisted topology ownership.
            if node_id in _configured_disabled_node_ids(spec):
                raise FabricError(
                    f"Cannot execute 'stop' for device {dev_name!r} on node "
                    f"{node_id!r} ({backend.value}): node is disabled (enabled=false) in spec",
                    hint=(
                        "Re-enable the node in simbox.toml or remove 'enabled = false' "
                        "before executing."
                    ),
                )
            if not rec.get("is_remote") and node_id in _configured_remote_node_ids(spec):
                raise FabricError(
                    f"Cannot execute 'stop' for device {dev_name!r} on node "
                    f"{node_id!r} ({backend.value}): node is configured as remote in spec",
                    hint=(
                        "Use remote mesh teardown or remove remote configuration "
                        "for local teardown."
                    ),
                )
            actions.append(
                TopologyAction(
                    device_name=dev_name,
                    action="noop",
                    node_id=node_id,
                    backend=backend,
                    reason=_sanitize_reason(
                        f"Release topology ownership of externally managed physical iOS device "
                        f"{dev_name} (id={dev_id}) on {node_id} without powering it off"
                    ),
                )
            )
            continue

        _check_saved_binding(rec, bindings)
        if rec.get("is_remote") and node_id in _configured_disabled_node_ids(spec):
            raise FabricError(f"Remote node {node_id!r} is disabled (enabled=false) in spec")
        if not rec.get("is_remote"):
            _validate_local_driver_binding(
                bindings,
                node_id=node_id,
                backend=backend,
                action="stop",
                device_name=dev_name,
                selected_node=selected_supplied,
                configured_remote_node_ids=_configured_remote_node_ids(spec),
                configured_disabled_node_ids=_configured_disabled_node_ids(spec),
            )

        actions.append(
            TopologyAction(
                device_name=dev_name,
                action="stop",
                node_id=node_id,
                backend=backend,
                reason=_sanitize_reason(
                    f"Stop {dev_name} (id={dev_id}) on {node_id} from persisted topology state"
                ),
            )
        )

    plan = TopologyPlan(
        project_name=spec.project_name,
        actions=tuple(actions),
        routes=(),
        warnings=tuple(warnings),
    )
    return plan, ordered_targets


def teardown_topology(
    spec: SimboxProjectSpec,
    *,
    paths: SimboxPaths,
    registry: DriverRegistry | None = None,
    nodes: Sequence[NodeCapabilityManifest] | None = None,
    dry_run: bool = False,
    remote_client: RemoteMeshClient | None = None,
    remote_executors: Mapping[str, RemoteMeshDriver] | None = None,
) -> TopologyApplyResult:
    """Plan and execute declarative ``simbox down`` topology teardown using persisted state.

    Loads and validates ``topology-state.json`` BEFORE issuing any stop command, holds the
    exclusive flock across the entire mutating lifecycle, stops only devices recorded as owned
    by ``spec.project_name`` on bound operational drivers, retains any device whose stop
    failed, and preserves all unrelated projects untouched.
    """
    clean_spec = _validate_spec_arg(spec)
    clean_paths = _validate_paths_arg(paths)
    _validate_bool_arg(dry_run, "dry_run")

    active_registry = (
        _validate_registry_arg(registry)
        if registry is not None
        else build_default_registry(clean_paths)
    )
    validated_nodes = _validate_nodes_arg(nodes) if nodes is not None else None

    local_manifests = _probe_registry_parallel(active_registry)
    bindings = _build_bound_local_drivers(active_registry, local_manifests)

    def _run_teardown() -> TopologyApplyResult:
        existing_state = load_topology_state(clean_paths)
        project = existing_state.get("projects", {}).get(clean_spec.project_name, {})
        if any(
            rec.get("is_remote")
            and not rec.get("ownership_unconfirmed")
            and rec["backend"] != BackendKind.PHYSICAL_IOS.value
            for rec in project.get("devices", ())
        ):
            bindings.update(
                _discover_mesh(
                    clean_spec,
                    remote_client,
                    remote_executors,
                    local=local_manifests,
                    supplied=validated_nodes or (),
                    paths=clean_paths,
                )
            )
        plan, ordered_targets = _plan_teardown_from_state(
            clean_spec,
            existing_state,
            bindings,
            supplied_nodes=(
                _apply_spec_node_policies(clean_spec, validated_nodes) if validated_nodes else None
            ),
        )

        results: list[DriverActionResult] = []
        errors: list[str] = []
        confirmed_stopped: set[_DeviceRecordKey] = set()
        pending_detach_indices: list[tuple[int, str, str, str]] = []

        def _persist_teardown_state(*, record_errors: bool) -> bool:
            if dry_run or not ordered_targets:
                return True
            projects: dict[str, Any] = (
                dict(existing_state.get("projects", {})) if existing_state else {}
            )
            project_entry = projects.get(clean_spec.project_name)
            recorded_devices: list[dict[str, Any]] = (
                list(project_entry.get("devices", [])) if isinstance(project_entry, dict) else []
            )
            remaining_devices = [
                rec for rec in recorded_devices if _device_record_key(rec) not in confirmed_stopped
            ]
            now_ts = utc_now_iso()
            if remaining_devices:
                projects[clean_spec.project_name] = {
                    "project_name": clean_spec.project_name,
                    "source_path": (
                        project_entry.get("source_path")
                        if isinstance(project_entry, dict)
                        else clean_spec.source_path
                    ),
                    "status": "degraded",
                    "updated_at": now_ts,
                    "devices": remaining_devices,
                }
            else:
                projects.pop(clean_spec.project_name, None)

            updated_payload: dict[str, Any] = {
                "schema_version": TOPOLOGY_STATE_SCHEMA_VERSION,
                "updated_at": now_ts,
                "projects": projects,
            }
            try:
                _write_topology_state_unlocked(clean_paths, updated_payload)
                return True
            except (FabricError, OSError) as exc:
                if record_errors:
                    errors.append(_sanitize_error_message(str(exc)))
                return False
            except Exception:
                if record_errors:
                    raise
                return False

        try:
            for rec in ordered_targets:
                dev_name = rec["device_name"]
                target_id = rec["device_id"] or dev_name
                node_id = rec["node_id"]
                backend = BackendKind(rec["backend"])
                if rec.get("ownership_unconfirmed") is True:
                    err_msg = _sanitize_error_message(
                        f"Skipped automatic teardown stop for {dev_name!r} ({target_id}) on "
                        f"{node_id}: boot transition ownership is unconfirmed and requires "
                        "manual verification"
                    )
                    results.append(
                        DriverActionResult(
                            ok=False,
                            backend=backend,
                            node_id=node_id,
                            action="stop-device",
                            device=dev_name,
                            detail=err_msg,
                            data={
                                "dispatched": False,
                                "dry_run": dry_run,
                                "ownership_unconfirmed": True,
                                "manual_recovery_required": True,
                                "device_id": target_id,
                            },
                        )
                    )
                    errors.append(err_msg)
                    continue
                if backend is BackendKind.PHYSICAL_IOS:
                    # Physical iOS devices are non-destructive and externally managed:
                    # release persisted topology ownership without invoking stop_device().
                    release_res = DriverActionResult(
                        ok=True,
                        backend=backend,
                        node_id=node_id,
                        action="detach-device",
                        device=dev_name,
                        detail=(
                            f"Dry-run: would release topology ownership of externally managed "
                            f"physical iOS device {dev_name!r} without powering it off"
                            if dry_run
                            else (
                                f"Released topology ownership of externally managed physical iOS "
                                f"device {dev_name!r} without powering it off"
                            )
                        ),
                        data={
                            "non_destructive": True,
                            "action": "released",
                            "device_id": target_id,
                            "dry_run": dry_run,
                        },
                    )
                    results.append(release_res)
                    if not dry_run:
                        pending_detach_indices.append(
                            (len(results) - 1, dev_name, node_id, target_id)
                        )
                    confirmed_stopped.add(_device_record_key(rec))
                    continue

                driver, _ = bindings[(node_id, backend)]
                if isinstance(driver, RemoteMeshDriver):
                    driver = driver.for_topology(clean_paths, clean_spec.project_name, dev_name)

                try:
                    stop_by_uuid = rec.get("device_id_kind") == "uuid" and is_uuid_identifier(
                        target_id
                    )
                    stop_res = call_driver_stop_device(
                        driver,
                        target_id,
                        dry_run=dry_run,
                        by_uuid=stop_by_uuid,
                        allow_ambiguous_cli=False,
                        **_stop_options(backend, rec),
                    )
                except (SimboxError, OSError) as exc:
                    err_msg = _sanitize_error_message(
                        f"stop-device failed for {dev_name!r} on {node_id}: {exc}"
                    )
                    results.append(
                        DriverActionResult(
                            ok=False,
                            backend=backend,
                            node_id=node_id,
                            action="stop-device",
                            device=dev_name,
                            detail=err_msg,
                            data=_failure_data(exc),
                        )
                    )
                    errors.append(err_msg)
                    continue

                results.append(stop_res)
                stop_mismatch = _node_id_mismatch_error(
                    stop_res,
                    expected_node_id=node_id,
                    action="stop-device",
                    device=dev_name,
                )
                if stop_mismatch is not None:
                    errors.append(stop_mismatch)
                elif stop_res.ok:
                    confirmed_stopped.add(_device_record_key(rec))
                else:
                    errors.append(
                        _sanitize_error_message(
                            f"stop-device failed for {dev_name!r} on {node_id}: "
                            f"{stop_res.detail or 'driver reported failure'}"
                        )
                    )
        except BaseException:
            if confirmed_stopped:
                _persist_teardown_state(record_errors=False)
            raise

        persisted_ok = _persist_teardown_state(record_errors=True)
        if not persisted_ok and pending_detach_indices:
            for idx, dev_name, node_id, target_id in pending_detach_indices:
                results[idx] = DriverActionResult(
                    ok=False,
                    backend=BackendKind.PHYSICAL_IOS,
                    node_id=node_id,
                    action="detach-device",
                    device=dev_name,
                    detail=(
                        f"Ownership release for externally managed physical iOS device "
                        f"{dev_name!r} was not confirmed because saving topology state failed"
                    ),
                    data={
                        "non_destructive": True,
                        "action": "release_failed",
                        "device_id": target_id,
                        "dry_run": dry_run,
                    },
                )

        return TopologyApplyResult(
            ok=not errors,
            dry_run=dry_run,
            project_name=clean_spec.project_name,
            plan=plan,
            results=tuple(results),
            errors=tuple(errors),
        )

    if dry_run:
        return _run_teardown()

    with _topology_state_lock(_fabric_dir(clean_paths)):
        return _run_teardown()


apply_topology_up = apply_topology
apply_topology_down = teardown_topology

__all__ = [
    "MAX_TOPOLOGY_STATE_BYTES",
    "PROVENANCE_LOG_FILENAME",
    "TOPOLOGY_LOCK_FILENAME",
    "TOPOLOGY_STATE_FILENAME",
    "TOPOLOGY_STATE_SCHEMA_VERSION",
    "apply_topology",
    "apply_topology_down",
    "apply_topology_up",
    "collect_node_manifests",
    "load_topology_state",
    "plan_topology",
    "teardown_topology",
]

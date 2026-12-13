"""Declarative topology discovery, planning, execution, and state management."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import math
import os
import re
import stat
from collections.abc import Collection, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from simbox.core.fs import atomic_write_json, read_bounded_regular_bytes
from simbox.core.validate import has_control_chars, has_surrogates, strict_json_loads
from simbox.errors import FabricError, PolicyViolationError, SimboxError
from simbox.fabric.drivers import build_default_registry
from simbox.fabric.models import (
    MAX_JSON_DEPTH,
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
    validate_fabric_slug,
)
from simbox.fabric.protocol import (
    DriverRegistry,
    SimboxDriver,
    host_cpu_cores,
    host_memory_gb,
    merge_labels,
    normalize_host_arch,
    normalize_host_os,
    sanitize_detail,
    sanitize_single_line,
    sanitize_warning,
    utc_now_iso,
)
from simbox.fabric.router import PolicyRouter, append_provenance_audit
from simbox.fabric.spec import validate_project_spec
from simbox.paths import SimboxPaths

TOPOLOGY_STATE_SCHEMA_VERSION = 2
TOPOLOGY_STATE_FILENAME = "topology-state.json"
PROVENANCE_LOG_FILENAME = "provenance.jsonl"
TOPOLOGY_LOCK_FILENAME = ".topology.lock"
MAX_TOPOLOGY_STATE_BYTES = 2 * 1024 * 1024

_MAX_PROBE_WORKERS = 8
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


def _probe_single_driver(
    backend: BackendKind,
    driver: SimboxDriver,
) -> NodeCapabilityManifest:
    try:
        return driver.probe_capabilities()
    except (SimboxError, OSError) as exc:
        unsupported_errnos = {errno.ENOSYS}
        enotsup = getattr(errno, "ENOTSUP", None)
        if isinstance(enotsup, int):
            unsupported_errnos.add(enotsup)
        status = (
            NodeStatus.UNSUPPORTED
            if isinstance(exc, OSError) and exc.errno in unsupported_errnos
            else NodeStatus.OFFLINE
        )
        return NodeCapabilityManifest(
            node_id=f"local-{backend.value}",
            backend=backend,
            provenance=driver.provenance,
            status=status,
            host_os=normalize_host_os(),
            host_arch=normalize_host_arch(),
            cpu_cores=host_cpu_cores(),
            memory_gb=host_memory_gb(),
            labels=("local",),
            warnings=(sanitize_warning(f"Capability probe failed for {backend.value}: {exc}"),),
            probed_at=utc_now_iso(),
        )


def _probe_registry_parallel(registry: DriverRegistry) -> list[NodeCapabilityManifest]:
    """Probe registered drivers concurrently while preserving deterministic registration order."""
    if type(registry).probe_all is not DriverRegistry.probe_all or "probe_all" in registry.__dict__:
        return list(registry.probe_all())

    backends = registry.backends()
    if not backends:
        return []
    if len(backends) == 1:
        return list(registry.probe_all())

    pairs = [(backend, registry.get(backend)) for backend in backends]
    max_workers = min(len(pairs), _MAX_PROBE_WORKERS)
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [
            executor.submit(_probe_single_driver, backend, driver) for backend, driver in pairs
        ]
        return [future.result() for future in futures]


def _build_bound_local_drivers(
    registry: DriverRegistry,
    local_manifests: Sequence[NodeCapabilityManifest],
) -> dict[tuple[str, BackendKind], tuple[SimboxDriver, NodeCapabilityManifest]]:
    """Map each probed local ``(node_id, backend)`` to ``(driver, local_manifest)``."""
    bound: dict[tuple[str, BackendKind], tuple[SimboxDriver, NodeCapabilityManifest]] = {}
    for manifest in local_manifests:
        if registry.has(manifest.backend):
            bound[(manifest.node_id, manifest.backend)] = (
                registry.get(manifest.backend),
                manifest,
            )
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
) -> tuple[SimboxDriver, NodeCapabilityManifest]:
    """Verify a target action binds to a genuine, operational locally probed driver.

    Prevents remote or spoofed manifests sharing a local driver's ``(node_id, backend)``
    from executing locally, and rejects ``OFFLINE`` / ``UNSUPPORTED`` local drivers upfront.
    """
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
    local_labels_lower = {lbl.lower() for lbl in local_manifest.labels}
    if "local" not in local_manifest.labels or "remote" in local_labels_lower:
        raise FabricError(
            f"Cannot execute {action!r} for device {device_name!r} on node "
            f"{node_id!r} ({backend.value}): probed driver manifest is not local",
            hint="Verify the registered local driver reports a local capability manifest.",
        )

    if selected_node is not None:
        selected_labels_lower = {lbl.lower() for lbl in selected_node.labels}
        if (
            selected_node.node_id != local_manifest.node_id
            or selected_node.backend is not local_manifest.backend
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

    if action == "boot" and StepKind.BOOT not in local_manifest.supported_steps:
        raise FabricError(
            f"Cannot execute {action!r} for device {device_name!r} on node "
            f"{node_id!r} ({backend.value}): local driver does not support step 'boot'",
            hint="Inspect local driver readiness with 'simbox doctor'.",
        )

    return driver, local_manifest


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

    is_remote = node_spec.endpoint is not None or node_spec.ssh_host is not None
    meta_labels: tuple[str, ...] = ("configured", "remote") if is_remote else ("configured",)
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
        labels=merge_labels(node_spec.labels, meta_labels),
        warnings=tuple(warnings),
        probed_at=utc_now_iso(),
    )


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
        is_remote = node_spec.endpoint is not None or node_spec.ssh_host is not None
        if existing is None or is_remote or node_spec.backend is not existing.backend:
            by_id[node_spec.name] = _manifest_from_node_spec(node_spec)
            continue

        if node_spec.labels or not node_spec.enabled:
            updated_labels = merge_labels(existing.labels, node_spec.labels)
            updated_status = existing.status if node_spec.enabled else NodeStatus.OFFLINE
            updated_warnings = existing.warnings
            if not node_spec.enabled:
                disabled_warn = sanitize_warning(
                    f"Configured node {node_spec.name!r} is disabled in spec"
                )
                if disabled_warn not in updated_warnings:
                    updated_warnings = (*updated_warnings, disabled_warn)
            by_id[node_spec.name] = replace(
                existing,
                status=updated_status,
                labels=updated_labels,
                warnings=updated_warnings,
            )

    for extra in extra_nodes:
        by_id[extra.node_id] = extra

    return list(by_id.values())


def collect_node_manifests(
    spec: SimboxProjectSpec,
    registry: DriverRegistry,
    *,
    extra_nodes: Sequence[NodeCapabilityManifest] = (),
) -> list[NodeCapabilityManifest]:
    """Collect and deduplicate node manifests from local drivers, ``spec.nodes``, and extras.

    Probes local drivers concurrently while preserving deterministic ordering. Unprobed
    configured ``[nodes.<name>]`` entries remain ``OFFLINE`` with empty capabilities until a
    live probe/worker overrides them via ``extra_nodes``.
    """
    clean_spec = _validate_spec_arg(spec)
    clean_registry = _validate_registry_arg(registry)
    clean_extras = _validate_nodes_arg(extra_nodes, field_name="extra_nodes")

    local_manifests = _probe_registry_parallel(clean_registry)
    return _merge_node_manifests(clean_spec, local_manifests, extra_nodes=clean_extras)


def _route_requirements_for_device(dev: DeviceSpec) -> RouteRequirements:
    return RouteRequirements(
        step=StepKind.BOOT,
        platform=dev.platform,
        runtime=dev.runtime,
        preferred_backends=(dev.backend,) if dev.backend is not None else (),
    )


def _fallback_node_for_teardown(
    dev: DeviceSpec,
    nodes: Sequence[NodeCapabilityManifest],
) -> tuple[str, BackendKind] | None:
    if dev.backend is not None:
        for node in nodes:
            if node.backend is dev.backend:
                return node.node_id, node.backend
        return f"local-{dev.backend.value}", dev.backend
    if nodes:
        first = nodes[0]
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


def plan_topology(
    spec: SimboxProjectSpec,
    *,
    nodes: Sequence[NodeCapabilityManifest],
    action: str = "up",
) -> TopologyPlan:
    """Build a declarative :class:`TopologyPlan` for ``action`` (``"up"`` or ``"down"``)."""
    clean_spec = _validate_spec_arg(spec)
    clean_nodes = _validate_nodes_arg(nodes, field_name="nodes")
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
        routed_by_device: dict[str, RouteDecision] = {}
        seen_provenance_payloads: set[str] = set()
        for dev in clean_spec.devices:
            req = _route_requirements_for_device(dev)
            decision = _ensure_unique_route_provenance(
                router.select_node(clean_nodes, req),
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
        for dev in reversed(clean_spec.devices):
            req = _route_requirements_for_device(dev)
            try:
                decision = router.select_node(clean_nodes, req)
            except PolicyViolationError:
                raise
            except FabricError:
                fallback = _fallback_node_for_teardown(dev, clean_nodes)
                if fallback is None:
                    raise
                node_id, backend = fallback
                warnings.append(
                    sanitize_warning(
                        f"No ready node matched {dev.name!r} during teardown; "
                        f"falling back to {node_id} ({backend.value})."
                    )
                )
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
            actions.append(
                TopologyAction(
                    device_name=dev.name,
                    action="stop",
                    node_id=decision.selected_node.node_id,
                    backend=decision.selected_node.backend,
                    reason=_sanitize_reason(f"Stop {dev.name} on {decision.selected_node.node_id}"),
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
    if raw_device_id is None:
        raw_device_id = raw_entry.get("udid") or device_name
    device_id = _validate_required_state_token(raw_device_id, f"{field_prefix}.device_id")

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

    return {
        "device_name": device_name,
        "device_id": device_id,
        "node_id": node_id,
        "backend": backend.value,
        "platform": platform,
        "preset": preset,
        "runtime": runtime,
        "paired_with": paired_with,
        "state": state_str,
        "updated_at": updated_at,
    }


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
            normalized_devices.append(entry)

        source_path = payload.get("source_path")
        if source_path is not None and not isinstance(source_path, str):
            raise FabricError(
                f"Invalid v1 topology state in {state_path}: source_path must be a string or null"
            )
        raw_status = payload.get("status", "active" if normalized_devices else "stopped")
        if not isinstance(raw_status, str):
            raise FabricError(f"Invalid v1 topology state in {state_path}: status must be a string")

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


def _write_topology_state_unlocked(paths: SimboxPaths, payload: dict[str, Any]) -> None:
    """Persist ``topology-state.json`` atomically while ``_topology_state_lock`` is held."""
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
    node_id: str,
    backend: BackendKind,
    timestamp: str,
    state: str = "running",
) -> dict[str, Any]:
    return {
        "device_name": dev.name,
        "device_id": device_id,
        "node_id": node_id,
        "backend": backend.value,
        "platform": dev.platform,
        "preset": dev.preset,
        "runtime": dev.runtime,
        "paired_with": dev.paired_with,
        "state": state,
        "updated_at": timestamp,
    }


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


def _resolve_transition_device_id(transition: Mapping[str, Any], fallback_id: str) -> str:
    """Resolve a concrete physical device ID from a driver's ``last_boot_transition`` dict."""
    for key in ("udid", "device"):
        raw = transition.get(key)
        if isinstance(raw, str):
            cleaned = raw.strip()
            if (
                cleaned
                and "\x00" not in cleaned
                and not has_control_chars(cleaned)
                and not has_surrogates(cleaned)
            ):
                return cleaned
    return fallback_id


def _extract_result_udid(res: DriverActionResult | None) -> str | None:
    """Extract a physical device ID from ``data['udid']`` and/or ``data['device_id']``.

    Raises :class:`FabricError` if both keys are non-empty strings whose normalized
    physical identities disagree.
    """
    if res is None or not isinstance(res.data, dict):
        return None
    raw_udid = res.data.get("udid")
    udid_val = raw_udid.strip() if isinstance(raw_udid, str) and raw_udid.strip() else None
    raw_device_id = res.data.get("device_id")
    dev_id_val = (
        raw_device_id.strip() if isinstance(raw_device_id, str) and raw_device_id.strip() else None
    )
    if udid_val is not None and dev_id_val is not None:
        if _normalize_physical_id(udid_val) != _normalize_physical_id(dev_id_val):
            raise FabricError(
                f"Driver device identity mismatch in {res.action or 'action'} for "
                f"{res.device or '<unknown>'!r}: udid={udid_val!r} disagrees with "
                f"device_id={dev_id_val!r}",
                hint="Ensure the driver reports a single consistent physical device identifier.",
            )
        return udid_val
    return udid_val if udid_val is not None else dev_id_val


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


def _is_partial_boot_result(result: DriverActionResult) -> bool:
    data = result.data if isinstance(result.data, dict) else {}
    if _is_prior_running(data):
        return False
    transition = data.get("lifecycle_transition")
    return data.get("partial_boot") is True or transition == "partial_boot"


def _should_rollback_boot_result(result: DriverActionResult) -> bool:
    """Return True iff ``result`` indicates this run actually started/thawed/woke/partial-booted."""
    data = result.data if isinstance(result.data, dict) else {}
    if _is_prior_running(data):
        return False
    transition = data.get("lifecycle_transition")
    if isinstance(transition, str) and transition == "already_running":
        return False
    if data.get("partial_boot") is True:
        return True
    if isinstance(transition, str):
        return transition in _ROLLBACK_LIFECYCLE_TRANSITIONS
    wake_data = data.get("wake")
    if isinstance(wake_data, dict):
        wake_action = wake_data.get("action")
        if wake_action == "already_running":
            return False
        if wake_action in {"started", "resumed", "woken"}:
            return True
    return bool(result.ok)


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


def _rollback_and_persist_apply_state(
    *,
    clean_spec: SimboxProjectSpec,
    clean_paths: SimboxPaths,
    bound_local_drivers: Mapping[
        tuple[str, BackendKind], tuple[SimboxDriver, NodeCapabilityManifest]
    ],
    rollback_on_error: bool,
    record_provenance: bool,
    rollback_targets: Sequence[tuple[str, str, BackendKind, str]],
    rolled_back_keys: set[_DeviceRecordKey],
    failed_rollback_keys: set[_DeviceRecordKey],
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
) -> None:
    """Run best-effort rollback, non-duplicating provenance append, and degraded state save."""
    if rollback_on_error and rollback_targets:
        for dev_name, stop_target_id, backend, node_id in reversed(rollback_targets):
            target_key = _make_device_record_key(dev_name, node_id, backend.value, stop_target_id)
            if target_key in rolled_back_keys or target_key in failed_rollback_keys:
                continue
            try:
                rb_driver, _ = bound_local_drivers[(node_id, backend)]
                rb_res = rb_driver.stop_device(stop_target_id, dry_run=False)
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
                            data={"rollback": True, "error_type": type(exc).__name__},
                        )
                    )
                    errors.append(rb_err)
                failed_rollback_keys.add(target_key)
                continue
            except Exception:
                if record_errors:
                    raise
                failed_rollback_keys.add(target_key)
                continue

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
                failed_rollback_keys.add(target_key)
            elif rb_res.ok:
                rolled_back_keys.add(target_key)
                active_devices_state.pop(target_key, None)
                prior_owned_devices.pop(target_key, None)
            else:
                if record_errors:
                    errors.append(
                        _sanitize_error_message(
                            f"Rollback stop-device failed for {dev_name!r} on {node_id}: "
                            f"{rb_res.detail or 'driver reported failure'}"
                        )
                    )
                failed_rollback_keys.add(target_key)

    remaining_from_this_run: dict[_DeviceRecordKey, dict[str, Any]] = {}
    if not rollback_on_error:
        remaining_from_this_run = dict(active_devices_state)
    elif failed_rollback_keys:
        for key in failed_rollback_keys:
            if key in active_devices_state:
                remaining_from_this_run[key] = active_devices_state[key]

    if remaining_from_this_run and record_provenance and clean_spec.policy.require_provenance_audit:
        remaining_device_names = {rec["device_name"] for rec in remaining_from_this_run.values()}
        _append_unwritten_provenance(
            paths=clean_paths,
            executed_routes_by_device=executed_routes_by_device,
            target_devices=remaining_device_names,
            appended_provenance_devices=appended_provenance_devices,
            errors=errors,
            record_errors=record_errors,
        )

    prior_changed = set(prior_owned_devices.keys()) != prior_owned_initial_keys
    if state_loaded and (remaining_from_this_run or prior_changed or state_publication_attempted):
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
            if record_errors:
                errors.append(_sanitize_error_message(str(exc)))
        except Exception:
            if record_errors:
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
    ) -> None:
        self._dev = dev
        self._act = act
        self._route = route
        self._rollback_targets = rollback_targets
        self._active_devices_state = active_devices_state
        self._executed_routes_by_device = executed_routes_by_device
        self._had_prior_route = dev.name in executed_routes_by_device
        self._rollback_key: _DeviceRecordKey | None = None
        self._active_key: _DeviceRecordKey | None = None

    def remove_rollback(self) -> None:
        if self._rollback_key is not None:
            for idx in range(len(self._rollback_targets) - 1, -1, -1):
                r_name, r_id, r_backend, r_node = self._rollback_targets[idx]
                if (
                    _make_device_record_key(r_name, r_node, r_backend.value, r_id)
                    == self._rollback_key
                ):
                    self._rollback_targets.pop(idx)
                    break
            self._rollback_key = None

    def set_rollback(self, target_id: str) -> None:
        new_key = _make_device_record_key(
            self._dev.name, self._act.node_id, self._act.backend.value, target_id
        )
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

    def set_active(self, target_id: str, *, state: str = "degraded") -> None:
        self.remove_active()
        key = _make_device_record_key(
            self._dev.name, self._act.node_id, self._act.backend.value, target_id
        )
        entry = _build_device_state_entry(
            self._dev,
            device_id=target_id,
            node_id=self._act.node_id,
            backend=self._act.backend,
            timestamp=utc_now_iso(),
            state=state,
        )
        self._active_key = key
        self._active_devices_state[key] = entry
        if self._route is not None:
            self._executed_routes_by_device[self._dev.name] = self._route

    def reconcile_boot_exception(
        self,
        *,
        driver: SimboxDriver,
        resolved_id: str,
        other_owners_by_name: Mapping[tuple[str, str, str], str],
        other_owners_by_id: Mapping[tuple[str, str, str], str],
        prior_owned_devices: dict[_DeviceRecordKey, dict[str, Any]],
        clear_if_unknown: bool,
    ) -> None:
        transition = getattr(driver, "last_boot_transition", None)
        if isinstance(transition, dict):
            did_transition = transition.get("did_transition")
            if did_transition is False:
                self.remove_rollback()
                self.remove_active()
                return
            if did_transition is True:
                trans_id = _resolve_transition_device_id(transition, resolved_id)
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
                    self.set_rollback(trans_id)
                    self.set_active(trans_id, state="degraded")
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
        other_owners_by_name: Mapping[tuple[str, str, str], str],
        other_owners_by_id: Mapping[tuple[str, str, str], str],
        prior_owned_devices: Mapping[_DeviceRecordKey, Mapping[str, Any]],
    ) -> None:
        """Reconcile rollback and active ownership from ``boot_res`` on post-boot interrupt."""
        boot_mismatch = _node_id_mismatch_error(
            boot_res,
            expected_node_id=self._act.node_id,
            action="boot-device",
            device=self._dev.name,
        )
        boot_udid: str | None = None
        boot_self_id_conflict = False
        try:
            boot_udid = _extract_result_udid(boot_res)
        except FabricError:
            boot_self_id_conflict = True

        if boot_mismatch is not None or boot_self_id_conflict:
            self.remove_rollback()
            self.remove_active()
            return

        target_id = boot_udid if boot_udid is not None else resolved_id
        target_key = _make_device_record_key(
            self._dev.name, self._act.node_id, self._act.backend.value, target_id
        )
        if not _should_rollback_boot_result(boot_res):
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
        self.set_active(target_id, state=provisional_state)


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
                data={"error_type": type(exc).__name__},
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
    except FabricError as exc:
        errors.append(_sanitize_error_message(str(exc)))
        return False
    resolved_id = ensure_udid if ensure_udid is not None else dev.name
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
    can_write_provisional_active = not prior_recs or (
        len(prior_recs) == 1
        and prior_recs[0]["node_id"] == act.node_id
        and prior_recs[0]["backend"] == act.backend.value
        and _normalize_physical_id(str(prior_recs[0].get("device_id") or dev.name))
        == _normalize_physical_id(resolved_id)
    )
    provisional = _BootProvisionalTracker(
        dev=dev,
        act=act,
        route=route,
        rollback_targets=rollback_targets,
        active_devices_state=active_devices_state,
        executed_routes_by_device=executed_routes_by_device,
    )

    _init_driver_last_boot_transition(driver, resolved_id)

    boot_res: DriverActionResult | None = None
    post_boot_finalized = False
    try:
        try:
            if not _is_ensure_already_running(ensure_res):
                provisional.set_rollback(resolved_id)
                if can_write_provisional_active:
                    provisional.set_active(resolved_id, state="degraded")
            boot_res = driver.boot_device(resolved_id, preset=dev.preset, dry_run=False)
        except (SimboxError, OSError) as exc:
            provisional.reconcile_boot_exception(
                driver=driver,
                resolved_id=resolved_id,
                other_owners_by_name=other_owners_by_name,
                other_owners_by_id=other_owners_by_id,
                prior_owned_devices=prior_owned_devices,
                clear_if_unknown=True,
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
                    data={"error_type": type(exc).__name__},
                )
            )
            errors.append(err_msg)
            return False
        except BaseException:
            provisional.reconcile_boot_exception(
                driver=driver,
                resolved_id=resolved_id,
                other_owners_by_name=other_owners_by_name,
                other_owners_by_id=other_owners_by_id,
                prior_owned_devices=prior_owned_devices,
                clear_if_unknown=False,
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
        try:
            boot_udid = _extract_result_udid(boot_res)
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
                    and _should_rollback_boot_result(boot_res)
                ):
                    provisional.set_rollback(device_id)
                    provisional_state = (
                        "partial_boot" if _is_partial_boot_result(boot_res) else "degraded"
                    )
                    provisional.set_active(device_id, state=provisional_state)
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
            if boot_udid is not None and _should_rollback_boot_result(boot_res):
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
                    provisional.set_active(boot_udid, state=provisional_state)
                    resolved_device_ids[dev.name] = boot_udid
            errors.append(udid_mismatch)
            post_boot_finalized = True
            return False

        if _should_rollback_boot_result(boot_res):
            provisional.set_rollback(device_id)
            if not boot_res.ok:
                provisional_state = (
                    "partial_boot" if _is_partial_boot_result(boot_res) else "degraded"
                )
                provisional.set_active(device_id, state=provisional_state)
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
        final_key = _make_device_record_key(dev.name, act.node_id, act.backend.value, device_id)
        active_devices_state[final_key] = _build_device_state_entry(
            dev,
            device_id=device_id,
            node_id=act.node_id,
            backend=act.backend,
            timestamp=utc_now_iso(),
        )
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
                other_owners_by_name=other_owners_by_name,
                other_owners_by_id=other_owners_by_id,
                prior_owned_devices=prior_owned_devices,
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
                data={"error_type": type(exc).__name__},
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
) -> TopologyApplyResult:
    """Plan and execute declarative ``simbox up`` topology reconciliation.

    When ``dry_run=True``, performs zero driver mutations and zero filesystem writes.
    When ``dry_run=False``:
    - Validates all planned actions target genuine, operational locally bound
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

    local_manifests: list[NodeCapabilityManifest] | None = None
    if nodes is None:
        local_manifests = _probe_registry_parallel(active_registry)
        active_nodes: Sequence[NodeCapabilityManifest] = _merge_node_manifests(
            clean_spec, local_manifests
        )
    else:
        active_nodes = _validate_nodes_arg(nodes, field_name="nodes")

    plan = plan_topology(clean_spec, nodes=active_nodes, action="up")
    if dry_run:
        return TopologyApplyResult(
            ok=True,
            dry_run=True,
            project_name=clean_spec.project_name,
            plan=plan,
        )

    if local_manifests is None:
        local_manifests = _probe_registry_parallel(active_registry)
    bound_local_drivers = _build_bound_local_drivers(active_registry, local_manifests)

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
        driver, _ = _validate_local_driver_binding(
            bound_local_drivers,
            node_id=act.node_id,
            backend=act.backend,
            action=act.action,
            device_name=act.device_name,
            selected_node=selected_node,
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
    active_devices_state: dict[_DeviceRecordKey, dict[str, Any]] = {}
    resolved_device_ids: dict[str, str] = {}
    executed_routes_by_device: dict[str, RouteDecision] = {}
    appended_provenance_devices: set[str] = set()
    rolled_back_keys: set[_DeviceRecordKey] = set()
    failed_rollback_keys: set[_DeviceRecordKey] = set()

    existing_projects: dict[str, Any] = {}
    prior_owned_devices: dict[_DeviceRecordKey, dict[str, Any]] = {}
    prior_owned_initial_keys: set[_DeviceRecordKey] = set()
    state_loaded = False
    state_publication_attempted = False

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

        for act in plan.actions:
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

            driver, _ = bound_local_drivers[(act.node_id, act.backend)]
            if act.action == "boot":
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
            _rollback_and_persist_apply_state(
                clean_spec=clean_spec,
                clean_paths=clean_paths,
                bound_local_drivers=bound_local_drivers,
                rollback_on_error=rollback_on_error,
                record_provenance=record_provenance,
                rollback_targets=rollback_targets,
                rolled_back_keys=rolled_back_keys,
                failed_rollback_keys=failed_rollback_keys,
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
                record_errors=True,
            )
    except BaseException:
        _rollback_and_persist_apply_state(
            clean_spec=clean_spec,
            clean_paths=clean_paths,
            bound_local_drivers=bound_local_drivers,
            rollback_on_error=rollback_on_error,
            record_provenance=record_provenance,
            rollback_targets=rollback_targets,
            rolled_back_keys=rolled_back_keys,
            failed_rollback_keys=failed_rollback_keys,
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
            record_errors=False,
        )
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


def _plan_teardown_from_state(
    spec: SimboxProjectSpec,
    existing_state: dict[str, Any],
    bound_local_drivers: Mapping[
        tuple[str, BackendKind], tuple[SimboxDriver, NodeCapabilityManifest]
    ],
    *,
    supplied_nodes: Sequence[NodeCapabilityManifest] | None = None,
) -> tuple[TopologyPlan, list[dict[str, Any]]]:
    """Validate persisted ownership and build a teardown plan directly from recorded state."""
    projects: dict[str, Any] = dict(existing_state.get("projects", {})) if existing_state else {}
    project_entry = projects.get(spec.project_name)
    owned_devices: list[dict[str, Any]] = (
        list(project_entry.get("devices", [])) if isinstance(project_entry, dict) else []
    )
    owned_names = {entry["device_name"] for entry in owned_devices}

    # Refuse teardown if any spec device is owned by another project.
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

    for dev in spec.devices:
        norm_dev_name = _normalize_physical_id(dev.name)
        if dev.name not in owned_names and norm_dev_name in other_project_owners:
            owner = other_project_owners[norm_dev_name]
            raise FabricError(
                f"Refusing teardown for project {spec.project_name!r}: device {dev.name!r} "
                f"is owned by project {owner!r}",
                hint=f"Run teardown using the spec for project {owner!r} instead.",
            )

    if not owned_devices:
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
        _validate_local_driver_binding(
            bound_local_drivers,
            node_id=node_id,
            backend=backend,
            action="stop",
            device_name=dev_name,
            selected_node=selected_supplied,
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
        warnings=(),
    )
    return plan, ordered_targets


def teardown_topology(
    spec: SimboxProjectSpec,
    *,
    paths: SimboxPaths,
    registry: DriverRegistry | None = None,
    nodes: Sequence[NodeCapabilityManifest] | None = None,
    dry_run: bool = False,
) -> TopologyApplyResult:
    """Plan and execute declarative ``simbox down`` topology teardown using persisted state.

    Loads and validates ``topology-state.json`` BEFORE issuing any stop command, holds the
    exclusive flock across the entire mutating lifecycle, stops only devices recorded as owned
    by ``spec.project_name`` on locally bound operational drivers, retains any device whose stop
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
    validated_nodes = _validate_nodes_arg(nodes, field_name="nodes") if nodes is not None else None

    local_manifests = _probe_registry_parallel(active_registry)
    bound_local_drivers = _build_bound_local_drivers(active_registry, local_manifests)

    def _run_teardown() -> TopologyApplyResult:
        existing_state = load_topology_state(clean_paths)
        plan, ordered_targets = _plan_teardown_from_state(
            clean_spec,
            existing_state,
            bound_local_drivers,
            supplied_nodes=validated_nodes,
        )

        results: list[DriverActionResult] = []
        errors: list[str] = []
        confirmed_stopped: set[_DeviceRecordKey] = set()

        def _persist_teardown_state(*, record_errors: bool) -> None:
            if dry_run or not ordered_targets:
                return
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
            except (FabricError, OSError) as exc:
                if record_errors:
                    errors.append(_sanitize_error_message(str(exc)))
            except Exception:
                if record_errors:
                    raise

        try:
            for rec in ordered_targets:
                dev_name = rec["device_name"]
                target_id = rec["device_id"] or dev_name
                node_id = rec["node_id"]
                backend = BackendKind(rec["backend"])
                driver, _ = bound_local_drivers[(node_id, backend)]

                try:
                    stop_res = driver.stop_device(target_id, dry_run=dry_run)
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
                            data={"error_type": type(exc).__name__},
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

        _persist_teardown_state(record_errors=True)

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


__all__ = [
    "MAX_TOPOLOGY_STATE_BYTES",
    "PROVENANCE_LOG_FILENAME",
    "TOPOLOGY_LOCK_FILENAME",
    "TOPOLOGY_STATE_FILENAME",
    "TOPOLOGY_STATE_SCHEMA_VERSION",
    "apply_topology",
    "collect_node_manifests",
    "load_topology_state",
    "plan_topology",
    "teardown_topology",
]

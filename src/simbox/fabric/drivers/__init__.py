"""Pluggable backend drivers for the Simbox Execution Fabric."""

from __future__ import annotations

from simbox.errors import FabricError
from simbox.fabric.drivers.android import AndroidDriver
from simbox.fabric.drivers.linux_kvm_vm import LinuxKvmVmDriver
from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver
from simbox.fabric.drivers.mac_native import MacNativeDriver
from simbox.fabric.drivers.mac_tart_vm import MacTartVmDriver
from simbox.fabric.drivers.physical_ios import PhysicalIosDriver
from simbox.fabric.drivers.remote_mesh import (
    RemoteMeshClient,
    RemoteMeshDriver,
    build_remote_mesh_executors,
    collect_remote_mesh_manifests,
)
from simbox.fabric.protocol import DriverRegistry
from simbox.paths import SimboxPaths


def build_default_registry(paths: SimboxPaths | None = None) -> DriverRegistry:
    """Create a :class:`DriverRegistry` pre-populated with all built-in Simbox drivers."""
    if paths is not None and not isinstance(paths, SimboxPaths):
        raise FabricError(f"paths must be a SimboxPaths or None, got {type(paths).__name__}")
    resolved_paths = paths if paths is not None else SimboxPaths()
    registry = DriverRegistry()
    registry.register(LinuxX86SimDriver(paths=resolved_paths))
    registry.register(LinuxKvmVmDriver(paths=resolved_paths))
    registry.register(MacNativeDriver(paths=resolved_paths))
    registry.register(AndroidDriver(paths=resolved_paths))
    registry.register(PhysicalIosDriver(paths=resolved_paths))
    registry.register(MacTartVmDriver(paths=resolved_paths))
    return registry


__all__ = [
    "AndroidDriver",
    "LinuxKvmVmDriver",
    "LinuxX86SimDriver",
    "MacNativeDriver",
    "MacTartVmDriver",
    "PhysicalIosDriver",
    "RemoteMeshClient",
    "RemoteMeshDriver",
    "build_default_registry",
    "build_remote_mesh_executors",
    "collect_remote_mesh_manifests",
]

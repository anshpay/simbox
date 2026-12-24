"""The registry of built-in drivers. Drivers load only when a registry is built."""

from __future__ import annotations

from simbox.errors import FabricError
from simbox.fabric.protocol import DriverRegistry
from simbox.paths import SimboxPaths


def build_default_registry(paths: SimboxPaths | None = None) -> DriverRegistry:
    """Create a :class:`DriverRegistry` pre-populated with all built-in Simbox drivers."""
    from simbox.fabric.drivers.android import AndroidDriver
    from simbox.fabric.drivers.linux_kvm_vm import LinuxKvmVmDriver
    from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver
    from simbox.fabric.drivers.mac_native import MacNativeDriver
    from simbox.fabric.drivers.physical_ios import PhysicalIosDriver

    if paths is not None and not isinstance(paths, SimboxPaths):
        raise FabricError(f"paths must be a SimboxPaths or None, got {type(paths).__name__}")
    resolved = paths if paths is not None else SimboxPaths()
    registry = DriverRegistry()
    registry.register(LinuxX86SimDriver(paths=resolved))
    registry.register(LinuxKvmVmDriver(paths=resolved))
    registry.register(MacNativeDriver(paths=resolved))
    registry.register(AndroidDriver(paths=resolved))
    registry.register(PhysicalIosDriver(paths=resolved))
    return registry

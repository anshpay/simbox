from __future__ import annotations

import math
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from simbox.errors import ProfileError

_VALID_PROTOCOLS = ("tcp", "udp")
_VALID_BINDS = ("127.0.0.1", "0.0.0.0")
_RESOLUTION_RE = re.compile(r"^[1-9]\d{2,4}x[1-9]\d{2,4}$")


class Architecture(StrEnum):
    X86_64 = "x86_64"
    ARM64 = "arm64"


class Accelerator(StrEnum):
    KVM = "kvm"
    TCG = "tcg"
    HVF = "hvf"


def _validate_port(port: int, field_name: str) -> None:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ProfileError(f"{field_name} must be an integer between 1 and 65535, got {port!r}")


def _validate_positive_int(value: int, field_name: str, profile_name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ProfileError(
            f"Profile {profile_name!r} {field_name} must be an integer >= 1, got {value!r}"
        )


@dataclass(frozen=True)
class PortForward:
    """Host-to-guest port forward specification."""

    protocol: str
    bind: str
    host_port: int
    guest_port: int
    label: str = ""

    def __post_init__(self) -> None:
        if self.protocol not in _VALID_PROTOCOLS:
            raise ProfileError(
                f"Invalid port forward protocol {self.protocol!r}; "
                f"expected one of {_VALID_PROTOCOLS}"
            )
        if self.bind not in _VALID_BINDS:
            raise ProfileError(
                f"Invalid port forward bind address {self.bind!r}; expected one of {_VALID_BINDS}"
            )
        _validate_port(self.host_port, "host_port")
        _validate_port(self.guest_port, "guest_port")

    def to_reims_spec(self) -> str:
        return f"{self.protocol}:{self.bind}:{self.host_port}-:{self.guest_port}"

    def to_qemu_hostfwd(self) -> str:
        return f"hostfwd={self.to_reims_spec()}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "bind": self.bind,
            "host_port": self.host_port,
            "guest_port": self.guest_port,
            "label": self.label,
            "reims_spec": self.to_reims_spec(),
            "qemu_hostfwd": self.to_qemu_hostfwd(),
        }


@dataclass(frozen=True)
class VmProfile:
    """Immutable definition for a supported macOS/iOS Simulator VM profile."""

    name: str
    title: str
    macos_version: str
    macos_build: str
    ios_sdk_target: str
    arch: Architecture
    accelerator: Accelerator
    vgpu_driver: str
    cpus: int
    memory_gb: int
    disk_gb: int
    resolution: str
    min_free_gb: int
    ssh_port: int
    forwards: tuple[PortForward, ...]
    experimental: bool = False
    notes: str = ""

    def __post_init__(self) -> None:
        if not self.name or not self.name.strip():
            raise ProfileError("Profile name must be non-empty")
        _validate_positive_int(self.cpus, "cpus", self.name)
        _validate_positive_int(self.memory_gb, "memory_gb", self.name)
        _validate_positive_int(self.disk_gb, "disk_gb", self.name)
        _validate_positive_int(self.min_free_gb, "min_free_gb", self.name)
        if not _RESOLUTION_RE.match(self.resolution):
            raise ProfileError(
                f"Profile {self.name!r} resolution must match WxH (e.g. 1280x800), "
                f"got {self.resolution!r}"
            )
        _validate_port(self.ssh_port, "ssh_port")

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "title": self.title,
            "macos_version": self.macos_version,
            "macos_build": self.macos_build,
            "ios_sdk_target": self.ios_sdk_target,
            "arch": self.arch.value,
            "accelerator": self.accelerator.value,
            "vgpu_driver": self.vgpu_driver,
            "cpus": self.cpus,
            "memory_gb": self.memory_gb,
            "disk_gb": self.disk_gb,
            "resolution": self.resolution,
            "min_free_gb": self.min_free_gb,
            "ssh_port": self.ssh_port,
            "forwards": [fwd.to_dict() for fwd in self.forwards],
            "experimental": self.experimental,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class ResourceRecommendation:
    """Host-safe vCPU and RAM allocation derived from a profile and host capacity."""

    cpus: int
    memory_gb: int
    clamped: bool
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "cpus": self.cpus,
            "memory_gb": self.memory_gb,
            "clamped": self.clamped,
            "notes": list(self.notes),
        }


_EXPO_METRO_FORWARDS: tuple[PortForward, ...] = (
    PortForward("tcp", "127.0.0.1", 8081, 8081, label="Metro bundler"),
    PortForward("tcp", "127.0.0.1", 19000, 19000, label="Expo Go"),
    PortForward("tcp", "127.0.0.1", 19001, 19001, label="Expo Dev Client"),
)


BUILTIN_PROFILES: dict[str, VmProfile] = {
    "macos27-arm64": VmProfile(
        name="macos27-arm64",
        title="macOS 27.2.1 (Golden Gate) — ARM64",
        macos_version="27.2.1",
        macos_build="26B131",
        ios_sdk_target="iOS 27.2 Simulator",
        arch=Architecture.ARM64,
        accelerator=Accelerator.TCG,
        vgpu_driver="reims-vgpu + Ambrosia vmapple",
        cpus=4,
        memory_gb=8,
        disk_gb=120,
        resolution="1280x800",
        min_free_gb=90,
        ssh_port=2222,
        forwards=_EXPO_METRO_FORWARDS,
        experimental=False,
        notes=(
            "Genuine ARM64 macOS 27 (Golden Gate) via 4-vCPU TCG (sweet spot for "
            "display handoff), Ambrosia vmapple firmware, and hardware Vulkan Metal vGPU; "
            "supports native arm64 iOS 27.2 / iPhone Duo Simulator."
        ),
    ),
    "macos26-x64": VmProfile(
        name="macos26-x64",
        title="macOS 26.6 (Tahoe) — x86_64 KVM",
        macos_version="26.6",
        macos_build="latest",
        ios_sdk_target="iOS 26.5 Simulator",
        arch=Architecture.X86_64,
        accelerator=Accelerator.KVM,
        vgpu_driver="reims-vgpu + OpenCore",
        cpus=8,
        memory_gb=8,
        disk_gb=100,
        resolution="1280x800",
        min_free_gb=80,
        ssh_port=2223,
        forwards=_EXPO_METRO_FORWARDS,
        experimental=False,
        notes=(
            "Native AMD-V/Intel VT-x KVM x86-64 macOS 26 (Tahoe) with Vulkan Metal vGPU "
            "and OpenCore for fast Xcode and iOS 26.5 Simulator execution."
        ),
    ),
    "macos27-x64-hybrid": VmProfile(
        name="macos27-x64-hybrid",
        title="macOS 27.2.1 (Golden Gate) — x86_64 Hybrid KVM",
        macos_version="27.2.1",
        macos_build="26B131",
        ios_sdk_target="iOS 27 Simulator",
        arch=Architecture.X86_64,
        accelerator=Accelerator.KVM,
        vgpu_driver="reims-vgpu + OpenCore + hao-runtime",
        cpus=8,
        memory_gb=8,
        disk_gb=120,
        resolution="1280x800",
        min_free_gb=140,
        ssh_port=2224,
        forwards=_EXPO_METRO_FORWARDS,
        experimental=True,
        notes=(
            "Experimental Darwin 27 x86-64 via hao-patcher + custom reims-vgpu Metal "
            "driver overlay on native KVM."
        ),
    ),
}


def list_profiles() -> list[VmProfile]:
    """Return all built-in VM profiles in deterministic order."""
    return list(BUILTIN_PROFILES.values())


def get_profile(name: str) -> VmProfile:
    """Look up a VM profile by name, raising ProfileError if unknown."""
    key = name.strip()
    profile = BUILTIN_PROFILES.get(key)
    if profile is None:
        valid = ", ".join(BUILTIN_PROFILES)
        raise ProfileError(
            f"Unknown VM profile {name!r}. Available profiles: {valid}",
            hint=f"Run 'simbox profiles list' to inspect valid profiles ({valid}).",
        )
    return profile


def validate_profile_ports(profile: VmProfile) -> None:
    """Validate that no duplicate (protocol, host_port) bindings exist, including ssh_port."""
    _validate_port(profile.ssh_port, "ssh_port")
    seen: dict[tuple[str, int], str] = {("tcp", profile.ssh_port): "ssh_port"}
    for fwd in profile.forwards:
        key = (fwd.protocol, fwd.host_port)
        existing = seen.get(key)
        if existing is not None:
            label = fwd.label or f"{fwd.protocol}:{fwd.host_port}->{fwd.guest_port}"
            raise ProfileError(
                f"Profile {profile.name!r} has duplicate host port binding "
                f"{fwd.protocol}/{fwd.host_port} ({existing} vs {label})"
            )
        seen[key] = fwd.label or f"{fwd.protocol}:{fwd.host_port}->{fwd.guest_port}"


def recommend_resources(
    profile: VmProfile,
    host_cpus: int,
    host_ram_gb: float,
) -> ResourceRecommendation:
    """Clamp profile vCPUs and RAM so the Linux host always retains safe headroom."""
    if isinstance(host_cpus, bool) or not isinstance(host_cpus, int) or host_cpus < 1:
        raise ProfileError(f"host_cpus must be an integer >= 1, got {host_cpus!r}")
    if (
        isinstance(host_ram_gb, bool)
        or not isinstance(host_ram_gb, (int, float))
        or not math.isfinite(host_ram_gb)
        or host_ram_gb <= 0
    ):
        raise ProfileError(f"host_ram_gb must be a finite number > 0, got {host_ram_gb!r}")

    notes: list[str] = []

    if host_cpus >= 4:
        max_guest_cpus = host_cpus - 2
    elif host_cpus >= 2:
        max_guest_cpus = host_cpus - 1
    else:
        max_guest_cpus = 1

    cpus = min(profile.cpus, max_guest_cpus)
    if cpus < profile.cpus:
        notes.append(
            f"Clamped vCPUs from {profile.cpus} to {cpus} to preserve host headroom "
            f"(host has {host_cpus} CPUs)."
        )
    if host_cpus == 1:
        notes.append(
            "Host has only 1 CPU; running a macOS VM leaves no dedicated host CPU headroom."
        )

    if host_ram_gb >= 6.0:
        max_guest_ram = max(1, int(host_ram_gb - 4.0))
    else:
        max_guest_ram = max(1, int(host_ram_gb // 2))

    memory_gb = min(profile.memory_gb, max_guest_ram)
    if memory_gb < profile.memory_gb:
        notes.append(
            f"Clamped RAM from {profile.memory_gb} GiB to {memory_gb} GiB to preserve host "
            f"headroom (host has {host_ram_gb:.1f} GiB RAM)."
        )
    if host_ram_gb < 2.0:
        notes.append(
            f"Host has only {host_ram_gb:.1f} GiB RAM; at least 2.0 GiB is needed for "
            "minimal headroom."
        )

    clamped = (cpus < profile.cpus) or (memory_gb < profile.memory_gb)
    return ResourceRecommendation(
        cpus=cpus,
        memory_gb=memory_gb,
        clamped=clamped,
        notes=tuple(notes),
    )


for _builtin in BUILTIN_PROFILES.values():
    validate_profile_ports(_builtin)

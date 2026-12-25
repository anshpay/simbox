from __future__ import annotations

import math
import platform
import re
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any

from simbox.core.validate import safe_num_repr
from simbox.errors import ProfileError

_VALID_PROTOCOLS = ("tcp", "udp")
_VALID_BINDS = ("127.0.0.1", "0.0.0.0")  # noqa: S104  # explicit bind address allowlist for QEMU hostfwd
_RESOLUTION_RE = re.compile(r"^[1-9][0-9]{2,4}x[1-9][0-9]{2,4}\Z")


class Architecture(StrEnum):
    X86_64 = "x86_64"
    ARM64 = "arm64"


class Accelerator(StrEnum):
    KVM = "kvm"
    TCG = "tcg"
    HVF = "hvf"


def _validate_port(port: int, field_name: str) -> None:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ProfileError(
            f"{field_name} must be an integer between 1 and 65535, got {safe_num_repr(port)}"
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
            **asdict(self),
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
        for field_name in ("cpus", "memory_gb", "disk_gb", "min_free_gb"):
            value = getattr(self, field_name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ProfileError(
                    f"Profile {self.name!r} {field_name} must be an integer >= 1, "
                    f"got {safe_num_repr(value)}"
                )
        if not _RESOLUTION_RE.match(self.resolution):
            raise ProfileError(
                f"Profile {self.name!r} resolution must match WxH (e.g. 1280x800), "
                f"got {self.resolution!r}"
            )
        _validate_port(self.ssh_port, "ssh_port")

    def to_dict(self) -> dict[str, Any]:
        return {
            **asdict(self),
            "arch": self.arch.value,
            "accelerator": self.accelerator.value,
            "forwards": [fwd.to_dict() for fwd in self.forwards],
        }


@dataclass(frozen=True)
class MacDisplayPreset:
    """Modern Mac Retina/desktop display preset usable with `simbox vm create --resolution`."""

    name: str
    title: str
    resolution: str
    recommended_cpus: int
    recommended_memory_gb: int
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


MAC_DISPLAY_PRESETS: tuple[MacDisplayPreset, ...] = (
    MacDisplayPreset(
        name="compact",
        title="Compact 16:10 (Fast Default)",
        resolution="1280x800",
        recommended_cpus=4,
        recommended_memory_gb=8,
        notes="Lowest framebuffer/VRAM overhead for instant headless or windowed macOS 26/27.",
    ),
    MacDisplayPreset(
        name="macbook-air-13",
        title="MacBook Air 13-inch (M4/M5 Liquid Retina)",
        resolution="1470x956",
        recommended_cpus=4,
        recommended_memory_gb=8,
        notes="Logical Liquid Retina workspace matching MacBook Air 13-inch.",
    ),
    MacDisplayPreset(
        name="macbook-air-15",
        title="MacBook Air 15-inch (M4/M5 Liquid Retina)",
        resolution="1710x1107",
        recommended_cpus=4,
        recommended_memory_gb=8,
        notes="Logical Liquid Retina workspace matching MacBook Air 15-inch.",
    ),
    MacDisplayPreset(
        name="macbook-pro-14",
        title="MacBook Pro 14-inch (M4/M5 Liquid Retina XDR)",
        resolution="1512x982",
        recommended_cpus=4,
        recommended_memory_gb=8,
        notes="Default macOS logical Retina layout for 14-inch MacBook Pro.",
    ),
    MacDisplayPreset(
        name="macbook-pro-16",
        title="MacBook Pro 16-inch (M4/M5 Liquid Retina XDR)",
        resolution="1728x1117",
        recommended_cpus=6,
        recommended_memory_gb=12,
        notes="Spacious macOS logical Retina layout for 16-inch MacBook Pro (Xcode + Simulator).",
    ),
    MacDisplayPreset(
        name="mac-mini",
        title="Mac mini (1080p Desktop)",
        resolution="1920x1080",
        recommended_cpus=4,
        recommended_memory_gb=8,
        notes="Crisp 60 fps 1080p desktop for daily KVM macOS 26.6 / ARM64 macOS 27.2.1.",
    ),
    MacDisplayPreset(
        name="imac-24",
        title="iMac 24-inch (4.5K Retina Logical)",
        resolution="2240x1260",
        recommended_cpus=6,
        recommended_memory_gb=12,
        notes="Logical 4.5K Retina desktop workspace matching 24-inch iMac.",
    ),
    MacDisplayPreset(
        name="mac-studio",
        title="Mac Studio + Studio Display (5K Retina Logical)",
        resolution="2560x1440",
        recommended_cpus=6,
        recommended_memory_gb=16,
        notes="2560x1440 logical 5K workspace for Xcode, multi-simulator QA, and Metal workloads.",
    ),
    MacDisplayPreset(
        name="studio-display",
        title="Apple Studio Display (5K Retina Logical)",
        resolution="2560x1440",
        recommended_cpus=4,
        recommended_memory_gb=8,
        notes="Apple Studio Display 5K logical 2x resolution.",
    ),
    MacDisplayPreset(
        name="pro-display-xdr",
        title="Apple Pro Display XDR (6K Retina Logical)",
        resolution="3008x1692",
        recommended_cpus=6,
        recommended_memory_gb=16,
        notes="Apple Pro Display XDR 6K logical workspace (best with discrete GPU VRAM).",
    ),
    MacDisplayPreset(
        name="fhd",
        title="Full HD 1080p",
        resolution="1920x1080",
        recommended_cpus=4,
        recommended_memory_gb=8,
        notes="Standard 1920x1080 display.",
    ),
    MacDisplayPreset(
        name="qhd",
        title="QHD 1440p",
        resolution="2560x1440",
        recommended_cpus=4,
        recommended_memory_gb=8,
        notes="Standard 2560x1440 display.",
    ),
    MacDisplayPreset(
        name="4k",
        title="4K UHD",
        resolution="3840x2160",
        recommended_cpus=6,
        recommended_memory_gb=12,
        notes="Native 3840x2160 display (best with discrete AMD/Intel/NVIDIA Vulkan GPU).",
    ),
)

_MAC_DISPLAY_PRESETS_BY_NAME: dict[str, MacDisplayPreset] = {
    preset.name: preset for preset in MAC_DISPLAY_PRESETS
}
_MAC_DISPLAY_ALIASES: dict[str, str] = {
    "mbp14": "macbook-pro-14",
    "mbp-14": "macbook-pro-14",
    "mbp16": "macbook-pro-16",
    "mbp-16": "macbook-pro-16",
    "mba13": "macbook-air-13",
    "mba15": "macbook-air-15",
    "macmini": "mac-mini",
    "macstudio": "mac-studio",
    "imac": "imac-24",
    "studio": "studio-display",
    "xdr": "pro-display-xdr",
    "1080p": "fhd",
    "1440p": "qhd",
    "uhd": "4k",
}


def list_mac_display_presets() -> list[MacDisplayPreset]:
    """Return all built-in modern Mac display/hardware presets in deterministic order."""
    return list(MAC_DISPLAY_PRESETS)


def resolve_mac_display_preset(value: str) -> tuple[str, MacDisplayPreset | None]:
    """Resolve a Mac display preset name (e.g. 'macbook-pro-14', 'mac-studio') or raw WxH string."""
    if (
        not isinstance(value, str)
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
        or not value.strip()
    ):
        raise ProfileError(
            f"Invalid resolution {value!r}; expected WxH (e.g. 1280x800) or Mac display preset"
        )
    raw = value.strip()
    norm = raw.lower().replace("_", "-")
    alias = _MAC_DISPLAY_ALIASES.get(norm) or _MAC_DISPLAY_ALIASES.get(norm.replace("-", ""))
    preset = _MAC_DISPLAY_PRESETS_BY_NAME.get(alias or norm)
    if preset is not None:
        return preset.resolution, preset
    if not _RESOLUTION_RE.match(raw):
        valid = ", ".join(p.name for p in MAC_DISPLAY_PRESETS)
        raise ProfileError(
            f"Invalid resolution {value!r}; expected WIDTHxHEIGHT or preset ({valid})"
        )
    return raw, None


_NATIVE_MACHINES = {
    Architecture.ARM64: ("arm64", "aarch64"),
    Architecture.X86_64: ("x86_64", "amd64"),
}


def effective_accelerator(
    profile: VmProfile,
    *,
    host_arch: str | None = None,
    host_os: str | None = None,
) -> Accelerator:
    """Return the expected accelerator for a profile on the given host OS/architecture.

    This is a host-architecture prediction (not a runtime KVM/HVF availability probe).
    """
    machine = (host_arch if host_arch is not None else platform.machine()).lower()
    system = host_os if host_os is not None else platform.system()
    if machine in _NATIVE_MACHINES[profile.arch]:
        if system == "Darwin":
            return Accelerator.HVF
        if system == "Linux":
            return Accelerator.KVM
    return Accelerator.TCG


@dataclass(frozen=True)
class ResourceRecommendation:
    """Host-safe vCPU and RAM allocation derived from a profile and host capacity."""

    cpus: int
    memory_gb: int
    clamped: bool
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "notes": list(self.notes)}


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
        cpus=4,
        memory_gb=8,
        disk_gb=100,
        resolution="1280x800",
        min_free_gb=80,
        ssh_port=2223,
        forwards=_EXPO_METRO_FORWARDS,
        experimental=False,
        notes=(
            "Native AMD-V/Intel VT-x KVM x86-64 macOS 26 (Tahoe) with Vulkan Metal vGPU "
            "and OpenCore at the empirically verified 4-vCPU / 8 GiB RAM sweet spot "
            "(eliminates SMT contention on 8-core hosts, improves cold boot and multi-threaded "
            "throughput, and leaves dedicated physical cores for QEMU iothread, Vulkan GPU "
            "workers, Metro, and backend servers)."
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
    seen: dict[tuple[str, int], str] = {("tcp", profile.ssh_port): "ssh_port"}
    for fwd in profile.forwards:
        label = fwd.label or f"{fwd.protocol}:{fwd.host_port}->{fwd.guest_port}"
        key = (fwd.protocol, fwd.host_port)
        if key in seen:
            raise ProfileError(
                f"Profile {profile.name!r} has duplicate host port binding "
                f"{fwd.protocol}/{fwd.host_port} ({seen[key]} vs {label})"
            )
        seen[key] = label


def recommend_resources(
    profile: VmProfile,
    host_cpus: int,
    host_ram_gb: float,
) -> ResourceRecommendation:
    """Clamp profile vCPUs and RAM so the Linux host always retains safe headroom."""
    if isinstance(host_cpus, bool) or not isinstance(host_cpus, int) or host_cpus < 1:
        raise ProfileError(f"host_cpus must be an integer >= 1, got {safe_num_repr(host_cpus)}")
    try:
        valid_ram = (
            isinstance(host_ram_gb, (int, float))
            and not isinstance(host_ram_gb, bool)
            and math.isfinite(host_ram_gb)
            and host_ram_gb > 0
        )
    except OverflowError:
        valid_ram = False
    if not valid_ram:
        raise ProfileError(
            f"host_ram_gb must be a finite number > 0, got {safe_num_repr(host_ram_gb)}"
        )

    notes: list[str] = []

    max_guest_cpus = host_cpus - 2 if host_cpus >= 4 else max(1, host_cpus - 1)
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

    max_guest_ram = int(host_ram_gb - 4.0 if host_ram_gb >= 6.0 else host_ram_gb // 2)
    memory_gb = min(profile.memory_gb, max(1, max_guest_ram))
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

    return ResourceRecommendation(
        cpus=cpus,
        memory_gb=memory_gb,
        clamped=cpus < profile.cpus or memory_gb < profile.memory_gb,
        notes=tuple(notes),
    )


for _builtin in BUILTIN_PROFILES.values():
    validate_profile_ports(_builtin)

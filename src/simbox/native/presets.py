"""Built-in multi-platform native simulator device presets and runtime sizing."""

from __future__ import annotations

import simbox.native.models as m
from simbox.errors import HostCheckError
from simbox.native.models import (
    DEFAULT_IOS_RUNTIME_BUILD,
    DEFAULT_TVOS_RUNTIME_BUILD,
    DEFAULT_VISIONOS_RUNTIME_BUILD,
    DEFAULT_WATCHOS_RUNTIME_BUILD,
    DUO_RUNTIME_BUILD,
    NativeDevicePreset,
)

NATIVE_DEVICE_PRESETS: tuple[NativeDevicePreset, ...] = (
    NativeDevicePreset(
        alias="iphone-18-pro",
        model="iPhone 18 Pro",
        identifier="iPhone19,2",
        platform="ios",
        recommended_runtime=DEFAULT_IOS_RUNTIME_BUILD,
        resolution="1206x2622",
        scale=3,
        notes="Flagship 6.3-inch iPhone (iOS 27.2, shared 24B8117 AOT image).",
    ),
    NativeDevicePreset(
        alias="iphone-18-pro-max",
        model="iPhone 18 Pro Max",
        identifier="iPhone19,3",
        platform="ios",
        recommended_runtime=DEFAULT_IOS_RUNTIME_BUILD,
        resolution="1320x2868",
        scale=3,
        notes="Large 6.9-inch flagship iPhone (iOS 27.2, shared 24B8117 AOT image).",
    ),
    NativeDevicePreset(
        alias="iphone-duo",
        model="iPhone Duo",
        identifier="iPhone19,4",
        platform="ios",
        recommended_runtime=DUO_RUNTIME_BUILD,
        resolution="1398x2034",
        scale=3,
        dual_display=True,
        requires_3d_model="V68.usdz",
        notes="Dual-display foldable iPhone (0-180 deg hinge + V68.usdz 3D model, 24B91016s).",
    ),
    NativeDevicePreset(
        alias="ipad-pro-13",
        model="iPad Pro 13-inch (M5)",
        identifier="iPad17,4",
        platform="ipados",
        recommended_runtime=DEFAULT_IOS_RUNTIME_BUILD,
        resolution="2064x2752",
        scale=2,
        notes="Flagship M5 iPadOS 27.2 tablet (shares 24B8117 runtime; pointer & trackpad ready).",
    ),
    NativeDevicePreset(
        alias="ipad-pro-11",
        model="iPad Pro 11-inch (M5)",
        identifier="iPad17,2",
        platform="ipados",
        recommended_runtime=DEFAULT_IOS_RUNTIME_BUILD,
        resolution="1668x2420",
        scale=2,
        notes="Compact M5 iPadOS 27.2 tablet (shares 24B8117 runtime; pointer & trackpad ready).",
    ),
    NativeDevicePreset(
        alias="ipad-air",
        model="iPad Air 13-inch (M4)",
        identifier="iPad16,11",
        platform="ipados",
        recommended_runtime=DEFAULT_IOS_RUNTIME_BUILD,
        resolution="2048x2732",
        scale=2,
        notes="13-inch M4 iPad Air (shares 24B8117 runtime).",
    ),
    NativeDevicePreset(
        alias="ipad-air-11",
        model="iPad Air 11-inch (M4)",
        identifier="iPad16,9",
        platform="ipados",
        recommended_runtime=DEFAULT_IOS_RUNTIME_BUILD,
        resolution="1640x2360",
        scale=2,
        notes="11-inch M4 iPad Air (shares 24B8117 runtime).",
    ),
    NativeDevicePreset(
        alias="ipad-mini",
        model="iPad mini (A20 Pro)",
        identifier="iPad19,2",
        platform="ipados",
        recommended_runtime=DEFAULT_IOS_RUNTIME_BUILD,
        resolution="1512x2316",
        scale=2,
        notes="Compact A20 Pro iPad mini (shares 24B8117 runtime).",
    ),
    NativeDevicePreset(
        alias="watch-ultra-4",
        model="Apple Watch Ultra 4 (49mm)",
        identifier="Watch8,1",
        platform="watchos",
        recommended_runtime=DEFAULT_WATCHOS_RUNTIME_BUILD,
        resolution="422x514",
        scale=2,
        notes="49mm watchOS 27.2 flagship (Digital Crown, Action button, iPhone pairing).",
    ),
    NativeDevicePreset(
        alias="watch-12-46",
        model="Apple Watch Series 12 (46mm)",
        identifier="Watch8,3",
        platform="watchos",
        recommended_runtime=DEFAULT_WATCHOS_RUNTIME_BUILD,
        resolution="416x496",
        scale=2,
        notes="46mm Apple Watch Series 12 (watchOS 27.2, 24S118).",
    ),
    NativeDevicePreset(
        alias="watch-12-42",
        model="Apple Watch Series 12 (42mm)",
        identifier="Watch8,4",
        platform="watchos",
        recommended_runtime=DEFAULT_WATCHOS_RUNTIME_BUILD,
        resolution="374x446",
        scale=2,
        notes="42mm Apple Watch Series 12 (watchOS 27.2, 24S118).",
    ),
    NativeDevicePreset(
        alias="apple-tv-4k",
        model="Apple TV 4K (4th generation)",
        identifier="AppleTV18,1",
        platform="tvos",
        recommended_runtime=DEFAULT_TVOS_RUNTIME_BUILD,
        resolution="3840x2160",
        scale=2,
        notes="4K tvOS 27.2 flagship (Siri Remote buttons, 24K150).",
    ),
    NativeDevicePreset(
        alias="apple-tv-4k-1080p",
        model="Apple TV 4K (4th generation) (at 1080p)",
        identifier="AppleTV18,1",
        platform="tvos",
        recommended_runtime=DEFAULT_TVOS_RUNTIME_BUILD,
        resolution="1920x1080",
        scale=1,
        notes="1080p low-VRAM tvOS 27.2 preset (Siri Remote buttons, 24K150).",
    ),
    NativeDevicePreset(
        alias="apple-tv-4k-3rd",
        model="Apple TV 4K (3rd generation)",
        identifier="AppleTV14,1",
        platform="tvos",
        recommended_runtime=DEFAULT_TVOS_RUNTIME_BUILD,
        resolution="3840x2160",
        scale=2,
        notes="3rd-gen 4K Apple TV (tvOS 27.2, 24K150).",
    ),
    NativeDevicePreset(
        alias="vision-pro",
        model="Apple Vision Pro",
        identifier="RealityDevice14,1",
        platform="visionos",
        recommended_runtime=DEFAULT_VISIONOS_RUNTIME_BUILD,
        resolution="3840x2160",
        scale=2,
        notes="Full 4K visionOS 27.2 spatial simulator (pointer, Digital Crown, Optic ID, 24N120).",
    ),
    NativeDevicePreset(
        alias="vision-pro-1080p",
        model="Apple Vision Pro (at 1080p)",
        identifier="RealityDevice14,1",
        platform="visionos",
        recommended_runtime=DEFAULT_VISIONOS_RUNTIME_BUILD,
        resolution="1920x1080",
        scale=1,
        notes="1080p fast visionOS 27.2 spatial simulator (lower VRAM/GPU load, 24N120).",
    ),
)

_PRESETS_BY_KEY: dict[str, NativeDevicePreset] = {p.alias: p for p in NATIVE_DEVICE_PRESETS}
_ALIAS_GROUPS: dict[str, tuple[str, ...]] = {
    "iphone-18-pro": ("iphone", "iphone18", "iphone18pro"),
    "iphone-18-pro-max": ("iphone18promax", "iphone-max", "promax"),
    "iphone-duo": ("duo", "fold", "iphone19,4"),
    "ipad-pro-13": ("ipad", "ipadpro", "ipadpro13", "ipadpro13m5"),
    "ipad-pro-11": ("ipadpro11", "ipadpro11m5"),
    "ipad-air": ("ipadair",),
    "ipad-mini": ("ipadmini",),
    "watch-ultra-4": ("watch", "watchultra", "watchultra4", "applewatchultra4"),
    "watch-12-46": ("watch12", "watch12-46"),
    "watch-12-42": ("watch12-42",),
    "apple-tv-4k": ("tv", "appletv", "appletv4k", "tv4k"),
    "apple-tv-4k-1080p": ("tv1080p",),
    "vision-pro": ("vision", "visionpro", "applevisionpro", "xros"),
    "vision-pro-1080p": ("vision1080p",),
}
NATIVE_PRESET_ALIASES: dict[str, str] = {
    alias: target for target, aliases in _ALIAS_GROUPS.items() for alias in aliases
}


def list_native_device_presets(platform_filter: str | None = None) -> list[NativeDevicePreset]:
    if platform_filter is None:
        return list(NATIVE_DEVICE_PRESETS)
    key = m.validate_choice(
        platform_filter,
        m.VALID_PRESET_PLATFORMS,
        "preset platform filter",
        error_cls=HostCheckError,
    )
    if key == "all":
        return list(NATIVE_DEVICE_PRESETS)
    target = "visionos" if key == "xros" else key
    return [p for p in NATIVE_DEVICE_PRESETS if p.platform == target]


def resolve_native_device_preset(name_or_alias: str) -> NativeDevicePreset | None:
    if not isinstance(name_or_alias, str) or not (
        norm := name_or_alias.strip().lower().replace("_", "-")
    ):
        return None
    if direct := _PRESETS_BY_KEY.get(norm):
        return direct
    mapped = NATIVE_PRESET_ALIASES.get(norm)
    if mapped is None:
        mapped = NATIVE_PRESET_ALIASES.get(norm.replace("-", "").replace(" ", ""))
    return _PRESETS_BY_KEY.get(mapped) if mapped is not None else None


def resolve_model_or_preset(value: str) -> tuple[str, NativeDevicePreset | None]:
    if preset := resolve_native_device_preset(value):
        return preset.model, preset
    return m.validate_model_name(value), None


def infer_runtime_platform(build: str) -> str | None:
    if not isinstance(build, str) or not (match := m.BUILD_PREFIX_LETTER_RE.match(build.strip())):
        return None
    return m.BUILD_LETTER_TO_PLATFORM.get(match.group(1).upper())


def estimate_runtime_min_free_gb(
    build: str,
    *,
    platform_name: str | None = None,
    size_gb: float | None = None,
    conservative: bool = False,
) -> float:
    if platform_name is not None and not isinstance(platform_name, str):
        raise HostCheckError(f"Invalid platform name {platform_name!r}")
    plat = (platform_name or "").strip().lower() or infer_runtime_platform(build) or ""
    floor = m.RUNTIME_PEAK_FREE_GB_BY_PLATFORM.get(plat, m.DEFAULT_X86SIM_MIN_RUNTIME_FREE_GB)
    if size_gb is not None:
        clean_sz = m.coerce_finite_float(size_gb)
        if clean_sz is not None and clean_sz > 0.0:
            # Empirically calibrated: iOS 8.3 GB unpacks to ~26.2 GB (~34.5 GB peak);
            # watchOS/tvOS 3.8-3.9 GB unpacks to ~10-11 GB (~14 GB peak).
            mult = 3.4 if clean_sz <= 4.5 else 4.2
            estimated = round(clean_sz * mult + 1.0, 1)
            # A huge (but finite) catalog size can overflow the estimate to inf; keep the
            # guard finite and fail closed at the same ceiling enforced for --min-free-gb.
            return min(m.MAX_MIN_FREE_GB, max(floor, estimated))
    if conservative:
        return m.RUNTIME_CONSERVATIVE_FREE_GB_BY_PLATFORM.get(
            plat, m.DEFAULT_X86SIM_MIN_RUNTIME_FREE_GB
        )
    return floor

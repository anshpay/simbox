"""Turbo performance layer: freeze/thaw, Mach-O cache, host tuning, pools, automation, and dev."""

from __future__ import annotations

from simbox.turbo.client import NativeTurboClient
from simbox.turbo.dev import (
    XctestPlatformProbe,
    annotate_dev_status,
    probe_xctest_platform,
)
from simbox.turbo.freeze import (
    TRANSLATOR_PRESETS,
    FrozenDeviceRecord,
    parse_dev_env_exports,
)
from simbox.turbo.host_tune import (
    HostTuneItem,
    HostTurboReport,
    apply_host_shader_cache,
    audit_host_turbo,
    build_turbo_gpu_env,
)
from simbox.turbo.macho import (
    AppBundleFingerprint,
    AppCacheDiff,
    MachOBinarySlice,
    clear_app_bundle_cache,
    diff_app_bundle_cache,
    inspect_app_bundle,
    parse_macho_uuids,
    record_app_bundle_cache,
)
from simbox.turbo.runtime import (
    AotFeatureToggle,
    parse_aot_features_list,
    parse_x86sim_json_output,
)

__all__ = [
    "TRANSLATOR_PRESETS",
    "AotFeatureToggle",
    "AppBundleFingerprint",
    "AppCacheDiff",
    "FrozenDeviceRecord",
    "HostTuneItem",
    "HostTurboReport",
    "MachOBinarySlice",
    "NativeTurboClient",
    "XctestPlatformProbe",
    "annotate_dev_status",
    "apply_host_shader_cache",
    "audit_host_turbo",
    "build_turbo_gpu_env",
    "clear_app_bundle_cache",
    "diff_app_bundle_cache",
    "inspect_app_bundle",
    "parse_aot_features_list",
    "parse_dev_env_exports",
    "parse_macho_uuids",
    "parse_x86sim_json_output",
    "probe_xctest_platform",
    "record_app_bundle_cache",
]

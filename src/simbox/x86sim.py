from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import logging
import math
import os
import platform
import re
import secrets
import shlex
import shutil
import signal
import stat
import statistics
import struct
import subprocess
import tempfile
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox._png import validate_png_file_with_identity
from simbox.errors import (
    DiskSpaceError,
    EngineInstallError,
    HostCheckError,
    IphoneBridgeError,
    SimboxError,
    SubprocessError,
)
from simbox.paths import (
    SIMBOX_X86SIM_BIN_ENV,
    SimboxPaths,
    _fsync_dir,
    atomic_write_json,
    find_x86sim_binary,
    xdg_data_home,
)

if TYPE_CHECKING:
    from simbox.iphone import GuestSshClient

logger = logging.getLogger(__name__)

X86SIM_RELEASES_API = "https://api.github.com/repos/x86sim/x86sim/releases"
DEFAULT_X86SIM_TIMEOUT = 30.0
DEFAULT_X86SIM_FETCH_TIMEOUT = 3600.0
DEFAULT_X86SIM_BOOT_TIMEOUT = 180.0
DEFAULT_X86SIM_MIN_RUNTIME_FREE_GB = 45.0
RUNTIME_PEAK_FREE_GB_BY_PLATFORM: dict[str, float] = {
    "watchos": 13.0,
    "tvos": 13.0,
    "xros": 34.0,
    "visionos": 34.0,
    "ios": 38.0,
    "ipados": 38.0,
}
RUNTIME_CONSERVATIVE_FREE_GB_BY_PLATFORM: dict[str, float] = {
    "watchos": 18.0,
    "tvos": 18.0,
    "xros": 40.0,
    "visionos": 40.0,
    "ios": 45.0,
    "ipados": 45.0,
}
_BUILD_LETTER_TO_PLATFORM: dict[str, str] = {
    "A": "ios",
    "B": "ios",
    "C": "ios",
    "J": "tvos",
    "K": "tvos",
    "M": "xros",
    "N": "xros",
    "R": "watchos",
    "S": "watchos",
}
_BUILD_PREFIX_LETTER_RE = re.compile(r"^[0-9]{2}([A-Za-z])")
DUO_RUNTIME_BUILD = "24B91016s"
DEFAULT_IOS_RUNTIME_BUILD = "24B8117"
DEFAULT_WATCHOS_RUNTIME_BUILD = "24S118"
DEFAULT_TVOS_RUNTIME_BUILD = "24K150"
DEFAULT_VISIONOS_RUNTIME_BUILD = "24N120"
MIN_X86SIM_INSTALL_FREE_BYTES = 1 * 1024 * 1024 * 1024  # 1 GiB
MAX_X86SIM_APPIMAGE_BYTES = 1024 * 1024 * 1024  # 1 GiB
MAX_XCODE_PKG_BYTES = 512 * 1024 * 1024  # 512 MiB
MAX_USDZ_BYTES = 256 * 1024 * 1024  # 256 MiB
MAX_BENCHMARK_SAMPLES = 100
_MAX_OUTPUT_CHARS = 2 * 1024 * 1024  # 2 MiB text cap
_MAX_MANIFEST_BYTES = 256 * 1024  # 256 KiB
_DEV_FUSE = Path("/dev/fuse")
_DEV_UDMABUF = Path("/dev/udmabuf")
_ELF_MAGIC = b"\x7fELF"
_ELFCLASS64 = 2
_ELFDATA2LSB = 1
_EV_CURRENT = 1
_ET_EXEC = 2
_ET_DYN = 3
_EM_X86_64 = 62
_ELF64_EHDR_SIZE = 64
_ELF64_PHDR_MIN_SIZE = 56
_ELF64_SHDR_MIN_SIZE = 64
_MAX_RELEASE_PAGES = 5
_MAX_TIMEOUT_SECONDS = 86_400.0
_MAX_MIN_FREE_GB = 1_000_000.0
_SAFE_INT_FORMAT_BITS = 14_000
_LIBFUSE2_FALLBACK_PATHS: tuple[Path, ...] = (
    Path("/usr/lib64/libfuse.so.2"),
    Path("/usr/lib/x86_64-linux-gnu/libfuse.so.2"),
    Path("/lib/x86_64-linux-gnu/libfuse.so.2"),
    Path("/lib64/libfuse.so.2"),
    Path("/usr/lib/libfuse.so.2"),
)
_LDCONFIG_FALLBACK_PATHS: tuple[Path, ...] = (
    Path("/sbin/ldconfig"),
    Path("/usr/sbin/ldconfig"),
)

_VALID_RUNTIME_PLATFORMS: frozenset[str] = frozenset(
    {"ios", "tvos", "watchos", "xros", "visionos", "all"}
)
_RUNTIME_PLATFORM_CLI_MAP: dict[str, str] = {
    "ios": "ios",
    "tvos": "tvos",
    "watchos": "watchos",
    "xros": "xros",
    "visionos": "xros",
    "all": "all",
}
_VALID_CHECK_LEVELS: frozenset[str] = frozenset({"ok", "warn", "fail"})
_VALID_GPU_TYPES: frozenset[str] = frozenset({"integrated", "discrete", "virtual", "cpu", "other"})
_VALID_SIZE_UNITS: frozenset[str] = frozenset({"GB", "MB", "GiB", "MiB"})
_POSTURE_TO_DEGREES: dict[str, float] = {
    "folded": 0.0,
    "closed": 0.0,
    "half": 90.0,
    "half-portrait": 90.0,
    "half-landscape": 90.0,
    "unfolded": 180.0,
    "open": 180.0,
}
VALID_BUTTONS: frozenset[str] = frozenset(
    {
        "select",
        "menu",
        "tv",
        "playpause",
        "siri",
        "home",
        "lock",
        "side",
        "volup",
        "voldown",
        "action",
        "wallet",
        "back",
        "mute",
    }
)
VALID_ROTATE_DIRECTIONS: frozenset[str] = frozenset({"left", "right"})
VALID_ORIENTATIONS: frozenset[str] = frozenset(
    {
        "portrait",
        "portraitUpsideDown",
        "landscapeLeft",
        "landscapeRight",
        "faceUp",
        "faceDown",
    }
)
VALID_GESTURES: frozenset[str] = frozenset({"doubletap", "wristflick"})
VALID_BIOMETRIC_ACTIONS: frozenset[str] = frozenset({"enroll", "unenroll", "match", "nomatch"})
VALID_BIOMETRIC_KINDS: frozenset[str] = frozenset({"face", "touch", "optic"})
VALID_FIDELITY_MODES: frozenset[str] = frozenset({"fast", "high"})
VALID_SWIPE_DIRECTIONS: frozenset[str] = frozenset({"up", "down", "left", "right", "home", "back"})
VALID_POINTER_ACTIONS: frozenset[str] = frozenset(
    {"move", "at", "click", "down", "up", "scroll", "remove"}
)
VALID_OPEN_PAGES: frozenset[str] = frozenset(
    {"devices", "versions", "aot", "settings", "setup", "develop"}
)
VALID_SERVE_ACTIONS: frozenset[str] = frozenset({"status", "start", "stop", "link"})
VALID_SERVE_TUNNELS: frozenset[str] = frozenset({"tailscale", "funnel", "cloudflared"})
VALID_PRESET_PLATFORMS: frozenset[str] = frozenset(
    {"ios", "ipados", "watchos", "tvos", "visionos", "xros", "all"}
)
_PAIR_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,127}\Z")
_LISTEN_ADDR_RE = re.compile(r"^[A-Za-z0-9.:\[\]-]{1,128}\Z")
_TTL_RE = re.compile(r"^[1-9][0-9]{0,5}[smhd]\Z")

# Strictly bounded single-token validators (no overlapping quantifiers; O(N) guaranteed).
_ASCII_UINT_RE = re.compile(r"^[0-9]{1,9}\Z")
_ASCII_FLOAT_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?\Z")
_DEVICE_ID_RE = re.compile(r"^[A-Za-z]+[0-9]+,[0-9]+\Z")
_RESOLUTION_RE = re.compile(r"^[1-9][0-9]{1,4}x[1-9][0-9]{1,4}\Z")
_SCALE_RE = re.compile(r"^@([1-9][0-9]?)x\Z")
_BUILD_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,31}\Z")
_DEVICE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,254}\Z")
_URL_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://[^\s\x00-\x1f\x7f]+\Z")
_GPU_SELECTOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:,\-/ ()]{0,127}\Z")
_FPS_NUMBER_RE = re.compile(r"\b([0-9]+(?:\.[0-9]+)?)\s*fps\b", re.IGNORECASE)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _safe_int_repr(value: object) -> str:
    if (
        isinstance(value, int)
        and not isinstance(value, bool)
        and value.bit_length() > _SAFE_INT_FORMAT_BITS
    ):
        return "<oversized integer>"
    return repr(value)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token!r}")


def _strict_json_loads(raw_json: str) -> Any:
    return json.loads(raw_json, parse_constant=_reject_json_constant)


def _validate_timeout(
    timeout: float,
    *,
    label: str = "timeout",
    max_value: float = _MAX_TIMEOUT_SECONDS,
) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise HostCheckError(f"{label} must be a finite number > 0, got {type(timeout).__name__}")
    try:
        numeric = float(timeout)
    except OverflowError as exc:
        raise HostCheckError(f"{label} is too large to represent as a finite float") from exc
    if not math.isfinite(numeric) or numeric <= 0.0:
        raise HostCheckError(f"{label} must be a finite number > 0, got {numeric!r}")
    if numeric > max_value:
        raise HostCheckError(f"{label} must be <= {max_value:g}, got {numeric!r}")
    return numeric


def _safe_num_repr(value: object) -> str:
    if isinstance(value, int) and not isinstance(value, bool) and value.bit_length() > 1024:
        return f"<int({value.bit_length()} bits)>"
    return repr(value)


def _validate_non_neg_int(value: int, *, label: str, max_value: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise HostCheckError(f"{label} must be a non-negative integer, got {_safe_num_repr(value)}")
    if max_value is not None and value > max_value:
        raise HostCheckError(f"{label} must be <= {max_value}, got {_safe_num_repr(value)}")
    return value


def _validate_int_range(
    value: int,
    *,
    label: str,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise IphoneBridgeError(f"{label} must be an integer, got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise IphoneBridgeError(f"{label} must be >= {minimum}, got {_safe_num_repr(value)}")
    if maximum is not None and value > maximum:
        raise IphoneBridgeError(f"{label} must be <= {maximum}, got {_safe_num_repr(value)}")
    return value


def _validate_finite_float(
    value: float,
    *,
    label: str,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise IphoneBridgeError(f"{label} must be a finite number, got {type(value).__name__}")
    try:
        numeric = float(value)
    except OverflowError as exc:
        raise IphoneBridgeError(f"{label} is too large to represent as a finite float") from exc
    if not math.isfinite(numeric):
        raise IphoneBridgeError(f"{label} must be a finite number, got {numeric!r}")
    if minimum is not None and numeric < minimum:
        raise IphoneBridgeError(f"{label} must be >= {minimum:g}, got {numeric!r}")
    if maximum is not None and numeric > maximum:
        raise IphoneBridgeError(f"{label} must be <= {maximum:g}, got {numeric!r}")
    return numeric


def _validate_pair_id(pair_id: str) -> str:
    if not isinstance(pair_id, str) or not _PAIR_ID_RE.match(pair_id):
        raise IphoneBridgeError(
            f"Invalid watch-phone pair identifier: {pair_id!r}",
            hint="Run 'simbox native pairs' to list active pair UUIDs.",
        )
    return pair_id


def _validate_target_selector(target: str, *, label: str = "target") -> str:
    if (
        not isinstance(target, str)
        or not target.strip()
        or target.strip().startswith("-")
        or _has_control_chars(target)
        or len(target) > 512
    ):
        raise IphoneBridgeError(
            f"Invalid accessibility {label}: {target!r}",
            hint="Use an @ref (e.g. @e3), id:IDENTIFIER, ROLE:label, or visible label text.",
        )
    return target.strip()


def _validate_input_text(text: str, *, label: str = "text", max_len: int = 4096) -> str:
    if not isinstance(text, str) or not text:
        raise IphoneBridgeError(f"{label} must be a non-empty string")
    if len(text) > max_len:
        raise IphoneBridgeError(f"{label} exceeds maximum length of {max_len} characters")
    if any((ord(ch) < 0x20 and ch not in ("\n", "\t")) or ord(ch) == 0x7F for ch in text):
        raise IphoneBridgeError(f"{label} contains disallowed ASCII control characters")
    if text.startswith("-"):
        raise IphoneBridgeError(
            f"{label} must not start with '-' (option ambiguity)",
            hint="Pass text that does not begin with a leading hyphen.",
        )
    return text


def _validate_path(path: Path | str, label: str) -> Path:
    raw = str(path)
    if not raw or "\x00" in raw or "\r" in raw or "\n" in raw or _has_control_chars(raw):
        raise HostCheckError(f"Invalid {label} path: {raw!r}")
    try:
        return Path(raw).expanduser()
    except (RuntimeError, OSError) as exc:
        raise HostCheckError(f"Failed to expand {label} path {raw!r}: {exc}") from exc


def _validate_device_name(name: str) -> str:
    if not isinstance(name, str) or not _DEVICE_NAME_RE.match(name):
        raise IphoneBridgeError(
            f"Invalid native simulator device name: {name!r}",
            hint="Use 1-64 ASCII alphanumeric characters, dots, underscores, or hyphens.",
        )
    return name


def _validate_model_name(model: str) -> str:
    if (
        not isinstance(model, str)
        or not model.strip()
        or model.strip().startswith("-")
        or _has_control_chars(model)
        or len(model) > 128
    ):
        raise IphoneBridgeError(
            f"Invalid simulator device model: {model!r}",
            hint="Run 'simbox native models' to see supported models (e.g. 'iPhone 18 Pro').",
        )
    return model.strip()


def _validate_build_id(build: str) -> str:
    if not isinstance(build, str) or not _BUILD_ID_RE.match(build):
        raise IphoneBridgeError(
            f"Invalid Apple runtime build identifier: {build!r}",
            hint="Run 'simbox native runtime list ios' to list valid builds (e.g. 24B8117).",
        )
    return build


def _validate_bundle_id(bundle_id: str) -> str:
    if not isinstance(bundle_id, str) or not _BUNDLE_ID_RE.match(bundle_id):
        raise IphoneBridgeError(
            f"Invalid bundle identifier: {bundle_id!r}",
            hint="Pass a valid bundle ID such as com.apple.mobilesafari.",
        )
    return bundle_id


def _validate_url(url: str) -> str:
    if not isinstance(url, str) or not _URL_SCHEME_RE.match(url):
        raise IphoneBridgeError(
            f"Invalid URL or deep link: {url!r}",
            hint="Pass a valid URL with scheme (e.g. https://example.com or exp://...).",
        )
    return url


def _validate_gpu_selector(selector: str) -> str:
    if (
        not isinstance(selector, str)
        or not selector.strip()
        or selector.strip().startswith("-")
        or _has_control_chars(selector)
        or not _GPU_SELECTOR_RE.match(selector.strip())
    ):
        raise HostCheckError(
            f"Invalid GPU selector: {selector!r}",
            hint="Use 'auto', 'cpu', a vendor/name ('amd', 'nvidia', 'intel'), or a GPU id.",
        )
    return selector.strip()


def _coerce_non_neg_int(value: object, *, default: int | None = None) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return default
    return value


def _coerce_finite_float(value: object, *, default: float | None = None) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    try:
        numeric = float(value)
    except OverflowError:
        return default
    return numeric if math.isfinite(numeric) else default


def classify_gpu_vendor(pci: str = "", name: str = "", driver: str = "", gpu_type: str = "") -> str:
    """Classify a Vulkan GPU vendor/type cleanly across Intel, AMD, NVIDIA, Virtual, and CPU."""
    if gpu_type == "cpu":
        return "cpu"
    if gpu_type == "virtual":
        return "virtual"
    pci_norm = pci.strip().lower()
    if "," in pci_norm:
        pci_norm = pci_norm.rsplit(",", 1)[-1].strip()
    vendor_id = pci_norm.split(":", 1)[0] if ":" in pci_norm else ""
    if vendor_id == "10de":
        return "nvidia"
    if vendor_id == "1002":
        return "amd"
    if vendor_id == "8086":
        return "intel"

    combined = f"{name} {driver}".lower()
    if any(tok in combined for tok in ("llvmpipe", "lavapipe", "swiftshader")):
        return "cpu"
    if any(tok in combined for tok in ("nvidia", "geforce", "rtx", "quadro", "nvk")):
        return "nvidia"
    if any(tok in combined for tok in ("amd", "radeon", "radv")):
        return "amd"
    if any(tok in combined for tok in ("intel", "anv", "iris", "arc ")):
        return "intel"
    return "other"


def describe_gpu_transport(vendor: str, *, udmabuf_shared: bool = False) -> str:
    """Return a concise vendor-accurate GPU buffer sharing description for open-source hosts."""
    if vendor == "nvidia":
        return "VK_EXT_external_memory_host (direct zero-copy; /dev/udmabuf not required)"
    if vendor == "amd":
        if udmabuf_shared:
            return "VK_EXT_external_memory_dma_buf via /dev/udmabuf (zero-copy)"
        return "mirrored copy fallback (enable /dev/udmabuf rw access for zero-copy on AMD RADV)"
    if vendor == "intel":
        if udmabuf_shared:
            return "Intel ANV Vulkan (zero-copy via host-pointer / /dev/udmabuf)"
        return "Intel ANV Vulkan (direct host-pointer or mirrored fallback)"
    if vendor == "cpu":
        return "lavapipe software Vulkan (CPU rendering — works without hardware GPU)"
    if vendor == "virtual":
        return "virtualized Vulkan GPU"
    return "Vulkan GPU"


def _has_libfuse2() -> bool:
    """Return True if native 64-bit libfuse.so.2 is available for type-2 AppImage mounts."""
    arch = platform.machine().lower()
    abi_marker = "x86-64" if arch in {"x86_64", "amd64"} else "aarch64"
    ldconfig_bin = shutil.which("ldconfig")
    if ldconfig_bin is None:
        for candidate in _LDCONFIG_FALLBACK_PATHS:
            if candidate.is_file() and os.access(candidate, os.X_OK):
                ldconfig_bin = str(candidate)
                break
    if ldconfig_bin is not None:
        env = dict(os.environ)
        env["LC_ALL"] = "C"
        try:
            proc = subprocess.run(
                [ldconfig_bin, "-p"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5.0,
                env=env,
                check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    stripped = line.strip()
                    if stripped.startswith("libfuse.so.2 ") and abi_marker in stripped:
                        return True
        except (OSError, subprocess.SubprocessError):
            pass
    for lib_path in _LIBFUSE2_FALLBACK_PATHS:
        try:
            if lib_path.is_file():
                return True
        except OSError:
            continue
    return False


def has_usable_fuse() -> bool:
    """Return True if /dev/fuse is R/W AND native libfuse.so.2 is available for AppImages."""
    try:
        st = os.stat(_DEV_FUSE)
    except OSError:
        return False
    if not (stat.S_ISCHR(st.st_mode) and os.access(_DEV_FUSE, os.R_OK | os.W_OK)):
        return False
    return _has_libfuse2()


def has_usable_udmabuf() -> bool:
    """Return True if /dev/udmabuf exists and is readable/writable by the current user."""
    try:
        st = os.stat(_DEV_UDMABUF)
    except OSError:
        return False
    return stat.S_ISCHR(st.st_mode) and os.access(_DEV_UDMABUF, os.R_OK | os.W_OK)


def check_x86sim_host_supported() -> tuple[bool, str, str]:
    """Check whether the current OS and CPU architecture support the Linux-native x86sim backend."""
    sys_name = platform.system()
    arch = platform.machine().lower()
    if sys_name != "Linux":
        return (
            False,
            f"Unsupported OS {sys_name!r}: x86sim runs on x86-64 Linux hosts only",
            "Run simbox native on an x86-64 Linux host (Intel or AMD CPU).",
        )
    if arch in {"aarch64", "arm64"}:
        return (
            False,
            f"Host architecture {arch!r} is ARM64 (x86sim AppImage targets x86_64)",
            "On ARM64 Linux hosts, use 'simbox engine install' and the 'macos27-arm64' profile "
            "under native KVM for near-native ARM64 speed.",
        )
    if arch not in {"x86_64", "amd64"}:
        return (
            False,
            f"Unsupported host architecture {arch!r} (x86_64 required for x86sim)",
            "x86sim supports 64-bit Intel and AMD (x86_64) Linux systems.",
        )
    return (True, f"Linux {arch}", "")


@dataclass(frozen=True)
class NativeDevicePreset:
    """First-class cross-platform Apple device preset for `simbox native`."""

    alias: str
    model: str
    identifier: str
    platform: str
    recommended_runtime: str
    resolution: str
    scale: int
    notes: str = ""
    dual_display: bool = False
    requires_3d_model: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "alias": self.alias,
            "model": self.model,
            "identifier": self.identifier,
            "platform": self.platform,
            "recommended_runtime": self.recommended_runtime,
            "resolution": self.resolution,
            "scale": self.scale,
            "dual_display": self.dual_display,
            "requires_3d_model": self.requires_3d_model,
            "notes": self.notes,
        }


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
NATIVE_PRESET_ALIASES: dict[str, str] = {
    "iphone": "iphone-18-pro",
    "iphone18": "iphone-18-pro",
    "iphone18pro": "iphone-18-pro",
    "iphone18promax": "iphone-18-pro-max",
    "iphone-max": "iphone-18-pro-max",
    "promax": "iphone-18-pro-max",
    "duo": "iphone-duo",
    "fold": "iphone-duo",
    "iphone19,4": "iphone-duo",
    "ipad": "ipad-pro-13",
    "ipadpro": "ipad-pro-13",
    "ipadpro13": "ipad-pro-13",
    "ipadpro13m5": "ipad-pro-13",
    "ipadpro11": "ipad-pro-11",
    "ipadpro11m5": "ipad-pro-11",
    "ipadair": "ipad-air",
    "ipadmini": "ipad-mini",
    "watch": "watch-ultra-4",
    "watchultra": "watch-ultra-4",
    "watchultra4": "watch-ultra-4",
    "applewatchultra4": "watch-ultra-4",
    "watch12": "watch-12-46",
    "watch12-46": "watch-12-46",
    "watch12-42": "watch-12-42",
    "tv": "apple-tv-4k",
    "appletv": "apple-tv-4k",
    "appletv4k": "apple-tv-4k",
    "tv4k": "apple-tv-4k",
    "tv1080p": "apple-tv-4k-1080p",
    "vision": "vision-pro",
    "visionpro": "vision-pro",
    "applevisionpro": "vision-pro",
    "xros": "vision-pro",
    "vision1080p": "vision-pro-1080p",
}


def list_native_device_presets(platform_filter: str | None = None) -> list[NativeDevicePreset]:
    """Return built-in cross-platform native simulator presets, optionally filtered by platform."""
    if platform_filter is None:
        return list(NATIVE_DEVICE_PRESETS)
    if not isinstance(platform_filter, str):
        valid = ", ".join(sorted(VALID_PRESET_PLATFORMS))
        raise HostCheckError(
            f"Invalid preset platform filter {platform_filter!r}; expected one of: {valid}"
        )
    key = platform_filter.strip().lower()
    if key == "all":
        return list(NATIVE_DEVICE_PRESETS)
    if key not in VALID_PRESET_PLATFORMS:
        valid = ", ".join(sorted(VALID_PRESET_PLATFORMS))
        raise HostCheckError(
            f"Invalid preset platform filter {platform_filter!r}; expected one of: {valid}"
        )
    if key == "xros":
        key = "visionos"
    return [p for p in NATIVE_DEVICE_PRESETS if p.platform == key]


def resolve_native_device_preset(name_or_alias: str) -> NativeDevicePreset | None:
    """Resolve a preset alias (e.g. 'iphone-18-pro-max', 'duo', 'ipad', 'watch', 'tv')."""
    if not isinstance(name_or_alias, str):
        return None
    norm = name_or_alias.strip().lower().replace("_", "-")
    if not norm:
        return None
    direct = _PRESETS_BY_KEY.get(norm)
    if direct is not None:
        return direct
    mapped = NATIVE_PRESET_ALIASES.get(norm)
    if mapped is not None:
        return _PRESETS_BY_KEY.get(mapped)
    compact = norm.replace("-", "").replace(" ", "")
    mapped_compact = NATIVE_PRESET_ALIASES.get(compact)
    if mapped_compact is not None:
        return _PRESETS_BY_KEY.get(mapped_compact)
    return None


def resolve_model_or_preset(value: str) -> tuple[str, NativeDevicePreset | None]:
    """Resolve a preset alias into an x86sim model name, or return the validated model string."""
    preset = resolve_native_device_preset(value)
    if preset is not None:
        return preset.model, preset
    return _validate_model_name(value), None


def infer_runtime_platform(build: str) -> str | None:
    """Infer Apple simulator runtime platform ('ios', 'watchos', 'tvos', 'xros') from build ID."""
    if not isinstance(build, str):
        return None
    match = _BUILD_PREFIX_LETTER_RE.match(build.strip())
    if not match:
        return None
    return _BUILD_LETTER_TO_PLATFORM.get(match.group(1).upper())


def estimate_runtime_min_free_gb(
    build: str,
    *,
    platform_name: str | None = None,
    size_gb: float | None = None,
    conservative: bool = False,
) -> float:
    """Compute an accurate per-platform peak free disk guard (GiB) before runtime fetch."""
    if platform_name is not None and not isinstance(platform_name, str):
        raise HostCheckError(f"Invalid platform name {platform_name!r}")
    plat = (platform_name or "").strip().lower() or infer_runtime_platform(build) or ""
    floor = RUNTIME_PEAK_FREE_GB_BY_PLATFORM.get(plat, DEFAULT_X86SIM_MIN_RUNTIME_FREE_GB)
    if size_gb is not None:
        clean_sz = _coerce_finite_float(size_gb)
        if clean_sz is not None and clean_sz > 0.0:
            # Empirically calibrated: iOS 8.3 GB unpacks to ~26.2 GB (~34.5 GB peak);
            # watchOS/tvOS 3.8-3.9 GB unpacks to ~10-11 GB (~14 GB peak).
            mult = 3.4 if clean_sz <= 4.5 else 4.2
            estimated = round(clean_sz * mult + 1.0, 1)
            return max(floor, estimated)
    if conservative:
        return RUNTIME_CONSERVATIVE_FREE_GB_BY_PLATFORM.get(
            plat, DEFAULT_X86SIM_MIN_RUNTIME_FREE_GB
        )
    return floor


@dataclass(frozen=True)
class X86SimPair:
    """Watch-to-iPhone pairing record returned by `x86sim list pairs --json`."""

    pair_id: str
    watch_name: str
    watch_udid: str
    phone_name: str
    phone_udid: str
    active: bool = False
    together: bool = True
    watch_state: str = ""
    phone_state: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "pair_id": self.pair_id,
            "watch_name": self.watch_name,
            "watch_udid": self.watch_udid,
            "phone_name": self.phone_name,
            "phone_udid": self.phone_udid,
            "active": self.active,
            "together": self.together,
            "watch_state": self.watch_state,
            "phone_state": self.phone_state,
        }


@dataclass(frozen=True)
class X86SimRuntimeDeleteResult:
    """Structured result from `x86sim runtime delete <BUILD> --json`."""

    build: str
    label: str
    dir_name: str
    dry_run: bool
    deleted: bool
    runtime_bytes: int
    caches_bytes: int
    freed_bytes: int | None = None
    devices: tuple[dict[str, Any], ...] = ()
    blocker: str | None = None

    @property
    def effective_bytes(self) -> int:
        if self.freed_bytes is not None:
            return self.freed_bytes
        return self.runtime_bytes + self.caches_bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "build": self.build,
            "label": self.label,
            "dir": self.dir_name,
            "dry_run": self.dry_run,
            "deleted": self.deleted,
            "runtime_bytes": self.runtime_bytes,
            "caches_bytes": self.caches_bytes,
            "freed_bytes": self.freed_bytes,
            "total_reclaimable_gb": round(self.effective_bytes / (1024**3), 2),
            "devices": list(self.devices),
            "blocker": self.blocker,
        }


@dataclass(frozen=True)
class NativeDuoReadiness:
    """Preflight readiness summary for dual-display iPhone Duo (`iPhone19,4` / `24B91016s`)."""

    v68_usdz_present: bool
    v68_usdz_path: Path
    runtime_build: str
    runtime_installed: bool
    runtime_url: str | None
    free_disk_gb: float | None
    required_peak_gb: float
    has_disk_headroom: bool
    ready_to_create: bool
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "v68_usdz_present": self.v68_usdz_present,
            "v68_usdz_path": str(self.v68_usdz_path),
            "runtime_build": self.runtime_build,
            "runtime_installed": self.runtime_installed,
            "runtime_url": self.runtime_url,
            "free_disk_gb": round(self.free_disk_gb, 2) if self.free_disk_gb is not None else None,
            "required_peak_gb": self.required_peak_gb,
            "has_disk_headroom": self.has_disk_headroom,
            "ready_to_create": self.ready_to_create,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class DarlingCliSummary:
    """Probe summary for Linux-native Darling macOS userland & `x86sim dev` toolchain."""

    available: bool
    darling_bin: Path | None
    darling_usr_bin: Path | None
    sample_tools: tuple[str, ...]
    swift_ready: bool
    xtool_ready: bool
    sdk_ready: bool
    xcresulttool_ready: bool
    dev_status_output: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "darling_bin": str(self.darling_bin) if self.darling_bin else None,
            "darling_usr_bin": str(self.darling_usr_bin) if self.darling_usr_bin else None,
            "sample_tools": list(self.sample_tools),
            "swift_ready": self.swift_ready,
            "xtool_ready": self.xtool_ready,
            "sdk_ready": self.sdk_ready,
            "xcresulttool_ready": self.xcresulttool_ready,
            "dev_status_output": self.dev_status_output,
        }


@dataclass(frozen=True)
class X86SimCheckItem:
    """Single host readiness item emitted by `x86sim check --json`."""

    name: str
    level: str
    detail: str
    fix: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "level": self.level,
            "detail": self.detail,
        }
        if self.fix:
            out["fix"] = self.fix
        return out


@dataclass(frozen=True)
class X86SimGpu:
    """Vulkan GPU entry discovered by `x86sim gpu --json` or `x86sim gpu list`."""

    index: int
    gpu_type: str
    name: str
    is_auto: bool = False
    device_id: str = ""
    driver: str = ""
    usable: bool = True
    uuid: str = ""
    pci: str = ""

    @property
    def vendor(self) -> str:
        return classify_gpu_vendor(
            pci=self.pci or self.device_id,
            name=self.name,
            driver=self.driver,
            gpu_type=self.gpu_type,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "gpu_type": self.gpu_type,
            "name": self.name,
            "vendor": self.vendor,
            "is_auto": self.is_auto,
            "usable": self.usable,
            "device_id": self.device_id,
            "uuid": self.uuid,
            "pci": self.pci,
            "driver": self.driver,
        }


@dataclass(frozen=True)
class X86SimGpuReport:
    """Structured Vulkan GPU selection and host GPU inventory report."""

    gpus: tuple[X86SimGpu, ...]
    phone: str | None = None
    configured_gpu: str | None = None
    configured_label: str | None = None
    renders_on: str | None = None
    running: bool = False
    changed: bool = False
    needs_restart: bool = False
    cpu_missing: str | None = None

    @property
    def auto_gpu(self) -> X86SimGpu | None:
        return next((gpu for gpu in self.gpus if gpu.is_auto), None)

    def to_dict(self) -> dict[str, Any]:
        auto = self.auto_gpu
        return {
            "phone": self.phone,
            "gpu": self.configured_gpu,
            "gpu_label": self.configured_label,
            "renders_on": self.renders_on,
            "running": self.running,
            "changed": self.changed,
            "needs_restart": self.needs_restart,
            "cpu_missing": self.cpu_missing,
            "auto_vendor": auto.vendor if auto else None,
            "gpus": [gpu.to_dict() for gpu in self.gpus],
        }


@dataclass(frozen=True)
class X86SimDeviceModel:
    """Simulator device model advertised by `x86sim device models`."""

    name: str
    identifier: str
    resolution: str
    scale: int
    platform: str = "iOS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "identifier": self.identifier,
            "resolution": self.resolution,
            "scale": self.scale,
            "platform": self.platform,
        }


@dataclass(frozen=True)
class X86SimRuntime:
    """Apple Simulator runtime catalog entry returned by `x86sim runtime list`."""

    build: str
    name: str
    size_gb: float
    version: str = ""
    platform: str = "ios"
    beta: bool = False
    alt_of: str = ""
    downloaded: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "build": self.build,
            "name": self.name,
            "size_gb": self.size_gb,
            "version": self.version,
            "platform": self.platform,
            "beta": self.beta,
            "alt_of": self.alt_of,
            "downloaded": self.downloaded,
        }


@dataclass(frozen=True)
class X86SimDevice:
    """Single Linux-native iOS Simulator device reported by `x86sim device list --json`."""

    id: str
    name: str
    model: str
    os_version: str
    installed: bool
    state: str
    home: bool
    responsive: bool | None
    hung: bool
    memory_mb: float
    gpu_memory_mb: float
    cpu_pct: float
    processes: int
    uptime_ms: int
    path: str
    gpu_name: str | None = None
    gpu_buffers: str | None = None
    hung_reason: str | None = None
    unavailable: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "model": self.model,
            "os": self.os_version,
            "installed": self.installed,
            "state": self.state,
            "home": self.home,
            "responsive": self.responsive,
            "hung": self.hung,
            "hung_reason": self.hung_reason,
            "memory_mb": round(self.memory_mb, 1),
            "gpu_memory_mb": round(self.gpu_memory_mb, 1),
            "cpu_pct": round(self.cpu_pct, 1),
            "processes": self.processes,
            "uptime_ms": self.uptime_ms,
            "path": self.path,
            "gpu_name": self.gpu_name,
            "gpu_buffers": self.gpu_buffers,
            "unavailable": self.unavailable,
        }


@dataclass(frozen=True)
class X86SimReadiness:
    """Structured readiness report for the Linux-native x86sim iOS Simulator engine."""

    binary_path: Path | None
    ready: bool
    host_capable: bool
    udmabuf_shared: bool
    rootless_darling: bool
    aot_available: bool
    can_boot_now: bool
    mem_available_mb: int | None
    checks: tuple[X86SimCheckItem, ...]
    missing_assets: tuple[str, ...] = ()
    boot_blockers: tuple[str, ...] = ()
    gpu_summary: str = ""
    darling_mode: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {
            "binary_path": str(self.binary_path) if self.binary_path else None,
            "ready": self.ready,
            "host_capable": self.host_capable,
            "udmabuf_shared": self.udmabuf_shared,
            "rootless_darling": self.rootless_darling,
            "darling_mode": self.darling_mode,
            "aot_available": self.aot_available,
            "gpu_summary": self.gpu_summary,
            "can_boot_now": self.can_boot_now,
            "mem_available_mb": self.mem_available_mb,
            "checks": [item.to_dict() for item in self.checks],
            "missing_assets": list(self.missing_assets),
            "boot_blockers": list(self.boot_blockers),
        }


@dataclass(frozen=True)
class X86SimInstallStatus:
    """Installation metadata for the managed/discovered x86sim backend."""

    installed: bool
    binary_path: Path | None
    version: str | None = None
    tag: str | None = None
    source: str | None = None
    sha256: str | None = None
    installed_at: str | None = None
    manifest_path: Path | None = None
    host_supported: bool = True
    host_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": "x86sim",
            "installed": self.installed,
            "binary_path": str(self.binary_path) if self.binary_path else None,
            "version": self.version,
            "tag": self.tag,
            "source": self.source,
            "sha256": self.sha256,
            "installed_at": self.installed_at,
            "manifest_path": str(self.manifest_path) if self.manifest_path else None,
            "host_supported": self.host_supported,
            "host_note": self.host_note,
        }


@dataclass(frozen=True)
class X86SimReleaseAsset:
    name: str
    download_url: str
    size: int = 0


@dataclass(frozen=True)
class X86SimReleaseInfo:
    tag: str
    version: str
    name: str
    appimage_asset: X86SimReleaseAsset
    checksums_asset: X86SimReleaseAsset
    published_at: str = ""


@dataclass(frozen=True)
class NativeBootResult:
    """Result returned by booting a Linux-native iOS Simulator device."""

    device: str
    elapsed_seconds: float
    reached_home: bool
    state: str
    memory_mb: float | None = None
    gpu_name: str | None = None
    output: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "device": self.device,
            "elapsed_seconds": round(self.elapsed_seconds, 2),
            "reached_home": self.reached_home,
            "state": self.state,
            "memory_mb": round(self.memory_mb, 1) if self.memory_mb is not None else None,
            "gpu_name": self.gpu_name,
            "output": self.output,
        }


@dataclass(frozen=True)
class NativeBenchmarkResult:
    """Measured runtime performance metrics for a booted Linux-native iOS Simulator."""

    device: str
    model: str
    os_version: str
    gpu_name: str | None
    gpu_vendor: str
    gpu_buffers: str | None
    memory_mb: float
    gpu_memory_mb: float
    processes: int
    screenshot_samples_ms: tuple[float, ...]
    screenshot_median_ms: float
    fps: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "device": self.device,
            "model": self.model,
            "os": self.os_version,
            "gpu_name": self.gpu_name,
            "gpu_vendor": self.gpu_vendor,
            "gpu_buffers": self.gpu_buffers,
            "memory_mb": round(self.memory_mb, 1),
            "gpu_memory_mb": round(self.gpu_memory_mb, 1),
            "processes": self.processes,
            "screenshot_samples_ms": [round(x, 2) for x in self.screenshot_samples_ms],
            "screenshot_median_ms": round(self.screenshot_median_ms, 2),
            "fps": round(self.fps, 2) if self.fps is not None else None,
            "peak_fps_1s": round(self.fps, 2) if self.fps is not None else None,
        }


def resolve_x86sim_binary(
    binary_path: Path | str | None = None,
    *,
    paths: SimboxPaths | None = None,
) -> Path:
    """Resolve and verify an executable `x86sim` binary or `.AppImage` path."""
    if binary_path is not None:
        candidate = _validate_path(binary_path, "x86sim binary")
        try:
            resolved = candidate.resolve(strict=True)
            st = resolved.stat()
        except (OSError, RuntimeError) as exc:
            raise HostCheckError(
                f"x86sim binary not found: {candidate}",
                hint="Install with 'simbox engine install --backend x86sim' or pass a valid path.",
            ) from exc
        if not stat.S_ISREG(st.st_mode) or not os.access(resolved, os.X_OK):
            raise HostCheckError(
                f"x86sim path is not an executable regular file: {resolved}",
                hint=f"Run 'chmod +x {resolved}' and verify it is a valid binary.",
            )
        return resolved

    found = find_x86sim_binary(paths)
    if found is None:
        raw_env_bin = os.environ.get(SIMBOX_X86SIM_BIN_ENV, "").strip()
        if raw_env_bin:
            raise HostCheckError(
                f"{SIMBOX_X86SIM_BIN_ENV} points to an invalid or non-executable binary: "
                f"{raw_env_bin!r}",
                hint=(
                    f"Fix or unset {SIMBOX_X86SIM_BIN_ENV}, or install the managed binary with "
                    "'simbox engine install --backend x86sim'."
                ),
            )
        raise HostCheckError(
            "x86sim binary not found",
            hint=(
                "Install it with 'simbox engine install --backend x86sim' or set "
                "SIMBOX_X86SIM_BIN=/path/to/x86sim-*-x86_64.AppImage."
            ),
        )
    return resolve_x86sim_binary(found, paths=paths)


def build_x86sim_argv(binary_path: Path, args: Sequence[str]) -> list[str]:
    """Build safe argv for either a standalone `x86sim` binary or an `.AppImage`."""
    prefix = (
        [str(binary_path), "x86sim"]
        if binary_path.name.lower().endswith(".appimage")
        else [str(binary_path)]
    )
    return [*prefix, *args]


def _is_appimage_fuse_error(stderr: str, stdout: str) -> bool:
    combined = f"{stderr}\n{stdout}".lower()
    return (
        "libfuse.so.2" in combined
        or "appimages require fuse" in combined
        or "cannot mount appimage" in combined
    )


def _build_x86sim_env(
    binary_path: Path,
    env_overrides: Mapping[str, str] | None = None,
) -> dict[str, str]:
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    is_appimage = binary_path.name.lower().endswith(".appimage")
    explicit_extract_env = "APPIMAGE_EXTRACT_AND_RUN" in env or (
        env_overrides is not None and "APPIMAGE_EXTRACT_AND_RUN" in env_overrides
    )
    # Auto-enable extract-and-run for AppImages on FUSE-less / fuse3-only Linux hosts.
    if is_appimage and not explicit_extract_env and not has_usable_fuse():
        env["APPIMAGE_EXTRACT_AND_RUN"] = "1"
    if env_overrides:
        for key, value in env_overrides.items():
            if (
                not isinstance(key, str)
                or not isinstance(value, str)
                or not key
                or "=" in key
                or "\x00" in key
                or "\x00" in value
            ):
                raise HostCheckError(f"Invalid environment override for x86sim: {key!r}")
            env[key] = value
    return env


def _run_x86sim(
    binary_path: Path,
    args: Sequence[str],
    *,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
    allowed_returncodes: frozenset[int] = frozenset({0}),
    cwd: Path | str | None = None,
) -> subprocess.CompletedProcess[str]:
    clean_timeout = _validate_timeout(timeout)
    clean_cwd: str | None = (
        str(_validate_path(cwd, "working directory").absolute()) if cwd is not None else None
    )
    argv = build_x86sim_argv(binary_path, args)
    is_appimage = binary_path.name.lower().endswith(".appimage")
    explicit_extract_env = "APPIMAGE_EXTRACT_AND_RUN" in os.environ or (
        env_overrides is not None and "APPIMAGE_EXTRACT_AND_RUN" in env_overrides
    )
    env = _build_x86sim_env(binary_path, env_overrides)

    def _exec_once(run_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        run_kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": clean_timeout,
            "env": run_env,
            "check": False,
        }
        if clean_cwd is not None:
            run_kwargs["cwd"] = clean_cwd
        try:
            return subprocess.run(argv, **run_kwargs)
        except subprocess.TimeoutExpired as exc:
            raise SubprocessError(
                f"x86sim command timed out after {clean_timeout:.1f}s: {' '.join(args)}",
                cmd=argv,
                hint="Verify host load and that no x86sim daemon is wedged.",
            ) from exc
        except OSError as exc:
            raise SubprocessError(
                f"Failed to execute x86sim ({binary_path}): {exc}",
                cmd=argv,
                hint=(
                    "Verify executable permissions and FUSE/libfuse2 support "
                    "(or set APPIMAGE_EXTRACT_AND_RUN=1)."
                ),
            ) from exc

    proc = _exec_once(env)
    if (
        is_appimage
        and proc.returncode not in allowed_returncodes
        and not explicit_extract_env
        and env.get("APPIMAGE_EXTRACT_AND_RUN") != "1"
        and _is_appimage_fuse_error(proc.stderr, proc.stdout)
    ):
        retry_env = dict(env)
        retry_env["APPIMAGE_EXTRACT_AND_RUN"] = "1"
        proc = _exec_once(retry_env)

    if len(proc.stdout) > _MAX_OUTPUT_CHARS or len(proc.stderr) > _MAX_OUTPUT_CHARS:
        raise HostCheckError(
            f"x86sim command output exceeded {_MAX_OUTPUT_CHARS} characters: {' '.join(args)}"
        )

    if proc.returncode not in allowed_returncodes:
        stderr_snippet = (proc.stderr.strip() or proc.stdout.strip())[:500]
        hint = (
            "Install libfuse2 or run with APPIMAGE_EXTRACT_AND_RUN=1."
            if is_appimage and _is_appimage_fuse_error(proc.stderr, proc.stdout)
            else ""
        )
        raise SubprocessError(
            f"x86sim {' '.join(args)} failed with exit code {proc.returncode}"
            + (f": {stderr_snippet}" if stderr_snippet else ""),
            cmd=argv,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            hint=hint,
        )
    return proc


def _run_x86sim_interactive(
    binary_path: Path,
    args: Sequence[str],
    *,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
    allowed_returncodes: frozenset[int] = frozenset({0}),
    cwd: Path | str | None = None,
) -> subprocess.CompletedProcess[Any]:
    """Run an interactive x86sim command with inherited stdio (TTY prompts / LLDB)."""
    clean_timeout = _validate_timeout(timeout)
    clean_cwd: str | None = (
        str(_validate_path(cwd, "working directory").absolute()) if cwd is not None else None
    )
    argv = build_x86sim_argv(binary_path, args)
    is_appimage = binary_path.name.lower().endswith(".appimage")
    explicit_extract_env = "APPIMAGE_EXTRACT_AND_RUN" in os.environ or (
        env_overrides is not None and "APPIMAGE_EXTRACT_AND_RUN" in env_overrides
    )
    env = _build_x86sim_env(binary_path, env_overrides)
    if is_appimage and not explicit_extract_env:
        # Interactive runs inherit terminal stdio and cannot inspect stderr for FUSE fallback;
        # enable extract-and-run by default for AppImages unless explicitly overridden.
        env["APPIMAGE_EXTRACT_AND_RUN"] = "1"
    run_kwargs: dict[str, Any] = {
        "timeout": clean_timeout,
        "env": env,
        "check": False,
    }
    if clean_cwd is not None:
        run_kwargs["cwd"] = clean_cwd
    try:
        proc = subprocess.run(argv, **run_kwargs)
    except KeyboardInterrupt:
        sigint_rc = -int(getattr(signal, "SIGINT", 2))
        return subprocess.CompletedProcess(argv, sigint_rc)
    except subprocess.TimeoutExpired as exc:
        raise SubprocessError(
            f"x86sim command timed out after {clean_timeout:.1f}s: {' '.join(args)}",
            cmd=argv,
            hint="Verify host load and that no interactive prompt stalled.",
        ) from exc
    except OSError as exc:
        raise SubprocessError(
            f"Failed to execute x86sim ({binary_path}): {exc}",
            cmd=argv,
            hint=(
                "Verify executable permissions and FUSE/libfuse2 support "
                "(or set APPIMAGE_EXTRACT_AND_RUN=1)."
            ),
        ) from exc

    sigint_rc = -int(getattr(signal, "SIGINT", 2))
    effective_allowed = allowed_returncodes | {130, sigint_rc}
    if proc.returncode not in effective_allowed:
        raise SubprocessError(
            f"x86sim {' '.join(args)} failed with exit code {proc.returncode}",
            cmd=argv,
            returncode=proc.returncode,
        )
    return proc


def _verify_elf64_x86_64(file_path: Path) -> None:
    """Verify downloaded AppImage has a complete, structurally valid 64-bit x86-64 ELF header."""
    try:
        with file_path.open("rb") as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise EngineInstallError(
                    f"Downloaded file {file_path.name} is not a regular file",
                    hint="Verify the release asset is a Linux x86-64 AppImage.",
                )
            hdr = handle.read(_ELF64_EHDR_SIZE)
    except EngineInstallError:
        raise
    except OSError as exc:
        raise EngineInstallError(f"Failed to read downloaded binary header: {exc}") from exc

    if st.st_size < _ELF64_EHDR_SIZE or len(hdr) < _ELF64_EHDR_SIZE or hdr[:4] != _ELF_MAGIC:
        raise EngineInstallError(
            f"Downloaded file {file_path.name} is not a valid ELF64 executable "
            "(complete 64-byte header required)",
            hint="Verify the release asset is a complete Linux x86-64 AppImage.",
        )
    ei_class = hdr[4]
    ei_data = hdr[5]
    ei_version = hdr[6]
    if ei_class != _ELFCLASS64 or ei_data != _ELFDATA2LSB or ei_version != _EV_CURRENT:
        raise EngineInstallError(
            f"Downloaded file {file_path.name} is not a 64-bit little-endian ELF binary"
        )
    (
        e_type,
        e_machine,
        e_version,
        _e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        _e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", hdr, 16)
    if e_type not in (_ET_EXEC, _ET_DYN):
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has unexpected ELF type {e_type} "
            "(expected ET_EXEC or ET_DYN)"
        )
    if e_machine != _EM_X86_64:
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has unexpected ELF machine {e_machine} "
            f"(expected x86-64 / {_EM_X86_64})"
        )
    if e_version != _EV_CURRENT:
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has invalid ELF version {e_version}"
        )
    if e_ehsize < _ELF64_EHDR_SIZE or e_ehsize > st.st_size:
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has truncated or invalid ELF header size {e_ehsize}"
        )
    if (
        e_phnum == 0
        or e_phentsize < _ELF64_PHDR_MIN_SIZE
        or e_phoff < _ELF64_EHDR_SIZE
        or e_phoff + e_phnum * e_phentsize > st.st_size
    ):
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has truncated or invalid ELF program header table"
        )
    if e_shnum > 0 and (
        e_shentsize < _ELF64_SHDR_MIN_SIZE
        or e_shoff < _ELF64_EHDR_SIZE
        or e_shoff + e_shnum * e_shentsize > st.st_size
    ):
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has truncated or invalid ELF section header table"
        )


def _extract_x86sim_release_assets(
    release: dict[str, Any],
) -> tuple[X86SimReleaseAsset | None, X86SimReleaseAsset | None]:
    raw_assets = release.get("assets")
    if not isinstance(raw_assets, list):
        return None, None
    appimage_asset: X86SimReleaseAsset | None = None
    checksums_asset: X86SimReleaseAsset | None = None
    for asset in raw_assets:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name", ""))
        url = str(asset.get("browser_download_url", ""))
        raw_size = asset.get("size", 0)
        size = 0 if isinstance(raw_size, bool) or not isinstance(raw_size, int) else raw_size
        if not name or not url:
            continue
        if name.startswith("x86sim-") and name.endswith("-x86_64.AppImage"):
            appimage_asset = X86SimReleaseAsset(name=name, download_url=url, size=size)
        elif name == "SHA256SUMS":
            checksums_asset = X86SimReleaseAsset(name=name, download_url=url, size=size)
    return appimage_asset, checksums_asset


def select_x86sim_release(
    releases: list[dict[str, Any]],
    tag: str | None = None,
    *,
    include_prerelease: bool = False,
) -> X86SimReleaseInfo:
    """Select the requested tag or newest x86sim x86_64 AppImage release with SHA256SUMS."""
    from simbox.engine import _validate_safe_segment

    if not releases:
        raise EngineInstallError("No releases returned from x86sim GitHub API")

    def _build(
        rel: dict[str, Any],
        rel_tag: str,
        app: X86SimReleaseAsset,
        sums: X86SimReleaseAsset,
    ) -> X86SimReleaseInfo:
        version = rel_tag.lstrip("v") or rel_tag
        _validate_safe_segment(version, label="x86sim release version")
        _validate_safe_segment(app.name, label="x86sim AppImage filename")
        return X86SimReleaseInfo(
            tag=rel_tag,
            version=version,
            name=str(rel.get("name") or rel_tag),
            appimage_asset=app,
            checksums_asset=sums,
            published_at=str(rel.get("published_at") or ""),
        )

    if tag is not None:
        for release in releases:
            if not isinstance(release, dict):
                continue
            if release.get("tag_name") == tag:
                app_asset, sums_asset = _extract_x86sim_release_assets(release)
                if app_asset is None or sums_asset is None:
                    raise EngineInstallError(
                        f"x86sim release {tag!r} is missing x86sim-*-x86_64.AppImage or SHA256SUMS"
                    )
                return _build(release, tag, app_asset, sums_asset)
        raise EngineInstallError(f"x86sim release tag {tag!r} not found")

    candidates: list[X86SimReleaseInfo] = []
    skipped_prerelease = False
    for release in releases:
        if not isinstance(release, dict):
            continue
        if release.get("draft"):
            continue
        rel_tag = str(release.get("tag_name") or "").strip()
        if not rel_tag:
            continue
        app_asset, sums_asset = _extract_x86sim_release_assets(release)
        if app_asset is None or sums_asset is None:
            continue
        if release.get("prerelease") and not include_prerelease:
            skipped_prerelease = True
            continue
        candidates.append(_build(release, rel_tag, app_asset, sums_asset))

    if not candidates:
        if skipped_prerelease and not include_prerelease:
            raise EngineInstallError(
                "No stable x86sim release found (only pre-releases matched).",
                hint="Pass --prerelease or --tag <TAG> to install a specific release.",
            )
        raise EngineInstallError(
            "No published x86sim release found with x86sim-*-x86_64.AppImage and SHA256SUMS."
        )

    candidates.sort(key=lambda item: item.published_at or "", reverse=True)
    return candidates[0]


def _fetch_x86sim_releases(
    *,
    tag: str | None = None,
    timeout: float = 30.0,
    include_prerelease: bool = False,
) -> list[dict[str, Any]]:
    import http.client
    import urllib.error
    import urllib.parse
    import urllib.request

    from simbox.engine import (
        _ALLOWED_API_HOSTS,
        MAX_RELEASES_JSON_BYTES,
        USER_AGENT,
        _build_url_opener,
        _read_bounded_stream,
        _validate_https_url,
        _validate_safe_segment,
    )

    clean_timeout = _validate_timeout(timeout)
    opener = _build_url_opener(_ALLOWED_API_HOSTS)
    deadline = time.monotonic() + clean_timeout

    def _fetch_json(url: str) -> Any:
        _validate_https_url(url, allowed_hosts=_ALLOWED_API_HOSTS)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise EngineInstallError(
                f"Timed out querying x86sim GitHub releases after {clean_timeout:.1f}s",
                hint="Retry or pass --tag <TAG>.",
            )
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": USER_AGENT,
            },
        )
        try:
            with opener.open(req, timeout=remaining) as resp:
                raw = _read_bounded_stream(
                    resp,
                    max_bytes=MAX_RELEASES_JSON_BYTES,
                    deadline=deadline,
                    url=url,
                )
        except EngineInstallError:
            raise
        except urllib.error.HTTPError as exc:
            raise EngineInstallError(
                f"GitHub API request for x86sim failed with HTTP {exc.code}: {exc.reason}",
                hint="Verify network connectivity or pass --tag <TAG>.",
            ) from exc
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
            UnicodeDecodeError,
            ValueError,
        ) as exc:
            raise EngineInstallError(
                f"Failed to query x86sim GitHub releases: {exc}",
                hint="Check internet connectivity and TLS certificates.",
            ) from exc
        try:
            return _strict_json_loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise EngineInstallError(f"Invalid JSON returned by x86sim GitHub API: {exc}") from exc

    if tag is not None:
        clean_tag = _validate_safe_segment(tag, label="release tag")
        url = f"{X86SIM_RELEASES_API}/tags/{urllib.parse.quote(clean_tag, safe='')}"
        data = _fetch_json(url)
        if not isinstance(data, dict):
            raise EngineInstallError("Unexpected GitHub release object for pinned x86sim tag")
        return [data]

    per_page = 30
    collected: list[dict[str, Any]] = []
    for page in range(1, _MAX_RELEASE_PAGES + 1):
        url = f"{X86SIM_RELEASES_API}?per_page={per_page}&page={page}"
        data = _fetch_json(url)
        if not isinstance(data, list):
            raise EngineInstallError("Unexpected GitHub releases list payload for x86sim")
        page_entries = [entry for entry in data if isinstance(entry, dict)]
        collected.extend(page_entries)
        has_eligible = False
        for rel in page_entries:
            if rel.get("draft"):
                continue
            if not include_prerelease and rel.get("prerelease"):
                continue
            app_asset, sums_asset = _extract_x86sim_release_assets(rel)
            if app_asset is not None and sums_asset is not None:
                has_eligible = True
                break
        if has_eligible or len(data) < per_page:
            break
    return collected


def _download_x86sim_file(
    url: str,
    dest: Path,
    *,
    max_bytes: int,
    timeout: float,
) -> Path:
    import http.client
    import urllib.error
    import urllib.request

    from simbox.engine import (
        _ALLOWED_DOWNLOAD_HOSTS,
        USER_AGENT,
        _build_url_opener,
        _read_bounded_stream,
        _validate_https_url,
    )

    clean_timeout = _validate_timeout(timeout)
    _validate_https_url(url, allowed_hosts=_ALLOWED_DOWNLOAD_HOSTS)
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to prepare download directory {dest.parent}: {exc}"
        ) from exc
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    opener = _build_url_opener(_ALLOWED_DOWNLOAD_HOSTS)
    deadline = time.monotonic() + clean_timeout
    completed = False
    try:
        with opener.open(req, timeout=min(clean_timeout, 60.0)) as resp, dest.open("wb") as sink:
            _read_bounded_stream(
                resp,
                max_bytes=max_bytes,
                deadline=deadline,
                url=url,
                sink=sink,
            )
            sink.flush()
            os.fsync(sink.fileno())
        completed = True
        return dest
    except EngineInstallError:
        raise
    except urllib.error.HTTPError as exc:
        raise EngineInstallError(
            f"Failed to download {url} (HTTP {exc.code}: {exc.reason})"
        ) from exc
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        OSError,
        UnicodeDecodeError,
        ValueError,
    ) as exc:
        raise EngineInstallError(f"Failed to download {url}: {exc}") from exc
    finally:
        if not completed:
            with contextlib.suppress(OSError):
                dest.unlink(missing_ok=True)


def _read_bounded_manifest_json(path: Path) -> dict[str, Any]:
    """Read a small regular JSON manifest with O_NOFOLLOW|O_NONBLOCK and a strict size cap."""
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(path, open_flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_MANIFEST_BYTES:
            return {}
        chunks: list[bytes] = []
        total = 0
        while total <= _MAX_MANIFEST_BYTES:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_MANIFEST_BYTES:
                return {}
            chunks.append(chunk)
        raw = b"".join(chunks)
        parsed = _strict_json_loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return {}
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


@contextlib.contextmanager
def _x86sim_install_lock(x86sim_dir: Path) -> Iterator[None]:
    """Serialize concurrent x86sim installations under SIMBOX_HOME/engine/x86sim."""
    lock_path = x86sim_dir / ".install.lock"
    open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = -1
    locked = False
    try:
        try:
            x86sim_dir.mkdir(parents=True, exist_ok=True)
            fd = os.open(lock_path, open_flags, 0o600)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise EngineInstallError(
                    f"x86sim install lock path is not a regular file: {lock_path}"
                )
            fcntl.flock(fd, fcntl.LOCK_EX)
            locked = True
        except EngineInstallError:
            raise
        except OSError as exc:
            raise EngineInstallError(
                f"Failed to acquire x86sim install lock {lock_path}: {exc}"
            ) from exc
        yield
    finally:
        if fd >= 0:
            try:
                if locked:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)


def _atomic_swap_symlink(link_path: Path, target: Path) -> None:
    try:
        link_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to prepare symlink parent {link_path.parent}: {exc}"
        ) from exc
    tmp_link = link_path.parent / f".{link_path.name}.{secrets.token_hex(6)}.tmp"
    try:
        os.symlink(str(target), tmp_link)
        os.replace(tmp_link, link_path)
        _fsync_dir(link_path.parent)
    except OSError as exc:
        with contextlib.suppress(OSError):
            tmp_link.unlink(missing_ok=True)
        raise EngineInstallError(
            f"Failed to activate symlink {link_path} -> {target}: {exc}"
        ) from exc


def get_x86sim_status(paths: SimboxPaths | None = None) -> X86SimInstallStatus:
    """Inspect managed or system x86sim installation status without making network calls."""
    resolved_paths = paths or SimboxPaths()
    supported, host_note, hint = check_x86sim_host_supported()
    note = host_note if supported else f"{host_note}. {hint}"

    binary = find_x86sim_binary(resolved_paths)
    manifest_path = resolved_paths.x86sim_manifest_file

    if binary is None:
        return X86SimInstallStatus(
            installed=False,
            binary_path=None,
            host_supported=supported,
            host_note=note,
        )

    managed_root = resolved_paths.x86sim_dir
    is_managed = False
    resolved_binary: Path | None = None
    try:
        resolved_binary = binary.resolve(strict=True)
        is_managed = resolved_binary.is_relative_to(managed_root.resolve())
    except (OSError, RuntimeError):
        is_managed = False

    if is_managed and resolved_binary is not None:
        # Bind metadata strictly to the resolved release directory of the selected binary.
        selected_manifest_path = resolved_binary.parent / "install-manifest.json"
        manifest = _read_bounded_manifest_json(selected_manifest_path)
        effective_manifest_path: Path | None = (
            selected_manifest_path if selected_manifest_path.is_file() else None
        )
        is_current_target = False
        try:
            if resolved_paths.x86sim_current_link.exists():
                is_current_target = (
                    resolved_paths.x86sim_current_link.resolve(strict=True)
                    == resolved_binary.parent
                )
        except (OSError, RuntimeError):
            is_current_target = False

        if not manifest and is_current_target:
            manifest = _read_bounded_manifest_json(manifest_path)
            if manifest and manifest_path.is_file():
                effective_manifest_path = manifest_path
        elif manifest and is_current_target and manifest_path.is_file():
            effective_manifest_path = manifest_path

        if manifest:
            return X86SimInstallStatus(
                installed=True,
                binary_path=binary,
                version=str(manifest.get("version")) if manifest.get("version") else None,
                tag=str(manifest.get("tag")) if manifest.get("tag") else None,
                source=str(manifest.get("source")) if manifest.get("source") else "github-release",
                sha256=str(manifest.get("sha256")) if manifest.get("sha256") else None,
                installed_at=(
                    str(manifest.get("installed_at")) if manifest.get("installed_at") else None
                ),
                manifest_path=effective_manifest_path,
                host_supported=supported,
                host_note=note,
            )

    return X86SimInstallStatus(
        installed=True,
        binary_path=binary,
        source="system",
        manifest_path=None,
        host_supported=supported,
        host_note=note,
    )


def install_x86sim(
    paths: SimboxPaths,
    *,
    tag: str | None = None,
    force: bool = False,
    include_prerelease: bool = False,
    timeout: float = 600.0,
) -> X86SimInstallStatus:
    """Download, SHA-256 verify, and atomically activate a pinned x86sim AppImage release."""
    from simbox.engine import (
        MAX_CHECKSUMS_BYTES,
        _remove_path_force,
        _try_atomic_dir_exchange,
        parse_sha256sums,
        verify_sha256,
    )

    clean_timeout = _validate_timeout(timeout)
    supported, reason, hint = check_x86sim_host_supported()
    if not supported:
        raise EngineInstallError(reason, hint=hint)

    try:
        paths.ensure_dirs()
        paths.x86sim_releases_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to prepare x86sim install directory {paths.x86sim_releases_dir}: {exc}"
        ) from exc

    with _x86sim_install_lock(paths.x86sim_dir):
        try:
            usage = shutil.disk_usage(paths.x86sim_releases_dir)
        except OSError as exc:
            raise EngineInstallError(f"Failed to inspect free disk space: {exc}") from exc
        if usage.free < MIN_X86SIM_INSTALL_FREE_BYTES:
            raise DiskSpaceError(
                f"Insufficient free disk space for x86sim install in {paths.x86sim_releases_dir} "
                f"({usage.free / (1024**3):.2f} GiB free, need >= 1.00 GiB)",
                path=paths.x86sim_releases_dir,
                required_bytes=MIN_X86SIM_INSTALL_FREE_BYTES,
                available_bytes=usage.free,
                hint="Free at least 1 GiB in SIMBOX_HOME before installing x86sim.",
            )

        releases = _fetch_x86sim_releases(
            tag=tag,
            timeout=min(clean_timeout, 60.0),
            include_prerelease=include_prerelease,
        )
        selected = select_x86sim_release(releases, tag=tag, include_prerelease=include_prerelease)

        releases_root = paths.x86sim_releases_dir
        release_dir = releases_root / selected.version
        try:
            resolved_releases_root = releases_root.resolve(strict=True)
            resolved_release_parent = release_dir.parent.resolve(strict=True)
            if (
                release_dir.parent != releases_root
                or resolved_release_parent != resolved_releases_root
                or not (resolved_releases_root / selected.version).is_relative_to(
                    resolved_releases_root
                )
            ):
                raise EngineInstallError(
                    f"Refusing x86sim release path outside {releases_root}: {release_dir}"
                )
        except EngineInstallError:
            raise
        except (OSError, RuntimeError) as exc:
            raise EngineInstallError(
                f"Failed to validate x86sim release directory {release_dir}: {exc}"
            ) from exc

        installed_appimage = release_dir / "x86sim.AppImage"
        # Check reuse strictly against the managed `current` target, independent of
        # SIMBOX_X86SIM_BIN or PATH discovery overrides.
        if not force and installed_appimage.is_file() and os.access(installed_appimage, os.X_OK):
            managed_current_points_here = False
            try:
                if paths.x86sim_current_link.exists():
                    managed_current_points_here = paths.x86sim_current_link.resolve(
                        strict=True
                    ) == release_dir.resolve(strict=True)
            except (OSError, RuntimeError):
                managed_current_points_here = False
            release_manifest = _read_bounded_manifest_json(release_dir / "install-manifest.json")
            if managed_current_points_here and release_manifest.get("tag") == selected.tag:
                return X86SimInstallStatus(
                    installed=True,
                    binary_path=paths.x86sim_current_link / "x86sim.AppImage",
                    version=(
                        str(release_manifest.get("version"))
                        if release_manifest.get("version")
                        else selected.version
                    ),
                    tag=selected.tag,
                    source=(
                        str(release_manifest.get("source"))
                        if release_manifest.get("source")
                        else "github-release"
                    ),
                    sha256=(
                        str(release_manifest.get("sha256"))
                        if release_manifest.get("sha256")
                        else None
                    ),
                    installed_at=(
                        str(release_manifest.get("installed_at"))
                        if release_manifest.get("installed_at")
                        else None
                    ),
                    manifest_path=(
                        paths.x86sim_manifest_file
                        if paths.x86sim_manifest_file.is_file()
                        else release_dir / "install-manifest.json"
                    ),
                    host_supported=True,
                    host_note=reason,
                )

        try:
            stage_dir: Path | None = Path(
                tempfile.mkdtemp(prefix=".simbox-x86sim-", dir=releases_root)
            )
        except OSError as exc:
            raise EngineInstallError(
                f"Failed to create x86sim staging directory in {releases_root}: {exc}"
            ) from exc

        backup_dir: Path | None = None
        failed_dir: Path | None = None
        preserve_backup = False
        try:
            assert stage_dir is not None
            sums_path = stage_dir / "SHA256SUMS"
            _download_x86sim_file(
                selected.checksums_asset.download_url,
                sums_path,
                max_bytes=MAX_CHECKSUMS_BYTES,
                timeout=min(clean_timeout, 60.0),
            )
            try:
                checksums = parse_sha256sums(sums_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError) as exc:
                raise EngineInstallError(f"Failed to read downloaded SHA256SUMS: {exc}") from exc

            expected_sha = checksums.get(selected.appimage_asset.name)
            if not expected_sha:
                raise EngineInstallError(
                    f"SHA256SUMS does not contain checksum for {selected.appimage_asset.name!r}"
                )

            staged_appimage = stage_dir / "x86sim.AppImage"
            _download_x86sim_file(
                selected.appimage_asset.download_url,
                staged_appimage,
                max_bytes=MAX_X86SIM_APPIMAGE_BYTES,
                timeout=clean_timeout,
            )
            actual_sha = verify_sha256(staged_appimage, expected_sha)
            _verify_elf64_x86_64(staged_appimage)
            try:
                os.chmod(staged_appimage, 0o755)
            except OSError as exc:
                raise EngineInstallError(
                    f"Failed to mark staged x86sim binary executable: {exc}"
                ) from exc

            now_iso = datetime.now(UTC).isoformat()
            manifest_payload = {
                "backend": "x86sim",
                "tag": selected.tag,
                "version": selected.version,
                "asset_name": selected.appimage_asset.name,
                "source": "github-release",
                "sha256": actual_sha,
                "installed_at": now_iso,
            }
            try:
                atomic_write_json(stage_dir / "install-manifest.json", manifest_payload)
            except OSError as exc:
                raise EngineInstallError(
                    f"Failed to write staged x86sim release manifest: {exc}"
                ) from exc

            prev_link_target: str | None = None
            had_prev_link = os.path.lexists(paths.x86sim_current_link)
            if had_prev_link and paths.x86sim_current_link.is_symlink():
                with contextlib.suppress(OSError):
                    prev_link_target = os.readlink(paths.x86sim_current_link)
            prev_manifest = _read_bounded_manifest_json(paths.x86sim_manifest_file)

            had_existing = os.path.lexists(release_dir)
            exchanged = False
            link_updated = False
            manifest_updated = False
            try:
                if had_existing:
                    if release_dir.is_dir() and not release_dir.is_symlink():
                        exchanged = _try_atomic_dir_exchange(stage_dir, release_dir)
                    if exchanged:
                        # stage_dir now holds the previous release_dir contents.
                        backup_dir = stage_dir
                    else:
                        backup_dir = releases_root / (
                            f".{release_dir.name}.bak-{secrets.token_hex(4)}"
                        )
                        os.rename(release_dir, backup_dir)

                if not exchanged:
                    os.rename(stage_dir, release_dir)
                    stage_dir = None
                _fsync_dir(releases_root)

                # Publish a link-parent-relative target so relative SIMBOX_HOME paths work.
                link_target = Path("releases") / release_dir.name
                _atomic_swap_symlink(paths.x86sim_current_link, link_target)
                link_updated = True

                try:
                    atomic_write_json(paths.x86sim_manifest_file, manifest_payload)
                    manifest_updated = True
                except OSError as exc:
                    raise EngineInstallError(
                        f"Failed to write x86sim manifest {paths.x86sim_manifest_file}: {exc}"
                    ) from exc
            except BaseException as exc:
                if manifest_updated:
                    if prev_manifest:
                        with contextlib.suppress(OSError):
                            atomic_write_json(paths.x86sim_manifest_file, prev_manifest)
                    else:
                        with contextlib.suppress(OSError):
                            paths.x86sim_manifest_file.unlink(missing_ok=True)
                link_restored = True
                link_restore_err: Exception | None = None
                if link_updated:
                    link_restored = False
                    if prev_link_target is not None:
                        try:
                            _atomic_swap_symlink(paths.x86sim_current_link, Path(prev_link_target))
                            link_restored = True
                        except (EngineInstallError, OSError) as restore_link_exc:
                            link_restore_err = restore_link_exc
                    elif not had_prev_link:
                        try:
                            paths.x86sim_current_link.unlink(missing_ok=True)
                            link_restored = True
                        except OSError as restore_link_exc:
                            link_restore_err = restore_link_exc
                    else:
                        # Previous entry existed as a non-symlink; cannot safely restore it.
                        link_restore_err = OSError("previous current entry was not a symlink")

                if not link_restored:
                    # Never remove release_dir while `current` still points to it; retain both.
                    preserved_backup_path = backup_dir
                    preserve_backup = True
                    backup_dir = None
                    if exchanged:
                        stage_dir = None
                    recovery_note = (
                        f"previous release preserved at {preserved_backup_path}; "
                        if preserved_backup_path is not None
                        else ""
                    )
                    raise EngineInstallError(
                        f"x86sim activation failed ({exc}) and restoring "
                        f"{paths.x86sim_current_link} failed ({link_restore_err}); "
                        f"{recovery_note}active link still points to {release_dir}"
                    ) from exc

                if backup_dir is not None and os.path.lexists(backup_dir):
                    restored = False
                    if (
                        exchanged
                        and os.path.lexists(release_dir)
                        and release_dir.is_dir()
                        and not release_dir.is_symlink()
                    ):
                        restored = _try_atomic_dir_exchange(backup_dir, release_dir)
                    if not restored:
                        if os.path.lexists(release_dir):
                            failed_dir = releases_root / (
                                f".{release_dir.name}.failed-{secrets.token_hex(4)}"
                            )
                            try:
                                os.rename(release_dir, failed_dir)
                            except OSError:
                                with contextlib.suppress(OSError):
                                    _remove_path_force(release_dir)
                        try:
                            os.rename(backup_dir, release_dir)
                        except OSError as restore_exc:
                            preserved_path = backup_dir
                            preserve_backup = True
                            backup_dir = None
                            if exchanged:
                                stage_dir = None
                            raise EngineInstallError(
                                f"x86sim activation failed ({exc}) and rollback restore failed "
                                f"({restore_exc}); previous installation preserved at "
                                f"{preserved_path}"
                            ) from exc
                    else:
                        failed_dir = backup_dir
                        stage_dir = None
                    backup_dir = None
                elif not had_existing and os.path.lexists(release_dir):
                    failed_dir = releases_root / (
                        f".{release_dir.name}.failed-{secrets.token_hex(4)}"
                    )
                    try:
                        os.rename(release_dir, failed_dir)
                    except OSError:
                        with contextlib.suppress(OSError):
                            _remove_path_force(release_dir)
                if isinstance(exc, OSError):
                    raise EngineInstallError(f"Failed to activate x86sim release: {exc}") from exc
                raise

            return X86SimInstallStatus(
                installed=True,
                binary_path=paths.x86sim_current_link / "x86sim.AppImage",
                version=selected.version,
                tag=selected.tag,
                source="github-release",
                sha256=actual_sha,
                installed_at=now_iso,
                manifest_path=paths.x86sim_manifest_file,
                host_supported=True,
                host_note=reason,
            )
        finally:
            if not preserve_backup and backup_dir is not None and os.path.lexists(backup_dir):
                with contextlib.suppress(OSError):
                    _remove_path_force(backup_dir)
            if failed_dir is not None and os.path.lexists(failed_dir):
                with contextlib.suppress(OSError):
                    _remove_path_force(failed_dir)
            if not preserve_backup and stage_dir is not None and os.path.lexists(stage_dir):
                with contextlib.suppress(OSError):
                    _remove_path_force(stage_dir)


def parse_x86sim_check_json(
    raw_json: str,
    *,
    binary_path: Path | None = None,
) -> X86SimReadiness:
    """Parse `x86sim check --json` into a validated `X86SimReadiness` summary."""
    try:
        doc = _strict_json_loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim check JSON: {exc}") from exc

    if not isinstance(doc, dict):
        raise HostCheckError("x86sim check JSON root must be an object")

    schema = _coerce_non_neg_int(doc.get("schema"))
    if schema != 1:
        raise HostCheckError(f"Unsupported x86sim check JSON schema: {doc.get('schema')!r}")

    raw_ready = doc.get("ready")
    if not isinstance(raw_ready, bool):
        raise HostCheckError(f"Invalid 'ready' field in x86sim check JSON: {raw_ready!r}")

    raw_checks = doc.get("checks")
    if not isinstance(raw_checks, list):
        raise HostCheckError("x86sim check JSON is missing 'checks' list")

    items: list[X86SimCheckItem] = []
    for entry in raw_checks:
        if not isinstance(entry, dict):
            raise HostCheckError("Invalid non-object check entry in x86sim check JSON")
        name = entry.get("name")
        level = entry.get("level")
        detail = entry.get("detail")
        fix = entry.get("fix", "")
        if not isinstance(name, str) or not name.strip():
            raise HostCheckError(f"Missing check name in x86sim check JSON: {entry!r}")
        if not isinstance(level, str) or level not in _VALID_CHECK_LEVELS:
            raise HostCheckError(f"Invalid check level {level!r} for {name!r}")
        if not isinstance(detail, str):
            raise HostCheckError(f"Invalid detail for check {name!r}")
        if not isinstance(fix, str):
            fix = ""
        items.append(X86SimCheckItem(name=name, level=level, detail=detail, fix=fix))

    asset_check_names = {"Apple's simulator parts", "Runtimes"}
    missing_assets = tuple(
        item.name for item in items if item.level == "fail" and item.name in asset_check_names
    )
    host_failures = [
        item for item in items if item.level == "fail" and item.name not in asset_check_names
    ]
    host_capable = bool(items) and not host_failures

    udmabuf_shared = any(item.level == "ok" and "udmabuf" in item.detail.lower() for item in items)
    darling_item = next((item for item in items if item.name == "Darling"), None)
    rootless_darling = bool(
        darling_item is not None
        and darling_item.level == "ok"
        and "without root" in darling_item.detail.lower()
    )
    darling_mode = "unknown"
    if darling_item is not None:
        d_low = darling_item.detail.lower()
        if darling_item.level == "fail":
            darling_mode = "unavailable"
        elif "user namespace" in d_low:
            darling_mode = "userns"
        elif "without root" in d_low or "nonroot" in d_low:
            darling_mode = "nonroot"
        elif darling_item.level == "ok":
            darling_mode = "setuid"
        else:
            darling_mode = "unavailable"

    aot_available = any(
        item.name == "Translator" and item.level == "ok" and "aot" in item.detail.lower()
        for item in items
    )
    gpu_item = next((item for item in items if item.name == "GPU for phones"), None)
    gpu_summary = gpu_item.detail if gpu_item is not None else ""

    limits_doc = doc.get("limits")
    can_boot_now = False
    mem_available_mb: int | None = None
    boot_blockers: list[str] = []
    if isinstance(limits_doc, dict):
        raw_can_boot = limits_doc.get("can_boot")
        if isinstance(raw_can_boot, bool):
            can_boot_now = raw_can_boot
        usage = limits_doc.get("usage")
        if isinstance(usage, dict):
            mem_available_mb = _coerce_non_neg_int(usage.get("mem_available_mb"))
        reasons = limits_doc.get("reasons")
        if isinstance(reasons, list):
            boot_blockers = [r for r in reasons if isinstance(r, str) and r.strip()]

    return X86SimReadiness(
        binary_path=binary_path,
        ready=raw_ready,
        host_capable=host_capable,
        udmabuf_shared=udmabuf_shared,
        rootless_darling=rootless_darling,
        aot_available=aot_available,
        can_boot_now=can_boot_now,
        mem_available_mb=mem_available_mb,
        checks=tuple(items),
        missing_assets=missing_assets,
        boot_blockers=tuple(boot_blockers),
        gpu_summary=gpu_summary,
        darling_mode=darling_mode,
    )


def parse_x86sim_gpu_json(raw_json: str) -> X86SimGpuReport:
    """Parse `x86sim gpu --json` (schema v1) into a validated `X86SimGpuReport`."""
    try:
        doc = _strict_json_loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim gpu JSON: {exc}") from exc

    if not isinstance(doc, dict):
        raise HostCheckError("x86sim gpu JSON root must be an object")
    if _coerce_non_neg_int(doc.get("schema")) != 1:
        raise HostCheckError(f"Unsupported x86sim gpu JSON schema: {doc.get('schema')!r}")

    raw_gpus = doc.get("gpus")
    if not isinstance(raw_gpus, list):
        raise HostCheckError("x86sim gpu JSON is missing 'gpus' list")

    gpus: list[X86SimGpu] = []
    for entry in raw_gpus:
        if not isinstance(entry, dict):
            raise HostCheckError("Invalid non-object entry in x86sim gpu JSON")
        idx = _coerce_non_neg_int(entry.get("index"))
        gpu_type = entry.get("type")
        name = entry.get("name")
        if idx is None or not isinstance(gpu_type, str) or not isinstance(name, str) or not name:
            raise HostCheckError(f"Malformed GPU entry in x86sim gpu JSON: {entry!r}")
        if gpu_type not in _VALID_GPU_TYPES:
            gpu_type = "other"
        gpus.append(
            X86SimGpu(
                index=idx,
                gpu_type=gpu_type,
                name=name,
                is_auto=bool(entry.get("auto")) if isinstance(entry.get("auto"), bool) else False,
                device_id=str(entry.get("id") or ""),
                uuid=str(entry.get("uuid") or ""),
                pci=str(entry.get("pci") or ""),
                driver=str(entry.get("driver") or ""),
                usable=(
                    bool(entry.get("usable")) if isinstance(entry.get("usable"), bool) else True
                ),
            )
        )

    return X86SimGpuReport(
        gpus=tuple(gpus),
        phone=str(doc["phone"]) if isinstance(doc.get("phone"), str) else None,
        configured_gpu=str(doc["gpu"]) if isinstance(doc.get("gpu"), str) else None,
        configured_label=str(doc["gpu_label"]) if isinstance(doc.get("gpu_label"), str) else None,
        renders_on=str(doc["renders_on"]) if isinstance(doc.get("renders_on"), str) else None,
        running=bool(doc["running"]) if isinstance(doc.get("running"), bool) else False,
        changed=bool(doc["changed"]) if isinstance(doc.get("changed"), bool) else False,
        needs_restart=(
            bool(doc["needs_restart"]) if isinstance(doc.get("needs_restart"), bool) else False
        ),
        cpu_missing=str(doc["cpu_missing"]) if isinstance(doc.get("cpu_missing"), str) else None,
    )


def parse_x86sim_gpus(text: str) -> list[X86SimGpu]:
    """Parse `x86sim gpu list` text output in strict O(N) time."""
    gpus: list[X86SimGpu] = []
    pending: dict[str, Any] | None = None

    def _flush() -> None:
        nonlocal pending
        if pending is not None:
            dev_id = pending["device_id"]
            uuid_part, pci_part = ("", "")
            if "," in dev_id:
                uuid_part, pci_part = dev_id.split(",", 1)
            gpus.append(
                X86SimGpu(
                    index=pending["index"],
                    gpu_type=pending["gpu_type"],
                    name=pending["name"],
                    is_auto=pending["is_auto"],
                    device_id=dev_id,
                    uuid=uuid_part,
                    pci=pci_part,
                    driver=pending["driver"],
                )
            )
            pending = None

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 2)
        if len(parts) == 3 and _ASCII_UINT_RE.match(parts[0]) and parts[1] in _VALID_GPU_TYPES:
            _flush()
            raw_name = parts[2].strip()
            is_auto = False
            if raw_name.endswith("[auto]"):
                prefix = raw_name[: -len("[auto]")]
                if prefix and prefix[-1].isspace():
                    raw_name = prefix.strip()
                    is_auto = True
            if raw_name:
                pending = {
                    "index": int(parts[0]),
                    "gpu_type": parts[1],
                    "name": raw_name,
                    "is_auto": is_auto,
                    "device_id": "",
                    "driver": "",
                }
            continue
        if pending is not None and stripped.endswith(")"):
            lparen = stripped.find("(")
            if lparen > 0:
                dev_id = stripped[:lparen].strip()
                driver = stripped[lparen + 1 : -1].strip()
                if dev_id and " " not in dev_id and driver:
                    pending["device_id"] = dev_id
                    pending["driver"] = driver
                    _flush()
    _flush()
    return gpus


def parse_x86sim_device_models(text: str) -> list[X86SimDeviceModel]:
    """Parse `x86sim device models` tabular output in strict O(N) time."""
    models: list[X86SimDeviceModel] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or "@" not in line or "," not in line:
            continue
        tokens = line.split()
        scale_idx = -1
        scale_val = 0
        for idx in range(len(tokens) - 1, 1, -1):
            m_scale = _SCALE_RE.match(tokens[idx])
            if m_scale:
                scale_idx = idx
                scale_val = int(m_scale.group(1))
                break
        if scale_idx < 3:
            continue
        resolution = tokens[scale_idx - 1]
        identifier = tokens[scale_idx - 2]
        if not _RESOLUTION_RE.match(resolution) or not _DEVICE_ID_RE.match(identifier):
            continue
        name = " ".join(tokens[: scale_idx - 2]).strip()
        if not name:
            continue
        platform_name = tokens[scale_idx + 1] if scale_idx + 1 < len(tokens) else "iOS"
        models.append(
            X86SimDeviceModel(
                name=name,
                identifier=identifier,
                resolution=resolution,
                scale=scale_val,
                platform=platform_name,
            )
        )
    return models


def parse_x86sim_runtimes_json(raw_json: str) -> list[X86SimRuntime]:
    """Parse `x86sim runtime list [platform] --json` (schema v1)."""
    try:
        doc = _strict_json_loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim runtime list JSON: {exc}") from exc
    if not isinstance(doc, dict) or _coerce_non_neg_int(doc.get("schema")) != 1:
        raise HostCheckError("Unsupported x86sim runtime list JSON schema")
    rows = doc.get("runtimes")
    if not isinstance(rows, list):
        raise HostCheckError("x86sim runtime list JSON is missing 'runtimes' array")
    runtimes: list[X86SimRuntime] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        build = row.get("build")
        name = row.get("name")
        size_gb = _coerce_finite_float(row.get("gb"))
        if (
            not isinstance(build, str)
            or not _BUILD_ID_RE.match(build)
            or not isinstance(name, str)
            or not name.strip()
            or size_gb is None
            or size_gb <= 0.0
        ):
            continue
        runtimes.append(
            X86SimRuntime(
                build=build,
                name=name.strip(),
                size_gb=size_gb,
                version=str(row.get("version") or ""),
                platform=str(row.get("platform") or "ios"),
                beta=bool(row.get("beta")) if isinstance(row.get("beta"), bool) else False,
                alt_of=str(row.get("alt_of") or ""),
                downloaded=(
                    bool(row.get("downloaded"))
                    if isinstance(row.get("downloaded"), bool)
                    else False
                ),
            )
        )
    return runtimes


def parse_x86sim_runtimes(text: str) -> list[X86SimRuntime]:
    """Parse `x86sim runtime list [platform]` tabular output in strict O(N) time."""
    runtimes: list[X86SimRuntime] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        tokens = line.split()
        if len(tokens) < 4:
            continue
        build = tokens[0]
        unit = tokens[-1]
        size_tok = tokens[-2]
        if (
            not _BUILD_ID_RE.match(build)
            or unit not in _VALID_SIZE_UNITS
            or not _ASCII_FLOAT_RE.match(size_tok)
        ):
            continue
        val = _coerce_finite_float(float(size_tok))
        if val is None or val <= 0.0:
            continue
        name = " ".join(tokens[1:-2]).strip()
        if not name:
            continue
        size_gb = round(val / 1024.0, 3) if unit in ("MB", "MiB") else val
        runtimes.append(
            X86SimRuntime(
                build=build,
                name=name,
                size_gb=size_gb,
            )
        )
    return runtimes


def parse_x86sim_devices_json(raw_json: str) -> list[X86SimDevice]:
    """Parse `x86sim device list --json` (schema v1) into structured `X86SimDevice` items."""
    try:
        doc = _strict_json_loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim device list JSON: {exc}") from exc
    if not isinstance(doc, dict) or _coerce_non_neg_int(doc.get("schema")) != 1:
        raise HostCheckError("Unsupported x86sim device list JSON schema")
    phones = doc.get("phones")
    if not isinstance(phones, list):
        raise HostCheckError("x86sim device list JSON is missing 'phones' array")

    devices: list[X86SimDevice] = []
    for entry in phones:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        dev_id = entry.get("id")
        if not isinstance(name, str) or not name or not isinstance(dev_id, str):
            continue
        raw_resp = entry.get("responsive")
        responsive = raw_resp if isinstance(raw_resp, bool) else None
        devices.append(
            X86SimDevice(
                id=dev_id,
                name=name,
                model=str(entry.get("model") or ""),
                os_version=str(entry.get("os") or ""),
                installed=bool(entry.get("installed"))
                if isinstance(entry.get("installed"), bool)
                else False,
                state=str(entry.get("state") or "unknown"),
                home=bool(entry.get("home")) if isinstance(entry.get("home"), bool) else False,
                responsive=responsive,
                hung=bool(entry.get("hung")) if isinstance(entry.get("hung"), bool) else False,
                memory_mb=_coerce_finite_float(entry.get("memory_mb"), default=0.0) or 0.0,
                gpu_memory_mb=_coerce_finite_float(entry.get("gpu_memory_mb"), default=0.0) or 0.0,
                cpu_pct=_coerce_finite_float(entry.get("cpu_pct"), default=0.0) or 0.0,
                processes=_coerce_non_neg_int(entry.get("processes"), default=0) or 0,
                uptime_ms=_coerce_non_neg_int(entry.get("uptime_ms"), default=0) or 0,
                path=str(entry.get("path") or ""),
                gpu_name=str(entry["gpu_name"]) if isinstance(entry.get("gpu_name"), str) else None,
                gpu_buffers=(
                    str(entry["gpu_buffers"]) if isinstance(entry.get("gpu_buffers"), str) else None
                ),
                hung_reason=(
                    str(entry["hung_reason"])
                    if isinstance(entry.get("hung_reason"), str) and entry["hung_reason"]
                    else None
                ),
                unavailable=(
                    str(entry["unavailable"])
                    if isinstance(entry.get("unavailable"), str) and entry["unavailable"]
                    else None
                ),
            )
        )
    return devices


def parse_x86sim_pairs_json(raw_json: str) -> list[X86SimPair]:
    """Parse `x86sim list pairs --json` (schema v1) into structured `X86SimPair` entries."""
    try:
        doc = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim pairs JSON: {exc}") from exc
    if not isinstance(doc, dict) or _coerce_non_neg_int(doc.get("schema")) != 1:
        raise HostCheckError("Unsupported x86sim pairs JSON schema")
    rows = doc.get("pairs")
    if not isinstance(rows, list):
        raise HostCheckError("x86sim pairs JSON is missing 'pairs' array")

    pairs: list[X86SimPair] = []
    for entry in rows:
        if not isinstance(entry, dict):
            continue
        pair_id = str(entry.get("id") or entry.get("uuid") or entry.get("pair") or "").strip()
        if not pair_id:
            continue
        watch_obj = entry.get("watch")
        phone_obj = entry.get("phone")
        watch_name = (
            str(watch_obj.get("name") or "")
            if isinstance(watch_obj, dict)
            else str(entry.get("watch_name") or watch_obj or "")
        )
        watch_udid = (
            str(watch_obj.get("udid") or watch_obj.get("id") or "")
            if isinstance(watch_obj, dict)
            else str(entry.get("watch_udid") or "")
        )
        watch_state = str(watch_obj.get("state") or "") if isinstance(watch_obj, dict) else ""
        phone_name = (
            str(phone_obj.get("name") or "")
            if isinstance(phone_obj, dict)
            else str(entry.get("phone_name") or phone_obj or "")
        )
        phone_udid = (
            str(phone_obj.get("udid") or phone_obj.get("id") or "")
            if isinstance(phone_obj, dict)
            else str(entry.get("phone_udid") or "")
        )
        phone_state = str(phone_obj.get("state") or "") if isinstance(phone_obj, dict) else ""
        active = bool(entry.get("active")) if isinstance(entry.get("active"), bool) else False
        together = bool(entry.get("together")) if isinstance(entry.get("together"), bool) else True
        pairs.append(
            X86SimPair(
                pair_id=pair_id,
                watch_name=watch_name,
                watch_udid=watch_udid,
                phone_name=phone_name,
                phone_udid=phone_udid,
                active=active,
                together=together,
                watch_state=watch_state,
                phone_state=phone_state,
            )
        )
    return pairs


def parse_x86sim_runtime_delete_json(
    raw_json: str,
    *,
    build_fallback: str = "",
    dry_run: bool = False,
) -> X86SimRuntimeDeleteResult:
    """Parse `x86sim runtime delete <BUILD> --json` output into a structured result."""
    try:
        doc = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim runtime delete JSON: {exc}") from exc
    if not isinstance(doc, dict) or _coerce_non_neg_int(doc.get("schema")) != 1:
        raise HostCheckError("Unsupported x86sim runtime delete JSON schema")

    raw_devices = doc.get("devices")
    devices = (
        tuple(d for d in raw_devices if isinstance(d, dict))
        if isinstance(raw_devices, list)
        else ()
    )
    blocker_raw = doc.get("blocker")
    blocker = str(blocker_raw) if isinstance(blocker_raw, str) and blocker_raw.strip() else None
    freed_bytes = _coerce_non_neg_int(doc.get("freed_bytes"))
    deleted_raw = doc.get("deleted")
    deleted = deleted_raw if isinstance(deleted_raw, bool) else (not dry_run and blocker is None)

    return X86SimRuntimeDeleteResult(
        build=str(doc.get("build") or build_fallback),
        label=str(doc.get("label") or ""),
        dir_name=str(doc.get("dir") or ""),
        dry_run=dry_run,
        deleted=deleted,
        runtime_bytes=_coerce_non_neg_int(doc.get("runtime_bytes"), default=0) or 0,
        caches_bytes=_coerce_non_neg_int(doc.get("caches_bytes"), default=0) or 0,
        freed_bytes=freed_bytes,
        devices=devices,
        blocker=blocker,
    )


_DEV_STATUS_PATTERNS: dict[str, re.Pattern[str]] = {
    "swift": re.compile(r"^ok\s+Swift(?:\s{2,}|\s+[0-9]|\Z)"),
    "xtool": re.compile(r"^ok\s+xtool(?:\s{2,}|\s+[0-9]|\Z)", re.IGNORECASE),
    "sdk": re.compile(r"^ok\s+iOS\s+SDK(?:\s{2,}|\s+|\Z)", re.IGNORECASE),
    "xcresulttool": re.compile(
        r"^ok\s+(?:Apple's\s+)?xcresulttool(?:\s{2,}|\s+|\Z)", re.IGNORECASE
    ),
}


def probe_darling_cli_tools(
    *,
    env_overrides: Mapping[str, str] | None = None,
    dev_status_output: str = "",
) -> DarlingCliSummary:
    """Inspect x86sim's rootless Darling macOS userland and dev toolchain readiness."""
    data_dir = _x86sim_data_dir(env_overrides)
    darling_prefix = data_dir / "darling-prefix"
    darling_bin = darling_prefix / "bin" / "darling"
    darling_usr_bin = darling_prefix / "libexec" / "darling" / "usr" / "bin"

    has_bin = False
    try:
        st = darling_bin.stat()
        has_bin = stat.S_ISREG(st.st_mode) and os.access(darling_bin, os.X_OK)
    except OSError:
        has_bin = False

    notable_tools = (
        "afconvert",
        "agvtool",
        "bsdtar",
        "clang",
        "plutil",
        "otool",
        "codesign",
        "xcodebuild",
        "xcrun",
        "swift",
    )
    found_tools: list[str] = []
    has_usr_bin = False
    try:
        if darling_usr_bin.is_dir():
            has_usr_bin = True
            for tool in notable_tools:
                if (darling_usr_bin / tool).exists():
                    found_tools.append(tool)
    except OSError:
        has_usr_bin = False

    def _status_line_ok(key: str) -> bool:
        pat = _DEV_STATUS_PATTERNS[key]
        return any(pat.match(line.strip()) is not None for line in dev_status_output.splitlines())

    return DarlingCliSummary(
        available=has_bin,
        darling_bin=darling_bin if has_bin else None,
        darling_usr_bin=darling_usr_bin if has_usr_bin else None,
        sample_tools=tuple(found_tools),
        swift_ready=_status_line_ok("swift"),
        xtool_ready=_status_line_ok("xtool"),
        sdk_ready=_status_line_ok("sdk"),
        xcresulttool_ready=_status_line_ok("xcresulttool"),
        dev_status_output=dev_status_output.strip(),
    )


def probe_x86sim_readiness(
    *,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    no_aot: bool = False,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> X86SimReadiness:
    """Run read-only `x86sim check --json [--no-aot]` and return structured host readiness."""
    resolved = resolve_x86sim_binary(binary_path, paths=paths)
    args = ["check", "--json"]
    if no_aot:
        args.append("--no-aot")
    proc = _run_x86sim(
        resolved,
        args,
        timeout=timeout,
        env_overrides=env_overrides,
        allowed_returncodes=frozenset({0, 1}),
    )
    if not proc.stdout.strip():
        raise SubprocessError(
            f"x86sim check --json returned empty output (exit code {proc.returncode})",
            cmd=build_x86sim_argv(resolved, args),
            returncode=proc.returncode,
            stderr=proc.stderr,
        )
    return parse_x86sim_check_json(proc.stdout, binary_path=resolved)


def probe_x86sim_gpu_report(
    *,
    device: str | None = None,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> X86SimGpuReport:
    """Run read-only `x86sim [--phone device] gpu --json` and return structured GPU inventory."""
    resolved = resolve_x86sim_binary(binary_path, paths=paths)
    args: list[str] = []
    if device is not None:
        args.extend(["--phone", _validate_device_name(device)])
    args.extend(["gpu", "--json"])
    proc = _run_x86sim(
        resolved,
        args,
        timeout=timeout,
        env_overrides=env_overrides,
    )
    return parse_x86sim_gpu_json(proc.stdout)


def probe_x86sim_gpus(
    *,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> list[X86SimGpu]:
    """Run read-only `x86sim gpu list` (or `--json`) and return discovered Vulkan GPUs."""
    resolved = resolve_x86sim_binary(binary_path, paths=paths)
    proc = _run_x86sim(
        resolved,
        ["gpu", "list"],
        timeout=timeout,
        env_overrides=env_overrides,
    )
    return parse_x86sim_gpus(proc.stdout)


def probe_x86sim_device_models(
    *,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> list[X86SimDeviceModel]:
    """Run read-only `x86sim device models` and return supported models."""
    resolved = resolve_x86sim_binary(binary_path, paths=paths)
    proc = _run_x86sim(
        resolved,
        ["device", "models"],
        timeout=timeout,
        env_overrides=env_overrides,
    )
    return parse_x86sim_device_models(proc.stdout)


def probe_x86sim_runtimes(
    platform_filter: str = "all",
    *,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> list[X86SimRuntime]:
    """Run read-only `x86sim runtime list <platform>` and return Apple catalog runtimes."""
    if not isinstance(platform_filter, str) or platform_filter not in _VALID_RUNTIME_PLATFORMS:
        valid = ", ".join(sorted(_VALID_RUNTIME_PLATFORMS))
        raise HostCheckError(
            f"Invalid x86sim runtime platform filter {platform_filter!r}; expected one of: {valid}"
        )
    cli_platform = _RUNTIME_PLATFORM_CLI_MAP[platform_filter]
    resolved = resolve_x86sim_binary(binary_path, paths=paths)
    proc = _run_x86sim(
        resolved,
        ["runtime", "list", cli_platform],
        timeout=timeout,
        env_overrides=env_overrides,
    )
    return parse_x86sim_runtimes(proc.stdout)


def _merged_x86sim_env(env_overrides: Mapping[str, str] | None = None) -> dict[str, str]:
    merged = dict(os.environ)
    if env_overrides:
        merged.update(env_overrides)
    return merged


def _open_dir_fd_no_follow(directory: Path) -> int:
    """Open directory step-by-step from '/' using O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC."""
    abs_dir = directory.absolute()
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in abs_dir.parts[1:]:
            next_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
    except BaseException:
        os.close(fd)
        raise
    return fd


def _x86sim_data_dir(env_overrides: Mapping[str, str] | None = None) -> Path:
    """Resolve x86sim data dir using the merged child env and AppRun precedence rules."""
    merged = _merged_x86sim_env(env_overrides)
    env_data = merged.get("X86SIM_DATA", "").strip()
    if env_data:
        return _validate_path(env_data, "X86SIM_DATA")
    env_xdg = merged.get("XDG_DATA_HOME", "").strip()
    if env_xdg:
        return _validate_path(env_xdg, "XDG_DATA_HOME") / "x86sim"
    env_home = merged.get("HOME", "").strip()
    if env_home:
        return _validate_path(env_home, "HOME") / ".local" / "share" / "x86sim"
    try:
        return xdg_data_home() / "x86sim"
    except (RuntimeError, ValueError, OSError) as exc:
        raise HostCheckError(f"Failed to resolve x86sim data directory: {exc}") from exc


def _x86sim_devicemodels_dir(env_overrides: Mapping[str, str] | None = None) -> Path:
    """Resolve x86sim devicemodels dir independently of X86SIM_DATA (matching devicemodel.rs)."""
    merged = _merged_x86sim_env(env_overrides)
    env_dm = merged.get("X86SIM_DEVICEMODELS", "").strip()
    if env_dm:
        return _validate_path(env_dm, "X86SIM_DEVICEMODELS")
    env_xdg = merged.get("XDG_DATA_HOME", "").strip()
    if env_xdg:
        return _validate_path(env_xdg, "XDG_DATA_HOME") / "x86sim" / "devicemodels"
    env_home = merged.get("HOME", "").strip()
    if env_home:
        return _validate_path(env_home, "HOME") / ".local" / "share" / "x86sim" / "devicemodels"
    try:
        return xdg_data_home() / "x86sim" / "devicemodels"
    except (RuntimeError, ValueError, OSError) as exc:
        raise HostCheckError(f"Failed to resolve x86sim devicemodels directory: {exc}") from exc


def _nearest_existing_ancestor(path: Path) -> Path:
    """Walk upward to the nearest existing ancestor directory for disk-space probing."""
    probe = path.absolute()
    while not probe.exists():
        parent = probe.parent
        if parent == probe:
            break
        probe = parent
    return probe


def setup_x86sim_xcode_parts(
    source_path: Path | str,
    *,
    include_3d_models: bool = False,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = 600.0,
    env_overrides: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Extract Apple simulator parts from a user-supplied Xcode.xip, Xcode.app, or .pkg."""
    clean_timeout = _validate_timeout(timeout)
    src = _validate_path(source_path, "Xcode source")
    try:
        resolved_src = src.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise IphoneBridgeError(
            f"Xcode source path does not exist: {src}",
            hint="Pass a valid path to Xcode.xip, Xcode.app, or XcodeSystemResources.pkg.",
        ) from exc

    resolved_bin = resolve_x86sim_binary(binary_path, paths=paths)
    proc = _run_x86sim(
        resolved_bin,
        ["ctl", "xip", "applesim", str(resolved_src)],
        timeout=clean_timeout,
        env_overrides=env_overrides,
    )
    models_extracted: list[str] = []
    models_warning: str | None = None
    if include_3d_models:
        try:
            dm_proc = _run_x86sim(
                resolved_bin,
                ["ctl", "xip", "devicemodels", str(resolved_src)],
                timeout=clean_timeout,
                env_overrides=env_overrides,
            )
            models_extracted = [
                line.strip() for line in dm_proc.stdout.splitlines() if line.strip()
            ]
        except SimboxError as exc:
            models_warning = exc.message

    return {
        "source": str(resolved_src),
        "applesim_output": proc.stdout.strip(),
        "models_extracted": models_extracted,
        "models_warning": models_warning,
    }


def setup_x86sim_xcode_parts_from_vm(
    ssh_client: GuestSshClient,
    *,
    include_3d_models: bool = True,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = 600.0,
    env_overrides: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Copy XcodeSystemResources.pkg (+ optional V68.usdz) read-only from a simbox macOS VM."""
    clean_timeout = _validate_timeout(timeout)
    resolved_bin = resolve_x86sim_binary(binary_path, paths=paths)
    # Bash 3.2-safe read-only probe locating Xcode.app on the macOS guest (CDPATH-hygienic).
    pkg_rel = "Contents/Resources/Packages/XcodeSystemResources.pkg"
    probe_script = (
        "CDPATH=; "
        "XDP=$(xcode-select -p 2>/dev/null || true); "
        'XAPP=""; '
        'if [ -n "$XDP" ] && [ -f "$XDP/../Resources/Packages/XcodeSystemResources.pkg" ]; then '
        'XAPP="$XDP/../.."; '
        f'elif [ -f "/Applications/Xcode.app/{pkg_rel}" ]; then '
        'XAPP="/Applications/Xcode.app"; '
        "fi; "
        'if [ -z "$XAPP" ]; then echo "NOT_FOUND"; exit 1; fi; '
        'XAPP=$(CDPATH= cd -- "$XAPP" && pwd -P); '
        'PKG=$(CDPATH= cd -- "$XAPP/Contents/Resources/Packages" && pwd -P)'
        "/XcodeSystemResources.pkg; "
        'printf "PKG=%s\\n" "$PKG"; '
        'V68=""; '
        "for CAND in "
        '"$XAPP/Contents/Developer/Platforms/iPhoneOS.platform/Library/Developer/'
        "CoreSimulator/Profiles/DeviceTypes/iPhone 18 Duo.simdevicetype/Contents/"
        'Resources/V68.usdz" '
        '"$XAPP/Contents/SharedFrameworks/DeviceKit.framework/Versions/A/Resources/'
        'V68.usdz"; do '
        'if [ -f "$CAND" ]; then V68="$CAND"; break; fi; '
        "done; "
        'if [ -z "$V68" ]; then '
        'V68=$(find "$XAPP/Contents" -maxdepth 12 -name "V68.usdz" '
        "-type f 2>/dev/null | head -n 1 || true); "
        "fi; "
        'if [ -n "$V68" ]; then printf "V68=%s\\n" "$V68"; fi'
    )
    probe_cmd = f"bash -c {shlex.quote(probe_script)}"
    probe = ssh_client.run(probe_cmd, timeout=min(clean_timeout, 30.0), retry_on_stale_mux=True)
    if probe.returncode != 0:
        raise IphoneBridgeError(
            "Could not locate XcodeSystemResources.pkg inside the macOS VM",
            hint=(
                "Ensure Xcode is installed in the VM, or use "
                "'simbox native setup-xcode --xip <Xcode.xip>' directly on Linux."
            ),
        )

    pkg_remote: str | None = None
    v68_remote: str | None = None
    for line in probe.stdout.splitlines():
        if line.startswith("PKG="):
            pkg_remote = line.removeprefix("PKG=").strip()
        elif line.startswith("V68="):
            v68_remote = line.removeprefix("V68=").strip()

    if not pkg_remote or _has_control_chars(pkg_remote):
        raise IphoneBridgeError(
            "macOS VM probe did not return a valid XcodeSystemResources.pkg path"
        )

    try:
        tmp_dir = Path(tempfile.mkdtemp(prefix="simbox-xcode-parts-"))
    except OSError as exc:
        raise IphoneBridgeError(
            f"Failed to create temporary directory for Xcode parts: {exc}"
        ) from exc
    try:
        local_pkg = tmp_dir / "XcodeSystemResources.pkg"
        pkg_size = ssh_client.run_stdout_to_file(
            f"cat -- {shlex.quote(pkg_remote)}",
            local_pkg,
            max_bytes=MAX_XCODE_PKG_BYTES,
            timeout=min(clean_timeout, 300.0),
        )
        if pkg_size <= 0:
            raise IphoneBridgeError(
                f"Downloaded XcodeSystemResources.pkg is empty ({pkg_size} bytes)"
            )

        proc = _run_x86sim(
            resolved_bin,
            ["ctl", "xip", "applesim", str(local_pkg)],
            timeout=clean_timeout,
            env_overrides=env_overrides,
        )

        models_extracted: list[str] = []
        models_warning: str | None = None
        if include_3d_models and v68_remote and not _has_control_chars(v68_remote):
            try:
                local_v68 = tmp_dir / "V68.usdz"
                v68_size = ssh_client.run_stdout_to_file(
                    f"cat -- {shlex.quote(v68_remote)}",
                    local_v68,
                    max_bytes=MAX_USDZ_BYTES,
                    timeout=min(clean_timeout, 180.0),
                )
                if v68_size > 0:
                    dm_dir = _x86sim_devicemodels_dir(env_overrides)
                    dm_dir.mkdir(parents=True, exist_ok=True)
                    dest_v68 = dm_dir / "V68.usdz"
                    try:
                        dest_st = os.lstat(dest_v68)
                    except FileNotFoundError:
                        dest_st = None
                    if dest_st is not None and not stat.S_ISREG(dest_st.st_mode):
                        raise OSError(
                            f"Refusing to overwrite non-regular file or symlink at {dest_v68}"
                        )
                    stage_v68 = dm_dir / f".V68.{secrets.token_hex(6)}.tmp"
                    try:
                        with local_v68.open("rb") as src_f, stage_v68.open("wb") as dst_f:
                            shutil.copyfileobj(src_f, dst_f)
                            dst_f.flush()
                            os.fsync(dst_f.fileno())
                        os.chmod(stage_v68, 0o644)
                        os.replace(stage_v68, dest_v68)
                        _fsync_dir(dm_dir)
                        models_extracted.append(str(dest_v68))
                    finally:
                        with contextlib.suppress(OSError):
                            stage_v68.unlink(missing_ok=True)
                else:
                    models_warning = "Skipped empty V68.usdz from VM"
            except (SimboxError, OSError, RuntimeError) as exc:
                models_warning = f"Optional V68.usdz copy skipped: {exc}"

        return {
            "source": f"vm:{pkg_remote}",
            "applesim_output": proc.stdout.strip(),
            "models_extracted": models_extracted,
            "models_warning": models_warning,
        }
    finally:
        with contextlib.suppress(OSError):
            shutil.rmtree(tmp_dir)


class NativeSimulatorClient:
    """High-level Linux-native iOS 27.2+ Simulator client backed by external `x86sim`."""

    def __init__(
        self,
        *,
        binary_path: Path | str | None = None,
        paths: SimboxPaths | None = None,
        env_overrides: Mapping[str, str] | None = None,
    ) -> None:
        self._paths = paths or SimboxPaths()
        self._binary_override = binary_path
        self._env_overrides = dict(env_overrides) if env_overrides is not None else None

    @property
    def binary(self) -> Path:
        return resolve_x86sim_binary(self._binary_override, paths=self._paths)

    def _run(
        self,
        args: Sequence[str],
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
        allowed_returncodes: frozenset[int] = frozenset({0}),
    ) -> subprocess.CompletedProcess[str]:
        return _run_x86sim(
            self.binary,
            args,
            timeout=timeout,
            env_overrides=self._env_overrides,
            allowed_returncodes=allowed_returncodes,
        )

    def status(self, *, no_aot: bool = False, timeout: float = 45.0) -> X86SimReadiness:
        return probe_x86sim_readiness(
            binary_path=self.binary,
            no_aot=no_aot,
            timeout=timeout,
            env_overrides=self._env_overrides,
        )

    def list_gpus(
        self,
        *,
        device: str | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> X86SimGpuReport:
        return probe_x86sim_gpu_report(
            device=device,
            binary_path=self.binary,
            timeout=timeout,
            env_overrides=self._env_overrides,
        )

    def set_gpu(
        self,
        device: str,
        gpu_selector: str,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> X86SimGpuReport:
        clean_dev = _validate_device_name(device)
        clean_gpu = _validate_gpu_selector(gpu_selector)
        set_proc = self._run(
            ["--phone", clean_dev, "gpu", "set", clean_gpu],
            timeout=timeout,
        )
        # Future x86sim builds may emit structured JSON directly; otherwise preserve
        # setter mutation/restart cues alongside the read-only inventory report.
        stripped = set_proc.stdout.strip()
        if stripped.startswith("{"):
            with contextlib.suppress(HostCheckError):
                return parse_x86sim_gpu_json(stripped)
        report = self.list_gpus(device=clean_dev, timeout=timeout)
        combined = f"{set_proc.stdout}\n{set_proc.stderr}".lower()
        needs_restart = report.needs_restart or ("restart" in combined)
        unchanged_cue = ("already" in combined) or ("unchanged" in combined)
        changed = report.changed or needs_restart or (not unchanged_cue)
        if changed != report.changed or needs_restart != report.needs_restart:
            return replace(report, changed=changed, needs_restart=needs_restart)
        return report

    def list_models(
        self,
        *,
        platform_filter: str | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> list[X86SimDeviceModel]:
        models = probe_x86sim_device_models(
            binary_path=self.binary,
            timeout=timeout,
            env_overrides=self._env_overrides,
        )
        if platform_filter is None:
            return models
        if not isinstance(platform_filter, str):
            raise HostCheckError(f"Invalid platform filter {platform_filter!r}; expected a string")
        wanted = platform_filter.strip().lower()
        if not wanted or wanted == "all":
            return models
        if wanted in {"ipados", "ipad"}:
            return [m for m in models if m.identifier.lower().startswith("ipad")]
        if wanted == "iphone":
            return [m for m in models if m.identifier.lower().startswith("iphone")]
        aliases = {"xros": "visionos"}
        wanted = aliases.get(wanted, wanted)
        return [m for m in models if m.platform.lower() == wanted]

    def list_runtimes(
        self,
        platform_filter: str = "ios",
        *,
        timeout: float = 60.0,
    ) -> list[X86SimRuntime]:
        if not isinstance(platform_filter, str) or platform_filter not in _VALID_RUNTIME_PLATFORMS:
            valid = ", ".join(sorted(_VALID_RUNTIME_PLATFORMS))
            raise HostCheckError(
                f"Invalid platform filter {platform_filter!r}; expected one of: {valid}"
            )
        cli_platform = _RUNTIME_PLATFORM_CLI_MAP[platform_filter]
        proc = self._run(
            ["runtime", "list", cli_platform, "--json"],
            timeout=timeout,
        )
        return parse_x86sim_runtimes_json(proc.stdout)

    def runtime_url(
        self,
        build: str,
        *,
        timeout: float = 60.0,
    ) -> str:
        """Resolve Apple's direct CDN download URL for a simulator runtime build."""
        clean_build = _validate_build_id(build)
        proc = self._run(["runtime", "url", clean_build], timeout=timeout)
        url = next(
            (
                line.strip()
                for line in proc.stdout.splitlines()
                if line.strip().startswith(("https://", "http://"))
            ),
            "",
        )
        if not url:
            raise IphoneBridgeError(
                f"x86sim did not return a download URL for runtime build {clean_build!r}"
            )
        return url

    def fetch_runtime(
        self,
        build: str,
        *,
        min_free_gb: float | None = None,
        platform_hint: str | None = None,
        timeout: float = DEFAULT_X86SIM_FETCH_TIMEOUT,
    ) -> Path:
        clean_build = _validate_build_id(build)
        clean_timeout = _validate_timeout(timeout)
        if min_free_gb is not None:
            clean_min_gb = _validate_timeout(
                min_free_gb, label="min_free_gb", max_value=_MAX_MIN_FREE_GB
            )
        else:
            inferred_platform = platform_hint
            catalog_size_gb: float | None = None
            try:
                catalog = self.list_runtimes("all", timeout=min(clean_timeout, 30.0))
                matched = next((rt for rt in catalog if rt.build == clean_build), None)
                if matched is not None:
                    inferred_platform = inferred_platform or matched.platform
                    catalog_size_gb = matched.size_gb
            except (HostCheckError, SubprocessError, IphoneBridgeError):
                pass
            clean_min_gb = estimate_runtime_min_free_gb(
                clean_build,
                platform_name=inferred_platform,
                size_gb=catalog_size_gb,
                conservative=(catalog_size_gb is None),
            )

        data_dir = _x86sim_data_dir(self._env_overrides)
        probe_dir = _nearest_existing_ancestor(data_dir)
        try:
            usage = shutil.disk_usage(probe_dir)
        except OSError as exc:
            raise IphoneBridgeError(f"Failed to check disk space in {probe_dir}: {exc}") from exc
        required_bytes = int(clean_min_gb * (1024**3))
        if usage.free < required_bytes:
            raise DiskSpaceError(
                f"Insufficient free disk space in {data_dir} to fetch runtime {clean_build} "
                f"({usage.free / (1024**3):.1f} GiB free, need >= {clean_min_gb:.1f} GiB peak)",
                path=data_dir,
                required_bytes=required_bytes,
                available_bytes=usage.free,
                hint=(
                    "Free space in XDG_DATA_HOME/x86sim or remove an unused runtime with "
                    "'simbox native runtime delete <BUILD> --all --yes'."
                ),
            )
        try:
            data_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise IphoneBridgeError(
                f"Failed to prepare x86sim data directory {data_dir}: {exc}"
            ) from exc
        proc = self._run(["runtime", "fetch", clean_build], timeout=clean_timeout)
        last_line = next(
            (line.strip() for line in reversed(proc.stdout.splitlines()) if line.strip()),
            "",
        )
        if last_line and not _has_control_chars(last_line):
            candidate = Path(last_line)
            if candidate.is_absolute():
                return candidate
        return data_dir / "runtimes"

    def delete_runtime(
        self,
        build: str,
        *,
        delete_all: bool = False,
        stop: bool = False,
        yes: bool = False,
        dry_run: bool = False,
        timeout: float = 300.0,
    ) -> X86SimRuntimeDeleteResult:
        """Delete an installed Apple simulator runtime (and optionally its AOT/JIT caches)."""
        clean_build = _validate_build_id(build)
        if dry_run and yes:
            raise IphoneBridgeError(
                "Cannot combine --dry-run with --yes",
                hint="Use either --dry-run to preview or --yes to delete.",
            )
        if not dry_run and not yes:
            raise IphoneBridgeError(
                f"Refusing non-interactive deletion of runtime {clean_build!r} without --yes",
                hint=(
                    f"Preview with 'simbox native runtime delete {clean_build} --dry-run' or "
                    f"confirm with '--yes'."
                ),
            )
        args = ["runtime", "delete", clean_build]
        if delete_all:
            args.append("--all")
        if stop:
            args.append("--stop")
        if dry_run:
            args.append("--dry-run")
        elif yes:
            args.append("--yes")
        args.append("--json")
        proc = self._run(
            args,
            timeout=timeout,
            allowed_returncodes=frozenset({0, 1}),
        )
        if proc.returncode == 0:
            return parse_x86sim_runtime_delete_json(
                proc.stdout,
                build_fallback=clean_build,
                dry_run=dry_run,
            )
        # Exit code 1 is structured only when x86sim emits valid schema-1 JSON with a blocker.
        if proc.stdout.strip():
            try:
                parsed = parse_x86sim_runtime_delete_json(
                    proc.stdout,
                    build_fallback=clean_build,
                    dry_run=dry_run,
                )
            except HostCheckError:
                parsed = None
            if parsed is not None and parsed.blocker:
                return parsed
        detail = (proc.stderr or proc.stdout).strip()
        raise SubprocessError(
            f"x86sim {' '.join(args)} failed with exit code {proc.returncode}"
            + (f": {detail[:400]}" if detail else ""),
            cmd=build_x86sim_argv(self.binary, args),
            returncode=proc.returncode,
            stderr=proc.stderr,
        )

    def duo_readiness(
        self,
        *,
        resolve_url: bool = True,
        timeout: float = 30.0,
    ) -> NativeDuoReadiness:
        """Inspect host readiness for dual-display iPhone Duo (`iPhone19,4` / `24B91016s`)."""
        dm_dir = _x86sim_devicemodels_dir(self._env_overrides)
        v68_path = dm_dir / "V68.usdz"
        v68_present = False
        try:
            st = v68_path.stat()
            v68_present = stat.S_ISREG(st.st_mode) and st.st_size > 0
        except OSError:
            v68_present = False

        data_dir = _x86sim_data_dir(self._env_overrides)
        free_gb: float | None = None
        try:
            probe_dir = data_dir if data_dir.exists() else data_dir.parent
            while not probe_dir.exists() and probe_dir != probe_dir.parent:
                probe_dir = probe_dir.parent
            free_gb = shutil.disk_usage(probe_dir).free / (1024**3)
        except OSError:
            free_gb = None

        runtime_installed = False
        runtime_size_gb: float | None = None
        notes: list[str] = []
        try:
            ios_runtimes = self.list_runtimes("ios", timeout=timeout)
            duo_rt = next((rt for rt in ios_runtimes if rt.build == DUO_RUNTIME_BUILD), None)
            if duo_rt is not None:
                runtime_installed = duo_rt.downloaded
                runtime_size_gb = duo_rt.size_gb
        except (HostCheckError, SubprocessError, IphoneBridgeError) as exc:
            notes.append(f"Catalog lookup skipped: {exc}")

        required_peak_gb = estimate_runtime_min_free_gb(
            DUO_RUNTIME_BUILD,
            platform_name="ios",
            size_gb=runtime_size_gb,
        )

        cdn_url: str | None = None
        if resolve_url:
            try:
                cdn_url = self.runtime_url(DUO_RUNTIME_BUILD, timeout=timeout)
            except (HostCheckError, SubprocessError, IphoneBridgeError) as exc:
                notes.append(f"Runtime URL check unavailable: {exc}")

        has_disk_headroom = runtime_installed or (
            free_gb is not None and free_gb >= required_peak_gb
        )
        if not v68_present:
            notes.append(
                "3D hinge model V68.usdz not staged yet; run "
                "'simbox native setup-xcode --xip <Xcode_27.2.xip>' or '--from-vm <vm>'."
            )
        if not runtime_installed:
            if free_gb is not None and free_gb < required_peak_gb:
                deficit = required_peak_gb - free_gb
                notes.append(
                    f"Runtime {DUO_RUNTIME_BUILD} (~8.3 GB download, ~26 GB unpacked) needs "
                    f">= {required_peak_gb:.1f} GiB peak free space ({free_gb:.1f} GiB free; "
                    f"free ~{deficit:.1f} GiB before running "
                    f"'simbox native runtime fetch {DUO_RUNTIME_BUILD}')."
                )
            else:
                notes.append(
                    f"Fetch the iPhone Duo runtime with "
                    f"'simbox native runtime fetch {DUO_RUNTIME_BUILD}'."
                )

        return NativeDuoReadiness(
            v68_usdz_present=v68_present,
            v68_usdz_path=v68_path,
            runtime_build=DUO_RUNTIME_BUILD,
            runtime_installed=runtime_installed,
            runtime_url=cdn_url,
            free_disk_gb=free_gb,
            required_peak_gb=required_peak_gb,
            has_disk_headroom=has_disk_headroom,
            ready_to_create=runtime_installed,
            notes=tuple(notes),
        )

    def list_devices(self, *, timeout: float = DEFAULT_X86SIM_TIMEOUT) -> list[X86SimDevice]:
        proc = self._run(["device", "list", "--json"], timeout=timeout)
        return parse_x86sim_devices_json(proc.stdout)

    def create_device(
        self,
        name: str,
        model: str,
        *,
        gpu: str | None = None,
        strict_preset: bool = False,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        clean_name = _validate_device_name(name)
        if strict_preset:
            matched_preset = resolve_native_device_preset(model)
            if matched_preset is None:
                valid = ", ".join(p.alias for p in NATIVE_DEVICE_PRESETS)
                raise IphoneBridgeError(
                    f"Unknown native simulator preset {model!r}",
                    hint=(f"Use one of: {valid} (or pass --model for any raw x86sim model name)."),
                )
            clean_model = matched_preset.model
        else:
            clean_model, matched_preset = resolve_model_or_preset(model)
        clean_gpu = _validate_gpu_selector(gpu) if gpu is not None else None
        proc = self._run(
            ["device", "create", "--model", clean_model, clean_name],
            timeout=timeout,
        )
        gpu_report: X86SimGpuReport | None = None
        if clean_gpu is not None:
            gpu_report = self.set_gpu(clean_name, clean_gpu, timeout=DEFAULT_X86SIM_TIMEOUT)
        out: dict[str, Any] = {
            "name": clean_name,
            "model": clean_model,
            "path": proc.stdout.strip(),
            "gpu": gpu_report.to_dict() if gpu_report is not None else None,
        }
        if matched_preset is not None:
            out["preset"] = matched_preset.alias
            out["platform"] = matched_preset.platform
            out["recommended_runtime"] = matched_preset.recommended_runtime
        return out

    def delete_device(
        self,
        name: str,
        *,
        stop: bool = False,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        clean_name = _validate_device_name(name)
        args = ["device", "delete", clean_name, "--json"]
        if stop:
            args.insert(3, "--stop")
        proc = self._run(args, timeout=timeout)
        try:
            doc = _strict_json_loads(proc.stdout)
            if isinstance(doc, dict):
                return doc
        except (json.JSONDecodeError, ValueError):
            pass
        return {"name": clean_name, "deleted": True}

    def start_device(
        self,
        name: str,
        *,
        wait_home: bool = True,
        wait_slot_seconds: int = 0,
        home_timeout: float = DEFAULT_X86SIM_BOOT_TIMEOUT,
        gpu: str | None = None,
    ) -> NativeBootResult:
        clean_name = _validate_device_name(name)
        clean_wait_slot = _validate_non_neg_int(
            wait_slot_seconds, label="wait_slot_seconds", max_value=3600
        )
        clean_home_timeout = _validate_timeout(home_timeout, label="home_timeout")

        if gpu is not None:
            self.set_gpu(clean_name, gpu)

        t0 = time.monotonic()
        start_args = ["start", clean_name]
        if clean_wait_slot > 0:
            start_args.extend(["--wait", str(clean_wait_slot)])
        start_proc = self._run(start_args, timeout=max(60.0, float(clean_wait_slot) + 60.0))

        reached_home = False
        if wait_home:
            wait_secs = max(1, math.ceil(clean_home_timeout))
            self._run(
                ["--phone", clean_name, "wait", "home", str(wait_secs)],
                timeout=min(_MAX_TIMEOUT_SECONDS, clean_home_timeout + 30.0),
            )
            reached_home = True

        elapsed = time.monotonic() - t0
        if not wait_home:
            return NativeBootResult(
                device=clean_name,
                elapsed_seconds=elapsed,
                reached_home=False,
                state="running",
                memory_mb=None,
                gpu_name=None,
                output=start_proc.stdout.strip(),
            )
        dev_info: X86SimDevice | None = None
        try:
            dev_info = next((d for d in self.list_devices() if d.name == clean_name), None)
        except SimboxError:
            dev_info = None
        return NativeBootResult(
            device=clean_name,
            elapsed_seconds=elapsed,
            reached_home=reached_home or (dev_info.home if dev_info else False),
            state=dev_info.state if dev_info else "running",
            memory_mb=dev_info.memory_mb if dev_info else None,
            gpu_name=dev_info.gpu_name if dev_info else None,
            output=start_proc.stdout.strip(),
        )

    def stop_device(self, name: str, *, timeout: float = 60.0) -> str:
        clean_name = _validate_device_name(name)
        proc = self._run(["stop", clean_name], timeout=timeout)
        return proc.stdout.strip()

    def install_app(
        self,
        name: str,
        app_path: Path | str,
        *,
        timeout: float = 300.0,
    ) -> str:
        clean_name = _validate_device_name(name)
        local_path = _validate_path(app_path, "app bundle/archive")
        try:
            resolved_app = local_path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(
                f"App path does not exist: {local_path}",
                hint="Pass a valid .app bundle, .ipa, .xcarchive, or archive path.",
            ) from exc
        proc = self._run(["--phone", clean_name, "install", str(resolved_app)], timeout=timeout)
        return proc.stdout.strip()

    def launch_app(
        self,
        name: str,
        bundle_id: str,
        *,
        terminate_existing: bool = False,
        timeout: float = 60.0,
    ) -> str:
        clean_name = _validate_device_name(name)
        clean_bid = _validate_bundle_id(bundle_id)
        args = ["--phone", clean_name, "launch"]
        if terminate_existing:
            args.append("--terminate-running-process")
        args.append(clean_bid)
        proc = self._run(args, timeout=timeout)
        return proc.stdout.strip()

    def open_url(self, name: str, url: str, *, timeout: float = 60.0) -> str:
        clean_name = _validate_device_name(name)
        clean_url = _validate_url(url)
        proc = self._run(["--phone", clean_name, "openurl", clean_url], timeout=timeout)
        return proc.stdout.strip()

    def screenshot(
        self,
        name: str,
        out_path: Path | str,
        *,
        scale: int | None = None,
        timeout: float = 30.0,
    ) -> Path:
        """Capture PNG in a private 0o700 staging dir, validate RFC 2083, and publish atomically."""
        from simbox.iphone import (
            _backup_regular_file_in_dir,
            _open_dir_anchored,
            _private_staging_dir,
            _rollback_screenshot_commits,
            _screenshot_dir_lock,
            _verify_published_paths,
            _verify_staged_identity,
        )

        clean_name = _validate_device_name(name)
        clean_timeout = _validate_timeout(timeout)
        target = _validate_path(out_path, "screenshot output")
        if scale is not None:
            clean_scale = _validate_non_neg_int(scale, label="scale", max_value=8)
            if clean_scale < 1:
                raise IphoneBridgeError("Screenshot --scale must be between 1 and 8")
        else:
            clean_scale = None

        if os.path.islink(target):
            raise IphoneBridgeError(f"Refusing symlinked screenshot output path: {target}")
        dest_name = target.name
        if (
            not dest_name
            or dest_name in {".", ".."}
            or "/" in dest_name
            or "\\" in dest_name
            or len(dest_name.encode("utf-8")) > 255
        ):
            raise IphoneBridgeError(f"Invalid screenshot filename: {target!r}")

        try:
            resolved_parent = target.parent.resolve()
            dir_fd = _open_dir_anchored(resolved_parent, create=True, resolve=False)
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(
                f"Failed to prepare screenshot output directory for {target}: {exc}"
            ) from exc

        dest = resolved_parent / dest_name
        created_backups: list[str] = []
        preserved_backup_names: set[str] = set()
        try:
            try:
                existing = os.lstat(dest_name, dir_fd=dir_fd)
            except FileNotFoundError:
                existing = None
            except OSError as exc:
                raise IphoneBridgeError(
                    f"Failed to inspect screenshot output path {dest}: {exc}"
                ) from exc
            if existing is not None:
                if stat.S_ISLNK(existing.st_mode):
                    raise IphoneBridgeError(f"Refusing symlinked screenshot output path: {dest}")
                if stat.S_ISDIR(existing.st_mode):
                    raise IphoneBridgeError(
                        f"Screenshot output path must be a file path, not a directory: {dest}"
                    )
                if not stat.S_ISREG(existing.st_mode):
                    raise IphoneBridgeError(
                        f"Screenshot output path must be a regular file: {dest}"
                    )

            with _private_staging_dir(dir_fd, resolved_parent) as (
                stage_dir,
                stage_fd,
                allocated_temps,
            ):
                tmp_name = f".simbox-shot-{os.getpid()}-{secrets.token_hex(6)}.png"
                allocated_temps.append(tmp_name)
                tmp_path = stage_dir / tmp_name

                args = ["--phone", clean_name, "screenshot", str(tmp_path)]
                if clean_scale is not None:
                    args.extend(["--scale", str(clean_scale)])
                self._run(args, timeout=clean_timeout)

                is_valid, png_meta, validated_sig = validate_png_file_with_identity(
                    tmp_name, dir_fd=stage_fd
                )
                if not is_valid or validated_sig is None:
                    reason = (
                        png_meta.get("reason") or png_meta.get("error") or "invalid PNG"
                        if isinstance(png_meta, dict)
                        else "invalid PNG"
                    )
                    raise IphoneBridgeError(
                        f"Captured native screenshot failed RFC 2083 PNG validation: {reason}"
                    )

                commit_log: list[list[Any]] = []
                with _screenshot_dir_lock(dir_fd):
                    try:
                        backup_name: str | None = None
                        try:
                            candidate_bak = f".simbox-bak-{os.getpid()}-{secrets.token_hex(6)}.tmp"
                            orig_id = _backup_regular_file_in_dir(
                                dir_fd, dest_name, candidate_bak, created_backups
                            )
                            if orig_id is not None:
                                backup_name = candidate_bak
                            tmp_id = _verify_staged_identity(stage_fd, tmp_name, validated_sig)
                            commit_entry: list[Any] = [
                                dest_name,
                                dest,
                                backup_name,
                                orig_id,
                                tmp_id,
                                False,
                            ]
                            if backup_name is not None:
                                preserved_backup_names.add(backup_name)
                            commit_log.append(commit_entry)
                            os.replace(tmp_name, dest_name, src_dir_fd=stage_fd, dst_dir_fd=dir_fd)
                            commit_entry[5] = True
                        except OSError as exc:
                            if exc.errno == errno.EISDIR:
                                raise IphoneBridgeError(
                                    f"Screenshot destination is a directory: {dest}"
                                ) from exc
                            raise IphoneBridgeError(
                                f"Failed to save native screenshot to {dest}: {exc}"
                            ) from exc
                        _verify_published_paths(
                            dir_fd, resolved_parent, [(dest_name, dest, tmp_id)]
                        )
                        preserved_backup_names.clear()
                    except BaseException as commit_exc:
                        _rollback_screenshot_commits(
                            dir_fd,
                            resolved_parent,
                            commit_log,
                            preserved_backup_names,
                            commit_exc,
                        )
                        raise
            return dest
        finally:
            try:
                for bak_name in created_backups:
                    if bak_name in preserved_backup_names:
                        continue
                    try:
                        os.unlink(bak_name, dir_fd=dir_fd)
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        logger.warning(
                            "Failed to remove screenshot backup %s: %s",
                            resolved_parent / bak_name,
                            exc,
                        )
            finally:
                with contextlib.suppress(OSError):
                    os.close(dir_fd)

    def fold(
        self,
        name: str,
        *,
        posture: str | None = None,
        angle: float | None = None,
        ms: int = 600,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Set hinge angle or posture on a dual-display device (iPhone Duo)."""
        clean_name = _validate_device_name(name)
        if (posture is None) == (angle is None):
            raise IphoneBridgeError(
                "Specify exactly one of posture or angle",
                hint=(
                    "Use --posture <folded|unfolded|half-portrait|half-landscape> "
                    "OR --angle <0..180>."
                ),
            )
        clean_ms = _validate_non_neg_int(ms, label="ms", max_value=10_000)

        if posture is not None:
            if not isinstance(posture, str):
                valid = ", ".join(sorted(_POSTURE_TO_DEGREES))
                raise IphoneBridgeError(
                    f"Unsupported foldable posture {posture!r}; expected one of: {valid}"
                )
            key = posture.strip().lower()
            if key not in _POSTURE_TO_DEGREES:
                valid = ", ".join(sorted(_POSTURE_TO_DEGREES))
                raise IphoneBridgeError(
                    f"Unsupported foldable posture {posture!r}; expected one of: {valid}"
                )
            target_deg = _POSTURE_TO_DEGREES[key]
        else:
            assert angle is not None
            if isinstance(angle, bool) or not isinstance(angle, (int, float)):
                raise IphoneBridgeError(
                    f"angle must be a number between 0 and 180, got {_safe_int_repr(angle)}"
                )
            try:
                target_deg = float(angle)
            except OverflowError as exc:
                raise IphoneBridgeError(
                    "angle is too large to represent as a finite float"
                ) from exc
            if not math.isfinite(target_deg) or not (0.0 <= target_deg <= 180.0):
                raise IphoneBridgeError(f"angle must be between 0 and 180, got {target_deg!r}")
            if target_deg == 0.0:
                target_deg = 0.0

        raw_cmd = f"hinge {target_deg:g} {clean_ms}"
        proc = self._run(["--phone", clean_name, "raw", raw_cmd], timeout=timeout)
        return {
            "device": clean_name,
            "angle": target_deg,
            "posture": posture,
            "ms": clean_ms,
            "output": proc.stdout.strip(),
        }

    def screenshot_dual(
        self,
        name: str,
        out_path: Path | str,
        *,
        settle_seconds: float = 2.5,
        ms: int = 600,
        scale: int | None = None,
        wake_inner: bool = True,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        """Capture both folded (cover) and unfolded (inner) screenshots atomically on iPhone Duo."""
        clean_name = _validate_device_name(name)
        clean_settle = _validate_finite_float(
            settle_seconds, label="settle_seconds", minimum=0.0, maximum=30.0
        )
        clean_ms = _validate_non_neg_int(ms, label="ms", max_value=10_000)
        clean_timeout = _validate_timeout(timeout)
        if scale is not None:
            clean_scale = _validate_non_neg_int(scale, label="scale", max_value=8)
            if clean_scale < 1:
                raise IphoneBridgeError("Screenshot --scale must be between 1 and 8")
        else:
            clean_scale = None

        base = _validate_path(out_path, "screenshot output")
        suffix = base.suffix or ".png"
        stem = base.stem if base.suffix else base.name
        if not stem or stem in {".", ".."}:
            raise IphoneBridgeError(f"Invalid dual screenshot base path: {out_path!r}")

        folded_name = f"{stem}-folded{suffix}"
        unfolded_name = f"{stem}-unfolded{suffix}"
        for dest_name in (folded_name, unfolded_name):
            try:
                encoded_name = os.fsencode(dest_name)
            except (UnicodeEncodeError, ValueError) as exc:
                raise IphoneBridgeError(
                    f"Invalid dual screenshot filename {dest_name!r}: {exc}"
                ) from exc
            if (
                not dest_name
                or dest_name in {".", ".."}
                or "/" in dest_name
                or len(encoded_name) > 255
            ):
                raise IphoneBridgeError(f"Invalid dual screenshot filename: {dest_name!r}")

        dir_fd = -1
        try:
            base.parent.mkdir(parents=True, exist_ok=True)
            resolved_parent = base.parent.resolve(strict=True)
            dir_fd = _open_dir_fd_no_follow(resolved_parent)
            private_capture_dir = Path(tempfile.mkdtemp(prefix="simbox-dual-cap-"))
        except OSError as exc:
            if dir_fd != -1:
                with contextlib.suppress(OSError):
                    os.close(dir_fd)
            raise IphoneBridgeError(f"Failed to prepare screenshot directory: {exc}") from exc

        tmp_folded = f".simbox-dual-{secrets.token_hex(6)}.png"
        tmp_unfolded = f".simbox-dual-{secrets.token_hex(6)}.png"
        staged_names: list[str] = []
        created_backups: list[str] = []
        preserved_backups: set[str] = set()
        commit_log: list[tuple[str, str | None, tuple[int, int] | None, tuple[int, int]]] = []
        all_published = False

        def _capture_stage(
            posture: str, tmp_name: str, *, wake: bool = False
        ) -> tuple[int, int, int, int, int]:
            self.fold(clean_name, posture=posture, ms=clean_ms, timeout=clean_timeout)
            if clean_settle > 0.0:
                time.sleep(clean_settle)
            if wake:
                with contextlib.suppress(SubprocessError):
                    self.button(clean_name, "home", timeout=clean_timeout)
                if clean_settle > 0.0:
                    time.sleep(min(1.5, clean_settle))
            capture_path = private_capture_dir / tmp_name
            args = ["--phone", clean_name, "screenshot", str(capture_path)]
            if clean_scale is not None:
                args.extend(["--scale", str(clean_scale)])
            self._run(args, timeout=clean_timeout)
            # Copy from private capture dir into a sibling file anchored to dir_fd
            # so staging, validation, publication, rollback, and cleanup stay bound to dir_fd.
            read_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC
            try:
                cap_fd = os.open(capture_path, read_flags)
            except OSError as exc:
                raise IphoneBridgeError(
                    f"Captured {posture} screenshot missing or unreadable: {exc}"
                ) from exc
            try:
                cap_st = os.fstat(cap_fd)
                if not stat.S_ISREG(cap_st.st_mode):
                    raise IphoneBridgeError(f"Captured {posture} screenshot is not a regular file")
                staged_names.append(tmp_name)
                write_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
                stage_fd = os.open(tmp_name, write_flags, 0o600, dir_fd=dir_fd)
                try:
                    with os.fdopen(stage_fd, "wb") as stage_f:
                        stage_fd = -1
                        while True:
                            chunk = os.read(cap_fd, 65536)
                            if not chunk:
                                break
                            stage_f.write(chunk)
                        stage_f.flush()
                except BaseException:
                    if stage_fd != -1:
                        os.close(stage_fd)
                    raise
            finally:
                os.close(cap_fd)
            is_valid, png_meta, identity = validate_png_file_with_identity(tmp_name, dir_fd=dir_fd)
            if not is_valid or identity is None:
                reason = (
                    png_meta.get("reason") or png_meta.get("error") or "invalid PNG"
                    if isinstance(png_meta, dict)
                    else "invalid PNG"
                )
                raise IphoneBridgeError(
                    f"Captured {posture} screenshot failed RFC 2083 PNG validation: {reason}"
                )
            return identity

        def _backup_regular_target(
            dest_name: str,
        ) -> tuple[str | None, tuple[int, int] | None]:
            open_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC
            try:
                src_fd = os.open(dest_name, open_flags, dir_fd=dir_fd)
            except FileNotFoundError:
                return None, None
            except OSError as exc:
                if exc.errno in {errno.ELOOP, errno.EISDIR}:
                    raise IphoneBridgeError(
                        f"Refusing to overwrite symlink or directory at screenshot target: "
                        f"{resolved_parent / dest_name}"
                    ) from exc
                raise IphoneBridgeError(
                    f"Failed to inspect existing screenshot target {dest_name!r}: {exc}"
                ) from exc
            try:
                st = os.fstat(src_fd)
                if not stat.S_ISREG(st.st_mode):
                    raise IphoneBridgeError(
                        f"Refusing to overwrite non-regular screenshot target: "
                        f"{resolved_parent / dest_name}"
                    )
                orig_id = (int(st.st_dev), int(st.st_ino))
                orig_mode = stat.S_IMODE(st.st_mode)
                bak_name = f".simbox-bak-{secrets.token_hex(6)}.png"
                dst_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
                dst_fd = os.open(bak_name, dst_flags, orig_mode, dir_fd=dir_fd)
                try:
                    with os.fdopen(dst_fd, "wb") as dst_f:
                        dst_fd = -1
                        while True:
                            chunk = os.read(src_fd, 65536)
                            if not chunk:
                                break
                            dst_f.write(chunk)
                        dst_f.flush()
                        os.fchmod(dst_f.fileno(), orig_mode)
                except BaseException:
                    if dst_fd != -1:
                        os.close(dst_fd)
                    with contextlib.suppress(OSError):
                        os.unlink(bak_name, dir_fd=dir_fd)
                    raise
                return bak_name, orig_id
            finally:
                os.close(src_fd)

        try:
            # Upfront check both target slots before mutating device posture.
            for dest_name in (folded_name, unfolded_name):
                try:
                    existing = os.lstat(dest_name, dir_fd=dir_fd)
                except FileNotFoundError:
                    existing = None
                if existing is not None:
                    if stat.S_ISLNK(existing.st_mode) or stat.S_ISDIR(existing.st_mode):
                        raise IphoneBridgeError(
                            f"Refusing to overwrite symlink or directory at screenshot target: "
                            f"{resolved_parent / dest_name}"
                        )
                    if not stat.S_ISREG(existing.st_mode):
                        raise IphoneBridgeError(
                            f"Refusing to overwrite non-regular screenshot target: "
                            f"{resolved_parent / dest_name}"
                        )

            folded_sig = _capture_stage("folded", tmp_folded, wake=False)
            unfolded_sig = _capture_stage("unfolded", tmp_unfolded, wake=wake_inner)

            # Back up existing regular targets without moving targets out of place.
            plan = [
                (folded_name, tmp_folded, folded_sig),
                (unfolded_name, tmp_unfolded, unfolded_sig),
            ]
            target_backups: list[tuple[str | None, tuple[int, int] | None]] = []
            for dest_name, _tmp_name, _sig in plan:
                bak_name, orig_id = _backup_regular_target(dest_name)
                if bak_name is not None:
                    created_backups.append(bak_name)
                target_backups.append((bak_name, orig_id))

            # Commit atomically with pre-rename intent tracking and fail-closed backups.
            rollback_failures: list[str] = []
            try:
                for (dest_name, tmp_name, validated_sig), (bak_name, orig_id) in zip(
                    plan, target_backups, strict=True
                ):
                    st_staged = os.lstat(tmp_name, dir_fd=dir_fd)
                    staged_sig = (
                        int(st_staged.st_dev),
                        int(st_staged.st_ino),
                        int(st_staged.st_size),
                        int(st_staged.st_mtime_ns),
                        int(st_staged.st_ctime_ns),
                    )
                    if not stat.S_ISREG(st_staged.st_mode) or staged_sig != validated_sig:
                        raise IphoneBridgeError(
                            f"Staged screenshot {tmp_name!r} changed before publication"
                        )
                    tmp_id = (int(st_staged.st_dev), int(st_staged.st_ino))
                    if bak_name is not None:
                        preserved_backups.add(bak_name)
                    commit_log.append((dest_name, bak_name, orig_id, tmp_id))
                    os.replace(tmp_name, dest_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                all_published = True
                preserved_backups.clear()
            except BaseException as commit_exc:
                for dest_name, bak_name, orig_id, tmp_id in reversed(commit_log):
                    try:
                        cur_st = os.lstat(dest_name, dir_fd=dir_fd)
                    except FileNotFoundError:
                        cur_st = None
                    except OSError as stat_exc:
                        if bak_name is not None:
                            rollback_failures.append(
                                f"could not inspect {resolved_parent / dest_name} ({stat_exc}); "
                                f"backup preserved at {resolved_parent / bak_name}"
                            )
                        else:
                            rollback_failures.append(
                                f"could not inspect newly created "
                                f"{resolved_parent / dest_name} ({stat_exc})"
                            )
                        continue

                    cur_id = (
                        (int(cur_st.st_dev), int(cur_st.st_ino))
                        if cur_st is not None and stat.S_ISREG(cur_st.st_mode)
                        else None
                    )
                    if orig_id is not None and cur_id == orig_id:
                        if bak_name is not None:
                            preserved_backups.discard(bak_name)
                        continue
                    if cur_id == tmp_id:
                        if bak_name is not None:
                            try:
                                os.replace(
                                    bak_name, dest_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd
                                )
                            except OSError as restore_exc:
                                rollback_failures.append(
                                    f"failed to restore {resolved_parent / dest_name} "
                                    f"({restore_exc}); backup preserved at "
                                    f"{resolved_parent / bak_name}"
                                )
                            else:
                                preserved_backups.discard(bak_name)
                        else:
                            try:
                                os.unlink(dest_name, dir_fd=dir_fd)
                            except FileNotFoundError:
                                pass
                            except OSError as unlink_exc:
                                rollback_failures.append(
                                    f"failed to remove newly created "
                                    f"{resolved_parent / dest_name} ({unlink_exc})"
                                )
                    elif bak_name is not None:
                        rollback_failures.append(
                            f"destination {resolved_parent / dest_name} in unexpected state; "
                            f"backup preserved at {resolved_parent / bak_name}"
                        )
                if rollback_failures:
                    detail = "; ".join(rollback_failures)
                    logger.error("Dual screenshot rollback incomplete: %s", detail)
                    if isinstance(commit_exc, Exception):
                        raise IphoneBridgeError(
                            f"Failed to save dual screenshots ({commit_exc}); {detail}"
                        ) from commit_exc
                raise

            with contextlib.suppress(OSError):
                os.fsync(dir_fd)

            return {
                "device": clean_name,
                "captures": [
                    {
                        "posture": "folded",
                        "angle": 0.0,
                        "path": str(resolved_parent / folded_name),
                    },
                    {
                        "posture": "unfolded",
                        "angle": 180.0,
                        "path": str(resolved_parent / unfolded_name),
                    },
                ],
            }
        except OSError as exc:
            if exc.errno == errno.EISDIR:
                raise IphoneBridgeError(
                    f"Screenshot destination is a directory under {resolved_parent}"
                ) from exc
            raise IphoneBridgeError(f"Failed to save dual screenshots: {exc}") from exc
        finally:
            if not all_published:
                for tmp_name in staged_names:
                    with contextlib.suppress(OSError):
                        os.unlink(tmp_name, dir_fd=dir_fd)
            for bak_name in created_backups:
                if bak_name in preserved_backups:
                    continue
                with contextlib.suppress(OSError):
                    os.unlink(bak_name, dir_fd=dir_fd)
            with contextlib.suppress(OSError):
                os.close(dir_fd)
            shutil.rmtree(private_capture_dir, ignore_errors=True)

    def pointer(
        self,
        name: str,
        action: str,
        *,
        dx: float | None = None,
        dy: float | None = None,
        nx: float | None = None,
        ny: float | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Drive iPadOS / visionOS pointer (`move`, `at`, `click`, `scroll`, `remove`)."""
        clean_name = _validate_device_name(name)
        act = action.strip().lower() if isinstance(action, str) else ""
        if act not in VALID_POINTER_ACTIONS:
            valid = ", ".join(sorted(VALID_POINTER_ACTIONS))
            raise IphoneBridgeError(f"Invalid pointer action {action!r}; expected one of: {valid}")

        args = ["--phone", clean_name, "pointer"]
        payload: dict[str, Any] = {"device": clean_name, "action": act}
        if act in {"move", "scroll"}:
            if nx is not None or ny is not None:
                raise IphoneBridgeError(f"pointer {act!r} does not accept --nx/--ny coordinates")
            if dx is None or dy is None:
                raise IphoneBridgeError(f"pointer {act!r} requires both dx and dy")
            clean_dx = _validate_finite_float(dx, label="dx", minimum=-10_000.0, maximum=10_000.0)
            clean_dy = _validate_finite_float(dy, label="dy", minimum=-10_000.0, maximum=10_000.0)
            args.extend([act, f"{clean_dx:g}", f"{clean_dy:g}"])
            payload["dx"] = clean_dx
            payload["dy"] = clean_dy
        elif act == "at":
            if dx is not None or dy is not None:
                raise IphoneBridgeError("pointer 'at' does not accept --dx/--dy deltas")
            if nx is None or ny is None:
                raise IphoneBridgeError("pointer 'at' requires normalized nx and ny in 0..1")
            clean_nx = _validate_finite_float(nx, label="nx", minimum=0.0, maximum=1.0)
            clean_ny = _validate_finite_float(ny, label="ny", minimum=0.0, maximum=1.0)
            args.extend(["at", f"{clean_nx:g}", f"{clean_ny:g}"])
            payload["nx"] = clean_nx
            payload["ny"] = clean_ny
        else:
            if any(v is not None for v in (dx, dy, nx, ny)):
                raise IphoneBridgeError(
                    f"pointer {act!r} does not accept --dx/--dy/--nx/--ny coordinates"
                )
            if act in {"down", "up"}:
                args.extend(["button", act])
            else:
                args.append(act)

        proc = self._run(args, timeout=timeout)
        payload["output"] = proc.stdout.strip()
        return payload

    def trackpad(
        self,
        name: str,
        enabled: bool,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Enable or disable simulated iPadOS trackpad (`x86sim trackpad on|off`)."""
        clean_name = _validate_device_name(name)
        if not isinstance(enabled, bool):
            raise IphoneBridgeError(f"enabled must be a bool, got {type(enabled).__name__}")
        state = "on" if enabled else "off"
        proc = self._run(["--phone", clean_name, "trackpad", state], timeout=timeout)
        return {
            "device": clean_name,
            "trackpad": state,
            "output": proc.stdout.strip(),
        }

    def rotate(
        self,
        name: str,
        direction: str,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Rotate an iOS/iPadOS simulator left or right (`x86sim rotate left|right`)."""
        clean_name = _validate_device_name(name)
        clean_dir = direction.strip().lower() if isinstance(direction, str) else ""
        if clean_dir not in VALID_ROTATE_DIRECTIONS:
            valid = ", ".join(sorted(VALID_ROTATE_DIRECTIONS))
            raise IphoneBridgeError(
                f"Invalid rotate direction {direction!r}; expected one of: {valid}"
            )
        proc = self._run(["--phone", clean_name, "rotate", clean_dir], timeout=timeout)
        return {
            "device": clean_name,
            "direction": clean_dir,
            "output": proc.stdout.strip(),
        }

    def orientation(
        self,
        name: str,
        value: str | None = None,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Query or set device orientation (`portrait`, `landscapeLeft`, `landscapeRight`, ...)."""
        clean_name = _validate_device_name(name)
        args = ["--phone", clean_name, "orientation"]
        if value is not None:
            if not isinstance(value, str) or value.strip() not in VALID_ORIENTATIONS:
                valid = ", ".join(sorted(VALID_ORIENTATIONS))
                raise IphoneBridgeError(f"Invalid orientation {value!r}; expected one of: {valid}")
            args.append(value.strip())
        proc = self._run(args, timeout=timeout)
        out_str = proc.stdout.strip()
        return {
            "device": clean_name,
            "orientation": value.strip() if value is not None else out_str,
            "output": out_str,
        }

    def pair_devices(
        self,
        watch: str,
        phone: str,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Pair an Apple Watch simulator with an iPhone simulator (`x86sim pair WATCH PHONE`)."""
        clean_watch = _validate_device_name(watch)
        clean_phone = _validate_device_name(phone)
        proc = self._run(["pair", clean_watch, clean_phone], timeout=timeout)
        lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        pair_id = lines[-1] if lines else ""
        return {
            "watch": clean_watch,
            "phone": clean_phone,
            "pair_id": pair_id,
            "output": proc.stdout.strip(),
        }

    def unpair_devices(
        self,
        pair_id: str,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Remove a watch-phone pair (`x86sim unpair PAIR`)."""
        clean_pair = _validate_pair_id(pair_id)
        proc = self._run(["unpair", clean_pair], timeout=timeout)
        return {"pair_id": clean_pair, "unpaired": True, "output": proc.stdout.strip()}

    def activate_pair(
        self,
        pair_id: str,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Set a watch-phone pair as active (`x86sim pair_activate PAIR`)."""
        clean_pair = _validate_pair_id(pair_id)
        proc = self._run(["pair_activate", clean_pair], timeout=timeout)
        return {"pair_id": clean_pair, "active": True, "output": proc.stdout.strip()}

    def set_pair_together(
        self,
        pair_id: str,
        together: bool,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Configure whether a watch and its paired iPhone start/stop together."""
        clean_pair = _validate_pair_id(pair_id)
        if not isinstance(together, bool):
            raise IphoneBridgeError(f"together must be a bool, got {type(together).__name__}")
        mode = "on" if together else "off"
        proc = self._run(["pair_set", clean_pair, "--together", mode], timeout=timeout)
        return {
            "pair_id": clean_pair,
            "together": together,
            "output": proc.stdout.strip(),
        }

    def list_pairs(self, *, timeout: float = DEFAULT_X86SIM_TIMEOUT) -> list[X86SimPair]:
        """List configured watch-to-iPhone pairs (`x86sim list pairs --json`)."""
        proc = self._run(["list", "pairs", "--json"], timeout=timeout)
        return parse_x86sim_pairs_json(proc.stdout)

    def crown(
        self,
        name: str,
        delta: float,
        *,
        steps: int | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Turn the Digital Crown on Apple Watch or Apple Vision Pro."""
        clean_name = _validate_device_name(name)
        clean_delta = _validate_finite_float(delta, label="delta", minimum=-1000.0, maximum=1000.0)
        args = ["--phone", clean_name, "crown", f"{clean_delta:g}"]
        clean_steps: int | None = None
        if steps is not None:
            clean_steps = _validate_int_range(steps, label="steps", minimum=1, maximum=1000)
            args.append(str(clean_steps))
        proc = self._run(args, timeout=timeout)
        return {
            "device": clean_name,
            "delta": clean_delta,
            "steps": clean_steps,
            "output": proc.stdout.strip(),
        }

    def gesture(
        self,
        name: str,
        gesture_name: str,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Trigger an Apple Watch hand gesture (`doubletap` or `wristflick`)."""
        clean_name = _validate_device_name(name)
        clean_gesture = gesture_name.strip().lower() if isinstance(gesture_name, str) else ""
        if clean_gesture not in VALID_GESTURES:
            valid = ", ".join(sorted(VALID_GESTURES))
            raise IphoneBridgeError(
                f"Invalid watch gesture {gesture_name!r}; expected one of: {valid}"
            )
        proc = self._run(["--phone", clean_name, "gesture", clean_gesture], timeout=timeout)
        return {
            "device": clean_name,
            "gesture": clean_gesture,
            "output": proc.stdout.strip(),
        }

    def button(
        self,
        name: str,
        button_name: str,
        *,
        ms: int | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Press a hardware or Siri Remote button (`select`, `menu`, `tv`, `playpause`, ...)."""
        clean_name = _validate_device_name(name)
        clean_btn = button_name.strip().lower() if isinstance(button_name, str) else ""
        if clean_btn not in VALID_BUTTONS:
            valid = ", ".join(sorted(VALID_BUTTONS))
            raise IphoneBridgeError(
                f"Invalid hardware button {button_name!r}; expected one of: {valid}"
            )
        args = ["--phone", clean_name, "button", clean_btn]
        clean_ms: int | None = None
        if ms is not None:
            clean_ms = _validate_int_range(ms, label="ms", minimum=1, maximum=10_000)
            args.append(str(clean_ms))
        proc = self._run(args, timeout=timeout)
        return {
            "device": clean_name,
            "button": clean_btn,
            "ms": clean_ms,
            "output": proc.stdout.strip(),
        }

    def snapshot(
        self,
        name: str,
        *,
        diff: bool = False,
        all_elements: bool = False,
        as_json: bool = True,
        compact: bool = False,
        ocr: bool = False,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Capture fast (10-35 ms) accessibility snapshot of the front screen."""
        clean_name = _validate_device_name(name)
        if compact and not as_json:
            raise IphoneBridgeError(
                "Cannot combine --compact with --text",
                hint="--compact emits compact JSON; omit --text or omit --compact.",
            )
        args = ["--phone", clean_name, "snapshot"]
        if diff:
            args.append("--diff")
        if all_elements:
            args.append("--all")
        if compact:
            args.append("--compact")
        elif as_json:
            args.append("--json")
        if ocr:
            args.append("--ocr")
        t0 = time.monotonic()
        proc = self._run(args, timeout=timeout)
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        raw = proc.stdout.strip()
        if as_json or compact:
            try:
                parsed = json.loads(raw)
                return {
                    "device": clean_name,
                    "elapsed_ms": elapsed_ms,
                    "snapshot": parsed,
                }
            except (json.JSONDecodeError, ValueError):
                pass
        return {
            "device": clean_name,
            "elapsed_ms": elapsed_ms,
            "text": raw,
        }

    def tap(
        self,
        name: str,
        target: str | None = None,
        *,
        x: int | None = None,
        y: int | None = None,
        long_press_ms: int | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Tap an accessibility element target or device pixel coordinates (x, y)."""
        clean_name = _validate_device_name(name)
        has_target = target is not None
        has_xy = x is not None or y is not None
        if has_target == has_xy:
            raise IphoneBridgeError(
                "Specify either an accessibility target OR pixel coordinates (x and y)",
                hint="Examples: tap(dev, '@e3') or tap(dev, x=200, y=400).",
            )
        if has_xy:
            if x is None or y is None:
                raise IphoneBridgeError("Coordinate tap requires both x and y")
            if long_press_ms is not None:
                raise IphoneBridgeError(
                    "--long-press-ms requires an accessibility target, not raw pixel coordinates"
                )
            clean_x = _validate_int_range(x, label="x", minimum=0, maximum=16_384)
            clean_y = _validate_int_range(y, label="y", minimum=0, maximum=16_384)
            proc = self._run(
                ["--phone", clean_name, "tap", str(clean_x), str(clean_y)],
                timeout=timeout,
            )
            return {
                "device": clean_name,
                "x": clean_x,
                "y": clean_y,
                "output": proc.stdout.strip(),
            }

        assert target is not None
        clean_target = _validate_target_selector(target)
        if long_press_ms is not None:
            clean_ms = _validate_int_range(
                long_press_ms, label="long_press_ms", minimum=50, maximum=10_000
            )
            args = [
                "--phone",
                clean_name,
                "long-press",
                clean_target,
                "--ms",
                str(clean_ms),
            ]
        else:
            clean_ms = None
            args = ["--phone", clean_name, "tap", clean_target]
        proc = self._run(args, timeout=timeout)
        return {
            "device": clean_name,
            "target": clean_target,
            "long_press_ms": clean_ms,
            "output": proc.stdout.strip(),
        }

    def type_text(
        self,
        name: str,
        text: str,
        *,
        into: str | None = None,
        clear: bool = False,
        submit: bool = False,
        keys: bool = False,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Type text into the focused field or an accessibility target (`--into`)."""
        clean_name = _validate_device_name(name)
        clean_text = _validate_input_text(text)
        args = ["--phone", clean_name, "type", clean_text]
        clean_into: str | None = None
        if into is not None:
            clean_into = _validate_target_selector(into, label="into target")
            args.extend(["--into", clean_into])
        if clear:
            args.append("--clear")
        if submit:
            args.append("--submit")
        if keys:
            args.append("--keys")
        try:
            proc = self._run(args, timeout=timeout)
        except SubprocessError as exc:
            redacted_args = ["--phone", clean_name, "type", "<redacted>", *args[4:]]
            raise SubprocessError(
                f"x86sim type command failed for device {clean_name!r} "
                f"(exit code {exc.returncode}); typed text redacted",
                cmd=build_x86sim_argv(self.binary, redacted_args),
                returncode=exc.returncode,
                stderr="",
            ) from None
        return {
            "device": clean_name,
            "into": clean_into,
            "length": len(clean_text),
            "output": proc.stdout.strip(),
        }

    def swipe(
        self,
        name: str,
        *,
        direction: str | None = None,
        x1: int | None = None,
        y1: int | None = None,
        x2: int | None = None,
        y2: int | None = None,
        ms: int | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Perform a directional swipe (`up|down|left|right|home|back`) or coordinate swipe."""
        clean_name = _validate_device_name(name)
        coords = (x1, y1, x2, y2)
        has_dir = direction is not None
        has_any_coord = any(c is not None for c in coords)
        if has_dir == has_any_coord:
            raise IphoneBridgeError(
                "Specify either direction (up/down/left/right/home/back) OR x1, y1, x2, y2"
            )
        if has_dir:
            if not isinstance(direction, str):
                raise IphoneBridgeError(f"Invalid swipe direction {direction!r}")
            if ms is not None:
                raise IphoneBridgeError(
                    "--ms is only supported for coordinate swipes, not directional swipes"
                )
            clean_dir = direction.strip().lower()
            if clean_dir not in VALID_SWIPE_DIRECTIONS:
                valid = ", ".join(sorted(VALID_SWIPE_DIRECTIONS))
                raise IphoneBridgeError(
                    f"Invalid swipe direction {direction!r}; expected one of: {valid}"
                )
            proc = self._run(["--phone", clean_name, "swipe", clean_dir], timeout=timeout)
            return {
                "device": clean_name,
                "direction": clean_dir,
                "output": proc.stdout.strip(),
            }

        if any(c is None for c in coords):
            raise IphoneBridgeError("Coordinate swipe requires all four of x1, y1, x2, y2")
        assert x1 is not None and y1 is not None and x2 is not None and y2 is not None
        cx1 = _validate_int_range(x1, label="x1", minimum=0, maximum=16_384)
        cy1 = _validate_int_range(y1, label="y1", minimum=0, maximum=16_384)
        cx2 = _validate_int_range(x2, label="x2", minimum=0, maximum=16_384)
        cy2 = _validate_int_range(y2, label="y2", minimum=0, maximum=16_384)
        args = ["--phone", clean_name, "swipe", str(cx1), str(cy1), str(cx2), str(cy2)]
        clean_ms: int | None = None
        if ms is not None:
            clean_ms = _validate_int_range(ms, label="ms", minimum=1, maximum=10_000)
            args.append(str(clean_ms))
        proc = self._run(args, timeout=timeout)
        return {
            "device": clean_name,
            "coords": [cx1, cy1, cx2, cy2],
            "ms": clean_ms,
            "output": proc.stdout.strip(),
        }

    def biometric(
        self,
        name: str,
        action: str,
        *,
        kind: str | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Simulate Face ID, Touch ID, or Optic ID enrollment / match / non-match."""
        clean_name = _validate_device_name(name)
        clean_action = action.strip().lower() if isinstance(action, str) else ""
        if clean_action not in VALID_BIOMETRIC_ACTIONS:
            valid = ", ".join(sorted(VALID_BIOMETRIC_ACTIONS))
            raise IphoneBridgeError(
                f"Invalid biometric action {action!r}; expected one of: {valid}"
            )
        args = ["--phone", clean_name, "biometric", clean_action]
        clean_kind: str | None = None
        if kind is not None:
            if not isinstance(kind, str):
                raise IphoneBridgeError(f"Invalid biometric kind {kind!r}")
            clean_kind = kind.strip().lower()
            if clean_kind not in VALID_BIOMETRIC_KINDS:
                valid_k = ", ".join(sorted(VALID_BIOMETRIC_KINDS))
                raise IphoneBridgeError(
                    f"Invalid biometric kind {kind!r}; expected one of: {valid_k}"
                )
            args.append(clean_kind)
        proc = self._run(args, timeout=timeout)
        return {
            "device": clean_name,
            "action": clean_action,
            "kind": clean_kind,
            "output": proc.stdout.strip(),
        }

    def fidelity(
        self,
        name: str,
        mode: str | None = None,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Query or set device fidelity (`fast` for 2x + reduced effects, `high` for native)."""
        clean_name = _validate_device_name(name)
        args = ["--phone", clean_name, "fidelity"]
        clean_mode: str | None = None
        if mode is not None:
            if not isinstance(mode, str):
                raise IphoneBridgeError(f"Invalid fidelity mode {mode!r}")
            clean_mode = mode.strip().lower()
            if clean_mode not in VALID_FIDELITY_MODES:
                valid = ", ".join(sorted(VALID_FIDELITY_MODES))
                raise IphoneBridgeError(f"Invalid fidelity mode {mode!r}; expected one of: {valid}")
            args.append(clean_mode)
        proc = self._run(args, timeout=timeout)
        out_str = proc.stdout.strip()
        return {
            "device": clean_name,
            "mode": clean_mode or out_str,
            "output": out_str,
        }

    def open_hub(
        self,
        target: str | None = None,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Open the x86sim desktop hub GUI window (optionally focused on a page or device)."""
        args = ["open"]
        clean_target: str | None = None
        if target is not None:
            if not isinstance(target, str):
                raise IphoneBridgeError(f"Invalid open target {target!r}")
            raw_t = target.strip()
            if raw_t.lower() in VALID_OPEN_PAGES:
                clean_target = raw_t.lower()
            else:
                clean_target = _validate_device_name(raw_t)
            args.append(clean_target)
        proc = self._run(args, timeout=timeout)
        return {"target": clean_target or "hub", "output": proc.stdout.strip()}

    def serve(
        self,
        action: str = "status",
        *,
        listen: str | None = None,
        phone: str | None = None,
        background: bool = True,
        ttl: str | None = None,
        control: bool = False,
        open_browser: bool = False,
        tunnel: str | None = None,
        timeout: float = 45.0,
    ) -> dict[str, Any]:
        """Control the x86sim live H.264/JPEG browser viewer (`start`, `status`, `stop`, `link`)."""
        clean_action = action.strip().lower() if isinstance(action, str) else ""
        if clean_action not in VALID_SERVE_ACTIONS:
            valid = ", ".join(sorted(VALID_SERVE_ACTIONS))
            raise IphoneBridgeError(f"Invalid serve action {action!r}; expected one of: {valid}")

        args = ["serve"]
        if clean_action == "start":
            if control:
                raise IphoneBridgeError(
                    "--control is only supported with 'serve link', not 'serve start'"
                )
            if background:
                args.append("--bg")
            if listen is not None:
                if not isinstance(listen, str):
                    raise IphoneBridgeError(f"Invalid --listen address: {listen!r}")
                clean_listen = listen.strip()
                if not _LISTEN_ADDR_RE.match(clean_listen) or clean_listen.startswith("-"):
                    raise IphoneBridgeError(f"Invalid --listen address: {listen!r}")
                args.extend(["--listen", clean_listen])
            if phone is not None:
                args.extend(["--phone", _validate_device_name(phone)])
            if ttl is not None:
                if not isinstance(ttl, str):
                    raise IphoneBridgeError(f"Invalid --ttl duration: {ttl!r}")
                clean_ttl = ttl.strip()
                if not _TTL_RE.match(clean_ttl):
                    raise IphoneBridgeError(
                        f"Invalid --ttl duration {ttl!r}; expected e.g. '30m', '2h', '1d'"
                    )
                args.extend(["--ttl", clean_ttl])
            if tunnel is not None:
                if not isinstance(tunnel, str):
                    raise IphoneBridgeError(f"Invalid serve tunnel: {tunnel!r}")
                clean_tunnel = tunnel.strip().lower()
                if clean_tunnel not in VALID_SERVE_TUNNELS:
                    valid_t = ", ".join(sorted(VALID_SERVE_TUNNELS))
                    raise IphoneBridgeError(
                        f"Invalid serve tunnel {tunnel!r}; expected one of: {valid_t}"
                    )
                args.append(f"--{clean_tunnel}")
            if open_browser:
                args.append("--open")
            if not background:
                argv = build_x86sim_argv(self.binary, args)
                env = _build_x86sim_env(self.binary, self._env_overrides)
                try:
                    fg_proc = subprocess.run(argv, env=env, check=False)
                except KeyboardInterrupt:
                    return {
                        "action": clean_action,
                        "foreground": True,
                        "interrupted": True,
                        "output": "",
                    }
                except OSError as exc:
                    raise SubprocessError(
                        f"Failed to execute x86sim ({self.binary}): {exc}",
                        cmd=argv,
                    ) from exc
                sigint_rc = -int(getattr(signal, "SIGINT", 2))
                if fg_proc.returncode not in (0, 130, sigint_rc):
                    raise SubprocessError(
                        f"x86sim {' '.join(args)} failed with exit code {fg_proc.returncode}",
                        cmd=argv,
                        returncode=fg_proc.returncode,
                    )
                return {
                    "action": clean_action,
                    "foreground": True,
                    "interrupted": fg_proc.returncode != 0,
                    "returncode": fg_proc.returncode,
                    "output": "",
                }
        elif clean_action == "status":
            unsupported = [
                flag
                for flag, present in (
                    ("--listen", listen is not None),
                    ("--phone", phone is not None),
                    ("--foreground", not background),
                    ("--ttl", ttl is not None),
                    ("--control", control),
                    ("--open", open_browser),
                    ("--tunnel", tunnel is not None),
                )
                if present
            ]
            if unsupported:
                raise IphoneBridgeError(
                    f"{', '.join(unsupported)} cannot be used with 'serve status'"
                )
            args.append("status")
        elif clean_action == "stop":
            unsupported = [
                flag
                for flag, present in (
                    ("--listen", listen is not None),
                    ("--phone", phone is not None),
                    ("--foreground", not background),
                    ("--ttl", ttl is not None),
                    ("--control", control),
                    ("--open", open_browser),
                )
                if present
            ]
            if unsupported:
                raise IphoneBridgeError(
                    f"{', '.join(unsupported)} cannot be used with 'serve stop'"
                )
            args.append("stop")
            if tunnel is not None:
                if not isinstance(tunnel, str):
                    raise IphoneBridgeError(f"Invalid serve tunnel: {tunnel!r}")
                clean_tunnel = tunnel.strip().lower()
                if clean_tunnel not in VALID_SERVE_TUNNELS:
                    valid_t = ", ".join(sorted(VALID_SERVE_TUNNELS))
                    raise IphoneBridgeError(
                        f"Invalid serve tunnel {tunnel!r}; expected one of: {valid_t}"
                    )
                args.append(clean_tunnel)
        elif clean_action == "link":
            unsupported = [
                flag
                for flag, present in (
                    ("--listen", listen is not None),
                    ("--foreground", not background),
                    ("--open", open_browser),
                    ("--tunnel", tunnel is not None),
                )
                if present
            ]
            if unsupported:
                raise IphoneBridgeError(
                    f"{', '.join(unsupported)} cannot be used with 'serve link'"
                )
            args.append("link")
            if phone is not None:
                args.extend(["--phone", _validate_device_name(phone)])
            if control:
                args.append("--control")
            if ttl is not None:
                if not isinstance(ttl, str):
                    raise IphoneBridgeError(f"Invalid --ttl duration: {ttl!r}")
                clean_ttl = ttl.strip()
                if not _TTL_RE.match(clean_ttl):
                    raise IphoneBridgeError(
                        f"Invalid --ttl duration {ttl!r}; expected e.g. '30m', '2h', '1d'"
                    )
                args.extend(["--ttl", clean_ttl])

        proc = self._run(args, timeout=timeout)
        return {"action": clean_action, "output": proc.stdout.strip()}

    def dev_status(self, *, timeout: float = DEFAULT_X86SIM_TIMEOUT) -> DarlingCliSummary:
        """Inspect Linux-native Darling macOS userland and `x86sim dev` toolchain status."""
        proc = self._run(
            ["dev", "status"],
            timeout=timeout,
            allowed_returncodes=frozenset({0, 1}),
        )
        return probe_darling_cli_tools(
            env_overrides=self._env_overrides,
            dev_status_output=proc.stdout,
        )

    def aot_status(self, *, timeout: float = 60.0) -> dict[str, Any]:
        proc = self._run(["aot", "status", "--json"], timeout=timeout)
        try:
            doc = _strict_json_loads(proc.stdout)
        except (json.JSONDecodeError, ValueError) as exc:
            raise HostCheckError(f"Failed to parse x86sim aot status JSON: {exc}") from exc
        if not isinstance(doc, dict):
            raise HostCheckError("x86sim aot status JSON root must be an object")
        return doc

    def aot_update(self, *, timeout: float = 1800.0) -> str:
        proc = self._run(["aot", "update"], timeout=timeout)
        return proc.stdout.strip()

    def benchmark(
        self,
        name: str,
        *,
        samples: int = 3,
        fps_seconds: int = 3,
        timeout: float = 120.0,
    ) -> NativeBenchmarkResult:
        """Measure screenshot latency, FPS, GPU backend, and RAM footprint on a booted device."""
        clean_name = _validate_device_name(name)
        clean_timeout = _validate_timeout(timeout)
        clean_samples = _validate_non_neg_int(
            samples, label="samples", max_value=MAX_BENCHMARK_SAMPLES
        )
        if clean_samples < 1:
            raise IphoneBridgeError("samples must be >= 1")
        clean_fps_secs = _validate_non_neg_int(fps_seconds, label="fps_seconds", max_value=30)
        if clean_fps_secs < 1:
            raise IphoneBridgeError("fps_seconds must be >= 1")

        devices = self.list_devices(timeout=min(clean_timeout, DEFAULT_X86SIM_TIMEOUT))
        dev = next((d for d in devices if d.name == clean_name), None)
        if dev is None:
            raise IphoneBridgeError(
                f"Native simulator device {clean_name!r} not found",
                hint="Run 'simbox native devices' to list devices.",
            )
        if dev.state != "running":
            raise IphoneBridgeError(
                f"Native simulator device {clean_name!r} is {dev.state!r} (must be running)",
                hint=f"Boot it first with 'simbox native boot {clean_name}'.",
            )

        shot_samples: list[float] = []
        try:
            tmp_dir = Path(tempfile.mkdtemp(prefix="simbox-native-bench-"))
        except OSError as exc:
            raise IphoneBridgeError(
                f"Failed to create temporary directory for benchmark screenshots: {exc}"
            ) from exc
        try:
            for idx in range(clean_samples):
                sample_path = tmp_dir / f"sample-{idx}.png"
                t0 = time.monotonic()
                try:
                    self.screenshot(clean_name, sample_path, timeout=min(clean_timeout, 30.0))
                finally:
                    with contextlib.suppress(OSError):
                        sample_path.unlink(missing_ok=True)
                shot_samples.append((time.monotonic() - t0) * 1000.0)
        finally:
            with contextlib.suppress(OSError):
                shutil.rmtree(tmp_dir)

        fps_val: float | None = None
        try:
            fps_proc = self._run(
                ["--phone", clean_name, "fps", str(clean_fps_secs)],
                timeout=float(clean_fps_secs) + 15.0,
            )
            match = _FPS_NUMBER_RE.search(fps_proc.stdout)
            if match:
                parsed_fps = _coerce_finite_float(float(match.group(1)))
                if parsed_fps is not None and parsed_fps >= 0.0:
                    fps_val = parsed_fps
        except SubprocessError:
            fps_val = None

        vendor = classify_gpu_vendor(name=dev.gpu_name or "")
        return NativeBenchmarkResult(
            device=dev.name,
            model=dev.model,
            os_version=dev.os_version,
            gpu_name=dev.gpu_name,
            gpu_vendor=vendor,
            gpu_buffers=dev.gpu_buffers,
            memory_mb=dev.memory_mb,
            gpu_memory_mb=dev.gpu_memory_mb,
            processes=dev.processes,
            screenshot_samples_ms=tuple(shot_samples),
            screenshot_median_ms=statistics.median(shot_samples),
            fps=fps_val,
        )

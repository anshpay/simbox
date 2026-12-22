"""Data models, validators, GPU/host probes, and subprocess runners for x86sim."""

from __future__ import annotations

import errno
import logging
import math
import os
import platform
import re
import shutil
import stat
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from simbox.core.subproc import run_bounded
from simbox.core.validate import (
    has_control_chars,
    safe_int_repr,
    safe_num_repr,
    strict_json_loads,
)
from simbox.errors import (
    HostCheckError,
    IphoneBridgeError,
    SubprocessError,
)
from simbox.paths import (
    SIMBOX_X86SIM_BIN_ENV,
    SimboxPaths,
    find_x86sim_binary,
    xdg_data_home,
)

logger = logging.getLogger("simbox.native")

_has_control_chars = has_control_chars
_safe_int_repr = safe_int_repr
_safe_num_repr = safe_num_repr
_strict_json_loads = strict_json_loads


X86SIM_RELEASES_API = "https://api.github.com/repos/x86sim/x86sim/releases"
DEFAULT_X86SIM_TIMEOUT = 30.0
DEFAULT_X86SIM_FETCH_TIMEOUT = 3600.0
# x86sim 0.12.9 can begin stall recovery at 180s. CPU first boots can take five minutes.
DEFAULT_X86SIM_BOOT_TIMEOUT = 360.0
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
_MAX_ERROR_SNIPPET_CHARS = 2000  # x86sim output tail quoted in SubprocessError message
_MAX_ERROR_OUTPUT_CHARS = 64 * 1024  # bounded x86sim tail stored on SubprocessError
_MAX_JSON_OUTPUT_CHARS = 8 * 1024 * 1024  # 8 MiB safety cap before json.loads
_MAX_CAPTURE_BYTES = 4 * _MAX_JSON_OUTPUT_CHARS  # Allow up to four UTF-8 bytes per character.
_SWIFT_TOOLCHAIN_REL = Path("x86sim-dev") / "swift" / "usr" / "bin"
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
_CANONICAL_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)
_MAX_SIM_ENV_BYTES = 65_536


def extract_x86sim_uuid(raw: object) -> str | None:
    """Return a canonical lowercase UUID if ``raw`` is a UUID string, else ``None``."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not _CANONICAL_UUID_RE.fullmatch(cleaned):
        return None
    return cleaned.lower()


def _open_x86sim_device_dir_fd_with_status(
    raw_path: object,
    *,
    expected_id: str | None = None,
    require_all_markers_valid: bool = True,
) -> tuple[Literal["ok", "absent", "invalid"], Path | None, int | None]:
    """Validate an x86sim device path and return ``(status, path, dir_fd)`` via ``O_NOFOLLOW``."""
    if raw_path is None:
        return "absent", None, None
    if isinstance(raw_path, Path):
        raw_str = str(raw_path)
    elif isinstance(raw_path, str):
        raw_str = raw_path
    else:
        return "invalid", None, None
    if not raw_str:
        return "absent", None, None
    if raw_str != raw_str.strip() or raw_str.startswith("-") or _has_control_chars(raw_str):
        return "invalid", None, None
    candidate = Path(raw_str)
    if not candidate.is_absolute() or ".." in candidate.parts or candidate == candidate.parent:
        return "invalid", None, None
    if isinstance(expected_id, str):
        clean_id = expected_id.strip()
        if clean_id and extract_x86sim_uuid(clean_id) is None and candidate.name != clean_id:
            return "invalid", None, None
    try:
        st_path = os.lstat(candidate)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return "absent", None, None
        return "invalid", None, None
    if not stat.S_ISDIR(st_path.st_mode):
        return "invalid", None, None
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        dir_fd = os.open(candidate, flags)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return "absent", None, None
        return "invalid", None, None
    try:
        st_dir = os.fstat(dir_fd)
        if not stat.S_ISDIR(st_dir.st_mode):
            os.close(dir_fd)
            return "invalid", None, None
        if require_all_markers_valid:
            has_marker = False
            for marker_name, expect_dir in (
                ("data", True),
                ("sim.env", False),
                ("name", False),
                ("model", False),
            ):
                try:
                    m_st = os.stat(marker_name, dir_fd=dir_fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                except OSError:
                    os.close(dir_fd)
                    return "invalid", None, None
                if expect_dir:
                    if not stat.S_ISDIR(m_st.st_mode):
                        os.close(dir_fd)
                        return "invalid", None, None
                    has_marker = True
                else:
                    if not stat.S_ISREG(m_st.st_mode):
                        os.close(dir_fd)
                        return "invalid", None, None
                    has_marker = True
            if not has_marker:
                os.close(dir_fd)
                return "invalid", None, None
    except BaseException:
        os.close(dir_fd)
        raise
    return "ok", candidate, dir_fd


def _open_x86sim_device_dir_fd(
    raw_path: object,
    *,
    expected_id: str | None = None,
) -> tuple[Path, int] | None:
    """Validate an x86sim device path and return ``(path, dir_fd)`` anchored via O_NOFOLLOW."""
    status, candidate, dir_fd = _open_x86sim_device_dir_fd_with_status(
        raw_path, expected_id=expected_id
    )
    if status != "ok" or candidate is None or dir_fd is None:
        return None
    return candidate, dir_fd


def validate_x86sim_device_path(
    raw_path: object,
    *,
    expected_id: str | None = None,
) -> Path | None:
    """Return a validated absolute x86sim device directory ``Path``, or ``None``."""
    opened = _open_x86sim_device_dir_fd(raw_path, expected_id=expected_id)
    if opened is None:
        return None
    candidate, dir_fd = opened
    os.close(dir_fd)
    return candidate


def _read_x86sim_sim_env_bytes(
    raw_path: object,
    *,
    expected_id: str | None = None,
    require_all_markers_valid: bool = True,
) -> tuple[Literal["ok", "absent", "invalid"], bytes | None]:
    """Read bounded ``<device_path>/sim.env`` bytes via anchored ``dir_fd``."""
    dir_status, _candidate, dir_fd = _open_x86sim_device_dir_fd_with_status(
        raw_path,
        expected_id=expected_id,
        require_all_markers_valid=require_all_markers_valid,
    )
    if dir_status != "ok" or dir_fd is None:
        return dir_status, None
    fd: int | None = None
    try:
        file_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd = os.open("sim.env", file_flags, dir_fd=dir_fd)
        except FileNotFoundError:
            return "absent", None
        except OSError:
            return "invalid", None
        try:
            st = os.fstat(fd)
        except OSError:
            return "invalid", None
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_SIM_ENV_BYTES:
            return "invalid", None
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = os.read(fd, _MAX_SIM_ENV_BYTES + 1 - total)
            except OSError:
                return "invalid", None
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > _MAX_SIM_ENV_BYTES:
                return "invalid", None
    finally:
        if fd is not None:
            os.close(fd)
        os.close(dir_fd)
    return "ok", b"".join(chunks)


def _parse_sim_env_uuid_lines(raw_bytes: bytes) -> tuple[frozenset[str], bool]:
    """Return ``(canonical_uuids, saw_malformed_declaration)`` from ``sim.env`` bytes."""
    text = raw_bytes.decode("utf-8", errors="replace")
    found_uuids: set[str] = set()
    saw_malformed = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, sep, val = line.partition("=")
        if sep != "=" or key.strip() != "SIMULATOR_UDID":
            continue
        cleaned_val = val.strip()
        if len(cleaned_val) >= 2 and cleaned_val[0] == cleaned_val[-1] and cleaned_val[0] in "'\"":
            cleaned_val = cleaned_val[1:-1].strip()
        uid = extract_x86sim_uuid(cleaned_val)
        if uid is None:
            saw_malformed = True
        else:
            found_uuids.add(uid)
    return frozenset(found_uuids), saw_malformed


def collect_x86sim_device_path_uuid_claims(
    raw_path: object,
    *,
    expected_id: str | None = None,
) -> frozenset[str]:
    """Collect every canonical UUID declared in ``<device_path>/sim.env`` for duplicate detection.

    Unlike ``inspect_x86sim_device_udid_from_path`` (which rejects conflicting declarations for
    positive identity resolution), this helper retains every valid canonical UUID claim even when
    ``sim.env`` contains multiple conflicting declarations.
    """
    status, raw_bytes = _read_x86sim_sim_env_bytes(
        raw_path, expected_id=expected_id, require_all_markers_valid=False
    )
    if status != "ok" or raw_bytes is None:
        return frozenset()
    claims, _saw_malformed = _parse_sim_env_uuid_lines(raw_bytes)
    return claims


def x86sim_device_claims_uuid(dev: Any, target_uuid: str) -> bool:
    """Return True if ``dev`` claims ``target_uuid`` via explicit fields or ``sim.env``.

    Checks explicit identity fields first, then reads ``sim.env`` at most once without
    ``expected_id`` restriction so siblings with mismatched folder IDs or conflicting
    ``sim.env`` declarations are still counted as competing UUID claims.
    """
    if dev is None:
        return False
    clean_target = extract_x86sim_uuid(target_uuid)
    if clean_target is None:
        return False
    if isinstance(dev, Mapping):
        for key in ("udid", "uuid", "device_uuid", "id", "device_id"):
            if extract_x86sim_uuid(dev.get(key)) == clean_target:
                return True
        raw_paths: tuple[object, ...] = (dev.get("path"), dev.get("device_path"))
    else:
        for attr in ("udid", "uuid", "device_uuid", "id", "device_id"):
            if extract_x86sim_uuid(getattr(dev, attr, None)) == clean_target:
                return True
        raw_paths = (getattr(dev, "path", None), getattr(dev, "device_path", None))
    checked_paths: list[str | Path] = []
    for raw_path in raw_paths:
        if isinstance(raw_path, (str, Path)) and raw_path and raw_path not in checked_paths:
            checked_paths.append(raw_path)
            if clean_target in collect_x86sim_device_path_uuid_claims(raw_path):
                return True
    return False


def inspect_x86sim_device_udid_from_path(
    raw_path: object,
    *,
    expected_id: str | None = None,
) -> tuple[Literal["ok", "absent", "invalid"], str | None]:
    """Inspect ``<device_path>/sim.env`` via anchored ``dir_fd`` with fail-closed status.

    Returns:
    - ``("ok", uuid)`` when the folder validates and ``sim.env`` defines one valid UUID.
    - ``("absent", None)`` when no path/folder exists or ``sim.env`` is genuinely absent.
    - ``("invalid", None)`` when path/ID/marker validation fails or ``sim.env`` exists but is
      unreadable, non-regular, empty, malformed, oversized, or declares conflicting UUIDs.
    """
    status, raw_bytes = _read_x86sim_sim_env_bytes(raw_path, expected_id=expected_id)
    if status != "ok" or raw_bytes is None:
        return status, None
    found_uuids, saw_malformed = _parse_sim_env_uuid_lines(raw_bytes)
    if saw_malformed or len(found_uuids) != 1:
        return "invalid", None
    return "ok", next(iter(found_uuids))


def read_x86sim_device_udid_from_path(
    raw_path: object,
    *,
    expected_id: str | None = None,
) -> str | None:
    """Read ``SIMULATOR_UDID`` safely from ``<device_path>/sim.env`` via anchored ``dir_fd``."""
    status, uid = inspect_x86sim_device_udid_from_path(raw_path, expected_id=expected_id)
    return uid if status == "ok" else None


def inspect_x86sim_device_identity(
    dev: Any,
) -> tuple[Literal["ok", "absent", "invalid"], str | None]:
    """Inspect and resolve a canonical lowercase simulator UUID from one ``sim.env`` read.

    Returns:
    - ``("ok", uuid)`` when explicit UUID fields and/or ``<device.path>/sim.env`` agree on
      exactly one canonical lowercase UUID.
    - ``("absent", None)`` when no explicit UUID is present and ``sim.env``/path metadata is
      genuinely absent.
    - ``("invalid", None)`` when multiple explicit UUIDs disagree, path/``sim.env`` metadata is
      invalid/corrupt/conflicting, or an explicit UUID disagrees with ``sim.env``.
    """
    if dev is None:
        return "absent", None
    explicit_uuids: set[str] = set()
    if isinstance(dev, Mapping):
        for key in ("udid", "uuid", "device_uuid", "id", "device_id"):
            uid = extract_x86sim_uuid(dev.get(key))
            if uid is not None:
                explicit_uuids.add(uid)
        raw_path = dev.get("path")
        raw_id = dev.get("id")
    else:
        for attr in ("udid", "uuid", "device_uuid", "id", "device_id"):
            uid = extract_x86sim_uuid(getattr(dev, attr, None))
            if uid is not None:
                explicit_uuids.add(uid)
        raw_path = getattr(dev, "path", None)
        raw_id = getattr(dev, "id", None)
    if len(explicit_uuids) > 1:
        return "invalid", None
    expected_id = raw_id if isinstance(raw_id, str) else None
    env_status, env_uid = inspect_x86sim_device_udid_from_path(raw_path, expected_id=expected_id)
    if env_status == "invalid":
        return "invalid", None
    if explicit_uuids:
        explicit_uid = next(iter(explicit_uuids))
        if env_status == "ok" and env_uid != explicit_uid:
            return "invalid", None
        return "ok", explicit_uid
    if env_status == "ok" and env_uid is not None:
        return "ok", env_uid
    return "absent", None


def resolve_x86sim_device_uuid(dev: Any) -> str | None:
    """Resolve a canonical lowercase simulator UUID from an x86sim device or mapping.

    Supports both explicit UUID fields (``udid``, ``uuid``, ``device_uuid``, ``id``, ``device_id``)
    and x86sim v0.12.6 schema-1 folder IDs (``device-a64-<slug>``) whose canonical
    ``SIMULATOR_UDID`` lives in ``<device.path>/sim.env``. Returns ``None`` on ambiguity,
    invalid/conflicting ``sim.env`` or path evidence, or disagreement between explicit fields
    and ``sim.env``.
    """
    status, uid = inspect_x86sim_device_identity(dev)
    return uid if status == "ok" else None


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


def _has_libfuse2(*, timeout: float = 5.0) -> bool:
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
                timeout=timeout,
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


def has_usable_fuse(*, timeout: float = 5.0) -> bool:
    """Return True if /dev/fuse is R/W AND native libfuse.so.2 is available for AppImages."""
    try:
        st = os.stat(_DEV_FUSE)
    except OSError:
        return False
    if not (stat.S_ISCHR(st.st_mode) and os.access(_DEV_FUSE, os.R_OK | os.W_OK)):
        return False
    return _has_libfuse2(timeout=timeout)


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
    udid: str | None = None
    uuid: str | None = None
    device_uuid: str | None = None
    device_id: str | None = None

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
            **{
                field: value
                for field in ("udid", "uuid", "device_uuid", "device_id")
                if (value := getattr(self, field)) is not None
            },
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

    @property
    def namespace_free_darling(self) -> bool:
        """Require explicit copy-mode evidence, not just a generic rootless check."""
        checks = [item for item in self.checks if item.name == "Darling"]
        return (
            len(checks) == 1
            and checks[0].level == "ok"
            and checks[0].detail.startswith("runs without root or namespaces (nonroot mode")
        )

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
    device_uuid: str | None = None
    device_path: str | None = None

    def require_ready(self) -> None:
        """Require a confirmed home screen before reporting a completed boot."""
        if not self.reached_home or self.state.strip().lower() not in {"running", "booted"}:
            raise IphoneBridgeError(
                f"Could not confirm home screen readiness for {self.device!r} "
                f"(state={self.state!r}, elapsed={self.elapsed_seconds:.2f}s).",
                hint="Check 'simbox native devices' before retrying the boot.",
            )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "device": self.device,
            "elapsed_seconds": round(self.elapsed_seconds, 2),
            "reached_home": self.reached_home,
            "state": self.state,
            "memory_mb": round(self.memory_mb, 1) if self.memory_mb is not None else None,
            "gpu_name": self.gpu_name,
            "output": self.output,
        }
        if self.device_uuid is not None:
            out["device_uuid"] = self.device_uuid
        if self.device_path is not None:
            out["device_path"] = self.device_path
        return out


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


def _which_in_path(cmd: str, path: str | None) -> str | None:
    """Resolve ``cmd`` against an explicit ``PATH`` while tolerating 1-arg test stubs."""
    if not path:
        return None
    which_fn = shutil.which
    try:
        return which_fn(cmd, path=path)
    except TypeError:
        return which_fn(cmd)


def _executable_file(path: Path) -> bool:
    try:
        st = path.stat()
    except (OSError, ValueError):
        return False
    return stat.S_ISREG(st.st_mode) and os.access(path, os.X_OK)


def _merge_validated_x86sim_env(
    env_overrides: Mapping[str, str] | None = None,
) -> dict[str, str]:
    env = dict(os.environ)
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


def _managed_swift_bin_dir_from_env(env: Mapping[str, str]) -> Path | None:
    """Resolve x86sim's user-only Swift bin dir from child env without failing on missing HOME."""
    raw_xdg = env.get("XDG_DATA_HOME", "")
    if raw_xdg and not _has_control_chars(raw_xdg):
        candidate = Path(raw_xdg)
        if candidate.is_absolute():
            return candidate / _SWIFT_TOOLCHAIN_REL
    raw_home = env.get("HOME", "")
    if raw_home and not _has_control_chars(raw_home):
        home_path = Path(raw_home)
        if home_path.is_absolute():
            return home_path / ".local" / "share" / _SWIFT_TOOLCHAIN_REL
        return None
    try:
        return xdg_data_home() / _SWIFT_TOOLCHAIN_REL
    except (RuntimeError, ValueError, OSError):
        return None


def resolve_swift_binary(env_overrides: Mapping[str, str] | None = None) -> Path | None:
    """Return ``swift`` from child PATH or x86sim's managed toolchain, if executable."""
    merged = _merge_validated_x86sim_env(env_overrides)
    on_path = _which_in_path("swift", merged.get("PATH", os.defpath))
    if on_path:
        return Path(on_path)
    swift_bin = _managed_swift_bin_dir_from_env(merged)
    if swift_bin is None:
        return None
    candidate = swift_bin / "swift"
    return candidate if _executable_file(candidate) else None


def _bounded_tail(text: str, max_chars: int) -> str:
    """Return at most ``max_chars`` characters from the end of ``text``."""
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    if max_chars <= 3:
        return text[-max_chars:]
    return "..." + text[-(max_chars - 3) :]


FUSE_PROBE_MAX_TIMEOUT = 5.0
FUSE_PROBE_BUDGET_FRACTION = 0.25
FUSE_PROBE_MIN_BUDGET = 0.4


def _build_x86sim_env(
    binary_path: Path,
    env_overrides: Mapping[str, str] | None = None,
    *,
    fuse_timeout: float | None = 5.0,
) -> dict[str, str]:
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    is_appimage = binary_path.name.lower().endswith(".appimage")
    explicit_extract_env = "APPIMAGE_EXTRACT_AND_RUN" in env or (
        env_overrides is not None and "APPIMAGE_EXTRACT_AND_RUN" in env_overrides
    )
    # Auto-enable extract-and-run for AppImages on FUSE-less / fuse3-only Linux hosts.
    if (
        is_appimage
        and not explicit_extract_env
        and (fuse_timeout is None or fuse_timeout <= 0 or not has_usable_fuse(timeout=fuse_timeout))
    ):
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
    if _which_in_path("swift", env.get("PATH", os.defpath)) is None:
        swift_bin = _managed_swift_bin_dir_from_env(env)
        if swift_bin is not None and _executable_file(swift_bin / "swift"):
            current_path = env.get("PATH", os.defpath)
            env["PATH"] = (
                f"{swift_bin}{os.pathsep}{current_path}" if current_path else str(swift_bin)
            )
    return env


def _run_x86sim(
    binary_path: Path,
    args: Sequence[str],
    *,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
    allowed_returncodes: frozenset[int] = frozenset({0}),
    cwd: Path | str | None = None,
    on_stderr_chunk: Callable[[bytes], None] | None = None,
) -> subprocess.CompletedProcess[str]:
    # The tunnel command adds a minute of setup/teardown to the maximum 24h hold.
    limit = _MAX_TIMEOUT_SECONDS + (60 if list(args[:3]) == ["dev", "device", "tailnet"] else 0)
    clean_timeout = _validate_timeout(timeout, max_value=limit)
    deadline = time.monotonic() + clean_timeout
    clean_cwd: str | None = (
        str(_validate_path(cwd, "working directory").absolute()) if cwd is not None else None
    )
    argv = build_x86sim_argv(binary_path, args)
    is_appimage = binary_path.name.lower().endswith(".appimage")
    explicit_extract_env = "APPIMAGE_EXTRACT_AND_RUN" in os.environ or (
        env_overrides is not None and "APPIMAGE_EXTRACT_AND_RUN" in env_overrides
    )
    # CocoaPods normalizes project paths in Ruby. LC_ALL=C overrides x86sim's
    # UTF-8 LANG fallback and makes those paths binary strings.
    if (
        len(args) >= 2
        and args[0] == "dev"
        and args[1] in {"build", "run", "test", "ship", "flutter", "pod"}
    ):
        env_overrides = {"LC_ALL": "C.UTF-8", **(env_overrides or {})}
    fuse_timeout: float | None = None
    if is_appimage and not explicit_extract_env:
        remaining_before_probe = deadline - time.monotonic()
        if remaining_before_probe >= FUSE_PROBE_MIN_BUDGET:
            fuse_timeout = min(
                remaining_before_probe * FUSE_PROBE_BUDGET_FRACTION,
                FUSE_PROBE_MAX_TIMEOUT,
            )
    env = _build_x86sim_env(binary_path, env_overrides, fuse_timeout=fuse_timeout)

    def _exec_once(run_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        try:
            remaining = deadline - time.monotonic() if is_appimage else clean_timeout
            if remaining <= 0:
                raise subprocess.TimeoutExpired(argv, clean_timeout)
            return run_bounded(
                argv,
                env=run_env,
                cwd=clean_cwd,
                timeout=remaining,
                max_bytes=_MAX_CAPTURE_BYTES,
                on_stderr_chunk=on_stderr_chunk,
            )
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

    if proc.returncode not in allowed_returncodes:
        # Check the exit code BEFORE output size: long builds may emit megabytes and succeed,
        # and the actionable compiler/build failure sits at the tail of the log, not the head.
        combined = proc.stderr.strip() or proc.stdout.strip()
        tail = _bounded_tail(combined, _MAX_ERROR_SNIPPET_CHARS)
        output_truncated = (
            len(proc.stdout) > _MAX_OUTPUT_CHARS or len(proc.stderr) > _MAX_OUTPUT_CHARS
        )
        hint_parts: list[str] = []
        if is_appimage and _is_appimage_fuse_error(proc.stderr, proc.stdout):
            hint_parts.append("Install libfuse2 or run with APPIMAGE_EXTRACT_AND_RUN=1.")
        if output_truncated:
            hint_parts.append(
                f"x86sim printed more than {_MAX_OUTPUT_CHARS} characters; only the tail "
                "is shown. Re-run the x86sim command directly to see the full log."
            )
        raise SubprocessError(
            f"x86sim {' '.join(args)} failed with exit code {proc.returncode}"
            + (f": {tail}" if tail else ""),
            cmd=argv,
            returncode=proc.returncode,
            stdout=_bounded_tail(proc.stdout, _MAX_ERROR_OUTPUT_CHARS),
            stderr=_bounded_tail(proc.stderr, _MAX_ERROR_OUTPUT_CHARS),
            hint=" ".join(hint_parts) or None,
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

    if proc.returncode not in allowed_returncodes:
        raise SubprocessError(
            f"x86sim {' '.join(args)} failed with exit code {proc.returncode}",
            cmd=argv,
            returncode=proc.returncode,
        )
    return proc


# Public names for clean intra-package and cross-package imports (no _private imports)
validate_timeout = _validate_timeout
validate_non_neg_int = _validate_non_neg_int
validate_int_range_native = _validate_int_range
validate_finite_float_native = _validate_finite_float
validate_pair_id = _validate_pair_id
validate_target_selector = _validate_target_selector
validate_input_text = _validate_input_text
validate_path = _validate_path
validate_device_name = _validate_device_name
validate_model_name = _validate_model_name
validate_build_id = _validate_build_id
validate_bundle_id = _validate_bundle_id
validate_url = _validate_url
validate_gpu_selector = _validate_gpu_selector
coerce_non_neg_int = _coerce_non_neg_int
coerce_finite_float = _coerce_finite_float
is_appimage_fuse_error = _is_appimage_fuse_error
build_x86sim_env = _build_x86sim_env
run_x86sim = _run_x86sim
run_x86sim_interactive = _run_x86sim_interactive

BUILD_ID_RE = _BUILD_ID_RE
BUILD_LETTER_TO_PLATFORM = _BUILD_LETTER_TO_PLATFORM
BUILD_PREFIX_LETTER_RE = _BUILD_PREFIX_LETTER_RE
MAX_OUTPUT_CHARS = _MAX_OUTPUT_CHARS
MAX_JSON_OUTPUT_CHARS = _MAX_JSON_OUTPUT_CHARS
MAX_MANIFEST_BYTES = _MAX_MANIFEST_BYTES
MAX_TIMEOUT_SECONDS = _MAX_TIMEOUT_SECONDS
MAX_MIN_FREE_GB = _MAX_MIN_FREE_GB
MAX_RELEASE_PAGES = _MAX_RELEASE_PAGES
POSTURE_TO_DEGREES = _POSTURE_TO_DEGREES
VALID_RUNTIME_PLATFORMS = _VALID_RUNTIME_PLATFORMS
RUNTIME_PLATFORM_CLI_MAP = _RUNTIME_PLATFORM_CLI_MAP
VALID_CHECK_LEVELS = _VALID_CHECK_LEVELS
VALID_GPU_TYPES = _VALID_GPU_TYPES
VALID_SIZE_UNITS = _VALID_SIZE_UNITS
LISTEN_ADDR_RE = _LISTEN_ADDR_RE
TTL_RE = _TTL_RE
ASCII_UINT_RE = _ASCII_UINT_RE
ASCII_FLOAT_RE = _ASCII_FLOAT_RE
DEVICE_ID_RE = _DEVICE_ID_RE
RESOLUTION_RE = _RESOLUTION_RE
SCALE_RE = _SCALE_RE
FPS_NUMBER_RE = _FPS_NUMBER_RE

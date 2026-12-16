"""Pluggable SimboxDriver structural protocol, DriverRegistry, and host probes."""

from __future__ import annotations

import base64
import binascii
import contextlib
import errno
import inspect
import math
import os
import platform
import plistlib
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import time
import xml.parsers.expat
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any, Protocol, runtime_checkable

from simbox.core.fs import (
    atomic_write_bytes,
    fsync_dir,
    read_bounded_proc_bytes,
    read_bounded_regular_bytes,
    remove_path_force,
    try_atomic_dir_exchange,
)
from simbox.core.validate import has_control_chars, has_surrogates
from simbox.errors import FabricError, SimboxError
from simbox.fabric.models import (
    MAX_DETAIL_LENGTH,
    MAX_JSON_DEPTH,
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    is_uuid_identifier,
    validate_fabric_slug,
    validate_tart_oci_ref,
)

_PROC_MEMINFO = Path("/proc/meminfo")
_MAX_MEMINFO_BYTES = 256 * 1024  # 256 KiB cap for /proc/meminfo
_MEMTOTAL_RE = re.compile(r"^MemTotal:[ \t]+([0-9]{1,20})[ \t]+kB\Z")
_FABRIC_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:=/-]{0,127}\Z")
_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,254}\Z")
_LOCALE_RE = re.compile(r"^[A-Za-z]{2,3}(?:[_-][A-Za-z0-9]{2,8}){0,3}\Z", re.ASCII)
_DEFAULT_FALLBACK_MEMORY_GB = 1.0

VALID_UI_APPEARANCES: frozenset[str] = frozenset({"light", "dark", "liquid-glass"})
VALID_UI_POSTURES: frozenset[str] = frozenset(
    {"default", "folded", "unfolded", "half-portrait", "half-landscape", "both"}
)
POSTURE_ANGLE_ALIASES: dict[str, str] = {
    "0": "folded",
    "90": "half-portrait",
    "180": "unfolded",
}
_PLIST_TYPE_MARKER = "__simbox_plist_type__"
DYNAMIC_TYPE_TO_SIMCTL: dict[str, str] = {
    "XS": "extra-small",
    "S": "small",
    "M": "medium",
    "L": "large",
    "XL": "extra-large",
    "XXL": "extra-extra-large",
    "XXXL": "extra-extra-extra-large",
    "AX1": "accessibility-medium",
    "AX2": "accessibility-large",
    "AX3": "accessibility-extra-large",
    "AX4": "accessibility-extra-extra-large",
    "AX5": "accessibility-extra-extra-extra-large",
}
VALID_TCC_SERVICES: frozenset[str] = frozenset(
    {
        "all",
        "bluetooth",
        "calendar",
        "camera",
        "contacts",
        "contacts-limited",
        "faceid",
        "health",
        "location",
        "location-always",
        "media-library",
        "microphone",
        "motion",
        "notifications",
        "photos",
        "photos-add",
        "reminders",
        "siri",
    }
)
VALID_TCC_ACTIONS: frozenset[str] = frozenset({"grant", "revoke", "reset"})
SIMSTATE_ALLOWED_SUBDIRS: tuple[str, ...] = (
    "Documents",
    "Library/Application Support",
    "Library/Preferences",
)
MAX_SIMSTATE_FILES = 4096
MAX_SIMSTATE_DATA_BYTES = 64 * 1024 * 1024  # 64 MiB
MAX_SIMSTATE_JSON_BYTES = 4 * 1024 * 1024  # 4 MiB
_MAX_STATE_COPY_FILES = MAX_SIMSTATE_FILES
_MAX_STATE_COPY_BYTES = MAX_SIMSTATE_DATA_BYTES


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as an ISO-8601 string."""
    return datetime.now(UTC).isoformat()


def host_cpu_cores() -> int:
    """Return a positive logical CPU core count, falling back safely to 1."""
    try:
        count = os.cpu_count()
    except OSError:
        count = None
    if isinstance(count, int) and not isinstance(count, bool) and count > 0:
        return count
    return 1


def _parse_meminfo_gb(meminfo_path: Path) -> float | None:
    try:
        raw = read_bounded_proc_bytes(meminfo_path, _MAX_MEMINFO_BYTES).decode(
            "utf-8", errors="replace"
        )
    except OSError:
        return None
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped.startswith("MemTotal:"):
            continue
        match = _MEMTOTAL_RE.match(stripped)
        if not match:
            continue
        try:
            kb = int(match.group(1))
        except ValueError:
            return None
        if kb <= 0:
            return None
        gb = kb / (1024.0 * 1024.0)
        if not math.isfinite(gb) or gb <= 0.0:
            return None
        return max(0.01, round(gb, 2))
    return None


def _sysconf_memory_gb() -> float | None:
    if not hasattr(os, "sysconf"):
        return None
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
        phys_pages = os.sysconf("SC_PHYS_PAGES")
    except (AttributeError, ValueError, OSError):
        return None
    if (
        isinstance(page_size, bool)
        or isinstance(phys_pages, bool)
        or not isinstance(page_size, int)
        or not isinstance(phys_pages, int)
        or page_size <= 0
        or phys_pages <= 0
    ):
        return None
    gb = (page_size * phys_pages) / (1024.0**3)
    if not math.isfinite(gb) or gb <= 0.0:
        return None
    return max(0.01, round(gb, 2))


def host_memory_gb(*, meminfo_path: Path | None = None) -> float:
    """Return host physical memory in GiB, never returning ``<= 0`` or raising on missing probes.

    Reads ``/proc/meminfo`` on Linux (or an explicit ``meminfo_path``) first, falls back to
    ``os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")``, and finally returns a safe
    positive default (``1.0``) if host memory cannot be determined.
    """
    if meminfo_path is not None:
        parsed = _parse_meminfo_gb(meminfo_path)
        if parsed is not None:
            return parsed
    elif sys.platform.startswith("linux"):
        parsed = _parse_meminfo_gb(_PROC_MEMINFO)
        if parsed is not None:
            return parsed

    sysconf_gb = _sysconf_memory_gb()
    if sysconf_gb is not None:
        return sysconf_gb
    return _DEFAULT_FALLBACK_MEMORY_GB


def normalize_host_os() -> str:
    """Return a clean, non-empty host OS identifier derived from ``sys.platform``."""
    raw = str(sys.platform).strip().lower()
    if raw.startswith("linux"):
        return "linux"
    if raw == "darwin":
        return "darwin"
    if raw in {"win32", "cygwin", "msys"}:
        return "windows"
    cleaned = sanitize_single_line(raw, max_len=128)
    return cleaned or "unknown"


def normalize_host_arch() -> str:
    """Return a valid fabric slug describing ``platform.machine()``, defaulting to ``unknown``."""
    try:
        raw = str(platform.machine()).strip().lower()
    except OSError:
        raw = ""
    if not raw:
        return "unknown"
    try:
        return validate_fabric_slug(raw, "host_arch")
    except FabricError:
        return "unknown"


def sanitize_single_line(text: str, *, max_len: int = 1024) -> str:
    """Strip disallowed control characters and lone surrogates for single-line metadata fields."""
    chars: list[str] = []
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            continue
        if code in (0x09, 0x0A, 0x0D):
            chars.append(" ")
            continue
        if code < 0x20 or code == 0x7F:
            continue
        chars.append(ch)
    cleaned = " ".join("".join(chars).split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def sanitize_warning(text: str, *, max_len: int = 1024) -> str:
    """Sanitize a warning string so it always satisfies ``NodeCapabilityManifest.warnings``."""
    cleaned = sanitize_single_line(text, max_len=max_len)
    return cleaned or "Unknown driver warning"


def sanitize_detail(text: str, *, max_len: int = MAX_DETAIL_LENGTH) -> str:
    """Sanitize multiline action details for ``DriverActionResult.detail``."""
    chars: list[str] = []
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            continue
        if code in (0x09, 0x0A, 0x0D):
            chars.append(ch)
            continue
        if code < 0x20 or code == 0x7F:
            continue
        chars.append(ch)
    cleaned = "".join(chars)
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def validate_driver_label(label: object, field_name: str = "label") -> str:
    """Validate a node/driver capability label."""
    if not isinstance(label, str) or not label:
        raise FabricError(f"{field_name} must be a non-empty string")
    if "\x00" in label or has_control_chars(label) or has_surrogates(label):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
    if label.startswith("-") or ".." in label or "//" in label or "\\" in label:
        raise FabricError(f"Invalid {field_name} {label!r}")
    if not _FABRIC_LABEL_RE.match(label):
        raise FabricError(f"Invalid {field_name} {label!r}")
    return label


def merge_labels(*groups: Iterable[str]) -> tuple[str, ...]:
    """Validate and deduplicate label groups while preserving order."""
    merged: list[str] = []
    seen: set[str] = set()
    for group in groups:
        if isinstance(group, (str, bytes)):
            raise FabricError(f"labels must be a tuple of strings, got {type(group).__name__}")
        for idx, item in enumerate(group):
            clean = validate_driver_label(item, f"labels[{idx}]")
            if clean not in seen:
                seen.add(clean)
                merged.append(clean)
    return tuple(merged)


def validate_driver_device_name(device_name: object) -> str:
    """Validate a driver target device or VM name."""
    return validate_fabric_slug(device_name, "device_name")


def validate_driver_preset(preset: object, *, allow_oci_ref: bool = False) -> str:
    """Validate an optional device preset / model token (or Tart OCI ref when opted in)."""
    if not isinstance(preset, str):
        raise FabricError(f"preset must be a string, got {type(preset).__name__}")
    if allow_oci_ref and "/" in preset:
        return validate_tart_oci_ref(preset, "preset")
    if not preset or "\x00" in preset or has_control_chars(preset) or has_surrogates(preset):
        raise FabricError(f"Invalid preset {preset!r}")
    if preset != preset.strip() or preset.startswith("-"):
        raise FabricError(f"Invalid preset {preset!r}")
    if ".." in preset or "/" in preset or "\\" in preset or len(preset) > 128:
        raise FabricError(f"Invalid preset {preset!r}")
    return preset


def validate_driver_path(path: object, field_name: str) -> Path:
    """Validate a filesystem path against NUL/control/surrogate chars before any stat/resolve."""
    if not isinstance(path, (Path, str)):
        raise FabricError(f"{field_name} must be a Path or str, got {type(path).__name__}")
    raw = os.fspath(path)
    if (
        not raw
        or "\x00" in raw
        or "\r" in raw
        or "\n" in raw
        or has_control_chars(raw)
        or has_surrogates(raw)
    ):
        raise FabricError(f"Invalid {field_name}: {raw!r}")
    try:
        expanded = Path(raw).expanduser()
    except (RuntimeError, OSError, ValueError) as exc:
        raise FabricError(f"Failed to expand {field_name} {raw!r}: {exc}") from exc
    expanded_str = str(expanded)
    if (
        not expanded_str
        or "\x00" in expanded_str
        or has_control_chars(expanded_str)
        or has_surrogates(expanded_str)
    ):
        raise FabricError(f"Invalid expanded {field_name}: {expanded_str!r}")
    return expanded


def validate_driver_bundle_id(bundle_id: object) -> str:
    """Validate an Apple bundle identifier before passing it to any driver backend."""
    if not isinstance(bundle_id, str) or not _BUNDLE_ID_RE.match(bundle_id):
        raise FabricError(
            f"Invalid bundle_id {bundle_id!r}",
            hint="Pass a valid bundle identifier such as com.example.app.",
        )
    return bundle_id


def validate_driver_launch_args(args: object) -> tuple[str, ...]:
    """Validate app launch arguments tuple."""
    if not isinstance(args, tuple):
        raise FabricError(f"args must be a tuple of strings, got {type(args).__name__}")
    validated: list[str] = []
    for idx, item in enumerate(args):
        if not isinstance(item, str):
            raise FabricError(f"args[{idx}] must be a string, got {type(item).__name__}")
        if "\x00" in item or has_surrogates(item):
            raise FabricError(f"args[{idx}] must not contain NUL or surrogate characters")
        if len(item) > MAX_DETAIL_LENGTH:
            raise FabricError(f"args[{idx}] exceeds maximum length of {MAX_DETAIL_LENGTH}")
        validated.append(item)
    return tuple(validated)


def validate_ui_appearance(appearance: object) -> str:
    """Validate a UI appearance token (``light``, ``dark``, or ``liquid-glass``)."""
    if not isinstance(appearance, str):
        raise FabricError(f"appearance must be a string, got {type(appearance).__name__}")
    norm = appearance.strip().lower()
    if norm not in VALID_UI_APPEARANCES:
        allowed = ", ".join(sorted(VALID_UI_APPEARANCES))
        raise FabricError(
            f"Invalid appearance {appearance!r}; expected one of: {allowed}",
            hint=f"Choose one of: {allowed}.",
        )
    return norm


def validate_ui_posture(posture: object) -> str:
    """Validate and normalize a device foldable posture token (including 0/90/180 angles)."""
    if not isinstance(posture, str):
        raise FabricError(f"posture must be a string, got {type(posture).__name__}")
    norm = posture.strip().lower()
    if norm in POSTURE_ANGLE_ALIASES:
        return POSTURE_ANGLE_ALIASES[norm]
    if norm not in VALID_UI_POSTURES:
        allowed = ", ".join(sorted(VALID_UI_POSTURES))
        raise FabricError(
            f"Invalid posture {posture!r}; expected one of: {allowed} (or angles 0, 90, 180)",
            hint=f"Choose one of: {allowed}, or degree angles 0, 90, 180.",
        )
    return norm


def validate_dynamic_type(dynamic_type: object) -> str:
    """Validate a Dynamic Type scale token (``XS``..``XXXL``, ``AX1``..``AX5``)."""
    if not isinstance(dynamic_type, str):
        raise FabricError(f"dynamic_type must be a string, got {type(dynamic_type).__name__}")
    norm = dynamic_type.strip().upper()
    if norm not in DYNAMIC_TYPE_TO_SIMCTL:
        allowed = ", ".join(DYNAMIC_TYPE_TO_SIMCTL)
        raise FabricError(
            f"Invalid dynamic_type {dynamic_type!r}; expected one of: {allowed}",
            hint=f"Choose one of: {allowed}.",
        )
    return norm


def validate_ui_locale(locale: object) -> str:
    """Validate a BCP-47 / POSIX locale identifier such as ``en_US`` or ``ja_JP``."""
    if not isinstance(locale, str) or not _LOCALE_RE.match(locale.strip()):
        raise FabricError(
            f"Invalid locale {locale!r}",
            hint="Use a valid locale identifier such as 'en_US', 'ja_JP', or 'ar_SA'.",
        )
    return locale.strip()


def validate_tcc_permissions(permissions: object) -> dict[str, str]:
    """Validate a mapping of allowlisted Apple TCC privacy services to actions."""
    if not isinstance(permissions, Mapping):
        raise FabricError(
            f"permissions must be a mapping of service -> action, got {type(permissions).__name__}"
        )
    out: dict[str, str] = {}
    for raw_svc, raw_act in permissions.items():
        if not isinstance(raw_svc, str):
            raise FabricError(f"Permission service must be a string, got {type(raw_svc).__name__}")
        svc = raw_svc.strip().lower()
        if svc not in VALID_TCC_SERVICES:
            allowed = ", ".join(sorted(VALID_TCC_SERVICES))
            raise FabricError(
                f"Unsupported TCC permission service {raw_svc!r}",
                hint=f"Allowed TCC services: {allowed}.",
            )
        if not isinstance(raw_act, str):
            raise FabricError(
                f"Permission action for {svc!r} must be a string, got {type(raw_act).__name__}"
            )
        act = raw_act.strip().lower()
        if act not in VALID_TCC_ACTIONS:
            allowed_a = ", ".join(sorted(VALID_TCC_ACTIONS))
            raise FabricError(
                f"Invalid TCC permission action {raw_act!r} for {svc!r}",
                hint=f"Allowed actions: {allowed_a}.",
            )
        out[svc] = act
    return out


def _raise_walk_error(err: OSError) -> None:
    """Fail closed when ``os.walk`` encounters an unreadable directory."""
    target = err.filename if err.filename is not None else "<unknown>"
    raise FabricError(f"Failed to traverse app state directory {target}: {err}") from err


def _resolve_contained_subdir(
    root_resolved: Path,
    rel_sub: str,
    *,
    label: str = "state subdir",
) -> Path | None:
    """Walk every component of ``rel_sub`` under ``root_resolved``, rejecting symlinks/non-dirs."""
    cur = root_resolved
    for seg in rel_sub.split("/"):
        cur = cur / seg
        if not os.path.lexists(cur):
            return None
        if cur.is_symlink() or not cur.is_dir():
            raise FabricError(f"Refusing non-directory or symlinked {label}: {cur}")
    if not cur.resolve(strict=True).is_relative_to(root_resolved):
        raise FabricError(f"State subdir escapes root: {cur}")
    return cur


def capture_app_preferences_defaults(
    container_root: Path,
    bundle_id: str,
    *,
    max_bytes: int = MAX_SIMSTATE_JSON_BYTES,
) -> tuple[dict[str, Any], frozenset[str]]:
    """Inspect ``Library/Preferences`` case-insensitively and read encoded ``UserDefaults``.

    Fails closed on symlinked directories or plists, non-regular plists, unparseable plists,
    or multiple case-colliding entries matching ``<bundle_id>.plist``.

    Returns ``(encoded_defaults, exclude_rel_paths)``. An observed empty ``{}`` dictionary
    plist is intentionally NOT excluded from copied files so it remains distinct from an
    absent preferences plist across capture -> pack -> restore.
    """
    clean_bundle = validate_driver_bundle_id(bundle_id)
    resolved_container = container_root.resolve(strict=True)
    lib_dir = resolved_container / "Library"
    if not os.path.lexists(lib_dir):
        return {}, frozenset()
    if lib_dir.is_symlink():
        raise FabricError(f"Refusing symlinked Library directory in app state: {lib_dir}")
    if not lib_dir.is_dir():
        raise FabricError(f"Expected directory at {lib_dir}, found non-directory")
    prefs_dir = lib_dir / "Preferences"
    if not os.path.lexists(prefs_dir):
        return {}, frozenset()
    if prefs_dir.is_symlink():
        raise FabricError(f"Refusing symlinked Preferences directory in app state: {prefs_dir}")
    if not prefs_dir.is_dir():
        raise FabricError(f"Expected directory at {prefs_dir}, found non-directory")
    if not prefs_dir.resolve(strict=True).is_relative_to(resolved_container):
        raise FabricError(f"Preferences directory escapes app container: {prefs_dir}")

    target_cf = f"{clean_bundle}.plist".casefold()
    matches: list[tuple[Path, str]] = []
    try:
        with os.scandir(prefs_dir) as entries:
            for entry in entries:
                if entry.name.casefold() == target_cf:
                    matches.append((Path(entry.path), entry.name))
    except OSError as exc:
        raise FabricError(f"Failed to scan preferences directory {prefs_dir}: {exc}") from exc

    if not matches:
        return {}, frozenset()
    matches.sort(key=lambda item: item[1])
    if len(matches) > 1:
        names = ", ".join(name for _, name in matches)
        raise FabricError(
            f"Ambiguous preferences plist for {clean_bundle!r} in {prefs_dir}: {names}",
            hint=(
                "Remove duplicate case-conflicting preferences plist files before capturing state."
            ),
        )

    prefs_plist, actual_name = matches[0]
    actual_rel = f"Library/Preferences/{actual_name}"
    if prefs_plist.is_symlink() or not prefs_plist.is_file():
        raise FabricError(f"Refusing symlinked or non-regular preferences plist: {prefs_plist}")
    try:
        raw_plist = read_bounded_regular_bytes(prefs_plist, max_bytes)
    except OSError as exc:
        raise FabricError(f"Failed to read preferences plist {actual_name!r}: {exc}") from exc
    try:
        parsed_plist = plistlib.loads(raw_plist)
    except RecursionError as exc:
        raise FabricError(
            f"Preferences plist exceeds maximum nesting depth: {actual_name!r}",
            hint="Reduce nesting depth in the app preferences plist before capturing state.",
        ) from exc
    except (
        plistlib.InvalidFileException,
        ValueError,
        TypeError,
        AttributeError,
        IndexError,
        LookupError,
        xml.parsers.expat.ExpatError,
    ) as exc:
        raise FabricError(f"Failed to parse app preferences plist {actual_name!r}: {exc}") from exc
    if not isinstance(parsed_plist, Mapping):
        return {}, frozenset()
    defaults_map = encode_plist_defaults(dict(parsed_plist))
    exclude_paths = frozenset({actual_rel}) if defaults_map else frozenset()
    return defaults_map, exclude_paths


def is_keychain_artifact(name: str) -> bool:
    """Exclude Keychain directories, databases, journals and standalone stores at capture."""
    folded = name.casefold()
    return (
        folded in {"keychains", "keychain"}
        or folded.endswith((".keychain", ".keychain-db"))
        or (folded.startswith("keychain") and ".db" in folded)
    )


def copy_contained_regular_files(
    src_root: Path,
    dst_root: Path,
    *,
    subdirs: tuple[str, ...] = SIMSTATE_ALLOWED_SUBDIRS,
    exclude_rel_paths: frozenset[str] = frozenset(),
    max_files: int = _MAX_STATE_COPY_FILES,
    max_bytes: int = _MAX_STATE_COPY_BYTES,
) -> tuple[list[str], int]:
    """Safely copy regular files inside allowlisted ``subdirs`` with strict containment caps.

    Skips missing subdirs, rejects symlinks and special nodes, enforces file-count and
    total-byte limits, and writes atomically with safe regular-file modes (``0o600``).
    """
    resolved_src = src_root.resolve(strict=True)
    if not resolved_src.is_dir():
        raise FabricError(f"State source root is not a directory: {src_root}")
    dst_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    resolved_dst = dst_root.resolve(strict=True)

    copied: list[str] = []
    total_bytes = 0
    for rel_sub in subdirs:
        sub_src = _resolve_contained_subdir(resolved_src, rel_sub)
        if sub_src is None:
            continue
        for dirpath, dirnames, filenames in os.walk(
            sub_src, topdown=True, followlinks=False, onerror=_raise_walk_error
        ):
            dirnames.sort()
            filenames.sort()
            cur_dir = Path(dirpath)
            safe_dirs: list[str] = []
            for dname in dirnames:
                dpath = cur_dir / dname
                if dpath.is_symlink():
                    raise FabricError(f"Refusing symlinked directory in app state: {dpath}")
                if not is_keychain_artifact(dname):
                    safe_dirs.append(dname)
            dirnames[:] = safe_dirs
            for fname in filenames:
                fpath = cur_dir / fname
                st = os.lstat(fpath)
                if stat.S_ISLNK(st.st_mode):
                    raise FabricError(f"Refusing symlinked file in app state: {fpath}")
                if not stat.S_ISREG(st.st_mode):
                    raise FabricError(f"Refusing non-regular file in app state: {fpath}")
                rel = fpath.relative_to(resolved_src).as_posix()
                if rel in exclude_rel_paths or is_keychain_artifact(fname):
                    continue
                if len(copied) >= max_files:
                    raise FabricError(f"App state exceeds maximum file limit ({max_files})")
                rem = max_bytes - total_bytes
                if st.st_size > rem:
                    raise FabricError(f"App state exceeds maximum byte limit ({max_bytes} bytes)")
                payload = read_bounded_regular_bytes(fpath, rem)
                total_bytes += len(payload)
                target = resolved_dst / rel
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                if not target.parent.resolve(strict=True).is_relative_to(resolved_dst):
                    raise FabricError(f"State target escapes destination root: {target}")
                if os.path.lexists(target) and target.is_symlink():
                    raise FabricError(f"Refusing symlinked state target: {target}")
                atomic_write_bytes(target, payload, mode=0o600)
                copied.append(rel)
    return copied, total_bytes


def encode_plist_defaults(value: Mapping[str, Any], *, max_depth: int = 32) -> dict[str, Any]:
    """Losslessly encode raw native Apple plist values into strict JSON-safe structures.

    Treats ``value`` strictly as native plist data: any mapping that literally contains the
    reserved marker key ``__simbox_plist_type__`` is escaped as
    ``{"__simbox_plist_type__": "dict", "entries": {...}}`` so it round-trips as a plain dict
    without colliding with encoded ``data`` or ``date`` markers.
    """

    def _encode(item: Any, depth: int) -> Any:
        if depth > max_depth:
            raise FabricError(f"Defaults structure exceeds maximum nesting depth of {max_depth}")
        if item is None:
            raise FabricError(
                "Apple property-list defaults cannot contain null/None values",
                hint="Remove null keys from defaults before packing or restoring .simstate.",
            )
        if isinstance(item, bool):
            return item
        if isinstance(item, int):
            return item
        if isinstance(item, float):
            if not math.isfinite(item):
                raise FabricError("Defaults float values must be finite (no NaN or Infinity)")
            return item
        if isinstance(item, str):
            if "\x00" in item or has_surrogates(item):
                raise FabricError("Defaults string values must not contain NUL or surrogates")
            return item
        if isinstance(item, (bytes, bytearray)):
            return {
                _PLIST_TYPE_MARKER: "data",
                "base64": base64.b64encode(bytes(item)).decode("ascii"),
            }
        if isinstance(item, datetime):
            dt_utc = item.replace(tzinfo=UTC) if item.tzinfo is None else item.astimezone(UTC)
            return {
                _PLIST_TYPE_MARKER: "date",
                "iso": dt_utc.isoformat().replace("+00:00", "Z"),
            }
        if isinstance(item, (list, tuple)):
            return [_encode(el, depth + 1) for el in item]
        if isinstance(item, Mapping):
            if _PLIST_TYPE_MARKER in item:
                if depth + 1 > max_depth:
                    raise FabricError(
                        f"Defaults structure exceeds maximum nesting depth of {max_depth}"
                    )
                escaped: dict[str, Any] = {}
                for k, v in item.items():
                    if not isinstance(k, str) or "\x00" in k or has_surrogates(k):
                        raise FabricError(
                            f"Defaults keys must be valid strings, got {type(k).__name__}"
                        )
                    escaped[k] = _encode(v, depth + 2)
                return {_PLIST_TYPE_MARKER: "dict", "entries": escaped}
            out: dict[str, Any] = {}
            for k, v in item.items():
                if not isinstance(k, str) or "\x00" in k or has_surrogates(k):
                    raise FabricError(
                        f"Defaults keys must be valid strings, got {type(k).__name__}"
                    )
                out[k] = _encode(v, depth + 1)
            return out
        raise FabricError(
            f"Unsupported type {type(item).__name__!r} in Apple property-list defaults"
        )

    if not isinstance(value, Mapping):
        raise FabricError(f"defaults must be a mapping, got {type(value).__name__}")
    encoded = _encode(value, 0)
    if not isinstance(encoded, dict):
        raise FabricError("Encoded plist defaults root must be a dictionary")
    return encoded


def validate_encoded_plist_defaults(
    value: Mapping[str, Any], *, max_depth: int = 32
) -> dict[str, Any]:
    """Validate an already-encoded JSON plist defaults mapping, rejecting non-dict roots."""

    def _validate(item: Any, depth: int) -> Any:
        if depth > max_depth:
            raise FabricError(f"Defaults structure exceeds maximum nesting depth of {max_depth}")
        if item is None:
            raise FabricError(
                "Apple property-list defaults cannot contain null/None values",
                hint="Remove null keys from defaults before packing or restoring .simstate.",
            )
        if isinstance(item, (bool, int)):
            return item
        if isinstance(item, float):
            if not math.isfinite(item):
                raise FabricError("Defaults float values must be finite (no NaN or Infinity)")
            return item
        if isinstance(item, str):
            if "\x00" in item or has_surrogates(item):
                raise FabricError("Defaults string values must not contain NUL or surrogates")
            return item
        if isinstance(item, list):
            return [_validate(el, depth + 1) for el in item]
        if isinstance(item, Mapping):
            if _PLIST_TYPE_MARKER in item:
                marker = item.get(_PLIST_TYPE_MARKER)
                if marker == "data" and set(item.keys()) == {_PLIST_TYPE_MARKER, "base64"}:
                    if depth == 0:
                        raise FabricError("Decoded plist defaults root must be a dictionary")
                    b64 = item.get("base64")
                    if not isinstance(b64, str):
                        raise FabricError("Encoded plist data 'base64' field must be a string")
                    try:
                        base64.b64decode(b64.encode("ascii"), validate=True)
                    except (binascii.Error, UnicodeEncodeError) as exc:
                        raise FabricError(f"Invalid base64 in encoded plist data: {exc}") from exc
                    return {_PLIST_TYPE_MARKER: "data", "base64": b64}
                if marker == "date" and set(item.keys()) == {_PLIST_TYPE_MARKER, "iso"}:
                    if depth == 0:
                        raise FabricError("Decoded plist defaults root must be a dictionary")
                    iso = item.get("iso")
                    if not isinstance(iso, str):
                        raise FabricError("Encoded plist date 'iso' field must be a string")
                    try:
                        datetime.fromisoformat(iso.replace("Z", "+00:00"))
                    except ValueError as exc:
                        raise FabricError(f"Invalid ISO date in encoded plist date: {exc}") from exc
                    return {_PLIST_TYPE_MARKER: "date", "iso": iso}
                if marker == "dict" and set(item.keys()) == {_PLIST_TYPE_MARKER, "entries"}:
                    if depth + 1 > max_depth:
                        raise FabricError(
                            f"Defaults structure exceeds maximum nesting depth of {max_depth}"
                        )
                    entries = item.get("entries")
                    if not isinstance(entries, Mapping):
                        raise FabricError("Encoded plist dict 'entries' field must be a mapping")
                    clean_entries: dict[str, Any] = {}
                    for k, v in entries.items():
                        if not isinstance(k, str) or "\x00" in k or has_surrogates(k):
                            raise FabricError(
                                f"Defaults keys must be valid strings, got {type(k).__name__}"
                            )
                        clean_entries[k] = _validate(v, depth + 2)
                    return {_PLIST_TYPE_MARKER: "dict", "entries": clean_entries}
                raise FabricError(f"Reserved plist type marker {_PLIST_TYPE_MARKER!r} is invalid")
            out: dict[str, Any] = {}
            for k, v in item.items():
                if not isinstance(k, str) or "\x00" in k or has_surrogates(k):
                    raise FabricError(
                        f"Defaults keys must be valid strings, got {type(k).__name__}"
                    )
                out[k] = _validate(v, depth + 1)
            return out
        raise FabricError(
            f"Unsupported type {type(item).__name__!r} in Apple property-list defaults"
        )

    if not isinstance(value, Mapping):
        raise FabricError(f"defaults must be a mapping, got {type(value).__name__}")
    validated = _validate(value, 0)
    if not isinstance(validated, dict):
        raise FabricError("Decoded plist defaults root must be a dictionary")
    return validated


def decode_plist_defaults(value: Mapping[str, Any], *, max_depth: int = 32) -> dict[str, Any]:
    """Decode lossless JSON-encoded plist defaults back into native Python plist types."""

    def _decode(item: Any, depth: int) -> Any:
        if depth > max_depth:
            raise FabricError(f"Defaults structure exceeds maximum nesting depth of {max_depth}")
        if item is None:
            raise FabricError(
                "Apple property-list defaults cannot contain null/None values",
                hint="Remove null keys from defaults before restoring .simstate.",
            )
        if isinstance(item, (bool, int)):
            return item
        if isinstance(item, float):
            if not math.isfinite(item):
                raise FabricError("Defaults float values must be finite")
            return item
        if isinstance(item, str):
            if "\x00" in item or has_surrogates(item):
                raise FabricError("Defaults string values must not contain NUL or surrogates")
            return item
        if isinstance(item, (bytes, bytearray)):
            return bytes(item)
        if isinstance(item, datetime):
            return item
        if isinstance(item, list):
            return [_decode(el, depth + 1) for el in item]
        if isinstance(item, Mapping):
            if _PLIST_TYPE_MARKER in item:
                marker = item.get(_PLIST_TYPE_MARKER)
                if marker == "data" and set(item.keys()) == {_PLIST_TYPE_MARKER, "base64"}:
                    b64 = item.get("base64")
                    if not isinstance(b64, str):
                        raise FabricError("Encoded plist data 'base64' field must be a string")
                    try:
                        return base64.b64decode(b64.encode("ascii"), validate=True)
                    except (binascii.Error, UnicodeEncodeError) as exc:
                        raise FabricError(f"Invalid base64 in encoded plist data: {exc}") from exc
                if marker == "date" and set(item.keys()) == {_PLIST_TYPE_MARKER, "iso"}:
                    iso = item.get("iso")
                    if not isinstance(iso, str):
                        raise FabricError("Encoded plist date 'iso' field must be a string")
                    try:
                        parsed = datetime.fromisoformat(iso.replace("Z", "+00:00"))
                    except ValueError as exc:
                        raise FabricError(f"Invalid ISO date in encoded plist date: {exc}") from exc
                    return parsed.astimezone(UTC) if parsed.tzinfo is not None else parsed
                if marker == "dict" and set(item.keys()) == {_PLIST_TYPE_MARKER, "entries"}:
                    if depth + 1 > max_depth:
                        raise FabricError(
                            f"Defaults structure exceeds maximum nesting depth of {max_depth}"
                        )
                    entries = item.get("entries")
                    if not isinstance(entries, Mapping):
                        raise FabricError("Encoded plist dict 'entries' field must be a mapping")
                    decoded_entries: dict[str, Any] = {}
                    for k, v in entries.items():
                        if not isinstance(k, str) or "\x00" in k or has_surrogates(k):
                            raise FabricError(
                                f"Defaults keys must be valid strings, got {type(k).__name__}"
                            )
                        decoded_entries[k] = _decode(v, depth + 2)
                    return decoded_entries
                raise FabricError(f"Invalid plist type marker payload: {marker!r}")
            out: dict[str, Any] = {}
            for k, v in item.items():
                if not isinstance(k, str) or "\x00" in k or has_surrogates(k):
                    raise FabricError(
                        f"Defaults keys must be valid strings, got {type(k).__name__}"
                    )
                out[k] = _decode(v, depth + 1)
            return out
        raise FabricError(
            f"Unsupported type {type(item).__name__!r} in Apple property-list defaults"
        )

    if not isinstance(value, Mapping):
        raise FabricError(f"defaults must be a mapping, got {type(value).__name__}")
    decoded = _decode(value, 0)
    if not isinstance(decoded, dict):
        raise FabricError("Decoded plist defaults root must be a dictionary")
    return decoded


def _normalize_plist_datetimes_utc_naive(item: Any) -> Any:
    """Recursively convert aware datetimes to naive UTC for Python 3.12+ binary plist dumps."""
    if isinstance(item, datetime):
        return item.astimezone(UTC).replace(tzinfo=None) if item.tzinfo is not None else item
    if isinstance(item, list):
        return [_normalize_plist_datetimes_utc_naive(el) for el in item]
    if isinstance(item, dict):
        return {k: _normalize_plist_datetimes_utc_naive(v) for k, v in item.items()}
    return item


def serialize_plist_defaults(defaults: Mapping[str, Any], *, max_depth: int = 32) -> bytes:
    """Decode plist defaults and serialize as binary plist preserving fractional seconds."""
    decoded = decode_plist_defaults(defaults, max_depth=max_depth)
    normalized = _normalize_plist_datetimes_utc_naive(decoded)
    try:
        return plistlib.dumps(normalized, fmt=plistlib.FMT_BINARY)
    except (TypeError, ValueError, OverflowError) as exc:
        raise FabricError(
            f"Failed to serialize defaults to Apple property list: {exc}",
            hint="Ensure defaults contain only valid Apple plist types (no null values).",
        ) from exc


def _validate_extra_write_relpath(
    rel_path: object,
    subdirs: tuple[str, ...],
) -> tuple[str, str]:
    """Validate an ``extra_writes`` key as a canonical relative POSIX path under ``subdirs``."""
    if not isinstance(rel_path, str) or not rel_path:
        raise FabricError(f"extra_writes path must be a non-empty string, got {rel_path!r}")
    if (
        "\x00" in rel_path
        or "\\" in rel_path
        or has_control_chars(rel_path)
        or has_surrogates(rel_path)
    ):
        raise FabricError(f"extra_writes path contains disallowed characters: {rel_path!r}")
    if rel_path.startswith("/") or rel_path.endswith("/") or Path(rel_path).is_absolute():
        raise FabricError(
            f"extra_writes path must be a canonical relative POSIX path: {rel_path!r}"
        )
    if any(seg in ("", ".", "..") for seg in rel_path.split("/")):
        raise FabricError(f"extra_writes path contains non-canonical segment: {rel_path!r}")

    for rel_sub in subdirs:
        prefix = f"{rel_sub}/"
        if rel_path.startswith(prefix):
            rel_in_sub = rel_path[len(prefix) :]
            if (
                not rel_in_sub
                or rel_in_sub.startswith("/")
                or rel_in_sub.endswith("/")
                or Path(rel_in_sub).is_absolute()
                or any(seg in ("", ".", "..") for seg in rel_in_sub.split("/"))
            ):
                raise FabricError(f"extra_writes path {rel_path!r} has an invalid relative suffix")
            return rel_sub, rel_in_sub

    raise FabricError(f"extra_writes path {rel_path!r} is outside allowed state subdirs")


@dataclass
class _RestoreCommitEntry:
    target_sub: Path
    backup_path: Path | None
    existed: bool
    state: str  # "exchanging" | "backing_up" | "backed_up" | "creating" | "published"
    orig_target_id: tuple[int, int] | None = None
    orig_stage_id: tuple[int, int] | None = None


def _lstat_identity(path: Path) -> tuple[bool, tuple[int, int] | None]:
    """Return ``(exists, (st_dev, st_ino))`` via ``os.lstat``, propagating unexpected OSErrors."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False, None
    return True, (int(st.st_dev), int(st.st_ino))


def _restore_backup_dir(
    target_sub: Path,
    backup_path: Path,
    orig_stage_id: tuple[int, int] | None,
    preserved_backups: list[str],
    protected_stages: set[Path],
    *,
    pre_publication: bool = False,
) -> None:
    """Restore a single backup directory back to ``target_sub``, preserving on failure."""
    try:
        target_exists, target_id = _lstat_identity(target_sub)
    except OSError:
        protected_stages.add(backup_path)
        preserved_backups.append(str(backup_path))
        return

    if not target_exists:
        try:
            os.replace(backup_path, target_sub)
            fsync_dir(target_sub.parent)
        except OSError:
            protected_stages.add(backup_path)
            preserved_backups.append(str(backup_path))
        return

    if (orig_stage_id is not None and target_id == orig_stage_id) or (
        not pre_publication and orig_stage_id is None
    ):
        try:
            if try_atomic_dir_exchange(backup_path, target_sub):
                remove_path_force(backup_path)
            else:
                remove_path_force(target_sub)
                os.replace(backup_path, target_sub)
            fsync_dir(target_sub.parent)
        except OSError:
            protected_stages.add(backup_path)
            preserved_backups.append(str(backup_path))
        return

    # Unexpected/unrelated target appeared; do not clobber it — preserve backup instead.
    protected_stages.add(backup_path)
    preserved_backups.append(str(backup_path))


def _rollback_restore_commits(
    committed: list[_RestoreCommitEntry],
    staged_dirs: list[tuple[str, Path, Path]],
) -> list[str]:
    """Roll back committed/in-flight state subdir swaps; return any preserved backup paths."""
    preserved_backups: list[str] = []
    protected_stages: set[Path] = set()

    for entry in reversed(committed):
        target_sub = entry.target_sub
        entry_backup = entry.backup_path
        if entry.existed and entry_backup is not None:
            if entry.state == "exchanging":
                try:
                    stage_exists, stage_id = _lstat_identity(entry_backup)
                    target_exists, target_id = _lstat_identity(target_sub)
                except OSError:
                    protected_stages.add(entry_backup)
                    preserved_backups.append(str(entry_backup))
                    continue
                if (
                    stage_exists
                    and entry.orig_target_id is not None
                    and stage_id == entry.orig_target_id
                ):
                    _restore_backup_dir(
                        target_sub,
                        entry_backup,
                        entry.orig_stage_id,
                        preserved_backups,
                        protected_stages,
                    )
                elif (
                    target_exists
                    and entry.orig_target_id is not None
                    and target_id == entry.orig_target_id
                ):
                    pass
                else:
                    protected_stages.add(entry_backup)
                    preserved_backups.append(str(entry_backup))
            elif entry.state == "backing_up":
                try:
                    bak_exists, bak_id = _lstat_identity(entry_backup)
                    target_exists, target_id = _lstat_identity(target_sub)
                except OSError:
                    protected_stages.add(entry_backup)
                    preserved_backups.append(str(entry_backup))
                    continue
                if (
                    bak_exists
                    and entry.orig_target_id is not None
                    and bak_id == entry.orig_target_id
                ):
                    _restore_backup_dir(
                        target_sub,
                        entry_backup,
                        entry.orig_stage_id,
                        preserved_backups,
                        protected_stages,
                        pre_publication=True,
                    )
                elif (
                    target_exists
                    and entry.orig_target_id is not None
                    and target_id == entry.orig_target_id
                    and not bak_exists
                ):
                    pass
                elif bak_exists:
                    protected_stages.add(entry_backup)
                    preserved_backups.append(str(entry_backup))
            elif entry.state == "backed_up":
                _restore_backup_dir(
                    target_sub,
                    entry_backup,
                    entry.orig_stage_id,
                    preserved_backups,
                    protected_stages,
                    pre_publication=True,
                )
            else:
                _restore_backup_dir(
                    target_sub,
                    entry_backup,
                    entry.orig_stage_id,
                    preserved_backups,
                    protected_stages,
                )
        elif not entry.existed:
            with contextlib.suppress(OSError):
                target_exists, target_id = _lstat_identity(target_sub)
                if target_exists and (
                    entry.orig_stage_id is None or target_id == entry.orig_stage_id
                ):
                    remove_path_force(target_sub)

    for _sub, _target_sub, stage_dir in staged_dirs:
        if stage_dir not in protected_stages and os.path.lexists(stage_dir):
            with contextlib.suppress(OSError):
                remove_path_force(stage_dir)

    return preserved_backups


def _check_path_components_no_symlink(root: Path, rel_posix: str) -> None:
    cur = root
    for seg in rel_posix.split("/"):
        cur = cur / seg
        if os.path.lexists(cur) and cur.is_symlink():
            raise FabricError(f"Refusing symlinked path inside state container: {cur}")


def _dir_is_case_insensitive(directory: Path) -> bool:
    """Return True when ``directory`` resides on a case-insensitive filesystem."""
    token = secrets.token_hex(8)
    probe_lower = directory / f".simbox-ci-a-{token}"
    probe_upper = directory / f".simbox-ci-A-{token}"
    flags = (
        os.O_CREAT
        | os.O_EXCL
        | os.O_WRONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(probe_lower, flags, 0o600)
    try:
        os.close(fd)
        fd = -1
        return os.path.lexists(probe_upper)
    finally:
        if fd >= 0:
            os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(probe_lower)


def restore_contained_regular_files(
    src_root: Path | None,
    dst_root: Path,
    *,
    subdirs: tuple[str, ...] = SIMSTATE_ALLOWED_SUBDIRS,
    extra_writes: Mapping[str, bytes] | None = None,
    case_insensitive_extra_writes: bool = True,
    replace_subdirs: bool = True,
    max_files: int = _MAX_STATE_COPY_FILES,
    max_bytes: int = _MAX_STATE_COPY_BYTES,
) -> tuple[list[str], int]:
    """Transactionally stage and publish app-container subdirs with rollback on interruption.

    All files (plus optional ``extra_writes`` such as pre-serialized preference plists) are
    validated and written into sibling staging directories first before any target subdir is
    touched. On failure or ``KeyboardInterrupt``, previously swapped subdirs are restored from
    preserved sibling backups (reporting preserved backup paths if rollback fails).
    """
    if not isinstance(case_insensitive_extra_writes, bool):
        raise FabricError("case_insensitive_extra_writes must be a bool")
    dst_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if dst_root.is_symlink() or not dst_root.is_dir():
        raise FabricError(f"State destination root is not a real directory: {dst_root}")
    resolved_dst = dst_root.resolve(strict=True)

    # 1. Read and validate all incoming payloads completely before mutating dst_root.
    staged_payloads: dict[str, dict[str, bytes]] = {sub: {} for sub in subdirs}
    extra_writes_folded: dict[str, set[str]] = {sub: set() for sub in subdirs}
    total_files = 0
    total_bytes = 0

    if src_root is not None and os.path.lexists(src_root):
        if src_root.is_symlink() or not src_root.is_dir():
            raise FabricError(f"State source root is not a real directory: {src_root}")
        resolved_src = src_root.resolve(strict=True)
        for rel_sub in subdirs:
            sub_src = _resolve_contained_subdir(resolved_src, rel_sub)
            if sub_src is None:
                continue
            for dirpath, dirnames, filenames in os.walk(
                sub_src, topdown=True, followlinks=False, onerror=_raise_walk_error
            ):
                dirnames.sort()
                filenames.sort()
                cur_dir = Path(dirpath)
                for dname in dirnames:
                    dpath = cur_dir / dname
                    if dpath.is_symlink():
                        raise FabricError(f"Refusing symlinked directory in app state: {dpath}")
                for fname in filenames:
                    fpath = cur_dir / fname
                    st = os.lstat(fpath)
                    if stat.S_ISLNK(st.st_mode):
                        raise FabricError(f"Refusing symlinked file in app state: {fpath}")
                    if not stat.S_ISREG(st.st_mode):
                        raise FabricError(f"Refusing non-regular file in app state: {fpath}")
                    if total_files >= max_files:
                        raise FabricError(f"App state exceeds maximum file limit ({max_files})")
                    rem = max_bytes - total_bytes
                    if st.st_size > rem:
                        raise FabricError(
                            f"App state exceeds maximum byte limit ({max_bytes} bytes)"
                        )
                    payload = read_bounded_regular_bytes(fpath, rem)
                    total_files += 1
                    total_bytes += len(payload)
                    rel_in_sub = fpath.relative_to(sub_src).as_posix()
                    staged_payloads[rel_sub][rel_in_sub] = payload

    if extra_writes:
        for rel_path, payload in sorted(extra_writes.items()):
            matched_sub, rel_in_sub = _validate_extra_write_relpath(rel_path, subdirs)
            if not isinstance(payload, bytes):
                raise FabricError(
                    f"extra_writes[{rel_path!r}] must be bytes, got {type(payload).__name__}"
                )
            rel_in_sub_cf = "/".join(seg.casefold() for seg in rel_in_sub.split("/"))
            if case_insensitive_extra_writes:
                extra_writes_folded[matched_sub].add(rel_in_sub_cf)
                existing_matches = [
                    existing_key
                    for existing_key in staged_payloads[matched_sub]
                    if "/".join(seg.casefold() for seg in existing_key.split("/")) == rel_in_sub_cf
                ]
            else:
                existing_matches = (
                    [rel_in_sub] if rel_in_sub in staged_payloads[matched_sub] else []
                )
            if not existing_matches:
                if total_files >= max_files:
                    raise FabricError(f"App state exceeds maximum file limit ({max_files})")
                total_files += 1
            else:
                for existing_key in existing_matches:
                    total_bytes -= len(staged_payloads[matched_sub].pop(existing_key))
                total_files -= len(existing_matches) - 1
            if total_bytes + len(payload) > max_bytes:
                raise FabricError(f"App state exceeds maximum byte limit ({max_bytes} bytes)")
            total_bytes += len(payload)
            staged_payloads[matched_sub][rel_in_sub] = payload

    # Determine which subdirs need publication.
    active_subdirs = [
        sub
        for sub in subdirs
        if staged_payloads[sub] or (replace_subdirs and os.path.lexists(resolved_dst / sub))
    ]
    for sub in active_subdirs:
        _check_path_components_no_symlink(resolved_dst, sub)
        target_sub = resolved_dst / sub
        if os.path.lexists(target_sub) and not target_sub.is_dir():
            raise FabricError(f"Expected directory at state target {target_sub}, found file")

    # 2. Materialize every target subdir into a sibling temp staging directory first.
    staged_dirs: list[tuple[str, Path, Path]] = []  # (sub, target_path, stage_dir)
    committed: list[_RestoreCommitEntry] = []
    copied_rel: list[str] = []
    try:
        for sub in active_subdirs:
            target_sub = resolved_dst / sub
            target_sub.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not target_sub.parent.resolve(strict=True).is_relative_to(resolved_dst):
                raise FabricError(f"State target parent escapes destination root: {target_sub}")
            stage_dir = Path(tempfile.mkdtemp(prefix=".simstate-stage-", dir=target_sub.parent))
            os.chmod(stage_dir, 0o700)
            staged_dirs.append((sub, target_sub, stage_dir))
            if not replace_subdirs and target_sub.is_dir():
                try:
                    target_case_insensitive = _dir_is_case_insensitive(target_sub)
                    stage_case_insensitive = _dir_is_case_insensitive(stage_dir)
                except OSError as exc:
                    raise FabricError(
                        f"Cannot verify case-lookup semantics before merging {target_sub}: {exc}"
                    ) from exc
                if target_case_insensitive != stage_case_insensitive:
                    raise FabricError(
                        f"Refusing to merge {target_sub}: target directory case-lookup semantics "
                        f"({'case-insensitive' if target_case_insensitive else 'case-sensitive'}) "
                        "differ from sibling staging directory "
                        f"({'case-insensitive' if stage_case_insensitive else 'case-sensitive'})",
                        hint=(
                            "Replace the directory explicitly instead of merging, or align the "
                            "directory casefolding attribute with its parent."
                        ),
                    )
                dest_case_insensitive = target_case_insensitive
                staged_exact = staged_payloads[sub]
                staged_folded = (
                    {"/".join(seg.casefold() for seg in k.split("/")) for k in staged_payloads[sub]}
                    if dest_case_insensitive
                    else set()
                )
                extra_folded = extra_writes_folded[sub] if case_insensitive_extra_writes else set()
                # Preserve existing files when merging.
                for dirpath, dirnames, filenames in os.walk(
                    target_sub, topdown=True, followlinks=False, onerror=_raise_walk_error
                ):
                    dirnames.sort()
                    filenames.sort()
                    cur_dir = Path(dirpath)
                    if cur_dir != target_sub:
                        try:
                            nested_case_insensitive = _dir_is_case_insensitive(cur_dir)
                        except OSError as exc:
                            raise FabricError(
                                f"Cannot verify case-lookup semantics before merging "
                                f"{cur_dir}: {exc}"
                            ) from exc
                        if nested_case_insensitive != target_case_insensitive:
                            nested_mode = (
                                "case-insensitive" if nested_case_insensitive else "case-sensitive"
                            )
                            parent_mode = (
                                "case-insensitive" if target_case_insensitive else "case-sensitive"
                            )
                            raise FabricError(
                                f"Refusing to merge {target_sub}: nested directory {cur_dir} "
                                f"case-lookup semantics ({nested_mode}) differ from containing "
                                f"directory ({parent_mode})",
                                hint=(
                                    "Replace the directory explicitly instead of merging, or "
                                    "align nested directory casefolding with the target subdir."
                                ),
                            )
                    for dname in dirnames:
                        dpath = cur_dir / dname
                        if dpath.is_symlink():
                            raise FabricError(f"Refusing symlinked directory in app state: {dpath}")
                    for fname in filenames:
                        fpath = cur_dir / fname
                        if not fpath.is_symlink() and fpath.is_file():
                            rel_existing = fpath.relative_to(target_sub).as_posix()
                            rel_existing_cf = "/".join(
                                seg.casefold() for seg in rel_existing.split("/")
                            )
                            replaced_by_incoming = (
                                (rel_existing_cf in staged_folded)
                                if dest_case_insensitive
                                else (rel_existing in staged_exact)
                            )
                            replaced_by_extra = rel_existing_cf in extra_folded
                            if not replaced_by_incoming and not replaced_by_extra:
                                dst_file = stage_dir / rel_existing
                                dst_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                                atomic_write_bytes(
                                    dst_file,
                                    read_bounded_regular_bytes(fpath, max_bytes),
                                    mode=0o600,
                                )
            for rel_in_sub, payload in sorted(staged_payloads[sub].items()):
                dst_file = stage_dir / rel_in_sub
                dst_file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                atomic_write_bytes(dst_file, payload, mode=0o600)
                copied_rel.append(f"{sub}/{rel_in_sub}")
            fsync_dir(stage_dir)

        # 3. Publish each staged subdir with explicit backup + rollback tracking.
        for _sub, target_sub, stage_dir in staged_dirs:
            existed, orig_target_id = _lstat_identity(target_sub)
            _stage_exists, orig_stage_id = _lstat_identity(stage_dir)
            if existed:
                # Record pre-exchange intent BEFORE calling try_atomic_dir_exchange so a
                # KeyboardInterrupt immediately after kernel exchange still rolls back cleanly.
                entry = _RestoreCommitEntry(
                    target_sub=target_sub,
                    backup_path=stage_dir,
                    existed=True,
                    state="exchanging",
                    orig_target_id=orig_target_id,
                    orig_stage_id=orig_stage_id,
                )
                committed.append(entry)
                if try_atomic_dir_exchange(stage_dir, target_sub):
                    # stage_dir now holds the previous target_sub contents as backup.
                    entry.state = "published"
                else:
                    committed.pop()
                    backup_path = target_sub.parent / f".simstate-bak-{secrets.token_hex(6)}"
                    fallback_entry = _RestoreCommitEntry(
                        target_sub=target_sub,
                        backup_path=backup_path,
                        existed=True,
                        state="backing_up",
                        orig_target_id=orig_target_id,
                        orig_stage_id=orig_stage_id,
                    )
                    committed.append(fallback_entry)
                    os.replace(target_sub, backup_path)
                    fallback_entry.state = "backed_up"
                    os.replace(stage_dir, target_sub)
                    fallback_entry.state = "published"
            else:
                create_entry = _RestoreCommitEntry(
                    target_sub=target_sub,
                    backup_path=None,
                    existed=False,
                    state="creating",
                    orig_target_id=None,
                    orig_stage_id=orig_stage_id,
                )
                committed.append(create_entry)
                os.replace(stage_dir, target_sub)
                create_entry.state = "published"
            fsync_dir(target_sub.parent)
    except BaseException as exc:
        preserved_backups = _rollback_restore_commits(committed, staged_dirs)
        if preserved_backups and isinstance(exc, Exception):
            raise FabricError(
                f"State restore failed ({exc}); rollback could not restore backup(s) "
                f"preserved at: {', '.join(preserved_backups)}"
            ) from exc
        raise

    # 4. All subdirs published cleanly — remove backups.
    for entry in committed:
        if entry.backup_path is not None:
            remove_path_force(entry.backup_path)
    return sorted(copied_rel), total_bytes


def _has_boot_transition_evidence(rec: Mapping[str, Any]) -> bool:
    return (
        "did_transition" in rec
        or rec.get("already_booted") is True
        or rec.get("started_by_us") is True
    )


def boot_operation_conflicts(op_id: object, record: object) -> bool:
    """An explicitly scoped result cannot borrow another operation's transition."""
    if not isinstance(op_id, str) or not op_id.strip():
        return True
    return isinstance(record, Mapping) and "op_id" in record and record["op_id"] != op_id


def boot_scope_conflicts(data: Mapping[str, Any]) -> bool:
    """Check driver operation IDs without treating a mesh job ID as a boot ID."""
    if data.get("boot_op_id_conflict") is True:
        return True
    if "boot_op_id" not in data:
        return False
    op_id = data["boot_op_id"]
    if boot_operation_conflicts(op_id, data.get("boot_transition")) or boot_operation_conflicts(
        op_id, data.get("boot")
    ):
        return True
    raw_mesh = data.get("mesh_op_id")
    is_mesh_envelope = (
        isinstance(raw_mesh, str) and bool(raw_mesh) and data.get("op_id") == raw_mesh
    )
    return (
        "did_transition" in data and not is_mesh_envelope and boot_operation_conflicts(op_id, data)
    )


@dataclass(frozen=True, slots=True)
class X86SimBootReport:
    """Explicit identity and readiness from the driver wire format, without local path I/O."""

    uuid: str | None
    conflict: bool
    unready: bool


def inspect_x86sim_boot(data: Mapping[str, Any]) -> X86SimBootReport:
    """Inspect the known boot records. Device labels are never UUID selectors."""
    ids: set[str] = set()
    conflict = boot_scope_conflicts(data)
    unready = False
    for key in (None, "boot", "boot_transition", "device", "simulator", "vm"):
        record = data if key is None else data.get(key)
        if not isinstance(record, Mapping):
            continue
        for field in ("udid", "device_uuid", "uuid", "id", "device_id"):
            value = record.get(field)
            if isinstance(value, str) and is_uuid_identifier(value.strip()):
                ids.add(value.strip().lower())
            elif field in ("device_uuid", "uuid") and value is not None:
                conflict = True
        state = record.get("state", "running")
        if (
            record.get("home", True) is not True
            or record.get("reached_home", True) is not True
            or record.get("hung", False) is not False
            or record.get("running", True) is not True
            or record.get("frozen", False) is not False
            or record.get("ok", True) is not True
            or not isinstance(state, str)
            or state.strip().lower() not in {"running", "booted", "started", "warm"}
        ):
            unready = True
    conflict = conflict or len(ids) > 1
    return X86SimBootReport(None if conflict else next(iter(ids), None), conflict, unready)


def _op_id_conflicts(rec: Mapping[str, Any], expected_op_id: str) -> bool:
    return boot_operation_conflicts(expected_op_id, rec)


def resolve_boot_transition_record(
    driver: SimboxDriver,
    *,
    boot_res: DriverActionResult | None = None,
    boot_exc: BaseException | None = None,
) -> Mapping[str, Any] | None:
    """Resolve the authoritative boot transition record for a specific boot operation.

    Prefers operation-scoped transition evidence carried on ``boot_exc`` or ``boot_res``
    (embedded ``boot_transition`` dict, ``driver.get_boot_transition(boot_op_id)``, matching
    ``driver.last_boot_transition``, or inline ``did_transition`` in ``boot_res.data``) so
    concurrent boots never misattribute ownership across operations. Rejects foreign
    operation IDs on embedded or looked-up transition records, never borrows another
    operation's ``last_boot_transition`` when an explicit ``boot_op_id`` is present, and
    preserves legacy fallback to ``driver.last_boot_transition`` when no operation-scoped
    metadata is carried.
    """
    if boot_exc is not None:
        raw_exc_op_id = getattr(boot_exc, "boot_op_id", None)
        if hasattr(boot_exc, "boot_op_id") and boot_operation_conflicts(raw_exc_op_id, None):
            return {"did_transition": None, "_op_id_conflict": True}
        exc_op_id = raw_exc_op_id if isinstance(raw_exc_op_id, str) and raw_exc_op_id else None
        exc_rec = getattr(boot_exc, "boot_transition", None)
        if isinstance(exc_rec, Mapping):
            if exc_op_id is not None and _op_id_conflicts(exc_rec, exc_op_id):
                return {"did_transition": None, "_op_id_conflict": True}
            if _has_boot_transition_evidence(exc_rec):
                return exc_rec
        if exc_op_id is not None:
            get_fn = getattr(driver, "get_boot_transition", None)
            if callable(get_fn):
                looked_up = get_fn(exc_op_id)
                if isinstance(looked_up, Mapping):
                    if _op_id_conflicts(looked_up, exc_op_id):
                        return {"did_transition": None, "_op_id_conflict": True}
                    if _has_boot_transition_evidence(looked_up):
                        return looked_up
            shared = getattr(driver, "last_boot_transition", None)
            if (
                isinstance(shared, Mapping)
                and shared.get("op_id") == exc_op_id
                and _has_boot_transition_evidence(shared)
            ):
                return shared
            return None

    if boot_res is not None:
        res_data = boot_res.data
        if res_data.get("boot_op_id_conflict") is True or boot_scope_conflicts(res_data):
            return {"did_transition": None, "_op_id_conflict": True}
        raw_res_op_id = res_data.get("boot_op_id")
        res_op_id = raw_res_op_id if isinstance(raw_res_op_id, str) and raw_res_op_id else None
        raw_mesh_op_id = res_data.get("mesh_op_id")
        is_remote_transport_op = (
            getattr(driver, "is_remote_mesh_driver", False) is True
            and isinstance(raw_mesh_op_id, str)
            and bool(raw_mesh_op_id)
            and res_data.get("op_id") == raw_mesh_op_id
        )
        if is_remote_transport_op:
            inline_copy: dict[str, Any] = dict(res_data)
            inline_copy.pop("op_id", None)
            inline_data: Mapping[str, Any] = inline_copy
        else:
            inline_data = res_data
        if (
            res_op_id is not None
            and "did_transition" in inline_data
            and _op_id_conflicts(inline_data, res_op_id)
        ):
            return {"did_transition": None, "_op_id_conflict": True}
        nested_boot = res_data.get("boot")
        if (
            res_op_id is not None
            and isinstance(nested_boot, Mapping)
            and _op_id_conflicts(nested_boot, res_op_id)
        ):
            return {"did_transition": None, "_op_id_conflict": True}
        res_rec = res_data.get("boot_transition")
        if isinstance(res_rec, Mapping):
            if res_op_id is not None and _op_id_conflicts(res_rec, res_op_id):
                return {"did_transition": None, "_op_id_conflict": True}
            if _has_boot_transition_evidence(res_rec):
                return res_rec
        if res_op_id is not None:
            get_fn = getattr(driver, "get_boot_transition", None)
            if callable(get_fn):
                looked_up = get_fn(res_op_id)
                if isinstance(looked_up, Mapping):
                    if _op_id_conflicts(looked_up, res_op_id):
                        return {"did_transition": None, "_op_id_conflict": True}
                    if _has_boot_transition_evidence(looked_up):
                        return looked_up
            shared = getattr(driver, "last_boot_transition", None)
            if (
                isinstance(shared, Mapping)
                and shared.get("op_id") == res_op_id
                and _has_boot_transition_evidence(shared)
            ):
                return shared
            if "did_transition" in inline_data:
                if _op_id_conflicts(inline_data, res_op_id):
                    return {"did_transition": None, "_op_id_conflict": True}
                return inline_data
            return None
        if "did_transition" in inline_data:
            return inline_data

    shared = getattr(driver, "last_boot_transition", None)
    if isinstance(shared, Mapping) and _has_boot_transition_evidence(shared):
        return shared
    return None


def _forbids_stop_rollback(record: Mapping[str, Any]) -> bool:
    """Return True when rollback via name-based ``stop_device`` is forbidden.

    Applies to failed suspended resumes (where ``tart stop`` would discard saved VM state)
    and live boots whose release publication succeeded or is inconclusive (where another
    caller may have already adopted the running VM).
    """
    if record.get("published_live") is True or record.get("preserve_saved_state") is True:
        return True
    nested = record.get("boot_transition")
    return isinstance(nested, Mapping) and (
        nested.get("published_live") is True or nested.get("preserve_saved_state") is True
    )


def is_rollback_unauthorized(record: Mapping[str, Any]) -> bool:
    """Return True when a driver explicitly withholds stop-rollback authority."""
    if record.get("rollback_unauthorized") is True:
        return True
    nested = record.get("boot_transition")
    return isinstance(nested, Mapping) and nested.get("rollback_unauthorized") is True


def extract_verified_result_uuid(res: DriverActionResult | None) -> str | None:
    """Extract a canonical lowercase UUID from a driver result; reject conflicting fields."""
    if res is None or not isinstance(res.data, Mapping):
        return None
    found: set[str] = set()
    for key in ("udid", "device_uuid", "device_id"):
        raw = res.data.get(key)
        if isinstance(raw, str):
            cleaned = raw.strip()
            if cleaned and is_uuid_identifier(cleaned):
                found.add(cleaned.lower())
    if len(found) > 1:
        raise FabricError(
            f"Driver result for {res.action!r} reported conflicting device UUIDs: "
            f"{', '.join(sorted(found))}"
        )
    if len(found) == 1:
        return next(iter(found))
    return None


def validate_worker_device_path(raw: object, field_name: str = "device_path") -> str:
    """Validate an absolute worker-side device path without trimming or sender ``~`` expansion."""
    if isinstance(raw, Path):
        text = str(raw)
    elif isinstance(raw, str):
        text = raw
    else:
        raise FabricError(f"{field_name} must be a path string, got {type(raw).__name__}")
    if not text:
        raise FabricError(f"{field_name} must not be empty")
    if len(text) > 4096:
        raise FabricError(f"{field_name} exceeds maximum length of 4096 characters")
    if "\x00" in text or has_control_chars(text) or has_surrogates(text):
        raise FabricError(f"{field_name} contains invalid control, NUL, or surrogate characters")
    if text != text.strip():
        raise FabricError(f"{field_name} must not contain leading or trailing whitespace: {text!r}")
    if text.startswith("~") or not text.startswith("/"):
        raise FabricError(
            f"{field_name} must be an absolute worker path without '~' expansion: {text!r}"
        )
    posix = PurePosixPath(text)
    if ".." in posix.parts:
        raise FabricError(f"{field_name} must not contain '..' path traversal segments")
    return str(posix)


def extract_verified_result_device_path(res: DriverActionResult | None) -> str | None:
    """Extract and validate an explicitly published device folder path from ``res.data``."""
    if res is None or not isinstance(res.data, Mapping):
        return None
    if "device_path" not in res.data:
        return None
    raw = res.data.get("device_path")
    if raw is None:
        return None
    return validate_worker_device_path(raw, field_name="device_path")


def _collect_boot_uuids_from_records(
    *,
    boot_res: DriverActionResult | None = None,
    boot_exc: BaseException | None = None,
    transition_rec: Mapping[str, Any] | None = None,
) -> set[str]:
    """Collect canonical lowercase UUIDs from ``boot_res``, ``boot_exc``, and ``transition_rec``."""
    found: set[str] = set()
    sources: list[Mapping[str, Any]] = []
    if boot_res is not None and isinstance(boot_res.data, Mapping):
        sources.append(boot_res.data)
        embedded_res = boot_res.data.get("boot_transition")
        if isinstance(embedded_res, Mapping):
            sources.append(embedded_res)
    if boot_exc is not None:
        embedded_exc = getattr(boot_exc, "boot_transition", None)
        if isinstance(embedded_exc, Mapping):
            sources.append(embedded_exc)
    if isinstance(transition_rec, Mapping):
        sources.append(transition_rec)
    for src in sources:
        for key in ("udid", "device_uuid", "device_id"):
            raw = src.get(key)
            if isinstance(raw, str):
                cleaned = raw.strip()
                if cleaned and is_uuid_identifier(cleaned):
                    found.add(cleaned.lower())
    return found


_TRANSITION_UNSET: Any = object()


@dataclass(frozen=True, slots=True)
class BootEvidence:
    """Ownership and selector from a single operation-scoped transition snapshot."""

    ownership: tuple[bool, bool, bool, bool]
    verified_uuid: str | None
    conflicting_identity: bool = False
    unready: bool = False


def resolve_boot_evidence(
    driver: SimboxDriver,
    *,
    boot_res: DriverActionResult | None = None,
    boot_exc: BaseException | None = None,
    created_by_ensure: bool = False,
    ensure_res: DriverActionResult | None = None,
    expected_uuid: str | None = None,
    transition_rec: Any = _TRANSITION_UNSET,
) -> BootEvidence:
    """Compare all operation claims before granting cleanup authority."""
    resolved = (
        resolve_boot_transition_record(driver, boot_res=boot_res, boot_exc=boot_exc)
        if transition_rec is _TRANSITION_UNSET
        else transition_rec
    )
    record = dict(resolved) if isinstance(resolved, Mapping) else None
    conflict = BootEvidence((False, False, True, False), None, conflicting_identity=True)
    if record is not None and record.get("_op_id_conflict") is True:
        return conflict
    identities = _collect_boot_uuids_from_records(
        boot_res=boot_res, boot_exc=boot_exc, transition_rec=record
    )
    unready = False
    if boot_res is not None and boot_res.backend is BackendKind.LINUX_X86SIM:
        report = inspect_x86sim_boot(boot_res.data)
        if report.conflict:
            return conflict
        if report.uuid is not None:
            identities.add(report.uuid)
        unready = boot_res.ok and report.unready
    selected = extract_verified_result_uuid(ensure_res)
    if expected_uuid is not None:
        if not is_uuid_identifier(expected_uuid.strip()):
            return conflict
        pinned = expected_uuid.strip().lower()
        if selected is not None and pinned != selected:
            return conflict
        selected = pinned
    if len(identities) > 1 or (selected and identities and selected not in identities):
        return conflict
    # Ensure can veto a stop but never supplies a missing selector.
    uid = next(iter(identities), None)
    ownership = _boot_cleanup_from_record(
        record,
        boot_res=boot_res,
        boot_exc=boot_exc,
        created_by_ensure=created_by_ensure,
    )
    return BootEvidence(ownership, uid, unready=unready)


def extract_verified_boot_uuid(
    driver: SimboxDriver,
    *,
    boot_res: DriverActionResult | None = None,
    boot_exc: BaseException | None = None,
    expected_uuid: str | None = None,
    transition_rec: Any = _TRANSITION_UNSET,
) -> str | None:
    """Return only a selector confirmed by this operation."""
    return resolve_boot_evidence(
        driver,
        boot_res=boot_res,
        boot_exc=boot_exc,
        expected_uuid=expected_uuid,
        transition_rec=transition_rec,
    ).verified_uuid


def reconcile_boot_cleanup(
    driver: SimboxDriver,
    *,
    boot_res: DriverActionResult | None,
    boot_exc: BaseException | None,
    created_by_ensure: bool,
    ensure_res: DriverActionResult | None = None,
    expected_uuid: str | None = None,
    transition_rec: Any = _TRANSITION_UNSET,
) -> tuple[bool, bool, bool, bool, str | None]:
    """Return ownership and the stop target from the same operation snapshot."""
    evidence = resolve_boot_evidence(
        driver,
        boot_res=boot_res,
        boot_exc=boot_exc,
        created_by_ensure=created_by_ensure,
        ensure_res=ensure_res,
        expected_uuid=expected_uuid,
        transition_rec=transition_rec,
    )
    return (*evidence.ownership, evidence.verified_uuid if evidence.ownership[0] else None)


def _boot_cleanup_from_record(
    transition_rec: Mapping[str, Any] | None,
    *,
    boot_res: DriverActionResult | None,
    boot_exc: BaseException | None,
    created_by_ensure: bool,
) -> tuple[bool, bool, bool, bool]:
    """Classify the captured transition without another mutable driver read."""
    is_failed_or_exc = boot_exc is not None or (boot_res is not None and not boot_res.ok)
    if boot_exc is not None:
        exc_rec = getattr(boot_exc, "boot_transition", None)
        if isinstance(exc_rec, Mapping):
            if is_rollback_unauthorized(exc_rec):
                return (False, False, False, False)
            if _forbids_stop_rollback(exc_rec):
                return (False, False, False, False)
            if exc_rec != transition_rec and exc_rec.get("cleanup_succeeded") is True:
                return (False, False, False, False)

    if boot_res is not None and isinstance(boot_res.data, Mapping):
        if is_rollback_unauthorized(boot_res.data):
            return (False, False, False, False)
        if not boot_res.ok and _forbids_stop_rollback(boot_res.data):
            return (False, False, False, False)
        res_nested = boot_res.data.get("boot_transition")
        if boot_res.data.get("cleanup_succeeded") is True or (
            isinstance(res_nested, Mapping)
            and res_nested != transition_rec
            and res_nested.get("cleanup_succeeded") is True
        ):
            return (False, False, False, False)
        if boot_res.data.get("did_transition") is False:
            res_prior = boot_res.data.get("prior_state")
            if res_prior == "running":
                return (False, True, False, False)
            if not (
                (created_by_ensure or res_prior == "absent")
                and boot_res.data.get("attempted") is True
            ):
                return (False, False, False, False)

    if isinstance(transition_rec, Mapping):
        if is_rollback_unauthorized(transition_rec):
            return (False, False, False, False)
        if is_failed_or_exc and _forbids_stop_rollback(transition_rec):
            return (False, False, False, False)
        if "did_transition" in transition_rec:
            did_trans = transition_rec.get("did_transition")
            attempted = transition_rec.get("attempted") is True
            cleaned_up = transition_rec.get("cleanup_succeeded") is True
            prior_state = transition_rec.get("prior_state")
            if did_trans is True:
                return (not cleaned_up, False, False, False)
            if did_trans is False:
                if prior_state == "running":
                    return (False, True, False, False)
                if (created_by_ensure or prior_state == "absent") and attempted and not cleaned_up:
                    return (True, False, False, False)
                return (False, False, False, False)
            return (False, False, True, False)
        if transition_rec.get("already_booted") is True:
            return (False, True, False, False)
        if transition_rec.get("started_by_us") is True:
            return (True, False, False, False)

    if boot_exc is not None:
        outcome = getattr(boot_exc, "outcome", None)
        code = getattr(boot_exc, "code", None)
        if outcome is not None or code is not None:
            uncertain = outcome == "uncertain" or code in ("wait_timeout", "transport_error")
            return (False, False, uncertain, False)
        return (False, False, True, False)

    if boot_res is None:
        return (False, False, True, False)

    if not boot_res.ok and _forbids_stop_rollback(boot_res.data):
        return (False, False, False, False)

    if boot_res.data.get("outcome") == "uncertain":
        return (False, False, True, False)

    transition = boot_res.data.get("lifecycle_transition")
    has_already_flag = "already_booted" in boot_res.data
    already_booted = boot_res.data.get("already_booted") is True or transition == "already_running"
    partial_boot = boot_res.data.get("partial_boot") is True or transition == "partial_boot"
    explicit_started = (
        transition in ("started", "created_and_started", "thawed", "woken")
        or boot_res.data.get("started_by_us") is True
        or (has_already_flag and boot_res.data.get("already_booted") is False)
    )
    if partial_boot:
        bt = boot_res.data.get("boot_transition")
        cleaned_up = boot_res.data.get("cleanup_succeeded") is True or (
            isinstance(bt, Mapping) and bt.get("cleanup_succeeded") is True
        )
        return (not cleaned_up, False, False, False)
    if already_booted:
        return (False, True, False, False)
    if boot_res.ok:
        if explicit_started or created_by_ensure:
            return (True, False, False, False)
        return (False, False, False, True)
    return (False, False, False, False)


def reconcile_boot_ownership(
    driver: SimboxDriver,
    *,
    boot_res: DriverActionResult | None,
    boot_exc: BaseException | None,
    created_by_ensure: bool,
) -> tuple[bool, bool, bool, bool]:
    """Reconcile boot ownership via one authoritative ledger for normal returns and exceptions.

    Returns ``(started_by_us, already_booted, boot_uncertain, ownership_unknown)``.
    """
    started, already, uncertain, unknown, _verified_uuid = reconcile_boot_cleanup(
        driver,
        boot_res=boot_res,
        boot_exc=boot_exc,
        created_by_ensure=created_by_ensure,
    )
    return (started, already, uncertain, unknown)


_JSON_CYCLE_PLACEHOLDER = "[cycle]"
_JSON_DEPTH_LIMIT_PLACEHOLDER = "[depth-limit-exceeded]"


def _sanitize_json_value(
    value: object,
    *,
    depth: int,
    max_depth: int,
    seen: set[int],
) -> Any:
    if depth > max_depth:
        return _JSON_DEPTH_LIMIT_PLACEHOLDER
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Path):
        return sanitize_detail(str(value))
    if isinstance(value, str):
        return sanitize_detail(value)
    if isinstance(value, (list, tuple)):
        obj_id = id(value)
        if obj_id in seen:
            return _JSON_CYCLE_PLACEHOLDER
        if depth >= max_depth:
            return _JSON_DEPTH_LIMIT_PLACEHOLDER
        seen.add(obj_id)
        try:
            return [
                _sanitize_json_value(
                    item,
                    depth=depth + 1,
                    max_depth=max_depth,
                    seen=seen,
                )
                for item in value
            ]
        finally:
            seen.discard(obj_id)
    if isinstance(value, Mapping):
        obj_id = id(value)
        if obj_id in seen:
            return _JSON_CYCLE_PLACEHOLDER
        if depth >= max_depth:
            return _JSON_DEPTH_LIMIT_PLACEHOLDER
        seen.add(obj_id)
        try:
            return {
                sanitize_single_line(str(k), max_len=256): _sanitize_json_value(
                    v,
                    depth=depth + 1,
                    max_depth=max_depth,
                    seen=seen,
                )
                for k, v in value.items()
            }
        finally:
            seen.discard(obj_id)
    return sanitize_detail(str(value))


def sanitize_json_data(value: object, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Convert arbitrary driver metadata into JSON-safe values accepted by DriverActionResult.

    Enforces a maximum container nesting depth matching :data:`MAX_JSON_DEPTH` (32) and
    tracks active container object IDs to break cycles. Cyclic containers are replaced with
    ``"[cycle]"`` and containers exceeding the nesting limit are replaced with
    ``"[depth-limit-exceeded]"``.
    """
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
        raise FabricError(f"max_depth must be a non-negative integer, got {max_depth!r}")
    return _sanitize_json_value(value, depth=0, max_depth=max_depth, seen=set())


def sanitize_action_field(value: object) -> Any:
    """Reserve the outer data object when embedding metadata in a driver result."""
    return sanitize_json_data(value, max_depth=MAX_JSON_DEPTH - 1)


@runtime_checkable
class SimboxDriver(Protocol):
    """Structural protocol implemented by every Simbox Execution Fabric backend driver."""

    @property
    def backend(self) -> BackendKind: ...

    @property
    def provenance(self) -> HardwareProvenance: ...

    def probe_capabilities(
        self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
    ) -> NodeCapabilityManifest: ...

    def list_devices(self) -> list[dict[str, Any]]: ...

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult: ...

    def boot_device(
        self, device_name: str, *, preset: str | None = None, dry_run: bool = False
    ) -> DriverActionResult: ...

    def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult: ...

    def install_app(
        self, device_name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult: ...

    def launch_app(
        self,
        device_name: str,
        bundle_id: str,
        *,
        args: tuple[str, ...] = (),
        timeout: float = 60.0,
    ) -> DriverActionResult: ...

    def screenshot(
        self, device_name: str, output_path: Path, *, timeout: float = 30.0
    ) -> DriverActionResult: ...


@runtime_checkable
class PairingCapableDriver(Protocol):
    """Optional structural protocol for drivers supporting watch-to-phone device pairing."""

    def pair_devices(
        self,
        watch_device: str,
        phone_device: str,
        *,
        dry_run: bool = False,
    ) -> DriverActionResult: ...


@runtime_checkable
class AppTerminateCapableDriver(Protocol):
    """Optional structural protocol for drivers supporting scoped app process termination."""

    def terminate_app(
        self,
        device_name: str,
        bundle_id: str,
        *,
        timeout: float = 30.0,
    ) -> DriverActionResult: ...


@runtime_checkable
class SweepCapableDriver(Protocol):
    """Optional structural protocol for drivers supporting UI matrix configuration & a11y trees."""

    def configure_ui(
        self,
        device_name: str,
        *,
        appearance: str | None = None,
        dynamic_type: str | None = None,
        locale: str | None = None,
        posture: str | None = None,
        timeout: float = 30.0,
    ) -> DriverActionResult: ...

    def capture_accessibility_tree(
        self,
        device_name: str,
        *,
        timeout: float = 30.0,
    ) -> DriverActionResult: ...


@runtime_checkable
class StateCapableDriver(Protocol):
    """Optional structural protocol for drivers supporting portable app state capture/restore."""

    def capture_app_state(
        self,
        device_name: str,
        bundle_id: str,
        staging_dir: Path,
        *,
        timeout: float = 60.0,
    ) -> DriverActionResult: ...

    def restore_app_state(
        self,
        device_name: str,
        bundle_id: str,
        staging_dir: Path,
        *,
        defaults: Mapping[str, Any] | None = None,
        permissions: Mapping[str, str] | None = None,
        strict_permissions: bool = False,
        timeout: float = 60.0,
    ) -> DriverActionResult: ...


DEFAULT_PROBE_MAX_WORKERS = 6


def _probe_supports_deadline(driver: SimboxDriver) -> bool:
    try:
        sig = inspect.signature(driver.probe_capabilities)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == "deadline" and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


_CONSERVATIVE_BACKEND_PROVENANCE: dict[BackendKind, HardwareProvenance] = {
    BackendKind.LINUX_X86SIM: HardwareProvenance.LINUX_EMULATED,
    BackendKind.LINUX_KVM_VM: HardwareProvenance.LINUX_KVM,
    BackendKind.ANDROID: HardwareProvenance.ANDROID_HOST,
    BackendKind.PHYSICAL_IOS: HardwareProvenance.EXTERNAL_PROVIDER,
    BackendKind.MAC_NATIVE: HardwareProvenance.EXTERNAL_PROVIDER,
    BackendKind.MAC_TART_VM: HardwareProvenance.EXTERNAL_PROVIDER,
    BackendKind.EXTERNAL_INTEROP: HardwareProvenance.EXTERNAL_PROVIDER,
}
_EVENT_WAIT_CHUNK_SECONDS = 60.0


def _capture_driver_fallback_provenance(
    driver: SimboxDriver,
    backend: BackendKind,
) -> HardwareProvenance:
    """Return conservative provenance without invoking live hardware-probing properties."""
    driver_dict = getattr(driver, "__dict__", None)
    if isinstance(driver_dict, Mapping):
        cached = driver_dict.get("_probed_provenance")
        if isinstance(cached, HardwareProvenance):
            return cached
        direct = driver_dict.get("_provenance")
        if isinstance(direct, HardwareProvenance):
            return direct
    if backend in (BackendKind.MAC_NATIVE, BackendKind.MAC_TART_VM):
        return HardwareProvenance.EXTERNAL_PROVIDER
    return _CONSERVATIVE_BACKEND_PROVENANCE.get(backend, HardwareProvenance.EXTERNAL_PROVIDER)


def _wait_event_until(event: threading.Event, deadline: float | None) -> bool:
    """Wait on ``event`` until ``deadline`` in bounded chunks to avoid ``TIMEOUT_MAX`` overflow."""
    if deadline is None:
        event.wait()
        return True
    while True:
        if event.is_set():
            return True
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return event.is_set()
        chunk = min(rem, _EVENT_WAIT_CHUNK_SECONDS)
        if event.wait(timeout=chunk):
            return True


def _offline_probe_manifest(
    driver: SimboxDriver,
    backend: BackendKind,
    labels: tuple[str, ...],
    warning: str,
    *,
    status: NodeStatus = NodeStatus.OFFLINE,
    fallback_node_id: str | None = None,
    fallback_provenance: HardwareProvenance | None = None,
    allow_driver_property_reads: bool = True,
) -> NodeCapabilityManifest:
    if fallback_node_id is not None:
        node_id = fallback_node_id
    elif allow_driver_property_reads:
        node_id = DriverRegistry._fallback_node_id(driver, backend)
    else:
        node_id = f"local-{backend.value}"
    if fallback_provenance is not None:
        provenance = fallback_provenance
    elif allow_driver_property_reads:
        provenance = _capture_driver_fallback_provenance(driver, backend)
    else:
        provenance = _CONSERVATIVE_BACKEND_PROVENANCE.get(
            backend, HardwareProvenance.EXTERNAL_PROVIDER
        )
    return NodeCapabilityManifest(
        node_id=node_id,
        backend=backend,
        provenance=provenance,
        status=status,
        host_os=normalize_host_os(),
        host_arch=normalize_host_arch(),
        cpu_cores=host_cpu_cores(),
        memory_gb=host_memory_gb(),
        labels=merge_labels(("local",), labels),
        warnings=(sanitize_warning(warning),),
        probed_at=utc_now_iso(),
    )


_INFLIGHT_PROBE_LOCK = threading.Lock()
_INFLIGHT_PROBE_OWNERS: dict[int, int] = {}


def _claim_driver_probe(driver_key: int) -> tuple[bool, bool]:
    """Claim exclusive probe ownership for ``driver_key`` on the current thread.

    Returns ``(allowed, owns_claim)``. If the current thread already holds the claim
    (e.g. ``probe_all`` delegating into ``probe_driver_defensively``), returns
    ``(True, False)`` so the outer owner releases it. If another thread holds the claim,
    returns ``(False, False)``.
    """
    tid = threading.get_ident()
    with _INFLIGHT_PROBE_LOCK:
        owner = _INFLIGHT_PROBE_OWNERS.get(driver_key)
        if owner is None:
            _INFLIGHT_PROBE_OWNERS[driver_key] = tid
            return True, True
        if owner == tid:
            return True, False
        return False, False


def _release_driver_probe(driver_key: int) -> None:
    """Release exclusive probe ownership held by the current thread for ``driver_key``."""
    tid = threading.get_ident()
    with _INFLIGHT_PROBE_LOCK:
        if _INFLIGHT_PROBE_OWNERS.get(driver_key) == tid:
            _INFLIGHT_PROBE_OWNERS.pop(driver_key, None)


def _is_driver_probe_busy(driver_key: int) -> bool:
    """Return True if any active probe claim is currently held for ``driver_key``."""
    with _INFLIGHT_PROBE_LOCK:
        return driver_key in _INFLIGHT_PROBE_OWNERS


class DriverRegistry:
    """In-memory registry of pluggable :class:`SimboxDriver` instances keyed by BackendKind."""

    def __init__(self) -> None:
        self._drivers: dict[BackendKind, SimboxDriver] = {}
        self._fallback_meta: dict[BackendKind, tuple[str, HardwareProvenance]] = {}

    def register(self, driver: SimboxDriver, *, replace: bool = False) -> None:
        """Register a driver implementing :class:`SimboxDriver`.

        Rejects non-conforming drivers and duplicate backend registrations unless
        ``replace=True``.
        """
        if not isinstance(replace, bool):
            raise FabricError(f"replace must be a bool, got {type(replace).__name__}")
        if not isinstance(driver, SimboxDriver):
            raise FabricError(
                f"Driver {type(driver).__name__!r} does not conform to SimboxDriver protocol",
                hint="Implement all required SimboxDriver properties and lifecycle methods.",
            )
        backend = driver.backend
        if not isinstance(backend, BackendKind):
            raise FabricError(f"Driver.backend must be a BackendKind, got {type(backend).__name__}")
        # Darwin verification belongs to the parallel probe, never registration.
        provenance = (
            _capture_driver_fallback_provenance(driver, backend)
            if backend is BackendKind.MAC_NATIVE
            else driver.provenance
        )
        if not isinstance(provenance, HardwareProvenance):
            raise FabricError(
                f"Driver.provenance must be a HardwareProvenance, got {type(provenance).__name__}"
            )
        if backend in self._drivers and not replace:
            raise FabricError(
                f"Driver already registered for backend {backend.value!r}",
                hint="Pass replace=True to explicitly override an existing driver registration.",
            )
        fallback_node_id = self._fallback_node_id(driver, backend)
        self._drivers[backend] = driver
        self._fallback_meta[backend] = (fallback_node_id, provenance)

    def get(self, backend: BackendKind) -> SimboxDriver:
        """Return the driver registered for ``backend`` or raise :class:`FabricError`."""
        if not isinstance(backend, BackendKind):
            raise FabricError(f"backend must be a BackendKind, got {type(backend).__name__}")
        driver = self._drivers.get(backend)
        if driver is None:
            registered = ", ".join(b.value for b in self._drivers)
            hint = (
                f"Registered backends: {registered}"
                if registered
                else "No drivers are currently registered."
            )
            raise FabricError(
                f"No driver registered for backend {backend.value!r}",
                hint=hint,
            )
        return driver

    def has(self, backend: BackendKind) -> bool:
        """Return True if a driver is registered for ``backend``."""
        return isinstance(backend, BackendKind) and backend in self._drivers

    def backends(self) -> tuple[BackendKind, ...]:
        """Return all registered backend identifiers in registration order."""
        return tuple(self._drivers.keys())

    def all_drivers(self) -> tuple[SimboxDriver, ...]:
        """Return all registered driver instances in registration order."""
        return tuple(self._drivers.values())

    @staticmethod
    def _fallback_node_id(driver: SimboxDriver, backend: BackendKind) -> str:
        try:
            raw_node_id = getattr(driver, "node_id", None)
        except (
            SimboxError,
            OSError,
            subprocess.TimeoutExpired,
            ValueError,
            RuntimeError,
            AttributeError,
        ):
            raw_node_id = None
        if isinstance(raw_node_id, str) and raw_node_id:
            try:
                return validate_fabric_slug(raw_node_id, "node_id")
            except FabricError:
                pass
        return f"local-{backend.value}"

    def probe_driver(
        self,
        driver: SimboxDriver,
        *,
        labels: tuple[str, ...] = (),
        backend: BackendKind | None = None,
        deadline: float | None = None,
        fallback_node_id: str | None = None,
        fallback_provenance: HardwareProvenance | None = None,
    ) -> NodeCapabilityManifest:
        """Probe a single driver defensively with the same error isolation as :meth:`probe_all`.

        For drivers registered in this registry, fills omitted ``backend`` / fallback metadata
        from registration-time snapshots so busy/timeout returns never read live driver
        properties. Unregistered drivers preserve :func:`probe_driver_defensively` semantics.
        """
        resolved_backend = backend
        if resolved_backend is None:
            for reg_backend, reg_driver in self._drivers.items():
                if reg_driver is driver:
                    resolved_backend = reg_backend
                    break
        if resolved_backend is not None and self._drivers.get(resolved_backend) is driver:
            reg_node_id, reg_prov = self._registered_fallback_meta(resolved_backend)
            if fallback_node_id is None:
                fallback_node_id = reg_node_id
            if fallback_provenance is None:
                fallback_provenance = reg_prov
        return probe_driver_defensively(
            driver,
            labels=labels,
            backend=resolved_backend,
            deadline=deadline,
            fallback_node_id=fallback_node_id,
            fallback_provenance=fallback_provenance,
        )

    def _invoke_probe_driver(
        self,
        driver: SimboxDriver,
        *,
        labels: tuple[str, ...],
        backend: BackendKind,
        deadline: float | None,
        fallback_node_id: str | None = None,
        fallback_provenance: HardwareProvenance | None = None,
    ) -> NodeCapabilityManifest:
        if type(self).probe_driver is DriverRegistry.probe_driver:
            return self.probe_driver(
                driver,
                labels=labels,
                backend=backend,
                deadline=deadline,
                fallback_node_id=fallback_node_id,
                fallback_provenance=fallback_provenance,
            )
        if deadline is None:
            return self.probe_driver(driver, labels=labels, backend=backend)
        try:
            sig = inspect.signature(self.probe_driver)
            accepts_deadline = any(
                p.kind == inspect.Parameter.VAR_KEYWORD
                or (
                    p.name == "deadline"
                    and p.kind
                    in (
                        inspect.Parameter.POSITIONAL_OR_KEYWORD,
                        inspect.Parameter.KEYWORD_ONLY,
                    )
                )
                for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            accepts_deadline = False
        if accepts_deadline:
            return self.probe_driver(driver, labels=labels, backend=backend, deadline=deadline)
        return self.probe_driver(driver, labels=labels, backend=backend)

    def _registered_fallback_meta(self, backend: BackendKind) -> tuple[str, HardwareProvenance]:
        """Return registration-time fallback metadata without touching driver properties."""
        cached = self._fallback_meta.get(backend)
        if cached is not None:
            return cached
        return (
            f"local-{backend.value}",
            _CONSERVATIVE_BACKEND_PROVENANCE.get(backend, HardwareProvenance.EXTERNAL_PROVIDER),
        )

    def probe_all(
        self,
        *,
        labels: tuple[str, ...] = (),
        max_workers: int | None = None,
        timeout: float | None = None,
    ) -> list[NodeCapabilityManifest]:
        """Probe every registered driver concurrently while preserving registration order.

        Isolates per-driver probe failures and enforces optional monotonic ``timeout`` budgets
        without blocking indefinitely on hung drivers.
        """
        if not isinstance(labels, tuple):
            raise FabricError(f"labels must be a tuple of strings, got {type(labels).__name__}")
        if max_workers is not None and (
            isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1
        ):
            raise FabricError(
                f"max_workers must be a positive integer or None, got {max_workers!r}"
            )
        if timeout is not None:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
                raise FabricError(f"timeout must be a positive number or None, got {timeout!r}")
            try:
                timeout_f = float(timeout)
            except OverflowError as exc:
                raise FabricError("timeout must be a finite positive number") from exc
            if not math.isfinite(timeout_f) or timeout_f <= 0.0:
                raise FabricError("timeout must be a finite positive number")
            deadline: float | None = time.monotonic() + timeout_f
        else:
            deadline = None

        clean_labels = merge_labels(labels)
        pairs = list(self._drivers.items())
        if not pairs:
            return []

        worker_cap = max_workers if max_workers is not None else DEFAULT_PROBE_MAX_WORKERS
        if (len(pairs) == 1 or worker_cap == 1) and deadline is None:
            sync_results: list[NodeCapabilityManifest] = []
            for backend, driver in pairs:
                fb_node_id, fb_prov = self._registered_fallback_meta(backend)
                driver_key = id(driver)
                allowed, owns_claim = _claim_driver_probe(driver_key)
                if not allowed:
                    sync_results.append(
                        _offline_probe_manifest(
                            driver,
                            backend,
                            clean_labels,
                            (
                                f"Capability probe skipped: previous probe for "
                                f"{backend.value} is still running"
                            ),
                            fallback_node_id=fb_node_id,
                            fallback_provenance=fb_prov,
                        )
                    )
                    continue
                try:
                    sync_results.append(
                        self._invoke_probe_driver(
                            driver,
                            labels=clean_labels,
                            backend=backend,
                            deadline=None,
                            fallback_node_id=fb_node_id,
                            fallback_provenance=fb_prov,
                        )
                    )
                finally:
                    if owns_claim:
                        _release_driver_probe(driver_key)
            return sync_results

        pool_size = min(len(pairs), worker_cap)
        slots: list[dict[str, Any]] = []
        for backend, driver in pairs:
            fb_node_id, fb_prov = self._registered_fallback_meta(backend)
            slots.append(
                {
                    "backend": backend,
                    "driver": driver,
                    "driver_key": id(driver),
                    "fallback_node_id": fb_node_id,
                    "fallback_provenance": fb_prov,
                    "already_inflight": False,
                    "done": threading.Event(),
                    "completed_at": None,
                    "manifest": None,
                    "error": None,
                }
            )
        stop_event = threading.Event()
        gate = threading.Condition()
        active_workers = 0

        def _signal_stop() -> None:
            stop_event.set()
            with gate:
                gate.notify_all()

        def _worker(slot: dict[str, Any]) -> None:
            nonlocal active_workers
            acquired = False
            owns_claim = False
            driver_key: int = slot["driver_key"]
            try:
                with gate:
                    while not stop_event.is_set() and active_workers >= pool_size:
                        if deadline is not None:
                            rem = deadline - time.monotonic()
                            if rem <= 0.0:
                                return
                            gate.wait(timeout=min(_EVENT_WAIT_CHUNK_SECONDS, rem))
                        else:
                            gate.wait()
                    if stop_event.is_set():
                        return
                    if deadline is not None and time.monotonic() >= deadline:
                        return
                    active_workers += 1
                    acquired = True

                allowed, owns_claim = _claim_driver_probe(driver_key)
                if not allowed:
                    slot["already_inflight"] = True
                    return

                slot["manifest"] = self._invoke_probe_driver(
                    slot["driver"],
                    labels=clean_labels,
                    backend=slot["backend"],
                    deadline=deadline,
                    fallback_node_id=slot["fallback_node_id"],
                    fallback_provenance=slot["fallback_provenance"],
                )
                slot["completed_at"] = time.monotonic()
            except BaseException as exc:
                slot["error"] = exc
                slot["completed_at"] = time.monotonic()
            finally:
                if owns_claim:
                    _release_driver_probe(driver_key)
                if acquired:
                    with gate:
                        active_workers -= 1
                        gate.notify_all()
                slot["done"].set()

        threads: list[threading.Thread] = []
        timed_out_any = False
        abnormal_exit = False
        try:
            for idx, slot in enumerate(slots):
                driver_key = slot["driver_key"]
                if _is_driver_probe_busy(driver_key):
                    slot["already_inflight"] = True
                    slot["done"].set()
                    continue
                thread = threading.Thread(
                    target=_worker,
                    args=(slot,),
                    name=f"simbox-probe-{idx}",
                    daemon=True,
                )
                thread.start()
                threads.append(thread)

            results: list[NodeCapabilityManifest] = []
            for slot in slots:
                done_event: threading.Event = slot["done"]
                finished = _wait_event_until(done_event, deadline)
                if slot["already_inflight"]:
                    results.append(
                        _offline_probe_manifest(
                            slot["driver"],
                            slot["backend"],
                            clean_labels,
                            (
                                f"Capability probe skipped: previous probe for "
                                f"{slot['backend'].value} is still running"
                            ),
                            fallback_node_id=slot["fallback_node_id"],
                            fallback_provenance=slot["fallback_provenance"],
                            allow_driver_property_reads=False,
                        )
                    )
                    continue
                if not finished:
                    timed_out_any = True
                    _signal_stop()
                    results.append(
                        _offline_probe_manifest(
                            slot["driver"],
                            slot["backend"],
                            clean_labels,
                            f"Capability probe timed out for {slot['backend'].value}",
                            fallback_node_id=slot["fallback_node_id"],
                            fallback_provenance=slot["fallback_provenance"],
                            allow_driver_property_reads=False,
                        )
                    )
                    continue
                completed_at: float | None = slot["completed_at"]
                if slot["error"] is not None:
                    if (
                        deadline is not None
                        and completed_at is not None
                        and completed_at > deadline
                    ):
                        timed_out_any = True
                        _signal_stop()
                        results.append(
                            _offline_probe_manifest(
                                slot["driver"],
                                slot["backend"],
                                clean_labels,
                                f"Capability probe timed out for {slot['backend'].value}",
                                fallback_node_id=slot["fallback_node_id"],
                                fallback_provenance=slot["fallback_provenance"],
                                allow_driver_property_reads=False,
                            )
                        )
                        continue
                    abnormal_exit = True
                    _signal_stop()
                    raise slot["error"]
                manifest = slot["manifest"]
                if manifest is None or (
                    deadline is not None and (completed_at is None or completed_at > deadline)
                ):
                    timed_out_any = True
                    _signal_stop()
                    results.append(
                        _offline_probe_manifest(
                            slot["driver"],
                            slot["backend"],
                            clean_labels,
                            f"Capability probe timed out for {slot['backend'].value}",
                            fallback_node_id=slot["fallback_node_id"],
                            fallback_provenance=slot["fallback_provenance"],
                            allow_driver_property_reads=False,
                        )
                    )
                else:
                    results.append(manifest)
            return results
        except BaseException:
            abnormal_exit = True
            _signal_stop()
            raise
        finally:
            if timed_out_any or abnormal_exit:
                _signal_stop()
            else:
                for thread in threads:
                    thread.join()


def probe_driver_defensively(
    driver: SimboxDriver,
    *,
    labels: tuple[str, ...] = (),
    backend: BackendKind | None = None,
    deadline: float | None = None,
    fallback_node_id: str | None = None,
    fallback_provenance: HardwareProvenance | None = None,
) -> NodeCapabilityManifest:
    """Probe a single driver defensively, isolating expected probe failures into a manifest.

    Catches ``(SimboxError, OSError, subprocess.TimeoutExpired, ValueError, RuntimeError)``,
    preserves any valid ``driver.node_id``, and allows fatal ``BaseException`` subclasses
    such as ``KeyboardInterrupt`` and ``SystemExit`` to propagate.
    """
    if not isinstance(labels, tuple):
        raise FabricError(f"labels must be a tuple of strings, got {type(labels).__name__}")
    clean_labels = merge_labels(labels)
    resolved_backend = backend if backend is not None else driver.backend

    if deadline is not None and time.monotonic() >= deadline:
        return _offline_probe_manifest(
            driver,
            resolved_backend,
            clean_labels,
            f"Capability probe timed out before starting for {resolved_backend.value}",
            fallback_node_id=fallback_node_id,
            fallback_provenance=fallback_provenance,
            allow_driver_property_reads=False,
        )

    driver_key = id(driver)
    allowed, owns_claim = _claim_driver_probe(driver_key)
    if not allowed:
        return _offline_probe_manifest(
            driver,
            resolved_backend,
            clean_labels,
            (
                f"Capability probe skipped: previous probe for "
                f"{resolved_backend.value} is still running"
            ),
            fallback_node_id=fallback_node_id,
            fallback_provenance=fallback_provenance,
            allow_driver_property_reads=False,
        )

    try:
        if deadline is not None and _probe_supports_deadline(driver):
            probe_fn: Any = driver.probe_capabilities
            manifest: NodeCapabilityManifest = probe_fn(labels=clean_labels, deadline=deadline)
            return manifest
        return driver.probe_capabilities(labels=clean_labels)
    except (
        SimboxError,
        OSError,
        subprocess.TimeoutExpired,
        ValueError,
        RuntimeError,
    ) as exc:
        unsupported_errnos = {errno.ENOSYS}
        enotsup = getattr(errno, "ENOTSUP", None)
        if isinstance(enotsup, int):
            unsupported_errnos.add(enotsup)
        status = (
            NodeStatus.UNSUPPORTED
            if isinstance(exc, OSError) and exc.errno in unsupported_errnos
            else NodeStatus.OFFLINE
        )
        return _offline_probe_manifest(
            driver,
            resolved_backend,
            clean_labels,
            f"Capability probe failed for {resolved_backend.value}: {exc}",
            status=status,
            fallback_node_id=fallback_node_id,
            fallback_provenance=fallback_provenance,
        )
    finally:
        if owns_claim:
            _release_driver_probe(driver_key)


def _boot_callable_accepts_kwarg(
    boot_fn: Any, kwarg: str, *, allow_var_keyword: bool = False
) -> bool:
    """Return True iff ``boot_fn`` accepts ``kwarg`` (or ``**kwargs`` when allowed)."""
    if not callable(boot_fn):
        return False
    try:
        sig = inspect.signature(boot_fn)
    except (TypeError, ValueError):
        return False
    params = sig.parameters
    param = params.get(kwarg)
    if param is not None and param.kind in (
        inspect.Parameter.KEYWORD_ONLY,
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
    ):
        return True
    return allow_var_keyword and any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
    )


def _driver_boot_declares_kwarg(driver: Any, kwarg: str) -> bool:
    """Return True iff ``driver.boot_device`` accepts ``kwarg`` (including x86sim forwarders)."""
    boot_fn = getattr(driver, "boot_device", None)
    x86sim = getattr(driver, "backend", None) is BackendKind.LINUX_X86SIM
    return _boot_callable_accepts_kwarg(boot_fn, kwarg, allow_var_keyword=x86sim)


def driver_boot_declares_expected_uuid(driver: Any) -> bool:
    """Return True iff ``driver.boot_device`` accepts ``expected_uuid``."""
    return _driver_boot_declares_kwarg(driver, "expected_uuid")


def driver_boot_declares_expected_device_path(driver: Any) -> bool:
    """Return True iff ``driver.boot_device`` accepts ``expected_device_path``."""
    return _driver_boot_declares_kwarg(driver, "expected_device_path")


class BootPinUnsupported(FabricError):
    """The boot method cannot represent a required selector. No call has been made."""


def call_driver_boot_device(
    driver: Any,
    target_id: str,
    *,
    preset: str | None = None,
    dry_run: bool | None = None,
    timeout: float | None = None,
    expected_uuid: str | None = None,
    expected_device_path: Path | str | None = None,
    boot_fn: Any = None,
) -> DriverActionResult:
    """Invoke ``driver.boot_device`` enforcing every supplied identity pin (fail-closed)."""
    captured_boot_fn = driver.boot_device if boot_fn is None else boot_fn
    kwargs: dict[str, Any] = {"preset": preset}
    if dry_run is not None:
        kwargs["dry_run"] = dry_run
    if timeout is not None:
        kwargs["timeout"] = timeout
    try:
        sig = inspect.signature(captured_boot_fn)
    except (TypeError, ValueError):
        sig = None
    params = sig.parameters if sig is not None else {}
    forwarding = getattr(driver, "backend", None) is BackendKind.LINUX_X86SIM and any(
        param.kind == inspect.Parameter.VAR_KEYWORD for param in params.values()
    )
    for key, value in (
        ("expected_uuid", expected_uuid),
        ("expected_device_path", expected_device_path),
    ):
        if value is None:
            continue
        param = params.get(key)
        named = param is not None and param.kind in (
            inspect.Parameter.KEYWORD_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        )
        if named or forwarding:
            kwargs[key] = value
        else:
            raise BootPinUnsupported(
                f"Refusing unbound boot for {target_id!r}: driver {type(driver).__name__} "
                f"cannot enforce {key!r} target identity pinning."
            )
    res: DriverActionResult = captured_boot_fn(target_id, **kwargs)
    return res


def stop_selector_keywords(stop_fn: Any, *, x86sim: bool) -> frozenset[str]:
    """Return enforceable stop options, including x86sim forwarding adapters."""
    try:
        params = inspect.signature(stop_fn).parameters
    except (TypeError, ValueError):
        return frozenset()
    keys = frozenset(
        {"by_uuid", "allow_ambiguous_cli", "expected_serials", "expected_tart_identity"}
    )
    if x86sim and any(param.kind == inspect.Parameter.VAR_KEYWORD for param in params.values()):
        return keys
    return frozenset(
        name
        for name in keys
        if name in params
        and params[name].kind
        in (inspect.Parameter.KEYWORD_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    )


def call_driver_stop_device(
    driver: Any,
    target_id: str,
    *,
    dry_run: bool | None = None,
    by_uuid: bool | None = None,
    allow_ambiguous_cli: bool | None = None,
    expected_serials: Collection[str] | None = None,
    expected_tart_identity: str | None = None,
) -> DriverActionResult:
    """Refuse to drop a required identity selector through a forwarding driver."""
    stop_fn = driver.stop_device
    kwargs: dict[str, Any] = {}
    if dry_run is not None:
        kwargs["dry_run"] = dry_run
    backend = getattr(driver, "backend", None)
    x86sim = backend is BackendKind.LINUX_X86SIM
    supported = stop_selector_keywords(stop_fn, x86sim=x86sim)
    for key, expected, required_backend in (
        ("expected_serials", expected_serials, BackendKind.ANDROID),
        ("expected_tart_identity", expected_tart_identity, BackendKind.MAC_TART_VM),
    ):
        if expected is not None:
            if backend is not required_backend or key not in supported:
                raise FabricError(f"Refusing to stop {target_id!r}: driver cannot enforce {key}")
            kwargs[key] = expected
    for key, value in (("by_uuid", by_uuid), ("allow_ambiguous_cli", allow_ambiguous_cli)):
        if value is not None and key in supported:
            kwargs[key] = value
    # Older mesh workers only accept a plain string. Dropping the restriction
    # would turn unattended cleanup into an explicit name-first CLI stop.
    if allow_ambiguous_cli is False and x86sim and "allow_ambiguous_cli" not in kwargs:
        raise FabricError(
            f"Refusing unattended x86sim stop for {target_id!r}: the driver cannot "
            "enforce an identity-exclusive stop. Inspect the device and stop it explicitly."
        )
    if by_uuid is True and x86sim and "by_uuid" not in kwargs:
        raise FabricError(
            f"Refusing UUID-pinned x86sim stop for {target_id!r}: the driver cannot "
            "enforce by_uuid=True. Inspect the device and stop it explicitly."
        )
    if (
        by_uuid is False
        and x86sim
        and "by_uuid" not in kwargs
        and isinstance(target_id, str)
        and is_uuid_identifier(target_id.strip())
    ):
        raise FabricError(
            f"Refusing display-name x86sim stop for UUID-shaped target {target_id!r}: "
            "the driver cannot enforce by_uuid=False."
        )
    if (
        x86sim
        and by_uuid is not None
        and "by_uuid" not in kwargs
        and (by_uuid or is_uuid_identifier(target_id.strip()))
    ):
        raise FabricError(
            f"Refusing x86sim stop for {target_id!r}: driver cannot enforce by_uuid={by_uuid}."
        )
    if backend is BackendKind.MAC_NATIVE and by_uuid is not None and "by_uuid" not in kwargs:
        target_is_uuid = isinstance(target_id, str) and is_uuid_identifier(target_id.strip())
        if by_uuid is True and not target_is_uuid:
            raise FabricError(
                f"Refusing UUID-only macOS stop for non-UUID target {target_id!r}: "
                "MacNativeDriver cannot enforce by_uuid=True on a display name."
            )
        if by_uuid is False and target_is_uuid:
            raise FabricError(
                f"Refusing display-name macOS stop for UUID-shaped target {target_id!r}: "
                "MacNativeDriver resolves UUID-shaped identifiers by UDID rather than display name."
            )
    res: DriverActionResult = stop_fn(target_id, **kwargs)
    return res


__all__ = [
    "DEFAULT_PROBE_MAX_WORKERS",
    "DYNAMIC_TYPE_TO_SIMCTL",
    "MAX_SIMSTATE_DATA_BYTES",
    "MAX_SIMSTATE_FILES",
    "MAX_SIMSTATE_JSON_BYTES",
    "POSTURE_ANGLE_ALIASES",
    "SIMSTATE_ALLOWED_SUBDIRS",
    "VALID_TCC_ACTIONS",
    "VALID_TCC_SERVICES",
    "VALID_UI_APPEARANCES",
    "VALID_UI_POSTURES",
    "AppTerminateCapableDriver",
    "BootEvidence",
    "BootPinUnsupported",
    "DriverRegistry",
    "PairingCapableDriver",
    "SimboxDriver",
    "StateCapableDriver",
    "SweepCapableDriver",
    "call_driver_boot_device",
    "call_driver_stop_device",
    "capture_app_preferences_defaults",
    "copy_contained_regular_files",
    "decode_plist_defaults",
    "driver_boot_declares_expected_device_path",
    "driver_boot_declares_expected_uuid",
    "encode_plist_defaults",
    "extract_verified_boot_uuid",
    "extract_verified_result_device_path",
    "extract_verified_result_uuid",
    "host_cpu_cores",
    "host_memory_gb",
    "inspect_x86sim_boot",
    "is_keychain_artifact",
    "is_rollback_unauthorized",
    "merge_labels",
    "normalize_host_arch",
    "normalize_host_os",
    "probe_driver_defensively",
    "reconcile_boot_cleanup",
    "reconcile_boot_ownership",
    "resolve_boot_evidence",
    "resolve_boot_transition_record",
    "restore_contained_regular_files",
    "sanitize_action_field",
    "sanitize_detail",
    "sanitize_json_data",
    "sanitize_single_line",
    "sanitize_warning",
    "serialize_plist_defaults",
    "stop_selector_keywords",
    "utc_now_iso",
    "validate_driver_bundle_id",
    "validate_driver_device_name",
    "validate_driver_label",
    "validate_driver_launch_args",
    "validate_driver_path",
    "validate_driver_preset",
    "validate_dynamic_type",
    "validate_encoded_plist_defaults",
    "validate_tcc_permissions",
    "validate_ui_appearance",
    "validate_ui_locale",
    "validate_ui_posture",
    "validate_worker_device_path",
]

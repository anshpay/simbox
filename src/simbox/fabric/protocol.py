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
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any, Literal, Protocol, TypedDict, runtime_checkable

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
)
from simbox.fabric.redaction import redact_sensitive_text

_PROC_MEMINFO = Path("/proc/meminfo")
_MAX_MEMINFO_BYTES = 256 * 1024  # 256 KiB cap for /proc/meminfo
_MEMTOTAL_RE = re.compile(r"^MemTotal:[ \t]+([0-9]{1,20})[ \t]+kB\Z")
_FABRIC_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:=/-]{0,127}\Z")
_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,254}\Z")
_LOCALE_RE = re.compile(r"^[A-Za-z]{2,3}(?:[_-][A-Za-z0-9]{2,8}){0,3}\Z", re.ASCII)
_DEFAULT_FALLBACK_MEMORY_GB = 1.0
# Control characters and lone surrogates are dropped; tabs and line breaks stay or become spaces.
_MULTILINE_CHARS = dict.fromkeys(
    code for code in (*range(0x20), 0x7F, *range(0xD800, 0xE000)) if code not in (0x09, 0x0A, 0x0D)
)
_SINGLE_LINE_CHARS = {**_MULTILINE_CHARS, 0x09: " ", 0x0A: " ", 0x0D: " "}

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
_PLIST_MARKER_FIELDS = (("data", "base64"), ("date", "iso"), ("dict", "entries"))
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
    return count if type(count) is int and count > 0 else 1


def _rounded_gb(gb: float) -> float | None:
    return max(0.01, round(gb, 2)) if math.isfinite(gb) and gb > 0.0 else None


def _parse_meminfo_gb(meminfo_path: Path) -> float | None:
    try:
        raw = read_bounded_proc_bytes(meminfo_path, _MAX_MEMINFO_BYTES)
    except OSError:
        return None
    for line in raw.decode("utf-8", errors="replace").splitlines():
        if match := _MEMTOTAL_RE.match(line.strip()):
            return _rounded_gb(int(match[1]) / 1024.0**2)
    return None


def _sysconf_memory_gb() -> float | None:
    try:
        page_size, pages = os.sysconf("SC_PAGE_SIZE"), os.sysconf("SC_PHYS_PAGES")
    except (AttributeError, ValueError, OSError):
        return None
    if type(page_size) is not int or type(pages) is not int or page_size <= 0 or pages <= 0:
        return None
    return _rounded_gb((page_size * pages) / 1024.0**3)


def host_memory_gb(*, meminfo_path: Path | None = None) -> float:
    """Return host physical memory in GiB, never returning ``<= 0`` or raising on missing probes.

    Reads ``/proc/meminfo`` on Linux (or an explicit ``meminfo_path``) first, falls back to
    ``os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")``, and finally returns a safe
    positive default (``1.0``) if host memory cannot be determined.
    """
    if meminfo_path is None and sys.platform.startswith("linux"):
        meminfo_path = _PROC_MEMINFO
    parsed = _parse_meminfo_gb(meminfo_path) if meminfo_path is not None else None
    return parsed or _sysconf_memory_gb() or _DEFAULT_FALLBACK_MEMORY_GB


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


def _shorten(text: str, max_len: int) -> str:
    return text if len(text) <= max_len else text[: max_len - 3].rstrip() + "..."


def sanitize_single_line(text: str, *, max_len: int = 1024) -> str:
    """Strip disallowed control characters and lone surrogates for single-line metadata fields."""
    return _shorten(" ".join(text.translate(_SINGLE_LINE_CHARS).split()), max_len)


def _sanitize_multiline_unbounded(text: str) -> str:
    return redact_sensitive_text(text.translate(_MULTILINE_CHARS))


def sanitize_warning(text: str, *, max_len: int = 1024) -> str:
    """Sanitize a warning string so it always satisfies ``NodeCapabilityManifest.warnings``."""
    cleaned = sanitize_single_line(_sanitize_multiline_unbounded(text), max_len=max_len)
    return cleaned or "Unknown driver warning"


def sanitize_detail(text: str, *, max_len: int = MAX_DETAIL_LENGTH) -> str:
    """Sanitize multiline action details for ``DriverActionResult.detail``."""
    return _shorten(_sanitize_multiline_unbounded(text), max_len)


def validate_driver_label(label: object, field_name: str = "label") -> str:
    """Validate a node/driver capability label."""
    if not isinstance(label, str) or not label:
        raise FabricError(f"{field_name} must be a non-empty string")
    if has_control_chars(label) or has_surrogates(label):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
    if ".." in label or "//" in label or not _FABRIC_LABEL_RE.match(label):
        raise FabricError(f"Invalid {field_name} {label!r}")
    return label


def merge_labels(*groups: Iterable[str]) -> tuple[str, ...]:
    """Validate and deduplicate label groups while preserving order."""
    merged: dict[str, None] = {}
    for group in groups:
        if isinstance(group, (str, bytes)):
            raise FabricError(f"labels must be a tuple of strings, got {type(group).__name__}")
        for idx, item in enumerate(group):
            merged[validate_driver_label(item, f"labels[{idx}]")] = None
    return tuple(merged)


class ProbeHost(TypedDict):
    node_id: str
    host_os: str
    host_arch: str
    cpu_cores: int
    memory_gb: float
    probed_at: str


def validate_probe_target(
    default_node_id: str, node_id: str | None, labels: tuple[str, ...]
) -> tuple[str, tuple[str, ...]]:
    target = default_node_id if node_id is None else validate_fabric_slug(node_id, "node_id")
    if not isinstance(labels, tuple):
        raise FabricError(f"labels must be a tuple of strings, got {type(labels).__name__}")
    return target, merge_labels(labels)


def validate_driver_device_name(device_name: object) -> str:
    """Validate a driver target device or VM name."""
    return validate_fabric_slug(device_name, "device_name")


def validate_driver_preset(preset: object) -> str:
    """Validate an optional device preset / model token."""
    if not isinstance(preset, str):
        raise FabricError(f"preset must be a string, got {type(preset).__name__}")
    if (
        not preset
        or len(preset) > 128
        or has_control_chars(preset)
        or has_surrogates(preset)
        or preset != preset.strip()
        or preset.startswith("-")
        or any(part in preset for part in ("..", "/", "\\"))
    ):
        raise FabricError(f"Invalid preset {preset!r}")
    return preset


def validate_driver_path(path: object, field_name: str) -> Path:
    """Validate a filesystem path against NUL/control/surrogate chars before any stat/resolve."""
    if not isinstance(path, (Path, str)):
        raise FabricError(f"{field_name} must be a Path or str, got {type(path).__name__}")
    raw = os.fspath(path)
    if not raw or has_control_chars(raw) or has_surrogates(raw):
        raise FabricError(f"Invalid {field_name}: {raw!r}")
    try:
        expanded = Path(raw).expanduser()
    except (RuntimeError, OSError, ValueError) as exc:
        raise FabricError(f"Failed to expand {field_name} {raw!r}: {exc}") from exc
    expanded_str = str(expanded)
    if has_control_chars(expanded_str) or has_surrogates(expanded_str):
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
    for idx, item in enumerate(args):
        if not isinstance(item, str):
            raise FabricError(f"args[{idx}] must be a string, got {type(item).__name__}")
        if "\x00" in item or has_surrogates(item):
            raise FabricError(f"args[{idx}] must not contain NUL or surrogate characters")
        if len(item) > MAX_DETAIL_LENGTH:
            raise FabricError(f"args[{idx}] exceeds maximum length of {MAX_DETAIL_LENGTH}")
    return args


def _reject_ui_token(
    value: object, field: str, allowed: Iterable[str], angles: tuple[str, str] = ("", "")
) -> FabricError:
    names = ", ".join(allowed)
    return FabricError(
        f"Invalid {field} {value!r}; expected one of: {names}{angles[0]}",
        hint=f"Choose one of: {names}{angles[1]}.",
    )


def _ui_token(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise FabricError(f"{field} must be a string, got {type(value).__name__}")
    return value.strip().lower()


def validate_ui_appearance(appearance: object) -> str:
    """Validate a UI appearance token (``light``, ``dark``, or ``liquid-glass``)."""
    norm = _ui_token(appearance, "appearance")
    if norm not in VALID_UI_APPEARANCES:
        raise _reject_ui_token(appearance, "appearance", sorted(VALID_UI_APPEARANCES))
    return norm


def validate_ui_posture(posture: object) -> str:
    """Validate and normalize a device foldable posture token (including 0/90/180 angles)."""
    norm = _ui_token(posture, "posture")
    norm = POSTURE_ANGLE_ALIASES.get(norm, norm)
    if norm not in VALID_UI_POSTURES:
        angles = (" (or angles 0, 90, 180)", ", or degree angles 0, 90, 180")
        raise _reject_ui_token(posture, "posture", sorted(VALID_UI_POSTURES), angles)
    return norm


def validate_dynamic_type(dynamic_type: object) -> str:
    """Validate a Dynamic Type scale token (``XS``..``XXXL``, ``AX1``..``AX5``)."""
    norm = _ui_token(dynamic_type, "dynamic_type").upper()
    if norm not in DYNAMIC_TYPE_TO_SIMCTL:
        raise _reject_ui_token(dynamic_type, "dynamic_type", DYNAMIC_TYPE_TO_SIMCTL)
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
    prefs_dir = resolved_container
    for name in ("Library", "Preferences"):
        prefs_dir = prefs_dir / name
        if not os.path.lexists(prefs_dir):
            return {}, frozenset()
        if prefs_dir.is_symlink():
            raise FabricError(f"Refusing symlinked {name} directory in app state: {prefs_dir}")
        if not prefs_dir.is_dir():
            raise FabricError(f"Expected directory at {prefs_dir}, found non-directory")
    if not prefs_dir.resolve(strict=True).is_relative_to(resolved_container):
        raise FabricError(f"Preferences directory escapes app container: {prefs_dir}")

    target_cf = f"{clean_bundle}.plist".casefold()
    try:
        with os.scandir(prefs_dir) as entries:
            matches = sorted(entry.name for entry in entries if entry.name.casefold() == target_cf)
    except OSError as exc:
        raise FabricError(f"Failed to scan preferences directory {prefs_dir}: {exc}") from exc

    if not matches:
        return {}, frozenset()
    if len(matches) > 1:
        raise FabricError(
            f"Ambiguous preferences plist for {clean_bundle!r} in {prefs_dir}: "
            f"{', '.join(matches)}",
            hint=(
                "Remove duplicate case-conflicting preferences plist files before capturing state."
            ),
        )

    actual_name = matches[0]
    prefs_plist = prefs_dir / actual_name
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
        ValueError,
        TypeError,
        AttributeError,
        LookupError,
        xml.parsers.expat.ExpatError,
    ) as exc:
        raise FabricError(f"Failed to parse app preferences plist {actual_name!r}: {exc}") from exc
    if not isinstance(parsed_plist, Mapping):
        return {}, frozenset()
    defaults_map = encode_plist_defaults(dict(parsed_plist))
    if not defaults_map:
        return {}, frozenset()
    return defaults_map, frozenset({f"Library/Preferences/{actual_name}"})


def is_keychain_artifact(name: str) -> bool:
    """Exclude Keychain directories, databases, journals, backups and standalone stores."""
    folded = name.casefold()
    for suffix in ("-shm", "-wal", "-journal"):
        if folded.endswith(suffix):
            folded = folded.removesuffix(suffix)
            break
    if folded in {"keychains", "keychain"} or folded.endswith((".keychain", ".keychain-db")):
        return True
    if ".keychain." in folded or ".keychain-db." in folded:
        return True
    return folded.startswith("keychain") and (
        folded.endswith(".db") or ".db." in folded or ".db-" in folded
    )


@dataclass
class _StateBudget:
    """Files and bytes of app state taken so far, checked before each one is read."""

    max_files: int
    max_bytes: int
    files: int = 0
    used_bytes: int = 0

    def add_file(self) -> None:
        if self.files >= self.max_files:
            raise FabricError(f"App state exceeds maximum file limit ({self.max_files})")
        self.files += 1

    def add_bytes(self, size: int) -> None:
        if size > self.max_bytes - self.used_bytes:
            raise FabricError(f"App state exceeds maximum byte limit ({self.max_bytes} bytes)")
        self.used_bytes += size

    def read(self, path: Path, size: int) -> bytes:
        self.add_file()
        self.add_bytes(size)
        room = self.max_bytes - self.used_bytes + size
        payload = read_bounded_regular_bytes(path, room)
        self.used_bytes += len(payload) - size
        return payload


def _walk_state_dirs(
    root: Path,
    *,
    enter: Callable[[Path], None] | None = None,
    skip_keychains: bool = False,
) -> Iterator[tuple[Path, list[str]]]:
    """Yield every directory with its sorted file names, refusing symlinked directories."""
    for dirpath, dirnames, filenames in os.walk(
        root, topdown=True, followlinks=False, onerror=_raise_walk_error
    ):
        dirnames.sort()
        cur_dir = Path(dirpath)
        if enter is not None:
            enter(cur_dir)
        for name in dirnames:
            if (cur_dir / name).is_symlink():
                raise FabricError(f"Refusing symlinked directory in app state: {cur_dir / name}")
        if skip_keychains:
            dirnames[:] = [name for name in dirnames if not is_keychain_artifact(name)]
        yield cur_dir, sorted(filenames)


def _walk_state_files(root: Path, *, skip_keychains: bool = False) -> Iterator[tuple[Path, int]]:
    """Yield every file with its size, refusing symlinks and special files."""
    for cur_dir, filenames in _walk_state_dirs(root, skip_keychains=skip_keychains):
        for name in filenames:
            path = cur_dir / name
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode):
                raise FabricError(f"Refusing symlinked file in app state: {path}")
            if not stat.S_ISREG(st.st_mode):
                raise FabricError(f"Refusing non-regular file in app state: {path}")
            yield path, st.st_size


def _write_state_file(path: Path, payload: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic_write_bytes(path, payload, mode=0o600)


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
    budget = _StateBudget(max_files, max_bytes)
    for rel_sub in subdirs:
        sub_src = _resolve_contained_subdir(resolved_src, rel_sub)
        if sub_src is None:
            continue
        for path, size in _walk_state_files(sub_src, skip_keychains=True):
            rel = path.relative_to(resolved_src).as_posix()
            if rel in exclude_rel_paths or is_keychain_artifact(path.name):
                continue
            payload = budget.read(path, size)
            target = resolved_dst / rel
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not target.parent.resolve(strict=True).is_relative_to(resolved_dst):
                raise FabricError(f"State target escapes destination root: {target}")
            if target.is_symlink():
                raise FabricError(f"Refusing symlinked state target: {target}")
            atomic_write_bytes(target, payload, mode=0o600)
            copied.append(rel)
    return copied, budget.used_bytes


@dataclass(frozen=True)
class _PlistWalk:
    """Checks a preferences tree while turning it into JSON, back into a plist, or leaving it."""

    mode: Literal["encode", "validate", "decode"]
    max_depth: int

    def root(self, value: object) -> dict[str, Any]:
        if not isinstance(value, Mapping):
            raise FabricError(f"defaults must be a mapping, got {type(value).__name__}")
        result = self.convert(value, 0)
        if not isinstance(result, dict):
            raise FabricError("Decoded plist defaults root must be a dictionary")
        return result

    def check_depth(self, depth: int) -> None:
        if depth > self.max_depth:
            raise FabricError(
                f"Defaults structure exceeds maximum nesting depth of {self.max_depth}"
            )

    def convert(self, item: Any, depth: int) -> Any:
        self.check_depth(depth)
        if item is None:
            step = "restoring" if self.mode == "decode" else "packing or restoring"
            raise FabricError(
                "Apple property-list defaults cannot contain null/None values",
                hint=f"Remove null keys from defaults before {step} .simstate.",
            )
        if isinstance(item, (bool, int)):
            return item
        if isinstance(item, float):
            if not math.isfinite(item):
                suffix = "" if self.mode == "decode" else " (no NaN or Infinity)"
                raise FabricError(f"Defaults float values must be finite{suffix}")
            return item
        if isinstance(item, str):
            if "\x00" in item or has_surrogates(item):
                raise FabricError("Defaults string values must not contain NUL or surrogates")
            return item
        if self.mode != "validate" and isinstance(item, (bytes, bytearray, datetime)):
            return self.native(item)
        if isinstance(item, list) or (self.mode == "encode" and isinstance(item, tuple)):
            return [self.convert(el, depth + 1) for el in item]
        if isinstance(item, Mapping):
            if _PLIST_TYPE_MARKER not in item:
                return self.entries(item, depth + 1)
            if self.mode != "encode":
                return self.marked(item, depth)
            self.check_depth(depth + 1)
            return {_PLIST_TYPE_MARKER: "dict", "entries": self.entries(item, depth + 2)}
        raise FabricError(
            f"Unsupported type {type(item).__name__!r} in Apple property-list defaults"
        )

    def entries(self, item: Mapping[Any, Any], depth: int) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in item.items():
            if not isinstance(key, str) or "\x00" in key or has_surrogates(key):
                raise FabricError(f"Defaults keys must be valid strings, got {type(key).__name__}")
            out[key] = self.convert(value, depth)
        return out

    def native(self, item: bytes | bytearray | datetime) -> Any:
        if isinstance(item, datetime):
            if self.mode == "decode":
                return item
            utc = item.replace(tzinfo=UTC) if item.tzinfo is None else item.astimezone(UTC)
            return {_PLIST_TYPE_MARKER: "date", "iso": utc.isoformat().replace("+00:00", "Z")}
        if self.mode == "decode":
            return bytes(item)
        return {_PLIST_TYPE_MARKER: "data", "base64": base64.b64encode(item).decode("ascii")}

    def marked(self, item: Mapping[str, Any], depth: int) -> Any:
        """Handle ``{marker: "data" | "date" | "dict", <field>: ...}``."""
        marker = item[_PLIST_TYPE_MARKER]
        decoding = self.mode == "decode"
        field = next((f for m, f in _PLIST_MARKER_FIELDS if m == marker), None)
        if field is None or set(item) != {_PLIST_TYPE_MARKER, field}:
            raise FabricError(
                f"Invalid plist type marker payload: {marker!r}"
                if decoding
                else f"Reserved plist type marker {_PLIST_TYPE_MARKER!r} is invalid"
            )
        raw = item[field]
        if marker == "dict":
            self.check_depth(depth + 1)
            if not isinstance(raw, Mapping):
                raise FabricError("Encoded plist dict 'entries' field must be a mapping")
            entries = self.entries(raw, depth + 2)
            return entries if decoding else {_PLIST_TYPE_MARKER: "dict", "entries": entries}
        if depth == 0 and not decoding:
            raise FabricError("Decoded plist defaults root must be a dictionary")
        if not isinstance(raw, str):
            raise FabricError(f"Encoded plist {marker} {field!r} field must be a string")
        value: bytes | datetime
        if marker == "data":
            try:
                value = base64.b64decode(raw.encode("ascii"), validate=True)
            except (binascii.Error, UnicodeEncodeError) as exc:
                raise FabricError(f"Invalid base64 in encoded plist data: {exc}") from exc
        else:
            try:
                value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError as exc:
                raise FabricError(f"Invalid ISO date in encoded plist date: {exc}") from exc
            if decoding and value.tzinfo is not None:
                value = value.astimezone(UTC)
        return value if decoding else {_PLIST_TYPE_MARKER: marker, field: raw}


def encode_plist_defaults(value: Mapping[str, Any], *, max_depth: int = 32) -> dict[str, Any]:
    """Losslessly encode raw native Apple plist values into strict JSON-safe structures.

    Treats ``value`` strictly as native plist data: any mapping that literally contains the
    reserved marker key ``__simbox_plist_type__`` is escaped as
    ``{"__simbox_plist_type__": "dict", "entries": {...}}`` so it round-trips as a plain dict
    without colliding with encoded ``data`` or ``date`` markers.
    """
    return _PlistWalk("encode", max_depth).root(value)


def validate_encoded_plist_defaults(
    value: Mapping[str, Any], *, max_depth: int = 32
) -> dict[str, Any]:
    """Validate an already-encoded JSON plist defaults mapping, rejecting non-dict roots."""
    return _PlistWalk("validate", max_depth).root(value)


def decode_plist_defaults(value: Mapping[str, Any], *, max_depth: int = 32) -> dict[str, Any]:
    """Decode lossless JSON-encoded plist defaults back into native Python plist types."""
    return _PlistWalk("decode", max_depth).root(value)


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
    if "\\" in rel_path or has_control_chars(rel_path) or has_surrogates(rel_path):
        raise FabricError(f"extra_writes path contains disallowed characters: {rel_path!r}")
    if rel_path.startswith("/") or rel_path.endswith("/"):
        raise FabricError(
            f"extra_writes path must be a canonical relative POSIX path: {rel_path!r}"
        )
    if any(seg in ("", ".", "..") for seg in rel_path.split("/")):
        raise FabricError(f"extra_writes path contains non-canonical segment: {rel_path!r}")

    for rel_sub in subdirs:
        if rel_path.startswith(f"{rel_sub}/"):
            return rel_sub, rel_path.removeprefix(f"{rel_sub}/")
    raise FabricError(f"extra_writes path {rel_path!r} is outside allowed state subdirs")


@dataclass
class _RestoreCommitEntry:
    target: Path
    backup: Path | None  # None when there was nothing at ``target`` before
    target_id: tuple[int, int] | None
    stage_id: tuple[int, int] | None
    state: Literal["exchanging", "backing_up", "backed_up", "published"] = "exchanging"


def _identity(path: Path) -> tuple[int, int] | None:
    """Return ``(st_dev, st_ino)``, or None when nothing is there."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    return st.st_dev, st.st_ino


def _restore_backup_dir(entry: _RestoreCommitEntry, backup: Path) -> bool:
    """Put the previous folder back; False means the backup has to be kept instead."""
    target = entry.target
    published = entry.state not in ("backing_up", "backed_up")
    try:
        target_id = _identity(target)
        if target_id is None:
            os.replace(backup, target)
        elif target_id != entry.stage_id and not (published and entry.stage_id is None):
            return False  # An unrelated folder appeared there; never clobber it.
        elif try_atomic_dir_exchange(backup, target):
            remove_path_force(backup)
        else:
            remove_path_force(target)
            os.replace(backup, target)
        fsync_dir(target.parent)
    except OSError:
        return False
    return True


def _undo_restore_commit(entry: _RestoreCommitEntry, backup: Path) -> bool:
    """Undo one swap from what is on disk; False means the backup has to be kept."""
    if entry.state in ("exchanging", "backing_up"):
        try:
            backup_id, target_id = _identity(backup), _identity(entry.target)
        except OSError:
            return False
        if backup_id != entry.target_id:
            # The previous folder never moved, so ``backup`` holds nothing worth keeping.
            return target_id == entry.target_id if entry.state == "exchanging" else not backup_id
    return _restore_backup_dir(entry, backup)


def _rollback_restore_commits(
    committed: list[_RestoreCommitEntry], stage_dirs: Iterable[Path]
) -> list[str]:
    """Roll back committed/in-flight state subdir swaps; return any preserved backup paths."""
    preserved: list[Path] = []
    for entry in reversed(committed):
        if entry.backup is not None:
            if not _undo_restore_commit(entry, entry.backup):
                preserved.append(entry.backup)
            continue
        with contextlib.suppress(OSError):
            target_id = _identity(entry.target)
            if target_id is not None and entry.stage_id in (None, target_id):
                remove_path_force(entry.target)

    for stage_dir in stage_dirs:
        if stage_dir not in preserved and os.path.lexists(stage_dir):
            with contextlib.suppress(OSError):
                remove_path_force(stage_dir)
    return [str(path) for path in preserved]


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


def _case_insensitive_for_merge(directory: Path, merging: Path) -> bool:
    try:
        return _dir_is_case_insensitive(directory)
    except OSError as exc:
        raise FabricError(
            f"Cannot verify case-lookup semantics before merging {merging}: {exc}"
        ) from exc


def _case_mode(insensitive: bool) -> str:
    return "case-insensitive" if insensitive else "case-sensitive"


def _keep_existing_files(
    target: Path, stage_dir: Path, incoming: Collection[str], extra_folded: set[str], limit: int
) -> None:
    """Copy the files of ``target`` that nothing incoming replaces into ``stage_dir``."""
    insensitive = _case_insensitive_for_merge(target, target)
    stage_insensitive = _case_insensitive_for_merge(stage_dir, target)
    if insensitive != stage_insensitive:
        raise FabricError(
            f"Refusing to merge {target}: target directory case-lookup semantics "
            f"({_case_mode(insensitive)}) differ from sibling staging directory "
            f"({_case_mode(stage_insensitive)})",
            hint=(
                "Replace the directory explicitly instead of merging, or align the "
                "directory casefolding attribute with its parent."
            ),
        )

    def check_nested(directory: Path) -> None:
        if directory == target:
            return
        nested = _case_insensitive_for_merge(directory, directory)
        if nested != insensitive:
            raise FabricError(
                f"Refusing to merge {target}: nested directory {directory} "
                f"case-lookup semantics ({_case_mode(nested)}) differ from containing "
                f"directory ({_case_mode(insensitive)})",
                hint=(
                    "Replace the directory explicitly instead of merging, or "
                    "align nested directory casefolding with the target subdir."
                ),
            )

    if insensitive:
        extra_folded = extra_folded.union(rel.casefold() for rel in incoming)
    for cur_dir, filenames in _walk_state_dirs(target, enter=check_nested):
        for name in filenames:
            path = cur_dir / name
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(target).as_posix()
            if rel not in incoming and rel.casefold() not in extra_folded:
                _write_state_file(stage_dir / rel, read_bounded_regular_bytes(path, limit))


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
    payloads: dict[str, dict[str, bytes]] = {sub: {} for sub in subdirs}
    extra_folded: dict[str, set[str]] = {sub: set() for sub in subdirs}
    budget = _StateBudget(max_files, max_bytes)

    if src_root is not None and os.path.lexists(src_root):
        if src_root.is_symlink() or not src_root.is_dir():
            raise FabricError(f"State source root is not a real directory: {src_root}")
        resolved_src = src_root.resolve(strict=True)
        for sub in subdirs:
            sub_src = _resolve_contained_subdir(resolved_src, sub)
            if sub_src is None:
                continue
            for path, size in _walk_state_files(sub_src):
                payloads[sub][path.relative_to(sub_src).as_posix()] = budget.read(path, size)

    for rel_path, payload in sorted((extra_writes or {}).items()):
        sub, rel = _validate_extra_write_relpath(rel_path, subdirs)
        if not isinstance(payload, bytes):
            raise FabricError(
                f"extra_writes[{rel_path!r}] must be bytes, got {type(payload).__name__}"
            )
        incoming = payloads[sub]
        if case_insensitive_extra_writes:
            folded = rel.casefold()
            extra_folded[sub].add(folded)
            replaced = [name for name in incoming if name.casefold() == folded]
        else:
            replaced = [rel] if rel in incoming else []
        for name in replaced:
            budget.used_bytes -= len(incoming.pop(name))
        if replaced:
            budget.files -= len(replaced) - 1
        else:
            budget.add_file()
        budget.add_bytes(len(payload))
        incoming[rel] = payload

    # Determine which subdirs need publication.
    active = [
        (sub, resolved_dst / sub)
        for sub in subdirs
        if payloads[sub] or (replace_subdirs and os.path.lexists(resolved_dst / sub))
    ]
    for sub, target in active:
        _check_path_components_no_symlink(resolved_dst, sub)
        if os.path.lexists(target) and not target.is_dir():
            raise FabricError(f"Expected directory at state target {target}, found file")

    # 2. Materialize every target subdir into a sibling temp staging directory first.
    staged: dict[Path, Path] = {}  # staging directory -> target
    committed: list[_RestoreCommitEntry] = []
    copied: list[str] = []
    try:
        for sub, target in active:
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not target.parent.resolve(strict=True).is_relative_to(resolved_dst):
                raise FabricError(f"State target parent escapes destination root: {target}")
            stage_dir = Path(tempfile.mkdtemp(prefix=".simstate-stage-", dir=target.parent))
            staged[stage_dir] = target
            os.chmod(stage_dir, 0o700)
            if not replace_subdirs and target.is_dir():
                _keep_existing_files(target, stage_dir, payloads[sub], extra_folded[sub], max_bytes)
            for rel, payload in sorted(payloads[sub].items()):
                _write_state_file(stage_dir / rel, payload)
                copied.append(f"{sub}/{rel}")
            fsync_dir(stage_dir)

        # 3. Publish each staged subdir with explicit backup + rollback tracking.
        for stage_dir, target in staged.items():
            target_id = _identity(target)
            # Recorded before anything moves, so an interruption right after still rolls back.
            entry = _RestoreCommitEntry(
                target, stage_dir if target_id else None, target_id, _identity(stage_dir)
            )
            committed.append(entry)
            if target_id is None:
                os.replace(stage_dir, target)
            elif not try_atomic_dir_exchange(stage_dir, target):
                backup = target.parent / f".simstate-bak-{secrets.token_hex(6)}"
                entry.backup = backup
                entry.state = "backing_up"
                os.replace(target, backup)
                entry.state = "backed_up"
                os.replace(stage_dir, target)
            entry.state = "published"
            fsync_dir(target.parent)
    except BaseException as exc:
        preserved = _rollback_restore_commits(committed, staged)
        if preserved and isinstance(exc, Exception):
            raise FabricError(
                f"State restore failed ({exc}); rollback could not restore backup(s) "
                f"preserved at: {', '.join(preserved)}"
            ) from exc
        raise

    # 4. All subdirs published cleanly — remove backups.
    for entry in committed:
        if entry.backup is not None:
            remove_path_force(entry.backup)
    return sorted(copied), budget.used_bytes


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


def _is_mesh_envelope(data: Mapping[str, Any]) -> bool:
    """The mesh put its own job ID in ``op_id``."""
    job = data.get("mesh_op_id")
    return isinstance(job, str) and bool(job) and data.get("op_id") == job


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
    return (
        "did_transition" in data
        and not _is_mesh_envelope(data)
        and boot_operation_conflicts(op_id, data)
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
        for name in ("udid", "device_uuid", "uuid", "id", "device_id"):
            value = record.get(name)
            if isinstance(value, str) and is_uuid_identifier(value.strip()):
                ids.add(value.strip().lower())
            elif name in ("device_uuid", "uuid") and value is not None:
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


def _op_conflict() -> dict[str, Any]:
    return {"did_transition": None, "_op_id_conflict": True}


def _claimed_transition(op_id: str | None, record: object) -> Mapping[str, Any] | None:
    if not isinstance(record, Mapping):
        return None
    if op_id is not None and boot_operation_conflicts(op_id, record):
        return _op_conflict()
    return record if _has_boot_transition_evidence(record) else None


def _scoped_transition(
    driver: SimboxDriver, op_id: str | None, embedded: object
) -> Mapping[str, Any] | None:
    """Find the transition carried by one operation, or recorded by the driver for it."""
    found = _claimed_transition(op_id, embedded)
    if found is not None or op_id is None:
        return found
    lookup = getattr(driver, "get_boot_transition", None)
    if callable(lookup):
        found = _claimed_transition(op_id, lookup(op_id))
        if found is not None:
            return found
    shared = getattr(driver, "last_boot_transition", None)
    if isinstance(shared, Mapping) and shared.get("op_id") == op_id:
        return _claimed_transition(None, shared)
    return None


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
        op_id = getattr(boot_exc, "boot_op_id", None)
        if hasattr(boot_exc, "boot_op_id") and boot_operation_conflicts(op_id, None):
            return _op_conflict()
        found = _scoped_transition(driver, op_id, getattr(boot_exc, "boot_transition", None))
        if found is not None or op_id is not None:
            return found

    if boot_res is not None:
        data = boot_res.data
        if boot_scope_conflicts(data):
            return _op_conflict()
        op_id = data.get("boot_op_id")
        inline: Mapping[str, Any] | None = None
        if "did_transition" in data:
            inline = data
            if getattr(driver, "is_remote_mesh_driver", False) is True and _is_mesh_envelope(data):
                inline = {key: value for key, value in data.items() if key != "op_id"}
            elif op_id is not None and boot_operation_conflicts(op_id, data):
                return _op_conflict()
        found = _scoped_transition(driver, op_id, data.get("boot_transition"))
        if found is not None:
            return found
        if op_id is not None or inline is not None:
            return inline

    return _claimed_transition(None, getattr(driver, "last_boot_transition", None))


def is_rollback_unauthorized(record: Mapping[str, Any]) -> bool:
    """Return True when a driver explicitly withholds stop-rollback authority."""
    if record.get("rollback_unauthorized") is True:
        return True
    nested = record.get("boot_transition")
    return isinstance(nested, Mapping) and nested.get("rollback_unauthorized") is True


def _verified_uuids(data: Mapping[str, Any]) -> set[str]:
    values = (data.get(key) for key in ("udid", "device_uuid", "device_id"))
    return {
        value.strip().lower()
        for value in values
        if isinstance(value, str) and is_uuid_identifier(value.strip())
    }


def extract_verified_result_uuid(res: DriverActionResult | None) -> str | None:
    """Extract a canonical lowercase UUID from a driver result; reject conflicting fields."""
    if res is None:
        return None
    found = _verified_uuids(res.data)
    if len(found) > 1:
        raise FabricError(
            f"Driver result for {res.action!r} reported conflicting device UUIDs: "
            f"{', '.join(sorted(found))}"
        )
    return next(iter(found), None)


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
    if has_control_chars(text) or has_surrogates(text):
        raise FabricError(f"{field_name} contains invalid control, NUL, or surrogate characters")
    if text != text.strip():
        raise FabricError(f"{field_name} must not contain leading or trailing whitespace: {text!r}")
    if not text.startswith("/"):
        raise FabricError(
            f"{field_name} must be an absolute worker path without '~' expansion: {text!r}"
        )
    posix = PurePosixPath(text)
    if ".." in posix.parts:
        raise FabricError(f"{field_name} must not contain '..' path traversal segments")
    return str(posix)


def extract_verified_result_device_path(res: DriverActionResult | None) -> str | None:
    """Extract and validate an explicitly published device folder path from ``res.data``."""
    raw = res.data.get("device_path") if res is not None else None
    return validate_worker_device_path(raw) if raw is not None else None


_TRANSITION_UNSET: Any = object()

# (started_by_us, already_booted, boot_uncertain, ownership_unknown)
_NOT_OURS = (False, False, False, False)
_STARTED_BY_US = (True, False, False, False)
_ALREADY_BOOTED = (False, True, False, False)
_BOOT_UNCERTAIN = (False, False, True, False)
_OWNERSHIP_UNKNOWN = (False, False, False, True)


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
    conflict = BootEvidence(_BOOT_UNCERTAIN, None, conflicting_identity=True)
    if record is not None and record.get("_op_id_conflict") is True:
        return conflict
    sources: list[object] = [record, getattr(boot_exc, "boot_transition", None)]
    if boot_res is not None:
        sources += [boot_res.data, boot_res.data.get("boot_transition")]
    identities = set().union(*(_verified_uuids(src) for src in sources if isinstance(src, Mapping)))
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
    data = boot_res.data if boot_res is not None else {}
    exc_claims = getattr(boot_exc, "boot_transition", None)
    for claims in (exc_claims, data):
        if isinstance(claims, Mapping) and is_rollback_unauthorized(claims):
            return _NOT_OURS
    for claims in (exc_claims, data.get("boot_transition")):
        if (
            isinstance(claims, Mapping)
            and claims != transition_rec
            and claims.get("cleanup_succeeded") is True
        ):
            return _NOT_OURS
    if data.get("cleanup_succeeded") is True:
        return _NOT_OURS
    if data.get("did_transition") is False:
        prior_state = data.get("prior_state")
        if prior_state == "running":
            return _ALREADY_BOOTED
        created = created_by_ensure or prior_state == "absent"
        if not created or data.get("attempted") is not True:
            return _NOT_OURS

    if transition_rec is not None:
        if is_rollback_unauthorized(transition_rec):
            return _NOT_OURS
        if "did_transition" in transition_rec:
            did_transition = transition_rec["did_transition"]
            cleaned_up = transition_rec.get("cleanup_succeeded") is True
            if did_transition is True:
                return _NOT_OURS if cleaned_up else _STARTED_BY_US
            if did_transition is not False:
                return _BOOT_UNCERTAIN
            prior_state = transition_rec.get("prior_state")
            if prior_state == "running":
                return _ALREADY_BOOTED
            created = created_by_ensure or prior_state == "absent"
            attempted = transition_rec.get("attempted") is True
            return _STARTED_BY_US if created and attempted and not cleaned_up else _NOT_OURS
        if transition_rec.get("already_booted") is True:
            return _ALREADY_BOOTED
        if transition_rec.get("started_by_us") is True:
            return _STARTED_BY_US

    if boot_exc is not None:
        outcome, code = getattr(boot_exc, "outcome", None), getattr(boot_exc, "code", None)
        if (outcome, code) == (None, None) or outcome == "uncertain":
            return _BOOT_UNCERTAIN
        return _BOOT_UNCERTAIN if code in ("wait_timeout", "transport_error") else _NOT_OURS
    if boot_res is None or data.get("outcome") == "uncertain":
        return _BOOT_UNCERTAIN

    transition = data.get("lifecycle_transition")
    if data.get("partial_boot") is True or transition == "partial_boot":
        nested = data.get("boot_transition")
        cleaned_up = isinstance(nested, Mapping) and nested.get("cleanup_succeeded") is True
        return _NOT_OURS if cleaned_up else _STARTED_BY_US
    if data.get("already_booted") is True or transition == "already_running":
        return _ALREADY_BOOTED
    if not boot_res.ok:
        return _NOT_OURS
    if (
        created_by_ensure
        or transition in ("started", "created_and_started", "thawed", "woken")
        or data.get("started_by_us") is True
        or data.get("already_booted") is False
    ):
        return _STARTED_BY_US
    return _OWNERSHIP_UNKNOWN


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
    return resolve_boot_evidence(
        driver, boot_res=boot_res, boot_exc=boot_exc, created_by_ensure=created_by_ensure
    ).ownership


_JSON_CYCLE_PLACEHOLDER = "[cycle]"
_JSON_DEPTH_LIMIT_PLACEHOLDER = "[depth-limit-exceeded]"


def _sanitize_json_value(value: object, depth: int, max_depth: int, seen: set[int]) -> Any:
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if not isinstance(value, (list, tuple, Mapping)):
        return sanitize_detail(str(value))
    if id(value) in seen:
        return _JSON_CYCLE_PLACEHOLDER
    if depth >= max_depth:
        return _JSON_DEPTH_LIMIT_PLACEHOLDER
    seen.add(id(value))
    try:
        if isinstance(value, Mapping):
            return {
                sanitize_single_line(str(key), max_len=256): _sanitize_json_value(
                    item, depth + 1, max_depth, seen
                )
                for key, item in value.items()
            }
        return [_sanitize_json_value(item, depth + 1, max_depth, seen) for item in value]
    finally:
        seen.discard(id(value))


def sanitize_json_data(value: object, *, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Convert arbitrary driver metadata into JSON-safe values accepted by DriverActionResult.

    Enforces a maximum container nesting depth matching :data:`MAX_JSON_DEPTH` (32) and
    tracks active container object IDs to break cycles. Cyclic containers are replaced with
    ``"[cycle]"`` and containers exceeding the nesting limit are replaced with
    ``"[depth-limit-exceeded]"``.
    """
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
        raise FabricError(f"max_depth must be a non-negative integer, got {max_depth!r}")
    return _sanitize_json_value(value, 0, max_depth, set())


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


def _accepts_keyword(fn: Any, name: str, *, forwards: bool = False) -> bool:
    """Whether ``fn`` takes ``name`` as a keyword, or any keyword at all when ``forwards``."""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    param = params.get(name)
    if param is not None and param.kind in (param.KEYWORD_ONLY, param.POSITIONAL_OR_KEYWORD):
        return True
    return forwards and any(other.kind == other.VAR_KEYWORD for other in params.values())


_CONSERVATIVE_BACKEND_PROVENANCE: dict[BackendKind, HardwareProvenance] = {
    BackendKind.LINUX_X86SIM: HardwareProvenance.LINUX_EMULATED,
    BackendKind.LINUX_KVM_VM: HardwareProvenance.LINUX_KVM,
    BackendKind.ANDROID: HardwareProvenance.ANDROID_HOST,
    BackendKind.PHYSICAL_IOS: HardwareProvenance.EXTERNAL_PROVIDER,
    BackendKind.MAC_NATIVE: HardwareProvenance.EXTERNAL_PROVIDER,
    BackendKind.EXTERNAL_INTEROP: HardwareProvenance.EXTERNAL_PROVIDER,
}
_EVENT_WAIT_CHUNK_SECONDS = 60.0
_PROBE_ERRORS = (SimboxError, OSError, subprocess.TimeoutExpired, ValueError, RuntimeError)


def _conservative_provenance(backend: BackendKind) -> HardwareProvenance:
    return _CONSERVATIVE_BACKEND_PROVENANCE.get(backend, HardwareProvenance.EXTERNAL_PROVIDER)


def _capture_driver_fallback_provenance(
    driver: SimboxDriver,
    backend: BackendKind,
) -> HardwareProvenance:
    """Return conservative provenance without invoking live hardware-probing properties."""
    driver_dict = getattr(driver, "__dict__", None)
    if isinstance(driver_dict, Mapping):
        for name in ("_probed_provenance", "_provenance"):
            known = driver_dict.get(name)
            if isinstance(known, HardwareProvenance):
                return known
    return _conservative_provenance(backend)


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
    node_id, provenance = fallback_node_id, fallback_provenance
    if node_id is None:
        node_id = (
            DriverRegistry._fallback_node_id(driver, backend)
            if allow_driver_property_reads
            else f"local-{backend.value}"
        )
    if provenance is None:
        provenance = (
            _capture_driver_fallback_provenance(driver, backend)
            if allow_driver_property_reads
            else _conservative_provenance(backend)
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


@contextlib.contextmanager
def _probe_claim(driver: SimboxDriver) -> Iterator[bool]:
    """Yield whether this thread may probe ``driver``; let go again unless an outer call did it."""
    allowed, owns_claim = _claim_driver_probe(id(driver))
    try:
        yield allowed
    finally:
        if owns_claim:
            _release_driver_probe(id(driver))


@dataclass(eq=False)
class _ProbeSlot:
    """One registered driver during :meth:`DriverRegistry.probe_all`."""

    backend: BackendKind
    driver: SimboxDriver
    labels: tuple[str, ...]
    fallback_node_id: str
    fallback_provenance: HardwareProvenance
    busy: bool = False
    done: threading.Event = field(default_factory=threading.Event)
    completed_at: float | None = None
    manifest: NodeCapabilityManifest | None = None
    error: BaseException | None = None

    def offline(self, warning: str) -> NodeCapabilityManifest:
        return _offline_probe_manifest(
            self.driver,
            self.backend,
            self.labels,
            warning,
            fallback_node_id=self.fallback_node_id,
            fallback_provenance=self.fallback_provenance,
        )

    def skipped(self) -> NodeCapabilityManifest:
        return self.offline(_still_running(self.backend))


def _still_running(backend: BackendKind) -> str:
    return f"Capability probe skipped: previous probe for {backend.value} is still running"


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
            raise FabricError(
                f"No driver registered for backend {backend.value!r}",
                hint=f"Registered backends: {registered}"
                if registered
                else "No drivers are currently registered.",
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
        except _PROBE_ERRORS:
            raw_node_id = None
        if isinstance(raw_node_id, str) and raw_node_id:
            with contextlib.suppress(FabricError):
                return validate_fabric_slug(raw_node_id, "node_id")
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
        if backend is None:
            backend = next((known for known, reg in self._drivers.items() if reg is driver), None)
        if backend is not None and self._drivers.get(backend) is driver:
            node_id, provenance = self._fallback_meta[backend]
            fallback_node_id = node_id if fallback_node_id is None else fallback_node_id
            fallback_provenance = provenance if fallback_provenance is None else fallback_provenance
        return probe_driver_defensively(
            driver,
            labels=labels,
            backend=backend,
            deadline=deadline,
            fallback_node_id=fallback_node_id,
            fallback_provenance=fallback_provenance,
        )

    def _probe_slot(self, slot: _ProbeSlot, deadline: float | None) -> NodeCapabilityManifest:
        # A subclass may override probe_driver() without the newer keywords.
        options: dict[str, Any] = {}
        if type(self).probe_driver is DriverRegistry.probe_driver:
            options = {
                "deadline": deadline,
                "fallback_node_id": slot.fallback_node_id,
                "fallback_provenance": slot.fallback_provenance,
            }
        elif deadline is not None and _accepts_keyword(
            self.probe_driver, "deadline", forwards=True
        ):
            options = {"deadline": deadline}
        return self.probe_driver(slot.driver, labels=slot.labels, backend=slot.backend, **options)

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
        deadline: float | None = None
        if timeout is not None:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
                raise FabricError(f"timeout must be a positive number or None, got {timeout!r}")
            try:
                timeout_f = float(timeout)
            except OverflowError as exc:
                raise FabricError("timeout must be a finite positive number") from exc
            if not math.isfinite(timeout_f) or timeout_f <= 0.0:
                raise FabricError("timeout must be a finite positive number")
            deadline = time.monotonic() + timeout_f

        clean_labels = merge_labels(labels)
        slots = [
            _ProbeSlot(backend, driver, clean_labels, *self._fallback_meta[backend])
            for backend, driver in self._drivers.items()
        ]
        if not slots:
            return []

        worker_cap = max_workers if max_workers is not None else DEFAULT_PROBE_MAX_WORKERS
        results: list[NodeCapabilityManifest] = []
        if (len(slots) == 1 or worker_cap == 1) and deadline is None:
            for slot in slots:
                with _probe_claim(slot.driver) as allowed:
                    results.append(self._probe_slot(slot, None) if allowed else slot.skipped())
            return results

        pool_size = min(len(slots), worker_cap)
        stop_event = threading.Event()
        gate = threading.Condition()
        active_workers = 0

        def _signal_stop() -> None:
            stop_event.set()
            with gate:
                gate.notify_all()

        def _enter_pool() -> bool:
            nonlocal active_workers
            with gate:
                while not stop_event.is_set():
                    rem = math.inf if deadline is None else deadline - time.monotonic()
                    if rem <= 0.0:
                        return False
                    if active_workers < pool_size:
                        active_workers += 1
                        return True
                    gate.wait(None if deadline is None else min(_EVENT_WAIT_CHUNK_SECONDS, rem))
                return False

        def _worker(slot: _ProbeSlot) -> None:
            nonlocal active_workers
            acquired = False
            try:
                acquired = _enter_pool()
                if not acquired:
                    return
                with _probe_claim(slot.driver) as allowed:
                    if allowed:
                        slot.manifest = self._probe_slot(slot, deadline)
                        slot.completed_at = time.monotonic()
                    else:
                        slot.busy = True
            except BaseException as exc:
                slot.error = exc
                slot.completed_at = time.monotonic()
            finally:
                if acquired:
                    with gate:
                        active_workers -= 1
                        gate.notify_all()
                slot.done.set()

        threads: list[threading.Thread] = []
        timed_out = False
        try:
            for idx, slot in enumerate(slots):
                if _is_driver_probe_busy(id(slot.driver)):
                    slot.busy = True
                    slot.done.set()
                    continue
                thread = threading.Thread(
                    target=_worker, args=(slot,), name=f"simbox-probe-{idx}", daemon=True
                )
                thread.start()
                threads.append(thread)

            for slot in slots:
                in_time = _wait_event_until(slot.done, deadline)
                if slot.busy:
                    results.append(slot.skipped())
                    continue
                if deadline is not None:
                    in_time &= slot.completed_at is not None and slot.completed_at <= deadline
                if in_time and slot.error is not None:
                    raise slot.error
                if in_time and slot.manifest is not None:
                    results.append(slot.manifest)
                    continue
                timed_out = True
                _signal_stop()
                results.append(slot.offline(f"Capability probe timed out for {slot.backend.value}"))
        except BaseException:
            _signal_stop()
            raise
        if not timed_out:
            for thread in threads:
                thread.join()
        return results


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

    def offline(
        warning: str, status: NodeStatus = NodeStatus.OFFLINE, *, reads: bool = False
    ) -> NodeCapabilityManifest:
        return _offline_probe_manifest(
            driver,
            resolved_backend,
            clean_labels,
            warning,
            status=status,
            fallback_node_id=fallback_node_id,
            fallback_provenance=fallback_provenance,
            allow_driver_property_reads=reads,
        )

    if deadline is not None and time.monotonic() >= deadline:
        return offline(f"Capability probe timed out before starting for {resolved_backend.value}")

    with _probe_claim(driver) as allowed:
        if not allowed:
            return offline(_still_running(resolved_backend))
        try:
            probe_fn: Any = driver.probe_capabilities
            options: dict[str, Any] = {}
            if deadline is not None and _accepts_keyword(probe_fn, "deadline", forwards=True):
                options["deadline"] = deadline
            manifest: NodeCapabilityManifest = probe_fn(labels=clean_labels, **options)
            return manifest
        except _PROBE_ERRORS as exc:
            unsupported = isinstance(exc, OSError) and exc.errno in (
                errno.ENOSYS,
                getattr(errno, "ENOTSUP", errno.ENOSYS),
            )
            return offline(
                f"Capability probe failed for {resolved_backend.value}: {exc}",
                NodeStatus.UNSUPPORTED if unsupported else NodeStatus.OFFLINE,
                reads=True,
            )


def _driver_boot_declares_kwarg(driver: Any, kwarg: str) -> bool:
    """Return True iff ``driver.boot_device`` accepts ``kwarg`` (including x86sim forwarders)."""
    x86sim = getattr(driver, "backend", None) is BackendKind.LINUX_X86SIM
    return _accepts_keyword(getattr(driver, "boot_device", None), kwarg, forwards=x86sim)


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
    x86sim = getattr(driver, "backend", None) is BackendKind.LINUX_X86SIM
    for key, value in (
        ("expected_uuid", expected_uuid),
        ("expected_device_path", expected_device_path),
    ):
        if value is None:
            continue
        if not _accepts_keyword(captured_boot_fn, key, forwards=x86sim):
            raise BootPinUnsupported(
                f"Refusing unbound boot for {target_id!r}: driver {type(driver).__name__} "
                f"cannot enforce {key!r} target identity pinning."
            )
        kwargs[key] = value
    res: DriverActionResult = captured_boot_fn(target_id, **kwargs)
    return res


def stop_selector_keywords(stop_fn: Any, *, x86sim: bool) -> frozenset[str]:
    """Return enforceable stop options, including x86sim forwarding adapters."""
    return frozenset(
        name
        for name in ("by_uuid", "allow_ambiguous_cli", "expected_serials")
        if _accepts_keyword(stop_fn, name, forwards=x86sim)
    )


def call_driver_stop_device(
    driver: Any,
    target_id: str,
    *,
    dry_run: bool | None = None,
    by_uuid: bool | None = None,
    allow_ambiguous_cli: bool | None = None,
    expected_serials: Collection[str] | None = None,
) -> DriverActionResult:
    """Refuse to drop a required identity selector through a forwarding driver."""
    stop_fn = driver.stop_device
    kwargs: dict[str, Any] = {}
    if dry_run is not None:
        kwargs["dry_run"] = dry_run
    backend = getattr(driver, "backend", None)
    x86sim = backend is BackendKind.LINUX_X86SIM
    supported = stop_selector_keywords(stop_fn, x86sim=x86sim)
    if expected_serials is not None:
        if backend is not BackendKind.ANDROID or "expected_serials" not in supported:
            raise FabricError(
                f"Refusing to stop {target_id!r}: driver cannot enforce expected_serials"
            )
        kwargs["expected_serials"] = expected_serials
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
    if by_uuid is not None and "by_uuid" not in kwargs:
        target_is_uuid = isinstance(target_id, str) and is_uuid_identifier(target_id.strip())
        if x86sim and by_uuid:
            raise FabricError(
                f"Refusing UUID-pinned x86sim stop for {target_id!r}: the driver cannot "
                "enforce by_uuid=True. Inspect the device and stop it explicitly."
            )
        if x86sim and target_is_uuid:
            raise FabricError(
                f"Refusing display-name x86sim stop for UUID-shaped target {target_id!r}: "
                "the driver cannot enforce by_uuid=False."
            )
        if backend is BackendKind.MAC_NATIVE and by_uuid and not target_is_uuid:
            raise FabricError(
                f"Refusing UUID-only macOS stop for non-UUID target {target_id!r}: "
                "MacNativeDriver cannot enforce by_uuid=True on a display name."
            )
        if backend is BackendKind.MAC_NATIVE and not by_uuid and target_is_uuid:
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

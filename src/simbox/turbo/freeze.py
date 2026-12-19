"""Zero-CPU cgroup v2 & pidfd freeze/thaw primitives and shared turbo validators."""

from __future__ import annotations

import atexit
import contextlib
import errno
import fcntl
import hashlib
import ipaddress
import json
import logging
import os
import platform
import re
import shlex
import signal
import stat
import sys
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from simbox.core.validate import has_control_chars, has_surrogates, strict_json_loads
from simbox.errors import HostCheckError, IphoneBridgeError, SimboxError
from simbox.native import validate_non_neg_int, validate_path

logger = logging.getLogger("simbox.turbo")

_has_control_chars = has_control_chars
_strict_json_loads = strict_json_loads
_validate_non_neg_int = validate_non_neg_int
_validate_path = validate_path

_PROC_ROOT = Path("/proc")
_SYS_CGROUP_ROOT = Path("/sys/fs/cgroup")
_MAX_FREEZE_STATE_BYTES = 128 * 1024
_MAX_FREEZE_JSON_DEPTH = 32
_THAW_INTENT_SUFFIX = ".thawing"
_THAW_REPAIR_SUFFIX = ".thawed"
_THAW_INTENT_FALLBACK_DIRNAME = ".thaw-intents"
_MAX_RETAINED_INTENT_GUARDS = 32
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")
_ADVISORY_LOCK_STATE = threading.local()


# Strict single-token validators (no overlapping quantifiers; O(N) guaranteed).
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_LIMIT_VALUE_RE = re.compile(r"^[A-Za-z0-9._%:/-]{0,64}\Z")
_NON_EMPTY_LIMIT_VALUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._%:/-]{0,63}\Z")
_DURATION_RE = re.compile(r"^[1-9][0-9]{0,5}(?:[smhd])?\Z")
_LISTEN_ADDR_RE = re.compile(r"^[A-Za-z0-9.:\[\]-]{1,128}\Z")
_TRANSLATOR_KEY_RE = re.compile(r"^X86SIM_A64_[A-Z0-9_]{1,64}\Z")
_TRANSLATOR_VAL_RE = re.compile(r"^[A-Za-z0-9._:/-]{0,128}\Z")
_FEATURE_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}\Z")
_FILTER_TOKEN_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,256}\Z")
_ASCII_COORD_RE = re.compile(r"^[0-9]{1,5}\Z")
_LOCALE_RE = re.compile(
    r"^[A-Za-z]{2,8}(?:[_-][A-Za-z0-9]{1,8}){0,3}(?:,[A-Za-z0-9_-]{2,16}){0,6}\Z"
)
_TIMEZONE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_./+-]{0,63}\Z")
_LAT_LON_RE = re.compile(r"^-?[0-9]{1,3}(?:\.[0-9]{1,8})?,-?[0-9]{1,3}(?:\.[0-9]{1,8})?\Z")
_THRESHOLD_RE = re.compile(r"^[0-9]{1,7}(?:\.[0-9]{1,4})?%?\Z")
_FEATURE_LINE_RE = re.compile(
    r"^\[([ xX])\]\s+([a-z][a-z0-9_-]*)\s+~\s*([0-9]{1,9})\s*MB\s+\(([^)]+)\)\s+(.+)$"
)
_MAX_LINUX_PID = (1 << 31) - 1
_MAX_STARTTIME_TICKS = (1 << 64) - 1

_VALID_POOL_PRESETS: frozenset[str] = frozenset({"full", "lean", "minimal"})
_VALID_RESET_MODES: frozenset[str] = frozenset({"none", "apps", "restart", "erase"})
_VALID_PRIORITIES: frozenset[str] = frozenset({"background", "normal", "high"})
_VALID_KSM_MODES: frozenset[str] = frozenset({"on", "off", "idle", "boot"})
_VALID_FIDELITY_MODES: frozenset[str] = frozenset({"high", "fast"})
_VALID_PS_SORTS: frozenset[str] = frozenset({"pid", "name", "cpu", "rss", "pss"})
_VALID_PROFILE_FORMATS: frozenset[str] = frozenset({"speedscope", "gecko", "text"})
_VALID_LIMIT_KEYS: frozenset[str] = frozenset(
    {
        "X86SIM_MAX_DEVICES",
        "X86SIM_MIN_FREE_MEM",
        "X86SIM_MAX_LOAD",
        "X86SIM_TOTAL_MEM_MAX",
        "X86SIM_DEVICE_SWAP",
        "X86SIM_COUNT_WATCHES",
    }
)
_VALID_DEV_SETUP_STEPS: frozenset[str] = frozenset(
    {
        "all",
        "swift",
        "swift-frontend",
        "toolchain",
        "sdk",
        "repair",
        "verify",
        "lldb",
        "cocoapods",
        "swiftbuild",
        "metal",
        "carthage",
        "xcodegen",
        "tuist",
        "rust",
        "dotnet",
        "flutter",
        "xcode",
    }
)
_VALID_DEV_MODES: frozenset[str] = frozenset({"full", "no-xcode"})
_VALID_DEV_PLATFORMS: frozenset[str] = frozenset({"ios", "tvos", "watchos", "xros", "visionos"})
_VALID_DEV_NOSDK_COMMANDS: frozenset[str] = frozenset(
    {
        "cc",
        "rncc",
        "swiftc",
        "swiftui-build",
        "flutter-build",
        "ship",
        "rn-build",
        "rn-js",
        "chk-undef",
        "dumpgen",
        "fixplist",
        "setmin",
    }
)
_UDID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{3,63}\Z")
_CANONICAL_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)
_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?\Z"
)
_IPSW_BUILD_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_IPV6_SCOPE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}\Z")
_DART_DEFINE_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,127}\Z")
_ENV_VAR_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
_MAX_PASSTHROUGH_ARGS = 128
_MAX_PASSTHROUGH_ARG_LEN = 4096
_VALID_APPEARANCES: frozenset[str] = frozenset({"light", "dark"})
_VALID_NET_FAIL_KINDS: frozenset[str] = frozenset(
    {"timeout", "offline", "dns", "reset", "tls", "refused"}
)
_VALID_PRIVACY_SERVICES: frozenset[str] = frozenset(
    {
        "location",
        "location-always",
        "calendar",
        "contacts",
        "photos",
        "microphone",
        "motion",
        "reminders",
        "siri",
        "camera",
        "homekit",
        "all",
    }
)

# Zero-fork portable translator optimization presets backed by native x86sim translator.conf.
TRANSLATOR_PRESETS: dict[str, dict[str, str]] = {
    "balanced": {},
    "performance": {
        "X86SIM_A64_SIDE_EXITS": "2",
        "X86SIM_A64_SKIP_RET": "1",
    },
    "aggressive": {
        "X86SIM_A64_SIDE_EXITS": "4",
        "X86SIM_A64_SKIP_RET": "1",
    },
    "debug": {
        "X86SIM_A64_SIDE_EXITS": "0",
        "X86SIM_A64_SKIP_RET": "0",
    },
}


def _validate_safe_name(value: str, label: str) -> str:
    if not isinstance(value, str) or not _SAFE_NAME_RE.match(value):
        raise IphoneBridgeError(
            f"Invalid {label}: {value!r}",
            hint="Use 1-64 ASCII alphanumeric characters, dots, underscores, or hyphens.",
        )
    return value


def _validate_filter_text(value: str, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or not _FILTER_TOKEN_RE.match(value):
        raise IphoneBridgeError(f"Invalid {label}: {value!r}")
    return value


def _validate_value_text(value: str, label: str) -> str:
    """Validate an exact-match UI value string (allows empty string to match cleared fields)."""
    if not isinstance(value, str) or len(value) > 1024 or _has_control_chars(value):
        raise IphoneBridgeError(f"Invalid {label}: {value!r}")
    return value


def _validate_xcode_target_name(value: str, label: str = "target") -> str:
    """Validate a nonblank Xcode target name (allows spaces, forbids flags & control chars)."""
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 256
        or _has_control_chars(value)
        or value.lstrip().startswith("-")
    ):
        raise IphoneBridgeError(f"Invalid {label}: {value!r}")
    return value


def _validate_non_flag_text(value: str, label: str) -> str:
    clean = _validate_filter_text(value, label)
    if clean.lstrip().startswith("-"):
        raise IphoneBridgeError(f"Invalid {label} (cannot start with '-'): {value!r}")
    return clean


def _validate_abs_path_arg(path: Path | str, label: str) -> str:
    """Validate and normalize a path argument to an absolute path (guaranteed leading '/')."""
    return str(_validate_path(path, label).absolute())


def _validate_udid(udid: str, label: str = "UDID") -> str:
    if not isinstance(udid, str) or not _UDID_RE.match(udid):
        raise HostCheckError(
            f"Invalid device {label}: {udid!r}",
            hint="Expected a 4-64 character alphanumeric/hyphen Apple device UDID.",
        )
    return udid


def _validate_device_host(host: str, label: str = "host") -> str:
    if (
        not isinstance(host, str)
        or not host
        or len(host) > 255
        or _has_control_chars(host)
        or any(ch.isspace() for ch in host)
        or host.startswith("-")
        or ".." in host
    ):
        raise HostCheckError(f"Invalid {label}: {host!r}")
    inner = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if "%" in inner:
        addr_part, scope_part = inner.split("%", 1)
        if not _IPV6_SCOPE_RE.match(scope_part):
            raise HostCheckError(f"Invalid IPv6 scope identifier in {label}: {host!r}")
        try:
            ip_obj = ipaddress.ip_address(addr_part)
        except ValueError as exc:
            raise HostCheckError(f"Invalid {label}: {host!r}") from exc
        if not isinstance(ip_obj, ipaddress.IPv6Address):
            raise HostCheckError(f"Scope identifier only valid for IPv6 in {label}: {host!r}")
        return f"{addr_part}%{scope_part}"
    try:
        ipaddress.ip_address(inner)
        return inner
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(host):
        raise HostCheckError(
            f"Invalid {label}: {host!r}",
            hint="Provide a valid IPv4/IPv6 address or RFC hostname (e.g. iphone.ts.net).",
        )
    return host


def _validate_tcp_port(port: int, label: str = "port") -> int:
    clean = _validate_non_neg_int(port, label=label, max_value=65535)
    if clean < 1:
        raise HostCheckError(f"{label} must be between 1 and 65535")
    return clean


def _validate_ipsw_build(value: str) -> str:
    if not isinstance(value, str):
        raise HostCheckError(f"Invalid --ipsw value: {value!r}")
    if value == "":
        return ""
    if ".." in value or not _IPSW_BUILD_RE.match(value):
        raise HostCheckError(
            f"Invalid --ipsw build identifier: {value!r}",
            hint=(
                "Omit the value for latest iOS, or supply an alphanumeric build ID (e.g. 24B8117)."
            ),
        )
    return value


def _validate_dart_define(pair: str) -> str:
    if (
        not isinstance(pair, str)
        or "=" not in pair
        or len(pair) > _MAX_PASSTHROUGH_ARG_LEN
        or _has_control_chars(pair)
    ):
        raise HostCheckError(f"Invalid Flutter dart-define {pair!r}; expected KEY=VALUE")
    key, _val = pair.split("=", 1)
    if not _DART_DEFINE_KEY_RE.match(key):
        raise HostCheckError(
            f"Invalid Flutter dart-define key {key!r}",
            hint="Keys must start with an ASCII letter or underscore.",
        )
    return pair


def _validate_passthrough_args(
    args: Sequence[str],
    *,
    label: str,
    require_non_empty: bool = False,
) -> list[str]:
    if isinstance(args, (str, bytes)) or not isinstance(args, Sequence):
        raise HostCheckError(f"{label} must be a sequence of string arguments")
    if require_non_empty and not args:
        raise HostCheckError(f"At least one argument is required for {label}")
    if len(args) > _MAX_PASSTHROUGH_ARGS:
        raise HostCheckError(f"Too many arguments for {label} (max {_MAX_PASSTHROUGH_ARGS})")
    cleaned: list[str] = []
    for item in args:
        if (
            not isinstance(item, str)
            or not item
            or len(item) > _MAX_PASSTHROUGH_ARG_LEN
            or _has_control_chars(item)
        ):
            raise HostCheckError(f"Invalid argument for {label}: {item!r}")
        cleaned.append(item)
    return cleaned


def parse_dev_env_exports(raw: str) -> dict[str, str]:
    """Parse POSIX `export KEY='VALUE'` lines emitted by `x86sim dev env`."""
    parsed: dict[str, str] = {}
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            tokens = shlex.split(stripped)
        except ValueError:
            continue
        if len(tokens) == 2 and tokens[0] == "export" and "=" in tokens[1]:
            key, val = tokens[1].split("=", 1)
            if _ENV_VAR_KEY_RE.match(key):
                parsed[key] = val
    return parsed


def _parse_bounded_ascii_int(
    token: str,
    *,
    min_val: int = 0,
    max_val: int = (1 << 63) - 1,
) -> int | None:
    if not token or len(token) > 20 or not token.isascii() or not token.isdigit():
        return None
    val = int(token)
    if val < min_val or val > max_val:
        return None
    return val


def _validate_duration(value: str, label: str = "duration") -> str:
    if not isinstance(value, str) or not _DURATION_RE.match(value.strip()):
        raise HostCheckError(
            f"Invalid {label}: {value!r}",
            hint="Use a positive duration such as 30m, 2h, 1d, or seconds (e.g. 1800).",
        )
    return value.strip()


def _validate_translator_kv(key: str, value: str) -> tuple[str, str]:
    if not isinstance(key, str) or not _TRANSLATOR_KEY_RE.match(key):
        raise HostCheckError(
            f"Invalid translator setting key {key!r}",
            hint="Translator keys must match X86SIM_A64_* (uppercase ASCII letters/digits/_).",
        )
    if not isinstance(value, str) or not _TRANSLATOR_VAL_RE.match(value):
        raise HostCheckError(f"Invalid translator setting value for {key}: {value!r}")
    return key, value


def _validate_limit_kv(key: str, value: str) -> tuple[str, str]:
    if not isinstance(key, str) or key not in _VALID_LIMIT_KEYS:
        valid = ", ".join(sorted(_VALID_LIMIT_KEYS))
        raise HostCheckError(
            f"Unsupported host limit key {key!r}",
            hint=f"Allowed keys: {valid}",
        )
    if not isinstance(value, str) or not _LIMIT_VALUE_RE.match(value):
        raise HostCheckError(f"Invalid value for host limit {key}: {value!r}")
    return key, value


def _read_bounded_sysfs_text(
    path: Path,
    *,
    max_bytes: int = 16384,
    raise_on_io_error: bool = False,
    raise_on_enoent: bool = False,
    exact: bool = False,
) -> str | None:
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(path, open_flags)
        chunks: list[bytes] = []
        total = 0
        while total < max_bytes:
            chunk = os.read(fd, min(4096, max_bytes - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if exact:
            if total == max_bytes:
                return None
            return b"".join(chunks).decode("utf-8", errors="surrogateescape")
        return b"".join(chunks).decode("utf-8", errors="replace").strip()
    except OSError as exc:
        if raise_on_enoent and exc.errno in {errno.ENOENT, errno.ESRCH}:
            raise
        if raise_on_io_error and exc.errno not in {errno.ENOENT, errno.ESRCH}:
            raise
        return None
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _check_json_nesting_depth(raw_text: str, *, max_depth: int = _MAX_FREEZE_JSON_DEPTH) -> None:
    """Reject excessively nested JSON before parsing, deterministically across Python versions."""
    depth = 0
    in_string = False
    escape = False
    for ch in raw_text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds maximum of {max_depth}")
        elif ch in "}]" and depth > 0:
            depth -= 1


def _is_thawed_tombstone(
    doc: Mapping[str, Any],
    *,
    expected_filename: str | None = None,
) -> bool:
    """Return True iff ``doc`` is a well-formed completed-thaw tombstone marker."""
    if not isinstance(doc, Mapping):
        return False
    if set(doc.keys()) != {"device", "thawed", "thawed_at"}:
        return False
    if doc.get("thawed") is not True:
        return False
    device = doc.get("device")
    if not isinstance(device, str) or not _SAFE_NAME_RE.match(device):
        return False
    if expected_filename is not None and f"{device}.json" != expected_filename:
        return False
    thawed_at = doc.get("thawed_at")
    if not isinstance(thawed_at, str) or not thawed_at.strip() or _has_control_chars(thawed_at):
        return False
    try:
        datetime.fromisoformat(thawed_at)
    except ValueError:
        return False
    return True


def _thaw_intent_filename(device: str) -> str:
    return f".{device}{_THAW_INTENT_SUFFIX}"


def _thaw_intent_paths(freeze_dir: Path, device: str) -> tuple[Path, Path]:
    fname = _thaw_intent_filename(device)
    return (
        freeze_dir / fname,
        freeze_dir.parent / _THAW_INTENT_FALLBACK_DIRNAME / fname,
    )


def _intent_basename_from_filename(name: str) -> str | None:
    """Map a thaw-intent filename (``.<device>.thawing``) to its freeze basename."""
    if not (name.startswith(".") and name.endswith(_THAW_INTENT_SUFFIX)):
        return None
    stem = name[1 : -len(_THAW_INTENT_SUFFIX)]
    if not stem or not _SAFE_NAME_RE.match(stem):
        return None
    return f"{stem}.json"


def _thaw_repair_marker_filename(device: str) -> str:
    return f".{device}{_THAW_REPAIR_SUFFIX}"


def _thaw_repair_marker_paths(freeze_dir: Path, device: str) -> tuple[Path, Path]:
    fname = _thaw_repair_marker_filename(device)
    return (
        freeze_dir / fname,
        freeze_dir.parent / _THAW_INTENT_FALLBACK_DIRNAME / fname,
    )


def _hash_freeze_record_bytes(raw_bytes: bytes) -> str:
    return hashlib.sha256(raw_bytes).hexdigest()


def _freeze_record_fingerprint(record: FrozenDeviceRecord) -> str:
    """Compute a canonical semantic fingerprint over a freeze record's persisted identity."""
    canonical: dict[str, Any] = {
        "device": record.device,
        "method": record.method,
        "frozen_at": record.frozen_at,
        "cgroup_freeze_file": record.cgroup_freeze_file,
        "pids": [[p, st] for p, st in record.pids],
        "cgroup_dev": record.cgroup_dev,
        "cgroup_ino": record.cgroup_ino,
        "device_uuid": (
            record.device_uuid.strip().lower()
            if isinstance(record.device_uuid, str) and record.device_uuid.strip()
            else None
        ),
    }
    if record.pinned_cgroup:
        canonical["pinned_cgroup"] = True
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"), allow_nan=False).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def _read_regular_file_bytes_bounded(
    path: Path,
    *,
    max_bytes: int = _MAX_FREEZE_STATE_BYTES,
) -> bytes | None:
    """Read bounded raw bytes from a regular non-symlink file; return None on ENOENT/ENOTDIR."""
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
        if not stat.S_ISREG(st.st_mode):
            raise IphoneBridgeError(f"Freeze record {path.name!r} is not a regular file")
        if st.st_size > max_bytes:
            raise IphoneBridgeError(
                f"Freeze record {path.name!r} exceeds maximum size of {max_bytes} bytes"
            )
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise IphoneBridgeError(
                    f"Freeze record {path.name!r} exceeds maximum size of {max_bytes} bytes"
                )
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        if exc.errno in {errno.ENOENT, errno.ENOTDIR}:
            return None
        raise
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _parse_retained_intent_records(raw_retained: Any) -> tuple[dict[str, Any], ...] | None:
    """Validate optional ``retained_records`` entries carried across thaw generations."""
    if raw_retained is None:
        return ()
    if not isinstance(raw_retained, list) or len(raw_retained) > _MAX_RETAINED_INTENT_GUARDS:
        return None
    normalized: list[dict[str, Any]] = []
    for item in raw_retained:
        if not isinstance(item, Mapping):
            return None
        item_keys = set(item.keys())
        if not item_keys or not item_keys.issubset(
            {"device_uuid", "record_fingerprint", "record_sha256"}
        ):
            return None
        sha_val = item.get("record_sha256")
        fp_val = item.get("record_fingerprint")
        uuid_val = item.get("device_uuid")
        clean_sha: str | None = None
        clean_fp: str | None = None
        clean_uuid: str | None = None
        if sha_val is not None:
            if not isinstance(sha_val, str) or not _SHA256_HEX_RE.match(sha_val):
                return None
            clean_sha = sha_val
        if fp_val is not None:
            if not isinstance(fp_val, str) or not _SHA256_HEX_RE.match(fp_val):
                return None
            clean_fp = fp_val
        if clean_sha is None and clean_fp is None:
            return None
        if uuid_val is not None:
            if not isinstance(uuid_val, str) or not _CANONICAL_UUID_RE.match(uuid_val):
                return None
            clean_uuid = uuid_val.lower()
        normalized.append(
            {
                "device_uuid": clean_uuid,
                "record_fingerprint": clean_fp,
                "record_sha256": clean_sha,
            }
        )
    return tuple(normalized)


def _thaw_intent_guarded_entries(
    parsed: Mapping[str, Any],
) -> tuple[tuple[str | None, str | None, str | None], ...]:
    """Return ``(record_fingerprint, record_sha256, device_uuid)`` for primary + retained guards."""
    entries: list[tuple[str | None, str | None, str | None]] = [
        (
            parsed.get("record_fingerprint"),
            parsed.get("record_sha256"),
            parsed.get("device_uuid"),
        )
    ]
    for item in parsed.get("retained_records") or ():
        if isinstance(item, Mapping):
            entries.append(
                (
                    item.get("record_fingerprint"),
                    item.get("record_sha256"),
                    item.get("device_uuid"),
                )
            )
    return tuple(entries)


def _has_unreadable_thaw_intent_dir(freeze_dir: Path) -> bool:
    """Return True iff the fallback ``.thaw-intents`` directory cannot be safely inspected."""
    fallback_dir = freeze_dir.parent / _THAW_INTENT_FALLBACK_DIRNAME
    try:
        fb_st = os.lstat(fallback_dir)
    except OSError as exc:
        return exc.errno not in {errno.ENOENT, errno.ENOTDIR}
    if not stat.S_ISDIR(fb_st.st_mode):
        return True
    try:
        with os.scandir(fallback_dir) as entries:
            for _ in entries:
                pass
    except OSError as exc:
        return exc.errno not in {errno.ENOENT, errno.ENOTDIR}
    return False


def _parse_thaw_intent(doc: Mapping[str, Any]) -> dict[str, Any] | None:
    """Validate a persisted thaw-intent journal payload; return normalized dict or None."""
    if not isinstance(doc, Mapping):
        return None
    required_keys = {
        "device",
        "device_uuid",
        "record_sha256",
        "started_at",
        "state_filename",
    }
    keys = set(doc.keys())
    if not required_keys.issubset(keys) or not keys.issubset(
        required_keys | {"record_fingerprint", "retained_records"}
    ):
        return None
    device = doc.get("device")
    state_filename = doc.get("state_filename")
    record_sha256 = doc.get("record_sha256")
    started_at = doc.get("started_at")
    raw_uuid = doc.get("device_uuid")
    raw_fp = doc.get("record_fingerprint")
    retained_records = _parse_retained_intent_records(doc.get("retained_records"))
    if retained_records is None:
        return None
    if (
        not isinstance(device, str)
        or not _SAFE_NAME_RE.match(device)
        or not isinstance(state_filename, str)
        or state_filename != f"{device}.json"
        or not isinstance(record_sha256, str)
        or not _SHA256_HEX_RE.match(record_sha256)
        or not isinstance(started_at, str)
        or not started_at.strip()
        or _has_control_chars(started_at)
    ):
        return None
    record_fingerprint: str | None = None
    if raw_fp is not None:
        if not isinstance(raw_fp, str) or not _SHA256_HEX_RE.match(raw_fp):
            return None
        record_fingerprint = raw_fp
    try:
        datetime.fromisoformat(started_at)
    except ValueError:
        return None
    device_uuid: str | None = None
    if raw_uuid is not None:
        if not isinstance(raw_uuid, str) or not _CANONICAL_UUID_RE.match(raw_uuid):
            return None
        device_uuid = raw_uuid.lower()
    return {
        "device": device,
        "device_uuid": device_uuid,
        "state_filename": state_filename,
        "record_sha256": record_sha256,
        "record_fingerprint": record_fingerprint,
        "retained_records": retained_records,
        "started_at": started_at,
    }


def _parse_thaw_repair_marker(doc: Mapping[str, Any]) -> dict[str, Any] | None:
    """Validate a durable empty-truncation repair completion marker."""
    if not isinstance(doc, Mapping):
        return None
    if set(doc.keys()) != {
        "device",
        "repaired_empty",
        "state_dev",
        "state_filename",
        "state_ino",
        "thawed_at",
    }:
        return None
    if doc.get("repaired_empty") is not True:
        return None
    device = doc.get("device")
    state_filename = doc.get("state_filename")
    state_dev = doc.get("state_dev")
    state_ino = doc.get("state_ino")
    thawed_at = doc.get("thawed_at")
    if (
        not isinstance(device, str)
        or not _SAFE_NAME_RE.match(device)
        or not isinstance(state_filename, str)
        or state_filename != f"{device}.json"
        or isinstance(state_dev, bool)
        or not isinstance(state_dev, int)
        or state_dev < 0
        or isinstance(state_ino, bool)
        or not isinstance(state_ino, int)
        or state_ino < 0
        or not isinstance(thawed_at, str)
        or not thawed_at.strip()
        or _has_control_chars(thawed_at)
    ):
        return None
    try:
        datetime.fromisoformat(thawed_at)
    except ValueError:
        return None
    return {
        "device": device,
        "repaired_empty": True,
        "state_filename": state_filename,
        "state_dev": state_dev,
        "state_ino": state_ino,
        "thawed_at": thawed_at,
    }


def _is_trusted_repaired_empty_record(freeze_dir: Path, state_file: Path) -> bool:
    """Return True iff ``state_file`` is an empty regular file matching a trusted repair marker."""
    name = state_file.name
    if not name.endswith(".json"):
        return False
    stem = name[:-5]
    if not _SAFE_NAME_RE.match(stem):
        return False
    try:
        st = os.lstat(state_file)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or st.st_size != 0:
        return False
    for marker_path in _thaw_repair_marker_paths(freeze_dir, stem):
        doc = _read_bounded_json_file(marker_path, max_bytes=4096)
        parsed = _parse_thaw_repair_marker(doc)
        if (
            parsed is not None
            and parsed["state_filename"] == name
            and parsed["state_dev"] == st.st_dev
            and parsed["state_ino"] == st.st_ino
        ):
            return True
    return False


def _read_bounded_json_with_bytes(
    path: Path, *, max_bytes: int, raise_on_io_error: bool = False
) -> tuple[dict[str, Any], bytes | None]:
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
        if not stat.S_ISREG(st.st_mode):
            if raise_on_io_error:
                raise IphoneBridgeError(f"Freeze record {path.name!r} is not a regular file")
            return {}, None
        if st.st_size > max_bytes:
            return {}, None
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return {}, None
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
        raw_text = raw_bytes.decode("utf-8")
        _check_json_nesting_depth(raw_text)
        parsed = _strict_json_loads(raw_text)
        return (parsed, raw_bytes) if isinstance(parsed, dict) else ({}, None)
    except OSError as exc:
        if raise_on_io_error and exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
            raise
        return {}, None
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return {}, None
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _read_bounded_json_file(
    path: Path, *, max_bytes: int, raise_on_io_error: bool = False
) -> dict[str, Any]:
    doc, _raw = _read_bounded_json_with_bytes(
        path, max_bytes=max_bytes, raise_on_io_error=raise_on_io_error
    )
    return doc


def _read_strict_freeze_json_with_bytes(
    path: Path, *, max_bytes: int
) -> tuple[dict[str, Any], bytes] | None:
    """Strictly read a freeze JSON file and its raw bytes in a single bounded open/read.

    Returns ``None`` only when the file disappeared (``ENOENT``/``ENOTDIR``) before open.
    Raises :class:`IphoneBridgeError` naming ``path.name`` for any I/O error, non-regular file,
    oversized payload, excessive JSON nesting depth, invalid UTF-8/JSON, or non-object JSON
    document.
    """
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
        if not stat.S_ISREG(st.st_mode):
            raise IphoneBridgeError(f"Freeze record {path.name!r} is not a regular file")
        if st.st_size > max_bytes:
            raise IphoneBridgeError(
                f"Freeze record {path.name!r} exceeds maximum size of {max_bytes} bytes"
            )
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise IphoneBridgeError(
                    f"Freeze record {path.name!r} exceeds maximum size of {max_bytes} bytes"
                )
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
        raw_text = raw_bytes.decode("utf-8")
        _check_json_nesting_depth(raw_text)
        parsed = _strict_json_loads(raw_text)
        if not isinstance(parsed, dict):
            raise IphoneBridgeError(f"Invalid freeze record {path.name!r}: expected JSON object")
        return parsed, raw_bytes
    except OSError as exc:
        if exc.errno in {errno.ENOENT, errno.ENOTDIR}:
            return None
        raise IphoneBridgeError(f"Cannot read freeze record {path.name!r}: {exc}") from exc
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise IphoneBridgeError(f"Invalid freeze record {path.name!r}: {exc}") from exc
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _read_strict_freeze_json_file(path: Path, *, max_bytes: int) -> dict[str, Any] | None:
    """Strictly read a freeze JSON file, distinguishing vanished from invalid/unreadable files."""
    res = _read_strict_freeze_json_with_bytes(path, max_bytes=max_bytes)
    return res[0] if res is not None else None


@contextlib.contextmanager
def _dir_advisory_lock(directory: Path, lock_name: str) -> Iterator[None]:
    depths: dict[tuple[str, str], int] | None = getattr(_ADVISORY_LOCK_STATE, "depths", None)
    if depths is None:
        depths = {}
        _ADVISORY_LOCK_STATE.depths = depths
    lock_key = (os.path.realpath(str(directory)), lock_name)
    if depths.get(lock_key, 0) > 0:
        depths[lock_key] += 1
        try:
            yield
        finally:
            depths[lock_key] -= 1
            if depths[lock_key] <= 0:
                depths.pop(lock_key, None)
        return
    lock_path = directory / lock_name
    open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = -1
    locked = False
    try:
        try:
            directory.mkdir(parents=True, exist_ok=True)
            fd = os.open(lock_path, open_flags, 0o600)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise HostCheckError(f"Lock path is not a regular file: {lock_path}")
            fcntl.flock(fd, fcntl.LOCK_EX)
            locked = True
            depths[lock_key] = 1
        except HostCheckError:
            raise
        except OSError as exc:
            raise HostCheckError(f"Failed to acquire lock {lock_path}: {exc}") from exc
        yield
    finally:
        if locked:
            depths.pop(lock_key, None)
        if fd >= 0:
            try:
                if locked:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)


# ---------------------------------------------------------------------------
# Pillar 1: Paused Device Freeze / Thaw (<300ms wake, 0% idle CPU)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FrozenDeviceRecord:
    """Persisted metadata for a frozen Linux-native simulator device."""

    device: str
    method: str  # "cgroup_v2" | "sigstop"
    frozen_at: str
    cgroup_freeze_file: str | None = None
    pids: tuple[tuple[int, int], ...] = ()  # (pid, starttime_ticks)
    cgroup_dev: int | None = None
    cgroup_ino: int | None = None
    device_uuid: str | None = None
    thaw_recovery_needed: bool = False
    pinned_cgroup: bool = False

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "device": self.device,
            "method": self.method,
            "frozen_at": self.frozen_at,
            "cgroup_freeze_file": self.cgroup_freeze_file,
            "pids": [{"pid": p, "starttime": st} for p, st in self.pids],
        }
        if self.cgroup_dev is not None and self.cgroup_ino is not None:
            payload["cgroup_dev"] = self.cgroup_dev
            payload["cgroup_ino"] = self.cgroup_ino
        if self.device_uuid is not None:
            payload["device_uuid"] = self.device_uuid
        if self.pinned_cgroup:
            payload["pinned_cgroup"] = True
        if self.thaw_recovery_needed:
            payload["thaw_recovery_needed"] = True
        return payload

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> FrozenDeviceRecord | None:
        device = doc.get("device")
        method = doc.get("method")
        frozen_at = doc.get("frozen_at")
        if (
            not isinstance(device, str)
            or not _SAFE_NAME_RE.match(device)
            or not isinstance(method, str)
            or method not in {"cgroup_v2", "sigstop"}
            or not isinstance(frozen_at, str)
        ):
            return None
        raw_cg = doc.get("cgroup_freeze_file")
        cg_file: str | None = None
        if (
            isinstance(raw_cg, str)
            and raw_cg.startswith("/")
            and raw_cg.endswith("/cgroup.freeze")
            and ".." not in raw_cg
            and not _has_control_chars(raw_cg)
        ):
            cg_file = raw_cg
        raw_dev = doc.get("cgroup_dev")
        raw_ino = doc.get("cgroup_ino")
        cg_dev: int | None = None
        cg_ino: int | None = None
        if (
            isinstance(raw_dev, int)
            and not isinstance(raw_dev, bool)
            and raw_dev >= 0
            and isinstance(raw_ino, int)
            and not isinstance(raw_ino, bool)
            and raw_ino >= 0
        ):
            cg_dev = raw_dev
            cg_ino = raw_ino
        parsed_pids: list[tuple[int, int]] = []
        raw_pids = doc.get("pids")
        if method == "sigstop":
            if not isinstance(raw_pids, list) or not raw_pids:
                return None
            for entry in raw_pids:
                if not isinstance(entry, dict):
                    return None
                p = entry.get("pid")
                st = entry.get("starttime")
                if not (
                    isinstance(p, int)
                    and not isinstance(p, bool)
                    and 1 < p <= _MAX_LINUX_PID
                    and isinstance(st, int)
                    and not isinstance(st, bool)
                    and 0 <= st <= _MAX_STARTTIME_TICKS
                ):
                    return None
                parsed_pids.append((p, st))
        else:
            if cg_file is None or cg_dev is None or cg_ino is None:
                return None
            if raw_pids is not None:
                if not isinstance(raw_pids, list):
                    return None
                for entry in raw_pids:
                    if not isinstance(entry, dict):
                        return None
                    p = entry.get("pid")
                    st = entry.get("starttime")
                    if not (
                        isinstance(p, int)
                        and not isinstance(p, bool)
                        and 1 < p <= _MAX_LINUX_PID
                        and isinstance(st, int)
                        and not isinstance(st, bool)
                        and 0 <= st <= _MAX_STARTTIME_TICKS
                    ):
                        return None
                    parsed_pids.append((p, st))
        raw_uuid = doc.get("device_uuid")
        device_uuid: str | None = None
        if raw_uuid is not None:
            if not isinstance(raw_uuid, str) or not _CANONICAL_UUID_RE.match(raw_uuid):
                return None
            device_uuid = raw_uuid.lower()
        pinned = "pinned_cgroup" in doc
        if pinned and (
            doc["pinned_cgroup"] is not True
            or method != "cgroup_v2"
            or device_uuid is None
            or not parsed_pids
            or len(dict(parsed_pids)) != len(parsed_pids)
        ):
            return None
        raw_recovery = doc.get("thaw_recovery_needed", False)
        if not isinstance(raw_recovery, bool):
            return None
        return cls(
            device=device,
            method=method,
            frozen_at=frozen_at,
            cgroup_freeze_file=cg_file,
            pids=tuple(parsed_pids),
            cgroup_dev=cg_dev,
            cgroup_ino=cg_ino,
            device_uuid=device_uuid,
            thaw_recovery_needed=raw_recovery,
            pinned_cgroup=pinned,
        )


def _read_pidfd_pid(
    pidfd: int,
    *,
    proc_root: Path | None = None,
    raise_on_io_error: bool = False,
) -> int | None:
    """Read the numeric PID bound to an open pidfd via procfs fdinfo, or None if reaped.

    When ``raise_on_io_error=True``, disappearing ``fdinfo`` (``ENOENT``), missing ``Pid:``
    lines, and malformed ``Pid:`` values raise ``OSError`` instead of masquerading as a
    confirmed reaped process (``Pid: -1``).
    """
    root = proc_root if proc_root is not None else _PROC_ROOT
    fdinfo_path = root / "self" / "fdinfo" / str(pidfd)
    text = _read_bounded_sysfs_text(
        fdinfo_path,
        max_bytes=4096,
        raise_on_io_error=raise_on_io_error,
        raise_on_enoent=raise_on_io_error,
    )
    if text is None:
        return None
    for line in text.splitlines():
        if line.startswith("Pid:"):
            tok = line.partition(":")[2].strip()
            if tok == "-1":
                return None
            parsed = _parse_bounded_ascii_int(tok, min_val=1, max_val=_MAX_LINUX_PID)
            if parsed is None and raise_on_io_error:
                raise OSError(errno.EIO, f"Malformed Pid field in {fdinfo_path}: {tok!r}")
            return parsed
    if raise_on_io_error:
        raise OSError(errno.EIO, f"Missing Pid field in {fdinfo_path}")
    return None


_SYS_PIDFD_SEND_SIGNAL = 424
_SYS_PIDFD_OPEN = 434
_UNIFIED_PIDFD_ARCHES = frozenset({"x86_64", "amd64", "aarch64", "arm64"})
_PIDFD_LIBC: Any | None = None
_PIDFD_LIBC_INITIALIZED = False
_PIDFD_LIBC_LOCK = threading.Lock()


def _load_linux_pidfd_libc() -> Any | None:
    """Lazily load libc for Linux pidfd syscalls when Python lacks os.pidfd_open."""
    global _PIDFD_LIBC, _PIDFD_LIBC_INITIALIZED
    if _PIDFD_LIBC_INITIALIZED:
        return _PIDFD_LIBC
    with _PIDFD_LIBC_LOCK:
        if _PIDFD_LIBC_INITIALIZED:
            return _PIDFD_LIBC
        if sys.platform == "linux" and platform.machine().lower() in _UNIFIED_PIDFD_ARCHES:
            try:
                import ctypes

                libc = ctypes.CDLL(None, use_errno=True)
                libc.syscall.restype = ctypes.c_long
                _PIDFD_LIBC = libc
            except OSError:
                _PIDFD_LIBC = None
        _PIDFD_LIBC_INITIALIZED = True
        return _PIDFD_LIBC


def _pidfd_open(pid: int, flags: int = 0) -> int:
    """Open a Linux pidfd via ``os.pidfd_open`` or direct ``SYS_pidfd_open`` fallback."""
    native = getattr(os, "pidfd_open", None)
    if callable(native):
        return int(native(pid, flags))
    libc = _load_linux_pidfd_libc()
    if libc is not None:
        import ctypes

        ctypes.set_errno(0)
        fd = int(
            libc.syscall(
                ctypes.c_long(_SYS_PIDFD_OPEN),
                ctypes.c_int(int(pid)),
                ctypes.c_uint(int(flags)),
            )
        )
        if fd < 0:
            err = ctypes.get_errno() or errno.ENOSYS
            raise OSError(err, os.strerror(err))
        return fd
    raise OSError(errno.ENOSYS, "pidfd_open is unavailable on this platform")


def _pidfd_send_signal(pidfd: int, sig: int, flags: int = 0) -> None:
    """Signal a Linux pidfd via ``signal.pidfd_send_signal`` or ``SYS_pidfd_send_signal``."""
    native = getattr(signal, "pidfd_send_signal", None)
    if callable(native):
        if flags:
            native(pidfd, sig, None, flags)
        else:
            native(pidfd, sig)
        return
    libc = _load_linux_pidfd_libc()
    if libc is not None:
        import ctypes

        ctypes.set_errno(0)
        rc = int(
            libc.syscall(
                ctypes.c_long(_SYS_PIDFD_SEND_SIGNAL),
                ctypes.c_int(int(pidfd)),
                ctypes.c_int(int(sig)),
                ctypes.c_void_p(0),
                ctypes.c_uint(int(flags)),
            )
        )
        if rc < 0:
            err = ctypes.get_errno() or errno.ENOSYS
            raise OSError(err, os.strerror(err))
        return
    raise OSError(errno.ENOSYS, "pidfd_send_signal is unavailable on this platform")


def _open_verified_pidfd(
    pid: int,
    expected_uid: int,
    expected_starttime: int,
    *,
    proc_root: Path | None = None,
) -> int | None:
    """Open a pidfd and verify UID + start-time against that handle (PID-reuse safe).

    Returns ``None`` only when the PID is confirmed gone or no longer matches the
    recorded identity. Propagates ``OSError`` on indeterminate ``/proc`` or ``fdinfo``
    read failures (e.g., ``EMFILE``, ``EIO``, ``EACCES``) so callers fail closed and
    preserve freeze recovery records.
    """
    if isinstance(pid, bool) or not isinstance(pid, int) or not (1 < pid <= _MAX_LINUX_PID):
        return None
    pidfd = -1
    try:
        try:
            pidfd = _pidfd_open(pid, 0)
        except ProcessLookupError:
            return None
        cur = _read_proc_uid_state_and_starttime(pid, proc_root=proc_root, raise_on_io_error=True)
        if cur is not None and cur[1] in {"Z", "X"}:
            return None
        # Verify the open pidfd is still attached to the same live PID (not reaped/reused).
        # On real Linux (proc_root is None), require a matching /proc/self/fdinfo/<pidfd>.
        # In synthetic proc_root unit tests, enforce it whenever self/fdinfo/<pidfd> exists.
        check_fdinfo = proc_root is None
        if not check_fdinfo and proc_root is not None:
            try:
                os.lstat(proc_root / "self" / "fdinfo" / str(pidfd))
                check_fdinfo = True
            except FileNotFoundError:
                check_fdinfo = False
        if cur is None:
            # ENOENT on /proc/<pid>/status or stat after pidfd_open succeeded can occur under
            # hidepid while the process is still alive. Confirm exit via pidfd fdinfo before
            # treating the PID as gone; fail closed if live or uncheckable.
            if not check_fdinfo:
                raise OSError(
                    errno.EIO,
                    f"Cannot confirm exit of PID {pid}: /proc/{pid}/status or stat missing and "
                    "pidfd fdinfo unavailable",
                )
            bound_pid = _read_pidfd_pid(pidfd, proc_root=proc_root, raise_on_io_error=True)
            if bound_pid is None:
                return None
            raise OSError(
                errno.EIO,
                f"PID {pid} is still live via pidfd (Pid={bound_pid}) while "
                f"/proc/{pid}/status or stat is inaccessible",
            )
        if cur[0] != expected_uid or cur[2] != expected_starttime:
            return None
        if check_fdinfo:
            bound_pid = _read_pidfd_pid(pidfd, proc_root=proc_root, raise_on_io_error=True)
            if bound_pid != pid:
                return None
        out_fd, pidfd = pidfd, -1
        return out_fd
    finally:
        if pidfd >= 0:
            with contextlib.suppress(OSError):
                os.close(pidfd)


def _read_proc_uid_state_and_starttime(
    pid: int,
    *,
    proc_root: Path | None = None,
    raise_on_io_error: bool = False,
    strict: bool = False,
) -> tuple[int, str, int] | None:
    """Return (real_uid, proc_state, starttime_ticks) for a live Linux PID, or None."""
    if isinstance(pid, bool) or not isinstance(pid, int) or not (1 < pid <= _MAX_LINUX_PID):
        return None
    root = proc_root if proc_root is not None else _PROC_ROOT
    status_txt = _read_bounded_sysfs_text(
        root / str(pid) / "status",
        max_bytes=8192,
        raise_on_io_error=raise_on_io_error,
        exact=strict,
    )
    stat_txt = _read_bounded_sysfs_text(
        root / str(pid) / "stat",
        max_bytes=4096,
        raise_on_io_error=raise_on_io_error,
        exact=strict,
    )
    if status_txt is None or stat_txt is None:
        return None
    if not status_txt or not stat_txt:
        if raise_on_io_error:
            raise OSError(errno.EIO, f"Empty procfs status or stat for PID {pid}")
        return None
    if strict and (
        not stat_txt.startswith(f"{pid} (")
        or sum(line.startswith("Uid:") for line in status_txt.splitlines()) != 1
    ):
        return None
    uid_val: int | None = None
    for line in status_txt.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            if len(parts) >= 2:
                uid_val = _parse_bounded_ascii_int(parts[1], min_val=0, max_val=(1 << 32) - 1)
            break
    if uid_val is None:
        if raise_on_io_error:
            raise OSError(errno.EIO, f"Missing or malformed Uid field in /proc/{pid}/status")
        return None
    # /proc/<pid>/stat format: "<pid> (<comm>) <state> <field4> ... <field22=starttime>"
    rparen = stat_txt.rfind(")")
    if rparen < 0:
        if raise_on_io_error:
            raise OSError(errno.EIO, f"Malformed /proc/{pid}/stat (missing closing parenthesis)")
        return None
    after = stat_txt[rparen + 1 :].split()
    # Field 3 is after[0] (state), so field 22 (starttime) is after[19].
    if len(after) < 20:
        if raise_on_io_error:
            raise OSError(errno.EIO, f"Truncated /proc/{pid}/stat for PID {pid}")
        return None
    state_char = after[0]
    # Field 20 counts threads. A zombie leader can still have live siblings.
    if strict and state_char == "Z" and after[17] != "1":
        return None
    if len(state_char) != 1 or not state_char.isascii() or not state_char.isalpha():
        if raise_on_io_error:
            raise OSError(errno.EIO, f"Malformed state field in /proc/{pid}/stat")
        return None
    start_ticks = _parse_bounded_ascii_int(after[19], min_val=0, max_val=_MAX_STARTTIME_TICKS)
    if start_ticks is None:
        if raise_on_io_error:
            raise OSError(errno.EIO, f"Malformed starttime field in /proc/{pid}/stat")
        return None
    return uid_val, state_char, start_ticks


def _read_proc_uid_and_starttime(
    pid: int,
    *,
    proc_root: Path | None = None,
    raise_on_io_error: bool = False,
) -> tuple[int, int] | None:
    """Return (real_uid, starttime_ticks) for a live Linux PID, or None if unavailable."""
    info = _read_proc_uid_state_and_starttime(
        pid, proc_root=proc_root, raise_on_io_error=raise_on_io_error
    )
    if info is None or info[1] in {"Z", "X"}:
        return None
    return info[0], info[2]


def _is_dead_process(pid: int, root: Path) -> bool:
    info = _read_proc_uid_state_and_starttime(pid, proc_root=root)
    return (info is not None and info[1] in {"Z", "X"}) or _probe_pid_liveness_independent(
        pid
    ) == "exited"


def _is_verified_foreign_uid(pid: int, my_uid: int, *, proc_root: Path | None = None) -> bool:
    """Return True iff ``/proc/<pid>/status`` is readable and proves foreign UID ownership."""
    if isinstance(pid, bool) or not isinstance(pid, int) or not (1 < pid <= _MAX_LINUX_PID):
        return False
    root = proc_root if proc_root is not None else _PROC_ROOT
    try:
        status_txt = _read_bounded_sysfs_text(root / str(pid) / "status", max_bytes=8192)
    except OSError:
        return False
    if not status_txt:
        return False
    for line in status_txt.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()[1:5]
            if not parts:
                return False
            parsed = [
                _parse_bounded_ascii_int(tok, min_val=0, max_val=(1 << 32) - 1) for tok in parts
            ]
            if any(val is None for val in parsed):
                return False
            return all(val != my_uid for val in parsed)
    return False


def _read_proc_cmdline_args(
    pid: int,
    *,
    proc_root: Path | None = None,
    raise_on_io_error: bool = False,
    raise_on_enoent: bool = False,
) -> list[str]:
    if isinstance(pid, bool) or not isinstance(pid, int) or not (1 < pid <= _MAX_LINUX_PID):
        return []
    root = proc_root if proc_root is not None else _PROC_ROOT
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(root / str(pid) / "cmdline", open_flags)
        raw = os.read(fd, 16384)
        if not raw:
            return []
        return [part.decode("utf-8", errors="replace") for part in raw.split(b"\x00") if part]
    except OSError as exc:
        if raise_on_enoent and exc.errno in {errno.ENOENT, errno.ESRCH}:
            raise
        if raise_on_io_error and exc.errno not in {errno.ENOENT, errno.ESRCH}:
            raise
        return []
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _probe_pid_liveness_independent(
    pid: int,
) -> Literal["exited", "live", "permission_denied", "unknown"]:
    """Classify a PID via ``os.kill(pid, 0)`` independently of procfs visibility.

    Only ``ESRCH`` confirms exit. ``PermissionError`` (``EPERM``/``EACCES``) can be raised
    by LSM policies (e.g., AppArmor/SELinux) for same-UID processes and is therefore treated
    as indeterminate rather than proof of foreign UID ownership.
    """
    if isinstance(pid, bool) or not isinstance(pid, int) or not (1 < pid <= _MAX_LINUX_PID):
        return "unknown"
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return "exited"
    except PermissionError:
        return "permission_denied"
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            return "exited"
        if exc.errno in {errno.EPERM, errno.EACCES}:
            return "permission_denied"
        return "unknown"
    return "live"


def pinned_thaw_members(
    record: FrozenDeviceRecord,
    freeze_file: Path,
    *,
    proc_root: Path | None,
    cgroup_root: Path | None,
) -> frozenset[int]:
    """Only an unreaped zombie can be absent from the pinned leaf's process list."""
    try:
        root = (cgroup_root or _SYS_CGROUP_ROOT).resolve(strict=True)
        expected = "/" + freeze_file.parent.relative_to(root).as_posix()
    except (OSError, RuntimeError, ValueError) as exc:
        raise IphoneBridgeError("Dedicated cgroup path changed") from exc
    live: set[int] = set()
    for pid, start in record.pids:
        before = _read_proc_uid_state_and_starttime(pid, proc_root=proc_root, strict=True)
        if before is None or before[0] != os.geteuid() or before[2] != start:
            raise IphoneBridgeError("Dedicated cgroup process identity changed")
        if _read_proc_cgroup_v2_relpath(pid, proc_root=proc_root) != expected:
            raise IphoneBridgeError("Dedicated cgroup process path changed")
        after = _read_proc_uid_state_and_starttime(pid, proc_root=proc_root, strict=True)
        if after != before or before[1] not in "RSDTtIZ":
            raise IphoneBridgeError("Dedicated cgroup process state changed")
        if before[1] != "Z":
            live.add(pid)
    if not live:
        raise IphoneBridgeError("Dedicated cgroup has no verified live members")
    return frozenset(live)


def _read_proc_cgroup_v2_relpath(
    pid: int,
    *,
    proc_root: Path | None = None,
    raise_on_io_error: bool = False,
) -> str | None:
    if isinstance(pid, bool) or not isinstance(pid, int) or not (1 < pid <= _MAX_LINUX_PID):
        return None
    root = proc_root if proc_root is not None else _PROC_ROOT
    txt = _read_bounded_sysfs_text(
        root / str(pid) / "cgroup",
        max_bytes=4096,
        raise_on_io_error=raise_on_io_error,
        exact=True,
    )
    if not txt or has_surrogates(txt):
        return None

    # Hybrid hosts list v1 hierarchies alongside the single unified hierarchy.
    # Validate every row before trusting the unified path, preserving its bytes.
    unified = None
    seen: set[str] = set()
    v1_controllers: set[str] = set()
    for line in txt.removesuffix("\n").split("\n"):
        fields = line.split(":", 2)
        if len(fields) != 3 or _has_control_chars(line):
            return None
        hierarchy, controllers, path = fields
        if hierarchy in seen or not path.startswith("/") or ".." in path:
            return None
        if path != "/" and any(part in {"", "."} for part in path[1:].split("/")):
            return None
        seen.add(hierarchy)
        if hierarchy == "0" and not controllers:
            unified = path
            continue
        if not re.fullmatch(r"[1-9][0-9]*", hierarchy):
            return None
        for name in controllers.split(","):
            if name in v1_controllers or not re.fullmatch(r"(?:name=)?[a-zA-Z0-9_.-]+", name):
                return None
            v1_controllers.add(name)
    return unified


def _build_device_marker_re(device_name: str) -> re.Pattern[str]:
    return re.compile(
        rf"(?:^|[/\s=])(?:device|run)-a64-{re.escape(device_name)}(?=$|[/\s:])",
        re.IGNORECASE,
    )


def _is_appimage_executable(argv0: str, exe_target: str = "") -> bool:
    """Return True for AppImage squashfuse mount servers (*.appimage).

    On Linux, AppImage runtimes fork a squashfuse daemon that stays in the caller's
    cgroup serving /tmp/.mount_x86sim*; stopping a FUSE server risks D-state hangs.
    Also strips the kernel's ``" (deleted)"`` suffix on unlinked ``/proc/<pid>/exe`` targets.
    """
    for candidate in (exe_target, argv0):
        if not candidate:
            continue
        cleaned = candidate.removesuffix(" (deleted)")
        if Path(cleaned.lower()).name.endswith(".appimage"):
            return True
    return False


def _is_x86sim_runtime_executable(argv0: str, exe_target: str = "") -> bool:
    if _is_appimage_executable(argv0, exe_target):
        return False
    for candidate in (exe_target, argv0):
        if not candidate:
            continue
        low = candidate.lower()
        base = Path(low).name
        if (
            base in {"x86sim", "mtlvk", "darling", "simhost", "launchd_sim"}
            or base.startswith("x86sim-")
            or "/x86sim/" in low
            or "/runtimeroot/" in low
            or "/darling-prefix/" in low
        ):
            return True
    return False


def _pid_belongs_to_x86sim_device(
    args: Sequence[str],
    device_name: str,
    *,
    exe_target: str = "",
    from_device_ps: bool = False,
) -> bool:
    if not args or _is_appimage_executable(args[0], exe_target):
        return False
    marker_re = _build_device_marker_re(device_name)
    cmdline = " ".join(args)
    if marker_re.search(cmdline):
        return from_device_ps or _is_x86sim_runtime_executable(args[0], exe_target)
    if from_device_ps:
        return (
            _is_x86sim_runtime_executable(args[0], exe_target)
            and "/runtimeroot/" in cmdline.lower()
        )
    return False


_EMBEDDED_UUID_RE = re.compile(
    r"(?<![0-9a-fA-F])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9a-fA-F])"
)
_PROC_UUID_ENV_KEYS = frozenset(
    {
        "SIMULATOR_UDID",
        "SIMULATOR_DEVICE_UDID",
        "X86SIM_DEVICE_UDID",
        "XPC_SIMULATOR_LAUNCHD_NAME",
        "UDID",
    }
)
_X86SIM_INSTANCE_SCOPE_RE = re.compile(r"^x86sim-[0-9]+\.scope$", re.IGNORECASE)


def _read_proc_environ(
    pid: int,
    *,
    proc_root: Path | None = None,
    raise_on_io_error: bool = False,
) -> dict[str, str]:
    """Read bounded ``/proc/<pid>/environ`` KEY=VALUE pairs, returning {} if unavailable."""
    if isinstance(pid, bool) or not isinstance(pid, int) or not (1 < pid <= _MAX_LINUX_PID):
        return {}
    root = proc_root if proc_root is not None else _PROC_ROOT
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(root / str(pid) / "environ", open_flags)
        raw = os.read(fd, 65536)
        if not raw:
            return {}
        out: dict[str, str] = {}
        for item in raw.split(b"\x00"):
            if b"=" not in item:
                continue
            k_bytes, v_bytes = item.split(b"=", 1)
            key = k_bytes.decode("utf-8", errors="replace").strip()
            if key in _PROC_UUID_ENV_KEYS:
                out[key] = v_bytes.decode("utf-8", errors="replace").strip()
        return out
    except OSError:
        if raise_on_io_error:
            raise
        return {}
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _snapshot_proc_starttimes(
    *, proc_root: Path | None = None, uid: int | None = None
) -> dict[int, int]:
    """Capture a point-in-time ``{pid: starttime}`` map for processes owned by ``uid``."""
    root = proc_root if proc_root is not None else _PROC_ROOT
    my_uid = os.geteuid() if uid is None else uid
    excluded = {1, os.getpid(), os.getppid()}
    out: dict[int, int] = {}
    try:
        entries = list(root.iterdir())
    except OSError:
        return out
    for entry in entries:
        pid = _parse_bounded_ascii_int(entry.name, min_val=2, max_val=_MAX_LINUX_PID)
        if pid is None or pid in excluded:
            continue
        info = _read_proc_uid_and_starttime(pid, proc_root=root)
        if info is not None and info[0] == my_uid:
            out[pid] = info[1]
    return out


def _pid_uuid_binding(
    pid: int,
    args: Sequence[str],
    *,
    expected_uuid: str,
    starttime: int | None = None,
    ps_uuid_bound_pids: Mapping[int, int] | None = None,
    proc_root: Path | None = None,
    env_map: Mapping[str, str] | None = None,
) -> Literal["match", "mismatch", "unknown"]:
    """Verify whether ``pid`` carries positive UUID-bound evidence tying it to ``expected_uuid``."""
    target = expected_uuid.strip().lower()
    resolved_env = env_map if env_map is not None else _read_proc_environ(pid, proc_root=proc_root)
    observed_uuids: set[str] = set()
    for val in resolved_env.values():
        if _CANONICAL_UUID_RE.match(val):
            observed_uuids.add(val.lower())
        else:
            for match in _EMBEDDED_UUID_RE.findall(val):
                observed_uuids.add(match.lower())
    for arg in args:
        for match in _EMBEDDED_UUID_RE.findall(arg):
            observed_uuids.add(match.lower())
    if observed_uuids:
        if any(u != target for u in observed_uuids):
            return "mismatch"
        return "match"

    if ps_uuid_bound_pids and starttime is not None and ps_uuid_bound_pids.get(pid) == starttime:
        return "match"
    return "unknown"


def _is_x86sim_instance_cgroup_relpath(relpath: str | None, device_name: str) -> bool:
    """Return True only for a dedicated per-instance x86sim cgroup v2 path."""
    if not relpath or not relpath.startswith("/"):
        return False
    parts = [part for part in relpath.split("/") if part]
    if not parts:
        return False
    leaf = parts[-1]
    if _cgroup_leaf_matches_device(leaf, device_name):
        return True
    return (
        len(parts) >= 2
        and parts[-2].lower() == "x86sim.slice"
        and bool(_X86SIM_INSTANCE_SCOPE_RE.match(leaf))
    )


def _verify_pids_uuid_binding(
    pids: Sequence[tuple[int, int]],
    *,
    device_name: str,
    expected_uuid: str,
    ps_uuid_bound_pids: Mapping[int, int] | None = None,
    proc_root: Path | None = None,
    cmdline_by_pid: Mapping[int, Sequence[str]] | None = None,
    pid_uuid_binding_fn: Callable[..., Literal["match", "mismatch", "unknown"]] | None = None,
    resolve_scopes: bool = False,
) -> frozenset[str]:
    """Verify every PID in ``pids`` is bound to ``expected_uuid`` directly or via a dedicated scope.

    Each PID is checked directly first; any ``mismatch`` fails immediately. Helper PIDs inside the
    same dedicated per-boot ``x86sim.slice/x86sim-<pid>.scope`` (or device-dedicated) cgroup v2
    as at least one directly UUID-matched process are accepted ONLY when no live process has an
    unreadable cgroup and no member of that scope carries a conflicting UUID, foreign UID, or
    unreadable procfs identity/environ. Returns the set of verified dedicated scopes when resolved.
    """
    if not pids:
        return frozenset()
    root = proc_root if proc_root is not None else _PROC_ROOT
    bind_fn = pid_uuid_binding_fn if pid_uuid_binding_fn is not None else _pid_uuid_binding
    direct_status: dict[int, Literal["match", "unknown"]] = {}
    unknown_pids: list[int] = []
    for pid, starttime in pids:
        cmd_args = (
            cmdline_by_pid[pid]
            if cmdline_by_pid is not None and pid in cmdline_by_pid
            else _read_proc_cmdline_args(pid, proc_root=root)
        )
        status = bind_fn(
            pid,
            cmd_args,
            expected_uuid=expected_uuid,
            starttime=starttime,
            ps_uuid_bound_pids=ps_uuid_bound_pids,
            proc_root=root,
        )
        if status == "mismatch":
            raise _FreezeIdentityMismatchError(
                f"Refusing UUID-bound freeze for {device_name!r}: PID {pid} "
                f"cannot be verified for UUID {expected_uuid!r} (status={status})."
            )
        direct_status[pid] = status
        if status == "unknown":
            unknown_pids.append(pid)

    if not unknown_pids and not resolve_scopes:
        return frozenset()

    candidate_scopes: set[str] = set()
    for pid, status in direct_status.items():
        if status != "match":
            continue
        cg_rel = _read_proc_cgroup_v2_relpath(pid, proc_root=root)
        if _is_x86sim_instance_cgroup_relpath(cg_rel, device_name) and cg_rel is not None:
            candidate_scopes.add(cg_rel)

    verified_scopes: set[str] = set()
    scopes_with_live_match: set[str] = set()
    if candidate_scopes:
        verified_scopes = set(candidate_scopes)
        my_uid = os.geteuid()
        try:
            entries = list(root.iterdir())
        except OSError:
            verified_scopes.clear()
            entries = []
        for entry in entries:
            if not verified_scopes:
                break
            spid = _parse_bounded_ascii_int(entry.name, min_val=2, max_val=_MAX_LINUX_PID)
            if spid is None:
                continue
            try:
                spid_cg = _read_proc_cgroup_v2_relpath(spid, proc_root=root, raise_on_io_error=True)
            except OSError:
                if not _is_dead_process(spid, root):
                    verified_scopes.clear()
                    break
                continue
            if spid_cg is None:
                if not _is_dead_process(spid, root):
                    verified_scopes.clear()
                    break
                continue
            if spid_cg not in verified_scopes:
                continue
            try:
                sinfo = _read_proc_uid_and_starttime(spid, proc_root=root, raise_on_io_error=True)
            except OSError:
                if not _is_dead_process(spid, root):
                    verified_scopes.discard(spid_cg)
                continue
            if sinfo is None:
                if not _is_dead_process(spid, root):
                    verified_scopes.discard(spid_cg)
                continue
            if sinfo[0] != my_uid:
                verified_scopes.discard(spid_cg)
                continue
            try:
                sargs = _read_proc_cmdline_args(
                    spid, proc_root=root, raise_on_io_error=True, raise_on_enoent=True
                )
            except OSError:
                if not _is_dead_process(spid, root):
                    verified_scopes.discard(spid_cg)
                continue
            try:
                senv = _read_proc_environ(spid, proc_root=root, raise_on_io_error=True)
            except OSError:
                if not _is_dead_process(spid, root):
                    verified_scopes.discard(spid_cg)
                continue
            sstatus: Literal["match", "mismatch", "unknown"]
            if bind_fn is _pid_uuid_binding:
                sstatus = _pid_uuid_binding(
                    spid,
                    sargs,
                    expected_uuid=expected_uuid,
                    starttime=sinfo[1],
                    ps_uuid_bound_pids=ps_uuid_bound_pids,
                    proc_root=root,
                    env_map=senv,
                )
            else:
                checked_status = _pid_uuid_binding(
                    spid,
                    sargs,
                    expected_uuid=expected_uuid,
                    starttime=sinfo[1],
                    ps_uuid_bound_pids=ps_uuid_bound_pids,
                    proc_root=root,
                    env_map=senv,
                )
                if checked_status == "mismatch":
                    sstatus = "mismatch"
                else:
                    sstatus = bind_fn(
                        spid,
                        sargs,
                        expected_uuid=expected_uuid,
                        starttime=sinfo[1],
                        ps_uuid_bound_pids=ps_uuid_bound_pids,
                        proc_root=root,
                    )
            if sstatus == "mismatch":
                verified_scopes.discard(spid_cg)
            elif sstatus == "match":
                scopes_with_live_match.add(spid_cg)
        verified_scopes &= scopes_with_live_match

    if resolve_scopes and candidate_scopes - verified_scopes:
        raise _FreezeIdentityMismatchError(
            f"Refusing UUID-bound freeze for {device_name!r}: cannot verify dedicated "
            "scope membership for runtime helpers."
        )
    unresolved: list[int] = []
    for pid in unknown_pids:
        cg_rel = _read_proc_cgroup_v2_relpath(pid, proc_root=root)
        if cg_rel is None or cg_rel not in verified_scopes:
            unresolved.append(pid)
    if unresolved:
        error = _FreezeIdentityMismatchError(
            f"Refusing UUID-bound freeze for {device_name!r}: PID {unresolved[0]} "
            f"cannot be verified for UUID {expected_uuid!r} (status=unknown)."
        )
        if len(unresolved) == 1:
            error.unverified_pid = unresolved[0]
            error.candidates = tuple(pids)
        raise error
    return frozenset(verified_scopes)


def discover_stopped_parent_children(
    parents: Sequence[tuple[int, int]], *, proc_root: Path | None, expected_uuid: str | None
) -> list[tuple[int, int]]:
    """Include newly forked guest processes with no x86sim marker in their command line.

    Linux exposes per-thread children for stopped parents. Bracket the scan with
    generation checks, and use ordinary device discovery on kernels lacking this file.
    """
    root = proc_root if proc_root is not None else _PROC_ROOT
    uid = os.geteuid()
    found: set[tuple[int, int]] = set()
    for pid, ticks in parents:
        before = _read_proc_uid_state_and_starttime(pid, proc_root=root, raise_on_io_error=True)
        if before is None or before[0] != uid or before[2] != ticks or before[1] not in {"T", "t"}:
            continue
        try:
            tasks = list((root / str(pid) / "task").iterdir())
        except FileNotFoundError:
            continue
        candidates: set[tuple[int, int]] = set()
        for task in tasks:
            if not task.name.isascii() or not task.name.isdecimal():
                continue
            raw = _read_bounded_sysfs_text(
                task / "children", max_bytes=_MAX_FREEZE_STATE_BYTES + 1, raise_on_io_error=True
            )
            if not raw:
                continue
            if len(raw) > _MAX_FREEZE_STATE_BYTES:
                raise _FreezeIdentityMismatchError("Too many child processes during thaw rollback")
            for token in raw.split():
                child = _parse_bounded_ascii_int(token, min_val=2, max_val=_MAX_LINUX_PID)
                if child is None or child in {os.getpid(), os.getppid()}:
                    raise _FreezeIdentityMismatchError("Invalid child PID during thaw rollback")
                identity = _read_proc_uid_and_starttime(
                    child, proc_root=root, raise_on_io_error=True
                )
                if identity is None:
                    if _is_dead_process(child, root):
                        continue
                    raise _FreezeIdentityMismatchError("Unverified child during thaw rollback")
                if identity[0] != uid or identity[1] < ticks:
                    raise _FreezeIdentityMismatchError(
                        "Child identity changed during thaw rollback"
                    )
                if (
                    expected_uuid is not None
                    and _pid_uuid_binding(
                        child,
                        _read_proc_cmdline_args(child, proc_root=root),
                        expected_uuid=expected_uuid,
                        proc_root=root,
                    )
                    == "mismatch"
                ):
                    raise _FreezeIdentityMismatchError("Child UUID changed during thaw rollback")
                candidates.add((child, identity[1]))
        if candidates:
            after = _read_proc_uid_state_and_starttime(pid, proc_root=root, raise_on_io_error=True)
            if before != after:
                raise _FreezeIdentityMismatchError("Parent identity changed during thaw rollback")
            found.update(candidates)
    return sorted(found)


def _discover_device_pids(
    device_name: str,
    *,
    ps_pids: Sequence[int] = (),
    proc_root: Path | None = None,
    expected_uuid: str | None = None,
    ps_uuid_bound_pids: Mapping[int, int] | None = None,
) -> list[tuple[int, int]]:
    """Return validated (pid, starttime) tuples owned by the current UID for device_name."""
    root = proc_root if proc_root is not None else _PROC_ROOT
    my_uid = os.geteuid()
    self_pid = os.getpid()
    parent_pid = os.getppid()
    excluded = {1, self_pid, parent_pid}
    found: dict[int, int] = {}
    cmdline_by_pid: dict[int, list[str]] = {}
    deferred_scope_helpers: dict[int, tuple[int, list[str]]] = {}

    def _read_exe(p: int) -> str:
        try:
            return os.readlink(root / str(p) / "exe")
        except OSError:
            return ""

    def _record_uuid_candidate(p: int, cmd_args: list[str], starttime: int) -> None:
        if expected_uuid is not None:
            status = _pid_uuid_binding(
                p,
                cmd_args,
                expected_uuid=expected_uuid,
                starttime=starttime,
                ps_uuid_bound_pids=ps_uuid_bound_pids,
                proc_root=root,
            )
            if status == "mismatch":
                raise _FreezeIdentityMismatchError(
                    f"Refusing UUID-bound freeze for {device_name!r}: PID {p} "
                    f"cannot be verified for UUID {expected_uuid!r} (status={status})."
                )
        found[p] = starttime
        cmdline_by_pid[p] = cmd_args

    def _can_skip_uninspectable_pinned_pid(p: int) -> bool:
        return _is_dead_process(p, root) or _is_verified_foreign_uid(p, my_uid, proc_root=root)

    # 1. Validate explicit PIDs reported by `x86sim --phone <name> ps --json`
    for pid in ps_pids:
        if (
            isinstance(pid, bool)
            or not isinstance(pid, int)
            or not (1 < pid <= _MAX_LINUX_PID)
            or pid in excluded
        ):
            continue
        try:
            info = _read_proc_uid_and_starttime(
                pid,
                proc_root=root,
                raise_on_io_error=expected_uuid is not None,
            )
        except OSError as exc:
            if _can_skip_uninspectable_pinned_pid(pid):
                continue
            raise _FreezeIdentityMismatchError(
                f"Refusing UUID-bound freeze for {device_name!r}: PID {pid} "
                f"status/stat could not be inspected ({exc})."
            ) from exc
        if info is None:
            if expected_uuid is not None and not _can_skip_uninspectable_pinned_pid(pid):
                raise _FreezeIdentityMismatchError(
                    f"Refusing UUID-bound freeze for {device_name!r}: PID {pid} "
                    "status/stat unavailable in procfs without confirmed exit or foreign UID."
                )
            continue
        if info[0] != my_uid:
            continue
        try:
            args = _read_proc_cmdline_args(
                pid,
                proc_root=root,
                raise_on_io_error=expected_uuid is not None,
                raise_on_enoent=expected_uuid is not None,
            )
        except OSError as exc:
            if _can_skip_uninspectable_pinned_pid(pid):
                continue
            raise _FreezeIdentityMismatchError(
                f"Refusing UUID-bound freeze for {device_name!r}: PID {pid} "
                f"cmdline could not be inspected ({exc})."
            ) from exc
        exe_target = _read_exe(pid)
        if _is_appimage_executable(args[0] if args else "", exe_target):
            continue
        if expected_uuid is not None:
            _record_uuid_candidate(pid, args, info[1])
        elif _pid_belongs_to_x86sim_device(
            args, device_name, exe_target=exe_target, from_device_ps=True
        ):
            found[pid] = info[1]

    # 2. Scan proc_root for x86sim/darling/simhost executables strictly matching device-a64-<name>.
    try:
        entries = list(root.iterdir())
    except OSError as exc:
        if expected_uuid is not None:
            raise _FreezeIdentityMismatchError(
                f"Refusing UUID-bound freeze for {device_name!r}: procfs directory "
                f"{root} could not be scanned ({exc})."
            ) from exc
        entries = []
    for entry in entries:
        scanned_pid = _parse_bounded_ascii_int(entry.name, min_val=2, max_val=_MAX_LINUX_PID)
        if scanned_pid is None or scanned_pid in excluded or scanned_pid in found:
            continue
        try:
            args = _read_proc_cmdline_args(
                scanned_pid,
                proc_root=root,
                raise_on_io_error=expected_uuid is not None,
                raise_on_enoent=expected_uuid is not None,
            )
        except OSError as exc:
            # Skip only when /proc/<pid>/status verifies a foreign UID or kill(pid, 0)
            # confirms exit (ESRCH). PermissionError from kill(0) is indeterminate.
            if _can_skip_uninspectable_pinned_pid(scanned_pid):
                continue
            raise _FreezeIdentityMismatchError(
                f"Refusing UUID-bound freeze for {device_name!r}: PID {scanned_pid} "
                f"cmdline could not be inspected ({exc})."
            ) from exc
        exe_target = _read_exe(scanned_pid)
        if _is_appimage_executable(args[0] if args else "", exe_target):
            continue
        matches_device_name = _pid_belongs_to_x86sim_device(
            args, device_name, exe_target=exe_target, from_device_ps=False
        )
        is_runtime_helper = _is_x86sim_runtime_executable(args[0] if args else "", exe_target)
        in_ps_bound = bool(ps_uuid_bound_pids and scanned_pid in ps_uuid_bound_pids)
        if not matches_device_name and (
            expected_uuid is None or not (is_runtime_helper or in_ps_bound)
        ):
            continue
        try:
            info = _read_proc_uid_and_starttime(
                scanned_pid,
                proc_root=root,
                raise_on_io_error=expected_uuid is not None,
            )
        except OSError as exc:
            if _can_skip_uninspectable_pinned_pid(scanned_pid):
                continue
            raise _FreezeIdentityMismatchError(
                f"Refusing UUID-bound freeze for {device_name!r}: PID {scanned_pid} "
                f"status/stat could not be inspected ({exc})."
            ) from exc
        if info is None:
            if expected_uuid is not None and not _can_skip_uninspectable_pinned_pid(scanned_pid):
                raise _FreezeIdentityMismatchError(
                    f"Refusing UUID-bound freeze for {device_name!r}: PID {scanned_pid} "
                    "status/stat unavailable in procfs without confirmed exit or foreign UID."
                )
            continue
        if info[0] != my_uid:
            continue
        if not matches_device_name and expected_uuid is not None:
            helper_status = _pid_uuid_binding(
                scanned_pid,
                args,
                expected_uuid=expected_uuid,
                starttime=info[1],
                ps_uuid_bound_pids=ps_uuid_bound_pids,
                proc_root=root,
            )
            if helper_status != "match":
                if in_ps_bound:
                    raise _FreezeIdentityMismatchError(
                        f"Refusing UUID-bound freeze for {device_name!r}: PID {scanned_pid} "
                        f"cannot be verified for UUID {expected_uuid!r} (status={helper_status})."
                    )
                if helper_status == "unknown" and is_runtime_helper:
                    deferred_scope_helpers[scanned_pid] = (info[1], args)
                continue
            found[scanned_pid] = info[1]
            cmdline_by_pid[scanned_pid] = args
            continue
        _record_uuid_candidate(scanned_pid, args, info[1])

    result = sorted(found.items())
    if expected_uuid is not None and result:
        verified_scopes = _verify_pids_uuid_binding(
            result,
            device_name=device_name,
            expected_uuid=expected_uuid,
            ps_uuid_bound_pids=ps_uuid_bound_pids,
            proc_root=root,
            cmdline_by_pid=cmdline_by_pid,
            resolve_scopes=bool(deferred_scope_helpers),
        )
        if verified_scopes and deferred_scope_helpers:
            for helper_pid, (helper_st, _helper_args) in deferred_scope_helpers.items():
                if helper_pid in found:
                    continue
                helper_cg = _read_proc_cgroup_v2_relpath(helper_pid, proc_root=root)
                if helper_cg is not None and helper_cg in verified_scopes:
                    found[helper_pid] = helper_st
            result = sorted(found.items())
    return result


def _cgroup_leaf_matches_device(leaf_name: str, device_name: str) -> bool:
    leaf = leaf_name.lower()
    dev = device_name.lower()
    for tok in (f"x86sim-{dev}", f"device-a64-{dev}"):
        if leaf in {tok, f"{tok}.scope", f"{tok}.service"}:
            return True
    return False


class _FreezeIdentityMismatchError(IphoneBridgeError):
    """Raised when a UUID-pinned freeze rejects a missing, mismatched, or unbound target."""

    unverified_pid: int | None = None
    candidates: tuple[tuple[int, int], ...] = ()


class _CgroupGoneError(IphoneBridgeError):
    """Internal signal that a previously recorded cgroup v2 directory no longer exists."""


class _CgroupFreezeUncertainError(IphoneBridgeError):
    """Internal signal that freeze write happened but waiting and undo both failed."""

    def __init__(
        self,
        message: str,
        *,
        cgroup_dev: int,
        cgroup_ino: int,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(message)
        self.cgroup_dev = cgroup_dev
        self.cgroup_ino = cgroup_ino
        self.cause = cause


class _CgroupRefusal(IphoneBridgeError):
    """Keep a fixed, safe diagnostic separate from host-specific details."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def _open_dedicated_cgroup_handles(
    freeze_file: Path,
    device_name: str,
    *,
    cgroup_root: Path | None = None,
    open_mode: int = os.O_WRONLY,
    allowed_pids: frozenset[int] | None = None,
    exact_members: bool = False,
    reject_duplicates: bool = False,
    expected_identity: tuple[int, int] | None = None,
) -> tuple[int, int, int, int]:
    """Validate and open ``(freeze_fd, cg_dir_fd, st_dev, st_ino)`` via zero-symlink traversal."""
    raw = str(freeze_file)
    if not raw.startswith("/") or ".." in freeze_file.parts or _has_control_chars(raw):
        raise IphoneBridgeError(f"Refusing invalid cgroup.freeze path: {freeze_file}")
    if freeze_file.name != "cgroup.freeze":
        raise IphoneBridgeError(f"Refusing non-cgroup.freeze path: {freeze_file}")

    cg_root = cgroup_root if cgroup_root is not None else _SYS_CGROUP_ROOT
    try:
        resolved_root = cg_root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise IphoneBridgeError(f"cgroup root unavailable ({cg_root}): {exc}") from exc

    try:
        rel_parts = freeze_file.relative_to(resolved_root).parts
    except ValueError:
        try:
            rel_parts = freeze_file.relative_to(cg_root).parts
        except ValueError as exc:
            raise IphoneBridgeError(
                f"Refusing cgroup.freeze outside {cg_root}: {freeze_file}"
            ) from exc

    # Must have at least <device-leaf>/cgroup.freeze
    if len(rel_parts) < 2 or rel_parts[-1] != "cgroup.freeze":
        raise IphoneBridgeError(f"Refusing top-level cgroup.freeze path: {freeze_file}")
    leaf_dir_name = rel_parts[-2]
    if not _cgroup_leaf_matches_device(leaf_dir_name, device_name):
        raise _CgroupRefusal(
            "leaf does not match device name",
            f"Refusing shared/non-device cgroup leaf {leaf_dir_name!r} for device {device_name!r}",
        )

    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    root_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    cur_fd = -1
    next_fd = -1
    file_fd = -1
    try:
        cur_fd = os.open(resolved_root, root_flags)
        for part in rel_parts[:-1]:
            if not part or part in {".", ".."} or "/" in part:
                raise IphoneBridgeError(f"Invalid cgroup path component: {part!r}")
            next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            prev_fd, cur_fd, next_fd = cur_fd, next_fd, -1
            os.close(prev_fd)

        cg_dir_st = os.fstat(cur_fd)
        if (
            expected_identity is not None
            and (cg_dir_st.st_dev, cg_dir_st.st_ino) != expected_identity
        ):
            raise _CgroupGoneError(
                f"Recorded cgroup {freeze_file.parent} identity changed "
                f"(expected {expected_identity}, found {(cg_dir_st.st_dev, cg_dir_st.st_ino)})"
            )

        if allowed_pids is not None:
            # Refuse cgroups with descendant sub-cgroups (cgroup.freeze is recursive in v2).
            for child_name in os.listdir(cur_fd):
                child_st = os.lstat(child_name, dir_fd=cur_fd)
                if stat.S_ISDIR(child_st.st_mode):
                    raise _CgroupRefusal(
                        "child cgroup present",
                        f"Refusing to freeze cgroup {leaf_dir_name!r}: "
                        f"contains child sub-cgroup {child_name!r}",
                    )

            procs_flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            procs_fd = -1
            try:
                procs_fd = os.open("cgroup.procs", procs_flags, dir_fd=cur_fd)
                procs_st = os.fstat(procs_fd)
                if not stat.S_ISREG(procs_st.st_mode):
                    raise IphoneBridgeError("cgroup.procs is not a regular file")
                # Loop reads until EOF (kernfs seq_file yields <= 1 PAGE_SIZE per read).
                max_procs_bytes = 65536
                chunks: list[bytes] = []
                total_read = 0
                while True:
                    chunk = os.read(procs_fd, 4096)
                    if not chunk:
                        break
                    total_read += len(chunk)
                    if total_read > max_procs_bytes:
                        raise IphoneBridgeError(
                            f"Refusing to freeze cgroup {leaf_dir_name!r}: "
                            f"cgroup.procs exceeded {max_procs_bytes} bytes"
                        )
                    chunks.append(chunk)
                raw_procs = b"".join(chunks).decode("utf-8", errors="replace")
            finally:
                if procs_fd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(procs_fd)
            forbidden = {1, os.getpid(), os.getppid()}
            seen_members: set[int] = set()
            for line in raw_procs.splitlines():
                tok = line.strip()
                if not tok:
                    continue
                cg_pid = _parse_bounded_ascii_int(tok, min_val=1, max_val=_MAX_LINUX_PID)
                if cg_pid is None or cg_pid in forbidden or cg_pid not in allowed_pids:
                    raise _CgroupRefusal(
                        "unverified cgroup member",
                        f"Refusing to freeze cgroup {leaf_dir_name!r}: "
                        f"contains non-device PID {tok!r}",
                    )
                if reject_duplicates and cg_pid in seen_members:
                    raise IphoneBridgeError("Ambiguous dedicated cgroup membership")
                seen_members.add(cg_pid)
            if exact_members and seen_members != allowed_pids:
                raise IphoneBridgeError("Dedicated cgroup membership changed")
            if not seen_members:
                raise IphoneBridgeError(
                    f"Refusing to freeze cgroup {leaf_dir_name!r}: cgroup.procs is empty"
                )

        freeze_flags = (
            open_mode
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        file_fd = os.open("cgroup.freeze", freeze_flags, dir_fd=cur_fd)
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise IphoneBridgeError(f"cgroup.freeze is not a regular file: {freeze_file}")
        out_file_fd, file_fd = file_fd, -1
        out_dir_fd, cur_fd = cur_fd, -1
        return out_file_fd, out_dir_fd, cg_dir_st.st_dev, cg_dir_st.st_ino
    except IphoneBridgeError:
        raise
    except FileNotFoundError as exc:
        raise _CgroupGoneError(f"cgroup.freeze no longer exists: {freeze_file}") from exc
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            raise _CgroupGoneError(f"cgroup.freeze no longer exists: {freeze_file}") from exc
        raise IphoneBridgeError(
            f"Failed to open dedicated cgroup.freeze {freeze_file}: {exc}"
        ) from exc
    finally:
        for fd_to_close in (file_fd, next_fd, cur_fd):
            if fd_to_close >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd_to_close)


def _open_dedicated_cgroup_freeze_fd(
    freeze_file: Path,
    device_name: str,
    *,
    cgroup_root: Path | None = None,
    open_mode: int = os.O_WRONLY,
    allowed_pids: frozenset[int] | None = None,
) -> int:
    """Validate and open a dedicated device cgroup.freeze file via zero-symlink traversal."""
    freeze_fd, dir_fd, _dev, _ino = _open_dedicated_cgroup_handles(
        freeze_file,
        device_name,
        cgroup_root=cgroup_root,
        open_mode=open_mode,
        allowed_pids=allowed_pids,
    )
    with contextlib.suppress(OSError):
        os.close(dir_fd)
    return freeze_fd


def _read_cgroup_events_frozen(cg_dir_fd: int) -> bool | None:
    """Read ``frozen`` state from ``cgroup.events`` anchored to ``cg_dir_fd``."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open("cgroup.events", flags, dir_fd=cg_dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        raw = os.read(fd, 4096).decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == "frozen":
            if parts[1] == "1":
                return True
            if parts[1] == "0":
                return False
    return None


def _wait_cgroup_frozen(cg_dir_fd: int, *, timeout: float = 5.0) -> bool:
    """Wait until ``cgroup.events`` reports ``frozen 1`` within ``timeout`` seconds."""
    deadline = time.monotonic() + max(0.05, timeout)
    while True:
        state = _read_cgroup_events_frozen(cg_dir_fd)
        if state is True:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.02)


def _find_dedicated_cgroup_freeze_file(
    pids: Sequence[tuple[int, int]],
    device_name: str,
    *,
    proc_root: Path | None = None,
    cgroup_root: Path | None = None,
    required: bool = False,
) -> Path | None:
    pin = find_dedicated_cgroup(
        pids, device_name, proc_root=proc_root, cgroup_root=cgroup_root, required=required
    )
    return pin[0] if pin else None


def find_dedicated_cgroup(
    pids: Sequence[tuple[int, int]],
    device_name: str,
    *,
    proc_root: Path | None = None,
    cgroup_root: Path | None = None,
    required: bool = False,
) -> tuple[Path, int, int] | None:
    """Return the validated writable control path and its opened directory identity.

    When required, raise a redacted error on refusal.
    """

    def refuse(reason: str) -> tuple[Path, int, int] | None:
        if required:
            raise IphoneBridgeError(f"Dedicated cgroup required: {reason}") from None
        return None

    if not pids:
        return refuse("no selected processes")
    p_root = proc_root if proc_root is not None else _PROC_ROOT
    cg_root = cgroup_root if cgroup_root is not None else _SYS_CGROUP_ROOT
    rel_paths: set[str] = set()
    for pid, _ in pids:
        rel = _read_proc_cgroup_v2_relpath(pid, proc_root=p_root)
        if rel is None:
            return refuse("unreadable process cgroup")
        rel_paths.add(rel)
    if len(rel_paths) != 1:
        return refuse("multiple process cgroups")
    rel = next(iter(rel_paths))
    try:
        resolved_root = cg_root.resolve(strict=True)
    except (OSError, RuntimeError):
        return refuse("unavailable cgroup root")
    candidate = resolved_root / rel.lstrip("/") / "cgroup.freeze"
    allowed = frozenset(p for p, _ in pids)
    fd = directory = -1
    try:
        fd, directory, dev, ino = _open_dedicated_cgroup_handles(
            candidate,
            device_name,
            cgroup_root=resolved_root,
            open_mode=os.O_WRONLY,
            allowed_pids=allowed,
        )
        return candidate, dev, ino
    except _CgroupRefusal as exc:
        return refuse(exc.reason)
    except IphoneBridgeError:
        return refuse("membership or writable control validation failed")
    finally:
        if directory >= 0:
            with contextlib.suppress(OSError):
                os.close(directory)
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _verify_cgroup_frozen_membership(
    freeze_file: Path,
    device_name: str,
    *,
    allowed_pids: frozenset[int],
    post_pids: Sequence[tuple[int, int]],
    exact_members: bool = False,
    expected_identity: tuple[int, int] | None = None,
    proc_root: Path | None = None,
    cgroup_root: Path | None = None,
) -> None:
    """Confirm ``freeze_file`` is still frozen=1 and contains every process in ``post_pids``."""
    cg_root = cgroup_root if cgroup_root is not None else _SYS_CGROUP_ROOT
    try:
        resolved_cg_root = cg_root.resolve(strict=True)
        rel = freeze_file.parent.relative_to(resolved_cg_root)
        expected_cg_relpath = "/" + "/".join(rel.parts)
    except (OSError, RuntimeError, ValueError) as exc:
        raise _FreezeIdentityMismatchError(
            f"Refusing pinned freeze for native device {device_name!r}: "
            f"could not resolve frozen cgroup path ({exc})."
        ) from exc
    try:
        cg_fd, cg_dir_fd, _dev, _ino = _open_dedicated_cgroup_handles(
            freeze_file,
            device_name,
            cgroup_root=cg_root,
            open_mode=os.O_RDONLY,
            allowed_pids=allowed_pids,
            exact_members=exact_members,
            expected_identity=expected_identity,
        )
    except SimboxError as exc:
        raise _FreezeIdentityMismatchError(
            f"Refusing pinned freeze for native device {device_name!r}: "
            f"post-freeze cgroup verification failed ({exc})."
        ) from exc
    try:
        if _read_cgroup_events_frozen(cg_dir_fd) is not True:
            raise _FreezeIdentityMismatchError(
                f"Refusing pinned freeze for native device {device_name!r}: "
                f"cgroup {freeze_file.parent} is no longer in frozen=1 state."
            )
    finally:
        with contextlib.suppress(OSError):
            os.close(cg_fd)
        with contextlib.suppress(OSError):
            os.close(cg_dir_fd)
    for cand_pid, _cand_st in post_pids:
        cand_rel = _read_proc_cgroup_v2_relpath(cand_pid, proc_root=proc_root)
        if cand_rel != expected_cg_relpath:
            raise _FreezeIdentityMismatchError(
                f"Refusing pinned freeze for native device {device_name!r}: "
                f"post-freeze PID {cand_pid} moved out of frozen cgroup "
                f"{expected_cg_relpath!r} (observed={cand_rel!r})."
            )


_SIGINT_DEFER_DEPTH = 0
_SIGINT_DEFER_PENDING = False
_SIGINT_DEFER_PREV_HANDLER: Any = None
_SIGINT_DEFER_SHOULD_UNBLOCK = False


def _record_deferred_sigint(_signum: int, _frame: Any) -> None:
    global _SIGINT_DEFER_PENDING
    _SIGINT_DEFER_PENDING = True


@contextlib.contextmanager
def _defer_sigint_core() -> Iterator[None]:
    """Defer ``SIGINT`` across a short descriptor-open/close and ownership-update section.

    On the main thread, installs a deferring Python ``SIGINT`` handler alongside thread-level
    ``SIG_BLOCK`` so a ``SIGINT`` delivered to any thread (including an unmasked sibling thread)
    cannot raise ``KeyboardInterrupt`` between ``os.close(fd)`` and clearing ownership. On
    non-main threads, blocks ``SIGINT`` on the calling thread (Python only runs signal handlers
    on the main thread).
    """
    global _SIGINT_DEFER_DEPTH, _SIGINT_DEFER_PENDING
    global _SIGINT_DEFER_PREV_HANDLER, _SIGINT_DEFER_SHOULD_UNBLOCK

    if threading.current_thread() is threading.main_thread():
        if _SIGINT_DEFER_DEPTH == 0:
            prev_handler: Any = None
            installed_handler = False
            should_unblock = False
            try:
                _SIGINT_DEFER_PENDING = False
                cur = signal.getsignal(signal.SIGINT)
                if callable(cur):
                    prev_handler = signal.signal(signal.SIGINT, _record_deferred_sigint)
                    installed_handler = True
                if hasattr(signal, "pthread_sigmask"):
                    try:
                        prev_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
                        should_unblock = signal.SIGINT not in prev_mask
                    except (OSError, ValueError):
                        should_unblock = False
            except BaseException:
                pending_on_err = False
                try:
                    if should_unblock and hasattr(signal, "pthread_sigmask"):
                        with contextlib.suppress(OSError, ValueError):
                            signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT})
                    pending_on_err = _SIGINT_DEFER_PENDING
                    _SIGINT_DEFER_PENDING = False
                finally:
                    if installed_handler:
                        with contextlib.suppress(OSError, ValueError):
                            signal.signal(signal.SIGINT, prev_handler)
                if _SIGINT_DEFER_PENDING:
                    pending_on_err = True
                    _SIGINT_DEFER_PENDING = False
                if pending_on_err:
                    if should_unblock or not callable(prev_handler):
                        with contextlib.suppress(OSError, ValueError):
                            signal.raise_signal(signal.SIGINT)
                    else:
                        prev_handler(signal.SIGINT, None)
                raise
            _SIGINT_DEFER_PREV_HANDLER = prev_handler
            _SIGINT_DEFER_SHOULD_UNBLOCK = should_unblock
        _SIGINT_DEFER_DEPTH += 1
        try:
            yield
        finally:
            _SIGINT_DEFER_DEPTH -= 1
            if _SIGINT_DEFER_DEPTH == 0:
                prev = _SIGINT_DEFER_PREV_HANDLER
                unblock = _SIGINT_DEFER_SHOULD_UNBLOCK
                _SIGINT_DEFER_PREV_HANDLER = None
                _SIGINT_DEFER_SHOULD_UNBLOCK = False
                pending = False
                try:
                    if unblock and hasattr(signal, "pthread_sigmask"):
                        with contextlib.suppress(OSError, ValueError):
                            signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT})
                    pending = _SIGINT_DEFER_PENDING
                    _SIGINT_DEFER_PENDING = False
                finally:
                    if prev is not None:
                        with contextlib.suppress(OSError, ValueError):
                            signal.signal(signal.SIGINT, prev)
                if _SIGINT_DEFER_PENDING:
                    pending = True
                    _SIGINT_DEFER_PENDING = False
                if pending:
                    if unblock or not callable(prev):
                        signal.raise_signal(signal.SIGINT)
                    else:
                        prev(signal.SIGINT, None)
        return

    if not hasattr(signal, "pthread_sigmask"):
        yield
        return
    try:
        prev = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    except (OSError, ValueError):
        yield
        return
    should_unblock = signal.SIGINT not in prev
    try:
        yield
    finally:
        if should_unblock:
            with contextlib.suppress(OSError, ValueError):
                signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT})


@contextlib.contextmanager
def _defer_sigint() -> Iterator[None]:
    """Defer ``SIGINT`` across a short descriptor-open/close and ownership-update section."""
    with _defer_sigint_core():
        yield


_RETAINED_FD_OWNERS_LOCK = threading.Lock()
_RETAINED_FD_CLAIM_LOCK = threading.Lock()
_RETAINED_FD_OWNERS: list[tuple[Any, Callable[[], bool], Callable[[], None]]] = []
_RETAINED_FD_ATEXIT_REGISTERED = False


def _retain_unclosed_owner(
    owner_key: Any,
    has_remaining: Callable[[], bool],
    drain_fn: Callable[[], None],
) -> None:
    """Keep an untouched descriptor owner alive across unwinding until protected cleanup runs."""
    global _RETAINED_FD_ATEXIT_REGISTERED
    if not has_remaining():
        return
    with _RETAINED_FD_OWNERS_LOCK:
        if any(existing_key == owner_key for existing_key, _, _ in _RETAINED_FD_OWNERS):
            return
        _RETAINED_FD_OWNERS.append((owner_key, has_remaining, drain_fn))
        if not _RETAINED_FD_ATEXIT_REGISTERED:
            atexit.register(_drain_retained_unclosed_fds)
            _RETAINED_FD_ATEXIT_REGISTERED = True


def _drain_retained_owners_protected() -> None:
    """Drain retained descriptor owners while caller is already inside ``_defer_sigint_core``."""
    with _RETAINED_FD_OWNERS_LOCK:
        if not _RETAINED_FD_OWNERS:
            return
        pending = list(_RETAINED_FD_OWNERS)
        _RETAINED_FD_OWNERS.clear()
    still_pending: list[tuple[Any, Callable[[], bool], Callable[[], None]]] = []
    for owner_key, has_remaining, drain_fn in pending:
        if not has_remaining():
            continue
        with contextlib.suppress(BaseException):
            drain_fn()
        if has_remaining():
            still_pending.append((owner_key, has_remaining, drain_fn))
    if still_pending:
        with _RETAINED_FD_OWNERS_LOCK:
            existing_keys = {k for k, _, _ in _RETAINED_FD_OWNERS}
            for item in still_pending:
                if item[0] not in existing_keys and item[1]():
                    _RETAINED_FD_OWNERS.append(item)


def _drain_retained_unclosed_fds() -> int:
    """Attempt protected cleanup for any descriptors retained after entry-deferral failure.

    Returns the number of retained owners still remaining (0 when all drained cleanly).
    """
    with _RETAINED_FD_OWNERS_LOCK:
        if not _RETAINED_FD_OWNERS:
            return 0
    for _ in range(4):
        with _RETAINED_FD_OWNERS_LOCK:
            if not _RETAINED_FD_OWNERS:
                return 0
        with contextlib.suppress(BaseException), _defer_sigint_core():
            _drain_retained_owners_protected()
    with _RETAINED_FD_OWNERS_LOCK:
        return len(_RETAINED_FD_OWNERS)


def _run_deferred_drain(
    owner_key: Any,
    has_remaining: Callable[[], bool],
    drain_fn: Callable[[], None],
    exc_box: list[BaseException],
) -> BaseException | None:
    """Run ``drain_fn`` only while SIGINT is deferred; retain untouched owners if entry fails.

    Untouched descriptors remain owned whenever deferral entry is interrupted before
    ``drain_fn`` starts, and retries always run under ``_defer_sigint()`` or the protected
    ``_defer_sigint_core()`` fallback so an interrupt cannot clear ownership before ``close``.
    If all protected entry attempts fail, the untouched owner is registered in
    ``_RETAINED_FD_OWNERS`` so it survives stack unwinding and is drained on the next protected
    cleanup or at process exit without ever retrying a close that already ran.
    """
    for _ in range(2):
        if not has_remaining():
            return exc_box[0] if exc_box else None
        try:
            with _defer_sigint():
                drain_fn()
                if _RETAINED_FD_OWNERS:
                    _drain_retained_owners_protected()
        except BaseException as exc:
            if not exc_box:
                exc_box.append(exc)
    for _ in range(8):
        if not has_remaining():
            break
        try:
            with _defer_sigint_core():
                drain_fn()
                if _RETAINED_FD_OWNERS:
                    _drain_retained_owners_protected()
        except BaseException as exc:
            if not exc_box:
                exc_box.append(exc)
    if has_remaining():
        _retain_unclosed_owner(owner_key, has_remaining, drain_fn)
    return exc_box[0] if exc_box else None


def _close_fd_slots(
    fds: list[int],
    *,
    closer: Callable[[int], None] | None = None,
) -> BaseException | None:
    """Close every open descriptor in ``fds`` once with SIGINT deferred across close and clear.

    Each slot remains owned until it is exclusively claimed under ``_RETAINED_FD_CLAIM_LOCK``
    inside the SIGINT-deferred section immediately before ``close(fd)``. Concurrent drains
    (e.g., a retained-owner drain racing with caller cleanup) can therefore never close the
    same descriptor twice or touch a reused descriptor number. If entry into ``_defer_sigint()``
    is interrupted before closing starts, untouched slots remain owned (and are retained across
    unwinding if all entry attempts fail) before returning the first captured interruption.
    """
    with _RETAINED_FD_CLAIM_LOCK:
        if all(fd < 0 for fd in fds):
            return None
    exc_box: list[BaseException] = []

    def _has_remaining() -> bool:
        with _RETAINED_FD_CLAIM_LOCK:
            return any(fd >= 0 for fd in fds)

    def _drain() -> None:
        close_fn = os.close if closer is None else closer
        for idx in range(len(fds)):
            with _RETAINED_FD_CLAIM_LOCK:
                fd = fds[idx]
                if fd < 0:
                    continue
                fds[idx] = -1
            try:
                close_fn(fd)
            except OSError:
                pass
            except BaseException as exc:
                if not exc_box:
                    exc_box.append(exc)

    return _run_deferred_drain(("slots", id(fds)), _has_remaining, _drain, exc_box)


def _close_tracked_handles(
    handles: list[tuple[int, int, int]],
    *,
    closer: Callable[[int], None] | None = None,
) -> None:
    """Close every pidfd in ``handles`` once with SIGINT deferred and exclusive handle claims."""
    with _RETAINED_FD_CLAIM_LOCK:
        if not handles:
            return
    exc_box: list[BaseException] = []

    def _has_remaining() -> bool:
        with _RETAINED_FD_CLAIM_LOCK:
            return bool(handles)

    def _drain() -> None:
        close_fn = os.close if closer is None else closer
        while True:
            with _RETAINED_FD_CLAIM_LOCK:
                if not handles:
                    break
                _pid, _st, fd = handles.pop()
            try:
                close_fn(fd)
            except OSError:
                pass
            except BaseException as exc:
                if not exc_box:
                    exc_box.append(exc)

    first_exc = _run_deferred_drain(("handles", id(handles)), _has_remaining, _drain, exc_box)
    if first_exc is not None:
        raise first_exc


def _pop_and_close_last_handle(
    handles: list[tuple[int, int, int]],
    *,
    closer: Callable[[int], None] | None = None,
) -> None:
    """Close and remove the latest pidfd in ``handles`` under an exclusive claim."""
    with _RETAINED_FD_CLAIM_LOCK:
        if not handles:
            return
        target_handle = handles[-1]
    exc_box: list[BaseException] = []
    closed_one = False

    def _has_remaining() -> bool:
        with _RETAINED_FD_CLAIM_LOCK:
            return not closed_one and target_handle in handles

    def _close_last() -> None:
        nonlocal closed_one
        with _RETAINED_FD_CLAIM_LOCK:
            if closed_one:
                return
            if handles and handles[-1] == target_handle:
                handles.pop()
            elif target_handle in handles:
                handles.remove(target_handle)
            else:
                closed_one = True
                return
            closed_one = True
        close_fn = os.close if closer is None else closer
        _pid, _st, fd = target_handle
        try:
            close_fn(fd)
        except OSError:
            pass
        except BaseException as exc:
            if not exc_box:
                exc_box.append(exc)

    first_exc = _run_deferred_drain(
        ("pop_last", id(handles), target_handle), _has_remaining, _close_last, exc_box
    )
    if first_exc is not None:
        raise first_exc


def _write_cgroup_freeze_value(
    freeze_file: Path,
    value: str,
    *,
    device_name: str,
    cgroup_root: Path | None = None,
    allowed_pids: frozenset[int] | None = None,
    wait_frozen_timeout: float | None = None,
    exact_members: bool = False,
    recheck_members: Callable[[], frozenset[int]] | None = None,
    expected_identity: tuple[int, int] | None = None,
    out_identity: list[tuple[int, int]] | None = None,
) -> tuple[int, int]:
    if value not in {"0", "1"}:
        raise HostCheckError(f"Invalid cgroup.freeze value: {value!r}")
    fd_slots = [-1, -1]  # slot 0 = cg_dir_fd, slot 1 = freeze fd
    cleanup_handed_off = False
    write_attempted = False
    cg_dev = -1
    cg_ino = -1

    def _try_revert_freeze() -> bool:
        if not cleanup_handed_off:
            freeze_fd = fd_slots[1]
            if freeze_fd >= 0:
                with contextlib.suppress(OSError):
                    os.lseek(freeze_fd, 0, os.SEEK_SET)
                try:
                    os.write(freeze_fd, b"0\n")
                    return True
                except OSError:
                    return False
        reopen_slots = [-1, -1]
        try:
            with _defer_sigint():
                re_fd, re_dir_fd, _re_dev, _re_ino = _open_dedicated_cgroup_handles(
                    freeze_file,
                    device_name,
                    cgroup_root=cgroup_root,
                    open_mode=os.O_WRONLY,
                    expected_identity=(cg_dev, cg_ino),
                )
                reopen_slots[0] = re_dir_fd
                reopen_slots[1] = re_fd
            os.write(reopen_slots[1], b"0\n")
            return True
        except _CgroupGoneError:
            return True
        except (SimboxError, OSError):
            return False
        finally:
            _close_fd_slots(reopen_slots)

    try:
        with _defer_sigint():
            fd, cg_dir_fd, cg_dev, cg_ino = _open_dedicated_cgroup_handles(
                freeze_file,
                device_name,
                cgroup_root=cgroup_root,
                open_mode=os.O_WRONLY,
                allowed_pids=allowed_pids,
                exact_members=exact_members,
                reject_duplicates=recheck_members is not None,
                expected_identity=expected_identity,
            )
            fd_slots[0] = cg_dir_fd
            fd_slots[1] = fd
        if recheck_members is not None and recheck_members() != allowed_pids:
            raise IphoneBridgeError("Dedicated cgroup membership changed")
        payload = f"{value}\n".encode("ascii")
        if value == "1" and out_identity is not None:
            out_identity.clear()
            out_identity.append((cg_dev, cg_ino))
        write_attempted = True
        try:
            os.write(fd_slots[1], payload)
        except OSError as exc:
            write_attempted = False
            if out_identity is not None:
                out_identity.clear()
            raise IphoneBridgeError(f"Failed to write {value!r} to {freeze_file}: {exc}") from exc

        if value == "1" and wait_frozen_timeout is not None:
            reached = _wait_cgroup_frozen(fd_slots[0], timeout=wait_frozen_timeout)
            if not reached:
                if _try_revert_freeze():
                    write_attempted = False
                    if out_identity is not None:
                        out_identity.clear()
                    raise IphoneBridgeError(
                        f"Timed out waiting for cgroup {freeze_file.parent} to reach frozen=1 "
                        f"within {wait_frozen_timeout:.1f}s; freeze request was reverted"
                    )
                write_attempted = False
                raise _CgroupFreezeUncertainError(
                    f"Timed out waiting for cgroup {freeze_file.parent} to reach frozen=1 "
                    "and failed to revert cgroup.freeze to 0; freeze state was recorded so "
                    f"you can recover with 'simbox turbo thaw {device_name}'",
                    cgroup_dev=cg_dev,
                    cgroup_ino=cg_ino,
                )

        cleanup_handed_off = True
        close_exc = _close_fd_slots(fd_slots)
        if close_exc is not None:
            raise close_exc
        return cg_dev, cg_ino
    except IphoneBridgeError:
        raise
    except BaseException as exc:
        if value == "1" and write_attempted:
            if _try_revert_freeze():
                if out_identity is not None:
                    out_identity.clear()
                raise
            raise _CgroupFreezeUncertainError(
                f"Interrupted during cgroup freeze for {freeze_file.parent} "
                "and failed to revert cgroup.freeze to 0; freeze state was recorded so "
                f"you can recover with 'simbox turbo thaw {device_name}'",
                cgroup_dev=cg_dev,
                cgroup_ino=cg_ino,
                cause=exc,
            ) from exc
        raise
    finally:
        _close_fd_slots(fd_slots)


# Public aliases for clean sibling imports
MAX_FREEZE_STATE_BYTES = _MAX_FREEZE_STATE_BYTES
MAX_FREEZE_JSON_DEPTH = _MAX_FREEZE_JSON_DEPTH
THAW_INTENT_SUFFIX = _THAW_INTENT_SUFFIX
THAW_REPAIR_SUFFIX = _THAW_REPAIR_SUFFIX
THAW_INTENT_FALLBACK_DIRNAME = _THAW_INTENT_FALLBACK_DIRNAME
MAX_LINUX_PID = _MAX_LINUX_PID
MAX_STARTTIME_TICKS = _MAX_STARTTIME_TICKS
MAX_PASSTHROUGH_ARGS = _MAX_PASSTHROUGH_ARGS
NON_EMPTY_LIMIT_VALUE_RE = _NON_EMPTY_LIMIT_VALUE_RE
VALID_POOL_PRESETS = _VALID_POOL_PRESETS
VALID_RESET_MODES = _VALID_RESET_MODES
VALID_PRIORITIES = _VALID_PRIORITIES
VALID_KSM_MODES = _VALID_KSM_MODES
VALID_FIDELITY_MODES = _VALID_FIDELITY_MODES
VALID_PS_SORTS = _VALID_PS_SORTS
VALID_PROFILE_FORMATS = _VALID_PROFILE_FORMATS
VALID_LIMIT_KEYS = _VALID_LIMIT_KEYS
VALID_DEV_SETUP_STEPS = _VALID_DEV_SETUP_STEPS
VALID_DEV_MODES = _VALID_DEV_MODES
VALID_DEV_PLATFORMS = _VALID_DEV_PLATFORMS
VALID_DEV_NOSDK_COMMANDS = _VALID_DEV_NOSDK_COMMANDS
VALID_APPEARANCES = _VALID_APPEARANCES
VALID_NET_FAIL_KINDS = _VALID_NET_FAIL_KINDS
VALID_PRIVACY_SERVICES = _VALID_PRIVACY_SERVICES
LISTEN_ADDR_RE = _LISTEN_ADDR_RE
FEATURE_NAME_RE = _FEATURE_NAME_RE
ASCII_COORD_RE = _ASCII_COORD_RE
LOCALE_RE = _LOCALE_RE
TIMEZONE_RE = _TIMEZONE_RE
LAT_LON_RE = _LAT_LON_RE
THRESHOLD_RE = _THRESHOLD_RE
FEATURE_LINE_RE = _FEATURE_LINE_RE
CgroupGoneError = _CgroupGoneError
CgroupFreezeUncertainError = _CgroupFreezeUncertainError
FreezeIdentityMismatchError = _FreezeIdentityMismatchError
validate_safe_name = _validate_safe_name
validate_filter_text = _validate_filter_text
validate_value_text = _validate_value_text
validate_xcode_target_name = _validate_xcode_target_name
validate_non_flag_text = _validate_non_flag_text
validate_abs_path_arg = _validate_abs_path_arg
validate_udid = _validate_udid
validate_device_host = _validate_device_host
validate_tcp_port = _validate_tcp_port
validate_ipsw_build = _validate_ipsw_build
validate_dart_define = _validate_dart_define
validate_passthrough_args = _validate_passthrough_args
parse_bounded_ascii_int = _parse_bounded_ascii_int
validate_duration = _validate_duration
validate_translator_kv = _validate_translator_kv
validate_limit_kv = _validate_limit_kv
read_bounded_sysfs_text = _read_bounded_sysfs_text
read_bounded_json_file = _read_bounded_json_file
read_bounded_json_with_bytes = _read_bounded_json_with_bytes
read_strict_freeze_json_file = _read_strict_freeze_json_file
read_strict_freeze_json_with_bytes = _read_strict_freeze_json_with_bytes
check_json_nesting_depth = _check_json_nesting_depth
is_thawed_tombstone = _is_thawed_tombstone
thaw_intent_filename = _thaw_intent_filename
thaw_intent_paths = _thaw_intent_paths
intent_basename_from_filename = _intent_basename_from_filename
thaw_repair_marker_filename = _thaw_repair_marker_filename
thaw_repair_marker_paths = _thaw_repair_marker_paths
hash_freeze_record_bytes = _hash_freeze_record_bytes
freeze_record_fingerprint = _freeze_record_fingerprint
read_regular_file_bytes_bounded = _read_regular_file_bytes_bounded
parse_thaw_intent = _parse_thaw_intent
thaw_intent_guarded_entries = _thaw_intent_guarded_entries
has_unreadable_thaw_intent_dir = _has_unreadable_thaw_intent_dir
MAX_RETAINED_INTENT_GUARDS = _MAX_RETAINED_INTENT_GUARDS
parse_thaw_repair_marker = _parse_thaw_repair_marker
is_trusted_repaired_empty_record = _is_trusted_repaired_empty_record
dir_advisory_lock = _dir_advisory_lock
read_pidfd_pid = _read_pidfd_pid
pidfd_open = _pidfd_open
pidfd_send_signal = _pidfd_send_signal
open_verified_pidfd = _open_verified_pidfd
read_proc_uid_and_starttime = _read_proc_uid_and_starttime
read_proc_uid_state_and_starttime = _read_proc_uid_state_and_starttime
probe_pid_liveness_independent = _probe_pid_liveness_independent
read_proc_cmdline_args = _read_proc_cmdline_args
read_proc_cgroup_v2_relpath = _read_proc_cgroup_v2_relpath
pid_uuid_binding = _pid_uuid_binding
verify_pids_uuid_binding = _verify_pids_uuid_binding
snapshot_proc_starttimes = _snapshot_proc_starttimes
discover_device_pids = _discover_device_pids
open_dedicated_cgroup_handles = _open_dedicated_cgroup_handles
open_dedicated_cgroup_freeze_fd = _open_dedicated_cgroup_freeze_fd
read_cgroup_events_frozen = _read_cgroup_events_frozen
wait_cgroup_frozen = _wait_cgroup_frozen
find_dedicated_cgroup_freeze_file = _find_dedicated_cgroup_freeze_file
defer_sigint = _defer_sigint
drain_retained_unclosed_fds = _drain_retained_unclosed_fds
close_fd_slots = _close_fd_slots
close_tracked_handles = _close_tracked_handles
pop_and_close_last_handle = _pop_and_close_last_handle
verify_cgroup_frozen_membership = _verify_cgroup_frozen_membership
write_cgroup_freeze_value = _write_cgroup_freeze_value

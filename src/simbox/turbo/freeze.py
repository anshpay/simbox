"""Zero-CPU cgroup v2 & pidfd freeze/thaw primitives and shared turbo validators."""

from __future__ import annotations

import atexit
import contextlib
import errno
import hashlib
import ipaddress
import json
import logging
import os
import platform
import re
import select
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
from typing import Any, Literal, TypeGuard

from simbox.core.fs import (
    LockFileTypeError,
    open_locked,
    read_bounded_regular_bytes,
    unlock_and_close,
)
from simbox.core.validate import has_control_chars, strict_json_loads
from simbox.errors import HostCheckError, IphoneBridgeError, SimboxError
from simbox.native.models import validate_non_neg_int, validate_path

logger = logging.getLogger("simbox.turbo")
_strict_json_loads = strict_json_loads

_PROC_ROOT = Path("/proc")
_SYS_CGROUP_ROOT = Path("/sys/fs/cgroup")
MAX_FREEZE_STATE_BYTES = 128 * 1024
MAX_FREEZE_JSON_DEPTH = 32
THAW_INTENT_SUFFIX = ".thawing"
THAW_REPAIR_SUFFIX = ".thawed"
THAW_INTENT_FALLBACK_DIRNAME = ".thaw-intents"
MAX_RETAINED_INTENT_GUARDS = 32
MAX_LINUX_PID = (1 << 31) - 1
MAX_STARTTIME_TICKS = (1 << 64) - 1
MAX_PASSTHROUGH_ARGS = 128
_MAX_PASSTHROUGH_ARG_LEN = 4096
_MAX_PROC_LISTINGS = 50
_ADVISORY_LOCK_STATE = threading.local()

O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
O_REG_RO = os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
O_DIR_RO = os.O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC

# Strict single-token validators (no overlapping quantifiers; O(N) guaranteed).
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_LIMIT_VALUE_RE = re.compile(r"^[A-Za-z0-9._%:/-]{0,64}\Z")
NON_EMPTY_LIMIT_VALUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._%:/-]{0,63}\Z")
_DURATION_RE = re.compile(r"^[1-9][0-9]{0,5}(?:[smhd])?\Z")
LISTEN_ADDR_RE = re.compile(r"^[A-Za-z0-9.:\[\]-]{1,128}\Z")
_TRANSLATOR_KEY_RE = re.compile(r"^X86SIM_A64_[A-Z0-9_]{1,64}\Z")
_TRANSLATOR_VAL_RE = re.compile(r"^[A-Za-z0-9._:/-]{0,128}\Z")
FEATURE_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}\Z")
_FILTER_TOKEN_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,256}\Z")
ASCII_COORD_RE = re.compile(r"^[0-9]{1,5}\Z")
LOCALE_RE = re.compile(
    r"^[A-Za-z]{2,8}(?:[_-][A-Za-z0-9]{1,8}){0,3}(?:,[A-Za-z0-9_-]{2,16}){0,6}\Z"
)
TIMEZONE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_./+-]{0,63}\Z")
LAT_LON_RE = re.compile(r"^-?[0-9]{1,3}(?:\.[0-9]{1,8})?,-?[0-9]{1,3}(?:\.[0-9]{1,8})?\Z")
THRESHOLD_RE = re.compile(r"^[0-9]{1,7}(?:\.[0-9]{1,4})?%?\Z")
FEATURE_LINE_RE = re.compile(
    r"^\[([ xX])\]\s+([a-z][a-z0-9_-]*)\s+~\s*([0-9]{1,9})\s*MB\s+\(([^)]+)\)\s+(.+)$"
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
_EMBEDDED_UUID_RE = re.compile(
    r"(?<![0-9a-fA-F])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9a-fA-F])"
)
_X86SIM_INSTANCE_SCOPE_RE = re.compile(r"^x86sim-[0-9]+\.scope$", re.IGNORECASE)

VALID_POOL_PRESETS = frozenset({"full", "lean", "minimal"})
VALID_RESET_MODES = frozenset({"none", "apps", "restart", "erase"})
VALID_PRIORITIES = frozenset({"background", "normal", "high"})
VALID_KSM_MODES = frozenset({"on", "off", "idle", "boot"})
VALID_FIDELITY_MODES = frozenset({"high", "fast"})
VALID_PS_SORTS = frozenset({"pid", "name", "cpu", "rss", "pss"})
VALID_PROFILE_FORMATS = frozenset({"speedscope", "gecko", "text"})
VALID_APPEARANCES = frozenset({"light", "dark"})
VALID_DEV_MODES = frozenset({"full", "no-xcode"})
VALID_DEV_PLATFORMS = frozenset({"ios", "tvos", "watchos", "xros", "visionos"})
VALID_NET_FAIL_KINDS = frozenset({"timeout", "offline", "dns", "reset", "tls", "refused"})
VALID_LIMIT_KEYS = frozenset(
    {
        "X86SIM_MAX_DEVICES",
        "X86SIM_MIN_FREE_MEM",
        "X86SIM_MAX_LOAD",
        "X86SIM_TOTAL_MEM_MAX",
        "X86SIM_DEVICE_SWAP",
        "X86SIM_COUNT_WATCHES",
    }
)
VALID_DEV_SETUP_STEPS = frozenset(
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
VALID_DEV_NOSDK_COMMANDS = frozenset(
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
VALID_PRIVACY_SERVICES = frozenset(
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
_PROC_UUID_ENV_KEYS = frozenset(
    {
        "SIMULATOR_UDID",
        "SIMULATOR_DEVICE_UDID",
        "X86SIM_DEVICE_UDID",
        "XPC_SIMULATOR_LAUNCHD_NAME",
        "UDID",
    }
)

TRANSLATOR_PRESETS: dict[str, dict[str, str]] = {
    "balanced": {},
    "performance": {"X86SIM_A64_SIDE_EXITS": "2", "X86SIM_A64_SKIP_RET": "1"},
    "aggressive": {"X86SIM_A64_SIDE_EXITS": "4", "X86SIM_A64_SKIP_RET": "1"},
    "debug": {"X86SIM_A64_SIDE_EXITS": "0", "X86SIM_A64_SKIP_RET": "0"},
}


def _valid_pid(pid: object) -> TypeGuard[int]:
    return not isinstance(pid, bool) and isinstance(pid, int) and 1 < pid <= MAX_LINUX_PID


def _is_non_neg_int(val: object, *, max_val: int | None = None) -> TypeGuard[int]:
    return (
        not isinstance(val, bool)
        and isinstance(val, int)
        and val >= 0
        and (max_val is None or val <= max_val)
    )


def close_fds(*fds: int) -> None:
    for fd in fds:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def normalize_uuid(val: object) -> str | None:
    return val.strip().lower() if isinstance(val, str) and val.strip() else None


def match_token(
    value: object,
    pattern: re.Pattern[str],
    msg: str,
    hint: str | None = None,
    *,
    cls: type[SimboxError] = HostCheckError,
    strip: bool = False,
) -> str:
    text = value.strip() if strip and isinstance(value, str) else value
    if not isinstance(text, str) or not pattern.match(text):
        raise cls(msg, hint=hint)
    return text


def validate_choice(
    value: object,
    allowed: frozenset[str] | Mapping[str, Any],
    what: str,
    *,
    expected: str = "expected one of: ",
    hint_prefix: str | None = None,
) -> str:
    if not isinstance(value, str) or value not in allowed:
        valid = ", ".join(sorted(allowed))
        if hint_prefix is not None:
            raise HostCheckError(f"{what} {value!r}", hint=f"{hint_prefix}{valid}")
        raise HostCheckError(f"{what} {value!r}; {expected}{valid}")
    return value


def validate_int_range(
    value: int,
    *,
    label: str,
    max_value: int,
    min_value: int = 1,
    error_message: str | None = None,
    cls: type[SimboxError] = HostCheckError,
) -> int:
    clean = validate_non_neg_int(value, label=label, max_value=max_value)
    if clean < min_value:
        raise cls(error_message or f"{label} must be between {min_value} and {max_value}")
    return clean


def validate_safe_name(value: str, label: str) -> str:
    hint = "Use 1-64 ASCII alphanumeric characters, dots, underscores, or hyphens."
    return match_token(
        value, _SAFE_NAME_RE, f"Invalid {label}: {value!r}", hint, cls=IphoneBridgeError
    )


def validate_filter_text(value: str, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or not _FILTER_TOKEN_RE.match(value):
        raise IphoneBridgeError(f"Invalid {label}: {value!r}")
    return value


def validate_value_text(value: str, label: str) -> str:
    if not isinstance(value, str) or len(value) > 1024 or has_control_chars(value):
        raise IphoneBridgeError(f"Invalid {label}: {value!r}")
    return value


def validate_xcode_target_name(value: str, label: str = "target") -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > 256
        or has_control_chars(value)
        or value.lstrip().startswith("-")
    ):
        raise IphoneBridgeError(f"Invalid {label}: {value!r}")
    return value


def validate_non_flag_text(value: str, label: str) -> str:
    clean = validate_filter_text(value, label)
    if clean.lstrip().startswith("-"):
        raise IphoneBridgeError(f"Invalid {label} (cannot start with '-'): {value!r}")
    return clean


def validate_abs_path_arg(path: Path | str, label: str) -> str:
    return str(validate_path(path, label).absolute())


def validate_udid(udid: str, label: str = "UDID") -> str:
    hint = "Expected a 4-64 character alphanumeric/hyphen Apple device UDID."
    return match_token(udid, _UDID_RE, f"Invalid device {label}: {udid!r}", hint)


def validate_device_host(host: str, label: str = "host") -> str:
    if (
        not isinstance(host, str)
        or not host
        or len(host) > 255
        or has_control_chars(host)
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
    with contextlib.suppress(ValueError):
        ipaddress.ip_address(inner)
        return inner
    hint = "Provide a valid IPv4/IPv6 address or RFC hostname (e.g. iphone.ts.net)."
    return match_token(host, _HOSTNAME_RE, f"Invalid {label}: {host!r}", hint)


def validate_tcp_port(port: int, label: str = "port") -> int:
    return validate_int_range(port, label=label, max_value=65535)


def validate_ipsw_build(value: str) -> str:
    if not isinstance(value, str):
        raise HostCheckError(f"Invalid --ipsw value: {value!r}")
    if value == "":
        return ""
    if ".." in value or not _IPSW_BUILD_RE.match(value):
        hint = "Omit the value for latest iOS, or supply an alphanumeric build ID (e.g. 24B8117)."
        raise HostCheckError(f"Invalid --ipsw build identifier: {value!r}", hint=hint)
    return value


def validate_dart_define(pair: str) -> str:
    if (
        not isinstance(pair, str)
        or "=" not in pair
        or len(pair) > _MAX_PASSTHROUGH_ARG_LEN
        or has_control_chars(pair)
    ):
        raise HostCheckError(f"Invalid Flutter dart-define {pair!r}; expected KEY=VALUE")
    key = pair.split("=", 1)[0]
    hint = "Keys must start with an ASCII letter or underscore."
    match_token(key, _DART_DEFINE_KEY_RE, f"Invalid Flutter dart-define key {key!r}", hint)
    return pair


def validate_passthrough_args(
    args: Sequence[str], *, label: str, require_non_empty: bool = False
) -> list[str]:
    if isinstance(args, (str, bytes)) or not isinstance(args, Sequence):
        raise HostCheckError(f"{label} must be a sequence of string arguments")
    if require_non_empty and not args:
        raise HostCheckError(f"At least one argument is required for {label}")
    if len(args) > MAX_PASSTHROUGH_ARGS:
        raise HostCheckError(f"Too many arguments for {label} (max {MAX_PASSTHROUGH_ARGS})")
    cleaned: list[str] = []
    for item in args:
        if (
            not isinstance(item, str)
            or not item
            or len(item) > _MAX_PASSTHROUGH_ARG_LEN
            or has_control_chars(item)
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


def parse_bounded_ascii_int(
    token: str, *, min_val: int = 0, max_val: int = (1 << 63) - 1
) -> int | None:
    if not token or len(token) > 20 or not token.isascii() or not token.isdigit():
        return None
    val = int(token)
    return val if min_val <= val <= max_val else None


def validate_duration(value: str, label: str = "duration") -> str:
    hint = "Use a positive duration such as 30m, 2h, 1d, or seconds (e.g. 1800)."
    return match_token(value, _DURATION_RE, f"Invalid {label}: {value!r}", hint, strip=True)


def validate_translator_kv(key: str, value: str) -> tuple[str, str]:
    hint = "Translator keys must match X86SIM_A64_* (uppercase ASCII letters/digits/_)."
    match_token(key, _TRANSLATOR_KEY_RE, f"Invalid translator setting key {key!r}", hint)
    match_token(value, _TRANSLATOR_VAL_RE, f"Invalid translator setting value for {key}: {value!r}")
    return key, value


def validate_limit_kv(key: str, value: str) -> tuple[str, str]:
    validate_choice(
        key, VALID_LIMIT_KEYS, "Unsupported host limit key", hint_prefix="Allowed keys: "
    )
    match_token(value, _LIMIT_VALUE_RE, f"Invalid value for host limit {key}: {value!r}")
    return key, value


def _open_read_bounded(
    path: Path | str,
    max_bytes: int,
    *,
    dir_fd: int | None = None,
    require_reg: bool = False,
    loop: bool = True,
    raise_on_io_error: bool = False,
    raise_on_enoent: bool = False,
) -> bytes | None:
    fd = -1
    try:
        fd = os.open(path, O_REG_RO) if dir_fd is None else os.open(path, O_REG_RO, dir_fd=dir_fd)
        if require_reg and not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        if not loop:
            return os.read(fd, max_bytes)
        chunks: list[bytes] = []
        total = 0
        while total < max_bytes:
            chunk = os.read(fd, min(4096, max_bytes - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks)
    except OSError as exc:
        if raise_on_enoent and exc.errno in {errno.ENOENT, errno.ESRCH}:
            raise
        if raise_on_io_error and exc.errno not in {errno.ENOENT, errno.ESRCH}:
            raise
        return None
    finally:
        close_fds(fd)


def _read_bounded_sysfs_text(
    path: Path,
    *,
    max_bytes: int = 16384,
    raise_on_io_error: bool = False,
    raise_on_enoent: bool = False,
) -> str | None:
    raw = _open_read_bounded(
        path, max_bytes, raise_on_io_error=raise_on_io_error, raise_on_enoent=raise_on_enoent
    )
    return None if raw is None else raw.decode("utf-8", errors="replace").strip()


def check_json_nesting_depth(raw_text: str, *, max_depth: int = MAX_FREEZE_JSON_DEPTH) -> None:
    """Reject excessively nested JSON before parsing, deterministically across Python versions."""
    depth = 0
    in_string = escape = False
    for ch in raw_text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds maximum of {max_depth}")
        elif ch in "}]" and depth > 0:
            depth -= 1


def _valid_iso_ts(val: object) -> TypeGuard[str]:
    if not isinstance(val, str) or not val.strip() or has_control_chars(val):
        return False
    try:
        datetime.fromisoformat(val)
    except ValueError:
        return False
    return True


def _parse_opt_match(
    val: object, pattern: re.Pattern[str], *, lower: bool = False
) -> tuple[bool, str | None]:
    if val is None:
        return True, None
    if not isinstance(val, str) or not pattern.match(val):
        return False, None
    return True, val.lower() if lower else val


def _valid_doc_device(doc: Mapping[str, Any], expected_filename: str | None = None) -> str | None:
    device = doc.get("device")
    if not isinstance(device, str) or not _SAFE_NAME_RE.match(device):
        return None
    if expected_filename is not None and f"{device}.json" != expected_filename:
        return None
    return device


def is_thawed_tombstone(doc: Mapping[str, Any], *, expected_filename: str | None = None) -> bool:
    if not isinstance(doc, Mapping) or set(doc) != {"device", "thawed", "thawed_at"}:
        return False
    return (
        doc.get("thawed") is True
        and _valid_doc_device(doc, expected_filename) is not None
        and _valid_iso_ts(doc.get("thawed_at"))
    )


def thaw_intent_filename(device: str) -> str:
    return f".{device}{THAW_INTENT_SUFFIX}"


def thaw_intent_paths(freeze_dir: Path, device: str) -> tuple[Path, Path]:
    fname = thaw_intent_filename(device)
    return freeze_dir / fname, freeze_dir.parent / THAW_INTENT_FALLBACK_DIRNAME / fname


def intent_basename_from_filename(name: str) -> str | None:
    if not (name.startswith(".") and name.endswith(THAW_INTENT_SUFFIX)):
        return None
    stem = name[1 : -len(THAW_INTENT_SUFFIX)]
    return f"{stem}.json" if stem and _SAFE_NAME_RE.match(stem) else None


def thaw_repair_marker_filename(device: str) -> str:
    return f".{device}{THAW_REPAIR_SUFFIX}"


def thaw_repair_marker_paths(freeze_dir: Path, device: str) -> tuple[Path, Path]:
    fname = thaw_repair_marker_filename(device)
    return freeze_dir / fname, freeze_dir.parent / THAW_INTENT_FALLBACK_DIRNAME / fname


def hash_freeze_record_bytes(raw_bytes: bytes) -> str:
    return hashlib.sha256(raw_bytes).hexdigest()


def freeze_record_fingerprint(record: FrozenDeviceRecord) -> str:
    canonical = {
        "device": record.device,
        "method": record.method,
        "frozen_at": record.frozen_at,
        "cgroup_freeze_file": record.cgroup_freeze_file,
        "pids": [[p, st] for p, st in record.pids],
        "cgroup_dev": record.cgroup_dev,
        "cgroup_ino": record.cgroup_ino,
        "device_uuid": normalize_uuid(record.device_uuid),
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def read_regular_file_bytes_bounded(
    path: Path, *, max_bytes: int = MAX_FREEZE_STATE_BYTES
) -> bytes | None:
    try:
        return read_bounded_regular_bytes(path, max_bytes)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        if exc.errno == errno.EINVAL:
            raise IphoneBridgeError(f"Freeze record {path.name!r} is not a regular file") from exc
        if exc.errno == errno.EFBIG:
            raise IphoneBridgeError(
                f"Freeze record {path.name!r} exceeds maximum size of {max_bytes} bytes"
            ) from exc
        raise


def _parse_retained_intent_records(raw_retained: Any) -> tuple[dict[str, Any], ...] | None:
    if raw_retained is None:
        return ()
    if not isinstance(raw_retained, list) or len(raw_retained) > MAX_RETAINED_INTENT_GUARDS:
        return None
    allowed = {"device_uuid", "record_fingerprint", "record_sha256"}
    normalized: list[dict[str, Any]] = []
    for item in raw_retained:
        if not isinstance(item, Mapping) or not item or not set(item).issubset(allowed):
            return None
        ok_s, sha = _parse_opt_match(item.get("record_sha256"), _SHA256_HEX_RE)
        ok_f, fp = _parse_opt_match(item.get("record_fingerprint"), _SHA256_HEX_RE)
        ok_u, uid = _parse_opt_match(item.get("device_uuid"), _CANONICAL_UUID_RE, lower=True)
        if not (ok_s and ok_f and ok_u) or (sha is None and fp is None):
            return None
        normalized.append({"device_uuid": uid, "record_fingerprint": fp, "record_sha256": sha})
    return tuple(normalized)


def thaw_intent_guarded_entries(
    parsed: Mapping[str, Any],
) -> tuple[tuple[str | None, str | None, str | None], ...]:
    rows: list[Mapping[str, Any]] = [parsed]
    rows.extend(x for x in (parsed.get("retained_records") or ()) if isinstance(x, Mapping))
    return tuple(
        (r.get("record_fingerprint"), r.get("record_sha256"), r.get("device_uuid")) for r in rows
    )


def has_unreadable_thaw_intent_dir(freeze_dir: Path) -> bool:
    fallback_dir = freeze_dir.parent / THAW_INTENT_FALLBACK_DIRNAME
    try:
        if not stat.S_ISDIR(os.lstat(fallback_dir).st_mode):
            return True
        with os.scandir(fallback_dir) as entries:
            for _ in entries:
                pass
    except OSError as exc:
        return exc.errno not in {errno.ENOENT, errno.ENOTDIR}
    return False


def parse_thaw_intent(doc: Mapping[str, Any]) -> dict[str, Any] | None:
    required = {"device", "device_uuid", "record_sha256", "started_at", "state_filename"}
    if not isinstance(doc, Mapping) or not required.issubset(doc):
        return None
    if not set(doc).issubset(required | {"record_fingerprint", "retained_records"}):
        return None
    device = _valid_doc_device(doc)
    retained = _parse_retained_intent_records(doc.get("retained_records"))
    ok_fp, fp = _parse_opt_match(doc.get("record_fingerprint"), _SHA256_HEX_RE)
    ok_uid, uid = _parse_opt_match(doc.get("device_uuid"), _CANONICAL_UUID_RE, lower=True)
    sha, started = doc.get("record_sha256"), doc.get("started_at")
    if (
        device is None
        or retained is None
        or not (ok_fp and ok_uid)
        or doc.get("state_filename") != f"{device}.json"
        or not isinstance(sha, str)
        or not _SHA256_HEX_RE.match(sha)
        or not _valid_iso_ts(started)
    ):
        return None
    return {
        "device": device,
        "device_uuid": uid,
        "state_filename": f"{device}.json",
        "record_sha256": sha,
        "record_fingerprint": fp,
        "retained_records": retained,
        "started_at": started,
    }


def parse_thaw_repair_marker(doc: Mapping[str, Any]) -> dict[str, Any] | None:
    expected = {"device", "repaired_empty", "state_dev", "state_filename", "state_ino", "thawed_at"}
    if (
        not isinstance(doc, Mapping)
        or set(doc) != expected
        or doc.get("repaired_empty") is not True
    ):
        return None
    device = _valid_doc_device(doc)
    if (
        device is None
        or doc.get("state_filename") != f"{device}.json"
        or not _is_non_neg_int(doc.get("state_dev"))
        or not _is_non_neg_int(doc.get("state_ino"))
        or not _valid_iso_ts(doc.get("thawed_at"))
    ):
        return None
    return dict(doc)


def is_trusted_repaired_empty_record(freeze_dir: Path, state_file: Path) -> bool:
    name = state_file.name
    if not name.endswith(".json") or not _SAFE_NAME_RE.match(name[:-5]):
        return False
    try:
        st = os.lstat(state_file)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or st.st_size != 0:
        return False
    for marker_path in thaw_repair_marker_paths(freeze_dir, name[:-5]):
        parsed = parse_thaw_repair_marker(read_bounded_json_file(marker_path, max_bytes=4096))
        if (
            parsed is not None
            and parsed["state_filename"] == name
            and parsed["state_dev"] == st.st_dev
            and parsed["state_ino"] == st.st_ino
        ):
            return True
    return False


def decode_freeze_json(raw_bytes: bytes, *, max_depth: int = MAX_FREEZE_JSON_DEPTH) -> Any:
    raw_text = raw_bytes.decode("utf-8")
    check_json_nesting_depth(raw_text, max_depth=max_depth)
    return _strict_json_loads(raw_text)


def read_bounded_json_with_bytes(
    path: Path, *, max_bytes: int, raise_on_io_error: bool = False
) -> tuple[dict[str, Any], bytes | None]:
    try:
        raw_bytes = read_bounded_regular_bytes(path, max_bytes)
        parsed = decode_freeze_json(raw_bytes)
        return (parsed, raw_bytes) if isinstance(parsed, dict) else ({}, None)
    except OSError as exc:
        if raise_on_io_error and exc.errno == errno.EINVAL:
            raise IphoneBridgeError(f"Freeze record {path.name!r} is not a regular file") from exc
        if raise_on_io_error and exc.errno not in {errno.ENOENT, errno.ENOTDIR, errno.EFBIG}:
            raise
    except (ValueError, RecursionError):
        pass
    return {}, None


def read_bounded_json_file(
    path: Path, *, max_bytes: int, raise_on_io_error: bool = False
) -> dict[str, Any]:
    return read_bounded_json_with_bytes(
        path, max_bytes=max_bytes, raise_on_io_error=raise_on_io_error
    )[0]


def read_strict_freeze_json_with_bytes(
    path: Path, *, max_bytes: int
) -> tuple[dict[str, Any], bytes] | None:
    try:
        raw_bytes = read_regular_file_bytes_bounded(path, max_bytes=max_bytes)
        if raw_bytes is None:
            return None
        parsed = decode_freeze_json(raw_bytes)
    except OSError as exc:
        raise IphoneBridgeError(f"Cannot read freeze record {path.name!r}: {exc}") from exc
    except (ValueError, RecursionError) as exc:
        raise IphoneBridgeError(f"Invalid freeze record {path.name!r}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise IphoneBridgeError(f"Invalid freeze record {path.name!r}: expected JSON object")
    return parsed, raw_bytes


def read_strict_freeze_json_file(path: Path, *, max_bytes: int) -> dict[str, Any] | None:
    res = read_strict_freeze_json_with_bytes(path, max_bytes=max_bytes)
    return res[0] if res is not None else None


@contextlib.contextmanager
def dir_advisory_lock(directory: Path, lock_name: str) -> Iterator[None]:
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
    fd = -1
    try:
        try:
            directory.mkdir(parents=True, exist_ok=True)
            fd = open_locked(lock_path)
        except LockFileTypeError as exc:
            raise HostCheckError(f"Lock path is not a regular file: {lock_path}") from exc
        except OSError as exc:
            raise HostCheckError(f"Failed to acquire lock {lock_path}: {exc}") from exc
        depths[lock_key] = 1
        yield
    finally:
        depths.pop(lock_key, None)
        unlock_and_close(fd)


def _parse_pid_list(
    raw_pids: Any, *, require_non_empty: bool
) -> tuple[tuple[int, int], ...] | None:
    if raw_pids is None:
        return None if require_non_empty else ()
    if not isinstance(raw_pids, list) or (require_non_empty and not raw_pids):
        return None
    parsed: list[tuple[int, int]] = []
    for entry in raw_pids:
        if not isinstance(entry, dict):
            return None
        p, st = entry.get("pid"), entry.get("starttime")
        if not _valid_pid(p) or not _is_non_neg_int(st, max_val=MAX_STARTTIME_TICKS):
            return None
        parsed.append((p, st))
    return tuple(parsed)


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
        if self.thaw_recovery_needed:
            payload["thaw_recovery_needed"] = True
        return payload

    @classmethod
    def from_dict(cls, doc: Mapping[str, Any]) -> FrozenDeviceRecord | None:
        device, method, frozen_at = _valid_doc_device(doc), doc.get("method"), doc.get("frozen_at")
        if (
            device is None
            or not isinstance(method, str)
            or method not in {"cgroup_v2", "sigstop"}
            or not isinstance(frozen_at, str)
        ):
            return None
        raw_cg = doc.get("cgroup_freeze_file")
        cg_file = (
            raw_cg
            if isinstance(raw_cg, str)
            and raw_cg.startswith("/")
            and raw_cg.endswith("/cgroup.freeze")
            and ".." not in raw_cg
            and not has_control_chars(raw_cg)
            else None
        )
        raw_dev, raw_ino = doc.get("cgroup_dev"), doc.get("cgroup_ino")
        cg_dev, cg_ino = (
            (raw_dev, raw_ino)
            if _is_non_neg_int(raw_dev) and _is_non_neg_int(raw_ino)
            else (None, None)
        )
        if method == "cgroup_v2" and (cg_file is None or cg_dev is None or cg_ino is None):
            return None
        pids = _parse_pid_list(doc.get("pids"), require_non_empty=method == "sigstop")
        ok_uid, uid = _parse_opt_match(doc.get("device_uuid"), _CANONICAL_UUID_RE, lower=True)
        recovery = doc.get("thaw_recovery_needed", False)
        if pids is None or not ok_uid or not isinstance(recovery, bool):
            return None
        return cls(device, method, frozen_at, cg_file, pids, cg_dev, cg_ino, uid, recovery)


# ---------------------------------------------------------------------------
# Linux pidfd and procfs inspection
# ---------------------------------------------------------------------------


_SYS_PIDFD_SEND_SIGNAL = 424
_SYS_PIDFD_OPEN = 434
_UNIFIED_PIDFD_ARCHES = frozenset({"x86_64", "amd64", "aarch64", "arm64"})
_PIDFD_LIBC: Any | None = None
_PIDFD_LIBC_INITIALIZED = False
_PIDFD_LIBC_LOCK = threading.Lock()


def _load_linux_pidfd_libc() -> Any | None:
    global _PIDFD_LIBC, _PIDFD_LIBC_INITIALIZED
    if _PIDFD_LIBC_INITIALIZED:
        return _PIDFD_LIBC
    with _PIDFD_LIBC_LOCK:
        if not _PIDFD_LIBC_INITIALIZED:
            if sys.platform == "linux" and platform.machine().lower() in _UNIFIED_PIDFD_ARCHES:
                with contextlib.suppress(OSError):
                    import ctypes

                    libc = ctypes.CDLL(None, use_errno=True)
                    libc.syscall.restype = ctypes.c_long
                    _PIDFD_LIBC = libc
            _PIDFD_LIBC_INITIALIZED = True
        return _PIDFD_LIBC


def _linux_syscall(nr: int, *c_args: Any, unavailable_msg: str) -> int:
    libc = _load_linux_pidfd_libc()
    if libc is None:
        raise OSError(errno.ENOSYS, unavailable_msg)
    import ctypes

    ctypes.set_errno(0)
    rc = int(libc.syscall(ctypes.c_long(nr), *c_args))
    if rc < 0:
        err = ctypes.get_errno() or errno.ENOSYS
        raise OSError(err, os.strerror(err))
    return rc


def _pidfd_open(pid: int, flags: int = 0) -> int:
    native = getattr(os, "pidfd_open", None)
    if callable(native):
        return int(native(pid, flags))
    import ctypes

    return _linux_syscall(
        _SYS_PIDFD_OPEN,
        ctypes.c_int(int(pid)),
        ctypes.c_uint(int(flags)),
        unavailable_msg="pidfd_open is unavailable on this platform",
    )


def _pidfd_send_signal(pidfd: int, sig: int, flags: int = 0) -> None:
    native = getattr(signal, "pidfd_send_signal", None)
    if callable(native):
        native(pidfd, sig, None, flags) if flags else native(pidfd, sig)
        return
    import ctypes

    _linux_syscall(
        _SYS_PIDFD_SEND_SIGNAL,
        ctypes.c_int(int(pidfd)),
        ctypes.c_int(int(sig)),
        ctypes.c_void_p(0),
        ctypes.c_uint(int(flags)),
        unavailable_msg="pidfd_send_signal is unavailable on this platform",
    )


def read_pidfd_pid(
    pidfd: int, *, proc_root: Path | None = None, raise_on_io_error: bool = False
) -> int | None:
    fdinfo_path = (proc_root or _PROC_ROOT) / "self" / "fdinfo" / str(pidfd)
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
            parsed = parse_bounded_ascii_int(tok, min_val=1, max_val=MAX_LINUX_PID)
            if parsed is None and raise_on_io_error:
                raise OSError(errno.EIO, f"Malformed Pid field in {fdinfo_path}: {tok!r}")
            return parsed
    if raise_on_io_error:
        raise OSError(errno.EIO, f"Missing Pid field in {fdinfo_path}")
    return None


def open_verified_pidfd(
    pid: int, expected_uid: int, expected_starttime: int, *, proc_root: Path | None = None
) -> int | None:
    if not _valid_pid(pid):
        return None
    pidfd = -1
    try:
        try:
            pidfd = _pidfd_open(pid, 0)
        except ProcessLookupError:
            return None
        cur = read_proc_uid_state_and_starttime(pid, proc_root=proc_root, raise_on_io_error=True)
        if cur is not None and cur[1] in {"Z", "X"}:
            return None
        check_fdinfo = proc_root is None
        if not check_fdinfo and proc_root is not None:
            try:
                os.lstat(proc_root / "self" / "fdinfo" / str(pidfd))
                check_fdinfo = True
            except FileNotFoundError:
                check_fdinfo = False
        if cur is None:
            # Under hidepid, status/stat ENOENT can occur while alive; confirm exit via fdinfo.
            if not check_fdinfo:
                raise OSError(
                    errno.EIO,
                    f"Cannot confirm exit of PID {pid}: /proc/{pid}/status or stat missing and "
                    "pidfd fdinfo unavailable",
                )
            bound_pid = read_pidfd_pid(pidfd, proc_root=proc_root, raise_on_io_error=True)
            if bound_pid is None:
                return None
            raise OSError(
                errno.EIO,
                f"PID {pid} is still live via pidfd (Pid={bound_pid}) while "
                f"/proc/{pid}/status or stat is inaccessible",
            )
        if cur[0] != expected_uid or cur[2] != expected_starttime:
            return None
        if check_fdinfo and (
            read_pidfd_pid(pidfd, proc_root=proc_root, raise_on_io_error=True) != pid
        ):
            return None
        out_fd, pidfd = pidfd, -1
        return out_fd
    finally:
        close_fds(pidfd)


def _parse_status_uids(status_txt: str) -> list[int | None] | None:
    for line in status_txt.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()[1:5]
            return [
                parse_bounded_ascii_int(t, min_val=0, max_val=(1 << 32) - 1) for t in parts
            ] or None
    return None


def _parse_proc_uid_stat(status_txt: str, stat_txt: str, pid: int) -> tuple[int, str, int]:
    if not status_txt or not stat_txt:
        raise OSError(errno.EIO, f"Empty procfs status or stat for PID {pid}")
    uids = _parse_status_uids(status_txt)
    if not uids or uids[0] is None:
        raise OSError(errno.EIO, f"Missing or malformed Uid field in /proc/{pid}/status")
    rparen = stat_txt.rfind(")")
    if rparen < 0:
        raise OSError(errno.EIO, f"Malformed /proc/{pid}/stat (missing closing parenthesis)")
    after = stat_txt[rparen + 1 :].split()
    if len(after) < 20:
        raise OSError(errno.EIO, f"Truncated /proc/{pid}/stat for PID {pid}")
    state_char = after[0]
    if len(state_char) != 1 or not state_char.isascii() or not state_char.isalpha():
        raise OSError(errno.EIO, f"Malformed state field in /proc/{pid}/stat")
    start_ticks = parse_bounded_ascii_int(after[19], min_val=0, max_val=MAX_STARTTIME_TICKS)
    if start_ticks is None:
        raise OSError(errno.EIO, f"Malformed starttime field in /proc/{pid}/stat")
    return uids[0], state_char, start_ticks


def read_proc_uid_state_and_starttime(
    pid: int, *, proc_root: Path | None = None, raise_on_io_error: bool = False
) -> tuple[int, str, int] | None:
    if not _valid_pid(pid):
        return None
    pdir = (proc_root or _PROC_ROOT) / str(pid)
    status_txt = _read_bounded_sysfs_text(
        pdir / "status", max_bytes=8192, raise_on_io_error=raise_on_io_error
    )
    stat_txt = _read_bounded_sysfs_text(
        pdir / "stat", max_bytes=4096, raise_on_io_error=raise_on_io_error
    )
    if status_txt is None or stat_txt is None:
        return None
    try:
        return _parse_proc_uid_stat(status_txt, stat_txt, pid)
    except OSError:
        if raise_on_io_error:
            raise
        return None


def _read_proc_uid_and_starttime(
    pid: int, *, proc_root: Path | None = None, raise_on_io_error: bool = False
) -> tuple[int, int] | None:
    info = read_proc_uid_state_and_starttime(
        pid, proc_root=proc_root, raise_on_io_error=raise_on_io_error
    )
    return None if info is None or info[1] in {"Z", "X"} else (info[0], info[2])


def _is_dead_process(pid: int, root: Path) -> bool:
    info = read_proc_uid_state_and_starttime(pid, proc_root=root)
    return (info is not None and info[1] in {"Z", "X"}) or _probe_pid_liveness_independent(
        pid
    ) == "exited"


def process_has_exited(pid: int, proc_root: Path | None) -> bool:
    """True only when the kernel confirms every thread ended and procfs shows nothing running."""
    try:
        pidfd = _pidfd_open(pid, 0)
    except ProcessLookupError:
        pass
    except OSError:
        info = read_proc_uid_state_and_starttime(pid, proc_root=proc_root)
        try:
            threads = os.listdir((proc_root or _PROC_ROOT) / str(pid) / "task")
        except OSError:
            return False
        return info is not None and info[1] == "Z" and threads == [str(pid)]
    else:
        try:
            poller = select.poll()
            poller.register(pidfd, select.POLLIN)
            if not poller.poll(0):
                return False
        finally:
            os.close(pidfd)
    info = read_proc_uid_state_and_starttime(pid, proc_root=proc_root)
    return info is None or info[1] in {"Z", "X"}


def _is_verified_foreign_uid(pid: int, my_uid: int, *, proc_root: Path | None = None) -> bool:
    if not _valid_pid(pid):
        return False
    try:
        txt = _read_bounded_sysfs_text(
            (proc_root or _PROC_ROOT) / str(pid) / "status", max_bytes=8192
        )
    except OSError:
        return False
    uids = _parse_status_uids(txt) if txt else None
    return uids is not None and all(v is not None and v != my_uid for v in uids)


def _read_proc_cmdline_args(
    pid: int,
    *,
    proc_root: Path | None = None,
    raise_on_io_error: bool = False,
    raise_on_enoent: bool = False,
) -> list[str]:
    if not _valid_pid(pid):
        return []
    raw = _open_read_bounded(
        (proc_root or _PROC_ROOT) / str(pid) / "cmdline",
        16384,
        loop=False,
        raise_on_io_error=raise_on_io_error,
        raise_on_enoent=raise_on_enoent,
    )
    return [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p] if raw else []


def _probe_pid_liveness_independent(
    pid: int,
) -> Literal["exited", "live", "permission_denied", "unknown"]:
    if not _valid_pid(pid):
        return "unknown"
    try:
        os.kill(pid, 0)
    except OSError as exc:
        if isinstance(exc, ProcessLookupError) or exc.errno == errno.ESRCH:
            return "exited"
        if isinstance(exc, PermissionError) or exc.errno in {errno.EPERM, errno.EACCES}:
            return "permission_denied"
        return "unknown"
    return "live"


def read_proc_cgroup_v2_relpath(
    pid: int, *, proc_root: Path | None = None, raise_on_io_error: bool = False
) -> str | None:
    if not _valid_pid(pid):
        return None
    txt = _read_bounded_sysfs_text(
        (proc_root or _PROC_ROOT) / str(pid) / "cgroup",
        max_bytes=4096,
        raise_on_io_error=raise_on_io_error,
    )
    for line in (txt or "").splitlines():
        if line.startswith("0::"):
            rel = line[3:].strip()
            if rel.startswith("/") and ".." not in rel and not has_control_chars(rel):
                return rel
    return None


def _is_appimage_executable(argv0: str, exe_target: str = "") -> bool:
    return any(
        Path(c.removesuffix(" (deleted)").lower()).name.endswith(".appimage")
        for c in (exe_target, argv0)
        if c
    )


def _is_x86sim_runtime_executable(argv0: str, exe_target: str = "") -> bool:
    if _is_appimage_executable(argv0, exe_target):
        return False
    for c in (exe_target, argv0):
        if not c:
            continue
        low = c.lower()
        base = Path(low).name
        if (
            base in {"x86sim", "mtlvk", "darling", "simhost", "launchd_sim"}
            or base.startswith("x86sim-")
            or any(seg in low for seg in ("/x86sim/", "/runtimeroot/", "/darling-prefix/"))
        ):
            return True
    return False


def _pid_belongs_to_x86sim_device(
    args: Sequence[str], device_name: str, *, exe_target: str = "", from_device_ps: bool = False
) -> bool:
    if not args or _is_appimage_executable(args[0], exe_target):
        return False
    marker = re.compile(
        rf"(?:^|[/\s=])(?:device|run)-a64-{re.escape(device_name)}(?=$|[/\s:])", re.IGNORECASE
    )
    cmdline = " ".join(args)
    if marker.search(cmdline):
        return from_device_ps or _is_x86sim_runtime_executable(args[0], exe_target)
    return (
        from_device_ps
        and _is_x86sim_runtime_executable(args[0], exe_target)
        and "/runtimeroot/" in cmdline.lower()
    )


def _read_proc_environ(
    pid: int, *, proc_root: Path | None = None, raise_on_io_error: bool = False
) -> dict[str, str]:
    if not _valid_pid(pid):
        return {}
    raw = _open_read_bounded(
        (proc_root or _PROC_ROOT) / str(pid) / "environ",
        65536,
        loop=False,
        raise_on_io_error=raise_on_io_error,
        raise_on_enoent=raise_on_io_error,
    )
    if not raw:
        return {}
    out: dict[str, str] = {}
    for item in raw.split(b"\x00"):
        if b"=" in item:
            k_b, v_b = item.split(b"=", 1)
            key = k_b.decode("utf-8", errors="replace").strip()
            if key in _PROC_UUID_ENV_KEYS:
                out[key] = v_b.decode("utf-8", errors="replace").strip()
    return out


def snapshot_proc_starttimes(
    *, proc_root: Path | None = None, uid: int | None = None
) -> dict[int, int]:
    root = proc_root or _PROC_ROOT
    my_uid = os.geteuid() if uid is None else uid
    excluded = {1, os.getpid(), os.getppid()}
    out: dict[int, int] = {}
    try:
        entries = list(root.iterdir())
    except OSError:
        return out
    for entry in entries:
        pid = parse_bounded_ascii_int(entry.name, min_val=2, max_val=MAX_LINUX_PID)
        if pid is not None and pid not in excluded:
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
    target = expected_uuid.strip().lower()
    resolved_env = env_map if env_map is not None else _read_proc_environ(pid, proc_root=proc_root)
    observed: set[str] = set()
    for val in resolved_env.values():
        if _CANONICAL_UUID_RE.match(val):
            observed.add(val.lower())
        else:
            observed.update(m.lower() for m in _EMBEDDED_UUID_RE.findall(val))
    for arg in args:
        observed.update(m.lower() for m in _EMBEDDED_UUID_RE.findall(arg))
    if observed:
        return "mismatch" if any(u != target for u in observed) else "match"
    if ps_uuid_bound_pids and starttime is not None and ps_uuid_bound_pids.get(pid) == starttime:
        return "match"
    return "unknown"


# ---------------------------------------------------------------------------
# Process discovery and UUID scope verification
# ---------------------------------------------------------------------------


def _is_x86sim_instance_cgroup_relpath(relpath: str | None, device_name: str) -> bool:
    if not relpath or not relpath.startswith("/"):
        return False
    parts = [p for p in relpath.split("/") if p]
    if not parts:
        return False
    return _cgroup_leaf_matches_device(parts[-1], device_name) or (
        len(parts) >= 2
        and parts[-2].lower() == "x86sim.slice"
        and bool(_X86SIM_INSTANCE_SCOPE_RE.match(parts[-1]))
    )


def _uuid_refusal(device_name: str, detail: str) -> _FreezeIdentityMismatchError:
    return _FreezeIdentityMismatchError(f"Refusing UUID-bound freeze for {device_name!r}: {detail}")


def verify_pids_uuid_binding(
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
    """Verify every PID is bound to ``expected_uuid`` directly or via a dedicated scope."""
    if not pids:
        return frozenset()
    root = proc_root or _PROC_ROOT
    bind_fn = pid_uuid_binding_fn or _pid_uuid_binding

    def _call_bind(
        fn: Callable[..., Literal["match", "mismatch", "unknown"]],
        pid: int,
        args: Sequence[str],
        st: int,
        env_map: Mapping[str, str] | None = None,
    ) -> Literal["match", "mismatch", "unknown"]:
        kw: dict[str, Any] = {
            "expected_uuid": expected_uuid,
            "starttime": st,
            "ps_uuid_bound_pids": ps_uuid_bound_pids,
            "proc_root": root,
        }
        if env_map is not None:
            kw["env_map"] = env_map
        return fn(pid, args, **kw)

    direct_status: dict[int, Literal["match", "unknown"]] = {}
    unknown_pids: list[int] = []
    for pid, starttime in pids:
        cmd_args = (
            cmdline_by_pid[pid]
            if cmdline_by_pid is not None and pid in cmdline_by_pid
            else _read_proc_cmdline_args(pid, proc_root=root)
        )
        status = _call_bind(bind_fn, pid, cmd_args, starttime)
        if status == "mismatch":
            raise _uuid_refusal(
                device_name,
                f"PID {pid} cannot be verified for UUID {expected_uuid!r} (status={status}).",
            )
        direct_status[pid] = status
        if status == "unknown":
            unknown_pids.append(pid)

    if not unknown_pids and not resolve_scopes:
        return frozenset()

    candidate_scopes = {
        cg_rel
        for pid, status in direct_status.items()
        if status == "match"
        and (cg_rel := read_proc_cgroup_v2_relpath(pid, proc_root=root)) is not None
        and _is_x86sim_instance_cgroup_relpath(cg_rel, device_name)
    }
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
            spid = parse_bounded_ascii_int(entry.name, min_val=2, max_val=MAX_LINUX_PID)
            if spid is None:
                continue
            try:
                spid_cg = read_proc_cgroup_v2_relpath(spid, proc_root=root, raise_on_io_error=True)
            except OSError:
                spid_cg = None
            if spid_cg is None:
                if not _is_dead_process(spid, root):
                    verified_scopes.clear()
                    break
                continue
            if spid_cg not in verified_scopes:
                continue
            try:
                sinfo = _read_proc_uid_and_starttime(spid, proc_root=root, raise_on_io_error=True)
                if sinfo is None:
                    raise OSError(errno.ENOENT, "missing status/stat")
                if sinfo[0] != my_uid:
                    verified_scopes.discard(spid_cg)
                    continue
                sargs = _read_proc_cmdline_args(
                    spid, proc_root=root, raise_on_io_error=True, raise_on_enoent=True
                )
                senv = _read_proc_environ(spid, proc_root=root, raise_on_io_error=True)
            except OSError:
                if not _is_dead_process(spid, root):
                    verified_scopes.discard(spid_cg)
                continue
            sstatus = _call_bind(_pid_uuid_binding, spid, sargs, sinfo[1], env_map=senv)
            if sstatus != "mismatch" and bind_fn is not _pid_uuid_binding:
                sstatus = _call_bind(bind_fn, spid, sargs, sinfo[1])
            if sstatus == "mismatch":
                verified_scopes.discard(spid_cg)
            elif sstatus == "match":
                scopes_with_live_match.add(spid_cg)
        verified_scopes &= scopes_with_live_match

    if resolve_scopes and candidate_scopes - verified_scopes:
        raise _uuid_refusal(
            device_name, "cannot verify dedicated scope membership for runtime helpers."
        )
    for pid in unknown_pids:
        if process_has_exited(pid, root):
            continue
        if read_proc_cgroup_v2_relpath(pid, proc_root=root) not in verified_scopes:
            raise _uuid_refusal(
                device_name,
                f"PID {pid} cannot be verified for UUID {expected_uuid!r} (status=unknown).",
            )
    return frozenset(verified_scopes)


def discover_stopped_parent_children(
    parents: Sequence[tuple[int, int]], *, proc_root: Path | None, expected_uuid: str | None
) -> list[tuple[int, int]]:
    """Include newly forked guest processes with no x86sim marker in their command line."""
    root = proc_root or _PROC_ROOT
    uid = os.geteuid()
    excluded = {os.getpid(), os.getppid()}
    found: set[tuple[int, int]] = set()
    for pid, ticks in parents:
        before = read_proc_uid_state_and_starttime(pid, proc_root=root, raise_on_io_error=True)
        if before is None or before[0] != uid or before[2] != ticks or before[1] not in {"T", "t"}:
            continue
        try:
            tasks = list((root / str(pid) / "task").iterdir())
        except FileNotFoundError:
            continue
        candidates: set[tuple[int, int]] = set()
        for task in tasks:
            if not (task.name.isascii() and task.name.isdecimal()):
                continue
            raw = _read_bounded_sysfs_text(
                task / "children", max_bytes=MAX_FREEZE_STATE_BYTES + 1, raise_on_io_error=True
            )
            if not raw:
                continue
            if len(raw) > MAX_FREEZE_STATE_BYTES:
                raise _FreezeIdentityMismatchError("Too many child processes during thaw rollback")
            for token in raw.split():
                child = parse_bounded_ascii_int(token, min_val=2, max_val=MAX_LINUX_PID)
                if child is None or child in excluded:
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
                if expected_uuid is not None:
                    cargs = _read_proc_cmdline_args(child, proc_root=root)
                    if (
                        _pid_uuid_binding(child, cargs, expected_uuid=expected_uuid, proc_root=root)
                        == "mismatch"
                    ):
                        raise _FreezeIdentityMismatchError(
                            "Child UUID changed during thaw rollback"
                        )
                candidates.add((child, identity[1]))
        if candidates:
            if before != read_proc_uid_state_and_starttime(
                pid, proc_root=root, raise_on_io_error=True
            ):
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
    root = proc_root or _PROC_ROOT
    my_uid = os.geteuid()
    excluded = {1, os.getpid(), os.getppid()}
    strict = expected_uuid is not None
    found: dict[int, int] = {}
    cmdline_by_pid: dict[int, list[str]] = {}
    deferred_helpers: dict[int, int] = {}
    unread_candidates: set[int] = set()

    def _read_exe(p: int) -> str:
        try:
            return os.readlink(root / str(p) / "exe")
        except OSError:
            return ""

    def _skippable(p: int) -> bool:
        return _is_dead_process(p, root) or _is_verified_foreign_uid(p, my_uid, proc_root=root)

    def _checked_read(p: int, kind: str, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except OSError as exc:
            if _skippable(p):
                return None
            raise _uuid_refusal(
                device_name, f"PID {p} {kind} could not be inspected ({exc})."
            ) from exc

    def _read_info(p: int) -> tuple[int, int] | None:
        info: tuple[int, int] | None = _checked_read(
            p,
            "status/stat",
            lambda: _read_proc_uid_and_starttime(p, proc_root=root, raise_on_io_error=strict),
        )
        if info is None and strict and not _skippable(p):
            raise _uuid_refusal(
                device_name,
                f"PID {p} status/stat unavailable in procfs without confirmed exit or foreign UID.",
            )
        return info

    def _read_cmdline(p: int) -> list[str] | None:
        return _checked_read(
            p,
            "cmdline",
            lambda: _read_proc_cmdline_args(
                p, proc_root=root, raise_on_io_error=strict, raise_on_enoent=strict
            ),
        )

    def _bind(
        p: int, cmd_args: list[str], starttime: int
    ) -> Literal["match", "mismatch", "unknown"]:
        return _pid_uuid_binding(
            p,
            cmd_args,
            expected_uuid=expected_uuid or "",
            starttime=starttime,
            ps_uuid_bound_pids=ps_uuid_bound_pids,
            proc_root=root,
        )

    def _record_candidate(p: int, cmd_args: list[str], starttime: int) -> None:
        if expected_uuid is not None and (status := _bind(p, cmd_args, starttime)) == "mismatch":
            raise _uuid_refusal(
                device_name,
                f"PID {p} cannot be verified for UUID {expected_uuid!r} (status={status}).",
            )
        found[p] = starttime
        cmdline_by_pid[p] = cmd_args

    def _iter_proc_entries() -> Iterator[Path]:
        seen: set[str] = set()
        try:
            for listing in range(1, _MAX_PROC_LISTINGS + 1):
                fresh = [e for e in root.iterdir() if e.name not in seen]
                if not fresh:
                    return
                seen.update(e.name for e in fresh)
                unread_candidates.clear()
                yield from fresh
                if listing >= 10 and not unread_candidates:
                    return
        except OSError as exc:
            if strict:
                raise _uuid_refusal(
                    device_name, f"procfs directory {root} could not be scanned ({exc})."
                ) from exc
        if strict and unread_candidates:
            raise _uuid_refusal(
                device_name, "its processes kept ending before they could be checked."
            )

    for pid in ps_pids:
        if not _valid_pid(pid) or pid in excluded:
            continue
        info = _read_info(pid)
        if info is None or info[0] != my_uid or (args := _read_cmdline(pid)) is None:
            continue
        exe = _read_exe(pid)
        if _is_appimage_executable(args[0] if args else "", exe):
            continue
        if strict:
            _record_candidate(pid, args, info[1])
        elif _pid_belongs_to_x86sim_device(args, device_name, exe_target=exe, from_device_ps=True):
            found[pid] = info[1]

    for entry in _iter_proc_entries():
        spid = parse_bounded_ascii_int(entry.name, min_val=2, max_val=MAX_LINUX_PID)
        if (
            spid is None
            or spid in excluded
            or spid in found
            or (args := _read_cmdline(spid)) is None
        ):
            continue
        exe, argv0 = _read_exe(spid), args[0] if args else ""
        if _is_appimage_executable(argv0, exe):
            continue
        matches_name = _pid_belongs_to_x86sim_device(args, device_name, exe_target=exe)
        is_helper = _is_x86sim_runtime_executable(argv0, exe)
        in_ps = bool(ps_uuid_bound_pids and spid in ps_uuid_bound_pids)
        if not matches_name and (not strict or not (is_helper or in_ps)):
            continue
        unread_candidates.add(spid)
        if (info := _read_info(spid)) is None:
            continue
        unread_candidates.discard(spid)
        if info[0] != my_uid:
            continue
        if not matches_name and expected_uuid is not None:
            h_status = _bind(spid, args, info[1])
            if h_status != "match":
                if in_ps:
                    raise _uuid_refusal(
                        device_name,
                        f"PID {spid} cannot be verified for UUID {expected_uuid!r} "
                        f"(status={h_status}).",
                    )
                if h_status == "unknown" and is_helper:
                    deferred_helpers[spid] = info[1]
                continue
            found[spid] = info[1]
            cmdline_by_pid[spid] = args
            continue
        _record_candidate(spid, args, info[1])

    result = sorted(found.items())
    if expected_uuid is not None and result:
        verified_scopes = verify_pids_uuid_binding(
            result,
            device_name=device_name,
            expected_uuid=expected_uuid,
            ps_uuid_bound_pids=ps_uuid_bound_pids,
            proc_root=root,
            cmdline_by_pid=cmdline_by_pid,
            resolve_scopes=bool(deferred_helpers),
        )
        if verified_scopes and deferred_helpers:
            for hpid, hst in deferred_helpers.items():
                if (
                    hpid not in found
                    and read_proc_cgroup_v2_relpath(hpid, proc_root=root) in verified_scopes
                ):
                    found[hpid] = hst
            result = sorted(found.items())
    return result


# ---------------------------------------------------------------------------
# Cgroup v2 freeze handles, membership verification, and atomic freeze writes
# ---------------------------------------------------------------------------


def _cgroup_leaf_matches_device(leaf_name: str, device_name: str) -> bool:
    leaf, dev = leaf_name.lower(), device_name.lower()
    return any(
        leaf in {tok, f"{tok}.scope", f"{tok}.service"}
        for tok in (f"x86sim-{dev}", f"device-a64-{dev}")
    )


class _FreezeIdentityMismatchError(IphoneBridgeError):
    """Raised when a UUID-pinned freeze rejects a missing, mismatched, or unbound target."""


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


def _verify_cgroup_procs_isolated(
    cur_fd: int, leaf_dir_name: str, allowed_pids: frozenset[int]
) -> None:
    for child_name in os.listdir(cur_fd):
        if stat.S_ISDIR(os.lstat(child_name, dir_fd=cur_fd).st_mode):
            raise IphoneBridgeError(
                f"Refusing to freeze cgroup {leaf_dir_name!r}: "
                f"contains child sub-cgroup {child_name!r}"
            )
    max_procs_bytes = 65536
    raw_bytes = _open_read_bounded(
        "cgroup.procs",
        max_procs_bytes + 1,
        dir_fd=cur_fd,
        require_reg=True,
        raise_on_io_error=True,
        raise_on_enoent=True,
    )
    if raw_bytes is None:
        raise IphoneBridgeError("cgroup.procs is not a regular file")
    if len(raw_bytes) > max_procs_bytes:
        raise IphoneBridgeError(
            f"Refusing to freeze cgroup {leaf_dir_name!r}: "
            f"cgroup.procs exceeded {max_procs_bytes} bytes"
        )
    forbidden = {1, os.getpid(), os.getppid()}
    seen_allowed = False
    for line in raw_bytes.decode("utf-8", errors="replace").splitlines():
        if not (tok := line.strip()):
            continue
        cg_pid = parse_bounded_ascii_int(tok, min_val=1, max_val=MAX_LINUX_PID)
        if cg_pid is None or cg_pid in forbidden or cg_pid not in allowed_pids:
            raise IphoneBridgeError(
                f"Refusing to freeze cgroup {leaf_dir_name!r}: contains non-device PID {tok!r}"
            )
        seen_allowed = True
    if not seen_allowed:
        raise IphoneBridgeError(
            f"Refusing to freeze cgroup {leaf_dir_name!r}: cgroup.procs is empty"
        )


def _open_dedicated_cgroup_handles(
    freeze_file: Path,
    device_name: str,
    *,
    cgroup_root: Path | None = None,
    open_mode: int = os.O_WRONLY,
    allowed_pids: frozenset[int] | None = None,
    expected_identity: tuple[int, int] | None = None,
) -> tuple[int, int, int, int]:
    """Validate and open ``(freeze_fd, cg_dir_fd, st_dev, st_ino)`` via zero-symlink traversal."""
    raw = str(freeze_file)
    if not raw.startswith("/") or ".." in freeze_file.parts or has_control_chars(raw):
        raise IphoneBridgeError(f"Refusing invalid cgroup.freeze path: {freeze_file}")
    if freeze_file.name != "cgroup.freeze":
        raise IphoneBridgeError(f"Refusing non-cgroup.freeze path: {freeze_file}")
    cg_root = cgroup_root or _SYS_CGROUP_ROOT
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
    if len(rel_parts) < 2 or rel_parts[-1] != "cgroup.freeze":
        raise IphoneBridgeError(f"Refusing top-level cgroup.freeze path: {freeze_file}")
    leaf_dir_name = rel_parts[-2]
    if not _cgroup_leaf_matches_device(leaf_dir_name, device_name):
        raise IphoneBridgeError(
            f"Refusing shared/non-device cgroup leaf {leaf_dir_name!r} for device {device_name!r}"
        )

    cur_fd = next_fd = file_fd = -1
    try:
        cur_fd = os.open(resolved_root, os.O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        for part in rel_parts[:-1]:
            if not part or part in {".", ".."} or "/" in part:
                raise IphoneBridgeError(f"Invalid cgroup path component: {part!r}")
            next_fd = os.open(part, O_DIR_RO, dir_fd=cur_fd)
            prev_fd, cur_fd, next_fd = cur_fd, next_fd, -1
            os.close(prev_fd)

        cg_st = os.fstat(cur_fd)
        if expected_identity is not None and (cg_st.st_dev, cg_st.st_ino) != expected_identity:
            raise _CgroupGoneError(
                f"Recorded cgroup {freeze_file.parent} identity changed "
                f"(expected {expected_identity}, found {(cg_st.st_dev, cg_st.st_ino)})"
            )
        if allowed_pids is not None:
            _verify_cgroup_procs_isolated(cur_fd, leaf_dir_name, allowed_pids)

        flags = open_mode | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC
        file_fd = os.open("cgroup.freeze", flags, dir_fd=cur_fd)
        if not stat.S_ISREG(os.fstat(file_fd).st_mode):
            raise IphoneBridgeError(f"cgroup.freeze is not a regular file: {freeze_file}")
        out_file_fd, file_fd = file_fd, -1
        out_dir_fd, cur_fd = cur_fd, -1
        return out_file_fd, out_dir_fd, cg_st.st_dev, cg_st.st_ino
    except IphoneBridgeError:
        raise
    except OSError as exc:
        if isinstance(exc, FileNotFoundError) or exc.errno == errno.ENOENT:
            raise _CgroupGoneError(f"cgroup.freeze no longer exists: {freeze_file}") from exc
        raise IphoneBridgeError(
            f"Failed to open dedicated cgroup.freeze {freeze_file}: {exc}"
        ) from exc
    finally:
        close_fds(file_fd, next_fd, cur_fd)


def _open_dedicated_cgroup_freeze_fd(
    freeze_file: Path,
    device_name: str,
    *,
    cgroup_root: Path | None = None,
    open_mode: int = os.O_WRONLY,
    allowed_pids: frozenset[int] | None = None,
) -> int:
    freeze_fd, dir_fd, _dev, _ino = _open_dedicated_cgroup_handles(
        freeze_file,
        device_name,
        cgroup_root=cgroup_root,
        open_mode=open_mode,
        allowed_pids=allowed_pids,
    )
    close_fds(dir_fd)
    return freeze_fd


def read_cgroup_events_frozen(cg_dir_fd: int) -> bool | None:
    raw = _open_read_bounded("cgroup.events", 4096, dir_fd=cg_dir_fd, require_reg=True, loop=False)
    if raw is None:
        return None
    for line in raw.decode("utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == "frozen" and parts[1] in {"0", "1"}:
            return parts[1] == "1"
    return None


def _wait_cgroup_frozen(cg_dir_fd: int, *, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + max(0.05, timeout)
    while True:
        if read_cgroup_events_frozen(cg_dir_fd) is True:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.02)


def find_dedicated_cgroup_freeze_file(
    pids: Sequence[tuple[int, int]],
    device_name: str,
    *,
    proc_root: Path | None = None,
    cgroup_root: Path | None = None,
) -> Path | None:
    if not pids:
        return None
    p_root, cg_root = proc_root or _PROC_ROOT, cgroup_root or _SYS_CGROUP_ROOT
    rels = {read_proc_cgroup_v2_relpath(pid, proc_root=p_root) for pid, _ in pids}
    if len(rels) != 1:
        return None
    rel = next(iter(rels))
    if rel is None:
        return None
    try:
        resolved_root = cg_root.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    candidate = resolved_root / rel.lstrip("/") / "cgroup.freeze"
    fd = -1
    try:
        fd = _open_dedicated_cgroup_freeze_fd(
            candidate,
            device_name,
            cgroup_root=resolved_root,
            open_mode=os.O_WRONLY,
            allowed_pids=frozenset(p for p, _ in pids),
        )
        return candidate
    except IphoneBridgeError:
        return None
    finally:
        close_fds(fd)


def verify_cgroup_frozen_membership(
    freeze_file: Path,
    device_name: str,
    *,
    allowed_pids: frozenset[int],
    post_pids: Sequence[tuple[int, int]],
    expected_identity: tuple[int, int] | None = None,
    proc_root: Path | None = None,
    cgroup_root: Path | None = None,
) -> None:
    cg_root = cgroup_root or _SYS_CGROUP_ROOT
    prefix = f"Refusing pinned freeze for native device {device_name!r}: "
    try:
        rel = freeze_file.parent.relative_to(cg_root.resolve(strict=True))
        expected_rel = "/" + "/".join(rel.parts)
    except (OSError, RuntimeError, ValueError) as exc:
        raise _FreezeIdentityMismatchError(
            f"{prefix}could not resolve frozen cgroup path ({exc})."
        ) from exc
    try:
        cg_fd, cg_dir_fd, _dev, _ino = _open_dedicated_cgroup_handles(
            freeze_file,
            device_name,
            cgroup_root=cg_root,
            open_mode=os.O_RDONLY,
            allowed_pids=allowed_pids,
            expected_identity=expected_identity,
        )
    except SimboxError as exc:
        raise _FreezeIdentityMismatchError(
            f"{prefix}post-freeze cgroup verification failed ({exc})."
        ) from exc
    try:
        if read_cgroup_events_frozen(cg_dir_fd) is not True:
            raise _FreezeIdentityMismatchError(
                f"{prefix}cgroup {freeze_file.parent} is no longer in frozen=1 state."
            )
    finally:
        close_fds(cg_fd, cg_dir_fd)
    for cand_pid, _ in post_pids:
        cand_rel = read_proc_cgroup_v2_relpath(cand_pid, proc_root=proc_root)
        if cand_rel != expected_rel and not process_has_exited(cand_pid, proc_root):
            raise _FreezeIdentityMismatchError(
                f"{prefix}post-freeze PID {cand_pid} moved out of frozen cgroup "
                f"{expected_rel!r} (observed={cand_rel!r})."
            )


# ---------------------------------------------------------------------------
# SIGINT deferral and exclusive descriptor-drain cleanup
# ---------------------------------------------------------------------------


_SIGINT_DEFER_DEPTH = 0
_SIGINT_DEFER_PENDING = False
_SIGINT_DEFER_PREV_HANDLER: Any = None
_SIGINT_DEFER_SHOULD_UNBLOCK = False


def _record_deferred_sigint(_signum: int, _frame: Any) -> None:
    global _SIGINT_DEFER_PENDING
    _SIGINT_DEFER_PENDING = True


def _restore_sigint(
    prev_handler: Any, *, should_unblock: bool, restore_handler: bool, suppress_raise: bool
) -> None:
    global _SIGINT_DEFER_PENDING
    pending = False
    try:
        if should_unblock and hasattr(signal, "pthread_sigmask"):
            with contextlib.suppress(OSError, ValueError):
                signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT})
        pending = _SIGINT_DEFER_PENDING
        _SIGINT_DEFER_PENDING = False
    finally:
        if restore_handler:
            with contextlib.suppress(OSError, ValueError):
                signal.signal(signal.SIGINT, prev_handler)
    if _SIGINT_DEFER_PENDING:
        pending = True
        _SIGINT_DEFER_PENDING = False
    if pending:
        if should_unblock or not callable(prev_handler):
            if suppress_raise:
                with contextlib.suppress(OSError, ValueError):
                    signal.raise_signal(signal.SIGINT)
            else:
                signal.raise_signal(signal.SIGINT)
        else:
            prev_handler(signal.SIGINT, None)


@contextlib.contextmanager
def _defer_sigint_core() -> Iterator[None]:
    """Defer ``SIGINT`` across a short descriptor-open/close and ownership-update section."""
    global _SIGINT_DEFER_DEPTH, _SIGINT_DEFER_PENDING
    global _SIGINT_DEFER_PREV_HANDLER, _SIGINT_DEFER_SHOULD_UNBLOCK

    if threading.current_thread() is threading.main_thread():
        if _SIGINT_DEFER_DEPTH == 0:
            prev_handler: Any = None
            installed = should_unblock = False
            try:
                _SIGINT_DEFER_PENDING = False
                if callable(signal.getsignal(signal.SIGINT)):
                    prev_handler = signal.signal(signal.SIGINT, _record_deferred_sigint)
                    installed = True
                if hasattr(signal, "pthread_sigmask"):
                    with contextlib.suppress(OSError, ValueError):
                        should_unblock = signal.SIGINT not in signal.pthread_sigmask(
                            signal.SIG_BLOCK, {signal.SIGINT}
                        )
            except BaseException:
                _restore_sigint(
                    prev_handler,
                    should_unblock=should_unblock,
                    restore_handler=installed,
                    suppress_raise=True,
                )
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
                _restore_sigint(
                    prev,
                    should_unblock=unblock,
                    restore_handler=prev is not None,
                    suppress_raise=False,
                )
        return

    if not hasattr(signal, "pthread_sigmask"):
        yield
        return
    try:
        should_unblock = signal.SIGINT not in signal.pthread_sigmask(
            signal.SIG_BLOCK, {signal.SIGINT}
        )
    except (OSError, ValueError):
        yield
        return
    try:
        yield
    finally:
        if should_unblock:
            with contextlib.suppress(OSError, ValueError):
                signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGINT})


@contextlib.contextmanager
def _defer_sigint() -> Iterator[None]:
    with _defer_sigint_core():
        yield


_RETAINED_FD_OWNERS_LOCK = threading.Lock()
_RETAINED_FD_CLAIM_LOCK = threading.Lock()
_RETAINED_FD_OWNERS: list[tuple[Any, Callable[[], bool], Callable[[], None]]] = []
_RETAINED_FD_ATEXIT_REGISTERED = False


def _retain_unclosed_owner(
    owner_key: Any, has_remaining: Callable[[], bool], drain_fn: Callable[[], None]
) -> None:
    global _RETAINED_FD_ATEXIT_REGISTERED
    if not has_remaining():
        return
    with _RETAINED_FD_OWNERS_LOCK:
        if any(k == owner_key for k, _, _ in _RETAINED_FD_OWNERS):
            return
        _RETAINED_FD_OWNERS.append((owner_key, has_remaining, drain_fn))
        if not _RETAINED_FD_ATEXIT_REGISTERED:
            atexit.register(drain_retained_unclosed_fds)
            _RETAINED_FD_ATEXIT_REGISTERED = True


def _drain_retained_owners_protected() -> None:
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
            existing = {k for k, _, _ in _RETAINED_FD_OWNERS}
            _RETAINED_FD_OWNERS.extend(
                item for item in still_pending if item[0] not in existing and item[1]()
            )


def drain_retained_unclosed_fds() -> int:
    for _ in range(4):
        with _RETAINED_FD_OWNERS_LOCK:
            if not _RETAINED_FD_OWNERS:
                return 0
        with contextlib.suppress(BaseException), _defer_sigint_core():
            _drain_retained_owners_protected()
    with _RETAINED_FD_OWNERS_LOCK:
        return len(_RETAINED_FD_OWNERS)


def _drain_claimed_fds(
    owner_key: Any,
    has_remaining_locked: Callable[[], bool],
    claim_next_locked: Callable[[], int | None],
    closer: Callable[[int], None] | None,
) -> BaseException | None:
    with _RETAINED_FD_CLAIM_LOCK:
        if not has_remaining_locked():
            return None
    exc_box: list[BaseException] = []
    close_fn = os.close if closer is None else closer

    def _has_remaining() -> bool:
        with _RETAINED_FD_CLAIM_LOCK:
            return has_remaining_locked()

    def _drain() -> None:
        while True:
            with _RETAINED_FD_CLAIM_LOCK:
                fd = claim_next_locked()
            if fd is None:
                break
            try:
                close_fn(fd)
            except OSError:
                pass
            except BaseException as exc:
                if not exc_box:
                    exc_box.append(exc)

    for tries, ctx in ((2, _defer_sigint), (8, _defer_sigint_core)):
        for _ in range(tries):
            if not _has_remaining():
                return exc_box[0] if exc_box else None
            try:
                with ctx():
                    _drain()
                    if _RETAINED_FD_OWNERS:
                        _drain_retained_owners_protected()
            except BaseException as exc:
                if not exc_box:
                    exc_box.append(exc)
    if _has_remaining():
        _retain_unclosed_owner(owner_key, _has_remaining, _drain)
    return exc_box[0] if exc_box else None


def _close_fd_slots(
    fds: list[int], *, closer: Callable[[int], None] | None = None
) -> BaseException | None:
    def _claim() -> int | None:
        for idx, fd in enumerate(fds):
            if fd >= 0:
                fds[idx] = -1
                return fd
        return None

    return _drain_claimed_fds(
        ("slots", id(fds)), lambda: any(fd >= 0 for fd in fds), _claim, closer
    )


def close_tracked_handles(
    handles: list[tuple[int, int, int]], *, closer: Callable[[int], None] | None = None
) -> None:
    first_exc = _drain_claimed_fds(
        ("handles", id(handles)),
        lambda: bool(handles),
        lambda: handles.pop()[2] if handles else None,
        closer,
    )
    if first_exc is not None:
        raise first_exc


def _pop_and_close_last_handle(
    handles: list[tuple[int, int, int]], *, closer: Callable[[int], None] | None = None
) -> None:
    with _RETAINED_FD_CLAIM_LOCK:
        if not handles:
            return
        target = handles[-1]
    closed_one = False

    def _claim() -> int | None:
        nonlocal closed_one
        if closed_one:
            return None
        if handles and handles[-1] == target:
            handles.pop()
        elif target in handles:
            handles.remove(target)
        else:
            closed_one = True
            return None
        closed_one = True
        return target[2]

    first_exc = _drain_claimed_fds(
        ("pop_last", id(handles), target),
        lambda: not closed_one and target in handles,
        _claim,
        closer,
    )
    if first_exc is not None:
        raise first_exc


def write_cgroup_freeze_value(
    freeze_file: Path,
    value: str,
    *,
    device_name: str,
    cgroup_root: Path | None = None,
    allowed_pids: frozenset[int] | None = None,
    wait_frozen_timeout: float | None = None,
    expected_identity: tuple[int, int] | None = None,
    out_identity: list[tuple[int, int]] | None = None,
) -> tuple[int, int]:
    if not isinstance(value, str) or value not in {"0", "1"}:
        raise HostCheckError(f"Invalid cgroup.freeze value: {value!r}")
    fd_slots = [-1, -1]  # slot 0 = cg_dir_fd, slot 1 = freeze fd
    cleanup_handed_off = write_attempted = False
    cg_dev = cg_ino = -1

    def _open_w(
        *, allowed: frozenset[int] | None = None, expected: tuple[int, int] | None = None
    ) -> tuple[int, int, int, int]:
        return _open_dedicated_cgroup_handles(
            freeze_file,
            device_name,
            cgroup_root=cgroup_root,
            open_mode=os.O_WRONLY,
            allowed_pids=allowed,
            expected_identity=expected,
        )

    def _try_revert_freeze() -> bool:
        if not cleanup_handed_off and fd_slots[1] >= 0:
            with contextlib.suppress(OSError):
                os.lseek(fd_slots[1], 0, os.SEEK_SET)
            try:
                os.write(fd_slots[1], b"0\n")
                return True
            except OSError:
                return False
        reopen_slots = [-1, -1]
        try:
            with _defer_sigint():
                re_fd, re_dir_fd, _d, _i = _open_w(expected=(cg_dev, cg_ino))
                reopen_slots[:] = [re_dir_fd, re_fd]
            os.write(reopen_slots[1], b"0\n")
            return True
        except _CgroupGoneError:
            return True
        except (SimboxError, OSError):
            return False
        finally:
            _close_fd_slots(reopen_slots)

    def _uncertain(
        prefix: str, *, cause: BaseException | None = None
    ) -> _CgroupFreezeUncertainError:
        return _CgroupFreezeUncertainError(
            f"{prefix} and failed to revert cgroup.freeze to 0; freeze state was recorded so "
            f"you can recover with 'simbox turbo thaw {device_name}'",
            cgroup_dev=cg_dev,
            cgroup_ino=cg_ino,
            cause=cause,
        )

    try:
        with _defer_sigint():
            fd, cg_dir_fd, cg_dev, cg_ino = _open_w(
                allowed=allowed_pids, expected=expected_identity
            )
            fd_slots[:] = [cg_dir_fd, fd]
        if value == "1" and out_identity is not None:
            out_identity[:] = [(cg_dev, cg_ino)]
        write_attempted = True
        try:
            os.write(fd_slots[1], f"{value}\n".encode("ascii"))
        except OSError as exc:
            write_attempted = False
            if out_identity is not None:
                out_identity.clear()
            raise IphoneBridgeError(f"Failed to write {value!r} to {freeze_file}: {exc}") from exc

        if (
            value == "1"
            and wait_frozen_timeout is not None
            and not _wait_cgroup_frozen(fd_slots[0], timeout=wait_frozen_timeout)
        ):
            if _try_revert_freeze():
                write_attempted = False
                if out_identity is not None:
                    out_identity.clear()
                raise IphoneBridgeError(
                    f"Timed out waiting for cgroup {freeze_file.parent} to reach frozen=1 "
                    f"within {wait_frozen_timeout:.1f}s; freeze request was reverted"
                )
            write_attempted = False
            raise _uncertain(f"Timed out waiting for cgroup {freeze_file.parent} to reach frozen=1")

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
            raise _uncertain(
                f"Interrupted during cgroup freeze for {freeze_file.parent}", cause=exc
            ) from exc
        raise
    finally:
        _close_fd_slots(fd_slots)


# Aliases kept for monkeypatch-sensitive internals and sibling imports.
FreezeIdentityMismatchError = _FreezeIdentityMismatchError
CgroupGoneError = _CgroupGoneError
CgroupFreezeUncertainError = _CgroupFreezeUncertainError
read_bounded_sysfs_text = _read_bounded_sysfs_text
pidfd_open = _pidfd_open
pidfd_send_signal = _pidfd_send_signal
read_proc_uid_and_starttime = _read_proc_uid_and_starttime
probe_pid_liveness_independent = _probe_pid_liveness_independent
read_proc_cmdline_args = _read_proc_cmdline_args
pid_uuid_binding = _pid_uuid_binding
discover_device_pids = _discover_device_pids
open_dedicated_cgroup_handles = _open_dedicated_cgroup_handles
open_dedicated_cgroup_freeze_fd = _open_dedicated_cgroup_freeze_fd
wait_cgroup_frozen = _wait_cgroup_frozen
defer_sigint = _defer_sigint
close_fd_slots = _close_fd_slots
pop_and_close_last_handle = _pop_and_close_last_handle

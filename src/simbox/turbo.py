from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import ipaddress
import json
import logging
import math
import os
import platform
import plistlib
import re
import secrets
import shlex
import signal
import stat
import struct
import time
import uuid
import xml.parsers.expat
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from simbox.errors import HostCheckError, IphoneBridgeError, SimboxError, SubprocessError
from simbox.paths import SimboxPaths, atomic_write_json
from simbox.x86sim import (
    DEFAULT_X86SIM_TIMEOUT,
    _has_control_chars,
    _run_x86sim,
    _run_x86sim_interactive,
    _strict_json_loads,
    _validate_bundle_id,
    _validate_device_name,
    _validate_model_name,
    _validate_non_neg_int,
    _validate_path,
    _validate_timeout,
    _validate_url,
    build_x86sim_argv,
    classify_gpu_vendor,
    has_usable_udmabuf,
    resolve_x86sim_binary,
)

logger = logging.getLogger(__name__)

# System probe paths (module-level constants so unit tests isolate completely from host).
_PROC_ROOT = Path("/proc")
_PROC_CPUINFO = Path("/proc/cpuinfo")
_PROC_SWAPS = Path("/proc/swaps")
_PROC_MOUNTS = Path("/proc/self/mounts")
_SYS_CGROUP_ROOT = Path("/sys/fs/cgroup")
_SYS_KSM_DIR = Path("/sys/kernel/mm/ksm")
_SYS_THP_ENABLED = Path("/sys/kernel/mm/transparent_hugepage/enabled")
_SYS_KVM_AMD_AVIC = Path("/sys/module/kvm_amd/parameters/avic")
_SYS_KVM_INTEL_APICV = Path("/sys/module/kvm_intel/parameters/enable_apicv")
_PROC_IO_URING_DISABLED = Path("/proc/sys/kernel/io_uring_disabled")
_DEV_KVM = Path("/dev/kvm")

_MAX_FREEZE_STATE_BYTES = 128 * 1024
_MAX_AOT_CACHE_INDEX_BYTES = 2 * 1024 * 1024
_MAX_AOT_CACHE_ENTRIES = 128
_MAX_BUNDLE_WALK_FILES = 4096
_MAX_BUNDLE_HASH_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB safety cap
_MAX_MACHO_HEADER_BYTES = 256 * 1024
_MAX_FAT_SLICES = 16
_MAX_MACHO_LOAD_COMMANDS = 512

# Mach-O magic constants & LC_UUID command ID
_MH_MAGIC = 0xFEEDFACE
_MH_CIGAM = 0xCEFAEDFE
_MH_MAGIC_64 = 0xFEEDFACF
_MH_CIGAM_64 = 0xCFFAEDFE
_FAT_MAGIC = 0xCAFEBABE
_FAT_CIGAM = 0xBEBAFECA
_FAT_MAGIC_64 = 0xCAFEBABF
_FAT_CIGAM_64 = 0xBFBAFECA
_LC_UUID = 0x1B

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


def _read_bounded_sysfs_text(path: Path, *, max_bytes: int = 16384) -> str | None:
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
        return b"".join(chunks).decode("utf-8", errors="replace").strip()
    except OSError:
        return None
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _read_bounded_json_file(path: Path, *, max_bytes: int) -> dict[str, Any]:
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
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return {}
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return {}
            chunks.append(chunk)
        parsed = _strict_json_loads(b"".join(chunks).decode("utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return {}
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


@contextlib.contextmanager
def _dir_advisory_lock(directory: Path, lock_name: str) -> Iterator[None]:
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
        except HostCheckError:
            raise
        except OSError as exc:
            raise HostCheckError(f"Failed to acquire lock {lock_path}: {exc}") from exc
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
        if isinstance(raw_pids, list):
            for entry in raw_pids:
                if not isinstance(entry, dict):
                    continue
                p = entry.get("pid")
                st = entry.get("starttime")
                if (
                    isinstance(p, int)
                    and not isinstance(p, bool)
                    and 1 < p <= _MAX_LINUX_PID
                    and isinstance(st, int)
                    and not isinstance(st, bool)
                    and 0 <= st <= _MAX_STARTTIME_TICKS
                ):
                    parsed_pids.append((p, st))
        return cls(
            device=device,
            method=method,
            frozen_at=frozen_at,
            cgroup_freeze_file=cg_file,
            pids=tuple(parsed_pids),
            cgroup_dev=cg_dev,
            cgroup_ino=cg_ino,
        )


def _read_pidfd_pid(pidfd: int, *, proc_root: Path | None = None) -> int | None:
    """Read the numeric PID bound to an open pidfd via procfs fdinfo, or None if reaped/absent."""
    root = proc_root if proc_root is not None else _PROC_ROOT
    fdinfo_path = root / "self" / "fdinfo" / str(pidfd)
    text = _read_bounded_sysfs_text(fdinfo_path, max_bytes=4096)
    if text is None:
        return None
    for line in text.splitlines():
        if line.startswith("Pid:"):
            tok = line.partition(":")[2].strip()
            return _parse_bounded_ascii_int(tok, min_val=1, max_val=_MAX_LINUX_PID)
    return None


def _open_verified_pidfd(
    pid: int,
    expected_uid: int,
    expected_starttime: int,
    *,
    proc_root: Path | None = None,
) -> int | None:
    """Open a pidfd and verify UID + start-time against that handle (PID-reuse safe)."""
    if isinstance(pid, bool) or not isinstance(pid, int) or not (1 < pid <= _MAX_LINUX_PID):
        return None
    pidfd = -1
    try:
        try:
            pidfd = os.pidfd_open(pid, 0)
        except ProcessLookupError:
            return None
        cur = _read_proc_uid_and_starttime(pid, proc_root=proc_root)
        if cur is None or cur[0] != expected_uid or cur[1] != expected_starttime:
            return None
        # Verify the open pidfd is still attached to the same live PID (not reaped/reused).
        # On real Linux (proc_root is None), require a matching /proc/self/fdinfo/<pidfd>.
        # In synthetic proc_root unit tests, enforce it whenever self/fdinfo/<pidfd> exists.
        if proc_root is None or (proc_root / "self" / "fdinfo" / str(pidfd)).exists():
            bound_pid = _read_pidfd_pid(pidfd, proc_root=proc_root)
            if bound_pid != pid:
                return None
        out_fd, pidfd = pidfd, -1
        return out_fd
    finally:
        if pidfd >= 0:
            with contextlib.suppress(OSError):
                os.close(pidfd)


def _read_proc_uid_and_starttime(
    pid: int, *, proc_root: Path | None = None
) -> tuple[int, int] | None:
    """Return (real_uid, starttime_ticks) for a live Linux PID, or None if unavailable."""
    if isinstance(pid, bool) or not isinstance(pid, int) or not (1 < pid <= _MAX_LINUX_PID):
        return None
    root = proc_root if proc_root is not None else _PROC_ROOT
    status_txt = _read_bounded_sysfs_text(root / str(pid) / "status", max_bytes=8192)
    stat_txt = _read_bounded_sysfs_text(root / str(pid) / "stat", max_bytes=4096)
    if not status_txt or not stat_txt:
        return None
    uid_val: int | None = None
    for line in status_txt.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            if len(parts) >= 2:
                uid_val = _parse_bounded_ascii_int(parts[1], min_val=0, max_val=(1 << 32) - 1)
            break
    if uid_val is None:
        return None
    # /proc/<pid>/stat format: "<pid> (<comm>) <state> <field4> ... <field22=starttime>"
    rparen = stat_txt.rfind(")")
    if rparen < 0:
        return None
    after = stat_txt[rparen + 1 :].split()
    # Field 3 is after[0] (state), so field 22 (starttime) is after[19].
    if len(after) < 20:
        return None
    start_ticks = _parse_bounded_ascii_int(after[19], min_val=0, max_val=_MAX_STARTTIME_TICKS)
    if start_ticks is None:
        return None
    return uid_val, start_ticks


def _read_proc_cmdline_args(pid: int, *, proc_root: Path | None = None) -> list[str]:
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
    except OSError:
        return []
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _read_proc_cgroup_v2_relpath(pid: int, *, proc_root: Path | None = None) -> str | None:
    if isinstance(pid, bool) or not isinstance(pid, int) or not (1 < pid <= _MAX_LINUX_PID):
        return None
    root = proc_root if proc_root is not None else _PROC_ROOT
    txt = _read_bounded_sysfs_text(root / str(pid) / "cgroup", max_bytes=4096)
    if not txt:
        return None
    for line in txt.splitlines():
        if line.startswith("0::"):
            rel = line[3:].strip()
            if rel.startswith("/") and ".." not in rel and not _has_control_chars(rel):
                return rel
    return None


def _build_device_marker_re(device_name: str) -> re.Pattern[str]:
    return re.compile(
        rf"(?:^|[/\s=])(?:device|run)-a64-{re.escape(device_name)}(?=$|[/\s:])",
        re.IGNORECASE,
    )


def _is_x86sim_runtime_executable(argv0: str, exe_target: str = "") -> bool:
    for candidate in (exe_target, argv0):
        if not candidate:
            continue
        low = candidate.lower()
        base = Path(low).name
        if (
            base in {"x86sim", "x86sim.appimage", "mtlvk", "darling", "simhost", "launchd_sim"}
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
    if not args:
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


def _discover_device_pids(
    device_name: str,
    *,
    ps_pids: Sequence[int] = (),
    proc_root: Path | None = None,
) -> list[tuple[int, int]]:
    """Return validated (pid, starttime) tuples owned by the current UID for device_name."""
    root = proc_root if proc_root is not None else _PROC_ROOT
    my_uid = os.geteuid()
    self_pid = os.getpid()
    parent_pid = os.getppid()
    excluded = {1, self_pid, parent_pid}
    found: dict[int, int] = {}

    def _read_exe(p: int) -> str:
        try:
            return os.readlink(root / str(p) / "exe")
        except OSError:
            return ""

    # 1. Validate explicit PIDs reported by `x86sim --phone <name> ps --json`
    for pid in ps_pids:
        if (
            isinstance(pid, bool)
            or not isinstance(pid, int)
            or not (1 < pid <= _MAX_LINUX_PID)
            or pid in excluded
        ):
            continue
        info = _read_proc_uid_and_starttime(pid, proc_root=root)
        if info is None or info[0] != my_uid:
            continue
        args = _read_proc_cmdline_args(pid, proc_root=root)
        if _pid_belongs_to_x86sim_device(
            args, device_name, exe_target=_read_exe(pid), from_device_ps=True
        ):
            found[pid] = info[1]

    # 2. Scan proc_root for x86sim/darling/simhost executables strictly matching device-a64-<name>.
    try:
        entries = list(root.iterdir())
    except OSError:
        entries = []
    for entry in entries:
        pid = _parse_bounded_ascii_int(entry.name, min_val=2, max_val=_MAX_LINUX_PID)
        if pid is None or pid in excluded or pid in found:
            continue
        args = _read_proc_cmdline_args(pid, proc_root=root)
        if not _pid_belongs_to_x86sim_device(
            args, device_name, exe_target=_read_exe(pid), from_device_ps=False
        ):
            continue
        info = _read_proc_uid_and_starttime(pid, proc_root=root)
        if info is not None and info[0] == my_uid:
            found[pid] = info[1]

    return sorted(found.items())


def _cgroup_leaf_matches_device(leaf_name: str, device_name: str) -> bool:
    leaf = leaf_name.lower()
    dev = device_name.lower()
    for tok in (f"x86sim-{dev}", f"device-a64-{dev}"):
        if leaf in {tok, f"{tok}.scope", f"{tok}.service"}:
            return True
    return False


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
        raise IphoneBridgeError(
            f"Refusing shared/non-device cgroup leaf {leaf_dir_name!r} for device {device_name!r}"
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
                    raise IphoneBridgeError(
                        f"Refusing to freeze cgroup {leaf_dir_name!r}: "
                        f"contains child sub-cgroup {child_name!r}"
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
            seen_allowed = False
            for line in raw_procs.splitlines():
                tok = line.strip()
                if not tok:
                    continue
                cg_pid = _parse_bounded_ascii_int(tok, min_val=1, max_val=_MAX_LINUX_PID)
                if cg_pid is None or cg_pid in forbidden or cg_pid not in allowed_pids:
                    raise IphoneBridgeError(
                        f"Refusing to freeze cgroup {leaf_dir_name!r}: "
                        f"contains non-device PID {tok!r}"
                    )
                seen_allowed = True
            if not seen_allowed:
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
) -> Path | None:
    """Return a validated, writable device-dedicated cgroup v2 `cgroup.freeze` file, or None."""
    if not pids:
        return None
    p_root = proc_root if proc_root is not None else _PROC_ROOT
    cg_root = cgroup_root if cgroup_root is not None else _SYS_CGROUP_ROOT
    rel_paths: set[str] = set()
    for pid, _ in pids:
        rel = _read_proc_cgroup_v2_relpath(pid, proc_root=p_root)
        if rel is None:
            return None
        rel_paths.add(rel)
    if len(rel_paths) != 1:
        return None
    rel = next(iter(rel_paths))
    try:
        resolved_root = cg_root.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    candidate = resolved_root / rel.lstrip("/") / "cgroup.freeze"
    allowed = frozenset(p for p, _ in pids)
    fd = -1
    try:
        fd = _open_dedicated_cgroup_freeze_fd(
            candidate,
            device_name,
            cgroup_root=resolved_root,
            open_mode=os.O_WRONLY,
            allowed_pids=allowed,
        )
        return candidate
    except IphoneBridgeError:
        return None
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _write_cgroup_freeze_value(
    freeze_file: Path,
    value: str,
    *,
    device_name: str,
    cgroup_root: Path | None = None,
    allowed_pids: frozenset[int] | None = None,
    wait_frozen_timeout: float | None = None,
    expected_identity: tuple[int, int] | None = None,
) -> tuple[int, int]:
    if value not in {"0", "1"}:
        raise HostCheckError(f"Invalid cgroup.freeze value: {value!r}")
    fd, cg_dir_fd, cg_dev, cg_ino = _open_dedicated_cgroup_handles(
        freeze_file,
        device_name,
        cgroup_root=cgroup_root,
        open_mode=os.O_WRONLY,
        allowed_pids=allowed_pids,
        expected_identity=expected_identity,
    )
    try:
        try:
            os.write(fd, f"{value}\n".encode("ascii"))
        except OSError as exc:
            raise IphoneBridgeError(f"Failed to write {value!r} to {freeze_file}: {exc}") from exc

        if value == "1" and wait_frozen_timeout is not None:

            def _try_revert_freeze() -> bool:
                with contextlib.suppress(OSError):
                    os.lseek(fd, 0, os.SEEK_SET)
                try:
                    os.write(fd, b"0\n")
                    return True
                except OSError:
                    return False

            try:
                reached = _wait_cgroup_frozen(cg_dir_fd, timeout=wait_frozen_timeout)
            except BaseException as wait_exc:
                if _try_revert_freeze():
                    raise
                raise _CgroupFreezeUncertainError(
                    f"Interrupted while waiting for cgroup {freeze_file.parent} to reach frozen=1 "
                    "and failed to revert cgroup.freeze to 0; freeze state was recorded so "
                    f"you can recover with 'simbox turbo thaw {device_name}'",
                    cgroup_dev=cg_dev,
                    cgroup_ino=cg_ino,
                    cause=wait_exc,
                ) from wait_exc

            if not reached:
                if _try_revert_freeze():
                    raise IphoneBridgeError(
                        f"Timed out waiting for cgroup {freeze_file.parent} to reach frozen=1 "
                        f"within {wait_frozen_timeout:.1f}s; freeze request was reverted"
                    )
                raise _CgroupFreezeUncertainError(
                    f"Timed out waiting for cgroup {freeze_file.parent} to reach frozen=1 "
                    "and failed to revert cgroup.freeze to 0; freeze state was recorded so "
                    f"you can recover with 'simbox turbo thaw {device_name}'",
                    cgroup_dev=cg_dev,
                    cgroup_ino=cg_ino,
                )
        return cg_dev, cg_ino
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
        with contextlib.suppress(OSError):
            os.close(cg_dir_fd)


# ---------------------------------------------------------------------------
# Pillar 3: Pure-Python Mach-O App Bundle Fingerprinting & Incremental AOT Cache
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MachOBinarySlice:
    """Fingerprinted Mach-O executable or embedded framework/dylib inside an `.app` bundle."""

    rel_path: str
    kind: str  # "main" | "framework" | "dylib" | "extension" | "other"
    size_bytes: int
    sha256: str
    uuids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "rel_path": self.rel_path,
            "kind": self.kind,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "uuids": list(self.uuids),
        }


class _BundleScanLimitError(IphoneBridgeError):
    """Internal marker indicating an app bundle exceeded AOT cache inspection scan limits."""


@dataclass(frozen=True)
class AppBundleFingerprint:
    """Deterministic fingerprint of an `.app` bundle's Mach-O slices and resources."""

    app_path: str
    bundle_name: str
    bundle_sha256: str
    total_macho_bytes: int
    slices: tuple[MachOBinarySlice, ...]
    resources_sha256: str = ""
    total_resource_bytes: int = 0
    resource_file_count: int = 0
    bundle_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "app_path": self.app_path,
            "bundle_name": self.bundle_name,
            "bundle_id": self.bundle_id,
            "bundle_sha256": self.bundle_sha256,
            "resources_sha256": self.resources_sha256,
            "total_macho_bytes": self.total_macho_bytes,
            "total_resource_bytes": self.total_resource_bytes,
            "resource_file_count": self.resource_file_count,
            "slice_count": len(self.slices),
            "slices": [s.to_dict() for s in self.slices],
        }


@dataclass(frozen=True)
class AppCacheDiff:
    """Comparison between a rebuilt `.app` bundle and the previously cached device install."""

    device: str
    bundle_name: str
    identical: bool
    previous_installed_at: str | None
    unchanged_slices: tuple[str, ...]
    changed_slices: tuple[str, ...]
    added_slices: tuple[str, ...]
    removed_slices: tuple[str, ...]
    unchanged_bytes: int
    changed_bytes: int

    @property
    def reuse_ratio(self) -> float:
        total = self.unchanged_bytes + self.changed_bytes
        if total <= 0:
            return 1.0 if self.identical else 0.0
        return self.unchanged_bytes / total

    def to_dict(self) -> dict[str, Any]:
        return {
            "device": self.device,
            "bundle_name": self.bundle_name,
            "identical": self.identical,
            "previous_installed_at": self.previous_installed_at,
            "unchanged_slices": list(self.unchanged_slices),
            "changed_slices": list(self.changed_slices),
            "added_slices": list(self.added_slices),
            "removed_slices": list(self.removed_slices),
            "unchanged_bytes": self.unchanged_bytes,
            "changed_bytes": self.changed_bytes,
            "reuse_ratio": round(self.reuse_ratio, 4),
        }


def _pread_exact(fd: int, size: int, offset: int) -> bytes:
    """Short-read-safe positional read from ``fd`` at ``offset``."""
    out = bytearray()
    pos = offset
    remaining = size
    while remaining > 0:
        chunk = os.pread(fd, remaining, pos)
        if not chunk:
            break
        out.extend(chunk)
        pos += len(chunk)
        remaining -= len(chunk)
    return bytes(out)


def _parse_single_macho_uuids(buf: bytes, offset: int) -> tuple[bool, list[str]]:
    if offset < 0 or offset + 28 > len(buf):
        return False, []
    (magic,) = struct.unpack_from(">I", buf, offset)
    if magic in {_MH_MAGIC_64, _MH_MAGIC}:
        endian = ">"
        is_64 = magic == _MH_MAGIC_64
    elif magic in {_MH_CIGAM_64, _MH_CIGAM}:
        endian = "<"
        is_64 = magic == _MH_CIGAM_64
    else:
        return False, []

    hdr_size = 32 if is_64 else 28
    if offset + hdr_size > len(buf):
        return False, []
    ncmds = struct.unpack_from(f"{endian}I", buf, offset + 16)[0]
    sizeofcmds = struct.unpack_from(f"{endian}I", buf, offset + 20)[0]
    cmd_off = offset + hdr_size
    end_off = min(len(buf), cmd_off + sizeofcmds)
    uuids: list[str] = []
    for _ in range(min(ncmds, _MAX_MACHO_LOAD_COMMANDS)):
        if cmd_off + 8 > end_off:
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", buf, cmd_off)
        if cmdsize < 8 or cmd_off + cmdsize > end_off:
            break
        if cmd == _LC_UUID and cmdsize >= 24:
            raw_uuid = buf[cmd_off + 8 : cmd_off + 24]
            uuids.append(str(uuid.UUID(bytes=raw_uuid)).upper())
        cmd_off += cmdsize
    return True, uuids


def _parse_macho_uuids_fd(fd: int, file_size: int) -> tuple[bool, tuple[str, ...]]:
    """Parse Mach-O / Fat Mach-O LC_UUID commands from an open regular-file fd."""
    if file_size < 28:
        return False, ()
    try:
        hdr = _pread_exact(fd, min(file_size, _MAX_MACHO_HEADER_BYTES), 0)
    except OSError:
        return False, ()
    if len(hdr) < 28:
        return False, ()
    (magic_be,) = struct.unpack_from(">I", hdr, 0)
    if magic_be in {_MH_MAGIC, _MH_CIGAM, _MH_MAGIC_64, _MH_CIGAM_64}:
        ok, found_uuids = _parse_single_macho_uuids(hdr, 0)
        return ok, tuple(dict.fromkeys(found_uuids))

    if magic_be in {_FAT_MAGIC, _FAT_CIGAM, _FAT_MAGIC_64, _FAT_CIGAM_64}:
        is_fat64 = magic_be in {_FAT_MAGIC_64, _FAT_CIGAM_64}
        endian = ">" if magic_be in {_FAT_MAGIC, _FAT_MAGIC_64} else "<"
        nfat = struct.unpack_from(f"{endian}I", hdr, 4)[0]
        if nfat == 0 or nfat > _MAX_FAT_SLICES:
            return False, ()
        arch_entry_size = 32 if is_fat64 else 20
        fat_header_end = 8 + nfat * arch_entry_size
        if fat_header_end > len(hdr):
            return False, ()
        uuids: list[str] = []
        any_valid_slice = False
        for idx in range(nfat):
            ent_off = 8 + idx * arch_entry_size
            if is_fat64:
                slice_off, slice_size = struct.unpack_from(f"{endian}QQ", hdr, ent_off + 8)
            else:
                slice_off, slice_size = struct.unpack_from(f"{endian}II", hdr, ent_off + 8)
            if (
                slice_off < fat_header_end
                or slice_size < 28
                or slice_off > file_size
                or slice_size > file_size - slice_off
            ):
                continue
            want = min(slice_size, _MAX_MACHO_HEADER_BYTES)
            if slice_off + want <= len(hdr):
                # Limit in-memory parser strictly to the declared slice bytes.
                ok, slice_uuids = _parse_single_macho_uuids(hdr[slice_off : slice_off + want], 0)
            else:
                try:
                    slice_buf = _pread_exact(fd, want, slice_off)
                except OSError:
                    continue
                ok, slice_uuids = _parse_single_macho_uuids(slice_buf, 0)
            if ok:
                any_valid_slice = True
                uuids.extend(slice_uuids)
        if not any_valid_slice:
            return False, ()
        return True, tuple(dict.fromkeys(uuids))
    return False, ()


def parse_macho_uuids(file_path: Path) -> tuple[bool, tuple[str, ...]]:
    """Inspect a regular file safely and return ``(is_macho, uuids)`` using stdlib struct."""
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(file_path, open_flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False, ()
        return _parse_macho_uuids_fd(fd, st.st_size)
    except OSError:
        return False, ()
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _hash_fd_bounded(fd: int, display_name: str, *, max_bytes: int) -> tuple[int, str]:
    """Hash an already-opened regular-file fd from offset 0 with a strict byte cap."""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise IphoneBridgeError(f"Expected regular file inside app bundle: {display_name}")
        if st.st_size > max_bytes:
            raise _BundleScanLimitError(
                f"App bundle file {display_name} exceeds scan cap ({max_bytes} bytes)"
            )
        hasher = hashlib.sha256()
        total = 0
        pos = 0
        while True:
            chunk = os.pread(fd, 256 * 1024, pos)
            if not chunk:
                break
            pos += len(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise _BundleScanLimitError(
                    f"App bundle file {display_name} grew past scan cap ({max_bytes} bytes)"
                )
            hasher.update(chunk)
        return total, hasher.hexdigest()
    except IphoneBridgeError:
        raise
    except OSError as exc:
        raise IphoneBridgeError(f"Failed to hash {display_name}: {exc}") from exc


def _extract_bundle_id_from_plist_fd(fd: int, file_size: int) -> str | None:
    """Safely extract CFBundleIdentifier from an open Info.plist fd."""
    max_plist_bytes = 1024 * 1024
    if file_size <= 0 or file_size > max_plist_bytes:
        return None
    try:
        raw = _pread_exact(fd, file_size, 0)
        doc = plistlib.loads(raw)
    except (
        OSError,
        plistlib.InvalidFileException,
        ValueError,
        TypeError,
        AttributeError,
        IndexError,
        LookupError,
        xml.parsers.expat.ExpatError,
    ):
        return None
    if not isinstance(doc, dict):
        return None
    raw_id = doc.get("CFBundleIdentifier")
    if not isinstance(raw_id, str):
        return None
    try:
        return _validate_bundle_id(raw_id.strip())
    except SimboxError:
        return None


def _hash_regular_file_bounded(file_path: Path, *, max_bytes: int) -> tuple[int, str]:
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(file_path, open_flags)
        return _hash_fd_bounded(fd, file_path.name, max_bytes=max_bytes)
    except IphoneBridgeError:
        raise
    except OSError as exc:
        raise IphoneBridgeError(f"Failed to hash {file_path}: {exc}") from exc
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _classify_macho_slice(rel_path: str) -> str:
    parts = Path(rel_path).parts
    if any(p.endswith(".framework") for p in parts):
        return "framework"
    if rel_path.endswith(".dylib"):
        return "dylib"
    if any(p.endswith(".appex") for p in parts):
        return "extension"
    if len(parts) == 1:
        return "main"
    return "other"


def inspect_app_bundle(app_path: Path | str) -> AppBundleFingerprint:
    """Fingerprint every Mach-O slice and regular resource inside an unpacked `.app` bundle.

    Uses ``dir_fd``-anchored ``O_DIRECTORY | O_NOFOLLOW`` traversal and inspects each file
    through a single verified file descriptor (zero TOCTOU between UUID parsing and hashing).
    """
    validated = _validate_path(app_path, "app bundle")
    try:
        resolved = validated.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise IphoneBridgeError(f"App bundle not found: {validated}") from exc

    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    root_dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )

    try:
        root_fd = os.open(resolved, root_dir_flags)
    except NotADirectoryError as exc:
        raise IphoneBridgeError(
            f"Incremental AOT fingerprinting requires an unpacked .app directory: {resolved}"
        ) from exc
    except OSError as exc:
        raise IphoneBridgeError(f"Failed to open app bundle directory {resolved}: {exc}") from exc

    slices: list[MachOBinarySlice] = []
    resource_records: list[tuple[str, str]] = []
    bundle_id: str | None = None
    files_seen = 0
    total_macho_bytes = 0
    total_resource_bytes = 0
    total_scanned_bytes = 0

    def _walk_dir_fd(cur_fd: int, rel_prefix: str) -> None:
        nonlocal bundle_id, files_seen, total_macho_bytes, total_resource_bytes, total_scanned_bytes
        try:
            names = sorted(os.listdir(cur_fd))
        except OSError as exc:
            raise IphoneBridgeError(f"Failed to scan app bundle directory: {exc}") from exc
        sub_dirs: list[str] = []
        reg_files: list[str] = []
        for name in names:
            try:
                st = os.lstat(name, dir_fd=cur_fd)
            except OSError as exc:
                raise IphoneBridgeError(f"Failed to stat {name!r} in app bundle: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                continue
            if stat.S_ISDIR(st.st_mode):
                sub_dirs.append(name)
            elif stat.S_ISREG(st.st_mode):
                reg_files.append(name)

        for fname in reg_files:
            files_seen += 1
            if files_seen > _MAX_BUNDLE_WALK_FILES:
                raise _BundleScanLimitError(
                    f"App bundle {resolved.name} exceeded {_MAX_BUNDLE_WALK_FILES} file entries"
                )
            remaining = _MAX_BUNDLE_HASH_BYTES - total_scanned_bytes
            if remaining <= 0:
                raise _BundleScanLimitError(
                    f"App bundle {resolved.name} exceeded {_MAX_BUNDLE_HASH_BYTES} byte scan cap"
                )
            rel_path = f"{rel_prefix}/{fname}" if rel_prefix else fname
            ffd = -1
            try:
                try:
                    ffd = os.open(fname, file_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        continue
                    raise IphoneBridgeError(
                        f"Failed to open {rel_path} inside app bundle: {exc}"
                    ) from exc
                fst = os.fstat(ffd)
                if not stat.S_ISREG(fst.st_mode):
                    continue
                if rel_path == "Info.plist" and bundle_id is None:
                    bundle_id = _extract_bundle_id_from_plist_fd(ffd, fst.st_size)
                is_macho, uuids = _parse_macho_uuids_fd(ffd, fst.st_size)
                size_bytes, digest = _hash_fd_bounded(ffd, rel_path, max_bytes=remaining)
            finally:
                if ffd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(ffd)

            total_scanned_bytes += size_bytes
            if is_macho:
                total_macho_bytes += size_bytes
                slices.append(
                    MachOBinarySlice(
                        rel_path=rel_path,
                        kind=_classify_macho_slice(rel_path),
                        size_bytes=size_bytes,
                        sha256=digest,
                        uuids=uuids,
                    )
                )
            else:
                total_resource_bytes += size_bytes
                resource_records.append((rel_path, digest))

        for dname in sub_dirs:
            sub_fd = -1
            try:
                try:
                    sub_fd = os.open(dname, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                        continue
                    raise IphoneBridgeError(
                        f"Failed to descend into {dname!r} inside app bundle: {exc}"
                    ) from exc
                next_prefix = f"{rel_prefix}/{dname}" if rel_prefix else dname
                _walk_dir_fd(sub_fd, next_prefix)
            finally:
                if sub_fd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(sub_fd)

    try:
        _walk_dir_fd(root_fd, "")
    finally:
        with contextlib.suppress(OSError):
            os.close(root_fd)

    slices.sort(key=lambda item: item.rel_path)
    resource_records.sort(key=lambda item: item[0])
    res_hasher = hashlib.sha256()
    for rel, dig in resource_records:
        res_hasher.update(os.fsencode(rel) + b"\0" + dig.encode("ascii") + b"\n")
    resources_sha256 = res_hasher.hexdigest()

    bundle_hasher = hashlib.sha256()
    for sl in slices:
        bundle_hasher.update(
            os.fsencode(sl.rel_path)
            + b"\0"
            + sl.sha256.encode("ascii")
            + b"\0"
            + ",".join(sl.uuids).encode("ascii")
            + b"\n"
        )
    bundle_hasher.update(b"RESOURCES\0" + resources_sha256.encode("ascii") + b"\n")
    return AppBundleFingerprint(
        app_path=str(resolved),
        bundle_name=resolved.name,
        bundle_sha256=bundle_hasher.hexdigest(),
        total_macho_bytes=total_macho_bytes,
        slices=tuple(slices),
        resources_sha256=resources_sha256,
        total_resource_bytes=total_resource_bytes,
        resource_file_count=len(resource_records),
        bundle_id=bundle_id,
    )


def diff_app_bundle_cache(
    paths: SimboxPaths,
    device: str,
    fingerprint: AppBundleFingerprint,
) -> AppCacheDiff:
    """Compare a newly fingerprinted `.app` bundle against the last cached install on `device`."""
    clean_dev = _validate_device_name(device)
    cache_key = f"{clean_dev}:{fingerprint.bundle_name}"
    index_path = paths.app_aot_cache_dir / "index.json"
    if not paths.app_aot_cache_dir.is_dir():
        index: dict[str, Any] = {}
    else:
        with _dir_advisory_lock(paths.app_aot_cache_dir, ".cache.lock"):
            index = _read_bounded_json_file(index_path, max_bytes=_MAX_AOT_CACHE_INDEX_BYTES)
    entries = index.get("entries")
    prev = entries.get(cache_key) if isinstance(entries, dict) else None
    if not isinstance(prev, dict):
        return AppCacheDiff(
            device=clean_dev,
            bundle_name=fingerprint.bundle_name,
            identical=False,
            previous_installed_at=None,
            unchanged_slices=(),
            changed_slices=(),
            added_slices=tuple(s.rel_path for s in fingerprint.slices),
            removed_slices=(),
            unchanged_bytes=0,
            changed_bytes=fingerprint.total_macho_bytes,
        )

    prev_slices_raw = prev.get("slices")
    prev_map: dict[str, str] = {}
    if isinstance(prev_slices_raw, dict):
        for rel, digest in prev_slices_raw.items():
            if isinstance(rel, str) and isinstance(digest, str):
                prev_map[rel] = digest

    unchanged: list[str] = []
    changed: list[str] = []
    added: list[str] = []
    unchanged_bytes = 0
    changed_bytes = 0
    cur_keys: set[str] = set()
    for sl in fingerprint.slices:
        cur_keys.add(sl.rel_path)
        prev_digest = prev_map.get(sl.rel_path)
        if prev_digest is None:
            added.append(sl.rel_path)
            changed_bytes += sl.size_bytes
        elif prev_digest == sl.sha256:
            unchanged.append(sl.rel_path)
            unchanged_bytes += sl.size_bytes
        else:
            changed.append(sl.rel_path)
            changed_bytes += sl.size_bytes
    removed = sorted(k for k in prev_map if k not in cur_keys)
    has_content = bool(fingerprint.slices) or fingerprint.resource_file_count > 0
    identical = (
        has_content
        and prev.get("bundle_sha256") == fingerprint.bundle_sha256
        and prev.get("resources_sha256") == fingerprint.resources_sha256
        and not changed
        and not added
        and not removed
    )
    prev_ts = prev.get("installed_at") if isinstance(prev.get("installed_at"), str) else None
    return AppCacheDiff(
        device=clean_dev,
        bundle_name=fingerprint.bundle_name,
        identical=identical,
        previous_installed_at=prev_ts,
        unchanged_slices=tuple(unchanged),
        changed_slices=tuple(changed),
        added_slices=tuple(added),
        removed_slices=tuple(removed),
        unchanged_bytes=unchanged_bytes,
        changed_bytes=changed_bytes,
    )


def _serialized_index_size(entries: Mapping[str, Any]) -> int:
    payload = json.dumps(
        {"schema": 1, "entries": entries}, indent=2, sort_keys=True, allow_nan=False
    )
    return len(payload.encode("utf-8")) + 1


def record_app_bundle_cache(
    paths: SimboxPaths,
    device: str,
    fingerprint: AppBundleFingerprint,
) -> None:
    """Persist an installed `.app` bundle fingerprint with LRU count & serialized byte-size caps."""
    clean_dev = _validate_device_name(device)
    cache_key = f"{clean_dev}:{fingerprint.bundle_name}"
    index_path = paths.app_aot_cache_dir / "index.json"
    now_iso = datetime.now(UTC).isoformat()
    new_entry: dict[str, Any] = {
        "device": clean_dev,
        "bundle_name": fingerprint.bundle_name,
        "bundle_id": fingerprint.bundle_id,
        "bundle_sha256": fingerprint.bundle_sha256,
        "resources_sha256": fingerprint.resources_sha256,
        "total_macho_bytes": fingerprint.total_macho_bytes,
        "installed_at": now_iso,
        "last_used_at": now_iso,
        "slices": {sl.rel_path: sl.sha256 for sl in fingerprint.slices},
    }
    with _dir_advisory_lock(paths.app_aot_cache_dir, ".cache.lock"):
        index = _read_bounded_json_file(index_path, max_bytes=_MAX_AOT_CACHE_INDEX_BYTES)
        raw_entries = index.get("entries")
        existing_entries: dict[str, Any] = (
            dict(raw_entries) if isinstance(raw_entries, dict) else {}
        )

        def _entry_lru_key(kv: tuple[str, Any]) -> str:
            val = kv[1]
            if not isinstance(val, dict):
                return ""
            return str(val.get("last_used_at") or val.get("installed_at") or "")

        # If the single new entry alone exceeds the index reader cap, omit it without
        # discarding existing valid entries (while still removing any stale entry for cache_key).
        if _serialized_index_size({cache_key: new_entry}) > _MAX_AOT_CACHE_INDEX_BYTES:
            entries = {k: v for k, v in existing_entries.items() if k != cache_key}
        else:
            entries = dict(existing_entries)
            entries[cache_key] = new_entry
            if len(entries) > _MAX_AOT_CACHE_ENTRIES:
                ordered = sorted(entries.items(), key=_entry_lru_key, reverse=True)
                entries = dict(ordered[:_MAX_AOT_CACHE_ENTRIES])

        # Enforce the serialized byte limit by evicting least-recently-used entries.
        if _serialized_index_size(entries) > _MAX_AOT_CACHE_INDEX_BYTES:
            evict_order = sorted(
                (kv for kv in entries.items() if kv[0] != cache_key),
                key=_entry_lru_key,
            )
            for old_key, _ in evict_order:
                entries.pop(old_key, None)
                if _serialized_index_size(entries) <= _MAX_AOT_CACHE_INDEX_BYTES:
                    break
            if _serialized_index_size(entries) > _MAX_AOT_CACHE_INDEX_BYTES:
                entries.pop(cache_key, None)

        try:
            atomic_write_json(index_path, {"schema": 1, "entries": entries})
        except OSError as exc:
            raise HostCheckError(f"Failed to save app AOT cache index: {exc}") from exc


def _invalidate_app_bundle_cache_entry(paths: SimboxPaths, device: str, bundle_name: str) -> None:
    """Best-effort removal of one cache entry after a cache-update failure."""
    cache_key = f"{device}:{bundle_name}"
    index_path = paths.app_aot_cache_dir / "index.json"
    if not paths.app_aot_cache_dir.is_dir():
        return
    with (
        contextlib.suppress(SimboxError, OSError),
        _dir_advisory_lock(paths.app_aot_cache_dir, ".cache.lock"),
    ):
        index = _read_bounded_json_file(index_path, max_bytes=_MAX_AOT_CACHE_INDEX_BYTES)
        entries = index.get("entries")
        if isinstance(entries, dict) and cache_key in entries:
            entries.pop(cache_key, None)
            atomic_write_json(index_path, {"schema": 1, "entries": entries})


def _touch_app_bundle_cache_lru(paths: SimboxPaths, device: str, bundle_name: str) -> None:
    cache_key = f"{device}:{bundle_name}"
    index_path = paths.app_aot_cache_dir / "index.json"
    if not paths.app_aot_cache_dir.is_dir():
        return
    with _dir_advisory_lock(paths.app_aot_cache_dir, ".cache.lock"):
        index = _read_bounded_json_file(index_path, max_bytes=_MAX_AOT_CACHE_INDEX_BYTES)
        entries = index.get("entries")
        if isinstance(entries, dict) and isinstance(entries.get(cache_key), dict):
            entries[cache_key]["last_used_at"] = datetime.now(UTC).isoformat()
            with contextlib.suppress(OSError):
                atomic_write_json(index_path, {"schema": 1, "entries": entries})


def clear_app_bundle_cache(paths: SimboxPaths, *, device: str | None = None) -> int:
    """Remove cached app bundle fingerprints (all or for a single device)."""
    clean_dev = _validate_device_name(device) if device is not None else None
    if not paths.app_aot_cache_dir.is_dir():
        return 0
    index_path = paths.app_aot_cache_dir / "index.json"
    with _dir_advisory_lock(paths.app_aot_cache_dir, ".cache.lock"):
        index = _read_bounded_json_file(index_path, max_bytes=_MAX_AOT_CACHE_INDEX_BYTES)
        entries = index.get("entries")
        if not isinstance(entries, dict):
            return 0
        if clean_dev is None:
            removed = len(entries)
            entries = {}
        else:
            prefix = f"{clean_dev}:"
            kept = {k: v for k, v in entries.items() if not str(k).startswith(prefix)}
            removed = len(entries) - len(kept)
            entries = kept
        try:
            atomic_write_json(index_path, {"schema": 1, "entries": entries})
        except OSError as exc:
            raise HostCheckError(f"Failed to update app AOT cache index: {exc}") from exc
        return removed


# ---------------------------------------------------------------------------
# Pillar 4: Multi-GPU Shader Cache & Cross-Arch Host Turbo Optimizer
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HostTuneItem:
    """Single Linux host performance tuning audit item."""

    key: str
    title: str
    status: str  # "optimal" | "tunable" | "info"
    summary: str
    impact: str
    remediation: str = ""
    weight: int = 10

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "key": self.key,
            "title": self.title,
            "status": self.status,
            "summary": self.summary,
            "impact": self.impact,
            "weight": self.weight,
        }
        if self.remediation:
            out["remediation"] = self.remediation
        return out


@dataclass(frozen=True)
class HostTurboReport:
    """Cross-vendor (Intel/AMD/NVIDIA + x86_64/aarch64) host performance tuning report."""

    arch: str
    cpu_vendor: str
    gpu_vendor: str
    score: int
    max_score: int
    items: tuple[HostTuneItem, ...]
    shader_cache_env: dict[str, str] = field(default_factory=dict)
    applied_actions: tuple[str, ...] = ()

    @property
    def score_pct(self) -> int:
        if self.max_score <= 0:
            return 100
        return round((self.score / self.max_score) * 100)

    def to_dict(self) -> dict[str, Any]:
        return {
            "arch": self.arch,
            "cpu_vendor": self.cpu_vendor,
            "gpu_vendor": self.gpu_vendor,
            "score": self.score,
            "max_score": self.max_score,
            "score_pct": self.score_pct,
            "items": [item.to_dict() for item in self.items],
            "shader_cache_env": dict(self.shader_cache_env),
            "applied_actions": list(self.applied_actions),
        }


def _detect_cpu_vendor(cpuinfo_path: Path | None = None) -> str:
    path = cpuinfo_path if cpuinfo_path is not None else _PROC_CPUINFO
    txt = _read_bounded_sysfs_text(path, max_bytes=32768) or ""
    low = txt.lower()
    if "authenticamd" in low:
        return "amd"
    if "genuineintel" in low:
        return "intel"
    arch = platform.machine().lower()
    if arch in {"aarch64", "arm64"}:
        return "arm64"
    return "unknown"


def _detect_zram_and_disk_swap(swaps_path: Path | None = None) -> tuple[bool, bool]:
    path = swaps_path if swaps_path is not None else _PROC_SWAPS
    txt = _read_bounded_sysfs_text(path, max_bytes=16384) or ""
    has_zram = False
    has_disk_swap = False
    for line in txt.splitlines()[1:]:
        parts = line.split()
        if not parts:
            continue
        dev = parts[0]
        if dev.startswith("/dev/zram"):
            has_zram = True
        else:
            has_disk_swap = True
    return has_zram, has_disk_swap


def _detect_reflink_fstype(target_dir: Path, mounts_path: Path | None = None) -> str | None:
    path = mounts_path if mounts_path is not None else _PROC_MOUNTS
    txt = _read_bounded_sysfs_text(path, max_bytes=65536) or ""
    try:
        resolved = target_dir.expanduser().resolve()
    except (OSError, RuntimeError):
        resolved = target_dir.absolute()
    target_str = str(resolved)
    best_len = -1
    best_fs: str | None = None
    for line in txt.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        mp = parts[1].replace("\\040", " ")
        fs = parts[2].lower()
        if (mp == "/" or target_str == mp or target_str.startswith(mp.rstrip("/") + "/")) and len(
            mp
        ) >= best_len:
            best_len = len(mp)
            best_fs = fs
    return best_fs


def build_turbo_gpu_env(
    paths: SimboxPaths,
    gpu_vendor: str,
    *,
    driver_name: str = "",
) -> dict[str, str]:
    """Build persistent Vulkan shader pipeline cache env vars for AMD, Intel, NVIDIA, or NVK."""
    mesa_dir = paths.shader_cache_dir / "mesa"
    nv_dir = paths.shader_cache_dir / "nvidia"
    use_mesa = gpu_vendor in {"amd", "intel", "cpu", "other", "virtual"} or (
        gpu_vendor == "nvidia" and "nvk" in driver_name.lower()
    )
    env: dict[str, str] = {}
    if use_mesa:
        env["MESA_SHADER_CACHE_DIR"] = str(mesa_dir)
        env["MESA_SHADER_CACHE_MAX_SIZE"] = "2G"
        env["MESA_SHADER_CACHE_DISABLE"] = "false"
    if gpu_vendor == "nvidia" and not use_mesa:
        env["__GL_SHADER_DISK_CACHE"] = "1"
        env["__GL_SHADER_DISK_CACHE_PATH"] = str(nv_dir)
        env["__GL_SHADER_DISK_CACHE_SIZE"] = str(2 * 1024 * 1024 * 1024)
        env["__GL_SHADER_DISK_CACHE_SKIP_CLEANUP"] = "1"
    return env


def _open_private_dir_no_follow(
    target: Path | str,
    *,
    dir_fd: int | None = None,
    display_path: Path | None = None,
) -> int:
    """Create or open a non-symlink directory owned by current UID, chmod 0o700, and return fd."""
    label = display_path if display_path is not None else Path(target)
    if dir_fd is None:
        p = Path(target)
        if os.path.islink(p):
            raise HostCheckError(f"Refusing symlinked shader cache directory: {label}")
        p.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(FileExistsError):
            os.mkdir(p, 0o700)
        open_target: str | Path = p
    else:
        name = str(target)
        try:
            existing_st = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            existing_st = None
        if existing_st is not None and stat.S_ISLNK(existing_st.st_mode):
            raise HostCheckError(f"Refusing symlinked shader cache directory: {label}")
        with contextlib.suppress(FileExistsError):
            os.mkdir(name, 0o700, dir_fd=dir_fd)
        open_target = name

    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = (
            os.open(open_target, flags)
            if dir_fd is None
            else os.open(open_target, flags, dir_fd=dir_fd)
        )
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise HostCheckError(f"Shader cache path is not a directory: {label}")
        if st.st_uid != os.geteuid():
            raise HostCheckError(f"Shader cache directory not owned by current user: {label}")
        os.fchmod(fd, 0o700)
        out_fd, fd = fd, -1
        return out_fd
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def apply_host_shader_cache(
    paths: SimboxPaths,
    gpu_vendor: str,
    *,
    driver_name: str = "",
) -> tuple[dict[str, str], list[str]]:
    """Create persistent 0o700 GPU shader cache directories and write `env.sh` atomically."""
    env = build_turbo_gpu_env(paths, gpu_vendor, driver_name=driver_name)
    applied: list[str] = []
    root_fd = -1
    try:
        root_fd = _open_private_dir_no_follow(paths.shader_cache_dir)
        for key in ("MESA_SHADER_CACHE_DIR", "__GL_SHADER_DISK_CACHE_PATH"):
            raw_dir = env.get(key)
            if raw_dir:
                d = Path(raw_dir)
                sub_fd = _open_private_dir_no_follow(d.name, dir_fd=root_fd, display_path=d)
                with contextlib.suppress(OSError):
                    os.close(sub_fd)
                applied.append(f"Prepared persistent shader cache directory: {d}")

        lines = [
            "# Generated by simbox host tune --apply (persistent Vulkan/Metal shader cache)",
            *[f"export {k}={shlex.quote(v)}" for k, v in sorted(env.items())],
            "",
        ]
        payload = ("\n".join(lines)).encode("utf-8")
        env_script = paths.shader_cache_dir / "env.sh"
        try:
            st = os.lstat("env.sh", dir_fd=root_fd)
        except FileNotFoundError:
            st = None
        if st is not None and not stat.S_ISREG(st.st_mode):
            raise HostCheckError(
                f"Refusing to overwrite symlink or non-regular file at {env_script}"
            )
        tmp_name = f".env-{secrets.token_hex(6)}.tmp"
        create_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        tmp_fd = -1
        published = False
        try:
            tmp_fd = os.open(tmp_name, create_flags, 0o600, dir_fd=root_fd)
            view = memoryview(payload)
            while view:
                written = os.write(tmp_fd, view)
                if written <= 0:
                    raise OSError("Short write creating shader cache env.sh")
                view = view[written:]
            os.fchmod(tmp_fd, 0o600)
            os.fsync(tmp_fd)
            os.close(tmp_fd)
            tmp_fd = -1
            os.replace(tmp_name, "env.sh", src_dir_fd=root_fd, dst_dir_fd=root_fd)
            published = True
            with contextlib.suppress(OSError):
                os.fsync(root_fd)
        finally:
            if tmp_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(tmp_fd)
            if not published:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_name, dir_fd=root_fd)
        applied.append(f"Wrote portable shader cache profile: {env_script}")
    except HostCheckError:
        raise
    except (OSError, UnicodeEncodeError) as exc:
        raise HostCheckError(f"Failed to configure persistent GPU shader cache: {exc}") from exc
    finally:
        if root_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(root_fd)
    return env, applied


def audit_host_turbo(
    paths: SimboxPaths,
    *,
    gpus: Sequence[Mapping[str, str]] = (),
    apply_userspace: bool = False,
    vulkan_probe_ok: bool = True,
) -> HostTurboReport:
    """Audit host performance across Intel, AMD, NVIDIA, x86_64, and ARM64 Linux."""
    from simbox.doctor import _is_software_vulkan_gpu

    arch = platform.machine().lower()
    cpu_vendor = _detect_cpu_vendor()
    hw_gpus = [g for g in gpus if not _is_software_vulkan_gpu(dict(g))]
    driver_name = ""
    if hw_gpus:
        primary = hw_gpus[0]
        raw_vid = str(primary.get("vendor_id", "")).strip().lower()
        if raw_vid.startswith("0x"):
            raw_vid = raw_vid[2:]
        vid = raw_vid.lstrip("0")
        driver_name = str(primary.get("driver_name", ""))
        gpu_type_arg = (
            "virtual" if primary.get("device_type") == "PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU" else ""
        )
        gpu_vendor = classify_gpu_vendor(
            pci=f"{vid}:0000" if vid else "",
            name=str(primary.get("device_name", "")),
            driver=driver_name,
            gpu_type=gpu_type_arg,
        )
    elif gpus:
        gpu_vendor = "cpu"
    elif not vulkan_probe_ok:
        gpu_vendor = "unknown"
    else:
        gpu_vendor = "cpu"

    applied: list[str] = []
    if gpu_vendor == "unknown":
        shader_env: dict[str, str] = {}
    elif apply_userspace:
        shader_env, applied = apply_host_shader_cache(paths, gpu_vendor, driver_name=driver_name)
    else:
        shader_env = build_turbo_gpu_env(paths, gpu_vendor, driver_name=driver_name)

    items: list[HostTuneItem] = []

    # 1. Persistent Vulkan / Metal shader pipeline cache (vendor-matched + effective env check)
    if gpu_vendor == "unknown":
        items.append(
            HostTuneItem(
                key="shader_cache",
                title="Vulkan Shader Pipeline Cache (UNKNOWN)",
                status="tunable",
                summary="Vulkan GPU probe unavailable; skipped shader cache configuration",
                impact="Cannot configure vendor shader cache until Vulkan GPU detection succeeds",
                remediation=(
                    "Install vulkan-tools (vulkaninfo) and GPU Vulkan ICD drivers, "
                    "then run 'simbox host tune --apply'."
                ),
                weight=15,
            )
        )
    else:
        env_script = paths.shader_cache_dir / "env.sh"
        use_nv_cache = "__GL_SHADER_DISK_CACHE_PATH" in shader_env
        vendor_cache_dir = paths.shader_cache_dir / ("nvidia" if use_nv_cache else "mesa")
        vendor_env_key = "__GL_SHADER_DISK_CACHE_PATH" if use_nv_cache else "MESA_SHADER_CACHE_DIR"
        simbox_cache_prepared = (
            not paths.shader_cache_dir.is_symlink()
            and env_script.is_file()
            and not env_script.is_symlink()
            and vendor_cache_dir.is_dir()
            and not vendor_cache_dir.is_symlink()
        )
        host_env_cache_ready = bool(os.environ.get(vendor_env_key, "").strip())
        if use_nv_cache:
            explicit_disable_var = (
                "__GL_SHADER_DISK_CACHE=0"
                if os.environ.get("__GL_SHADER_DISK_CACHE", "").strip() == "0"
                else ""
            )
        else:
            mesa_disable_val = os.environ.get("MESA_SHADER_CACHE_DISABLE", "").strip().lower()
            explicit_disable_var = (
                f"MESA_SHADER_CACHE_DISABLE="
                f"{os.environ.get('MESA_SHADER_CACHE_DISABLE', '').strip()}"
                if mesa_disable_val in {"1", "true", "yes"}
                else ""
            )

        cache_enabled = (simbox_cache_prepared or host_env_cache_ready) and not explicit_disable_var
        if explicit_disable_var:
            cache_summary = (
                f"Shader cache prepared ({env_script}) but disabled by {explicit_disable_var}"
                if simbox_cache_prepared
                else f"Shader cache explicitly disabled by {explicit_disable_var}"
            )
            cache_remediation = f"Unset {explicit_disable_var.split('=', 1)[0]} to enable caching."
        elif simbox_cache_prepared:
            cache_summary = f"Persistent shader cache enabled ({env_script})"
            cache_remediation = ""
        elif host_env_cache_ready:
            cache_summary = f"Host {vendor_env_key} configured"
            cache_remediation = ""
        else:
            cache_summary = (
                f"Default ephemeral cache ({gpu_vendor.upper()}); "
                "first-launch Metal shaders recompile"
            )
            cache_remediation = "Run 'simbox host tune --apply' (no root required)."

        items.append(
            HostTuneItem(
                key="shader_cache",
                title=f"Vulkan Shader Pipeline Cache ({gpu_vendor.upper()})",
                status="optimal" if cache_enabled else "tunable",
                summary=cache_summary,
                impact="Eliminates Metal->SPIR-V pipeline compilation stutters across boots",
                remediation=cache_remediation,
                weight=15,
            )
        )

    # 2. Zero-copy GPU buffer sharing (/dev/udmabuf vs NVIDIA direct)
    udmabuf_ok = has_usable_udmabuf()
    if gpu_vendor == "nvidia":
        items.append(
            HostTuneItem(
                key="gpu_zero_copy",
                title="GPU Zero-Copy Transport (NVIDIA)",
                status="optimal",
                summary=(
                    "NVIDIA uses VK_EXT_external_memory_host direct zero-copy "
                    "(/dev/udmabuf not needed)"
                ),
                impact="Full 60fps Metal IOSurface zero-copy on NVIDIA Vulkan",
                weight=20,
            )
        )
    elif gpu_vendor in {"amd", "intel"}:
        items.append(
            HostTuneItem(
                key="gpu_zero_copy",
                title=f"GPU Zero-Copy Transport ({gpu_vendor.upper()} /dev/udmabuf)",
                status="optimal" if udmabuf_ok else "tunable",
                summary=(
                    "/dev/udmabuf is R/W (zero-copy DMA-BUF active)"
                    if udmabuf_ok
                    else "/dev/udmabuf not R/W — falling back to mirrored CPU copies"
                ),
                impact="Eliminates per-frame IOSurface memcpy overhead (~60fps Metal)",
                remediation=(
                    ""
                    if udmabuf_ok
                    else 'Add udev rule: KERNEL=="udmabuf", GROUP="kvm", MODE="0660" and re-login.'
                ),
                weight=20,
            )
        )
    elif gpu_vendor in {"virtual", "other"}:
        items.append(
            HostTuneItem(
                key="gpu_zero_copy",
                title=f"GPU Rendering Mode ({gpu_vendor.upper()} Vulkan)",
                status="info",
                summary=f"Hardware/virtualized Vulkan GPU detected ({driver_name or gpu_vendor})",
                impact="Vulkan Metal acceleration active via host driver",
                weight=10,
            )
        )
    elif gpu_vendor == "unknown":
        items.append(
            HostTuneItem(
                key="gpu_zero_copy",
                title="GPU Rendering Mode (Vulkan Probe Unavailable)",
                status="tunable",
                summary="Vulkan GPU detection unavailable (install vulkan-tools / vulkaninfo)",
                impact="Cannot verify hardware GPU zero-copy transport until Vulkan is detected",
                remediation="Install vulkan-tools (vulkaninfo) and GPU Vulkan ICD drivers.",
                weight=10,
            )
        )
    else:
        items.append(
            HostTuneItem(
                key="gpu_zero_copy",
                title="GPU Rendering Mode (CPU / Lavapipe)",
                status="info",
                summary="Software Vulkan (lavapipe) — portable headless/CI rendering",
                impact=(
                    "Functional without hardware GPU; attach AMD/Intel/NVIDIA GPU for 60fps Metal"
                ),
                weight=10,
            )
        )

    # 3. KVM interrupt virtualization (AMD AVIC / Intel APICv / ARM64 native KVM)
    if cpu_vendor == "amd":
        avic_val = (_read_bounded_sysfs_text(_SYS_KVM_AMD_AVIC) or "").lower()
        avic_on = avic_val in {"1", "y", "yes", "true"}
        items.append(
            HostTuneItem(
                key="kvm_irq_accel",
                title="AMD-V Hardware Interrupt Virtualization (AVIC)",
                status="optimal" if avic_on else "tunable",
                summary=f"kvm_amd.avic={avic_val or 'unknown'}",
                impact="Reduces macOS KVM VM-exits by 10-20% under high I/O & UI frame rates",
                remediation=(
                    ""
                    if avic_on
                    else "Add 'options kvm_amd avic=1' to /etc/modprobe.d/kvm.conf and reboot."
                ),
                weight=15,
            )
        )
    elif cpu_vendor == "intel":
        apicv_val = (_read_bounded_sysfs_text(_SYS_KVM_INTEL_APICV) or "").lower()
        apicv_on = apicv_val in {"1", "y", "yes", "true"}
        items.append(
            HostTuneItem(
                key="kvm_irq_accel",
                title="Intel VT-x Hardware Interrupt Virtualization (APICv)",
                status="optimal" if apicv_on else "tunable",
                summary=f"kvm_intel.enable_apicv={apicv_val or 'unknown'}",
                impact="Reduces macOS KVM VM-exits by 10-20% under high I/O & UI frame rates",
                remediation=(
                    ""
                    if apicv_on
                    else (
                        "Add 'options kvm_intel enable_apicv=1' to "
                        "/etc/modprobe.d/kvm.conf and reboot."
                    )
                ),
                weight=15,
            )
        )
    elif arch in {"aarch64", "arm64"}:
        try:
            kvm_st = os.stat(_DEV_KVM)
            kvm_ok = stat.S_ISCHR(kvm_st.st_mode) and os.access(_DEV_KVM, os.R_OK | os.W_OK)
        except OSError:
            kvm_ok = False
        page_sz = os.sysconf("SC_PAGESIZE") if hasattr(os, "sysconf") else 4096
        items.append(
            HostTuneItem(
                key="kvm_irq_accel",
                title="ARM64 Native KVM Acceleration",
                status="optimal" if kvm_ok else "tunable",
                summary=(
                    f"/dev/kvm {'R/W' if kvm_ok else 'unavailable'} "
                    f"(host page size: {page_sz // 1024} KiB)"
                ),
                impact="Zero-translation native ARM64 KVM speed (98-100% native)",
                remediation="" if kvm_ok else "Enable KVM and add user to the 'kvm' group.",
                weight=20,
            )
        )

    # 4. KSM (Kernel Same-page Merging) for multi-device warm pools
    ksm_run = _read_bounded_sysfs_text(_SYS_KSM_DIR / "run")
    ksm_sharing = _read_bounded_sysfs_text(_SYS_KSM_DIR / "pages_sharing") or ""
    ksm_on = ksm_run == "1"
    saved_mib = 0.0
    ksm_pages = _parse_bounded_ascii_int(ksm_sharing)
    if ksm_pages is not None:
        page_sz = os.sysconf("SC_PAGESIZE") if hasattr(os, "sysconf") else 4096
        saved_mib = (ksm_pages * page_sz) / (1024 * 1024)
    items.append(
        HostTuneItem(
            key="ksm",
            title="Kernel Same-page Merging (KSM)",
            status="optimal" if ksm_on else "tunable",
            summary=(
                f"Active (deduplicating ~{saved_mib:.0f} MiB across devices)"
                if ksm_on
                else "Inactive — multi-device pools won't deduplicate shared iOS runtime pages"
            ),
            impact="Cuts RAM usage by 30-45% when running multiple warm iOS/iPadOS/watchOS devices",
            remediation=(
                ""
                if ksm_on
                else (
                    "Enable KSM: echo 1000 | sudo tee /sys/kernel/mm/ksm/pages_to_scan && "
                    "echo 1 | sudo tee /sys/kernel/mm/ksm/run"
                )
            ),
            weight=15,
        )
    )

    # 5. zram compressed RAM swap (enables x86sim device swap without SSD wear)
    has_zram, has_disk_swap = _detect_zram_and_disk_swap()
    zram_only = has_zram and not has_disk_swap
    items.append(
        HostTuneItem(
            key="zram",
            title="zram Compressed Memory Swap",
            status="optimal" if zram_only else "tunable",
            summary=(
                "zram-only swap active (fast compressed memory for paused/pooled devices)"
                if zram_only
                else (
                    "zram + disk swap active (x86sim auto mode avoids disk swap to prevent stalls)"
                    if has_zram
                    else "No zram swap detected"
                )
            ),
            impact="Shrinks idle/frozen devices from ~2.5 GiB to ~600-900 MiB in RAM",
            remediation=(
                ""
                if zram_only
                else (
                    "Configure systemd zram-generator (zstd) for instant compressed memory pooling."
                )
            ),
            weight=10,
        )
    )

    # 6. Transparent Huge Pages (madvise/always — zero static RAM reservation)
    thp_raw = _read_bounded_sysfs_text(_SYS_THP_ENABLED) or ""
    thp_ok = "[madvise]" in thp_raw or "[always]" in thp_raw
    items.append(
        HostTuneItem(
            key="thp",
            title="Transparent Huge Pages (THP)",
            status="optimal" if thp_ok else "tunable",
            summary=thp_raw or "unavailable",
            impact=(
                "Cuts TLB misses on 2-8 GiB VM & AOT code caches without statically reserving RAM"
            ),
            remediation=(
                ""
                if thp_ok
                else "echo madvise | sudo tee /sys/kernel/mm/transparent_hugepage/enabled"
            ),
            weight=10,
        )
    )

    # 7. Linux io_uring asynchronous disk I/O
    uring_raw = _read_bounded_sysfs_text(_PROC_IO_URING_DISABLED)
    if uring_raw is None:
        items.append(
            HostTuneItem(
                key="io_uring",
                title="Linux io_uring Async Disk I/O",
                status="info",
                summary="kernel.io_uring_disabled sysctl unavailable on this kernel",
                impact="Accelerates QEMU macOS NVMe/virtio-blk disk queues when supported",
                weight=10,
            )
        )
    else:
        uring_ok = uring_raw == "0"
        items.append(
            HostTuneItem(
                key="io_uring",
                title="Linux io_uring Async Disk I/O",
                status="optimal" if uring_ok else "tunable",
                summary=(
                    "Enabled (kernel.io_uring_disabled=0)"
                    if uring_ok
                    else f"Restricted (kernel.io_uring_disabled={uring_raw})"
                ),
                impact="Accelerates QEMU macOS NVMe/virtio-blk disk queues",
                remediation=("" if uring_ok else "sudo sysctl -w kernel.io_uring_disabled=0"),
                weight=10,
            )
        )

    # 8. Reflink / CoW filesystem for instant saved-state & pool device cloning
    fs_type = _detect_reflink_fstype(paths.home)
    reflink_ok = fs_type in {"btrfs", "xfs", "bcachefs"}
    items.append(
        HostTuneItem(
            key="reflink_fs",
            title="Copy-on-Write (Reflink) Filesystem",
            status="optimal" if reflink_ok else "info",
            summary=(
                f"{fs_type} (instant zero-copy device cloning & saved states)"
                if reflink_ok
                else f"{fs_type or 'unknown'} (standard copies; btrfs/xfs enables instant clones)"
            ),
            impact="Instant sub-second saved-state restore & multi-device pool cloning",
            weight=5,
        )
    )

    score = sum(it.weight for it in items if it.status == "optimal")
    max_score = sum(it.weight for it in items if it.status != "info")
    return HostTurboReport(
        arch=arch,
        cpu_vendor=cpu_vendor,
        gpu_vendor=gpu_vendor,
        score=score,
        max_score=max_score,
        items=tuple(items),
        shader_cache_env=shader_env,
        applied_actions=tuple(applied),
    )


# ---------------------------------------------------------------------------
# Complete End-to-End Native Turbo & Dev Toolchain Client
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AotFeatureToggle:
    """Single iOS subsystem toggle reported by `x86sim aot features list`."""

    name: str
    enabled: bool
    approx_mb: int
    when: str
    label: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "enabled": self.enabled,
            "approx_mb": self.approx_mb,
            "when": self.when,
            "label": self.label,
        }


def parse_aot_features_list(text: str) -> tuple[str, list[AotFeatureToggle]]:
    """Parse `x86sim aot features list` output in O(N) time."""
    preset = "unknown"
    toggles: list[AotFeatureToggle] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "(preset:" in line:
            after = line.split("(preset:", 1)[1]
            preset_tok = after.split(")", 1)[0].strip()
            if preset_tok:
                preset = preset_tok
            continue
        match = _FEATURE_LINE_RE.match(line)
        if match:
            toggles.append(
                AotFeatureToggle(
                    name=match.group(2),
                    enabled=match.group(1).lower() == "x",
                    approx_mb=int(match.group(3)),
                    when=match.group(4).strip(),
                    label=match.group(5).strip(),
                )
            )
    return preset, toggles


class NativeTurboClient:
    """High-level multi-tier optimization, automation, pooling, and dev client for `x86sim`."""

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

    def _effective_env(self) -> dict[str, str] | None:
        merged: dict[str, str] = {}
        # Auto-wire persistent shader cache dirs when configured via `host tune --apply`.
        cache_root = self._paths.shader_cache_dir
        if not cache_root.is_symlink() and cache_root.is_dir():
            mesa_dir = cache_root / "mesa"
            nv_dir = cache_root / "nvidia"
            if not mesa_dir.is_symlink() and mesa_dir.is_dir():
                for k, v in build_turbo_gpu_env(self._paths, "amd").items():
                    if k not in os.environ:
                        merged[k] = v
            if not nv_dir.is_symlink() and nv_dir.is_dir():
                for k, v in build_turbo_gpu_env(self._paths, "nvidia").items():
                    if k not in os.environ:
                        merged[k] = v
        if self._env_overrides:
            merged.update(self._env_overrides)
        return merged or None

    def _run(
        self,
        args: Sequence[str],
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
        allowed_returncodes: frozenset[int] = frozenset({0}),
        cwd: Path | str | None = None,
    ) -> str:
        run_kwargs: dict[str, Any] = {
            "timeout": timeout,
            "env_overrides": self._effective_env(),
            "allowed_returncodes": allowed_returncodes,
        }
        if cwd is not None:
            run_kwargs["cwd"] = cwd
        proc = _run_x86sim(
            self.binary,
            args,
            **run_kwargs,
        )
        return proc.stdout

    def _run_interactive(
        self,
        args: Sequence[str],
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
        allowed_returncodes: frozenset[int] = frozenset({0}),
        cwd: Path | str | None = None,
    ) -> None:
        run_kwargs: dict[str, Any] = {
            "timeout": timeout,
            "env_overrides": self._effective_env(),
            "allowed_returncodes": allowed_returncodes,
        }
        if cwd is not None:
            run_kwargs["cwd"] = cwd
        _run_x86sim_interactive(
            self.binary,
            args,
            **run_kwargs,
        )

    def _run_json(
        self,
        args: Sequence[str],
        *,
        label: str,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
        allowed_returncodes: frozenset[int] = frozenset({0}),
    ) -> dict[str, Any]:
        raw = self._run(args, timeout=timeout, allowed_returncodes=allowed_returncodes)
        try:
            doc = _strict_json_loads(raw)
        except (json.JSONDecodeError, ValueError) as exc:
            raise HostCheckError(f"Failed to parse x86sim {label} JSON: {exc}") from exc
        if not isinstance(doc, dict):
            raise HostCheckError(f"x86sim {label} JSON root must be an object")
        return doc

    # --- Tier 1: Warm Device Pools & KSM ---

    def pool_status(self, *, pool: str = "pool", timeout: float = 30.0) -> dict[str, Any]:
        clean_pool = _validate_safe_name(pool, "pool name")
        return self._run_json(
            ["pool", "status", "--pool", clean_pool, "--json"],
            label="pool status",
            timeout=timeout,
        )

    def pool_up(
        self,
        count: int,
        *,
        pool: str = "pool",
        model: str | None = None,
        preset: str | None = None,
        from_saved: str | None = None,
        watch: bool = False,
        watch_model: str | None = None,
        reserve_mb: int | None = None,
        force: bool = False,
        timeout: float = 600.0,
    ) -> dict[str, Any]:
        clean_pool = _validate_safe_name(pool, "pool name")
        clean_count = _validate_non_neg_int(count, label="count", max_value=32)
        if clean_count < 1:
            raise IphoneBridgeError("Pool count must be >= 1")
        args = ["pool", "up", str(clean_count), "--pool", clean_pool]
        if model is not None:
            args.extend(["--model", _validate_model_name(model)])
        if preset is not None:
            if preset not in _VALID_POOL_PRESETS:
                valid = ", ".join(sorted(_VALID_POOL_PRESETS))
                raise HostCheckError(f"Invalid pool preset {preset!r}; expected one of: {valid}")
            args.extend(["--preset", preset])
        if from_saved is not None:
            args.extend(["--from", _validate_safe_name(from_saved, "saved state name")])
        if watch_model is not None:
            args.extend(["--watch-model", _validate_model_name(watch_model)])
        elif watch:
            args.append("--watch")
        if reserve_mb is not None:
            clean_res = _validate_non_neg_int(reserve_mb, label="reserve_mb", max_value=1_048_576)
            args.extend(["--reserve-mb", str(clean_res)])
        if force:
            args.append("--force")
        args.append("--json")
        return self._run_json(args, label="pool up", timeout=timeout)

    def pool_take(
        self,
        *,
        pool: str = "pool",
        ttl: int = 1800,
        reset: str = "apps",
        wait: int = 0,
        paired_watch: bool = False,
        priority: str = "normal",
        holder: str | None = None,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        clean_pool = _validate_safe_name(pool, "pool name")
        clean_ttl = _validate_non_neg_int(ttl, label="ttl", max_value=86_400)
        if clean_ttl < 10:
            raise HostCheckError("Pool lease --ttl must be >= 10 seconds")
        if reset not in _VALID_RESET_MODES:
            valid = ", ".join(sorted(_VALID_RESET_MODES))
            raise HostCheckError(f"Invalid pool reset mode {reset!r}; expected one of: {valid}")
        if priority not in _VALID_PRIORITIES:
            valid = ", ".join(sorted(_VALID_PRIORITIES))
            raise HostCheckError(f"Invalid pool priority {priority!r}; expected one of: {valid}")
        clean_wait = _validate_non_neg_int(wait, label="wait", max_value=3600)
        clean_timeout = _validate_timeout(timeout)

        args = [
            "pool",
            "take",
            "--pool",
            clean_pool,
            "--ttl",
            str(clean_ttl),
            "--reset",
            reset,
            "--priority",
            priority,
        ]
        if clean_wait > 0:
            args.extend(["--wait", str(clean_wait)])
        if paired_watch:
            args.append("--paired-watch")
        if holder is not None:
            args.extend(["--holder", _validate_non_flag_text(holder, "holder")])
        args.append("--json")
        return self._run_json(
            args, label="pool take", timeout=max(clean_timeout, float(clean_wait) + 30.0)
        )

    def pool_release(
        self,
        device: str,
        *,
        pool: str = "pool",
        reset: str | None = None,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        clean_pool = _validate_safe_name(pool, "pool name")
        args = ["pool", "release", clean_dev, "--pool", clean_pool]
        if reset is not None:
            if reset not in _VALID_RESET_MODES:
                valid = ", ".join(sorted(_VALID_RESET_MODES))
                raise HostCheckError(f"Invalid pool reset mode {reset!r}; expected one of: {valid}")
            args.extend(["--reset", reset])
        args.append("--json")
        return self._run_json(args, label="pool release", timeout=timeout)

    def pool_renew(
        self,
        device: str,
        *,
        pool: str = "pool",
        ttl: int = 1800,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        clean_pool = _validate_safe_name(pool, "pool name")
        clean_ttl = _validate_non_neg_int(ttl, label="ttl", max_value=86_400)
        if clean_ttl < 10:
            raise HostCheckError("Pool lease --ttl must be >= 10 seconds")
        return self._run_json(
            ["pool", "renew", clean_dev, "--pool", clean_pool, "--ttl", str(clean_ttl), "--json"],
            label="pool renew",
            timeout=timeout,
        )

    def pool_down(
        self,
        *,
        pool: str = "pool",
        delete: bool = False,
        force: bool = False,
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        clean_pool = _validate_safe_name(pool, "pool name")
        args = ["pool", "down", "--pool", clean_pool]
        if delete:
            args.append("--delete")
        if force:
            args.append("--force")
        args.append("--json")
        return self._run_json(args, label="pool down", timeout=timeout)

    def pool_ksm(self, mode: str | None = None, *, timeout: float = 30.0) -> dict[str, Any]:
        args = ["pool", "ksm"]
        if mode is not None:
            if mode not in _VALID_KSM_MODES:
                valid = ", ".join(sorted(_VALID_KSM_MODES))
                raise HostCheckError(f"Invalid KSM mode {mode!r}; expected one of: {valid}")
            args.append(mode)
        args.append("--json")
        return self._run_json(args, label="pool ksm", timeout=timeout)

    # --- Tier 1: Paused Cgroup / SIGSTOP Freeze & Instant (<300ms) Thaw ---

    def freeze_device(
        self,
        device: str,
        *,
        proc_root: Path | None = None,
        cgroup_root: Path | None = None,
        exclusive_cgroup: bool | None = None,
        timeout: float = 30.0,
    ) -> FrozenDeviceRecord:
        """Freeze a running Linux-native device at 0% CPU for instant <300ms wake."""
        clean_dev = _validate_device_name(device)
        clean_timeout = _validate_timeout(timeout)
        state_file = self._paths.native_freeze_dir / f"{clean_dev}.json"
        allow_cgroup_freeze = (
            exclusive_cgroup
            if exclusive_cgroup is not None
            else os.environ.get("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "").strip() == "1"
        )

        with _dir_advisory_lock(self._paths.native_freeze_dir, ".freeze.lock"):
            existing_doc = _read_bounded_json_file(state_file, max_bytes=_MAX_FREEZE_STATE_BYTES)
            if FrozenDeviceRecord.from_dict(existing_doc) is not None:
                raise IphoneBridgeError(
                    f"Native device {clean_dev!r} is already recorded as frozen",
                    hint=f"Wake it first with 'simbox turbo thaw {clean_dev}'.",
                )

            ps_pids: list[int] = []
            try:
                ps_doc = self.ps(clean_dev, timeout=clean_timeout)
                raw_procs = ps_doc.get("processes") or ps_doc.get("procs") or []
                if isinstance(raw_procs, list):
                    for entry in raw_procs:
                        if not isinstance(entry, dict):
                            continue
                        for key in ("linux_pid", "host_pid"):
                            val = entry.get(key)
                            if (
                                isinstance(val, int)
                                and not isinstance(val, bool)
                                and 1 < val <= _MAX_LINUX_PID
                            ):
                                ps_pids.append(val)
            except SimboxError:
                pass

            pids = _discover_device_pids(clean_dev, ps_pids=ps_pids, proc_root=proc_root)
            if not pids:
                raise IphoneBridgeError(
                    f"No running Linux processes found for native device {clean_dev!r}",
                    hint=f"Boot it first with 'simbox native boot {clean_dev}'.",
                )

            # Only use cgroup.freeze when the cgroup manager explicitly guarantees
            # exclusive device ownership across the write; otherwise use race-free pidfd handles.
            cg_file = (
                _find_dedicated_cgroup_freeze_file(
                    pids, clean_dev, proc_root=proc_root, cgroup_root=cgroup_root
                )
                if allow_cgroup_freeze
                else None
            )
            now_iso = datetime.now(UTC).isoformat()
            allowed_pid_set = frozenset(p for p, _ in pids)

            if cg_file is not None:
                try:
                    cg_dev, cg_ino = _write_cgroup_freeze_value(
                        cg_file,
                        "1",
                        device_name=clean_dev,
                        cgroup_root=cgroup_root,
                        allowed_pids=allowed_pid_set,
                        wait_frozen_timeout=min(clean_timeout, 5.0),
                    )
                except _CgroupFreezeUncertainError as exc:
                    # Persist an actionable record so the operator can still thaw the cgroup.
                    uncertain_record = FrozenDeviceRecord(
                        device=clean_dev,
                        method="cgroup_v2",
                        frozen_at=now_iso,
                        cgroup_freeze_file=str(cg_file),
                        pids=tuple(pids),
                        cgroup_dev=exc.cgroup_dev,
                        cgroup_ino=exc.cgroup_ino,
                    )
                    try:
                        atomic_write_json(state_file, uncertain_record.to_dict())
                    except OSError as save_exc:
                        raise IphoneBridgeError(
                            f"Cgroup freeze for {clean_dev!r} could not be confirmed or reverted "
                            f"and saving recovery state {state_file} failed ({save_exc}); "
                            f"unfreeze manually with: echo 0 > {cg_file}"
                        ) from exc
                    if exc.cause is not None and not isinstance(exc.cause, Exception):
                        raise exc.cause from exc
                    raise IphoneBridgeError(exc.message) from exc
                record = FrozenDeviceRecord(
                    device=clean_dev,
                    method="cgroup_v2",
                    frozen_at=now_iso,
                    cgroup_freeze_file=str(cg_file),
                    pids=tuple(pids),
                    cgroup_dev=cg_dev,
                    cgroup_ino=cg_ino,
                )
            else:
                my_uid = os.geteuid()
                stopped_handles: list[tuple[int, int, int]] = []
                try:
                    try:
                        for pid, starttime in pids:
                            pidfd = _open_verified_pidfd(
                                pid, my_uid, starttime, proc_root=proc_root
                            )
                            if pidfd is None:
                                continue
                            try:
                                signal.pidfd_send_signal(pidfd, signal.SIGSTOP)
                            except ProcessLookupError:
                                with contextlib.suppress(OSError):
                                    os.close(pidfd)
                                continue
                            except BaseException:
                                with contextlib.suppress(OSError):
                                    os.close(pidfd)
                                raise
                            stopped_handles.append((pid, starttime, pidfd))
                    except BaseException as exc:
                        for _spid, _stime, spidfd in stopped_handles:
                            with contextlib.suppress(OSError):
                                signal.pidfd_send_signal(spidfd, signal.SIGCONT)
                        if isinstance(exc, OSError):
                            raise IphoneBridgeError(
                                f"Failed to freeze native device {clean_dev!r}: {exc}"
                            ) from exc
                        raise
                    stopped = [(p, st) for p, st, _fd in stopped_handles]
                finally:
                    for _spid, _stime, spidfd in stopped_handles:
                        with contextlib.suppress(OSError):
                            os.close(spidfd)
                if not stopped:
                    raise IphoneBridgeError(
                        f"All processes for native device {clean_dev!r} exited before freeze"
                    )
                record = FrozenDeviceRecord(
                    device=clean_dev,
                    method="sigstop",
                    frozen_at=now_iso,
                    cgroup_freeze_file=None,
                    pids=tuple(stopped),
                )
            try:
                atomic_write_json(state_file, record.to_dict())
            except BaseException as exc:
                self._thaw_record_best_effort(record, proc_root=proc_root, cgroup_root=cgroup_root)
                if isinstance(exc, OSError):
                    raise IphoneBridgeError(
                        f"Failed to save freeze metadata for {clean_dev!r}: {exc}"
                    ) from exc
                raise
        return record

    def _thaw_record_best_effort(
        self,
        record: FrozenDeviceRecord,
        *,
        proc_root: Path | None = None,
        cgroup_root: Path | None = None,
    ) -> int:
        resumed = 0
        if record.method == "cgroup_v2" and record.cgroup_freeze_file:
            expected_id = (
                (record.cgroup_dev, record.cgroup_ino)
                if record.cgroup_dev is not None and record.cgroup_ino is not None
                else None
            )
            with contextlib.suppress(IphoneBridgeError, OSError):
                _write_cgroup_freeze_value(
                    Path(record.cgroup_freeze_file),
                    "0",
                    device_name=record.device,
                    cgroup_root=cgroup_root,
                    expected_identity=expected_id,
                )
            return 0
        my_uid = os.geteuid()
        for pid, starttime in record.pids:
            pidfd: int | None = None
            try:
                pidfd = _open_verified_pidfd(pid, my_uid, starttime, proc_root=proc_root)
                if pidfd is None:
                    continue
                with contextlib.suppress(OSError):
                    signal.pidfd_send_signal(pidfd, signal.SIGCONT)
                    resumed += 1
            except OSError:
                continue
            finally:
                if pidfd is not None and pidfd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(pidfd)
        return resumed

    def thaw_device(
        self,
        device: str,
        *,
        proc_root: Path | None = None,
        cgroup_root: Path | None = None,
    ) -> dict[str, Any]:
        """Instantaneously wake a frozen native device (<300ms)."""
        clean_dev = _validate_device_name(device)
        t0 = time.monotonic()
        state_file = self._paths.native_freeze_dir / f"{clean_dev}.json"
        cgroup_unfrozen: bool | None = None
        stale_record_retired = False
        resumed: int | None = None
        with _dir_advisory_lock(self._paths.native_freeze_dir, ".freeze.lock"):
            doc = _read_bounded_json_file(state_file, max_bytes=_MAX_FREEZE_STATE_BYTES)
            record = FrozenDeviceRecord.from_dict(doc)
            if record is None or record.device != clean_dev:
                raise IphoneBridgeError(
                    f"Native device {clean_dev!r} is not recorded as frozen",
                    hint="Run 'simbox turbo frozen' to list currently frozen devices.",
                )
            if record.method == "cgroup_v2":
                if not record.cgroup_freeze_file:
                    raise IphoneBridgeError(
                        f"Corrupted cgroup freeze state for {clean_dev!r}: missing cgroup path"
                    )
                expected_id = (
                    (record.cgroup_dev, record.cgroup_ino)
                    if record.cgroup_dev is not None and record.cgroup_ino is not None
                    else None
                )
                try:
                    _write_cgroup_freeze_value(
                        Path(record.cgroup_freeze_file),
                        "0",
                        device_name=clean_dev,
                        cgroup_root=cgroup_root,
                        expected_identity=expected_id,
                    )
                    cgroup_unfrozen = True
                except _CgroupGoneError:
                    # Confirmed gone (host rebooted or empty frozen cgroup removed): retire record.
                    cgroup_unfrozen = False
                    stale_record_retired = True
            else:
                resumed_count = 0
                my_uid = os.geteuid()
                for pid, starttime in record.pids:
                    pidfd: int | None = None
                    try:
                        pidfd = _open_verified_pidfd(pid, my_uid, starttime, proc_root=proc_root)
                        if pidfd is None:
                            continue
                        try:
                            signal.pidfd_send_signal(pidfd, signal.SIGCONT)
                            resumed_count += 1
                        except ProcessLookupError:
                            continue
                        except OSError as exc:
                            raise IphoneBridgeError(
                                f"Failed to resume PID {pid} for {clean_dev!r}: {exc}"
                            ) from exc
                    except OSError as exc:
                        raise IphoneBridgeError(
                            f"Failed to open handle for PID {pid} ({clean_dev!r}): {exc}"
                        ) from exc
                    finally:
                        if pidfd is not None and pidfd >= 0:
                            with contextlib.suppress(OSError):
                                os.close(pidfd)
                resumed = resumed_count
            try:
                state_file.unlink(missing_ok=True)
            except OSError as exc:
                logger.warning("Failed to remove freeze state file %s: %s", state_file, exc)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        result: dict[str, Any] = {
            "device": clean_dev,
            "method": record.method,
            "recorded_pids": len(record.pids),
            "resumed_processes": resumed,
            "wake_ms": round(elapsed_ms, 2),
        }
        if record.method == "cgroup_v2":
            result["cgroup_unfrozen"] = bool(cgroup_unfrozen)
            result["stale_record_retired"] = stale_record_retired
        return result

    def list_frozen_devices(self) -> list[FrozenDeviceRecord]:
        """List all currently recorded frozen native simulator devices."""
        freeze_dir = self._paths.native_freeze_dir
        if not freeze_dir.is_dir():
            return []
        records: list[FrozenDeviceRecord] = []
        with _dir_advisory_lock(freeze_dir, ".freeze.lock"):
            try:
                candidates = sorted(freeze_dir.glob("*.json"))
            except OSError:
                return []
            for path in candidates:
                doc = _read_bounded_json_file(path, max_bytes=_MAX_FREEZE_STATE_BYTES)
                rec = FrozenDeviceRecord.from_dict(doc)
                if rec is not None:
                    records.append(rec)
        return records

    # --- Tier 1: Saved Reflink Device States ---

    def saved_list(self, *, sizes: bool = False, timeout: float = 30.0) -> dict[str, Any]:
        args = ["saved", "list"]
        if sizes:
            args.append("--sizes")
        args.append("--json")
        return self._run_json(args, label="saved list", timeout=timeout)

    def saved_save(
        self,
        device: str,
        state_name: str,
        *,
        replace: bool = False,
        timeout: float = 300.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        clean_state = _validate_safe_name(state_name, "saved state name")
        args = ["saved", "save", clean_dev, clean_state]
        if replace:
            args.append("--replace")
        return self._run(args, timeout=timeout).strip()

    def saved_restore(
        self,
        state_name: str,
        new_device: str,
        *,
        replace: bool = False,
        timeout: float = 300.0,
    ) -> str:
        clean_state = _validate_safe_name(state_name, "saved state name")
        clean_dev = _validate_device_name(new_device)
        args = ["saved", "restore", clean_state, clean_dev]
        if replace:
            args.append("--replace")
        return self._run(args, timeout=timeout).strip()

    def saved_delete(self, state_name: str, *, timeout: float = 60.0) -> str:
        clean_state = _validate_safe_name(state_name, "saved state name")
        return self._run(["saved", "delete", clean_state], timeout=timeout).strip()

    # --- Tier 1: Host Limits & Memory Swap Control ---

    def limits_status(self, *, timeout: float = 30.0) -> dict[str, Any]:
        return self._run_json(["limits", "--json"], label="limits", timeout=timeout)

    def limits_set(
        self,
        settings: Mapping[str, str],
        *,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        if not settings:
            raise HostCheckError("Specify at least one KEY=VALUE setting for host limits")
        pairs: list[str] = []
        for k, v in settings.items():
            ck, cv = _validate_limit_kv(k, v)
            pairs.append(f"{ck}={cv}")
        self._run(["limits", "set", *pairs], timeout=timeout)
        return self.limits_status(timeout=timeout)

    def limits_device(
        self,
        device: str,
        *,
        mem_max: str | None = None,
        cpu_quota: str | None = None,
        cpu_weight: int | None = None,
        io_max: str | None = None,
        io_iops: int | None = None,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        args = ["limits", "device", clean_dev]
        added = False
        if mem_max is not None:
            if not isinstance(mem_max, str) or not _NON_EMPTY_LIMIT_VALUE_RE.match(mem_max):
                raise HostCheckError(f"Invalid mem_max value: {mem_max!r}")
            args.append(f"mem_max={mem_max}")
            added = True
        if cpu_quota is not None:
            if not isinstance(cpu_quota, str) or not _NON_EMPTY_LIMIT_VALUE_RE.match(cpu_quota):
                raise HostCheckError(f"Invalid cpu_quota value: {cpu_quota!r}")
            args.append(f"cpu_quota={cpu_quota}")
            added = True
        if cpu_weight is not None:
            clean_w = _validate_non_neg_int(cpu_weight, label="cpu_weight", max_value=10_000)
            if clean_w < 1:
                raise HostCheckError("cpu_weight must be between 1 and 10000")
            args.append(f"cpu_weight={clean_w}")
            added = True
        if io_max is not None:
            if not isinstance(io_max, str) or not _NON_EMPTY_LIMIT_VALUE_RE.match(io_max):
                raise HostCheckError(f"Invalid io_max value: {io_max!r}")
            args.append(f"io_max={io_max}")
            added = True
        if io_iops is not None:
            clean_iops = _validate_non_neg_int(io_iops, label="io_iops", max_value=10_000_000)
            args.append(f"io_iops={clean_iops}")
            added = True
        if not added:
            raise HostCheckError(
                "Specify at least one device cap: "
                "mem_max, cpu_quota, cpu_weight, io_max, or io_iops"
            )
        return self._run(args, timeout=timeout).strip()

    # --- Tier 1: Ultra-Fast Zero-Encode UI Automation, Live Streaming & Visual Diff ---

    def snapshot(
        self,
        device: str,
        *,
        diff: bool = False,
        all_elements: bool = False,
        compact: bool = False,
        ocr: bool = False,
        as_json: bool = True,
        timeout: float = 30.0,
    ) -> dict[str, Any] | str:
        clean_dev = _validate_device_name(device)
        if compact and not as_json:
            raise HostCheckError(
                "Conflicting snapshot options: --compact outputs JSON "
                "and cannot be combined with --text"
            )
        args = ["--phone", clean_dev, "snapshot"]
        if diff:
            args.append("--diff")
        if all_elements:
            args.append("--all")
        if ocr:
            args.append("--ocr")
        if compact:
            args.append("--compact")
            return self._run_json(args, label="snapshot", timeout=timeout)
        if as_json:
            args.append("--json")
            return self._run_json(args, label="snapshot", timeout=timeout)
        return self._run(args, timeout=timeout).strip()

    def tap(
        self,
        device: str,
        target: str,
        y: int | None = None,
        *,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        if y is not None:
            if not isinstance(target, str) or not _ASCII_COORD_RE.match(target.strip()):
                raise IphoneBridgeError(f"Expected integer X coordinate (0..16384), got {target!r}")
            clean_x = _validate_non_neg_int(int(target.strip()), label="x", max_value=16_384)
            clean_y = _validate_non_neg_int(y, label="y", max_value=16_384)
            args = ["--phone", clean_dev, "tap", str(clean_x), str(clean_y)]
        else:
            args = ["--phone", clean_dev, "tap", _validate_non_flag_text(target, "tap target")]
        return self._run(args, timeout=timeout).strip()

    def type_text(
        self,
        device: str,
        text: str,
        *,
        into: str | None = None,
        clear: bool = False,
        submit: bool = False,
        keys: bool = False,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        if not isinstance(text, str) or "\x00" in text:
            raise IphoneBridgeError("Invalid text input (NUL bytes are not allowed)")
        args = ["--phone", clean_dev, "type"]
        if into is not None:
            args.extend(["--into", _validate_non_flag_text(into, "target field")])
        if clear:
            args.append("--clear")
        if submit:
            args.append("--submit")
        if keys:
            args.append("--keys")
        args.extend(["--", text])
        return self._run(args, timeout=timeout).strip()

    def wait_for(
        self,
        device: str,
        target: str,
        *,
        gone: bool = False,
        value: str | None = None,
        wait_seconds: float = 15.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        clean_target = _validate_non_flag_text(target, "wait target")
        clean_wait = _validate_timeout(wait_seconds, label="wait_seconds", max_value=3600.0)
        args = [
            "--phone",
            clean_dev,
            "wait-for",
            clean_target,
            "--timeout",
            str(math.ceil(clean_wait)),
        ]
        if gone:
            args.append("--gone")
        if value is not None:
            args.append(f"--value={_validate_value_text(value, 'expected value')}")
        return self._run(args, timeout=clean_wait + 15.0).strip()

    def expect(
        self,
        device: str,
        target: str,
        *,
        gone: bool = False,
        contains: str | None = None,
        value: str | None = None,
        wait_seconds: float = 10.0,
    ) -> tuple[bool, str]:
        clean_dev = _validate_device_name(device)
        clean_target = _validate_non_flag_text(target, "expect target")
        clean_wait = _validate_timeout(wait_seconds, label="wait_seconds", max_value=3600.0)
        args = [
            "--phone",
            clean_dev,
            "expect",
            clean_target,
            "--timeout",
            str(math.ceil(clean_wait)),
        ]
        if gone:
            args.append("--gone")
        if contains is not None:
            args.append(f"--contains={_validate_filter_text(contains, 'contains')}")
        if value is not None:
            args.append(f"--value={_validate_value_text(value, 'value')}")
        proc = _run_x86sim(
            self.binary,
            args,
            timeout=clean_wait + 15.0,
            env_overrides=self._effective_env(),
            allowed_returncodes=frozenset({0, 1}),
        )
        return proc.returncode == 0, (proc.stdout.strip() or proc.stderr.strip())

    def ax_audit(
        self,
        device: str,
        *,
        dynamic_type: bool = False,
        all_rules: bool = False,
        timeout: float = 60.0,
    ) -> tuple[bool, dict[str, Any]]:
        clean_dev = _validate_device_name(device)
        args = ["ax-audit", clean_dev]
        if dynamic_type:
            args.append("--dynamic-type")
        if all_rules:
            args.append("--all")
        args.append("--json")
        resolved = self.binary
        proc = _run_x86sim(
            resolved,
            args,
            timeout=timeout,
            env_overrides=self._effective_env(),
            allowed_returncodes=frozenset({0, 1}),
        )
        if not proc.stdout.strip():
            stderr_snippet = proc.stderr.strip()[:500]
            raise SubprocessError(
                f"x86sim ax-audit failed (exit code {proc.returncode})"
                + (f": {stderr_snippet}" if stderr_snippet else ""),
                cmd=build_x86sim_argv(resolved, args),
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
            )
        try:
            doc = _strict_json_loads(proc.stdout)
            if not isinstance(doc, dict):
                raise ValueError("expected JSON object")
        except (json.JSONDecodeError, ValueError) as exc:
            raise HostCheckError(f"Failed to parse x86sim ax-audit JSON: {exc}") from exc
        return proc.returncode == 0, doc

    def ps(
        self,
        device: str,
        *,
        filter_text: str | None = None,
        sort_by: str | None = None,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        args = ["--phone", clean_dev, "ps"]
        if filter_text is not None:
            args.append(_validate_non_flag_text(filter_text, "process filter"))
        if sort_by is not None:
            if sort_by not in _VALID_PS_SORTS:
                valid = ", ".join(sorted(_VALID_PS_SORTS))
                raise HostCheckError(f"Invalid sort key {sort_by!r}; expected one of: {valid}")
            args.extend(["--sort", sort_by])
        args.append("--json")
        return self._run_json(args, label="ps", timeout=timeout)

    def logs(
        self,
        device: str,
        target: str | None = None,
        *,
        lines: int | None = None,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        args = ["--phone", clean_dev, "logs"]
        if target is not None:
            args.append(_validate_non_flag_text(target, "log target"))
        if lines is not None:
            clean_lines = _validate_non_neg_int(lines, label="lines", max_value=50_000)
            if clean_lines < 1:
                raise HostCheckError("lines must be >= 1")
            args.extend(["--lines", str(clean_lines)])
        return self._run(args, timeout=timeout).strip()

    def fidelity(
        self,
        device: str,
        mode: str | None = None,
        *,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        args = ["--phone", clean_dev, "fidelity"]
        if mode is not None:
            if mode not in _VALID_FIDELITY_MODES:
                valid = ", ".join(sorted(_VALID_FIDELITY_MODES))
                raise HostCheckError(f"Invalid fidelity mode {mode!r}; expected one of: {valid}")
            args.append(mode)
        return self._run(args, timeout=timeout).strip()

    def compare_screen(
        self,
        device: str,
        baseline_path: Path | str,
        *,
        tolerance: int | None = None,
        threshold: str | None = None,
        diff_out: Path | str | None = None,
        record_missing: bool = False,
        timeout: float = 45.0,
    ) -> tuple[bool, dict[str, Any]]:
        clean_dev = _validate_device_name(device)
        baseline_arg = _validate_abs_path_arg(baseline_path, "baseline PNG")
        args = ["compare", clean_dev, baseline_arg]
        if tolerance is not None:
            clean_tol = _validate_non_neg_int(tolerance, label="tolerance", max_value=255)
            args.extend(["--tolerance", str(clean_tol)])
        if threshold is not None:
            if not isinstance(threshold, str) or not _THRESHOLD_RE.match(threshold.strip()):
                raise HostCheckError(f"Invalid compare threshold: {threshold!r}")
            args.extend(["--threshold", threshold.strip()])
        if diff_out is not None:
            args.extend(["--diff", _validate_abs_path_arg(diff_out, "diff PNG")])
        if record_missing:
            args.append("--record-missing")
        args.append("--json")
        resolved = self.binary
        proc = _run_x86sim(
            resolved,
            args,
            timeout=timeout,
            env_overrides=self._effective_env(),
            allowed_returncodes=frozenset({0, 1}),
        )
        if not proc.stdout.strip():
            stderr_snippet = proc.stderr.strip()[:500]
            raise SubprocessError(
                f"x86sim compare failed (exit code {proc.returncode})"
                + (f": {stderr_snippet}" if stderr_snippet else ""),
                cmd=build_x86sim_argv(resolved, args),
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
            )
        try:
            doc = _strict_json_loads(proc.stdout)
            if not isinstance(doc, dict):
                raise ValueError("expected JSON object")
        except (json.JSONDecodeError, ValueError) as exc:
            raise HostCheckError(f"Failed to parse x86sim compare JSON: {exc}") from exc
        return proc.returncode == 0, doc

    def record_start(
        self,
        device: str,
        out_path: Path | str,
        *,
        max_seconds: int = 300,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        out_arg = _validate_abs_path_arg(out_path, "recording output")
        clean_max = _validate_non_neg_int(max_seconds, label="max_seconds", max_value=300)
        if clean_max < 1:
            raise HostCheckError("max_seconds must be between 1 and 300")
        return self._run_json(
            ["record", clean_dev, "start", out_arg, "--max", str(clean_max)],
            label="record start",
            timeout=timeout,
        )

    def record_stop(self, device: str, *, timeout: float = 60.0) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        return self._run_json(["record", clean_dev, "stop"], label="record stop", timeout=timeout)

    def record_status(self, device: str, *, timeout: float = 30.0) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        return self._run_json(
            ["record", clean_dev, "status"], label="record status", timeout=timeout
        )

    def serve_start(
        self,
        *,
        background: bool = True,
        listen: str | None = None,
        tailscale: bool = False,
        funnel: bool = False,
        cloudflared: bool = False,
        ttl: str | None = None,
        timeout: float = 30.0,
    ) -> str:
        tunnels = sum(int(flag) for flag in (tailscale, funnel, cloudflared))
        if tunnels > 1:
            raise HostCheckError(
                "Specify at most one tunnel: --tailscale, --funnel, or --cloudflared"
            )
        args = ["serve"]
        if background:
            args.append("--bg")
        if listen is not None:
            if (
                not isinstance(listen, str)
                or not _LISTEN_ADDR_RE.match(listen.strip())
                or listen.strip().startswith("-")
            ):
                raise HostCheckError(f"Invalid --listen address: {listen!r}")
            args.extend(["--listen", listen.strip()])
        if tailscale:
            args.append("--tailscale")
        elif funnel:
            args.append("--funnel")
        elif cloudflared:
            args.append("--cloudflared")
        if ttl is not None:
            args.extend(["--ttl", _validate_duration(ttl, "ttl")])
        return self._run(args, timeout=timeout).strip()

    def serve_status(self, *, timeout: float = 30.0) -> str:
        return self._run(["serve", "status"], timeout=timeout).strip()

    def serve_stop(self, *, timeout: float = 30.0) -> str:
        return self._run(["serve", "stop"], timeout=timeout).strip()

    def serve_link(
        self,
        *,
        device: str | None = None,
        control: bool = False,
        ttl: str | None = None,
        timeout: float = 30.0,
    ) -> str:
        args = ["serve", "link"]
        if device is not None:
            args.extend(["--phone", _validate_device_name(device)])
        if control:
            args.append("--control")
        if ttl is not None:
            args.extend(["--ttl", _validate_duration(ttl, "ttl")])
        return self._run(args, timeout=timeout).strip()

    # --- Tier 2: Translator Profiles, AOT Features & App CPU Profiling ---

    def translator_show(self, device: str, *, timeout: float = 30.0) -> str:
        clean_dev = _validate_device_name(device)
        return self._run(["translator", clean_dev, "show"], timeout=timeout).strip()

    def translator_set(
        self,
        device: str,
        settings: Mapping[str, str],
        *,
        program: str | None = None,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        if not settings:
            raise HostCheckError("Specify at least one X86SIM_A64_*=VALUE translator setting")
        args = ["translator", clean_dev, "set"]
        if program is not None:
            args.extend(["--program", _validate_safe_name(program, "program name")])
        for k, v in settings.items():
            ck, cv = _validate_translator_kv(k, v)
            args.append(f"{ck}={cv}")
        return self._run(args, timeout=timeout).strip()

    def translator_clear(self, device: str, *, timeout: float = 30.0) -> str:
        clean_dev = _validate_device_name(device)
        return self._run(["translator", clean_dev, "clear"], timeout=timeout).strip()

    def translator_apply_preset(
        self,
        device: str,
        preset: str,
        *,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        if preset not in TRANSLATOR_PRESETS:
            valid = ", ".join(sorted(TRANSLATOR_PRESETS))
            raise HostCheckError(f"Unknown translator preset {preset!r}; expected one of: {valid}")
        kv = TRANSLATOR_PRESETS[preset]
        if not kv:
            out = self.translator_clear(clean_dev, timeout=timeout)
        else:
            out = self.translator_set(clean_dev, kv, timeout=timeout)
        return {
            "device": clean_dev,
            "preset": preset,
            "settings": dict(kv),
            "output": out,
        }

    def aot_config(self, *, timeout: float = 30.0) -> dict[str, Any]:
        return self._run_json(["aot", "config"], label="aot config", timeout=timeout)

    def aot_features_list(self, device: str, *, timeout: float = 30.0) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        raw = self._run(["aot", "--device", clean_dev, "features", "list"], timeout=timeout)
        preset, toggles = parse_aot_features_list(raw)
        return {
            "device": clean_dev,
            "preset": preset,
            "features": [t.to_dict() for t in toggles],
        }

    def aot_features_preset(self, device: str, preset: str, *, timeout: float = 30.0) -> str:
        clean_dev = _validate_device_name(device)
        if preset not in _VALID_POOL_PRESETS:
            valid = ", ".join(sorted(_VALID_POOL_PRESETS))
            raise HostCheckError(f"Invalid AOT feature preset {preset!r}; expected one of: {valid}")
        return self._run(
            ["aot", "--device", clean_dev, "features", "preset", preset], timeout=timeout
        ).strip()

    def aot_features_set(
        self, device: str, feature: str, enabled: bool, *, timeout: float = 30.0
    ) -> str:
        clean_dev = _validate_device_name(device)
        if not isinstance(feature, str) or not _FEATURE_NAME_RE.match(feature):
            raise HostCheckError(f"Invalid AOT feature name: {feature!r}")
        state = "on" if enabled else "off"
        return self._run(
            ["aot", "--device", clean_dev, "features", "set", feature, state], timeout=timeout
        ).strip()

    def profile_app(
        self,
        device: str,
        target: str,
        *,
        seconds: int = 10,
        out_path: Path | str | None = None,
        fmt: str = "text",
        timeout: float = 120.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        clean_target = _validate_non_flag_text(target, "bundle_id or pid")
        clean_secs = _validate_non_neg_int(seconds, label="seconds", max_value=300)
        if clean_secs < 1:
            raise HostCheckError("seconds must be between 1 and 300")
        if fmt not in _VALID_PROFILE_FORMATS:
            valid = ", ".join(sorted(_VALID_PROFILE_FORMATS))
            raise HostCheckError(f"Invalid profile format {fmt!r}; expected one of: {valid}")
        args = [
            "profile",
            clean_dev,
            clean_target,
            "--secs",
            str(clean_secs),
            "--format",
            fmt,
        ]
        if out_path is not None:
            args.extend(["--out", _validate_abs_path_arg(out_path, "profile output")])
        clean_timeout = _validate_timeout(timeout)
        return self._run(args, timeout=max(clean_timeout, float(clean_secs) + 30.0)).strip()

    # --- Tier 2: Incremental App Install with Mach-O AOT Cache Fingerprinting ---

    def _is_app_installed_on_device(
        self,
        device: str,
        bundle_id: str | None,
        *,
        timeout: float = 15.0,
    ) -> bool:
        """Positively verify ``bundle_id`` is currently installed on ``device`` (fail-closed)."""
        if not bundle_id:
            return False
        try:
            proc = _run_x86sim(
                self.binary,
                ["--phone", device, "app-state", bundle_id],
                timeout=min(timeout, 30.0),
                env_overrides=self._effective_env(),
            )
        except SimboxError:
            return False
        raw = proc.stdout.strip()
        if not raw:
            return False
        if raw.startswith("{"):
            try:
                doc = _strict_json_loads(raw)
                if isinstance(doc, dict):
                    return doc.get("installed") is True
            except (json.JSONDecodeError, ValueError):
                return False
        lower = raw.lower()
        if any(
            neg in lower
            for neg in (
                "not installed",
                "not_installed",
                "not-installed",
                "uninstalled",
                "installed: no",
                "installed: false",
                "installed: 0",
                "installed=false",
                "installed=no",
                "installed=0",
                "not found",
                "no such",
            )
        ):
            return False
        if re.search(r"\binstalled\s*[:=]\s*(?:yes|true|1)\b", lower):
            return True
        return any(line.strip() == "installed" for line in lower.splitlines())

    def install_app_smart(
        self,
        device: str,
        app_path: Path | str,
        *,
        if_changed: bool = False,
        timeout: float = 300.0,
    ) -> dict[str, Any]:
        """Install an app bundle with Mach-O LC_UUID diffing and optional skip-if-unchanged."""
        clean_dev = _validate_device_name(device)
        local_path = _validate_path(app_path, "app bundle")
        try:
            resolved_app = local_path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(f"App path does not exist: {local_path}") from exc

        fp: AppBundleFingerprint | None = None
        diff: AppCacheDiff | None = None
        cache_skipped_reason: str | None = None
        if resolved_app.is_dir():
            try:
                fp = inspect_app_bundle(resolved_app)
                diff = diff_app_bundle_cache(self._paths, clean_dev, fp)
            except _BundleScanLimitError as exc:
                # Never let cache scan limits block an ordinary app installation.
                fp = None
                diff = None
                cache_skipped_reason = exc.message

            if (
                if_changed
                and fp is not None
                and diff is not None
                and diff.identical
                and self._is_app_installed_on_device(clean_dev, fp.bundle_id, timeout=timeout)
            ):
                _touch_app_bundle_cache_lru(self._paths, clean_dev, fp.bundle_name)
                return {
                    "device": clean_dev,
                    "app_path": str(resolved_app),
                    "installed": True,
                    "skipped": True,
                    "reason": "bundle_unchanged",
                    "cache_updated": True,
                    "fingerprint": fp.to_dict(),
                    "diff": diff.to_dict(),
                    "output": "",
                }

        out = self._run(
            ["--phone", clean_dev, "install", str(resolved_app)],
            timeout=timeout,
        ).strip()
        cache_updated = False
        cache_warning: str | None = cache_skipped_reason
        if fp is not None:
            try:
                record_app_bundle_cache(self._paths, clean_dev, fp)
                cache_updated = True
            except (SimboxError, OSError) as exc:
                _invalidate_app_bundle_cache_entry(self._paths, clean_dev, fp.bundle_name)
                cache_warning = f"App installed, but cache index update failed: {exc}"
        elif resolved_app.is_dir():
            # Installing an uncached/oversized bundle invalidates any prior cache record.
            _invalidate_app_bundle_cache_entry(self._paths, clean_dev, resolved_app.name)
        result: dict[str, Any] = {
            "device": clean_dev,
            "app_path": str(resolved_app),
            "installed": True,
            "skipped": False,
            "cache_updated": cache_updated,
            "fingerprint": fp.to_dict() if fp is not None else None,
            "diff": diff.to_dict() if diff is not None else None,
            "output": out,
        }
        if cache_warning:
            result["cache_warning"] = cache_warning
        return result

    # --- Tier 3: Complete Mac-Free Dev Toolchain, XCTest, Network Mocking & Test Env ---

    def dev_status(self, *, timeout: float = 30.0) -> dict[str, Any]:
        return self._run_json(["dev", "status", "--json"], label="dev status", timeout=timeout)

    def dev_setup(
        self,
        step: str = "all",
        *,
        mode: str | None = None,
        xip_path: Path | str | None = None,
        ipsw: str | None = None,
        device_model: str | None = None,
        background: bool = False,
        timeout: float = 1800.0,
    ) -> str:
        if step not in _VALID_DEV_SETUP_STEPS:
            valid = ", ".join(sorted(_VALID_DEV_SETUP_STEPS))
            raise HostCheckError(f"Invalid dev setup step {step!r}; expected one of: {valid}")
        if mode is not None and mode not in _VALID_DEV_MODES:
            valid = ", ".join(sorted(_VALID_DEV_MODES))
            raise HostCheckError(f"Invalid dev setup mode {mode!r}; expected one of: {valid}")
        if xip_path is not None and mode == "no-xcode":
            raise HostCheckError(
                "Conflicting dev setup options: --xip cannot be used with --mode no-xcode"
            )
        if (ipsw is not None or device_model is not None) and mode == "full":
            raise HostCheckError(
                "Conflicting dev setup options: --ipsw/--device are only valid with --mode no-xcode"
            )
        if xip_path is not None and (ipsw is not None or device_model is not None):
            raise HostCheckError(
                "Conflicting dev setup options: --xip cannot be combined with --ipsw/--device"
            )
        if device_model is not None and ipsw is None:
            raise HostCheckError("--device requires --ipsw in --mode no-xcode")

        args = ["dev", "setup", step]
        if mode is not None:
            args.extend(["--mode", mode])
        if xip_path is not None:
            args.extend(["--xip", _validate_abs_path_arg(xip_path, "Xcode.xip")])
        if ipsw is not None:
            clean_ipsw = _validate_ipsw_build(ipsw)
            args.append(f"--ipsw={clean_ipsw}" if clean_ipsw else "--ipsw")
        if device_model is not None:
            args.extend(["--device", _validate_model_name(device_model)])
        if background:
            args.append("--bg")
        return self._run(args, timeout=timeout).strip()

    def dev_new(
        self,
        name: str,
        *,
        parent_dir: Path | str | None = None,
        timeout: float = 60.0,
    ) -> str:
        clean_name = _validate_safe_name(name, "project name")
        args = ["dev", "new", clean_name]
        if parent_dir is not None:
            args.append(_validate_abs_path_arg(parent_dir, "parent directory"))
        return self._run(args, timeout=timeout).strip()

    def dev_build(
        self,
        project_dir: Path | str | None = None,
        *,
        device: str | None = None,
        platform_name: str | None = None,
        release: bool = False,
        timeout: float = 1800.0,
    ) -> str:
        if device is not None and platform_name is not None:
            raise HostCheckError(
                "Conflicting dev build options: specify either --device or --platform, not both"
            )
        args = ["dev", "build"]
        if project_dir is not None:
            args.append(_validate_abs_path_arg(project_dir, "project directory"))
        if device is not None:
            args.extend(["--phone", _validate_device_name(device)])
        elif platform_name is not None:
            if platform_name not in _VALID_DEV_PLATFORMS:
                valid = ", ".join(sorted(_VALID_DEV_PLATFORMS))
                raise HostCheckError(
                    f"Invalid platform {platform_name!r}; expected one of: {valid}"
                )
            cli_plat = "xros" if platform_name == "visionos" else platform_name
            args.extend(["--platform", cli_plat])
        if release:
            args.append("--release")
        return self._run(args, timeout=timeout).strip()

    def dev_run(
        self,
        project_dir: Path | str | None = None,
        *,
        device: str | None = None,
        start: bool = False,
        release: bool = False,
        no_build: bool = False,
        timeout: float = 1800.0,
    ) -> str:
        args = ["dev", "run"]
        if project_dir is not None:
            args.append(_validate_abs_path_arg(project_dir, "project directory"))
        if device is not None:
            args.extend(["--phone", _validate_device_name(device)])
        if start:
            args.append("--start")
        if release:
            args.append("--release")
        if no_build:
            args.append("--no-build")
        return self._run(args, timeout=timeout).strip()

    def dev_test(
        self,
        project_dir: Path | str | None = None,
        *,
        device: str | None = None,
        start: bool = False,
        xctest: bool = False,
        timeout: float = 1800.0,
    ) -> tuple[bool, str]:
        args = ["dev", "test"]
        if xctest:
            args.append("--xctest")
        if project_dir is not None:
            args.append(_validate_abs_path_arg(project_dir, "project directory"))
        if device is not None:
            args.extend(["--phone", _validate_device_name(device)])
        if start:
            args.append("--start")
        proc = _run_x86sim(
            self.binary,
            args,
            timeout=timeout,
            env_overrides=self._effective_env(),
            allowed_returncodes=frozenset({0, 1}),
        )
        out = proc.stdout.strip()
        err = proc.stderr.strip()
        combined = (
            f"{out}\n{err}".strip() if (proc.returncode != 0 and out and err) else (out or err)
        )
        return proc.returncode == 0, combined

    def dev_convert(
        self,
        xcodeproj: Path | str,
        *,
        target: str | None = None,
        out_dir: Path | str | None = None,
        bundle_id: str | None = None,
        timeout: float = 120.0,
    ) -> str:
        args = ["dev", "convert", _validate_abs_path_arg(xcodeproj, "xcodeproj")]
        if target is not None:
            args.extend(["--target", _validate_xcode_target_name(target, "target")])
        if out_dir is not None:
            args.extend(["--out", _validate_abs_path_arg(out_dir, "output directory")])
        if bundle_id is not None:
            args.extend(["--bundle-id", _validate_bundle_id(bundle_id)])
        return self._run(args, timeout=timeout).strip()

    def dev_metro(
        self,
        project_dir: Path | str | None = None,
        *,
        stop: bool = False,
        timeout: float = 30.0,
    ) -> str:
        args = ["dev", "metro"]
        if project_dir is not None:
            args.append(_validate_abs_path_arg(project_dir, "project directory"))
        if stop:
            args.append("--stop")
        return self._run(args, timeout=timeout).strip()

    def dev_reload(self, *, timeout: float = 15.0) -> str:
        return self._run(["dev", "reload"], timeout=timeout).strip()

    def dev_ship(
        self,
        project_dir: Path | str | None = None,
        *,
        upload: bool = False,
        simulator: bool = False,
        mac: bool = False,
        notarize: bool = False,
        timeout: float = 1800.0,
    ) -> str:
        if mac and (upload or simulator):
            raise HostCheckError(
                "Conflicting dev ship options: --mac cannot be combined "
                "with --upload or --simulator"
            )
        if notarize and not mac:
            raise HostCheckError("--notarize is only valid with --mac (macOS ship-mac)")
        if upload and simulator:
            raise HostCheckError(
                "Conflicting dev ship options: --upload cannot be combined with --simulator"
            )
        args = ["dev", "ship-mac" if mac else "ship"]
        if project_dir is not None:
            args.append(_validate_abs_path_arg(project_dir, "project directory"))
        if mac:
            if notarize:
                args.append("--notarize")
        else:
            if upload:
                args.append("--upload")
            if simulator:
                args.append("--simulator")
        return self._run(args, timeout=timeout).strip()

    def dev_auth(self, *, interactive: bool = True, timeout: float = 300.0) -> str:
        """Run interactive Apple ID sign-in (`xtool auth`) for real-iPhone signing."""
        if interactive:
            self._run_interactive(["dev", "auth"], timeout=timeout)
            return ""
        return self._run(["dev", "auth"], timeout=timeout).strip()

    def dev_env(self, *, timeout: float = 15.0) -> str:
        """Return POSIX shell exports for using xtool / swift directly."""
        return self._run(["dev", "env"], timeout=timeout).strip()

    def dev_projects(self, *, timeout: float = 15.0) -> dict[str, Any]:
        """List recent x86sim dev projects."""
        return self._run_json(["dev", "projects", "--json"], label="dev projects", timeout=timeout)

    def dev_pod(
        self,
        pod_args: Sequence[str],
        *,
        project_dir: Path | str | None = None,
        timeout: float = 600.0,
    ) -> str:
        """Run CocoaPods passthrough (`x86sim dev pod [DIR] ARGS`)."""
        clean_args = _validate_passthrough_args(
            pod_args, label="pod arguments", require_non_empty=True
        )
        args = ["dev", "pod"]
        if project_dir is not None:
            args.append(_validate_abs_path_arg(project_dir, "CocoaPods directory"))
        args.extend(clean_args)
        return self._run(args, timeout=timeout).strip()

    def dev_nosdk(
        self,
        command: str,
        extra_args: Sequence[str] = (),
        *,
        timeout: float = 600.0,
    ) -> str:
        """Run a no-Xcode iOS toolchain subcommand (`x86sim dev nosdk <cmd> ...`)."""
        if not isinstance(command, str) or command not in _VALID_DEV_NOSDK_COMMANDS:
            valid = ", ".join(sorted(_VALID_DEV_NOSDK_COMMANDS))
            raise HostCheckError(f"Invalid dev nosdk command {command!r}; expected one of: {valid}")
        clean_args = _validate_passthrough_args(extra_args, label=f"dev nosdk {command}")
        return self._run(["dev", "nosdk", command, *clean_args], timeout=timeout).strip()

    def dev_flutter_build(
        self,
        project_dir: Path | str | None = None,
        *,
        install: bool = False,
        simulator: bool = False,
        dart_defines: Sequence[str] = (),
        timeout: float = 1800.0,
    ) -> str:
        """Build a Flutter iOS app on Linux (`x86sim dev flutter build`)."""
        if install and simulator:
            raise HostCheckError(
                "Conflicting dev flutter build options: "
                "--install cannot be combined with --simulator"
            )
        if isinstance(dart_defines, (str, bytes)) or not isinstance(dart_defines, Sequence):
            raise HostCheckError("dart_defines must be a sequence of KEY=VALUE strings")
        if len(dart_defines) > _MAX_PASSTHROUGH_ARGS:
            raise HostCheckError(f"Too many Flutter dart-defines (max {_MAX_PASSTHROUGH_ARGS})")
        clean_defines = [_validate_dart_define(pair) for pair in dart_defines]
        args = ["dev", "flutter", "build"]
        if install:
            args.append("--install")
        if simulator:
            args.append("--simulator")
        positional: list[str] = []
        if project_dir is not None:
            positional.append(_validate_abs_path_arg(project_dir, "Flutter project directory"))
        positional.extend(clean_defines)
        if positional:
            args.append("--")
            args.extend(positional)
        return self._run(args, timeout=timeout).strip()

    def dev_flutter_ship(
        self,
        project_dir: Path | str | None = None,
        *,
        upload: bool = False,
        timeout: float = 1800.0,
    ) -> str:
        """Sign, validate, and optionally upload a Flutter iOS release."""
        args = ["dev", "flutter", "ship"]
        if upload:
            args.append("--upload")
        if project_dir is not None:
            args.extend(["--", _validate_abs_path_arg(project_dir, "Flutter project directory")])
        return self._run(args, timeout=timeout).strip()

    def dev_device_deploy(
        self,
        project_dir: Path | str | None = None,
        *,
        lldb: bool = False,
        attach: bool = False,
        use_sudo: bool = False,
        network: bool = False,
        udid: str | None = None,
        rsd: tuple[str, int, Path | str] | None = None,
        over_tailnet: tuple[str, Path | str] | None = None,
        console: bool | int | None = None,
        symbolicate: bool | Path | str | None = None,
        interactive: bool = False,
        timeout: float = 1800.0,
    ) -> str:
        """Deploy and optionally debug an app on a real iPhone over USB, RSD, or Tailscale."""
        if lldb and attach:
            raise HostCheckError(
                "Conflicting dev device options: specify either --lldb or --attach, not both"
            )
        if use_sudo and not (lldb or attach):
            raise HostCheckError("--sudo is only valid with --lldb or --attach")
        if rsd is not None and over_tailnet is not None:
            raise HostCheckError(
                "Conflicting dev device options: --rsd and --over-tailnet are mutually exclusive"
            )
        remote_mode = rsd is not None or over_tailnet is not None
        if remote_mode and (lldb or attach or network):
            raise HostCheckError(
                "Conflicting dev device options: --lldb/--attach/--network cannot be combined "
                "with --rsd or --over-tailnet"
            )
        console_active = console is not None and console is not False
        symbolicate_active = symbolicate is not None and symbolicate is not False
        if not remote_mode and (console_active or symbolicate_active):
            raise HostCheckError("--console and --symbolicate require --rsd or --over-tailnet")

        args = ["dev", "device"]
        if lldb:
            args.append("--lldb")
        if attach:
            args.append("--attach")
        if use_sudo:
            args.append("--sudo")
        if network:
            args.append("--network")
        if udid is not None:
            args.extend(["--udid", _validate_udid(udid)])
        if rsd is not None:
            if not isinstance(rsd, tuple) or len(rsd) != 3:
                raise HostCheckError("--rsd requires (host, port, package_path)")
            r_host, r_port, r_pkg = rsd
            args.extend(
                [
                    "--rsd",
                    _validate_device_host(r_host, "RSD host"),
                    str(_validate_tcp_port(r_port, "RSD port")),
                    _validate_abs_path_arg(r_pkg, "RSD package"),
                ]
            )
        if over_tailnet is not None:
            if not isinstance(over_tailnet, tuple) or len(over_tailnet) != 2:
                raise HostCheckError("--over-tailnet requires (host, package_path)")
            t_host, t_pkg = over_tailnet
            args.extend(
                [
                    "--over-tailnet",
                    _validate_device_host(t_host, "tailnet host"),
                    _validate_abs_path_arg(t_pkg, "tailnet package"),
                ]
            )
        if console is not None:
            if isinstance(console, bool):
                if console:
                    args.append("--console")
            else:
                clean_secs = _validate_non_neg_int(
                    console, label="console seconds", max_value=86400
                )
                if clean_secs < 1:
                    raise HostCheckError("console seconds must be between 1 and 86400")
                args.append(f"--console={clean_secs}")
        if symbolicate is not None:
            if isinstance(symbolicate, bool):
                if symbolicate:
                    args.append("--symbolicate")
            else:
                args.append(
                    f"--symbolicate={_validate_abs_path_arg(symbolicate, 'symbolicate directory')}"
                )

        run_cwd = (
            _validate_path(project_dir, "project directory").absolute()
            if project_dir is not None
            else None
        )
        if interactive:
            self._run_interactive(args, timeout=timeout, cwd=run_cwd)
            return ""
        return self._run(args, timeout=timeout, cwd=run_cwd).strip()

    def dev_device_symbolicate(
        self,
        report_path: Path | str,
        *,
        binaries: Sequence[Path | str] = (),
        timeout: float = 60.0,
    ) -> str:
        """Symbolicate an iOS .ips crash report against local Mach-O files."""
        if isinstance(binaries, (str, bytes)) or not isinstance(binaries, Sequence):
            raise HostCheckError("binaries must be a sequence of Mach-O paths")
        if len(binaries) > _MAX_PASSTHROUGH_ARGS:
            raise HostCheckError(f"Too many Mach-O binaries (max {_MAX_PASSTHROUGH_ARGS})")
        clean_report = _validate_abs_path_arg(report_path, "crash report")
        args = ["dev", "device", "symbolicate"]
        for bin_path in binaries:
            args.extend(["--binary", _validate_abs_path_arg(bin_path, "Mach-O binary")])
        args.extend(["--", clean_report])
        return self._run(args, timeout=timeout).strip()

    def dev_device_tailnet_pair(
        self,
        *,
        interactive: bool = True,
        timeout: float = 180.0,
    ) -> str:
        """Create a portable USB RemotePairing record for Tailscale deploys."""
        if interactive:
            self._run_interactive(["dev", "device", "tailnet-pair"], timeout=timeout)
            return ""
        return self._run(["dev", "device", "tailnet-pair"], timeout=timeout).strip()

    def dev_device_tailnet(
        self,
        host: str,
        *,
        port: int | None = None,
        hold: int | None = None,
        udid: str | None = None,
        timeout: float = 3660.0,
    ) -> str:
        """Hold a RemotePairing tunnel to an iPhone at HOST (`x86sim dev device tailnet`)."""
        clean_host = _validate_device_host(host, "tailnet host")
        args = ["dev", "device", "tailnet"]
        if port is not None:
            args.extend(["--port", str(_validate_tcp_port(port, "RemotePairing port"))])
        clean_hold: int | None = None
        if hold is not None:
            clean_hold = _validate_non_neg_int(hold, label="hold seconds", max_value=86400)
            if clean_hold < 1:
                raise HostCheckError("hold seconds must be between 1 and 86400")
            args.extend(["--hold", str(clean_hold)])
        if udid is not None:
            args.extend(["--udid", _validate_udid(udid)])
        args.extend(["--", clean_host])
        clean_timeout = _validate_timeout(timeout)
        effective_timeout = (
            max(clean_timeout, float(clean_hold) + 60.0)
            if clean_hold is not None
            else clean_timeout
        )
        return self._run(args, timeout=effective_timeout).strip()

    def dev_device_lldb_shadow(self, *, timeout: float = 30.0) -> str:
        """Print the Swift-expression lldb and iPhoneOS SDK path for target.sdk-path."""
        return self._run(["dev", "device", "lldb-shadow"], timeout=timeout).strip()

    def run_xctest(
        self,
        device: str,
        *,
        spm_dir: Path | str | None = None,
        xctestrun: Path | str | None = None,
        app_path: Path | str | None = None,
        test_bundle: Path | str | None = None,
        only_testing: str | None = None,
        json_out: Path | str | None = None,
        junit_out: Path | str | None = None,
        timeout: float = 1800.0,
    ) -> tuple[bool, str]:
        clean_dev = _validate_device_name(device)
        if spm_dir is None and xctestrun is None and app_path is None and test_bundle is None:
            raise HostCheckError(
                "Specify at least one test source: --spm, --xctestrun, --app, or --test-bundle"
            )
        args = ["test", clean_dev]
        if spm_dir is not None:
            args.extend(["--spm", _validate_abs_path_arg(spm_dir, "SwiftPM directory")])
        if xctestrun is not None:
            args.extend(["--xctestrun", _validate_abs_path_arg(xctestrun, "xctestrun file")])
        if app_path is not None:
            args.extend(["--app", _validate_abs_path_arg(app_path, "app bundle")])
        if test_bundle is not None:
            args.extend(["--test-bundle", _validate_abs_path_arg(test_bundle, "xctest bundle")])
        if only_testing is not None:
            args.extend(["--only-testing", _validate_non_flag_text(only_testing, "only_testing")])
        if json_out is not None:
            args.extend(["--json", _validate_abs_path_arg(json_out, "results JSON")])
        if junit_out is not None:
            args.extend(["--junit", _validate_abs_path_arg(junit_out, "junit XML")])
        proc = _run_x86sim(
            self.binary,
            args,
            timeout=timeout,
            env_overrides=self._effective_env(),
            allowed_returncodes=frozenset({0, 1}),
        )
        out = proc.stdout.strip()
        err = proc.stderr.strip()
        combined = (
            f"{out}\n{err}".strip() if (proc.returncode != 0 and out and err) else (out or err)
        )
        return proc.returncode == 0, combined

    def net_capture(
        self,
        device: str,
        bundle_id: str,
        enabled: bool,
        *,
        relaunch: bool = False,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        clean_bid = _validate_bundle_id(bundle_id)
        args = ["net", clean_dev, "capture", clean_bid, "on" if enabled else "off"]
        if relaunch:
            args.append("--relaunch")
        return self._run(args, timeout=timeout).strip()

    def net_log(
        self,
        device: str,
        *,
        bundle_id: str | None = None,
        filter_text: str | None = None,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        args = ["net", clean_dev, "log"]
        if bundle_id is not None:
            args.append(_validate_bundle_id(bundle_id))
        if filter_text is not None:
            args.extend(["--filter", _validate_non_flag_text(filter_text, "net log filter")])
        return self._run(args, timeout=timeout).strip()

    def net_mock_add(
        self,
        device: str,
        url: str,
        *,
        status_code: int | None = None,
        body: str | None = None,
        latency_ms: int | None = None,
        fail_kind: str | None = None,
        timeout: float = 30.0,
    ) -> str:
        clean_dev = _validate_device_name(device)
        clean_url = _validate_url(url)
        if fail_kind is not None:
            if status_code is not None or body is not None:
                raise HostCheckError(
                    "Conflicting mock options: --fail cannot be combined with --status or --body"
                )
            if not isinstance(fail_kind, str) or fail_kind not in _VALID_NET_FAIL_KINDS:
                valid = ", ".join(sorted(_VALID_NET_FAIL_KINDS))
                raise HostCheckError(f"Invalid mock fail kind {fail_kind!r}; expected: {valid}")
            args = ["net", clean_dev, "mock", "add", clean_url, "--fail", fail_kind]
        else:
            effective_status = 200 if status_code is None else status_code
            clean_status = _validate_non_neg_int(
                effective_status, label="status_code", max_value=599
            )
            if clean_status < 100:
                raise HostCheckError("HTTP status_code must be between 100 and 599")
            args = ["net", clean_dev, "mock", "add", clean_url, "--status", str(clean_status)]
            if body is not None:
                if not isinstance(body, str) or "\x00" in body:
                    raise HostCheckError("Mock response body must be a string without NUL bytes")
                args.append(f"--body={body}")
        if latency_ms is not None:
            clean_lat = _validate_non_neg_int(latency_ms, label="latency_ms", max_value=60_000)
            args.extend(["--latency", str(clean_lat)])
        return self._run(args, timeout=timeout).strip()

    def net_mock_list(self, device: str, *, timeout: float = 30.0) -> str:
        clean_dev = _validate_device_name(device)
        return self._run(["net", clean_dev, "mock", "list"], timeout=timeout).strip()

    def net_mock_clear(self, device: str, *, timeout: float = 30.0) -> str:
        clean_dev = _validate_device_name(device)
        return self._run(["net", clean_dev, "mock", "clear"], timeout=timeout).strip()

    def apply_env(
        self,
        device: str,
        *,
        appearance: str | None = None,
        locale: str | None = None,
        language: str | None = None,
        timezone: str | None = None,
        location: str | None = None,
        grants: Sequence[str] = (),
        keychain_reset: bool = False,
        restart: bool = False,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        clean_dev = _validate_device_name(device)
        args = ["env", clean_dev]
        if appearance is not None:
            if not isinstance(appearance, str) or appearance not in _VALID_APPEARANCES:
                raise HostCheckError(f"Invalid appearance {appearance!r}; expected light or dark")
            args.extend(["--appearance", appearance])
        if language is not None:
            if not isinstance(language, str) or not _LOCALE_RE.match(language.strip()):
                raise HostCheckError(f"Invalid language specification: {language!r}")
            args.extend(["--language", language.strip()])
        if locale is not None:
            if not isinstance(locale, str) or not _LOCALE_RE.match(locale.strip()):
                raise HostCheckError(f"Invalid locale specification: {locale!r}")
            args.extend(["--locale", locale.strip()])
        if timezone is not None:
            if (
                not isinstance(timezone, str)
                or not _TIMEZONE_RE.match(timezone.strip())
                or ".." in timezone
                or "//" in timezone
            ):
                raise HostCheckError(f"Invalid timezone: {timezone!r}")
            args.extend(["--timezone", timezone.strip()])
        if location is not None:
            if not isinstance(location, str) or not _LAT_LON_RE.match(location.strip()):
                raise HostCheckError(f"Invalid location (expected LAT,LON): {location!r}")
            clean_loc = location.strip()
            lat_s, lon_s = clean_loc.split(",", 1)
            lat_v, lon_v = float(lat_s), float(lon_s)
            if not (-90.0 <= lat_v <= 90.0 and -180.0 <= lon_v <= 180.0):
                raise HostCheckError(
                    f"GPS coordinates out of range (lat -90..90, lon -180..180): {location!r}"
                )
            args.append(f"--location={clean_loc}")
        for grant in grants:
            if not isinstance(grant, str) or "=" not in grant:
                raise HostCheckError(f"Invalid --grant {grant!r}; expected SERVICE=BUNDLEID")
            svc, bid = grant.split("=", 1)
            if svc not in _VALID_PRIVACY_SERVICES:
                valid = ", ".join(sorted(_VALID_PRIVACY_SERVICES))
                raise HostCheckError(f"Invalid privacy service {svc!r}; expected one of: {valid}")
            _validate_bundle_id(bid)
            args.extend(["--grant", f"{svc}={bid}"])
        if keychain_reset:
            args.append("--keychain-reset")
        if restart:
            args.append("--restart")
        args.append("--json")
        return self._run_json(args, label="env", timeout=timeout)

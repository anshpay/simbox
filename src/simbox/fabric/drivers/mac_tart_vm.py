"""Bare-metal Apple Silicon macOS VM driver powered by Cirrus Labs Tart.

Implements :class:`simbox.fabric.protocol.SimboxDriver` for ``BackendKind.MAC_TART_VM``
on verified bare-metal Apple Silicon macOS hosts using Apple's Virtualization.framework
via the ``tart`` CLI.

Security & Licensing Boundaries
-------------------------------
- **Bare-metal Apple Silicon gate**: Tart requires Apple's Virtualization.framework on
  bare-metal Apple Silicon. Non-Darwin hosts, Intel Macs, nested ``VirtualMac*`` VMs,
  and unverified/non-Apple hosts fail closed with ``NodeStatus.UNSUPPORTED`` and
  ``supported_steps=()``. ``HardwareProvenance.APPLE_HARDWARE`` is advertised ONLY on
  verified bare-metal Apple Silicon.
- **No host-side build/sign conflation**: This driver advertises ONLY VM lifecycle
  steps (``BOOT``, ``DEV_RUN``) when ``READY`` and NEVER advertises ``VERIFY``
  (guest screenshots are disabled without an explicit guest SSH session) or
  host-executed ``BUILD``, ``SIGN``, ``ARCHIVE``, ``RELEASE``, ``KMP_LINK``,
  ``XCODE_ASSET``, ``XCTEST``, ``TEST``, or ``SWEEP`` steps. Guest app operations
  (``install_app``, ``launch_app``, ``screenshot``) fail closed rather than executing on
  the macOS host.
- **Apple 2-VM-per-host macOS SLA admission control**: Apple's macOS Software License
  Agreement limits virtualization to at most ``MAX_CONCURRENT_TART_VMS`` (2) concurrent
  macOS VMs per physical Mac host. Admission control coordinates all ``simbox`` processes
  sharing ``SIMBOX_HOME`` via a cross-process ``fcntl.flock`` lock
  (``SIMBOX_HOME/fabric/tart-sla.lock``) and an atomic ``0o600`` reservation ledger
  (``SIMBOX_HOME/fabric/tart-sla.json``) combined with live ``tart list`` running state
  across all coordinated ``TART_HOME`` stores sharing ``SIMBOX_HOME`` (identifying each
  VM instance by ``(tart_home, vm_name)`` and failing closed if a coordinated store cannot
  be inspected reliably). Reservations are released strictly by their owning boot token
  (or stale-PID/expired reconciliation); ``stop_device`` never clears another live boot's
  in-flight reservation. It cannot prevent out-of-band external or other-user ``tart``
  launches outside ``simbox``, though live ``tart list`` running VMs across coordinated
  stores are always counted before admission.
- **Non-destructive lifecycle**: ``ensure_device`` serializes inventory check and clone
  across ``simbox`` processes sharing ``SIMBOX_HOME`` via ``SIMBOX_HOME/fabric/tart-ensure.lock``
  (note: out-of-band external ``tart clone`` commands outside ``simbox`` cannot be prevented
  from invoking Tart's ``replaceItemAt``), scopes instance-bound provenance records to the
  effective ``TART_HOME`` store under ``SIMBOX_HOME/fabric/tart-vm-meta/<store_key>/<vm>.json``,
  never modifies pre-existing VMs, and NEVER invokes ``tart delete`` (including during failed
  metadata publication or ``stop_device``). Failed boots and resumes never invoke name-based
  ``tart stop``, terminating only owned ``tart run`` child processes so a concurrent
  ``suspend_device()`` can never lose its saved session.
"""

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
import re
import secrets
import shutil
import signal
import stat
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from enum import Enum
from pathlib import Path
from typing import Any, Final, Literal, TypeGuard

from simbox.core.fs import (
    atomic_write_bytes,
    ensure_free_disk_space,
    fsync_dir,
    read_bounded_regular_bytes,
    try_rename_noreplace,
)
from simbox.core.subproc import c_locale_env, run_bounded
from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
    strict_json_loads,
    validate_positive_timeout,
)
from simbox.errors import DiskSpaceError, FabricError, SimboxError
from simbox.fabric.darwin_host import (
    DarwinHardwareCheck,
    probe_darwin_hardware_provenance,
    probe_darwin_memory_gb_checked,
)
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    StepKind,
    validate_fabric_slug,
    validate_tart_oci_ref,
)
from simbox.fabric.protocol import (
    host_cpu_cores,
    merge_labels,
    normalize_host_arch,
    normalize_host_os,
    sanitize_detail,
    sanitize_json_data,
    sanitize_single_line,
    sanitize_warning,
    utc_now_iso,
    validate_driver_bundle_id,
    validate_driver_device_name,
    validate_driver_launch_args,
    validate_driver_path,
    validate_driver_preset,
)
from simbox.fabric.router import extract_tart_source_runtimes, runtime_matches
from simbox.paths import SimboxPaths

logger = logging.getLogger(__name__)

MAX_CONCURRENT_TART_VMS = 2

MAC_TART_VM_SUPPORTED_PLATFORMS: tuple[str, ...] = ("macos",)
MAC_TART_VM_SUPPORTED_STEPS: tuple[StepKind, ...] = (
    StepKind.BOOT,
    StepKind.DEV_RUN,
)
TART_SUPPORTED_OCI_MACOS_RUNTIMES: tuple[str, ...] = (
    "macos-13",
    "macos-14",
    "macos-15",
    "macos-26",
    "macos-27",
)

_DEFAULT_NODE_ID = "local-mac-tart-vm"
_DEFAULT_TART_TIMEOUT = 60.0
_DEFAULT_CLONE_TIMEOUT = 300.0
_DEFAULT_BOOT_TIMEOUT = 120.0
_DEFAULT_SUSPEND_TIMEOUT = 60.0
_DEFAULT_STOP_CONFIRM_TIMEOUT = 30.0
_DEFAULT_SLA_LOCK_TIMEOUT = 30.0
_DEFAULT_SLA_RESERVATION_TTL = 180.0
_DEFAULT_POLL_INTERVAL = 0.25
_DEFAULT_MIN_OCI_CLONE_FREE_GB = 20.0
_SYSCTL_TIMEOUT_SECONDS = 5.0
_PROBE_TOOL_TIMEOUT_SECONDS = 15.0
_MAX_TIMEOUT_SECONDS = 86400.0
_MAX_TART_JSON_BYTES = 4 * 1024 * 1024
_MAX_TOOL_OUTPUT_BYTES = 256 * 1024
_MAX_SLA_LEDGER_BYTES = 256 * 1024
_MAX_VM_META_RECORD_BYTES = 16 * 1024
_MAX_TART_CONFIG_BYTES = 256 * 1024
_MAX_TRACKED_BOOT_OPS = 128
_MAX_KNOWN_SLA_STORES = 64
_SLA_LEDGER_SCHEMA_VERSION = 1
_VM_META_SCHEMA_VERSION = 3
_TART_STAGING_PREFIX = "simbox-stage-"
_TART_COMMIT_HOLDING_DIR = ".simbox-commit"
_TART_REQUIRED_VM_FILES: tuple[str, ...] = ("config.json", "disk.img", "nvram.bin")
_CONFIRMED_INVALID_FILE_ERRNOS = frozenset(
    {
        errno.ENOENT,
        errno.ENOTDIR,
        errno.ELOOP,
        errno.EINVAL,
        errno.EISDIR,
        errno.EFBIG,
    }
)
_MAX_RETAINED_UNVERIFIED_STAGES = 8
_TRUNCATED_OUTPUT_PREFIX = "[output truncated]\n"
_COMMIT_SLOT_RE = re.compile(r"^tx-[0-9a-f]{24}\Z", re.ASCII)
_VALID_COMMIT_SCOPES = frozenset({"tart_home", "vms"})

_SLA_SCOPE_WARNING = (
    "Tart 2-VM-per-host SLA admission control coordinates simbox processes and TART_HOME "
    "stores sharing SIMBOX_HOME and incorporates live 'tart list' state, but cannot prevent "
    "out-of-band external or other-user Tart launches."
)

_TART_VERSION_RE = re.compile(
    r"^(?:tart[ \t]+)?v?([0-9]+(?:\.[0-9]+){1,3}(?:-[A-Za-z0-9._-]+)?)(?=[ \t]*\Z)",
    re.ASCII | re.IGNORECASE,
)


def _is_valid_tart_store_path_str(value: object) -> TypeGuard[str]:
    """Return True iff ``value`` is a safe absolute Tart store path without control chars."""
    return (
        isinstance(value, str)
        and bool(value)
        and not has_control_chars(value)
        and not has_surrogates(value)
        and Path(value).is_absolute()
    )


def _stat_store_fs_identity(path: Path) -> tuple[int, int] | None:
    """Return ``(st_dev, st_ino)`` if ``path`` is an existing real directory, else ``None``."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return None
    return (int(st.st_dev), int(st.st_ino))


def _tart_store_key_for_path(store: str) -> str:
    """Stable 32-hex identifier for a canonical resolved ``TART_HOME`` path."""
    return hashlib.sha256(os.fsencode(store)).hexdigest()[:32]


def _store_identity_token(store: str, fs_id: tuple[int, int] | None) -> str:
    """Canonical store identity preferring ``(st_dev, st_ino)`` over raw path string."""
    if fs_id is not None:
        return f"fs:{fs_id[0]}:{fs_id[1]}"
    return f"path:{_tart_store_key_for_path(store)}"


def _sla_reservation_key(
    store: str,
    vm_name: str,
    *,
    store_fs_id: tuple[int, int] | None = None,
) -> str:
    """Store-scoped reservation ledger key identifying ``(store_identity, vm_name)``."""
    if store_fs_id is not None:
        return f"fs:{store_fs_id[0]}:{store_fs_id[1]}:{vm_name}"
    return f"{_tart_store_key_for_path(store)}:{vm_name}"


class _TartBootFailure(Exception):
    """Internal sentinel for Tart VM boot/readiness failure requiring rollback."""


class _TartLockTimeoutError(FabricError):
    """Internal sentinel raised when a per-VM advisory lock acquisition times out."""


class _TartCommandLaunchError(FabricError):
    """Raised when ``subprocess.Popen`` fails before the child process can launch."""


class _TartInconclusiveReleaseError(_TartBootFailure):
    """Raised when release ledger write failed AND readback could not confirm token retention."""


class _UnsetStoreFsId(Enum):
    """Private sentinel distinguishing omitted ``store_fs_id`` from explicit ``None``."""

    UNSET = "unset"


_UNSET_STORE_FS_ID: Final[_UnsetStoreFsId] = _UnsetStoreFsId.UNSET
_StoreFsIdArg = tuple[int, int] | None | _UnsetStoreFsId


def _is_confirmed_subprocess_launch_oserror(exc: OSError) -> bool:
    """Return True iff ``exc`` proves ``subprocess.Popen`` failed before spawning the child."""
    if isinstance(exc, (FileNotFoundError, NotADirectoryError, IsADirectoryError)):
        return True
    if isinstance(exc, PermissionError) and exc.errno in (None, errno.EACCES):
        return True
    return exc.errno in (
        errno.ENOENT,
        errno.EACCES,
        errno.ENOTDIR,
        errno.EISDIR,
        errno.ENOEXEC,
        errno.ELOOP,
        errno.ENAMETOOLONG,
    )


_ReleaseOutcome = Literal["published", "confirmed_not_published", "inconclusive"]
_HOME_SYNC_SENTINEL_FILE = ".tart-home-synced"
_PENDING_ANCESTORS_FILE = ".tart-pending-ancestors.json"
_PENDING_RELEASES_DIR_NAME = "tart-pending-releases"
_PENDING_RELEASE_TOKEN_RE = re.compile(r"^[0-9a-f]{16,64}$")
_VALID_HANDOFF_STAGES = frozenset(
    {
        "step_a_commit",
        "pre_step_a_readback_inconclusive",
        "interrupted_readback_inconclusive",
    }
)
_VALID_RESERVATION_PRIOR_STATES = frozenset({"stopped", "suspended", "running", "unknown"})
_MAX_HOME_SYNC_FILE_BYTES = 16 * 1024
_MAX_PENDING_RELEASE_MARKER_BYTES = 16 * 1024
_MAX_SUSPEND_PENDING_BYTES = 16 * 1024
_PROCESS_PENDING_RELEASE_LOCK = threading.Lock()
_PROCESS_PENDING_RELEASE_TOKENS: dict[tuple[str, str], None] = {}
_PROCESS_PENDING_CLEANUP_LOCK = threading.Lock()
_PROCESS_PENDING_FAILED_CLEANUPS: dict[tuple[str, str], dict[str, Any]] = {}
_PROCESS_ACCEPTED_SUSPEND_LOCK = threading.Lock()
_PROCESS_ACCEPTED_SUSPEND_UNPERSISTED: dict[Path, str] = {}

_StoreObservationKey = tuple[str, tuple[int, int] | str]
_StoreObservationMap = dict[_StoreObservationKey, tuple[list[dict[str, Any]] | None, set[str]]]


def _store_observation_key(
    tart_home: Path,
    store_fs_id: tuple[int, int] | None,
) -> _StoreObservationKey:
    """Identify a store by verified filesystem ID when available, else exact path string."""
    if store_fs_id is not None:
        return ("fs_id", store_fs_id)
    return ("path", str(tart_home))


def _mark_suspend_accepted_unpersisted(marker_path: Path, attempt_id: str) -> None:
    with _PROCESS_ACCEPTED_SUSPEND_LOCK:
        _PROCESS_ACCEPTED_SUSPEND_UNPERSISTED[marker_path] = attempt_id


def _clear_suspend_accepted_unpersisted(
    marker_path: Path,
    *,
    expected_attempt_id: str | None = None,
) -> None:
    with _PROCESS_ACCEPTED_SUSPEND_LOCK:
        if (
            expected_attempt_id is None
            or _PROCESS_ACCEPTED_SUSPEND_UNPERSISTED.get(marker_path) == expected_attempt_id
        ):
            _PROCESS_ACCEPTED_SUSPEND_UNPERSISTED.pop(marker_path, None)


def _match_suspend_accepted_unpersisted(
    marker_path: Path,
    disk_state: Literal["absent", "dispatch", "invoking", "accepted", "error"],
    disk_attempt_id: str | None,
) -> str | None:
    """Return matching unpersisted ``attempt_id`` iff the on-disk record belongs to that request.

    Discards any stale process-local entry if the on-disk marker disappeared (e.g., cleared by
    another process after the VM suspended and resumed) or belongs to a different suspend request.
    """
    with _PROCESS_ACCEPTED_SUSPEND_LOCK:
        expected = _PROCESS_ACCEPTED_SUSPEND_UNPERSISTED.get(marker_path)
        if expected is None:
            return None
        if disk_state == "absent" or disk_attempt_id != expected:
            _PROCESS_ACCEPTED_SUSPEND_UNPERSISTED.pop(marker_path, None)
            return None
        return expected


def _is_stdout_truncated(proc: subprocess.CompletedProcess[str]) -> bool:
    if getattr(proc, "stdout_truncated", False) is True:
        return True
    if getattr(proc, "truncated", False) is True:
        return True
    return isinstance(proc.stdout, str) and proc.stdout.startswith(_TRUNCATED_OUTPUT_PREFIX)


def _is_safe_runtime_token(value: str) -> bool:
    if not value or len(value) > 128:
        return False
    if value != value.strip():
        return False
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        return False
    return not (value.startswith("-") or ".." in value or "/" in value or "\\" in value)


def _validate_tart_source(source: object, field_name: str = "preset") -> str:
    """Validate a Tart clone source template or OCI image reference safely."""
    if not isinstance(source, str):
        raise FabricError(f"{field_name} must be a string, got {type(source).__name__}")
    if "/" in source:
        return validate_tart_oci_ref(source, field_name)
    clean = validate_driver_preset(source, allow_oci_ref=False)
    if any(ch.isspace() for ch in clean):
        raise FabricError(f"{field_name} must not contain whitespace: {source!r}")
    return clean


def _validate_deadline(deadline: object) -> float | None:
    if deadline is None:
        return None
    if isinstance(deadline, bool) or not isinstance(deadline, (int, float)):
        raise FabricError(
            f"deadline must be a finite number or None, got {type(deadline).__name__}"
        )
    try:
        numeric = float(deadline)
    except OverflowError as exc:
        raise FabricError("deadline must be a finite number") from exc
    if not math.isfinite(numeric):
        raise FabricError("deadline must be a finite number")
    return numeric


def _remaining_timeout(default_timeout: float, deadline: float | None) -> float:
    if deadline is None:
        return default_timeout
    rem = deadline - time.monotonic()
    if rem <= 0.0:
        raise FabricError("Tart probe timed out before starting command")
    return min(default_timeout, rem)


def _pick_json_field(item: Mapping[str, Any], upper_key: str, lower_key: str) -> Any:
    """Return upstream capitalized Tart JSON key if present, falling back to lowercase."""
    if upper_key in item:
        return item[upper_key]
    return item.get(lower_key)


def _parse_non_negative_number(value: Any) -> int | float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float):
        return value if math.isfinite(value) and value >= 0.0 else None
    return None


def _is_pid_alive(pid: int) -> bool:
    """Return True when ``pid`` appears alive (``ESRCH`` -> stale, ``EPERM`` -> alive)."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        if exc.errno == errno.ESRCH:
            return False
        if exc.errno == errno.EPERM:
            return True
        return True
    return True


_MAX_PROC_FP_STR_BYTES = 1024
_MAX_PROC_FP_ARGV_LEN = 64
_MAX_PROC_STAT_BYTES = 8192
_MAX_DARWIN_PROCARGS2_BYTES = 1024 * 1024
_CTL_KERN = 1
_KERN_PROCARGS2 = 49


def _is_valid_fp_argv(value: object) -> TypeGuard[list[str]]:
    """Return True iff ``value`` is a bounded list of safe non-empty argument strings."""
    if not isinstance(value, list) or not (1 <= len(value) <= _MAX_PROC_FP_ARGV_LEN):
        return False
    return all(
        isinstance(arg, str)
        and 0 < len(arg) <= _MAX_PROC_FP_STR_BYTES
        and not has_control_chars(arg)
        and not has_surrogates(arg)
        for arg in value
    )


def _sanitize_probed_argv(raw_argv: Sequence[str]) -> list[str]:
    """Return ``list(raw_argv)`` if valid and bounded, else ``[]`` for safe mismatching."""
    if not (1 <= len(raw_argv) <= _MAX_PROC_FP_ARGV_LEN):
        return []
    cleaned: list[str] = []
    for arg in raw_argv:
        if (
            not isinstance(arg, str)
            or not (0 < len(arg) <= _MAX_PROC_FP_STR_BYTES)
            or has_control_chars(arg)
            or has_surrogates(arg)
        ):
            return []
        cleaned.append(arg)
    return cleaned


def _parse_darwin_procargs2_buffer(buf: bytes) -> list[str] | None:
    """Parse an XNU ``KERN_PROCARGS2`` buffer into exact NUL-separated ``argv`` strings.

    Layout (``bsd/kern/kern_sysctl.c``):
      1. Native-endian 4-byte signed ``int32`` ``argc`` (require ``1 <= argc <= 1024``).
      2. NUL-terminated ``exec_path``, followed by one or more NUL padding bytes.
      3. ``argc`` consecutive NUL-terminated ``argv[0]..argv[argc - 1]`` strings.
    Returns ``None`` on truncated or malformed buffers.
    """
    n = len(buf)
    if n < 4:
        return None
    argc = int(struct.unpack_from("=i", buf, 0)[0])
    if argc < 1 or argc > 1024:
        return None
    exec_end = buf.find(b"\x00", 4)
    if exec_end <= 4:
        return None
    pos = exec_end
    while pos < n and buf[pos] == 0:
        pos += 1
    argv: list[str] = []
    for _ in range(argc):
        if pos >= n:
            return None
        nul = buf.find(b"\x00", pos)
        if nul < 0:
            return None
        argv.append(buf[pos:nul].decode("utf-8", errors="replace"))
        pos = nul + 1
    return argv


def _read_darwin_procargs2(
    pid: int,
) -> tuple[Literal["alive", "dead", "error"], list[str] | None]:
    """Read exact NUL-separated ``argv`` for ``pid`` via XNU ``sysctl(KERN_PROCARGS2)``."""
    import ctypes

    try:
        libsystem = ctypes.CDLL("libSystem.B.dylib", use_errno=True)
        sysctl_fn = libsystem.sysctl
    except (OSError, AttributeError):
        return ("dead", None) if not _is_pid_alive(pid) else ("error", None)

    sysctl_fn.argtypes = [
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_uint,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p,
        ctypes.c_size_t,
    ]
    sysctl_fn.restype = ctypes.c_int
    mib = (ctypes.c_int * 3)(_CTL_KERN, _KERN_PROCARGS2, pid)
    probe_size = ctypes.c_size_t(0)
    ctypes.set_errno(0)
    probe_rc = sysctl_fn(mib, 3, None, ctypes.byref(probe_size), None, 0)
    if probe_rc != 0:
        probe_err = ctypes.get_errno()
        if probe_err == errno.ESRCH:
            return "dead", None
        if probe_err == errno.EINVAL:
            return ("dead", None) if not _is_pid_alive(pid) else ("error", None)
        buf_size = 4096
    else:
        buf_size = min(max(int(probe_size.value) + 256, 4096), _MAX_DARWIN_PROCARGS2_BYTES)
    while True:
        buf = ctypes.create_string_buffer(buf_size)
        size = ctypes.c_size_t(buf_size)
        ctypes.set_errno(0)
        rc = sysctl_fn(mib, 3, buf, ctypes.byref(size), None, 0)
        if rc == 0:
            raw = buf.raw[: int(size.value)]
            parsed = _parse_darwin_procargs2_buffer(raw)
            if parsed is None:
                return "error", None
            return "alive", parsed
        err = ctypes.get_errno()
        if err == errno.ESRCH:
            return "dead", None
        if err == errno.ENOMEM and buf_size < _MAX_DARWIN_PROCARGS2_BYTES:
            buf_size = min(buf_size * 4, _MAX_DARWIN_PROCARGS2_BYTES)
            continue
        if err == errno.EINVAL:
            return ("dead", None) if not _is_pid_alive(pid) else ("error", None)
        return "error", None


def _probe_os_process_identity(
    pid: int,
    *,
    timeout: float = 2.0,
) -> tuple[Literal["alive", "dead", "error"], dict[str, Any] | None]:
    """Inspect OS process start token and exact ``argv`` for ``pid`` without ``shell=True``.

    Returns ``("alive", {"start": ..., "argv": [...]})``, ``("dead", None)``, or
    ``("error", None)``. Preserves exact argument boundaries (including whitespace in binary
    paths such as ``/Volumes/Build Tools/bin/tart``) via NUL-separated ``/proc/<pid>/cmdline``
    on Linux and XNU ``KERN_PROCARGS2`` + ``LC_ALL=C TZ=UTC0 ps -o stat=,lstart=`` on Darwin.
    """
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return "dead", None
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0.0
    ):
        return "error", None
    if sys.platform.startswith("linux"):
        proc_dir = Path("/proc") / str(pid)
        try:
            stat_text = read_bounded_regular_bytes(proc_dir / "stat", _MAX_PROC_STAT_BYTES).decode(
                "utf-8", errors="replace"
            )
        except (FileNotFoundError, ProcessLookupError):
            return "dead", None
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ESRCH):
                return "dead", None
            return "error", None
        rparen = stat_text.rfind(")")
        if rparen < 0:
            return "error", None
        fields = stat_text[rparen + 1 :].split()
        if len(fields) <= 19:
            return "error", None
        if fields[0] in ("Z", "X", "x"):
            return "dead", None
        start_ticks = fields[19]
        if not start_ticks.isdigit():
            return "error", None
        linux_start = f"linux:{start_ticks}"[:_MAX_PROC_FP_STR_BYTES]
        try:
            cmd_bytes = read_bounded_regular_bytes(proc_dir / "cmdline", _MAX_PROC_STAT_BYTES)
        except (FileNotFoundError, ProcessLookupError):
            return "dead", None
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ESRCH):
                return "dead", None
            if exc.errno == errno.EFBIG:
                # Oversized /proc/<pid>/cmdline cannot be `tart run`; treat as alive empty argv
                # so PID reuse classifies as "mismatch" rather than "inconclusive".
                return "alive", {"start": linux_start, "argv": []}
            # Preserve confirmed start token even when /proc/<pid>/cmdline is unreadable
            # (e.g. EACCES/EPERM on another user's reused PID) so start-time mismatch still
            # classifies as "mismatch" while same-start returns "inconclusive".
            return "alive", {"start": linux_start, "argv": None}
        trimmed = cmd_bytes.rstrip(b"\x00")
        raw_argv = (
            [p.decode("utf-8", errors="replace") for p in trimmed.split(b"\x00")] if trimmed else []
        )
        # Alive process with oversized/non-printable argv cannot be `tart run`; surface as
        # alive with empty argv so fingerprint verification classifies PID reuse as "mismatch".
        clean_argv = _sanitize_probed_argv(raw_argv)
        return "alive", {
            "start": linux_start,
            "argv": clean_argv,
        }

    ps_bin = shutil.which("ps")
    if not ps_bin:
        return ("dead", None) if not _is_pid_alive(pid) else ("error", None)
    ps_env = c_locale_env()
    ps_env["TZ"] = "UTC0"
    try:
        proc = subprocess.run(
            [ps_bin, "-o", "stat=,lstart=", "-p", str(pid)],
            env=ps_env,
            capture_output=True,
            text=True,
            timeout=float(timeout),
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return "error", None
    if proc.returncode != 0:
        return ("dead", None) if not _is_pid_alive(pid) else ("error", None)
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not lines:
        return ("dead", None) if not _is_pid_alive(pid) else ("error", None)
    tokens = lines[0].split(None, 5)
    if tokens and tokens[0].startswith(("Z", "X")):
        return "dead", None
    if len(tokens) < 6:
        return "error", None
    start_str = f"ps-utc:{' '.join(tokens[1:6])}"
    if has_control_chars(start_str) or has_surrogates(start_str):
        return "error", None
    bounded_start = start_str[:_MAX_PROC_FP_STR_BYTES]
    arg_state, raw_darwin_argv = _read_darwin_procargs2(pid)
    if arg_state == "dead":
        return "dead", None
    if arg_state != "alive" or raw_darwin_argv is None:
        # Preserve confirmed start token even when XNU denies KERN_PROCARGS2 (e.g. EPERM/EACCES
        # on another user's reused PID) so start-time mismatch still classifies as "mismatch"
        # while same-start returns "inconclusive" without signaling.
        return "alive", {"start": bounded_start, "argv": None}
    clean_darwin_argv = _sanitize_probed_argv(raw_darwin_argv)
    return "alive", {
        "start": bounded_start,
        "argv": clean_darwin_argv,
    }


def _command_matches_tart_run_vm(argv: Sequence[str], vm_name: str) -> bool:
    """Return True iff ``argv`` represents a ``tart run [--flags...] <vm_name>`` invocation."""
    if isinstance(argv, (str, bytes)) or not vm_name or len(argv) < 3:
        return False
    if not all(isinstance(tok, str) and tok for tok in argv):
        return False
    exe_name = Path(argv[0]).name
    if exe_name != "tart" or argv[1] != "run":
        return False
    return all(tok.startswith("-") for tok in argv[2:-1]) and argv[-1] == vm_name


def _verify_process_fingerprint(
    pid: int,
    expected_fp: Mapping[str, Any] | None,
    *,
    vm_name: str,
    timeout: float = 2.0,
) -> Literal["match", "mismatch", "dead", "inconclusive"]:
    """Verify ``pid`` still refers to the exact ``tart run ... <vm_name>`` child incarnation."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return "dead"
    if not isinstance(expected_fp, Mapping):
        return "dead" if not _is_pid_alive(pid) else "inconclusive"
    exp_start = expected_fp.get("start")
    exp_argv = expected_fp.get("argv")
    if (
        not isinstance(exp_start, str)
        or not exp_start
        or not (exp_start.startswith("linux:") or exp_start.startswith("ps-utc:"))
        or not _is_valid_fp_argv(exp_argv)
    ):
        return "dead" if not _is_pid_alive(pid) else "inconclusive"
    state, actual_fp = _probe_os_process_identity(pid, timeout=timeout)
    if state == "dead":
        return "dead"
    if state != "alive" or actual_fp is None:
        return "inconclusive"
    actual_start = actual_fp.get("start")
    if not isinstance(actual_start, str) or not actual_start:
        return "inconclusive"
    if actual_start != exp_start:
        return "mismatch"
    actual_argv = actual_fp.get("argv")
    if actual_argv is None:
        return "inconclusive"
    if (
        isinstance(actual_argv, list)
        and actual_argv == exp_argv
        and _command_matches_tart_run_vm(actual_argv, vm_name)
    ):
        return "match"
    return "mismatch"


def parse_tart_version(stdout: str) -> str | None:
    """Parse strict ASCII version output from ``tart --version``."""
    if not isinstance(stdout, str) or not stdout:
        return None
    for line in stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if has_control_chars(stripped) or has_surrogates(stripped):
            return None
        match = _TART_VERSION_RE.match(stripped)
        if match is not None:
            return match.group(1)
        return None
    return None


def parse_tart_list_json(raw: str) -> list[dict[str, Any]]:
    """Parse ``tart list --source local --format json`` output deterministically.

    Upstream Tart emits capitalized JSON keys (``Source``, ``Name``, ``Disk``, ``Size``,
    ``State``, ``Running``). Capitalized keys take precedence over lowercase fallbacks.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise FabricError("Empty JSON output from 'tart list --source local --format json'")
    if raw.startswith(_TRUNCATED_OUTPUT_PREFIX):
        raise FabricError(
            "Truncated JSON output from 'tart list --source local --format json'",
            hint="Tart VM list JSON exceeded the bounded output limit and cannot be parsed.",
        )
    try:
        payload = strict_json_loads(raw)
    except (json.JSONDecodeError, ValueError, TypeError, RecursionError) as exc:
        raise FabricError(
            f"Malformed JSON from 'tart list --source local --format json': {exc}"
        ) from exc

    if not isinstance(payload, list):
        raise FabricError(
            "Unexpected 'tart list --source local --format json' structure: expected a JSON array"
        )

    devices: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for item in payload:
        if not isinstance(item, Mapping):
            raise FabricError("Invalid Tart inventory row: expected an object")
        raw_name = _pick_json_field(item, "Name", "name")
        if (
            not isinstance(raw_name, str)
            or not raw_name
            or raw_name != raw_name.strip()
            or has_control_chars(raw_name)
            or has_surrogates(raw_name)
            or raw_name in seen_names
        ):
            raise FabricError("Invalid or duplicate Tart inventory VM name")
        name = raw_name
        seen_names.add(name)

        raw_source = _pick_json_field(item, "Source", "source")
        if (
            isinstance(raw_source, str)
            and raw_source.strip()
            and not has_control_chars(raw_source)
            and not has_surrogates(raw_source)
        ):
            source = raw_source.strip().lower()
        else:
            source = "local"

        raw_state = _pick_json_field(item, "State", "state")
        parsed_state: str | None = None
        if (
            isinstance(raw_state, str)
            and raw_state.strip()
            and not has_control_chars(raw_state)
            and not has_surrogates(raw_state)
        ):
            lower_state = raw_state.strip().lower()
            if lower_state in {"running", "started", "booted"}:
                parsed_state = "running"
            elif lower_state in {"suspended", "paused"}:
                parsed_state = "suspended"
            elif lower_state in {"stopped", "shutdown", "off"}:
                parsed_state = "stopped"

        raw_running = _pick_json_field(item, "Running", "running")
        # Admission counts the rows across every coordinated store. Never
        # invent a stopped VM from missing or contradictory liveness fields.
        if (
            (("State" in item or "state" in item) and parsed_state is None)
            or (("Running" in item or "running" in item) and not isinstance(raw_running, bool))
            or (parsed_state is None and raw_running is None)
            or (
                parsed_state is not None
                and isinstance(raw_running, bool)
                and raw_running != (parsed_state == "running")
            )
        ):
            raise FabricError(f"Invalid or contradictory Tart inventory state for {name!r}")
        if isinstance(raw_running, bool):
            running = raw_running
            if running:
                state = "running"
            elif parsed_state == "suspended":
                state = "suspended"
            else:
                state = "stopped"
        else:
            state = parsed_state or "stopped"
            running = state == "running"

        disk = _parse_non_negative_number(_pick_json_field(item, "Disk", "disk"))
        size = _parse_non_negative_number(_pick_json_field(item, "Size", "size"))

        devices.append(
            {
                "name": name,
                "device_id": name,
                "source": source,
                "state": state,
                "running": running,
                "disk": disk,
                "size": size,
                "platform": "macos",
            }
        )

    devices.sort(key=lambda entry: (entry["name"], entry["source"]))
    return devices


def derive_tart_runtimes(
    vms: Sequence[Mapping[str, Any]],
    *,
    include_generic_macos: bool = True,
    include_oci_runtimes: bool = False,
) -> tuple[str, ...]:
    """Derive safe, deduplicated runtime tokens from local Tart VM names.

    When ``include_oci_runtimes=True`` (used by host-level ``probe_capabilities()``
    on ``READY`` Tart hosts), also advertises documented Apple Silicon macOS OCI base
    runtimes (``TART_SUPPORTED_OCI_MACOS_RUNTIMES``) so a fresh Tart host with zero
    local VMs can route OCI clone specs into ``ensure_device()`` while source-side
    validation remains strictly fail-closed.
    """
    tokens: list[str] = []
    seen: set[str] = set()

    def _add(token: str) -> None:
        key = token.lower()
        if token and _is_safe_runtime_token(token) and key not in seen:
            seen.add(key)
            tokens.append(token)

    if include_generic_macos:
        _add("macos")

    for vm in vms:
        raw_name = vm.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue
        name = raw_name.strip()
        if _is_safe_runtime_token(name):
            _add(name)
        for extracted in extract_tart_source_runtimes(name):
            _add(extracted)

    if include_oci_runtimes:
        for oci_rt in TART_SUPPORTED_OCI_MACOS_RUNTIMES:
            _add(oci_rt)

    return tuple(tokens)


def _resolve_tart_provenance(check: DarwinHardwareCheck) -> HardwareProvenance:
    """Fail closed: ``APPLE_HARDWARE`` ONLY on verified bare-metal Apple Silicon."""
    if check.is_bare_metal_apple_silicon:
        return HardwareProvenance.APPLE_HARDWARE
    if check.provenance is HardwareProvenance.LINUX_KVM:
        return HardwareProvenance.LINUX_KVM
    return HardwareProvenance.EXTERNAL_PROVIDER


def _is_conclusive_hardware_check(check: DarwinHardwareCheck) -> bool:
    """Return True when ``check`` reached a conclusive hardware classification.

    Incomplete probes (missing ``sysctl`` binary, bounded-deadline timeout, or
    partial ``sysctl`` failure without a positively matched non-Apple hypervisor
    or CPU vendor marker) are inconclusive and must not overwrite a previously
    verified provenance cache entry.
    """
    if not check.is_darwin:
        return True
    if check.is_bare_metal_apple_silicon or check.is_bare_metal_apple or check.is_apple_virtual_mac:
        return True
    if check.provenance is HardwareProvenance.LINUX_KVM:
        return True
    if (
        check.hv_vmm_present is not None
        and check.hw_model is not None
        and check.cpu_brand is not None
    ):
        return True
    warning_lower = (check.warning or "").lower()
    return "detected non-apple" in warning_lower or "detected linux/kvm" in warning_lower


def _validate_tart_runtime_matches(
    requested_runtime: str,
    target_name: str,
    *,
    target_label: str,
    verified_runtimes: Sequence[str] | None = None,
) -> None:
    """Fail closed when ``requested_runtime`` does not match the Tart source or existing VM.

    When ``verified_runtimes`` is supplied (from an instance-verified clone provenance
    record), ONLY those recorded source runtimes are used — the VM's display/destination
    name is never added as competing runtime evidence.
    """
    if verified_runtimes is not None:
        combined: list[str] = []
        seen: set[str] = set()
        for rt in verified_runtimes:
            if isinstance(rt, str) and _is_safe_runtime_token(rt) and rt.lower() not in seen:
                seen.add(rt.lower())
                combined.append(rt)
        advertised = tuple(combined)
    else:
        advertised = derive_tart_runtimes([{"name": target_name}], include_generic_macos=True)
    if not runtime_matches(requested_runtime, advertised, platform="macos"):
        raise FabricError(
            f"Requested runtime {requested_runtime!r} does not match {target_label} "
            f"{target_name!r} (verified runtimes: {', '.join(advertised) or 'none'})",
            hint=(
                "Align DeviceSpec.runtime with the Tart VM name/source macOS version "
                "(e.g. 'macos-26' with a macos-26/tahoe VM or template), or omit runtime."
            ),
        )


def _serialize_bounded_json(payload: Mapping[str, Any], *, max_bytes: int, label: str) -> bytes:
    """Serialize ``payload`` as strict JSON and verify exact UTF-8 size <= ``max_bytes``."""
    try:
        serialized = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n"
    except (TypeError, ValueError) as exc:
        raise FabricError(f"Failed to serialize {label}: {exc}") from exc
    encoded = serialized.encode("utf-8")
    if len(encoded) > max_bytes:
        raise FabricError(
            f"{label} serialized size ({len(encoded)} bytes) exceeds maximum limit of "
            f"{max_bytes} bytes; preserving previous file",
            hint="Prune stale records or reduce metadata size before retrying.",
        )
    return encoded


def _parse_vm_instance_identity(raw: Any) -> dict[str, Any] | None:
    """Validate and normalize a persisted or live Tart VM instance identity dictionary.

    Binds runtime provenance to the VM directory inode, guest ``disk.img`` inode
    (invalidating disk replacements while remaining stable across in-place guest
    writes), and immutable ``config.json`` hardware identifiers (``ecid`` and optional
    ``hardwareModel``). Deliberately excludes ``macAddress`` so ``tart set --random-mac``
    preserves clone provenance when the guest disk is unchanged.
    """
    if not isinstance(raw, Mapping):
        return None

    def _req_nonneg_int(key: str) -> int | None:
        val = raw.get(key)
        if not isinstance(val, int) or isinstance(val, bool) or val < 0:
            return None
        return val

    def _opt_nonneg_int(key: str) -> tuple[bool, int | None]:
        val = raw.get(key)
        if val is None:
            return True, None
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            return True, val
        return False, None

    dir_dev = _req_nonneg_int("dir_dev")
    dir_ino = _req_nonneg_int("dir_ino")
    disk_dev = _req_nonneg_int("disk_dev")
    disk_ino = _req_nonneg_int("disk_ino")
    if dir_dev is None or dir_ino is None or disk_dev is None or disk_ino is None:
        return None

    ok_dir_birth, dir_birthtime_ns = _opt_nonneg_int("dir_birthtime_ns")
    ok_disk_birth, disk_birthtime_ns = _opt_nonneg_int("disk_birthtime_ns")
    if not ok_dir_birth or not ok_disk_birth:
        return None

    def _opt_str(key: str, *, max_len: int = 128) -> str | None:
        val = raw.get(key)
        if val is None:
            return None
        if (
            not isinstance(val, str)
            or not val
            or len(val) > max_len
            or has_control_chars(val)
            or has_surrogates(val)
        ):
            return None
        return val

    ecid_sha256 = _opt_str("ecid_sha256", max_len=64)
    hardware_model_sha256 = _opt_str("hardware_model_sha256", max_len=64)
    if ecid_sha256 is None:
        return None
    if raw.get("hardware_model_sha256") is not None and hardware_model_sha256 is None:
        return None
    return {
        "dir_dev": dir_dev,
        "dir_ino": dir_ino,
        "dir_birthtime_ns": dir_birthtime_ns,
        "disk_dev": disk_dev,
        "disk_ino": disk_ino,
        "disk_birthtime_ns": disk_birthtime_ns,
        "ecid_sha256": ecid_sha256,
        "hardware_model_sha256": hardware_model_sha256,
    }


def _vm_identities_match(
    live: Mapping[str, Any] | None,
    recorded: Mapping[str, Any] | None,
) -> bool:
    """Return True iff both identities are valid and match on every recorded field."""
    norm_live = _parse_vm_instance_identity(live)
    norm_recorded = _parse_vm_instance_identity(recorded)
    if norm_live is None or norm_recorded is None:
        return False
    return norm_live == norm_recorded


def _unsupported_hardware_warning(check: DarwinHardwareCheck) -> str:
    if check.is_apple_virtual_mac:
        return sanitize_warning(
            "mac-tart-vm requires bare-metal Apple Silicon; nested macOS virtualization "
            f"inside VirtualMac host {check.hw_model!r} is unsupported by Apple "
            "Virtualization.framework / Tart"
        )
    if check.is_bare_metal_apple and not check.is_apple_silicon:
        return sanitize_warning(
            "mac-tart-vm requires bare-metal Apple Silicon (arm64); Intel Mac host "
            f"(arch={check.host_arch!r}, hw.model={check.hw_model!r}) is unsupported by Tart"
        )
    if check.warning:
        return sanitize_warning(check.warning)
    return sanitize_warning(
        "mac-tart-vm requires verified bare-metal Apple Silicon hardware; failing closed"
    )


def _lstat_presence(path: Path) -> bool | None:
    """Return ``True`` if ``path`` exists, ``False`` if confirmed absent, ``None`` on error.

    Unlike :func:`os.path.lexists`, distinguishes confirmed non-existence
    (``FileNotFoundError``) from inspection errors such as ``PermissionError`` or ``EIO``
    so callers never delete recovery journals or assume absence on an access error.
    """
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return None
    return True


def _fsync_dir_strict(directory: Path) -> None:
    """Fsync ``directory`` and raise ``OSError`` if opening or syncing fails.

    Journal persistence that gates a subsequent filesystem move MUST fail closed when
    the directory entry cannot be made durable.
    """
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = os.open(directory, flags)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _check_tart_vm_required_files(vm_dir: Path) -> tuple[str, str]:
    """Check Tart's required VM files (``config.json``, ``disk.img``, ``nvram.bin``).

    Checks presence and regular non-symlink file type only (kept separate from instance
    fingerprint equality so normal guest NVRAM writes never invalidate provenance).

    Returns ``(status, detail)`` where ``status`` is:
    - ``"ok"``: all required files exist as regular non-symlink files;
    - ``"missing"``: ``vm_dir`` or a required file is confirmed absent (``ENOENT``/``ENOTDIR``),
      symlinked, or of the wrong file type; or
    - ``"inspection_error"``: a transient I/O or permission error (e.g. ``EIO``/``EACCES``)
      prevented confirming file state.
    """
    try:
        dir_st = os.lstat(vm_dir)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR):
            return "missing", f"VM directory {vm_dir} is missing: {exc}"
        return "inspection_error", f"VM directory {vm_dir} is inaccessible: {exc}"
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        return "missing", f"VM directory {vm_dir} is symlinked or not a directory"
    for filename in _TART_REQUIRED_VM_FILES:
        file_path = vm_dir / filename
        try:
            file_st = os.lstat(file_path)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR):
                return "missing", f"required Tart VM file {filename!r} is missing from {vm_dir}"
            return (
                "inspection_error",
                f"required Tart VM file {filename!r} in {vm_dir} is inaccessible: {exc}",
            )
        if stat.S_ISLNK(file_st.st_mode) or not stat.S_ISREG(file_st.st_mode):
            return (
                "missing",
                f"required Tart VM file {filename!r} in {vm_dir} is symlinked or not regular",
            )
    return "ok", ""


def _ensure_private_directory(path: Path) -> None:
    """Create ``path`` (``0o700``) and reject symlinks or non-directory targets."""
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = os.lstat(path)
    except OSError as exc:
        raise FabricError(f"Failed to prepare private directory {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise FabricError(f"Refusing symlinked or non-directory path: {path}")
    with contextlib.suppress(OSError):
        os.chmod(path, 0o700)


def _collect_missing_ancestors(target: Path) -> list[Path]:
    """Return missing ancestors of ``target`` plus their nearest existing parent (bottom-up).

    Call BEFORE ``mkdir(parents=True)`` so newly created entries above ``target`` can be
    made durable with :func:`_fsync_dir_strict` once creation completes.
    """
    if os.path.lexists(target):
        return []
    ancestors: list[Path] = []
    cur = target
    while not os.path.lexists(cur):
        parent = cur.parent
        if parent == cur:
            break
        ancestors.append(parent)
        cur = parent
    return ancestors


def _fsync_dir_chain_strict(dirs: Sequence[Path]) -> None:
    """Strictly fsync each directory in ``dirs`` bottom-up, skipping exact duplicates."""
    seen: set[Path] = set()
    for directory in dirs:
        if directory in seen:
            continue
        seen.add(directory)
        _fsync_dir_strict(directory)


class MacTartVmDriver:
    """Built-in ``SimboxDriver`` for bare-metal Apple Silicon macOS VMs via Tart."""

    def __init__(
        self,
        *,
        paths: SimboxPaths | None = None,
        node_id: str = _DEFAULT_NODE_ID,
        tart_timeout: float = _DEFAULT_TART_TIMEOUT,
        clone_timeout: float = _DEFAULT_CLONE_TIMEOUT,
        sla_lock_timeout: float = _DEFAULT_SLA_LOCK_TIMEOUT,
        sla_reservation_ttl: float = _DEFAULT_SLA_RESERVATION_TTL,
        poll_interval: float = _DEFAULT_POLL_INTERVAL,
        tart_home: Path | None = None,
        min_oci_clone_free_gb: float = _DEFAULT_MIN_OCI_CLONE_FREE_GB,
    ) -> None:
        if paths is not None and not isinstance(paths, SimboxPaths):
            raise FabricError(f"paths must be a SimboxPaths or None, got {type(paths).__name__}")
        if tart_home is not None and not isinstance(tart_home, Path):
            raise FabricError(f"tart_home must be a Path or None, got {type(tart_home).__name__}")
        self.paths = paths if paths is not None else SimboxPaths()
        self._tart_home_override = tart_home
        self._node_id = validate_fabric_slug(node_id, "node_id")
        self._tart_timeout = validate_positive_timeout(
            tart_timeout,
            "tart_timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )
        self._clone_timeout = validate_positive_timeout(
            clone_timeout,
            "clone_timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )
        self._sla_lock_timeout = validate_positive_timeout(
            sla_lock_timeout,
            "sla_lock_timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )
        self._sla_reservation_ttl = validate_positive_timeout(
            sla_reservation_ttl,
            "sla_reservation_ttl",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )
        self._poll_interval = validate_positive_timeout(
            poll_interval,
            "poll_interval",
            max_value=30.0,
            error_cls=FabricError,
        )
        clean_min_gb = validate_positive_timeout(
            min_oci_clone_free_gb,
            "min_oci_clone_free_gb",
            max_value=10240.0,
            error_cls=FabricError,
        )
        self._min_oci_clone_free_bytes = max(1, round(clean_min_gb * (1024**3)))
        self._state_lock = threading.Lock()
        self._transition_lock = threading.Lock()
        self._probed_provenance: HardwareProvenance | None = None
        self._last_boot_transition: dict[str, Any] | None = None
        self._last_boot_op_id: str | None = None
        self._active_boot_transitions: dict[str, dict[str, Any]] = {}
        self._completed_boot_transitions: dict[str, dict[str, Any]] = {}
        self._unreaped_procs: list[subprocess.Popen[bytes]] = []
        self._pending_home_ancestors: list[Path] = []
        self._pending_release_tokens: dict[str, None] = {}

    @property
    def node_id(self) -> str:
        return self._node_id

    @property
    def backend(self) -> BackendKind:
        return BackendKind.MAC_TART_VM

    @property
    def provenance(self) -> HardwareProvenance:
        """Return last verified hardware provenance without spawning subprocesses."""
        with self._state_lock:
            cached = self._probed_provenance
        if cached is not None:
            return cached
        return HardwareProvenance.EXTERNAL_PROVIDER

    @property
    def last_boot_transition(self) -> dict[str, Any] | None:
        with self._transition_lock:
            if self._last_boot_transition is None:
                return None
            return dict(self._last_boot_transition)

    @last_boot_transition.setter
    def last_boot_transition(self, value: dict[str, Any] | None) -> None:
        with self._transition_lock:
            self._last_boot_op_id = None
            self._last_boot_transition = dict(value) if value is not None else None

    def get_boot_transition(self, op_id: str | None = None) -> dict[str, Any] | None:
        """Return the operation-scoped boot transition record for ``op_id`` (or latest)."""
        with self._transition_lock:
            if op_id is None:
                if self._last_boot_transition is None:
                    return None
                return dict(self._last_boot_transition)
            record = self._active_boot_transitions.get(op_id)
            if record is None:
                record = self._completed_boot_transitions.get(op_id)
            return dict(record) if record is not None else None

    def _begin_boot_transition(self, op_id: str, device: str) -> None:
        record: dict[str, Any] = {
            "op_id": op_id,
            "device": device,
            "prior_state": "unknown",
            "did_transition": False,
            "partial_boot": False,
            "attempted": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
            "preserve_saved_state": False,
            "published_live": False,
            "release_outcome": None,
        }
        with self._transition_lock:
            # Active records are never evicted while in flight; history caps apply only
            # once an operation completes in `_finish_boot_transition`.
            self._active_boot_transitions[op_id] = record
            self._last_boot_op_id = op_id
            self._last_boot_transition = record

    def _update_boot_transition(self, op_id: str, **fields: Any) -> None:
        """Update ONLY the operation-scoped transition record belonging to ``op_id``."""
        with self._transition_lock:
            record = self._active_boot_transitions.get(op_id)
            if record is None:
                record = self._completed_boot_transitions.get(op_id)
            if record is None:
                return
            record.update(fields)
            if self._last_boot_op_id == op_id:
                self._last_boot_transition = record

    def _snapshot_boot_transition(self, op_id: str) -> dict[str, Any]:
        with self._transition_lock:
            record = self._active_boot_transitions.get(op_id)
            if record is None:
                record = self._completed_boot_transitions.get(op_id)
            return dict(record) if record is not None else {"op_id": op_id}

    def _finish_boot_transition(self, op_id: str) -> dict[str, Any]:
        """Move ``op_id`` from active tracking into bounded completed history."""
        with self._transition_lock:
            record = self._active_boot_transitions.pop(op_id, None)
            if record is None:
                existing = self._completed_boot_transitions.get(op_id)
                return dict(existing) if existing is not None else {"op_id": op_id}
            self._completed_boot_transitions[op_id] = record
            while len(self._completed_boot_transitions) > _MAX_TRACKED_BOOT_OPS:
                oldest_key = next(iter(self._completed_boot_transitions))
                if oldest_key == op_id:
                    break
                self._completed_boot_transitions.pop(oldest_key, None)
            if self._last_boot_op_id == op_id:
                self._last_boot_transition = record
            return dict(record)

    def _attach_exception_boot_context(self, exc: BaseException, op_id: str) -> None:
        snapshot = self._snapshot_boot_transition(op_id)
        with contextlib.suppress(AttributeError, TypeError):
            object.__setattr__(exc, "boot_op_id", op_id)
            object.__setattr__(exc, "boot_transition", snapshot)

    def _duration_ms(self, started: float) -> float:
        return round(max(0.0, (time.monotonic() - started) * 1000.0), 2)

    @property
    def _sla_lock_path(self) -> Path:
        return self.paths.home / "fabric" / "tart-sla.lock"

    @property
    def _ensure_lock_path(self) -> Path:
        return self.paths.home / "fabric" / "tart-ensure.lock"

    @property
    def _sla_ledger_path(self) -> Path:
        return self.paths.home / "fabric" / "tart-sla.json"

    @property
    def _raw_tart_home(self) -> Path:
        if self._tart_home_override is not None:
            return self._tart_home_override
        raw_env = os.environ.get("TART_HOME")
        if (
            raw_env
            and raw_env.strip()
            and not has_control_chars(raw_env)
            and not has_surrogates(raw_env)
        ):
            return Path(raw_env.strip())
        return Path("~/.tart")

    def _expanded_tart_home(self) -> Path:
        raw = self._raw_tart_home
        try:
            return raw.expanduser()
        except (OSError, RuntimeError) as exc:
            raise FabricError(
                f"Invalid Tart store TART_HOME {raw}: {exc}",
                hint="Set TART_HOME to a valid, expandable directory path and retry.",
            ) from exc

    def _resolve_tart_home_from_expanded(self, raw: Path, expanded: Path) -> Path:
        raw_str = str(raw)
        if not raw_str or has_control_chars(raw_str) or has_surrogates(raw_str):
            raise FabricError(
                f"Invalid Tart store TART_HOME {raw!r}: path contains control characters "
                "or surrogates",
                hint="Set TART_HOME to a valid directory path without control characters.",
            )
        try:
            try:
                st = os.stat(expanded)
            except FileNotFoundError:
                pass
            else:
                if not stat.S_ISDIR(st.st_mode):
                    raise FabricError(
                        f"Invalid Tart store TART_HOME {raw}: path exists and is not a directory",
                        hint="Set TART_HOME to a valid directory path and retry.",
                    )
            resolved = expanded.resolve()
        except FabricError:
            raise
        except (OSError, RuntimeError) as exc:
            raise FabricError(
                f"Invalid Tart store TART_HOME {raw}: {exc}",
                hint="Set TART_HOME to a valid, non-looping directory path and retry.",
            ) from exc
        if not _is_valid_tart_store_path_str(str(resolved)):
            raise FabricError(
                f"Invalid Tart store TART_HOME {raw!r}: resolved path {str(resolved)!r} must be "
                "absolute and contain no control characters or surrogates",
                hint="Set TART_HOME to a valid directory path without control characters.",
            )
        return resolved

    def _resolved_tart_home(self) -> Path:
        raw = self._raw_tart_home
        raw_str = str(raw)
        if not raw_str or has_control_chars(raw_str) or has_surrogates(raw_str):
            raise FabricError(
                f"Invalid Tart store TART_HOME {raw!r}: path contains control characters "
                "or surrogates",
                hint="Set TART_HOME to a valid directory path without control characters.",
            )
        expanded = self._expanded_tart_home()
        return self._resolve_tart_home_from_expanded(raw, expanded)

    def _capture_ensure_store_context(
        self,
    ) -> tuple[Path, tuple[int, int] | None, Path | None]:
        """Capture one pinned store context ``(resolved, fs_id, broken_root_symlink)``."""
        raw = self._raw_tart_home
        raw_str = str(raw)
        if not raw_str or has_control_chars(raw_str) or has_surrogates(raw_str):
            raise FabricError(
                f"Invalid Tart store TART_HOME {raw!r}: path contains control characters "
                "or surrogates",
                hint="Set TART_HOME to a valid directory path without control characters.",
            )
        expanded = self._expanded_tart_home()
        broken_root_symlink = (
            expanded
            if os.path.lexists(expanded) and expanded.is_symlink() and not expanded.exists()
            else None
        )
        resolved = self._resolve_tart_home_from_expanded(raw, expanded)
        fs_id = self._inspect_admitted_store_fs_identity(resolved)
        return resolved, fs_id, broken_root_symlink

    @staticmethod
    def _verify_ensure_store_available(
        tart_home: Path,
        expected_fs_id: tuple[int, int] | None,
    ) -> None:
        """Fail closed with :class:`FabricError` if the captured ensure store vanished/swapped."""
        if expected_fs_id is None:
            return
        try:
            MacTartVmDriver._verify_admitted_store_available(tart_home, expected_fs_id)
        except _TartBootFailure as exc:
            raise FabricError(
                f"Captured Tart store {tart_home} changed or became unavailable during ensure "
                f"({exc}); aborting without writing to a different store",
                hint="Stabilize TART_HOME and retry ensure_device().",
            ) from exc

    @staticmethod
    def _inspect_admitted_store_fs_identity(tart_home: Path) -> tuple[int, int] | None:
        """Inspect ``(st_dev, st_ino)`` of an admitted store, failing closed on access errors."""
        try:
            st = os.lstat(tart_home)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise FabricError(
                f"Invalid Tart store TART_HOME {tart_home}: {exc}",
                hint="Verify TART_HOME permissions and path validity before retrying.",
            ) from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise FabricError(
                f"Invalid Tart store TART_HOME {tart_home}: path is symlinked or not a directory",
                hint="Set TART_HOME to a valid directory path and retry.",
            )
        return (int(st.st_dev), int(st.st_ino))

    @staticmethod
    def _verify_admitted_store_available(
        admitted_tart_home: Path,
        expected_fs_id: tuple[int, int] | None,
    ) -> None:
        """Verify the admitted store is still available at its original filesystem identity."""
        try:
            st = os.lstat(admitted_tart_home)
        except FileNotFoundError as exc:
            if expected_fs_id is None:
                return
            raise _TartBootFailure(
                f"Admitted Tart store {admitted_tart_home} is no longer available; "
                "aborting boot without switching stores"
            ) from exc
        except OSError as exc:
            raise _TartBootFailure(
                f"Admitted Tart store {admitted_tart_home} is inaccessible ({exc}); "
                "aborting boot without switching stores"
            ) from exc
        if expected_fs_id is None:
            raise _TartBootFailure(
                f"Admitted Tart store {admitted_tart_home} materialized after capture; "
                "aborting without switching stores"
            )
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise _TartBootFailure(
                f"Admitted Tart store {admitted_tart_home} is symlinked or not a directory; "
                "aborting boot without switching stores"
            )
        try:
            resolved = admitted_tart_home.resolve(strict=True)
        except OSError as exc:
            raise _TartBootFailure(
                f"Admitted Tart store {admitted_tart_home} could not be resolved ({exc}); "
                "aborting boot without switching stores"
            ) from exc
        if resolved != admitted_tart_home:
            raise _TartBootFailure(
                f"Admitted Tart store {admitted_tart_home} changed path resolution; "
                "aborting boot without switching stores"
            )
        live_fs_id = (int(st.st_dev), int(st.st_ino))
        if live_fs_id != expected_fs_id:
            raise _TartBootFailure(
                f"Admitted Tart store {admitted_tart_home} changed filesystem identity; "
                "aborting boot without switching stores"
            )

    def _tart_store_key(self) -> str:
        """Stable 32-hex identifier scoping provenance records to the effective ``TART_HOME``."""
        return _tart_store_key_for_path(str(self._resolved_tart_home()))

    def _sla_reservation_key(
        self,
        vm_name: str,
        *,
        tart_home: Path | None = None,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
    ) -> str:
        """Store-scoped SLA ledger key for ``vm_name`` in ``tart_home`` or this driver's store."""
        clean_name = validate_driver_device_name(vm_name)
        resolved = self._resolved_tart_home() if tart_home is None else tart_home
        fs_id = (
            _stat_store_fs_identity(resolved)
            if isinstance(store_fs_id, _UnsetStoreFsId)
            else store_fs_id
        )
        return _sla_reservation_key(str(resolved), clean_name, store_fs_id=fs_id)

    @property
    def _vm_meta_root_dir(self) -> Path:
        return self.paths.home / "fabric" / "tart-vm-meta"

    def _vm_meta_dir_for_store(self, tart_home: Path | None = None) -> Path:
        resolved = self._resolved_tart_home() if tart_home is None else tart_home
        return self._vm_meta_root_dir / _tart_store_key_for_path(str(resolved))

    def _vm_staging_dir_for_store(self, tart_home: Path | None = None) -> Path:
        return self._vm_meta_dir_for_store(tart_home) / "staging"

    @property
    def _vm_meta_dir(self) -> Path:
        return self._vm_meta_dir_for_store(None)

    @property
    def _vm_staging_dir(self) -> Path:
        return self._vm_staging_dir_for_store(None)

    def _vm_staging_dir_for(self, vm_name: str, *, tart_home: Path | None = None) -> Path:
        clean_name = validate_driver_device_name(vm_name)
        return self._vm_staging_dir_for_store(tart_home) / clean_name

    def _vm_meta_record_path(self, vm_name: str, *, tart_home: Path | None = None) -> Path:
        clean_name = validate_driver_device_name(vm_name)
        return self._vm_meta_dir_for_store(tart_home) / f"{clean_name}.json"

    def _vm_staging_record_path(
        self,
        vm_name: str,
        staging_name: str,
        *,
        tart_home: Path | None = None,
    ) -> Path:
        clean_stage = validate_driver_device_name(staging_name)
        return self._vm_staging_dir_for(vm_name, tart_home=tart_home) / f"{clean_stage}.json"

    def _tart_subprocess_env(self, *, tart_home: Path | None = None) -> dict[str, str]:
        """Build child environment pinning ``TART_HOME`` to ``tart_home`` or this driver's store."""
        env = c_locale_env()
        env["TART_HOME"] = str(self._resolved_tart_home() if tart_home is None else tart_home)
        return env

    @property
    def _tart_logs_dir(self) -> Path:
        return self.paths.home / "tart" / "logs"

    def _require_binary(self, name: str, *, hint: str) -> str:
        located = shutil.which(name)
        if not located:
            raise FabricError(
                f"Required macOS virtualization tool {name!r} was not found on PATH",
                hint=hint,
            )
        return located

    def _run_tool(
        self,
        argv: Sequence[str],
        *,
        timeout: float,
        max_bytes: int = _MAX_TOOL_OUTPUT_BYTES,
        pin_tart_home: bool = True,
        tart_home: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        if not cmd:
            raise FabricError("Command argv must not be empty")
        env = self._tart_subprocess_env(tart_home=tart_home) if pin_tart_home else c_locale_env()
        stage_out: list[str] = []
        try:
            return run_bounded(
                cmd,
                env=env,
                cwd=None,
                timeout=timeout,
                max_bytes=max_bytes,
                stage_out=stage_out,
            )
        except subprocess.TimeoutExpired as exc:
            raise FabricError(
                f"Command timed out after {timeout:g}s: {' '.join(cmd)}",
                hint="Inspect Tart VM health or increase the timeout.",
            ) from exc
        except (OSError, ValueError) as exc:
            if stage_out == ["pre_launch"]:
                is_pre_launch = True
            elif stage_out == ["spawning"]:
                # Inside `Popen`: only confirmed pre-exec or pipe-setup OSErrors prove Tart never
                # ran; ambiguous failures (e.g., parent-side `EIO` reading `errpipe` after
                # `_fork_exec`, or `ValueError`) have unknown launch outcome -> preserve `invoking`.
                is_pre_launch = isinstance(exc, OSError) and (
                    _is_confirmed_subprocess_launch_oserror(exc)
                    or exc.errno in (errno.EMFILE, errno.ENFILE, errno.E2BIG)
                )
            elif stage_out == ["launched"]:
                is_pre_launch = False
            else:
                # Fallback when `run_bounded` is monkeypatched in unit tests without touching
                # `stage_out`: only confirmed OS pre-exec errors clear a fresh `invoking` marker.
                is_pre_launch = isinstance(
                    exc, OSError
                ) and _is_confirmed_subprocess_launch_oserror(exc)
            err_cls: type[FabricError] = _TartCommandLaunchError if is_pre_launch else FabricError
            raise err_cls(
                f"Failed to execute {cmd[0]!r}: {exc}",
                hint="Verify Tart installation and host permissions.",
            ) from exc

    def _spawn_tart_run(
        self,
        argv: list[str],
        *,
        log_fd: int,
        tart_home: Path | None = None,
    ) -> subprocess.Popen[bytes]:
        return subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=log_fd,
            stderr=subprocess.STDOUT,
            env=self._tart_subprocess_env(tart_home=tart_home),
            start_new_session=True,
            close_fds=True,
        )

    def _probe_hardware_provenance(
        self,
        *,
        host_arch: str,
        deadline: float | None,
    ) -> DarwinHardwareCheck:
        return probe_darwin_hardware_provenance(
            host_os="darwin",
            host_arch=host_arch,
            run_tool=lambda argv, timeout, max_bytes: self._run_tool(
                argv, timeout=timeout, max_bytes=max_bytes, pin_tart_home=False
            ),
            timeout=_SYSCTL_TIMEOUT_SECONDS,
            deadline=deadline,
        )

    def _list_local_vms(
        self,
        tart_bin: str,
        *,
        timeout: float | None = None,
        tart_home: Path | None = None,
    ) -> list[dict[str, Any]]:
        effective_timeout = self._tart_timeout if timeout is None else timeout
        proc = self._run_tool(
            [tart_bin, "list", "--source", "local", "--format", "json"],
            timeout=effective_timeout,
            max_bytes=_MAX_TART_JSON_BYTES,
            tart_home=tart_home,
        )
        if proc.returncode != 0:
            detail = sanitize_single_line(proc.stderr or proc.stdout)
            msg = f"'tart list --source local --format json' exited with status {proc.returncode}"
            if detail:
                msg = f"{msg}: {detail}"
            raise FabricError(msg)
        if _is_stdout_truncated(proc):
            raise FabricError(
                "'tart list --source local --format json' output was truncated "
                f"(exceeded {_MAX_TART_JSON_BYTES} bytes)"
            )
        return parse_tart_list_json(proc.stdout)

    @property
    def _home_sync_sentinel_path(self) -> Path:
        return self.paths.home / "fabric" / _HOME_SYNC_SENTINEL_FILE

    @property
    def _pending_ancestors_path(self) -> Path:
        return self.paths.home / "fabric" / _PENDING_ANCESTORS_FILE

    def _record_missing_home_ancestors(self) -> list[Path]:
        """Record any missing ancestors of ``self.paths.home`` before ``mkdir`` creates them."""
        missing = _collect_missing_ancestors(self.paths.home)
        if missing:
            with self._state_lock:
                existing = set(self._pending_home_ancestors)
                for anc in missing:
                    if anc not in existing:
                        self._pending_home_ancestors.append(anc)
                        existing.add(anc)
        return missing

    def _load_persisted_pending_ancestors(self, home_sync: Path) -> list[Path]:
        """Load persisted strict ancestor directories of ``home_sync`` pending parent sync."""
        pending_path = self._pending_ancestors_path
        try:
            st = os.lstat(pending_path)
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise FabricError(
                f"Failed to inspect Tart ancestor-sync journal {pending_path}: {exc}"
            ) from exc
        if stat.S_ISLNK(st.st_mode):
            raise FabricError(f"Refusing symlinked Tart ancestor-sync journal: {pending_path}")
        try:
            raw = read_bounded_regular_bytes(pending_path, _MAX_HOME_SYNC_FILE_BYTES)
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise FabricError(
                f"Failed to read Tart ancestor-sync journal {pending_path}: {exc}"
            ) from exc
        try:
            doc = strict_json_loads(raw.decode("utf-8"))
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            TypeError,
            RecursionError,
        ) as exc:
            raise FabricError(
                f"Corrupt Tart ancestor-sync journal {pending_path}: {exc}",
                hint=f"Inspect or remove {pending_path} and retry.",
            ) from exc
        if not isinstance(doc, Mapping):
            raise FabricError(
                f"Corrupt Tart ancestor-sync journal {pending_path}: expected JSON object"
            )
        raw_ancestors = doc.get("ancestors")
        if not isinstance(raw_ancestors, list):
            raise FabricError(
                f"Corrupt Tart ancestor-sync journal {pending_path}: 'ancestors' must be a list"
            )
        valid_parents = set(home_sync.parents)
        out: list[Path] = []
        for item in raw_ancestors:
            if not isinstance(item, str) or not _is_valid_tart_store_path_str(item):
                continue
            cand = Path(item).resolve()
            if cand in valid_parents and cand not in out:
                out.append(cand)
        return out

    def _persist_pending_home_ancestors(self) -> None:
        """Best-effort persist newly created multi-level home ancestors across CLI invocations."""
        with self._state_lock:
            pending = list(self._pending_home_ancestors)
        if not pending:
            return
        pending_path = self._pending_ancestors_path
        if os.path.lexists(pending_path) and pending_path.is_symlink():
            raise FabricError(f"Refusing symlinked Tart ancestor-sync journal: {pending_path}")
        with contextlib.suppress(FabricError, OSError):
            home_sync = self.paths.home.resolve()
            valid_parents = set(home_sync.parents)
            merged: list[Path] = list(self._load_persisted_pending_ancestors(home_sync))
            for anc in pending:
                resolved_anc = anc.resolve()
                if resolved_anc in valid_parents and resolved_anc not in merged:
                    merged.append(resolved_anc)
            if not merged:
                return
            merged.sort(key=lambda p: len(p.parts), reverse=True)
            payload = _serialize_bounded_json(
                {
                    "schema_version": 1,
                    "simbox_home": str(home_sync),
                    "ancestors": [str(p) for p in merged],
                },
                max_bytes=_MAX_HOME_SYNC_FILE_BYTES,
                label=f"Tart ancestor-sync journal {pending_path}",
            )
            atomic_write_bytes(pending_path, payload, mode=0o600)

    def _is_home_synced_sentinel_valid(self, home_sync: Path, home_st: os.stat_result) -> bool:
        """Return True iff ``.tart-home-synced`` confirms ``home_sync`` parent sync succeeded."""
        sentinel_path = self._home_sync_sentinel_path
        if not os.path.lexists(sentinel_path):
            return False
        if sentinel_path.is_symlink():
            raise FabricError(f"Refusing symlinked Tart home-sync sentinel: {sentinel_path}")
        try:
            raw = read_bounded_regular_bytes(sentinel_path, _MAX_HOME_SYNC_FILE_BYTES)
            doc = strict_json_loads(raw.decode("utf-8"))
        except (
            FileNotFoundError,
            OSError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            TypeError,
            RecursionError,
        ):
            return False
        if not isinstance(doc, Mapping):
            return False
        raw_dev = doc.get("home_dev")
        raw_ino = doc.get("home_ino")
        return (
            doc.get("schema_version") == 1
            and doc.get("simbox_home") == str(home_sync)
            and not isinstance(raw_dev, bool)
            and isinstance(raw_dev, int)
            and raw_dev == int(home_st.st_dev)
            and not isinstance(raw_ino, bool)
            and isinstance(raw_ino, int)
            and raw_ino == int(home_st.st_ino)
        )

    @staticmethod
    def _collect_unconfirmed_home_ancestors(
        home_sync: Path,
        home_st: os.stat_result,
        *,
        sentinel_valid: bool,
        explicit_ancestors: Sequence[Path],
    ) -> list[Path]:
        """Collect all strict ancestor directories of ``home_sync`` needing strict fsync.

        When ``.tart-home-synced`` is absent or invalid, walks ALL ancestors of ``home_sync``
        on the same filesystem (``st_dev == home_st.st_dev``) owned by ``os.geteuid()`` plus
        the first readable non-root boundary parent above them (and always ``home_sync.parent``
        when ``home_sync.parent != home_sync``). Multi-level directories created either when
        writing the pending journal failed OR by ``apply_topology`` before Tart ran are thus
        still strictly synced before ``tart clone`` starts.
        """
        valid_parents = set(home_sync.parents)
        ancestors: list[Path] = []
        for cand in explicit_ancestors:
            resolved_cand = cand.resolve()
            if resolved_cand in valid_parents and resolved_cand not in ancestors:
                ancestors.append(resolved_cand)
        if not sentinel_valid:
            if home_sync.parent != home_sync:
                parent_sync = home_sync.parent.resolve()
                if parent_sync not in ancestors:
                    ancestors.append(parent_sync)
            euid = os.geteuid()
            for ancestor in home_sync.parents:
                if ancestor == home_sync or ancestor == ancestor.parent:
                    break
                try:
                    anc_st = os.stat(ancestor)
                except OSError as exc:
                    raise FabricError(
                        f"Failed to inspect SIMBOX_HOME ancestor directory {ancestor}: {exc}",
                        hint=f"Verify filesystem health and permissions on {ancestor} and retry.",
                    ) from exc
                if anc_st.st_dev != home_st.st_dev:
                    break
                if anc_st.st_uid == euid:
                    if ancestor not in ancestors:
                        ancestors.append(ancestor)
                    continue
                if os.access(ancestor, os.R_OK) and ancestor not in ancestors:
                    ancestors.append(ancestor)
                break
        ancestors.sort(key=lambda p: len(p.parts), reverse=True)
        return ancestors

    def _sync_metadata_dir_hierarchy(self, inner_dirs: Sequence[Path]) -> None:
        """Strictly fsync ``inner_dirs``, ``SIMBOX_HOME``, and unconfirmed parent ancestors.

        Uses ``<SIMBOX_HOME>/fabric/.tart-home-synced`` as a cross-process durability sentinel:
        until all unconfirmed ancestors up to the mount/ownership boundary have been strictly
        fsynced and the sentinel written + synced in ``fabric/``, every fresh driver instance
        retries the required parent syncs before allowing ``tart clone`` to start.
        """
        fabric_dir = self.paths.home / "fabric"
        home_sync = self.paths.home.resolve()
        home_st = os.stat(home_sync)
        sentinel_valid = self._is_home_synced_sentinel_valid(home_sync, home_st)
        persisted_ancestors = self._load_persisted_pending_ancestors(home_sync)
        with self._state_lock:
            in_mem_ancestors = list(self._pending_home_ancestors)

        ancestors_to_sync = self._collect_unconfirmed_home_ancestors(
            home_sync,
            home_st,
            sentinel_valid=sentinel_valid,
            explicit_ancestors=(*in_mem_ancestors, *persisted_ancestors),
        )

        _fsync_dir_chain_strict((*inner_dirs, home_sync, *ancestors_to_sync))

        pending_path = self._pending_ancestors_path
        pending_exists = os.path.lexists(pending_path)
        if not sentinel_valid or ancestors_to_sync or pending_exists:
            sentinel_path = self._home_sync_sentinel_path
            if os.path.lexists(sentinel_path) and sentinel_path.is_symlink():
                raise FabricError(f"Refusing symlinked Tart home-sync sentinel: {sentinel_path}")
            sentinel_payload = _serialize_bounded_json(
                {
                    "schema_version": 1,
                    "simbox_home": str(home_sync),
                    "home_dev": int(home_st.st_dev),
                    "home_ino": int(home_st.st_ino),
                },
                max_bytes=_MAX_HOME_SYNC_FILE_BYTES,
                label=f"Tart home-sync sentinel {sentinel_path}",
            )
            atomic_write_bytes(sentinel_path, sentinel_payload, mode=0o600)
            _fsync_dir_strict(fabric_dir)
            if pending_exists and not pending_path.is_symlink():
                with contextlib.suppress(OSError):
                    pending_path.unlink(missing_ok=True)
                    fsync_dir(fabric_dir)
        if in_mem_ancestors:
            with self._state_lock:
                synced_set = set(in_mem_ancestors)
                self._pending_home_ancestors = [
                    anc for anc in self._pending_home_ancestors if anc not in synced_set
                ]

    @contextlib.contextmanager
    def _advisory_file_lock(
        self,
        lock_path: Path,
        *,
        label: str,
        timeout: float,
    ) -> Iterator[None]:
        """Acquire a cross-process ``fcntl.flock`` lock on a private ``0o600`` regular file."""
        self._record_missing_home_ancestors()
        _ensure_private_directory(lock_path.parent)
        self._persist_pending_home_ancestors()
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = -1
        acquired = False
        try:
            fd = os.open(lock_path, flags, 0o600)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise FabricError(
                    f"Refusing non-regular {label} file {lock_path}",
                    hint="Remove the unexpected non-regular lock file and retry.",
                )
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)

            wait_deadline = time.monotonic() + timeout
            backoff = 0.01
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    acquired = True
                    break
                except BlockingIOError:
                    rem = wait_deadline - time.monotonic()
                    if rem <= 0.0:
                        raise FabricError(
                            f"Timed out after {timeout:g}s acquiring {label} {lock_path}",
                            hint="Wait for concurrent Tart operations to complete.",
                        ) from None
                    time.sleep(min(backoff, rem))
                    backoff = min(backoff * 2.0, 0.05)
                except OSError as exc:
                    if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                        rem = wait_deadline - time.monotonic()
                        if rem <= 0.0:
                            raise FabricError(
                                f"Timed out after {timeout:g}s acquiring {label} {lock_path}",
                                hint="Wait for concurrent Tart operations to complete.",
                            ) from exc
                        time.sleep(min(backoff, rem))
                        backoff = min(backoff * 2.0, 0.05)
                        continue
                    raise FabricError(f"Failed to lock {label} file {lock_path}: {exc}") from exc
        except OSError as exc:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
            raise FabricError(f"Failed to open {label} file {lock_path}: {exc}") from exc
        except BaseException:
            if fd >= 0:
                if acquired:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
                with contextlib.suppress(OSError):
                    os.close(fd)
            raise

        try:
            yield
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)

    @contextlib.contextmanager
    def _sla_lock(self, *, timeout: float | None = None) -> Iterator[None]:
        """Acquire cross-process ``fcntl.flock`` on ``SIMBOX_HOME/fabric/tart-sla.lock``."""
        lock_timeout = self._sla_lock_timeout if timeout is None else timeout
        with self._advisory_file_lock(
            self._sla_lock_path,
            label="Tart SLA lock",
            timeout=lock_timeout,
        ):
            yield

    @contextlib.contextmanager
    def _ensure_lock(self, *, timeout: float | None = None) -> Iterator[None]:
        """Acquire cross-process ``fcntl.flock`` on ``SIMBOX_HOME/fabric/tart-ensure.lock``."""
        lock_timeout = self._clone_timeout if timeout is None else timeout
        with self._advisory_file_lock(
            self._ensure_lock_path,
            label="Tart ensure lock",
            timeout=lock_timeout,
        ):
            yield

    def _vm_lock_stem(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
    ) -> str:
        """Stable ``<store_hash>-<vm_hash>`` stem shared by per-VM rollback and suspend locks."""
        resolved = self._resolved_tart_home() if tart_home is None else tart_home
        fs_id = (
            _stat_store_fs_identity(resolved)
            if isinstance(store_fs_id, _UnsetStoreFsId)
            else store_fs_id
        )
        store_id = (
            f"fs:{fs_id[0]}:{fs_id[1]}"
            if fs_id is not None
            else _tart_store_key_for_path(str(resolved))
        )
        store_hash = hashlib.sha256(store_id.encode("utf-8")).hexdigest()[:24]
        vm_hash = hashlib.sha256(vm_name.encode("utf-8")).hexdigest()[:24]
        return f"{store_hash}-{vm_hash}"

    def _vm_rollback_fence_path(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
    ) -> Path:
        """Per-VM kernel ``flock`` fence file preventing adoption/boot during rollback."""
        stem = self._vm_lock_stem(tart_home, vm_name, store_fs_id=store_fs_id)
        return self.paths.home / "fabric" / f"tart-rollback-{stem}.lock"

    def _vm_suspend_lock_path(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
    ) -> Path:
        """Per-VM kernel ``flock`` lock serializing ``suspend_device`` and rollback termination."""
        stem = self._vm_lock_stem(tart_home, vm_name, store_fs_id=store_fs_id)
        return self.paths.home / "fabric" / f"tart-suspend-{stem}.lock"

    def _vm_suspend_pending_path(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
    ) -> Path:
        """Crash-safe per-VM durable marker indicating an in-flight asynchronous suspend save."""
        stem = self._vm_lock_stem(tart_home, vm_name, store_fs_id=store_fs_id)
        return self.paths.home / "fabric" / f"tart-suspend-{stem}.json"

    def _vm_suspend_accepted_sidecar_path(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
    ) -> Path:
        """Fallback durable sidecar recording ``accepted`` when marker replace fails."""
        stem = self._vm_lock_stem(tart_home, vm_name, store_fs_id=store_fs_id)
        return self.paths.home / "fabric" / f"tart-suspend-{stem}.accepted.json"

    @contextlib.contextmanager
    def _vm_suspend_lock(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
        timeout: float,
    ) -> Iterator[bool]:
        """Acquire cross-process ``fcntl.flock`` on per-VM ``tart-suspend-*.lock``.

        Deadlock-free invariant: callers MUST NEVER acquire ``_sla_lock`` while holding this lock.
        Yields ``waited`` (``True`` iff an initial ``LOCK_NB`` attempt contended and waited for
        another holder). Raises ``_TartLockTimeoutError`` on timeout and ``FabricError`` on
        non-regular, symlinked, or inaccessible lock files.
        """
        lock_path = self._vm_suspend_lock_path(tart_home, vm_name, store_fs_id=store_fs_id)
        self._record_missing_home_ancestors()
        _ensure_private_directory(lock_path.parent)
        self._persist_pending_home_ancestors()
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = -1
        acquired = False
        waited = False
        try:
            fd = os.open(lock_path, flags, 0o600)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise FabricError(
                    f"Refusing non-regular Tart suspend lock file {lock_path}",
                    hint="Remove the unexpected non-regular lock file and retry.",
                )
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)

            wait_deadline = time.monotonic() + max(0.0, timeout)
            backoff = 0.01
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    acquired = True
                    break
                except BlockingIOError:
                    waited = True
                    rem = wait_deadline - time.monotonic()
                    if rem <= 0.0:
                        raise _TartLockTimeoutError(
                            f"Timed out after {timeout:g}s acquiring Tart suspend lock {lock_path}",
                            hint="Wait for concurrent Tart suspend or rollback to complete.",
                        ) from None
                    time.sleep(min(backoff, rem))
                    backoff = min(backoff * 2.0, 0.05)
                except OSError as exc:
                    if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                        waited = True
                        rem = wait_deadline - time.monotonic()
                        if rem <= 0.0:
                            raise _TartLockTimeoutError(
                                f"Timed out after {timeout:g}s acquiring Tart suspend lock "
                                f"{lock_path}",
                                hint="Wait for concurrent Tart suspend or rollback to complete.",
                            ) from exc
                        time.sleep(min(backoff, rem))
                        backoff = min(backoff * 2.0, 0.05)
                        continue
                    raise FabricError(
                        f"Failed to lock Tart suspend lock file {lock_path}: {exc}"
                    ) from exc
        except FabricError:
            if fd >= 0:
                if acquired:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
                with contextlib.suppress(OSError):
                    os.close(fd)
            raise
        except OSError as exc:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
            raise FabricError(f"Failed to open Tart suspend lock file {lock_path}: {exc}") from exc
        except BaseException:
            if fd >= 0:
                if acquired:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
                with contextlib.suppress(OSError):
                    os.close(fd)
            raise

        try:
            yield waited
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)

    def _try_acquire_vm_suspend_lock_nb(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
    ) -> int | None:
        """Acquire non-blocking ``LOCK_EX | LOCK_NB`` on per-VM ``tart-suspend-*.lock``.

        Safe to call while holding ``_sla_lock`` because it NEVER blocks. Returns an
        ``O_CLOEXEC`` file descriptor or ``None`` if contended; raises ``FabricError`` on
        symlinked, non-regular, or inaccessible lock files.
        """
        lock_path = self._vm_suspend_lock_path(tart_home, vm_name, store_fs_id=store_fs_id)
        _ensure_private_directory(lock_path.parent)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = -1
        try:
            fd = os.open(lock_path, flags, 0o600)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise FabricError(
                    f"Refusing non-regular Tart suspend lock file {lock_path}",
                    hint="Remove the unexpected non-regular lock file and retry.",
                )
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd)
                fd = -1
                return None
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    os.close(fd)
                    fd = -1
                    return None
                raise FabricError(f"Failed to lock Tart suspend lock {lock_path}: {exc}") from exc
            acquired_fd = fd
            fd = -1
            return acquired_fd
        except FabricError:
            raise
        except OSError as exc:
            raise FabricError(f"Failed to open Tart suspend lock {lock_path}: {exc}") from exc
        finally:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)

    @staticmethod
    def _release_vm_suspend_lock(fd: int | None) -> None:
        """Unlock and close a held non-blocking suspend lock fd without unlinking its file."""
        if fd is None or fd < 0:
            return
        try:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)

    @staticmethod
    def _read_single_suspend_marker_file(
        path: Path,
        vm_name: str,
        *,
        allow_invoking: bool,
        allow_dispatch: bool,
    ) -> tuple[Literal["absent", "dispatch", "invoking", "accepted", "error"], str | None]:
        """Read and validate a single suspend marker/sidecar file without following symlinks."""
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return ("absent", None)
        except OSError:
            return ("error", None)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return ("error", None)
        try:
            raw = read_bounded_regular_bytes(path, _MAX_SUSPEND_PENDING_BYTES)
        except FileNotFoundError:
            return ("absent", None)
        except OSError:
            return ("error", None)
        try:
            doc = strict_json_loads(raw.decode("utf-8"))
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            TypeError,
            RecursionError,
        ):
            return ("error", None)
        if not isinstance(doc, Mapping):
            return ("error", None)
        schema_version = doc.get("schema_version")
        if isinstance(schema_version, bool) or schema_version != 1 or doc.get("vm_name") != vm_name:
            return ("error", None)
        raw_attempt = doc.get("attempt_id")
        if raw_attempt is not None and (not isinstance(raw_attempt, str) or not raw_attempt):
            return ("error", None)
        attempt_id: str | None = raw_attempt
        state = doc.get("state")
        if state == "accepted":
            return ("accepted", attempt_id)
        if allow_dispatch and state == "dispatch":
            return ("dispatch", attempt_id)
        if allow_invoking and state == "invoking":
            return ("invoking", attempt_id)
        return ("error", None)

    def _has_vm_suspend_pending(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
    ) -> bool | None:
        """Return True if a regular suspend marker/sidecar exists, False if absent, else None."""
        marker_path = self._vm_suspend_pending_path(tart_home, vm_name, store_fs_id=store_fs_id)
        sidecar_path = self._vm_suspend_accepted_sidecar_path(
            tart_home, vm_name, store_fs_id=store_fs_id
        )
        found_regular = False
        for candidate in (marker_path, sidecar_path):
            try:
                st = os.lstat(candidate)
            except FileNotFoundError:
                continue
            except OSError:
                return None
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return None
            found_regular = True
        if found_regular:
            return True
        # Both on-disk files are gone -> discard any stale process-local retry entry.
        _clear_suspend_accepted_unpersisted(marker_path)
        return False

    def _read_vm_suspend_pending_info(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
    ) -> tuple[Literal["absent", "dispatch", "invoking", "accepted", "error"], str | None]:
        """Read and validate per-VM pending-suspend marker state and optional ``attempt_id``.

        Honors a validated ``.accepted.json`` sidecar even if the primary marker's in-place token
        update was interrupted mid-write; fails closed as ``"error"`` when neither file provides
        usable evidence.
        """
        marker_path = self._vm_suspend_pending_path(tart_home, vm_name, store_fs_id=store_fs_id)
        sidecar_path = self._vm_suspend_accepted_sidecar_path(
            tart_home, vm_name, store_fs_id=store_fs_id
        )
        sidecar_state, sidecar_attempt_id = self._read_single_suspend_marker_file(
            sidecar_path, vm_name, allow_invoking=False, allow_dispatch=False
        )
        if sidecar_state == "accepted":
            return ("accepted", sidecar_attempt_id)
        if sidecar_state == "error":
            return ("error", None)
        return self._read_single_suspend_marker_file(
            marker_path, vm_name, allow_invoking=True, allow_dispatch=True
        )

    def _read_vm_suspend_pending_state(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
    ) -> Literal["absent", "dispatch", "invoking", "accepted", "error"]:
        """Read and validate per-VM pending-suspend marker state without following symlinks."""
        state, _attempt_id = self._read_vm_suspend_pending_info(
            tart_home, vm_name, store_fs_id=store_fs_id
        )
        return state

    def _write_vm_suspend_pending(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
        state: Literal["dispatch", "invoking", "accepted"],
        attempt_id: str | None = None,
    ) -> Path:
        """Durably write per-VM pending-suspend marker via atomic temp+replace + strict dir sync."""
        marker_path = self._vm_suspend_pending_path(tart_home, vm_name, store_fs_id=store_fs_id)
        self._record_missing_home_ancestors()
        _ensure_private_directory(marker_path.parent)
        self._persist_pending_home_ancestors()
        try:
            st = os.lstat(marker_path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise FabricError(
                f"Failed to inspect Tart suspend marker {marker_path}: {exc}"
            ) from exc
        else:
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise FabricError(
                    f"Refusing non-regular or symlinked Tart suspend marker {marker_path}",
                    hint="Remove the unexpected suspend marker path and retry.",
                )
        resolved = self._resolved_tart_home() if tart_home is None else tart_home
        doc: dict[str, Any] = {
            "schema_version": 1,
            "vm_name": vm_name,
            "tart_home": str(resolved),
            "state": state,
            "updated_at": time.time(),
        }
        if attempt_id is not None:
            doc["attempt_id"] = attempt_id
        payload = _serialize_bounded_json(
            doc,
            max_bytes=_MAX_SUSPEND_PENDING_BYTES,
            label=f"Tart suspend marker {marker_path}",
        )
        try:
            atomic_write_bytes(marker_path, payload, mode=0o600)
            _fsync_dir_strict(marker_path.parent)
        except OSError as exc:
            raise FabricError(
                f"Failed to persist Tart suspend marker {marker_path}: {exc}"
            ) from exc
        if state == "accepted":
            _clear_suspend_accepted_unpersisted(marker_path)
            sidecar_path = self._vm_suspend_accepted_sidecar_path(
                tart_home, vm_name, store_fs_id=store_fs_id
            )
            with contextlib.suppress(OSError):
                st_sidecar = os.lstat(sidecar_path)
                if not stat.S_ISLNK(st_sidecar.st_mode) and stat.S_ISREG(st_sidecar.st_mode):
                    sidecar_path.unlink(missing_ok=True)
                    _fsync_dir_strict(sidecar_path.parent)
        return marker_path

    def _write_vm_suspend_accepted_sidecar(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
        attempt_id: str | None = None,
    ) -> Path:
        """Write durable fallback ``.accepted.json`` sidecar when marker update/replace fails."""
        sidecar_path = self._vm_suspend_accepted_sidecar_path(
            tart_home, vm_name, store_fs_id=store_fs_id
        )
        self._record_missing_home_ancestors()
        _ensure_private_directory(sidecar_path.parent)
        self._persist_pending_home_ancestors()
        try:
            st = os.lstat(sidecar_path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise FabricError(
                f"Failed to inspect Tart accepted sidecar {sidecar_path}: {exc}"
            ) from exc
        else:
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise FabricError(
                    f"Refusing non-regular or symlinked Tart accepted sidecar {sidecar_path}"
                )
        resolved = self._resolved_tart_home() if tart_home is None else tart_home
        doc: dict[str, Any] = {
            "schema_version": 1,
            "vm_name": vm_name,
            "tart_home": str(resolved),
            "state": "accepted",
            "updated_at": time.time(),
        }
        if attempt_id is not None:
            doc["attempt_id"] = attempt_id
        payload = _serialize_bounded_json(
            doc,
            max_bytes=_MAX_SUSPEND_PENDING_BYTES,
            label=f"Tart accepted sidecar {sidecar_path}",
        )
        try:
            atomic_write_bytes(sidecar_path, payload, mode=0o600)
            _fsync_dir_strict(sidecar_path.parent)
        except OSError as exc:
            raise FabricError(
                f"Failed to persist Tart accepted sidecar {sidecar_path}: {exc}"
            ) from exc
        return sidecar_path

    def _persist_vm_suspend_accepted(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
        attempt_id: str,
    ) -> str | None:
        """Durably persist ``accepted`` across processes (atomic replace -> sidecar).

        Never mutates the durable ``dispatch`` primary marker in place, so a partial or failed
        write cannot corrupt ``dispatch`` into an unreadable marker. Returns ``None`` if either
        atomic primary replacement or atomic ``.accepted.json`` sidecar persistence succeeds
        (including strict directory sync), or the primary error string while recording a
        request-scoped in-process retry entry so same-process polling retries persistence without
        resending while the intact ``dispatch`` marker keeps separate processes fail-closed.
        """
        marker_path = self._vm_suspend_pending_path(tart_home, vm_name, store_fs_id=store_fs_id)
        try:
            self._write_vm_suspend_pending(
                tart_home,
                vm_name,
                store_fs_id=store_fs_id,
                state="accepted",
                attempt_id=attempt_id,
            )
            return None
        except (FabricError, OSError) as primary_exc:
            first_err = str(primary_exc)

        try:
            self._write_vm_suspend_accepted_sidecar(
                tart_home,
                vm_name,
                store_fs_id=store_fs_id,
                attempt_id=attempt_id,
            )
            _clear_suspend_accepted_unpersisted(marker_path, expected_attempt_id=attempt_id)
            return None
        except (FabricError, OSError):
            pass

        _mark_suspend_accepted_unpersisted(marker_path, attempt_id)
        return first_err

    def _downgrade_vm_suspend_to_invoking(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
        attempt_id: str | None = None,
    ) -> tuple[Literal["invoking", "dispatch", "unknown"], bool, str | None]:
        """Atomically downgrade a ``dispatch`` marker to ``invoking`` when recovery is permitted.

        Returns ``(visible_state, durable, persist_error)``:
        - ``("invoking", True, None)`` when both atomic replacement and strict directory sync
          succeeded.
        - On failure, reads back the on-disk marker under the held suspend lock and verifies its
          ``attempt_id`` so callers distinguish a visible-but-unsynced ``"invoking"`` marker from
          an intact ``"dispatch"`` marker or an unreadable/unconfirmed ``"unknown"`` state.
        """
        try:
            self._write_vm_suspend_pending(
                tart_home,
                vm_name,
                store_fs_id=store_fs_id,
                state="invoking",
                attempt_id=attempt_id,
            )
            return ("invoking", True, None)
        except (FabricError, OSError) as exc:
            err_msg = str(exc)
            try:
                read_state, read_aid = self._read_vm_suspend_pending_info(
                    tart_home,
                    vm_name,
                    store_fs_id=store_fs_id,
                )
            except (FabricError, OSError):
                return ("unknown", False, err_msg)
            if read_state in ("invoking", "dispatch") and (
                attempt_id is None or read_aid == attempt_id
            ):
                return (read_state, False, err_msg)
            return ("unknown", False, err_msg)

    def _clear_vm_suspend_pending(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
    ) -> None:
        """Remove per-VM pending-suspend marker and accepted sidecar without following symlinks.

        Unlinks the primary marker BEFORE any accepted sidecar so a crash mid-clear can never
        downgrade an ``accepted`` state back to ``invoking``.
        """
        marker_path = self._vm_suspend_pending_path(tart_home, vm_name, store_fs_id=store_fs_id)
        sidecar_path = self._vm_suspend_accepted_sidecar_path(
            tart_home, vm_name, store_fs_id=store_fs_id
        )
        present_paths: list[Path] = []
        for candidate in (marker_path, sidecar_path):
            try:
                st = os.lstat(candidate)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise FabricError(
                    f"Failed to inspect Tart suspend marker {candidate}: {exc}"
                ) from exc
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise FabricError(
                    f"Refusing non-regular or symlinked Tart suspend marker {candidate}",
                    hint="Remove the unexpected suspend marker path and retry.",
                )
            present_paths.append(candidate)
        if not present_paths:
            _clear_suspend_accepted_unpersisted(marker_path)
            return
        try:
            for candidate in present_paths:
                candidate.unlink(missing_ok=True)
            _fsync_dir_strict(marker_path.parent)
        except OSError as exc:
            raise FabricError(f"Failed to clear Tart suspend marker {marker_path}: {exc}") from exc
        _clear_suspend_accepted_unpersisted(marker_path)

    def _try_acquire_vm_rollback_fence(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
    ) -> int | None:
        """Acquire non-blocking exclusive ``flock`` rollback fence for ``(store, vm_name)``.

        Caller MUST hold :meth:`_sla_lock` so acquisition is serialized with non-blocking
        probes in admission and reconciliation. Returns an ``O_CLOEXEC`` file descriptor
        held until cleanup + reservation finalization complete, or ``None`` if another
        rollback already holds the fence.
        """
        fence_path = self._vm_rollback_fence_path(tart_home, vm_name, store_fs_id=store_fs_id)
        _ensure_private_directory(fence_path.parent)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = -1
        try:
            fd = os.open(fence_path, flags, 0o600)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise FabricError(
                    f"Refusing non-regular Tart rollback fence file {fence_path}",
                    hint="Remove the unexpected non-regular lock file and retry.",
                )
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd)
                fd = -1
                return None
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    os.close(fd)
                    fd = -1
                    return None
                raise FabricError(
                    f"Failed to lock Tart rollback fence {fence_path}: {exc}"
                ) from exc
            acquired_fd = fd
            fd = -1
            return acquired_fd
        except FabricError:
            raise
        except OSError as exc:
            raise FabricError(f"Failed to open Tart rollback fence {fence_path}: {exc}") from exc
        finally:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)

    def _is_vm_rollback_fence_active(
        self,
        tart_home: Path | None,
        vm_name: str,
        *,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
    ) -> bool:
        """Return True iff another process/boot currently holds the kernel rollback fence.

        Caller MUST hold :meth:`_sla_lock`. Uses ``LOCK_EX | LOCK_NB`` so it never blocks
        and immediately detects kernel-enforced rollback ownership even across host sleep.
        """
        fence_path = self._vm_rollback_fence_path(tart_home, vm_name, store_fs_id=store_fs_id)
        presence = _lstat_presence(fence_path)
        if presence is False:
            return False
        if presence is None:
            raise FabricError(
                f"Failed to inspect Tart rollback fence {fence_path}",
                hint=f"Check filesystem health and permissions on {fence_path} and retry.",
            )
        flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = -1
        try:
            fd = os.open(fence_path, flags)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise FabricError(
                    f"Refusing non-regular Tart rollback fence file {fence_path}",
                    hint="Remove the unexpected non-regular lock file and retry.",
                )
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    return True
                raise FabricError(
                    f"Failed to probe Tart rollback fence {fence_path}: {exc}"
                ) from exc
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            return False
        except FileNotFoundError:
            return False
        except FabricError:
            raise
        except OSError as exc:
            raise FabricError(f"Failed to probe Tart rollback fence {fence_path}: {exc}") from exc
        finally:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)

    @staticmethod
    def _release_vm_rollback_fence(fd: int | None) -> None:
        """Unlock and close a held rollback fence fd without unlinking its lock file."""
        if fd is None or fd < 0:
            return
        try:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)

    def _release_rollback_fences(self, rollback_fence: list[int]) -> None:
        """Release and close every held rollback fence fd in ``rollback_fence``."""
        while rollback_fence:
            self._release_vm_rollback_fence(rollback_fence.pop())

    def _is_reservation_rollback_fence_active(
        self,
        *,
        entry_tart_home: str | None,
        entry_vm_name: str,
        entry_fs_id: tuple[int, int] | None,
    ) -> bool:
        """Probe rollback fence for a ledger reservation entry under ``_sla_lock``."""
        if entry_tart_home is not None:
            return self._is_vm_rollback_fence_active(
                Path(entry_tart_home),
                entry_vm_name,
                store_fs_id=entry_fs_id,
            )
        try:
            legacy_home = self._resolved_tart_home()
        except FabricError:
            return False
        return self._is_vm_rollback_fence_active(legacy_home, entry_vm_name, store_fs_id=None)

    def _ensure_no_active_rollback_fence(
        self,
        *,
        admitted_tart_home: Path,
        vm_name: str,
        store_fs_id: tuple[int, int] | None,
        active_reservations: Mapping[str, Mapping[str, Any]],
        known_stores: Sequence[str],
        mutated: bool,
    ) -> None:
        """Reject concurrent adopt/boot while a kernel rollback fence is active for ``vm_name``."""
        if not self._is_vm_rollback_fence_active(
            admitted_tart_home,
            vm_name,
            store_fs_id=store_fs_id,
        ):
            return
        if mutated:
            self._save_sla_ledger(active_reservations, known_stores=known_stores)
        raise FabricError(
            f"Tart VM {vm_name!r} has an active startup rollback in progress; "
            "cannot adopt or boot concurrently",
            hint="Wait for the in-flight rollback to finish before retrying.",
        )

    def _read_sla_ledger_doc_or_none(self) -> Mapping[str, Any] | None:
        """Read and validate raw JSON object from ``tart-sla.json``, or None iff confirmed ENOENT.

        Uses ``os.lstat`` directly (never ``os.path.lexists``) so non-``ENOENT`` errors such as
        ``EIO`` or ``EACCES`` propagate as :class:`FabricError` rather than looking like an empty
        ledger. Caller MUST hold :meth:`_sla_lock`.
        """
        ledger_path = self._sla_ledger_path
        try:
            st = os.lstat(ledger_path)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise FabricError(f"Failed to inspect Tart SLA ledger {ledger_path}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise FabricError(f"Refusing symlinked Tart SLA ledger file: {ledger_path}")
        try:
            raw_bytes = read_bounded_regular_bytes(ledger_path, _MAX_SLA_LEDGER_BYTES)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise FabricError(f"Failed to read Tart SLA ledger {ledger_path}: {exc}") from exc
        try:
            doc = strict_json_loads(raw_bytes.decode("utf-8"))
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            TypeError,
            RecursionError,
        ) as exc:
            raise FabricError(
                f"Corrupt Tart SLA ledger {ledger_path}: {exc}",
                hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
            ) from exc
        if not isinstance(doc, Mapping):
            raise FabricError(
                f"Corrupt Tart SLA ledger {ledger_path}: expected JSON object",
                hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
            )
        return doc

    def _read_raw_sla_ledger_tokens(self) -> set[str]:
        """Return all persisted reservation ``token`` strings WITHOUT expiry/PID filtering.

        Caller MUST hold :meth:`_sla_lock`. Prevents retiring a durable handoff marker when
        wall-clock jumps or liveness filters hide a token that is still written on disk.
        """
        ledger_path = self._sla_ledger_path
        doc = self._read_sla_ledger_doc_or_none()
        if doc is None:
            return set()
        raw_reservations = doc.get("reservations", {})
        if not isinstance(raw_reservations, Mapping):
            raise FabricError(
                f"Corrupt Tart SLA ledger {ledger_path}: 'reservations' must be a JSON object",
                hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
            )
        tokens: set[str] = set()
        for entry in raw_reservations.values():
            if isinstance(entry, Mapping):
                raw_token = entry.get("token")
                if isinstance(raw_token, str) and raw_token:
                    tokens.add(raw_token)
        return tokens

    @staticmethod
    def _parse_reservation_recovery_fields(
        entry: Mapping[str, Any],
        key: str,
        ledger_path: Path,
    ) -> tuple[bool, str | None, dict[str, Any] | None]:
        """Validate optional cleanup_retry_needed, prior_state, and child_fingerprint."""
        raw_retry = entry.get("cleanup_retry_needed")
        if raw_retry is None:
            retry_needed = False
        elif isinstance(raw_retry, bool):
            retry_needed = raw_retry
        else:
            raise FabricError(
                f"Corrupt Tart SLA ledger {ledger_path}: invalid 'cleanup_retry_needed' in "
                f"reservation {key!r}",
                hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
            )
        raw_prior = entry.get("prior_state")
        if raw_prior is None:
            prior_state: str | None = None
        elif isinstance(raw_prior, str) and raw_prior in _VALID_RESERVATION_PRIOR_STATES:
            prior_state = raw_prior
        else:
            raise FabricError(
                f"Corrupt Tart SLA ledger {ledger_path}: invalid 'prior_state' in "
                f"reservation {key!r}",
                hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
            )
        raw_fp = entry.get("child_fingerprint")
        if raw_fp is None:
            child_fp: dict[str, Any] | None = None
        elif isinstance(raw_fp, Mapping):
            fp_start = raw_fp.get("start")
            fp_argv = raw_fp.get("argv")
            fp_cmd = raw_fp.get("command")
            valid_start = (
                isinstance(fp_start, str)
                and 0 < len(fp_start) <= _MAX_PROC_FP_STR_BYTES
                and not has_control_chars(fp_start)
                and not has_surrogates(fp_start)
            )
            if valid_start and fp_argv is not None and _is_valid_fp_argv(fp_argv):
                child_fp = {"start": fp_start, "argv": list(fp_argv)}
            elif (
                valid_start
                and fp_argv is None
                and isinstance(fp_cmd, str)
                and 0 < len(fp_cmd) <= _MAX_PROC_FP_STR_BYTES
                and not has_control_chars(fp_cmd)
                and not has_surrogates(fp_cmd)
            ):
                # Legacy command-only record: load without crashing, treated as inconclusive
                # by `_verify_process_fingerprint` (never signaled).
                child_fp = {"start": fp_start, "command": fp_cmd}
            else:
                raise FabricError(
                    f"Corrupt Tart SLA ledger {ledger_path}: invalid 'child_fingerprint' in "
                    f"reservation {key!r}",
                    hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
                )
        else:
            raise FabricError(
                f"Corrupt Tart SLA ledger {ledger_path}: invalid 'child_fingerprint' in "
                f"reservation {key!r}",
                hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
            )
        return retry_needed, prior_state, child_fp

    def _load_and_reconcile_sla_ledger(
        self,
        *,
        now: float,
    ) -> tuple[dict[str, dict[str, Any]], list[str], bool]:
        """Read ``tart-sla.json`` and prune dead-PID or expired reservations.

        Returns ``(active_reservations, known_stores, mutated)`` where ``known_stores``
        lists canonical ``TART_HOME`` directories coordinated under this ``SIMBOX_HOME``
        and ``mutated`` is True if stale or duplicate entries were normalized.
        Caller MUST hold :meth:`_sla_lock`.
        """
        self._reap_finished_children()
        ledger_path = self._sla_ledger_path
        doc = self._read_sla_ledger_doc_or_none()
        if doc is None:
            return {}, [], False
        raw_reservations = doc.get("reservations", {})
        if not isinstance(raw_reservations, Mapping):
            raise FabricError(
                f"Corrupt Tart SLA ledger {ledger_path}: 'reservations' must be a JSON object",
                hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
            )
        raw_known_stores = doc.get("known_stores", [])
        if not isinstance(raw_known_stores, list):
            raise FabricError(
                f"Corrupt Tart SLA ledger {ledger_path}: 'known_stores' must be a JSON array",
                hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
            )

        known_stores_set: set[str] = set()
        mutated = False
        for raw_store in raw_known_stores:
            if not _is_valid_tart_store_path_str(raw_store):
                raise FabricError(
                    f"Corrupt Tart SLA ledger {ledger_path}: invalid entry in 'known_stores'",
                    hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
                )
            if raw_store in known_stores_set:
                mutated = True
            known_stores_set.add(raw_store)
        known_stores = sorted(known_stores_set)

        active: dict[str, dict[str, Any]] = {}
        for key, entry in raw_reservations.items():
            if not isinstance(key, str) or not key or not isinstance(entry, Mapping):
                mutated = True
                continue
            raw_tart_home = entry.get("tart_home")
            entry_tart_home: str | None
            if raw_tart_home is None:
                entry_tart_home = None
            elif _is_valid_tart_store_path_str(raw_tart_home):
                entry_tart_home = raw_tart_home
                if entry_tart_home not in known_stores_set:
                    known_stores_set.add(entry_tart_home)
                    known_stores = sorted(known_stores_set)
                    mutated = True
            else:
                raise FabricError(
                    f"Corrupt Tart SLA ledger {ledger_path}: invalid 'tart_home' in "
                    f"reservation {key!r}",
                    hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
                )
            raw_store_dev = entry.get("store_dev")
            raw_store_ino = entry.get("store_ino")
            parsed_fs_id: tuple[int, int] | None
            if raw_store_dev is None and raw_store_ino is None:
                parsed_fs_id = None
            elif (
                not isinstance(raw_store_dev, bool)
                and isinstance(raw_store_dev, int)
                and raw_store_dev >= 0
                and not isinstance(raw_store_ino, bool)
                and isinstance(raw_store_ino, int)
                and raw_store_ino >= 0
            ):
                parsed_fs_id = (raw_store_dev, raw_store_ino)
            else:
                raise FabricError(
                    f"Corrupt Tart SLA ledger {ledger_path}: invalid store identity in "
                    f"reservation {key!r}",
                    hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
                )
            raw_vm_name = entry.get("vm_name")
            if (
                isinstance(raw_vm_name, str)
                and raw_vm_name
                and not has_control_chars(raw_vm_name)
                and not has_surrogates(raw_vm_name)
            ):
                entry_vm_name = raw_vm_name
            elif entry_tart_home is None:
                entry_vm_name = key
            else:
                raise FabricError(
                    f"Corrupt Tart SLA ledger {ledger_path}: missing 'vm_name' in "
                    f"reservation {key!r}",
                    hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
                )
            raw_child_pid = entry.get("child_pid")
            entry_child_pid: int | None
            if raw_child_pid is None:
                entry_child_pid = None
            elif (
                not isinstance(raw_child_pid, bool)
                and isinstance(raw_child_pid, int)
                and raw_child_pid > 0
            ):
                entry_child_pid = raw_child_pid
            else:
                raise FabricError(
                    f"Corrupt Tart SLA ledger {ledger_path}: invalid 'child_pid' in "
                    f"reservation {key!r}",
                    hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
                )
            raw_cleanup_interrupted = entry.get("cleanup_interrupted")
            if raw_cleanup_interrupted is None:
                entry_cleanup_interrupted = False
            elif isinstance(raw_cleanup_interrupted, bool):
                entry_cleanup_interrupted = raw_cleanup_interrupted
            else:
                raise FabricError(
                    f"Corrupt Tart SLA ledger {ledger_path}: invalid 'cleanup_interrupted' in "
                    f"reservation {key!r}",
                    hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
                )
            raw_rolling_back = entry.get("rolling_back")
            if raw_rolling_back is None:
                entry_rolling_back = False
            elif isinstance(raw_rolling_back, bool):
                entry_rolling_back = raw_rolling_back
            else:
                raise FabricError(
                    f"Corrupt Tart SLA ledger {ledger_path}: invalid 'rolling_back' in "
                    f"reservation {key!r}",
                    hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
                )
            entry_cleanup_retry_needed, entry_prior_state, entry_child_fp = (
                self._parse_reservation_recovery_fields(entry, key, ledger_path)
            )
            raw_pid = entry.get("pid")
            raw_expires = entry.get("expires_at")
            raw_token = entry.get("token")
            raw_acquired = entry.get("acquired_at", 0.0)
            if isinstance(raw_pid, bool) or not isinstance(raw_pid, int) or raw_pid <= 0:
                mutated = True
                continue
            if isinstance(raw_expires, bool) or not isinstance(raw_expires, (int, float)):
                mutated = True
                continue
            try:
                expires_at = float(raw_expires)
            except OverflowError:
                mutated = True
                continue
            owner_alive = _is_pid_alive(raw_pid)
            child_alive = entry_child_pid is not None and _is_pid_alive(entry_child_pid)
            entry_fs_id: tuple[int, int] | None = None
            if entry_tart_home is not None:
                entry_fs_id = (
                    parsed_fs_id
                    if parsed_fs_id is not None
                    else _stat_store_fs_identity(Path(entry_tart_home))
                )
            rollback_fence_held = (
                self._is_reservation_rollback_fence_active(
                    entry_tart_home=entry_tart_home,
                    entry_vm_name=entry_vm_name,
                    entry_fs_id=entry_fs_id,
                )
                if (entry_rolling_back and owner_alive)
                else False
            )
            # Kernel-fenced active rollbacks and persisted `cleanup_retry_needed=True` recovery
            # records stay protected regardless of wall-clock startup `expires_at` until fenced
            # recovery confirms the failed boot is no longer running (surviving host sleep,
            # scheduling stalls, or late retries past startup TTL).
            if not math.isfinite(expires_at) or (
                not rollback_fence_held and not entry_cleanup_retry_needed and expires_at <= now
            ):
                mutated = True
                continue
            if rollback_fence_held:
                keep_alive = True
            elif entry_cleanup_retry_needed:
                # Persisted fenced-cleanup retry MUST be handed to
                # `_recover_pending_failed_cleanups()` (never silently dropped on PID exit
                # before live `tart list` confirms the failed boot is not still running).
                keep_alive = True
            elif entry_cleanup_interrupted:
                # Interrupted/uncertain rollback: retain ONLY while the detached child is alive
                # (or while owner is alive when no child_pid was recorded), so a long-lived
                # caller recovers immediately once `child_pid` exits.
                keep_alive = child_alive if entry_child_pid is not None else owner_alive
            else:
                # Normal startup reservation: keep alive while EITHER owner Simbox PID OR its
                # detached `tart run` child PID is alive so a crashed owner cannot drop a slot
                # while its VM is still starting.
                keep_alive = owner_alive or child_alive
            if not keep_alive:
                mutated = True
                continue
            token = raw_token if isinstance(raw_token, str) else ""
            acquired_at = 0.0
            if not isinstance(raw_acquired, bool) and isinstance(raw_acquired, (int, float)):
                with contextlib.suppress(OverflowError):
                    parsed_acquired = float(raw_acquired)
                    if math.isfinite(parsed_acquired):
                        acquired_at = parsed_acquired
            if entry_tart_home is not None:
                norm_key = _sla_reservation_key(
                    entry_tart_home,
                    entry_vm_name,
                    store_fs_id=entry_fs_id,
                )
                if key != norm_key:
                    mutated = True
                norm_entry: dict[str, Any] = {
                    "tart_home": entry_tart_home,
                    "vm_name": entry_vm_name,
                    "pid": raw_pid,
                    "token": token,
                    "acquired_at": acquired_at,
                    "expires_at": expires_at,
                }
                if entry_fs_id is not None:
                    norm_entry["store_dev"] = entry_fs_id[0]
                    norm_entry["store_ino"] = entry_fs_id[1]
                if entry_child_pid is not None:
                    norm_entry["child_pid"] = entry_child_pid
                if entry_child_fp is not None:
                    norm_entry["child_fingerprint"] = entry_child_fp
                if entry_cleanup_interrupted:
                    norm_entry["cleanup_interrupted"] = True
                if entry_cleanup_retry_needed:
                    norm_entry["cleanup_retry_needed"] = True
                if entry_prior_state is not None:
                    norm_entry["prior_state"] = entry_prior_state
                if entry_rolling_back and rollback_fence_held:
                    norm_entry["rolling_back"] = True
                elif entry_rolling_back:
                    mutated = True
                active[norm_key] = norm_entry
            else:
                legacy_norm: dict[str, Any] = {
                    "vm_name": entry_vm_name,
                    "pid": raw_pid,
                    "token": token,
                    "acquired_at": acquired_at,
                    "expires_at": expires_at,
                }
                if entry_child_pid is not None:
                    legacy_norm["child_pid"] = entry_child_pid
                if entry_child_fp is not None:
                    legacy_norm["child_fingerprint"] = entry_child_fp
                if entry_cleanup_interrupted:
                    legacy_norm["cleanup_interrupted"] = True
                if entry_cleanup_retry_needed:
                    legacy_norm["cleanup_retry_needed"] = True
                if entry_prior_state is not None:
                    legacy_norm["prior_state"] = entry_prior_state
                if entry_rolling_back and rollback_fence_held:
                    legacy_norm["rolling_back"] = True
                elif entry_rolling_back:
                    mutated = True
                active[key] = legacy_norm

        return active, known_stores, mutated

    def _save_sla_ledger(
        self,
        reservations: Mapping[str, Mapping[str, Any]],
        *,
        known_stores: Sequence[str] | None = None,
    ) -> None:
        """Atomically persist bounded ``tart-sla.json`` with ``0o600`` mode and ``fsync_dir``."""
        ledger_path = self._sla_ledger_path
        _ensure_private_directory(ledger_path.parent)
        try:
            ledger_st: os.stat_result | None = os.lstat(ledger_path)
        except FileNotFoundError:
            ledger_st = None
        except OSError as exc:
            raise FabricError(f"Failed to inspect Tart SLA ledger {ledger_path}: {exc}") from exc
        if ledger_st is not None and stat.S_ISLNK(ledger_st.st_mode):
            raise FabricError(f"Refusing symlinked Tart SLA ledger file: {ledger_path}")
        clean_stores: list[str] = []
        if known_stores is not None:
            seen_stores: set[str] = set()
            for store in sorted(known_stores):
                if not _is_valid_tart_store_path_str(store):
                    raise FabricError(
                        f"Refusing to persist invalid Tart store path {store!r} in SLA ledger",
                        hint="Set TART_HOME to a valid directory path without control characters.",
                    )
                if store not in seen_stores:
                    seen_stores.add(store)
                    clean_stores.append(store)
        clean_reservations: dict[str, dict[str, Any]] = {}
        for key, entry in sorted(reservations.items()):
            raw_store = entry.get("tart_home")
            if raw_store is not None and not _is_valid_tart_store_path_str(raw_store):
                raise FabricError(
                    f"Refusing to persist reservation {key!r} with invalid Tart store path "
                    f"{raw_store!r}",
                    hint="Set TART_HOME to a valid directory path without control characters.",
                )
            clean_reservations[key] = dict(entry)
        payload = {
            "schema_version": _SLA_LEDGER_SCHEMA_VERSION,
            "known_stores": clean_stores,
            "reservations": clean_reservations,
        }
        encoded = _serialize_bounded_json(
            payload,
            max_bytes=_MAX_SLA_LEDGER_BYTES,
            label=f"Tart SLA ledger {ledger_path}",
        )
        try:
            atomic_write_bytes(ledger_path, encoded, mode=0o600)
            _fsync_dir_strict(ledger_path.parent)
        except OSError as exc:
            raise FabricError(f"Failed to persist Tart SLA ledger {ledger_path}: {exc}") from exc

    def _inspect_vm_instance_identity_at_dir(
        self, vm_dir: Path
    ) -> tuple[str, dict[str, Any] | None, str]:
        """Inspect a Tart VM directory fingerprint, separating invalid data from I/O errors.

        Returns ``(status, identity, detail)`` where ``status`` is ``"ok"``, ``"invalid"``
        (confirmed missing, symlinked, wrong type, corrupt JSON, or missing ``ecid``), or
        ``"inspection_error"`` (transient ``EIO``/``EACCES``/etc. preventing verification).
        """
        try:
            dir_st = os.lstat(vm_dir)
        except OSError as exc:
            if exc.errno in _CONFIRMED_INVALID_FILE_ERRNOS:
                return "invalid", None, f"VM directory {vm_dir} is missing or invalid: {exc}"
            return "inspection_error", None, f"VM directory {vm_dir} is inaccessible: {exc}"
        if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
            return "invalid", None, f"VM directory {vm_dir} is symlinked or not a directory"

        disk_path = vm_dir / "disk.img"
        try:
            disk_st = os.lstat(disk_path)
        except OSError as exc:
            if exc.errno in _CONFIRMED_INVALID_FILE_ERRNOS:
                return "invalid", None, f"guest disk {disk_path} is missing or invalid: {exc}"
            return "inspection_error", None, f"guest disk {disk_path} is inaccessible: {exc}"
        if stat.S_ISLNK(disk_st.st_mode) or not stat.S_ISREG(disk_st.st_mode):
            return "invalid", None, f"guest disk {disk_path} is symlinked or not a regular file"

        config_path = vm_dir / "config.json"
        try:
            cfg_st = os.lstat(config_path)
        except OSError as exc:
            if exc.errno in _CONFIRMED_INVALID_FILE_ERRNOS:
                return "invalid", None, f"VM config {config_path} is missing or invalid: {exc}"
            return "inspection_error", None, f"VM config {config_path} is inaccessible: {exc}"
        if stat.S_ISLNK(cfg_st.st_mode) or not stat.S_ISREG(cfg_st.st_mode):
            return "invalid", None, f"VM config {config_path} is symlinked or not a regular file"

        try:
            raw_bytes = read_bounded_regular_bytes(config_path, _MAX_TART_CONFIG_BYTES)
        except OSError as exc:
            if exc.errno in _CONFIRMED_INVALID_FILE_ERRNOS:
                return "invalid", None, f"VM config {config_path} is invalid: {exc}"
            return "inspection_error", None, f"VM config {config_path} could not be read: {exc}"
        try:
            doc = strict_json_loads(raw_bytes.decode("utf-8"))
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            TypeError,
            RecursionError,
        ) as exc:
            return "invalid", None, f"VM config {config_path} is corrupt: {exc}"
        if not isinstance(doc, Mapping):
            return "invalid", None, f"VM config {config_path} must be a JSON object"

        raw_ecid = doc.get("ecid")
        ecid_sha256: str | None = None
        if (
            isinstance(raw_ecid, str)
            and raw_ecid
            and not has_control_chars(raw_ecid)
            and not has_surrogates(raw_ecid)
        ):
            ecid_sha256 = hashlib.sha256(raw_ecid.encode("utf-8")).hexdigest()
        if ecid_sha256 is None:
            return "invalid", None, f"VM config {config_path} lacks a valid 'ecid'"

        raw_hw = doc.get("hardwareModel")
        hardware_model_sha256: str | None = None
        if (
            isinstance(raw_hw, str)
            and raw_hw
            and not has_control_chars(raw_hw)
            and not has_surrogates(raw_hw)
        ):
            hardware_model_sha256 = hashlib.sha256(raw_hw.encode("utf-8")).hexdigest()

        raw_dir_birth = getattr(dir_st, "st_birthtime_ns", None)
        dir_birthtime_ns = (
            int(raw_dir_birth)
            if isinstance(raw_dir_birth, int)
            and not isinstance(raw_dir_birth, bool)
            and raw_dir_birth >= 0
            else None
        )
        raw_disk_birth = getattr(disk_st, "st_birthtime_ns", None)
        disk_birthtime_ns = (
            int(raw_disk_birth)
            if isinstance(raw_disk_birth, int)
            and not isinstance(raw_disk_birth, bool)
            and raw_disk_birth >= 0
            else None
        )
        return (
            "ok",
            {
                "dir_dev": int(dir_st.st_dev),
                "dir_ino": int(dir_st.st_ino),
                "dir_birthtime_ns": dir_birthtime_ns,
                "disk_dev": int(disk_st.st_dev),
                "disk_ino": int(disk_st.st_ino),
                "disk_birthtime_ns": disk_birthtime_ns,
                "ecid_sha256": ecid_sha256,
                "hardware_model_sha256": hardware_model_sha256,
            },
            "",
        )

    def _read_vm_instance_identity_at_dir(self, vm_dir: Path) -> dict[str, Any] | None:
        """Read a stable Tart VM instance fingerprint from an explicit VM directory path."""
        status, identity, _detail = self._inspect_vm_instance_identity_at_dir(vm_dir)
        return identity if status == "ok" else None

    def _topology_identity(
        self, home: Path, store_id: tuple[int, int] | None, name: str
    ) -> str | None:
        """Bind automated stop to the admitted store and immutable VM fingerprint."""
        if store_id is None:
            return None
        instance = self._read_vm_instance_identity_at_dir(home / "vms" / name)
        if instance is None:
            return None
        payload = json.dumps([str(home), store_id, name, instance], sort_keys=True)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _read_tart_vm_instance_identity(self, vm_name: str) -> dict[str, Any] | None:
        """Read a stable Tart VM instance fingerprint from ``$TART_HOME/vms/<vm_name>``.

        Combines:
        - VM directory identity (``dir_dev``, ``dir_ino``, optional APFS ``dir_birthtime_ns``);
        - Guest disk ``disk.img`` identity (``disk_dev``, ``disk_ino``, optional APFS
          ``disk_birthtime_ns``) so guest disk replacement invalidates stale runtime
          provenance while ordinary in-place guest writes keep provenance valid; and
        - Immutable ``config.json`` hardware identifiers (``ecid`` and optional
          ``hardwareModel``), deliberately excluding ``macAddress`` so
          ``tart set --random-mac`` preserves provenance.

        Returns ``None`` if any required path is missing, symlinked, unreadable, or lacks
        ``ecid``.
        """
        try:
            clean_name = validate_driver_device_name(vm_name)
            vm_dir = self._resolved_tart_home() / "vms" / clean_name
        except FabricError:
            return None
        return self._read_vm_instance_identity_at_dir(vm_dir)

    def _load_vm_meta_record(
        self,
        vm_name: str,
        *,
        tart_home: Path | None = None,
    ) -> dict[str, Any] | None:
        """Read one store-scoped per-VM provenance record."""
        clean_name = validate_driver_device_name(vm_name)
        resolved_home = self._resolved_tart_home() if tart_home is None else tart_home
        meta_root = self._vm_meta_root_dir
        if not os.path.lexists(meta_root):
            return None
        if meta_root.is_symlink() or not meta_root.is_dir():
            raise FabricError(f"Refusing symlinked or non-directory Tart VM metadata: {meta_root}")
        meta_dir = self._vm_meta_dir_for_store(resolved_home)
        if not os.path.lexists(meta_dir):
            return None
        if meta_dir.is_symlink() or not meta_dir.is_dir():
            raise FabricError(f"Refusing symlinked or non-directory Tart VM metadata: {meta_dir}")
        record_path = meta_dir / f"{clean_name}.json"
        if not os.path.lexists(record_path):
            return None
        if record_path.is_symlink():
            raise FabricError(f"Refusing symlinked Tart VM metadata file: {record_path}")
        try:
            raw_bytes = read_bounded_regular_bytes(record_path, _MAX_VM_META_RECORD_BYTES)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise FabricError(f"Failed to read Tart VM metadata {record_path}: {exc}") from exc

        try:
            doc = strict_json_loads(raw_bytes.decode("utf-8"))
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            TypeError,
            RecursionError,
        ) as exc:
            raise FabricError(
                f"Corrupt Tart VM metadata {record_path}: {exc}",
                hint=f"Inspect or remove {record_path} and retry.",
            ) from exc

        if not isinstance(doc, Mapping):
            raise FabricError(f"Corrupt Tart VM metadata {record_path}: expected JSON object")
        if doc.get("schema_version") != _VM_META_SCHEMA_VERSION:
            raise FabricError(
                f"Corrupt or unsupported Tart VM metadata schema in {record_path}",
                hint=f"Inspect or remove {record_path} and retry.",
            )
        if doc.get("vm_name") != clean_name:
            raise FabricError(f"Corrupt Tart VM metadata {record_path}: vm_name mismatch")
        expected_store = str(resolved_home)
        if doc.get("tart_home") != expected_store:
            raise FabricError(f"Corrupt Tart VM metadata {record_path}: tart_home mismatch")
        raw_source = doc.get("source")
        raw_runtimes = doc.get("verified_runtimes")
        if not isinstance(raw_source, str) or not raw_source:
            raise FabricError(f"Corrupt Tart VM metadata {record_path}: invalid 'source'")
        if not isinstance(raw_runtimes, list):
            raise FabricError(
                f"Corrupt Tart VM metadata {record_path}: 'verified_runtimes' must be a list"
            )
        identity = _parse_vm_instance_identity(doc.get("instance_identity"))
        if identity is None:
            raise FabricError(
                f"Corrupt Tart VM metadata {record_path}: missing or invalid 'instance_identity'",
                hint=f"Inspect or remove {record_path} and retry.",
            )
        clean_runtimes = [
            rt for rt in raw_runtimes if isinstance(rt, str) and _is_safe_runtime_token(rt)
        ]
        raw_cloned_at = doc.get("cloned_at")
        cloned_at = raw_cloned_at if isinstance(raw_cloned_at, str) else ""
        return {
            "schema_version": _VM_META_SCHEMA_VERSION,
            "vm_name": clean_name,
            "tart_home": expected_store,
            "source": raw_source,
            "verified_runtimes": clean_runtimes,
            "instance_identity": identity,
            "cloned_at": cloned_at,
        }

    def _save_vm_meta_record(
        self,
        vm_name: str,
        record: Mapping[str, Any],
        *,
        tart_home: Path | None = None,
    ) -> None:
        """Atomically persist one store-scoped per-VM record (``0o600`` + ``fsync_dir``)."""
        clean_name = validate_driver_device_name(vm_name)
        resolved_home = self._resolved_tart_home() if tart_home is None else tart_home
        fabric_dir = self.paths.home / "fabric"
        meta_root = self._vm_meta_root_dir
        meta_dir = self._vm_meta_dir_for_store(resolved_home)
        self._record_missing_home_ancestors()
        _ensure_private_directory(fabric_dir)
        self._persist_pending_home_ancestors()
        _ensure_private_directory(meta_root)
        _ensure_private_directory(meta_dir)
        record_path = meta_dir / f"{clean_name}.json"
        if os.path.lexists(record_path) and record_path.is_symlink():
            raise FabricError(f"Refusing symlinked Tart VM metadata file: {record_path}")
        encoded = _serialize_bounded_json(
            record,
            max_bytes=_MAX_VM_META_RECORD_BYTES,
            label=f"Tart VM metadata {record_path}",
        )
        try:
            atomic_write_bytes(record_path, encoded, mode=0o600)
            self._sync_metadata_dir_hierarchy((record_path.parent, meta_root, fabric_dir))
        except OSError as exc:
            raise FabricError(f"Failed to persist Tart VM metadata {record_path}: {exc}") from exc

    def _remove_vm_meta_record(self, vm_name: str, *, tart_home: Path | None = None) -> None:
        """Remove a single store-scoped per-VM provenance record without following symlinks."""
        resolved_home = self._resolved_tart_home() if tart_home is None else tart_home
        meta_root = self._vm_meta_root_dir
        if not os.path.lexists(meta_root) or meta_root.is_symlink() or not meta_root.is_dir():
            return
        meta_dir = self._vm_meta_dir_for_store(resolved_home)
        if not os.path.lexists(meta_dir) or meta_dir.is_symlink() or not meta_dir.is_dir():
            return
        record_path = self._vm_meta_record_path(vm_name, tart_home=resolved_home)
        if not os.path.lexists(record_path) or record_path.is_symlink():
            return
        try:
            if record_path.is_file():
                record_path.unlink(missing_ok=True)
                fsync_dir(meta_dir)
        except OSError:
            pass

    def _parse_vm_staging_record(
        self,
        record_path: Path,
        *,
        expected_vm_name: str | None = None,
        tart_home: Path | None = None,
    ) -> dict[str, Any] | None:
        """Read and validate one destination-scoped per-transaction staging journal."""
        if not os.path.lexists(record_path):
            return None
        if record_path.is_symlink():
            raise FabricError(f"Refusing symlinked Tart VM staging file: {record_path}")
        try:
            raw_bytes = read_bounded_regular_bytes(record_path, _MAX_VM_META_RECORD_BYTES)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise FabricError(
                f"Failed to read Tart VM staging record {record_path}: {exc}"
            ) from exc

        try:
            doc = strict_json_loads(raw_bytes.decode("utf-8"))
        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
            ValueError,
            TypeError,
            RecursionError,
        ) as exc:
            raise FabricError(
                f"Corrupt Tart VM staging record {record_path}: {exc}",
                hint=f"Inspect or remove {record_path} and retry.",
            ) from exc

        if not isinstance(doc, Mapping):
            raise FabricError(f"Corrupt Tart VM staging record {record_path}: expected JSON object")
        if doc.get("schema_version") != _VM_META_SCHEMA_VERSION:
            raise FabricError(
                f"Corrupt or unsupported Tart VM staging schema in {record_path}",
                hint=f"Inspect or remove {record_path} and retry.",
            )
        raw_vm_name = doc.get("vm_name")
        if not isinstance(raw_vm_name, str) or not raw_vm_name:
            raise FabricError(f"Corrupt Tart VM staging record {record_path}: invalid 'vm_name'")
        clean_vm_name = validate_driver_device_name(raw_vm_name)
        if expected_vm_name is not None and (
            clean_vm_name != expected_vm_name or record_path.parent.name != expected_vm_name
        ):
            raise FabricError(
                f"Corrupt Tart VM staging record {record_path}: vm_name mismatch "
                f"(expected {expected_vm_name!r}, got {clean_vm_name!r})"
            )
        resolved_home = self._resolved_tart_home() if tart_home is None else tart_home
        expected_store = str(resolved_home)
        if doc.get("tart_home") != expected_store:
            raise FabricError(f"Corrupt Tart VM staging record {record_path}: tart_home mismatch")
        raw_staging = doc.get("staging_name")
        if (
            not isinstance(raw_staging, str)
            or not raw_staging.startswith(_TART_STAGING_PREFIX)
            or validate_driver_device_name(raw_staging) != raw_staging
            or record_path.stem != raw_staging
        ):
            raise FabricError(
                f"Corrupt Tart VM staging record {record_path}: invalid 'staging_name'"
            )
        raw_source = doc.get("source")
        raw_runtimes = doc.get("verified_runtimes")
        if not isinstance(raw_source, str) or not raw_source:
            raise FabricError(f"Corrupt Tart VM staging record {record_path}: invalid 'source'")
        if not isinstance(raw_runtimes, list):
            raise FabricError(
                f"Corrupt Tart VM staging record {record_path}: 'verified_runtimes' must be a list"
            )
        raw_completed = doc.get("clone_completed")
        if not isinstance(raw_completed, bool):
            raise FabricError(
                f"Corrupt Tart VM staging record {record_path}: 'clone_completed' must be a bool"
            )
        raw_staged_id = doc.get("staged_identity")
        staged_identity: dict[str, Any] | None
        if raw_staged_id is None:
            staged_identity = None
        else:
            staged_identity = _parse_vm_instance_identity(raw_staged_id)
            if staged_identity is None:
                raise FabricError(
                    f"Corrupt Tart VM staging record {record_path}: invalid 'staged_identity'",
                    hint=f"Inspect or remove {record_path} and retry.",
                )
        raw_commit_scope = doc.get("commit_scope")
        raw_commit_slot = doc.get("commit_slot")
        commit_scope: str | None
        commit_slot: str | None
        if raw_commit_scope is None and raw_commit_slot is None:
            commit_scope = None
            commit_slot = None
        elif (
            isinstance(raw_commit_scope, str)
            and raw_commit_scope in _VALID_COMMIT_SCOPES
            and isinstance(raw_commit_slot, str)
            and _COMMIT_SLOT_RE.fullmatch(raw_commit_slot) is not None
        ):
            commit_scope = raw_commit_scope
            commit_slot = raw_commit_slot
        else:
            raise FabricError(
                f"Corrupt Tart VM staging record {record_path}: invalid commit holding slot",
                hint=f"Inspect or remove {record_path} and retry.",
            )
        clean_runtimes = [
            rt for rt in raw_runtimes if isinstance(rt, str) and _is_safe_runtime_token(rt)
        ]
        raw_created_at = doc.get("created_at")
        created_at = raw_created_at if isinstance(raw_created_at, str) else ""
        return {
            "schema_version": _VM_META_SCHEMA_VERSION,
            "vm_name": clean_vm_name,
            "staging_name": raw_staging,
            "tart_home": expected_store,
            "source": raw_source,
            "verified_runtimes": clean_runtimes,
            "clone_completed": raw_completed,
            "staged_identity": staged_identity,
            "commit_scope": commit_scope,
            "commit_slot": commit_slot,
            "created_at": created_at,
        }

    def _find_vm_staging_records(
        self,
        vm_name: str,
        *,
        tart_home: Path | None = None,
    ) -> list[dict[str, Any]]:
        """List destination-scoped staging journals strictly under ``staging/<vm_name>/``."""
        clean_name = validate_driver_device_name(vm_name)
        resolved_home = self._resolved_tart_home() if tart_home is None else tart_home
        meta_root = self._vm_meta_root_dir
        if not os.path.lexists(meta_root):
            return []
        if meta_root.is_symlink() or not meta_root.is_dir():
            raise FabricError(f"Refusing symlinked or non-directory Tart VM metadata: {meta_root}")
        meta_dir = self._vm_meta_dir_for_store(resolved_home)
        if not os.path.lexists(meta_dir):
            return []
        if meta_dir.is_symlink() or not meta_dir.is_dir():
            raise FabricError(f"Refusing symlinked or non-directory Tart VM metadata: {meta_dir}")
        staging_dir = self._vm_staging_dir_for_store(resolved_home)
        if not os.path.lexists(staging_dir):
            return []
        if staging_dir.is_symlink() or not staging_dir.is_dir():
            raise FabricError(
                f"Refusing symlinked or non-directory Tart VM staging dir: {staging_dir}"
            )
        vm_staging_dir = self._vm_staging_dir_for(clean_name, tart_home=resolved_home)
        if not os.path.lexists(vm_staging_dir):
            return []
        if vm_staging_dir.is_symlink() or not vm_staging_dir.is_dir():
            raise FabricError(
                f"Refusing symlinked or non-directory Tart VM staging dir: {vm_staging_dir}"
            )
        try:
            entries = sorted(vm_staging_dir.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            raise FabricError(
                f"Failed to list Tart VM staging dir {vm_staging_dir}: {exc}"
            ) from exc
        matches: list[dict[str, Any]] = []
        for entry in entries:
            if entry.suffix != ".json":
                continue
            rec = self._parse_vm_staging_record(
                entry,
                expected_vm_name=clean_name,
                tart_home=resolved_home,
            )
            if rec is not None:
                matches.append(rec)
        return matches

    def _save_vm_staging_record(
        self,
        vm_name: str,
        staging_name: str,
        record: Mapping[str, Any],
        *,
        tart_home: Path | None = None,
    ) -> None:
        """Atomically persist one destination-scoped staging journal (``0o600`` + ``fsync_dir``)."""
        clean_name = validate_driver_device_name(vm_name)
        clean_stage = validate_driver_device_name(staging_name)
        resolved_home = self._resolved_tart_home() if tart_home is None else tart_home
        fabric_dir = self.paths.home / "fabric"
        meta_root = self._vm_meta_root_dir
        meta_dir = self._vm_meta_dir_for_store(resolved_home)
        staging_dir = self._vm_staging_dir_for_store(resolved_home)
        self._record_missing_home_ancestors()
        _ensure_private_directory(fabric_dir)
        self._persist_pending_home_ancestors()
        _ensure_private_directory(meta_root)
        _ensure_private_directory(meta_dir)
        _ensure_private_directory(staging_dir)
        vm_staging_dir = self._vm_staging_dir_for(clean_name, tart_home=resolved_home)
        _ensure_private_directory(vm_staging_dir)
        record_path = vm_staging_dir / f"{clean_stage}.json"
        if os.path.lexists(record_path) and record_path.is_symlink():
            raise FabricError(f"Refusing symlinked Tart VM staging file: {record_path}")
        encoded = _serialize_bounded_json(
            record,
            max_bytes=_MAX_VM_META_RECORD_BYTES,
            label=f"Tart VM staging record {record_path}",
        )
        try:
            atomic_write_bytes(record_path, encoded, mode=0o600)
            # Persist the full newly-created staging hierarchy (including `staging` inside
            # `meta_dir`, `<store_hash>` inside `tart-vm-meta`, `tart-vm-meta` inside
            # `fabric`, `fabric` inside `SIMBOX_HOME`, and any created home ancestors) so
            # a host crash after clone cannot lose the journal hierarchy.
            self._sync_metadata_dir_hierarchy(
                (record_path.parent, staging_dir, meta_dir, meta_root, fabric_dir)
            )
        except OSError as exc:
            raise FabricError(
                f"Failed to persist Tart VM staging record {record_path}: {exc}"
            ) from exc

    def _remove_vm_staging_record(
        self,
        vm_name: str,
        staging_name: str,
        *,
        tart_home: Path | None = None,
    ) -> None:
        """Remove one destination-scoped staging journal safely without following symlinks."""
        resolved_home = self._resolved_tart_home() if tart_home is None else tart_home
        meta_root = self._vm_meta_root_dir
        if not os.path.lexists(meta_root) or meta_root.is_symlink() or not meta_root.is_dir():
            return
        meta_dir = self._vm_meta_dir_for_store(resolved_home)
        if not os.path.lexists(meta_dir) or meta_dir.is_symlink() or not meta_dir.is_dir():
            return
        staging_dir = self._vm_staging_dir_for_store(resolved_home)
        if not os.path.lexists(staging_dir) or staging_dir.is_symlink() or not staging_dir.is_dir():
            return
        vm_staging_dir = self._vm_staging_dir_for(vm_name, tart_home=resolved_home)
        if (
            not os.path.lexists(vm_staging_dir)
            or vm_staging_dir.is_symlink()
            or not vm_staging_dir.is_dir()
        ):
            return
        record_path = self._vm_staging_record_path(
            vm_name,
            staging_name,
            tart_home=resolved_home,
        )
        if not os.path.lexists(record_path) or record_path.is_symlink():
            return
        try:
            if record_path.is_file():
                record_path.unlink(missing_ok=True)
                fsync_dir(vm_staging_dir)
        except OSError:
            pass
        try:
            vm_staging_dir.rmdir()
            fsync_dir(staging_dir)
        except OSError:
            pass

    @staticmethod
    def _resolve_commit_slot_path(
        tart_home: Path,
        vms_dir: Path,
        commit_scope: object,
        commit_slot: object,
    ) -> tuple[Path | None, bool]:
        """Validate and resolve a persisted commit holding path without following symlinks.

        Returns ``(slot_path, holding_root_unsafe)`` where ``holding_root_unsafe`` is ``True``
        when the holding root exists as a symlink or non-directory.
        """
        if commit_scope is None and commit_slot is None:
            return None, False
        if (
            not isinstance(commit_scope, str)
            or commit_scope not in _VALID_COMMIT_SCOPES
            or not isinstance(commit_slot, str)
            or _COMMIT_SLOT_RE.fullmatch(commit_slot) is None
        ):
            return None, False
        holding_root = (
            tart_home / _TART_COMMIT_HOLDING_DIR
            if commit_scope == "tart_home"
            else vms_dir / _TART_COMMIT_HOLDING_DIR
        )
        try:
            st = os.lstat(holding_root)
        except FileNotFoundError:
            pass
        except OSError:
            return None, True
        else:
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                return None, True
        return holding_root / commit_slot, False

    def _prepare_commit_holding_root(
        self, tart_home: Path, vms_dir: Path, vms_dev: int
    ) -> tuple[Path, str]:
        """Return ``(holding_root, commit_scope)`` on the same device as ``vms``."""
        candidates: list[tuple[Path, str]] = []
        try:
            home_st = os.stat(tart_home)
            if home_st.st_dev == vms_dev:
                candidates.append((tart_home / _TART_COMMIT_HOLDING_DIR, "tart_home"))
        except OSError:
            pass
        candidates.append((vms_dir / _TART_COMMIT_HOLDING_DIR, "vms"))

        last_exc: OSError | None = None
        for candidate, scope in candidates:
            try:
                st = os.lstat(candidate)
            except FileNotFoundError:
                try:
                    candidate.mkdir(mode=0o700, exist_ok=True)
                    st = os.lstat(candidate)
                except OSError as exc:
                    last_exc = exc
                    continue
            except OSError as exc:
                last_exc = exc
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise FabricError(
                    f"Refusing symlinked or non-directory commit holding dir: {candidate}"
                )
            if st.st_dev != vms_dev:
                continue
            try:
                os.chmod(candidate, 0o700)
                # Always sync the holding root's parent strictly — even when reusing an
                # existing directory — so a prior failed parent sync after `mkdir` cannot
                # leave a quarantine move without a durable holding-root parent entry.
                _fsync_dir_strict(candidate.parent)
            except OSError as exc:
                raise FabricError(
                    f"Failed to prepare and sync commit holding directory {candidate}: {exc}"
                ) from exc
            return candidate, scope
        raise FabricError(
            f"Unable to prepare same-filesystem commit holding directory for {vms_dir}: {last_exc}"
        )

    def _publish_staged_vm_noreplace(
        self,
        staging_name: str,
        clean_name: str,
        *,
        expected_identity: Mapping[str, Any],
        staging_record: Mapping[str, Any] | None = None,
        resumed_commit_scope: str | None = None,
        resumed_commit_slot: str | None = None,
        tart_home: Path | None = None,
        expected_store_fs_id: tuple[int, int] | None = None,
    ) -> tuple[str, str]:
        """Identity-verified, crash-recoverable, atomic no-replace publication of a staged VM.

        Closes both the stage-replacement TOCTOU window and the interrupted-publication
        crash window via a journaled Quarantine-Verify-Publish protocol:
        1. Before moving ``$TART_HOME/vms/<staging_name>`` out of Tart's public ``vms/``
           namespace, durably records ``(commit_scope, commit_slot)`` in the destination-scoped
           staging journal, then moves the stage into the private ``0o700`` same-device holding
           slot via :func:`try_rename_noreplace`. When resuming an interrupted publication,
           starts directly at the persisted holding slot.
        2. Re-verifies the quarantined directory's full instance identity (directory inode,
           ``disk.img`` inode, ``ecid``, ``hardwareModel``) against ``expected_identity``.
           If mismatched, restores it non-destructively without touching ``<clean_name>``.
        3. Publishes the verified quarantined directory to ``$TART_HOME/vms/<clean_name>``
           using :func:`try_rename_noreplace` (restoring to ``<staging_name>`` or retaining
           the journaled holding slot on failure), then runs a post-publish identity check.
        """
        pinned_home = self._resolved_tart_home() if tart_home is None else tart_home
        try:
            self._verify_ensure_store_available(pinned_home, expected_store_fs_id)
        except FabricError as exc:
            return "publish_failed", str(exc)
        vms_dir = pinned_home / "vms"
        try:
            vms_st = os.stat(vms_dir)
        except OSError as exc:
            return "publish_failed", f"Tart VM storage directory {vms_dir} is inaccessible: {exc}"
        if not stat.S_ISDIR(vms_st.st_mode):
            return "publish_failed", f"Tart VM storage path {vms_dir} is not a directory"

        src_dir = vms_dir / staging_name
        dst_dir = vms_dir / clean_name

        def _persist_commit_slot(scope: str | None, slot: str | None) -> None:
            if staging_record is None:
                return
            updated = dict(staging_record)
            updated["commit_scope"] = scope
            updated["commit_slot"] = slot
            self._save_vm_staging_record(
                clean_name,
                staging_name,
                updated,
                tart_home=pinned_home,
            )

        if resumed_commit_scope is not None or resumed_commit_slot is not None:
            resolved_commit, holding_unsafe = self._resolve_commit_slot_path(
                pinned_home, vms_dir, resumed_commit_scope, resumed_commit_slot
            )
            if holding_unsafe or resolved_commit is None:
                return (
                    "publish_failed",
                    f"Refusing invalid or symlinked commit holding path for {staging_name!r}",
                )
            commit_dir = resolved_commit
            commit_root = commit_dir.parent
            try:
                root_st = os.lstat(commit_root)
                held_st = os.lstat(commit_dir)
            except OSError as exc:
                return (
                    "publish_failed",
                    f"Quarantined Tart VM directory {commit_dir} is missing: {exc}",
                )
            if (
                stat.S_ISLNK(root_st.st_mode)
                or not stat.S_ISDIR(root_st.st_mode)
                or root_st.st_dev != vms_st.st_dev
            ):
                return (
                    "publish_failed",
                    f"Refusing invalid commit holding root {commit_root}",
                )
            if stat.S_ISLNK(held_st.st_mode) or not stat.S_ISDIR(held_st.st_mode):
                return (
                    "publish_failed",
                    f"Refusing non-directory or symlinked quarantined stage {commit_dir}",
                )
            dst_present = _lstat_presence(dst_dir)
            if dst_present is True:
                return (
                    "destination_exists",
                    f"Destination Tart VM {clean_name!r} already exists at {dst_dir}; "
                    f"preserved quarantined stage {commit_dir} without overwriting",
                )
            if dst_present is None:
                return (
                    "publish_failed",
                    f"Unable to inspect destination Tart VM path {dst_dir}; "
                    f"preserved quarantined stage {commit_dir}",
                )
        else:
            try:
                src_st = os.lstat(src_dir)
            except OSError as exc:
                return "publish_failed", f"Staged Tart VM directory {src_dir} is missing: {exc}"
            if stat.S_ISLNK(src_st.st_mode) or not stat.S_ISDIR(src_st.st_mode):
                return "publish_failed", f"Refusing non-directory or symlinked stage {src_dir}"
            dst_present = _lstat_presence(dst_dir)
            if dst_present is True:
                return (
                    "destination_exists",
                    f"Destination Tart VM {clean_name!r} already exists at {dst_dir}; "
                    f"preserved staged VM {staging_name!r} without overwriting",
                )
            if dst_present is None:
                return (
                    "publish_failed",
                    f"Unable to inspect destination Tart VM path {dst_dir}; "
                    f"preserved staged VM {staging_name!r}",
                )

            req_status, req_detail = _check_tart_vm_required_files(src_dir)
            if req_status == "inspection_error":
                return (
                    "publish_failed",
                    f"Unable to inspect staged Tart VM {staging_name!r} before publication "
                    f"({req_detail}); preserved staged VM",
                )
            if req_status == "missing":
                return (
                    "stage_incomplete",
                    f"Staged Tart VM {staging_name!r} for {clean_name!r} is incomplete "
                    f"({req_detail}); refusing to publish",
                )
            pre_id_status, pre_identity, pre_id_detail = self._inspect_vm_instance_identity_at_dir(
                src_dir
            )
            if pre_id_status == "inspection_error":
                return (
                    "publish_failed",
                    f"Unable to inspect identity of staged Tart VM {staging_name!r} before "
                    f"publication ({pre_id_detail}); preserved staged VM",
                )
            if pre_identity is None or not _vm_identities_match(pre_identity, expected_identity):
                return (
                    "stage_identity_mismatch",
                    f"Staged Tart VM {staging_name!r} for {clean_name!r} failed identity "
                    "verification before publication; refusing to publish",
                )

            try:
                commit_root, commit_scope = self._prepare_commit_holding_root(
                    pinned_home, vms_dir, vms_st.st_dev
                )
            except FabricError as exc:
                return "publish_failed", str(exc)

            commit_slot = f"tx-{secrets.token_hex(12)}"
            commit_dir = commit_root / commit_slot
            # Record the planned holding slot BEFORE moving `src_dir` so an interruption
            # after Phase 1 still allows a fresh ensure to find, verify, and publish it.
            try:
                _persist_commit_slot(commit_scope, commit_slot)
            except (FabricError, OSError) as exc:
                with contextlib.suppress(OSError):
                    commit_root.rmdir()
                return (
                    "publish_failed",
                    f"Failed to record commit holding slot for staged Tart VM {staging_name!r}: "
                    f"{exc} (preserved staged VM without publishing)",
                )

            try:
                quarantined = try_rename_noreplace(src_dir, commit_dir)
            except OSError as exc:
                with contextlib.suppress(FabricError, OSError):
                    _persist_commit_slot(None, None)
                with contextlib.suppress(OSError):
                    commit_root.rmdir()
                return (
                    "publish_failed",
                    f"Failed to quarantine staged Tart VM {staging_name!r} for publication: {exc}",
                )
            if quarantined is None:
                with contextlib.suppress(FabricError, OSError):
                    _persist_commit_slot(None, None)
                with contextlib.suppress(OSError):
                    commit_root.rmdir()
                return (
                    "atomic_publish_unsupported",
                    f"Atomic no-replace rename is unavailable for {vms_dir}; refusing racy "
                    f"overwrite of {clean_name!r} (preserved staged VM {staging_name!r})",
                )
            if quarantined is False:
                with contextlib.suppress(FabricError, OSError):
                    _persist_commit_slot(None, None)
                with contextlib.suppress(OSError):
                    commit_root.rmdir()
                return (
                    "publish_failed",
                    f"Commit slot collision while quarantining staged Tart VM {staging_name!r}",
                )
            try:
                _fsync_dir_strict(vms_dir)
                _fsync_dir_strict(commit_root)
            except OSError as exc:
                return (
                    "publish_failed",
                    f"Quarantined staged Tart VM {staging_name!r} at {commit_dir}, but "
                    f"directory sync failed: {exc} (retained journaled holding slot for retry)",
                )

        def _restore_quarantined_stage() -> str:
            try:
                restored = try_rename_noreplace(commit_dir, src_dir)
            except OSError as exc:
                return f"retained quarantined stage at {commit_dir} (restore failed: {exc})"
            if restored is True:
                try:
                    _fsync_dir_strict(vms_dir)
                    _fsync_dir_strict(commit_root)
                except OSError as exc:
                    return (
                        f"restored staged VM {staging_name!r}, but directory sync failed ({exc}); "
                        "retained commit slot in journal"
                    )
                with contextlib.suppress(OSError):
                    commit_root.rmdir()
                with contextlib.suppress(FabricError, OSError):
                    _persist_commit_slot(None, None)
                return f"restored staged VM {staging_name!r}"
            return f"retained quarantined stage at {commit_dir} ({staging_name!r} occupied)"

        # Phase 2: Re-verify required VM files & identity after isolating outside `vms/`.
        held_req_status, held_req_detail = _check_tart_vm_required_files(commit_dir)
        if held_req_status == "inspection_error":
            restore_note = _restore_quarantined_stage()
            return (
                "publish_failed",
                f"Unable to inspect quarantined Tart VM {staging_name!r} before publication "
                f"({held_req_detail}; {restore_note}); refusing to publish under {clean_name!r}",
            )
        if held_req_status == "missing":
            restore_note = _restore_quarantined_stage()
            return (
                "stage_incomplete",
                f"Staged Tart VM {staging_name!r} is incomplete before publication "
                f"({held_req_detail}; {restore_note}); refusing to publish under {clean_name!r}",
            )
        held_id_status, held_identity, held_id_detail = self._inspect_vm_instance_identity_at_dir(
            commit_dir
        )
        if held_id_status == "inspection_error":
            restore_note = _restore_quarantined_stage()
            return (
                "publish_failed",
                f"Unable to inspect identity of quarantined Tart VM {staging_name!r} "
                f"({held_id_detail}; {restore_note}); refusing to publish under {clean_name!r}",
            )
        if held_identity is None or not _vm_identities_match(held_identity, expected_identity):
            restore_note = _restore_quarantined_stage()
            return (
                "stage_identity_mismatch",
                f"Staged Tart VM {staging_name!r} changed identity before publication "
                f"({restore_note}); refusing to publish under {clean_name!r}",
            )

        # Phase 3: Commit verified directory to final destination without replacing.
        try:
            published = try_rename_noreplace(commit_dir, dst_dir)
        except OSError as exc:
            restore_note = _restore_quarantined_stage()
            return (
                "publish_failed",
                f"Atomic publication of staged Tart VM {staging_name!r} -> {clean_name!r} "
                f"failed: {exc} ({restore_note})",
            )
        if published is False:
            restore_note = _restore_quarantined_stage()
            return (
                "destination_exists",
                f"Destination Tart VM {clean_name!r} was created concurrently at {dst_dir}; "
                f"{restore_note} without overwriting",
            )
        if published is None:
            restore_note = _restore_quarantined_stage()
            return (
                "atomic_publish_unsupported",
                f"Atomic no-replace rename is unavailable for {vms_dir}; refusing racy overwrite "
                f"of {clean_name!r} ({restore_note})",
            )

        # Fail closed on post-rename directory sync errors BEFORE retiring the staging journal
        # so the rename durability is guaranteed even when `vms_dir` and journal are on
        # different volumes.
        try:
            _fsync_dir_strict(vms_dir)
            _fsync_dir_strict(commit_root)
        except OSError as exc:
            return (
                "publish_sync_failed",
                f"Published Tart VM {clean_name!r} at {dst_dir}, but directory sync failed: "
                f"{exc}; preserved provenance and staging journal for retry",
            )
        with contextlib.suppress(OSError):
            commit_root.rmdir()

        # Phase 4: Post-publish required files & identity check, separating transient
        # inspection errors (preserve provenance & journal for retry) from confirmed
        # missing files or identity mismatches (clear destination provenance).
        pub_req_status, pub_req_detail = _check_tart_vm_required_files(dst_dir)
        if pub_req_status == "inspection_error":
            return (
                "publish_verification_failed",
                f"Published Tart VM {clean_name!r} at {dst_dir}, but post-publish file "
                f"inspection failed ({pub_req_detail}); preserved provenance and staging "
                "journal for retry",
            )
        if pub_req_status == "missing":
            return (
                "publish_identity_mismatch",
                f"Published Tart VM {clean_name!r} is incomplete ({pub_req_detail}); "
                "removed destination provenance record",
            )
        pub_id_status, published_identity, pub_id_detail = (
            self._inspect_vm_instance_identity_at_dir(dst_dir)
        )
        if pub_id_status == "inspection_error":
            return (
                "publish_verification_failed",
                f"Published Tart VM {clean_name!r} at {dst_dir}, but post-publish identity "
                f"inspection failed ({pub_id_detail}); preserved provenance and staging "
                "journal for retry",
            )
        if published_identity is None or not _vm_identities_match(
            published_identity, expected_identity
        ):
            return (
                "publish_identity_mismatch",
                f"Published Tart VM {clean_name!r} failed post-publish verification; "
                "removed destination provenance record",
            )
        return "ok", ""

    def _prune_absent_vm_meta(
        self,
        live_names: set[str],
        *,
        tart_home: Path | None = None,
    ) -> None:
        """Remove provenance/staging records for VMs absent from the pinned ``TART_HOME``."""
        resolved_home = self._resolved_tart_home() if tart_home is None else tart_home
        meta_root = self._vm_meta_root_dir
        if not os.path.lexists(meta_root) or meta_root.is_symlink() or not meta_root.is_dir():
            return
        meta_dir = self._vm_meta_dir_for_store(resolved_home)
        if not os.path.lexists(meta_dir) or meta_dir.is_symlink() or not meta_dir.is_dir():
            return
        vms_dir = resolved_home / "vms"
        removed_any = False
        try:
            entries = list(meta_dir.iterdir())
        except OSError:
            return
        for entry in entries:
            if entry.suffix != ".json" or entry.is_symlink():
                continue
            if entry.stem not in live_names and _lstat_presence(vms_dir / entry.stem) is False:
                try:
                    if entry.is_file():
                        entry.unlink(missing_ok=True)
                        removed_any = True
                except OSError:
                    continue
        if removed_any:
            with contextlib.suppress(OSError):
                fsync_dir(meta_dir)

        staging_dir = self._vm_staging_dir_for_store(resolved_home)
        if not os.path.lexists(staging_dir) or staging_dir.is_symlink() or not staging_dir.is_dir():
            return
        removed_staging_parent = False
        try:
            vm_dirs = list(staging_dir.iterdir())
        except OSError:
            return
        for vm_dir_entry in vm_dirs:
            if vm_dir_entry.is_symlink() or not vm_dir_entry.is_dir():
                continue
            removed_in_vm_dir = False
            try:
                journal_entries = list(vm_dir_entry.iterdir())
            except OSError:
                continue
            for entry in journal_entries:
                if entry.suffix != ".json" or entry.is_symlink() or not entry.is_file():
                    continue
                try:
                    raw_bytes = read_bounded_regular_bytes(entry, _MAX_VM_META_RECORD_BYTES)
                    doc = strict_json_loads(raw_bytes.decode("utf-8"))
                except (
                    OSError,
                    UnicodeDecodeError,
                    json.JSONDecodeError,
                    ValueError,
                    TypeError,
                    RecursionError,
                ):
                    continue
                if not isinstance(doc, Mapping):
                    continue
                staging_name = doc.get("staging_name")
                if not isinstance(staging_name, str) or not staging_name.startswith(
                    _TART_STAGING_PREFIX
                ):
                    continue
                try:
                    clean_stage = validate_driver_device_name(staging_name)
                except FabricError:
                    continue
                if clean_stage != staging_name:
                    continue
                raw_commit_scope = doc.get("commit_scope")
                raw_commit_slot = doc.get("commit_slot")
                holding_present: bool | None = False
                if raw_commit_scope is not None or raw_commit_slot is not None:
                    holding_path, holding_unsafe = self._resolve_commit_slot_path(
                        resolved_home, vms_dir, raw_commit_scope, raw_commit_slot
                    )
                    if holding_unsafe or holding_path is None:
                        continue
                    holding_present = _lstat_presence(holding_path)
                    if holding_present is not False:
                        # Preserve the recovery journal if the holding slot exists OR cannot
                        # be inspected (e.g. transient EACCES on `.simbox-commit`).
                        continue
                # Preserve an unretired publication journal while its destination exists (or
                # cannot be inspected) so retry can finish strict sync + post-publish checks
                # before retiring the journal.
                pub_dest_pending = False
                raw_vm_name = doc.get("vm_name")
                if (
                    doc.get("clone_completed") is True
                    and raw_commit_slot is not None
                    and isinstance(raw_vm_name, str)
                    and raw_vm_name
                ):
                    try:
                        clean_dest = validate_driver_device_name(raw_vm_name)
                    except FabricError:
                        pub_dest_pending = True
                    else:
                        if clean_dest == raw_vm_name:
                            pub_dest_pending = _lstat_presence(vms_dir / clean_dest) is not False
                        else:
                            pub_dest_pending = True
                stage_present = _lstat_presence(vms_dir / staging_name)
                if (
                    staging_name not in live_names
                    and stage_present is False
                    and holding_present is False
                    and not pub_dest_pending
                ):
                    try:
                        entry.unlink(missing_ok=True)
                        removed_in_vm_dir = True
                    except OSError:
                        continue
            if removed_in_vm_dir:
                with contextlib.suppress(OSError):
                    fsync_dir(vm_dir_entry)
                try:
                    vm_dir_entry.rmdir()
                    removed_staging_parent = True
                except OSError:
                    pass
        if removed_staging_parent:
            with contextlib.suppress(OSError):
                fsync_dir(staging_dir)

    def _check_oci_clone_disk_space(
        self,
        *,
        clean_name: str,
        source: str,
        started: float,
        tart_home: Path | None = None,
        broken_root_symlink: Path | None = None,
    ) -> DriverActionResult | None:
        """Verify free disk space on Tart's OCI staging, cache, and VM destination volumes."""
        hint = (
            f"Free disk space, run 'tart prune' to evict cached images, or set TART_HOME on a "
            f"volume with at least {self._min_oci_clone_free_bytes / (1024**3):.1f} GiB free."
        )
        if broken_root_symlink is not None:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="ensure-device",
                device=clean_name,
                detail=sanitize_detail(
                    f"Cannot check disk space for Tart storage path {broken_root_symlink}: "
                    f"broken symlink. {hint}"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "action": "disk_space_check_failed",
                    "created": False,
                    "device_id": clean_name,
                    "source": source,
                    "path": str(broken_root_symlink),
                    "required_bytes": self._min_oci_clone_free_bytes,
                    "lifecycle_transition": "noop",
                    "prior_state": "absent",
                    "state": "absent",
                },
            )
        pinned_home = self._expanded_tart_home() if tart_home is None else tart_home
        candidate_dirs = (
            pinned_home / "tmp",
            pinned_home / "cache" / "OCIs",
            pinned_home / "cache",
            pinned_home / "vms",
        )
        checked_paths: set[Path] = set()
        for target_dir in candidate_dirs:
            probe = target_dir if tart_home is not None else target_dir.expanduser()
            # Walk up to the nearest existing ancestor, rejecting any broken symlink along
            # the way rather than silently checking the parent filesystem instead.
            while not probe.exists():
                if os.path.lexists(probe) and probe.is_symlink():
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="ensure-device",
                        device=clean_name,
                        detail=sanitize_detail(
                            f"Cannot check disk space for Tart storage path {probe}: broken "
                            f"symlink. {hint}"
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "action": "disk_space_check_failed",
                            "created": False,
                            "device_id": clean_name,
                            "source": source,
                            "path": str(probe),
                            "required_bytes": self._min_oci_clone_free_bytes,
                            "lifecycle_transition": "noop",
                            "prior_state": "absent",
                            "state": "absent",
                        },
                    )
                if probe == probe.parent:
                    break
                probe = probe.parent
            try:
                resolved_probe = probe.resolve()
            except (OSError, RuntimeError) as exc:
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="ensure-device",
                    device=clean_name,
                    detail=sanitize_detail(
                        f"Failed to inspect Tart storage filesystem at {probe}: {exc}. {hint}"
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "action": "disk_space_check_failed",
                        "created": False,
                        "device_id": clean_name,
                        "source": source,
                        "path": str(probe),
                        "required_bytes": self._min_oci_clone_free_bytes,
                        "lifecycle_transition": "noop",
                        "prior_state": "absent",
                        "state": "absent",
                    },
                )
            if resolved_probe in checked_paths:
                continue
            checked_paths.add(resolved_probe)
            try:
                ensure_free_disk_space(resolved_probe, self._min_oci_clone_free_bytes, hint=hint)
            except DiskSpaceError as exc:
                msg = f"{exc}. {exc.hint}" if exc.hint else str(exc)
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="ensure-device",
                    device=clean_name,
                    detail=sanitize_detail(msg),
                    duration_ms=self._duration_ms(started),
                    data={
                        "action": "insufficient_disk_space",
                        "created": False,
                        "device_id": clean_name,
                        "source": source,
                        "path": str(exc.path) if exc.path is not None else str(probe),
                        "required_bytes": exc.required_bytes,
                        "available_bytes": exc.available_bytes,
                        "lifecycle_transition": "noop",
                        "prior_state": "absent",
                        "state": "absent",
                    },
                )
            except OSError as exc:
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="ensure-device",
                    device=clean_name,
                    detail=sanitize_detail(
                        f"Failed to check free disk space at {probe}: {exc}. {hint}"
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "action": "disk_space_check_failed",
                        "created": False,
                        "device_id": clean_name,
                        "source": source,
                        "path": str(probe),
                        "required_bytes": self._min_oci_clone_free_bytes,
                        "lifecycle_transition": "noop",
                        "prior_state": "absent",
                        "state": "absent",
                    },
                )
        return None

    @staticmethod
    def _find_sla_reservation_key(
        active: Mapping[str, Mapping[str, Any]],
        *,
        store: str,
        vm_name: str,
        store_fs_id: tuple[int, int] | None = None,
        expected_token: str | None = None,
    ) -> str | None:
        """Locate active reservation key for ``(store_identity, vm_name)`` (plus legacy)."""
        candidate_keys: list[str] = []
        if store_fs_id is not None:
            candidate_keys.append(_sla_reservation_key(store, vm_name, store_fs_id=store_fs_id))
        path_key = _sla_reservation_key(store, vm_name, store_fs_id=None)
        if path_key not in candidate_keys:
            candidate_keys.append(path_key)
        for cand_key in candidate_keys:
            scoped_entry = active.get(cand_key)
            if scoped_entry is not None and (
                expected_token is None or scoped_entry.get("token") == expected_token
            ):
                return cand_key
        legacy_entry = active.get(vm_name)
        if (
            legacy_entry is not None
            and legacy_entry.get("tart_home") is None
            and (expected_token is None or legacy_entry.get("token") == expected_token)
        ):
            return vm_name
        return None

    @property
    def _pending_releases_dir(self) -> Path:
        return self.paths.home / "fabric" / _PENDING_RELEASES_DIR_NAME

    def _pending_release_marker_path(self, token: str) -> Path | None:
        if not isinstance(token, str) or _PENDING_RELEASE_TOKEN_RE.fullmatch(token) is None:
            return None
        return self._pending_releases_dir / f"{token}.json"

    def _write_pending_release_marker(
        self,
        token: str,
        *,
        vm_name: str,
        tart_home: str,
        store_fs_id: tuple[int, int] | None,
        handoff_stage: str = "step_a_commit",
    ) -> Path:
        """Durably write token-scoped handoff marker before/after irrevocable commit."""
        marker_path = self._pending_release_marker_path(token)
        if marker_path is None:
            raise FabricError(f"Refusing invalid Tart release marker token {token!r}")
        if handoff_stage not in _VALID_HANDOFF_STAGES:
            raise FabricError(f"Refusing invalid Tart release handoff stage {handoff_stage!r}")
        fabric_dir = self.paths.home / "fabric"
        marker_dir = self._pending_releases_dir
        _ensure_private_directory(fabric_dir)
        _ensure_private_directory(marker_dir)
        try:
            marker_st: os.stat_result | None = os.lstat(marker_path)
        except FileNotFoundError:
            marker_st = None
        except OSError as exc:
            raise FabricError(
                f"Failed to inspect Tart pending-release marker {marker_path}: {exc}"
            ) from exc
        if marker_st is not None and stat.S_ISLNK(marker_st.st_mode):
            raise FabricError(f"Refusing symlinked Tart pending-release marker: {marker_path}")
        payload_doc: dict[str, Any] = {
            "schema_version": 1,
            "token": token,
            "vm_name": vm_name,
            "tart_home": tart_home,
            "handoff_stage": handoff_stage,
            "committed_at": utc_now_iso(),
        }
        if store_fs_id is not None:
            payload_doc["store_dev"] = store_fs_id[0]
            payload_doc["store_ino"] = store_fs_id[1]
        encoded = _serialize_bounded_json(
            payload_doc,
            max_bytes=_MAX_PENDING_RELEASE_MARKER_BYTES,
            label=f"Tart pending-release marker {marker_path}",
        )
        try:
            atomic_write_bytes(marker_path, encoded, mode=0o600)
            _fsync_dir_chain_strict((marker_dir, fabric_dir))
        except OSError as exc:
            raise FabricError(
                f"Failed to persist Tart pending-release marker {marker_path}: {exc}"
            ) from exc
        return marker_path

    def _ensure_pending_release_marker_best_effort(
        self,
        token: str | None,
        *,
        vm_name: str,
        tart_home: Path,
        store_fs_id: tuple[int, int] | None,
        handoff_stage: str,
    ) -> None:
        """Persist durable handoff marker once rollback/cleanup has been irrevocably vetoed.

        Called ONLY after the boot has committed to ``published_live=True, do_cleanup=False,
        allow_finally_finalize=False`` (never while rollback remains possible). Uses a unique
        token-scoped filename and atomic temp+replace so no ``_sla_lock`` is required and a
        fresh CLI process can drain this exact token once lock contention or I/O clears.
        """
        if not token:
            return
        marker_path = self._pending_release_marker_path(token)
        if marker_path is None:
            self._add_pending_release_token(token)
            return
        if _lstat_presence(marker_path) is True:
            return
        pinned_fs_id = (
            store_fs_id if store_fs_id is not None else _stat_store_fs_identity(tart_home)
        )
        try:
            self._write_pending_release_marker(
                token,
                vm_name=vm_name,
                tart_home=str(tart_home),
                store_fs_id=pinned_fs_id,
                handoff_stage=handoff_stage,
            )
        except (FabricError, OSError):
            self._add_pending_release_token(token)

    def _confirm_sla_ledger_dir_durable(self) -> bool:
        """Strictly fsync the SLA ledger directory before retiring a marker from readback alone.

        Readback visibility does NOT guarantee crash durability of a prior rename/unlink of
        ``tart-sla.json``. Returns True iff ``_fsync_dir_strict(ledger_path.parent)`` succeeded
        (or the parent directory itself does not exist); returns False on any stat or sync error
        so callers retain ``<token>.json`` for retry instead of unlinking it.
        """
        ledger_dir = self._sla_ledger_path.parent
        presence = _lstat_presence(ledger_dir)
        if presence is False:
            return True
        if presence is None:
            return False
        try:
            _fsync_dir_strict(ledger_dir)
        except (FabricError, OSError):
            return False
        return True

    def _remove_pending_release_marker(self, token: str | None) -> bool:
        """Best-effort unlink ``<token>.json`` ONLY after token is absent from ``tart-sla.json``."""
        if not token:
            return True
        marker_path = self._pending_release_marker_path(token)
        if marker_path is None:
            return True
        try:
            st = os.lstat(marker_path)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            return False
        try:
            marker_path.unlink(missing_ok=True)
            fsync_dir(marker_path.parent)
        except OSError:
            return _lstat_presence(marker_path) is False
        return _lstat_presence(marker_path) is False

    def _load_durable_pending_release_markers(self) -> set[str]:
        """Load all durable cross-process pending-release tokens under ``_sla_lock``."""
        marker_dir = self._pending_releases_dir
        try:
            dir_st = os.lstat(marker_dir)
        except FileNotFoundError:
            return set()
        except OSError as exc:
            raise FabricError(
                f"Failed to inspect Tart pending-releases directory {marker_dir}: {exc}",
                hint=f"Check filesystem health and permissions on {marker_dir} and retry.",
            ) from exc
        if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
            raise FabricError(
                f"Refusing symlinked or non-directory Tart pending-releases path: {marker_dir}"
            )
        try:
            entries = sorted(marker_dir.iterdir(), key=lambda p: p.name)
        except OSError as exc:
            raise FabricError(
                f"Failed to list Tart pending-releases directory {marker_dir}: {exc}"
            ) from exc
        tokens: set[str] = set()
        for entry in entries:
            if entry.suffix != ".json":
                continue
            try:
                entry_st = os.lstat(entry)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise FabricError(
                    f"Failed to inspect Tart pending-release marker {entry}: {exc}"
                ) from exc
            if stat.S_ISLNK(entry_st.st_mode):
                raise FabricError(f"Refusing symlinked Tart pending-release marker: {entry}")
            stem = entry.stem
            if _PENDING_RELEASE_TOKEN_RE.fullmatch(stem) is None:
                continue
            try:
                raw = read_bounded_regular_bytes(entry, _MAX_PENDING_RELEASE_MARKER_BYTES)
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise FabricError(
                    f"Failed to read Tart pending-release marker {entry}: {exc}"
                ) from exc
            try:
                doc = strict_json_loads(raw.decode("utf-8"))
            except (
                UnicodeDecodeError,
                json.JSONDecodeError,
                ValueError,
                TypeError,
                RecursionError,
            ) as exc:
                raise FabricError(
                    f"Corrupt Tart pending-release marker {entry}: {exc}",
                    hint=f"Inspect or remove {entry} when no Tart VM boots are in flight.",
                ) from exc
            if (
                not isinstance(doc, Mapping)
                or doc.get("schema_version") != 1
                or doc.get("token") != stem
                or (
                    doc.get("handoff_stage") is not None
                    and (
                        not isinstance(doc.get("handoff_stage"), str)
                        or doc.get("handoff_stage") not in _VALID_HANDOFF_STAGES
                    )
                )
            ):
                raise FabricError(
                    f"Corrupt Tart pending-release marker {entry}: invalid schema or token",
                    hint=f"Inspect or remove {entry} when no Tart VM boots are in flight.",
                )
            tokens.add(stem)
        return tokens

    @staticmethod
    def _check_pre_step_a_commit_guards(
        vm_name: str,
        *,
        commit_deadline: float | None,
        proc: subprocess.Popen[bytes] | None,
    ) -> None:
        """Abort before Step A if startup deadline elapsed or child exited."""
        if commit_deadline is not None and commit_deadline - time.monotonic() <= 0.0:
            raise _TartBootFailure(
                f"Timed out before releasing SLA reservation for Tart VM {vm_name!r}"
            )
        if proc is not None:
            early_rc = proc.poll()
            if early_rc is not None:
                raise _TartBootFailure(
                    f"'tart run' exited with status {early_rc} before releasing SLA "
                    f"reservation for Tart VM {vm_name!r}"
                )

    def _release_sla_reservation(
        self,
        vm_name: str,
        *,
        expected_token: str,
        lock_timeout: float | None = None,
        tart_home: Path | None = None,
        store_fs_id: tuple[int, int] | None = None,
        commit_deadline: float | None = None,
        proc: subprocess.Popen[bytes] | None = None,
    ) -> str | None:
        """Remove ONLY the reservation for ``(admitted_store, vm_name)`` matching token.

        When ``commit_deadline`` / ``proc`` are supplied (startup publication handoff):
        - Any deadline expiry or child exit detected BEFORE Step A (durable handoff marker)
          raises :class:`_TartBootFailure` while the token stays on disk and NO marker exists,
          keeping adoption/drain blocked for safe rollback.
        - Step A persists ``<SIMBOX_HOME>/fabric/tart-pending-releases/<token>.json`` before
          touching ``tart-sla.json`` so even if Step B fails with an inconclusive readback,
          a genuinely fresh CLI process can drain ``expected_token`` once I/O recovers.
        - Once removal is published on disk (or outcome is inconclusive), live children are
          NEVER terminated.
        """
        if not expected_token:
            raise FabricError("expected_token must be non-empty when releasing an SLA reservation")
        pinned_home = self._resolved_tart_home() if tart_home is None else tart_home
        pinned_store = str(pinned_home)
        pinned_fs_id = (
            store_fs_id if store_fs_id is not None else _stat_store_fs_identity(pinned_home)
        )
        with self._sla_lock(timeout=lock_timeout):
            self._check_pre_step_a_commit_guards(
                vm_name,
                commit_deadline=commit_deadline,
                proc=proc,
            )
            now = time.time()
            active, known_stores, mutated = self._load_and_reconcile_sla_ledger(now=now)
            # Recheck deadline and child liveness AFTER ledger reconciliation and IMMEDIATELY
            # BEFORE any raw check or Step A so slow I/O cannot enter commit past deadline.
            self._check_pre_step_a_commit_guards(
                vm_name,
                commit_deadline=commit_deadline,
                proc=proc,
            )
            matched_key = self._find_sla_reservation_key(
                active,
                store=pinned_store,
                vm_name=vm_name,
                store_fs_id=pinned_fs_id,
                expected_token=expected_token,
            )
            token_on_disk = matched_key is not None
            if not token_on_disk and commit_deadline is not None:
                # Confirm absence in RAW persisted `tart-sla.json` (without expiry/PID filtering)
                # so a wall-clock jump cannot trick us into retiring a marker while our token is
                # still persisted on disk.
                token_on_disk = expected_token in self._read_raw_sla_ledger_tokens()
                # Recheck deadline and child liveness AFTER raw ledger read and BEFORE Step A!
                if token_on_disk:
                    self._check_pre_step_a_commit_guards(
                        vm_name,
                        commit_deadline=commit_deadline,
                        proc=proc,
                    )
            if not token_on_disk and commit_deadline is not None:
                # Token is absent from persisted `tart-sla.json`; confirm ledger directory
                # crash durability before retiring any marker from readback alone, then recheck
                # deadline/child liveness so a slow raw read never returns boot success late.
                dir_durable = self._confirm_sla_ledger_dir_durable()
                if dir_durable:
                    self._remove_pending_release_marker(expected_token)
                    self._discard_pending_release_token(expected_token)
                self._check_pre_step_a_commit_guards(
                    vm_name,
                    commit_deadline=commit_deadline,
                    proc=proc,
                )
                if dir_durable:
                    return None
                return (
                    "SLA ledger directory sync failed after confirming token absence; "
                    "retained handoff marker for crash safety"
                )

            # Step A (startup publication handoff only): persist durable cross-process handoff
            # marker BEFORE touching `tart-sla.json`, and register in-memory pending token ONLY
            # at this irrevocable commit boundary (never before lock wait / deadline checks).
            # Once Step A places `<token>.json` on disk, Step A IS the single irrevocable commit
            # point — we NEVER attempt to cancel/unlink `<token>.json` on Step B failure.
            step_a_warning: str | None = None
            wrote_marker = False
            if commit_deadline is not None and token_on_disk:
                marker_path = self._pending_release_marker_path(expected_token)
                try:
                    self._write_pending_release_marker(
                        expected_token,
                        vm_name=vm_name,
                        tart_home=pinned_store,
                        store_fs_id=pinned_fs_id,
                        handoff_stage="step_a_commit",
                    )
                    wrote_marker = True
                except (FabricError, OSError) as marker_exc:
                    marker_present = (
                        _lstat_presence(marker_path) if marker_path is not None else False
                    )
                    if marker_present is False:
                        # Confirmed pre-replace failure: marker never published, ledger untouched.
                        raise
                    self._add_pending_release_token(expected_token)
                    if marker_present is None:
                        raise _TartInconclusiveReleaseError(
                            f"Pending-release marker persistence failed ({marker_exc}) and "
                            "marker absence could not be confirmed"
                        ) from marker_exc
                    # Marker file was already replaced before dir fsync failed: proceed to Step B.
                    wrote_marker = True
                    step_a_warning = str(marker_exc)
                self._add_pending_release_token(expected_token)

            if matched_key is not None:
                active.pop(matched_key, None)
                mutated = True
            elif token_on_disk:
                # Filtered out of `active` (e.g. wall-clock jump) but still persisted on disk:
                # force saving the reconciled ledger so the raw token is removed from disk.
                mutated = True
            if mutated:
                try:
                    self._save_sla_ledger(active, known_stores=known_stores)
                except (FabricError, OSError) as exc:
                    if commit_deadline is not None or token_on_disk:
                        try:
                            reloaded, _, _ = self._load_and_reconcile_sla_ledger(now=time.time())
                            raw_tokens = self._read_raw_sla_ledger_tokens()
                            still_present = (
                                expected_token in raw_tokens
                                or self._find_sla_reservation_key(
                                    reloaded,
                                    store=pinned_store,
                                    vm_name=vm_name,
                                    store_fs_id=pinned_fs_id,
                                    expected_token=expected_token,
                                )
                                is not None
                            )
                        except (FabricError, OSError) as read_exc:
                            # Readback failed: leave `<token>.json` durably on disk so a fresh
                            # CLI process can finish the handoff once I/O recovers!
                            raise _TartInconclusiveReleaseError(
                                f"Release ledger persistence failed ({exc}) and readback could "
                                f"not confirm reservation retention ({read_exc})"
                            ) from exc
                        if not still_present:
                            # Readback confirms visibility, NOT crash durability: only retire the
                            # marker once the ledger directory strictly fsyncs cleanly; otherwise
                            # retain `<token>.json` so a crash-reverted rename remains recoverable!
                            if self._confirm_sla_ledger_dir_durable():
                                if wrote_marker:
                                    self._remove_pending_release_marker(expected_token)
                                self._discard_pending_release_token(expected_token)
                            return str(exc)
                        # Step A already irrevocably published `<token>.json`: NEVER cancel or
                        # unlink `<token>.json` on Step B failure (eliminates partial-cancel /
                        # unlink-without-sync failure window). Leave `<token>.json` durably on
                        # disk so any fresh CLI process drains it once I/O recovers!
                        if wrote_marker:
                            raise _TartInconclusiveReleaseError(
                                f"Release ledger persistence failed after durable handoff commit "
                                f"for Tart VM {vm_name!r} ({exc}); leaving durable handoff "
                                "marker intact for cross-process recovery"
                            ) from exc
                    raise
            if wrote_marker:
                self._remove_pending_release_marker(expected_token)
                self._discard_pending_release_token(expected_token)
        return step_a_warning

    def _inspect_sla_reservation_state(
        self,
        vm_name: str,
        *,
        expected_token: str,
        tart_home: Path,
        store_fs_id: tuple[int, int] | None,
        extend_lease_for_cleanup: bool = False,
        rollback_fence_holder: list[int] | None = None,
    ) -> _ReleaseOutcome:
        """Classify ``expected_token`` presence in ``tart-sla.json`` and handoff marker.

        - ``"published"``: readback positively confirmed ``expected_token`` is absent from
          persisted ``tart-sla.json`` (persisting the reconciled ledger first if expiry/PID
          filtering hid an on-disk token, then pruning any orphaned marker & in-memory token).
        - ``"confirmed_not_published"``: readback positively found ``expected_token`` still held
          in ``tart-sla.json`` AND confirmed no durable ``<token>.json`` handoff marker exists,
          optionally acquiring the kernel ``flock`` rollback fence + marking ``rolling_back``,
          extending the lease, AND atomically discarding any in-memory pending token while STILL
          holding ``_sla_lock`` so no sibling boot can drain or adopt the VM before cleanup.
        - ``"inconclusive"``: lock/readback failed, rollback fence already held by another boot,
          or a durable ``<token>.json`` marker exists (or could not be confirmed absent), so
          another process may drain/adopt the VM and live children MUST NOT be terminated.
        """
        pinned_store = str(tart_home)
        pinned_fs_id = (
            store_fs_id if store_fs_id is not None else _stat_store_fs_identity(tart_home)
        )
        cleanup_timeout = min(self._tart_timeout, _DEFAULT_STOP_CONFIRM_TIMEOUT)
        lock_timeout = (
            cleanup_timeout if extend_lease_for_cleanup else min(self._sla_lock_timeout, 5.0)
        )
        fence_fd: int | None = None
        try:
            with self._sla_lock(timeout=lock_timeout):
                now = time.time()
                active, known_stores, _ = self._load_and_reconcile_sla_ledger(now=now)
                matched_key = self._find_sla_reservation_key(
                    active,
                    store=pinned_store,
                    vm_name=vm_name,
                    store_fs_id=pinned_fs_id,
                    expected_token=expected_token,
                )
                if matched_key is None:
                    # Never retire `<token>.json` or report `"published"` while raw `tart-sla.json`
                    # still contains `expected_token` unless we first persist the reconciled ledger.
                    # When absent on readback alone, strictly fsync the ledger directory BEFORE
                    # retiring any marker so an unsynced rename cannot revert after marker unlink!
                    raw_tokens = self._read_raw_sla_ledger_tokens()
                    if expected_token in raw_tokens:
                        self._save_sla_ledger(active, known_stores=known_stores)
                        self._remove_pending_release_marker(expected_token)
                        self._discard_pending_release_token(expected_token)
                        return "published"
                    if self._confirm_sla_ledger_dir_durable():
                        self._remove_pending_release_marker(expected_token)
                        self._discard_pending_release_token(expected_token)
                    return "published"
                marker_path = self._pending_release_marker_path(expected_token)
                marker_present = _lstat_presence(marker_path) if marker_path is not None else False
                if marker_present is not False:
                    return "inconclusive"
                if extend_lease_for_cleanup:
                    existing_res = active[matched_key]
                    needs_save = False
                    if rollback_fence_holder is not None:
                        fence_fd = self._try_acquire_vm_rollback_fence(
                            tart_home,
                            vm_name,
                            store_fs_id=pinned_fs_id,
                        )
                        if fence_fd is None:
                            return "inconclusive"
                        if existing_res.get("rolling_back") is not True:
                            existing_res["rolling_back"] = True
                            needs_save = True
                    min_cleanup_expiry = now + cleanup_timeout + 30.0
                    if float(existing_res["expires_at"]) < min_cleanup_expiry:
                        existing_res["expires_at"] = min_cleanup_expiry
                        needs_save = True
                    if needs_save:
                        self._save_sla_ledger(active, known_stores=known_stores)
                # Atomically discard any in-memory pending token while STILL holding `_sla_lock`
                # so no sibling boot in this process can drain the reservation before cleanup.
                self._discard_pending_release_token(expected_token)
                if fence_fd is not None and rollback_fence_holder is not None:
                    rollback_fence_holder.append(fence_fd)
                    fence_fd = None
                return "confirmed_not_published"
        except (FabricError, OSError):
            return "inconclusive"
        finally:
            if fence_fd is not None:
                self._release_vm_rollback_fence(fence_fd)

    def _update_sla_reservation_state(
        self,
        vm_name: str,
        *,
        expected_token: str,
        tart_home: Path,
        store_fs_id: tuple[int, int] | None,
        child_pid: int | None = None,
        child_fingerprint: Mapping[str, Any] | None = None,
        cleanup_interrupted: bool | None = None,
        cleanup_retry_needed: bool | None = None,
        rolling_back: bool | None = None,
        lock_timeout: float | None = None,
    ) -> None:
        """Update reservation metadata fields ONLY on our own reservation token."""
        if not expected_token:
            return
        pinned_store = str(tart_home)
        pinned_fs_id = (
            store_fs_id if store_fs_id is not None else _stat_store_fs_identity(tart_home)
        )
        with self._sla_lock(timeout=lock_timeout):
            now = time.time()
            active, known_stores, mutated = self._load_and_reconcile_sla_ledger(now=now)
            matched_key = self._find_sla_reservation_key(
                active,
                store=pinned_store,
                vm_name=vm_name,
                store_fs_id=pinned_fs_id,
                expected_token=expected_token,
            )
            if matched_key is not None:
                entry = active[matched_key]
                if isinstance(child_pid, int) and not isinstance(child_pid, bool) and child_pid > 0:
                    entry["child_pid"] = child_pid
                    mutated = True
                if child_fingerprint is not None:
                    fp_argv = child_fingerprint.get("argv")
                    if _is_valid_fp_argv(fp_argv):
                        entry["child_fingerprint"] = {
                            "start": str(child_fingerprint["start"]),
                            "argv": list(fp_argv),
                        }
                        mutated = True
                if cleanup_interrupted is not None:
                    if cleanup_interrupted:
                        entry["cleanup_interrupted"] = True
                    else:
                        entry.pop("cleanup_interrupted", None)
                    mutated = True
                if cleanup_retry_needed is not None:
                    if cleanup_retry_needed:
                        entry["cleanup_retry_needed"] = True
                    else:
                        entry.pop("cleanup_retry_needed", None)
                    mutated = True
                if rolling_back is not None:
                    if rolling_back:
                        entry["rolling_back"] = True
                    else:
                        entry.pop("rolling_back", None)
                    mutated = True
            if mutated:
                self._save_sla_ledger(active, known_stores=known_stores)

    def _capture_owned_child_fingerprint(
        self,
        proc: subprocess.Popen[bytes] | None,
        *,
        vm_name: str,
        deadline: float | None,
        max_attempts: int = 3,
    ) -> dict[str, Any] | None:
        """Capture OS process fingerprint for an owned live ``proc`` with bounded retries.

        Probes ONLY while ``proc`` itself is still un-reaped (``proc.poll() is None``) so PID
        ownership is proven by the original handle; never backfills from a bare PID later.
        """
        if proc is None or getattr(proc, "returncode", None) is not None:
            return None
        raw_child_pid = getattr(proc, "pid", None)
        if (
            not isinstance(raw_child_pid, int)
            or isinstance(raw_child_pid, bool)
            or raw_child_pid <= 0
        ):
            return None
        sub_deadline = time.monotonic() + 2.0
        if deadline is not None:
            sub_deadline = min(sub_deadline, deadline)
        for attempt in range(max_attempts):
            if getattr(proc, "returncode", None) is not None:
                return None
            rem = sub_deadline - time.monotonic()
            if rem <= 0.0:
                return None
            fp_state, child_fp = _probe_os_process_identity(
                raw_child_pid,
                timeout=min(1.0, rem),
            )
            if fp_state == "dead":
                return None
            fp_argv = child_fp.get("argv") if child_fp is not None else None
            if (
                fp_state == "alive"
                and child_fp is not None
                and _is_valid_fp_argv(fp_argv)
                and _command_matches_tart_run_vm(fp_argv, vm_name)
                and proc.poll() is None
            ):
                return {"start": str(child_fp["start"]), "argv": list(fp_argv)}
            if attempt + 1 >= max_attempts or proc.poll() is not None:
                return None
            rem_sleep = sub_deadline - time.monotonic()
            if rem_sleep <= 0.0:
                return None
            time.sleep(min(0.05, self._poll_interval, rem_sleep))
        return None

    def _record_boot_child_pid(
        self,
        *,
        vm_name: str,
        proc: subprocess.Popen[bytes],
        reservation_held: bool,
        reservation_token: str | None,
        tart_home: Path,
        store_fs_id: tuple[int, int] | None,
        deadline: float,
    ) -> dict[str, Any] | None:
        """Best-effort record detached ``tart run`` child PID and OS fingerprint on reservation."""
        raw_child_pid = getattr(proc, "pid", None)
        rem_for_pid = deadline - time.monotonic()
        if (
            not reservation_held
            or reservation_token is None
            or not isinstance(raw_child_pid, int)
            or isinstance(raw_child_pid, bool)
            or raw_child_pid <= 0
            or rem_for_pid <= 0.0
        ):
            return None
        verified_fp = self._capture_owned_child_fingerprint(
            proc,
            vm_name=vm_name,
            deadline=deadline,
            max_attempts=3,
        )
        rem_after_fp = deadline - time.monotonic()
        if rem_after_fp <= 0.0:
            return verified_fp
        with contextlib.suppress(FabricError, OSError):
            self._update_sla_reservation_state(
                vm_name,
                expected_token=reservation_token,
                tart_home=tart_home,
                store_fs_id=store_fs_id,
                child_pid=raw_child_pid,
                child_fingerprint=verified_fp,
                lock_timeout=min(self._sla_lock_timeout, rem_after_fp),
            )
        return verified_fp

    def _pending_release_ledger_key(self) -> str:
        try:
            return str(self._sla_ledger_path.resolve())
        except OSError:
            return str(self._sla_ledger_path)

    def _add_pending_release_token(self, token: str) -> None:
        """Register ``token`` for idempotent retry completion if release outcome is inconclusive."""
        if not token:
            return
        ledger_key = self._pending_release_ledger_key()
        with self._state_lock:
            self._pending_release_tokens[token] = None
            while len(self._pending_release_tokens) > _MAX_TRACKED_BOOT_OPS:
                self._pending_release_tokens.pop(next(iter(self._pending_release_tokens)), None)
        with _PROCESS_PENDING_RELEASE_LOCK:
            _PROCESS_PENDING_RELEASE_TOKENS[(ledger_key, token)] = None
            while len(_PROCESS_PENDING_RELEASE_TOKENS) > _MAX_TRACKED_BOOT_OPS * 4:
                _PROCESS_PENDING_RELEASE_TOKENS.pop(
                    next(iter(_PROCESS_PENDING_RELEASE_TOKENS)), None
                )

    def _discard_pending_release_token(self, token: str | None) -> None:
        if not token:
            return
        ledger_key = self._pending_release_ledger_key()
        with self._state_lock:
            self._pending_release_tokens.pop(token, None)
        with _PROCESS_PENDING_RELEASE_LOCK:
            _PROCESS_PENDING_RELEASE_TOKENS.pop((ledger_key, token), None)

    def _finish_pending_release_tokens(
        self,
        active_reservations: dict[str, dict[str, Any]],
        *,
        known_stores: Sequence[str],
        mutated: bool,
    ) -> bool:
        """Complete handoff for durable & in-memory pending-release tokens under ``_sla_lock``.

        Scans ``<SIMBOX_HOME>/fabric/tart-pending-releases/*.json`` PLUS any in-memory pending
        tokens so even a genuinely fresh CLI process can drain an inconclusive handoff once I/O
        recovers. Persists ``tart-sla.json`` BEFORE unlinking marker files or clearing tokens.
        Never authorizes terminating a live child.
        """
        durable_tokens = self._load_durable_pending_release_markers()
        ledger_key = self._pending_release_ledger_key()
        with self._state_lock:
            pending_tokens = set(self._pending_release_tokens) | durable_tokens
        with _PROCESS_PENDING_RELEASE_LOCK:
            for lk, tok in _PROCESS_PENDING_RELEASE_TOKENS:
                if lk == ledger_key:
                    pending_tokens.add(tok)
        if not pending_tokens:
            return mutated
        matched_keys: list[str] = []
        matched_tokens: set[str] = set()
        for key, entry in list(active_reservations.items()):
            entry_tok = entry.get("token")
            if isinstance(entry_tok, str) and entry_tok in pending_tokens:
                matched_keys.append(key)
                matched_tokens.add(entry_tok)
        raw_tokens_on_disk = self._read_raw_sla_ledger_tokens()
        absent_from_active = pending_tokens - matched_tokens
        genuinely_absent_on_disk = absent_from_active - raw_tokens_on_disk
        filtered_but_on_disk = absent_from_active & raw_tokens_on_disk
        ledger_dir_durable = False
        if genuinely_absent_on_disk:
            # Readback visibility does NOT guarantee crash durability of a prior rename/unlink:
            # strictly fsync the ledger directory before unlinking orphaned markers from readback!
            ledger_dir_durable = self._confirm_sla_ledger_dir_durable()
            if ledger_dir_durable:
                for tok in genuinely_absent_on_disk:
                    if tok in durable_tokens:
                        self._remove_pending_release_marker(tok)
                    self._discard_pending_release_token(tok)
        if not matched_keys and not filtered_but_on_disk:
            return mutated
        for key in matched_keys:
            active_reservations.pop(key, None)
        # Persist reconciled ledger WITHOUT matched OR filtered-out tokens BEFORE retiring markers.
        self._save_sla_ledger(active_reservations, known_stores=known_stores)
        retire_after_save = matched_tokens | filtered_but_on_disk
        if genuinely_absent_on_disk and not ledger_dir_durable:
            retire_after_save |= genuinely_absent_on_disk
        for tok in retire_after_save:
            if tok in durable_tokens:
                self._remove_pending_release_marker(tok)
            self._discard_pending_release_token(tok)
        return False

    def _record_pending_failed_cleanup(
        self,
        token: str,
        *,
        vm_name: str,
        tart_home: Path,
        store_fs_id: tuple[int, int] | None,
        prior_state: str,
        proc: subprocess.Popen[bytes] | None,
        tart_bin: str | None,
    ) -> None:
        """Track an uncleaned failed boot handle for fenced retry once ledger I/O recovers."""
        if not token:
            return
        ledger_key = self._pending_release_ledger_key()
        with _PROCESS_PENDING_CLEANUP_LOCK:
            _PROCESS_PENDING_FAILED_CLEANUPS[(ledger_key, token)] = {
                "vm_name": vm_name,
                "tart_home": tart_home,
                "store_fs_id": store_fs_id,
                "prior_state": prior_state,
                "proc": proc,
                "tart_bin": tart_bin,
            }
            while len(_PROCESS_PENDING_FAILED_CLEANUPS) > _MAX_TRACKED_BOOT_OPS * 4:
                _PROCESS_PENDING_FAILED_CLEANUPS.pop(
                    next(iter(_PROCESS_PENDING_FAILED_CLEANUPS)), None
                )

    def _discard_pending_failed_cleanup(self, token: str | None) -> None:
        if not token:
            return
        ledger_key = self._pending_release_ledger_key()
        with _PROCESS_PENDING_CLEANUP_LOCK:
            _PROCESS_PENDING_FAILED_CLEANUPS.pop((ledger_key, token), None)

    def _get_pending_failed_cleanups_for_ledger(self) -> dict[str, dict[str, Any]]:
        ledger_key = self._pending_release_ledger_key()
        with _PROCESS_PENDING_CLEANUP_LOCK:
            return {
                tok: dict(info)
                for (lk, tok), info in _PROCESS_PENDING_FAILED_CLEANUPS.items()
                if lk == ledger_key
            }

    @staticmethod
    def _remaining_step_timeout(deadline: float | None, max_step_timeout: float) -> float | None:
        """Return bounded remaining timeout ``<= max_step_timeout``, or None if deadline elapsed."""
        if deadline is None:
            return max_step_timeout
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return None
        return min(max_step_timeout, rem)

    def _terminate_verified_child_pid_checked(
        self,
        *,
        child_pid: int | None,
        child_fingerprint: Mapping[str, Any] | None,
        vm_name: str,
        deadline: float | None,
        max_step_timeout: float,
    ) -> Literal["no_child", "already_gone", "terminated", "failed"]:
        """Verify and terminate ``child_pid`` across processes, distinguishing pre-signal exit.

        Never signals an unverified or reused PID:
        - ``"no_child"``: ``child_pid is None`` (no child recorded).
        - ``"already_gone"``: initial probe positively confirmed ``"dead"`` or ``"mismatch"``
          with zero signals sent.
        - ``"terminated"``: initial probe matched, and our child exited after SIGTERM/SIGKILL.
        - ``"failed"``: inconclusive/missing fingerprint, deadline elapsed, or kill failed.
        """
        if child_pid is None:
            return "no_child"
        if child_pid == os.getpid():
            return "failed"
        step_timeout = self._remaining_step_timeout(deadline, max_step_timeout)
        if step_timeout is None:
            return "failed"
        verdict = _verify_process_fingerprint(
            child_pid,
            child_fingerprint,
            vm_name=vm_name,
            timeout=min(2.0, step_timeout),
        )
        if verdict in ("dead", "mismatch"):
            return "already_gone"
        if verdict != "match":
            return "failed"
        if self._remaining_step_timeout(deadline, max_step_timeout) is None:
            return "failed"
        try:
            os.kill(child_pid, signal.SIGTERM)
        except ProcessLookupError:
            return "already_gone"
        except OSError:
            return "failed"

        rem_after_term = self._remaining_step_timeout(deadline, min(2.0, max_step_timeout))
        if rem_after_term is None:
            return "failed"
        term_deadline = time.monotonic() + rem_after_term
        while True:
            rem_probe = self._remaining_step_timeout(deadline, min(2.0, max_step_timeout))
            if rem_probe is None:
                return "failed"
            verdict = _verify_process_fingerprint(
                child_pid,
                child_fingerprint,
                vm_name=vm_name,
                timeout=rem_probe,
            )
            if verdict in ("dead", "mismatch"):
                return "terminated"
            if verdict != "match":
                return "failed"
            rem_wait = term_deadline - time.monotonic()
            if rem_wait <= 0.0:
                break
            time.sleep(min(self._poll_interval, rem_wait))

        # Re-verify exact fingerprint immediately before SIGKILL (zero PID-reuse TOCTOU!).
        kill_probe = self._remaining_step_timeout(deadline, min(2.0, max_step_timeout))
        if kill_probe is None:
            return "failed"
        verdict = _verify_process_fingerprint(
            child_pid,
            child_fingerprint,
            vm_name=vm_name,
            timeout=kill_probe,
        )
        if verdict in ("dead", "mismatch"):
            return "terminated"
        if verdict != "match":
            return "failed"
        if self._remaining_step_timeout(deadline, max_step_timeout) is None:
            return "failed"
        try:
            os.kill(child_pid, signal.SIGKILL)
        except ProcessLookupError:
            return "terminated"
        except OSError:
            return "failed"

        rem_after_kill = self._remaining_step_timeout(deadline, min(2.0, max_step_timeout))
        if rem_after_kill is None:
            return "failed"
        kill_deadline = time.monotonic() + rem_after_kill
        while True:
            rem_probe = self._remaining_step_timeout(deadline, min(2.0, max_step_timeout))
            if rem_probe is None:
                return "failed"
            verdict = _verify_process_fingerprint(
                child_pid,
                child_fingerprint,
                vm_name=vm_name,
                timeout=rem_probe,
            )
            if verdict in ("dead", "mismatch"):
                return "terminated"
            if verdict != "match":
                return "failed"
            rem_wait = kill_deadline - time.monotonic()
            if rem_wait <= 0.0:
                return "failed"
            time.sleep(min(self._poll_interval, rem_wait))

    def _terminate_verified_child_pid(
        self,
        *,
        child_pid: int | None,
        child_fingerprint: Mapping[str, Any] | None,
        vm_name: str,
        deadline: float | None,
        max_step_timeout: float,
    ) -> bool:
        """Terminate ``child_pid`` across processes ONLY after positive fingerprint verification."""
        return (
            self._terminate_verified_child_pid_checked(
                child_pid=child_pid,
                child_fingerprint=child_fingerprint,
                vm_name=vm_name,
                deadline=deadline,
                max_step_timeout=max_step_timeout,
            )
            != "failed"
        )

    def _execute_fenced_recovery_cleanup(
        self,
        *,
        tart_bin: str | None,
        vm_name: str,
        tart_home: Path,
        store_fs_id: tuple[int, int] | None,
        prior_state: str,
        proc: subprocess.Popen[bytes] | None,
        child_pid: int | None,
        child_fingerprint: Mapping[str, Any] | None,
        deadline: float | None,
        max_step_timeout: float,
        past_startup_expiry: bool = False,
        observed_store_vms_out: _StoreObservationMap | None = None,
    ) -> bool:
        """Stop/reap a confirmed-owned failed boot under an already-held rollback fence.

        NEVER uses name-based ``tart stop`` (even when ``prior_state == "stopped"``) because a
        concurrent ``suspend_device()`` can finish between ``tart list`` and ``tart stop`` and
        ``tart stop`` would destroy the saved suspended session. Terminates ONLY the owned
        ``proc`` handle (in-process) or a fingerprint-verified ``tart run ... <vm_name>`` child
        PID (cross-process), recomputing remaining ``deadline`` budget before EVERY step.
        If our failed child is ALREADY positively confirmed gone (zero signals sent) and
        ``past_startup_expiry`` is True while ``live_vm["running"]`` is True (an external
        replacement now owns the VM), retires ONLY our old token without signaling the replacement.
        """
        _ = prior_state  # Deferred rollback never calls name-based `tart stop` regardless of state.
        suspend_fd: int | None = None
        try:
            suspend_fd = self._try_acquire_vm_suspend_lock_nb(
                tart_home,
                vm_name,
                store_fs_id=store_fs_id,
            )
        except FabricError:
            return False
        if suspend_fd is None:
            return False

        try:
            obs_key = _store_observation_key(tart_home, store_fs_id)

            def _invalidate_vm_observation() -> None:
                if observed_store_vms_out is not None:
                    prev_vms, prev_inv = observed_store_vms_out.get(obs_key, (None, set()))
                    prev_inv.add(vm_name)
                    observed_store_vms_out[obs_key] = (prev_vms, prev_inv)

            try:
                self._verify_admitted_store_available(tart_home, store_fs_id)
            except _TartBootFailure:
                if (
                    self._has_vm_suspend_pending(tart_home, vm_name, store_fs_id=store_fs_id)
                    is not False
                ):
                    return False
                if proc is not None:
                    if proc.poll() is not None:
                        return True
                    _invalidate_vm_observation()
                    return self._terminate_spawned_proc(proc, deadline=deadline)
                if child_pid is None:
                    return False
                child_status = self._terminate_verified_child_pid_checked(
                    child_pid=child_pid,
                    child_fingerprint=child_fingerprint,
                    vm_name=vm_name,
                    deadline=deadline,
                    max_step_timeout=max_step_timeout,
                )
                if child_status != "already_gone":
                    _invalidate_vm_observation()
                return child_status != "failed"

            if not tart_bin:
                return False

            pre_timeout = self._remaining_step_timeout(deadline, max_step_timeout)
            if pre_timeout is None:
                return False
            try:
                pre_vms = self._list_local_vms(tart_bin, timeout=pre_timeout, tart_home=tart_home)
                self._verify_admitted_store_available(tart_home, store_fs_id)
            except (_TartBootFailure, FabricError, OSError):
                return False
            if observed_store_vms_out is not None:
                prev_inv = (
                    set(observed_store_vms_out[obs_key][1])
                    if obs_key in observed_store_vms_out
                    else set()
                )
                prev_inv.discard(vm_name)
                observed_store_vms_out[obs_key] = (pre_vms, prev_inv)
            live_vm = next((entry for entry in pre_vms if entry["name"] == vm_name), None)

            def _confirm_vm_not_running_post_action() -> bool:
                if self._remaining_step_timeout(deadline, max_step_timeout) is None:
                    return False
                try:
                    self._verify_admitted_store_available(tart_home, store_fs_id)
                    confirm_timeout = self._remaining_step_timeout(deadline, max_step_timeout)
                    if confirm_timeout is None:
                        return False
                    vms = self._list_local_vms(
                        tart_bin, timeout=confirm_timeout, tart_home=tart_home
                    )
                    self._verify_admitted_store_available(tart_home, store_fs_id)
                    if observed_store_vms_out is not None:
                        prev_inv = (
                            set(observed_store_vms_out[obs_key][1])
                            if obs_key in observed_store_vms_out
                            else set()
                        )
                        prev_inv.discard(vm_name)
                        observed_store_vms_out[obs_key] = (vms, prev_inv)
                    vm = next((entry for entry in vms if entry["name"] == vm_name), None)
                    return vm is None or vm["running"] is False
                except (_TartBootFailure, FabricError, OSError):
                    return False

            # If VM is absent or already not running (stopped or suspended): clear any stale
            # pending-suspend marker cleanly, then reap/verify owned child only (never `tart stop`).
            # If recovery does NOT act on a live child, preserve the stopped `pre_vms` observation;
            # if recovery DOES act on a live child (or fails to confirm it gone), invalidate the
            # pre-action observation and require a verified post-action listing before confirming.
            if live_vm is None or live_vm["running"] is False:
                with contextlib.suppress(FabricError, OSError):
                    self._clear_vm_suspend_pending(tart_home, vm_name, store_fs_id=store_fs_id)
                if proc is not None:
                    if proc.poll() is not None:
                        return True
                    if (
                        live_vm is not None
                        and str(live_vm.get("state", "")).lower() == "suspended"
                        and self._wait_for_clean_proc_exit(
                            proc,
                            deadline=deadline,
                            max_wait=0.25,
                        )
                    ):
                        return True
                    _invalidate_vm_observation()
                    if not self._terminate_spawned_proc(proc, deadline=deadline):
                        return False
                    return _confirm_vm_not_running_post_action()
                child_status = self._terminate_verified_child_pid_checked(
                    child_pid=child_pid,
                    child_fingerprint=child_fingerprint,
                    vm_name=vm_name,
                    deadline=deadline,
                    max_step_timeout=max_step_timeout,
                )
                if child_status in ("no_child", "already_gone"):
                    return True
                _invalidate_vm_observation()
                if child_status != "terminated":
                    return False
                return _confirm_vm_not_running_post_action()

            # VM is still running: refuse to signal while a pending-suspend save is in flight
            # (or if the marker cannot be inspected cleanly -> fail closed, keep retry record).
            if (
                self._has_vm_suspend_pending(tart_home, vm_name, store_fs_id=store_fs_id)
                is not False
            ):
                return False

            # VM is currently running and no suspend is in flight: terminate ONLY our owned child
            # handle or fingerprint-verified child PID (never name-based `tart stop`!). If our
            # failed child was ALREADY positively confirmed gone BEFORE any signal AND past startup
            # expiry, an external replacement now owns the VM -> retire ONLY our old token!
            if proc is not None:
                if proc.poll() is not None:
                    if past_startup_expiry:
                        return True
                    proc_reaped = True
                else:
                    _invalidate_vm_observation()
                    proc_reaped = self._terminate_spawned_proc(proc, deadline=deadline)
            else:
                if child_pid is None:
                    return False
                child_status = self._terminate_verified_child_pid_checked(
                    child_pid=child_pid,
                    child_fingerprint=child_fingerprint,
                    vm_name=vm_name,
                    deadline=deadline,
                    max_step_timeout=max_step_timeout,
                )
                if child_status == "already_gone" and past_startup_expiry:
                    return True
                if child_status != "already_gone":
                    _invalidate_vm_observation()
                proc_reaped = child_status in ("already_gone", "terminated")
            if not proc_reaped:
                return False
            return _confirm_vm_not_running_post_action()
        finally:
            self._release_vm_suspend_lock(suspend_fd)

    def _recover_pending_failed_cleanups(
        self,
        active_reservations: dict[str, dict[str, Any]],
        *,
        known_stores: Sequence[str],
        mutated: bool,
        tart_bin: str | None = None,
        deadline: float | None = None,
        now: float | None = None,
        observed_store_vms_out: _StoreObservationMap | None = None,
    ) -> bool:
        """Complete fenced cleanup for failed boots whose ownership read failed transiently.

        Caller MUST hold :meth:`_sla_lock`. Runs ONLY for reservations whose exact token is
        still present in ``active_reservations`` AND that have NO durable handoff marker
        (``<token>.json``), under a non-blocking per-VM kernel rollback fence. Never hands off
        a failed boot as ``already_running`` and never touches adopted/published VMs.
        """
        in_proc = self._get_pending_failed_cleanups_for_ledger()
        has_persisted_retry = any(
            entry.get("cleanup_retry_needed") is True for entry in active_reservations.values()
        )
        if not in_proc and not has_persisted_retry:
            return mutated

        active_tokens = {
            tok
            for entry in active_reservations.values()
            if isinstance((tok := entry.get("token")), str) and tok
        }
        for stale_tok in set(in_proc) - active_tokens:
            # Reservation expired/published/adopted while ledger was down: discard WITHOUT
            # touching any VM or terminating a potentially adopted child!
            self._discard_pending_failed_cleanup(stale_tok)
            in_proc.pop(stale_tok, None)

        eff_now = time.time() if now is None else now
        max_step_timeout = min(self._tart_timeout, _DEFAULT_STOP_CONFIRM_TIMEOUT)
        recovered_tokens: list[str] = []
        for res_key, entry in list(active_reservations.items()):
            tok = entry.get("token")
            if not isinstance(tok, str) or not tok:
                continue
            tracked = in_proc.get(tok)
            if tracked is None and entry.get("cleanup_retry_needed") is not True:
                continue
            marker_path = self._pending_release_marker_path(tok)
            marker_presence = _lstat_presence(marker_path) if marker_path is not None else False
            if marker_presence is True:
                # Confirmed durable handoff marker exists: NEVER stop; drop pending recovery.
                self._discard_pending_failed_cleanup(tok)
                continue
            if marker_presence is None:
                # Transient error inspecting marker: defer without touching VM or discarding token.
                continue
            if self._remaining_step_timeout(deadline, max_step_timeout) is None:
                break

            cand_vm_name = str(tracked["vm_name"]) if tracked is not None else str(entry["vm_name"])
            if tracked is not None:
                cand_home: Path = tracked["tart_home"]
                cand_fs_id: tuple[int, int] | None = tracked["store_fs_id"]
                cand_prior_state = str(tracked["prior_state"])
                cand_proc: subprocess.Popen[bytes] | None = tracked["proc"]
                cand_tart_bin = tart_bin or tracked.get("tart_bin") or shutil.which("tart")
            else:
                raw_home = entry.get("tart_home")
                try:
                    cand_home = (
                        Path(raw_home) if isinstance(raw_home, str) else self._resolved_tart_home()
                    )
                except FabricError:
                    continue
                raw_dev = entry.get("store_dev")
                raw_ino = entry.get("store_ino")
                cand_fs_id = (
                    (int(raw_dev), int(raw_ino))
                    if isinstance(raw_dev, int)
                    and not isinstance(raw_dev, bool)
                    and isinstance(raw_ino, int)
                    and not isinstance(raw_ino, bool)
                    else _stat_store_fs_identity(cand_home)
                )
                cand_prior_state = str(entry.get("prior_state") or "unknown")
                cand_proc = None
                cand_tart_bin = tart_bin or shutil.which("tart")

            fence_fd: int | None = None
            try:
                fence_fd = self._try_acquire_vm_rollback_fence(
                    cand_home,
                    cand_vm_name,
                    store_fs_id=cand_fs_id,
                )
            except FabricError:
                continue
            if fence_fd is None:
                continue
            try:
                if self._remaining_step_timeout(deadline, max_step_timeout) is None:
                    break
                raw_cpid = entry.get("child_pid")
                cand_child_pid = (
                    raw_cpid
                    if isinstance(raw_cpid, int) and not isinstance(raw_cpid, bool) and raw_cpid > 0
                    else None
                )
                raw_fp = entry.get("child_fingerprint")
                cand_child_fp = raw_fp if isinstance(raw_fp, Mapping) else None
                raw_exp = entry.get("expires_at")
                past_startup_expiry = (
                    isinstance(raw_exp, (int, float))
                    and not isinstance(raw_exp, bool)
                    and math.isfinite(float(raw_exp))
                    and float(raw_exp) <= eff_now
                )
                cleaned = self._execute_fenced_recovery_cleanup(
                    tart_bin=cand_tart_bin,
                    vm_name=cand_vm_name,
                    tart_home=cand_home,
                    store_fs_id=cand_fs_id,
                    prior_state=cand_prior_state,
                    proc=cand_proc,
                    child_pid=cand_child_pid,
                    child_fingerprint=cand_child_fp,
                    deadline=deadline,
                    max_step_timeout=max_step_timeout,
                    past_startup_expiry=past_startup_expiry,
                    observed_store_vms_out=observed_store_vms_out,
                )
                if cleaned:
                    active_reservations.pop(res_key, None)
                    recovered_tokens.append(tok)
            finally:
                self._release_vm_rollback_fence(fence_fd)

        if recovered_tokens:
            # Persist `tart-sla.json` BEFORE discarding in-process tracking so a transient
            # ledger save error stays retryable on the next boot/reconcile!
            self._save_sla_ledger(active_reservations, known_stores=known_stores)
            for tok in recovered_tokens:
                self._discard_pending_failed_cleanup(tok)
            return False
        return mutated

    def _classify_boot_error_release_state(
        self,
        *,
        vm_name: str,
        exc: Exception,
        release_attempted: bool,
        reservation_held: bool,
        reservation_token: str | None,
        tart_home: Path,
        store_fs_id: tuple[int, int] | None,
        rollback_fence_holder: list[int] | None = None,
    ) -> tuple[bool, bool, bool, _ReleaseOutcome | None, bool]:
        """Return ``(still_held, allow_finally, stop_veto, outcome, ownership_confirmed)``.

        Never trusts local ``reservation_held`` alone once release was attempted: always verifies
        under ``_sla_lock`` that ``reservation_token`` is still in ``tart-sla.json`` and no
        durable handoff marker exists, and acquires the kernel ``flock`` rollback fence BEFORE
        permitting rollback or child termination.
        """
        if not release_attempted:
            return reservation_held, True, False, None, False
        if isinstance(exc, _TartInconclusiveReleaseError):
            self._ensure_pending_release_marker_best_effort(
                reservation_token,
                vm_name=vm_name,
                tart_home=tart_home,
                store_fs_id=store_fs_id,
                handoff_stage="step_a_commit",
            )
            return False, False, True, "inconclusive", False
        if not reservation_held:
            return False, False, True, "published", False
        if reservation_token is None:
            return False, False, True, "inconclusive", False
        outcome = self._inspect_sla_reservation_state(
            vm_name,
            expected_token=reservation_token,
            tart_home=tart_home,
            store_fs_id=store_fs_id,
            extend_lease_for_cleanup=True,
            rollback_fence_holder=rollback_fence_holder,
        )
        if outcome == "confirmed_not_published":
            return True, True, False, outcome, True
        if outcome == "published":
            return False, False, True, outcome, False
        # Ownership readback was inconclusive (e.g., double lock timeout before Step A or
        # transient readback error): we have irrevocably committed NOT to roll back or kill
        # the child (`published_live=True, do_cleanup=False, allow_finally_finalize=False`),
        # so publish a token-scoped durable recovery marker so a fresh CLI process can drain
        # this exact token under `_sla_lock` once contention or I/O clears.
        self._ensure_pending_release_marker_best_effort(
            reservation_token,
            vm_name=vm_name,
            tart_home=tart_home,
            store_fs_id=store_fs_id,
            handoff_stage="pre_step_a_readback_inconclusive",
        )
        return False, False, True, outcome, False

    def _resolve_interrupted_release_state(
        self,
        *,
        vm_name: str,
        release_attempted: bool,
        reservation_held: bool,
        reservation_token: str | None,
        tart_home: Path,
        store_fs_id: tuple[int, int] | None,
        rollback_fence_holder: list[int] | None = None,
    ) -> tuple[bool, bool, bool, _ReleaseOutcome | None, bool]:
        """Return ``(still_held, allow_finally, stop_veto, outcome, ownership_confirmed)``.

        The rollback stop veto (``published_live=True``) is independent of original child
        liveness: once our reservation is removed, a handoff marker exists, or readback is
        inconclusive, another boot may adopt or start the same VM name, so ordinary rollback
        is permitted ONLY on ``"confirmed_not_published"``.
        """
        if not release_attempted:
            return reservation_held, True, False, None, False
        outcome: _ReleaseOutcome
        if not reservation_held:
            outcome = "published"
        elif reservation_token is None:
            outcome = "inconclusive"
        else:
            outcome = self._inspect_sla_reservation_state(
                vm_name,
                expected_token=reservation_token,
                tart_home=tart_home,
                store_fs_id=store_fs_id,
                extend_lease_for_cleanup=True,
                rollback_fence_holder=rollback_fence_holder,
            )
        if outcome == "confirmed_not_published":
            return reservation_held, True, False, outcome, True
        if outcome == "published":
            return False, False, True, outcome, False
        self._ensure_pending_release_marker_best_effort(
            reservation_token,
            vm_name=vm_name,
            tart_home=tart_home,
            store_fs_id=store_fs_id,
            handoff_stage="interrupted_readback_inconclusive",
        )
        return False, False, True, outcome, False

    def _build_boot_success_result(
        self,
        *,
        boot_op_id: str,
        clean_name: str,
        validated_ip: str,
        prior_state: str,
        suspendable: bool,
        proc: subprocess.Popen[bytes],
        log_path: Path,
        started: float,
        release_sync_warning: str | None,
    ) -> DriverActionResult:
        """Finalize boot transition state and construct the ``ok=True`` boot result."""
        transition = "woken" if prior_state == "suspended" else "started"
        self._update_boot_transition(
            boot_op_id,
            prior_state=prior_state,
            did_transition=True,
            partial_boot=False,
            attempted=True,
            cleanup_attempted=False,
            cleanup_succeeded=None,
            preserve_saved_state=False,
            published_live=False,
            release_outcome="published",
        )
        result_data: dict[str, Any] = {
            "boot_op_id": boot_op_id,
            "boot_transition": self._snapshot_boot_transition(boot_op_id),
            "device_id": clean_name,
            "ip": validated_ip,
            "guest_exec_ready": False,
            "guest_exec_warning": (
                "tart ip confirms a VM network lease only, not guest SSH or command "
                "execution readiness."
            ),
            "prior_state": prior_state,
            "state": "running",
            "running": True,
            "lifecycle_transition": transition,
            "did_transition": True,
            "partial_boot": False,
            "preserve_saved_state": False,
            "published_live": False,
            "release_outcome": "published",
            "suspendable": suspendable,
            "pid": proc.pid,
            "log_path": str(log_path),
        }
        if release_sync_warning:
            result_data["release_sync_warning"] = sanitize_warning(release_sync_warning)
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="boot-device",
            device=clean_name,
            detail=(
                f"Booted Tart VM {clean_name!r} (ip={validated_ip}; VM network lease "
                "acquired; guest SSH/execution readiness is not yet verified)"
            ),
            duration_ms=self._duration_ms(started),
            data=result_data,
        )

    def _build_boot_failure_result(
        self,
        *,
        boot_op_id: str,
        clean_name: str,
        exc: Exception,
        prior_state: str,
        spawned: bool,
        do_cleanup: bool,
        partial_boot: bool,
        cleanup_ok: bool | None,
        preserve_saved_state: bool,
        published_live: bool,
        release_outcome: _ReleaseOutcome | None,
        log_path: Path | None,
        started: float,
    ) -> DriverActionResult:
        """Finalize boot transition state and construct the ``ok=False`` boot result."""
        self._update_boot_transition(
            boot_op_id,
            prior_state=prior_state,
            did_transition=spawned,
            partial_boot=partial_boot,
            attempted=spawned,
            cleanup_attempted=do_cleanup,
            cleanup_succeeded=cleanup_ok,
            preserve_saved_state=preserve_saved_state,
            published_live=published_live,
            release_outcome=release_outcome,
        )
        lifecycle = (
            "published_unconfirmed"
            if (published_live and not partial_boot)
            else ("partial_boot" if spawned else "noop")
        )
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="boot-device",
            device=clean_name,
            detail=sanitize_detail(str(exc)),
            duration_ms=self._duration_ms(started),
            data={
                "boot_op_id": boot_op_id,
                "boot_transition": self._snapshot_boot_transition(boot_op_id),
                "device_id": clean_name,
                "error_type": type(exc).__name__,
                "prior_state": prior_state,
                "lifecycle_transition": lifecycle,
                "did_transition": spawned,
                "partial_boot": partial_boot,
                "cleanup_attempted": do_cleanup,
                "cleanup_succeeded": cleanup_ok,
                "preserve_saved_state": preserve_saved_state,
                "published_live": published_live,
                "release_outcome": release_outcome,
                "guest_exec_ready": False,
                "log_path": str(log_path) if log_path is not None else None,
            },
        )

    def _finalize_failed_boot_reservation(
        self,
        *,
        tart_bin: str,
        vm_name: str,
        proc: subprocess.Popen[bytes] | None,
        spawned: bool,
        cleanup_ok: bool | None,
        reservation_token: str,
        admitted_tart_home: Path,
        admitted_store_fs_id: tuple[int, int] | None,
        prior_state: str = "stopped",
        child_fingerprint: Mapping[str, Any] | None = None,
        cleanup_ownership_unverified: bool = False,
        cleanup_retry_eligible: bool = False,
        rollback_fence_holder: list[int] | None = None,
    ) -> None:
        """Interruption-safe finalization of our SLA reservation after failed/interrupted boot.

        - If ``tart run`` was never spawned OR cleanup positively succeeded: releases ONLY
          ``reservation_token`` for ``admitted_tart_home``.
        - If ``cleanup_ownership_unverified`` is True (transient ownership-read ``OSError``
          or marker-inspection ``EIO`` during cleanup): re-attempts fenced cleanup ONCE if
          ledger I/O already recovered; if still unable to finish, records a pending
          failed-cleanup entry (and marks ``cleanup_retry_needed=True`` when writable) so the
          next boot or reconciliation completes fenced cleanup once I/O returns.
        - If ``cleanup_retry_eligible`` is True (e.g., ``KeyboardInterrupt`` interrupted real
          fenced cleanup mid-``tart stop`` or ``tart stop`` transiently failed while owning
          the token): schedules deferred fenced cleanup (``cleanup_retry_needed=True`` +
          in-process tracking) without synchronously re-running ``tart stop`` on Ctrl-C.
        - Otherwise retains the reservation marked ``cleanup_interrupted=True`` with
          ``child_pid`` until ``child_pid`` exits.
        """
        if not spawned or cleanup_ok is True:
            self._discard_pending_failed_cleanup(reservation_token)
            self._release_sla_reservation(
                vm_name,
                expected_token=reservation_token,
                tart_home=admitted_tart_home,
                store_fs_id=admitted_store_fs_id,
            )
            return

        retry_needed = False
        if (
            cleanup_ownership_unverified
            and cleanup_ok is False
            and proc is not None
            and proc.poll() is None
        ):
            retry_read_failed: list[bool] = []
            retry_stop_veto: list[bool] = []
            recovered_ok = self._cleanup_failed_boot(
                tart_bin,
                vm_name,
                proc,
                prior_state=prior_state,
                running_confirmed=True,
                reservation_token=reservation_token,
                tart_home=admitted_tart_home,
                store_fs_id=admitted_store_fs_id,
                ownership_confirmed=False,
                rollback_fence_holder=rollback_fence_holder,
                stop_veto_out=retry_stop_veto,
                ownership_read_failed_out=retry_read_failed,
            )
            if recovered_ok:
                try:
                    self._release_sla_reservation(
                        vm_name,
                        expected_token=reservation_token,
                        tart_home=admitted_tart_home,
                        store_fs_id=admitted_store_fs_id,
                    )
                except (FabricError, OSError):
                    self._record_pending_failed_cleanup(
                        reservation_token,
                        vm_name=vm_name,
                        tart_home=admitted_tart_home,
                        store_fs_id=admitted_store_fs_id,
                        prior_state=prior_state,
                        proc=proc,
                        tart_bin=tart_bin,
                    )
                    raise
                self._discard_pending_failed_cleanup(reservation_token)
                return
            if retry_stop_veto and not retry_read_failed:
                # Ownership was positively confirmed lost (adopted/replaced/handoff marker) or
                # store swapped: never register deferred cleanup or touch the VM.
                self._discard_pending_failed_cleanup(reservation_token)
                return
            retry_needed = True
            # Record in-process recovery BEFORE any fallible ledger update so even if ledger
            # I/O stays broken through `finally:`, the next boot/reconcile cleans it up!
            self._record_pending_failed_cleanup(
                reservation_token,
                vm_name=vm_name,
                tart_home=admitted_tart_home,
                store_fs_id=admitted_store_fs_id,
                prior_state=prior_state,
                proc=proc,
                tart_bin=tart_bin,
            )
        elif cleanup_retry_eligible:
            retry_needed = True
            self._record_pending_failed_cleanup(
                reservation_token,
                vm_name=vm_name,
                tart_home=admitted_tart_home,
                store_fs_id=admitted_store_fs_id,
                prior_state=prior_state,
                proc=proc,
                tart_bin=tart_bin,
            )

        child_exited = proc is not None and proc.poll() is not None
        vm_confirmed_not_running = False
        if child_exited:
            try:
                self._verify_admitted_store_available(admitted_tart_home, admitted_store_fs_id)
                vms = self._list_local_vms(
                    tart_bin,
                    timeout=min(self._tart_timeout, _DEFAULT_STOP_CONFIRM_TIMEOUT),
                    tart_home=admitted_tart_home,
                )
                vm = next((entry for entry in vms if entry["name"] == vm_name), None)
                vm_confirmed_not_running = vm is None or vm["running"] is False
            except (_TartBootFailure, FabricError, OSError):
                vm_confirmed_not_running = False

        if child_exited and vm_confirmed_not_running:
            self._discard_pending_failed_cleanup(reservation_token)
            self._release_sla_reservation(
                vm_name,
                expected_token=reservation_token,
                tart_home=admitted_tart_home,
                store_fs_id=admitted_store_fs_id,
            )
            return

        if proc is not None and not child_exited:
            with self._state_lock:
                self._unreaped_procs.append(proc)
                if len(self._unreaped_procs) > _MAX_TRACKED_BOOT_OPS:
                    self._unreaped_procs = self._unreaped_procs[-_MAX_TRACKED_BOOT_OPS:]
        raw_pid = getattr(proc, "pid", None) if proc is not None else None
        child_pid = (
            raw_pid
            if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid > 0
            else None
        )
        # If spawn-time fingerprint capture failed transiently while our original `proc` handle
        # is still alive and un-reaped, make one bounded retry before persisting the reservation
        # so cross-process recovery can verify and terminate the stalled child safely.
        if child_fingerprint is None and proc is not None and not child_exited:
            child_fingerprint = self._capture_owned_child_fingerprint(
                proc,
                vm_name=vm_name,
                deadline=time.monotonic() + min(self._tart_timeout, 2.0),
                max_attempts=2,
            )
        self._update_sla_reservation_state(
            vm_name,
            expected_token=reservation_token,
            tart_home=admitted_tart_home,
            store_fs_id=admitted_store_fs_id,
            child_pid=child_pid,
            child_fingerprint=child_fingerprint,
            cleanup_interrupted=True,
            cleanup_retry_needed=True if retry_needed else None,
            rolling_back=False,
        )

    def _reap_finished_children(self) -> None:
        """Poll any previously unreaped child handles so exited children do not stay zombies."""
        with self._state_lock:
            if not self._unreaped_procs:
                return
            remaining: list[subprocess.Popen[bytes]] = []
            for child in self._unreaped_procs:
                try:
                    if child.poll() is None:
                        remaining.append(child)
                except OSError:
                    continue
            self._unreaped_procs = remaining

    def _reconcile_stale_sla_reservations(
        self,
        *,
        tart_bin: str | None = None,
        deadline: float | None = None,
        observed_store_vms_out: _StoreObservationMap | None = None,
    ) -> None:
        """Prune dead-PID, expired, pending handoff, or deferred failed-cleanup reservations."""
        if _lstat_presence(self._sla_ledger_path) is False:
            return
        lock_timeout: float | None = None
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                return
            lock_timeout = min(self._sla_lock_timeout, rem)
        with self._sla_lock(timeout=lock_timeout):
            now = time.time()
            active, known_stores, mutated = self._load_and_reconcile_sla_ledger(now=now)
            mutated = self._finish_pending_release_tokens(
                active,
                known_stores=known_stores,
                mutated=mutated,
            )
            mutated = self._recover_pending_failed_cleanups(
                active,
                known_stores=known_stores,
                mutated=mutated,
                tart_bin=tart_bin,
                deadline=deadline,
                now=now,
                observed_store_vms_out=observed_store_vms_out,
            )
            if mutated:
                self._save_sla_ledger(active, known_stores=known_stores)

    def _open_vm_log_fd(self, vm_name: str) -> tuple[int, Path]:
        """Open private ``0o600`` log file under ``SIMBOX_HOME/tart/logs/<vm_name>.log``."""
        tart_dir = self.paths.home / "tart"
        _ensure_private_directory(tart_dir)
        logs_dir = self._tart_logs_dir
        _ensure_private_directory(logs_dir)

        log_path = logs_dir / f"{vm_name}.log"
        flags = (
            os.O_CREAT
            | os.O_WRONLY
            | os.O_APPEND
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = -1
        try:
            fd = os.open(log_path, flags, 0o600)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise FabricError(f"Refusing non-regular Tart VM log file: {log_path}")
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)
            return fd, log_path
        except OSError as exc:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
            raise FabricError(f"Failed to open Tart VM log file {log_path}: {exc}") from exc
        except BaseException:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
            raise

    def _terminate_spawned_proc(
        self,
        proc: subprocess.Popen[bytes],
        *,
        deadline: float | None = None,
    ) -> bool:
        """Terminate/kill a detached ``tart run`` process group and reap ``proc``."""
        if proc.poll() is not None:
            return True
        if deadline is not None and self._remaining_step_timeout(deadline, 2.0) is None:
            return False
        pid = getattr(proc, "pid", None)
        can_signal_pg = False
        if (
            isinstance(proc, subprocess.Popen)
            and isinstance(pid, int)
            and not isinstance(pid, bool)
            and pid > 1
            and pid != os.getpid()
        ):
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                can_signal_pg = os.getpgid(pid) == pid and pid != os.getpgrp()
        if can_signal_pg and isinstance(pid, int):
            if deadline is not None and self._remaining_step_timeout(deadline, 2.0) is None:
                return proc.poll() is not None
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(pid, signal.SIGTERM)
        if deadline is not None and self._remaining_step_timeout(deadline, 2.0) is None:
            return proc.poll() is not None
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            proc.terminate()
        term_wait = self._remaining_step_timeout(deadline, 2.0)
        if term_wait is None:
            return proc.poll() is not None
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=term_wait)
        if proc.poll() is None:
            if can_signal_pg and isinstance(pid, int):
                if deadline is not None and self._remaining_step_timeout(deadline, 2.0) is None:
                    return proc.poll() is not None
                with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                    os.killpg(pid, signal.SIGKILL)
            if deadline is not None and self._remaining_step_timeout(deadline, 2.0) is None:
                return proc.poll() is not None
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                proc.kill()
            kill_wait = self._remaining_step_timeout(deadline, 2.0)
            if kill_wait is None:
                return proc.poll() is not None
            with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                proc.wait(timeout=kill_wait)
        return proc.poll() is not None

    def _wait_for_clean_proc_exit(
        self,
        proc: subprocess.Popen[bytes] | None,
        *,
        deadline: float | None,
        max_wait: float = 2.0,
    ) -> bool:
        """Wait for ``proc`` to exit cleanly without sending ``SIGTERM`` or ``SIGKILL``."""
        if proc is None or proc.poll() is not None:
            return True
        wait_timeout = self._remaining_step_timeout(deadline, max_wait)
        if wait_timeout is None:
            return proc.poll() is not None
        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
            proc.wait(timeout=wait_timeout)
        return proc.poll() is not None

    def _wait_for_pending_suspend_save(
        self,
        *,
        tart_bin: str,
        vm_name: str,
        tart_home: Path,
        store_fs_id: tuple[int, int] | None,
        proc: subprocess.Popen[bytes] | None,
        deadline: float,
        max_step_timeout: float,
    ) -> bool:
        """Poll until an in-flight suspend save confirms ``Running: false`` without signaling.

        Caller MUST hold ``tart-suspend.lock``. Leaves ``suspend_pending`` on disk if ``deadline``
        expires while the VM is still running or if the captured store changes identity; clears
        ``suspend_pending`` and waits cleanly for ``proc`` once ``Running: false`` is observed
        on the verified store.
        """
        marker_path = self._vm_suspend_pending_path(tart_home, vm_name, store_fs_id=store_fs_id)
        while True:
            if self._remaining_step_timeout(deadline, max_step_timeout) is None:
                return False
            try:
                self._verify_admitted_store_available(tart_home, store_fs_id)
                step_timeout = self._remaining_step_timeout(deadline, max_step_timeout)
                if step_timeout is None:
                    return False
                vms = self._list_local_vms(
                    tart_bin,
                    timeout=step_timeout,
                    tart_home=tart_home,
                )
                self._verify_admitted_store_available(tart_home, store_fs_id)
            except (_TartBootFailure, FabricError, OSError):
                return False
            vm = next((entry for entry in vms if entry["name"] == vm_name), None)
            if vm is None or vm["running"] is False:
                with contextlib.suppress(FabricError, OSError):
                    self._clear_vm_suspend_pending(tart_home, vm_name, store_fs_id=store_fs_id)
                _clear_suspend_accepted_unpersisted(marker_path)
                return self._wait_for_clean_proc_exit(proc, deadline=deadline)
            rem_after = deadline - time.monotonic()
            if rem_after <= 0.0:
                return False
            time.sleep(min(self._poll_interval, rem_after))

    def _terminate_unowned_proc_under_suspend_guard(
        self,
        *,
        tart_bin: str,
        vm_name: str,
        proc: subprocess.Popen[bytes],
        tart_home: Path,
        store_fs_id: tuple[int, int] | None,
        cleanup_deadline: float,
        cleanup_timeout: float,
        check_live_if_waited: bool,
    ) -> bool:
        """Terminate an unowned/store-swapped child only when no suspend save is active."""
        if proc.poll() is not None:
            return True
        rem_lock = cleanup_deadline - time.monotonic()
        if rem_lock <= 0.0:
            return False
        try:
            with self._vm_suspend_lock(
                tart_home,
                vm_name,
                store_fs_id=store_fs_id,
                timeout=rem_lock,
            ) as waited:
                if (
                    self._has_vm_suspend_pending(
                        tart_home,
                        vm_name,
                        store_fs_id=store_fs_id,
                    )
                    is not False
                ):
                    return False
                if waited and check_live_if_waited and proc.poll() is None:
                    if self._remaining_step_timeout(cleanup_deadline, cleanup_timeout) is None:
                        return False
                    try:
                        self._verify_admitted_store_available(tart_home, store_fs_id)
                        pre_timeout = self._remaining_step_timeout(
                            cleanup_deadline, cleanup_timeout
                        )
                        if pre_timeout is None:
                            return False
                        pre_vms = self._list_local_vms(
                            tart_bin,
                            timeout=pre_timeout,
                            tart_home=tart_home,
                        )
                        self._verify_admitted_store_available(tart_home, store_fs_id)
                    except (_TartBootFailure, FabricError, OSError):
                        return False
                    pre_vm = next((entry for entry in pre_vms if entry["name"] == vm_name), None)
                    if pre_vm is None or pre_vm["running"] is False:
                        return self._wait_for_clean_proc_exit(proc, deadline=cleanup_deadline)
                return self._terminate_spawned_proc(proc, deadline=cleanup_deadline)
        except (_TartBootFailure, FabricError, OSError):
            return False

    def _cleanup_owned_boot_under_suspend_lock(
        self,
        *,
        tart_bin: str,
        vm_name: str,
        proc: subprocess.Popen[bytes] | None,
        tart_home: Path,
        store_fs_id: tuple[int, int] | None,
        cleanup_deadline: float,
        cleanup_timeout: float,
    ) -> bool:
        """Terminate owned boot child and confirm ``Running: false`` under ``tart-suspend.lock``.

        Never sends ``SIGTERM``/``SIGKILL`` while a concurrent ``suspend_device()`` holds
        ``tart-suspend.lock`` or while a durable ``suspend_pending`` marker exists (or cannot
        be inspected). Verifies captured store identity before acting on inventory. In the normal
        uncontended case (``waited is False`` and ``suspend_pending is False``), adds zero extra
        ``tart list`` calls.
        """
        rem_lock = cleanup_deadline - time.monotonic()
        if rem_lock <= 0.0:
            return False
        try:
            with self._vm_suspend_lock(
                tart_home,
                vm_name,
                store_fs_id=store_fs_id,
                timeout=rem_lock,
            ) as waited:
                self._verify_admitted_store_available(tart_home, store_fs_id)
                suspend_pending = self._has_vm_suspend_pending(
                    tart_home,
                    vm_name,
                    store_fs_id=store_fs_id,
                )
                if suspend_pending is None:
                    return False
                if suspend_pending is True:
                    return self._wait_for_pending_suspend_save(
                        tart_bin=tart_bin,
                        vm_name=vm_name,
                        tart_home=tart_home,
                        store_fs_id=store_fs_id,
                        proc=proc,
                        deadline=cleanup_deadline,
                        max_step_timeout=cleanup_timeout,
                    )
                if waited and proc is not None and proc.poll() is None:
                    if self._remaining_step_timeout(cleanup_deadline, cleanup_timeout) is None:
                        return False
                    try:
                        self._verify_admitted_store_available(tart_home, store_fs_id)
                        pre_timeout = self._remaining_step_timeout(
                            cleanup_deadline, cleanup_timeout
                        )
                        if pre_timeout is None:
                            return False
                        pre_vms = self._list_local_vms(
                            tart_bin,
                            timeout=pre_timeout,
                            tart_home=tart_home,
                        )
                        self._verify_admitted_store_available(tart_home, store_fs_id)
                    except (_TartBootFailure, FabricError, OSError):
                        return False
                    pre_vm = next((entry for entry in pre_vms if entry["name"] == vm_name), None)
                    if pre_vm is None or pre_vm["running"] is False:
                        return self._wait_for_clean_proc_exit(proc, deadline=cleanup_deadline)

                proc_reaped = (
                    True
                    if proc is None
                    else self._terminate_spawned_proc(proc, deadline=cleanup_deadline)
                )
                if self._remaining_step_timeout(cleanup_deadline, cleanup_timeout) is None:
                    return False
                try:
                    self._verify_admitted_store_available(tart_home, store_fs_id)
                    confirm_timeout = self._remaining_step_timeout(
                        cleanup_deadline, cleanup_timeout
                    )
                    if confirm_timeout is None:
                        return False
                    vms = self._list_local_vms(
                        tart_bin,
                        timeout=confirm_timeout,
                        tart_home=tart_home,
                    )
                    self._verify_admitted_store_available(tart_home, store_fs_id)
                    vm = next((entry for entry in vms if entry["name"] == vm_name), None)
                    confirmed_not_running = vm is None or vm["running"] is False
                except (_TartBootFailure, FabricError, OSError):
                    confirmed_not_running = False
                return proc_reaped and confirmed_not_running
        except (_TartBootFailure, FabricError, OSError):
            return False

    def _check_and_clear_pending_suspend_before_spawn(
        self,
        *,
        tart_bin: str,
        vm_name: str,
        tart_home: Path,
        store_fs_id: tuple[int, int] | None,
        deadline: float,
    ) -> None:
        """Clear a stale ``suspend_pending`` marker before spawning, or fail closed if active."""
        marker_path = self._vm_suspend_pending_path(tart_home, vm_name, store_fs_id=store_fs_id)
        sidecar_path = self._vm_suspend_accepted_sidecar_path(
            tart_home, vm_name, store_fs_id=store_fs_id
        )
        if _lstat_presence(marker_path) is False and _lstat_presence(sidecar_path) is False:
            _clear_suspend_accepted_unpersisted(marker_path)
            return
        rem_lock = deadline - time.monotonic()
        if rem_lock <= 0.0:
            raise _TartBootFailure(
                f"Timed out waiting to clear pending suspend state for Tart VM {vm_name!r}"
            )
        try:
            with self._vm_suspend_lock(
                tart_home,
                vm_name,
                store_fs_id=store_fs_id,
                timeout=rem_lock,
            ):
                self._verify_admitted_store_available(tart_home, store_fs_id)
                pending = self._has_vm_suspend_pending(
                    tart_home,
                    vm_name,
                    store_fs_id=store_fs_id,
                )
                if pending is None:
                    raise _TartBootFailure(
                        f"Refusing to boot Tart VM {vm_name!r}: suspend marker {marker_path} "
                        "is unreadable or not a regular file"
                    )
                rem_list = self._remaining_step_timeout(deadline, self._tart_timeout)
                if rem_list is None:
                    raise _TartBootFailure(
                        f"Timed out verifying VM state before booting Tart VM {vm_name!r}"
                    )
                vms = self._list_local_vms(tart_bin, timeout=rem_list, tart_home=tart_home)
                self._verify_admitted_store_available(tart_home, store_fs_id)
                vm = next((entry for entry in vms if entry["name"] == vm_name), None)
                if vm is not None and vm["running"] is True:
                    raise _TartBootFailure(
                        f"Cannot boot Tart VM {vm_name!r} while a suspend save is still running"
                    )
                if pending is True:
                    self._clear_vm_suspend_pending(tart_home, vm_name, store_fs_id=store_fs_id)
                _clear_suspend_accepted_unpersisted(marker_path)
        except _TartBootFailure:
            raise
        except (FabricError, OSError) as exc:
            raise _TartBootFailure(
                f"Failed to reconcile pending suspend state before booting Tart VM {vm_name!r}: "
                f"{exc}"
            ) from exc

    def _clear_stale_suspend_pending_after_not_running(
        self,
        *,
        tart_bin: str,
        vm_name: str,
        tart_home: Path,
        store_fs_id: tuple[int, int] | None,
        timeout: float,
    ) -> tuple[_TartBootFailure | None, bool, dict[str, Any] | None]:
        """Clear a stale suspend marker after confirming ``Running: false``.

        Returns ``(store_error, queried_inventory, observed_vm)`` so callers never suppress a
        captured-store replacement error or return a stale stopped observation if housekeeping
        queried live inventory again under ``tart-suspend.lock``.
        """
        marker_path = self._vm_suspend_pending_path(tart_home, vm_name, store_fs_id=store_fs_id)
        sidecar_path = self._vm_suspend_accepted_sidecar_path(
            tart_home, vm_name, store_fs_id=store_fs_id
        )
        if _lstat_presence(marker_path) is False and _lstat_presence(sidecar_path) is False:
            _clear_suspend_accepted_unpersisted(marker_path)
            return (None, False, None)
        deadline = time.monotonic() + max(0.0, timeout)
        try:
            rem_lock = deadline - time.monotonic()
            if rem_lock <= 0.0:
                return (None, False, None)
            with self._vm_suspend_lock(
                tart_home,
                vm_name,
                store_fs_id=store_fs_id,
                timeout=rem_lock,
            ) as waited:
                self._verify_admitted_store_available(tart_home, store_fs_id)
                pending = self._has_vm_suspend_pending(tart_home, vm_name, store_fs_id=store_fs_id)
                if pending is not True and not waited:
                    return (None, False, None)
                rem_list = self._remaining_step_timeout(deadline, self._tart_timeout)
                if rem_list is None:
                    return (None, False, None)
                vms = self._list_local_vms(tart_bin, timeout=rem_list, tart_home=tart_home)
                self._verify_admitted_store_available(tart_home, store_fs_id)
                vm = next((entry for entry in vms if entry["name"] == vm_name), None)
                if vm is None or vm["running"] is False:
                    if pending is True:
                        with contextlib.suppress(FabricError, OSError):
                            self._clear_vm_suspend_pending(
                                tart_home, vm_name, store_fs_id=store_fs_id
                            )
                    _clear_suspend_accepted_unpersisted(marker_path)
                return (None, True, vm)
        except _TartBootFailure as exc:
            return (exc, False, None)
        except (FabricError, OSError):
            return (None, False, None)

    def _cleanup_failed_boot(
        self,
        tart_bin: str,
        vm_name: str,
        proc: subprocess.Popen[bytes] | None,
        *,
        prior_state: str,
        running_confirmed: bool,
        reservation_token: str | None,
        tart_home: Path | None = None,
        store_fs_id: _StoreFsIdArg = _UNSET_STORE_FS_ID,
        ownership_confirmed: bool = False,
        rollback_fence_holder: list[int] | None = None,
        boot_op_id: str | None = None,
        stop_veto_out: list[bool] | None = None,
        ownership_read_failed_out: list[bool] | None = None,
        cleanup_retry_eligible_out: list[bool] | None = None,
    ) -> bool:
        """Clean up a failed/interrupted boot with kernel-fenced ownership verification.

        Ownership fencing:
        - Pins every cleanup step to the admitted ``tart_home`` (never switching stores if
          ``TART_HOME`` changed mid-boot). If the admitted store disappeared or changed
          filesystem identity, ONLY this boot's child process handle is terminated AND a
          stop veto is signaled so topology never invokes ``stop_device`` on the swapped store.
        - Acquires a non-expiring per-VM kernel ``fcntl.flock`` rollback fence under
          ``_sla_lock`` while confirming our ``reservation_token`` (and marking
          ``rolling_back=True`` in ``tart-sla.json``), so an unbounded host sleep or stall
          between confirmation and ``proc.terminate()`` can NEVER let a sibling boot adopt
          the VM as ``already_running`` while rollback is still pending.
        - NEVER clears ``published_live=True`` on ``boot_op_id`` while fenced cleanup is
          unfinished: because ``finally:`` releases the per-VM rollback fence before returning
          control to callers, an interrupted or failed cleanup must NEVER authorize an external
          unfenced ``stop_device(vm_name)`` call by topology/verify. Unfinished fenced cleanup
          is retried ONLY through token-verified, rollback-fenced recovery.
        - Whenever ownership of the reservation cannot be proven (lost/expired token, durable
          handoff marker present, fence contention, missing store path, or ledger/marker
          inspection error), keeps ``published_live=True`` via ``stop_veto_out`` and
          ``boot_op_id``. Distinguishes transient marker/ledger inspection errors
          (``ownership_read_failed_out``) from confirmed handoff markers or lost ownership.
        - NEVER invokes name-based ``tart stop`` during boot rollback (for either
          ``prior_state == "suspended"`` or ``prior_state == "stopped"``), because a concurrent
          ``suspend_device()`` can save state and exit ``tart run`` before cleanup runs, and
          ``tart stop`` explicitly discards ``state.vzvmsave``. Terminates and reaps ONLY our
          owned ``proc`` handle and confirms via live inventory that ``Running`` is False so any
          saved session remains intact.
        """
        cleanup_timeout = min(self._tart_timeout, _DEFAULT_STOP_CONFIRM_TIMEOUT)
        cleanup_deadline = time.monotonic() + cleanup_timeout
        _ = (prior_state, running_confirmed)

        def _mark_stop_veto() -> None:
            if stop_veto_out is not None and not stop_veto_out:
                stop_veto_out.append(True)
            if boot_op_id is not None:
                self._update_boot_transition(boot_op_id, published_live=True)

        def _mark_retry_eligible() -> None:
            if cleanup_retry_eligible_out is not None and not cleanup_retry_eligible_out:
                cleanup_retry_eligible_out.append(True)

        pinned_tart_home: Path | None = tart_home
        pinned_fs_id_arg: _StoreFsIdArg = store_fs_id
        pinned_fs_id: tuple[int, int] | None = (
            _stat_store_fs_identity(pinned_tart_home)
            if isinstance(pinned_fs_id_arg, _UnsetStoreFsId) and pinned_tart_home is not None
            else (None if isinstance(pinned_fs_id_arg, _UnsetStoreFsId) else pinned_fs_id_arg)
        )
        owns_reservation = ownership_confirmed and pinned_tart_home is not None
        ownership_positively_lost = False
        has_replacement_reservation = False
        local_fence_fd: int | None = None
        try:
            if reservation_token and not owns_reservation:
                acquired_fd: int | None = None
                try:
                    if pinned_tart_home is None:
                        pinned_tart_home = self._resolved_tart_home()
                    if isinstance(pinned_fs_id_arg, _UnsetStoreFsId):
                        pinned_fs_id = self._inspect_admitted_store_fs_identity(pinned_tart_home)
                        pinned_fs_id_arg = pinned_fs_id
                    current_store = str(pinned_tart_home)
                    rem_sla = self._remaining_step_timeout(cleanup_deadline, cleanup_timeout)
                    if rem_sla is None:
                        raise FabricError("Cleanup deadline expired before acquiring Tart SLA lock")
                    with self._sla_lock(timeout=rem_sla):
                        now = time.time()
                        active_reservations, known_stores, _ = self._load_and_reconcile_sla_ledger(
                            now=now
                        )
                        matched_key = self._find_sla_reservation_key(
                            active_reservations,
                            store=current_store,
                            vm_name=vm_name,
                            store_fs_id=pinned_fs_id,
                            expected_token=reservation_token,
                        )
                        if matched_key is not None:
                            marker_path = self._pending_release_marker_path(reservation_token)
                            marker_present = (
                                _lstat_presence(marker_path) if marker_path is not None else False
                            )
                            if marker_present is None:
                                # Transient error inspecting marker: keep stop veto AND schedule
                                # fenced cleanup retry once marker inspection recovers!
                                if (
                                    ownership_read_failed_out is not None
                                    and not ownership_read_failed_out
                                ):
                                    ownership_read_failed_out.append(True)
                            elif marker_present is True:
                                ownership_positively_lost = True
                            else:
                                acquired_fd = self._try_acquire_vm_rollback_fence(
                                    pinned_tart_home,
                                    vm_name,
                                    store_fs_id=pinned_fs_id,
                                )
                                if acquired_fd is not None:
                                    existing_res = active_reservations[matched_key]
                                    needs_save = existing_res.get("rolling_back") is not True
                                    existing_res["rolling_back"] = True
                                    min_cleanup_expiry = now + cleanup_timeout + 30.0
                                    if float(existing_res["expires_at"]) < min_cleanup_expiry:
                                        existing_res["expires_at"] = min_cleanup_expiry
                                        needs_save = True
                                    if needs_save:
                                        self._save_sla_ledger(
                                            active_reservations,
                                            known_stores=known_stores,
                                        )
                                    self._discard_pending_release_token(reservation_token)
                                    if rollback_fence_holder is not None:
                                        rollback_fence_holder.append(acquired_fd)
                                    else:
                                        local_fence_fd = acquired_fd
                                    acquired_fd = None
                                    owns_reservation = True
                                else:
                                    # Rollback fence is currently contended while our exact token
                                    # is still active without a handoff marker: schedule deferred
                                    # fenced recovery in case the fence holder exits without
                                    # retiring our token.
                                    _mark_retry_eligible()
                        else:
                            ownership_positively_lost = True
                            has_replacement_reservation = (
                                self._find_sla_reservation_key(
                                    active_reservations,
                                    store=current_store,
                                    vm_name=vm_name,
                                    store_fs_id=pinned_fs_id,
                                    expected_token=None,
                                )
                                is not None
                            )
                except (FabricError, OSError):
                    owns_reservation = False
                    if ownership_read_failed_out is not None and not ownership_read_failed_out:
                        ownership_read_failed_out.append(True)
                finally:
                    if acquired_fd is not None:
                        self._release_vm_rollback_fence(acquired_fd)

            if not owns_reservation or pinned_tart_home is None:
                # Ownership was lost or could not be proven: ALWAYS keep stop veto set BEFORE
                # terminating/returning so topology NEVER invokes name-based `stop_device()` on
                # a VM adopted or replaced by another boot (even if interrupted mid-terminate!).
                _mark_stop_veto()
                if proc is None or proc.poll() is not None:
                    return True
                if has_replacement_reservation and pinned_tart_home is not None:
                    return self._terminate_unowned_proc_under_suspend_guard(
                        tart_bin=tart_bin,
                        vm_name=vm_name,
                        proc=proc,
                        tart_home=pinned_tart_home,
                        store_fs_id=pinned_fs_id,
                        cleanup_deadline=cleanup_deadline,
                        cleanup_timeout=cleanup_timeout,
                        check_live_if_waited=True,
                    )
                return False

            # Do not issue name-based `tart stop` if the admitted store vanished or changed
            # identity; keep stop veto set so topology never stops a swapped store's VM by name.
            try:
                self._verify_admitted_store_available(pinned_tart_home, pinned_fs_id)
            except _TartBootFailure:
                ownership_positively_lost = True
                _mark_stop_veto()
                if proc is not None:
                    return self._terminate_unowned_proc_under_suspend_guard(
                        tart_bin=tart_bin,
                        vm_name=vm_name,
                        proc=proc,
                        tart_home=pinned_tart_home,
                        store_fs_id=pinned_fs_id,
                        cleanup_deadline=cleanup_deadline,
                        cleanup_timeout=cleanup_timeout,
                        check_live_if_waited=False,
                    )
                return False

            # Never invoke name-based `tart stop` during boot rollback (even when `prior_state ==
            # "stopped"`), and never signal `proc` while a concurrent `suspend_device()` holds
            # `tart-suspend.lock` or while a durable `suspend_pending` marker is active.
            if self._cleanup_owned_boot_under_suspend_lock(
                tart_bin=tart_bin,
                vm_name=vm_name,
                proc=proc,
                tart_home=pinned_tart_home,
                store_fs_id=pinned_fs_id,
                cleanup_deadline=cleanup_deadline,
                cleanup_timeout=cleanup_timeout,
            ):
                return True
            _mark_retry_eligible()
            return False
        except BaseException:
            # Always preserve stop veto when fenced cleanup is interrupted (the rollback fence
            # will be dropped by `finally:` before control returns to callers!), and schedule
            # token-verified fenced recovery unless ownership was positively confirmed lost.
            _mark_stop_veto()
            if not ownership_positively_lost:
                _mark_retry_eligible()
            raise
        finally:
            if local_fence_fd is not None:
                self._release_vm_rollback_fence(local_fence_fd)

    def _run_failed_boot_cleanup(
        self,
        *,
        boot_op_id: str,
        tart_bin: str,
        clean_name: str,
        proc: subprocess.Popen[bytes] | None,
        prior_state: str,
        spawned: bool,
        running_confirmed: bool,
        reservation_held: bool,
        reservation_token: str | None,
        admitted_tart_home: Path,
        admitted_store_fs_id: tuple[int, int] | None,
        ownership_confirmed: bool,
        rollback_fence: list[int],
        preserve_saved_state: bool,
        published_live: bool,
        release_outcome: _ReleaseOutcome | None,
        cleanup_retry_eligible_out: list[bool] | None = None,
    ) -> tuple[bool, bool, bool | None, bool, bool]:
        """Record fail-safe veto, run fenced cleanup, and preserve veto if cleanup unfinished."""
        do_cleanup = spawned and not published_live
        partial_boot = do_cleanup or (spawned and proc is not None and proc.poll() is not None)
        # Fail-safe stop veto BEFORE invoking `_cleanup_failed_boot`: `published_live=True`
        # stays persisted on `boot_op_id` throughout cleanup so ANY unfinished or interrupted
        # cleanup (whose rollback fence will be dropped by `finally:`) NEVER authorizes an
        # external unfenced `stop_device(vm_name)` call!
        self._update_boot_transition(
            boot_op_id,
            prior_state=prior_state,
            did_transition=spawned,
            partial_boot=partial_boot,
            attempted=spawned,
            cleanup_attempted=do_cleanup,
            cleanup_succeeded=False if do_cleanup else None,
            preserve_saved_state=preserve_saved_state,
            published_live=True if do_cleanup else published_live,
            release_outcome=release_outcome,
        )
        cleanup_ok: bool | None = None
        cleanup_stop_veto: list[bool] = []
        cleanup_read_failed: list[bool] = []
        if do_cleanup:
            cleanup_ok = self._cleanup_failed_boot(
                tart_bin,
                clean_name,
                proc,
                prior_state=prior_state,
                running_confirmed=running_confirmed,
                reservation_token=reservation_token if reservation_held else None,
                tart_home=admitted_tart_home,
                store_fs_id=admitted_store_fs_id,
                ownership_confirmed=ownership_confirmed,
                rollback_fence_holder=rollback_fence,
                boot_op_id=boot_op_id,
                stop_veto_out=cleanup_stop_veto,
                ownership_read_failed_out=cleanup_read_failed,
                cleanup_retry_eligible_out=cleanup_retry_eligible_out,
            )
            if cleanup_stop_veto or cleanup_ok is not True:
                published_live = True
                if not cleanup_ok and proc is not None and proc.poll() is None:
                    partial_boot = False
        return do_cleanup, partial_boot, cleanup_ok, published_live, bool(cleanup_read_failed)

    def probe_capabilities(
        self,
        *,
        node_id: str | None = None,
        labels: tuple[str, ...] = (),
        deadline: float | None = None,
    ) -> NodeCapabilityManifest:
        """Probe bare-metal Apple Silicon hardware, ``tart`` CLI, and local Tart VMs."""
        effective_node_id = (
            self._node_id if node_id is None else validate_fabric_slug(node_id, "node_id")
        )
        if not isinstance(labels, tuple):
            raise FabricError(f"labels must be a tuple of strings, got {type(labels).__name__}")
        caller_labels = merge_labels(labels)
        clean_deadline = _validate_deadline(deadline)

        probed_at = utc_now_iso()
        host_os = normalize_host_os()
        host_arch = normalize_host_arch()
        cpu_cores = host_cpu_cores()

        # Non-Darwin hosts MUST fail closed immediately with zero subprocess calls.
        if sys.platform != "darwin":
            with self._state_lock:
                self._probed_provenance = HardwareProvenance.EXTERNAL_PROVIDER
            return NodeCapabilityManifest(
                node_id=effective_node_id,
                backend=self.backend,
                provenance=HardwareProvenance.EXTERNAL_PROVIDER,
                status=NodeStatus.UNSUPPORTED,
                host_os=host_os,
                host_arch=host_arch,
                cpu_cores=cpu_cores,
                memory_gb=0.0,
                gpu_available=False,
                gpu_name=None,
                kvm_available=False,
                xcode_version=None,
                engine_version=None,
                supported_platforms=(),
                supported_runtimes=(),
                supported_steps=(),
                labels=merge_labels(("local",), caller_labels),
                warnings=(
                    sanitize_warning(
                        "mac-tart-vm driver requires a bare-metal Apple Silicon macOS (darwin) host"
                    ),
                ),
                probed_at=probed_at,
            )

        check = self._probe_hardware_provenance(host_arch=host_arch, deadline=clean_deadline)
        probed_provenance = _resolve_tart_provenance(check)
        if _is_conclusive_hardware_check(check):
            with self._state_lock:
                self._probed_provenance = probed_provenance

        memory_gb, memory_measured = probe_darwin_memory_gb_checked(
            run_tool=lambda argv, timeout, max_bytes: self._run_tool(
                argv, timeout=timeout, max_bytes=max_bytes, pin_tart_home=False
            ),
            timeout=_SYSCTL_TIMEOUT_SECONDS,
            deadline=clean_deadline,
        )
        memory_warning = (
            None
            if memory_measured
            else sanitize_warning(
                "Unable to determine macOS physical memory via 'sysctl -n hw.memsize'; "
                "reporting memory_gb=0.0 (unknown)."
            )
        )

        # Apple Virtualization.framework / Tart requires bare-metal Apple Silicon.
        if not check.is_bare_metal_apple_silicon:
            unsupported_warnings = [_unsupported_hardware_warning(check)]
            if memory_warning is not None:
                unsupported_warnings.append(memory_warning)
            return NodeCapabilityManifest(
                node_id=effective_node_id,
                backend=self.backend,
                provenance=probed_provenance,
                status=NodeStatus.UNSUPPORTED,
                host_os="darwin",
                host_arch=host_arch,
                cpu_cores=cpu_cores,
                memory_gb=memory_gb,
                gpu_available=False,
                gpu_name=None,
                kvm_available=False,
                xcode_version=None,
                engine_version=None,
                supported_platforms=(),
                supported_runtimes=(),
                supported_steps=(),
                labels=merge_labels(("local", "macos"), caller_labels),
                warnings=tuple(unsupported_warnings),
                probed_at=probed_at,
            )

        tart_bin = shutil.which("tart")
        if not tart_bin:
            offline_warnings = [
                sanitize_warning(
                    "tart CLI not found on PATH; install Tart "
                    "(e.g. 'brew install cirruslabs/cli/tart')."
                )
            ]
            if memory_warning is not None:
                offline_warnings.append(memory_warning)
            return NodeCapabilityManifest(
                node_id=effective_node_id,
                backend=self.backend,
                provenance=HardwareProvenance.APPLE_HARDWARE,
                status=NodeStatus.OFFLINE,
                host_os="darwin",
                host_arch=host_arch,
                cpu_cores=cpu_cores,
                memory_gb=memory_gb,
                gpu_available=True,
                gpu_name="Apple Silicon Metal",
                kvm_available=False,
                xcode_version=None,
                engine_version=None,
                supported_platforms=(),
                supported_runtimes=(),
                supported_steps=(),
                labels=merge_labels(
                    ("local", "macos", "apple-hardware", "apple-silicon"),
                    caller_labels,
                ),
                warnings=tuple(offline_warnings),
                probed_at=probed_at,
            )

        warnings: list[str] = []
        if memory_warning is not None:
            warnings.append(memory_warning)
        engine_version: str | None = None
        version_ok = False
        try:
            ver_timeout = _remaining_timeout(_PROBE_TOOL_TIMEOUT_SECONDS, clean_deadline)
            ver_proc = self._run_tool(
                [tart_bin, "--version"],
                timeout=ver_timeout,
                max_bytes=_MAX_TOOL_OUTPUT_BYTES,
            )
        except FabricError as exc:
            warnings.append(sanitize_warning(f"tart --version failed: {exc}"))
        else:
            if ver_proc.returncode == 0 and not _is_stdout_truncated(ver_proc):
                parsed_ver = parse_tart_version(ver_proc.stdout)
                if parsed_ver is not None:
                    engine_version = f"tart-{parsed_ver}"
                    version_ok = True
                else:
                    warnings.append(
                        sanitize_warning("Unable to parse Tart version from 'tart --version'")
                    )
            else:
                detail = sanitize_single_line(ver_proc.stderr or ver_proc.stdout)
                msg = f"tart --version exited with status {ver_proc.returncode}"
                if _is_stdout_truncated(ver_proc):
                    msg = "tart --version output was truncated"
                elif detail:
                    msg = f"{msg}: {detail}"
                warnings.append(sanitize_warning(msg))

        local_vms: list[dict[str, Any]] = []
        list_ok = False
        probe_tart_home: Path | None = None
        try:
            probe_tart_home = self._resolved_tart_home()
            list_timeout = _remaining_timeout(self._tart_timeout, clean_deadline)
            local_vms = self._list_local_vms(
                tart_bin,
                timeout=list_timeout,
                tart_home=probe_tart_home,
            )
            list_ok = True
        except FabricError as exc:
            warnings.append(sanitize_warning(f"tart list failed: {exc}"))

        if list_ok and version_ok and probe_tart_home is not None:
            status = NodeStatus.READY
            supported_platforms = MAC_TART_VM_SUPPORTED_PLATFORMS
            unprovenanced_vms: list[dict[str, Any]] = []
            verified_meta_runtimes: list[str] = []
            for vm in local_vms:
                vm_name = str(vm.get("name", ""))
                if vm_name.startswith(_TART_STAGING_PREFIX):
                    continue
                entry: dict[str, Any] | None = None
                try:
                    validate_driver_device_name(vm_name)
                except FabricError:
                    unprovenanced_vms.append(vm)
                    continue
                try:
                    entry = self._load_vm_meta_record(vm_name, tart_home=probe_tart_home)
                except FabricError as exc:
                    warnings.append(sanitize_warning(str(exc)))
                    unprovenanced_vms.append(vm)
                    continue
                if entry is not None:
                    live_identity = self._read_vm_instance_identity_at_dir(
                        probe_tart_home / "vms" / vm_name
                    )
                    if live_identity is not None and _vm_identities_match(
                        live_identity, entry["instance_identity"]
                    ):
                        # Use verified provenance runtimes strictly (do not let a misleading
                        # destination VM name advertise a competing macOS version).
                        verified_meta_runtimes.extend(entry.get("verified_runtimes", ()))
                        continue
                unprovenanced_vms.append(vm)

            base_runtimes = list(
                derive_tart_runtimes(
                    unprovenanced_vms,
                    include_generic_macos=True,
                    include_oci_runtimes=True,
                )
            )
            seen_rt = {rt.lower() for rt in base_runtimes}
            for rt in verified_meta_runtimes:
                if isinstance(rt, str) and _is_safe_runtime_token(rt) and rt.lower() not in seen_rt:
                    seen_rt.add(rt.lower())
                    base_runtimes.append(rt)
            supported_runtimes = tuple(base_runtimes)
            supported_steps = MAC_TART_VM_SUPPORTED_STEPS
            warnings.append(sanitize_warning(_SLA_SCOPE_WARNING))
            running_names = sorted(vm["name"] for vm in local_vms if vm.get("running") is True)
            if len(running_names) >= MAX_CONCURRENT_TART_VMS:
                warnings.append(
                    sanitize_warning(
                        f"All {MAX_CONCURRENT_TART_VMS} concurrent Apple macOS VM SLA slots "
                        f"are currently occupied ({', '.join(running_names)})."
                    )
                )
        else:
            status = NodeStatus.DEGRADED if (list_ok or version_ok) else NodeStatus.OFFLINE
            supported_platforms = ()
            supported_runtimes = ()
            supported_steps = ()

        return NodeCapabilityManifest(
            node_id=effective_node_id,
            backend=self.backend,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            status=status,
            host_os="darwin",
            host_arch=host_arch,
            cpu_cores=cpu_cores,
            memory_gb=memory_gb,
            gpu_available=True,
            gpu_name="Apple Silicon Metal",
            kvm_available=False,
            xcode_version=None,
            engine_version=engine_version,
            supported_platforms=supported_platforms,
            supported_runtimes=supported_runtimes,
            supported_steps=supported_steps,
            labels=merge_labels(
                ("local", "macos", "apple-hardware", "apple-silicon", "tart"),
                caller_labels,
            ),
            warnings=tuple(warnings),
            probed_at=probed_at,
        )

    def list_devices(self) -> list[dict[str, Any]]:
        """List local Tart VMs via ``tart list --source local --format json``."""
        tart_bin = self._require_binary(
            "tart",
            hint="Install Tart on bare-metal Apple Silicon ('brew install cirruslabs/cli/tart').",
        )
        return self._list_local_vms(tart_bin, timeout=self._tart_timeout)

    def _reconcile_existing_vm_for_ensure(
        self,
        *,
        clean_name: str,
        existing: Mapping[str, Any],
        spec: DeviceSpec,
        tart_home_resolved: Path,
        vms_dir: Path,
        started: float,
    ) -> DriverActionResult:
        """Revalidate an existing Tart VM, retiring any pending publication journal safely."""
        dest_dir = vms_dir / clean_name
        recorded = self._load_vm_meta_record(clean_name, tart_home=tart_home_resolved)
        live_identity: dict[str, Any] | None = None
        if recorded is not None:
            id_status, live_identity, id_detail = self._inspect_vm_instance_identity_at_dir(
                dest_dir
            )
            if id_status == "inspection_error":
                raise FabricError(
                    f"Unable to inspect existing Tart VM {clean_name!r} ({id_detail}); "
                    "preserved provenance and recovery records for retry.",
                    hint=f"Check filesystem health/permissions on {dest_dir} and retry.",
                )

        # A pending publication requires positive identity evidence, even if the VM name
        # suggests the requested runtime. Keep the records so the original disk can be restored.
        pending_pub_journals = [
            rec
            for rec in self._find_vm_staging_records(clean_name, tart_home=tart_home_resolved)
            if rec["clone_completed"]
            and rec["staged_identity"] is not None
            and rec["commit_slot"] is not None
        ]
        verified = recorded is not None and _vm_identities_match(
            live_identity, recorded["instance_identity"]
        )
        if pending_pub_journals and (
            not verified
            or any(
                not _vm_identities_match(live_identity, rec["staged_identity"])
                for rec in pending_pub_journals
            )
        ):
            raise FabricError(
                f"Cannot verify the pending publication of Tart VM {clean_name!r}.",
                hint=f"Check the VM and guest disk at {dest_dir} before retrying.",
            )

        if recorded is not None and not verified:
            if live_identity is not None:
                self._remove_vm_meta_record(clean_name, tart_home=tart_home_resolved)
            recorded = None

        for pending_rec in pending_pub_journals:
            req_status, req_detail = _check_tart_vm_required_files(dest_dir)
            if req_status == "inspection_error":
                raise FabricError(
                    f"Unable to inspect published Tart VM {clean_name!r} "
                    f"({req_detail}); preserved provenance and staging journal for retry.",
                    hint=f"Check filesystem health/permissions on {dest_dir} and retry.",
                )
            if req_status == "missing":
                self._remove_vm_meta_record(clean_name, tart_home=tart_home_resolved)
                self._remove_vm_staging_record(
                    clean_name,
                    str(pending_rec["staging_name"]),
                    tart_home=tart_home_resolved,
                )
                raise FabricError(
                    f"Published Tart VM {clean_name!r} is incomplete "
                    f"({req_detail}); removed destination provenance record.",
                    hint=f"Inspect or remove {dest_dir} and retry ensure_device().",
                )
            try:
                _fsync_dir_strict(vms_dir)
                holding_path, holding_unsafe = self._resolve_commit_slot_path(
                    tart_home_resolved,
                    vms_dir,
                    pending_rec["commit_scope"],
                    pending_rec["commit_slot"],
                )
                if not holding_unsafe and holding_path is not None:
                    holding_root = holding_path.parent
                    if _lstat_presence(holding_root) is True:
                        _fsync_dir_strict(holding_root)
                        with contextlib.suppress(OSError):
                            holding_root.rmdir()
            except OSError as exc:
                raise FabricError(
                    f"Failed to sync Tart VM storage directory for {clean_name!r}: "
                    f"{exc}; preserved provenance and staging journal for retry."
                ) from exc
            self._remove_vm_staging_record(
                clean_name,
                str(pending_rec["staging_name"]),
                tart_home=tart_home_resolved,
            )

        recorded_runtimes: tuple[str, ...] | None = (
            tuple(recorded["verified_runtimes"]) if recorded is not None else None
        )
        if spec.runtime is not None:
            _validate_tart_runtime_matches(
                spec.runtime,
                str(existing["name"]),
                target_label="existing Tart VM",
                verified_runtimes=recorded_runtimes,
            )
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="ensure-device",
            device=clean_name,
            detail=f"Tart VM {clean_name!r} already exists (state={existing['state']})",
            duration_ms=self._duration_ms(started),
            data={
                "action": "exists",
                "created": False,
                "device_id": clean_name,
                "lifecycle_transition": "already_exists",
                "prior_state": existing["state"],
                "state": existing["state"],
                "running": existing["running"],
                "recorded_source": recorded["source"] if recorded is not None else None,
                "vm": sanitize_json_data(existing),
            },
        )

    @staticmethod
    def _ensure_absent_dest_on_disk(vms_dir: Path, clean_name: str) -> None:
        """Fail closed if ``vms_dir / clean_name`` exists on disk or cannot be inspected."""
        dest_dir = vms_dir / clean_name
        dest_present = _lstat_presence(dest_dir)
        if dest_present is None:
            raise FabricError(
                f"Unable to inspect Tart VM directory {dest_dir} for "
                f"{clean_name!r}; refusing to assume absence.",
                hint=f"Check filesystem permissions on {vms_dir} and retry.",
            )
        if dest_present is not True:
            return
        dest_req_status, dest_req_detail = _check_tart_vm_required_files(dest_dir)
        if dest_req_status == "inspection_error":
            raise FabricError(
                f"Unable to inspect existing Tart VM {clean_name!r} "
                f"({dest_req_detail}); preserved provenance and staging journal for retry.",
                hint=f"Check filesystem health/permissions on {dest_dir} and retry.",
            )
        if dest_req_status == "missing":
            raise FabricError(
                f"Tart VM {clean_name!r} exists on disk at {dest_dir} "
                f"but is incomplete ({dest_req_detail}); refusing to overwrite.",
                hint=f"Inspect or remove {dest_dir} before retrying.",
            )
        raise FabricError(
            f"Tart VM directory {dest_dir} already exists on disk but "
            "was not returned by 'tart list'; refusing to overwrite.",
            hint=f"Inspect {dest_dir} with 'tart list' and retry.",
        )

    def _prevalidate_ensure_meta_paths(
        self,
        clean_name: str,
        *,
        tart_home: Path | None = None,
    ) -> None:
        """Verify metadata and staging paths are not symlinks/wrong types before cloning."""
        resolved_home = self._resolved_tart_home() if tart_home is None else tart_home
        for label, path in (
            ("Tart VM metadata", self._vm_meta_root_dir),
            ("Tart VM metadata", self._vm_meta_dir_for_store(resolved_home)),
            ("Tart VM staging dir", self._vm_staging_dir_for_store(resolved_home)),
            ("Tart VM staging dir", self._vm_staging_dir_for(clean_name, tart_home=resolved_home)),
        ):
            if os.path.lexists(path) and (path.is_symlink() or not path.is_dir()):
                raise FabricError(f"Refusing symlinked or non-directory {label}: {path}")
        record_path = self._vm_meta_record_path(clean_name, tart_home=resolved_home)
        if os.path.lexists(record_path) and record_path.is_symlink():
            raise FabricError(f"Refusing symlinked Tart VM metadata file: {record_path}")

    @staticmethod
    def _merge_known_stores_dedup_fs(
        known_stores: Sequence[str],
        current_store: str,
        current_fs_id: tuple[int, int] | None,
    ) -> list[str]:
        """Add ``current_store`` to ``known_stores`` without duplicating ``(st_dev, st_ino)``."""
        merged: list[str] = []
        seen_fs_ids: set[tuple[int, int]] = set()
        if current_fs_id is not None:
            seen_fs_ids.add(current_fs_id)
        for store in known_stores:
            if store == current_store:
                continue
            if current_fs_id is not None:
                store_fs_id = _stat_store_fs_identity(Path(store))
                if store_fs_id is not None and store_fs_id in seen_fs_ids:
                    continue
                if store_fs_id is not None:
                    seen_fs_ids.add(store_fs_id)
            merged.append(store)
        merged.append(current_store)
        return sorted(set(merged))

    def _observe_coordinated_sla_stores(
        self,
        *,
        tart_bin: str,
        current_store: str,
        current_fs_id: tuple[int, int] | None,
        current_vms: Sequence[Mapping[str, Any]],
        active_reservations: Mapping[str, Mapping[str, Any]],
        known_stores: Sequence[str],
        deadline: float,
    ) -> tuple[
        set[tuple[str, str]],
        dict[str, str],
        dict[str, str],
        list[str],
        bool,
        str | None,
    ]:
        """Observe live running VM instances across all Tart stores sharing ``SIMBOX_HOME``.

        Deduplicates stores by filesystem identity ``(st_dev, st_ino)`` (never by lowercasing
        paths) so case-insensitive respellings of the same directory are never double-counted
        while distinct stores on case-sensitive filesystems remain distinct. Fails closed with
        :class:`FabricError` if any existing coordinated store is inaccessible, symlinked,
        non-canonical, or cannot be listed.
        """
        current_store_id = _store_identity_token(current_store, current_fs_id)
        reservation_stores = {
            str(res["tart_home"])
            for res in active_reservations.values()
            if isinstance(res.get("tart_home"), str) and res["tart_home"]
        }
        other_stores = sorted((set(known_stores) | reservation_stores) - {current_store})
        live_running_instances: set[tuple[str, str]] = {
            (current_store_id, str(vm["name"])) for vm in current_vms if vm["running"] is True
        }
        store_display_names: dict[str, str] = {current_store_id: current_store}
        path_to_store_id: dict[str, str] = {current_store: current_store_id}
        seen_store_ids: set[str] = {current_store_id}
        active_store_ids: set[str] = {current_store_id}
        for res in active_reservations.values():
            res_store = res.get("tart_home")
            if isinstance(res_store, str) and res_store:
                r_dev = res.get("store_dev")
                r_ino = res.get("store_ino")
                r_fs = (
                    (int(r_dev), int(r_ino))
                    if isinstance(r_dev, int) and isinstance(r_ino, int)
                    else None
                )
                active_store_ids.add(_store_identity_token(res_store, r_fs))

        kept_other_entries: list[tuple[str, str]] = []
        stores_mutated = current_store not in known_stores

        for other_store in other_stores:
            has_active_res = other_store in reservation_stores
            other_path = Path(other_store)
            try:
                other_st = os.lstat(other_path)
            except FileNotFoundError:
                if has_active_res:
                    fallback_id = _store_identity_token(other_store, None)
                    path_to_store_id[other_store] = fallback_id
                    store_display_names.setdefault(fallback_id, other_store)
                    active_store_ids.add(fallback_id)
                    kept_other_entries.append((other_store, fallback_id))
                else:
                    stores_mutated = True
                continue
            except OSError as exc:
                raise FabricError(
                    f"Cannot verify Apple 2-VM-per-host SLA across coordinated Tart "
                    f"store {other_store!r}: {exc}",
                    hint=(
                        f"Restore access to {other_store} or stop its VMs before "
                        f"booting in {current_store}."
                    ),
                ) from exc
            if stat.S_ISLNK(other_st.st_mode) or not stat.S_ISDIR(other_st.st_mode):
                raise FabricError(
                    f"Cannot verify Apple 2-VM-per-host SLA: coordinated Tart store "
                    f"{other_store!r} is symlinked or not a directory",
                    hint=(f"Inspect {other_store} and {self._sla_ledger_path} before retrying."),
                )
            try:
                resolved_other = other_path.resolve(strict=True)
            except OSError as exc:
                raise FabricError(
                    f"Cannot verify Apple 2-VM-per-host SLA across coordinated Tart "
                    f"store {other_store!r}: {exc}",
                    hint=(f"Inspect {other_store} and {self._sla_ledger_path} before retrying."),
                ) from exc
            if resolved_other != other_path:
                raise FabricError(
                    f"Cannot verify Apple 2-VM-per-host SLA: coordinated Tart store "
                    f"{other_store!r} resolves through a symlinked or non-canonical path",
                    hint=(f"Inspect {other_store} and {self._sla_ledger_path} before retrying."),
                )

            other_fs_id = (int(other_st.st_dev), int(other_st.st_ino))
            other_store_id = _store_identity_token(other_store, other_fs_id)
            path_to_store_id[other_store] = other_store_id
            if other_store_id in seen_store_ids:
                # Same underlying directory via another spelling (e.g. case-insensitive APFS):
                # skip duplicate `tart list` / double-counting and collapse alias spelling.
                stores_mutated = True
                continue
            seen_store_ids.add(other_store_id)
            store_display_names[other_store_id] = other_store

            rem_for_store = deadline - time.monotonic()
            if rem_for_store <= 0.0:
                return (
                    live_running_instances,
                    store_display_names,
                    path_to_store_id,
                    list(known_stores),
                    False,
                    other_store,
                )

            try:
                other_vms = self._list_local_vms(
                    tart_bin,
                    timeout=min(self._tart_timeout, rem_for_store),
                    tart_home=other_path,
                )
            except FabricError as exc:
                raise FabricError(
                    f"Cannot verify Apple 2-VM-per-host SLA across coordinated Tart "
                    f"store {other_store!r}: {exc}",
                    hint=(
                        f"Verify 'TART_HOME={other_store} tart list' succeeds before "
                        f"booting another Tart VM."
                    ),
                ) from exc
            kept_other_entries.append((other_store, other_store_id))
            for other_vm in other_vms:
                if other_vm["running"] is True:
                    live_running_instances.add((other_store_id, str(other_vm["name"])))
                    active_store_ids.add(other_store_id)

        all_kept_entries = [(current_store, current_store_id), *kept_other_entries]
        if len(all_kept_entries) > _MAX_KNOWN_SLA_STORES:
            active_kept = [p for p, sid in all_kept_entries if sid in active_store_ids]
            idle_kept = sorted(p for p, sid in all_kept_entries if sid not in active_store_ids)
            remaining_slots = max(0, _MAX_KNOWN_SLA_STORES - len(active_kept))
            all_kept_stores = sorted(
                active_kept + (idle_kept[-remaining_slots:] if remaining_slots > 0 else [])
            )
            stores_mutated = True
        else:
            all_kept_stores = sorted({p for p, _ in all_kept_entries})

        return (
            live_running_instances,
            store_display_names,
            path_to_store_id,
            all_kept_stores,
            stores_mutated,
            None,
        )

    @staticmethod
    def _combine_and_format_sla_instances(
        *,
        current_store_id: str,
        live_running_instances: set[tuple[str, str]],
        active_reservations: Mapping[str, Mapping[str, Any]],
        store_display_names: Mapping[str, str],
        path_to_store_id: Mapping[str, str],
    ) -> tuple[set[tuple[str, str]], str]:
        """Combine live running and reserved ``(store_id, vm_name)`` instances + display label."""
        display = dict(store_display_names)
        active_reserved_instances: set[tuple[str, str]] = set()
        for res in active_reservations.values():
            res_vm = str(res["vm_name"])
            res_store = res.get("tart_home")
            r_dev = res.get("store_dev")
            r_ino = res.get("store_ino")
            if (
                not isinstance(r_dev, bool)
                and isinstance(r_dev, int)
                and not isinstance(r_ino, bool)
                and isinstance(r_ino, int)
            ):
                res_store_id = f"fs:{r_dev}:{r_ino}"
                if isinstance(res_store, str) and res_store:
                    display.setdefault(res_store_id, res_store)
                active_reserved_instances.add((res_store_id, res_vm))
            elif isinstance(res_store, str) and res_store:
                mapped_id = path_to_store_id.get(res_store)
                res_store_id = (
                    mapped_id
                    if mapped_id is not None
                    else _store_identity_token(res_store, _stat_store_fs_identity(Path(res_store)))
                )
                display.setdefault(res_store_id, res_store)
                active_reserved_instances.add((res_store_id, res_vm))
            else:
                active_reserved_instances.add(("", res_vm))

        active_instances = live_running_instances | active_reserved_instances
        cross_store_active = any(sid and sid != current_store_id for sid, _ in active_instances)
        if cross_store_active:
            active_labels = [
                f"{vm_name} ({display.get(sid, sid)})" if sid else f"{vm_name} (unscoped)"
                for sid, vm_name in sorted(
                    active_instances,
                    key=lambda pair: (pair[1], display.get(pair[0], pair[0])),
                )
            ]
        else:
            active_labels = sorted(vm_name for _, vm_name in active_instances)
        return active_instances, ", ".join(active_labels)

    def _resolve_local_template_provenance(
        self,
        source: str,
        *,
        vms_dir: Path,
        mutate_stale: bool,
        tart_home: Path | None = None,
    ) -> tuple[tuple[str, ...] | None, dict[str, Any] | None]:
        """Resolve instance-verified runtime provenance for a local Tart clone template.

        Returns ``(verified_runtimes, live_identity)`` when ``source`` is a local VM with
        an identity-verified provenance record. Returns ``(None, None)`` for OCI refs or
        local templates without a verified provenance record so name-based matching applies.
        Fails closed on corrupt/symlinked metadata or transient template inspection errors.
        """
        if "/" in source:
            return None, None
        try:
            clean_source = validate_driver_device_name(source)
        except FabricError:
            return None, None
        recorded = self._load_vm_meta_record(clean_source, tart_home=tart_home)
        if recorded is None:
            return None, None
        source_dir = vms_dir / clean_source
        id_status, live_identity, id_detail = self._inspect_vm_instance_identity_at_dir(source_dir)
        if id_status == "inspection_error":
            raise FabricError(
                f"Unable to inspect local Tart template {clean_source!r} ({id_detail}); "
                "refusing to infer runtime from display name.",
                hint=f"Check filesystem health/permissions on {source_dir} and retry.",
            )
        if live_identity is None:
            return None, None
        if not _vm_identities_match(live_identity, recorded["instance_identity"]):
            if mutate_stale:
                self._remove_vm_meta_record(clean_source, tart_home=tart_home)
            return None, None
        return tuple(recorded["verified_runtimes"]), live_identity

    def _validate_dry_run_ensure_runtime(
        self,
        *,
        clean_name: str,
        source: str,
        requested_runtime: str | None,
        tart_home: Path,
    ) -> None:
        """Validate dry-run destination completeness (always) and runtime (when requested)."""
        pre_vms_dir = tart_home / "vms"
        dest_dir = pre_vms_dir / clean_name
        dest_present = _lstat_presence(dest_dir)
        if dest_present is None:
            raise FabricError(
                f"Unable to inspect Tart VM directory {dest_dir} for "
                f"{clean_name!r}; refusing to assume absence.",
                hint=f"Check filesystem permissions on {pre_vms_dir} and retry.",
            )
        if dest_present is True:
            dest_req_status, dest_req_detail = _check_tart_vm_required_files(dest_dir)
            if dest_req_status == "inspection_error":
                raise FabricError(
                    f"Unable to inspect existing Tart VM {clean_name!r} "
                    f"({dest_req_detail}); preserved provenance and staging journal for retry.",
                    hint=f"Check filesystem health/permissions on {dest_dir} and retry.",
                )
            if dest_req_status == "missing":
                raise FabricError(
                    f"Tart VM {clean_name!r} exists on disk at {dest_dir} "
                    f"but is incomplete ({dest_req_detail}); refusing to treat as existing VM.",
                    hint=f"Inspect or remove {dest_dir} before retrying.",
                )
            if requested_runtime is None:
                return
            dest_recorded = self._load_vm_meta_record(clean_name, tart_home=tart_home)
            dest_verified: tuple[str, ...] | None = None
            if dest_recorded is not None:
                id_status, live_id, id_detail = self._inspect_vm_instance_identity_at_dir(dest_dir)
                if id_status == "inspection_error":
                    raise FabricError(
                        f"Unable to inspect existing Tart VM {clean_name!r} ({id_detail}); "
                        "preserved provenance and recovery records for retry.",
                        hint=f"Check filesystem health/permissions on {dest_dir} and retry.",
                    )
                if live_id is not None and _vm_identities_match(
                    live_id, dest_recorded["instance_identity"]
                ):
                    dest_verified = tuple(dest_recorded["verified_runtimes"])
            _validate_tart_runtime_matches(
                requested_runtime,
                clean_name,
                target_label="existing Tart VM",
                verified_runtimes=dest_verified,
            )
            return

        if requested_runtime is None:
            return
        pre_verified_runtimes: tuple[str, ...] | None = None
        if "/" not in source:
            pre_verified_runtimes, _ = self._resolve_local_template_provenance(
                source,
                vms_dir=pre_vms_dir,
                mutate_stale=False,
                tart_home=tart_home,
            )
        _validate_tart_runtime_matches(
            requested_runtime,
            source,
            target_label="Tart clone source",
            verified_runtimes=pre_verified_runtimes,
        )

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        """Ensure a local Tart VM exists, cloning from ``spec.preset`` only if absent.

        Serializes inventory check and ``tart clone`` across ``simbox`` processes sharing
        ``SIMBOX_HOME`` via ``SIMBOX_HOME/fabric/tart-ensure.lock`` so concurrent ensures
        cannot overwrite a newly cloned VM via Tart's ``replaceItemAt``. External
        out-of-band ``tart clone`` invocations outside ``simbox`` cannot be prevented.
        Never modifies or deletes pre-existing local VMs or source templates.
        """
        if not isinstance(spec, DeviceSpec):
            raise FabricError(f"spec must be a DeviceSpec, got {type(spec).__name__}")
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        if spec.platform.lower() != "macos":
            raise FabricError(
                f"mac-tart-vm driver only supports platform 'macos', got {spec.platform!r}",
                hint="Set DeviceSpec.platform='macos' for Tart macOS VMs.",
            )
        clean_name = validate_driver_device_name(spec.name)
        source = _validate_tart_source(spec.preset, "spec.preset")

        started = time.monotonic()
        if dry_run:
            dry_tart_home, _, _ = self._capture_ensure_store_context()
            self._validate_dry_run_ensure_runtime(
                clean_name=clean_name,
                source=source,
                requested_runtime=spec.runtime,
                tart_home=dry_tart_home,
            )
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="ensure-device",
                device=clean_name,
                detail=(
                    f"Dry-run: would ensure Tart VM {clean_name!r} from source {source!r} "
                    "(never deletes templates or pre-existing VMs)"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "dry_run": True,
                    "action": "dry_run",
                    "device_id": clean_name,
                    "source": source,
                    "platform": "macos",
                    "runtime": spec.runtime,
                    "created": False,
                    "lifecycle_transition": "noop",
                    "prior_state": "unknown",
                    "state": "unknown",
                },
            )

        tart_bin = self._require_binary(
            "tart",
            hint="Install Tart on bare-metal Apple Silicon ('brew install cirruslabs/cli/tart').",
        )
        with self._ensure_lock(timeout=self._clone_timeout):
            tart_home_resolved, ensure_store_fs_id, broken_root_symlink = (
                self._capture_ensure_store_context()
            )
            resolved_store = str(tart_home_resolved)
            vms_dir = tart_home_resolved / "vms"
            local_vms = self._list_local_vms(
                tart_bin,
                timeout=self._tart_timeout,
                tart_home=tart_home_resolved,
            )
            # Verify the captured store identity IMMEDIATELY after inventory and BEFORE
            # pruning recovery/provenance records or reusing an existing destination.
            self._verify_ensure_store_available(tart_home_resolved, ensure_store_fs_id)
            live_names = {str(vm["name"]) for vm in local_vms}
            self._prune_absent_vm_meta(live_names, tart_home=tart_home_resolved)

            # Reconcile an existing destination using its own identity and runtime evidence
            # BEFORE inspecting the clone template (no template read is needed when reusing).
            existing = next((vm for vm in local_vms if vm["name"] == clean_name), None)
            if existing is not None:
                return self._reconcile_existing_vm_for_ensure(
                    clean_name=clean_name,
                    existing=existing,
                    spec=spec,
                    tart_home_resolved=tart_home_resolved,
                    vms_dir=vms_dir,
                    started=started,
                )

            self._ensure_absent_dest_on_disk(vms_dir, clean_name)

            local_template_runtimes, local_template_identity = (
                self._resolve_local_template_provenance(
                    source,
                    vms_dir=vms_dir,
                    mutate_stale=True,
                    tart_home=tart_home_resolved,
                )
            )
            if spec.runtime is not None:
                _validate_tart_runtime_matches(
                    spec.runtime,
                    source,
                    target_label="Tart clone source",
                    verified_runtimes=local_template_runtimes,
                )

            # Pre-validate metadata & staging directory/target symlink safety and bounded
            # record size BEFORE starting `tart clone` so metadata errors never waste a clone.
            self._prevalidate_ensure_meta_paths(clean_name, tart_home=tart_home_resolved)

            # When cloning from a local template with an identity-verified provenance record,
            # propagate ONLY its verified runtime evidence — never its display name.
            if local_template_runtimes is not None:
                verified_source_runtimes = list(local_template_runtimes)
            else:
                verified_source_runtimes = list(
                    derive_tart_runtimes([{"name": source}], include_generic_macos=True)
                )
            prototype_record: dict[str, Any] = {
                "schema_version": _VM_META_SCHEMA_VERSION,
                "vm_name": clean_name,
                "tart_home": resolved_store,
                "source": source,
                "verified_runtimes": verified_source_runtimes,
                "instance_identity": {
                    "dir_dev": (1 << 63) - 1,
                    "dir_ino": (1 << 63) - 1,
                    "dir_birthtime_ns": (1 << 63) - 1,
                    "disk_dev": (1 << 63) - 1,
                    "disk_ino": (1 << 63) - 1,
                    "disk_birthtime_ns": (1 << 63) - 1,
                    "ecid_sha256": "0" * 64,
                    "hardware_model_sha256": "0" * 64,
                },
                "cloned_at": utc_now_iso(),
            }
            _serialize_bounded_json(
                prototype_record,
                max_bytes=_MAX_VM_META_RECORD_BYTES,
                label=f"Tart VM metadata for {clean_name!r}",
            )
            _serialize_bounded_json(
                {
                    "schema_version": _VM_META_SCHEMA_VERSION,
                    "vm_name": clean_name,
                    "staging_name": f"{_TART_STAGING_PREFIX}{'0' * 16}",
                    "tart_home": resolved_store,
                    "source": source,
                    "verified_runtimes": verified_source_runtimes,
                    "clone_completed": True,
                    "staged_identity": prototype_record["instance_identity"],
                    "commit_scope": "tart_home",
                    "commit_slot": f"tx-{'0' * 24}",
                    "created_at": prototype_record["cloned_at"],
                },
                max_bytes=_MAX_VM_META_RECORD_BYTES,
                label=f"Tart VM staging record for {clean_name!r}",
            )

            # Inspect destination-scoped per-transaction staging journals under
            # `staging/<clean_name>/`:
            # - All present unverified stages (`clone_completed=False` or missing
            #   `staged_identity`) are counted BEFORE source/runtime filtering so switching
            #   sources cannot bypass `_MAX_RETAINED_UNVERIFIED_STAGES`.
            # - A completed stage matching `(source, runtime)` is recovered from either
            #   `$TART_HOME/vms/<staging_name>` OR its journaled commit holding path ONLY
            #   when full identity matches `staged_identity`; a tampered stage fails closed.
            # - A completed stage for a DIFFERENT source is retained untouched in its journal.
            recovered_from_staging = False
            staging_name: str | None = None
            created_identity: dict[str, Any] | None = None
            active_stage_record: dict[str, Any] | None = None
            resumed_commit_scope: str | None = None
            resumed_commit_slot: str | None = None
            retained_unverified_stages: list[str] = []
            existing_stages = self._find_vm_staging_records(
                clean_name,
                tart_home=tart_home_resolved,
            )
            for rec in existing_stages:
                cand_staging = str(rec["staging_name"])
                stage_present = _lstat_presence(vms_dir / cand_staging)
                if stage_present is None:
                    raise FabricError(
                        f"Unable to inspect staged Tart VM {cand_staging!r} for {clean_name!r} "
                        f"under {vms_dir}; refusing to assume absence.",
                        hint=f"Check filesystem permissions on {vms_dir} and retry.",
                    )
                holding_path, holding_unsafe = self._resolve_commit_slot_path(
                    tart_home_resolved, vms_dir, rec["commit_scope"], rec["commit_slot"]
                )
                if holding_unsafe:
                    raise FabricError(
                        f"Refusing symlinked, non-directory, or inaccessible commit holding dir "
                        f"for staged Tart VM {cand_staging!r}"
                    )
                holding_present: bool | None = (
                    _lstat_presence(holding_path) if holding_path is not None else False
                )
                if holding_present is None:
                    holding_parent = holding_path.parent if holding_path is not None else vms_dir
                    raise FabricError(
                        f"Unable to inspect quarantined Tart VM slot {holding_path} for "
                        f"{clean_name!r}; refusing to assume absence.",
                        hint=(
                            f"Restore permissions on {holding_parent} and retry to recover "
                            "the quarantined clone."
                        ),
                    )
                stage_on_disk = stage_present is True
                holding_on_disk = holding_present is True
                if cand_staging not in live_names and not stage_on_disk and not holding_on_disk:
                    continue
                if not rec["clone_completed"] or rec["staged_identity"] is None:
                    retained_unverified_stages.append(cand_staging)
                    continue
                cand_runtimes = list(rec["verified_runtimes"])
                runtime_ok = spec.runtime is None or runtime_matches(
                    spec.runtime, cand_runtimes, platform="macos"
                )
                expected_runtime_set = {rt.lower() for rt in verified_source_runtimes}
                cand_runtime_set = {rt.lower() for rt in cand_runtimes}
                if (
                    rec["source"] != source
                    or not runtime_ok
                    or cand_runtime_set != expected_runtime_set
                ):
                    continue
                # Inspect confirmed on-disk stages directly (even when omitted from `tart list`,
                # e.g. Tart 2.24.0 omits VMs missing `nvram.bin`) so missing required files
                # report the exact file rather than a generic identity mismatch.
                active_stage_dir: Path | None
                if holding_on_disk and holding_path is not None:
                    active_stage_dir = holding_path
                elif stage_on_disk:
                    active_stage_dir = vms_dir / cand_staging
                else:
                    active_stage_dir = None

                live_stage_identity: dict[str, Any] | None = None
                if active_stage_dir is not None:
                    stage_req_status, stage_req_detail = _check_tart_vm_required_files(
                        active_stage_dir
                    )
                    if stage_req_status == "inspection_error":
                        raise FabricError(
                            f"Unable to inspect staged Tart VM {cand_staging!r} for "
                            f"{clean_name!r} ({stage_req_detail}); refusing to publish.",
                            hint=(
                                f"Check filesystem health/permissions on {active_stage_dir} "
                                "and retry."
                            ),
                        )
                    if stage_req_status == "missing":
                        raise FabricError(
                            f"Staged Tart VM {cand_staging!r} for {clean_name!r} is incomplete "
                            f"({stage_req_detail}); refusing to publish.",
                            hint=(
                                f"Inspect or remove {active_stage_dir} and retry ensure_device()."
                            ),
                        )
                    stage_id_status, live_stage_identity, stage_id_detail = (
                        self._inspect_vm_instance_identity_at_dir(active_stage_dir)
                    )
                    if stage_id_status == "inspection_error":
                        raise FabricError(
                            f"Unable to inspect identity of staged Tart VM {cand_staging!r} "
                            f"for {clean_name!r} ({stage_id_detail}); refusing to publish.",
                            hint=(
                                f"Check filesystem health/permissions on {active_stage_dir} "
                                "and retry."
                            ),
                        )
                if live_stage_identity is None or not _vm_identities_match(
                    live_stage_identity, rec["staged_identity"]
                ):
                    raise FabricError(
                        f"Staged Tart VM {cand_staging!r} for {clean_name!r} failed identity "
                        "verification (staged VM or guest disk was modified or replaced "
                        "outside simbox); refusing to promote.",
                        hint=(
                            f"Inspect or remove {cand_staging!r} manually via "
                            f"'tart delete {cand_staging}' before retrying."
                        ),
                    )
                if staging_name is None:
                    staging_name = cand_staging
                    created_identity = dict(rec["staged_identity"])
                    verified_source_runtimes = cand_runtimes
                    recovered_from_staging = True
                    active_stage_record = dict(rec)
                    if holding_on_disk:
                        resumed_commit_scope = rec["commit_scope"]
                        resumed_commit_slot = rec["commit_slot"]

            if staging_name is None:
                if len(retained_unverified_stages) >= _MAX_RETAINED_UNVERIFIED_STAGES:
                    joined = ", ".join(retained_unverified_stages)
                    raise FabricError(
                        f"Refusing to start another Tart clone for {clean_name!r}: "
                        f"{len(retained_unverified_stages)} unverified staged VMs are already "
                        f"retained ({joined}).",
                        hint=(
                            "Inspect or remove stale stages manually via 'tart delete <stage>' "
                            "before retrying."
                        ),
                    )
                # Explicit disk-space guard BEFORE downloading a large OCI image.
                if "/" in source:
                    disk_err = self._check_oci_clone_disk_space(
                        clean_name=clean_name,
                        source=source,
                        started=started,
                        tart_home=tart_home_resolved,
                        broken_root_symlink=broken_root_symlink,
                    )
                    if disk_err is not None:
                        return disk_err

                # Two-phase staging clone: persist a destination-scoped durable staging
                # journal BEFORE cloning into a unique private staging VM name, capture &
                # persist the staged VM's identity once cloning completes, write final
                # provenance, and publish via identity-verified atomic no-replace rename.
                self._verify_ensure_store_available(tart_home_resolved, ensure_store_fs_id)
                staging_name = f"{_TART_STAGING_PREFIX}{secrets.token_hex(8)}"
                while (
                    staging_name in live_names
                    or staging_name == clean_name
                    or os.path.lexists(vms_dir / staging_name)
                    or os.path.lexists(
                        self._vm_staging_record_path(
                            clean_name,
                            staging_name,
                            tart_home=tart_home_resolved,
                        )
                    )
                ):
                    staging_name = f"{_TART_STAGING_PREFIX}{secrets.token_hex(8)}"

                stage_created_at = utc_now_iso()
                self._save_vm_staging_record(
                    clean_name,
                    staging_name,
                    {
                        "schema_version": _VM_META_SCHEMA_VERSION,
                        "vm_name": clean_name,
                        "staging_name": staging_name,
                        "tart_home": resolved_store,
                        "source": source,
                        "verified_runtimes": verified_source_runtimes,
                        "clone_completed": False,
                        "staged_identity": None,
                        "commit_scope": None,
                        "commit_slot": None,
                        "created_at": stage_created_at,
                    },
                    tart_home=tart_home_resolved,
                )

                # Neither source nor staging_name can start with '-' (validated above).
                self._verify_ensure_store_available(tart_home_resolved, ensure_store_fs_id)
                clone_proc = self._run_tool(
                    [tart_bin, "clone", source, staging_name],
                    timeout=self._clone_timeout,
                    max_bytes=_MAX_TOOL_OUTPUT_BYTES,
                    tart_home=tart_home_resolved,
                )
                if clone_proc.returncode != 0:
                    # Reconcile whether `tart clone` already moved the stage into local
                    # storage before failing (e.g. disk-reclamation failure in Tart 2.24.0).
                    # Retire the staging journal ONLY when absence is positively confirmed.
                    try:
                        post_vms = self._list_local_vms(
                            tart_bin,
                            timeout=min(self._tart_timeout, _DEFAULT_STOP_CONFIRM_TIMEOUT),
                            tart_home=tart_home_resolved,
                        )
                        self._verify_ensure_store_available(
                            tart_home_resolved,
                            ensure_store_fs_id,
                        )
                        stage_in_inventory = any(vm["name"] == staging_name for vm in post_vms)
                    except (FabricError, OSError):
                        stage_in_inventory = True
                    stage_dir_present = _lstat_presence(vms_dir / staging_name)
                    stage_retained = stage_in_inventory or (stage_dir_present is not False)
                    if not stage_retained:
                        self._remove_vm_staging_record(
                            clean_name,
                            staging_name,
                            tart_home=tart_home_resolved,
                        )
                    detail = sanitize_single_line(clone_proc.stderr or clone_proc.stdout)
                    msg = (
                        f"Failed to clone Tart VM {clean_name!r} from {source!r} "
                        f"(exit {clone_proc.returncode})"
                    )
                    if stage_retained:
                        msg = (
                            f"{msg}; retained staging record for {staging_name!r} because "
                            "the staged VM exists or could not be confirmed absent"
                        )
                    if detail:
                        msg = f"{msg}: {detail}"
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="ensure-device",
                        device=clean_name,
                        detail=sanitize_detail(msg),
                        duration_ms=self._duration_ms(started),
                        data={
                            "action": "clone_failed",
                            "created": False,
                            "device_id": clean_name,
                            "source": source,
                            "staging_name": staging_name,
                            "stage_retained": stage_retained,
                            "retained_unverified_stages": list(retained_unverified_stages),
                            "returncode": clone_proc.returncode,
                            "lifecycle_transition": "noop",
                            "prior_state": "absent",
                            "state": "absent",
                        },
                    )

                self._verify_ensure_store_available(tart_home_resolved, ensure_store_fs_id)
                if local_template_identity is not None:
                    post_src_status, post_src_id, post_src_detail = (
                        self._inspect_vm_instance_identity_at_dir(vms_dir / source)
                    )
                    if (
                        post_src_status != "ok"
                        or post_src_id is None
                        or not _vm_identities_match(post_src_id, local_template_identity)
                    ):
                        raise FabricError(
                            f"Local Tart template {source!r} changed or became unreadable "
                            f"during clone ({post_src_detail or 'instance identity mismatch'}); "
                            f"refusing to publish staged clone {staging_name!r} with previous "
                            "runtime provenance.",
                            hint=(
                                f"Inspect {source!r} and remove staged VM {staging_name!r} via "
                                f"'tart delete {staging_name}' before retrying."
                            ),
                        )

                clone_req_status, clone_req_detail = _check_tart_vm_required_files(
                    vms_dir / staging_name
                )
                if clone_req_status != "ok":
                    raise FabricError(
                        f"Staged Tart VM {staging_name!r} for {clean_name!r} is incomplete "
                        f"({clone_req_detail}); refusing to publish an incomplete clone.",
                        hint=(
                            "Verify TART_HOME matches Tart's local VM storage and inspect or "
                            f"remove {staging_name!r} via 'tart delete {staging_name}'."
                        ),
                    )
                created_identity = self._read_vm_instance_identity_at_dir(vms_dir / staging_name)
                if created_identity is None:
                    raise FabricError(
                        f"Unable to verify instance identity for staged Tart VM {staging_name!r} "
                        f"under {vms_dir / staging_name}; "
                        "refusing to publish an unverified clone.",
                        hint=(
                            "Verify TART_HOME matches Tart's local VM storage and inspect or "
                            f"remove {staging_name!r} via 'tart delete {staging_name}'."
                        ),
                    )
                # Durably record completion + exact staged identity in the destination-scoped
                # staging journal BEFORE attempting final provenance publication.
                active_stage_record = {
                    "schema_version": _VM_META_SCHEMA_VERSION,
                    "vm_name": clean_name,
                    "staging_name": staging_name,
                    "tart_home": resolved_store,
                    "source": source,
                    "verified_runtimes": verified_source_runtimes,
                    "clone_completed": True,
                    "staged_identity": created_identity,
                    "commit_scope": None,
                    "commit_slot": None,
                    "created_at": stage_created_at,
                }
                try:
                    self._save_vm_staging_record(
                        clean_name,
                        staging_name,
                        active_stage_record,
                        tart_home=tart_home_resolved,
                    )
                except (FabricError, OSError) as stage_exc:
                    raise FabricError(
                        f"Failed to commit verified staging identity for {clean_name!r} "
                        f"(stage {staging_name!r}): {stage_exc}. Preserved staged clone "
                        "without publishing or issuing an unfenced name-based 'tart delete'.",
                        hint=(
                            "Free disk space and retry ensure_device() to clone cleanly in a "
                            f"new transaction, and optionally remove {staging_name!r} via "
                            f"'tart delete {staging_name}'."
                        ),
                    ) from stage_exc

            if created_identity is None:
                raise FabricError(
                    f"Missing verified instance identity for staged Tart VM {staging_name!r}"
                )
            self._verify_ensure_store_available(tart_home_resolved, ensure_store_fs_id)
            # Persist final destination provenance BEFORE atomic no-replace publication.
            # If this write fails (e.g. ENOSPC), `clean_name` is NOT yet published, the
            # per-transaction staging journal already holds `clone_completed=True` +
            # `staged_identity`, and a fresh `simbox up` process after freeing space
            # verifies the exact staged clone and completes publication cleanly.
            record: dict[str, Any] = {
                "schema_version": _VM_META_SCHEMA_VERSION,
                "vm_name": clean_name,
                "tart_home": resolved_store,
                "source": source,
                "verified_runtimes": verified_source_runtimes,
                "instance_identity": created_identity,
                "cloned_at": utc_now_iso(),
            }
            try:
                self._save_vm_meta_record(clean_name, record, tart_home=tart_home_resolved)
                provenance_recorded = True
            except (FabricError, OSError) as meta_exc:
                raise FabricError(
                    f"Failed to persist Tart VM metadata for {clean_name!r}: "
                    f"{meta_exc}. Preserved staged clone {staging_name!r} without "
                    "publishing or issuing an unfenced name-based 'tart delete'.",
                    hint=(
                        f"Free disk space under {self.paths.home} and retry "
                        "ensure_device() to complete publication cleanly."
                    ),
                ) from meta_exc

            # Publish staged VM with identity-verified, crash-recoverable atomic no-replace
            # commit so neither a replaced stage, an interruption mid-publish, nor a
            # concurrently created destination VM can lose or overwrite a verified VM.
            pub_status, pub_detail = self._publish_staged_vm_noreplace(
                staging_name,
                clean_name,
                expected_identity=created_identity,
                staging_record=active_stage_record,
                resumed_commit_scope=resumed_commit_scope,
                resumed_commit_slot=resumed_commit_slot,
                tart_home=tart_home_resolved,
                expected_store_fs_id=ensure_store_fs_id,
            )
            if pub_status != "ok":
                post_rename_failure = pub_status in (
                    "publish_sync_failed",
                    "publish_verification_failed",
                    "publish_identity_mismatch",
                )
                preserve_published_records = pub_status in (
                    "publish_sync_failed",
                    "publish_verification_failed",
                )
                if provenance_recorded and not preserve_published_records:
                    self._remove_vm_meta_record(clean_name, tart_home=tart_home_resolved)
                stage_retained = pub_status != "publish_identity_mismatch"
                if not stage_retained:
                    self._remove_vm_staging_record(
                        clean_name,
                        staging_name,
                        tart_home=tart_home_resolved,
                    )
                dest_confirmed_absent = (
                    not post_rename_failure
                    and pub_status != "destination_exists"
                    and _lstat_presence(vms_dir / clean_name) is False
                )
                reported_state = "absent" if dest_confirmed_absent else "unknown"
                reported_transition = "unconfirmed" if post_rename_failure else "noop"
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="ensure-device",
                    device=clean_name,
                    detail=sanitize_detail(pub_detail),
                    duration_ms=self._duration_ms(started),
                    data={
                        "action": pub_status,
                        "created": False,
                        "device_id": clean_name,
                        "source": source,
                        "staging_name": staging_name,
                        "stage_retained": stage_retained,
                        "retained_unverified_stages": list(retained_unverified_stages),
                        "lifecycle_transition": reported_transition,
                        "prior_state": "absent",
                        "state": reported_state,
                    },
                )

            self._remove_vm_staging_record(
                clean_name,
                staging_name,
                tart_home=tart_home_resolved,
            )

            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="ensure-device",
                device=clean_name,
                detail=f"Cloned Tart VM {clean_name!r} from {source!r}",
                duration_ms=self._duration_ms(started),
                data={
                    "action": "cloned",
                    "created": True,
                    "device_id": clean_name,
                    "source": source,
                    "verified_runtimes": verified_source_runtimes,
                    "provenance_recorded": provenance_recorded,
                    "recovered_from_staging": recovered_from_staging,
                    "retained_unverified_stages": list(retained_unverified_stages),
                    "lifecycle_transition": "noop",
                    "prior_state": "absent",
                    "state": "stopped",
                    "running": False,
                },
            )

    def boot_device(
        self,
        device_name: str,
        *,
        preset: str | None = None,
        dry_run: bool = False,
        suspendable: bool = True,
        boot_timeout: float = _DEFAULT_BOOT_TIMEOUT,
    ) -> DriverActionResult:
        """Boot a local Tart VM headless under Apple 2-VM-per-host SLA admission control."""
        boot_op_id = secrets.token_hex(12)
        self._begin_boot_transition(boot_op_id, device_name if isinstance(device_name, str) else "")
        try:
            return self._boot_device_impl(
                boot_op_id=boot_op_id,
                device_name=device_name,
                preset=preset,
                dry_run=dry_run,
                suspendable=suspendable,
                boot_timeout=boot_timeout,
            )
        except BaseException as exc:
            self._attach_exception_boot_context(exc, boot_op_id)
            raise
        finally:
            self._finish_boot_transition(boot_op_id)

    @staticmethod
    def _build_duplicate_reservation_error(
        clean_name: str,
        dup_entry: Mapping[str, Any],
    ) -> FabricError:
        """Build structured duplicate-reservation error without misdirecting to ``owner_pid``."""
        owner_pid = dup_entry["pid"]
        dup_child_pid = dup_entry.get("child_pid")
        dup_suffix = (
            f" (cleanup interrupted, child_pid={dup_child_pid})"
            if dup_entry.get("cleanup_interrupted")
            else ""
        )
        if dup_entry.get("cleanup_interrupted") and (
            dup_entry.get("prior_state") == "suspended"
            or (dup_entry.get("cleanup_retry_needed") and dup_entry.get("prior_state") != "stopped")
        ):
            if dup_child_pid is not None:
                dup_hint = (
                    f"Saved suspended session detected: inspect child PID "
                    f"{dup_child_pid} (e.g. 'ps -o pid,lstart,args -p <pid>') and "
                    "terminate ONLY the stalled 'tart run' process (avoid 'tart stop', "
                    "which discards the saved suspended session) before retrying."
                )
            else:
                dup_hint = (
                    "Saved suspended session detected (Tart child PID is unknown): "
                    f"identify the stalled 'tart run' process for {clean_name!r} "
                    "independently and terminate ONLY that 'tart run' process (avoid "
                    "'tart stop', which discards the saved suspended session) before "
                    "retrying."
                )
        elif dup_entry.get("cleanup_retry_needed"):
            if dup_child_pid is not None:
                dup_hint = (
                    f"Deferred rollback could not verify/terminate child PID "
                    f"{dup_child_pid} without risking a concurrent suspend: inspect "
                    "and terminate the stalled 'tart run' process (or stop the VM once "
                    "confirmed safe) before retrying."
                )
            else:
                dup_hint = (
                    "Deferred rollback could not verify/terminate the failed boot "
                    "because the Tart child PID is unknown: identify the stalled "
                    f"'tart run' process for {clean_name!r} independently and "
                    "terminate it (or stop the VM once confirmed safe) before retrying."
                )
        else:
            dup_hint = "Wait for the in-flight startup to finish or stop the VM before retrying."
        return FabricError(
            f"Tart VM {clean_name!r} already has an active startup reservation "
            f"(pid={owner_pid}){dup_suffix}; concurrent boot of the same VM is not "
            "permitted",
            hint=dup_hint,
        )

    @staticmethod
    def _assert_pre_spawn_deadline(
        clean_name: str,
        *,
        clean_timeout: float,
        deadline: float,
    ) -> None:
        if deadline - time.monotonic() <= 0.0:
            raise _TartBootFailure(
                f"Timed out after {clean_timeout:g}s before spawning 'tart run' "
                f"for Tart VM {clean_name!r}"
            )

    def _boot_device_impl(
        self,
        *,
        boot_op_id: str,
        device_name: str,
        preset: str | None,
        dry_run: bool,
        suspendable: bool,
        boot_timeout: float,
    ) -> DriverActionResult:
        try:
            clean_name = validate_driver_device_name(device_name)
            self._update_boot_transition(boot_op_id, device=clean_name)
            clean_preset = _validate_tart_source(preset, "preset") if preset is not None else None
            if not isinstance(dry_run, bool):
                raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
            if not isinstance(suspendable, bool):
                raise FabricError(f"suspendable must be a bool, got {type(suspendable).__name__}")
            clean_timeout = validate_positive_timeout(
                boot_timeout,
                "boot_timeout",
                max_value=_MAX_TIMEOUT_SECONDS,
                error_cls=FabricError,
            )
        except BaseException as exc:
            self._attach_exception_boot_context(exc, boot_op_id)
            raise

        started = time.monotonic()
        if dry_run:
            preview_argv = [
                "tart",
                "run",
                "--no-graphics",
                *(["--suspendable"] if suspendable else []),
                clean_name,
            ]
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=f"Dry-run: would boot Tart VM {clean_name!r}",
                duration_ms=self._duration_ms(started),
                data={
                    "dry_run": True,
                    "boot_op_id": boot_op_id,
                    "boot_transition": self._snapshot_boot_transition(boot_op_id),
                    "device_id": clean_name,
                    "preset": clean_preset,
                    "suspendable": suspendable,
                    "boot_timeout": clean_timeout,
                    "argv": preview_argv,
                    "lifecycle_transition": "noop",
                    "prior_state": "unknown",
                    "did_transition": False,
                    "partial_boot": False,
                    "guest_exec_ready": False,
                },
            )

        # Single monotonic startup deadline shared across admission lock, VM list,
        # readiness polling, `tart ip --wait`, and startup reservation release.
        # Rollback uses its own bounded budget.
        deadline = started + clean_timeout
        try:
            tart_bin = self._require_binary(
                "tart",
                hint=(
                    "Install Tart on bare-metal Apple Silicon ('brew install cirruslabs/cli/tart')."
                ),
            )
        except BaseException as exc:
            self._attach_exception_boot_context(exc, boot_op_id)
            raise

        reservation_token: str | None = None
        reservation_held = False
        prior_state = "unknown"
        admitted_tart_home: Path | None = None
        admitted_store_fs_id: tuple[int, int] | None = None

        # 1. Inspect live VMs and enforce Apple's 2-VM-per-host SLA under cross-process lock.
        rem_for_lock = deadline - time.monotonic()
        if rem_for_lock <= 0.0:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=(
                    f"Timed out after {clean_timeout:g}s before acquiring Tart SLA lock "
                    f"for {clean_name!r}"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "boot_op_id": boot_op_id,
                    "boot_transition": self._snapshot_boot_transition(boot_op_id),
                    "device_id": clean_name,
                    "prior_state": "unknown",
                    "lifecycle_transition": "noop",
                    "did_transition": False,
                    "partial_boot": False,
                    "guest_exec_ready": False,
                },
            )

        try:
            with self._sla_lock(timeout=min(self._sla_lock_timeout, rem_for_lock)):
                admitted_tart_home = self._resolved_tart_home()
                current_store = str(admitted_tart_home)
                admitted_store_fs_id = self._inspect_admitted_store_fs_identity(admitted_tart_home)
                current_store_id = _store_identity_token(current_store, admitted_store_fs_id)

                # Reconcile SLA ledger BEFORE reading the current store's VM inventory so any
                # VM whose Simbox owner exited after starting Tart is ALWAYS observed in the
                # post-reconciliation `tart list` snapshot (never dropped between list & prune).
                now = time.time()
                active_reservations, known_stores, mutated = self._load_and_reconcile_sla_ledger(
                    now=now
                )
                # Finish any previously inconclusive release handoff for our own startup token
                # once ledger I/O recovers so retries can cleanly observe `already_running`.
                mutated = self._finish_pending_release_tokens(
                    active_reservations,
                    known_stores=known_stores,
                    mutated=mutated,
                )
                # Recover any failed boot whose cleanup hit a transient ownership-read error
                # once ledger I/O recovers (never handing off a failed boot as `already_running`).
                mutated = self._recover_pending_failed_cleanups(
                    active_reservations,
                    known_stores=known_stores,
                    mutated=mutated,
                    tart_bin=tart_bin,
                    deadline=deadline,
                    now=now,
                )

                rem_for_list = deadline - time.monotonic()
                if rem_for_list <= 0.0:
                    if mutated:
                        self._save_sla_ledger(active_reservations, known_stores=known_stores)
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=clean_name,
                        detail=(
                            f"Timed out after {clean_timeout:g}s before inspecting local Tart VMs "
                            f"for {clean_name!r}"
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "boot_op_id": boot_op_id,
                            "boot_transition": self._snapshot_boot_transition(boot_op_id),
                            "device_id": clean_name,
                            "prior_state": "unknown",
                            "lifecycle_transition": "noop",
                            "did_transition": False,
                            "partial_boot": False,
                            "guest_exec_ready": False,
                        },
                    )
                vms = self._list_local_vms(
                    tart_bin,
                    timeout=min(self._tart_timeout, rem_for_list),
                    tart_home=admitted_tart_home,
                )
                existing = next((vm for vm in vms if vm["name"] == clean_name), None)
                if existing is None:
                    if mutated:
                        self._save_sla_ledger(active_reservations, known_stores=known_stores)
                    self._update_boot_transition(
                        boot_op_id,
                        prior_state="absent",
                        did_transition=False,
                        partial_boot=False,
                        attempted=False,
                    )
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=clean_name,
                        detail=(
                            f"Tart VM {clean_name!r} does not exist locally; clone it first via "
                            "ensure_device() or 'tart clone'."
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "boot_op_id": boot_op_id,
                            "boot_transition": self._snapshot_boot_transition(boot_op_id),
                            "device_id": clean_name,
                            "prior_state": "absent",
                            "state": "absent",
                            "running": False,
                            "lifecycle_transition": "noop",
                            "did_transition": False,
                            "partial_boot": False,
                            "guest_exec_ready": False,
                        },
                    )

                prior_state = str(existing["state"])
                self._update_boot_transition(
                    boot_op_id,
                    prior_state=prior_state,
                    preserve_saved_state=prior_state == "suspended",
                )

                identity = self._topology_identity(
                    admitted_tart_home, admitted_store_fs_id, clean_name
                )
                if identity is not None:
                    self._update_boot_transition(boot_op_id, tart_identity=identity)

                # Check non-expiring kernel rollback fence BEFORE checking `dup_res_key` or
                # `existing["running"]` so an arbitrarily long stall / host sleep during another
                # boot's rollback can NEVER allow concurrent adoption or duplicate boot.
                self._ensure_no_active_rollback_fence(
                    admitted_tart_home=admitted_tart_home,
                    vm_name=clean_name,
                    store_fs_id=admitted_store_fs_id,
                    active_reservations=active_reservations,
                    known_stores=known_stores,
                    mutated=mutated,
                )

                # Check active startup reservation for THIS (store_identity, vm_name) BEFORE
                # returning `already_running`, even when `tart list` already reports
                # `Running: true` (an owning boot may still be waiting on `tart ip`).
                dup_res_key = self._find_sla_reservation_key(
                    active_reservations,
                    store=current_store,
                    vm_name=clean_name,
                    store_fs_id=admitted_store_fs_id,
                )
                if dup_res_key is not None:
                    if mutated:
                        self._save_sla_ledger(active_reservations, known_stores=known_stores)
                    raise self._build_duplicate_reservation_error(
                        clean_name, active_reservations[dup_res_key]
                    )

                if existing["running"] is True:
                    updated_stores = self._merge_known_stores_dedup_fs(
                        known_stores,
                        current_store,
                        admitted_store_fs_id,
                    )
                    if mutated or updated_stores != known_stores:
                        self._save_sla_ledger(active_reservations, known_stores=updated_stores)
                    self._update_boot_transition(
                        boot_op_id,
                        prior_state="running",
                        did_transition=False,
                        partial_boot=False,
                        attempted=False,
                    )
                    return DriverActionResult(
                        ok=True,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=clean_name,
                        detail=f"Tart VM {clean_name!r} is already running",
                        duration_ms=self._duration_ms(started),
                        data={
                            "boot_op_id": boot_op_id,
                            "boot_transition": self._snapshot_boot_transition(boot_op_id),
                            "device_id": clean_name,
                            "prior_state": "running",
                            "state": "running",
                            "running": True,
                            "lifecycle_transition": "already_running",
                            "already_booted": True,
                            "did_transition": False,
                            "partial_boot": False,
                            "guest_exec_ready": False,
                        },
                    )

                if deadline - time.monotonic() <= 0.0:
                    if mutated:
                        self._save_sla_ledger(active_reservations, known_stores=known_stores)
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=clean_name,
                        detail=(
                            f"Timed out after {clean_timeout:g}s during SLA admission "
                            f"for Tart VM {clean_name!r}"
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "boot_op_id": boot_op_id,
                            "boot_transition": self._snapshot_boot_transition(boot_op_id),
                            "device_id": clean_name,
                            "prior_state": prior_state,
                            "lifecycle_transition": "noop",
                            "did_transition": False,
                            "partial_boot": False,
                            "guest_exec_ready": False,
                        },
                    )

                # Observe live running instances across ALL coordinated Tart stores sharing
                # this SIMBOX_HOME, identifying each store by `(st_dev, st_ino)`.
                # Fail closed if any existing coordinated store cannot be inspected reliably.
                (
                    live_running_instances,
                    store_display_names,
                    path_to_store_id,
                    all_kept_stores,
                    stores_mutated,
                    timed_out_store,
                ) = self._observe_coordinated_sla_stores(
                    tart_bin=tart_bin,
                    current_store=current_store,
                    current_fs_id=admitted_store_fs_id,
                    current_vms=vms,
                    active_reservations=active_reservations,
                    known_stores=known_stores,
                    deadline=deadline,
                )
                if timed_out_store is not None:
                    if mutated:
                        self._save_sla_ledger(active_reservations, known_stores=known_stores)
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=clean_name,
                        detail=(
                            f"Timed out after {clean_timeout:g}s while checking coordinated "
                            f"Tart store {timed_out_store!r} during SLA admission for "
                            f"{clean_name!r}"
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "boot_op_id": boot_op_id,
                            "boot_transition": self._snapshot_boot_transition(boot_op_id),
                            "device_id": clean_name,
                            "prior_state": prior_state,
                            "lifecycle_transition": "noop",
                            "did_transition": False,
                            "partial_boot": False,
                            "guest_exec_ready": False,
                        },
                    )

                active_instances, active_names = self._combine_and_format_sla_instances(
                    current_store_id=current_store_id,
                    live_running_instances=live_running_instances,
                    active_reservations=active_reservations,
                    store_display_names=store_display_names,
                    path_to_store_id=path_to_store_id,
                )
                target_instance = (current_store_id, clean_name)

                if len(active_instances | {target_instance}) > MAX_CONCURRENT_TART_VMS:
                    if mutated or stores_mutated:
                        self._save_sla_ledger(active_reservations, known_stores=all_kept_stores)
                    raise FabricError(
                        f"Cannot boot Tart VM {clean_name!r}: Apple macOS SLA permits at most "
                        f"{MAX_CONCURRENT_TART_VMS} concurrent macOS VMs per physical Mac host; "
                        f"active VMs: {active_names}",
                        hint=(
                            "Stop or suspend one of the active Tart VMs before booting another "
                            "(e.g. 'tart stop <vm>' or driver.suspend_device('<vm>'))."
                        ),
                    )

                reservation_token = secrets.token_hex(16)
                ttl = max(clean_timeout + 60.0, self._sla_reservation_ttl)
                res_key = _sla_reservation_key(
                    current_store,
                    clean_name,
                    store_fs_id=admitted_store_fs_id,
                )
                res_entry: dict[str, Any] = {
                    "tart_home": current_store,
                    "vm_name": clean_name,
                    "pid": os.getpid(),
                    "token": reservation_token,
                    "prior_state": prior_state,
                    "acquired_at": now,
                    "expires_at": now + ttl,
                }
                if admitted_store_fs_id is not None:
                    res_entry["store_dev"] = admitted_store_fs_id[0]
                    res_entry["store_ino"] = admitted_store_fs_id[1]
                active_reservations[res_key] = res_entry
                try:
                    self._save_sla_ledger(active_reservations, known_stores=all_kept_stores)
                except BaseException:
                    # `atomic_write_bytes` may have published our reservation before a
                    # post-replace failure (e.g. directory `fsync`). Recover ONLY our own
                    # token while still holding the SLA lock so retries are not blocked
                    # and other reservations stay intact.
                    with contextlib.suppress(FabricError, OSError):
                        reloaded, reloaded_stores, _ = self._load_and_reconcile_sla_ledger(
                            now=time.time()
                        )
                        if (
                            res_key in reloaded
                            and reloaded[res_key].get("token") == reservation_token
                        ):
                            reloaded.pop(res_key, None)
                            self._save_sla_ledger(reloaded, known_stores=reloaded_stores)
                    raise
                reservation_held = True
        except BaseException as exc:
            self._attach_exception_boot_context(exc, boot_op_id)
            raise

        # 2. Spawn detached `tart run --no-graphics [--suspendable] <clean_name>` pinned to
        #    `admitted_tart_home` (never re-resolving `TART_HOME` mid-boot).
        run_argv = [tart_bin, "run", "--no-graphics"]
        if suspendable:
            run_argv.append("--suspendable")
        run_argv.append(clean_name)

        proc: subprocess.Popen[bytes] | None = None
        boot_child_fingerprint: dict[str, Any] | None = None
        spawned = False
        running_confirmed = False
        release_attempted = False
        allow_finally_finalize = True
        release_sync_warning: str | None = None
        log_path: Path | None = None
        cleanup_ok: bool | None = None
        cleanup_ownership_unverified = False
        cleanup_retry_eligible: list[bool] = []
        rollback_fence: list[int] = []

        try:
            try:
                self._assert_pre_spawn_deadline(
                    clean_name, clean_timeout=clean_timeout, deadline=deadline
                )
                self._verify_admitted_store_available(admitted_tart_home, admitted_store_fs_id)
                self._check_and_clear_pending_suspend_before_spawn(
                    tart_bin=tart_bin,
                    vm_name=clean_name,
                    tart_home=admitted_tart_home,
                    store_fs_id=admitted_store_fs_id,
                    deadline=deadline,
                )
                self._assert_pre_spawn_deadline(
                    clean_name, clean_timeout=clean_timeout, deadline=deadline
                )

                log_fd, log_path = self._open_vm_log_fd(clean_name)
                try:
                    self._assert_pre_spawn_deadline(
                        clean_name, clean_timeout=clean_timeout, deadline=deadline
                    )
                    self._verify_admitted_store_available(admitted_tart_home, admitted_store_fs_id)
                    self._assert_pre_spawn_deadline(
                        clean_name, clean_timeout=clean_timeout, deadline=deadline
                    )
                    proc = self._spawn_tart_run(
                        run_argv,
                        log_fd=log_fd,
                        tart_home=admitted_tart_home,
                    )
                    spawned = True
                    # Persist fail-safe stop veto as soon as `did_transition=True` is written so
                    # even an interrupt before cleanup verifies ownership never allows topology to
                    # issue an unfenced name-based `stop_device()`.
                    self._update_boot_transition(
                        boot_op_id,
                        attempted=True,
                        did_transition=True,
                        published_live=True,
                    )
                finally:
                    with contextlib.suppress(OSError):
                        os.close(log_fd)

                # Best-effort record detached `tart run` child PID on our reservation so a
                # crashed Simbox owner cannot drop the reservation while its child is alive.
                boot_child_fingerprint = self._record_boot_child_pid(
                    vm_name=clean_name,
                    proc=proc,
                    reservation_held=reservation_held,
                    reservation_token=reservation_token,
                    tart_home=admitted_tart_home,
                    store_fs_id=admitted_store_fs_id,
                    deadline=deadline,
                )

                # 3. Poll `tart list` on `admitted_tart_home` until `Running: true`.
                while True:
                    early_rc = proc.poll()
                    if early_rc is not None:
                        raise _TartBootFailure(
                            f"'tart run' exited prematurely with status {early_rc} for Tart VM "
                            f"{clean_name!r} (log: {log_path})"
                        )
                    self._verify_admitted_store_available(admitted_tart_home, admitted_store_fs_id)
                    rem = deadline - time.monotonic()
                    if rem <= 0.0:
                        break
                    poll_vms = self._list_local_vms(
                        tart_bin,
                        timeout=min(self._tart_timeout, rem),
                        tart_home=admitted_tart_home,
                    )
                    matched = next((vm for vm in poll_vms if vm["name"] == clean_name), None)
                    if matched is not None and matched["running"] is True:
                        running_confirmed = True
                        break
                    rem_after = deadline - time.monotonic()
                    if rem_after <= 0.0:
                        break
                    time.sleep(min(self._poll_interval, rem_after))

                if not running_confirmed:
                    early_rc = proc.poll()
                    if early_rc is not None:
                        raise _TartBootFailure(
                            f"'tart run' exited prematurely with status {early_rc} for Tart VM "
                            f"{clean_name!r} (log: {log_path})"
                        )
                    raise _TartBootFailure(
                        f"Timed out after {clean_timeout:g}s waiting for Tart VM {clean_name!r} "
                        f"to enter running state (log: {log_path})"
                    )

                # Keep `reservation_token` held across `tart ip --wait` and post-IP liveness
                # verification so a mid-wait crash cannot admit a replacement boot of the same
                # VM before this boot's cleanup finishes.

                # 4. Query `tart ip --wait <bounded_secs> <clean_name>` on `admitted_tart_home`.
                self._verify_admitted_store_available(admitted_tart_home, admitted_store_fs_id)
                rem_for_ip = deadline - time.monotonic()
                if rem_for_ip <= 0.0:
                    raise _TartBootFailure(
                        f"Timed out after {clean_timeout:g}s before acquiring IP for Tart VM "
                        f"{clean_name!r}"
                    )
                wait_secs = max(1, min(math.floor(rem_for_ip), math.ceil(clean_timeout)))
                ip_proc = self._run_tool(
                    [tart_bin, "ip", "--wait", str(wait_secs), clean_name],
                    timeout=rem_for_ip,
                    max_bytes=_MAX_TOOL_OUTPUT_BYTES,
                    tart_home=admitted_tart_home,
                )
                if ip_proc.returncode != 0:
                    early_rc = proc.poll()
                    ip_err = sanitize_single_line(ip_proc.stderr or ip_proc.stdout)
                    suffix = f": {ip_err}" if ip_err else ""
                    if early_rc is not None:
                        suffix = f"{suffix} (tart run exited with status {early_rc})"
                    raise _TartBootFailure(
                        f"'tart ip' failed for Tart VM {clean_name!r} (exit {ip_proc.returncode})"
                        f"{suffix}"
                    )
                if _is_stdout_truncated(ip_proc):
                    raise _TartBootFailure(
                        f"'tart ip' output was truncated for Tart VM {clean_name!r}"
                    )
                raw_ip = ip_proc.stdout.strip()
                if (
                    not raw_ip
                    or "\n" in raw_ip
                    or "\r" in raw_ip
                    or has_control_chars(raw_ip)
                    or has_surrogates(raw_ip)
                ):
                    raise _TartBootFailure(
                        f"'tart ip' returned malformed IP output {raw_ip!r} for Tart VM "
                        f"{clean_name!r}"
                    )
                try:
                    validated_ip = str(ipaddress.ip_address(raw_ip))
                except ValueError as exc:
                    raise _TartBootFailure(
                        f"'tart ip' returned invalid IP address {raw_ip!r} for Tart VM "
                        f"{clean_name!r}"
                    ) from exc

                # Re-verify store availability and child liveness BEFORE releasing the
                # reservation so all rollback decisions happen while adoption stays blocked.
                self._verify_admitted_store_available(admitted_tart_home, admitted_store_fs_id)
                post_ip_rc = proc.poll()
                if post_ip_rc is not None:
                    raise _TartBootFailure(
                        f"'tart run' exited with status {post_ip_rc} after IP lease "
                        f"{validated_ip!r} was acquired for Tart VM {clean_name!r} "
                        f"(log: {log_path})"
                    )

                # 5. Irrevocable publication handoff: release startup reservation for
                #    `admitted_tart_home` using remaining startup budget. Any timeout or
                #    liveness failure detected BEFORE removing our token keeps adoption
                #    blocked and rolls back safely; once removal is published on disk,
                #    NEVER re-check `deadline` or terminate a live child.
                if reservation_held and reservation_token is not None:
                    rem_for_release = deadline - time.monotonic()
                    if rem_for_release <= 0.0:
                        raise _TartBootFailure(
                            f"Timed out after {clean_timeout:g}s before releasing SLA reservation "
                            f"for Tart VM {clean_name!r}"
                        )
                    # Persist the stop veto BEFORE any interruptible release/readback call so
                    # even a double KeyboardInterrupt leaves `boot_transition` protecting the
                    # VM from name-based `stop_device`. Do NOT register the token as drainable
                    # until Step A inside `_sla_lock` passes all deadline/liveness checks!
                    release_attempted = True
                    allow_finally_finalize = False
                    self._update_boot_transition(
                        boot_op_id,
                        published_live=True,
                        release_outcome="inconclusive",
                    )
                    release_sync_warning = self._release_sla_reservation(
                        clean_name,
                        expected_token=reservation_token,
                        lock_timeout=min(self._sla_lock_timeout, rem_for_release),
                        tart_home=admitted_tart_home,
                        store_fs_id=admitted_store_fs_id,
                        commit_deadline=deadline,
                        proc=proc,
                    )
                    if release_sync_warning is None:
                        self._discard_pending_release_token(reservation_token)
                    reservation_held = False
                    self._update_boot_transition(
                        boot_op_id,
                        published_live=True,
                        release_outcome="published",
                    )

                # If the child died on its own during release, report failure without
                # issuing a name-based `tart stop` (ownership has already been published,
                # and `proc` is already dead). Live children are NEVER terminated post-release.
                post_release_rc = proc.poll()
                if post_release_rc is not None:
                    raise _TartBootFailure(
                        f"'tart run' exited with status {post_release_rc} while releasing SLA "
                        f"reservation for Tart VM {clean_name!r} (log: {log_path})"
                    )

                return self._build_boot_success_result(
                    boot_op_id=boot_op_id,
                    clean_name=clean_name,
                    validated_ip=validated_ip,
                    prior_state=prior_state,
                    suspendable=suspendable,
                    proc=proc,
                    log_path=log_path,
                    started=started,
                    release_sync_warning=release_sync_warning,
                )
            except (_TartBootFailure, SimboxError, OSError) as exc:
                preserve_saved_state = prior_state == "suspended"
                (
                    reservation_held,
                    allow_finally_finalize,
                    published_live,
                    release_outcome,
                    ownership_confirmed,
                ) = self._classify_boot_error_release_state(
                    vm_name=clean_name,
                    exc=exc,
                    release_attempted=release_attempted,
                    reservation_held=reservation_held,
                    reservation_token=reservation_token,
                    tart_home=admitted_tart_home,
                    store_fs_id=admitted_store_fs_id,
                    rollback_fence_holder=rollback_fence,
                )
                (
                    do_cleanup,
                    partial_boot,
                    cleanup_ok,
                    published_live,
                    cleanup_ownership_unverified,
                ) = self._run_failed_boot_cleanup(
                    boot_op_id=boot_op_id,
                    tart_bin=tart_bin,
                    clean_name=clean_name,
                    proc=proc,
                    prior_state=prior_state,
                    spawned=spawned,
                    running_confirmed=running_confirmed,
                    reservation_held=reservation_held,
                    reservation_token=reservation_token,
                    admitted_tart_home=admitted_tart_home,
                    admitted_store_fs_id=admitted_store_fs_id,
                    ownership_confirmed=ownership_confirmed,
                    rollback_fence=rollback_fence,
                    preserve_saved_state=preserve_saved_state,
                    published_live=published_live,
                    release_outcome=release_outcome,
                    cleanup_retry_eligible_out=cleanup_retry_eligible,
                )
                return self._build_boot_failure_result(
                    boot_op_id=boot_op_id,
                    clean_name=clean_name,
                    exc=exc,
                    prior_state=prior_state,
                    spawned=spawned,
                    do_cleanup=do_cleanup,
                    partial_boot=partial_boot,
                    cleanup_ok=cleanup_ok,
                    preserve_saved_state=preserve_saved_state,
                    published_live=published_live,
                    release_outcome=release_outcome,
                    log_path=log_path,
                    started=started,
                )
            except BaseException as exc:
                # Note: `published_live=True` and `release_outcome="inconclusive"` were ALREADY
                # persisted on `boot_op_id` before entering release/readback, so even a second
                # KeyboardInterrupt inside `_resolve_interrupted_release_state` leaves the veto
                # set and propagates cleanly without permitting topology `stop_device`.
                preserve_saved_state = prior_state == "suspended"
                (
                    reservation_held,
                    allow_finally_finalize,
                    published_live,
                    release_outcome,
                    ownership_confirmed,
                ) = self._resolve_interrupted_release_state(
                    vm_name=clean_name,
                    release_attempted=release_attempted,
                    reservation_held=reservation_held,
                    reservation_token=reservation_token,
                    tart_home=admitted_tart_home,
                    store_fs_id=admitted_store_fs_id,
                    rollback_fence_holder=rollback_fence,
                )
                (
                    do_cleanup,
                    partial_boot,
                    cleanup_ok,
                    published_live,
                    cleanup_ownership_unverified,
                ) = self._run_failed_boot_cleanup(
                    boot_op_id=boot_op_id,
                    tart_bin=tart_bin,
                    clean_name=clean_name,
                    proc=proc,
                    prior_state=prior_state,
                    spawned=spawned,
                    running_confirmed=running_confirmed,
                    reservation_held=reservation_held,
                    reservation_token=reservation_token,
                    admitted_tart_home=admitted_tart_home,
                    admitted_store_fs_id=admitted_store_fs_id,
                    ownership_confirmed=ownership_confirmed,
                    rollback_fence=rollback_fence,
                    preserve_saved_state=preserve_saved_state,
                    published_live=published_live,
                    release_outcome=release_outcome,
                    cleanup_retry_eligible_out=cleanup_retry_eligible,
                )
                self._update_boot_transition(
                    boot_op_id,
                    prior_state=prior_state,
                    did_transition=spawned,
                    partial_boot=partial_boot,
                    attempted=spawned,
                    cleanup_attempted=do_cleanup,
                    cleanup_succeeded=cleanup_ok,
                    preserve_saved_state=preserve_saved_state,
                    published_live=published_live,
                    release_outcome=release_outcome,
                )
                self._attach_exception_boot_context(exc, boot_op_id)
                raise
        finally:
            try:
                if allow_finally_finalize and reservation_held and reservation_token is not None:
                    with contextlib.suppress(FabricError, OSError):
                        self._finalize_failed_boot_reservation(
                            tart_bin=tart_bin,
                            vm_name=clean_name,
                            proc=proc,
                            spawned=spawned,
                            cleanup_ok=cleanup_ok,
                            reservation_token=reservation_token,
                            admitted_tart_home=admitted_tart_home,
                            admitted_store_fs_id=admitted_store_fs_id,
                            prior_state=prior_state,
                            child_fingerprint=boot_child_fingerprint,
                            cleanup_ownership_unverified=cleanup_ownership_unverified,
                            cleanup_retry_eligible=bool(cleanup_retry_eligible),
                            rollback_fence_holder=rollback_fence,
                        )
                        reservation_held = False
            finally:
                self._release_rollback_fences(rollback_fence)

    def _suspend_store_changed_result(
        self,
        clean_name: str,
        exc: _TartBootFailure,
        *,
        prior_state: str,
        started: float,
        lifecycle_transition: str,
    ) -> DriverActionResult:
        """Build a structured failure result when the captured Tart store changes identity."""
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="suspend-device",
            device=clean_name,
            detail=sanitize_detail(str(exc)),
            duration_ms=self._duration_ms(started),
            data={
                "device_id": clean_name,
                "prior_state": prior_state,
                "state": "unknown",
                "running": False,
                "lifecycle_transition": lifecycle_transition,
            },
        )

    def _poll_suspend_confirmation_under_lock(
        self,
        *,
        tart_bin: str,
        clean_name: str,
        prior_state: str,
        marker_state: Literal["dispatch", "invoking", "accepted"],
        accepted_attempt_id: str | None = None,
        accepted_persist_error: str | None = None,
        started: float,
        deadline: float,
        pinned_tart_home: Path,
        pinned_fs_id: tuple[int, int] | None,
    ) -> tuple[
        bool,
        str,
        bool,
        Literal["absent", "dispatch", "invoking", "accepted"],
        str | None,
        DriverActionResult | None,
    ]:
        """Poll ``tart list`` under ``tart-suspend.lock`` verifying captured store on every poll.

        Returns ``(confirmed_suspended, last_state, last_running, final_marker_state,
        remaining_persist_error, early_error_result)``. Never clears store A's pending marker or
        accepts state from a replacement store, and retries persisting an unpersisted ``accepted``
        marker under the lock without resending ``tart suspend``.
        """
        last_state = prior_state
        last_running = True
        saw_confirmed_store_list = False
        persist_err = accepted_persist_error
        marker_path = self._vm_suspend_pending_path(
            pinned_tart_home, clean_name, store_fs_id=pinned_fs_id
        )
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                break
            try:
                self._verify_admitted_store_available(pinned_tart_home, pinned_fs_id)
                if (
                    marker_state == "accepted"
                    and persist_err is not None
                    and accepted_attempt_id is not None
                ):
                    persist_err = self._persist_vm_suspend_accepted(
                        pinned_tart_home,
                        clean_name,
                        store_fs_id=pinned_fs_id,
                        attempt_id=accepted_attempt_id,
                    )
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    break
                poll_vms = self._list_local_vms(
                    tart_bin,
                    timeout=min(self._tart_timeout, rem),
                    tart_home=pinned_tart_home,
                )
                self._verify_admitted_store_available(pinned_tart_home, pinned_fs_id)
            except _TartBootFailure as exc:
                return (
                    False,
                    "unknown",
                    False,
                    marker_state,
                    persist_err,
                    self._suspend_store_changed_result(
                        clean_name,
                        exc,
                        prior_state=prior_state,
                        started=started,
                        lifecycle_transition="unknown",
                    ),
                )
            saw_confirmed_store_list = True
            matched = next((vm for vm in poll_vms if vm["name"] == clean_name), None)
            if matched is None:
                last_state = "absent"
                last_running = False
            else:
                last_state = str(matched["state"])
                last_running = bool(matched["running"])
                if last_running is False and last_state.lower() == "suspended":
                    final_state: Literal["absent", "dispatch", "invoking", "accepted"] = (
                        marker_state
                    )
                    try:
                        self._clear_vm_suspend_pending(
                            pinned_tart_home, clean_name, store_fs_id=pinned_fs_id
                        )
                        final_state = "absent"
                    except (FabricError, OSError):
                        pass
                    _clear_suspend_accepted_unpersisted(marker_path)
                    return (True, last_state, False, final_state, None, None)
            rem_after = deadline - time.monotonic()
            if rem_after <= 0.0:
                break
            time.sleep(min(self._poll_interval, rem_after))

        if saw_confirmed_store_list and last_running is False:
            try:
                self._verify_admitted_store_available(pinned_tart_home, pinned_fs_id)
            except _TartBootFailure as exc:
                return (
                    False,
                    "unknown",
                    False,
                    marker_state,
                    persist_err,
                    self._suspend_store_changed_result(
                        clean_name,
                        exc,
                        prior_state=prior_state,
                        started=started,
                        lifecycle_transition="unknown",
                    ),
                )
            final_state = marker_state
            try:
                self._clear_vm_suspend_pending(
                    pinned_tart_home, clean_name, store_fs_id=pinned_fs_id
                )
                final_state = "absent"
            except (FabricError, OSError):
                pass
            _clear_suspend_accepted_unpersisted(marker_path)
            return (False, last_state, last_running, final_state, None, None)
        return (False, last_state, last_running, marker_state, persist_err, None)

    def _reverify_suspended_after_reconcile(
        self,
        *,
        tart_bin: str,
        clean_name: str,
        prior_state: str,
        clean_timeout: float,
        started: float,
        deadline: float,
        pinned_tart_home: Path,
        pinned_fs_id: tuple[int, int] | None,
    ) -> DriverActionResult:
        """Reconcile stale SLA reservations AFTER releasing ``tart-suspend.lock`` and re-verify."""
        with contextlib.suppress(FabricError, OSError):
            self._reconcile_stale_sla_reservations(
                tart_bin=tart_bin,
                deadline=deadline,
            )
        # Re-verify live state AFTER reconciliation so `suspend_device()` NEVER falsely reports
        # `ok=True, state="suspended"` if reconciliation (or any concurrent action) changed state
        # or if the captured store was replaced!
        rem_post = deadline - time.monotonic()
        if rem_post <= 0.0:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="suspend-device",
                device=clean_name,
                detail=(
                    f"Timed out after {clean_timeout:g}s re-confirming suspended "
                    f"state for Tart VM {clean_name!r} after SLA reconciliation"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "prior_state": prior_state,
                    "state": "unknown",
                    "running": False,
                    "timed_out": True,
                    "lifecycle_transition": "unknown",
                },
            )
        try:
            self._verify_admitted_store_available(pinned_tart_home, pinned_fs_id)
            rem_post = deadline - time.monotonic()
            if rem_post <= 0.0:
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="suspend-device",
                    device=clean_name,
                    detail=(
                        f"Timed out after {clean_timeout:g}s re-confirming suspended "
                        f"state for Tart VM {clean_name!r} after SLA reconciliation"
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "prior_state": prior_state,
                        "state": "unknown",
                        "running": False,
                        "timed_out": True,
                        "lifecycle_transition": "unknown",
                    },
                )
            post_vms = self._list_local_vms(
                tart_bin,
                timeout=min(self._tart_timeout, rem_post),
                tart_home=pinned_tart_home,
            )
            self._verify_admitted_store_available(pinned_tart_home, pinned_fs_id)
        except _TartBootFailure as exc:
            return self._suspend_store_changed_result(
                clean_name,
                exc,
                prior_state=prior_state,
                started=started,
                lifecycle_transition="unknown",
            )
        except (FabricError, OSError) as exc:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="suspend-device",
                device=clean_name,
                detail=(
                    f"Failed to re-confirm suspended state for Tart VM "
                    f"{clean_name!r} after SLA reconciliation: "
                    f"{sanitize_detail(str(exc))}"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "prior_state": prior_state,
                    "state": "unknown",
                    "running": False,
                    "lifecycle_transition": "unknown",
                },
            )
        post_matched = next((vm for vm in post_vms if vm["name"] == clean_name), None)
        post_state = str(post_matched["state"]) if post_matched is not None else "absent"
        post_running = bool(post_matched["running"]) if post_matched is not None else False
        if post_running is False and post_state.lower() == "suspended":
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="suspend-device",
                device=clean_name,
                detail=f"Suspended Tart VM {clean_name!r}",
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "prior_state": prior_state,
                    "state": "suspended",
                    "running": False,
                    "lifecycle_transition": "suspended",
                },
            )
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="suspend-device",
            device=clean_name,
            detail=(
                f"Tart VM {clean_name!r} did not remain suspended after SLA "
                f"reconciliation (state={post_state!r}, running={post_running!r})"
            ),
            duration_ms=self._duration_ms(started),
            data={
                "device_id": clean_name,
                "prior_state": prior_state,
                "state": post_state,
                "running": post_running,
                "lifecycle_transition": "unknown",
            },
        )

    def _dispatch_suspend_command_under_lock(
        self,
        *,
        tart_bin: str,
        clean_name: str,
        prior_state: str,
        marker_state: Literal["absent", "invoking"],
        prior_attempt_id: str | None = None,
        clean_timeout: float,
        started: float,
        deadline: float,
        pinned_tart_home: Path,
        pinned_fs_id: tuple[int, int] | None,
    ) -> tuple[
        Literal["dispatch", "invoking", "accepted"],
        str | None,
        str | None,
        DriverActionResult | None,
    ]:
        """Persist fail-closed ``dispatch`` marker, invoke ``tart suspend``, finalize marker.

        Returns ``(effective_marker_state, attempt_id, persist_error, early_failure_result)``.
        - Writes fail-closed ``dispatch`` (with a unique ``attempt_id``) BEFORE running
          ``tart suspend`` so even a total post-exit disk failure or ``SIGKILL`` never leaves
          a resendable ``invoking`` marker on disk across processes.
        - Confirmed pre-launch errors (``_TartCommandLaunchError``) restore prior state (clear if
          ``absent`` or restore ``invoking``) and re-raise.
        - Observed negative returncodes (signal termination) downgrade ``dispatch`` -> ``invoking``
          so operator-authorized ``allow_resend_unconfirmed=True`` recovery remains available
          (staying fail-closed as ``dispatch`` if the downgrade cannot be written).
        - Non-launch exceptions from ``_run_tool()`` (``KeyboardInterrupt``, timeout, post-launch
          I/O errors) hide whether Tart exited 0 -> preserve fail-closed ``dispatch`` on disk so
          an accepted suspend is NEVER made eligible for resend.
        - Positive returncodes clear the marker and return failure.
        - Exit 0 upgrades ``dispatch`` -> ``accepted`` via atomic replace -> ``.accepted.json``
          sidecar, surfacing any total persistence failure without offering resend.
        """
        rem_cmd = deadline - time.monotonic()
        if rem_cmd <= 0.0:
            return (
                "invoking",
                prior_attempt_id,
                None,
                DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="suspend-device",
                    device=clean_name,
                    detail=(
                        f"Timed out after {clean_timeout:g}s before suspending Tart VM "
                        f"{clean_name!r}"
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "prior_state": prior_state,
                        "state": prior_state,
                        "running": True,
                        "timed_out": True,
                        "lifecycle_transition": "noop",
                    },
                ),
            )

        wrote_fresh = marker_state == "absent"
        attempt_id = secrets.token_hex(16)

        def _rollback_pre_launch_marker() -> None:
            if wrote_fresh:
                with contextlib.suppress(FabricError, OSError):
                    self._clear_vm_suspend_pending(
                        pinned_tart_home, clean_name, store_fs_id=pinned_fs_id
                    )
            else:
                self._downgrade_vm_suspend_to_invoking(
                    pinned_tart_home,
                    clean_name,
                    store_fs_id=pinned_fs_id,
                    attempt_id=prior_attempt_id,
                )

        try:
            self._write_vm_suspend_pending(
                pinned_tart_home,
                clean_name,
                store_fs_id=pinned_fs_id,
                state="dispatch",
                attempt_id=attempt_id,
            )
        except BaseException:
            if wrote_fresh:
                with contextlib.suppress(FabricError, OSError):
                    self._clear_vm_suspend_pending(
                        pinned_tart_home, clean_name, store_fs_id=pinned_fs_id
                    )
            else:
                with contextlib.suppress(FabricError, OSError):
                    cur_state, cur_aid = self._read_vm_suspend_pending_info(
                        pinned_tart_home, clean_name, store_fs_id=pinned_fs_id
                    )
                    if cur_state == "dispatch" and cur_aid == attempt_id:
                        self._downgrade_vm_suspend_to_invoking(
                            pinned_tart_home,
                            clean_name,
                            store_fs_id=pinned_fs_id,
                            attempt_id=prior_attempt_id,
                        )
            raise

        try:
            self._verify_admitted_store_available(pinned_tart_home, pinned_fs_id)
        except _TartBootFailure as exc:
            _rollback_pre_launch_marker()
            return (
                "invoking",
                prior_attempt_id,
                None,
                self._suspend_store_changed_result(
                    clean_name,
                    exc,
                    prior_state=prior_state,
                    started=started,
                    lifecycle_transition="noop",
                ),
            )

        rem_cmd = deadline - time.monotonic()
        if rem_cmd <= 0.0:
            _rollback_pre_launch_marker()
            return (
                "invoking",
                prior_attempt_id,
                None,
                DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="suspend-device",
                    device=clean_name,
                    detail=(
                        f"Timed out after {clean_timeout:g}s before suspending Tart VM "
                        f"{clean_name!r}"
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "prior_state": prior_state,
                        "state": prior_state,
                        "running": True,
                        "timed_out": True,
                        "lifecycle_transition": "noop",
                    },
                ),
            )

        # Confirmed pre-launch errors (`_TartCommandLaunchError`) prove `tart suspend` never
        # launched -> restore prior marker state. Any other exception from `_run_tool()`
        # (`KeyboardInterrupt`, timeout, post-launch `EIO`/`ValueError`/`EACCES`) hides whether
        # Tart already sent the suspend signal and exited 0 -> preserve fail-closed `dispatch` on
        # disk so the request is NEVER made eligible for `allow_resend_unconfirmed=True`!
        try:
            proc = self._run_tool(
                [tart_bin, "suspend", clean_name],
                timeout=rem_cmd,
                max_bytes=_MAX_TOOL_OUTPUT_BYTES,
                tart_home=pinned_tart_home,
            )
        except _TartCommandLaunchError:
            _rollback_pre_launch_marker()
            raise

        if proc.returncode < 0:
            # Signal termination (`-SIGTERM`, `-SIGKILL`, etc.): `tart suspend` may already have
            # delivered SIGUSR1 before dying, but did NOT exit 0 -> downgrade `dispatch` ->
            # `invoking`. If downgrade persistence fails, readback under lock distinguishes a
            # visible-but-unsynced `invoking` marker from intact `dispatch` or `unknown`.
            sig_marker_state, sig_marker_durable, sig_persist_err = (
                self._downgrade_vm_suspend_to_invoking(
                    pinned_tart_home,
                    clean_name,
                    store_fs_id=pinned_fs_id,
                    attempt_id=attempt_id,
                )
            )
            marker_path = self._vm_suspend_pending_path(
                pinned_tart_home, clean_name, store_fs_id=pinned_fs_id
            )
            detail = sanitize_single_line(proc.stderr or proc.stdout)
            msg = (
                f"Tart suspend command for VM {clean_name!r} was terminated by signal "
                f"{-proc.returncode} (exit {proc.returncode}); preserving pending suspend marker"
            )
            if detail:
                msg = f"{msg}: {detail}"
            sig_data: dict[str, Any] = {
                "device_id": clean_name,
                "prior_state": prior_state,
                "returncode": proc.returncode,
                "signal_terminated": True,
                "marker_state": sig_marker_state,
                "marker_persisted": sig_marker_durable,
                "suspend_marker_path": str(marker_path),
                "lifecycle_transition": "unknown",
            }
            if sig_persist_err is not None:
                sig_data["marker_persist_error"] = sanitize_detail(sig_persist_err)
            return (
                "invoking" if sig_marker_state == "invoking" else "dispatch",
                attempt_id,
                sig_persist_err,
                DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="suspend-device",
                    device=clean_name,
                    detail=sanitize_detail(msg),
                    duration_ms=self._duration_ms(started),
                    data=sig_data,
                ),
            )

        if proc.returncode > 0:
            with contextlib.suppress(FabricError, OSError):
                self._clear_vm_suspend_pending(
                    pinned_tart_home, clean_name, store_fs_id=pinned_fs_id
                )
            detail = sanitize_single_line(proc.stderr or proc.stdout)
            msg = f"Failed to suspend Tart VM {clean_name!r} (exit {proc.returncode})"
            if detail:
                msg = f"{msg}: {detail}"
            return (
                "invoking",
                attempt_id,
                None,
                DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="suspend-device",
                    device=clean_name,
                    detail=sanitize_detail(msg),
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "prior_state": prior_state,
                        "returncode": proc.returncode,
                        "lifecycle_transition": "noop",
                    },
                ),
            )

        # Tart exited 0: command acceptance is confirmed. Persist `accepted` durably across
        # processes (atomic replace -> `.accepted.json` sidecar); even if both fail, intact
        # `dispatch` is already on disk so separate processes fail closed.
        persist_err = self._persist_vm_suspend_accepted(
            pinned_tart_home,
            clean_name,
            store_fs_id=pinned_fs_id,
            attempt_id=attempt_id,
        )
        return ("accepted", attempt_id, persist_err, None)

    def suspend_device(
        self,
        device_name: str,
        timeout: float = _DEFAULT_SUSPEND_TIMEOUT,
        *,
        allow_resend_unconfirmed: bool = False,
    ) -> DriverActionResult:
        """Suspend a running Tart VM and confirm asynchronous suspended state transition."""
        clean_name = validate_driver_device_name(device_name)
        clean_timeout = validate_positive_timeout(
            timeout,
            "timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )
        if not isinstance(allow_resend_unconfirmed, bool):
            raise FabricError(
                f"allow_resend_unconfirmed must be a bool, got "
                f"{type(allow_resend_unconfirmed).__name__}"
            )
        started = time.monotonic()
        deadline = started + clean_timeout

        tart_bin = self._require_binary(
            "tart",
            hint="Install Tart on bare-metal Apple Silicon ('brew install cirruslabs/cli/tart').",
        )
        pinned_tart_home = self._resolved_tart_home()
        pinned_fs_id = self._inspect_admitted_store_fs_identity(pinned_tart_home)

        rem_lock = deadline - time.monotonic()
        if rem_lock <= 0.0:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="suspend-device",
                device=clean_name,
                detail=(
                    f"Timed out after {clean_timeout:g}s before acquiring suspend lock "
                    f"for Tart VM {clean_name!r}"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "prior_state": "unknown",
                    "state": "unknown",
                    "running": False,
                    "timed_out": True,
                    "lifecycle_transition": "noop",
                },
            )

        confirmed_suspended = False
        prior_state = "unknown"
        last_state = "unknown"
        last_running = True
        marker_state: Literal["absent", "dispatch", "invoking", "accepted", "error"] = "absent"
        accepted_attempt_id: str | None = None
        accepted_persist_error: str | None = None
        marker_path = self._vm_suspend_pending_path(
            pinned_tart_home, clean_name, store_fs_id=pinned_fs_id
        )
        try:
            with self._vm_suspend_lock(
                pinned_tart_home,
                clean_name,
                store_fs_id=pinned_fs_id,
                timeout=rem_lock,
            ):
                try:
                    self._verify_admitted_store_available(pinned_tart_home, pinned_fs_id)
                except _TartBootFailure as exc:
                    return self._suspend_store_changed_result(
                        clean_name,
                        exc,
                        prior_state="unknown",
                        started=started,
                        lifecycle_transition="noop",
                    )

                rem_list = deadline - time.monotonic()
                if rem_list <= 0.0:
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="suspend-device",
                        device=clean_name,
                        detail=(
                            f"Timed out after {clean_timeout:g}s before checking Tart VM "
                            f"{clean_name!r}"
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "device_id": clean_name,
                            "prior_state": "unknown",
                            "state": "unknown",
                            "running": False,
                            "timed_out": True,
                            "lifecycle_transition": "noop",
                        },
                    )
                vms = self._list_local_vms(
                    tart_bin,
                    timeout=min(self._tart_timeout, rem_list),
                    tart_home=pinned_tart_home,
                )
                try:
                    self._verify_admitted_store_available(pinned_tart_home, pinned_fs_id)
                except _TartBootFailure as exc:
                    return self._suspend_store_changed_result(
                        clean_name,
                        exc,
                        prior_state="unknown",
                        started=started,
                        lifecycle_transition="noop",
                    )

                existing = next((vm for vm in vms if vm["name"] == clean_name), None)
                if existing is None:
                    with contextlib.suppress(FabricError, OSError):
                        self._clear_vm_suspend_pending(
                            pinned_tart_home, clean_name, store_fs_id=pinned_fs_id
                        )
                    _clear_suspend_accepted_unpersisted(marker_path)
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="suspend-device",
                        device=clean_name,
                        detail=f"Tart VM {clean_name!r} does not exist locally",
                        duration_ms=self._duration_ms(started),
                        data={
                            "device_id": clean_name,
                            "prior_state": "absent",
                            "state": "absent",
                            "running": False,
                            "lifecycle_transition": "noop",
                        },
                    )

                prior_state = str(existing["state"])
                if existing["running"] is False and prior_state == "suspended":
                    with contextlib.suppress(FabricError, OSError):
                        self._clear_vm_suspend_pending(
                            pinned_tart_home, clean_name, store_fs_id=pinned_fs_id
                        )
                    _clear_suspend_accepted_unpersisted(marker_path)
                    return DriverActionResult(
                        ok=True,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="suspend-device",
                        device=clean_name,
                        detail=f"Tart VM {clean_name!r} is already suspended",
                        duration_ms=self._duration_ms(started),
                        data={
                            "device_id": clean_name,
                            "prior_state": "suspended",
                            "state": "suspended",
                            "running": False,
                            "lifecycle_transition": "noop",
                        },
                    )

                if existing["running"] is False:
                    with contextlib.suppress(FabricError, OSError):
                        self._clear_vm_suspend_pending(
                            pinned_tart_home, clean_name, store_fs_id=pinned_fs_id
                        )
                    _clear_suspend_accepted_unpersisted(marker_path)
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="suspend-device",
                        device=clean_name,
                        detail=(
                            f"Cannot suspend Tart VM {clean_name!r}: VM is currently "
                            f"{prior_state!r}, not running"
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "device_id": clean_name,
                            "prior_state": prior_state,
                            "state": prior_state,
                            "running": False,
                            "lifecycle_transition": "noop",
                        },
                    )

                marker_state, marker_attempt_id = self._read_vm_suspend_pending_info(
                    pinned_tart_home,
                    clean_name,
                    store_fs_id=pinned_fs_id,
                )
                if marker_state == "error":
                    raise FabricError(
                        f"Failed to inspect Tart suspend marker for VM {clean_name!r}",
                        hint=(
                            "Check permissions or remove unexpected or corrupt suspend marker "
                            "and retry."
                        ),
                    )

                matched_unpersisted = _match_suspend_accepted_unpersisted(
                    marker_path, marker_state, marker_attempt_id
                )
                if marker_state == "accepted":
                    if matched_unpersisted is not None:
                        # Retry full durable persistence (atomic file + fsync + strict dir sync)
                        # before clearing the retry record; keep polling without resending while
                        # persistence remains unconfirmed.
                        accepted_attempt_id = matched_unpersisted
                        accepted_persist_error = self._persist_vm_suspend_accepted(
                            pinned_tart_home,
                            clean_name,
                            store_fs_id=pinned_fs_id,
                            attempt_id=matched_unpersisted,
                        )
                elif matched_unpersisted is not None:
                    # Tart already accepted THIS exact suspend request, even though persisting
                    # `accepted` failed previously: NEVER resend (even with
                    # `allow_resend_unconfirmed=True`); retry persisting `accepted` under lock.
                    marker_state = "accepted"
                    accepted_attempt_id = matched_unpersisted
                    accepted_persist_error = self._persist_vm_suspend_accepted(
                        pinned_tart_home,
                        clean_name,
                        store_fs_id=pinned_fs_id,
                        attempt_id=matched_unpersisted,
                    )
                elif marker_state == "absent" or (
                    marker_state == "invoking" and allow_resend_unconfirmed
                ):
                    (
                        marker_state,
                        accepted_attempt_id,
                        accepted_persist_error,
                        dispatch_failure,
                    ) = self._dispatch_suspend_command_under_lock(
                        tart_bin=tart_bin,
                        clean_name=clean_name,
                        prior_state=prior_state,
                        marker_state=marker_state,
                        prior_attempt_id=marker_attempt_id,
                        clean_timeout=clean_timeout,
                        started=started,
                        deadline=deadline,
                        pinned_tart_home=pinned_tart_home,
                        pinned_fs_id=pinned_fs_id,
                    )
                    if dispatch_failure is not None:
                        return dispatch_failure

                poll_marker_state: Literal["dispatch", "invoking", "accepted"]
                if marker_state == "accepted":
                    poll_marker_state = "accepted"
                elif marker_state == "dispatch":
                    poll_marker_state = "dispatch"
                else:
                    poll_marker_state = "invoking"
                (
                    confirmed_suspended,
                    last_state,
                    last_running,
                    marker_state,
                    accepted_persist_error,
                    poll_error_result,
                ) = self._poll_suspend_confirmation_under_lock(
                    tart_bin=tart_bin,
                    clean_name=clean_name,
                    prior_state=prior_state,
                    marker_state=poll_marker_state,
                    accepted_attempt_id=accepted_attempt_id,
                    accepted_persist_error=accepted_persist_error,
                    started=started,
                    deadline=deadline,
                    pinned_tart_home=pinned_tart_home,
                    pinned_fs_id=pinned_fs_id,
                )
                if poll_error_result is not None:
                    return poll_error_result
        except _TartLockTimeoutError:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="suspend-device",
                device=clean_name,
                detail=(
                    f"Timed out after {clean_timeout:g}s acquiring suspend lock for "
                    f"Tart VM {clean_name!r}"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "prior_state": "unknown",
                    "state": "unknown",
                    "running": False,
                    "timed_out": True,
                    "lifecycle_transition": "noop",
                },
            )

        # CRITICAL DEADLOCK-FREE LOCK ORDERING: ONLY call `_reconcile_stale_sla_reservations()`
        # (which acquires `_sla_lock`) AFTER releasing `tart-suspend.lock`!
        if confirmed_suspended:
            return self._reverify_suspended_after_reconcile(
                tart_bin=tart_bin,
                clean_name=clean_name,
                prior_state=prior_state,
                clean_timeout=clean_timeout,
                started=started,
                deadline=deadline,
                pinned_tart_home=pinned_tart_home,
                pinned_fs_id=pinned_fs_id,
            )

        timeout_data: dict[str, Any] = {
            "device_id": clean_name,
            "prior_state": prior_state,
            "state": last_state,
            "running": last_running,
            "timed_out": True,
            "lifecycle_transition": "unknown",
        }
        if marker_state == "accepted" and accepted_persist_error is not None:
            clean_persist_err = sanitize_detail(accepted_persist_error)
            timeout_data["marker_state"] = "accepted"
            timeout_data["marker_persisted"] = False
            timeout_data["marker_persist_error"] = clean_persist_err
            timeout_data["suspend_marker_path"] = str(marker_path)
            timeout_detail = (
                f"Tart accepted suspend for VM {clean_name!r}, but persisting the 'accepted' "
                f"suspend marker failed ({clean_persist_err}) and the VM did not confirm "
                f"suspended within {clean_timeout:g}s "
                f"(last_state={last_state!r}, running={last_running!r}); retry suspend_device() "
                f"to persist the marker and continue polling, or call stop_device()"
            )
        elif marker_state == "accepted":
            timeout_data["marker_state"] = "accepted"
            timeout_data["suspend_marker_path"] = str(marker_path)
            timeout_detail = (
                f"Timed out after {clean_timeout:g}s waiting for Tart VM {clean_name!r} to "
                f"confirm suspended state (last_state={last_state!r}, running={last_running!r})"
            )
        elif marker_state == "dispatch" and last_running is True:
            timeout_data["marker_state"] = "dispatch"
            timeout_data["suspend_marker_path"] = str(marker_path)
            timeout_detail = (
                f"Timed out after {clean_timeout:g}s waiting for an in-flight or unpersisted "
                f"suspend of Tart VM {clean_name!r} to confirm suspended state "
                f"(last_state={last_state!r}, running={last_running!r}); retry suspend_device() "
                f"to continue polling, or call stop_device()"
            )
        elif marker_state == "invoking" and last_running is True:
            timeout_data["marker_state"] = "invoking"
            timeout_data["suspend_marker_path"] = str(marker_path)
            timeout_detail = (
                f"Timed out after {clean_timeout:g}s waiting for a prior unconfirmed suspend "
                f"of Tart VM {clean_name!r} to finish "
                f"(last_state={last_state!r}, running={last_running!r}); confirm no save is "
                f"active and retry with allow_resend_unconfirmed=True, or call stop_device()"
            )
        else:
            timeout_detail = (
                f"Timed out after {clean_timeout:g}s waiting for Tart VM {clean_name!r} to "
                f"confirm suspended state (last_state={last_state!r}, running={last_running!r})"
            )
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="suspend-device",
            device=clean_name,
            detail=timeout_detail,
            duration_ms=self._duration_ms(started),
            data=timeout_data,
        )

    def _stop_store_changed_result(
        self,
        clean_name: str,
        exc: _TartBootFailure,
        *,
        prior_state: str,
        started: float,
        lifecycle_transition: str,
    ) -> DriverActionResult:
        """Build a structured stop failure result when the captured Tart store changes identity."""
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="stop-device",
            device=clean_name,
            detail=sanitize_detail(str(exc)),
            duration_ms=self._duration_ms(started),
            data={
                "device_id": clean_name,
                "prior_state": prior_state,
                "state": "unknown",
                "running": False,
                "cleared_suspended_state": False,
                "lifecycle_transition": lifecycle_transition,
            },
        )

    def _run_stop_housekeeping(
        self,
        *,
        tart_bin: str,
        clean_name: str,
        prior_state: str,
        started: float,
        pinned_tart_home: Path,
        pinned_fs_id: tuple[int, int] | None,
        store_changed_transition: str,
    ) -> tuple[DriverActionResult | None, bool, dict[str, Any] | None]:
        """Clear stale suspend markers, reconcile SLA ledger, and propagate fresh observations."""
        housekeeping_timeout = min(self._tart_timeout, _DEFAULT_STOP_CONFIRM_TIMEOUT)
        store_err, queried_inv, fresh_vm = self._clear_stale_suspend_pending_after_not_running(
            tart_bin=tart_bin,
            vm_name=clean_name,
            tart_home=pinned_tart_home,
            store_fs_id=pinned_fs_id,
            timeout=housekeeping_timeout,
        )
        if store_err is not None:
            return (
                self._stop_store_changed_result(
                    clean_name,
                    store_err,
                    prior_state=prior_state,
                    started=started,
                    lifecycle_transition=store_changed_transition,
                ),
                False,
                None,
            )
        # Prune only dead/expired entries; NEVER remove another live boot's active SLA token.
        reconcile_dl = time.monotonic() + housekeeping_timeout
        reconcile_observed: _StoreObservationMap = {}
        with contextlib.suppress(FabricError, OSError):
            self._reconcile_stale_sla_reservations(
                tart_bin=tart_bin,
                deadline=reconcile_dl,
                observed_store_vms_out=reconcile_observed,
            )
        try:
            self._verify_admitted_store_available(pinned_tart_home, pinned_fs_id)
        except _TartBootFailure as exc:
            return (
                self._stop_store_changed_result(
                    clean_name,
                    exc,
                    prior_state=prior_state,
                    started=started,
                    lifecycle_transition=store_changed_transition,
                ),
                False,
                None,
            )
        store_key = _store_observation_key(pinned_tart_home, pinned_fs_id)
        if store_key in reconcile_observed:
            latest_vms, invalidated_vms = reconcile_observed[store_key]
            if clean_name in invalidated_vms:
                return (
                    DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="stop-device",
                        device=clean_name,
                        detail=(
                            f"Tart VM {clean_name!r} stop state could not be re-confirmed after "
                            "SLA recovery acted on the VM"
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "device_id": clean_name,
                            "prior_state": prior_state,
                            "state": "unknown",
                            "running": False,
                            "already_stopped": False,
                            "cleared_suspended_state": False,
                            "lifecycle_transition": "unknown",
                        },
                    ),
                    False,
                    None,
                )
            if latest_vms is not None:
                queried_inv = True
                fresh_vm = next(
                    (entry for entry in latest_vms if entry["name"] == clean_name),
                    None,
                )
        return (None, queried_inv, fresh_vm)

    def stop_device(
        self, device_name: str, *, dry_run: bool = False, expected_tart_identity: str | None = None
    ) -> DriverActionResult:
        """Stop a Tart VM via ``tart stop`` (also clearing suspended state); never deletes VMs."""
        clean_name = validate_driver_device_name(device_name)
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")

        started = time.monotonic()
        if dry_run:
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="stop-device",
                device=clean_name,
                detail=(
                    f"Dry-run: would stop Tart VM {clean_name!r} via 'tart stop' "
                    "(clears running or suspended state; never runs 'tart delete')"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "dry_run": True,
                    "device_id": clean_name,
                    "argv": ["tart", "stop", clean_name],
                    "lifecycle_transition": "noop",
                    "prior_state": "unknown",
                },
            )

        tart_bin = self._require_binary(
            "tart",
            hint="Install Tart on bare-metal Apple Silicon ('brew install cirruslabs/cli/tart').",
        )
        pinned_tart_home = self._resolved_tart_home()
        pinned_fs_id = self._inspect_admitted_store_fs_identity(pinned_tart_home)

        def check_identity() -> None:
            if (
                expected_tart_identity is not None
                and expected_tart_identity
                != self._topology_identity(pinned_tart_home, pinned_fs_id, clean_name)
            ):
                raise FabricError(
                    f"Refusing to stop {clean_name!r}: TART_HOME or VM identity changed"
                )

        check_identity()
        vms = self._list_local_vms(
            tart_bin,
            timeout=self._tart_timeout,
            tart_home=pinned_tart_home,
        )
        try:
            self._verify_admitted_store_available(pinned_tart_home, pinned_fs_id)
        except _TartBootFailure as exc:
            return self._stop_store_changed_result(
                clean_name,
                exc,
                prior_state="unknown",
                started=started,
                lifecycle_transition="noop",
            )

        existing = next((vm for vm in vms if vm["name"] == clean_name), None)
        if existing is None:
            housekeeping_err, queried_inv, fresh_vm = self._run_stop_housekeeping(
                tart_bin=tart_bin,
                clean_name=clean_name,
                prior_state="absent",
                started=started,
                pinned_tart_home=pinned_tart_home,
                pinned_fs_id=pinned_fs_id,
                store_changed_transition="noop",
            )
            if housekeeping_err is not None:
                return housekeeping_err
            if queried_inv and fresh_vm is not None:
                fresh_state = str(fresh_vm["state"])
                fresh_running = bool(fresh_vm["running"])
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=clean_name,
                    detail=(
                        f"Tart VM {clean_name!r} appeared during stop housekeeping "
                        f"(state={fresh_state!r}, running={fresh_running!r})"
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "prior_state": "absent",
                        "state": fresh_state,
                        "running": fresh_running,
                        "lifecycle_transition": "unknown",
                    },
                )
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="stop-device",
                device=clean_name,
                detail=f"Tart VM {clean_name!r} does not exist locally",
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "prior_state": "absent",
                    "state": "absent",
                    "running": False,
                    "lifecycle_transition": "noop",
                },
            )

        prior_state = str(existing["state"])
        if existing["running"] is False and prior_state == "stopped":
            housekeeping_err, queried_inv, fresh_vm = self._run_stop_housekeeping(
                tart_bin=tart_bin,
                clean_name=clean_name,
                prior_state=prior_state,
                started=started,
                pinned_tart_home=pinned_tart_home,
                pinned_fs_id=pinned_fs_id,
                store_changed_transition="noop",
            )
            if housekeeping_err is not None:
                return housekeeping_err
            stopped_state = "stopped"
            if queried_inv:
                if fresh_vm is None:
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="stop-device",
                        device=clean_name,
                        detail=f"Tart VM {clean_name!r} no longer exists locally",
                        duration_ms=self._duration_ms(started),
                        data={
                            "device_id": clean_name,
                            "prior_state": "stopped",
                            "state": "absent",
                            "running": False,
                            "already_stopped": False,
                            "cleared_suspended_state": False,
                            "lifecycle_transition": "noop",
                        },
                    )
                fresh_state = str(fresh_vm["state"])
                fresh_running = bool(fresh_vm["running"])
                if fresh_running is True or fresh_state.lower() == "suspended":
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="stop-device",
                        device=clean_name,
                        detail=(
                            f"Tart VM {clean_name!r} did not remain stopped after "
                            f"stop housekeeping "
                            f"(state={fresh_state!r}, running={fresh_running!r})"
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "device_id": clean_name,
                            "prior_state": "stopped",
                            "state": fresh_state,
                            "running": fresh_running,
                            "already_stopped": False,
                            "cleared_suspended_state": False,
                            "lifecycle_transition": "unknown",
                        },
                    )
                stopped_state = fresh_state
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="stop-device",
                device=clean_name,
                detail=f"Tart VM {clean_name!r} is already stopped",
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "prior_state": "stopped",
                    "state": stopped_state,
                    "running": False,
                    "already_stopped": True,
                    "cleared_suspended_state": False,
                    "lifecycle_transition": "already_stopped",
                },
            )

        try:
            self._verify_admitted_store_available(pinned_tart_home, pinned_fs_id)
        except _TartBootFailure as exc:
            return self._stop_store_changed_result(
                clean_name,
                exc,
                prior_state=prior_state,
                started=started,
                lifecycle_transition="noop",
            )

        check_identity()
        # `tart stop` stops running VMs AND clears suspended state; never invokes `tart delete`.
        stop_proc = self._run_tool(
            [tart_bin, "stop", clean_name],
            timeout=self._tart_timeout,
            max_bytes=_MAX_TOOL_OUTPUT_BYTES,
            tart_home=pinned_tart_home,
        )
        if stop_proc.returncode != 0:
            detail = sanitize_single_line(stop_proc.stderr or stop_proc.stdout)
            msg = f"Failed to stop Tart VM {clean_name!r} (exit {stop_proc.returncode})"
            if detail:
                msg = f"{msg}: {detail}"
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="stop-device",
                device=clean_name,
                detail=sanitize_detail(msg),
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "prior_state": prior_state,
                    "returncode": stop_proc.returncode,
                    "lifecycle_transition": "noop",
                },
            )

        confirm_deadline = time.monotonic() + min(self._tart_timeout, _DEFAULT_STOP_CONFIRM_TIMEOUT)
        post_state = "unknown"
        post_running = True
        stop_confirmed = False
        while True:
            rem = confirm_deadline - time.monotonic()
            if rem <= 0.0:
                break
            try:
                self._verify_admitted_store_available(pinned_tart_home, pinned_fs_id)
                rem = confirm_deadline - time.monotonic()
                if rem <= 0.0:
                    break
                poll_vms = self._list_local_vms(
                    tart_bin,
                    timeout=min(self._tart_timeout, rem),
                    tart_home=pinned_tart_home,
                )
                self._verify_admitted_store_available(pinned_tart_home, pinned_fs_id)
            except _TartBootFailure as exc:
                return self._stop_store_changed_result(
                    clean_name,
                    exc,
                    prior_state=prior_state,
                    started=started,
                    lifecycle_transition="unknown",
                )
            matched = next((vm for vm in poll_vms if vm["name"] == clean_name), None)
            if matched is None:
                post_state = "absent"
                post_running = False
                stop_confirmed = True
                break
            post_state = str(matched["state"])
            post_running = bool(matched["running"])
            # Confirm BOTH not running AND saved suspend state is cleared (not still "suspended").
            if post_running is False and post_state.lower() != "suspended":
                stop_confirmed = True
                break
            rem_after = confirm_deadline - time.monotonic()
            if rem_after <= 0.0:
                break
            time.sleep(min(self._poll_interval, rem_after))

        if not stop_confirmed:
            if post_running:
                fail_detail = (
                    f"Tart VM {clean_name!r} remained running after 'tart stop' "
                    f"(state={post_state!r})"
                )
            else:
                fail_detail = (
                    f"Tart VM {clean_name!r} remained in {post_state!r} state after 'tart stop'; "
                    "saved suspend state was not cleared"
                )
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="stop-device",
                device=clean_name,
                detail=fail_detail,
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "prior_state": prior_state,
                    "state": post_state,
                    "running": post_running,
                    "cleared_suspended_state": False,
                    "lifecycle_transition": "unknown",
                },
            )

        housekeeping_err, queried_inv, fresh_vm = self._run_stop_housekeeping(
            tart_bin=tart_bin,
            clean_name=clean_name,
            prior_state=prior_state,
            started=started,
            pinned_tart_home=pinned_tart_home,
            pinned_fs_id=pinned_fs_id,
            store_changed_transition="unknown",
        )
        if housekeeping_err is not None:
            return housekeeping_err
        if queried_inv:
            if fresh_vm is None:
                post_state = "absent"
            else:
                fresh_state = str(fresh_vm["state"])
                fresh_running = bool(fresh_vm["running"])
                if fresh_running is True or fresh_state.lower() == "suspended":
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="stop-device",
                        device=clean_name,
                        detail=(
                            f"Tart VM {clean_name!r} did not remain stopped after "
                            f"stop housekeeping "
                            f"(state={fresh_state!r}, running={fresh_running!r})"
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "device_id": clean_name,
                            "prior_state": prior_state,
                            "state": fresh_state,
                            "running": fresh_running,
                            "cleared_suspended_state": False,
                            "lifecycle_transition": "unknown",
                        },
                    )
                post_state = fresh_state
        cleared_suspended = prior_state == "suspended" and post_state.lower() != "suspended"
        stop_detail = (
            f"Stopped Tart VM {clean_name!r} and cleared suspended state"
            if cleared_suspended
            else f"Stopped Tart VM {clean_name!r}"
        )
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="stop-device",
            device=clean_name,
            detail=stop_detail,
            duration_ms=self._duration_ms(started),
            data={
                "device_id": clean_name,
                "prior_state": prior_state,
                "state": post_state,
                "running": False,
                "cleared_suspended_state": cleared_suspended,
                "lifecycle_transition": "stopped",
            },
        )

    def install_app(
        self,
        device_name: str,
        app_path: Path,
        *,
        timeout: float = 120.0,
    ) -> DriverActionResult:
        """Fail closed: guest app installation requires an explicit Tart guest SSH session."""
        clean_name = validate_driver_device_name(device_name)
        clean_path = validate_driver_path(app_path, "app_path")
        validate_positive_timeout(
            timeout,
            "timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )
        started = time.monotonic()
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="install-app",
            device=clean_name,
            detail=(
                f"install_app for Tart VM {clean_name!r} requires an explicit Tart guest SSH "
                "session; host-side execution is disabled for mac-tart-vm"
            ),
            duration_ms=self._duration_ms(started),
            data={
                "supported": False,
                "device_id": clean_name,
                "app_path": sanitize_detail(str(clean_path)),
            },
        )

    def launch_app(
        self,
        device_name: str,
        bundle_id: str,
        *,
        args: tuple[str, ...] = (),
        timeout: float = 60.0,
    ) -> DriverActionResult:
        """Fail closed: guest app launch requires an explicit Tart guest SSH session."""
        clean_name = validate_driver_device_name(device_name)
        clean_bundle = validate_driver_bundle_id(bundle_id)
        validate_driver_launch_args(args)
        validate_positive_timeout(
            timeout,
            "timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )
        started = time.monotonic()
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="launch-app",
            device=clean_name,
            detail=(
                f"launch_app for Tart VM {clean_name!r} requires an explicit Tart guest SSH "
                "session; host-side execution is disabled for mac-tart-vm"
            ),
            duration_ms=self._duration_ms(started),
            data={
                "supported": False,
                "device_id": clean_name,
                "bundle_id": clean_bundle,
            },
        )

    def screenshot(
        self,
        device_name: str,
        output_path: Path,
        *,
        timeout: float = 30.0,
    ) -> DriverActionResult:
        """Fail closed: guest screenshot requires an explicit Tart guest SSH session."""
        clean_name = validate_driver_device_name(device_name)
        clean_out = validate_driver_path(output_path, "output_path")
        validate_positive_timeout(
            timeout,
            "timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )
        started = time.monotonic()
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="screenshot",
            device=clean_name,
            detail=(
                f"screenshot for Tart VM {clean_name!r} requires an explicit Tart guest SSH "
                "session; host-side execution is disabled for mac-tart-vm"
            ),
            duration_ms=self._duration_ms(started),
            data={
                "supported": False,
                "device_id": clean_name,
                "output_path": sanitize_detail(str(clean_out)),
            },
        )


__all__ = [
    "MAC_TART_VM_SUPPORTED_PLATFORMS",
    "MAC_TART_VM_SUPPORTED_STEPS",
    "MAX_CONCURRENT_TART_VMS",
    "TART_SUPPORTED_OCI_MACOS_RUNTIMES",
    "MacTartVmDriver",
    "derive_tart_runtimes",
    "parse_tart_list_json",
    "parse_tart_version",
]

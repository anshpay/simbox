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
- **No host-side build/sign conflation**: This driver advertises ONLY VM lifecycle and
  verification steps (``BOOT``, ``DEV_RUN``, ``VERIFY``) when ``READY`` and NEVER
  advertises host-executed ``BUILD``, ``SIGN``, ``ARCHIVE``, ``RELEASE``, ``KMP_LINK``,
  ``XCODE_ASSET``, ``XCTEST``, ``TEST``, or ``SWEEP`` steps. Guest app operations
  (``install_app``, ``launch_app``, ``screenshot``) fail closed rather than executing on
  the macOS host.
- **Apple 2-VM-per-host macOS SLA admission control**: Apple's macOS Software License
  Agreement limits virtualization to at most ``MAX_CONCURRENT_TART_VMS`` (2) concurrent
  macOS VMs per physical Mac host. Admission control coordinates all ``simbox`` processes
  sharing ``SIMBOX_HOME`` via a cross-process ``fcntl.flock`` lock
  (``SIMBOX_HOME/fabric/tart-sla.lock``) and an atomic ``0o600`` reservation ledger
  (``SIMBOX_HOME/fabric/tart-sla.json``) combined with live ``tart list`` running state.
  It cannot prevent out-of-band external or other-user ``tart`` launches outside
  ``simbox``, though live ``tart list`` running VMs are always counted before admission.
- **Non-destructive lifecycle**: ``ensure_device`` never modifies pre-existing VMs and
  ``stop_device`` never invokes ``tart delete``.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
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
import subprocess
import sys
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from simbox.core.fs import atomic_write_json, fsync_dir, read_bounded_regular_bytes
from simbox.core.subproc import c_locale_env, run_bounded
from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
    strict_json_loads,
    validate_positive_timeout,
)
from simbox.errors import FabricError, SimboxError
from simbox.fabric.darwin_host import (
    DarwinHardwareCheck,
    probe_darwin_hardware_provenance,
    probe_darwin_memory_gb,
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
)
from simbox.paths import SimboxPaths

logger = logging.getLogger(__name__)

MAX_CONCURRENT_TART_VMS = 2

MAC_TART_VM_SUPPORTED_PLATFORMS: tuple[str, ...] = ("macos",)
MAC_TART_VM_SUPPORTED_STEPS: tuple[StepKind, ...] = (
    StepKind.BOOT,
    StepKind.DEV_RUN,
    StepKind.VERIFY,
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
_SYSCTL_TIMEOUT_SECONDS = 5.0
_PROBE_TOOL_TIMEOUT_SECONDS = 15.0
_MAX_TIMEOUT_SECONDS = 86400.0
_MAX_TART_JSON_BYTES = 4 * 1024 * 1024
_MAX_TOOL_OUTPUT_BYTES = 256 * 1024
_MAX_SLA_LEDGER_BYTES = 256 * 1024
_SLA_LEDGER_SCHEMA_VERSION = 1
_TRUNCATED_OUTPUT_PREFIX = "[output truncated]\n"

_SLA_SCOPE_WARNING = (
    "Tart 2-VM-per-host SLA admission control coordinates simbox processes sharing "
    "SIMBOX_HOME and incorporates live 'tart list' state, but cannot prevent out-of-band "
    "external or other-user Tart launches."
)

_TART_VERSION_RE = re.compile(
    r"^(?:tart[ \t]+)?v?([0-9]+(?:\.[0-9]+){1,3}(?:-[A-Za-z0-9._-]+)?)(?=[ \t]*\Z)",
    re.ASCII | re.IGNORECASE,
)
_MACOS_NAME_VERSION_RE = re.compile(
    r"(?<![A-Za-z0-9])macos[-_.]?([0-9]{1,2}(?:\.[0-9]{1,2})?)(?![0-9])",
    re.ASCII | re.IGNORECASE,
)
_MACOS_CODENAME_TOKENS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?<![A-Za-z0-9])ventura(?![A-Za-z0-9])", re.ASCII | re.IGNORECASE), "macos-13"),
    (re.compile(r"(?<![A-Za-z0-9])sonoma(?![A-Za-z0-9])", re.ASCII | re.IGNORECASE), "macos-14"),
    (re.compile(r"(?<![A-Za-z0-9])sequoia(?![A-Za-z0-9])", re.ASCII | re.IGNORECASE), "macos-15"),
    (re.compile(r"(?<![A-Za-z0-9])tahoe(?![A-Za-z0-9])", re.ASCII | re.IGNORECASE), "macos-26"),
    (
        re.compile(
            r"(?<![A-Za-z0-9])golden[-_]?gate(?![A-Za-z0-9])",
            re.ASCII | re.IGNORECASE,
        ),
        "macos-27",
    ),
)


class _TartBootFailure(Exception):
    """Internal sentinel for Tart VM boot/readiness failure requiring rollback."""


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
    if not source:
        raise FabricError(f"{field_name} must not be empty")
    if "\x00" in source or has_control_chars(source) or has_surrogates(source):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
    if source != source.strip() or any(ch.isspace() for ch in source):
        raise FabricError(f"{field_name} must not contain whitespace: {source!r}")
    if source.startswith("-"):
        raise FabricError(f"{field_name} must not start with '-': {source!r}")
    if ".." in source or "\\" in source or "//" in source or source.startswith("/"):
        raise FabricError(f"Invalid {field_name} {source!r}: path traversal is not permitted")
    if len(source) > 256:
        raise FabricError(f"{field_name} exceeds maximum length of 256 characters")
    return source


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
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        raise FabricError(
            f"Malformed JSON from 'tart list --source local --format json': {exc}"
        ) from exc

    if not isinstance(payload, list):
        raise FabricError(
            "Unexpected 'tart list --source local --format json' structure: expected a JSON array"
        )

    devices: list[dict[str, Any]] = []
    for item in payload:
        if not isinstance(item, Mapping):
            continue
        raw_name = _pick_json_field(item, "Name", "name")
        if not isinstance(raw_name, str):
            continue
        name = raw_name.strip()
        if not name or has_control_chars(name) or has_surrogates(name):
            continue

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
) -> tuple[str, ...]:
    """Derive safe, deduplicated runtime tokens from local Tart VM names."""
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
        for match in _MACOS_NAME_VERSION_RE.finditer(name):
            version = match.group(1)
            _add(f"macos-{version}")
            if "." in version:
                major = version.split(".", 1)[0]
                _add(f"macos-{major}")
        for pattern, version_token in _MACOS_CODENAME_TOKENS:
            if pattern.search(name) is not None:
                _add(version_token)

    return tuple(tokens)


def _resolve_tart_provenance(check: DarwinHardwareCheck) -> HardwareProvenance:
    """Fail closed: ``APPLE_HARDWARE`` ONLY on verified bare-metal Apple Silicon."""
    if check.is_bare_metal_apple_silicon:
        return HardwareProvenance.APPLE_HARDWARE
    if check.provenance is HardwareProvenance.LINUX_KVM:
        return HardwareProvenance.LINUX_KVM
    return HardwareProvenance.EXTERNAL_PROVIDER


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
    ) -> None:
        if paths is not None and not isinstance(paths, SimboxPaths):
            raise FabricError(f"paths must be a SimboxPaths or None, got {type(paths).__name__}")
        self.paths = paths if paths is not None else SimboxPaths()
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
        self._state_lock = threading.Lock()
        self._transition_lock = threading.Lock()
        self._probed_provenance: HardwareProvenance | None = None
        self._last_boot_transition: dict[str, Any] | None = None

    @property
    def node_id(self) -> str:
        return self._node_id

    @property
    def backend(self) -> BackendKind:
        return BackendKind.MAC_TART_VM

    @property
    def provenance(self) -> HardwareProvenance:
        with self._state_lock:
            cached = self._probed_provenance
        if cached is not None:
            return cached
        if sys.platform != "darwin":
            return HardwareProvenance.EXTERNAL_PROVIDER
        host_arch = normalize_host_arch()
        check = self._probe_hardware_provenance(host_arch=host_arch, deadline=None)
        probed = _resolve_tart_provenance(check)
        with self._state_lock:
            self._probed_provenance = probed
        return probed

    @property
    def last_boot_transition(self) -> dict[str, Any] | None:
        with self._transition_lock:
            if self._last_boot_transition is None:
                return None
            return dict(self._last_boot_transition)

    @last_boot_transition.setter
    def last_boot_transition(self, value: dict[str, Any] | None) -> None:
        with self._transition_lock:
            self._last_boot_transition = dict(value) if value is not None else None

    def _reset_boot_transition(self, device: str) -> None:
        with self._transition_lock:
            self._last_boot_transition = {
                "device": device,
                "prior_state": "unknown",
                "did_transition": False,
                "partial_boot": False,
                "attempted": False,
                "cleanup_attempted": False,
                "cleanup_succeeded": None,
            }

    def _update_boot_transition(self, **fields: Any) -> None:
        with self._transition_lock:
            if self._last_boot_transition is None:
                self._last_boot_transition = {}
            self._last_boot_transition.update(fields)

    def _duration_ms(self, started: float) -> float:
        return round(max(0.0, (time.monotonic() - started) * 1000.0), 2)

    @property
    def _sla_lock_path(self) -> Path:
        return self.paths.home / "fabric" / "tart-sla.lock"

    @property
    def _sla_ledger_path(self) -> Path:
        return self.paths.home / "fabric" / "tart-sla.json"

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
    ) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        if not cmd:
            raise FabricError("Command argv must not be empty")
        try:
            return run_bounded(
                cmd,
                env=c_locale_env(),
                cwd=None,
                timeout=timeout,
                max_bytes=max_bytes,
            )
        except subprocess.TimeoutExpired as exc:
            raise FabricError(
                f"Command timed out after {timeout:g}s: {' '.join(cmd)}",
                hint="Inspect Tart VM health or increase the timeout.",
            ) from exc
        except (OSError, ValueError) as exc:
            raise FabricError(
                f"Failed to execute {cmd[0]!r}: {exc}",
                hint="Verify Tart installation and host permissions.",
            ) from exc

    def _spawn_tart_run(self, argv: list[str], *, log_fd: int) -> subprocess.Popen[bytes]:
        return subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=log_fd,
            stderr=subprocess.STDOUT,
            env=c_locale_env(),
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
                argv, timeout=timeout, max_bytes=max_bytes
            ),
            timeout=_SYSCTL_TIMEOUT_SECONDS,
            deadline=deadline,
        )

    def _list_local_vms(
        self,
        tart_bin: str,
        *,
        timeout: float | None = None,
    ) -> list[dict[str, Any]]:
        effective_timeout = self._tart_timeout if timeout is None else timeout
        proc = self._run_tool(
            [tart_bin, "list", "--source", "local", "--format", "json"],
            timeout=effective_timeout,
            max_bytes=_MAX_TART_JSON_BYTES,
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

    @contextlib.contextmanager
    def _sla_lock(self, *, timeout: float | None = None) -> Iterator[None]:
        """Acquire cross-process ``fcntl.flock`` on ``SIMBOX_HOME/fabric/tart-sla.lock``."""
        lock_timeout = self._sla_lock_timeout if timeout is None else timeout
        fabric_dir = self._sla_lock_path.parent
        _ensure_private_directory(fabric_dir)

        lock_path = self._sla_lock_path
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = -1
        acquired = False
        try:
            fd = os.open(lock_path, flags, 0o600)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise FabricError(
                    f"Refusing non-regular Tart SLA lock file {lock_path}",
                    hint="Remove the unexpected non-regular lock file and retry.",
                )
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)

            wait_deadline = time.monotonic() + lock_timeout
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
                            f"Timed out after {lock_timeout:g}s acquiring Tart SLA lock "
                            f"{lock_path}",
                            hint="Wait for concurrent Tart VM admission operations to complete.",
                        ) from None
                    time.sleep(min(backoff, rem))
                    backoff = min(backoff * 2.0, 0.05)
                except OSError as exc:
                    if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                        rem = wait_deadline - time.monotonic()
                        if rem <= 0.0:
                            raise FabricError(
                                f"Timed out after {lock_timeout:g}s acquiring Tart SLA lock "
                                f"{lock_path}",
                                hint=(
                                    "Wait for concurrent Tart VM admission operations to complete."
                                ),
                            ) from exc
                        time.sleep(min(backoff, rem))
                        backoff = min(backoff * 2.0, 0.05)
                        continue
                    raise FabricError(
                        f"Failed to lock Tart SLA lock file {lock_path}: {exc}"
                    ) from exc
        except OSError as exc:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
            raise FabricError(f"Failed to open Tart SLA lock file {lock_path}: {exc}") from exc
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

    def _load_and_reconcile_sla_ledger(
        self,
        *,
        now: float,
    ) -> tuple[dict[str, dict[str, Any]], bool]:
        """Read ``tart-sla.json`` and prune dead-PID or expired reservations.

        Returns ``(active_reservations, mutated)`` where ``mutated`` is True if stale
        entries were pruned. Caller MUST hold :meth:`_sla_lock`.
        """
        ledger_path = self._sla_ledger_path
        if not os.path.lexists(ledger_path):
            return {}, False
        if ledger_path.is_symlink():
            raise FabricError(f"Refusing symlinked Tart SLA ledger file: {ledger_path}")
        try:
            raw_bytes = read_bounded_regular_bytes(ledger_path, _MAX_SLA_LEDGER_BYTES)
        except FileNotFoundError:
            return {}, False
        except OSError as exc:
            raise FabricError(f"Failed to read Tart SLA ledger {ledger_path}: {exc}") from exc

        try:
            raw_text = raw_bytes.decode("utf-8")
            doc = strict_json_loads(raw_text)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
            raise FabricError(
                f"Corrupt Tart SLA ledger {ledger_path}: {exc}",
                hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
            ) from exc

        if not isinstance(doc, Mapping):
            raise FabricError(
                f"Corrupt Tart SLA ledger {ledger_path}: expected JSON object",
                hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
            )
        raw_reservations = doc.get("reservations", {})
        if not isinstance(raw_reservations, Mapping):
            raise FabricError(
                f"Corrupt Tart SLA ledger {ledger_path}: 'reservations' must be a JSON object",
                hint=f"Inspect or remove {ledger_path} when no Tart VM boots are in flight.",
            )

        active: dict[str, dict[str, Any]] = {}
        mutated = False
        for key, entry in raw_reservations.items():
            if not isinstance(key, str) or not key or not isinstance(entry, Mapping):
                mutated = True
                continue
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
            if not math.isfinite(expires_at) or expires_at <= now:
                mutated = True
                continue
            if not _is_pid_alive(raw_pid):
                mutated = True
                continue
            token = raw_token if isinstance(raw_token, str) else ""
            acquired_at = 0.0
            if not isinstance(raw_acquired, bool) and isinstance(raw_acquired, (int, float)):
                with contextlib.suppress(OverflowError):
                    parsed_acquired = float(raw_acquired)
                    if math.isfinite(parsed_acquired):
                        acquired_at = parsed_acquired
            active[key] = {
                "vm_name": key,
                "pid": raw_pid,
                "token": token,
                "acquired_at": acquired_at,
                "expires_at": expires_at,
            }

        return active, mutated

    def _save_sla_ledger(self, reservations: Mapping[str, Mapping[str, Any]]) -> None:
        """Atomically persist ``tart-sla.json`` with ``0o600`` mode and parent ``fsync_dir``."""
        ledger_path = self._sla_ledger_path
        _ensure_private_directory(ledger_path.parent)
        if os.path.lexists(ledger_path) and ledger_path.is_symlink():
            raise FabricError(f"Refusing symlinked Tart SLA ledger file: {ledger_path}")
        payload = {
            "schema_version": _SLA_LEDGER_SCHEMA_VERSION,
            "reservations": {k: dict(v) for k, v in sorted(reservations.items())},
        }
        try:
            atomic_write_json(ledger_path, payload, mode=0o600)
            fsync_dir(ledger_path.parent)
        except OSError as exc:
            raise FabricError(f"Failed to persist Tart SLA ledger {ledger_path}: {exc}") from exc

    def _release_sla_reservation(
        self,
        vm_name: str,
        *,
        expected_token: str | None = None,
    ) -> None:
        """Remove a reservation for ``vm_name`` under the SLA lock."""
        with self._sla_lock():
            now = time.time()
            active, mutated = self._load_and_reconcile_sla_ledger(now=now)
            existing = active.get(vm_name)
            if existing is not None and (
                expected_token is None or existing.get("token") == expected_token
            ):
                active.pop(vm_name, None)
                mutated = True
            if mutated:
                self._save_sla_ledger(active)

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

    def _terminate_spawned_proc(self, proc: subprocess.Popen[bytes]) -> bool:
        """Terminate/kill a detached ``tart run`` process group and reap ``proc``."""
        if proc.poll() is not None:
            return True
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
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(pid, signal.SIGTERM)
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            proc.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=2.0)
        if proc.poll() is None:
            if can_signal_pg and isinstance(pid, int):
                with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                    os.killpg(pid, signal.SIGKILL)
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                proc.kill()
            with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                proc.wait(timeout=2.0)
        return proc.poll() is not None

    def _cleanup_failed_boot(
        self,
        tart_bin: str,
        vm_name: str,
        proc: subprocess.Popen[bytes] | None,
    ) -> bool:
        """Stop a spawned Tart VM and terminate its process on failed/interrupted boot."""
        stop_ok = False
        try:
            stop_proc = self._run_tool(
                [tart_bin, "stop", vm_name],
                timeout=min(self._tart_timeout, _DEFAULT_STOP_CONFIRM_TIMEOUT),
                max_bytes=_MAX_TOOL_OUTPUT_BYTES,
            )
            stop_ok = stop_proc.returncode == 0
        except (FabricError, OSError):
            stop_ok = False

        proc_reaped = True
        if proc is not None:
            proc_reaped = self._terminate_spawned_proc(proc)

        if stop_ok and proc_reaped:
            return True
        try:
            vms = self._list_local_vms(
                tart_bin, timeout=min(self._tart_timeout, _DEFAULT_STOP_CONFIRM_TIMEOUT)
            )
            vm = next((entry for entry in vms if entry["name"] == vm_name), None)
            if vm is None or vm["running"] is False:
                return proc_reaped
        except (FabricError, OSError):
            pass
        return False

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
        with self._state_lock:
            self._probed_provenance = probed_provenance

        memory_gb = probe_darwin_memory_gb(
            run_tool=lambda argv, timeout, max_bytes: self._run_tool(
                argv, timeout=timeout, max_bytes=max_bytes
            ),
            timeout=_SYSCTL_TIMEOUT_SECONDS,
            deadline=clean_deadline,
        )

        # Apple Virtualization.framework / Tart requires bare-metal Apple Silicon.
        if not check.is_bare_metal_apple_silicon:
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
                warnings=(_unsupported_hardware_warning(check),),
                probed_at=probed_at,
            )

        tart_bin = shutil.which("tart")
        if not tart_bin:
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
                warnings=(
                    sanitize_warning(
                        "tart CLI not found on PATH; install Tart "
                        "(e.g. 'brew install cirruslabs/cli/tart')."
                    ),
                ),
                probed_at=probed_at,
            )

        warnings: list[str] = []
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
        try:
            list_timeout = _remaining_timeout(self._tart_timeout, clean_deadline)
            local_vms = self._list_local_vms(tart_bin, timeout=list_timeout)
            list_ok = True
        except FabricError as exc:
            warnings.append(sanitize_warning(f"tart list failed: {exc}"))

        if list_ok and version_ok:
            status = NodeStatus.READY
            supported_platforms = MAC_TART_VM_SUPPORTED_PLATFORMS
            supported_runtimes = derive_tart_runtimes(local_vms, include_generic_macos=True)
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

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        """Ensure a local Tart VM exists, cloning from ``spec.preset`` only if absent.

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
        local_vms = self._list_local_vms(tart_bin, timeout=self._tart_timeout)
        existing = next((vm for vm in local_vms if vm["name"] == clean_name), None)
        if existing is not None:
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
                    "vm": sanitize_json_data(existing),
                },
            )

        # Neither source nor clean_name can start with '-' (validated above).
        clone_proc = self._run_tool(
            [tart_bin, "clone", source, clean_name],
            timeout=self._clone_timeout,
            max_bytes=_MAX_TOOL_OUTPUT_BYTES,
        )
        if clone_proc.returncode != 0:
            detail = sanitize_single_line(clone_proc.stderr or clone_proc.stdout)
            msg = (
                f"Failed to clone Tart VM {clean_name!r} from {source!r} "
                f"(exit {clone_proc.returncode})"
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
                    "returncode": clone_proc.returncode,
                    "lifecycle_transition": "noop",
                    "prior_state": "absent",
                    "state": "absent",
                },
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
        self._reset_boot_transition(device_name if isinstance(device_name, str) else "")

        clean_name = validate_driver_device_name(device_name)
        self._update_boot_transition(device=clean_name)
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

        tart_bin = self._require_binary(
            "tart",
            hint="Install Tart on bare-metal Apple Silicon ('brew install cirruslabs/cli/tart').",
        )

        reservation_token: str | None = None
        reservation_held = False
        prior_state = "unknown"

        # 1. Inspect live VMs and enforce Apple's 2-VM-per-host SLA under cross-process lock.
        with self._sla_lock(timeout=min(self._sla_lock_timeout, clean_timeout)):
            vms = self._list_local_vms(tart_bin, timeout=min(self._tart_timeout, clean_timeout))
            existing = next((vm for vm in vms if vm["name"] == clean_name), None)
            if existing is None:
                self._update_boot_transition(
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
            self._update_boot_transition(prior_state=prior_state)

            if existing["running"] is True:
                self._update_boot_transition(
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

            now = time.time()
            active_reservations, mutated = self._load_and_reconcile_sla_ledger(now=now)
            live_running_vm_names = {vm["name"] for vm in vms if vm["running"] is True}
            active_reserved_vm_names = set(active_reservations.keys())
            active_vms = live_running_vm_names | active_reserved_vm_names

            if clean_name in active_reservations:
                if mutated:
                    self._save_sla_ledger(active_reservations)
                owner_pid = active_reservations[clean_name]["pid"]
                raise FabricError(
                    f"Tart VM {clean_name!r} already has an active startup reservation "
                    f"(pid={owner_pid}); concurrent boot of the same VM is not permitted",
                    hint="Wait for the in-flight startup to finish or stop the VM before retrying.",
                )

            if len(active_vms | {clean_name}) > MAX_CONCURRENT_TART_VMS:
                if mutated:
                    self._save_sla_ledger(active_reservations)
                active_names = ", ".join(sorted(active_vms))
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
            active_reservations[clean_name] = {
                "vm_name": clean_name,
                "pid": os.getpid(),
                "token": reservation_token,
                "acquired_at": now,
                "expires_at": now + ttl,
            }
            self._save_sla_ledger(active_reservations)
            reservation_held = True

        # 2. Spawn detached `tart run --no-graphics [--suspendable] <clean_name>`.
        run_argv = [tart_bin, "run", "--no-graphics"]
        if suspendable:
            run_argv.append("--suspendable")
        run_argv.append(clean_name)

        proc: subprocess.Popen[bytes] | None = None
        spawned = False
        log_path: Path | None = None
        deadline = time.monotonic() + clean_timeout

        try:
            log_fd, log_path = self._open_vm_log_fd(clean_name)
            try:
                self._update_boot_transition(attempted=True)
                proc = self._spawn_tart_run(run_argv, log_fd=log_fd)
                spawned = True
                self._update_boot_transition(did_transition=True)
            finally:
                with contextlib.suppress(OSError):
                    os.close(log_fd)

            # 3. Poll `tart list` until `Running: true`, verifying `proc` has not exited early.
            running_confirmed = False
            while True:
                early_rc = proc.poll()
                if early_rc is not None:
                    raise _TartBootFailure(
                        f"'tart run' exited prematurely with status {early_rc} for Tart VM "
                        f"{clean_name!r} (log: {log_path})"
                    )
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    break
                poll_vms = self._list_local_vms(
                    tart_bin,
                    timeout=min(self._tart_timeout, rem),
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

            # Live `tart list` now reports Running=True; release startup reservation.
            if reservation_held:
                self._release_sla_reservation(clean_name, expected_token=reservation_token)
                reservation_held = False

            # 4. Query `tart ip --wait <bounded_secs> <clean_name>` and validate IP.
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
                raise _TartBootFailure(f"'tart ip' output was truncated for Tart VM {clean_name!r}")
            raw_ip = ip_proc.stdout.strip()
            if (
                not raw_ip
                or "\n" in raw_ip
                or "\r" in raw_ip
                or has_control_chars(raw_ip)
                or has_surrogates(raw_ip)
            ):
                raise _TartBootFailure(
                    f"'tart ip' returned malformed IP output {raw_ip!r} for Tart VM {clean_name!r}"
                )
            try:
                validated_ip = str(ipaddress.ip_address(raw_ip))
            except ValueError as exc:
                raise _TartBootFailure(
                    f"'tart ip' returned invalid IP address {raw_ip!r} for Tart VM {clean_name!r}"
                ) from exc

            transition = "woken" if prior_state == "suspended" else "started"
            self._update_boot_transition(
                prior_state=prior_state,
                did_transition=True,
                partial_boot=False,
                attempted=True,
                cleanup_attempted=False,
                cleanup_succeeded=None,
            )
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
                data={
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
                    "suspendable": suspendable,
                    "pid": proc.pid,
                    "log_path": str(log_path),
                },
            )
        except (_TartBootFailure, SimboxError, OSError) as exc:
            cleanup_ok: bool | None = None
            if spawned:
                cleanup_ok = self._cleanup_failed_boot(tart_bin, clean_name, proc)
            if reservation_held:
                with contextlib.suppress(FabricError, OSError):
                    self._release_sla_reservation(clean_name, expected_token=reservation_token)
                    reservation_held = False
            self._update_boot_transition(
                prior_state=prior_state,
                did_transition=spawned,
                partial_boot=spawned,
                attempted=True,
                cleanup_attempted=spawned,
                cleanup_succeeded=cleanup_ok,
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
                    "device_id": clean_name,
                    "error_type": type(exc).__name__,
                    "prior_state": prior_state,
                    "lifecycle_transition": "partial_boot" if spawned else "noop",
                    "did_transition": spawned,
                    "partial_boot": spawned,
                    "cleanup_attempted": spawned,
                    "cleanup_succeeded": cleanup_ok,
                    "guest_exec_ready": False,
                    "log_path": str(log_path) if log_path is not None else None,
                },
            )
        except BaseException:
            cleanup_ok = None
            if spawned:
                cleanup_ok = self._cleanup_failed_boot(tart_bin, clean_name, proc)
            if reservation_held:
                with contextlib.suppress(FabricError, OSError):
                    self._release_sla_reservation(clean_name, expected_token=reservation_token)
                    reservation_held = False
            self._update_boot_transition(
                prior_state=prior_state,
                did_transition=spawned,
                partial_boot=spawned,
                attempted=True,
                cleanup_attempted=spawned,
                cleanup_succeeded=cleanup_ok,
            )
            raise

    def suspend_device(
        self,
        device_name: str,
        timeout: float = _DEFAULT_SUSPEND_TIMEOUT,
    ) -> DriverActionResult:
        """Suspend a running Tart VM and confirm asynchronous suspended state transition."""
        clean_name = validate_driver_device_name(device_name)
        clean_timeout = validate_positive_timeout(
            timeout,
            "timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )
        started = time.monotonic()
        deadline = started + clean_timeout

        tart_bin = self._require_binary(
            "tart",
            hint="Install Tart on bare-metal Apple Silicon ('brew install cirruslabs/cli/tart').",
        )
        vms = self._list_local_vms(tart_bin, timeout=min(self._tart_timeout, clean_timeout))
        existing = next((vm for vm in vms if vm["name"] == clean_name), None)
        if existing is None:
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
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="suspend-device",
                device=clean_name,
                detail=(
                    f"Cannot suspend Tart VM {clean_name!r}: VM is currently {prior_state!r}, "
                    "not running"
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

        rem_cmd = deadline - time.monotonic()
        if rem_cmd <= 0.0:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="suspend-device",
                device=clean_name,
                detail=(
                    f"Timed out after {clean_timeout:g}s before suspending Tart VM {clean_name!r}"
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
            )

        proc = self._run_tool(
            [tart_bin, "suspend", clean_name],
            timeout=rem_cmd,
            max_bytes=_MAX_TOOL_OUTPUT_BYTES,
        )
        if proc.returncode != 0:
            detail = sanitize_single_line(proc.stderr or proc.stdout)
            msg = f"Failed to suspend Tart VM {clean_name!r} (exit {proc.returncode})"
            if detail:
                msg = f"{msg}: {detail}"
            return DriverActionResult(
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
            )

        last_state = prior_state
        last_running = True
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                break
            poll_vms = self._list_local_vms(
                tart_bin,
                timeout=min(self._tart_timeout, rem),
            )
            matched = next((vm for vm in poll_vms if vm["name"] == clean_name), None)
            if matched is not None:
                last_state = str(matched["state"])
                last_running = bool(matched["running"])
                if last_running is False and last_state.lower() == "suspended":
                    with contextlib.suppress(FabricError, OSError):
                        self._release_sla_reservation(clean_name)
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
            rem_after = deadline - time.monotonic()
            if rem_after <= 0.0:
                break
            time.sleep(min(self._poll_interval, rem_after))

        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="suspend-device",
            device=clean_name,
            detail=(
                f"Timed out after {clean_timeout:g}s waiting for Tart VM {clean_name!r} to "
                f"confirm suspended state (last_state={last_state!r}, running={last_running!r})"
            ),
            duration_ms=self._duration_ms(started),
            data={
                "device_id": clean_name,
                "prior_state": prior_state,
                "state": last_state,
                "running": last_running,
                "timed_out": True,
                "lifecycle_transition": "unknown",
            },
        )

    def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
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
        vms = self._list_local_vms(tart_bin, timeout=self._tart_timeout)
        existing = next((vm for vm in vms if vm["name"] == clean_name), None)
        if existing is None:
            with contextlib.suppress(FabricError, OSError):
                self._release_sla_reservation(clean_name)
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
            self._release_sla_reservation(clean_name)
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
                    "state": "stopped",
                    "running": False,
                    "already_stopped": True,
                    "cleared_suspended_state": False,
                    "lifecycle_transition": "already_stopped",
                },
            )

        # `tart stop` stops running VMs AND clears suspended state; never invokes `tart delete`.
        stop_proc = self._run_tool(
            [tart_bin, "stop", clean_name],
            timeout=self._tart_timeout,
            max_bytes=_MAX_TOOL_OUTPUT_BYTES,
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
        while True:
            rem = confirm_deadline - time.monotonic()
            if rem <= 0.0:
                break
            poll_vms = self._list_local_vms(
                tart_bin,
                timeout=min(self._tart_timeout, rem),
            )
            matched = next((vm for vm in poll_vms if vm["name"] == clean_name), None)
            if matched is None:
                post_state = "absent"
                post_running = False
                break
            post_state = str(matched["state"])
            post_running = bool(matched["running"])
            if post_running is False:
                break
            rem_after = confirm_deadline - time.monotonic()
            if rem_after <= 0.0:
                break
            time.sleep(min(self._poll_interval, rem_after))

        if post_running:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="stop-device",
                device=clean_name,
                detail=(
                    f"Tart VM {clean_name!r} remained running after 'tart stop' "
                    f"(state={post_state!r})"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "prior_state": prior_state,
                    "state": post_state,
                    "running": True,
                    "lifecycle_transition": "unknown",
                },
            )

        self._release_sla_reservation(clean_name)
        cleared_suspended = prior_state == "suspended"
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
    "MacTartVmDriver",
    "derive_tart_runtimes",
    "parse_tart_list_json",
    "parse_tart_version",
]

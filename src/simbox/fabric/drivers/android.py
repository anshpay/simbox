"""Android Emulator execution driver implementing SimboxDriver."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import inspect
import math
import os
import re
import selectors
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from simbox._png import parse_and_validate_png_bytes
from simbox.core.fs import (
    MAX_PNG_FILE_BYTES,
    atomic_write_bytes,
    atomic_write_json,
    fsync_dir,
    read_bounded_regular_bytes,
)
from simbox.core.host import HostVulkanGpuProbe, probe_host_vulkan_gpu
from simbox.core.subproc import c_locale_env
from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
    is_executable_file,
    strict_json_loads,
    validate_positive_timeout,
)
from simbox.errors import FabricError, SimboxError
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
    host_memory_gb,
    merge_labels,
    normalize_host_arch,
    normalize_host_os,
    sanitize_detail,
    sanitize_single_line,
    sanitize_warning,
    utc_now_iso,
    validate_driver_device_name,
    validate_driver_launch_args,
    validate_driver_path,
    validate_driver_preset,
)
from simbox.fabric.router import normalize_android_api_level
from simbox.paths import SimboxPaths, is_generic_system_root

ANDROID_SUPPORTED_PLATFORMS: tuple[str, ...] = ("android",)

ANDROID_SUPPORTED_STEPS: tuple[StepKind, ...] = (
    StepKind.BOOT,
    StepKind.DEV_RUN,
    StepKind.VERIFY,
    StepKind.SWEEP,
)

VALID_ANDROID_GPU_MODES: frozenset[str] = frozenset(
    {
        "host",
        "swiftshader_indirect",
        "auto",
        "off",
        "guest",
        "angle_indirect",
    }
)

_DEFAULT_NODE_ID = "local-android"
_DEV_KVM = Path("/dev/kvm")
_MAX_TIMEOUT_SECONDS = 86400.0
_MAX_TOOL_OUTPUT_BYTES = 256 * 1024
_MAX_INI_FILE_BYTES = 64 * 1024
_MAX_SYSTEM_IMAGE_SCAN_ENTRIES = 1024
_MAX_CMDLINE_TOOLS_VERSIONS = 32
_DEFAULT_PROBE_CMD_TIMEOUT = 10.0
_DEFAULT_GPU_PROBE_TIMEOUT = 5.0
_DEFAULT_BOOT_TIMEOUT = 120.0
_DEFAULT_STOP_TIMEOUT = 30.0
_DEFAULT_POLL_INTERVAL = 0.5
_DEFAULT_COMMAND_TIMEOUT = 30.0
_TRUNCATED_OUTPUT_PREFIX = "[output truncated]\n"

_ANDROID_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\Z", re.ASCII)
_ANDROID_COMPONENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.]*/[A-Za-z0-9_.$]+\Z", re.ASCII)
_ANDROID_ACTIVITY_RE = re.compile(
    r"^(?:\.[A-Za-z_]|[A-Za-z_])[A-Za-z0-9_.]*(?:\$[A-Za-z0-9_]+)*\Z",
    re.ASCII,
)
_ANDROID_RUNTIME_RE = re.compile(r"^android-[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z", re.ASCII)
_ANDROID_API_VERSION_RE = re.compile(
    r"^android-([0-9]{1,4})(?:\.([0-9]{1,2}))?(?:$|[-_])",
    re.ASCII | re.IGNORECASE,
)
_ADB_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}\Z", re.ASCII)
_SAFE_SDK_SEG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z", re.ASCII)
_SYSTEM_IMAGE_PKG_RE = re.compile(
    r"^system-images;android-[A-Za-z0-9][A-Za-z0-9._-]{0,63};"
    r"[A-Za-z0-9][A-Za-z0-9._-]{0,63};[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z",
    re.ASCII,
)
_SYSDIR_RUNTIME_RE = re.compile(
    r"system-images[/\\](android-[A-Za-z0-9][A-Za-z0-9._-]{0,63})(?:[/\\]|\Z)",
    re.ASCII | re.IGNORECASE,
)
_SYSDIR_PKG_RE = re.compile(
    r"system-images[/\\](android-[A-Za-z0-9][A-Za-z0-9._-]{0,63})[/\\]"
    r"([A-Za-z0-9][A-Za-z0-9._-]{0,63})[/\\]([A-Za-z0-9][A-Za-z0-9._-]{0,63})(?:[/\\]|\Z)",
    re.ASCII | re.IGNORECASE,
)
_SYSDIR_KEY_INDEX_RE = re.compile(r"^image\.sysdir\.([1-9][0-9]{0,2})\Z", re.ASCII)
_MAX_SYSDIR_INDEX = 16
_EMULATOR_SERIAL_PORT_RE = re.compile(r"^emulator-([0-9]{1,5})\Z", re.ASCII)
_PRESET_SEP_RE = re.compile(r"[\s_-]+")
_ASCII_INT_RE = re.compile(r"^[+-]?[0-9]{1,10}\Z", re.ASCII)
_MONKEY_ARG_ECHO_RE = re.compile(r"^[ \t]*(?:bash arg:|arg:|args:|data=)", re.ASCII)
_SYSTEM_IMAGE_REQUIRED_FILES: tuple[str, ...] = (
    "source.properties",
    "system.img",
    "ramdisk.img",
)
_SYSTEM_IMAGE_KERNEL_FILES: tuple[str, ...] = (
    "kernel-ranchu-64",
    "kernel-ranchu",
    "kernel-qemu",
)
_EMULATOR_BOOT_FILE_GROUPS: tuple[tuple[str, ...], ...] = (
    ("system.img",),
    ("ramdisk.img",),
    _SYSTEM_IMAGE_KERNEL_FILES,
    ("vendor.img",),
)
_CORE_BOOT_FILE_GROUP_INDICES: frozenset[int] = frozenset({0, 1, 2})
_AVD_DUPLICATE_MARKERS: tuple[str, ...] = (
    "already exists",
    "use --force",
    "duplicate",
)
_AVD_CREATE_LOCK_FILENAME = "avd-create.lock"
_AVD_META_DIRNAME = "avd-meta"
_MAX_AVD_META_BYTES = 16 * 1024
_MAX_TRACKED_BOOT_OPS = 128
_MAX_RUNTIME_TOKEN_LEN = 128
_MAX_CONSOLE_RESPONSE_BYTES = 16 * 1024
_MAX_CONSOLE_AUTH_TOKEN_BYTES = 4096
_EMULATOR_CONSOLE_HOST = "127.0.0.1"

_LAUNCH_FAILURE_MARKERS: tuple[str, ...] = (
    "error:",
    "exception",
    "no activities found",
    "monkey aborted",
    "unable to resolve intent",
)
_ACCEL_FAILURE_MARKERS: tuple[str, ...] = (
    "not installed",
    "not usable",
    "cannot be used",
    "permission denied",
    "is not found",
    "no acceleration",
    "disabled",
    "failed",
    "required to run",
)
_TAG_PRIORITY: dict[str, int] = {
    "google_apis": 0,
    "google_apis_playstore": 1,
    "default": 2,
    "google_atd": 3,
    "aosp_atd": 4,
}
_APPLE_SILICON_ARCHES: frozenset[str] = frozenset({"arm64", "aarch64"})
_X86_64_ARCHES: frozenset[str] = frozenset({"x86_64", "amd64"})


class _DeadlineExpired(Exception):
    """Internal signal raised when an Android driver operation exceeds its monotonic deadline."""


@dataclass(frozen=True)
class AndroidSystemImage:
    """Discovered local Android SDK system image entry."""

    package_id: str
    runtime: str
    api_level: int | None
    tag: str
    abi: str
    path: Path
    sdk_root: Path
    api_minor: int | None = None


@dataclass(frozen=True)
class _AvdDiskMetadata:
    runtime: str | None = None
    package_id: str | None = None
    sysdir_rel: str | None = None
    device_name: str | None = None
    has_pointer_ini: bool = False
    has_config_ini: bool = False
    avd_data_dir: Path | None = None
    pointer_ini: Path | None = None
    runtime_unverified: bool = False
    selected_sdk_root: Path | None = None
    has_verified_boot_files: bool = False
    has_config_sysdir: bool = False


@dataclass(frozen=True)
class _SystemImageScanResult:
    images: list[AndroidSystemImage]
    truncated_roots: tuple[Path, ...]


@dataclass(frozen=True)
class _CreatableImageInventory:
    all_images: list[AndroidSystemImage]
    creatable_images: list[AndroidSystemImage]
    incompatible_abi_images: list[AndroidSystemImage]
    mgr_by_root: dict[str, Path | None]
    truncated_roots: tuple[Path, ...]


@dataclass(frozen=True)
class _AdbDevice:
    serial: str
    adb_state: str
    properties: dict[str, str]


@dataclass(frozen=True)
class _AndroidTools:
    adb: Path | None
    emulator: Path | None
    avdmanager: Path | None
    sdk_roots: tuple[Path, ...]


def _validate_deadline(deadline: object) -> float | None:
    if deadline is None:
        return None
    if isinstance(deadline, bool) or not isinstance(deadline, (int, float)):
        raise FabricError(
            f"deadline must be a finite number or None, got {type(deadline).__name__}"
        )
    try:
        val = float(deadline)
    except OverflowError as exc:
        raise FabricError("deadline must be a finite number") from exc
    if not math.isfinite(val):
        raise FabricError("deadline must be a finite number")
    return val


def _remaining_timeout(default_timeout: float, deadline: float | None) -> float:
    if deadline is None:
        return default_timeout
    rem = deadline - time.monotonic()
    if rem <= 0.0:
        raise _DeadlineExpired("Android operation timed out before completing.")
    return min(default_timeout, rem)


def _check_deadline(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise _DeadlineExpired("Android operation timed out before completing.")


def _validate_expected_serials(expected_serials: object) -> frozenset[str] | None:
    """Validate optional ``expected_serials`` collection for bound Android stop operations."""
    if expected_serials is None:
        return None
    if isinstance(expected_serials, (str, bytes, bytearray, Mapping)) or not isinstance(
        expected_serials, Collection
    ):
        raise FabricError(
            "expected_serials must be a collection of non-empty ADB serial strings or None, "
            f"got {type(expected_serials).__name__}"
        )
    normalized: set[str] = set()
    for item in expected_serials:
        if not isinstance(item, str):
            raise FabricError(f"expected_serials items must be strings, got {type(item).__name__}")
        clean = item.strip()
        if not clean or not _ADB_SERIAL_RE.match(clean):
            raise FabricError(
                f"Invalid ADB serial {item!r} in expected_serials",
                hint="Provide valid ADB serial tokens such as 'emulator-5554'.",
            )
        normalized.add(clean.lower())
    return frozenset(normalized)


def _validate_android_gpu_mode(gpu_mode: object) -> str:
    if not isinstance(gpu_mode, str):
        raise FabricError(f"gpu_mode must be a string, got {type(gpu_mode).__name__}")
    norm = gpu_mode.strip().lower()
    if norm not in VALID_ANDROID_GPU_MODES:
        allowed = ", ".join(sorted(VALID_ANDROID_GPU_MODES))
        raise FabricError(
            f"Invalid Android emulator gpu_mode {gpu_mode!r}; expected one of: {allowed}",
            hint=f"Use one of: {allowed}.",
        )
    return norm


def validate_android_launch_target(bundle_id: object) -> tuple[str, bool]:
    """Validate an Android package name or ``pkg/activity`` component strictly.

    Returns ``(clean_target, is_component)``. Rejects leading ``-``, whitespace,
    control characters, surrogates, ``..``, and shell metacharacters before any
    ``adb shell`` invocation.
    """
    if not isinstance(bundle_id, str) or not bundle_id:
        raise FabricError(
            f"Invalid Android package/component {bundle_id!r}",
            hint="Pass an Android package (com.example.app) or component (com.example.app/.Main).",
        )
    if (
        len(bundle_id) > 255
        or "\x00" in bundle_id
        or has_control_chars(bundle_id)
        or has_surrogates(bundle_id)
        or bundle_id != bundle_id.strip()
        or bundle_id.startswith("-")
        or ".." in bundle_id
    ):
        raise FabricError(
            f"Invalid Android package/component {bundle_id!r}",
            hint="Pass an Android package (com.example.app) or component (com.example.app/.Main).",
        )
    if "/" in bundle_id:
        if not _ANDROID_COMPONENT_RE.match(bundle_id):
            raise FabricError(
                f"Invalid Android component {bundle_id!r}",
                hint="Component must match '<package>/<activity>' without shell metacharacters.",
            )
        pkg, activity = bundle_id.split("/", 1)
        if (
            not _ANDROID_PACKAGE_RE.match(pkg)
            or not _ANDROID_ACTIVITY_RE.match(activity)
            or activity.endswith(".")
        ):
            raise FabricError(
                f"Invalid Android component {bundle_id!r}",
                hint="Component must match '<package>/<activity>' with a valid Android package.",
            )
        return bundle_id, True

    if not _ANDROID_PACKAGE_RE.match(bundle_id):
        raise FabricError(
            f"Invalid Android package name {bundle_id!r}",
            hint="Pass a valid Android package such as 'com.example.app'.",
        )
    return bundle_id, False


def _validate_apk_path(app_path: object) -> Path:
    """Validate that ``app_path`` is a regular ``.apk`` file without NUL/control characters."""
    expanded = validate_driver_path(app_path, "app_path")
    if expanded.suffix.lower() != ".apk":
        raise FabricError(
            f"Expected an .apk file for Android install, got: {app_path}",
            hint="Build an Android .apk file and pass its path to install_app().",
        )
    try:
        resolved = expanded.resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as exc:
        raise FabricError(
            f"APK file does not exist or cannot be resolved: {app_path} ({exc})",
            hint="Verify the .apk file exists and is readable.",
        ) from exc
    resolved_str = str(resolved)
    if (
        not resolved_str
        or "\x00" in resolved_str
        or has_control_chars(resolved_str)
        or has_surrogates(resolved_str)
    ):
        raise FabricError(f"Resolved APK path contains disallowed characters: {resolved_str!r}")
    if resolved.suffix.lower() != ".apk":
        raise FabricError(
            f"Resolved APK path does not end with .apk: {resolved}",
            hint="Ensure the target path points to a regular .apk file.",
        )
    try:
        st = os.stat(resolved)
    except OSError as exc:
        raise FabricError(f"Failed to inspect APK file {resolved}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise FabricError(
            f"APK path is not a regular file: {resolved}",
            hint="Pass a regular .apk file rather than a directory or special file.",
        )
    return resolved


def _safe_expand_env_path(raw: str | None) -> Path | None:
    if not raw or not isinstance(raw, str):
        return None
    if "\x00" in raw or has_control_chars(raw) or has_surrogates(raw):
        return None
    stripped = raw.strip()
    if not stripped:
        return None
    try:
        expanded = Path(stripped).expanduser()
    except (RuntimeError, ValueError, OSError):
        return None
    expanded_str = str(expanded)
    if (
        not expanded_str
        or expanded_str.startswith("~")
        or "\x00" in expanded_str
        or has_control_chars(expanded_str)
        or has_surrogates(expanded_str)
    ):
        return None
    return expanded


def _terminate_process_group(proc: subprocess.Popen[Any], *, grace_seconds: float = 1.5) -> bool:
    """Terminate and escalate SIGKILL on a session-leader child process group, then reap."""
    raw_pid = getattr(proc, "pid", None)
    my_pid = os.getpid()
    my_pgrp = os.getpgrp()
    killpg_pid: int | None = (
        raw_pid
        if isinstance(raw_pid, int)
        and not isinstance(raw_pid, bool)
        and raw_pid > 0
        and raw_pid != my_pid
        and raw_pid != my_pgrp
        else None
    )
    try:
        if killpg_pid is not None:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(killpg_pid, signal.SIGTERM)
        if proc.poll() is None:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                proc.terminate()
        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
            proc.wait(timeout=grace_seconds)
    finally:
        if killpg_pid is not None:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(killpg_pid, signal.SIGKILL)
        if proc.poll() is None:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
            proc.wait(timeout=grace_seconds)
    return proc.poll() is not None


def _run_text_bounded(
    argv: Sequence[str],
    *,
    env: Mapping[str, str],
    timeout: float,
    max_bytes: int = _MAX_TOOL_OUTPUT_BYTES,
    stdin_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run ``argv`` in a dedicated session with non-blocking bounded text pipe capture."""
    cmd = list(argv)
    if not cmd:
        raise FabricError("Command argv must not be empty")
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    deadline = time.monotonic() + timeout
    buffers = (bytearray(), bytearray())
    truncated = [False, False]
    stdin_arg = subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL

    proc = subprocess.Popen(
        cmd,
        stdin=stdin_arg,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(env),
        start_new_session=True,
    )
    terminated = False

    def _ensure_terminated() -> None:
        nonlocal terminated
        if not terminated:
            terminated = True
            _terminate_process_group(proc)

    try:
        if stdin_bytes is not None and proc.stdin is not None:
            try:
                proc.stdin.write(stdin_bytes)
                proc.stdin.flush()
            except BrokenPipeError:
                pass
            finally:
                with contextlib.suppress(OSError, ValueError):
                    proc.stdin.close()
                proc.stdin = None

        with selectors.DefaultSelector() as selector:
            for index, pipe in enumerate((proc.stdout, proc.stderr)):
                if pipe is None:
                    raise OSError("Missing subprocess pipe")
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, index)

            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    _ensure_terminated()
                    raise subprocess.TimeoutExpired(cmd, timeout)
                for key, _ in selector.select(timeout=min(remaining, 0.2)):
                    try:
                        chunk = os.read(key.fd, 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(key.fd)
                        continue
                    idx = int(key.data)
                    buf = buffers[idx]
                    buf.extend(chunk)
                    if len(buf) > max_bytes:
                        truncated[idx] = True
                        del buf[:-max_bytes]

            rem_wait = max(0.0, deadline - time.monotonic())
            try:
                rc = proc.wait(timeout=rem_wait)
            except subprocess.TimeoutExpired:
                _ensure_terminated()
                raise
    except BaseException:
        _ensure_terminated()
        raise
    finally:
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe is not None:
                with contextlib.suppress(OSError, ValueError):
                    pipe.close()

    def _decode(index: int) -> str:
        prefix = _TRUNCATED_OUTPUT_PREFIX if truncated[index] else ""
        value = buffers[index].decode("utf-8", errors="replace")
        return prefix + value.replace("\r\n", "\n").replace("\r", "\n")

    return subprocess.CompletedProcess(cmd, rc, _decode(0), _decode(1))


def _capture_binary_stdout_bounded(
    argv: Sequence[str],
    *,
    env: Mapping[str, str],
    timeout: float,
    max_stdout_bytes: int = MAX_PNG_FILE_BYTES,
    max_stderr_bytes: int = _MAX_TOOL_OUTPUT_BYTES,
) -> tuple[int, bytes, str, bool]:
    """Stream raw binary stdout from ``argv`` without text decoding or newline mangling.

    Returns ``(returncode, stdout_bytes, stderr_text, stdout_exceeded)``.
    """
    cmd = list(argv)
    if not cmd:
        raise FabricError("Command argv must not be empty")
    deadline = time.monotonic() + timeout
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    stdout_exceeded = False

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=dict(env),
        start_new_session=True,
    )
    terminated = False

    def _ensure_terminated() -> None:
        nonlocal terminated
        if not terminated:
            terminated = True
            _terminate_process_group(proc)

    try:
        with selectors.DefaultSelector() as selector:
            if proc.stdout is None or proc.stderr is None:
                raise OSError("Missing subprocess pipe")
            os.set_blocking(proc.stdout.fileno(), False)
            os.set_blocking(proc.stderr.fileno(), False)
            selector.register(proc.stdout, selectors.EVENT_READ, 0)
            selector.register(proc.stderr, selectors.EVENT_READ, 1)

            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    _ensure_terminated()
                    raise subprocess.TimeoutExpired(cmd, timeout)
                for key, _ in selector.select(timeout=min(remaining, 0.2)):
                    try:
                        chunk = os.read(key.fd, 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(key.fd)
                        continue
                    if key.data == 0:
                        if len(stdout_buf) + len(chunk) > max_stdout_bytes:
                            stdout_exceeded = True
                            _ensure_terminated()
                            break
                        stdout_buf.extend(chunk)
                    else:
                        stderr_buf.extend(chunk)
                        if len(stderr_buf) > max_stderr_bytes:
                            del stderr_buf[:-max_stderr_bytes]
                if stdout_exceeded:
                    break

            if stdout_exceeded:
                rc = proc.poll()
                return (
                    rc if rc is not None else -1,
                    b"",
                    stderr_buf.decode("utf-8", errors="replace"),
                    True,
                )

            rem_wait = max(0.0, deadline - time.monotonic())
            try:
                rc = proc.wait(timeout=rem_wait)
            except subprocess.TimeoutExpired:
                _ensure_terminated()
                raise
    except BaseException:
        _ensure_terminated()
        raise
    finally:
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                with contextlib.suppress(OSError, ValueError):
                    pipe.close()

    stderr_text = (
        stderr_buf.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    )
    return rc, bytes(stdout_buf), stderr_text, False


def _parse_adb_devices_output(stdout: str) -> list[_AdbDevice]:
    """Parse ``adb devices -l`` output into structured device records."""
    devices: list[_AdbDevice] = []
    seen_serials: set[str] = set()
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("*") or line.lower().startswith("list of devices attached"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial = parts[0]
        if not _ADB_SERIAL_RE.match(serial) or serial in seen_serials:
            continue
        adb_state = parts[1].strip().lower()
        if not adb_state:
            continue
        props: dict[str, str] = {}
        for token in parts[2:]:
            if ":" in token:
                key, val = token.split(":", 1)
                if key and val:
                    props[key] = val
        seen_serials.add(serial)
        devices.append(_AdbDevice(serial=serial, adb_state=adb_state, properties=props))
    return devices


def _parse_avd_name_output(stdout: str) -> str | None:
    """Parse ``adb -s <serial> emu avd name`` output, ignoring the trailing ``OK`` line."""
    lines = [
        line.strip()
        for line in stdout.splitlines()
        if line.strip() and not line.strip().startswith("* daemon ")
    ]
    if not lines:
        return None
    if any(line.startswith("KO:") or line.startswith("error:") for line in lines):
        return None
    if lines[-1] == "OK":
        lines = lines[:-1]
    if len(lines) != 1:
        return None
    candidate = lines[0]
    try:
        return validate_driver_device_name(candidate)
    except FabricError:
        return None


def _parse_list_avds_output(stdout: str) -> list[str]:
    """Parse ``emulator -list-avds`` output into deduplicated valid AVD names."""
    avds: list[str] = []
    seen: set[str] = set()
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line or "|" in line:
            continue
        try:
            clean = validate_driver_device_name(line)
        except FabricError:
            continue
        if clean not in seen:
            seen.add(clean)
            avds.append(clean)
    return avds


def _parse_accel_check_output(
    returncode: int,
    stdout: str,
    stderr: str,
) -> tuple[bool, str | None]:
    """Parse ``emulator -accel-check`` output to determine CPU virtualization readiness."""
    combined = "\n".join(part for part in (stdout.strip(), stderr.strip()) if part).strip()
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    accel_code: int | None = None
    for idx, line in enumerate(lines):
        if line.lower() == "accel:" and idx + 1 < len(lines):
            nxt = lines[idx + 1]
            if _ASCII_INT_RE.match(nxt):
                accel_code = int(nxt)
                break

    lower = combined.lower()
    if returncode != 0:
        detail = sanitize_single_line(combined, max_len=256)
        msg = f"emulator -accel-check exited with status {returncode}"
        if detail:
            msg = f"{msg}: {detail}"
        return False, msg

    if accel_code is not None and accel_code != 0:
        detail = sanitize_single_line(combined, max_len=256)
        return False, f"emulator -accel-check reported code {accel_code}: {detail}"

    if any(marker in lower for marker in _ACCEL_FAILURE_MARKERS):
        detail = sanitize_single_line(combined, max_len=256)
        return False, f"CPU virtualization acceleration unavailable: {detail}"

    return True, None


def _is_valid_android_runtime_token(token: str) -> bool:
    return bool(_ANDROID_RUNTIME_RE.match(token)) and ".." not in token and not token.endswith(".")


def _is_safe_sdk_segment(segment: str) -> bool:
    return bool(_SAFE_SDK_SEG_RE.match(segment)) and ".." not in segment


def _extract_api_version(runtime_token: str) -> tuple[int | None, int | None]:
    match = _ANDROID_API_VERSION_RE.match(runtime_token)
    if match is None:
        return None, None
    major = int(match.group(1))
    minor_raw = match.group(2)
    minor = int(minor_raw) if minor_raw is not None else None
    return major, minor


def _extract_api_level(runtime_token: str) -> int | None:
    major, _minor = _extract_api_version(runtime_token)
    return major


def _api_version_sort_key(api_level: int | None, api_minor: int | None) -> tuple[int, int]:
    """Sort newest API major and minor versions first (e.g. 36.1 > 36.0 > 36 > 35)."""
    major_rank = -(api_level if api_level is not None else -1)
    minor_rank = -(api_minor if api_minor is not None else -1)
    return major_rank, minor_rank


def _normalize_android_runtime_request(raw: str) -> str | None:
    """Normalize Android runtime selectors via shared ``normalize_android_api_level``."""
    cleaned = raw.strip()
    if not cleaned:
        return None
    api_level = normalize_android_api_level(cleaned, allow_bare_number=True)
    if api_level is not None:
        return f"android-{api_level}"
    if _is_valid_android_runtime_token(cleaned):
        return cleaned.lower()
    return None


def _is_regular_non_symlink_file(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _is_complete_system_image_dir(abi_dir: Path) -> bool:
    """Verify an ABI dir has a complete bootable emulator image layout.

    Requires ``source.properties``, ``system.img``, ``ramdisk.img``, and at least one
    emulator kernel (``kernel-ranchu``, ``kernel-ranchu-64``, or ``kernel-qemu``) as
    regular non-symlink files. Metadata files like ``build.prop`` never qualify alone.
    """
    if not all(
        _is_regular_non_symlink_file(abi_dir / marker) for marker in _SYSTEM_IMAGE_REQUIRED_FILES
    ):
        return False
    return any(
        _is_regular_non_symlink_file(abi_dir / kernel) for kernel in _SYSTEM_IMAGE_KERNEL_FILES
    )


def _dedupe_sdk_roots(roots: Sequence[Path | None]) -> tuple[Path, ...]:
    """Deduplicate non-None SDK roots by canonical path while preserving priority order."""
    unique: list[Path] = []
    seen: set[str] = set()
    for root in roots:
        if root is None:
            continue
        key = _canonical_path_key(root)
        if key not in seen:
            seen.add(key)
            unique.append(root)
    return tuple(unique)


def _canonical_path_key(path: Path) -> str:
    try:
        return str(path.resolve()) if path.exists() else str(path)
    except (OSError, RuntimeError):
        return str(path)


def _paths_same_dir(a: Path, b: Path) -> bool:
    try:
        return a.resolve() == b.resolve()
    except (OSError, RuntimeError):
        return a == b


def _bounded_scandir_sorted(
    directory: Path | str,
    *,
    remaining_budget: int,
    deadline: float | None = None,
    reverse: bool = False,
) -> tuple[list[os.DirEntry[str]], int, bool]:
    """Collect up to ``remaining_budget`` entries from ``os.scandir`` before sorting.

    Returns ``(sorted_entries, consumed_count, truncated)`` while honoring ``deadline``.
    """
    if remaining_budget <= 0:
        return [], 0, True
    collected: list[os.DirEntry[str]] = []
    truncated = False
    with os.scandir(directory) as it:
        for entry in it:
            _check_deadline(deadline)
            if len(collected) >= remaining_budget:
                truncated = True
                break
            collected.append(entry)
    collected.sort(key=lambda e: e.name, reverse=reverse)
    return collected, len(collected), truncated


def _find_avdmanager_in_sdk_root(root: Path) -> Path | None:
    """Locate ``avdmanager`` inside a single Android SDK root."""
    latest_cand = root / "cmdline-tools" / "latest" / "bin" / "avdmanager"
    if is_executable_file(latest_cand):
        return latest_cand
    cmdline_dir = root / "cmdline-tools"
    if os.path.lexists(cmdline_dir) and not cmdline_dir.is_symlink() and cmdline_dir.is_dir():
        try:
            entries, _consumed, _trunc = _bounded_scandir_sorted(
                cmdline_dir,
                remaining_budget=_MAX_CMDLINE_TOOLS_VERSIONS,
                reverse=True,
            )
        except OSError:
            entries = []
        for entry in entries:
            if entry.name == "latest" or not _is_safe_sdk_segment(entry.name):
                continue
            try:
                if not entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            ver_cand = Path(entry.path) / "bin" / "avdmanager"
            if is_executable_file(ver_cand):
                return ver_cand
    legacy_cand = root / "tools" / "bin" / "avdmanager"
    if is_executable_file(legacy_cand):
        return legacy_cand
    return None


def _infer_avdmanager_sdk_root(avdmanager_bin: Path) -> Path | None:
    """Infer the SDK root anchored by an ``avdmanager`` binary path, or ``None`` if standalone."""
    if avdmanager_bin.parent.name != "bin":
        return None
    tool_dir = avdmanager_bin.parent.parent
    if tool_dir.name == "tools":
        root = tool_dir.parent
        return None if is_generic_system_root(root) else root
    if tool_dir.parent.name == "cmdline-tools":
        root = tool_dir.parent.parent
        return None if is_generic_system_root(root) else root
    return None


def _android_presets_match(requested: str, actual: str) -> bool:
    """Compare a requested Android hardware preset against ``hw.device.name``."""
    norm_req = _PRESET_SEP_RE.sub("_", requested.strip().lower()).strip("_")
    norm_act = _PRESET_SEP_RE.sub("_", actual.strip().lower()).strip("_")
    return bool(norm_req) and norm_req == norm_act


def _scan_system_images_with_status(
    sdk_roots: Sequence[Path],
    *,
    deadline: float | None = None,
) -> _SystemImageScanResult:
    """Scan ``<sdk_root>/system-images/android-<api>/<tag>/<abi>`` with bounded traversal.

    Enforces ``_MAX_SYSTEM_IMAGE_SCAN_ENTRIES`` and ``deadline`` while reading ``os.scandir``
    before sorting so huge directories cannot exhaust memory. Retains one candidate per
    ``(package_id, sdk_root)`` pair so callers can filter by per-root tool availability
    and host architecture compatibility before deduplicating across roots.
    """
    candidates: list[tuple[int, AndroidSystemImage]] = []
    seen_pkg_roots: set[tuple[str, str]] = set()
    truncated_roots: list[Path] = []

    for root_idx, root in enumerate(sdk_roots):
        _check_deadline(deadline)
        root_key = _canonical_path_key(root)
        sys_img_root = root / "system-images"
        if (
            not os.path.lexists(sys_img_root)
            or sys_img_root.is_symlink()
            or not sys_img_root.is_dir()
        ):
            continue
        remaining = _MAX_SYSTEM_IMAGE_SCAN_ENTRIES
        root_truncated = False
        try:
            api_entries, consumed, trunc = _bounded_scandir_sorted(
                sys_img_root, remaining_budget=remaining, deadline=deadline
            )
            remaining -= consumed
            root_truncated = root_truncated or trunc
        except OSError:
            continue
        for api_entry in api_entries:
            _check_deadline(deadline)
            api_name = api_entry.name
            if not _is_valid_android_runtime_token(api_name):
                continue
            try:
                if not api_entry.is_dir(follow_symlinks=False):
                    continue
                if remaining <= 0:
                    root_truncated = True
                    break
                tag_entries, consumed, trunc = _bounded_scandir_sorted(
                    api_entry.path, remaining_budget=remaining, deadline=deadline
                )
                remaining -= consumed
                root_truncated = root_truncated or trunc
            except OSError:
                continue
            for tag_entry in tag_entries:
                _check_deadline(deadline)
                tag_name = tag_entry.name
                if not _is_safe_sdk_segment(tag_name):
                    continue
                try:
                    if not tag_entry.is_dir(follow_symlinks=False):
                        continue
                    if remaining <= 0:
                        root_truncated = True
                        break
                    abi_entries, consumed, trunc = _bounded_scandir_sorted(
                        tag_entry.path, remaining_budget=remaining, deadline=deadline
                    )
                    remaining -= consumed
                    root_truncated = root_truncated or trunc
                except OSError:
                    continue
                for abi_entry in abi_entries:
                    _check_deadline(deadline)
                    abi_name = abi_entry.name
                    if not _is_safe_sdk_segment(abi_name):
                        continue
                    abi_path = Path(abi_entry.path)
                    try:
                        if not abi_entry.is_dir(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    if not _is_complete_system_image_dir(abi_path):
                        continue
                    pkg_id = f"system-images;{api_name};{tag_name};{abi_name}"
                    pkg_root_key = (pkg_id.lower(), root_key)
                    if not _SYSTEM_IMAGE_PKG_RE.match(pkg_id) or pkg_root_key in seen_pkg_roots:
                        continue
                    seen_pkg_roots.add(pkg_root_key)
                    api_major, api_minor = _extract_api_version(api_name)
                    candidates.append(
                        (
                            root_idx,
                            AndroidSystemImage(
                                package_id=pkg_id,
                                runtime=api_name,
                                api_level=api_major,
                                tag=tag_name,
                                abi=abi_name,
                                path=abi_path,
                                sdk_root=root,
                                api_minor=api_minor,
                            ),
                        )
                    )
            if remaining <= 0 and root_truncated:
                break
        if root_truncated:
            truncated_roots.append(root)

    candidates.sort(
        key=lambda item: (
            *_api_version_sort_key(item[1].api_level, item[1].api_minor),
            _TAG_PRIORITY.get(item[1].tag.lower(), 99),
            item[1].runtime,
            item[1].tag,
            item[1].abi,
            item[0],
        )
    )
    return _SystemImageScanResult(
        images=[img for _idx, img in candidates],
        truncated_roots=tuple(truncated_roots),
    )


def _scan_system_images(
    sdk_roots: Sequence[Path],
    *,
    deadline: float | None = None,
) -> list[AndroidSystemImage]:
    """Scan ``<sdk_root>/system-images/android-<api>/<tag>/<abi>`` with bounded traversal."""
    return _scan_system_images_with_status(sdk_roots, deadline=deadline).images


def _is_abi_compatible_with_host(abi: str, host_arch: str) -> bool:
    """Return True if Android Emulator 35.3+ on ``host_arch`` has a target mapping for ``abi``.

    Matches Android Emulator 35.3 ``main-emulator.cpp`` host-to-guest target mapping:
    - On ``x86_64``/``amd64`` hosts, ``x86_64`` and ``x86`` are runnable; ARM images
      (``arm64-v8a``, ``arm64``, ``armeabi-v7a``, ``armeabi``) have no x86_64 target
      mapping and are rejected at every API level.
    - On ``arm64``/``aarch64`` hosts (Apple Silicon / Linux aarch64), 64-bit ARM ABIs
      (``arm64-v8a``, ``arm64``) are runnable while x86 and 32-bit ARM images are rejected.
    """
    host_lower = host_arch.strip().lower()
    abi_lower = abi.strip().lower()
    if not abi_lower:
        return False
    is_x86_abi = abi_lower in {"x86_64", "x86"}
    is_arm64_abi = abi_lower in {"arm64-v8a", "arm64"}

    if host_lower in _X86_64_ARCHES:
        return is_x86_abi

    if host_lower in _APPLE_SILICON_ARCHES:
        return is_arm64_abi

    return is_x86_abi or is_arm64_abi


def _parse_system_image_package_id(
    package_id: str,
) -> tuple[str, int | None, int | None, str, str] | None:
    """Parse ``system-images;<api>;<tag>;<abi>`` into ``(api_tok, major, minor, tag, abi)``."""
    if not _SYSTEM_IMAGE_PKG_RE.match(package_id) or ".." in package_id:
        return None
    parts = package_id.split(";")
    if len(parts) != 4 or parts[0].lower() != "system-images":
        return None
    api_tok, tag_s, abi_s = parts[1], parts[2], parts[3]
    if (
        not _is_valid_android_runtime_token(api_tok)
        or not _is_safe_sdk_segment(tag_s)
        or not _is_safe_sdk_segment(abi_s)
    ):
        return None
    major, minor = _extract_api_version(api_tok)
    return api_tok, major, minor, tag_s, abi_s


def _preferred_abis_for_host(host_arch: str) -> tuple[str, ...]:
    lower = host_arch.strip().lower()
    if lower in _APPLE_SILICON_ARCHES:
        return ("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
    if lower in _X86_64_ARCHES:
        return ("x86_64", "x86", "arm64-v8a", "armeabi-v7a")
    return ("x86_64", "arm64-v8a", "x86", "armeabi-v7a")


def _select_system_image(
    images: Sequence[AndroidSystemImage],
    *,
    requested_runtime: str | None,
    host_arch: str,
) -> AndroidSystemImage | None:
    """Select the best host-compatible system image honoring ``requested_runtime`` and ABI."""
    compatible_images = [img for img in images if _is_abi_compatible_with_host(img.abi, host_arch)]
    if not compatible_images:
        return None
    if requested_runtime is not None:
        req_stripped = requested_runtime.strip()
        req_lower = req_stripped.lower()
        normalized_rt = _normalize_android_runtime_request(req_stripped)
        candidates = [
            img
            for img in compatible_images
            if img.package_id.lower() == req_lower
            or (
                normalized_rt is not None
                and (_normalize_android_runtime_request(img.runtime) or img.runtime.lower())
                == normalized_rt
            )
        ]
    else:
        candidates = compatible_images

    if not candidates:
        return None

    abi_order = _preferred_abis_for_host(host_arch)

    def _sort_key(img: AndroidSystemImage) -> tuple[int, int, int, int, str]:
        abi_lower = img.abi.lower()
        abi_rank = abi_order.index(abi_lower) if abi_lower in abi_order else len(abi_order)
        major_rank, minor_rank = _api_version_sort_key(img.api_level, img.api_minor)
        tag_rank = _TAG_PRIORITY.get(img.tag.lower(), 99)
        return (abi_rank, major_rank, minor_rank, tag_rank, img.package_id)

    return min(candidates, key=_sort_key)


def _avd_home_dirs(env: Mapping[str, str]) -> list[Path]:
    dirs: list[Path] = []
    seen: set[str] = set()

    def _add(candidate: Path | None) -> None:
        if candidate is None:
            return
        key = str(candidate)
        if key not in seen:
            seen.add(key)
            dirs.append(candidate)

    _add(_safe_expand_env_path(env.get("ANDROID_AVD_HOME")))
    user_home = _safe_expand_env_path(env.get("ANDROID_USER_HOME"))
    if user_home is not None:
        _add(user_home / "avd")
    home_dir = _safe_expand_env_path(env.get("HOME"))
    if home_dir is not None:
        _add(home_dir / ".android" / "avd")
    return dirs


def _resolve_avd_data_dir_from_pointer(
    avd_home: Path,
    *,
    raw_path: str | None,
    raw_path_rel: str | None,
) -> Path | None:
    """Safely resolve a custom AVD data directory from pointer ``.ini`` ``path`` / ``path.rel``."""
    if raw_path is not None:
        cleaned = raw_path.strip()
        if (
            cleaned
            and "\x00" not in cleaned
            and not has_control_chars(cleaned)
            and not has_surrogates(cleaned)
        ):
            cand = Path(cleaned)
            if cand.is_absolute() and ".." not in cand.parts:
                try:
                    if os.path.lexists(cand) and not cand.is_symlink() and cand.is_dir():
                        return cand
                except OSError:
                    pass

    if raw_path_rel is not None:
        cleaned_rel = raw_path_rel.strip()
        if (
            cleaned_rel
            and "\x00" not in cleaned_rel
            and "\\" not in cleaned_rel
            and not cleaned_rel.startswith("~")
            and not has_control_chars(cleaned_rel)
            and not has_surrogates(cleaned_rel)
        ):
            rel_path = Path(cleaned_rel)
            if not rel_path.is_absolute() and ".." not in rel_path.parts:
                for base in (avd_home.parent, avd_home):
                    try:
                        base_resolved = base.resolve()
                        cand = base / rel_path
                        if not os.path.lexists(cand) or cand.is_symlink() or not cand.is_dir():
                            continue
                        if cand.resolve().is_relative_to(base_resolved):
                            return cand
                    except (OSError, RuntimeError, ValueError):
                        continue

    return None


def _parse_avd_ini_lines(raw: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key_l = key.strip().lower()
        if key_l and key_l not in parsed:
            parsed[key_l] = val.strip()
    return parsed


def _sysdir_key_sort_rank(key_l: str) -> tuple[int, int, str] | None:
    """Return emulator search-order rank for numbered ``image.sysdir.<N>`` keys."""
    match = _SYSDIR_KEY_INDEX_RE.match(key_l)
    if match is not None:
        idx = int(match.group(1))
        if 1 <= idx <= _MAX_SYSDIR_INDEX:
            return (0, idx, key_l)
    return None


@dataclass(frozen=True)
class _SysdirCandidate:
    runtime: str | None
    package_id: str | None
    sysdir_rel: str | None
    configured_path: Path | None


@dataclass(frozen=True)
class _SysdirRootEvaluation:
    sdk_root: Path | None
    runtime: str | None
    package_id: str | None
    sysdir_rel: str | None
    unverified: bool
    has_boot_files: bool
    has_complete_boot_files: bool
    has_existing_dir: bool
    has_sysdir_entries: bool = True


def _default_sdk_roots_from_env(env: Mapping[str, str]) -> tuple[Path, ...]:
    roots: list[Path] = []
    seen: set[str] = set()
    for key in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        cand = _safe_expand_env_path(env.get(key))
        if cand is None:
            continue
        try:
            if not cand.is_dir():
                continue
            rkey = str(cand.resolve())
        except (OSError, RuntimeError):
            continue
        if rkey not in seen:
            seen.add(rkey)
            roots.append(cand)
    return tuple(roots)


def _sanitize_sysdir_config_path(raw_val: str) -> Path | None:
    """Sanitize a configured ``image.sysdir`` value while preserving absolute prefixes."""
    cleaned = raw_val.strip()
    if not cleaned or "\x00" in cleaned or has_control_chars(cleaned) or has_surrogates(cleaned):
        return None
    if "\\" in cleaned and not cleaned.startswith("/"):
        cleaned = cleaned.replace("\\", "/")
    cleaned = cleaned.rstrip("/")
    if not cleaned or cleaned.startswith("~"):
        return None
    cand = Path(cleaned)
    if ".." in cand.parts:
        return None
    return cand


def _resolve_configured_sysdir_dir_for_root(
    configured_path: Path | None,
    sdk_root: Path | None,
) -> Path | None:
    """Resolve ``configured_path`` safely against one SDK root (or directly if absolute)."""
    if configured_path is None or ".." in configured_path.parts:
        return None
    if configured_path.is_absolute():
        try:
            if (
                os.path.lexists(configured_path)
                and not configured_path.is_symlink()
                and configured_path.is_dir()
            ):
                return configured_path
        except OSError:
            return None
        return None
    if sdk_root is None:
        return None
    try:
        img_dir = sdk_root / configured_path
        if (
            os.path.lexists(img_dir)
            and not img_dir.is_symlink()
            and img_dir.is_dir()
            and img_dir.resolve().is_relative_to(sdk_root.resolve())
        ):
            return img_dir
    except (OSError, RuntimeError, ValueError):
        return None
    return None


def _evaluate_sysdir_candidates_for_root(
    candidates: Sequence[_SysdirCandidate],
    sdk_root: Path | None,
) -> _SysdirRootEvaluation:
    """Evaluate ordered ``image.sysdir`` candidates against a single launch SDK root."""
    has_any_relative_candidate = any(
        cand.configured_path is not None and not cand.configured_path.is_absolute()
        for cand in candidates
    )
    resolved_entries: list[tuple[_SysdirCandidate, Path | None]] = [
        (cand, _resolve_configured_sysdir_dir_for_root(cand.configured_path, sdk_root))
        for cand in candidates
    ]

    # Resolve each emulator boot file group across search paths under this single SDK root
    # (matching Android Emulator avd/info.c): partition images (system.img, ramdisk.img,
    # vendor.img) are searched in image.sysdir.<N> order (mutable *-qemu.img files live only
    # in the AVD content dir), while ranchu kernels use filename-first precedence
    # (kernel-ranchu-64 across all image.sysdir.<N> before kernel-ranchu or kernel-qemu).
    boot_winners: list[tuple[int, _SysdirCandidate]] = []
    for group_idx, file_group in enumerate(_EMULATOR_BOOT_FILE_GROUPS):
        matched_cand: _SysdirCandidate | None = None
        for filename in file_group:
            for cand, resolved_dir in resolved_entries:
                if resolved_dir is not None and _is_regular_non_symlink_file(
                    resolved_dir / filename
                ):
                    matched_cand = cand
                    break
            if matched_cand is not None:
                break
        if matched_cand is not None:
            boot_winners.append((group_idx, matched_cand))

    if boot_winners:
        matched_groups = {idx for idx, _ in boot_winners}
        has_core_complete = _CORE_BOOT_FILE_GROUP_INDICES.issubset(matched_groups)
        if any(cand.runtime is None for _, cand in boot_winners):
            return _SysdirRootEvaluation(
                sdk_root=None,
                runtime=None,
                package_id=None,
                sysdir_rel=None,
                unverified=True,
                has_boot_files=True,
                has_complete_boot_files=False,
                has_existing_dir=True,
            )
        distinct_identities = {
            (cand.runtime, cand.package_id.lower() if cand.package_id is not None else None)
            for _, cand in boot_winners
        }
        if len(distinct_identities) > 1 or not has_core_complete:
            return _SysdirRootEvaluation(
                sdk_root=None,
                runtime=None,
                package_id=None,
                sysdir_rel=None,
                unverified=True,
                has_boot_files=True,
                has_complete_boot_files=False,
                has_existing_dir=True,
            )
        winner = boot_winners[0][1]
        winner_sysdir_rel = next(
            (cand.sysdir_rel for _, cand in boot_winners if cand.sysdir_rel is not None),
            winner.sysdir_rel,
        )
        # Retain sdk_root whenever ANY configured search path is relative, because even an
        # earlier or optional non-winning relative entry makes the result root-dependent;
        # omit sdk_root only when every configured search path is absolute.
        selected_root = sdk_root if has_any_relative_candidate else None
        return _SysdirRootEvaluation(
            sdk_root=selected_root,
            runtime=winner.runtime,
            package_id=winner.package_id,
            sysdir_rel=winner_sysdir_rel,
            unverified=False,
            has_boot_files=True,
            has_complete_boot_files=True,
            has_existing_dir=True,
        )

    for cand, resolved_dir in resolved_entries:
        if resolved_dir is not None and cand.runtime is not None:
            selected_root = sdk_root if has_any_relative_candidate else None
            return _SysdirRootEvaluation(
                sdk_root=selected_root,
                runtime=cand.runtime,
                package_id=cand.package_id,
                sysdir_rel=cand.sysdir_rel,
                unverified=False,
                has_boot_files=False,
                has_complete_boot_files=False,
                has_existing_dir=True,
            )

    for cand in candidates:
        if cand.runtime is not None:
            return _SysdirRootEvaluation(
                sdk_root=None,
                runtime=cand.runtime,
                package_id=cand.package_id,
                sysdir_rel=cand.sysdir_rel,
                unverified=False,
                has_boot_files=False,
                has_complete_boot_files=False,
                has_existing_dir=False,
            )

    return _SysdirRootEvaluation(
        sdk_root=None,
        runtime=None,
        package_id=None,
        sysdir_rel=None,
        unverified=False,
        has_boot_files=False,
        has_complete_boot_files=False,
        has_existing_dir=any(resolved_dir is not None for _, resolved_dir in resolved_entries),
    )


def _extract_sysdir_metadata(
    entries: Mapping[str, str],
    *,
    sdk_roots: Sequence[Path] = (),
) -> _SysdirRootEvaluation:
    """Evaluate ``image.sysdir.<N>`` entries across candidate SDK roots independently.

    Evaluates each candidate SDK root independently (never combining boot files across
    separate SDK roots) in priority order, matching the Android Emulator's single-root
    ``image.sysdir.<N>`` per-file search without requiring ``source.properties``. Reports
    ``unverified=True`` whenever winning boot-file paths have no parsed runtime identity,
    conflict across entries, or lack a complete core boot file set under any single root.
    """
    ordered: list[tuple[tuple[int, int, str], str]] = []
    for key_l, val_s in entries.items():
        rank = _sysdir_key_sort_rank(key_l)
        if rank is None or not val_s:
            continue
        ordered.append((rank, val_s))
    ordered.sort(key=lambda item: item[0])

    candidates: list[_SysdirCandidate] = []
    for _rank, val_s in ordered:
        configured_path = _sanitize_sysdir_config_path(val_s)
        pkg_match = _SYSDIR_PKG_RE.search(val_s)
        if pkg_match is not None:
            api_s, tag_s, abi_s = pkg_match.groups()
            if (
                _is_valid_android_runtime_token(api_s)
                and _is_safe_sdk_segment(tag_s)
                and _is_safe_sdk_segment(abi_s)
            ):
                runtime = _normalize_android_runtime_request(api_s) or api_s.lower()
                package_id = f"system-images;{api_s};{tag_s};{abi_s}"
                if configured_path is not None and not configured_path.is_absolute():
                    sysdir_rel: str | None = configured_path.as_posix()
                else:
                    sysdir_rel = None
                candidates.append(
                    _SysdirCandidate(
                        runtime=runtime,
                        package_id=package_id,
                        sysdir_rel=sysdir_rel,
                        configured_path=configured_path,
                    )
                )
                continue
        sys_match = _SYSDIR_RUNTIME_RE.search(val_s)
        if sys_match is not None:
            api_tok = sys_match.group(1)
            if _is_valid_android_runtime_token(api_tok):
                runtime = _normalize_android_runtime_request(api_tok) or api_tok.lower()
                sysdir_rel_rt = (
                    configured_path.as_posix()
                    if (configured_path is not None and not configured_path.is_absolute())
                    else None
                )
                candidates.append(
                    _SysdirCandidate(
                        runtime=runtime,
                        package_id=None,
                        sysdir_rel=sysdir_rel_rt,
                        configured_path=configured_path,
                    )
                )
                continue
        if configured_path is not None:
            candidates.append(
                _SysdirCandidate(
                    runtime=None,
                    package_id=None,
                    sysdir_rel=None,
                    configured_path=configured_path,
                )
            )

    if not candidates:
        return _SysdirRootEvaluation(
            sdk_root=None,
            runtime=None,
            package_id=None,
            sysdir_rel=None,
            unverified=False,
            has_boot_files=False,
            has_complete_boot_files=False,
            has_existing_dir=False,
            has_sysdir_entries=False,
        )

    eval_roots: Sequence[Path | None] = _dedupe_sdk_roots(sdk_roots) if sdk_roots else (None,)
    evaluations = [_evaluate_sysdir_candidates_for_root(candidates, root) for root in eval_roots]

    # Tier 1: first single SDK root providing a complete, consistent, verified boot layout.
    for ev in evaluations:
        if ev.has_complete_boot_files and not ev.unverified:
            return ev

    # Tier 2: boot files exist locally under at least one root, but no single root provides
    # a verified complete layout (conflicting entries, unidentified path, or incomplete files).
    for ev in evaluations:
        if ev.has_boot_files:
            return _SysdirRootEvaluation(
                sdk_root=None,
                runtime=None,
                package_id=None,
                sysdir_rel=None,
                unverified=True,
                has_boot_files=True,
                has_complete_boot_files=False,
                has_existing_dir=True,
            )

    # Tier 3: no boot files exist locally; prefer the first root with an existing directory.
    for ev in evaluations:
        if ev.has_existing_dir and ev.runtime is not None:
            return ev

    # Tier 4: fall back to the first declared candidate with parsed runtime metadata (or None
    # with unverified=False so pointer target= fallback still works when no boot files won).
    return evaluations[0]


def _read_avd_metadata_from_disk(
    avd_name: str,
    *,
    env: Mapping[str, str],
    sdk_roots: Sequence[Path] | None = None,
) -> _AvdDiskMetadata:
    """Read an existing AVD's runtime, image package, and hardware profile from INI files.

    Follows the pointer ``<name>.ini``'s ``path`` / ``path.rel`` safely to the AVD's actual
    data directory, falling back to the default sibling ``<name>.avd`` only when the pointer
    INI does not declare a custom path.
    """
    runtime: str | None = None
    package_id: str | None = None
    sysdir_rel: str | None = None
    device_name: str | None = None
    has_pointer_ini = False
    has_config_ini = False
    found_data_dir: Path | None = None
    found_pointer_ini: Path | None = None
    runtime_unverified = False
    selected_sdk_root: Path | None = None
    has_verified_boot_files = False
    has_config_sysdir = False
    effective_sdk_roots: Sequence[Path] = (
        sdk_roots if sdk_roots is not None else _default_sdk_roots_from_env(env)
    )

    for avd_home in _avd_home_dirs(env):
        if not os.path.lexists(avd_home) or avd_home.is_symlink() or not avd_home.is_dir():
            continue

        pointer_ini = avd_home / f"{avd_name}.ini"
        pointer_entries: dict[str, str] = {}
        if os.path.lexists(pointer_ini) and not pointer_ini.is_symlink():
            try:
                raw_pointer = read_bounded_regular_bytes(
                    pointer_ini, _MAX_INI_FILE_BYTES, follow_symlinks=False
                ).decode("utf-8", errors="replace")
                has_pointer_ini = True
                found_pointer_ini = pointer_ini
                pointer_entries = _parse_avd_ini_lines(raw_pointer)
            except OSError:
                pointer_entries = {}

        raw_path = pointer_entries.get("path")
        raw_path_rel = pointer_entries.get("path.rel")
        avd_data_dir: Path | None
        if raw_path is not None or raw_path_rel is not None:
            avd_data_dir = _resolve_avd_data_dir_from_pointer(
                avd_home,
                raw_path=raw_path,
                raw_path_rel=raw_path_rel,
            )
        else:
            sibling_dir = avd_home / f"{avd_name}.avd"
            try:
                avd_data_dir = (
                    sibling_dir
                    if (
                        os.path.lexists(sibling_dir)
                        and not sibling_dir.is_symlink()
                        and sibling_dir.is_dir()
                    )
                    else None
                )
            except OSError:
                avd_data_dir = None

        config_entries: dict[str, str] = {}
        if avd_data_dir is not None:
            found_data_dir = avd_data_dir
            config_ini = avd_data_dir / "config.ini"
            if os.path.lexists(config_ini) and not config_ini.is_symlink():
                try:
                    raw_cfg = read_bounded_regular_bytes(
                        config_ini, _MAX_INI_FILE_BYTES, follow_symlinks=False
                    ).decode("utf-8", errors="replace")
                    has_config_ini = True
                    config_entries = _parse_avd_ini_lines(raw_cfg)
                except OSError:
                    config_entries = {}

        if not has_pointer_ini and not has_config_ini:
            continue

        cfg_eval = _extract_sysdir_metadata(config_entries, sdk_roots=effective_sdk_roots)
        ptr_eval = _extract_sysdir_metadata(pointer_entries, sdk_roots=effective_sdk_roots)
        has_config_sysdir = cfg_eval.has_sysdir_entries

        target_val = pointer_entries.get("target") or config_entries.get("target")
        target_rt: str | None = None
        if target_val and _is_valid_android_runtime_token(target_val):
            target_rt = _normalize_android_runtime_request(target_val) or target_val.lower()

        if cfg_eval.unverified:
            runtime = None
            package_id = None
            sysdir_rel = None
            selected_sdk_root = None
            runtime_unverified = True
            has_verified_boot_files = False
        elif cfg_eval.runtime is not None:
            runtime = cfg_eval.runtime
            package_id = cfg_eval.package_id
            sysdir_rel = cfg_eval.sysdir_rel
            selected_sdk_root = cfg_eval.sdk_root
            runtime_unverified = False
            has_verified_boot_files = cfg_eval.has_complete_boot_files
        elif ptr_eval.unverified:
            runtime = None
            package_id = None
            sysdir_rel = None
            selected_sdk_root = None
            runtime_unverified = True
            has_verified_boot_files = False
        elif ptr_eval.runtime is not None:
            # Pointer INI search paths can identify runtime metadata as a fallback, but
            # Android Emulator reads image.sysdir.* only from config.ini — never treat
            # pointer INI search paths as proof of bootability or launch SDK root selection.
            runtime = ptr_eval.runtime
            package_id = ptr_eval.package_id
            sysdir_rel = None
            selected_sdk_root = None
            runtime_unverified = False
            has_verified_boot_files = False
        else:
            runtime = target_rt
            package_id = None
            sysdir_rel = None
            selected_sdk_root = None
            runtime_unverified = False
            has_verified_boot_files = False

        raw_dev_name = config_entries.get("hw.device.name") or pointer_entries.get("hw.device.name")
        if raw_dev_name:
            device_name = sanitize_single_line(raw_dev_name, max_len=128) or None
        break

    return _AvdDiskMetadata(
        runtime=runtime,
        package_id=package_id,
        sysdir_rel=sysdir_rel,
        device_name=device_name,
        has_pointer_ini=has_pointer_ini,
        has_config_ini=has_config_ini,
        avd_data_dir=found_data_dir,
        pointer_ini=found_pointer_ini,
        runtime_unverified=runtime_unverified,
        selected_sdk_root=selected_sdk_root,
        has_verified_boot_files=has_verified_boot_files,
        has_config_sysdir=has_config_sysdir,
    )


def _avd_bootability_failure_reason(
    avd_name: str,
    meta: _AvdDiskMetadata,
    *,
    host_arch: str | None = None,
) -> tuple[str, str] | None:
    """Return ``(conflict_field, detail)`` when disk metadata proves an AVD cannot boot."""
    if host_arch is not None and meta.package_id is not None:
        parsed_pkg = _parse_system_image_package_id(meta.package_id)
        if parsed_pkg is not None:
            _api_tok, _pkg_major, _pkg_minor, _tag_s, pkg_abi = parsed_pkg
            if not _is_abi_compatible_with_host(pkg_abi, host_arch):
                return (
                    "abi",
                    (
                        f"Android AVD {avd_name!r} uses system image {meta.package_id!r} "
                        f"(ABI {pkg_abi!r}), which cannot run on host architecture {host_arch!r}."
                    ),
                )
    if meta.runtime_unverified:
        return (
            "runtime",
            (
                f"Android AVD {avd_name!r} has incomplete, conflicting, or unidentified "
                "boot files across its configured image.sysdir paths and cannot boot."
            ),
        )
    if meta.has_config_ini and not meta.has_config_sysdir:
        return (
            "image.sysdir",
            (
                f"Android AVD {avd_name!r} config.ini is missing numbered image.sysdir.<N> "
                "entries (only pointer INI metadata was found) and cannot boot without a "
                "system image search path."
            ),
        )
    if meta.has_pointer_ini and not meta.has_config_ini:
        return (
            "image.sysdir",
            (
                f"Android AVD {avd_name!r} is missing config.ini with numbered image.sysdir.<N> "
                "entries (only pointer INI metadata was found) and cannot boot."
            ),
        )
    if (meta.has_config_ini or meta.has_pointer_ini) and not meta.has_verified_boot_files:
        return (
            "boot_files",
            (
                f"Android AVD {avd_name!r} configured image.sysdir.<N> paths contain no "
                "verified bootable image files (system.img, ramdisk.img, and kernel) and "
                "cannot boot."
            ),
        )
    return None


def _resolve_avd_identity(
    avd_name: str,
    *,
    env: Mapping[str, str],
    meta: _AvdDiskMetadata | None = None,
) -> str:
    """Derive a stable directory-scoped identity for an AVD so separate AVD homes never collide."""
    effective_meta = meta if meta is not None else _read_avd_metadata_from_disk(avd_name, env=env)
    if effective_meta.avd_data_dir is not None:
        return f"dir:{_canonical_path_key(effective_meta.avd_data_dir)}"
    if effective_meta.pointer_ini is not None:
        return f"ini:{_canonical_path_key(effective_meta.pointer_ini)}"
    avd_homes = _avd_home_dirs(env)
    if avd_homes:
        return f"home:{_canonical_path_key(avd_homes[0])}/{avd_name}"
    return f"name:{avd_name}"


def _read_emulator_console_auth_token(env: Mapping[str, str]) -> str | None:
    """Read ``~/.emulator_console_auth_token`` safely without following symlinks."""
    candidates: list[Path] = []
    home_dir = _safe_expand_env_path(env.get("HOME"))
    if home_dir is not None:
        candidates.append(home_dir / ".emulator_console_auth_token")
    user_home = _safe_expand_env_path(env.get("ANDROID_USER_HOME"))
    if user_home is not None:
        candidates.append(user_home / ".emulator_console_auth_token")
    for token_path in candidates:
        if not os.path.lexists(token_path) or token_path.is_symlink():
            continue
        try:
            raw = read_bounded_regular_bytes(
                token_path, _MAX_CONSOLE_AUTH_TOKEN_BYTES, follow_symlinks=False
            ).decode("ascii")
        except (OSError, UnicodeDecodeError):
            continue
        token = raw.strip()
        if token and not has_control_chars(token) and not any(ch.isspace() for ch in token):
            return token
    return None


def _console_read_response(
    sock: socket.socket,
    buf: bytearray,
    *,
    deadline: float,
) -> tuple[list[str], str]:
    """Read one Android Emulator console response ending with ``OK``/``OK:``/``KO:``."""
    lines: list[str] = []
    total_bytes = 0
    while True:
        while b"\n" in buf:
            nl_idx = buf.index(b"\n")
            raw_line = bytes(buf[: nl_idx + 1])
            del buf[: nl_idx + 1]
            decoded = raw_line.decode("utf-8", errors="replace").strip()
            lines.append(decoded)
            if decoded == "OK" or decoded.startswith("OK:"):
                return lines, "ok"
            if decoded.startswith("KO:"):
                return lines, "ko"

        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return lines, "timeout"
        sock.settimeout(rem)
        try:
            chunk = sock.recv(4096)
        except TimeoutError:
            return lines, "timeout"
        except OSError:
            return lines, "error"
        if not chunk:
            if buf:
                tail = bytes(buf).decode("utf-8", errors="replace").strip()
                buf.clear()
                if tail:
                    lines.append(tail)
                    if tail == "OK" or tail.startswith("OK:"):
                        return lines, "ok"
                    if tail.startswith("KO:"):
                        return lines, "ko"
            return lines, "eof"
        total_bytes += len(chunk)
        if total_bytes > _MAX_CONSOLE_RESPONSE_BYTES:
            return lines, "overflow"
        buf.extend(chunk)


def _kill_bound_emulator_console(
    serial: str,
    expected_avd: str,
    *,
    env: Mapping[str, str],
    timeout: float,
) -> tuple[bool, str, str | None, str | None]:
    """Verify ``avd name`` and send ``kill`` over ONE persistent loopback TCP console socket.

    Returns ``(ok, status, actual_avd, error_detail)`` where ``status`` is one of
    ``"killed"``, ``"rebound"``, ``"auth_failed"``, or ``"bind_failed"``.
    Because the kernel binds the open TCP socket to the peer that accepted it, ``kill``
    can NEVER reach a replacement AVD that later reuses the same port.
    """
    port_match = _EMULATOR_SERIAL_PORT_RE.match(serial)
    if port_match is None:
        return (
            False,
            "bind_failed",
            None,
            f"Cannot bind emulator console shutdown for non-emulator serial {serial!r}",
        )
    port = int(port_match.group(1))
    if not (1 <= port <= 65535):
        return (
            False,
            "bind_failed",
            None,
            f"Invalid emulator console port in serial {serial!r}",
        )

    deadline = time.monotonic() + timeout
    rem = deadline - time.monotonic()
    if rem <= 0.0:
        return False, "bind_failed", None, f"Timed out connecting to emulator console for {serial}"

    try:
        sock = socket.create_connection((_EMULATOR_CONSOLE_HOST, port), timeout=rem)
    except OSError as exc:
        return (
            False,
            "bind_failed",
            None,
            f"Cannot bind emulator console connection for {serial} on loopback port {port}: {exc}",
        )

    buf = bytearray()
    with sock:
        banner_lines, banner_status = _console_read_response(sock, buf, deadline=deadline)
        if banner_status != "ok":
            return (
                False,
                "bind_failed",
                None,
                f"Emulator console handshake for {serial} did not complete ({banner_status})",
            )

        if any("authentication required" in line.lower() for line in banner_lines):
            token = _read_emulator_console_auth_token(env)
            if token is None:
                return (
                    False,
                    "auth_failed",
                    None,
                    f"Emulator console for {serial} requires authentication, but "
                    "~/.emulator_console_auth_token was not found or unreadable",
                )
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                return False, "auth_failed", None, f"Timed out authenticating console for {serial}"
            sock.settimeout(rem)
            try:
                sock.sendall(f"auth {token}\r\n".encode("ascii"))
            except OSError as exc:
                return (
                    False,
                    "auth_failed",
                    None,
                    f"Failed sending emulator console authentication for {serial}: {exc}",
                )
            _auth_lines, auth_status = _console_read_response(sock, buf, deadline=deadline)
            if auth_status != "ok":
                return (
                    False,
                    "auth_failed",
                    None,
                    f"Emulator console authentication failed for {serial} ({auth_status})",
                )

        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return False, "bind_failed", None, f"Timed out verifying AVD identity on {serial}"
        sock.settimeout(rem)
        try:
            sock.sendall(b"avd name\r\n")
        except OSError as exc:
            return (
                False,
                "bind_failed",
                None,
                f"Failed querying bound emulator console identity on {serial}: {exc}",
            )
        name_lines, name_status = _console_read_response(sock, buf, deadline=deadline)
        if name_status != "ok":
            return (
                False,
                "bind_failed",
                None,
                f"Bound emulator console identity query failed on {serial} ({name_status})",
            )
        console_avd = _parse_avd_name_output("\n".join(name_lines))
        if console_avd != expected_avd:
            return (
                False,
                "rebound",
                console_avd,
                (
                    f"Refusing to stop {serial}: bound emulator console belongs to AVD "
                    f"{console_avd!r}, not {expected_avd!r}"
                ),
            )

        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return False, "bind_failed", expected_avd, f"Timed out sending kill to {serial}"
        sock.settimeout(rem)
        try:
            sock.sendall(b"kill\r\n")
        except OSError as exc:
            return (
                False,
                "bind_failed",
                expected_avd,
                f"Bound emulator console closed before kill delivery on {serial}: {exc}",
            )
        kill_lines, kill_status = _console_read_response(sock, buf, deadline=deadline)
        if kill_status != "ok":
            detail = sanitize_single_line(" ".join(kill_lines), max_len=256)
            return (
                False,
                "bind_failed",
                expected_avd,
                f"Bound emulator console kill failed on {serial} ({kill_status})"
                + (f": {detail}" if detail else ""),
            )
        return True, "killed", expected_avd, None


def _is_preexisting_unresolved_match(
    entry: _AdbDevice,
    preexisting_unresolved: Mapping[str, str | None],
) -> bool:
    """Return True if ``entry`` matches the same pre-spawn unresolved ADB attachment."""
    if entry.serial not in preexisting_unresolved:
        return False
    pre_tid = preexisting_unresolved[entry.serial]
    cur_tid = entry.properties.get("transport_id")
    if pre_tid is not None or cur_tid is not None:
        return pre_tid is not None and cur_tid == pre_tid
    return True


def _prune_preexisting_unresolved(
    preexisting_unresolved: dict[str, str | None],
    *,
    clean_name: str,
    live_by_avd: Mapping[str, Sequence[_AdbDevice]],
    live_unresolved: Sequence[_AdbDevice],
) -> None:
    """Prune pre-spawn unresolved serials that disconnected, changed transport, or named another."""
    if not preexisting_unresolved:
        return
    live_by_serial: dict[str, tuple[str | None, _AdbDevice]] = {}
    for avd_k, entries in live_by_avd.items():
        for dev in entries:
            live_by_serial[dev.serial] = (avd_k, dev)
    for dev in live_unresolved:
        live_by_serial[dev.serial] = (None, dev)
    for pre_serial in list(preexisting_unresolved):
        live_info = live_by_serial.get(pre_serial)
        if live_info is None:
            preexisting_unresolved.pop(pre_serial, None)
            continue
        resolved_avd, live_dev = live_info
        if resolved_avd is not None and resolved_avd != clean_name:
            preexisting_unresolved.pop(pre_serial, None)
            continue
        if not _is_preexisting_unresolved_match(live_dev, preexisting_unresolved):
            preexisting_unresolved.pop(pre_serial, None)


def _read_avd_runtime_from_disk(
    avd_name: str,
    *,
    env: Mapping[str, str],
    sdk_roots: Sequence[Path] | None = None,
) -> str | None:
    """Read an existing AVD's target ``android-<api>`` runtime from its local INI metadata."""
    return _read_avd_metadata_from_disk(avd_name, env=env, sdk_roots=sdk_roots).runtime


def _detect_launch_failure(stdout: str, stderr: str) -> str | None:
    """Detect command-specific ``am start`` / ``monkey`` failures even when exit code is 0."""
    for raw_line in f"{stdout}\n{stderr}".splitlines():
        line = raw_line.strip()
        if not line or _MONKEY_ARG_ECHO_RE.match(line):
            continue
        lower = line.lower()
        for marker in _LAUNCH_FAILURE_MARKERS:
            if marker in lower:
                return sanitize_single_line(line, max_len=256)
    return None


def _probe_kvm_device(kvm_device: Path | None = None) -> tuple[bool, str | None]:
    """Check whether ``/dev/kvm`` exists and is readable/writable by the current user."""
    target = kvm_device if kvm_device is not None else _DEV_KVM
    target_str = str(target)
    try:
        exists = os.path.exists(target_str)
    except OSError:
        return False, f"Unable to inspect {target_str} for KVM CPU acceleration."
    if not exists:
        return (
            False,
            f"{target_str} is not available; Android Emulator lacks KVM CPU acceleration.",
        )
    try:
        rw_ok = os.access(target_str, os.R_OK | os.W_OK)
    except OSError:
        rw_ok = False
    if not rw_ok:
        return (
            False,
            f"{target_str} exists but lacks read/write access; "
            "Android Emulator lacks KVM CPU acceleration.",
        )
    return True, None


def _call_host_vulkan_gpu_probe(timeout: float) -> HostVulkanGpuProbe:
    """Invoke ``probe_host_vulkan_gpu`` forwarding ``timeout`` whenever supported."""
    try:
        sig = inspect.signature(probe_host_vulkan_gpu)
        accepts_timeout = any(
            p.kind == inspect.Parameter.VAR_KEYWORD or p.name == "timeout"
            for p in sig.parameters.values()
        )
    except (TypeError, ValueError):
        accepts_timeout = True
    if accepts_timeout:
        return probe_host_vulkan_gpu(timeout=timeout)
    return probe_host_vulkan_gpu()


def _ensure_private_dir(path: Path) -> None:
    """Create ``path`` (if absent) and enforce ``0o700`` permissions, rejecting symlinks."""
    if os.path.lexists(path):
        if path.is_symlink() or not path.is_dir():
            raise FabricError(
                f"Refusing non-directory or symlinked Android state directory: {path}",
                hint="Remove the conflicting file or symlink and retry.",
            )
    else:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def _open_private_log_fd(log_path: Path) -> int:
    """Open ``log_path`` as a private ``0o600`` regular file without following symlinks."""
    flags = (
        os.O_CREAT
        | os.O_WRONLY
        | os.O_TRUNC
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(log_path, flags, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FabricError(
                f"Refusing non-regular Android emulator log path: {log_path}",
                hint="Remove the conflicting file at SIMBOX_HOME/android/logs and retry.",
            )
        os.fchmod(fd, 0o600)
        return fd
    except FabricError:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise
    except OSError as exc:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if exc.errno == errno.ELOOP:
            raise FabricError(
                f"Refusing symlinked Android emulator log path: {log_path}",
                hint="Remove the symlink at SIMBOX_HOME/android/logs and retry.",
            ) from exc
        raise FabricError(f"Failed to open Android emulator log {log_path}: {exc}") from exc


@contextlib.contextmanager
def _avd_create_lock(simbox_home: Path) -> Iterator[None]:
    """Acquire an exclusive cross-process flock guarding AVD creation under SIMBOX_HOME."""
    android_dir = simbox_home / "android"
    lock_path = android_dir / _AVD_CREATE_LOCK_FILENAME
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = -1
    try:
        simbox_home.mkdir(parents=True, exist_ok=True)
        _ensure_private_dir(android_dir)
        fd = os.open(lock_path, flags, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FabricError(
                f"Refusing non-regular Android AVD creation lock file: {lock_path}",
                hint="Remove the conflicting lock file under SIMBOX_HOME/android and retry.",
            )
        if stat.S_IMODE(st.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
    except FabricError:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise
    except OSError as exc:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        if exc.errno == errno.ELOOP:
            raise FabricError(
                f"Refusing symlinked Android AVD creation lock file: {lock_path}",
                hint="Remove the symlink lock file under SIMBOX_HOME/android and retry.",
            ) from exc
        raise FabricError(
            f"Failed to acquire Android AVD creation lock {lock_path}: {exc}"
        ) from exc
    except BaseException:
        if fd >= 0:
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


class AndroidDriver:
    """Built-in SimboxDriver wrapping Android SDK ``emulator``, ``adb``, and ``avdmanager``."""

    def __init__(
        self,
        *,
        paths: SimboxPaths | None = None,
        node_id: str | None = None,
        sdk_root: Path | str | None = None,
        adb_path: Path | str | None = None,
        emulator_path: Path | str | None = None,
        avdmanager_path: Path | str | None = None,
        kvm_device: Path | None = None,
        boot_timeout: float = _DEFAULT_BOOT_TIMEOUT,
        stop_timeout: float = _DEFAULT_STOP_TIMEOUT,
        poll_interval: float = _DEFAULT_POLL_INTERVAL,
        command_timeout: float = _DEFAULT_COMMAND_TIMEOUT,
        env_overrides: Mapping[str, str] | None = None,
    ) -> None:
        if paths is not None and not isinstance(paths, SimboxPaths):
            raise FabricError(f"paths must be a SimboxPaths or None, got {type(paths).__name__}")
        self.paths = paths or SimboxPaths()
        self._node_id = (
            validate_fabric_slug(node_id, "node_id") if node_id is not None else _DEFAULT_NODE_ID
        )
        self._sdk_root = (
            validate_driver_path(sdk_root, "sdk_root") if sdk_root is not None else None
        )
        self._adb_override = (
            validate_driver_path(adb_path, "adb_path") if adb_path is not None else None
        )
        self._emulator_override = (
            validate_driver_path(emulator_path, "emulator_path")
            if emulator_path is not None
            else None
        )
        self._avdmanager_override = (
            validate_driver_path(avdmanager_path, "avdmanager_path")
            if avdmanager_path is not None
            else None
        )
        self._kvm_device = (
            validate_driver_path(kvm_device, "kvm_device") if kvm_device is not None else None
        )
        self._boot_timeout = validate_positive_timeout(
            boot_timeout, "boot_timeout", max_value=_MAX_TIMEOUT_SECONDS, error_cls=FabricError
        )
        self._stop_timeout = validate_positive_timeout(
            stop_timeout, "stop_timeout", max_value=_MAX_TIMEOUT_SECONDS, error_cls=FabricError
        )
        self._poll_interval = validate_positive_timeout(
            poll_interval, "poll_interval", max_value=_MAX_TIMEOUT_SECONDS, error_cls=FabricError
        )
        self._command_timeout = validate_positive_timeout(
            command_timeout,
            "command_timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )
        clean_env: dict[str, str] | None = None
        if env_overrides is not None:
            if not isinstance(env_overrides, Mapping):
                raise FabricError(
                    f"env_overrides must be a mapping or None, got {type(env_overrides).__name__}"
                )
            clean_env = {}
            for k, v in env_overrides.items():
                if not isinstance(k, str) or not k or "\x00" in k or has_surrogates(k):
                    raise FabricError(f"Invalid env_overrides key {k!r}")
                if not isinstance(v, str) or "\x00" in v or has_surrogates(v):
                    raise FabricError(f"Invalid env_overrides value for {k!r}")
                clean_env[k] = v
        self._env_overrides = clean_env
        self._boot_transition_lock = threading.Lock()
        self._last_boot_transition: dict[str, Any] | None = None
        self._last_boot_op_id: str | None = None
        self._real_boot_seq: int = 0
        self._active_boot_transitions: dict[str, dict[str, Any]] = {}
        self._active_real_boot_ops: set[str] = set()
        self._dry_run_start_state: dict[str, tuple[int, bool]] = {}
        self._completed_boot_transitions: dict[str, dict[str, Any]] = {}

    @property
    def backend(self) -> BackendKind:
        return BackendKind.ANDROID

    @property
    def provenance(self) -> HardwareProvenance:
        return HardwareProvenance.ANDROID_HOST

    @property
    def node_id(self) -> str:
        return self._node_id

    @property
    def last_boot_transition(self) -> dict[str, Any] | None:
        with self._boot_transition_lock:
            return (
                dict(self._last_boot_transition) if self._last_boot_transition is not None else None
            )

    @last_boot_transition.setter
    def last_boot_transition(self, value: dict[str, Any] | None) -> None:
        if value is not None and not isinstance(value, dict):
            raise FabricError(
                f"last_boot_transition must be a dict or None, got {type(value).__name__}"
            )
        with self._boot_transition_lock:
            self._real_boot_seq += 1
            self._last_boot_op_id = None
            self._last_boot_transition = dict(value) if value is not None else None

    def get_boot_transition(self, op_id: str | None = None) -> dict[str, Any] | None:
        """Return the operation-scoped boot transition record for ``op_id`` (or latest)."""
        with self._boot_transition_lock:
            if op_id is None:
                return (
                    dict(self._last_boot_transition)
                    if self._last_boot_transition is not None
                    else None
                )
            record = self._active_boot_transitions.get(op_id)
            if record is None:
                record = self._completed_boot_transitions.get(op_id)
            return dict(record) if record is not None else None

    def _begin_boot_transition(
        self,
        op_id: str,
        device: object,
        *,
        dry_run: bool = False,
    ) -> None:
        record: dict[str, Any] = {
            "op_id": op_id,
            "device": device,
            "prior_state": "unknown",
            "did_transition": False,
            "attempted": False,
            "partial_boot": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
            "serial": None,
        }
        if dry_run:
            record["dry_run"] = True
        with self._boot_transition_lock:
            # Active records are never evicted while in flight; history caps apply only
            # once an operation completes in `_finish_boot_transition`.
            self._active_boot_transitions[op_id] = record
            if dry_run:
                self._dry_run_start_state[op_id] = (
                    self._real_boot_seq,
                    bool(self._active_real_boot_ops),
                )
            else:
                self._real_boot_seq += 1
                self._active_real_boot_ops.add(op_id)
                self._last_boot_op_id = op_id
                self._last_boot_transition = record

    def _update_boot_transition(self, op_id: str, **updates: Any) -> None:
        """Update ONLY the operation-scoped transition record belonging to ``op_id``."""
        with self._boot_transition_lock:
            record = self._active_boot_transitions.get(op_id)
            if record is None:
                record = self._completed_boot_transitions.get(op_id)
            if record is None:
                return
            record.update(updates)
            if self._last_boot_op_id == op_id:
                self._last_boot_transition = record

    def _snapshot_boot_transition(self, op_id: str) -> dict[str, Any]:
        with self._boot_transition_lock:
            record = self._active_boot_transitions.get(op_id)
            if record is None:
                record = self._completed_boot_transitions.get(op_id)
            return dict(record) if record is not None else {"op_id": op_id}

    def _finish_boot_transition(
        self,
        op_id: str,
        *,
        clear_latest_if_isolated_dry_run: bool = False,
    ) -> dict[str, Any]:
        """Move ``op_id`` from active tracking into bounded completed history."""
        with self._boot_transition_lock:
            record = self._active_boot_transitions.pop(op_id, None)
            self._active_real_boot_ops.discard(op_id)
            dry_start_state = self._dry_run_start_state.pop(op_id, None)
            if record is None:
                existing = self._completed_boot_transitions.get(op_id)
                return dict(existing) if existing is not None else {"op_id": op_id}
            self._completed_boot_transitions[op_id] = record
            while len(self._completed_boot_transitions) > _MAX_TRACKED_BOOT_OPS:
                oldest_key = next(iter(self._completed_boot_transitions))
                if oldest_key == op_id:
                    break
                self._completed_boot_transitions.pop(oldest_key, None)
            if clear_latest_if_isolated_dry_run:
                if dry_start_state is not None:
                    dry_start_seq, had_active_real = dry_start_state
                    if (
                        not had_active_real
                        and not self._active_real_boot_ops
                        and self._real_boot_seq == dry_start_seq
                    ):
                        self._last_boot_op_id = None
                        self._last_boot_transition = None
            elif self._last_boot_op_id == op_id:
                self._last_boot_transition = record
            return dict(record)

    def _attach_exception_boot_context(self, exc: BaseException, op_id: str) -> None:
        snapshot = self._finish_boot_transition(op_id)
        with contextlib.suppress(AttributeError, TypeError):
            object.__setattr__(exc, "boot_op_id", op_id)
            object.__setattr__(exc, "boot_transition", snapshot)

    def _duration_ms(self, started: float) -> float:
        return round(max(0.0, (time.monotonic() - started) * 1000.0), 2)

    def _build_env(
        self,
        *,
        sdk_root: Path | None = None,
        force_sdk_root: bool = False,
    ) -> dict[str, str]:
        extra = dict(self._env_overrides) if self._env_overrides else {}
        if sdk_root is not None:
            sdk_str = str(sdk_root)
            if force_sdk_root:
                extra["ANDROID_HOME"] = sdk_str
                extra["ANDROID_SDK_ROOT"] = sdk_str
            else:
                for env_key in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
                    raw_val = extra.get(env_key) if env_key in extra else os.environ.get(env_key)
                    existing_cand = _safe_expand_env_path(raw_val)
                    has_valid_dir = False
                    if existing_cand is not None:
                        with contextlib.suppress(OSError):
                            has_valid_dir = existing_cand.is_dir()
                    if not has_valid_dir:
                        extra[env_key] = sdk_str
        return c_locale_env(extra=extra or None)

    def _configured_sdk_roots(self, env: Mapping[str, str]) -> list[Path]:
        roots: list[Path] = []
        seen: set[str] = set()

        def _add(candidate: Path | None) -> None:
            if candidate is None:
                return
            try:
                if not candidate.is_dir():
                    return
                key = str(candidate.resolve())
            except (OSError, RuntimeError):
                return
            if key not in seen:
                seen.add(key)
                roots.append(candidate)

        _add(self._sdk_root)
        _add(_safe_expand_env_path(env.get("ANDROID_HOME")))
        _add(_safe_expand_env_path(env.get("ANDROID_SDK_ROOT")))

        # OS default Android Studio SDK root derived strictly from env["HOME"] (never global
        # Path.home()) and added only when that directory actually exists.
        home_dir = _safe_expand_env_path(env.get("HOME"))
        if home_dir is not None:
            os_default: Path | None = None
            if sys.platform.startswith("linux"):
                os_default = home_dir / "Android" / "Sdk"
            elif sys.platform == "darwin":
                os_default = home_dir / "Library" / "Android" / "sdk"
            if os_default is not None:
                _add(os_default)
        return roots

    def _which(self, name: str, env: Mapping[str, str]) -> Path | None:
        search_path = (
            env.get("PATH") if self._env_overrides and "PATH" in self._env_overrides else None
        )
        hit = (
            shutil.which(name, path=search_path) if search_path is not None else shutil.which(name)
        )
        if not hit:
            return None
        candidate = Path(hit)
        if is_executable_file(candidate):
            return candidate
        return None

    def _discover_tools(self) -> _AndroidTools:
        env = self._build_env()
        sdk_roots = self._configured_sdk_roots(env)

        adb_bin: Path | None = None
        if self._adb_override is not None:
            if is_executable_file(self._adb_override):
                adb_bin = self._adb_override
        else:
            for root in sdk_roots:
                cand = root / "platform-tools" / "adb"
                if is_executable_file(cand):
                    adb_bin = cand
                    break
            if adb_bin is None:
                adb_bin = self._which("adb", env)

        emulator_bin: Path | None = None
        if self._emulator_override is not None:
            if is_executable_file(self._emulator_override):
                emulator_bin = self._emulator_override
        else:
            for root in sdk_roots:
                cand = root / "emulator" / "emulator"
                if is_executable_file(cand):
                    emulator_bin = cand
                    break
            if emulator_bin is None:
                emulator_bin = self._which("emulator", env)

        avdmanager_bin: Path | None = None
        if self._avdmanager_override is not None:
            if is_executable_file(self._avdmanager_override):
                avdmanager_bin = self._avdmanager_override
        else:
            for root in sdk_roots:
                found_mgr = _find_avdmanager_in_sdk_root(root)
                if found_mgr is not None:
                    avdmanager_bin = found_mgr
                    break
            if avdmanager_bin is None:
                avdmanager_bin = self._which("avdmanager", env)

        # Infer non-generic existing SDK roots from discovered tools if not already listed.
        all_roots = list(sdk_roots)
        seen_keys: set[str] = {_canonical_path_key(r) for r in all_roots}

        inferred_candidates: list[Path] = []
        for tool_bin, expected_parent in (
            (emulator_bin, "emulator"),
            (adb_bin, "platform-tools"),
        ):
            if tool_bin is not None and tool_bin.parent.name == expected_parent:
                inferred_candidates.append(tool_bin.parent.parent)
        if avdmanager_bin is not None:
            avd_inferred = _infer_avdmanager_sdk_root(avdmanager_bin)
            if avd_inferred is not None:
                inferred_candidates.append(avd_inferred)

        for inferred in inferred_candidates:
            if is_generic_system_root(inferred):
                continue
            try:
                if not inferred.is_dir():
                    continue
                key = str(inferred.resolve())
            except (OSError, RuntimeError):
                continue
            if key not in seen_keys:
                seen_keys.add(key)
                all_roots.append(inferred)

        return _AndroidTools(
            adb=adb_bin,
            emulator=emulator_bin,
            avdmanager=avdmanager_bin,
            sdk_roots=tuple(all_roots),
        )

    def _resolve_avdmanager_for_sdk_root(
        self,
        tools: _AndroidTools,
        image_sdk_root: Path,
    ) -> Path | None:
        """Return an ``avdmanager`` binary able to resolve packages under ``image_sdk_root``."""
        if self._avdmanager_override is not None:
            if not is_executable_file(self._avdmanager_override):
                return None
            ov_root = _infer_avdmanager_sdk_root(self._avdmanager_override)
            if ov_root is None or _paths_same_dir(ov_root, image_sdk_root):
                return self._avdmanager_override
            return None

        local_mgr = _find_avdmanager_in_sdk_root(image_sdk_root)
        if local_mgr is not None:
            return local_mgr

        if tools.avdmanager is not None:
            mgr_root = _infer_avdmanager_sdk_root(tools.avdmanager)
            if mgr_root is None or _paths_same_dir(mgr_root, image_sdk_root):
                return tools.avdmanager
        return None

    def _resolve_creatable_system_images(
        self,
        tools: _AndroidTools,
        *,
        host_arch: str,
        deadline: float | None = None,
    ) -> _CreatableImageInventory:
        """Scan system images, filter by host ABI and ``avdmanager``, and deduplicate.

        Resolves ``avdmanager`` once per unique SDK root. Filters out system images whose ABI
        cannot be executed by the emulator on ``host_arch`` (for example ``arm64-v8a`` on
        ``x86_64`` or ``x86_64`` on ``arm64``). When the same package exists in multiple SDK
        roots, prefers the first root in ``tools.sdk_roots`` priority order with a usable
        ``avdmanager``.
        """
        scan_result = _scan_system_images_with_status(tools.sdk_roots, deadline=deadline)
        all_candidates = scan_result.images
        _check_deadline(deadline)
        mgr_by_root: dict[str, Path | None] = {}
        for root in tools.sdk_roots:
            _check_deadline(deadline)
            rkey = _canonical_path_key(root)
            if rkey not in mgr_by_root:
                mgr_by_root[rkey] = self._resolve_avdmanager_for_sdk_root(tools, root)

        creatable: list[AndroidSystemImage] = []
        incompatible_abi: list[AndroidSystemImage] = []
        seen_pkgs: set[str] = set()
        seen_incompat_pkgs: set[str] = set()
        for img in all_candidates:
            rkey = _canonical_path_key(img.sdk_root)
            if rkey not in mgr_by_root:
                mgr_by_root[rkey] = self._resolve_avdmanager_for_sdk_root(tools, img.sdk_root)
            if mgr_by_root[rkey] is None:
                continue
            pkg_lower = img.package_id.lower()
            if not _is_abi_compatible_with_host(img.abi, host_arch):
                if pkg_lower not in seen_incompat_pkgs:
                    seen_incompat_pkgs.add(pkg_lower)
                    incompatible_abi.append(img)
                continue
            if pkg_lower in seen_pkgs:
                continue
            seen_pkgs.add(pkg_lower)
            creatable.append(img)
        return _CreatableImageInventory(
            all_images=all_candidates,
            creatable_images=creatable,
            incompatible_abi_images=incompatible_abi,
            mgr_by_root=mgr_by_root,
            truncated_roots=scan_result.truncated_roots,
        )

    def _avd_meta_path(self, avd_name: str, *, avd_identity: str) -> Path:
        digest = hashlib.sha256(avd_identity.encode("utf-8")).hexdigest()[:16]
        return self.paths.home / "android" / _AVD_META_DIRNAME / f"{avd_name}-{digest}.json"

    def _save_avd_sdk_root(
        self,
        avd_name: str,
        *,
        avd_identity: str,
        sdk_root: Path,
        package_id: str | None = None,
        runtime: str | None = None,
    ) -> None:
        """Atomically persist directory-scoped SDK root metadata under SIMBOX_HOME."""
        android_dir = self.paths.home / "android"
        meta_dir = android_dir / _AVD_META_DIRNAME
        self.paths.home.mkdir(parents=True, exist_ok=True)
        _ensure_private_dir(android_dir)
        _ensure_private_dir(meta_dir)
        meta_path = self._avd_meta_path(avd_name, avd_identity=avd_identity)
        if os.path.lexists(meta_path) and (meta_path.is_symlink() or not meta_path.is_file()):
            raise FabricError(
                f"Refusing non-regular or symlinked Android AVD metadata path: {meta_path}",
                hint="Remove the conflicting file under SIMBOX_HOME/android/avd-meta and retry.",
            )
        payload: dict[str, Any] = {
            "avd_name": avd_name,
            "avd_identity": avd_identity,
            "sdk_root": str(sdk_root),
            "package_id": package_id,
            "runtime": runtime,
        }
        atomic_write_json(meta_path, payload, mode=0o600)

    def _load_avd_sdk_root(self, avd_name: str, *, avd_identity: str) -> Path | None:
        """Load persisted SDK root metadata strictly matching ``(avd_name, avd_identity)``."""
        meta_path = self._avd_meta_path(avd_name, avd_identity=avd_identity)
        if not os.path.lexists(meta_path) or meta_path.is_symlink():
            return None
        try:
            raw = read_bounded_regular_bytes(
                meta_path, _MAX_AVD_META_BYTES, follow_symlinks=False
            ).decode("utf-8")
            parsed = strict_json_loads(raw)
        except (OSError, UnicodeDecodeError, ValueError):
            return None
        if not isinstance(parsed, dict):
            return None
        if parsed.get("avd_name") != avd_name or parsed.get("avd_identity") != avd_identity:
            return None
        raw_root = parsed.get("sdk_root")
        if (
            not isinstance(raw_root, str)
            or not raw_root.strip()
            or "\x00" in raw_root
            or has_control_chars(raw_root)
            or has_surrogates(raw_root)
        ):
            return None
        cand = Path(raw_root.strip())
        if not cand.is_absolute() or ".." in cand.parts:
            return None
        try:
            if not cand.is_dir():
                return None
        except OSError:
            return None
        return cand

    def _resolve_avd_metadata_and_root(
        self,
        avd_name: str,
        *,
        env: Mapping[str, str],
        discovered_roots: Sequence[Path],
    ) -> tuple[_AvdDiskMetadata, str, Path | None]:
        """Resolve AVD disk metadata, directory-scoped identity, and recorded SDK root.

        Evaluates each candidate SDK root (recorded sidecar root first, then ``discovered_roots``)
        independently so ``probe_capabilities()``, ``ensure_device()``, sidecar repair, and
        ``boot_device()`` all select the exact same launch SDK root and verified runtime.
        """
        initial_meta = _read_avd_metadata_from_disk(avd_name, env=env, sdk_roots=discovered_roots)
        avd_identity = _resolve_avd_identity(avd_name, env=env, meta=initial_meta)
        recorded_root = self._load_avd_sdk_root(avd_name, avd_identity=avd_identity)
        if recorded_root is None:
            return initial_meta, avd_identity, None
        candidate_roots = _dedupe_sdk_roots((recorded_root, *discovered_roots))
        meta = _read_avd_metadata_from_disk(avd_name, env=env, sdk_roots=candidate_roots)
        return meta, avd_identity, recorded_root

    def _resolve_boot_launch_context(
        self,
        avd_name: str,
        tools: _AndroidTools,
        *,
        base_env: Mapping[str, str],
    ) -> tuple[Path | None, tuple[str, str] | None]:
        """Resolve launch SDK root and any pre-spawn bootability failure for ``avd_name``."""
        primary_sdk_root = tools.sdk_roots[0] if tools.sdk_roots else None
        meta, _avd_identity, recorded_root = self._resolve_avd_metadata_and_root(
            avd_name,
            env=base_env,
            discovered_roots=tools.sdk_roots,
        )
        failure = _avd_bootability_failure_reason(
            avd_name,
            meta,
            host_arch=normalize_host_arch(),
        )
        if failure is not None:
            return None, failure
        if meta.selected_sdk_root is not None:
            return meta.selected_sdk_root, None
        if recorded_root is not None:
            return recorded_root, None
        return primary_sdk_root, None

    def _require_tool(self, tool: Path | None, name: str, *, hint: str) -> Path:
        if tool is None:
            raise FabricError(f"Required Android SDK tool {name!r} was not found", hint=hint)
        return tool

    def _run_cmd(
        self,
        argv: Sequence[str],
        *,
        timeout: float,
        sdk_root: Path | None = None,
        force_sdk_root: bool = False,
        stdin_bytes: bytes | None = None,
        deadline: float | None = None,
    ) -> subprocess.CompletedProcess[str]:
        effective_timeout = _remaining_timeout(timeout, deadline)
        env = self._build_env(sdk_root=sdk_root, force_sdk_root=force_sdk_root)
        try:
            return _run_text_bounded(
                argv,
                env=env,
                timeout=effective_timeout,
                max_bytes=_MAX_TOOL_OUTPUT_BYTES,
                stdin_bytes=stdin_bytes,
            )
        except subprocess.TimeoutExpired as exc:
            if deadline is not None and time.monotonic() >= deadline:
                raise _DeadlineExpired("Android operation timed out before completing.") from exc
            raise FabricError(
                f"Android command timed out after {effective_timeout:g}s: {' '.join(argv)}",
                hint="Verify Android emulator / adb health or increase timeout.",
            ) from exc
        except OSError as exc:
            raise FabricError(
                f"Failed to execute {argv[0]!r}: {exc}",
                hint="Verify Android SDK binaries are executable and properly installed.",
            ) from exc

    def _probe_cpu_acceleration(
        self,
        *,
        host_os: str,
        emulator_bin: Path,
        sdk_root: Path | None,
        deadline: float | None,
    ) -> tuple[bool, bool, list[str]]:
        """Probe CPU virtualization acceleration separately from GPU rendering.

        Returns ``(cpu_accel_available, kvm_available, warnings)``.
        """
        warnings: list[str] = []
        accel_proc_ok = False
        accel_warning: str | None = None

        try:
            accel_proc = self._run_cmd(
                [str(emulator_bin), "-accel-check"],
                timeout=_DEFAULT_PROBE_CMD_TIMEOUT,
                sdk_root=sdk_root,
                deadline=deadline,
            )
            accel_proc_ok, accel_warning = _parse_accel_check_output(
                accel_proc.returncode,
                accel_proc.stdout,
                accel_proc.stderr,
            )
        except _DeadlineExpired:
            raise
        except FabricError as exc:
            accel_proc_ok = False
            accel_warning = sanitize_warning(f"emulator -accel-check failed: {exc}")

        if host_os == "linux":
            kvm_dev_ok, kvm_dev_warning = _probe_kvm_device(self._kvm_device)
            if not kvm_dev_ok:
                if kvm_dev_warning:
                    warnings.append(sanitize_warning(kvm_dev_warning))
                if accel_warning and (
                    not kvm_dev_warning or "/dev/kvm" not in accel_warning.lower()
                ):
                    warnings.append(sanitize_warning(accel_warning))
                return False, False, warnings
            if not accel_proc_ok:
                if accel_warning:
                    warnings.append(sanitize_warning(accel_warning))
                return False, False, warnings
            return True, True, warnings

        if host_os == "darwin":
            hvf_sysctl_ok: bool | None = None
            sysctl_bin = self._which("sysctl", self._build_env())
            if sysctl_bin is not None:
                try:
                    sys_proc = self._run_cmd(
                        [str(sysctl_bin), "-n", "kern.hv_support"],
                        timeout=min(_DEFAULT_PROBE_CMD_TIMEOUT, 5.0),
                        deadline=deadline,
                    )
                    if sys_proc.returncode == 0:
                        raw_hv = sys_proc.stdout.strip()
                        if raw_hv == "1":
                            hvf_sysctl_ok = True
                        elif raw_hv == "0":
                            hvf_sysctl_ok = False
                except _DeadlineExpired:
                    raise
                except FabricError:
                    hvf_sysctl_ok = None

            if hvf_sysctl_ok is False:
                warnings.append(
                    "macOS Hypervisor.framework (kern.hv_support=0) is unavailable; "
                    "Android Emulator lacks HVF CPU acceleration."
                )
                return False, False, warnings
            if not accel_proc_ok:
                if accel_warning:
                    warnings.append(sanitize_warning(accel_warning))
                return False, False, warnings
            return True, False, warnings

        if not accel_proc_ok:
            if accel_warning:
                warnings.append(sanitize_warning(accel_warning))
            return False, False, warnings
        return True, False, warnings

    def _probe_gpu_rendering(
        self,
        *,
        host_os: str,
        host_arch: str,
        deadline: float | None,
    ) -> tuple[bool, str | None, str | None]:
        """Probe GPU rendering support separately from CPU virtualization acceleration.

        Returns ``(gpu_available, gpu_name, warning)``.
        """
        _check_deadline(deadline)
        if host_os == "darwin":
            name = (
                "Apple Silicon Metal"
                if host_arch.lower() in _APPLE_SILICON_ARCHES
                else "macOS Metal"
            )
            return True, name, None

        if host_os == "linux":
            gpu_timeout = _remaining_timeout(_DEFAULT_GPU_PROBE_TIMEOUT, deadline)
            try:
                gpu_probe = _call_host_vulkan_gpu_probe(gpu_timeout)
            except (SimboxError, OSError, subprocess.TimeoutExpired) as exc:
                _check_deadline(deadline)
                return (
                    False,
                    None,
                    sanitize_warning(
                        f"Host Vulkan GPU probe failed ({exc}); "
                        "falling back to SwiftShader (-gpu swiftshader_indirect)."
                    ),
                )
            _check_deadline(deadline)
            gpu_name = (
                sanitize_single_line(gpu_probe.gpu_name, max_len=256) or None
                if isinstance(gpu_probe.gpu_name, str) and gpu_probe.gpu_name.strip()
                else None
            )
            if gpu_probe.gpu_available:
                return True, gpu_name, None
            base_warn = gpu_probe.warning or "Host hardware Vulkan GPU unavailable."
            return (
                False,
                gpu_name,
                sanitize_warning(
                    f"{base_warn} Using SwiftShader fallback (-gpu swiftshader_indirect)."
                ),
            )

        return (
            False,
            None,
            "Host GPU acceleration unavailable; using SwiftShader fallback "
            "(-gpu swiftshader_indirect).",
        )

    def _resolve_gpu_mode_for_boot(self, requested: str | None) -> str:
        if requested is not None and requested != "auto":
            return requested
        host_os = normalize_host_os()
        host_arch = normalize_host_arch()
        gpu_available, _gpu_name, _warning = self._probe_gpu_rendering(
            host_os=host_os,
            host_arch=host_arch,
            deadline=None,
        )
        return "host" if gpu_available else "swiftshader_indirect"

    def _list_avds(
        self,
        emulator_bin: Path,
        *,
        sdk_root: Path | None = None,
        deadline: float | None = None,
    ) -> list[str]:
        proc = self._run_cmd(
            [str(emulator_bin), "-list-avds"],
            timeout=_DEFAULT_PROBE_CMD_TIMEOUT,
            sdk_root=sdk_root,
            deadline=deadline,
        )
        if proc.returncode != 0:
            detail = sanitize_single_line(proc.stderr or proc.stdout, max_len=256)
            raise FabricError(
                f"emulator -list-avds failed (exit {proc.returncode})"
                + (f": {detail}" if detail else ""),
                hint="Verify Android Emulator and ANDROID_AVD_HOME / ~/.android/avd configuration.",
            )
        return _parse_list_avds_output(proc.stdout)

    def _list_adb_devices(
        self,
        adb_bin: Path,
        *,
        timeout: float | None = None,
        deadline: float | None = None,
        sdk_root: Path | None = None,
    ) -> list[_AdbDevice]:
        proc = self._run_cmd(
            [str(adb_bin), "devices", "-l"],
            timeout=timeout if timeout is not None else self._command_timeout,
            deadline=deadline,
            sdk_root=sdk_root,
        )
        if proc.returncode != 0:
            detail = sanitize_single_line(proc.stderr or proc.stdout, max_len=256)
            raise FabricError(
                f"adb devices -l failed (exit {proc.returncode})"
                + (f": {detail}" if detail else ""),
                hint="Verify the adb server is healthy ('adb start-server').",
            )
        return _parse_adb_devices_output(proc.stdout)

    def _query_emulator_avd_name(
        self,
        adb_bin: Path,
        serial: str,
        *,
        timeout: float | None = None,
        deadline: float | None = None,
        sdk_root: Path | None = None,
    ) -> str | None:
        try:
            proc = self._run_cmd(
                [str(adb_bin), "-s", serial, "emu", "avd", "name"],
                timeout=timeout if timeout is not None else min(self._command_timeout, 10.0),
                deadline=deadline,
                sdk_root=sdk_root,
            )
        except _DeadlineExpired:
            raise
        except FabricError:
            return None
        if proc.returncode != 0:
            return None
        return _parse_avd_name_output(proc.stdout)

    def _is_boot_completed(
        self,
        adb_bin: Path,
        serial: str,
        *,
        timeout: float | None = None,
        deadline: float | None = None,
        sdk_root: Path | None = None,
    ) -> bool:
        try:
            proc = self._run_cmd(
                [str(adb_bin), "-s", serial, "shell", "getprop", "sys.boot_completed"],
                timeout=timeout if timeout is not None else min(self._command_timeout, 10.0),
                deadline=deadline,
                sdk_root=sdk_root,
            )
        except _DeadlineExpired:
            raise
        except FabricError:
            return False
        if proc.returncode != 0:
            return False
        return proc.stdout.strip() == "1"

    def _resolve_avd_serial_map(
        self,
        adb_bin: Path,
        *,
        timeout: float | None = None,
        deadline: float | None = None,
        sdk_root: Path | None = None,
    ) -> tuple[dict[str, list[_AdbDevice]], list[_AdbDevice]]:
        """Map resolved AVD names to matching attached emulator devices.

        Shares ``deadline`` across ``adb devices -l`` and every per-serial ``emu avd name``
        query so a single inventory round never exceeds the caller's monotonic budget.
        Returns ``(by_avd, unresolved_emulators)``. Non-emulator serials (such as
        physical USB devices) are ignored and never used as a fallback.
        """
        effective_deadline = (
            deadline
            if deadline is not None
            else (time.monotonic() + timeout if timeout is not None else None)
        )
        _check_deadline(effective_deadline)
        attached = self._list_adb_devices(
            adb_bin,
            timeout=timeout,
            deadline=effective_deadline,
            sdk_root=sdk_root,
        )
        by_avd: dict[str, list[_AdbDevice]] = {}
        unresolved_emulators: list[_AdbDevice] = []
        per_query_cap = min(self._command_timeout, 10.0)
        if timeout is not None:
            per_query_cap = min(per_query_cap, timeout)
        for entry in attached:
            if not entry.serial.startswith("emulator-"):
                continue
            _check_deadline(effective_deadline)
            avd_name = self._query_emulator_avd_name(
                adb_bin,
                entry.serial,
                timeout=per_query_cap,
                deadline=effective_deadline,
                sdk_root=sdk_root,
            )
            if avd_name is None:
                unresolved_emulators.append(entry)
                continue
            by_avd.setdefault(avd_name, []).append(entry)
        return by_avd, unresolved_emulators

    def _resolve_verified_running_serial(
        self,
        adb_bin: Path,
        avd_name: str,
        *,
        sdk_root: Path | None = None,
        require_boot_completed: bool = False,
    ) -> str:
        """Resolve exactly one online ADB serial verified to belong to ``avd_name``.

        Rejects ambiguous/multiple serials, offline devices, unauthorized devices,
        and missing emulators — never falling back to the first attached ADB device.
        """
        by_avd, unresolved = self._resolve_avd_serial_map(adb_bin, sdk_root=sdk_root)
        matches = by_avd.get(avd_name, [])
        if len(matches) > 1:
            serials = ", ".join(m.serial for m in matches)
            raise FabricError(
                f"Ambiguous Android emulator serials for AVD {avd_name!r}: {serials}",
                hint="Stop duplicate emulator instances so exactly one serial matches the AVD.",
            )
        if not matches:
            if unresolved:
                details = ", ".join(f"{u.serial} ({u.adb_state})" for u in unresolved)
                raise FabricError(
                    f"Android AVD {avd_name!r} is not attached as a verified online emulator "
                    f"(unresolved attached emulator(s): {details})",
                    hint=(
                        "Check offline/unauthorized emulators with 'adb devices -l' or boot the "
                        "AVD explicitly."
                    ),
                )
            raise FabricError(
                f"Android AVD {avd_name!r} is not running",
                hint="Boot the Android AVD first with boot_device().",
            )

        entry = matches[0]
        if entry.adb_state == "offline":
            raise FabricError(
                f"Android AVD {avd_name!r} ({entry.serial}) is offline",
                hint="Restart the emulator or reconnect ADB before retrying.",
            )
        if entry.adb_state in {"unauthorized", "authorizing"}:
            raise FabricError(
                f"Android AVD {avd_name!r} ({entry.serial}) is unauthorized",
                hint="Authorize the ADB key on the emulator before running commands.",
            )
        if entry.adb_state != "device":
            raise FabricError(
                f"Android AVD {avd_name!r} ({entry.serial}) is in unusable ADB state "
                f"{entry.adb_state!r}",
                hint="Wait for the emulator to reach ADB 'device' state and retry.",
            )
        if require_boot_completed and not self._is_boot_completed(
            adb_bin, entry.serial, sdk_root=sdk_root
        ):
            raise FabricError(
                f"Android AVD {avd_name!r} ({entry.serial}) has not finished booting "
                "(sys.boot_completed != 1)",
                hint="Wait for Android boot completion before retrying.",
            )
        return entry.serial

    def probe_capabilities(
        self,
        *,
        node_id: str | None = None,
        labels: tuple[str, ...] = (),
        deadline: float | None = None,
    ) -> NodeCapabilityManifest:
        """Probe Android SDK tools, CPU acceleration, GPU rendering, AVDs, and system images."""
        effective_node_id = (
            validate_fabric_slug(node_id, "node_id") if node_id is not None else self._node_id
        )
        if not isinstance(labels, tuple):
            raise FabricError(f"labels must be a tuple of strings, got {type(labels).__name__}")
        caller_labels = merge_labels(labels)
        clean_deadline = _validate_deadline(deadline)

        host_os = normalize_host_os()
        host_arch = normalize_host_arch()
        cpu_cores = host_cpu_cores()
        memory_gb = host_memory_gb()
        probed_at = utc_now_iso()

        def _offline_timeout_manifest(message: str) -> NodeCapabilityManifest:
            return NodeCapabilityManifest(
                node_id=effective_node_id,
                backend=self.backend,
                provenance=self.provenance,
                status=NodeStatus.OFFLINE,
                host_os=host_os,
                host_arch=host_arch,
                cpu_cores=cpu_cores,
                memory_gb=memory_gb,
                gpu_available=False,
                gpu_name=None,
                kvm_available=False,
                engine_version=None,
                supported_platforms=(),
                supported_runtimes=(),
                supported_steps=(),
                labels=merge_labels(("local", host_os, "android"), caller_labels),
                warnings=(sanitize_warning(message),),
                probed_at=probed_at,
            )

        try:
            _check_deadline(clean_deadline)
            tools = self._discover_tools()
            _check_deadline(clean_deadline)

            adb_bin = tools.adb
            emulator_bin = tools.emulator
            if adb_bin is None or emulator_bin is None:
                missing_tools: list[str] = []
                if adb_bin is None:
                    missing_tools.append("adb")
                if emulator_bin is None:
                    missing_tools.append("emulator")
                missing_str = " and ".join(missing_tools)
                return NodeCapabilityManifest(
                    node_id=effective_node_id,
                    backend=self.backend,
                    provenance=self.provenance,
                    status=NodeStatus.UNSUPPORTED,
                    host_os=host_os,
                    host_arch=host_arch,
                    cpu_cores=cpu_cores,
                    memory_gb=memory_gb,
                    gpu_available=False,
                    gpu_name=None,
                    kvm_available=False,
                    engine_version=None,
                    supported_platforms=(),
                    supported_runtimes=(),
                    supported_steps=(),
                    labels=merge_labels(("local", host_os, "android"), caller_labels),
                    warnings=(
                        sanitize_warning(
                            f"Missing required Android SDK tool(s): {missing_str}. "
                            "Install Android SDK platform-tools and emulator and set "
                            "ANDROID_HOME or ANDROID_SDK_ROOT."
                        ),
                    ),
                    probed_at=probed_at,
                )

            primary_sdk_root = tools.sdk_roots[0] if tools.sdk_roots else None
            warnings: list[str] = []
            degraded = False

            cpu_accel_ok, kvm_available, accel_warnings = self._probe_cpu_acceleration(
                host_os=host_os,
                emulator_bin=emulator_bin,
                sdk_root=primary_sdk_root,
                deadline=clean_deadline,
            )
            warnings.extend(accel_warnings)
            if not cpu_accel_ok:
                degraded = True

            gpu_available, gpu_name, gpu_warning = self._probe_gpu_rendering(
                host_os=host_os,
                host_arch=host_arch,
                deadline=clean_deadline,
            )
            if gpu_warning:
                warnings.append(sanitize_warning(gpu_warning))

            avds: list[str] = []
            try:
                avds = self._list_avds(
                    emulator_bin,
                    sdk_root=primary_sdk_root,
                    deadline=clean_deadline,
                )
            except _DeadlineExpired:
                raise
            except FabricError as exc:
                degraded = True
                warnings.append(sanitize_warning(f"Failed to list Android AVDs: {exc}"))

            inv = self._resolve_creatable_system_images(
                tools, host_arch=host_arch, deadline=clean_deadline
            )
            all_system_images = inv.all_images
            creatable_images = inv.creatable_images
            if inv.truncated_roots:
                degraded = True
                for trunc_root in inv.truncated_roots:
                    warnings.append(
                        sanitize_warning(
                            f"Android SDK system-images scan under {trunc_root} exceeded the "
                            f"{_MAX_SYSTEM_IMAGE_SCAN_ENTRIES}-entry limit; inventory may be "
                            "incomplete."
                        )
                    )

            # Collect strictly Android canonical runtimes (e.g. android-36.1, android-35) AND
            # exact runnable package selectors (system-images;android-35;google_apis;x86_64)
            # from host-compatible creatable images and existing runnable AVDs.
            alias_set: set[str] = set()
            package_set: dict[str, str] = {}
            for img in creatable_images:
                if _is_valid_android_runtime_token(img.runtime):
                    norm_rt = _normalize_android_runtime_request(img.runtime) or img.runtime.lower()
                    alias_set.add(norm_rt)
                if (
                    len(img.package_id) <= _MAX_RUNTIME_TOKEN_LEN
                    and _parse_system_image_package_id(img.package_id) is not None
                ):
                    package_set.setdefault(img.package_id.lower(), img.package_id)

            env_snapshot = self._build_env(sdk_root=primary_sdk_root)
            runnable_avds: list[str] = []
            incompatible_avds: list[tuple[str, str]] = []
            unverified_avds: list[str] = []
            for avd in avds:
                _check_deadline(clean_deadline)
                avd_meta, _avd_identity, _avd_recorded_root = self._resolve_avd_metadata_and_root(
                    avd,
                    env=env_snapshot,
                    discovered_roots=tools.sdk_roots,
                )
                avd_pkg = avd_meta.package_id
                parsed_pkg = (
                    _parse_system_image_package_id(avd_pkg) if avd_pkg is not None else None
                )
                if avd_pkg is not None and parsed_pkg is not None:
                    _api_tok, _pkg_major, _pkg_minor, _tag_s, pkg_abi = parsed_pkg
                    if not _is_abi_compatible_with_host(pkg_abi, host_arch):
                        incompatible_avds.append((avd, avd_pkg))
                        continue
                if avd_meta.runtime_unverified or not avd_meta.has_verified_boot_files:
                    unverified_avds.append(avd)
                    continue
                if (
                    avd_pkg is not None
                    and parsed_pkg is not None
                    and len(avd_pkg) <= _MAX_RUNTIME_TOKEN_LEN
                ):
                    package_set.setdefault(avd_pkg.lower(), avd_pkg)
                runnable_avds.append(avd)
                avd_rt = avd_meta.runtime
                if avd_rt is not None and _is_valid_android_runtime_token(avd_rt):
                    norm_rt = _normalize_android_runtime_request(avd_rt) or avd_rt.lower()
                    alias_set.add(norm_rt)

            if incompatible_avds:
                bad_desc = ", ".join(f"{name} ({pkg})" for name, pkg in incompatible_avds[:4])
                warnings.append(
                    sanitize_warning(
                        f"Ignoring existing Android AVD(s) incompatible with host architecture "
                        f"{host_arch!r}: {bad_desc}."
                    )
                )
            if unverified_avds:
                unver_desc = ", ".join(unverified_avds[:4])
                warnings.append(
                    sanitize_warning(
                        "Ignoring existing Android AVD(s) without verified bootable image files: "
                        f"{unver_desc}."
                    )
                )

            def _runtime_sort_key(tok: str) -> tuple[int, int, str]:
                api_major, api_minor = _extract_api_version(tok)
                major_rank, minor_rank = _api_version_sort_key(api_major, api_minor)
                return (major_rank, minor_rank, tok)

            abi_order = _preferred_abis_for_host(host_arch)

            def _package_sort_key(pkg: str) -> tuple[int, int, int, int, str]:
                parsed = _parse_system_image_package_id(pkg)
                if parsed is None:
                    return (1, 1, 99, len(abi_order), pkg)
                _api_tok, major, minor, tag_s, abi_s = parsed
                major_rank, minor_rank = _api_version_sort_key(major, minor)
                tag_rank = _TAG_PRIORITY.get(tag_s.lower(), 99)
                abi_l = abi_s.lower()
                abi_rank = abi_order.index(abi_l) if abi_l in abi_order else len(abi_order)
                return (major_rank, minor_rank, tag_rank, abi_rank, pkg)

            supported_runtimes = tuple(sorted(alias_set, key=_runtime_sort_key)) + tuple(
                sorted(package_set.values(), key=_package_sort_key)
            )

            has_inventory = bool(runnable_avds) or bool(creatable_images)
            if not has_inventory:
                degraded = True
                if not runnable_avds and inv.incompatible_abi_images:
                    incompat_abis = ", ".join(
                        sorted({img.abi for img in inv.incompatible_abi_images})
                    )
                    warnings.append(
                        sanitize_warning(
                            f"Installed Android SDK system image(s) use ABI(s) ({incompat_abis}) "
                            f"incompatible with host architecture {host_arch!r}; install a "
                            "host-compatible system image with sdkmanager."
                        )
                    )
                elif not runnable_avds and not all_system_images:
                    warnings.append(
                        "No existing runnable Android AVDs or complete Android SDK system images "
                        "found; install a system image with sdkmanager or create an AVD."
                    )
                elif not runnable_avds and not creatable_images:
                    warnings.append(
                        "No existing runnable Android AVDs found and avdmanager is unavailable "
                        "for the SDK root containing compatible system images."
                    )

            can_boot = cpu_accel_ok and has_inventory
            supported_steps: tuple[StepKind, ...] = ANDROID_SUPPORTED_STEPS if can_boot else ()
            status = NodeStatus.DEGRADED if degraded else NodeStatus.READY
            accel_label = (
                "kvm"
                if (host_os == "linux" and kvm_available)
                else ("hvf" if (host_os == "darwin" and cpu_accel_ok) else "no-accel")
            )
            gpu_labels = ("gpu",) if gpu_available else ("cpu-only", "swiftshader")
            all_labels = merge_labels(
                ("local", host_os, "android", accel_label, *gpu_labels),
                caller_labels,
            )

            return NodeCapabilityManifest(
                node_id=effective_node_id,
                backend=self.backend,
                provenance=self.provenance,
                status=status,
                host_os=host_os,
                host_arch=host_arch,
                cpu_cores=cpu_cores,
                memory_gb=memory_gb,
                gpu_available=gpu_available,
                gpu_name=gpu_name,
                kvm_available=kvm_available,
                engine_version=None,
                supported_platforms=ANDROID_SUPPORTED_PLATFORMS,
                supported_runtimes=supported_runtimes,
                supported_steps=supported_steps,
                labels=all_labels,
                warnings=tuple(warnings),
                probed_at=probed_at,
            )
        except _DeadlineExpired as exc:
            return _offline_timeout_manifest(str(exc))

    def list_devices(self) -> list[dict[str, Any]]:
        """Merge ``emulator -list-avds`` with live ``adb devices -l`` serial resolution."""
        tools = self._discover_tools()
        primary_sdk_root = tools.sdk_roots[0] if tools.sdk_roots else None
        emulator_bin = self._require_tool(
            tools.emulator,
            "emulator",
            hint="Install the Android Emulator and set ANDROID_HOME or ANDROID_SDK_ROOT.",
        )
        adb_bin = self._require_tool(
            tools.adb,
            "adb",
            hint="Install Android SDK platform-tools and set ANDROID_HOME or ANDROID_SDK_ROOT.",
        )

        avds = self._list_avds(emulator_bin, sdk_root=primary_sdk_root)
        by_avd, unresolved = self._resolve_avd_serial_map(adb_bin, sdk_root=primary_sdk_root)

        ordered_names: list[str] = list(avds)
        seen_names: set[str] = set(avds)
        for live_avd in sorted(by_avd):
            if live_avd not in seen_names:
                seen_names.add(live_avd)
                ordered_names.append(live_avd)

        unresolved_serials = [u.serial for u in unresolved]
        results: list[dict[str, Any]] = []
        for avd_name in ordered_names:
            matches = by_avd.get(avd_name, [])
            if not matches:
                stopped_record: dict[str, Any] = {
                    "name": avd_name,
                    "device_id": avd_name,
                    "serial": None,
                    "state": "unknown" if unresolved_serials else "stopped",
                    "platform": "android",
                    "backend": self.backend.value,
                }
                if unresolved_serials:
                    stopped_record["unresolved_serials"] = list(unresolved_serials)
                results.append(stopped_record)
                continue

            if len(matches) > 1:
                results.append(
                    {
                        "name": avd_name,
                        "device_id": avd_name,
                        "serial": None,
                        "serials": [m.serial for m in matches],
                        "ambiguous": True,
                        "state": "offline",
                        "platform": "android",
                        "backend": self.backend.value,
                    }
                )
                continue

            entry = matches[0]
            if entry.adb_state == "device":
                booted = self._is_boot_completed(adb_bin, entry.serial, sdk_root=primary_sdk_root)
                state = "running" if booted else "booting"
            elif entry.adb_state == "offline":
                state = "offline"
            elif entry.adb_state in {"unauthorized", "authorizing"}:
                state = "unauthorized"
            else:
                state = "offline"

            record: dict[str, Any] = {
                "name": avd_name,
                "device_id": avd_name,
                "serial": entry.serial,
                "state": state,
                "platform": "android",
                "backend": self.backend.value,
                "adb_state": entry.adb_state,
            }
            if "model" in entry.properties:
                record["model"] = entry.properties["model"]
            results.append(record)
        return results

    def _verify_existing_avd_matches_spec(
        self,
        *,
        spec: DeviceSpec,
        clean_name: str,
        clean_preset: str,
        meta: _AvdDiskMetadata,
        host_arch: str,
        serial: str | None,
        prior_state: str,
        started: float,
    ) -> DriverActionResult | None:
        """Verify an existing AVD's ABI compatibility, runtime, and preset against ``spec``."""
        if meta.package_id is not None:
            parsed_pkg = _parse_system_image_package_id(meta.package_id)
            if parsed_pkg is not None:
                _api_tok, _pkg_major, _pkg_minor, _tag_s, pkg_abi = parsed_pkg
                if not _is_abi_compatible_with_host(pkg_abi, host_arch):
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="ensure-device",
                        device=clean_name,
                        detail=(
                            f"Existing Android AVD {clean_name!r} uses system image "
                            f"{meta.package_id!r} (ABI {pkg_abi!r}), which cannot run on host "
                            f"architecture {host_arch!r}."
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "created": False,
                            "device_id": clean_name,
                            "serial": serial,
                            "conflict": True,
                            "conflict_field": "abi",
                            "actual_runtime": meta.package_id,
                            "host_arch": host_arch,
                            "lifecycle_transition": "noop",
                            "prior_state": prior_state,
                            "state": prior_state,
                        },
                    )
        if spec.runtime is not None:
            req_stripped = spec.runtime.strip()
            req_lower = req_stripped.lower()
            is_pkg_req = req_lower.startswith("system-images;")
            if is_pkg_req:
                # Package selectors specify exact <api>;<tag>;<abi>: fail closed whenever
                # package metadata is absent, unreadable, or contradicts the existing AVD.
                rt_matches = meta.package_id is not None and meta.package_id.lower() == req_lower
                actual_rt_desc = meta.package_id or meta.runtime
            else:
                req_norm = _normalize_android_runtime_request(req_stripped)
                if meta.runtime is not None:
                    actual_norm = (
                        _normalize_android_runtime_request(meta.runtime) or meta.runtime.lower()
                    )
                    rt_matches = req_norm is not None and actual_norm == req_norm
                else:
                    rt_matches = False
                actual_rt_desc = meta.runtime

            if not rt_matches:
                detail_actual = (
                    f"targets runtime {actual_rt_desc!r}"
                    if actual_rt_desc is not None
                    else (
                        "has unverified or conflicting runtime evidence across configured "
                        "image.sysdir paths"
                        if meta.runtime_unverified
                        else "has no verifiable runtime metadata"
                    )
                )
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="ensure-device",
                    device=clean_name,
                    detail=(
                        f"Existing Android AVD {clean_name!r} {detail_actual}, "
                        f"which conflicts with requested runtime {spec.runtime!r}."
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "created": False,
                        "device_id": clean_name,
                        "serial": serial,
                        "conflict": True,
                        "conflict_field": "runtime",
                        "expected_runtime": spec.runtime,
                        "actual_runtime": actual_rt_desc,
                        "lifecycle_transition": "noop",
                        "prior_state": prior_state,
                        "state": prior_state,
                    },
                )

        if clean_preset.lower() != "default":
            if meta.device_name is not None:
                preset_matches = _android_presets_match(clean_preset, meta.device_name)
            else:
                # Fail closed when an explicit non-default hardware preset cannot be verified
                # from the AVD's actual config.ini (whether missing or pointed elsewhere).
                preset_matches = False

            if not preset_matches:
                detail_actual = (
                    f"uses hardware profile {meta.device_name!r}"
                    if meta.device_name is not None
                    else "has no verifiable hardware profile metadata"
                )
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="ensure-device",
                    device=clean_name,
                    detail=(
                        f"Existing Android AVD {clean_name!r} {detail_actual}, "
                        f"which conflicts with requested preset {clean_preset!r}."
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "created": False,
                        "device_id": clean_name,
                        "serial": serial,
                        "conflict": True,
                        "conflict_field": "preset",
                        "expected_preset": clean_preset,
                        "actual_preset": meta.device_name,
                        "lifecycle_transition": "noop",
                        "prior_state": prior_state,
                        "state": prior_state,
                    },
                )

        boot_failure = _avd_bootability_failure_reason(clean_name, meta)
        if boot_failure is not None:
            failure_field, failure_detail = boot_failure
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="ensure-device",
                device=clean_name,
                detail=failure_detail,
                duration_ms=self._duration_ms(started),
                data={
                    "created": False,
                    "device_id": clean_name,
                    "serial": serial,
                    "conflict": True,
                    "conflict_field": failure_field,
                    "missing_config_sysdir": failure_field == "image.sysdir",
                    "actual_runtime": meta.runtime,
                    "lifecycle_transition": "noop",
                    "prior_state": prior_state,
                    "state": prior_state,
                },
            )

        return None

    def _probe_existing_avd_state(
        self,
        adb_bin: Path | None,
        avd_name: str,
        *,
        sdk_root: Path | None,
    ) -> tuple[str, str | None]:
        """Inspect live ADB state for an existing AVD without failing ensure_device."""
        if adb_bin is None:
            return "stopped", None
        try:
            by_avd, unresolved = self._resolve_avd_serial_map(adb_bin, sdk_root=sdk_root)
        except (FabricError, _DeadlineExpired):
            return "unknown", None
        matches = by_avd.get(avd_name, [])
        if len(matches) == 1:
            entry = matches[0]
            if entry.adb_state == "device":
                booted = self._is_boot_completed(adb_bin, entry.serial, sdk_root=sdk_root)
                return ("running" if booted else "booting"), entry.serial
            if entry.adb_state == "offline":
                return "offline", entry.serial
            if entry.adb_state in {"unauthorized", "authorizing"}:
                return "unauthorized", entry.serial
            return "unknown", entry.serial
        if len(matches) > 1 or unresolved:
            return "unknown", None
        return "stopped", None

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        """Ensure an Android AVD matching ``spec`` exists, creating it non-interactively."""
        if not isinstance(spec, DeviceSpec):
            raise FabricError(f"spec must be a DeviceSpec, got {type(spec).__name__}")
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        if spec.platform.lower() != "android":
            raise FabricError(
                f"Android driver does not support platform {spec.platform!r}",
                hint="Use platform = 'android' for AndroidDriver.",
            )
        clean_name = validate_driver_device_name(spec.name)
        clean_preset = validate_driver_preset(spec.preset)

        started = time.monotonic()
        if dry_run:
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="ensure-device",
                device=clean_name,
                detail=(
                    f"Dry-run: would ensure Android AVD {clean_name!r} "
                    f"(preset={clean_preset!r}, runtime={spec.runtime!r})"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "dry_run": True,
                    "device_id": clean_name,
                    "preset": clean_preset,
                    "platform": "android",
                    "runtime": spec.runtime,
                    "lifecycle_transition": "noop",
                    "prior_state": "unknown",
                    "state": "unknown",
                },
            )

        prior_state = "unknown"
        try:
            tools = self._discover_tools()
            primary_sdk_root = tools.sdk_roots[0] if tools.sdk_roots else None
            emulator_bin = self._require_tool(
                tools.emulator,
                "emulator",
                hint="Install the Android Emulator and set ANDROID_HOME or ANDROID_SDK_ROOT.",
            )

            host_arch = normalize_host_arch()
            with _avd_create_lock(self.paths.home):
                existing_avds = self._list_avds(emulator_bin, sdk_root=primary_sdk_root)
                if clean_name in existing_avds:
                    prior_state, serial = self._probe_existing_avd_state(
                        tools.adb,
                        clean_name,
                        sdk_root=primary_sdk_root,
                    )
                    env_snapshot = self._build_env(sdk_root=primary_sdk_root)
                    meta, avd_identity, recorded_root = self._resolve_avd_metadata_and_root(
                        clean_name,
                        env=env_snapshot,
                        discovered_roots=tools.sdk_roots,
                    )
                    conflict = self._verify_existing_avd_matches_spec(
                        spec=spec,
                        clean_name=clean_name,
                        clean_preset=clean_preset,
                        meta=meta,
                        host_arch=host_arch,
                        serial=serial,
                        prior_state=prior_state,
                        started=started,
                    )
                    if conflict is not None:
                        return conflict

                    # Repair missing or stale directory-scoped SDK sidecar with the exact
                    # root selected during runtime verification.
                    repaired_root: Path | None = None
                    if meta.selected_sdk_root is not None and (
                        recorded_root is None
                        or not _paths_same_dir(recorded_root, meta.selected_sdk_root)
                    ):
                        repaired_root = meta.selected_sdk_root
                        try:
                            self._save_avd_sdk_root(
                                clean_name,
                                avd_identity=avd_identity,
                                sdk_root=repaired_root,
                                package_id=meta.package_id,
                                runtime=meta.runtime,
                            )
                        except (SimboxError, OSError) as meta_exc:
                            return DriverActionResult(
                                ok=False,
                                backend=self.backend,
                                node_id=self._node_id,
                                action="ensure-device",
                                device=clean_name,
                                detail=(
                                    f"Android AVD {clean_name!r} exists (state={prior_state}), "
                                    "but failed to persist SDK root metadata: "
                                    f"{sanitize_detail(str(meta_exc))}"
                                ),
                                duration_ms=self._duration_ms(started),
                                data={
                                    "created": False,
                                    "metadata_persisted": False,
                                    "device_id": clean_name,
                                    "serial": serial,
                                    "preset": meta.device_name or clean_preset,
                                    "sdk_root": str(repaired_root),
                                    "error_type": type(meta_exc).__name__,
                                    "lifecycle_transition": "noop",
                                    "prior_state": prior_state,
                                    "state": prior_state,
                                },
                            )

                    existing_data: dict[str, Any] = {
                        "created": False,
                        "device_id": clean_name,
                        "serial": serial,
                        "preset": meta.device_name or clean_preset,
                        "lifecycle_transition": "noop",
                        "prior_state": prior_state,
                        "state": prior_state,
                    }
                    if repaired_root is not None:
                        existing_data["metadata_repaired"] = True
                        existing_data["sdk_root"] = str(repaired_root)
                    elif recorded_root is not None:
                        existing_data["sdk_root"] = str(recorded_root)
                    return DriverActionResult(
                        ok=True,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="ensure-device",
                        device=clean_name,
                        detail=f"Android AVD {clean_name!r} already exists (state={prior_state})",
                        duration_ms=self._duration_ms(started),
                        data=existing_data,
                    )

                prior_state = "absent"
                inv = self._resolve_creatable_system_images(tools, host_arch=host_arch)
                creatable_images = inv.creatable_images
                mgr_by_root = inv.mgr_by_root
                if (
                    not creatable_images
                    and not inv.incompatible_abi_images
                    and tools.avdmanager is None
                ):
                    self._require_tool(
                        None,
                        "avdmanager",
                        hint=(
                            "Install Android SDK cmdline-tools so avdmanager is available under "
                            "$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager."
                        ),
                    )
                selected = _select_system_image(
                    creatable_images,
                    requested_runtime=spec.runtime,
                    host_arch=host_arch,
                )
                if selected is None:
                    installed_desc = (
                        ", ".join(img.package_id for img in creatable_images)
                        if creatable_images
                        else "none detected"
                    )
                    req_desc = (
                        f" matching runtime {spec.runtime!r}" if spec.runtime is not None else ""
                    )
                    extra_notes: list[str] = []
                    if inv.incompatible_abi_images:
                        incompat_desc = ", ".join(
                            img.package_id for img in inv.incompatible_abi_images[:4]
                        )
                        extra_notes.append(
                            f"Incompatible host ABI ({host_arch}) image(s) skipped: "
                            f"{incompat_desc}."
                        )
                    if inv.truncated_roots:
                        extra_notes.append(
                            f"System-image scan hit the {_MAX_SYSTEM_IMAGE_SCAN_ENTRIES}-entry "
                            "limit and may be incomplete."
                        )
                    extra_suffix = (" " + " ".join(extra_notes)) if extra_notes else ""
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="ensure-device",
                        device=clean_name,
                        detail=(
                            f"No host-compatible creatable Android SDK system image{req_desc} "
                            f"found for {host_arch!r} (creatable: {installed_desc}). Install a "
                            "complete host-compatible system image and cmdline-tools in the same "
                            f"SDK root via sdkmanager first.{extra_suffix}"
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "created": False,
                            "device_id": clean_name,
                            "runtime": spec.runtime,
                            "host_arch": host_arch,
                            "installed_packages": [img.package_id for img in creatable_images],
                            "incompatible_packages": [
                                img.package_id for img in inv.incompatible_abi_images
                            ],
                            "lifecycle_transition": "noop",
                            "prior_state": "absent",
                            "state": "absent",
                        },
                    )

                avdmanager_bin = self._require_tool(
                    mgr_by_root.get(_canonical_path_key(selected.sdk_root)),
                    "avdmanager",
                    hint=(
                        "Install Android SDK cmdline-tools inside the SDK root containing "
                        f"{selected.package_id!r}."
                    ),
                )

                create_cmd = [
                    str(avdmanager_bin),
                    "create",
                    "avd",
                    "-n",
                    clean_name,
                    "-k",
                    selected.package_id,
                ]
                if clean_preset.lower() != "default":
                    create_cmd.extend(["--device", clean_preset])

                create_proc = self._run_cmd(
                    create_cmd,
                    timeout=max(self._command_timeout, 60.0),
                    sdk_root=selected.sdk_root,
                    force_sdk_root=True,
                    stdin_bytes=b"no\n",
                )
                env_selected = self._build_env(sdk_root=selected.sdk_root, force_sdk_root=True)
                if create_proc.returncode != 0:
                    combined = "\n".join(
                        part
                        for part in (create_proc.stderr.strip(), create_proc.stdout.strip())
                        if part
                    ).strip()
                    combined_lower = combined.lower()
                    dup_reported = any(
                        marker in combined_lower for marker in _AVD_DUPLICATE_MARKERS
                    )
                    race_avds = self._list_avds(emulator_bin, sdk_root=primary_sdk_root)
                    if dup_reported or clean_name in race_avds:
                        race_prior_state, race_serial = self._probe_existing_avd_state(
                            tools.adb,
                            clean_name,
                            sdk_root=primary_sdk_root,
                        )
                        race_meta, race_identity, race_recorded = (
                            self._resolve_avd_metadata_and_root(
                                clean_name,
                                env=env_selected,
                                discovered_roots=_dedupe_sdk_roots(
                                    (selected.sdk_root, *tools.sdk_roots)
                                ),
                            )
                        )
                        race_conflict = self._verify_existing_avd_matches_spec(
                            spec=spec,
                            clean_name=clean_name,
                            clean_preset=clean_preset,
                            meta=race_meta,
                            host_arch=host_arch,
                            serial=race_serial,
                            prior_state=race_prior_state,
                            started=started,
                        )
                        if race_conflict is not None:
                            return race_conflict
                        if clean_name in race_avds:
                            race_sdk = race_meta.selected_sdk_root
                            if race_sdk is not None and (
                                race_recorded is None
                                or not _paths_same_dir(race_recorded, race_sdk)
                            ):
                                try:
                                    self._save_avd_sdk_root(
                                        clean_name,
                                        avd_identity=race_identity,
                                        sdk_root=race_sdk,
                                        package_id=race_meta.package_id,
                                        runtime=race_meta.runtime,
                                    )
                                except (SimboxError, OSError) as meta_exc:
                                    return DriverActionResult(
                                        ok=False,
                                        backend=self.backend,
                                        node_id=self._node_id,
                                        action="ensure-device",
                                        device=clean_name,
                                        detail=(
                                            f"Android AVD {clean_name!r} exists after "
                                            "concurrent creation, but failed to persist SDK "
                                            f"root metadata: {sanitize_detail(str(meta_exc))}"
                                        ),
                                        duration_ms=self._duration_ms(started),
                                        data={
                                            "created": False,
                                            "metadata_persisted": False,
                                            "device_id": clean_name,
                                            "serial": race_serial,
                                            "preset": race_meta.device_name or clean_preset,
                                            "runtime": race_meta.runtime or selected.runtime,
                                            "sdk_root": str(race_sdk),
                                            "error_type": type(meta_exc).__name__,
                                            "lifecycle_transition": "noop",
                                            "prior_state": race_prior_state,
                                            "state": race_prior_state,
                                        },
                                    )
                            return DriverActionResult(
                                ok=True,
                                backend=self.backend,
                                node_id=self._node_id,
                                action="ensure-device",
                                device=clean_name,
                                detail=(
                                    f"Android AVD {clean_name!r} already exists "
                                    "(verified matching spec after concurrent creation)"
                                ),
                                duration_ms=self._duration_ms(started),
                                data={
                                    "created": False,
                                    "device_id": clean_name,
                                    "serial": race_serial,
                                    "preset": race_meta.device_name or clean_preset,
                                    "runtime": race_meta.runtime or selected.runtime,
                                    "lifecycle_transition": "noop",
                                    "prior_state": race_prior_state,
                                    "state": race_prior_state,
                                },
                            )

                    detail = sanitize_detail(combined)
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="ensure-device",
                        device=clean_name,
                        detail=(
                            f"avdmanager create avd failed for {clean_name!r} "
                            f"(exit {create_proc.returncode})" + (f": {detail}" if detail else "")
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "created": False,
                            "device_id": clean_name,
                            "package": selected.package_id,
                            "runtime": selected.runtime,
                            "preset": clean_preset,
                            "exit_code": create_proc.returncode,
                            "lifecycle_transition": "noop",
                            "prior_state": "absent",
                            "state": "absent",
                        },
                    )

                created_meta = _read_avd_metadata_from_disk(
                    clean_name,
                    env=env_selected,
                    sdk_roots=(selected.sdk_root, *tools.sdk_roots),
                )
                created_identity = _resolve_avd_identity(
                    clean_name, env=env_selected, meta=created_meta
                )
                try:
                    self._save_avd_sdk_root(
                        clean_name,
                        avd_identity=created_identity,
                        sdk_root=selected.sdk_root,
                        package_id=selected.package_id,
                        runtime=selected.runtime,
                    )
                except (SimboxError, OSError) as meta_exc:
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="ensure-device",
                        device=clean_name,
                        detail=(
                            f"Created Android AVD {clean_name!r} with system image "
                            f"{selected.package_id!r}, but failed to persist SDK root metadata: "
                            f"{sanitize_detail(str(meta_exc))}"
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "created": True,
                            "metadata_persisted": False,
                            "device_id": clean_name,
                            "package": selected.package_id,
                            "runtime": selected.runtime,
                            "preset": clean_preset,
                            "sdk_root": str(selected.sdk_root),
                            "error_type": type(meta_exc).__name__,
                            "lifecycle_transition": "noop",
                            "prior_state": "absent",
                            "state": "stopped",
                        },
                    )

                return DriverActionResult(
                    ok=True,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="ensure-device",
                    device=clean_name,
                    detail=(
                        f"Created Android AVD {clean_name!r} with system image "
                        f"{selected.package_id!r}"
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "created": True,
                        "metadata_persisted": True,
                        "device_id": clean_name,
                        "package": selected.package_id,
                        "runtime": selected.runtime,
                        "preset": clean_preset,
                        "sdk_root": str(selected.sdk_root),
                        "lifecycle_transition": "noop",
                        "prior_state": "absent",
                        "state": "stopped",
                    },
                )
        except (SimboxError, OSError) as exc:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="ensure-device",
                device=clean_name,
                detail=sanitize_detail(str(exc)),
                duration_ms=self._duration_ms(started),
                data={
                    "created": False,
                    "device_id": clean_name,
                    "error_type": type(exc).__name__,
                    "lifecycle_transition": "noop",
                    "prior_state": prior_state,
                    "state": prior_state,
                },
            )

    def _confirm_preexisting_attachments(
        self,
        adb_bin: Path,
        pre_matches: list[_AdbDevice],
        preexisting_unresolved: dict[str, str | None],
        *,
        deadline: float,
        sdk_root: Path | None,
    ) -> tuple[list[_AdbDevice], bool]:
        """Re-check ``adb devices -l`` to confirm ``transport_id`` did not change mid-poll.

        Closes the TOCTOU window where an unrelated pre-spawn emulator exits and our newly
        spawned emulator reuses its port between ``adb devices -l`` and ``emu avd name``.
        Returns ``(confirmed_matches, retryable_error)`` and preserves ``preexisting_unresolved``
        unchanged when ``retryable_error`` is ``True``.
        """
        if not pre_matches:
            return [], False
        try:
            fresh_devices = self._list_adb_devices(
                adb_bin,
                timeout=self._command_timeout,
                deadline=deadline,
                sdk_root=sdk_root,
            )
        except FabricError:
            return [], True
        fresh_by_serial = {dev.serial: dev for dev in fresh_devices}
        confirmed: list[_AdbDevice] = []
        for cand in pre_matches:
            fresh = fresh_by_serial.get(cand.serial)
            if fresh is None or not _is_preexisting_unresolved_match(fresh, preexisting_unresolved):
                preexisting_unresolved.pop(cand.serial, None)
                continue
            confirmed.append(fresh)
        return confirmed, False

    def _recheck_preexisting_after_child_exit(
        self,
        adb_bin: Path,
        *,
        clean_name: str,
        preexisting_unresolved: dict[str, str | None],
        boot_deadline: float,
        primary_sdk_root: Path | None,
    ) -> tuple[list[_AdbDevice], bool]:
        """Recheck pre-spawn attachments after a duplicate spawned emulator exits early.

        Retries transient ADB inventory failures within ``boot_deadline`` instead of
        treating a failed observation as proof that the original attachment disappeared.
        Returns ``(confirmed_pre_matches, timed_out)``.
        """
        while preexisting_unresolved:
            if boot_deadline - time.monotonic() <= 0.0:
                return [], True
            try:
                post_by_avd, post_unresolved = self._resolve_avd_serial_map(
                    adb_bin,
                    timeout=self._command_timeout,
                    deadline=boot_deadline,
                    sdk_root=primary_sdk_root,
                )
            except _DeadlineExpired:
                return [], True
            except FabricError:
                rem_sleep = boot_deadline - time.monotonic()
                if rem_sleep <= 0.0:
                    return [], True
                time.sleep(min(self._poll_interval, rem_sleep))
                continue

            _prune_preexisting_unresolved(
                preexisting_unresolved,
                clean_name=clean_name,
                live_by_avd=post_by_avd,
                live_unresolved=post_unresolved,
            )
            pre_cands = [
                m
                for m in post_by_avd.get(clean_name, [])
                if _is_preexisting_unresolved_match(m, preexisting_unresolved)
            ]
            if pre_cands:
                try:
                    confirmed, retryable = self._confirm_preexisting_attachments(
                        adb_bin,
                        pre_cands,
                        preexisting_unresolved,
                        deadline=boot_deadline,
                        sdk_root=primary_sdk_root,
                    )
                except _DeadlineExpired:
                    return [], True
                if confirmed:
                    return confirmed, False
                if retryable:
                    rem_sleep = boot_deadline - time.monotonic()
                    if rem_sleep <= 0.0:
                        return [], True
                    time.sleep(min(self._poll_interval, rem_sleep))
                    continue

            still_unresolved_pre = any(
                _is_preexisting_unresolved_match(u, preexisting_unresolved) for u in post_unresolved
            )
            if not still_unresolved_pre:
                return [], False

            rem_sleep = boot_deadline - time.monotonic()
            if rem_sleep <= 0.0:
                return [], True
            time.sleep(min(self._poll_interval, rem_sleep))
        return [], False

    def _verify_serial_attachment(
        self,
        adb_bin: Path,
        *,
        serial: str,
        expected_transport_id: str | None,
        deadline: float,
        sdk_root: Path | None,
    ) -> tuple[str, str | None]:
        """Verify ``serial`` is still attached as the same ADB ``transport_id`` in ``device`` state.

        Returns ``(status, actual_transport_id)`` where ``status`` is one of:
        ``"matched"``, ``"rebound"``, ``"missing"``, ``"not_device"``, or ``"transient_error"``.
        """
        try:
            attached = self._list_adb_devices(
                adb_bin,
                timeout=self._command_timeout,
                deadline=deadline,
                sdk_root=sdk_root,
            )
        except FabricError:
            return "transient_error", None
        match = next((dev for dev in attached if dev.serial == serial), None)
        if match is None:
            return "missing", None
        actual_tid = match.properties.get("transport_id")
        if (
            expected_transport_id is not None or actual_tid is not None
        ) and actual_tid != expected_transport_id:
            return "rebound", actual_tid
        if match.adb_state != "device":
            return "not_device", actual_tid
        return "matched", actual_tid

    def _handle_preexisting_boot_matches(
        self,
        adb_bin: Path,
        *,
        boot_op_id: str,
        clean_name: str,
        matches: list[_AdbDevice],
        wait_deadline: float,
        started: float,
        primary_sdk_root: Path | None,
        redundant_cleaned: bool | None = None,
    ) -> DriverActionResult:
        """Wait for a pre-existing AVD attachment to finish booting while re-verifying identity."""
        if len(matches) > 1:
            serials = ", ".join(m.serial for m in matches)
            self._update_boot_transition(
                boot_op_id,
                prior_state="running",
                did_transition=False,
                attempted=False,
                partial_boot=False,
                cleanup_attempted=redundant_cleaned is not None,
                cleanup_succeeded=redundant_cleaned,
            )
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=(
                    f"Ambiguous pre-existing Android emulator serials for AVD "
                    f"{clean_name!r}: {serials}"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "serials": [m.serial for m in matches],
                    "prior_state": "running",
                    "lifecycle_transition": "noop",
                    "partial_boot": False,
                    "did_transition": False,
                },
            )

        pre_entry = matches[0]
        if pre_entry.adb_state != "device":
            if pre_entry.adb_state == "offline":
                bad_state = "offline"
                bad_detail = f"Android AVD {clean_name!r} ({pre_entry.serial}) is offline"
            elif pre_entry.adb_state in {"unauthorized", "authorizing"}:
                bad_state = "unauthorized"
                bad_detail = f"Android AVD {clean_name!r} ({pre_entry.serial}) is unauthorized"
            else:
                bad_state = "unknown"
                bad_detail = (
                    f"Android AVD {clean_name!r} ({pre_entry.serial}) is in unusable "
                    f"ADB state {pre_entry.adb_state!r}"
                )
            self._update_boot_transition(
                boot_op_id,
                prior_state=bad_state,
                did_transition=False,
                attempted=False,
                partial_boot=False,
                cleanup_attempted=redundant_cleaned is not None,
                cleanup_succeeded=redundant_cleaned,
                serial=pre_entry.serial,
            )
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=bad_detail,
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "serial": pre_entry.serial,
                    "prior_state": bad_state,
                    "lifecycle_transition": "noop",
                    "partial_boot": False,
                    "did_transition": False,
                },
            )

        expected_tid = pre_entry.properties.get("transport_id")
        self._update_boot_transition(
            boot_op_id,
            prior_state="running",
            did_transition=False,
            attempted=False,
            partial_boot=False,
            cleanup_attempted=redundant_cleaned is not None,
            cleanup_succeeded=redundant_cleaned,
            serial=pre_entry.serial,
        )

        def _serial_rebound_result(
            actual_avd: str | None,
            *,
            actual_transport_id: str | None = None,
        ) -> DriverActionResult:
            rebound_data: dict[str, Any] = {
                "device_id": clean_name,
                "serial": pre_entry.serial,
                "actual_avd": actual_avd,
                "serial_rebound": True,
                "prior_state": "running",
                "lifecycle_transition": "noop",
                "partial_boot": False,
                "did_transition": False,
            }
            if expected_tid is not None:
                rebound_data["expected_transport_id"] = expected_tid
            if actual_transport_id is not None:
                rebound_data["actual_transport_id"] = actual_transport_id
            if redundant_cleaned is not None:
                rebound_data["redundant_spawn_cleaned"] = redundant_cleaned
            if actual_avd is not None and actual_avd != clean_name:
                detail_msg = (
                    f"Pre-existing serial {pre_entry.serial} no longer belongs to AVD "
                    f"{clean_name!r} (now {actual_avd!r})"
                )
            else:
                detail_msg = (
                    f"Pre-existing serial {pre_entry.serial} attachment changed for AVD "
                    f"{clean_name!r} (transport_id {expected_tid!r} -> {actual_transport_id!r})"
                )
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=detail_msg,
                duration_ms=self._duration_ms(started),
                data=rebound_data,
            )

        while True:
            try:
                pre_att_status, pre_actual_tid = self._verify_serial_attachment(
                    adb_bin,
                    serial=pre_entry.serial,
                    expected_transport_id=expected_tid,
                    deadline=wait_deadline,
                    sdk_root=primary_sdk_root,
                )
            except _DeadlineExpired:
                break
            if pre_att_status == "rebound":
                return _serial_rebound_result(None, actual_transport_id=pre_actual_tid)
            if pre_att_status != "matched":
                rem_sleep = wait_deadline - time.monotonic()
                if rem_sleep <= 0.0:
                    break
                time.sleep(min(self._poll_interval, rem_sleep))
                continue

            try:
                current_avd = self._query_emulator_avd_name(
                    adb_bin,
                    pre_entry.serial,
                    timeout=self._command_timeout,
                    deadline=wait_deadline,
                    sdk_root=primary_sdk_root,
                )
            except _DeadlineExpired:
                break
            if current_avd != clean_name:
                if current_avd is not None:
                    return _serial_rebound_result(current_avd)
                rem_sleep = wait_deadline - time.monotonic()
                if rem_sleep <= 0.0:
                    break
                time.sleep(min(self._poll_interval, rem_sleep))
                continue

            try:
                booted = self._is_boot_completed(
                    adb_bin,
                    pre_entry.serial,
                    timeout=self._command_timeout,
                    deadline=wait_deadline,
                    sdk_root=primary_sdk_root,
                )
            except _DeadlineExpired:
                break
            if booted:
                try:
                    confirmed_avd = self._query_emulator_avd_name(
                        adb_bin,
                        pre_entry.serial,
                        timeout=self._command_timeout,
                        deadline=wait_deadline,
                        sdk_root=primary_sdk_root,
                    )
                    post_att_status, post_actual_tid = self._verify_serial_attachment(
                        adb_bin,
                        serial=pre_entry.serial,
                        expected_transport_id=expected_tid,
                        deadline=wait_deadline,
                        sdk_root=primary_sdk_root,
                    )
                except _DeadlineExpired:
                    break
                if post_att_status == "rebound":
                    return _serial_rebound_result(
                        confirmed_avd, actual_transport_id=post_actual_tid
                    )
                if confirmed_avd is not None and confirmed_avd != clean_name:
                    return _serial_rebound_result(confirmed_avd)
                if confirmed_avd == clean_name and post_att_status == "matched":
                    data: dict[str, Any] = {
                        "device_id": clean_name,
                        "serial": pre_entry.serial,
                        "already_booted": True,
                        "prior_state": "running",
                        "lifecycle_transition": "already_running",
                        "partial_boot": False,
                        "did_transition": False,
                    }
                    if redundant_cleaned is not None:
                        data["redundant_spawn_cleaned"] = redundant_cleaned
                    return DriverActionResult(
                        ok=True,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=clean_name,
                        detail=(
                            f"Android AVD {clean_name!r} ({pre_entry.serial}) is already running"
                        ),
                        duration_ms=self._duration_ms(started),
                        data=data,
                    )
            rem_sleep = wait_deadline - time.monotonic()
            if rem_sleep <= 0.0:
                break
            time.sleep(min(self._poll_interval, rem_sleep))

        timeout_data: dict[str, Any] = {
            "device_id": clean_name,
            "serial": pre_entry.serial,
            "prior_state": "running",
            "lifecycle_transition": "already_running",
            "partial_boot": False,
            "did_transition": False,
            "timed_out": True,
        }
        if redundant_cleaned is not None:
            timeout_data["redundant_spawn_cleaned"] = redundant_cleaned
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="boot-device",
            device=clean_name,
            detail=(
                f"Pre-existing Android AVD {clean_name!r} ({pre_entry.serial}) did not "
                f"reach sys.boot_completed=1 within {self._boot_timeout:g}s"
            ),
            duration_ms=self._duration_ms(started),
            data=timeout_data,
        )

    def boot_device(
        self,
        device_name: str,
        *,
        preset: str | None = None,
        dry_run: bool = False,
        gpu_mode: str | None = None,
        quick_boot: bool = True,
    ) -> DriverActionResult:
        """Boot an Android AVD headless, verify ``sys.boot_completed == 1``, or roll back."""
        boot_op_id = uuid.uuid4().hex
        self._begin_boot_transition(boot_op_id, device_name, dry_run=dry_run is True)
        try:
            return self._boot_device_impl(
                boot_op_id=boot_op_id,
                device_name=device_name,
                preset=preset,
                dry_run=dry_run,
                gpu_mode=gpu_mode,
                quick_boot=quick_boot,
            )
        except BaseException as exc:
            self._attach_exception_boot_context(exc, boot_op_id)
            raise
        finally:
            self._finish_boot_transition(boot_op_id)

    def _boot_device_impl(
        self,
        *,
        boot_op_id: str,
        device_name: str,
        preset: str | None,
        dry_run: bool,
        gpu_mode: str | None,
        quick_boot: bool,
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        self._update_boot_transition(boot_op_id, device=clean_name)
        clean_preset = validate_driver_preset(preset) if preset is not None else None
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        if not isinstance(quick_boot, bool):
            raise FabricError(f"quick_boot must be a bool, got {type(quick_boot).__name__}")
        clean_gpu_mode = _validate_android_gpu_mode(gpu_mode) if gpu_mode is not None else None

        def _finalize_boot_result(result: DriverActionResult) -> DriverActionResult:
            snapshot = self._finish_boot_transition(boot_op_id)
            data = dict(result.data)
            data["boot_op_id"] = boot_op_id
            data["boot_transition"] = snapshot
            return DriverActionResult(
                ok=result.ok,
                backend=result.backend,
                node_id=result.node_id,
                action=result.action,
                device=result.device,
                detail=result.detail,
                duration_ms=result.duration_ms,
                artifacts=result.artifacts,
                data=data,
            )

        started = time.monotonic()
        if dry_run:
            snapshot = self._finish_boot_transition(
                boot_op_id,
                clear_latest_if_isolated_dry_run=True,
            )
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=f"Dry-run: would boot Android AVD {clean_name!r}",
                duration_ms=self._duration_ms(started),
                data={
                    "dry_run": True,
                    "device_id": clean_name,
                    "preset": clean_preset,
                    "gpu_mode": clean_gpu_mode,
                    "quick_boot": quick_boot,
                    "lifecycle_transition": "noop",
                    "prior_state": "unknown",
                    "boot_op_id": boot_op_id,
                    "boot_transition": snapshot,
                },
            )

        prior_state = "unknown"
        spawned_proc: subprocess.Popen[bytes] | None = None
        matched_serial: str | None = None
        log_path: Path | None = None

        def _cleanup_spawned() -> bool:
            nonlocal spawned_proc
            proc = spawned_proc
            spawned_proc = None
            self._update_boot_transition(
                boot_op_id,
                attempted=True,
                did_transition=True,
                partial_boot=True,
                cleanup_attempted=True,
                cleanup_succeeded=False,
            )
            cleaned = True
            if proc is not None:
                cleaned = _terminate_process_group(proc)
            self._update_boot_transition(boot_op_id, cleanup_succeeded=cleaned)
            return cleaned

        try:
            tools = self._discover_tools()
            primary_sdk_root = tools.sdk_roots[0] if tools.sdk_roots else None
            adb_bin = self._require_tool(
                tools.adb,
                "adb",
                hint="Install Android SDK platform-tools and set ANDROID_HOME or ANDROID_SDK_ROOT.",
            )
            emulator_bin = self._require_tool(
                tools.emulator,
                "emulator",
                hint="Install the Android Emulator and set ANDROID_HOME or ANDROID_SDK_ROOT.",
            )

            # 1. Inspect live attached emulator serials first and snapshot ONLY pre-existing
            # UNRESOLVED emulator-* serials with their ADB transport_id attachment identity.
            # Serials already resolved to a different AVD cannot become clean_name unless that
            # other emulator exits and a new emulator reuses its port.
            by_avd, unresolved = self._resolve_avd_serial_map(adb_bin, sdk_root=primary_sdk_root)
            preexisting_unresolved: dict[str, str | None] = {
                u.serial: u.properties.get("transport_id") for u in unresolved
            }

            existing_matches = by_avd.get(clean_name, [])
            if existing_matches:
                return _finalize_boot_result(
                    self._handle_preexisting_boot_matches(
                        adb_bin,
                        boot_op_id=boot_op_id,
                        clean_name=clean_name,
                        matches=existing_matches,
                        wait_deadline=time.monotonic() + self._boot_timeout,
                        started=started,
                        primary_sdk_root=primary_sdk_root,
                    )
                )

            # 2. Verify AVD exists before launching.
            avds = self._list_avds(emulator_bin, sdk_root=primary_sdk_root)
            if clean_name not in avds:
                prior_state = "absent"
                self._update_boot_transition(
                    boot_op_id,
                    prior_state="absent",
                    did_transition=False,
                    attempted=False,
                    partial_boot=False,
                )
                return _finalize_boot_result(
                    DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=clean_name,
                        detail=(
                            f"Android AVD {clean_name!r} was not found in 'emulator -list-avds'. "
                            "Create it first via ensure_device() or avdmanager."
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "device_id": clean_name,
                            "prior_state": "absent",
                            "lifecycle_transition": "noop",
                            "partial_boot": False,
                            "did_transition": False,
                        },
                    )
                )

            prior_state = "stopped"
            self._update_boot_transition(boot_op_id, prior_state="stopped")

            # 3. Verify bootability metadata and resolve image SDK root before spawning emulator.
            base_env = self._build_env(sdk_root=primary_sdk_root)
            boot_sdk_root, boot_failure = self._resolve_boot_launch_context(
                clean_name, tools, base_env=base_env
            )
            if boot_failure is not None:
                failure_field, failure_detail = boot_failure
                self._update_boot_transition(
                    boot_op_id,
                    prior_state="stopped",
                    did_transition=False,
                    attempted=False,
                    partial_boot=False,
                )
                return _finalize_boot_result(
                    DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=clean_name,
                        detail=failure_detail,
                        duration_ms=self._duration_ms(started),
                        data={
                            "device_id": clean_name,
                            "prior_state": "stopped",
                            "lifecycle_transition": "noop",
                            "partial_boot": False,
                            "did_transition": False,
                            "conflict_field": failure_field,
                            "missing_config_sysdir": failure_field == "image.sysdir",
                        },
                    )
                )

            effective_gpu_mode = self._resolve_gpu_mode_for_boot(clean_gpu_mode)
            launch_cmd = [
                str(emulator_bin),
                "-avd",
                clean_name,
                "-no-window",
                "-no-audio",
                "-no-boot-anim",
                "-gpu",
                effective_gpu_mode,
            ]
            if not quick_boot:
                launch_cmd.append("-no-snapshot-load")

            android_dir = self.paths.home / "android"
            logs_dir = android_dir / "logs"
            self.paths.home.mkdir(parents=True, exist_ok=True)
            _ensure_private_dir(android_dir)
            _ensure_private_dir(logs_dir)
            log_path = logs_dir / f"{clean_name}.log"

            env = self._build_env(
                sdk_root=boot_sdk_root,
                force_sdk_root=boot_sdk_root is not None,
            )
            log_fd = _open_private_log_fd(log_path)
            try:
                spawned_proc = subprocess.Popen(
                    launch_cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=log_fd,
                    stderr=log_fd,
                    env=env,
                    start_new_session=True,
                )
                self._update_boot_transition(
                    boot_op_id,
                    attempted=True,
                    did_transition=True,
                )
            finally:
                with contextlib.suppress(OSError):
                    os.close(log_fd)

            # 4. Poll until newly attached emulator-<port> resolves to clean_name AND boots.
            boot_deadline = time.monotonic() + self._boot_timeout
            failure_reason: str | None = None
            timed_out = False

            while True:
                rc = spawned_proc.poll()
                if rc is not None:
                    # If pre-existing unresolved emulator serials existed before spawn, check
                    # whether the same attachment now resolves to clean_name (the duplicate spawn
                    # exited because the AVD was already running).
                    if preexisting_unresolved and time.monotonic() < boot_deadline:
                        pre_post_matches, recheck_timed_out = (
                            self._recheck_preexisting_after_child_exit(
                                adb_bin,
                                clean_name=clean_name,
                                preexisting_unresolved=preexisting_unresolved,
                                boot_deadline=boot_deadline,
                                primary_sdk_root=primary_sdk_root,
                            )
                        )
                        if pre_post_matches:
                            spawned_proc = None
                            return _finalize_boot_result(
                                self._handle_preexisting_boot_matches(
                                    adb_bin,
                                    boot_op_id=boot_op_id,
                                    clean_name=clean_name,
                                    matches=pre_post_matches,
                                    wait_deadline=boot_deadline,
                                    started=started,
                                    primary_sdk_root=primary_sdk_root,
                                    redundant_cleaned=True,
                                )
                            )
                        if recheck_timed_out:
                            timed_out = True
                    failure_reason = (
                        f"Android emulator process for AVD {clean_name!r} exited early "
                        f"(exit {rc}); inspect {log_path}"
                    )
                    break

                rem = boot_deadline - time.monotonic()
                if rem <= 0.0:
                    timed_out = True
                    failure_reason = (
                        f"Android AVD {clean_name!r} did not reach sys.boot_completed=1 "
                        f"within {self._boot_timeout:g}s"
                    )
                    break

                try:
                    live_by_avd, live_unresolved = self._resolve_avd_serial_map(
                        adb_bin,
                        timeout=self._command_timeout,
                        deadline=boot_deadline,
                        sdk_root=primary_sdk_root,
                    )
                except _DeadlineExpired:
                    timed_out = True
                    failure_reason = (
                        f"Android AVD {clean_name!r} did not reach sys.boot_completed=1 "
                        f"within {self._boot_timeout:g}s"
                    )
                    break
                except FabricError:
                    # A transient ADB inventory failure is NOT evidence that pre-spawn
                    # attachments disconnected: skip pruning and retry within boot_deadline.
                    rem_sleep = boot_deadline - time.monotonic()
                    if rem_sleep <= 0.0:
                        timed_out = True
                        failure_reason = (
                            f"Android AVD {clean_name!r} did not reach sys.boot_completed=1 "
                            f"within {self._boot_timeout:g}s"
                        )
                        break
                    time.sleep(min(self._poll_interval, rem_sleep))
                    continue

                _prune_preexisting_unresolved(
                    preexisting_unresolved,
                    clean_name=clean_name,
                    live_by_avd=live_by_avd,
                    live_unresolved=live_unresolved,
                )

                live_matches = live_by_avd.get(clean_name, [])
                try:
                    pre_matches, confirm_retryable = self._confirm_preexisting_attachments(
                        adb_bin,
                        [
                            m
                            for m in live_matches
                            if _is_preexisting_unresolved_match(m, preexisting_unresolved)
                        ],
                        preexisting_unresolved,
                        deadline=boot_deadline,
                        sdk_root=primary_sdk_root,
                    )
                except _DeadlineExpired:
                    timed_out = True
                    failure_reason = (
                        f"Android AVD {clean_name!r} did not reach sys.boot_completed=1 "
                        f"within {self._boot_timeout:g}s"
                    )
                    break
                if pre_matches:
                    # The same pre-spawn unresolved emulator attachment just resolved to
                    # clean_name: terminate our redundant duplicate spawn without claiming
                    # ownership of the pre-existing AVD.
                    dup_proc = spawned_proc
                    spawned_proc = None
                    pre_serial = pre_matches[0].serial
                    dup_pid = getattr(dup_proc, "pid", None)
                    self._update_boot_transition(
                        boot_op_id,
                        prior_state="running",
                        attempted=False,
                        did_transition=False,
                        partial_boot=False,
                        cleanup_attempted=True,
                        cleanup_succeeded=False,
                        redundant_spawn_cleaned=False,
                        redundant_spawn_pid=dup_pid,
                        serial=pre_serial,
                    )
                    redundant_cleaned = _terminate_process_group(dup_proc)
                    if not redundant_cleaned:
                        pid_desc = f" (pid={dup_pid})" if dup_pid is not None else ""
                        fail_data: dict[str, Any] = {
                            "device_id": clean_name,
                            "serial": pre_serial,
                            "preexisting_serial": pre_serial,
                            "prior_state": "running",
                            "lifecycle_transition": "noop",
                            "partial_boot": False,
                            "did_transition": False,
                            "cleanup_attempted": True,
                            "cleanup_succeeded": False,
                            "redundant_spawn_cleaned": False,
                            "redundant_spawn_pid": dup_pid,
                            "log_path": str(log_path),
                        }
                        if len(pre_matches) > 1:
                            fail_data["serials"] = [m.serial for m in pre_matches]
                        return _finalize_boot_result(
                            DriverActionResult(
                                ok=False,
                                backend=self.backend,
                                node_id=self._node_id,
                                action="boot-device",
                                device=clean_name,
                                detail=(
                                    f"Pre-existing Android AVD {clean_name!r} ({pre_serial}) is "
                                    "already attached, but failed to reap redundant emulator "
                                    f"process{pid_desc}; inspect {log_path}"
                                ),
                                duration_ms=self._duration_ms(started),
                                data=fail_data,
                            )
                        )
                    self._update_boot_transition(
                        boot_op_id,
                        redundant_spawn_cleaned=True,
                        cleanup_succeeded=True,
                    )
                    return _finalize_boot_result(
                        self._handle_preexisting_boot_matches(
                            adb_bin,
                            boot_op_id=boot_op_id,
                            clean_name=clean_name,
                            matches=pre_matches,
                            wait_deadline=boot_deadline,
                            started=started,
                            primary_sdk_root=primary_sdk_root,
                            redundant_cleaned=True,
                        )
                    )
                if confirm_retryable:
                    rem_sleep = boot_deadline - time.monotonic()
                    if rem_sleep <= 0.0:
                        timed_out = True
                        failure_reason = (
                            f"Android AVD {clean_name!r} did not reach sys.boot_completed=1 "
                            f"within {self._boot_timeout:g}s"
                        )
                        break
                    time.sleep(min(self._poll_interval, rem_sleep))
                    continue

                new_matches = [
                    m
                    for m in live_matches
                    if not _is_preexisting_unresolved_match(m, preexisting_unresolved)
                ]
                if len(new_matches) > 1:
                    serials = ", ".join(m.serial for m in new_matches)
                    failure_reason = (
                        f"Ambiguous Android emulator serials attached for AVD {clean_name!r}: "
                        f"{serials}"
                    )
                    break

                if len(new_matches) == 1:
                    live_entry = new_matches[0]
                    matched_serial = live_entry.serial
                    matched_tid = live_entry.properties.get("transport_id")
                    self._update_boot_transition(boot_op_id, serial=matched_serial)
                    if live_entry.adb_state == "device":
                        try:
                            boot_done = self._is_boot_completed(
                                adb_bin,
                                matched_serial,
                                timeout=self._command_timeout,
                                deadline=boot_deadline,
                                sdk_root=primary_sdk_root,
                            )
                        except _DeadlineExpired:
                            timed_out = True
                            failure_reason = (
                                f"Android AVD {clean_name!r} did not reach sys.boot_completed=1 "
                                f"within {self._boot_timeout:g}s"
                            )
                            break
                        if boot_done:
                            try:
                                confirmed_avd = self._query_emulator_avd_name(
                                    adb_bin,
                                    matched_serial,
                                    timeout=self._command_timeout,
                                    deadline=boot_deadline,
                                    sdk_root=primary_sdk_root,
                                )
                                att_status, _att_tid = self._verify_serial_attachment(
                                    adb_bin,
                                    serial=matched_serial,
                                    expected_transport_id=matched_tid,
                                    deadline=boot_deadline,
                                    sdk_root=primary_sdk_root,
                                )
                            except _DeadlineExpired:
                                timed_out = True
                                failure_reason = (
                                    f"Android AVD {clean_name!r} did not reach "
                                    f"sys.boot_completed=1 within {self._boot_timeout:g}s"
                                )
                                break
                            if (
                                confirmed_avd == clean_name
                                and att_status == "matched"
                                and spawned_proc.poll() is None
                            ):
                                self._update_boot_transition(
                                    boot_op_id,
                                    prior_state="stopped",
                                    did_transition=True,
                                    partial_boot=False,
                                    serial=matched_serial,
                                    cleanup_attempted=False,
                                    cleanup_succeeded=None,
                                )
                                boot_data: dict[str, Any] = {
                                    "device_id": clean_name,
                                    "serial": matched_serial,
                                    "already_booted": False,
                                    "prior_state": "stopped",
                                    "lifecycle_transition": "started",
                                    "partial_boot": False,
                                    "did_transition": True,
                                    "gpu_mode": effective_gpu_mode,
                                    "quick_boot": quick_boot,
                                    "pid": spawned_proc.pid,
                                    "log_path": str(log_path),
                                }
                                if boot_sdk_root is not None:
                                    boot_data["sdk_root"] = str(boot_sdk_root)
                                detail_msg = f"Booted Android AVD {clean_name!r} ({matched_serial})"
                                return _finalize_boot_result(
                                    DriverActionResult(
                                        ok=True,
                                        backend=self.backend,
                                        node_id=self._node_id,
                                        action="boot-device",
                                        device=clean_name,
                                        detail=detail_msg,
                                        duration_ms=self._duration_ms(started),
                                        data=boot_data,
                                    )
                                )

                rem_sleep = boot_deadline - time.monotonic()
                if rem_sleep <= 0.0:
                    timed_out = True
                    failure_reason = (
                        f"Android AVD {clean_name!r} did not reach sys.boot_completed=1 "
                        f"within {self._boot_timeout:g}s"
                    )
                    break
                time.sleep(min(self._poll_interval, rem_sleep))

            cleanup_ok = _cleanup_spawned()
            return _finalize_boot_result(
                DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=clean_name,
                    detail=sanitize_detail(failure_reason or f"Failed to boot AVD {clean_name!r}"),
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "serial": matched_serial,
                        "prior_state": "stopped",
                        "lifecycle_transition": "partial_boot",
                        "partial_boot": True,
                        "did_transition": True,
                        "cleanup_attempted": True,
                        "cleanup_succeeded": cleanup_ok,
                        "timed_out": timed_out,
                        "gpu_mode": effective_gpu_mode,
                        "quick_boot": quick_boot,
                        "log_path": str(log_path),
                    },
                )
            )
        except (SimboxError, OSError) as exc:
            if spawned_proc is not None:
                cleanup_ok = _cleanup_spawned()
                return _finalize_boot_result(
                    DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=clean_name,
                        detail=sanitize_detail(str(exc)),
                        duration_ms=self._duration_ms(started),
                        data={
                            "device_id": clean_name,
                            "serial": matched_serial,
                            "error_type": type(exc).__name__,
                            "prior_state": prior_state,
                            "lifecycle_transition": "partial_boot",
                            "partial_boot": True,
                            "did_transition": True,
                            "cleanup_attempted": True,
                            "cleanup_succeeded": cleanup_ok,
                            "log_path": str(log_path) if log_path is not None else None,
                        },
                    )
                )
            self._update_boot_transition(
                boot_op_id,
                prior_state=prior_state,
                attempted=False,
                did_transition=False,
                partial_boot=False,
            )
            return _finalize_boot_result(
                DriverActionResult(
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
                        "lifecycle_transition": "noop",
                        "partial_boot": False,
                        "did_transition": False,
                    },
                )
            )
        except BaseException:
            if spawned_proc is not None:
                _cleanup_spawned()
            raise

    def stop_device(
        self,
        device_name: str,
        *,
        dry_run: bool = False,
        expected_serials: Collection[str] | None = None,
    ) -> DriverActionResult:
        """Stop an Android AVD via a bound emulator console connection and confirm exit.

        When ``expected_serials`` is provided (a collection of ADB serial strings, matched
        case-insensitively), shutdown is strictly bound to those verified serials:
        - If zero running emulators match ``device_name``, returns already-stopped (``ok=True``).
        - If any matched running emulator serial is absent from ``expected_serials`` (including
          when ``expected_serials`` is empty, or when a replacement emulator took over on another
          port), refuses to send ``emu kill`` and returns ``ok=False`` with
          ``data["action"] == "serial_mismatch"``.
        """
        clean_name = validate_driver_device_name(device_name)
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        allowed_serials = _validate_expected_serials(expected_serials)

        started = time.monotonic()
        if dry_run:
            dry_data: dict[str, Any] = {
                "dry_run": True,
                "device_id": clean_name,
                "lifecycle_transition": "noop",
                "prior_state": "unknown",
            }
            if allowed_serials is not None:
                dry_data["expected_serials"] = sorted(allowed_serials)
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="stop-device",
                device=clean_name,
                detail=f"Dry-run: would stop Android AVD {clean_name!r}",
                duration_ms=self._duration_ms(started),
                data=dry_data,
            )

        prior_state = "unknown"
        try:
            tools = self._discover_tools()
            primary_sdk_root = tools.sdk_roots[0] if tools.sdk_roots else None
            adb_bin = self._require_tool(
                tools.adb,
                "adb",
                hint="Install Android SDK platform-tools and set ANDROID_HOME or ANDROID_SDK_ROOT.",
            )

            by_avd, unresolved = self._resolve_avd_serial_map(adb_bin, sdk_root=primary_sdk_root)
            matches = by_avd.get(clean_name, [])
            if not matches:
                if unresolved:
                    details = ", ".join(f"{u.serial} ({u.adb_state})" for u in unresolved)
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="stop-device",
                        device=clean_name,
                        detail=(
                            f"Cannot verify Android AVD {clean_name!r} is stopped: ADB lists "
                            f"unresolved emulator serial(s) ({details}) whose AVD name could "
                            "not be queried"
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "device_id": clean_name,
                            "serial": None,
                            "unresolved_serials": [u.serial for u in unresolved],
                            "unverified": True,
                            "already_stopped": False,
                            "lifecycle_transition": "noop",
                            "prior_state": "unknown",
                        },
                    )
                return DriverActionResult(
                    ok=True,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=clean_name,
                    detail=f"Android AVD {clean_name!r} is already stopped",
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "serial": None,
                        "already_stopped": True,
                        "lifecycle_transition": "already_stopped",
                        "prior_state": "stopped",
                    },
                )

            if allowed_serials is not None:
                unexpected_serials = sorted(
                    {m.serial for m in matches if m.serial.lower() not in allowed_serials}
                )
                if unexpected_serials:
                    mismatch_prior = (
                        "running" if any(m.adb_state == "device" for m in matches) else "unknown"
                    )
                    expected_desc = ", ".join(sorted(allowed_serials)) or "(none)"
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="stop-device",
                        device=clean_name,
                        detail=(
                            f"Refusing to stop Android AVD {clean_name!r}: running serial(s) "
                            f"{', '.join(unexpected_serials)} do not match expected serial(s) "
                            f"{expected_desc}"
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "action": "serial_mismatch",
                            "device_id": clean_name,
                            "expected_serials": sorted(allowed_serials),
                            "unexpected_serials": unexpected_serials,
                            "lifecycle_transition": "noop",
                            "prior_state": mismatch_prior,
                        },
                    )

            if len(matches) > 1:
                serials = ", ".join(m.serial for m in matches)
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=clean_name,
                    detail=f"Ambiguous Android emulator serials for AVD {clean_name!r}: {serials}",
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "serials": [m.serial for m in matches],
                        "lifecycle_transition": "noop",
                        "prior_state": "unknown",
                    },
                )

            entry = matches[0]
            if entry.adb_state == "offline":
                prior_state = "offline"
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=clean_name,
                    detail=f"Android AVD {clean_name!r} ({entry.serial}) is offline",
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "serial": entry.serial,
                        "lifecycle_transition": "noop",
                        "prior_state": "offline",
                    },
                )
            if entry.adb_state in {"unauthorized", "authorizing"}:
                prior_state = "unauthorized"
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=clean_name,
                    detail=f"Android AVD {clean_name!r} ({entry.serial}) is unauthorized",
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "serial": entry.serial,
                        "lifecycle_transition": "noop",
                        "prior_state": "unauthorized",
                    },
                )
            if entry.adb_state != "device":
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=clean_name,
                    detail=(
                        f"Android AVD {clean_name!r} ({entry.serial}) is in unusable ADB state "
                        f"{entry.adb_state!r}"
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "serial": entry.serial,
                        "lifecycle_transition": "noop",
                        "prior_state": "unknown",
                    },
                )

            prior_state = "running"
            serial = entry.serial
            env_snapshot = self._build_env(sdk_root=primary_sdk_root)
            killed_ok, kill_status, console_avd, kill_err = _kill_bound_emulator_console(
                serial,
                clean_name,
                env=env_snapshot,
                timeout=min(self._command_timeout, self._stop_timeout),
            )
            if not killed_ok:
                fail_data: dict[str, Any] = {
                    "device_id": clean_name,
                    "serial": serial,
                    "lifecycle_transition": "noop",
                    "prior_state": prior_state,
                }
                if kill_status == "rebound":
                    fail_data["serial_rebound"] = True
                    fail_data["actual_avd"] = console_avd
                else:
                    fail_data["binding_failed"] = True
                    fail_data["kill_status"] = kill_status
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=clean_name,
                    detail=sanitize_detail(
                        kill_err or f"Failed bound emulator console shutdown for {clean_name!r}"
                    ),
                    duration_ms=self._duration_ms(started),
                    data=fail_data,
                )

            # Confirm disappearance from `adb devices -l` within stop_timeout.
            stopped_tid = entry.properties.get("transport_id")
            stop_deadline = time.monotonic() + self._stop_timeout
            while True:
                try:
                    attached = self._list_adb_devices(
                        adb_bin,
                        timeout=self._command_timeout,
                        deadline=stop_deadline,
                        sdk_root=primary_sdk_root,
                    )
                except _DeadlineExpired:
                    break
                same_instance_present = False
                for dev in attached:
                    if dev.serial != serial:
                        continue
                    cur_tid = dev.properties.get("transport_id")
                    if stopped_tid is not None and cur_tid is not None and cur_tid != stopped_tid:
                        continue
                    same_instance_present = True
                    break
                if not same_instance_present:
                    return DriverActionResult(
                        ok=True,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="stop-device",
                        device=clean_name,
                        detail=f"Stopped Android AVD {clean_name!r} ({serial})",
                        duration_ms=self._duration_ms(started),
                        data={
                            "device_id": clean_name,
                            "serial": serial,
                            "already_stopped": False,
                            "lifecycle_transition": "stopped",
                            "prior_state": prior_state,
                        },
                    )
                rem_sleep = stop_deadline - time.monotonic()
                if rem_sleep <= 0.0:
                    break
                time.sleep(min(self._poll_interval, rem_sleep))

            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="stop-device",
                device=clean_name,
                detail=(
                    f"Android AVD {clean_name!r} ({serial}) did not disappear from adb devices "
                    f"within {self._stop_timeout:g}s after bound console kill"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "serial": serial,
                    "timed_out": True,
                    "lifecycle_transition": "noop",
                    "prior_state": prior_state,
                },
            )
        except (SimboxError, OSError) as exc:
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
                    "error_type": type(exc).__name__,
                    "lifecycle_transition": "noop",
                    "prior_state": prior_state,
                },
            )

    def install_app(
        self,
        device_name: str,
        app_path: Path,
        *,
        timeout: float = 120.0,
    ) -> DriverActionResult:
        """Install a regular ``.apk`` file onto a verified running Android AVD."""
        clean_name = validate_driver_device_name(device_name)
        clean_timeout = validate_positive_timeout(
            timeout, "timeout", max_value=_MAX_TIMEOUT_SECONDS, error_cls=FabricError
        )
        resolved_apk = _validate_apk_path(app_path)

        started = time.monotonic()
        try:
            tools = self._discover_tools()
            primary_sdk_root = tools.sdk_roots[0] if tools.sdk_roots else None
            adb_bin = self._require_tool(
                tools.adb,
                "adb",
                hint="Install Android SDK platform-tools and set ANDROID_HOME or ANDROID_SDK_ROOT.",
            )
            serial = self._resolve_verified_running_serial(
                adb_bin, clean_name, sdk_root=primary_sdk_root
            )
            proc = self._run_cmd(
                [str(adb_bin), "-s", serial, "install", "-r", "--", str(resolved_apk)],
                timeout=clean_timeout,
                sdk_root=primary_sdk_root,
            )
            combined = "\n".join(
                part for part in (proc.stdout.strip(), proc.stderr.strip()) if part
            ).strip()
            clean_out = sanitize_detail(combined)
            has_success = "Success" in combined
            has_failure = "Failure [" in combined or "failure [" in combined.lower()
            if proc.returncode != 0 or not has_success or has_failure:
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="install-app",
                    device=clean_name,
                    detail=(
                        f"Failed to install {resolved_apk.name} on Android AVD {clean_name!r} "
                        f"({serial}) (exit {proc.returncode})"
                        + (f": {clean_out}" if clean_out else "")
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "serial": serial,
                        "app_path": str(resolved_apk),
                        "exit_code": proc.returncode,
                        "output": clean_out,
                    },
                )

            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="install-app",
                device=clean_name,
                detail=f"Installed {resolved_apk.name} on Android AVD {clean_name!r} ({serial})",
                duration_ms=self._duration_ms(started),
                artifacts=(str(resolved_apk),),
                data={
                    "device_id": clean_name,
                    "serial": serial,
                    "app_path": str(resolved_apk),
                    "output": clean_out,
                },
            )
        except (SimboxError, OSError) as exc:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="install-app",
                device=clean_name,
                detail=sanitize_detail(str(exc)),
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "app_path": str(resolved_apk),
                    "error_type": type(exc).__name__,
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
        """Launch a validated Android package or ``pkg/activity`` component."""
        clean_name = validate_driver_device_name(device_name)
        clean_target, is_component = validate_android_launch_target(bundle_id)
        clean_args = validate_driver_launch_args(args)
        clean_timeout = validate_positive_timeout(
            timeout, "timeout", max_value=_MAX_TIMEOUT_SECONDS, error_cls=FabricError
        )
        if clean_args:
            raise FabricError(
                "Android driver does not support forwarding arbitrary launch arguments yet",
                hint="Omit args or pass an explicit '<package>/<activity>' component in bundle_id.",
            )

        started = time.monotonic()
        try:
            tools = self._discover_tools()
            primary_sdk_root = tools.sdk_roots[0] if tools.sdk_roots else None
            adb_bin = self._require_tool(
                tools.adb,
                "adb",
                hint="Install Android SDK platform-tools and set ANDROID_HOME or ANDROID_SDK_ROOT.",
            )
            serial = self._resolve_verified_running_serial(
                adb_bin, clean_name, sdk_root=primary_sdk_root
            )
            if is_component:
                # Quote only when '$' is present (inner-class activities) so remote sh cannot
                # expand variables while preserving clean unquoted argv for ordinary components.
                shell_component = shlex.quote(clean_target) if "$" in clean_target else clean_target
                cmd = [
                    str(adb_bin),
                    "-s",
                    serial,
                    "shell",
                    "am",
                    "start",
                    "-W",
                    "-n",
                    shell_component,
                ]
            else:
                cmd = [
                    str(adb_bin),
                    "-s",
                    serial,
                    "shell",
                    "monkey",
                    "-p",
                    clean_target,
                    "-c",
                    "android.intent.category.LAUNCHER",
                    "1",
                ]

            proc = self._run_cmd(cmd, timeout=clean_timeout, sdk_root=primary_sdk_root)
            combined = "\n".join(
                part for part in (proc.stdout.strip(), proc.stderr.strip()) if part
            ).strip()
            clean_out = sanitize_detail(combined)
            failure_line = _detect_launch_failure(proc.stdout, proc.stderr)
            if proc.returncode != 0 or failure_line is not None:
                reason = failure_line or clean_out or f"exit {proc.returncode}"
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="launch-app",
                    device=clean_name,
                    detail=(
                        f"Failed to launch {clean_target!r} on Android AVD {clean_name!r} "
                        f"({serial}): {reason}"
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "serial": serial,
                        "bundle_id": clean_target,
                        "exit_code": proc.returncode,
                        "output": clean_out,
                    },
                )

            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="launch-app",
                device=clean_name,
                detail=f"Launched {clean_target!r} on Android AVD {clean_name!r} ({serial})",
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "serial": serial,
                    "bundle_id": clean_target,
                    "args": [],
                    "output": clean_out,
                },
            )
        except (SimboxError, OSError) as exc:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="launch-app",
                device=clean_name,
                detail=sanitize_detail(str(exc)),
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "bundle_id": clean_target,
                    "error_type": type(exc).__name__,
                },
            )

    def screenshot(
        self,
        device_name: str,
        output_path: Path,
        *,
        timeout: float = 30.0,
    ) -> DriverActionResult:
        """Capture a raw binary PNG via ``adb -s <serial> exec-out screencap -p``."""
        clean_name = validate_driver_device_name(device_name)
        clean_out = validate_driver_path(output_path, "output_path")
        clean_timeout = validate_positive_timeout(
            timeout, "timeout", max_value=_MAX_TIMEOUT_SECONDS, error_cls=FabricError
        )
        if os.path.lexists(clean_out) and (clean_out.is_symlink() or clean_out.is_dir()):
            raise FabricError(
                f"Refusing to overwrite symlink or directory at output_path: {clean_out}",
                hint="Pass a regular file path for output_path.",
            )

        started = time.monotonic()
        try:
            tools = self._discover_tools()
            primary_sdk_root = tools.sdk_roots[0] if tools.sdk_roots else None
            adb_bin = self._require_tool(
                tools.adb,
                "adb",
                hint="Install Android SDK platform-tools and set ANDROID_HOME or ANDROID_SDK_ROOT.",
            )
            serial = self._resolve_verified_running_serial(
                adb_bin, clean_name, sdk_root=primary_sdk_root
            )
            env = self._build_env(sdk_root=primary_sdk_root)
            try:
                rc, png_bytes, stderr_text, exceeded = _capture_binary_stdout_bounded(
                    [str(adb_bin), "-s", serial, "exec-out", "screencap", "-p"],
                    env=env,
                    timeout=clean_timeout,
                    max_stdout_bytes=MAX_PNG_FILE_BYTES,
                )
            except subprocess.TimeoutExpired as exc:
                raise FabricError(
                    f"Android screenshot capture timed out after {clean_timeout:g}s "
                    f"on AVD {clean_name!r} ({serial})",
                    hint="Verify the emulator is responsive or increase screenshot timeout.",
                ) from exc

            if exceeded:
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="screenshot",
                    device=clean_name,
                    detail=(
                        f"Screenshot output from Android AVD {clean_name!r} ({serial}) exceeded "
                        f"maximum limit ({MAX_PNG_FILE_BYTES} bytes)"
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "serial": serial,
                        "output_path": str(clean_out),
                        "size_exceeded": True,
                    },
                )

            if rc != 0:
                detail = sanitize_detail(stderr_text)
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="screenshot",
                    device=clean_name,
                    detail=(
                        f"adb -s {serial} exec-out screencap -p failed (exit {rc})"
                        + (f": {detail}" if detail else "")
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "serial": serial,
                        "output_path": str(clean_out),
                        "exit_code": rc,
                    },
                )

            parsed_png, png_err = parse_and_validate_png_bytes(png_bytes)
            if parsed_png is None:
                reason = sanitize_single_line(str(png_err.get("reason", "invalid_png")))
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="screenshot",
                    device=clean_name,
                    detail=(
                        f"Invalid PNG screenshot captured from Android AVD {clean_name!r} "
                        f"({serial}): {reason}"
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "serial": serial,
                        "output_path": str(clean_out),
                        "png_error": reason,
                    },
                )

            atomic_write_bytes(clean_out, png_bytes)
            fsync_dir(clean_out.parent)
            saved_str = str(clean_out)
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="screenshot",
                device=clean_name,
                detail=(
                    f"Captured {parsed_png.width}x{parsed_png.height} PNG screenshot to {saved_str}"
                ),
                duration_ms=self._duration_ms(started),
                artifacts=(saved_str,),
                data={
                    "device_id": clean_name,
                    "serial": serial,
                    "output_path": saved_str,
                    "width": parsed_png.width,
                    "height": parsed_png.height,
                    "file_size": parsed_png.file_size,
                },
            )
        except (SimboxError, OSError) as exc:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="screenshot",
                device=clean_name,
                detail=sanitize_detail(str(exc)),
                duration_ms=self._duration_ms(started),
                data={
                    "device_id": clean_name,
                    "output_path": str(clean_out),
                    "error_type": type(exc).__name__,
                },
            )


__all__ = [
    "ANDROID_SUPPORTED_PLATFORMS",
    "ANDROID_SUPPORTED_STEPS",
    "VALID_ANDROID_GPU_MODES",
    "AndroidDriver",
    "AndroidSystemImage",
    "validate_android_launch_target",
]

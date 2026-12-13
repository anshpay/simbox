"""Android Emulator execution driver implementing SimboxDriver."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import inspect
import math
import os
import re
import selectors
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from simbox._png import parse_and_validate_png_bytes
from simbox.core.fs import (
    MAX_PNG_FILE_BYTES,
    atomic_write_bytes,
    fsync_dir,
    read_bounded_regular_bytes,
)
from simbox.core.host import HostVulkanGpuProbe, probe_host_vulkan_gpu
from simbox.core.subproc import c_locale_env
from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
    is_executable_file,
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
_ANDROID_API_NUM_RE = re.compile(r"^android-([0-9]{1,4})(?:$|[-_.])", re.ASCII | re.IGNORECASE)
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
_PRESET_SEP_RE = re.compile(r"[\s_-]+")
_ASCII_INT_RE = re.compile(r"^[+-]?[0-9]{1,10}\Z", re.ASCII)
_MONKEY_ARG_ECHO_RE = re.compile(r"^[ \t]*(?:bash arg:|arg:|args:|data=)", re.ASCII)
_SYSTEM_IMAGE_PAYLOAD_FILES: tuple[str, ...] = (
    "system.img",
    "kernel-ranchu",
    "kernel-ranchu-64",
    "kernel-qemu",
    "ramdisk.img",
    "build.prop",
)
_AVD_DUPLICATE_MARKERS: tuple[str, ...] = (
    "already exists",
    "use --force",
    "duplicate",
)
_AVD_CREATE_LOCK_FILENAME = "avd-create.lock"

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


@dataclass(frozen=True)
class _AvdDiskMetadata:
    runtime: str | None = None
    package_id: str | None = None
    device_name: str | None = None
    has_config_ini: bool = False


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


def _extract_api_level(runtime_token: str) -> int | None:
    match = _ANDROID_API_NUM_RE.match(runtime_token)
    if match is None:
        return None
    return int(match.group(1))


def _normalize_android_runtime_request(raw: str) -> str | None:
    """Normalize Android runtime selectors via shared ``normalize_android_api_level``."""
    cleaned = raw.strip()
    if not cleaned:
        return None
    api_level = normalize_android_api_level(cleaned, allow_bare_number=True)
    if api_level is not None:
        return f"android-{api_level}"
    if _ANDROID_RUNTIME_RE.match(cleaned):
        return cleaned.lower()
    return None


def _is_regular_non_symlink_file(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _is_complete_system_image_dir(abi_dir: Path) -> bool:
    """Verify an ABI dir contains ``source.properties`` plus at least one real image payload."""
    if not _is_regular_non_symlink_file(abi_dir / "source.properties"):
        return False
    return any(
        _is_regular_non_symlink_file(abi_dir / marker) for marker in _SYSTEM_IMAGE_PAYLOAD_FILES
    )


def _paths_same_dir(a: Path, b: Path) -> bool:
    try:
        return a.resolve() == b.resolve()
    except (OSError, RuntimeError):
        return a == b


def _find_avdmanager_in_sdk_root(root: Path) -> Path | None:
    """Locate ``avdmanager`` inside a single Android SDK root."""
    latest_cand = root / "cmdline-tools" / "latest" / "bin" / "avdmanager"
    if is_executable_file(latest_cand):
        return latest_cand
    cmdline_dir = root / "cmdline-tools"
    if os.path.lexists(cmdline_dir) and not cmdline_dir.is_symlink() and cmdline_dir.is_dir():
        try:
            entries = sorted(os.scandir(cmdline_dir), key=lambda e: e.name, reverse=True)
        except OSError:
            entries = []
        for entry in entries[:_MAX_CMDLINE_TOOLS_VERSIONS]:
            if entry.name == "latest" or not _SAFE_SDK_SEG_RE.match(entry.name):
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


def _scan_system_images(
    sdk_roots: Sequence[Path],
    *,
    deadline: float | None = None,
) -> list[AndroidSystemImage]:
    """Scan ``<sdk_root>/system-images/android-<api>/<tag>/<abi>`` with bounded traversal."""
    images: list[AndroidSystemImage] = []
    seen_pkgs: set[str] = set()
    visited = 0

    for root in sdk_roots:
        _check_deadline(deadline)
        sys_img_root = root / "system-images"
        if (
            not os.path.lexists(sys_img_root)
            or sys_img_root.is_symlink()
            or not sys_img_root.is_dir()
        ):
            continue
        try:
            api_entries = sorted(os.scandir(sys_img_root), key=lambda e: e.name)
        except OSError:
            continue
        for api_entry in api_entries:
            _check_deadline(deadline)
            visited += 1
            if visited > _MAX_SYSTEM_IMAGE_SCAN_ENTRIES:
                break
            api_name = api_entry.name
            if not _ANDROID_RUNTIME_RE.match(api_name):
                continue
            try:
                if not api_entry.is_dir(follow_symlinks=False):
                    continue
                tag_entries = sorted(os.scandir(api_entry.path), key=lambda e: e.name)
            except OSError:
                continue
            for tag_entry in tag_entries:
                _check_deadline(deadline)
                visited += 1
                if visited > _MAX_SYSTEM_IMAGE_SCAN_ENTRIES:
                    break
                tag_name = tag_entry.name
                if not _SAFE_SDK_SEG_RE.match(tag_name):
                    continue
                try:
                    if not tag_entry.is_dir(follow_symlinks=False):
                        continue
                    abi_entries = sorted(os.scandir(tag_entry.path), key=lambda e: e.name)
                except OSError:
                    continue
                for abi_entry in abi_entries:
                    _check_deadline(deadline)
                    visited += 1
                    if visited > _MAX_SYSTEM_IMAGE_SCAN_ENTRIES:
                        break
                    abi_name = abi_entry.name
                    if not _SAFE_SDK_SEG_RE.match(abi_name):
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
                    if not _SYSTEM_IMAGE_PKG_RE.match(pkg_id) or pkg_id in seen_pkgs:
                        continue
                    seen_pkgs.add(pkg_id)
                    images.append(
                        AndroidSystemImage(
                            package_id=pkg_id,
                            runtime=api_name,
                            api_level=_extract_api_level(api_name),
                            tag=tag_name,
                            abi=abi_name,
                            path=abi_path,
                            sdk_root=root,
                        )
                    )
            if visited > _MAX_SYSTEM_IMAGE_SCAN_ENTRIES:
                break
        if visited > _MAX_SYSTEM_IMAGE_SCAN_ENTRIES:
            break

    images.sort(
        key=lambda img: (
            -(img.api_level if img.api_level is not None else -1),
            _TAG_PRIORITY.get(img.tag.lower(), 99),
            img.runtime,
            img.tag,
            img.abi,
        )
    )
    return images


def _preferred_abis_for_host(host_arch: str) -> tuple[str, ...]:
    lower = host_arch.strip().lower()
    if lower in _APPLE_SILICON_ARCHES:
        return ("arm64-v8a", "x86_64", "armeabi-v7a", "x86")
    if lower in _X86_64_ARCHES:
        return ("x86_64", "x86", "arm64-v8a", "armeabi-v7a")
    return ("x86_64", "arm64-v8a", "x86", "armeabi-v7a")


def _select_system_image(
    images: Sequence[AndroidSystemImage],
    *,
    requested_runtime: str | None,
    host_arch: str,
) -> AndroidSystemImage | None:
    """Select the best installed system image honoring ``requested_runtime`` and host ABI."""
    if not images:
        return None
    if requested_runtime is not None:
        req_stripped = requested_runtime.strip()
        req_lower = req_stripped.lower()
        normalized_rt = _normalize_android_runtime_request(req_stripped)
        candidates = [
            img
            for img in images
            if img.package_id.lower() == req_lower
            or (normalized_rt is not None and img.runtime.lower() == normalized_rt)
        ]
    else:
        candidates = list(images)

    if not candidates:
        return None

    abi_order = _preferred_abis_for_host(host_arch)

    def _sort_key(img: AndroidSystemImage) -> tuple[int, int, int, str]:
        abi_lower = img.abi.lower()
        abi_rank = abi_order.index(abi_lower) if abi_lower in abi_order else len(abi_order)
        api_rank = -(img.api_level if img.api_level is not None else -1)
        tag_rank = _TAG_PRIORITY.get(img.tag.lower(), 99)
        return (abi_rank, api_rank, tag_rank, img.package_id)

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


def _read_avd_metadata_from_disk(
    avd_name: str,
    *,
    env: Mapping[str, str],
) -> _AvdDiskMetadata:
    """Read an existing AVD's runtime, system-image package, and hardware profile from INI files."""
    runtime: str | None = None
    package_id: str | None = None
    device_name: str | None = None
    has_config_ini = False

    for avd_home in _avd_home_dirs(env):
        if not os.path.lexists(avd_home) or avd_home.is_symlink() or not avd_home.is_dir():
            continue
        candidates = (
            (avd_home / f"{avd_name}.ini", False),
            (avd_home / f"{avd_name}.avd" / "config.ini", True),
        )
        for ini_path, is_config in candidates:
            if not os.path.lexists(ini_path) or ini_path.is_symlink():
                continue
            try:
                raw = read_bounded_regular_bytes(
                    ini_path, _MAX_INI_FILE_BYTES, follow_symlinks=False
                ).decode("utf-8", errors="replace")
            except OSError:
                continue
            if is_config:
                has_config_ini = True
            for line in raw.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or "=" not in stripped:
                    continue
                key, val = stripped.split("=", 1)
                key_l = key.strip().lower()
                val_s = val.strip()
                if key_l == "target" and _ANDROID_RUNTIME_RE.match(val_s) and runtime is None:
                    runtime = val_s.lower()
                elif key_l.startswith("image.sysdir"):
                    pkg_match = _SYSDIR_PKG_RE.search(val_s)
                    if pkg_match is not None:
                        api_s, tag_s, abi_s = pkg_match.groups()
                        if runtime is None:
                            runtime = api_s.lower()
                        if package_id is None:
                            package_id = f"system-images;{api_s};{tag_s};{abi_s}"
                    else:
                        sys_match = _SYSDIR_RUNTIME_RE.search(val_s)
                        if sys_match is not None and runtime is None:
                            runtime = sys_match.group(1).lower()
                elif key_l == "hw.device.name" and val_s and device_name is None:
                    device_name = sanitize_single_line(val_s, max_len=128) or None
        if runtime is not None or has_config_ini:
            break

    return _AvdDiskMetadata(
        runtime=runtime,
        package_id=package_id,
        device_name=device_name,
        has_config_ini=has_config_ini,
    )


def _read_avd_runtime_from_disk(avd_name: str, *, env: Mapping[str, str]) -> str | None:
    """Read an existing AVD's target ``android-<api>`` runtime from its local INI metadata."""
    return _read_avd_metadata_from_disk(avd_name, env=env).runtime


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
            self._last_boot_transition = dict(value) if value is not None else None

    def _reset_boot_transition(self, device: object) -> None:
        with self._boot_transition_lock:
            self._last_boot_transition = {
                "device": device,
                "prior_state": "unknown",
                "did_transition": False,
                "attempted": False,
                "partial_boot": False,
                "cleanup_attempted": False,
                "cleanup_succeeded": None,
                "serial": None,
            }

    def _update_boot_transition(self, **updates: Any) -> None:
        with self._boot_transition_lock:
            if self._last_boot_transition is None:
                self._last_boot_transition = {}
            self._last_boot_transition.update(updates)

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
                if "ANDROID_HOME" not in extra and not os.environ.get("ANDROID_HOME"):
                    extra["ANDROID_HOME"] = sdk_str
                if "ANDROID_SDK_ROOT" not in extra and not os.environ.get("ANDROID_SDK_ROOT"):
                    extra["ANDROID_SDK_ROOT"] = sdk_str
        return c_locale_env(extra=extra or None)

    def _configured_sdk_roots(self, env: Mapping[str, str]) -> list[Path]:
        roots: list[Path] = []
        seen: set[str] = set()

        def _add(candidate: Path | None) -> None:
            if candidate is None:
                return
            try:
                key = str(candidate.resolve()) if candidate.exists() else str(candidate)
            except (OSError, RuntimeError):
                key = str(candidate)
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
                with contextlib.suppress(OSError):
                    if os_default.is_dir():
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

        # Infer non-generic SDK root from discovered tools if not already listed.
        all_roots = list(sdk_roots)
        seen_keys: set[str] = set()
        for r in all_roots:
            try:
                seen_keys.add(str(r.resolve()) if r.exists() else str(r))
            except (OSError, RuntimeError):
                seen_keys.add(str(r))

        for tool_bin, expected_parent in (
            (emulator_bin, "emulator"),
            (adb_bin, "platform-tools"),
        ):
            if tool_bin is None:
                continue
            if tool_bin.parent.name != expected_parent:
                continue
            inferred = tool_bin.parent.parent
            if is_generic_system_root(inferred):
                continue
            try:
                key = str(inferred.resolve()) if inferred.exists() else str(inferred)
            except (OSError, RuntimeError):
                key = str(inferred)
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

            all_system_images = _scan_system_images(tools.sdk_roots, deadline=clean_deadline)
            _check_deadline(clean_deadline)
            creatable_images = [
                img
                for img in all_system_images
                if self._resolve_avdmanager_for_sdk_root(tools, img.sdk_root) is not None
            ]

            # Collect strictly Android runtimes (e.g. android-35, android-34) from creatable
            # complete system images and existing AVD metadata, deduplicated newest first.
            runtime_set: set[str] = set()
            for img in creatable_images:
                if _ANDROID_RUNTIME_RE.match(img.runtime):
                    runtime_set.add(img.runtime.lower())
            env_snapshot = self._build_env(sdk_root=primary_sdk_root)
            for avd in avds:
                _check_deadline(clean_deadline)
                avd_rt = _read_avd_runtime_from_disk(avd, env=env_snapshot)
                if avd_rt is not None and _ANDROID_RUNTIME_RE.match(avd_rt):
                    runtime_set.add(avd_rt.lower())

            def _runtime_sort_key(tok: str) -> tuple[int, str]:
                api_num = _extract_api_level(tok)
                return (-(api_num if api_num is not None else -1), tok)

            supported_runtimes = tuple(sorted(runtime_set, key=_runtime_sort_key))

            has_inventory = bool(avds) or bool(creatable_images)
            if not has_inventory:
                degraded = True
                if not avds and not all_system_images:
                    warnings.append(
                        "No existing Android AVDs or complete Android SDK system images found; "
                        "install a system image with sdkmanager or create an AVD."
                    )
                elif not avds and not creatable_images:
                    warnings.append(
                        "No existing Android AVDs found and avdmanager is unavailable for the "
                        "SDK root containing installed system images."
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
        serial: str | None,
        prior_state: str,
        started: float,
        require_verified: bool,
    ) -> DriverActionResult | None:
        """Verify an existing AVD's runtime and hardware preset against ``spec``."""
        if spec.runtime is not None:
            req_stripped = spec.runtime.strip()
            req_lower = req_stripped.lower()
            is_pkg_req = req_lower.startswith("system-images;")
            if is_pkg_req:
                if meta.package_id is not None:
                    rt_matches = meta.package_id.lower() == req_lower
                elif require_verified or meta.has_config_ini:
                    rt_matches = False
                else:
                    rt_matches = True
                actual_rt_desc = meta.package_id or meta.runtime
            else:
                req_norm = _normalize_android_runtime_request(req_stripped)
                if meta.runtime is not None:
                    rt_matches = req_norm is not None and meta.runtime.lower() == req_norm
                elif require_verified:
                    rt_matches = False
                else:
                    rt_matches = True
                actual_rt_desc = meta.runtime

            if not rt_matches:
                detail_actual = (
                    f"targets runtime {actual_rt_desc!r}"
                    if actual_rt_desc is not None
                    else "has no verifiable runtime metadata"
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
            elif meta.has_config_ini or require_verified:
                preset_matches = False
            else:
                preset_matches = True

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

            with _avd_create_lock(self.paths.home):
                existing_avds = self._list_avds(emulator_bin, sdk_root=primary_sdk_root)
                if clean_name in existing_avds:
                    prior_state, serial = self._probe_existing_avd_state(
                        tools.adb,
                        clean_name,
                        sdk_root=primary_sdk_root,
                    )
                    env_snapshot = self._build_env(sdk_root=primary_sdk_root)
                    meta = _read_avd_metadata_from_disk(clean_name, env=env_snapshot)
                    conflict = self._verify_existing_avd_matches_spec(
                        spec=spec,
                        clean_name=clean_name,
                        clean_preset=clean_preset,
                        meta=meta,
                        serial=serial,
                        prior_state=prior_state,
                        started=started,
                        require_verified=False,
                    )
                    if conflict is not None:
                        return conflict

                    return DriverActionResult(
                        ok=True,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="ensure-device",
                        device=clean_name,
                        detail=f"Android AVD {clean_name!r} already exists (state={prior_state})",
                        duration_ms=self._duration_ms(started),
                        data={
                            "created": False,
                            "device_id": clean_name,
                            "serial": serial,
                            "preset": meta.device_name or clean_preset,
                            "lifecycle_transition": "noop",
                            "prior_state": prior_state,
                            "state": prior_state,
                        },
                    )

                prior_state = "absent"
                all_images = _scan_system_images(tools.sdk_roots)
                creatable_images = [
                    img
                    for img in all_images
                    if self._resolve_avdmanager_for_sdk_root(tools, img.sdk_root) is not None
                ]
                if not creatable_images and tools.avdmanager is None:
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
                    host_arch=normalize_host_arch(),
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
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="ensure-device",
                        device=clean_name,
                        detail=(
                            f"No creatable Android SDK system image{req_desc} found "
                            f"(creatable: {installed_desc}). Install a complete system image "
                            "and cmdline-tools in the same SDK root via sdkmanager first."
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "created": False,
                            "device_id": clean_name,
                            "runtime": spec.runtime,
                            "installed_packages": [img.package_id for img in creatable_images],
                            "lifecycle_transition": "noop",
                            "prior_state": "absent",
                            "state": "absent",
                        },
                    )

                avdmanager_bin = self._require_tool(
                    self._resolve_avdmanager_for_sdk_root(tools, selected.sdk_root),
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
                        env_selected = self._build_env(
                            sdk_root=selected.sdk_root, force_sdk_root=True
                        )
                        race_meta = _read_avd_metadata_from_disk(clean_name, env=env_selected)
                        race_conflict = self._verify_existing_avd_matches_spec(
                            spec=spec,
                            clean_name=clean_name,
                            clean_preset=clean_preset,
                            meta=race_meta,
                            serial=race_serial,
                            prior_state=race_prior_state,
                            started=started,
                            require_verified=True,
                        )
                        if race_conflict is not None:
                            return race_conflict
                        if clean_name in race_avds:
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
        self._reset_boot_transition(device_name)
        clean_name = validate_driver_device_name(device_name)
        self._update_boot_transition(device=clean_name)
        clean_preset = validate_driver_preset(preset) if preset is not None else None
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        if not isinstance(quick_boot, bool):
            raise FabricError(f"quick_boot must be a bool, got {type(quick_boot).__name__}")
        clean_gpu_mode = _validate_android_gpu_mode(gpu_mode) if gpu_mode is not None else None

        started = time.monotonic()
        if dry_run:
            self.last_boot_transition = None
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
                },
            )

        prior_state = "unknown"
        spawned_proc: subprocess.Popen[bytes] | None = None
        matched_serial: str | None = None
        log_path: Path | None = None

        def _cleanup_spawned() -> bool:
            self._update_boot_transition(
                did_transition=True,
                partial_boot=True,
                cleanup_attempted=True,
                cleanup_succeeded=False,
            )
            cleaned = True
            if spawned_proc is not None:
                cleaned = _terminate_process_group(spawned_proc)
            self._update_boot_transition(cleanup_succeeded=cleaned)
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

            # 1. Inspect live attached emulator serials first and snapshot ALL pre-existing
            # emulator-* serials (resolved AND unresolved) before any spawn.
            by_avd, unresolved = self._resolve_avd_serial_map(adb_bin, sdk_root=primary_sdk_root)
            preexisting_emulator_serials: frozenset[str] = frozenset(
                {e.serial for entries in by_avd.values() for e in entries}
                | {u.serial for u in unresolved}
            )

            def _handle_preexisting_matches(
                matches: list[_AdbDevice],
                wait_deadline: float,
                *,
                redundant_cleaned: bool | None = None,
            ) -> DriverActionResult:
                if len(matches) > 1:
                    serials = ", ".join(m.serial for m in matches)
                    self._update_boot_transition(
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
                if pre_entry.adb_state == "offline":
                    self._update_boot_transition(
                        prior_state="offline",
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
                        detail=f"Android AVD {clean_name!r} ({pre_entry.serial}) is offline",
                        duration_ms=self._duration_ms(started),
                        data={
                            "device_id": clean_name,
                            "serial": pre_entry.serial,
                            "prior_state": "offline",
                            "lifecycle_transition": "noop",
                            "partial_boot": False,
                            "did_transition": False,
                        },
                    )
                if pre_entry.adb_state in {"unauthorized", "authorizing"}:
                    self._update_boot_transition(
                        prior_state="unauthorized",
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
                        detail=f"Android AVD {clean_name!r} ({pre_entry.serial}) is unauthorized",
                        duration_ms=self._duration_ms(started),
                        data={
                            "device_id": clean_name,
                            "serial": pre_entry.serial,
                            "prior_state": "unauthorized",
                            "lifecycle_transition": "noop",
                            "partial_boot": False,
                            "did_transition": False,
                        },
                    )
                if pre_entry.adb_state != "device":
                    self._update_boot_transition(
                        prior_state="unknown",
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
                        detail=(
                            f"Android AVD {clean_name!r} ({pre_entry.serial}) is in unusable "
                            f"ADB state {pre_entry.adb_state!r}"
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "device_id": clean_name,
                            "serial": pre_entry.serial,
                            "prior_state": "unknown",
                            "lifecycle_transition": "noop",
                            "partial_boot": False,
                            "did_transition": False,
                        },
                    )

                self._update_boot_transition(
                    prior_state="running",
                    did_transition=False,
                    attempted=False,
                    partial_boot=False,
                    cleanup_attempted=redundant_cleaned is not None,
                    cleanup_succeeded=redundant_cleaned,
                    serial=pre_entry.serial,
                )
                while True:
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
                                f"Android AVD {clean_name!r} ({pre_entry.serial}) "
                                "is already running"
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

            existing_matches = by_avd.get(clean_name, [])
            if existing_matches:
                return _handle_preexisting_matches(
                    existing_matches,
                    time.monotonic() + self._boot_timeout,
                )

            # 2. Verify AVD exists before launching.
            avds = self._list_avds(emulator_bin, sdk_root=primary_sdk_root)
            if clean_name not in avds:
                prior_state = "absent"
                self._update_boot_transition(
                    prior_state="absent",
                    did_transition=False,
                    attempted=False,
                    partial_boot=False,
                )
                return DriverActionResult(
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

            prior_state = "stopped"
            self._update_boot_transition(prior_state="stopped")

            # 3. Prepare detached launch command and private 0o700/0o600 log file.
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

            env = self._build_env(sdk_root=primary_sdk_root)
            log_fd = _open_private_log_fd(log_path)
            try:
                self._update_boot_transition(attempted=True)
                spawned_proc = subprocess.Popen(
                    launch_cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=log_fd,
                    stderr=log_fd,
                    env=env,
                    start_new_session=True,
                )
                self._update_boot_transition(did_transition=True)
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
                    # whether one of them now resolves to clean_name (the duplicate spawn exited
                    # because the AVD was already running).
                    if preexisting_emulator_serials and time.monotonic() < boot_deadline:
                        try:
                            post_by_avd, _ = self._resolve_avd_serial_map(
                                adb_bin,
                                timeout=self._command_timeout,
                                deadline=boot_deadline,
                                sdk_root=primary_sdk_root,
                            )
                        except (FabricError, _DeadlineExpired):
                            post_by_avd = {}
                        pre_post_matches = [
                            m
                            for m in post_by_avd.get(clean_name, [])
                            if m.serial in preexisting_emulator_serials
                        ]
                        if pre_post_matches:
                            spawned_proc = None
                            return _handle_preexisting_matches(
                                pre_post_matches,
                                boot_deadline,
                                redundant_cleaned=True,
                            )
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
                    live_by_avd, _ = self._resolve_avd_serial_map(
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
                    live_by_avd = {}

                live_matches = live_by_avd.get(clean_name, [])
                pre_matches = [m for m in live_matches if m.serial in preexisting_emulator_serials]
                if pre_matches:
                    # A serial that already existed prior to our spawn just resolved to clean_name:
                    # terminate our redundant duplicate emulator and preserve external ownership.
                    redundant_cleaned = _terminate_process_group(spawned_proc)
                    spawned_proc = None
                    return _handle_preexisting_matches(
                        pre_matches,
                        boot_deadline,
                        redundant_cleaned=redundant_cleaned,
                    )

                new_matches = [
                    m for m in live_matches if m.serial not in preexisting_emulator_serials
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
                    self._update_boot_transition(serial=matched_serial)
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
                            self._update_boot_transition(
                                prior_state="stopped",
                                did_transition=True,
                                partial_boot=False,
                                serial=matched_serial,
                                cleanup_attempted=False,
                                cleanup_succeeded=None,
                            )
                            return DriverActionResult(
                                ok=True,
                                backend=self.backend,
                                node_id=self._node_id,
                                action="boot-device",
                                device=clean_name,
                                detail=f"Booted Android AVD {clean_name!r} ({matched_serial})",
                                duration_ms=self._duration_ms(started),
                                data={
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
                                },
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
            return DriverActionResult(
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
        except (SimboxError, OSError) as exc:
            if spawned_proc is not None:
                cleanup_ok = _cleanup_spawned()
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
            self._update_boot_transition(
                prior_state=prior_state,
                did_transition=False,
                partial_boot=False,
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
                    "lifecycle_transition": "noop",
                    "partial_boot": False,
                    "did_transition": False,
                },
            )
        except BaseException:
            if spawned_proc is not None:
                _cleanup_spawned()
            raise

    def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
        """Stop an Android AVD via ``adb -s <serial> emu kill`` and confirm disappearance."""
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
                detail=f"Dry-run: would stop Android AVD {clean_name!r}",
                duration_ms=self._duration_ms(started),
                data={
                    "dry_run": True,
                    "device_id": clean_name,
                    "lifecycle_transition": "noop",
                    "prior_state": "unknown",
                },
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
            kill_proc = self._run_cmd(
                [str(adb_bin), "-s", serial, "emu", "kill"],
                timeout=min(self._command_timeout, self._stop_timeout),
                sdk_root=primary_sdk_root,
            )
            if kill_proc.returncode != 0:
                detail = sanitize_detail(kill_proc.stderr or kill_proc.stdout)
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=clean_name,
                    detail=(
                        f"adb -s {serial} emu kill failed (exit {kill_proc.returncode})"
                        + (f": {detail}" if detail else "")
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "device_id": clean_name,
                        "serial": serial,
                        "exit_code": kill_proc.returncode,
                        "lifecycle_transition": "noop",
                        "prior_state": prior_state,
                    },
                )

            # Confirm disappearance from `adb devices -l` within stop_timeout.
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
                if not any(d.serial == serial for d in attached):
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
                    f"within {self._stop_timeout:g}s after 'emu kill'"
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

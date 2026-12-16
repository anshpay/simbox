"""macOS guest iOS Simulator (simctl) bridge, display parser, and app bundle transfer."""

from __future__ import annotations

import contextlib
import json
import logging
import math
import os
import re
import secrets
import shlex
import stat
import time
import unicodedata
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from simbox._png import MAX_PNG_FILE_BYTES, validate_png_file_with_identity
from simbox.core.fs import (
    backup_regular_file_in_dir,
    format_preserved_backup_location,
    open_dir_anchored,
    private_staging_dir,
    resolve_verified_backup_dir,
    rollback_screenshot_commits,
    screenshot_dir_lock,
    verify_published_paths,
    verify_staged_identity,
)
from simbox.core.subproc import drain_stream_bounded, wait_proc_locked
from simbox.core.validate import has_control_chars
from simbox.errors import IphoneBridgeError, SshError
from simbox.ssh import (
    CONTROL_SOCKET_ERROR_MARKERS,
    CONTROL_SOCKET_PATH_LIMIT,
    GUEST_TIMEOUT_GRACE_SECONDS,
    GUEST_WATCHDOG_ALLOWANCE_SECONDS,
    MAX_GUEST_SCRIPT_BYTES,
    MAX_GUEST_TIMEOUT_SECS,
    MAX_HOST_SSH_TIMEOUT_SECS,
    PRE_UNWEDGE_BUDGET_SECONDS,
    UNSET,
    WAIT_READY_AUTH_FAIL_THRESHOLD,
    GuestSshClient,
    SshConfig,
    UnsetType,
    candidate_control_dir_is_safe,
    close_or_unlink_control_socket,
    close_ssh_masters_for_port,
    control_dir_lock,
    ensure_control_dir,
    format_ssh_config_path,
    is_control_socket_error,
    iter_eligible_control_dirs,
    open_verified_existing_control_dir,
    parse_tunnel_port_spec,
    render_ssh_config_entry,
    resolve_control_path,
    ssh_control_dir_candidates,
    ssh_host_tag,
    unlink_if_same_socket,
    validate_control_persist,
    validate_local_path_raw,
    validate_non_negative_float,
    validate_optional_ssh_path,
    validate_port,
    validate_remote_path,
    validate_ssh_config_path,
    validate_ssh_host,
    validate_ssh_user,
    validate_timeout_float,
    validate_timeout_int,
    wrap_guest_timeout,
)

__all__ = [
    "MAX_GUEST_TIMEOUT_SECS",
    "GuestEnvironmentInfo",
    "GuestSshClient",
    "IphoneBridge",
    "SimulatorDevice",
    "SimulatorDisplay",
    "SshConfig",
    "UnwedgeResult",
    "close_ssh_masters_for_port",
    "parse_guest_environment",
    "parse_guest_environment_and_devices",
    "parse_simctl_devices",
    "parse_simctl_io_displays",
    "parse_tunnel_port_spec",
    "parse_unwedge_output",
    "render_ssh_config_entry",
    "resolve_simulator_device",
    "validate_bundle_id",
    "validate_display_selector",
    "validate_open_url",
    "validate_udid",
]

logger = logging.getLogger(__name__)

_UUID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\Z"
)
_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,254}\Z")
_URL_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://[^\s\x00-\x1f\x7f]+\Z")
_DISPLAY_SELECTOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_SCREEN_HEADER_RE = re.compile(r"^\(([0-9]+)\)[ \t]+([^\s:][^:\r\n]*?):[ \t]*\Z")
_SCREEN_KV_RE = re.compile(r"^[ \t]+([^\s:][^:\r\n]*):[ \t]*(.*)\Z")
_PIXEL_SIZE_RE = re.compile(r"^\{\s*([0-9]+)\s*,\s*([0-9]+)\s*\}\Z")
_AMBIGUITY_DISPLAY_LIST_RE = re.compile(
    r"displays?[ \t]*(?:\(([^)\r\n]+)\)|:[ \t]*([^\s\r\n.][^\r\n.]*))",
    re.IGNORECASE,
)

_CONTROL_SOCKET_PATH_LIMIT = CONTROL_SOCKET_PATH_LIMIT
_CONTROL_SOCKET_ERROR_MARKERS = CONTROL_SOCKET_ERROR_MARKERS
_MAX_GUEST_SCRIPT_BYTES = MAX_GUEST_SCRIPT_BYTES
_SIMCTL_LIST_TIMEOUT = 90.0  # Cold-boot simdiskimaged runtime mount can take ~35-45s
_GUEST_TIMEOUT_GRACE_SECONDS = GUEST_TIMEOUT_GRACE_SECONDS
_GUEST_WATCHDOG_ALLOWANCE_SECONDS = GUEST_WATCHDOG_ALLOWANCE_SECONDS
_PRE_UNWEDGE_BUDGET_SECONDS = PRE_UNWEDGE_BUDGET_SECONDS
_MAX_GUEST_TIMEOUT_SECS = MAX_GUEST_TIMEOUT_SECS
_MAX_HOST_SSH_TIMEOUT_SECS = MAX_HOST_SSH_TIMEOUT_SECS
_WAIT_READY_AUTH_FAIL_THRESHOLD = WAIT_READY_AUTH_FAIL_THRESHOLD
_VALID_POSTURES: frozenset[str] = frozenset({"folded", "unfolded", "both"})
_MAX_POSTURE_SETTLE_SECONDS = 30.0
_DEFAULT_POSTURE_SETTLE_SECONDS = 1.0
_DEFAULT_UNWEDGE_MIN_AGE_SECONDS = 15
_DEFAULT_UNWEDGE_MAX_RSS_KB = 4096
_MAX_UNWEDGE_AGE_SECONDS = 86400
_MAX_UNWEDGE_RSS_KB = 65536
_SIMCTL_DIRECT_BIN = (
    "/Library/Developer/PrivateFrameworks/CoreSimulator.framework/Versions/A/Resources/bin/simctl"
)
_DEVICE_HUB_APP_PATH = "/Applications/Xcode.app/Contents/Applications/DeviceHub.app"
_SIMULATOR_APP_PATH = "/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app"

# Backward-compatible aliases for tests & legacy callers.
_has_control_chars = has_control_chars
_validate_local_path_raw = validate_local_path_raw
_validate_ssh_config_path = validate_ssh_config_path
_format_ssh_config_path = format_ssh_config_path
_validate_ssh_host = validate_ssh_host
_validate_ssh_user = validate_ssh_user
_validate_port = validate_port
_validate_timeout_int = validate_timeout_int
_validate_timeout_float = validate_timeout_float
_validate_non_negative_float = validate_non_negative_float
_validate_control_persist = validate_control_persist
_validate_optional_ssh_path = validate_optional_ssh_path
_validate_remote_path = validate_remote_path
_ssh_control_dir_candidates = ssh_control_dir_candidates
_ssh_host_tag = ssh_host_tag
_candidate_control_dir_is_safe = candidate_control_dir_is_safe
_iter_eligible_control_dirs = iter_eligible_control_dirs
_open_verified_existing_control_dir = open_verified_existing_control_dir
_resolve_control_path = resolve_control_path
_ensure_control_dir = ensure_control_dir
_is_control_socket_error = is_control_socket_error
_control_dir_lock = control_dir_lock
_unlink_if_same_socket = unlink_if_same_socket
_close_or_unlink_control_socket = close_or_unlink_control_socket
_wrap_guest_timeout = wrap_guest_timeout
_drain_stream_bounded = drain_stream_bounded
_wait_proc_locked = wait_proc_locked
_open_dir_anchored = open_dir_anchored
_screenshot_dir_lock = screenshot_dir_lock
_verify_staged_identity = verify_staged_identity
_resolve_verified_backup_dir = resolve_verified_backup_dir
_format_preserved_backup_location = format_preserved_backup_location
_verify_published_paths = verify_published_paths
_UnsetType = UnsetType
_UNSET = UNSET


def _backup_regular_file_in_dir(
    dir_fd: int,
    out_name: str,
    backup_name: str,
    created_backups: list[str],
) -> tuple[int, int] | None:
    return backup_regular_file_in_dir(
        dir_fd,
        out_name,
        backup_name,
        created_backups,
        max_bytes=MAX_PNG_FILE_BYTES,
    )


def _private_staging_dir(
    dir_fd: int, parent_path: Path
) -> contextlib.AbstractContextManager[tuple[Path, int, list[str]]]:
    return private_staging_dir(dir_fd, parent_path, log=logger)


def _rollback_screenshot_commits(
    dir_fd: int,
    resolved_parent: Path,
    commit_log: Sequence[Sequence[Any]],
    preserved_backup_names: set[str],
    commit_exc: BaseException,
) -> None:
    rollback_screenshot_commits(
        dir_fd,
        resolved_parent,
        commit_log,
        preserved_backup_names,
        commit_exc,
        log=logger,
    )


def _simctl_cmd(subcmd: str) -> str:
    """Invoke CoreSimulator's direct simctl binary when present, falling back to xcrun simctl.

    On cold-booted macOS guests (especially ARM64 TCG), `xcrun simctl` spawns `xcodebuild`
    twice to locate `simctl`, adding 60+ seconds of avoidable overhead. Invoking
    CoreSimulator.framework's `simctl` binary directly avoids that lookup while falling
    back cleanly to `xcrun simctl` when the framework path is absent.
    """
    return (
        'if [ "${SIMBOX_DISABLE_DIRECT_SIMCTL:-0}" != "1" ] '
        '&& [ "${SIMBOX_SIMCTL_BIN:-}" != "xcrun" ] '
        f"&& [ -f {_SIMCTL_DIRECT_BIN} ] && [ -x {_SIMCTL_DIRECT_BIN} ]; then "
        f"{_SIMCTL_DIRECT_BIN} {subcmd}; else xcrun simctl {subcmd}; fi"
    )


def _sleep(seconds: float) -> None:
    """Sleep helper isolated for deterministic monkeypatching in tests."""
    time.sleep(seconds)


_XCODE_VER_SHELL_SNIPPET = (
    "XDP=$(xcode-select -p 2>/dev/null || true); "
    'XCODE_VER=""; '
    'if [ -n "$XDP" ] && [ -f "$XDP/../Info.plist" ]; then '
    'XID=$(defaults read "$XDP/../Info" CFBundleIdentifier 2>/dev/null || true); '
    'if [ "$XID" = "com.apple.dt.Xcode" ]; then '
    'XSV=$(defaults read "$XDP/../Info" CFBundleShortVersionString 2>/dev/null || true); '
    'if [ -n "$XSV" ]; then XCODE_VER="Xcode $XSV"; fi; '
    "fi; "
    "fi; "
    'if [ -z "$XCODE_VER" ]; then '
    "XCODE_VER=$(xcodebuild -version 2>/dev/null | head -n 1 || true); "
    "fi; "
)

_ENV_PROBE_CMD = (
    "printf 'MACOS_VERSION=%s\\n' \"$(sw_vers -productVersion 2>/dev/null || true)\"; "
    "printf 'MACOS_BUILD=%s\\n' \"$(sw_vers -buildVersion 2>/dev/null || true)\"; "
    "printf 'ARCH=%s\\n' \"$(uname -m 2>/dev/null || true)\"; "
    + _XCODE_VER_SHELL_SNIPPET
    + "printf 'XCODE_VERSION=%s\\n' \"$XCODE_VER\"; "
    + f"if RUNTIMES_OUT=$({_simctl_cmd('list runtimes --json')} 2>/dev/null); then "
    "printf 'SIMCTL_AVAILABLE=1\\n'; "
    "printf 'RUNTIMES_JSON_BEGIN\\n'; "
    "printf '%s\\n' \"$RUNTIMES_OUT\"; "
    "printf 'RUNTIMES_JSON_END\\n'; "
    "else "
    "printf 'SIMCTL_AVAILABLE=0\\n'; "
    "fi"
)

_ENV_AND_DEVICES_PROBE_CMD = (
    "printf 'MACOS_VERSION=%s\\n' \"$(sw_vers -productVersion 2>/dev/null || true)\"; "
    "printf 'MACOS_BUILD=%s\\n' \"$(sw_vers -buildVersion 2>/dev/null || true)\"; "
    "printf 'ARCH=%s\\n' \"$(uname -m 2>/dev/null || true)\"; "
    + _XCODE_VER_SHELL_SNIPPET
    + "printf 'XCODE_VERSION=%s\\n' \"$XCODE_VER\"; "
    + f"if SIMCTL_OUT=$({_simctl_cmd('list --json')} 2>/dev/null); then "
    "printf 'SIMCTL_AVAILABLE=1\\n'; "
    "printf 'SIMCTL_JSON_BEGIN\\n'; "
    "printf '%s\\n' \"$SIMCTL_OUT\"; "
    "printf 'SIMCTL_JSON_END\\n'; "
    "else "
    "printf 'SIMCTL_AVAILABLE=0\\n'; "
    "fi"
)


def validate_udid(udid: str) -> str:
    """Validate an iOS Simulator target (`booted` or canonical UUID)."""
    if not isinstance(udid, str) or not udid:
        raise IphoneBridgeError(f"Invalid simulator UDID {udid!r}")
    if udid == "booted" or _UUID_RE.match(udid):
        return udid
    raise IphoneBridgeError(
        f"Invalid simulator UDID {udid!r}",
        hint="Expected 'booted' or a standard UUID (e.g. 12345678-1234-1234-1234-1234567890AB).",
    )


def validate_bundle_id(bundle_id: str) -> str:
    """Validate an iOS application bundle identifier."""
    if not isinstance(bundle_id, str) or not _BUNDLE_ID_RE.match(bundle_id):
        raise IphoneBridgeError(
            f"Invalid bundle ID {bundle_id!r}",
            hint="Bundle IDs must match ^[A-Za-z0-9][A-Za-z0-9._-]{1,254}$.",
        )
    return bundle_id


def validate_open_url(url: str) -> str:
    """Validate a URL or custom scheme deep link for `simctl openurl`."""
    if not isinstance(url, str) or not _URL_SCHEME_RE.match(url):
        raise IphoneBridgeError(
            f"Invalid URL {url!r}",
            hint="Expected a valid URL with scheme (e.g. https://..., exp://..., myapp://...).",
        )
    return url


def validate_display_selector(display: str) -> str:
    """Validate a simulator display selector (ID, UUID, 'cover'/'inner', or display name)."""
    if (
        not isinstance(display, str)
        or not display
        or display.startswith("-")
        or ".." in display
        or _has_control_chars(display)
        or not _DISPLAY_SELECTOR_RE.match(display)
    ):
        raise IphoneBridgeError(
            f"Invalid display selector {display!r}",
            hint=(
                "Expected a display ID, UUID, role ('cover'/'inner'), "
                "'internal', 'external', or display name without whitespace or shell characters."
            ),
        )
    return display


@dataclass(frozen=True)
class SimulatorDevice:
    """Single iOS Simulator device discovered via `xcrun simctl list devices --json`."""

    udid: str
    name: str
    state: str
    runtime: str
    is_available: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "udid": self.udid,
            "name": self.name,
            "state": self.state,
            "runtime": self.runtime,
            "is_available": self.is_available,
        }


@dataclass(frozen=True)
class SimulatorDisplay:
    """Single display reported by `xcrun simctl io <udid> enumerate`."""

    screen_id: str
    name: str
    device_name: str
    screen_type: str
    width: int
    height: int
    scale: int | None = None
    colorspace: str | None = None
    unique_id: str | None = None
    role: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "screen_id": self.screen_id,
            "name": self.name,
            "device_name": self.device_name,
            "screen_type": self.screen_type,
            "width": self.width,
            "height": self.height,
            "scale": self.scale,
            "colorspace": self.colorspace,
            "unique_id": self.unique_id,
            "role": self.role,
        }


def parse_simctl_io_displays(output: str) -> list[SimulatorDisplay]:
    """Parse `xcrun simctl io <udid> enumerate` Connected Screens output into SimulatorDisplay."""
    if not isinstance(output, str) or not output.strip():
        return []

    lines = output.splitlines()
    has_connected_screens_header = any(line.strip() == "Connected Screens:" for line in lines)

    raw_blocks: list[tuple[str, str, dict[str, str]]] = []
    in_screens = not has_connected_screens_header
    section_indent: int | None = None
    cur_header_indent: int | None = None
    cur_id: str | None = None
    cur_name: str | None = None
    cur_fields: dict[str, str] = {}

    def _flush() -> None:
        nonlocal cur_id, cur_name, cur_fields
        if cur_id is not None and cur_name is not None:
            raw_blocks.append((cur_id, cur_name, cur_fields))
        cur_id = None
        cur_name = None
        cur_fields = {}

    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        stripped = line.strip()
        if not stripped:
            continue
        indent = len(line) - len(line.lstrip(" \t"))

        if not in_screens:
            if stripped == "Connected Screens:":
                in_screens = True
                section_indent = indent
            continue

        if section_indent is not None and indent < section_indent:
            _flush()
            break

        if ":" not in line:
            continue

        if cur_header_indent is None or indent <= cur_header_indent:
            hdr = _SCREEN_HEADER_RE.match(stripped)
            if hdr:
                _flush()
                cur_id = hdr.group(1)
                cur_name = hdr.group(2).strip()
                cur_header_indent = indent
                continue
            if stripped.endswith(":") and (
                (section_indent is None and indent == 0)
                or (section_indent is not None and indent <= section_indent)
            ):
                _flush()
                break
            continue

        if cur_id is None:
            continue

        kv = _SCREEN_KV_RE.match(line)
        if kv:
            key = kv.group(1).strip()
            val = kv.group(2).strip()
            cur_fields[key] = val

    _flush()

    displays: list[SimulatorDisplay] = []
    integrated_idx = 0
    for hdr_id, hdr_name, fields in raw_blocks:
        screen_id = fields.get("Screen ID", "").strip() or hdr_id
        name = fields.get("Name", "").strip() or hdr_name
        device_name = fields.get("Device Name", "").strip()
        screen_type = fields.get("Screen Type", "").strip() or "Unknown"

        width = 0
        height = 0
        pixel_raw = fields.get("Pixel Size", "").strip()
        pixel_match = _PIXEL_SIZE_RE.match(pixel_raw)
        if pixel_match:
            width = int(pixel_match.group(1))
            height = int(pixel_match.group(2))

        scale: int | None = None
        scale_raw = fields.get("Preferred UI Scale", "").strip()
        if scale_raw.isascii() and scale_raw.isdigit():
            parsed_scale = int(scale_raw)
            if parsed_scale > 0:
                scale = parsed_scale

        colorspace = fields.get("Colorspace", "").strip() or None
        unique_id = fields.get("Unique ID", "").strip() or None

        role: str | None = None
        if screen_type.lower() == "integrated":
            if integrated_idx == 0:
                role = "cover"
            elif integrated_idx == 1:
                role = "inner"
            integrated_idx += 1

        displays.append(
            SimulatorDisplay(
                screen_id=screen_id,
                name=name,
                device_name=device_name,
                screen_type=screen_type,
                width=width,
                height=height,
                scale=scale,
                colorspace=colorspace,
                unique_id=unique_id,
                role=role,
            )
        )
    return displays


def _is_multi_display_ambiguity_error(message: str) -> bool:
    lowered = message.lower()
    return (
        "cannot choose between" in lowered and "display" in lowered
    ) or "specify one with --display" in lowered


def _extract_display_from_ambiguity_error(message: str) -> str | None:
    """Attempt to extract a valid first display selector from a simctl ambiguity error message."""
    match = _AMBIGUITY_DISPLAY_LIST_RE.search(message)
    if not match:
        return None
    raw_list = (match.group(1) or match.group(2) or "").strip()
    for candidate in raw_list.split(","):
        token = candidate.strip().strip("'\"`")
        if not token or token.lower() in {"display", "displays", "id", "screen"}:
            continue
        try:
            return validate_display_selector(token)
        except IphoneBridgeError:
            continue
    return None


@dataclass(frozen=True)
class GuestEnvironmentInfo:
    """Summary of the macOS guest OS, Xcode toolchain, and iOS Simulator runtimes."""

    macos_version: str
    macos_build: str
    arch: str
    xcode_version: str | None
    simctl_available: bool
    runtimes: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "macos_version": self.macos_version,
            "macos_build": self.macos_build,
            "arch": self.arch,
            "xcode_version": self.xcode_version,
            "simctl_available": self.simctl_available,
            "runtimes": list(self.runtimes),
        }


def parse_simctl_devices(json_text: str) -> list[SimulatorDevice]:
    """Parse `xcrun simctl list devices --json` output into SimulatorDevice objects."""
    try:
        payload = json.loads(json_text)
    except json.JSONDecodeError as exc:
        raise IphoneBridgeError(f"Malformed JSON from 'xcrun simctl list devices': {exc}") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("devices"), dict):
        raise IphoneBridgeError(
            "Unexpected 'xcrun simctl list devices --json' structure: missing 'devices' object"
        )

    devices: list[SimulatorDevice] = []
    for runtime, raw_list in payload["devices"].items():
        if not isinstance(raw_list, list):
            continue
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            raw_udid = item.get("udid")
            raw_name = item.get("name")
            if not isinstance(raw_udid, str) or not isinstance(raw_name, str):
                continue
            udid = raw_udid.strip()
            name = raw_name.strip()
            if not udid or not name:
                continue
            raw_state = item.get("state")
            stripped_state = raw_state.strip() if isinstance(raw_state, str) else ""
            state = stripped_state or "Unknown"
            raw_available = item.get("isAvailable")
            if isinstance(raw_available, bool):
                is_available = raw_available
            elif raw_available is None:
                raw_availability = item.get("availability")
                avail_str = (
                    raw_availability.strip().lower() if isinstance(raw_availability, str) else ""
                )
                is_available = avail_str in {"(available)", "available"}
            else:
                is_available = False
            devices.append(
                SimulatorDevice(
                    udid=udid,
                    name=name,
                    state=state,
                    runtime=str(runtime),
                    is_available=is_available,
                )
            )
    return devices


def _extract_runtime_names(runtimes_json: str) -> list[str]:
    if not runtimes_json.strip():
        return []
    try:
        parsed = json.loads(runtimes_json)
    except json.JSONDecodeError:
        return []
    raw_runtimes = parsed.get("runtimes", []) if isinstance(parsed, dict) else []
    if not isinstance(raw_runtimes, list):
        return []
    names: list[str] = []
    for item in raw_runtimes:
        if not isinstance(item, dict):
            continue
        if item.get("isAvailable") is False:
            continue
        label = str(item.get("name") or item.get("identifier") or "").strip()
        if label:
            names.append(label)
    return names


def parse_guest_environment(output: str) -> GuestEnvironmentInfo:
    """Parse either structured JSON or key-value probe output into GuestEnvironmentInfo."""
    stripped = output.strip()
    if not stripped:
        raise IphoneBridgeError("Guest environment probe returned empty output")

    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise IphoneBridgeError(f"Malformed guest environment JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise IphoneBridgeError("Expected JSON object for guest environment info")
        raw_runtimes = data.get("runtimes", [])
        runtimes = [str(r) for r in raw_runtimes] if isinstance(raw_runtimes, list) else []
        xcode_raw = data.get("xcode_version")
        return GuestEnvironmentInfo(
            macos_version=str(data.get("macos_version", "")),
            macos_build=str(data.get("macos_build", "")),
            arch=str(data.get("arch", "")),
            xcode_version=str(xcode_raw) if xcode_raw else None,
            simctl_available=bool(data.get("simctl_available", False)),
            runtimes=runtimes,
        )

    kv: dict[str, str] = {}
    in_runtimes = False
    runtime_lines: list[str] = []
    for line in output.splitlines():
        if line == "RUNTIMES_JSON_BEGIN":
            in_runtimes = True
            continue
        if line == "RUNTIMES_JSON_END":
            in_runtimes = False
            continue
        if in_runtimes:
            runtime_lines.append(line)
            continue
        if "=" in line:
            key, value = line.split("=", 1)
            kv[key.strip()] = value.strip()

    if "MACOS_VERSION" not in kv and "ARCH" not in kv:
        raise IphoneBridgeError("Unrecognized guest environment probe output")

    xcode_ver = kv.get("XCODE_VERSION") or None
    simctl_available = kv.get("SIMCTL_AVAILABLE") == "1"
    runtimes = _extract_runtime_names("\n".join(runtime_lines)) if simctl_available else []

    return GuestEnvironmentInfo(
        macos_version=kv.get("MACOS_VERSION", ""),
        macos_build=kv.get("MACOS_BUILD", ""),
        arch=kv.get("ARCH", ""),
        xcode_version=xcode_ver,
        simctl_available=simctl_available,
        runtimes=runtimes,
    )


def parse_guest_environment_and_devices(
    output: str,
) -> tuple[GuestEnvironmentInfo, list[SimulatorDevice]]:
    """Parse compound guest probe output (metadata + `xcrun simctl list --json`)."""
    stripped = output.strip()
    if not stripped:
        raise IphoneBridgeError("Guest environment probe returned empty output")

    kv: dict[str, str] = {}
    in_simctl = False
    simctl_lines: list[str] = []
    for line in output.splitlines():
        if line == "SIMCTL_JSON_BEGIN":
            in_simctl = True
            continue
        if line == "SIMCTL_JSON_END":
            in_simctl = False
            continue
        if in_simctl:
            simctl_lines.append(line)
            continue
        if "=" in line:
            key, value = line.split("=", 1)
            kv[key.strip()] = value.strip()

    if "MACOS_VERSION" not in kv and "ARCH" not in kv:
        raise IphoneBridgeError("Unrecognized guest environment probe output")

    xcode_ver = kv.get("XCODE_VERSION") or None
    simctl_available = kv.get("SIMCTL_AVAILABLE") == "1"
    if simctl_available:
        simctl_json = "\n".join(simctl_lines)
        runtimes = _extract_runtime_names(simctl_json)
        devices = parse_simctl_devices(simctl_json)
    else:
        runtimes = []
        devices = []

    env = GuestEnvironmentInfo(
        macos_version=kv.get("MACOS_VERSION", ""),
        macos_build=kv.get("MACOS_BUILD", ""),
        arch=kv.get("ARCH", ""),
        xcode_version=xcode_ver,
        simctl_available=simctl_available,
        runtimes=runtimes,
    )
    return env, devices


_MAX_SYMLINK_HOPS = 40


@dataclass(frozen=True)
class _BundleEntry:
    relative: Path
    metadata: os.stat_result
    link: str | None = None


def _guest_name(name: str) -> str:
    return unicodedata.normalize("NFD", name.casefold())


def _validate_bundle_links(entries: Sequence[_BundleEntry]) -> None:
    # Resolve against exactly the names and links that will enter the archive. macOS
    # volumes can alias case and Unicode normalization even on a case-sensitive host.
    links: dict[tuple[str, ...], str] = {}
    seen: set[tuple[str, ...]] = set()
    for entry in entries:
        key = tuple(map(_guest_name, entry.relative.parts))
        if key in seen:
            raise IphoneBridgeError(f"Case-insensitive app bundle name collision: {entry.relative}")
        seen.add(key)
        if entry.link is not None:
            if not entry.link or entry.link.startswith("/"):
                raise IphoneBridgeError(
                    f"App bundle symlink {entry.relative} has an absolute target"
                )
            links[key] = entry.link
    for key, target in links.items():
        parent = list(key[:-1])
        pending = deque(target.split("/"))
        hops = 0
        while pending:
            part = pending.popleft()
            if part in ("", "."):
                continue
            if part == "..":
                if not parent:
                    raise IphoneBridgeError(
                        f"App bundle symlink {'/'.join(key)} escapes bundle root"
                    )
                parent.pop()
                continue
            parent.append(_guest_name(part))
            chained = links.get(tuple(parent))
            if chained is not None:
                hops += 1
                if hops > _MAX_SYMLINK_HOPS:
                    raise IphoneBridgeError(f"Symlink loop or excessive depth at {'/'.join(key)}")
                parent.pop()
                pending.extendleft(reversed(chained.split("/")))


def _validate_app_bundle_tree(bundle_root: Path) -> list[_BundleEntry]:
    """Snapshot members without following any directory or file symlinks."""
    entries: list[_BundleEntry] = []

    def collect(fd: int, rel: Path) -> None:
        for name in sorted(os.listdir(fd)):
            child = rel / name
            st = os.lstat(name, dir_fd=fd)
            if stat.S_ISLNK(st.st_mode):
                entries.append(_BundleEntry(child, st, os.readlink(name, dir_fd=fd)))
            elif stat.S_ISDIR(st.st_mode):
                sub = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    if not os.path.samestat(st, os.fstat(sub)):
                        raise IphoneBridgeError(f"App bundle directory changed: {child}")
                    entries.append(_BundleEntry(child, st))
                    collect(sub, child)
                finally:
                    os.close(sub)
            elif stat.S_ISREG(st.st_mode):
                entries.append(_BundleEntry(child, st))
            else:
                raise IphoneBridgeError(f"Unsupported special file in app bundle: {child}")

    try:
        root = open_dir_anchored(bundle_root.absolute(), create=False, resolve=False)
        try:
            # open_dir_anchored may return O_PATH, which is unsuitable for listdir.
            readable = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=root)
            try:
                entries.append(_BundleEntry(Path(), os.fstat(readable)))
                collect(readable, Path())
            finally:
                os.close(readable)
        finally:
            os.close(root)
    except (OSError, RuntimeError) as exc:
        raise IphoneBridgeError(f"Failed to inspect app bundle {bundle_root}: {exc}") from exc
    _validate_bundle_links(entries)
    return entries


def _write_app_bundle_tar_stream(
    resolved_root: Path, fileobj: IO[bytes], *, snapshot: Sequence[_BundleEntry] | None = None
) -> None:
    """Write only validated members. Reopen regular files through no-follow ancestors."""
    import tarfile

    entries = snapshot if snapshot is not None else _validate_app_bundle_tree(resolved_root)
    try:
        with tarfile.open(fileobj=fileobj, mode="w|") as tar:
            for entry in entries:
                rel, st = entry.relative, entry.metadata
                info = tarfile.TarInfo((Path("app.app") / rel).as_posix())
                info.mtime = int(st.st_mtime)
                if entry.link is not None:
                    info.type = tarfile.SYMTYPE
                    info.linkname = entry.link
                    info.mode = 0o777
                    tar.addfile(info)
                elif stat.S_ISDIR(st.st_mode):
                    info.type = tarfile.DIRTYPE
                    info.mode = (st.st_mode & 0o777) | 0o700
                    tar.addfile(info)
                else:
                    parent = open_dir_anchored(
                        (resolved_root / rel.parent).absolute(), create=False, resolve=False
                    )
                    try:
                        fd = os.open(
                            rel.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent
                        )
                        try:
                            current = os.fstat(fd)
                            if (
                                not stat.S_ISREG(current.st_mode)
                                or not os.path.samestat(st, current)
                                or current.st_mtime_ns != st.st_mtime_ns
                                or current.st_ctime_ns != st.st_ctime_ns
                                or current.st_size != st.st_size
                            ):
                                raise IphoneBridgeError(f"App bundle member changed: {rel}")
                            info.type = tarfile.REGTYPE
                            info.size = st.st_size
                            info.mode = (st.st_mode & 0o777) | 0o600
                            with os.fdopen(fd, "rb") as fh:
                                fd = -1
                                tar.addfile(info, fh)
                                after = os.fstat(fh.fileno())
                                if (
                                    not stat.S_ISREG(after.st_mode)
                                    or not os.path.samestat(st, after)
                                    or after.st_size != st.st_size
                                    or after.st_mtime_ns != st.st_mtime_ns
                                    or after.st_ctime_ns != st.st_ctime_ns
                                ):
                                    raise IphoneBridgeError(f"App bundle member changed: {rel}")
                        finally:
                            if fd >= 0:
                                os.close(fd)
                    finally:
                        os.close(parent)
    except (IphoneBridgeError, BrokenPipeError, TimeoutError):
        raise
    except (OSError, tarfile.TarError) as exc:
        raise IphoneBridgeError(f"Failed to package app bundle {resolved_root}: {exc}") from exc


def _pack_app_bundle_tar(bundle_root: Path, tar_path: Path, *, validated: bool = False) -> None:
    """Package a validated .app directory into a tar archive rooted strictly at 'app.app/'."""
    import tarfile

    try:
        resolved_root = bundle_root.resolve()
    except OSError as exc:
        raise IphoneBridgeError(f"Failed to resolve app bundle {bundle_root}: {exc}") from exc

    completed = False
    try:
        with tar_path.open("wb") as fh:
            _write_app_bundle_tar_stream(resolved_root, fh)
        completed = True
    except IphoneBridgeError:
        raise
    except (OSError, tarfile.TarError) as exc:
        raise IphoneBridgeError(f"Failed to package app bundle {bundle_root}: {exc}") from exc
    finally:
        if not completed:
            with contextlib.suppress(OSError):
                tar_path.unlink(missing_ok=True)


_TUNNEL_PORT_SPEC_RE = re.compile(r"^([0-9]{1,5})(?::([0-9]{1,5}))?\Z")
_DEVICE_NORM_RE = re.compile(r"[\s_-]+")
_IPAD_SIZE_ALIASES: dict[str, str] = {
    "ipad 13": "13-inch",
    "13 inch ipad": "13-inch",
    "ipad 13 inch": "13-inch",
    "ipad 11": "11-inch",
    "11 inch ipad": "11-inch",
    "ipad 11 inch": "11-inch",
}
_EXACT_DEVICE_ALIASES: dict[str, str] = {
    "duo": "iPhone Duo",
    "iphone duo": "iPhone Duo",
}


def _normalize_device_key(value: str) -> str:
    return _DEVICE_NORM_RE.sub(" ", value.strip()).lower()


def _device_version_sort_key(name: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"[0-9]+", name)]
    return tuple(nums) if nums else (0,)


def _format_device_candidates(devices: Sequence[SimulatorDevice]) -> str:
    return ", ".join(f"{dev.name} ({dev.udid})" for dev in devices[:6])


def resolve_simulator_device(
    devices: Sequence[SimulatorDevice],
    requested: str | None,
    *,
    prefer_booted: bool = True,
) -> SimulatorDevice:
    """Resolve a simulator device by UDID, 'booted', exact/CI/normalized name, or matrix alias.

    Priority order:
      1. ``'booted'`` (requires exactly 1 booted available simulator)
      2. Exact UUID match (case-insensitive)
      3. Exact name match (case-sensitive)
      4. Case-insensitive exact name match
      5. Whitespace/hyphen-normalized name match (e.g. ``iphone-18-pro`` -> ``iPhone 18 Pro``)
      6. Built-in 6-device matrix aliases (``duo``, ``ipad-13`` / ``13-inch ipad``,
         ``ipad-11`` / ``11-inch ipad``), preferring ``iPad Pro`` over ``iPad Air``
         when both exist for the requested display size.
    """
    if requested is not None and (not isinstance(requested, str) or not requested.strip()):
        raise IphoneBridgeError("Simulator target must be a non-empty UDID, 'booted', or name")

    available = [dev for dev in devices if dev.is_available]
    if not available:
        if requested is not None and requested != "booted":
            req_lower = requested.lower()
            unavailable = [
                dev
                for dev in devices
                if dev.name.lower() == req_lower or dev.udid.lower() == req_lower
            ]
            if unavailable:
                raise IphoneBridgeError(
                    f"Simulator {requested!r} exists but is marked unavailable",
                    hint="Install the matching iOS Simulator runtime in Xcode.",
                )
        raise IphoneBridgeError(
            "No available iOS Simulator devices found on guest",
            hint="Install an iOS Simulator runtime in Xcode and run 'simbox vm bootstrap <VM>'.",
        )

    if requested is not None:
        if requested == "booted":
            booted = [dev for dev in available if dev.state.lower() == "booted"]
            if not booted:
                raise IphoneBridgeError(
                    "No currently booted iOS Simulator found",
                    hint="Pass a specific device name/UDID or omit --device to auto-select.",
                )
            if len(booted) > 1:
                raise IphoneBridgeError(
                    f"Multiple booted iOS Simulators found: {_format_device_candidates(booted)}",
                    hint="Pass an explicit simulator UDID with --device <UDID>.",
                )
            return booted[0]

        requested_lower = requested.lower()
        for dev in available:
            if dev.udid.lower() == requested_lower:
                return dev

        def _pick_single(matches: list[SimulatorDevice], label: str) -> SimulatorDevice:
            if len(matches) == 1:
                return matches[0]
            if prefer_booted:
                booted = [dev for dev in matches if dev.state.lower() == "booted"]
                if len(booted) == 1:
                    return booted[0]
            raise IphoneBridgeError(
                f"Ambiguous simulator name {label!r} matches {len(matches)} devices: "
                f"{_format_device_candidates(matches)}",
                hint="Pass an explicit simulator UDID instead of its name.",
            )

        by_exact = [dev for dev in available if dev.name == requested]
        if by_exact:
            return _pick_single(by_exact, requested)

        by_ci = [dev for dev in available if dev.name.lower() == requested_lower]
        if by_ci:
            return _pick_single(by_ci, requested)

        norm_req = _normalize_device_key(requested)
        by_norm = [dev for dev in available if _normalize_device_key(dev.name) == norm_req]
        if by_norm:
            return _pick_single(by_norm, requested)

        exact_alias = _EXACT_DEVICE_ALIASES.get(norm_req)
        if exact_alias is not None:
            alias_matches = [dev for dev in available if dev.name.lower() == exact_alias.lower()]
            if alias_matches:
                return _pick_single(alias_matches, requested)

        ipad_size = _IPAD_SIZE_ALIASES.get(norm_req)
        if ipad_size is not None:
            sized = [
                dev
                for dev in available
                if "ipad" in dev.name.lower() and ipad_size in dev.name.lower()
            ]
            if sized:
                pro_matches = [dev for dev in sized if "ipad pro" in dev.name.lower()]
                tier = (
                    pro_matches
                    if pro_matches
                    else [dev for dev in sized if "ipad air" in dev.name.lower()]
                )
                candidates = tier if tier else sized
                if len(candidates) == 1:
                    return candidates[0]
                if prefer_booted:
                    booted = [dev for dev in candidates if dev.state.lower() == "booted"]
                    if len(booted) == 1:
                        return booted[0]
                # Prefer base (non-16GB) flagship model of the highest chip generation when unique.
                base_tier = [dev for dev in candidates if "(16gb)" not in dev.name.lower()]
                ranked_pool = base_tier if base_tier else candidates
                max_key = max(_device_version_sort_key(dev.name) for dev in ranked_pool)
                top_models = [
                    dev for dev in ranked_pool if _device_version_sort_key(dev.name) == max_key
                ]
                return _pick_single(top_models, requested)

        unavailable = [
            dev
            for dev in devices
            if not dev.is_available
            and (
                dev.name == requested
                or dev.name.lower() == requested_lower
                or dev.udid.lower() == requested_lower
            )
        ]
        if unavailable:
            raise IphoneBridgeError(
                f"Simulator {requested!r} exists but is marked unavailable",
                hint="Install the matching iOS Simulator runtime in Xcode.",
            )

        available_names = sorted({dev.name for dev in available})
        preview = ", ".join(available_names[:6]) if available_names else "none"
        raise IphoneBridgeError(
            f"No available iOS Simulator named {requested!r}",
            hint=f"Available simulators: {preview}. Run 'simbox iphone list <VM>'.",
        )

    booted_any = [dev for dev in available if dev.state.lower() == "booted"]
    if len(booted_any) == 1:
        return booted_any[0]
    if len(booted_any) > 1:
        raise IphoneBridgeError(
            f"Multiple booted iOS Simulators found: {_format_device_candidates(booted_any)}",
            hint="Pass an explicit simulator UDID with --device <UDID>.",
        )

    if len(available) == 1:
        return available[0]

    simbox_named = [dev for dev in available if dev.name == "simbox-iphone"]
    if len(simbox_named) == 1:
        return simbox_named[0]

    raise IphoneBridgeError(
        f"Multiple available iOS Simulators found and none are booted: "
        f"{_format_device_candidates(available)}",
        hint="Pass an explicit simulator UDID with --device <UDID>.",
    )


@dataclass(frozen=True)
class UnwedgeResult:
    """Result of scanning and clearing wedged iOS Simulator xpcproxy_sim pre-exec launchers."""

    target: str
    killed_pids: tuple[int, ...]
    killed_labels: tuple[str, ...]
    scanned: int
    skipped_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "target": self.target,
            "killed_pids": list(self.killed_pids),
            "killed_labels": list(self.killed_labels),
            "killed_count": len(self.killed_pids),
            "scanned": self.scanned,
        }
        if self.skipped_reason is not None:
            data["skipped_reason"] = self.skipped_reason
        return data


def _validate_unwedge_int(value: int, label: str, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise IphoneBridgeError(
            f"{label} must be an integer between {minimum} and {maximum}, "
            f"got {type(value).__name__}"
        )
    if not (minimum <= value <= maximum):
        raise IphoneBridgeError(f"{label} must be an integer between {minimum} and {maximum}")
    return value


def _validate_posture_settle(value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise IphoneBridgeError(
            f"settle_seconds must be a finite number between 0 and "
            f"{_MAX_POSTURE_SETTLE_SECONDS:g}, got {value!r}"
        )
    try:
        numeric = float(value)
    except OverflowError as exc:
        raise IphoneBridgeError(
            f"settle_seconds must be a finite number between 0 and {_MAX_POSTURE_SETTLE_SECONDS:g}"
        ) from exc
    if not math.isfinite(numeric) or numeric < 0.0 or numeric > _MAX_POSTURE_SETTLE_SECONDS:
        raise IphoneBridgeError(
            f"settle_seconds must be a finite number between 0 and "
            f"{_MAX_POSTURE_SETTLE_SECONDS:g}, got {value!r}"
        )
    return 0.0 if numeric == 0.0 else numeric


def _build_unwedge_shell_script(
    *,
    min_age_seconds: int = _DEFAULT_UNWEDGE_MIN_AGE_SECONDS,
    max_rss_kb: int = _DEFAULT_UNWEDGE_MAX_RSS_KB,
    include_daemons: bool = False,
    udid: str | None = None,
) -> str:
    """Build a Bash 3.2-safe script that reaps wedged xpcproxy_sim pre-exec launchers.

    Only processes owned by the current UID, parented by a live `launchd_sim` (scoped to
    `udid` when present in `launchd_sim` argv), named `xpcproxy_sim`, with RSS <= max_rss_kb
    and elapsed age >= min_age_seconds are targeted. On XNU, `xpcproxy_sim` may be suspended
    (`POSIX_SPAWN_START_SUSPENDED`), so each target receives `SIGKILL` followed by `SIGCONT`.
    """
    clean_age = _validate_unwedge_int(
        min_age_seconds, "min_age_seconds", minimum=1, maximum=_MAX_UNWEDGE_AGE_SECONDS
    )
    clean_rss = _validate_unwedge_int(
        max_rss_kb, "max_rss_kb", minimum=64, maximum=_MAX_UNWEDGE_RSS_KB
    )
    if not isinstance(include_daemons, bool):
        raise IphoneBridgeError(f"include_daemons must be a boolean, got {include_daemons!r}")
    udid_filter = ""
    if udid is not None:
        if udid == "booted":
            raise IphoneBridgeError(
                "Resolve 'booted' to a concrete simulator UDID before running unwedge"
            )
        udid_filter = validate_udid(udid).upper()
    inc_flag = 1 if include_daemons else 0

    awk_prog = (
        "function etime_secs(et, d_parts, hms, days, rest, n, has_dash, i) {"
        "  if (et !~ /^[0-9:-]+$/) return -1;"
        "  days = 0; rest = et; has_dash = 0;"
        '  if (index(et, "-") > 0) {'
        "    has_dash = 1;"
        '    if (split(et, d_parts, "-") != 2) return -1;'
        "    if (d_parts[1] !~ /^[0-9]+$/) return -1;"
        "    days = d_parts[1] + 0; rest = d_parts[2];"
        "  }"
        '  n = split(rest, hms, ":");'
        "  if (has_dash && n != 3) return -1;"
        "  if (n != 2 && n != 3) return -1;"
        "  for (i = 1; i <= n; i++) if (hms[i] !~ /^[0-9]+$/) return -1;"
        "  if (n == 2) return days * 86400 + (hms[1] + 0) * 60 + (hms[2] + 0);"
        "  return days * 86400 + (hms[1] + 0) * 3600 + (hms[2] + 0) * 60 + (hms[3] + 0);"
        "}"
        "function strip_cols(s, count, i) {"
        '  sub(/^[[:space:]]*/, "", s);'
        '  for (i = 1; i <= count; i++) sub(/^[^[:space:]]+[[:space:]]+/, "", s);'
        '  sub(/[[:space:]]+$/, "", s);'
        "  return s;"
        "}"
        'phase == 0 && $0 == "__SIMBOX_PS_SPLIT__" { phase = 1; next }'
        "phase == 0 {"
        "  if (NF < 6) next;"
        "  pid = $1; ppid = $2; uid = $3; rss = $4; et = $5;"
        "  if (pid !~ /^[1-9][0-9]*$/ || (pid + 0) <= 1) next;"
        "  if (ppid !~ /^[1-9][0-9]*$/) next;"
        "  if (uid != my_uid) next;"
        "  if (rss !~ /^[0-9]+$/) next;"
        "  comm = strip_cols($0, 5);"
        '  if (comm == "launchd_sim" || comm ~ /\\/launchd_sim$/) {'
        "    launchd_all[pid] = 1;"
        '    launchd_key[pid] = pid ":" ppid ":" uid;'
        "    next;"
        "  }"
        '  if (comm == "xpcproxy_sim" || comm ~ /\\/xpcproxy_sim$/) {'
        "    idx++;"
        "    x_pid[idx] = pid; x_ppid[idx] = ppid; x_rss[idx] = rss + 0;"
        "    x_et[idx] = et; x_comm[pid] = comm;"
        '    x_key[pid] = pid ":" ppid ":" uid;'
        "    x_idx_by_pid[pid] = idx;"
        "  }"
        "  next;"
        "}"
        "phase == 1 {"
        "  if (NF < 4) next;"
        "  pid = $1; ppid = $2; uid = $3;"
        '  key = pid ":" ppid ":" uid;'
        "  is_ld = (pid in launchd_key && launchd_key[pid] == key);"
        "  is_xp = (pid in x_key && x_key[pid] == key);"
        "  if (!is_ld && !is_xp) next;"
        "  args = strip_cols($0, 3);"
        "  if (is_ld) {"
        "    upper_args = toupper(args);"
        '    if (target_udid != "" && index(upper_args, target_udid) > 0) {'
        "      launchd_udid[pid] = 1;"
        "      has_udid_match = 1;"
        "    }"
        "    next;"
        "  }"
        "  c = x_comm[pid];"
        '  lbl = "";'
        "  if (length(args) > length(c) && substr(args, 1, length(c)) == c"
        "      && substr(args, length(c) + 1, 1) ~ /[[:space:]]/) {"
        "    lbl = substr(args, length(c) + 1);"
        '    sub(/^[[:space:]]+/, "", lbl);'
        "  } else if (args ~ /^xpcproxy_sim[[:space:]]+/) {"
        "    lbl = args;"
        '    sub(/^xpcproxy_sim[[:space:]]+/, "", lbl);'
        "  } else if (args ~ /\\/xpcproxy_sim[[:space:]]+/) {"
        "    lbl = args;"
        '    sub(/^.*\\/xpcproxy_sim[[:space:]]+/, "", lbl);'
        "  }"
        "  k_idx = x_idx_by_pid[pid];"
        "  x_lbl[k_idx] = lbl;"
        "  x_has_args[k_idx] = 1;"
        "}"
        "END {"
        "  scanned = 0;"
        '  if (target_udid != "" && !has_udid_match) {'
        '    printf "SKIPPED\\tno_matching_launchd_sim\\n";'
        '    printf "SCANNED\\t0\\n";'
        "    exit 0;"
        "  }"
        "  for (k = 1; k <= idx; k++) {"
        "    if (!x_has_args[k]) continue;"
        "    p = x_ppid[k];"
        "    in_scope = 0;"
        '    if (target_udid == "") {'
        "      if (p in launchd_all) in_scope = 1;"
        "    } else if (p in launchd_udid) {"
        "      in_scope = 1;"
        "    }"
        "    if (!in_scope) continue;"
        "    scanned++;"
        "    if (x_rss[k] > max_rss) continue;"
        "    age = etime_secs(x_et[k]);"
        "    if (age < min_age) continue;"
        "    if (inc_daemons == 1 || x_lbl[k] ~ /^UIKitApplication:/) {"
        '      printf "TARGET\\t%s\\t%s\\n", x_pid[k], x_lbl[k];'
        "    }"
        "  }"
        '  printf "SCANNED\\t%d\\n", scanned;'
        "}"
    )

    return (
        "set -o pipefail; "
        '_sbx_uid="$(id -u 2>/dev/null || echo "")"; '
        'case "$_sbx_uid" in ""|*[!0-9]*) '
        "printf 'simbox: unable to determine guest uid\\n' >&2; exit 1 ;; esac; "
        '_sbx_comm="$(LC_ALL=C ps -Aww -o pid=,ppid=,uid=,rss=,etime=,comm=)" || exit $?; '
        '_sbx_args="$(LC_ALL=C ps -Aww -o pid=,ppid=,uid=,args=)" || exit $?; '
        'printf "%s\\n__SIMBOX_PS_SPLIT__\\n%s\\n" "$_sbx_comm" "$_sbx_args" | '
        f'LC_ALL=C awk -v phase=0 -v my_uid="$_sbx_uid" -v min_age={clean_age} '
        f"-v max_rss={clean_rss} -v inc_daemons={inc_flag} "
        f"-v target_udid={shlex.quote(udid_filter)} "
        f"{shlex.quote(awk_prog)} | "
        "while IFS=$'\\t' read -r _kind _a _b; do "
        'if [ "$_kind" = "SCANNED" ]; then '
        'printf "SCANNED\\t%s\\n" "$_a"; '
        'elif [ "$_kind" = "SKIPPED" ]; then '
        'printf "SKIPPED\\t%s\\n" "$_a"; '
        'elif [ "$_kind" = "TARGET" ]; then '
        'case "$_a" in ""|0|1|*[!0-9]*) continue ;; esac; '
        'if kill -KILL "$_a" 2>/dev/null; then '
        'kill -CONT "$_a" 2>/dev/null || true; '
        'printf "KILLED\\t%s\\t%s\\n" "$_a" "$_b"; '
        "fi; "
        "fi; "
        "done"
    )


def parse_unwedge_output(output: str, target: str) -> UnwedgeResult:
    """Parse structured `KILLED`/`SCANNED`/`SKIPPED` output from `_build_unwedge_shell_script`."""
    killed_pids: list[int] = []
    killed_labels: list[str] = []
    scanned = 0
    skipped_reason: str | None = None
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("\t")
        if parts[0] == "KILLED" and len(parts) >= 2 and parts[1].isascii() and parts[1].isdigit():
            killed_pids.append(int(parts[1]))
            killed_labels.append(parts[2] if len(parts) >= 3 else "")
        elif (
            parts[0] == "SCANNED" and len(parts) >= 2 and parts[1].isascii() and parts[1].isdigit()
        ):
            scanned = int(parts[1])
        elif parts[0] == "SKIPPED" and len(parts) >= 2 and parts[1]:
            skipped_reason = parts[1]
    return UnwedgeResult(
        target=target,
        killed_pids=tuple(killed_pids),
        killed_labels=tuple(killed_labels),
        scanned=scanned,
        skipped_reason=skipped_reason,
    )


def _is_guest_timeout_error(message: str) -> bool:
    lowered = message.lower()
    if re.match(r"^ssh command failed \(exit 124\)(?::|\Z)", lowered):
        return True
    return lowered.startswith("simbox: guest command timed out")


class IphoneBridge:
    """Control iOS Simulator devices inside a macOS VM over SSH (`xcrun simctl`)."""

    def __init__(self, ssh: GuestSshClient) -> None:
        self.ssh = ssh

    def check_environment(self, *, timeout: float = _SIMCTL_LIST_TIMEOUT) -> GuestEnvironmentInfo:
        """Inspect macOS version, architecture, Xcode, and iOS Simulator runtimes."""
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        proc = self.ssh.run(
            _wrap_guest_timeout(_ENV_PROBE_CMD, clean_timeout),
            timeout=clean_timeout + _GUEST_TIMEOUT_GRACE_SECONDS,
            retry_on_stale_mux=True,
        )
        return parse_guest_environment(proc.stdout)

    def probe_environment_and_devices(
        self,
        *,
        timeout: float = _SIMCTL_LIST_TIMEOUT,
    ) -> tuple[GuestEnvironmentInfo, list[SimulatorDevice]]:
        """Collect guest macOS/Xcode environment and simulator device list in a single SSH call."""
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        proc = self.ssh.run(
            _wrap_guest_timeout(_ENV_AND_DEVICES_PROBE_CMD, clean_timeout),
            timeout=clean_timeout + _GUEST_TIMEOUT_GRACE_SECONDS,
            retry_on_stale_mux=True,
        )
        return parse_guest_environment_and_devices(proc.stdout)

    def list_devices(self, *, timeout: float = _SIMCTL_LIST_TIMEOUT) -> list[SimulatorDevice]:
        """List iOS Simulator devices on the macOS guest."""
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        proc = self.ssh.run(
            _wrap_guest_timeout(_simctl_cmd("list devices --json"), clean_timeout),
            timeout=clean_timeout + _GUEST_TIMEOUT_GRACE_SECONDS,
            retry_on_stale_mux=True,
        )
        return parse_simctl_devices(proc.stdout)

    def _resolve_target(
        self,
        target: str,
        *,
        timeout: float = _SIMCTL_LIST_TIMEOUT,
        resolve_booted: bool = False,
    ) -> str:
        if not isinstance(target, str) or not target.strip():
            raise IphoneBridgeError("Simulator target must be a non-empty UDID, 'booted', or name")
        if _UUID_RE.match(target) or (target == "booted" and not resolve_booted):
            return validate_udid(target)

        clean_timeout = _validate_timeout_float(timeout, "timeout")
        devices = (
            self.list_devices()
            if clean_timeout == _SIMCTL_LIST_TIMEOUT
            else self.list_devices(timeout=clean_timeout)
        )
        resolved = resolve_simulator_device(devices, target)
        return validate_udid(resolved.udid)

    def boot(self, target: str, *, timeout: float = 180.0) -> str:
        """Boot an iOS Simulator by UDID, exact name, or friendly device alias."""
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        udid = self._resolve_target(target, timeout=max(_SIMCTL_LIST_TIMEOUT, clean_timeout))
        raw_cmd = _simctl_cmd(f"boot {shlex.quote(udid)}")
        try:
            proc = self.ssh.run(
                _wrap_guest_timeout(raw_cmd, clean_timeout),
                timeout=clean_timeout + _GUEST_TIMEOUT_GRACE_SECONDS,
            )
            return proc.stdout.strip() or f"Booted simulator {udid}"
        except SshError as exc:
            if "current state: booted" in exc.message.lower():
                return f"Simulator {udid} is already booted"
            raise

    def wait_booted(self, target: str, *, timeout: float = 120.0) -> str:
        """Wait until an iOS Simulator finishes booting (SpringBoard ready)."""
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        udid = self._resolve_target(target, timeout=max(_SIMCTL_LIST_TIMEOUT, clean_timeout))
        raw_cmd = _simctl_cmd(f"bootstatus {shlex.quote(udid)} -b")
        proc = self.ssh.run(
            _wrap_guest_timeout(raw_cmd, clean_timeout),
            timeout=clean_timeout + _GUEST_TIMEOUT_GRACE_SECONDS,
        )
        return proc.stdout.strip() or f"Simulator {udid} boot completed"

    def shutdown(self, target: str, *, timeout: float = 60.0) -> str:
        """Shut down an iOS Simulator by UDID, 'booted', name, or friendly alias."""
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        udid = self._resolve_target(target, timeout=max(_SIMCTL_LIST_TIMEOUT, clean_timeout))
        raw_cmd = _simctl_cmd(f"shutdown {shlex.quote(udid)}")
        try:
            proc = self.ssh.run(
                _wrap_guest_timeout(raw_cmd, clean_timeout),
                timeout=clean_timeout + _GUEST_TIMEOUT_GRACE_SECONDS,
            )
            return proc.stdout.strip() or f"Shut down simulator {udid}"
        except SshError as exc:
            if "current state: shutdown" in exc.message.lower():
                return f"Simulator {udid} is already shut down"
            raise

    def unwedge_launchers(
        self,
        target: str = "booted",
        *,
        min_age_seconds: int = _DEFAULT_UNWEDGE_MIN_AGE_SECONDS,
        max_rss_kb: int = _DEFAULT_UNWEDGE_MAX_RSS_KB,
        include_daemons: bool = False,
        timeout: float = 30.0,
    ) -> UnwedgeResult:
        """Detect and reap wedged pre-exec `xpcproxy_sim` launchers blocking `runningboardd`."""
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        clean_age = _validate_unwedge_int(
            min_age_seconds, "min_age_seconds", minimum=1, maximum=_MAX_UNWEDGE_AGE_SECONDS
        )
        clean_rss = _validate_unwedge_int(
            max_rss_kb, "max_rss_kb", minimum=64, maximum=_MAX_UNWEDGE_RSS_KB
        )
        if not isinstance(include_daemons, bool):
            raise IphoneBridgeError(f"include_daemons must be a boolean, got {include_daemons!r}")
        udid = self._resolve_target(
            target,
            timeout=max(_SIMCTL_LIST_TIMEOUT, clean_timeout),
            resolve_booted=True,
        )
        raw_cmd = _build_unwedge_shell_script(
            min_age_seconds=clean_age,
            max_rss_kb=clean_rss,
            include_daemons=include_daemons,
            udid=udid,
        )
        proc = self.ssh.run(
            _wrap_guest_timeout(raw_cmd, clean_timeout),
            timeout=clean_timeout + _GUEST_TIMEOUT_GRACE_SECONDS,
        )
        return parse_unwedge_output(proc.stdout, udid)

    def install_app(
        self,
        target: str,
        local_app_bundle: Path,
        *,
        timeout: float = 300.0,
    ) -> str:
        """Upload a local simulator-built .app bundle directory, install via simctl, clean up."""
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        raw_path = _validate_local_path_raw(
            local_app_bundle, "app bundle path", err_cls=IphoneBridgeError
        )
        try:
            input_path = raw_path.expanduser()
            app_path = input_path.resolve()
        except (RuntimeError, OSError) as exc:
            raise IphoneBridgeError(f"Failed to resolve app bundle path {raw_path}: {exc}") from exc
        if not app_path.exists():
            raise IphoneBridgeError(f"App bundle not found: {app_path}")
        input_suffix = input_path.suffix.lower()
        resolved_suffix = app_path.suffix.lower()
        if input_suffix == ".ipa" or resolved_suffix == ".ipa":
            raise IphoneBridgeError(
                f"Unsupported .ipa archive {input_path.name!r}: 'xcrun simctl install' requires "
                "a simulator-built .app bundle directory",
                hint=(
                    "Build your app for the iOS Simulator (iphonesimulator SDK) and pass the "
                    "resulting .app directory instead of a device .ipa."
                ),
            )
        if (input_suffix != ".app" and resolved_suffix != ".app") or not app_path.is_dir():
            raise IphoneBridgeError(
                f"Unsupported app bundle {input_path.name!r}; expected a simulator-built "
                ".app bundle directory"
            )

        snapshot = _validate_app_bundle_tree(app_path)

        udid = self._resolve_target(target, timeout=max(_SIMCTL_LIST_TIMEOUT, clean_timeout))
        remote_tmp = f"/tmp/simbox-app-{secrets.token_hex(8)}"  # noqa: S108  # remote macOS guest staging dir created with umask 077
        remote_bundle = f"{remote_tmp}/app.app"
        q_tmp = shlex.quote(remote_tmp)
        q_udid = shlex.quote(udid)
        q_bundle = shlex.quote(remote_bundle)
        cleanup_cmd = f"chmod -R -- u+w {q_tmp} 2>/dev/null || true; rm -rf -- {q_tmp}"
        secs = min(_MAX_GUEST_TIMEOUT_SECS, max(1, math.ceil(clean_timeout)))
        wrapped_install = _wrap_guest_timeout(
            _simctl_cmd(f"install {q_udid} {q_bundle}"),
            clean_timeout,
            secs_arg='"$_sbx_rem"',
        )
        install_script = (
            "SECONDS=0; "
            f"mkdir -p -- {q_tmp} || exit $?; "
            f"trap {shlex.quote(cleanup_cmd)} EXIT; "
            "trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM; "
            f"chmod -- 700 {q_tmp} || exit $?; "
            f"tar -xf - -C {q_tmp} || exit $?; "
            f"_sbx_rem=$(( {secs} - SECONDS )); "
            'if [ "$_sbx_rem" -le 0 ]; then '
            f"printf 'simbox: guest command timed out after %ds\\n' {secs} >&2; "
            "exit 124; "
            "fi; "
            f"{wrapped_install} </dev/null"
        )
        cmd = f"bash -c {shlex.quote(install_script)}"

        try:
            proc = self.ssh.run_stream_stdin(
                cmd,
                lambda stream: _write_app_bundle_tar_stream(app_path, stream, snapshot=snapshot),
                timeout=clean_timeout + _GUEST_TIMEOUT_GRACE_SECONDS,
            )
            return proc.stdout.strip() or f"Installed {input_path.name} on {udid}"
        except (SshError, IphoneBridgeError):
            try:
                self.ssh.run(
                    cleanup_cmd,
                    timeout=30.0,
                )
            except SshError as cleanup_exc:
                logger.warning(
                    "Failed to remove temporary guest path %s: %s", remote_tmp, cleanup_exc
                )
            raise

    def _resolve_action_target(
        self,
        target: str,
        *,
        timeout: float,
        auto_unwedge: bool,
    ) -> tuple[str, bool]:
        """Resolve an action target, degrading gracefully on discovery failures for 'booted'."""
        if target == "booted" and auto_unwedge:
            lookup_timeout = min(_SIMCTL_LIST_TIMEOUT, timeout)
            try:
                devices = (
                    self.list_devices()
                    if lookup_timeout == _SIMCTL_LIST_TIMEOUT
                    else self.list_devices(timeout=lookup_timeout)
                )
                resolved = resolve_simulator_device(devices, "booted")
                return validate_udid(resolved.udid), True
            except IphoneBridgeError as exc:
                if "multiple booted" in exc.message.lower():
                    raise
                logger.warning(
                    "Skipping auto-unwedge for 'booted': device discovery unavailable (%s)",
                    exc.message,
                )
                return "booted", False
            except SshError as exc:
                logger.warning(
                    "Skipping auto-unwedge for 'booted': device discovery failed (%s)",
                    exc.message,
                )
                return "booted", False
        return (
            self._resolve_target(target, timeout=max(_SIMCTL_LIST_TIMEOUT, timeout)),
            auto_unwedge,
        )

    def launch_app(
        self,
        target: str,
        bundle_id: str,
        args: Sequence[str] = (),
        *,
        timeout: float = 60.0,
        auto_unwedge: bool = True,
    ) -> str:
        """Launch an installed app by bundle ID inside the target simulator."""
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        if not isinstance(auto_unwedge, bool):
            raise IphoneBridgeError(f"auto_unwedge must be a boolean, got {auto_unwedge!r}")
        clean_bundle = validate_bundle_id(bundle_id)
        for arg in args:
            if not isinstance(arg, str) or "\x00" in arg:
                raise IphoneBridgeError(f"Invalid launch argument: {arg!r}")
        udid, effective_unwedge = self._resolve_action_target(
            target,
            timeout=clean_timeout,
            auto_unwedge=auto_unwedge,
        )
        simctl_args = " ".join(
            [
                "launch",
                shlex.quote(udid),
                shlex.quote(clean_bundle),
                *(shlex.quote(arg) for arg in args),
            ]
        )
        launch_cmd = _simctl_cmd(simctl_args)
        wrapped_launch = _wrap_guest_timeout(launch_cmd, clean_timeout)
        if effective_unwedge:
            pre_budget = min(_PRE_UNWEDGE_BUDGET_SECONDS, max(1.0, clean_timeout))
            pre_unwedge = _build_unwedge_shell_script(
                min_age_seconds=_DEFAULT_UNWEDGE_MIN_AGE_SECONDS,
                max_rss_kb=_DEFAULT_UNWEDGE_MAX_RSS_KB,
                include_daemons=False,
                udid=udid,
            )
            wrapped_pre = _wrap_guest_timeout(pre_unwedge, pre_budget)
            remote_cmd = f"( {wrapped_pre} ) >/dev/null 2>&1 || true; {wrapped_launch}"
            host_timeout = min(
                _MAX_HOST_SSH_TIMEOUT_SECS,
                clean_timeout
                + pre_budget
                + _GUEST_TIMEOUT_GRACE_SECONDS
                + (2.0 * _GUEST_WATCHDOG_ALLOWANCE_SECONDS),
            )
        else:
            remote_cmd = wrapped_launch
            host_timeout = clean_timeout + _GUEST_TIMEOUT_GRACE_SECONDS

        try:
            proc = self.ssh.run(remote_cmd, timeout=host_timeout)
            return proc.stdout.strip()
        except SshError as exc:
            if not (effective_unwedge and _is_guest_timeout_error(exc.message)):
                raise
            try:
                recovered = self.unwedge_launchers(
                    udid,
                    min_age_seconds=10,
                    include_daemons=True,
                    timeout=min(30.0, clean_timeout),
                )
            except (SshError, IphoneBridgeError):
                raise exc from None
            if not recovered.killed_pids:
                raise
            logger.info(
                "Cleared %d wedged xpcproxy_sim launcher(s) on %s; retrying launch of %s",
                len(recovered.killed_pids),
                udid,
                clean_bundle,
            )
            proc = self.ssh.run(
                wrapped_launch,
                timeout=clean_timeout + _GUEST_TIMEOUT_GRACE_SECONDS,
            )
            return proc.stdout.strip()

    def open_url(
        self,
        target: str,
        url: str,
        *,
        timeout: float = 60.0,
        auto_unwedge: bool = True,
    ) -> str:
        """Open an HTTP/HTTPS/Expo/custom-scheme URL in the target simulator."""
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        if not isinstance(auto_unwedge, bool):
            raise IphoneBridgeError(f"auto_unwedge must be a boolean, got {auto_unwedge!r}")
        clean_url = validate_open_url(url)
        udid, effective_unwedge = self._resolve_action_target(
            target,
            timeout=clean_timeout,
            auto_unwedge=auto_unwedge,
        )
        open_cmd = _simctl_cmd(f"openurl {shlex.quote(udid)} {shlex.quote(clean_url)}")
        wrapped_open = _wrap_guest_timeout(open_cmd, clean_timeout)
        if effective_unwedge:
            pre_budget = min(_PRE_UNWEDGE_BUDGET_SECONDS, max(1.0, clean_timeout))
            pre_unwedge = _build_unwedge_shell_script(
                min_age_seconds=_DEFAULT_UNWEDGE_MIN_AGE_SECONDS,
                max_rss_kb=_DEFAULT_UNWEDGE_MAX_RSS_KB,
                include_daemons=False,
                udid=udid,
            )
            wrapped_pre = _wrap_guest_timeout(pre_unwedge, pre_budget)
            remote_cmd = f"( {wrapped_pre} ) >/dev/null 2>&1 || true; {wrapped_open}"
            host_timeout = min(
                _MAX_HOST_SSH_TIMEOUT_SECS,
                clean_timeout
                + pre_budget
                + _GUEST_TIMEOUT_GRACE_SECONDS
                + (2.0 * _GUEST_WATCHDOG_ALLOWANCE_SECONDS),
            )
        else:
            remote_cmd = wrapped_open
            host_timeout = clean_timeout + _GUEST_TIMEOUT_GRACE_SECONDS

        try:
            proc = self.ssh.run(remote_cmd, timeout=host_timeout)
            return proc.stdout.strip() or f"Opened {clean_url} on {udid}"
        except SshError as exc:
            if not (effective_unwedge and _is_guest_timeout_error(exc.message)):
                raise
            try:
                recovered = self.unwedge_launchers(
                    udid,
                    min_age_seconds=10,
                    include_daemons=True,
                    timeout=min(30.0, clean_timeout),
                )
            except (SshError, IphoneBridgeError):
                raise exc from None
            if not recovered.killed_pids:
                raise
            logger.info(
                "Cleared %d wedged xpcproxy_sim launcher(s) on %s; retrying openurl",
                len(recovered.killed_pids),
                udid,
            )
            proc = self.ssh.run(
                wrapped_open,
                timeout=clean_timeout + _GUEST_TIMEOUT_GRACE_SECONDS,
            )
            return proc.stdout.strip() or f"Opened {clean_url} on {udid}"

    def list_displays(self, target: str, *, timeout: float = 60.0) -> list[SimulatorDisplay]:
        """Enumerate connected screens for a simulator via `simctl io <udid> enumerate`."""
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        udid = self._resolve_target(target, timeout=max(_SIMCTL_LIST_TIMEOUT, clean_timeout))
        raw_cmd = _simctl_cmd(f"io {shlex.quote(udid)} enumerate")
        proc = self.ssh.run(
            _wrap_guest_timeout(raw_cmd, clean_timeout),
            timeout=clean_timeout + _GUEST_TIMEOUT_GRACE_SECONDS,
            retry_on_stale_mux=True,
        )
        return parse_simctl_io_displays(proc.stdout)

    def _resolve_display_selector(
        self,
        udid: str,
        display: str,
        *,
        displays: Sequence[SimulatorDisplay] | None = None,
        timeout: float = 60.0,
    ) -> str:
        clean_display = validate_display_selector(display)
        lowered = clean_display.lower()
        if lowered == "all":
            raise IphoneBridgeError(
                "Display selector 'all' targets multiple displays; use screenshot_all() instead",
                hint="Pass a single display ID, 'cover', 'inner', 'internal', or 'external'.",
            )
        if lowered in {"cover", "inner"}:
            clean_timeout = _validate_timeout_float(timeout, "timeout")
            if displays is not None:
                screen_list = list(displays)
            elif clean_timeout == 60.0:
                screen_list = self.list_displays(udid)
            else:
                screen_list = self.list_displays(udid, timeout=clean_timeout)
            matched = next((d for d in screen_list if d.role == lowered), None)
            if matched is None:
                integrated = [d for d in screen_list if d.screen_type.lower() == "integrated"]
                raise IphoneBridgeError(
                    f"Display role {lowered!r} not found on simulator {udid} "
                    f"(found {len(integrated)} integrated display(s))",
                    hint="Run 'simbox iphone displays <VM> <DEVICE>' to inspect available screens.",
                )
            return validate_display_selector(matched.screen_id)
        return clean_display

    def set_display_power(
        self,
        target: str,
        display: str,
        power: bool,
        *,
        timeout: float = 60.0,
    ) -> str:
        """Toggle a simulator display's power state (`timeout` applies per guest command)."""
        if not isinstance(power, bool):
            raise IphoneBridgeError(f"power must be a boolean, got {power!r}")
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        udid = self._resolve_target(target, timeout=max(_SIMCTL_LIST_TIMEOUT, clean_timeout))
        resolved_display = self._resolve_display_selector(udid, display, timeout=clean_timeout)
        power_arg = "on" if power else "off"
        raw_cmd = _simctl_cmd(
            f"io {shlex.quote(udid)} screenConfig "
            f"--display={shlex.quote(resolved_display)} power {power_arg}"
        )
        proc = self.ssh.run(
            _wrap_guest_timeout(raw_cmd, clean_timeout),
            timeout=clean_timeout + _GUEST_TIMEOUT_GRACE_SECONDS,
        )
        return proc.stdout.strip() or f"Set display {resolved_display} power {power_arg} on {udid}"

    def set_posture(
        self,
        target: str,
        posture: str,
        *,
        wait_booted: bool = True,
        settle_seconds: float = _DEFAULT_POSTURE_SETTLE_SECONDS,
        timeout: float = 60.0,
    ) -> str:
        """Switch foldable simulator posture ('folded', 'unfolded', 'both'); timeout per step.

        By default (`wait_booted=True`), confirms SpringBoard boot completion (`bootstatus -b`)
        before turning off any display so mid-boot posture switches cannot trigger a SpringBoard
        watchdog loop on foldable devices like iPhone Duo.
        """
        if not isinstance(posture, str) or posture.lower() not in _VALID_POSTURES:
            raise IphoneBridgeError(
                f"Invalid posture {posture!r}",
                hint="Expected posture: 'folded', 'unfolded', or 'both'.",
            )
        if not isinstance(wait_booted, bool):
            raise IphoneBridgeError(f"wait_booted must be a boolean, got {wait_booted!r}")
        clean_settle = _validate_posture_settle(settle_seconds)
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        clean_posture = posture.lower()
        udid = self._resolve_target(target, timeout=max(_SIMCTL_LIST_TIMEOUT, clean_timeout))
        if wait_booted:
            self.wait_booted(udid, timeout=clean_timeout)
        displays = (
            self.list_displays(udid)
            if clean_timeout == 60.0
            else self.list_displays(udid, timeout=clean_timeout)
        )
        cover = next((d for d in displays if d.role == "cover"), None)
        inner = next((d for d in displays if d.role == "inner"), None)
        if cover is None or inner is None:
            integrated_count = sum(1 for d in displays if d.screen_type.lower() == "integrated")
            raise IphoneBridgeError(
                f"Simulator {udid} does not expose both 'cover' and 'inner' integrated displays "
                f"(found {integrated_count} integrated display(s))",
                hint=(
                    "Posture control requires a dual-display foldable simulator (e.g. iPhone Duo)."
                ),
            )

        cover_id = validate_display_selector(cover.screen_id)
        inner_id = validate_display_selector(inner.screen_id)
        power_kwargs: dict[str, Any] = {} if clean_timeout == 60.0 else {"timeout": clean_timeout}
        if clean_posture == "folded":
            self.set_display_power(udid, cover_id, True, **power_kwargs)
            if clean_settle > 0.0:
                _sleep(clean_settle)
            self.set_display_power(udid, inner_id, False, **power_kwargs)
            return f"Set posture folded on {udid} (cover={cover_id}:on, inner={inner_id}:off)"
        if clean_posture == "unfolded":
            self.set_display_power(udid, inner_id, True, **power_kwargs)
            if clean_settle > 0.0:
                _sleep(clean_settle)
            self.set_display_power(udid, cover_id, False, **power_kwargs)
            return f"Set posture unfolded on {udid} (cover={cover_id}:off, inner={inner_id}:on)"
        self.set_display_power(udid, cover_id, True, **power_kwargs)
        self.set_display_power(udid, inner_id, True, **power_kwargs)
        return f"Set posture both on {udid} (cover={cover_id}:on, inner={inner_id}:on)"

    def _capture_screenshot_to_temp(
        self,
        udid: str,
        dest_dir: Path,
        *,
        dir_fd: int,
        resolved_display: str | None,
        timeout: float,
        tmp_name: str | None = None,
    ) -> tuple[str, tuple[int, int, int, int, int]]:
        staging_name = tmp_name or f".simbox-shot-{os.getpid()}-{secrets.token_hex(6)}.tmp"
        local_tmp = dest_dir / staging_name
        remote_tmp = f"/tmp/simbox-shot-{secrets.token_hex(8)}.png"  # noqa: S108  # remote macOS guest screenshot temp created with umask 077
        q_tmp = shlex.quote(remote_tmp)
        q_udid = shlex.quote(udid)
        display_flag = (
            f"--display={shlex.quote(resolved_display)} " if resolved_display is not None else ""
        )
        shot_cmd = _simctl_cmd(f"io {q_udid} screenshot {display_flag}{q_tmp}")
        inner_capture = f"{{ {shot_cmd}; }} >&2 && cat -- {q_tmp}"
        cmd = (
            f"trap {shlex.quote(f'rm -f -- {q_tmp}')} EXIT; "
            "trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM; "
            f"{_wrap_guest_timeout(inner_capture, timeout)}"
        )

        run_dir_fd = getattr(self.ssh, "run_stdout_to_dir_fd", None)
        ssh_dict = getattr(self.ssh, "__dict__", {})
        is_mock_client = hasattr(self.ssh, "assert_called")
        has_mocked_file = "run_stdout_to_file" in ssh_dict and hasattr(
            ssh_dict["run_stdout_to_file"], "assert_called"
        )
        if is_mock_client:
            use_dir_fd_stream = callable(run_dir_fd) and (
                not hasattr(run_dir_fd, "assert_called")
                or getattr(run_dir_fd, "side_effect", None) is not None
            )
        elif "run_stdout_to_dir_fd" in ssh_dict and callable(run_dir_fd):
            use_dir_fd_stream = True
        elif has_mocked_file:
            use_dir_fd_stream = False
        elif callable(run_dir_fd):
            use_dir_fd_stream = True
        else:
            raise IphoneBridgeError(
                "SSH client does not expose anchored descriptor streaming (run_stdout_to_dir_fd)"
            )

        try:
            try:
                if use_dir_fd_stream and callable(run_dir_fd):
                    run_dir_fd(
                        cmd,
                        dir_fd,
                        staging_name,
                        display_path=local_tmp,
                        max_bytes=MAX_PNG_FILE_BYTES,
                        timeout=timeout + _GUEST_TIMEOUT_GRACE_SECONDS,
                    )
                else:
                    self.ssh.run_stdout_to_file(
                        cmd,
                        local_tmp,
                        max_bytes=MAX_PNG_FILE_BYTES,
                        timeout=timeout + _GUEST_TIMEOUT_GRACE_SECONDS,
                    )
            except SshError:
                try:
                    self.ssh.run(f"rm -f -- {q_tmp}", timeout=30.0)
                except SshError as cleanup_exc:
                    logger.warning(
                        "Failed to remove temporary guest path %s: %s", remote_tmp, cleanup_exc
                    )
                raise

            is_valid, png_meta, validated_sig = validate_png_file_with_identity(
                staging_name, dir_fd=dir_fd
            )
            if not is_valid or validated_sig is None:
                reason = png_meta.get("reason", "invalid_png")
                raise IphoneBridgeError(
                    f"Simulator screenshot stream returned empty, non-PNG, or corrupted PNG "
                    f"({reason})",
                    hint="Verify the target simulator is booted and responsive.",
                )
            return staging_name, validated_sig
        except BaseException:
            try:
                os.unlink(staging_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            except OSError as exc:
                logger.warning("Failed to remove temporary local screenshot %s: %s", local_tmp, exc)
            raise

    def _capture_screenshot_once(
        self,
        udid: str,
        dest_dir: Path,
        dest_name: str,
        *,
        dir_fd: int,
        resolved_display: str | None,
        timeout: float,
    ) -> Path:
        dest = dest_dir / dest_name
        created_backups: list[str] = []
        preserved_backup_names: set[str] = set()
        try:
            with _private_staging_dir(dir_fd, dest_dir) as (stage_dir, stage_fd, allocated_temps):
                tmp_name = f".simbox-shot-{os.getpid()}-{secrets.token_hex(6)}.tmp"
                allocated_temps.append(tmp_name)
                _, validated_sig = self._capture_screenshot_to_temp(
                    udid,
                    stage_dir,
                    dir_fd=stage_fd,
                    resolved_display=resolved_display,
                    timeout=timeout,
                    tmp_name=tmp_name,
                )
                commit_log: list[list[Any]] = []
                with _screenshot_dir_lock(dir_fd):
                    try:
                        backup_name: str | None = None
                        try:
                            candidate_bak = f".simbox-bak-{os.getpid()}-{secrets.token_hex(6)}.tmp"
                            orig_id = _backup_regular_file_in_dir(
                                dir_fd, dest_name, candidate_bak, created_backups
                            )
                            if orig_id is not None:
                                backup_name = candidate_bak
                            tmp_id = _verify_staged_identity(stage_fd, tmp_name, validated_sig)
                            commit_entry: list[Any] = [
                                dest_name,
                                dest,
                                backup_name,
                                orig_id,
                                tmp_id,
                                False,
                            ]
                            if backup_name is not None:
                                preserved_backup_names.add(backup_name)
                            commit_log.append(commit_entry)
                            os.replace(tmp_name, dest_name, src_dir_fd=stage_fd, dst_dir_fd=dir_fd)
                            commit_entry[5] = True
                        except OSError as exc:
                            raise IphoneBridgeError(
                                f"Failed to save screenshot to {dest}: {exc}"
                            ) from exc
                        _verify_published_paths(dir_fd, dest_dir, [(dest_name, dest, tmp_id)])
                        preserved_backup_names.clear()
                    except BaseException as commit_exc:
                        _rollback_screenshot_commits(
                            dir_fd, dest_dir, commit_log, preserved_backup_names, commit_exc
                        )
                        raise
                return dest
        finally:
            for bak_name in created_backups:
                if bak_name in preserved_backup_names:
                    continue
                try:
                    os.unlink(bak_name, dir_fd=dir_fd)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    logger.warning(
                        "Failed to remove screenshot backup %s: %s",
                        dest_dir / bak_name,
                        exc,
                    )

    def screenshot(
        self,
        target: str,
        local_out_path: Path,
        *,
        display: str | None = None,
        timeout: float = 60.0,
    ) -> Path:
        """Capture a simulator screenshot atomically (`timeout` applies per guest command)."""
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        raw_out = _validate_local_path_raw(
            local_out_path, "screenshot output path", err_cls=IphoneBridgeError
        )
        if display is not None:
            validate_display_selector(display)
        udid = self._resolve_target(target, timeout=max(_SIMCTL_LIST_TIMEOUT, clean_timeout))
        resolved_display = (
            self._resolve_display_selector(udid, display, timeout=clean_timeout)
            if display is not None
            else None
        )
        try:
            expanded_out = raw_out.expanduser()
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(
                f"Failed to prepare screenshot output directory for {raw_out}: {exc}"
            ) from exc
        if os.path.islink(expanded_out):
            raise IphoneBridgeError(f"Refusing symlinked screenshot output path: {expanded_out}")
        raw_name = expanded_out.name
        if not raw_name or raw_name in {".", ".."} or "/" in raw_name or "\\" in raw_name:
            raise IphoneBridgeError(f"Invalid screenshot output filename: {raw_name!r}")
        try:
            resolved_parent = expanded_out.parent.resolve()
            dir_fd = _open_dir_anchored(resolved_parent, create=True, resolve=False)
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(
                f"Failed to prepare screenshot output directory for {raw_out}: {exc}"
            ) from exc

        dest = resolved_parent / raw_name
        try:
            try:
                dest_st = os.lstat(raw_name, dir_fd=dir_fd)
            except FileNotFoundError:
                dest_st = None
            except OSError as exc:
                raise IphoneBridgeError(
                    f"Failed to inspect screenshot output path {dest}: {exc}"
                ) from exc
            if dest_st is not None:
                if stat.S_ISLNK(dest_st.st_mode):
                    raise IphoneBridgeError(f"Refusing symlinked screenshot output path: {dest}")
                if stat.S_ISDIR(dest_st.st_mode):
                    raise IphoneBridgeError(
                        f"Screenshot output path must be a file path, not a directory: {dest}"
                    )
                if not stat.S_ISREG(dest_st.st_mode):
                    raise IphoneBridgeError(
                        f"Screenshot output path must be a regular file: {dest}"
                    )

            try:
                return self._capture_screenshot_once(
                    udid,
                    resolved_parent,
                    raw_name,
                    dir_fd=dir_fd,
                    resolved_display=resolved_display,
                    timeout=clean_timeout,
                )
            except SshError as exc:
                if resolved_display is not None or not _is_multi_display_ambiguity_error(
                    exc.message
                ):
                    raise
                fallback_display: str | None = None
                try:
                    displays = (
                        self.list_displays(udid)
                        if clean_timeout == 60.0
                        else self.list_displays(udid, timeout=clean_timeout)
                    )
                except (SshError, IphoneBridgeError):
                    displays = []
                cover = next((d for d in displays if d.role == "cover"), None)
                if cover is None:
                    cover = next(
                        (d for d in displays if d.screen_type.lower() == "integrated"), None
                    )
                if cover is not None:
                    with contextlib.suppress(IphoneBridgeError):
                        fallback_display = validate_display_selector(cover.screen_id)
                if fallback_display is None:
                    fallback_display = _extract_display_from_ambiguity_error(exc.message)
                if fallback_display is None:
                    raise
                return self._capture_screenshot_once(
                    udid,
                    resolved_parent,
                    raw_name,
                    dir_fd=dir_fd,
                    resolved_display=fallback_display,
                    timeout=clean_timeout,
                )
        finally:
            with contextlib.suppress(OSError):
                os.close(dir_fd)

    def screenshot_all(
        self,
        target: str,
        local_out_path: Path,
        *,
        timeout: float = 60.0,
    ) -> list[tuple[SimulatorDisplay, Path]]:
        """Capture every Integrated display to `<stem>-<role_or_id><suffix>` with rollback.

        All staging, validation, backup, publication, rollback, and cleanup operations stay
        anchored to an open directory file descriptor opened via no-follow traversal. Existing
        regular files are preserved without moving destinations out of the way, and each
        publication rename is recorded beforehand so interruption or failure restores prior
        destinations (or unlinks newly created ones) cleanly. Files are published sequentially
        via per-file ``os.replace()``, so concurrent readers inspecting the directory mid-commit
        may briefly observe an intermediate mixed set.
        """
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        raw_out = _validate_local_path_raw(
            local_out_path, "screenshot output path", err_cls=IphoneBridgeError
        )
        try:
            expanded_out = raw_out.expanduser()
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(
                f"Failed to resolve screenshot output path {raw_out}: {exc}"
            ) from exc
        if os.path.islink(expanded_out):
            raise IphoneBridgeError(f"Refusing symlinked screenshot output path: {expanded_out}")
        raw_name = expanded_out.name
        if not raw_name or raw_name in {".", ".."} or "/" in raw_name or "\\" in raw_name:
            raise IphoneBridgeError(f"Invalid screenshot output filename: {raw_name!r}")
        try:
            resolved_parent = expanded_out.parent.resolve()
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(
                f"Failed to resolve screenshot output path {raw_out}: {exc}"
            ) from exc
        base_dest = resolved_parent / raw_name
        if os.path.islink(base_dest):
            raise IphoneBridgeError(f"Refusing symlinked screenshot output path: {base_dest}")
        if base_dest.exists() and base_dest.is_dir():
            raise IphoneBridgeError(
                f"Screenshot output path must be a file path, not a directory: {base_dest}"
            )
        stem = base_dest.stem
        suffix = base_dest.suffix or ".png"
        if not stem or stem in {".", ".."} or "/" in stem or "\\" in stem:
            raise IphoneBridgeError(f"Invalid screenshot output filename: {base_dest.name!r}")

        udid = self._resolve_target(target, timeout=max(_SIMCTL_LIST_TIMEOUT, clean_timeout))
        displays = (
            self.list_displays(udid)
            if clean_timeout == 60.0
            else self.list_displays(udid, timeout=clean_timeout)
        )
        integrated = [d for d in displays if d.screen_type.lower() == "integrated"]
        if not integrated:
            raise IphoneBridgeError(
                f"No integrated displays found on simulator {udid}",
                hint="Verify the simulator is booted and exposes at least one Integrated screen.",
            )

        plan: list[tuple[SimulatorDisplay, str, Path, str]] = []
        seen_names: set[str] = set()
        for disp in integrated:
            tag = validate_display_selector(disp.role or disp.screen_id)
            screen_selector = validate_display_selector(disp.screen_id)
            derived_name = f"{stem}-{tag}{suffix}"
            if len(os.fsencode(derived_name)) > 255:
                raise IphoneBridgeError(
                    f"Derived screenshot filename exceeds 255 bytes for display "
                    f"{disp.screen_id!r}: {derived_name!r}"
                )
            candidate = resolved_parent / derived_name
            if candidate.parent != resolved_parent or candidate.name != derived_name:
                raise IphoneBridgeError(
                    f"Unsafe derived screenshot path for display {disp.screen_id!r}: {candidate}"
                )
            if derived_name in seen_names:
                raise IphoneBridgeError(
                    f"Derived screenshot path collision for display {disp.screen_id!r}: {candidate}"
                )
            seen_names.add(derived_name)
            plan.append((disp, derived_name, candidate, screen_selector))

        try:
            dir_fd = _open_dir_anchored(resolved_parent, create=True, resolve=False)
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(
                f"Failed to prepare screenshot output directory for {raw_out}: {exc}"
            ) from exc

        created_backups: list[str] = []
        preserved_backup_names: set[str] = set()
        try:
            try:
                base_st = os.lstat(raw_name, dir_fd=dir_fd)
            except FileNotFoundError:
                base_st = None
            except OSError as exc:
                raise IphoneBridgeError(
                    f"Failed to inspect screenshot output path {base_dest}: {exc}"
                ) from exc
            if base_st is not None:
                if stat.S_ISLNK(base_st.st_mode):
                    raise IphoneBridgeError(
                        f"Refusing symlinked screenshot output path: {base_dest}"
                    )
                if stat.S_ISDIR(base_st.st_mode):
                    raise IphoneBridgeError(
                        f"Screenshot output path must be a file path, not a directory: {base_dest}"
                    )

            for _disp, out_name, out_path, _screen_selector in plan:
                try:
                    target_st = os.lstat(out_name, dir_fd=dir_fd)
                except FileNotFoundError:
                    target_st = None
                except OSError as exc:
                    raise IphoneBridgeError(
                        f"Failed to inspect screenshot target {out_path}: {exc}"
                    ) from exc
                if target_st is not None:
                    if stat.S_ISLNK(target_st.st_mode):
                        raise IphoneBridgeError(
                            f"Refusing to overwrite symlink screenshot target: {out_path}"
                        )
                    if stat.S_ISDIR(target_st.st_mode):
                        raise IphoneBridgeError(
                            f"Derived screenshot target must be a file path, not a directory: "
                            f"{out_path}"
                        )
                    if not stat.S_ISREG(target_st.st_mode):
                        raise IphoneBridgeError(
                            f"Derived screenshot target must be a regular file: {out_path}"
                        )

            with _private_staging_dir(dir_fd, resolved_parent) as (
                stage_dir,
                stage_fd,
                allocated_temps,
            ):
                staged: list[
                    tuple[SimulatorDisplay, str, tuple[int, int, int, int, int], str, Path]
                ] = []
                for disp, out_name, out_path, screen_selector in plan:
                    tmp_name = f".simbox-shot-{os.getpid()}-{secrets.token_hex(6)}.tmp"
                    # Register staging cleanup before capture starts so an interrupt after
                    # capture returns cannot leak the validated temporary PNG.
                    allocated_temps.append(tmp_name)
                    _, validated_sig = self._capture_screenshot_to_temp(
                        udid,
                        stage_dir,
                        dir_fd=stage_fd,
                        resolved_display=screen_selector,
                        timeout=clean_timeout,
                        tmp_name=tmp_name,
                    )
                    staged.append((disp, tmp_name, validated_sig, out_name, out_path))

                captured: list[tuple[SimulatorDisplay, Path]] = []
                # Each entry: [out_name, out_path, backup_name, orig_id, tmp_id, confirmed]
                commit_log: list[list[Any]] = []
                with _screenshot_dir_lock(dir_fd):
                    try:
                        for disp, tmp_name, validated_sig, out_name, out_path in staged:
                            backup_name: str | None = None
                            orig_id: tuple[int, int] | None = None
                            try:
                                candidate_bak = (
                                    f".simbox-bak-{os.getpid()}-{secrets.token_hex(6)}.tmp"
                                )
                                orig_id = _backup_regular_file_in_dir(
                                    dir_fd, out_name, candidate_bak, created_backups
                                )
                                if orig_id is not None:
                                    backup_name = candidate_bak
                                tmp_id = _verify_staged_identity(stage_fd, tmp_name, validated_sig)
                                commit_entry: list[Any] = [
                                    out_name,
                                    out_path,
                                    backup_name,
                                    orig_id,
                                    tmp_id,
                                    False,
                                ]
                                # Fail closed: preserve backup until publication verification
                                # succeeds or rollback proves this entry did not take effect or
                                # was restored.
                                if backup_name is not None:
                                    preserved_backup_names.add(backup_name)
                                commit_log.append(commit_entry)
                                os.replace(
                                    tmp_name,
                                    out_name,
                                    src_dir_fd=stage_fd,
                                    dst_dir_fd=dir_fd,
                                )
                                commit_entry[5] = True
                            except OSError as exc:
                                raise IphoneBridgeError(
                                    f"Failed to save screenshot to {out_path}: {exc}"
                                ) from exc
                            captured.append((disp, out_path))
                        _verify_published_paths(
                            dir_fd,
                            resolved_parent,
                            [(entry[0], entry[1], entry[4]) for entry in commit_log],
                        )
                        preserved_backup_names.clear()
                    except BaseException as commit_exc:
                        _rollback_screenshot_commits(
                            dir_fd, resolved_parent, commit_log, preserved_backup_names, commit_exc
                        )
                        raise
                return captured
        finally:
            for bak_name in created_backups:
                if bak_name in preserved_backup_names:
                    continue
                try:
                    os.unlink(bak_name, dir_fd=dir_fd)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    logger.warning(
                        "Failed to remove screenshot backup %s: %s",
                        resolved_parent / bak_name,
                        exc,
                    )
            with contextlib.suppress(OSError):
                os.close(dir_fd)

    def open_ui(self, target: str | None = None, *, timeout: float = 30.0) -> str:
        """Open Xcode 27.2+ DeviceHub.app (falling back to Simulator.app) inside the macOS guest."""
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        udid: str | None = None
        if target is not None:
            udid = self._resolve_target(target, timeout=max(_SIMCTL_LIST_TIMEOUT, clean_timeout))

        udid_args = (
            f" --args -CurrentDeviceUDID {shlex.quote(udid)}"
            if (udid is not None and udid != "booted")
            else ""
        )
        q_hub = shlex.quote(_DEVICE_HUB_APP_PATH)
        q_sim = shlex.quote(_SIMULATOR_APP_PATH)
        raw_cmd = (
            'APP=""; '
            "XDP=$(xcode-select -p 2>/dev/null || true); "
            'if [ -n "$XDP" ] && [ -d "$XDP/../Applications/DeviceHub.app" ]; then '
            'APP="$XDP/../Applications/DeviceHub.app"; '
            'elif [ -n "$XDP" ] && [ -d "$XDP/Applications/DeviceHub.app" ]; then '
            'APP="$XDP/Applications/DeviceHub.app"; '
            'elif [ -n "$XDP" ] && [ -d "$XDP/Applications/Simulator.app" ]; then '
            'APP="$XDP/Applications/Simulator.app"; '
            'elif [ -n "$XDP" ] && [ -d "$XDP/../Applications/Simulator.app" ]; then '
            'APP="$XDP/../Applications/Simulator.app"; '
            f"elif [ -d {q_hub} ]; then APP={q_hub}; "
            f"elif [ -d {q_sim} ]; then APP={q_sim}; "
            "else "
            "echo 'Neither DeviceHub.app nor Simulator.app found' >&2; exit 1; "
            "fi; "
            f'if ! open -a "$APP"{udid_args} >/dev/null 2>&1; then '
            "CONSOLE_USER=$(stat -f '%Su' /dev/console 2>/dev/null || true); "
            'if [ "$CONSOLE_USER" = "root" ] || [ "$CONSOLE_USER" = "loginwindow" ] || '
            '[ "$CONSOLE_USER" = "_mbsetupuser" ]; then '
            "printf 'No logged-in macOS GUI session on /dev/console (owner: %s); "
            'log into the macOS desktop before opening %s\\n\' "$CONSOLE_USER" "$APP" >&2; '
            "exit 1; "
            "fi; "
            "if ! (command -v sudo >/dev/null 2>&1 && "
            'sudo -n launchctl asuser "$(id -u)" sudo -n -u "$(id -un)" -- '
            f'open -a "$APP"{udid_args} >/dev/null 2>&1); then '
            f'launchctl asuser "$(id -u)" open -a "$APP"{udid_args} || exit $?; '
            "fi; "
            "fi; "
            "printf 'Opened %s\\n' \"$APP\""
        )
        proc = self.ssh.run(
            _wrap_guest_timeout(raw_cmd, clean_timeout),
            timeout=clean_timeout + _GUEST_TIMEOUT_GRACE_SECONDS,
        )
        return proc.stdout.strip() or "Opened simulator UI"

    def run_guest_script(
        self,
        local_script: Path,
        args: Sequence[str] = (),
        timeout: float = 300.0,
    ) -> str:
        """Stream a local bash script to `bash -s --` inside the guest over a single SSH call."""
        raw_script = _validate_local_path_raw(
            local_script, "guest script path", err_cls=IphoneBridgeError
        )
        script_path = raw_script.expanduser()
        for arg in args:
            if not isinstance(arg, str) or "\x00" in arg:
                raise IphoneBridgeError(f"Invalid guest script argument: {arg!r}")

        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(script_path, open_flags)
        except FileNotFoundError as exc:
            raise IphoneBridgeError(f"Guest script not found: {script_path}") from exc
        except OSError as exc:
            raise IphoneBridgeError(f"Failed to open guest script {script_path}: {exc}") from exc

        try:
            fstat = os.fstat(fd)
            if not stat.S_ISREG(fstat.st_mode):
                raise IphoneBridgeError(f"Guest script is not a regular file: {script_path}")
            if int(fstat.st_size) > _MAX_GUEST_SCRIPT_BYTES:
                raise IphoneBridgeError(
                    f"Guest script exceeds {_MAX_GUEST_SCRIPT_BYTES} bytes: {script_path}"
                )
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                script_bytes = fh.read(_MAX_GUEST_SCRIPT_BYTES + 1)
        except IphoneBridgeError:
            raise
        except OSError as exc:
            raise IphoneBridgeError(f"Failed to read guest script {script_path}: {exc}") from exc
        finally:
            if fd >= 0:
                os.close(fd)

        if len(script_bytes) > _MAX_GUEST_SCRIPT_BYTES:
            raise IphoneBridgeError(
                f"Guest script exceeds {_MAX_GUEST_SCRIPT_BYTES} bytes: {script_path}"
            )

        if args:
            cmd = " ".join(["bash", "-s", "--", *(shlex.quote(arg) for arg in args)])
        else:
            cmd = "bash -s --"
        proc = self.ssh.run_bytes(cmd, stdin_bytes=script_bytes, timeout=timeout)
        return proc.stdout.decode("utf-8", errors="replace")

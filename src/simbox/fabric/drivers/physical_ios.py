"""First-class Physical iOS / Apple Device Driver for Simbox's Open Execution Fabric.

Bridges paired, reachable physical Apple devices attached to a genuine Apple
macOS host (USB or Wi-Fi via ``xcrun devicectl``) into the ``SimboxDriver``
structural protocol with ``BackendKind.PHYSICAL_IOS`` and
``HardwareProvenance.PHYSICAL_DEVICE``.

Physical devices are strictly non-destructive and externally managed:
- ``ensure_device`` verifies an existing paired+available device without
  creating or erasing hardware.
- ``boot_device`` verifies readiness without claiming boot ownership
  (``did_transition=False``).
- ``stop_device`` and ``screenshot`` fail closed without powering off devices
  or touching filesystem paths.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from simbox.core.fs import read_bounded_regular_bytes
from simbox.core.subproc import c_locale_env, run_bounded
from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
    strict_json_loads,
    validate_finite_float,
    validate_positive_timeout,
)
from simbox.errors import FabricError, SimboxError
from simbox.fabric.darwin_host import (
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
)
from simbox.fabric.protocol import (
    host_cpu_cores,
    merge_labels,
    normalize_host_arch,
    normalize_host_os,
    sanitize_single_line,
    sanitize_warning,
    utc_now_iso,
    validate_driver_bundle_id,
    validate_driver_launch_args,
    validate_driver_preset,
)
from simbox.fabric.router import runtime_matches
from simbox.paths import SimboxPaths

_DEFAULT_NODE_ID = "local-physical-ios"
_DEFAULT_DEVICECTL_TIMEOUT = 30.0
_SYSCTL_TIMEOUT_SECONDS = 5.0
_MAX_TIMEOUT_SECONDS = 86400.0
_MAX_DEVICECTL_JSON_BYTES = 4 * 1024 * 1024  # 4 MiB cap for devicectl JSON reports
_MAX_TOOL_OUTPUT_BYTES = 256 * 1024

PHYSICAL_IOS_SUPPORTED_STEPS: tuple[StepKind, ...] = (
    StepKind.BOOT,
    StepKind.DEV_RUN,
)

PHYSICAL_IOS_SUPPORTED_PLATFORMS: frozenset[str] = frozenset(
    {"ios", "ipados", "watchos", "tvos", "visionos"}
)

_READY_DEVICE_STATES: frozenset[str] = frozenset({"connected", "available"})
_DISCONNECTED_TUNNEL_STATES: frozenset[str] = frozenset({"disconnected", "unavailable"})
_REACHABLE_TRANSPORTS: frozenset[str] = frozenset({"wired", "localnetwork"})

_PLATFORM_NORMALIZATION: dict[str, str] = {
    "ios": "ios",
    "ipados": "ipados",
    "watchos": "watchos",
    "tvos": "tvos",
    "visionos": "visionos",
    "xros": "visionos",
}

_PLATFORM_DISPLAY_PREFIX: dict[str, str] = {
    "ios": "iOS",
    "ipados": "iPadOS",
    "watchos": "watchOS",
    "tvos": "tvOS",
    "visionos": "visionOS",
}

_FABRIC_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", re.ASCII)
_UUID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\Z",
    re.ASCII,
)
_OS_VERSION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+){0,3}\Z", re.ASCII)


def _validate_device_identifier(value: object, field_name: str = "device_name") -> str:
    """Validate a physical device name, CoreDevice UUID, or hardware UDID."""
    if not isinstance(value, str):
        raise FabricError(f"{field_name} must be a string, got {type(value).__name__}")
    if not value:
        raise FabricError(f"{field_name} must not be empty")
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
    if value != value.strip():
        raise FabricError(f"{field_name} must not have leading or trailing whitespace")
    if value.startswith("-"):
        raise FabricError(f"{field_name} must not start with '-'")
    if ".." in value or "/" in value or "\\" in value:
        raise FabricError(f"{field_name} must not contain path traversal or path separators")
    if len(value) > 128:
        raise FabricError(f"{field_name} exceeds maximum length of 128 characters")
    return value


def _is_safe_coredevice_id(value: str) -> bool:
    """Return True iff ``value`` is safe to pass to ``--device`` without option injection."""
    if not value or len(value) > 128:
        return False
    if value != value.strip():
        return False
    if any(ch.isspace() for ch in value):
        return False
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        return False
    return not (value.startswith("-") or ".." in value or "/" in value or "\\" in value)


def _is_safe_runtime_token(value: str) -> bool:
    if not value or len(value) > 128 or value != value.strip():
        return False
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        return False
    return not (value.startswith("-") or ".." in value or "/" in value or "\\" in value)


def _validate_raw_path(path: object, field_name: str) -> Path:
    """Validate a path against NUL/CR/LF/control/surrogate chars BEFORE resolve() or stat()."""
    if not isinstance(path, (Path, str)):
        raise FabricError(f"{field_name} must be a Path or str, got {type(path).__name__}")
    raw = os.fspath(path)
    if not raw or not raw.strip():
        raise FabricError(f"{field_name} must not be empty")
    if "\x00" in raw or "\r" in raw or "\n" in raw or has_control_chars(raw) or has_surrogates(raw):
        raise FabricError(f"{field_name} must not contain NUL, newline, or control characters")
    try:
        expanded = Path(raw).expanduser()
    except (RuntimeError, ValueError, OSError) as exc:
        raise FabricError(f"Invalid {field_name} {raw!r}: {exc}") from exc
    expanded_str = str(expanded)
    if expanded_str.startswith("~"):
        raise FabricError(f"Could not expand user home in {field_name}: {raw!r}")
    if "\x00" in expanded_str or has_control_chars(expanded_str) or has_surrogates(expanded_str):
        raise FabricError(f"Expanded {field_name} contains disallowed control characters")
    return expanded


def _resolve_path_safe(expanded: Path, field_name: str) -> Path:
    """Resolve an already-validated expanded path safely into :class:`FabricError`."""
    try:
        resolved = expanded.resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise FabricError(f"Failed to resolve {field_name} {expanded}: {exc}") from exc
    resolved_str = str(resolved)
    if "\x00" in resolved_str or has_control_chars(resolved_str) or has_surrogates(resolved_str):
        raise FabricError(f"Resolved {field_name} contains disallowed control characters")
    return resolved


def _to_result_device_slug(device_name: str, device_id: str | None = None) -> str:
    """Return a DriverActionResult-compliant fabric slug for a physical device target."""
    if ".." not in device_name and _FABRIC_SLUG_RE.match(device_name):
        return device_name
    if device_id is not None and ".." not in device_id and _FABRIC_SLUG_RE.match(device_id):
        return device_id
    collapsed = re.sub(r"[^A-Za-z0-9._-]+", "-", device_name).strip(".-_")
    collapsed = re.sub(r"\.\.+", ".", collapsed)[:128]
    if collapsed and _FABRIC_SLUG_RE.match(collapsed):
        return collapsed
    return "physical-ios-device"


def _clean_optional_text(raw: object) -> str:
    if not isinstance(raw, str):
        return ""
    stripped = raw.strip()
    if (
        not stripped
        or "\x00" in stripped
        or has_control_chars(stripped)
        or has_surrogates(stripped)
    ):
        return ""
    return stripped


def _normalize_platform(
    hw_platform: object,
    dev_platform: object,
    *,
    device_type: object = None,
    product_type: object = None,
) -> str:
    """Normalize a CoreDevice platform field into canonical fabric platform slugs."""
    dtype = _clean_optional_text(device_type).lower()
    ptype = _clean_optional_text(product_type).lower()
    is_ipad_hw = "ipad" in dtype or (not dtype and ptype.startswith("ipad"))

    for candidate in (hw_platform, dev_platform):
        text = _clean_optional_text(candidate).lower()
        if not text:
            continue
        mapped = _PLATFORM_NORMALIZATION.get(text)
        if mapped == "ios" and is_ipad_hw:
            return "ipados"
        if mapped is not None:
            return mapped
        if _FABRIC_SLUG_RE.match(text) and ".." not in text:
            return text

    hint_text = dtype or ptype
    if hint_text:
        if "ipad" in hint_text:
            return "ipados"
        if "iphone" in hint_text or "ipod" in hint_text:
            return "ios"
        if "watch" in hint_text:
            return "watchos"
        if "appletv" in hint_text or "apple tv" in hint_text or hint_text == "tv":
            return "tvos"
        if "vision" in hint_text or "reality" in hint_text:
            return "visionos"
    return "unknown"


def _normalize_transport(raw_transport: object) -> tuple[str, str]:
    """Return ``(normalized_transport, raw_lower)`` for CoreDevice ``transportType``."""
    raw = _clean_optional_text(raw_transport).lower()
    if raw == "wired":
        return "usb", raw
    if raw == "localnetwork":
        return "wifi", raw
    if raw:
        return sanitize_single_line(raw, max_len=64) or "unknown", raw
    return "unknown", ""


def _classify_device_state(
    pairing_state: str,
    raw_tunnel_state: str,
    raw_transport_lower: str,
    *,
    tunnel_absent: bool = False,
) -> str:
    """Classify a physical Apple device's readiness state, failing closed.

    Only recognized positive tunnel states (``"connected"``, ``"available"``) or an
    explicitly absent/``None`` ``tunnelState`` over a paired reachable transport
    (``"wired"`` / ``"localNetwork"``) are treated as ready. Any unrecognized
    non-empty ``tunnelState`` fails closed as ``"disconnected"``.
    """
    if pairing_state != "paired":
        return "unpaired"
    if raw_tunnel_state in _DISCONNECTED_TUNNEL_STATES:
        return "disconnected"
    if raw_tunnel_state == "connected":
        return "connected"
    if raw_tunnel_state == "available":
        return "available"
    if tunnel_absent and raw_transport_lower in _REACHABLE_TRANSPORTS:
        return "available"
    return "disconnected"


def _format_runtime_token(platform_slug: str, os_version: str) -> str:
    """Format a router-compatible runtime token such as ``iOS-18.3`` or ``iOS-27.2``."""
    prefix = _PLATFORM_DISPLAY_PREFIX.get(platform_slug)
    if not prefix or not os_version:
        return ""
    if not _OS_VERSION_RE.match(os_version):
        return ""
    token = f"{prefix}-{os_version}"
    return token if _is_safe_runtime_token(token) else ""


def _extract_devicectl_error_detail(payload: Mapping[str, Any]) -> str:
    """Extract a sanitized single-line error message from a devicectl JSON payload."""
    err = payload.get("error")
    if isinstance(err, str):
        return sanitize_single_line(err, max_len=512)
    if isinstance(err, Mapping):
        parts: list[str] = []
        user_info = err.get("userInfo")
        if isinstance(user_info, Mapping):
            ns_desc = user_info.get("NSLocalizedDescription")
            if isinstance(ns_desc, Mapping):
                desc_str = ns_desc.get("string")
                if isinstance(desc_str, str) and desc_str.strip():
                    parts.append(desc_str.strip())
            elif isinstance(ns_desc, str) and ns_desc.strip():
                parts.append(ns_desc.strip())
        loc_desc = err.get("localizedDescription")
        if isinstance(loc_desc, str) and loc_desc.strip() and loc_desc.strip() not in parts:
            parts.append(loc_desc.strip())
        domain = err.get("domain")
        code = err.get("code")
        if isinstance(domain, str) and domain.strip():
            code_part = f" ({domain.strip()}"
            if isinstance(code, int) and not isinstance(code, bool):
                code_part = f"{code_part} code={code}"
            parts.append(f"{code_part})")
        if parts:
            return sanitize_single_line(" ".join(parts), max_len=512)
    return ""


def _validate_devicectl_envelope(payload: object, *, operation: str) -> dict[str, Any]:
    """Validate the standard ``xcrun devicectl --json-output`` envelope and ``info.outcome``."""
    if not isinstance(payload, dict):
        raise FabricError(f"Unexpected JSON root from {operation!r}: expected object")
    info = payload.get("info")
    if not isinstance(info, dict):
        raise FabricError(f"Unexpected JSON structure from {operation!r}: missing 'info' object")
    outcome = info.get("outcome")
    if outcome != "success":
        detail = _extract_devicectl_error_detail(payload)
        msg = f"{operation} reported outcome={outcome!r}"
        if detail:
            msg = f"{msg}: {detail}"
        raise FabricError(
            sanitize_single_line(msg, max_len=512),
            hint="Ensure the physical device is unlocked, trusted, paired, and reachable.",
        )
    return payload


def _parse_devicectl_devices_payload(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Parse an already-validated ``xcrun devicectl list devices`` JSON envelope."""
    result = payload.get("result")
    if not isinstance(result, dict) or not isinstance(result.get("devices"), list):
        raise FabricError(
            "Unexpected 'xcrun devicectl list devices' JSON structure: "
            "missing 'result.devices' list"
        )

    devices: list[dict[str, Any]] = []
    for item in result["devices"]:
        if not isinstance(item, dict):
            continue
        identifier = _clean_optional_text(item.get("identifier"))
        if not _is_safe_coredevice_id(identifier):
            continue

        hw_raw = item.get("hardwareProperties")
        hw_props: Mapping[str, Any] = hw_raw if isinstance(hw_raw, Mapping) else {}
        dev_raw = item.get("deviceProperties")
        dev_props: Mapping[str, Any] = dev_raw if isinstance(dev_raw, Mapping) else {}
        conn_raw = item.get("connectionProperties")
        conn_props: Mapping[str, Any] = conn_raw if isinstance(conn_raw, Mapping) else {}

        udid = _clean_optional_text(hw_props.get("udid"))
        marketing_name = _clean_optional_text(hw_props.get("marketingName"))
        product_type = _clean_optional_text(hw_props.get("productType"))
        name = _clean_optional_text(dev_props.get("name")) or marketing_name or identifier

        os_version = _clean_optional_text(dev_props.get("osVersionNumber"))
        plat = _normalize_platform(
            hw_props.get("platform"),
            dev_props.get("platform"),
            device_type=hw_props.get("deviceType"),
            product_type=hw_props.get("productType"),
        )
        runtime = _format_runtime_token(plat, os_version)

        pairing_state = _clean_optional_text(conn_props.get("pairingState")).lower() or "unknown"
        raw_tunnel_obj = conn_props.get("tunnelState")
        tunnel_absent = raw_tunnel_obj is None
        raw_tunnel = _clean_optional_text(raw_tunnel_obj).lower()
        tunnel_state = raw_tunnel or "unknown"
        transport, raw_transport_lower = _normalize_transport(conn_props.get("transportType"))
        state = _classify_device_state(
            pairing_state,
            raw_tunnel,
            raw_transport_lower,
            tunnel_absent=tunnel_absent,
        )

        cpu_raw = hw_props.get("cpuType")
        if isinstance(cpu_raw, Mapping):
            arch = _clean_optional_text(cpu_raw.get("name")) or "arm64"
        else:
            arch = _clean_optional_text(cpu_raw) or "arm64"

        record: dict[str, Any] = {
            "name": name,
            "device_id": identifier,
            "udid": udid,
            "platform": plat,
            "runtime": runtime,
            "os_version": os_version,
            "arch": arch,
            "state": state,
            "pairing_state": pairing_state,
            "tunnel_state": tunnel_state,
            "transport": transport,
        }
        if marketing_name:
            record["marketing_name"] = marketing_name
        if product_type:
            record["product_type"] = product_type
        devices.append(record)

    devices.sort(key=lambda d: (d["platform"], d["name"], d["device_id"]))
    return devices


def parse_devicectl_devices_json(raw: str) -> list[dict[str, Any]]:
    """Parse ``xcrun devicectl list devices --json-output`` payload deterministically.

    Validates ``info.outcome == "success"`` and ``result.devices`` as a list, then
    returns normalized device dicts sorted by ``(platform, name, device_id)``.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise FabricError("Empty JSON output from 'xcrun devicectl list devices'")
    try:
        parsed = strict_json_loads(raw)
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        raise FabricError(f"Malformed JSON from 'xcrun devicectl list devices': {exc}") from exc

    payload = _validate_devicectl_envelope(parsed, operation="xcrun devicectl list devices")
    return _parse_devicectl_devices_payload(payload)


def _is_ready_device(dev: Mapping[str, Any]) -> bool:
    return dev.get("state") in _READY_DEVICE_STATES


def _format_candidate_devices(candidates: Sequence[Mapping[str, Any]]) -> str:
    parts: list[str] = []
    for dev in candidates:
        dev_id = str(dev.get("device_id") or "")
        udid = str(dev.get("udid") or "")
        name = str(dev.get("name") or "")
        runtime = str(dev.get("runtime") or "unknown")
        state = str(dev.get("state") or "unknown")
        udid_suffix = f", udid={udid}" if udid else ""
        parts.append(
            f"{name!r} (device_id={dev_id}{udid_suffix}, runtime={runtime}, state={state})"
        )
    return ", ".join(parts)


def _match_devices_by_explicit_id(
    target: str,
    devices: Sequence[dict[str, Any]],
) -> tuple[str, list[dict[str, Any]]]:
    """Match ``target`` against ``devices`` strictly by CoreDevice ``device_id`` or ``udid``."""
    exact_id = [d for d in devices if d.get("device_id") == target]
    if exact_id:
        return "device_id", exact_id

    if _UUID_RE.match(target):
        target_lower = target.lower()
        uuid_ci = [d for d in devices if str(d.get("device_id") or "").lower() == target_lower]
        if uuid_ci:
            return "device_id", uuid_ci

    exact_udid = [d for d in devices if d.get("udid") and d.get("udid") == target]
    if exact_udid:
        return "udid", exact_udid

    return "none", []


def _match_devices_by_name(
    target: str,
    devices: Sequence[dict[str, Any]],
) -> tuple[str, list[dict[str, Any]]]:
    """Match ``target`` against ``devices`` by case-sensitive then case-insensitive name."""
    exact_name = [d for d in devices if d.get("name") == target]
    if exact_name:
        return "name", exact_name

    target_cf = target.casefold()
    ci_name = [d for d in devices if str(d.get("name") or "").casefold() == target_cf]
    if ci_name:
        return "name_ci", ci_name

    return "none", []


def _raise_device_not_ready(target: str, dev: Mapping[str, Any]) -> None:
    raise FabricError(
        f"Physical iOS device {target!r} ({dev['device_id']}) is not ready "
        f"(state={dev['state']}, pairing_state={dev['pairing_state']}, "
        f"tunnel_state={dev['tunnel_state']})",
        hint=(
            "Connect the device over USB or local Wi-Fi, unlock it, trust this Mac, "
            "and verify 'xcrun devicectl list devices' reports paired + connected/available."
        ),
    )


def _resolve_target_in_inventory(
    target: str,
    devices: Sequence[dict[str, Any]],
    *,
    label: str = "target",
) -> dict[str, Any] | None:
    """Resolve ``target`` with explicit ID/UDID precedence across the full inventory.

    1. Match explicit CoreDevice ``device_id`` or hardware ``udid`` across ALL
       discovered devices first. If matched and unavailable, raise immediately
       without falling back to another device's display name.
    2. If no ID or UDID matches anywhere, match uniquely by display ``name``
       (case-sensitive first, then case-insensitive) among paired+available
       devices, falling back to unavailable name matches to report readiness
       diagnostics.
    3. Return ``None`` only when ``target`` matches nothing in ``devices``.
    """
    id_kind, id_matches = _match_devices_by_explicit_id(target, devices)
    if len(id_matches) > 1:
        raise FabricError(
            f"Ambiguous physical iOS device {label} {target!r}: matched {len(id_matches)} "
            f"devices by {id_kind}: {_format_candidate_devices(id_matches)}",
            hint="Specify the exact CoreDevice identifier or hardware UDID.",
        )
    if len(id_matches) == 1:
        matched = id_matches[0]
        if not _is_ready_device(matched):
            _raise_device_not_ready(target, matched)
        return matched

    ready = [d for d in devices if _is_ready_device(d)]
    unavailable = [d for d in devices if not _is_ready_device(d)]

    _name_kind, ready_matches = _match_devices_by_name(target, ready)
    if len(ready_matches) == 1:
        return ready_matches[0]
    if len(ready_matches) > 1:
        raise FabricError(
            f"Ambiguous physical iOS device {label} {target!r}: matched {len(ready_matches)} "
            f"paired/available devices: {_format_candidate_devices(ready_matches)}",
            hint="Specify the exact CoreDevice identifier or hardware UDID instead of the name.",
        )

    _unavail_kind, unavail_matches = _match_devices_by_name(target, unavailable)
    if unavail_matches:
        _raise_device_not_ready(target, unavail_matches[0])

    return None


def _resolve_ready_device_from_list(
    target: str,
    devices: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Resolve ``target`` uniquely among paired+available devices, failing closed otherwise."""
    matched = _resolve_target_in_inventory(target, devices, label="target")
    if matched is not None:
        return matched
    raise FabricError(
        f"Physical iOS device {target!r} not found among paired, reachable devices",
        hint="Verify the device is connected and paired via 'xcrun devicectl list devices'.",
    )


def _remaining_timeout(default_timeout: float, deadline: float | None, *, operation: str) -> float:
    """Return remaining timeout strictly bounded by ``deadline`` with zero upward clamping."""
    if deadline is None:
        return default_timeout
    rem = deadline - time.monotonic()
    if rem <= 0.0:
        raise FabricError(f"{operation} timed out before starting")
    return min(default_timeout, rem)


class PhysicalIosDriver:
    """First-class non-destructive driver for physical Apple devices via ``xcrun devicectl``."""

    def __init__(
        self,
        *,
        node_id: str = _DEFAULT_NODE_ID,
        paths: SimboxPaths | None = None,
        devicectl_timeout: float = _DEFAULT_DEVICECTL_TIMEOUT,
    ) -> None:
        self._node_id = validate_fabric_slug(node_id, "node_id")
        if paths is not None and not isinstance(paths, SimboxPaths):
            raise FabricError(f"paths must be a SimboxPaths or None, got {type(paths).__name__}")
        self._paths = paths
        self._devicectl_timeout = validate_positive_timeout(
            devicectl_timeout,
            "devicectl_timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )
        self._transition_lock = threading.Lock()
        self._last_boot_transition: dict[str, Any] | None = None
        self._host_check_lock = threading.Lock()
        self._verified_apple_hardware = False

    @property
    def node_id(self) -> str:
        return self._node_id

    @property
    def backend(self) -> BackendKind:
        return BackendKind.PHYSICAL_IOS

    @property
    def provenance(self) -> HardwareProvenance:
        with self._host_check_lock:
            if sys.platform == "darwin" and self._verified_apple_hardware:
                return HardwareProvenance.PHYSICAL_DEVICE
            return HardwareProvenance.EXTERNAL_PROVIDER

    @property
    def last_boot_transition(self) -> dict[str, Any] | None:
        """Return a thread-safe snapshot of the per-attempt boot transition ledger."""
        with self._transition_lock:
            return None if self._last_boot_transition is None else dict(self._last_boot_transition)

    @last_boot_transition.setter
    def last_boot_transition(self, value: dict[str, Any] | None) -> None:
        with self._transition_lock:
            self._last_boot_transition = None if value is None else dict(value)

    @staticmethod
    def _duration_ms(started: float) -> float:
        return round(max(0.0, (time.monotonic() - started) * 1000.0), 2)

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
                hint="Verify the physical device is awake, unlocked, and reachable via devicectl.",
            ) from exc
        except (SimboxError, OSError, ValueError) as exc:
            raise FabricError(
                f"Failed to execute {cmd[0]!r}: {exc}",
                hint="Verify Xcode Command Line Tools and 'xcrun devicectl' are installed.",
            ) from exc

    def _darwin_tool_runner(
        self,
        argv: Sequence[str],
        timeout: float,
        max_bytes: int,
    ) -> subprocess.CompletedProcess[str]:
        return self._run_tool(argv, timeout=timeout, max_bytes=max_bytes)

    def _verify_genuine_apple_host(
        self,
        *,
        host_arch: str | None = None,
        deadline: float | None = None,
    ) -> None:
        """Verify genuine Apple Darwin hardware, caching positive verification only."""
        with self._host_check_lock:
            if self._verified_apple_hardware:
                return

        resolved_arch = host_arch if host_arch is not None else normalize_host_arch()
        check = probe_darwin_hardware_provenance(
            host_os="darwin",
            host_arch=resolved_arch,
            run_tool=self._darwin_tool_runner,
            timeout=_SYSCTL_TIMEOUT_SECONDS,
            deadline=deadline,
        )
        if check.is_genuine_apple_hardware:
            with self._host_check_lock:
                self._verified_apple_hardware = True
            return

        detail = sanitize_warning(
            check.warning
            or "Genuine Apple hardware could not be verified on this Darwin host; failing closed"
        )
        raise FabricError(
            detail,
            hint=(
                "Run physical-ios operations on a genuine Apple Mac or verified Apple Silicon "
                "VirtualMac."
            ),
        )

    def _require_darwin_xcrun(self, *, deadline: float | None = None) -> str:
        if sys.platform != "darwin":
            raise FabricError(
                "Physical iOS driver requires a macOS (darwin) host",
                hint="Run on a genuine Apple Mac with Xcode 15+ and 'xcrun devicectl'.",
            )
        self._verify_genuine_apple_host(deadline=deadline)
        xcrun_bin = shutil.which("xcrun")
        if not xcrun_bin:
            raise FabricError(
                "Required macOS tool 'xcrun' was not found on PATH",
                hint="Install Xcode 15+ or Xcode Command Line Tools to use 'xcrun devicectl'.",
            )
        return xcrun_bin

    def _run_devicectl_json(
        self,
        argv_builder: Callable[[Path], list[str]],
        *,
        json_filename: str,
        operation: str,
        timeout: float,
    ) -> dict[str, Any]:
        """Run a ``devicectl --json-output`` command in a private ``0o700`` temp directory."""
        try:
            tmp_dir = Path(tempfile.mkdtemp(prefix="simbox-devicectl-"))
        except OSError as exc:
            raise FabricError(
                f"Failed to create private temp directory for {operation}: {exc}"
            ) from exc

        try:
            try:
                os.chmod(tmp_dir, 0o700)
            except OSError as exc:
                raise FabricError(
                    f"Failed to secure temp directory permissions for {operation}: {exc}"
                ) from exc

            tmp_json = tmp_dir / json_filename
            argv = argv_builder(tmp_json)
            proc = self._run_tool(argv, timeout=timeout, max_bytes=_MAX_TOOL_OUTPUT_BYTES)

            if proc.returncode != 0:
                detail_parts: list[str] = []
                # Best-effort extraction of structured devicectl JSON error when present.
                with contextlib.suppress(OSError, UnicodeDecodeError, ValueError, TypeError):
                    if os.path.lexists(tmp_json):
                        err_bytes = read_bounded_regular_bytes(
                            tmp_json, _MAX_DEVICECTL_JSON_BYTES, follow_symlinks=False
                        )
                        err_obj = strict_json_loads(err_bytes.decode("utf-8"))
                        if isinstance(err_obj, Mapping):
                            json_detail = _extract_devicectl_error_detail(err_obj)
                            if json_detail:
                                detail_parts.append(json_detail)
                stdio_detail = sanitize_single_line(proc.stderr or proc.stdout, max_len=512)
                if stdio_detail and stdio_detail not in detail_parts:
                    detail_parts.append(stdio_detail)
                detail = "; ".join(detail_parts)
                msg = f"{operation} failed (exit {proc.returncode})"
                if detail:
                    msg = f"{msg}: {detail}"
                raise FabricError(
                    sanitize_single_line(msg, max_len=512),
                    hint="Verify the device is unlocked, paired, and reachable via devicectl.",
                )

            try:
                raw_bytes = read_bounded_regular_bytes(
                    tmp_json,
                    _MAX_DEVICECTL_JSON_BYTES,
                    follow_symlinks=False,
                )
            except OSError as exc:
                raise FabricError(
                    f"Failed to read JSON output from {operation}: {exc}",
                    hint=(
                        "Ensure Xcode 15+ is selected so 'xcrun devicectl' supports --json-output."
                    ),
                ) from exc

            try:
                raw_text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise FabricError(f"Invalid UTF-8 JSON output from {operation}: {exc}") from exc

            try:
                parsed = strict_json_loads(raw_text)
            except (json.JSONDecodeError, ValueError, TypeError) as exc:
                raise FabricError(f"Malformed JSON output from {operation}: {exc}") from exc

            return _validate_devicectl_envelope(parsed, operation=operation)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def _list_devices_with_xcrun(
        self,
        xcrun_bin: str,
        *,
        deadline: float | None = None,
    ) -> list[dict[str, Any]]:
        effective_timeout = _remaining_timeout(
            self._devicectl_timeout,
            deadline,
            operation="xcrun devicectl list devices",
        )
        payload = self._run_devicectl_json(
            lambda tmp_json: [
                xcrun_bin,
                "devicectl",
                "list",
                "devices",
                "--json-output",
                str(tmp_json),
            ],
            json_filename="devices.json",
            operation="xcrun devicectl list devices",
            timeout=effective_timeout,
        )
        return _parse_devicectl_devices_payload(payload)

    def probe_capabilities(
        self,
        *,
        node_id: str | None = None,
        labels: tuple[str, ...] = (),
        deadline: float | None = None,
    ) -> NodeCapabilityManifest:
        """Probe genuine Apple Darwin host and attached paired physical iOS devices."""
        effective_node_id = (
            self._node_id if node_id is None else validate_fabric_slug(node_id, "node_id")
        )
        if not isinstance(labels, tuple):
            raise FabricError(f"labels must be a tuple of strings, got {type(labels).__name__}")
        caller_labels = merge_labels(labels)

        effective_deadline: float | None = None
        if deadline is not None:
            effective_deadline = validate_finite_float(
                deadline,
                label="deadline",
                error_cls=FabricError,
            )

        probed_at = utc_now_iso()
        host_arch = normalize_host_arch()
        cpu_cores = host_cpu_cores()

        # Non-Darwin hosts MUST fail closed as UNSUPPORTED with zero subprocess calls.
        if sys.platform != "darwin":
            with self._host_check_lock:
                self._verified_apple_hardware = False
            return NodeCapabilityManifest(
                node_id=effective_node_id,
                backend=self.backend,
                provenance=HardwareProvenance.EXTERNAL_PROVIDER,
                status=NodeStatus.UNSUPPORTED,
                host_os=normalize_host_os(),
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
                warnings=("physical-ios driver requires a macOS (darwin) host",),
                probed_at=probed_at,
            )

        hw_check = probe_darwin_hardware_provenance(
            host_os="darwin",
            host_arch=host_arch,
            run_tool=self._darwin_tool_runner,
            timeout=_SYSCTL_TIMEOUT_SECONDS,
            deadline=effective_deadline,
        )

        if not hw_check.is_genuine_apple_hardware:
            with self._host_check_lock:
                self._verified_apple_hardware = False
            warn = sanitize_warning(
                hw_check.warning
                or (
                    "Genuine Apple hardware could not be verified on this Darwin host; "
                    "failing closed"
                )
            )
            return NodeCapabilityManifest(
                node_id=effective_node_id,
                backend=self.backend,
                provenance=hw_check.provenance,
                status=NodeStatus.UNSUPPORTED,
                host_os="darwin",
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
                labels=merge_labels(("local", "physical-ios", "physical-device"), caller_labels),
                warnings=(warn,),
                probed_at=probed_at,
            )

        with self._host_check_lock:
            self._verified_apple_hardware = True

        memory_gb, memory_measured = probe_darwin_memory_gb_checked(
            run_tool=self._darwin_tool_runner,
            timeout=_SYSCTL_TIMEOUT_SECONDS,
            deadline=effective_deadline,
        )
        probe_warnings: list[str] = []
        if not memory_measured:
            memory_gb = 0.0
            probe_warnings.append(
                "Host memory could not be determined via 'sysctl -n hw.memsize'; "
                "reporting unknown memory (0.0 GiB)"
            )

        base_labels = ("local", "physical-ios", "physical-device", "apple-hardware")
        xcrun_bin = shutil.which("xcrun")
        if not xcrun_bin:
            return NodeCapabilityManifest(
                node_id=effective_node_id,
                backend=self.backend,
                provenance=HardwareProvenance.PHYSICAL_DEVICE,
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
                labels=merge_labels(base_labels, caller_labels),
                warnings=(
                    *probe_warnings,
                    "xcrun not found on PATH; install Xcode 15+ or Command Line Tools "
                    "for physical iOS device orchestration",
                ),
                probed_at=probed_at,
            )

        try:
            devices = self._list_devices_with_xcrun(xcrun_bin, deadline=effective_deadline)
        except FabricError as exc:
            return NodeCapabilityManifest(
                node_id=effective_node_id,
                backend=self.backend,
                provenance=HardwareProvenance.PHYSICAL_DEVICE,
                status=NodeStatus.DEGRADED,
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
                labels=merge_labels(base_labels, caller_labels),
                warnings=(*probe_warnings, sanitize_warning(str(exc))),
                probed_at=probed_at,
            )

        ready_devices = [
            d
            for d in devices
            if _is_ready_device(d) and d.get("platform") in PHYSICAL_IOS_SUPPORTED_PLATFORMS
        ]
        if not ready_devices:
            if devices:
                offline_warning = (
                    f"Detected {len(devices)} physical Apple device(s) via xcrun devicectl, "
                    "but none are paired and reachable"
                )
            else:
                offline_warning = (
                    "No paired, reachable physical Apple devices detected via xcrun devicectl"
                )
            return NodeCapabilityManifest(
                node_id=effective_node_id,
                backend=self.backend,
                provenance=HardwareProvenance.PHYSICAL_DEVICE,
                status=NodeStatus.OFFLINE,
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
                labels=merge_labels(base_labels, caller_labels),
                warnings=(*probe_warnings, offline_warning),
                probed_at=probed_at,
            )

        platforms = tuple(
            sorted(
                {
                    str(d["platform"])
                    for d in ready_devices
                    if d.get("platform") in PHYSICAL_IOS_SUPPORTED_PLATFORMS
                }
            )
        )
        runtimes_seen: set[str] = set()
        runtimes_ordered: list[str] = []
        for dev in ready_devices:
            rt = str(dev.get("runtime") or "")
            if rt and _is_safe_runtime_token(rt) and rt not in runtimes_seen:
                runtimes_seen.add(rt)
                runtimes_ordered.append(rt)

        detected_transports = {str(d.get("transport") or "") for d in ready_devices}
        transport_labels = tuple(t for t in ("usb", "wifi") if t in detected_transports)

        return NodeCapabilityManifest(
            node_id=effective_node_id,
            backend=self.backend,
            provenance=HardwareProvenance.PHYSICAL_DEVICE,
            status=NodeStatus.READY,
            host_os="darwin",
            host_arch=host_arch,
            cpu_cores=cpu_cores,
            memory_gb=memory_gb,
            gpu_available=True,
            gpu_name="Apple Device Metal",
            kvm_available=False,
            xcode_version=None,
            engine_version="devicectl",
            supported_platforms=platforms,
            supported_runtimes=tuple(runtimes_ordered),
            supported_steps=PHYSICAL_IOS_SUPPORTED_STEPS,
            labels=merge_labels(base_labels, transport_labels, caller_labels),
            warnings=tuple(probe_warnings),
            probed_at=probed_at,
        )

    def list_devices(self) -> list[dict[str, Any]]:
        """Return structured metadata for all physical Apple devices reported by ``devicectl``."""
        xcrun_bin = self._require_darwin_xcrun()
        return self._list_devices_with_xcrun(xcrun_bin)

    def _resolve_device_for_spec(
        self,
        spec: DeviceSpec,
        devices: Sequence[dict[str, Any]],
    ) -> dict[str, Any]:
        """Resolve a paired+available physical device matching ``spec`` without mutating devices."""
        req_platform = spec.platform.strip().lower()
        if req_platform not in PHYSICAL_IOS_SUPPORTED_PLATFORMS:
            allowed = ", ".join(sorted(PHYSICAL_IOS_SUPPORTED_PLATFORMS))
            raise FabricError(
                f"Physical iOS driver does not support platform {spec.platform!r}",
                hint=f"Supported physical Apple device platforms: {allowed}.",
            )

        def _verify_platform_and_runtime(dev: dict[str, Any]) -> dict[str, Any]:
            if dev["platform"] != req_platform:
                raise FabricError(
                    f"Physical device {dev['name']!r} ({dev['device_id']}) has platform "
                    f"{dev['platform']!r}, which does not match requested platform "
                    f"{spec.platform!r}",
                    hint="Update DeviceSpec.platform or select a matching physical device.",
                )
            if spec.runtime is not None:
                dev_rt = str(dev.get("runtime") or "")
                if not dev_rt or not runtime_matches(
                    spec.runtime, (dev_rt,), platform=spec.platform
                ):
                    raise FabricError(
                        f"Physical device {dev['name']!r} ({dev['device_id']}) runs "
                        f"{dev_rt or 'unknown'!r}, which does not match requested runtime "
                        f"{spec.runtime!r}",
                        hint=(
                            "Update DeviceSpec.runtime or connect a device running that OS version."
                        ),
                    )
            return dev

        # 1. Try explicit match by spec.name (CoreDevice ID / hardware UDID across full inventory,
        # then unique display name).
        name_match = _resolve_target_in_inventory(spec.name, devices, label="name")
        if name_match is not None:
            return _verify_platform_and_runtime(name_match)

        # 2. Try matching spec.preset by CoreDevice ID / hardware UDID across full inventory,
        # then unique display name.
        preset_match = _resolve_target_in_inventory(spec.preset, devices, label="preset")
        if preset_match is not None:
            return _verify_platform_and_runtime(preset_match)

        # 3. Try matching spec.preset against hardware marketingName / productType.
        ready = [d for d in devices if _is_ready_device(d)]
        preset_cf = spec.preset.casefold()
        model_ready = [
            d
            for d in ready
            if str(d.get("marketing_name") or "").casefold() == preset_cf
            or str(d.get("product_type") or "").casefold() == preset_cf
        ]
        if model_ready:
            plat_matched = [d for d in model_ready if d["platform"] == req_platform]
            if not plat_matched:
                raise FabricError(
                    f"Physical device(s) matching model {spec.preset!r} do not match requested "
                    f"platform {spec.platform!r}: {_format_candidate_devices(model_ready)}",
                    hint="Align DeviceSpec.platform with the attached physical hardware.",
                )
            if spec.runtime is not None:
                rt_matched = [
                    d
                    for d in plat_matched
                    if d.get("runtime")
                    and runtime_matches(spec.runtime, (str(d["runtime"]),), platform=spec.platform)
                ]
                if not rt_matched:
                    raise FabricError(
                        f"Physical device(s) matching model {spec.preset!r} do not match requested "
                        f"runtime {spec.runtime!r}: {_format_candidate_devices(plat_matched)}",
                        hint=(
                            "Update DeviceSpec.runtime or connect a device running that OS version."
                        ),
                    )
                plat_matched = rt_matched
            if len(plat_matched) == 1:
                return plat_matched[0]
            raise FabricError(
                f"Ambiguous physical iOS device model {spec.preset!r}: matched "
                f"{len(plat_matched)} paired/available devices: "
                f"{_format_candidate_devices(plat_matched)}",
                hint=(
                    "Specify the exact CoreDevice identifier, hardware UDID, or unique device name."
                ),
            )

        raise FabricError(
            f"No paired, reachable physical device matched name={spec.name!r} or "
            f"preset={spec.preset!r} (platform={spec.platform!r}, runtime={spec.runtime!r})",
            hint=(
                "Physical devices cannot be created automatically; connect and pair a device "
                "and verify it appears in 'xcrun devicectl list devices'."
            ),
        )

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        """Verify an existing paired+available physical device matches ``spec`` (never mutates)."""
        if not isinstance(spec, DeviceSpec):
            raise FabricError(f"spec must be a DeviceSpec, got {type(spec).__name__}")
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        if spec.platform.strip().lower() not in PHYSICAL_IOS_SUPPORTED_PLATFORMS:
            allowed = ", ".join(sorted(PHYSICAL_IOS_SUPPORTED_PLATFORMS))
            raise FabricError(
                f"Physical iOS driver does not support platform {spec.platform!r}",
                hint=f"Supported physical Apple device platforms: {allowed}.",
            )

        started = time.monotonic()
        if dry_run:
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="ensure-device",
                device=spec.name,
                detail=(
                    f"[dry-run] Would verify paired physical {spec.platform} device matching "
                    f"{spec.name!r} (preset={spec.preset!r}, runtime={spec.runtime!r})"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "dry_run": True,
                    "action": "verified",
                    "created": False,
                    "lifecycle_transition": "noop",
                    "prior_state": "running",
                    "already_booted": True,
                    "platform": spec.platform,
                    "preset": spec.preset,
                    "runtime": spec.runtime,
                },
            )

        devices = self.list_devices()
        dev = self._resolve_device_for_spec(spec, devices)
        # Note: topology._extract_result_udid rejects differing data['udid'] vs data['device_id'].
        # Emit the CoreDevice identifier in 'device_id' and the hardware ECID UDID in
        # 'hardware_udid' so topology state tracking remains single-identity and consistent.
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="ensure-device",
            device=spec.name,
            detail=(
                f"Verified paired physical {dev['platform']} device {dev['name']!r} "
                f"({dev['device_id']}, transport={dev['transport']}, state={dev['state']})"
            ),
            duration_ms=self._duration_ms(started),
            data={
                "action": "verified",
                "created": False,
                "lifecycle_transition": "already_exists",
                "prior_state": "running",
                "already_booted": True,
                "device_id": dev["device_id"],
                "hardware_udid": dev["udid"],
                "device_name": dev["name"],
                "platform": dev["platform"],
                "runtime": dev["runtime"],
                "state": dev["state"],
                "transport": dev["transport"],
            },
        )

    def boot_device(
        self,
        device_name: str,
        *,
        preset: str | None = None,
        dry_run: bool = False,
    ) -> DriverActionResult:
        """Verify target physical device is paired+available without claiming boot ownership."""
        with self._transition_lock:
            self._last_boot_transition = {
                "device": device_name if isinstance(device_name, str) else "",
                "prior_state": "unknown",
                "attempted": False,
                "did_transition": False,
                "cleanup_attempted": False,
                "cleanup_succeeded": None,
            }

        validated_name = _validate_device_identifier(device_name)
        with self._transition_lock:
            if self._last_boot_transition is not None:
                self._last_boot_transition["device"] = validated_name

        validated_preset = None if preset is None else validate_driver_preset(preset)
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")

        started = time.monotonic()
        if dry_run:
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=_to_result_device_slug(validated_name),
                detail=(
                    f"[dry-run] Would verify physical iOS device {validated_name!r} "
                    "is paired and reachable (non-destructive; no power/boot mutation)"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "dry_run": True,
                    "action": "already_running",
                    "lifecycle_transition": "noop",
                    "prior_state": "running",
                    "already_booted": True,
                    "partial_boot": False,
                    "device_name": validated_name,
                    "preset": validated_preset,
                },
            )

        devices = self.list_devices()
        dev = _resolve_ready_device_from_list(validated_name, devices)

        with self._transition_lock:
            self._last_boot_transition = {
                "device": dev["device_id"],
                "prior_state": "running",
                "attempted": False,
                "did_transition": False,
                "cleanup_attempted": False,
                "cleanup_succeeded": None,
            }

        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="boot-device",
            device=_to_result_device_slug(validated_name, dev["device_id"]),
            detail=(
                f"Physical {dev['platform']} device {dev['name']!r} ({dev['device_id']}) "
                f"is paired and {dev['state']} (already running; non-destructive)"
            ),
            duration_ms=self._duration_ms(started),
            data={
                "action": "already_running",
                "lifecycle_transition": "already_running",
                "prior_state": "running",
                "already_booted": True,
                "partial_boot": False,
                "device_id": dev["device_id"],
                "hardware_udid": dev["udid"],
                "device_name": dev["name"],
                "platform": dev["platform"],
                "runtime": dev["runtime"],
                "state": dev["state"],
                "transport": dev["transport"],
            },
        )

    def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
        """Fail closed: never stop, reboot, or power off an externally managed physical device."""
        validated_name = _validate_device_identifier(device_name)
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")

        started = time.monotonic()
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="stop-device",
            device=_to_result_device_slug(validated_name),
            detail=(
                f"Refusing to stop or power off physical iOS device {validated_name!r}: "
                "physical devices are non-destructive and externally managed"
            ),
            duration_ms=self._duration_ms(started),
            data={
                "supported": False,
                "non_destructive": True,
                "dry_run": dry_run,
                "device_name": validated_name,
            },
        )

    def install_app(
        self,
        device_name: str,
        app_path: Path,
        *,
        timeout: float = 120.0,
    ) -> DriverActionResult:
        """Install a signed ``.app`` directory or ``.ipa`` file via ``xcrun devicectl``."""
        validated_name = _validate_device_identifier(device_name)
        validated_timeout = validate_positive_timeout(
            timeout,
            "timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )
        expanded_app = _validate_raw_path(app_path, "app_path")

        # Validate suffix BEFORE resolving symlinks (COMMON_ISSUES §8 & §9).
        suffix = expanded_app.suffix.lower()
        if suffix not in {".app", ".ipa"}:
            raise FabricError(
                f"Expected a .app bundle directory or .ipa archive, got: {app_path}",
                hint="Pass a signed .app directory or .ipa file built for physical Apple devices.",
            )

        resolved_app = _resolve_path_safe(expanded_app, "app_path")
        try:
            st = os.stat(resolved_app)
        except OSError as exc:
            raise FabricError(
                f"App artifact does not exist or cannot be accessed: {app_path} ({exc})",
                hint="Verify the .app bundle directory or .ipa file exists before installing.",
            ) from exc

        if suffix == ".app" and not stat.S_ISDIR(st.st_mode):
            raise FabricError(
                f"App bundle path must be a directory: {app_path}",
                hint="Pass an unpacked .app directory or a regular .ipa file.",
            )
        if suffix == ".ipa" and not stat.S_ISREG(st.st_mode):
            raise FabricError(
                f"IPA path must be a regular file: {app_path}",
                hint="Pass a regular .ipa archive file or an unpacked .app directory.",
            )

        started = time.monotonic()
        deadline = started + validated_timeout
        xcrun_bin = self._require_darwin_xcrun(deadline=deadline)
        devices = self._list_devices_with_xcrun(xcrun_bin, deadline=deadline)
        dev = _resolve_ready_device_from_list(validated_name, devices)
        identifier = dev["device_id"]

        install_timeout = _remaining_timeout(
            validated_timeout,
            deadline,
            operation="xcrun devicectl device install app",
        )
        payload = self._run_devicectl_json(
            lambda tmp_json: [
                xcrun_bin,
                "devicectl",
                "device",
                "install",
                "app",
                "--device",
                identifier,
                "--json-output",
                str(tmp_json),
                "--",
                str(resolved_app),
            ],
            json_filename="install.json",
            operation="xcrun devicectl device install app",
            timeout=install_timeout,
        )

        installed_bundle_id: str | None = None
        result = payload.get("result")
        if isinstance(result, Mapping):
            installed_apps = result.get("installedApplications")
            if isinstance(installed_apps, list) and installed_apps:
                first_app = installed_apps[0]
                if isinstance(first_app, Mapping):
                    bid = _clean_optional_text(first_app.get("bundleID"))
                    if bid:
                        installed_bundle_id = bid

        data: dict[str, Any] = {
            "device_id": identifier,
            "hardware_udid": dev["udid"],
            "device_name": dev["name"],
            "app_path": str(resolved_app),
        }
        if installed_bundle_id is not None:
            data["bundle_id"] = installed_bundle_id

        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="install-app",
            device=_to_result_device_slug(validated_name, identifier),
            detail=(
                f"Installed {resolved_app.name} on physical {dev['platform']} device "
                f"{dev['name']!r} ({identifier})"
            ),
            duration_ms=self._duration_ms(started),
            artifacts=(str(resolved_app),),
            data=data,
        )

    def launch_app(
        self,
        device_name: str,
        bundle_id: str,
        *,
        args: tuple[str, ...] = (),
        timeout: float = 60.0,
    ) -> DriverActionResult:
        """Launch an installed app via ``xcrun devicectl device process launch``."""
        validated_name = _validate_device_identifier(device_name)
        validated_bundle = validate_driver_bundle_id(bundle_id)
        if ".." in validated_bundle:
            raise FabricError(
                f"Invalid bundle_id {bundle_id!r}",
                hint="Pass a valid bundle identifier such as com.example.app.",
            )
        validated_args = validate_driver_launch_args(args)
        validated_timeout = validate_positive_timeout(
            timeout,
            "timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )

        started = time.monotonic()
        deadline = started + validated_timeout
        xcrun_bin = self._require_darwin_xcrun(deadline=deadline)
        devices = self._list_devices_with_xcrun(xcrun_bin, deadline=deadline)
        dev = _resolve_ready_device_from_list(validated_name, devices)
        identifier = dev["device_id"]

        launch_timeout = _remaining_timeout(
            validated_timeout,
            deadline,
            operation="xcrun devicectl device process launch",
        )

        def _build_launch_argv(tmp_json: Path) -> list[str]:
            cmd = [
                xcrun_bin,
                "devicectl",
                "device",
                "process",
                "launch",
                "--device",
                identifier,
                "--json-output",
                str(tmp_json),
                validated_bundle,
            ]
            if validated_args:
                cmd.append("--")
                cmd.extend(validated_args)
            return cmd

        payload = self._run_devicectl_json(
            _build_launch_argv,
            json_filename="launch.json",
            operation="xcrun devicectl device process launch",
            timeout=launch_timeout,
        )

        launched_pid: int | None = None
        result = payload.get("result")
        if isinstance(result, Mapping):
            proc_info = result.get("process")
            if isinstance(proc_info, Mapping):
                raw_pid = proc_info.get("processIdentifier")
                if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid > 0:
                    launched_pid = raw_pid

        detail = (
            f"Launched {validated_bundle} on physical {dev['platform']} device "
            f"{dev['name']!r} ({identifier})"
        )
        if launched_pid is not None:
            detail = f"{detail} (pid={launched_pid})"

        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="launch-app",
            device=_to_result_device_slug(validated_name, identifier),
            detail=detail,
            duration_ms=self._duration_ms(started),
            data={
                "device_id": identifier,
                "hardware_udid": dev["udid"],
                "device_name": dev["name"],
                "bundle_id": validated_bundle,
                "pid": launched_pid,
                "args": list(validated_args),
            },
        )

    def screenshot(
        self,
        device_name: str,
        output_path: Path,
        *,
        timeout: float = 30.0,
    ) -> DriverActionResult:
        """Fail closed: direct host screenshot capture is unsupported via ``xcrun devicectl``."""
        validated_name = _validate_device_identifier(device_name)
        _validate_raw_path(output_path, "output_path")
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
            device=_to_result_device_slug(validated_name),
            detail=(
                "Direct host screenshot capture is unsupported for physical iOS devices "
                "via xcrun devicectl"
            ),
            duration_ms=self._duration_ms(started),
            data={
                "supported": False,
                "device_name": validated_name,
                "output_path": str(output_path),
            },
        )


__all__ = [
    "PHYSICAL_IOS_SUPPORTED_PLATFORMS",
    "PHYSICAL_IOS_SUPPORTED_STEPS",
    "PhysicalIosDriver",
    "parse_devicectl_devices_json",
]

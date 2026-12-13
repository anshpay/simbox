"""First-class Native macOS Driver for Simbox's Open Execution Fabric.

Bridges genuine Apple macOS hosts (``xcrun simctl`` and ``xcodebuild``) into the
``SimboxDriver`` structural protocol with ``BackendKind.MAC_NATIVE`` and
verified hardware provenance (``HardwareProvenance.APPLE_HARDWARE`` only when
genuine Apple hardware or an Apple Silicon Virtualization.framework / Tart VM
is verified, failing closed otherwise).
"""

from __future__ import annotations

import contextlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from simbox._png import parse_and_validate_png_bytes
from simbox.core.fs import (
    MAX_PNG_FILE_BYTES,
    fsync_dir,
    read_bounded_regular_bytes,
)
from simbox.core.subproc import c_locale_env, run_bounded
from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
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
    DYNAMIC_TYPE_TO_SIMCTL,
    capture_app_preferences_defaults,
    copy_contained_regular_files,
    restore_contained_regular_files,
    sanitize_detail,
    serialize_plist_defaults,
    validate_dynamic_type,
    validate_tcc_permissions,
    validate_ui_appearance,
    validate_ui_locale,
    validate_ui_posture,
)
from simbox.fabric.router import runtime_matches
from simbox.paths import SimboxPaths

_DEFAULT_NODE_ID = "local-mac-native"
_DEFAULT_SIMCTL_TIMEOUT = 60.0
_MIN_BOOTSTATUS_TIMEOUT = 180.0
_PROBE_TIMEOUT_SECONDS = 15.0
_SYSCTL_TIMEOUT_SECONDS = 5.0
_MAX_TIMEOUT_SECONDS = 86400.0
_MAX_SIMCTL_JSON_BYTES = 4 * 1024 * 1024
_MAX_TOOL_OUTPUT_BYTES = 256 * 1024
_MAX_XCTEST_CAPTURE_BYTES = 256 * 1024
_MAX_SUMMARY_CHARS = 4096
_TRUNCATED_OUTPUT_PREFIX = "[output truncated]\n"

ALL_MAC_NATIVE_STEPS: tuple[StepKind, ...] = (
    StepKind.BOOT,
    StepKind.DEV_RUN,
    StepKind.BUILD,
    StepKind.TEST,
    StepKind.XCTEST,
    StepKind.KMP_LINK,
    StepKind.XCODE_ASSET,
    StepKind.SIGN,
    StepKind.ARCHIVE,
    StepKind.RELEASE,
    StepKind.VERIFY,
    StepKind.SWEEP,
)

_SIMCTL_ONLY_STEPS: tuple[StepKind, ...] = (
    StepKind.BOOT,
    StepKind.DEV_RUN,
    StepKind.VERIFY,
    StepKind.SWEEP,
)

_XCODE_NON_SIMCTL_STEPS: tuple[StepKind, ...] = (
    StepKind.BUILD,
    StepKind.TEST,
    StepKind.KMP_LINK,
    StepKind.XCODE_ASSET,
    StepKind.SIGN,
    StepKind.ARCHIVE,
    StepKind.RELEASE,
)

_UUID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\Z"
)
_FABRIC_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,254}\Z")
_ONLY_TESTING_RE = re.compile(
    r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}(?:/[A-Za-z0-9_][A-Za-z0-9._()-]{0,255}){0,2}\Z"
)
_XCODE_VERSION_LINE_RE = re.compile(r"^[ \t]*Xcode[ \t]+([0-9]+(?:\.[0-9]+){1,2})[ \t]*\Z")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z")
_LAUNCH_PID_RE = re.compile(r":[ \t]*([0-9]+)[ \t]*\Z")

_APPLE_SILICON_ARCHES: frozenset[str] = frozenset({"arm64", "aarch64"})
_INTEL_MAC_ARCHES: frozenset[str] = frozenset({"x86_64", "amd64"})
_APPLE_BARE_METAL_MODEL_RE = re.compile(
    r"^(?:Mac(?:Book(?:Air|Pro)?|mini|Pro|Studio)?|iMac(?:Pro)?|Xserve)(?:[0-9]+,[0-9]+)?\Z",
    re.ASCII,
)
_APPLE_VIRTUAL_MAC_MODEL_RE = re.compile(
    r"^VirtualMac(?:[0-9]+,[0-9]+)?\Z",
    re.ASCII,
)
_LINUX_KVM_HYPERVISOR_MARKERS: tuple[str, ...] = (
    "common kvm",
    "qemu",
    "kvm",
    "bochs",
    "reims",
)
_OTHER_NON_APPLE_HYPERVISOR_MARKERS: tuple[str, ...] = (
    "vmware",
    "virtualbox",
    "vbox",
    "parallels",
    "xen",
    "hyper-v",
    "hyperv",
    "bhyve",
)
_NON_APPLE_CPU_VENDOR_MARKERS: tuple[str, ...] = (
    "amd",
    "ryzen",
    "epyc",
    "athlon",
    "threadripper",
    "cyrix",
    "via",
    "centaur",
    "hygon",
    "zhaoxin",
    "virtual cpu",
)
_XEN_MARKER_RE = re.compile(r"(?<![a-z])xen", re.ASCII)
_VIA_MARKER_RE = re.compile(r"(?<![a-z])via(?![a-z])", re.ASCII)
_PLATFORM_ALIASES: dict[str, tuple[str, ...]] = {
    "ios": ("ios", "ipados"),
    "ipados": ("ipados",),
    "watchos": ("watchos",),
    "tvos": ("tvos",),
    "xros": ("visionos",),
    "visionos": ("visionos",),
    "macos": ("macos",),
}
_SPEC_PLATFORM_TO_RUNTIME_PLATFORMS: dict[str, frozenset[str]] = {
    "ios": frozenset({"ios"}),
    "ipados": frozenset({"ipados", "ios"}),
    "watchos": frozenset({"watchos"}),
    "tvos": frozenset({"tvos"}),
    "visionos": frozenset({"visionos", "xros"}),
    "xros": frozenset({"visionos", "xros"}),
    "macos": frozenset({"macos"}),
}


def _sanitize_multiline_text(text: str, *, max_chars: int = _MAX_SUMMARY_CHARS) -> str:
    """Strip disallowed control/surrogate characters and bound text length."""
    cleaned_chars: list[str] = []
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            continue
        if code in (0x09, 0x0A, 0x0D) or (0x20 <= code != 0x7F):
            cleaned_chars.append(ch)
    cleaned = "".join(cleaned_chars)
    if len(cleaned) <= max_chars:
        return cleaned
    prefix = "[truncated]\n"
    keep = max(1, max_chars - len(prefix))
    return prefix + cleaned[-keep:]


def _normalize_simctl_prior_state(raw_state: object) -> str:
    """Normalize a CoreSimulator device state into canonical ``prior_state`` labels."""
    if not isinstance(raw_state, str) or not raw_state.strip():
        return "unknown"
    lower = raw_state.strip().lower()
    if lower in {"booted", "running"}:
        return "running"
    if lower in {"shutdown", "stopped", "creating"}:
        return "stopped"
    if lower in {"booting", "shutting down"}:
        return lower
    return _sanitize_single_line(lower, max_chars=64) or "unknown"


def _sanitize_single_line(text: str, *, max_chars: int = 512) -> str:
    """Normalize text to a single-line warning/detail string safe for fabric models."""
    single = " ".join(_sanitize_multiline_text(text, max_chars=max_chars * 2).split())
    if len(single) <= max_chars:
        return single
    return single[: max_chars - 3] + "..."


def _validate_device_identifier(value: object, field_name: str = "device_name") -> str:
    """Validate a simulator device name or UDID against option injection and control chars."""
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


def _validate_udid(value: object, field_name: str = "udid") -> str:
    """Validate a CoreSimulator UUID strictly."""
    if not isinstance(value, str) or not _UUID_RE.match(value):
        raise FabricError(f"Invalid {field_name}: {value!r}")
    return value


def _validate_bundle_id(value: object) -> str:
    """Validate an Apple bundle identifier against option injection and control chars."""
    if not isinstance(value, str) or not value:
        raise FabricError("bundle_id must be a non-empty string")
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        raise FabricError("bundle_id must not contain control or surrogate characters")
    if value.startswith("-") or ".." in value or "/" in value or "\\" in value:
        raise FabricError(f"Invalid bundle_id: {value!r}")
    if not _BUNDLE_ID_RE.match(value):
        raise FabricError(f"Invalid bundle_id: {value!r}")
    return value


def _validate_preset_or_runtime(value: object, field_name: str) -> str:
    """Validate a simulator device-type preset or runtime token."""
    if not isinstance(value, str) or not value:
        raise FabricError(f"{field_name} must be a non-empty string")
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"{field_name} must not contain control or surrogate characters")
    if value != value.strip():
        raise FabricError(f"{field_name} must not have leading or trailing whitespace")
    if value.startswith("-") or ".." in value or "/" in value or "\\" in value:
        raise FabricError(f"Invalid {field_name}: {value!r}")
    if len(value) > 128:
        raise FabricError(f"{field_name} exceeds maximum length of 128 characters")
    return value


def _validate_launch_args(args: object) -> tuple[str, ...]:
    """Validate application launch arguments passed after bundle_id."""
    if not isinstance(args, tuple):
        raise FabricError(f"args must be a tuple of strings, got {type(args).__name__}")
    validated: list[str] = []
    for idx, item in enumerate(args):
        if not isinstance(item, str):
            raise FabricError(f"args[{idx}] must be a string, got {type(item).__name__}")
        if "\x00" in item or has_control_chars(item) or has_surrogates(item):
            raise FabricError(f"args[{idx}] must not contain control or surrogate characters")
        if len(item) > 4096:
            raise FabricError(f"args[{idx}] exceeds maximum length of 4096 characters")
        validated.append(item)
    return tuple(validated)


def _validate_only_testing(only_testing: object) -> tuple[str, ...]:
    """Validate xcodebuild -only-testing: targets against injection and control chars."""
    if not isinstance(only_testing, tuple):
        raise FabricError(
            f"only_testing must be a tuple of strings, got {type(only_testing).__name__}"
        )
    validated: list[str] = []
    for idx, target in enumerate(only_testing):
        if not isinstance(target, str) or not target:
            raise FabricError(f"only_testing[{idx}] must be a non-empty string")
        if "\x00" in target or has_control_chars(target) or has_surrogates(target):
            raise FabricError(
                f"only_testing[{idx}] must not contain control or surrogate characters"
            )
        if target != target.strip():
            raise FabricError(f"only_testing[{idx}] must not have leading or trailing whitespace")
        if target.startswith("-"):
            raise FabricError(f"only_testing[{idx}] must not start with '-'")
        if ".." in target or "\\" in target or "//" in target:
            raise FabricError(f"Invalid only_testing[{idx}] target: {target!r}")
        if not _ONLY_TESTING_RE.match(target):
            raise FabricError(f"Invalid only_testing[{idx}] target: {target!r}")
        validated.append(target)
    return tuple(validated)


def _validate_raw_path(path: object, field_name: str) -> Path:
    """Validate a local path for NUL/CR/LF/control chars/surrogates BEFORE resolve()."""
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
    """Resolve an already-validated expanded path safely into FabricError."""
    try:
        resolved = expanded.resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise FabricError(f"Failed to resolve {field_name} {expanded}: {exc}") from exc
    resolved_str = str(resolved)
    if resolved_str.startswith("-"):
        raise FabricError(f"Resolved {field_name} must not start with '-': {resolved_str!r}")
    return resolved


def _to_result_device_slug(device_name: str, udid: str | None = None) -> str:
    """Return a DriverActionResult-compliant fabric slug for a device identifier."""
    if ".." not in device_name and _FABRIC_SLUG_RE.match(device_name):
        return device_name
    if udid is not None and _FABRIC_SLUG_RE.match(udid):
        return udid
    collapsed = re.sub(r"[^A-Za-z0-9._-]+", "-", device_name).strip(".-_")
    collapsed = re.sub(r"\.\.+", ".", collapsed)[:128]
    if collapsed and _FABRIC_SLUG_RE.match(collapsed):
        return collapsed
    return "mac-simulator"


def _normalize_host_arch(raw_arch: str) -> str:
    cleaned = raw_arch.strip()
    if cleaned and ".." not in cleaned and _FABRIC_SLUG_RE.match(cleaned):
        return cleaned
    return "unknown"


def _dedupe_labels(items: list[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    ordered: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return tuple(ordered)


def _infer_runtime_platform(name: str, identifier: str) -> str:
    """Infer Apple simulator platform name when omitted from simctl runtime JSON."""
    combined = f"{name} {identifier}".lower()
    if "watchos" in combined:
        return "watchOS"
    if "tvos" in combined:
        return "tvOS"
    if "visionos" in combined or "xros" in combined:
        return "visionOS"
    if "ipados" in combined:
        return "iPadOS"
    if "ios" in combined:
        return "iOS"
    if "macos" in combined:
        return "macOS"
    return ""


def _parse_availability_flag(entry: dict[str, Any]) -> bool:
    raw_available = entry.get("isAvailable")
    if isinstance(raw_available, bool):
        return raw_available
    if raw_available is None:
        raw_availability = entry.get("availability")
        if isinstance(raw_availability, str):
            return raw_availability.strip().lower() in {"(available)", "available"}
    return False


def _is_safe_runtime_token(value: str) -> bool:
    if not value or len(value) > 128:
        return False
    if value != value.strip():
        return False
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        return False
    return not (value.startswith("-") or ".." in value or "/" in value or "\\" in value)


def _is_stdout_truncated(proc: subprocess.CompletedProcess[str]) -> bool:
    """Return True if a bounded subprocess result had its stdout truncated."""
    if getattr(proc, "stdout_truncated", False) is True:
        return True
    if getattr(proc, "truncated", False) is True:
        return True
    return isinstance(proc.stdout, str) and proc.stdout.startswith(_TRUNCATED_OUTPUT_PREFIX)


def _runtime_matches_platform(runtime_platform: str, spec_platform: str) -> bool:
    """Return True only when a CoreSimulator runtime platform satisfies ``spec_platform``."""
    rt_plat = runtime_platform.strip().lower()
    req_plat = spec_platform.strip().lower()
    if not rt_plat or not req_plat:
        return False
    allowed = _SPEC_PLATFORM_TO_RUNTIME_PLATFORMS.get(req_plat)
    if allowed is not None:
        return rt_plat in allowed
    return rt_plat == req_plat


def _canonical_runtime_tokens(rt: dict[str, Any]) -> list[str]:
    """Build self-describing canonical runtime records for router/driver matching.

    Emits full records (e.g. ``"iOS 27.2 (27B123)"`` and the CoreSimulator
    identifier) without leaking bare uncontextualized build IDs or redundant
    bare display names alongside them. Only emits a bare build ID when
    platform, version, name, and identifier are all genuinely unknown.
    """
    identifier = str(rt.get("identifier") or "").strip()
    name = str(rt.get("name") or "").strip()
    plat = str(rt.get("platform") or "").strip()
    version = str(rt.get("version") or "").strip()
    build = str(rt.get("buildversion") or "").strip()

    candidates: list[str] = []
    if identifier:
        candidates.append(identifier)

    has_structured_record = False
    if plat and version:
        candidates.append(f"{plat} {version} ({build})" if build else f"{plat} {version}")
        has_structured_record = True
    elif plat and build:
        candidates.append(f"{plat} ({build})")
        has_structured_record = True
    elif name and name != identifier:
        if build and f"({build})" not in name:
            candidates.append(f"{name} ({build})")
        else:
            candidates.append(name)
        has_structured_record = True
    elif version:
        candidates.append(f"{version} ({build})" if build else version)
        has_structured_record = True

    if build and not has_structured_record and not identifier:
        candidates.append(build)

    tokens: list[str] = []
    for token in candidates:
        if _is_safe_runtime_token(token) and token not in tokens:
            tokens.append(token)
    return tokens


def _normalize_device_type_token(value: str) -> str:
    """Normalize a CoreSimulator deviceTypeIdentifier or display preset name for matching."""
    text = value.strip()
    prefix = "com.apple.CoreSimulator.SimDeviceType."
    if text.lower().startswith(prefix.lower()):
        text = text[len(prefix) :]
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _device_type_matches_preset(device_type_id: str, preset: str) -> bool:
    """Return True when ``device_type_id`` matches the requested device ``preset``."""
    norm_dev = _normalize_device_type_token(device_type_id)
    norm_preset = _normalize_device_type_token(preset)
    return bool(norm_dev) and norm_dev == norm_preset


def _format_candidate_devices(candidates: list[dict[str, Any]]) -> str:
    """Format candidate simulator UDIDs, runtimes, and states for ambiguity diagnostics."""
    parts: list[str] = []
    for dev in candidates:
        udid = str(dev.get("udid", ""))
        runtime = str(dev.get("runtime", "unknown"))
        state = str(dev.get("state", "Unknown"))
        parts.append(f"{udid} (runtime={runtime}, state={state})")
    return ", ".join(parts)


def parse_xcode_version(stdout: str) -> str | None:
    """Parse ``xcodebuild -version`` output using strict ASCII digits only."""
    if not isinstance(stdout, str) or not stdout:
        return None
    for line in stdout.splitlines():
        match = _XCODE_VERSION_LINE_RE.match(line)
        if match is not None:
            return match.group(1)
    return None


def parse_simctl_devices_json(raw: str) -> list[dict[str, Any]]:
    """Parse ``xcrun simctl list devices --json`` deterministically.

    Returns normalized dicts containing ``name``, ``udid``, ``state``,
    ``isAvailable``, and ``runtime`` (plus optional ``deviceTypeIdentifier``
    when present) sorted by ``(runtime, name, udid)``.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise FabricError("Empty JSON output from 'xcrun simctl list devices --json'")
    if raw.startswith(_TRUNCATED_OUTPUT_PREFIX):
        raise FabricError(
            "Truncated JSON output from 'xcrun simctl list devices --json'",
            hint="Structured simctl JSON exceeded the bounded output limit and cannot be parsed.",
        )
    try:
        payload = strict_json_loads(raw)
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        raise FabricError(f"Malformed JSON from 'xcrun simctl list devices --json': {exc}") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("devices"), dict):
        raise FabricError(
            "Unexpected 'xcrun simctl list devices --json' structure: missing 'devices' object"
        )

    devices: list[dict[str, Any]] = []
    raw_devices: dict[Any, Any] = payload["devices"]
    for runtime_key in sorted(k for k in raw_devices if isinstance(k, str)):
        if "\x00" in runtime_key or has_control_chars(runtime_key) or has_surrogates(runtime_key):
            continue
        raw_list = raw_devices[runtime_key]
        if not isinstance(raw_list, list):
            continue
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            raw_name = item.get("name")
            raw_udid = item.get("udid")
            if not isinstance(raw_name, str) or not isinstance(raw_udid, str):
                continue
            name = raw_name.strip()
            udid = raw_udid.strip()
            if not name or not udid:
                continue
            if (
                has_control_chars(name)
                or has_surrogates(name)
                or has_control_chars(udid)
                or has_surrogates(udid)
            ):
                continue
            raw_state = item.get("state")
            state_str = raw_state.strip() if isinstance(raw_state, str) else ""
            if not state_str or has_control_chars(state_str) or has_surrogates(state_str):
                state_str = "Unknown"
            normalized: dict[str, Any] = {
                "name": name,
                "udid": udid,
                "state": state_str,
                "isAvailable": _parse_availability_flag(item),
                "runtime": runtime_key,
            }
            raw_device_type = item.get("deviceTypeIdentifier")
            if isinstance(raw_device_type, str):
                device_type = raw_device_type.strip()
                if (
                    device_type
                    and not has_control_chars(device_type)
                    and not has_surrogates(device_type)
                ):
                    normalized["deviceTypeIdentifier"] = device_type
            devices.append(normalized)

    devices.sort(key=lambda d: (d["runtime"], d["name"], d["udid"]))
    return devices


def parse_simctl_runtimes_json(raw: str) -> list[dict[str, Any]]:
    """Parse ``xcrun simctl list runtimes --json`` deterministically.

    Extracts ``identifier``, ``name``, ``version``, ``buildversion``,
    ``platform``, and ``isAvailable`` sorted by ``(platform, version, identifier)``.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise FabricError("Empty JSON output from 'xcrun simctl list runtimes --json'")
    if raw.startswith(_TRUNCATED_OUTPUT_PREFIX):
        raise FabricError(
            "Truncated JSON output from 'xcrun simctl list runtimes --json'",
            hint="Structured simctl JSON exceeded the bounded output limit and cannot be parsed.",
        )
    try:
        payload = strict_json_loads(raw)
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        raise FabricError(
            f"Malformed JSON from 'xcrun simctl list runtimes --json': {exc}"
        ) from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("runtimes"), list):
        raise FabricError(
            "Unexpected 'xcrun simctl list runtimes --json' structure: missing 'runtimes' array"
        )

    runtimes: list[dict[str, Any]] = []
    for item in payload["runtimes"]:
        if not isinstance(item, dict):
            continue
        raw_identifier = item.get("identifier")
        if not isinstance(raw_identifier, str):
            continue
        identifier = raw_identifier.strip()
        if not identifier or has_control_chars(identifier) or has_surrogates(identifier):
            continue

        raw_name = item.get("name")
        name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else identifier
        if has_control_chars(name) or has_surrogates(name):
            name = identifier

        raw_version = item.get("version")
        version = raw_version.strip() if isinstance(raw_version, str) else ""
        if has_control_chars(version) or has_surrogates(version):
            version = ""

        raw_build = item.get("buildversion")
        buildversion = raw_build.strip() if isinstance(raw_build, str) else ""
        if has_control_chars(buildversion) or has_surrogates(buildversion):
            buildversion = ""

        raw_platform = item.get("platform")
        plat = (
            raw_platform.strip() if isinstance(raw_platform, str) and raw_platform.strip() else ""
        )
        if not plat or has_control_chars(plat) or has_surrogates(plat):
            plat = _infer_runtime_platform(name, identifier)

        runtimes.append(
            {
                "identifier": identifier,
                "name": name,
                "version": version,
                "buildversion": buildversion,
                "platform": plat,
                "isAvailable": _parse_availability_flag(item),
            }
        )

    runtimes.sort(key=lambda rt: (rt["platform"], rt["version"], rt["identifier"]))
    return runtimes


class MacNativeDriver:
    """Native macOS execution driver using ``xcrun simctl`` and ``xcodebuild``."""

    def __init__(
        self,
        *,
        node_id: str = _DEFAULT_NODE_ID,
        paths: SimboxPaths | None = None,
        simctl_timeout: float = _DEFAULT_SIMCTL_TIMEOUT,
    ) -> None:
        self._node_id = validate_fabric_slug(node_id, "node_id")
        self._paths = paths
        self._simctl_timeout = validate_positive_timeout(
            simctl_timeout,
            "simctl_timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )
        self._probed_provenance: HardwareProvenance | None = None
        self.last_boot_transition: dict[str, Any] | None = None

    @property
    def node_id(self) -> str:
        return self._node_id

    @property
    def backend(self) -> BackendKind:
        return BackendKind.MAC_NATIVE

    @property
    def provenance(self) -> HardwareProvenance:
        if self._probed_provenance is not None:
            return self._probed_provenance
        if sys.platform != "darwin":
            return HardwareProvenance.EXTERNAL_PROVIDER
        host_arch = _normalize_host_arch(platform.machine() or "unknown")
        probed, _warning = self._probe_darwin_hardware_provenance(host_arch=host_arch)
        self._probed_provenance = probed
        return probed

    def _require_binary(self, name: str, *, hint: str) -> str:
        located = shutil.which(name)
        if not located:
            raise FabricError(
                f"Required macOS tool {name!r} was not found on PATH",
                hint=hint,
            )
        return located

    def _run_tool(
        self,
        argv: list[str],
        *,
        timeout: float,
        max_bytes: int = _MAX_TOOL_OUTPUT_BYTES,
    ) -> subprocess.CompletedProcess[str]:
        if not argv:
            raise FabricError("Command argv must not be empty")
        try:
            return run_bounded(
                argv,
                env=c_locale_env(),
                cwd=None,
                timeout=timeout,
                max_bytes=max_bytes,
            )
        except subprocess.TimeoutExpired as exc:
            raise FabricError(
                f"Command timed out after {timeout:g}s: {' '.join(argv)}",
                hint="Inspect command arguments and simulator/Xcode health, or increase timeout.",
            ) from exc
        except (OSError, ValueError) as exc:
            raise FabricError(
                f"Failed to execute {argv[0]!r}: {exc}",
                hint="Inspect command arguments and simulator/Xcode health, or increase timeout.",
            ) from exc

    def _read_sysctl(self, sysctl_bin: str, key: str) -> tuple[str | None, str | None]:
        """Read a single Darwin sysctl value with explicit timeout and LC_ALL=C."""
        try:
            proc = self._run_tool(
                [sysctl_bin, "-n", key],
                timeout=_SYSCTL_TIMEOUT_SECONDS,
                max_bytes=_MAX_TOOL_OUTPUT_BYTES,
            )
        except FabricError as exc:
            return None, _sanitize_single_line(f"sysctl -n {key} failed: {exc}")
        if proc.returncode != 0:
            detail = _sanitize_single_line(proc.stderr or proc.stdout)
            msg = f"sysctl -n {key} exited with status {proc.returncode}"
            if detail:
                msg = f"{msg}: {detail}"
            return None, msg
        if _is_stdout_truncated(proc):
            return None, f"sysctl -n {key} output was truncated"
        value = proc.stdout.strip()
        if not value:
            return None, f"sysctl -n {key} returned empty output"
        if "\x00" in value or has_control_chars(value) or has_surrogates(value):
            return None, f"sysctl -n {key} returned disallowed control characters"
        return value, None

    def _probe_darwin_hardware_provenance(
        self,
        *,
        host_arch: str | None = None,
    ) -> tuple[HardwareProvenance, str | None]:
        """Verify genuine Apple hardware on Darwin hosts, failing closed on non-Apple hosts/VMs.

        Returns ``(HardwareProvenance.APPLE_HARDWARE, None)`` only when:
        - bare-metal macOS (``kern.hv_vmm_present == "0"``) with a genuine
          non-virtual Apple Mac ``hw.model`` family, architecture-consistent
          Apple Silicon (``arm64``/``aarch64`` + Apple CPU brand) or Intel
          (``x86_64``/``amd64`` + Intel CPU brand) CPU brand, and zero
          non-Apple hypervisor or CPU vendor markers; or
        - an Apple Virtualization.framework / Tart Apple Silicon VM
          (``kern.hv_vmm_present == "1"``, ``hw.model`` starting with
          ``VirtualMac``, ``arm64``/``aarch64`` arch, Apple CPU brand, and
          zero non-Apple hypervisor or CPU vendor markers).

        Otherwise fails closed with ``HardwareProvenance.LINUX_KVM`` (when
        QEMU/KVM/reims/Bochs markers are detected) or
        ``HardwareProvenance.EXTERNAL_PROVIDER`` along with an explanatory
        warning.
        """
        normalized_arch = (
            (host_arch if host_arch is not None else (platform.machine() or "unknown"))
            .strip()
            .lower()
        )
        sysctl_bin = shutil.which("sysctl")
        if not sysctl_bin:
            return (
                HardwareProvenance.EXTERNAL_PROVIDER,
                "Genuine Apple hardware could not be verified: 'sysctl' not found on PATH; "
                "failing closed",
            )

        hv_vmm_present, hv_err = self._read_sysctl(sysctl_bin, "kern.hv_vmm_present")
        hw_model, model_err = self._read_sysctl(sysctl_bin, "hw.model")
        cpu_brand, cpu_err = self._read_sysctl(sysctl_bin, "machdep.cpu.brand_string")

        combined_lower = f"{hw_model or ''} {cpu_brand or ''}".lower()
        for marker in _LINUX_KVM_HYPERVISOR_MARKERS:
            if marker in combined_lower:
                return (
                    HardwareProvenance.LINUX_KVM,
                    _sanitize_single_line(
                        "Genuine Apple hardware could not be verified: detected Linux/KVM/QEMU "
                        f"hypervisor marker {marker!r} (hv_vmm_present={hv_vmm_present!r}, "
                        f"hw.model={hw_model!r}, cpu={cpu_brand!r}); failing closed"
                    ),
                )
        for marker in _OTHER_NON_APPLE_HYPERVISOR_MARKERS:
            matched = (
                _XEN_MARKER_RE.search(combined_lower) is not None
                if marker == "xen"
                else marker in combined_lower
            )
            if matched:
                return (
                    HardwareProvenance.EXTERNAL_PROVIDER,
                    _sanitize_single_line(
                        "Genuine Apple hardware could not be verified: detected non-Apple "
                        f"hypervisor marker {marker!r} (hv_vmm_present={hv_vmm_present!r}, "
                        f"hw.model={hw_model!r}, cpu={cpu_brand!r}); failing closed"
                    ),
                )
        for marker in _NON_APPLE_CPU_VENDOR_MARKERS:
            matched = (
                _VIA_MARKER_RE.search(combined_lower) is not None
                if marker == "via"
                else marker in combined_lower
            )
            if matched:
                return (
                    HardwareProvenance.EXTERNAL_PROVIDER,
                    _sanitize_single_line(
                        "Genuine Apple hardware could not be verified: detected non-Apple "
                        f"CPU vendor marker {marker!r} (hv_vmm_present={hv_vmm_present!r}, "
                        f"hw.model={hw_model!r}, cpu={cpu_brand!r}); failing closed"
                    ),
                )

        probe_errors = [err for err in (hv_err, model_err, cpu_err) if err is not None]
        if probe_errors or hv_vmm_present is None or hw_model is None or cpu_brand is None:
            detail = "; ".join(probe_errors) if probe_errors else "incomplete sysctl output"
            return (
                HardwareProvenance.EXTERNAL_PROVIDER,
                _sanitize_single_line(
                    "Genuine Apple hardware could not be verified "
                    f"(sysctl probe failed: {detail}); failing closed"
                ),
            )

        cpu_brand_lower = cpu_brand.lower()
        is_arm64 = normalized_arch in _APPLE_SILICON_ARCHES
        is_x86_64 = normalized_arch in _INTEL_MAC_ARCHES
        cpu_mentions_apple = "apple" in cpu_brand_lower
        cpu_mentions_intel = "intel" in cpu_brand_lower

        if hv_vmm_present == "0":
            if not _APPLE_BARE_METAL_MODEL_RE.match(hw_model):
                return (
                    HardwareProvenance.EXTERNAL_PROVIDER,
                    _sanitize_single_line(
                        "Genuine Apple hardware could not be verified: unrecognized bare-metal "
                        f"hw.model={hw_model!r} (arch={normalized_arch!r}, cpu={cpu_brand!r}); "
                        "failing closed"
                    ),
                )
            if is_arm64:
                if cpu_mentions_apple and not cpu_mentions_intel:
                    return HardwareProvenance.APPLE_HARDWARE, None
                return (
                    HardwareProvenance.EXTERNAL_PROVIDER,
                    _sanitize_single_line(
                        "Genuine Apple hardware could not be verified: bare-metal Apple Silicon "
                        f"host requires an Apple CPU brand (hw.model={hw_model!r}, "
                        f"arch={normalized_arch!r}, cpu={cpu_brand!r}); failing closed"
                    ),
                )
            if is_x86_64:
                if cpu_mentions_intel and not cpu_mentions_apple:
                    return HardwareProvenance.APPLE_HARDWARE, None
                return (
                    HardwareProvenance.EXTERNAL_PROVIDER,
                    _sanitize_single_line(
                        "Genuine Apple hardware could not be verified: bare-metal x86_64 Mac "
                        f"requires an Intel CPU brand (hw.model={hw_model!r}, "
                        f"arch={normalized_arch!r}, cpu={cpu_brand!r}); failing closed"
                    ),
                )
            return (
                HardwareProvenance.EXTERNAL_PROVIDER,
                _sanitize_single_line(
                    "Genuine Apple hardware could not be verified: unsupported bare-metal "
                    f"architecture arch={normalized_arch!r} (hw.model={hw_model!r}, "
                    f"cpu={cpu_brand!r}); failing closed"
                ),
            )

        if hv_vmm_present == "1":
            if (
                _APPLE_VIRTUAL_MAC_MODEL_RE.match(hw_model)
                and is_arm64
                and cpu_mentions_apple
                and not cpu_mentions_intel
            ):
                return HardwareProvenance.APPLE_HARDWARE, None
            return (
                HardwareProvenance.EXTERNAL_PROVIDER,
                _sanitize_single_line(
                    "Genuine Apple hardware could not be verified: virtualized macOS host is not "
                    "a verified Apple Virtualization.framework / Tart Apple Silicon VM "
                    f"(hw.model={hw_model!r}, arch={normalized_arch!r}, cpu={cpu_brand!r}); "
                    "failing closed"
                ),
            )

        return (
            HardwareProvenance.EXTERNAL_PROVIDER,
            _sanitize_single_line(
                "Genuine Apple hardware could not be verified: unexpected "
                f"kern.hv_vmm_present={hv_vmm_present!r} (hw.model={hw_model!r}); failing closed"
            ),
        )

    def _probe_memory_gb(self) -> float:
        sysctl_bin = shutil.which("sysctl")
        if not sysctl_bin:
            return 1.0
        try:
            proc = self._run_tool(
                [sysctl_bin, "-n", "hw.memsize"],
                timeout=_SYSCTL_TIMEOUT_SECONDS,
                max_bytes=_MAX_TOOL_OUTPUT_BYTES,
            )
        except FabricError:
            return 1.0
        if proc.returncode != 0 or _is_stdout_truncated(proc):
            return 1.0
        raw_bytes = proc.stdout.strip()
        if not _ASCII_DIGITS_RE.match(raw_bytes):
            return 1.0
        mem_bytes = int(raw_bytes)
        if mem_bytes <= 0:
            return 1.0
        return max(1.0, round(mem_bytes / float(1024**3), 2))

    def probe_capabilities(
        self,
        *,
        node_id: str | None = None,
        labels: tuple[str, ...] = (),
    ) -> NodeCapabilityManifest:
        """Probe local macOS host capabilities, Xcode version, and simulator runtimes."""
        effective_node_id = (
            self._node_id if node_id is None else validate_fabric_slug(node_id, "node_id")
        )
        if not isinstance(labels, tuple):
            raise FabricError(f"labels must be a tuple, got {type(labels).__name__}")
        probed_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        host_arch = _normalize_host_arch(platform.machine() or "unknown")
        cpu_cores = max(1, os.cpu_count() or 1)

        # Non-darwin hosts MUST return UNSUPPORTED cleanly with zero subprocess calls.
        if sys.platform != "darwin":
            self._probed_provenance = HardwareProvenance.EXTERNAL_PROVIDER
            return NodeCapabilityManifest(
                node_id=effective_node_id,
                backend=self.backend,
                provenance=HardwareProvenance.EXTERNAL_PROVIDER,
                status=NodeStatus.UNSUPPORTED,
                host_os=sys.platform or "unknown",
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
                labels=_dedupe_labels(["local", *labels]),
                warnings=("mac-native driver requires a macOS (darwin) host",),
                probed_at=probed_at,
            )

        xcrun_bin = shutil.which("xcrun")
        xcodebuild_bin = shutil.which("xcodebuild")
        xtool_bin = shutil.which("xtool")
        probed_provenance, provenance_warning = self._probe_darwin_hardware_provenance(
            host_arch=host_arch
        )
        self._probed_provenance = probed_provenance
        memory_gb = self._probe_memory_gb()
        is_apple_silicon = host_arch.lower() in _APPLE_SILICON_ARCHES
        verified_apple_hw = probed_provenance is HardwareProvenance.APPLE_HARDWARE

        detected_labels = ["local", "macos"]
        if verified_apple_hw:
            detected_labels.append("apple-hardware")
            if is_apple_silicon:
                detected_labels.append("apple-silicon")
        if xtool_bin is not None:
            detected_labels.append("xtool")
        detected_labels.extend(labels)

        warnings: list[str] = []
        if provenance_warning is not None:
            warnings.append(provenance_warning)
        xcode_version: str | None = None
        if xcodebuild_bin is not None:
            try:
                xb_proc = self._run_tool(
                    [xcodebuild_bin, "-version"],
                    timeout=_PROBE_TIMEOUT_SECONDS,
                    max_bytes=_MAX_TOOL_OUTPUT_BYTES,
                )
            except FabricError as exc:
                warnings.append(_sanitize_single_line(f"xcodebuild -version failed: {exc}"))
            else:
                if xb_proc.returncode == 0:
                    if _is_stdout_truncated(xb_proc):
                        warnings.append(
                            "xcodebuild -version output was truncated; "
                            "unable to verify Xcode version"
                        )
                    else:
                        xcode_version = parse_xcode_version(xb_proc.stdout)
                        if xcode_version is None:
                            warnings.append(
                                "Unable to parse Xcode version from 'xcodebuild -version'"
                            )
                else:
                    detail = _sanitize_single_line(xb_proc.stderr or xb_proc.stdout)
                    msg = f"xcodebuild -version exited with status {xb_proc.returncode}"
                    if detail:
                        msg = f"{msg}: {detail}"
                    warnings.append(msg)
        else:
            warnings.append("xcodebuild not found on PATH; install Xcode for full native builds")

        runtimes: list[dict[str, Any]] = []
        simctl_ok = False
        if xcrun_bin is not None:
            try:
                rt_proc = self._run_tool(
                    [xcrun_bin, "simctl", "list", "runtimes", "--json"],
                    timeout=self._simctl_timeout,
                    max_bytes=_MAX_SIMCTL_JSON_BYTES,
                )
            except FabricError as exc:
                warnings.append(_sanitize_single_line(f"xcrun simctl list runtimes failed: {exc}"))
            else:
                if rt_proc.returncode == 0:
                    if _is_stdout_truncated(rt_proc):
                        warnings.append(
                            "xcrun simctl list runtimes --json output was truncated "
                            f"(exceeded {_MAX_SIMCTL_JSON_BYTES} bytes)"
                        )
                    else:
                        try:
                            runtimes = parse_simctl_runtimes_json(rt_proc.stdout)
                            simctl_ok = True
                        except FabricError as exc:
                            warnings.append(_sanitize_single_line(str(exc)))
                else:
                    detail = _sanitize_single_line(rt_proc.stderr or rt_proc.stdout)
                    msg = f"xcrun simctl list runtimes exited with status {rt_proc.returncode}"
                    if detail:
                        msg = f"{msg}: {detail}"
                    warnings.append(msg)
        else:
            warnings.append("xcrun not found on PATH; install Xcode Command Line Tools")

        available_runtimes = [rt for rt in runtimes if rt.get("isAvailable") is True]
        runtime_tokens: list[str] = []
        seen_runtime_tokens: set[str] = set()
        platforms: set[str] = set()
        for rt in available_runtimes:
            for token in _canonical_runtime_tokens(rt):
                if token not in seen_runtime_tokens:
                    seen_runtime_tokens.add(token)
                    runtime_tokens.append(token)
            plat_key = str(rt.get("platform") or "").strip().lower()
            if plat_key in _PLATFORM_ALIASES:
                platforms.update(_PLATFORM_ALIASES[plat_key])
            elif plat_key and _FABRIC_SLUG_RE.match(plat_key):
                platforms.add(plat_key)

        if xcode_version is not None:
            platforms.add("macos")

        if xcrun_bin is None:
            status = NodeStatus.OFFLINE
            supported_steps: tuple[StepKind, ...] = ()
        elif xcodebuild_bin is None or xcode_version is None:
            status = NodeStatus.DEGRADED
            if simctl_ok and available_runtimes:
                supported_steps = _SIMCTL_ONLY_STEPS
            else:
                supported_steps = ()
                if simctl_ok and not available_runtimes:
                    warnings.append("No available CoreSimulator runtimes installed")
        elif simctl_ok and available_runtimes:
            status = NodeStatus.READY
            supported_steps = ALL_MAC_NATIVE_STEPS
        else:
            status = NodeStatus.DEGRADED
            supported_steps = _XCODE_NON_SIMCTL_STEPS
            if simctl_ok and not available_runtimes:
                warnings.append("No available CoreSimulator runtimes installed")

        return NodeCapabilityManifest(
            node_id=effective_node_id,
            backend=self.backend,
            provenance=probed_provenance,
            status=status,
            host_os="darwin",
            host_arch=host_arch,
            cpu_cores=cpu_cores,
            memory_gb=memory_gb,
            gpu_available=True,
            gpu_name=(
                "Apple Silicon Metal" if (is_apple_silicon and verified_apple_hw) else "macOS Metal"
            ),
            kvm_available=False,
            xcode_version=xcode_version,
            engine_version=f"xcode-{xcode_version}" if xcode_version is not None else None,
            supported_platforms=tuple(sorted(platforms)),
            supported_runtimes=tuple(runtime_tokens),
            supported_steps=supported_steps,
            labels=_dedupe_labels(detected_labels),
            warnings=tuple(warnings),
            probed_at=probed_at,
        )

    def list_devices(self) -> list[dict[str, Any]]:
        """List all CoreSimulator devices via ``xcrun simctl list devices --json``."""
        xcrun_bin = self._require_binary(
            "xcrun",
            hint="Run on macOS with Xcode or Xcode Command Line Tools installed.",
        )
        proc = self._run_tool(
            [xcrun_bin, "simctl", "list", "devices", "--json"],
            timeout=self._simctl_timeout,
            max_bytes=_MAX_SIMCTL_JSON_BYTES,
        )
        if proc.returncode != 0:
            detail = _sanitize_single_line(proc.stderr or proc.stdout)
            raise FabricError(
                f"xcrun simctl list devices failed (exit {proc.returncode}): {detail}",
                hint="Verify CoreSimulator is healthy and xcode-select points to a valid Xcode.",
            )
        if _is_stdout_truncated(proc):
            raise FabricError(
                "xcrun simctl list devices --json output was truncated "
                f"(exceeded {_MAX_SIMCTL_JSON_BYTES} bytes)",
                hint="Prune unused simulators with 'xcrun simctl delete unavailable' and retry.",
            )
        return parse_simctl_devices_json(proc.stdout)

    def list_runtimes(self) -> list[dict[str, Any]]:
        """List all CoreSimulator runtimes via ``xcrun simctl list runtimes --json``."""
        xcrun_bin = self._require_binary(
            "xcrun",
            hint="Run on macOS with Xcode or Xcode Command Line Tools installed.",
        )
        proc = self._run_tool(
            [xcrun_bin, "simctl", "list", "runtimes", "--json"],
            timeout=self._simctl_timeout,
            max_bytes=_MAX_SIMCTL_JSON_BYTES,
        )
        if proc.returncode != 0:
            detail = _sanitize_single_line(proc.stderr or proc.stdout)
            raise FabricError(
                f"xcrun simctl list runtimes failed (exit {proc.returncode}): {detail}",
                hint=(
                    "Verify CoreSimulator runtimes are installed via "
                    "'xcodebuild -downloadPlatform'."
                ),
            )
        if _is_stdout_truncated(proc):
            raise FabricError(
                "xcrun simctl list runtimes --json output was truncated "
                f"(exceeded {_MAX_SIMCTL_JSON_BYTES} bytes)",
                hint="Prune unused CoreSimulator runtimes and retry.",
            )
        return parse_simctl_runtimes_json(proc.stdout)

    def _resolve_device(
        self,
        device_name: str,
        *,
        platform: str | None = None,
        runtime: str | None = None,
        allow_missing: bool = False,
    ) -> dict[str, Any] | None:
        """Resolve a simulator device by canonical UDID or unique available name."""
        validated = _validate_device_identifier(device_name)
        devices = self.list_devices()
        if _UUID_RE.match(validated):
            target_lower = validated.lower()
            for dev in devices:
                if str(dev["udid"]).lower() == target_lower:
                    return dev
            if allow_missing:
                return None
            raise FabricError(
                f"macOS simulator {validated!r} not found",
                hint="List available simulators with 'xcrun simctl list devices'.",
            )

        matches: list[dict[str, Any]] = []
        runtime_lower = runtime.lower() if runtime is not None else None
        for dev in devices:
            if dev["name"] != validated or dev.get("isAvailable") is not True:
                continue
            dev_runtime = str(dev.get("runtime") or "")
            if platform is not None:
                dev_plat = _infer_runtime_platform("", dev_runtime)
                if dev_plat and not _runtime_matches_platform(dev_plat, platform):
                    continue
            if runtime_lower is not None and dev_runtime.lower() != runtime_lower:
                continue
            matches.append(dev)

        if not matches:
            if allow_missing:
                return None
            raise FabricError(
                f"macOS simulator {validated!r} not found",
                hint="Create the device with ensure_device() or check 'xcrun simctl list devices'.",
            )
        if len(matches) > 1:
            candidates = _format_candidate_devices(matches)
            raise FabricError(
                f"Ambiguous macOS simulator name {validated!r}: matched {len(matches)} available "
                f"devices: {candidates}",
                hint=(
                    "Specify the exact simulator UDID instead of the display name, "
                    "or constrain the target runtime."
                ),
            )
        return matches[0]

    def _resolve_device_udid(self, device_name: str) -> str:
        validated = _validate_device_identifier(device_name)
        if _UUID_RE.match(validated):
            return validated
        found = self._resolve_device(validated, allow_missing=False)
        if found is None:
            raise FabricError(
                f"macOS simulator {validated!r} not found",
                hint="Create the device with ensure_device() or check 'xcrun simctl list devices'.",
            )
        return _validate_udid(found["udid"])

    def _resolve_runtime_entry(self, spec: DeviceSpec) -> dict[str, Any] | None:
        if spec.runtime is None:
            return None
        requested = _validate_preset_or_runtime(spec.runtime, "DeviceSpec.runtime")
        runtimes = self.list_runtimes()
        req_lower = requested.lower()

        exact_id_matches: list[dict[str, Any]] = []
        matches: list[dict[str, Any]] = []
        for rt in runtimes:
            if rt.get("isAvailable") is not True:
                continue
            rt_platform = str(
                rt.get("platform")
                or _infer_runtime_platform(
                    str(rt.get("name") or ""),
                    str(rt.get("identifier") or ""),
                )
            )
            if not _runtime_matches_platform(rt_platform, spec.platform):
                continue
            rt_identifier = str(rt.get("identifier") or "").strip().lower()
            if rt_identifier and req_lower == rt_identifier:
                exact_id_matches.append(rt)
            tokens = _canonical_runtime_tokens(rt)
            if tokens and runtime_matches(requested, tokens, platform=spec.platform):
                matches.append(rt)

        if len(exact_id_matches) == 1:
            return exact_id_matches[0]

        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            candidates = ", ".join(
                f"{rt['identifier']} ({rt['name']}"
                + (f", build={rt['buildversion']}" if rt.get("buildversion") else "")
                + ")"
                for rt in matches
            )
            raise FabricError(
                f"Ambiguous simulator runtime {requested!r} for platform {spec.platform!r}: "
                f"matched {len(matches)} available runtimes: {candidates}",
                hint="Specify the exact CoreSimulator runtime identifier or build version.",
            )
        raise FabricError(
            f"Requested simulator runtime {requested!r} for platform {spec.platform!r} "
            "is not available on this Mac",
            hint=(
                "Inspect installed runtimes with 'xcrun simctl list runtimes' and ensure a "
                f"matching {spec.platform!r} runtime is installed."
            ),
        )

    def _resolve_runtime_identifier(self, spec: DeviceSpec) -> str | None:
        entry = self._resolve_runtime_entry(spec)
        if entry is None:
            return None
        return str(entry["identifier"])

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        """Ensure the declared macOS simulator device exists, creating it if absent."""
        if not isinstance(spec, DeviceSpec):
            raise FabricError(f"spec must be a DeviceSpec, got {type(spec).__name__}")
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")

        started = time.monotonic()
        if dry_run:
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="ensure-device",
                device=spec.name,
                detail=(
                    f"[dry-run] Would ensure macOS simulator {spec.name!r} "
                    f"(preset={spec.preset!r}, runtime={spec.runtime!r})"
                ),
                duration_ms=round(max(0.0, (time.monotonic() - started) * 1000.0), 2),
                data={
                    "dry_run": True,
                    "lifecycle_transition": "noop",
                    "prior_state": "unknown",
                    "state": "unknown",
                    "preset": spec.preset,
                    "runtime": spec.runtime,
                    "platform": spec.platform,
                },
            )

        xcrun_bin = self._require_binary(
            "xcrun",
            hint="Run on macOS with Xcode or Xcode Command Line Tools installed.",
        )
        preset = _validate_preset_or_runtime(spec.preset, "DeviceSpec.preset")
        target_rt = self._resolve_runtime_entry(spec)
        runtime_id = str(target_rt["identifier"]) if target_rt is not None else None
        accepted_runtimes: set[str] = set()
        if target_rt is not None:
            accepted_runtimes.add(str(target_rt["identifier"]).lower())
            rt_name = str(target_rt.get("name") or "").strip().lower()
            if rt_name:
                accepted_runtimes.add(rt_name)

        devices = self.list_devices()
        if _UUID_RE.match(spec.name):
            target_lower = spec.name.lower()
            matched_udid_dev = next(
                (dev for dev in devices if str(dev["udid"]).lower() == target_lower),
                None,
            )
            if matched_udid_dev is None:
                raise FabricError(
                    f"macOS simulator UDID {spec.name!r} not found",
                    hint="Specify an existing simulator UDID or a non-UDID device name to create.",
                )
            udid = _validate_udid(matched_udid_dev["udid"])
            if matched_udid_dev.get("isAvailable") is not True:
                raise FabricError(
                    f"macOS simulator {spec.name!r} ({udid}) is not available",
                    hint="Inspect simulator availability with 'xcrun simctl list devices'.",
                )
            dev_runtime = str(matched_udid_dev.get("runtime") or "")
            dev_plat = _infer_runtime_platform("", dev_runtime)
            if dev_plat and not _runtime_matches_platform(dev_plat, spec.platform):
                raise FabricError(
                    f"Simulator {udid} uses runtime {dev_runtime!r} which does not match "
                    f"requested platform {spec.platform!r}",
                    hint=(
                        "Specify a simulator matching the declared platform or update simbox.toml."
                    ),
                )
            if accepted_runtimes and dev_runtime.lower() not in accepted_runtimes:
                raise FabricError(
                    f"Simulator {udid} uses runtime {dev_runtime!r} which does not match "
                    f"requested runtime {runtime_id!r}",
                    hint="Update the simulator runtime in simbox.toml or target a matching UDID.",
                )
            dev_type = matched_udid_dev.get("deviceTypeIdentifier")
            if isinstance(dev_type, str) and not _device_type_matches_preset(dev_type, preset):
                raise FabricError(
                    f"Simulator {udid} has device type {dev_type!r} which does not match "
                    f"requested preset {preset!r}",
                    hint="Update the preset in simbox.toml or target a matching simulator UDID.",
                )
            prior_state = _normalize_simctl_prior_state(matched_udid_dev.get("state"))
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="ensure-device",
                device=spec.name,
                detail=f"Simulator {spec.name!r} already exists ({udid})",
                duration_ms=round(max(0.0, (time.monotonic() - started) * 1000.0), 2),
                data={
                    "created": False,
                    "lifecycle_transition": "already_exists",
                    "prior_state": prior_state,
                    "udid": udid,
                    "state": matched_udid_dev["state"],
                    "runtime": matched_udid_dev["runtime"],
                },
            )

        same_name_available = [
            dev for dev in devices if dev["name"] == spec.name and dev.get("isAvailable") is True
        ]
        exact_matches: list[dict[str, Any]] = []
        for dev in same_name_available:
            dev_runtime = str(dev.get("runtime") or "")
            dev_plat = _infer_runtime_platform("", dev_runtime)
            if dev_plat and not _runtime_matches_platform(dev_plat, spec.platform):
                continue
            if accepted_runtimes and dev_runtime.lower() not in accepted_runtimes:
                continue
            dev_type = dev.get("deviceTypeIdentifier")
            if isinstance(dev_type, str) and not _device_type_matches_preset(dev_type, preset):
                continue
            exact_matches.append(dev)

        if len(exact_matches) > 1:
            candidates = _format_candidate_devices(exact_matches)
            raise FabricError(
                f"Ambiguous macOS simulator name {spec.name!r}: matched {len(exact_matches)} "
                f"available devices: {candidates}",
                hint=(
                    "Specify the exact simulator UDID instead of the display name, "
                    "or remove duplicate simulators."
                ),
            )
        if len(exact_matches) == 1:
            existing = exact_matches[0]
            udid = _validate_udid(existing["udid"])
            prior_state = _normalize_simctl_prior_state(existing.get("state"))
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="ensure-device",
                device=spec.name,
                detail=f"Simulator {spec.name!r} already exists ({udid})",
                duration_ms=round(max(0.0, (time.monotonic() - started) * 1000.0), 2),
                data={
                    "created": False,
                    "lifecycle_transition": "already_exists",
                    "prior_state": prior_state,
                    "udid": udid,
                    "state": existing["state"],
                    "runtime": existing["runtime"],
                },
            )
        if same_name_available:
            mismatched = _format_candidate_devices(same_name_available)
            raise FabricError(
                f"Simulator {spec.name!r} already exists with mismatched configuration "
                f"(requested platform={spec.platform!r}, preset={preset!r}, "
                f"runtime={runtime_id or spec.runtime!r}): {mismatched}",
                hint=(
                    "Refusing to silently reuse a simulator with a different runtime, platform, "
                    "or device type. Delete/rename the conflicting simulator or choose a "
                    "distinct device name."
                ),
            )

        cmd = [xcrun_bin, "simctl", "create", spec.name, preset]
        if runtime_id is not None:
            cmd.append(runtime_id)

        proc = self._run_tool(
            cmd,
            timeout=self._simctl_timeout,
            max_bytes=_MAX_TOOL_OUTPUT_BYTES,
        )
        if proc.returncode != 0:
            detail = _sanitize_single_line(proc.stderr or proc.stdout)
            raise FabricError(
                f"Failed to create simulator {spec.name!r} (exit {proc.returncode}): {detail}",
                hint="Verify the device preset and runtime identifier exist in CoreSimulator.",
            )
        if _is_stdout_truncated(proc):
            raise FabricError(
                f"simctl create output was truncated while creating simulator {spec.name!r}",
                hint=(
                    "Inspect 'xcrun simctl list devices' to verify whether the simulator "
                    "was created."
                ),
            )

        created_udid = _validate_udid(proc.stdout.strip(), "created simulator udid")
        created_runtime: str | None = runtime_id
        if runtime_id is None:

            def _delete_mismatched_simulator(target_udid: str) -> None:
                with contextlib.suppress(Exception):
                    self._run_tool(
                        [xcrun_bin, "simctl", "delete", target_udid],
                        timeout=min(self._simctl_timeout, 30.0),
                        max_bytes=_MAX_TOOL_OUTPUT_BYTES,
                    )

            try:
                refreshed_devices = self.list_devices()
            except FabricError as exc:
                _delete_mismatched_simulator(created_udid)
                raise FabricError(
                    f"Created simulator {spec.name!r} ({created_udid}) could not be verified "
                    f"via 'xcrun simctl list devices': {exc}",
                    hint=(
                        "Deleted the unverified simulator; inspect CoreSimulator health or "
                        "specify an explicit runtime in simbox.toml."
                    ),
                ) from exc

            created_lower = created_udid.lower()
            created_dev = next(
                (dev for dev in refreshed_devices if str(dev["udid"]).lower() == created_lower),
                None,
            )
            if created_dev is None:
                _delete_mismatched_simulator(created_udid)
                raise FabricError(
                    f"Created simulator {spec.name!r} ({created_udid}) was not found in "
                    "'xcrun simctl list devices' output",
                    hint=(
                        "Deleted the unverified simulator; inspect CoreSimulator health or "
                        "specify an explicit runtime in simbox.toml."
                    ),
                )

            dev_runtime = str(created_dev.get("runtime") or "")
            dev_plat = _infer_runtime_platform("", dev_runtime)
            if not dev_plat or not _runtime_matches_platform(dev_plat, spec.platform):
                _delete_mismatched_simulator(created_udid)
                raise FabricError(
                    f"Created simulator {spec.name!r} ({created_udid}) resolved to runtime "
                    f"{dev_runtime!r} (platform={dev_plat or 'unknown'!r}), which does not match "
                    f"requested platform {spec.platform!r}",
                    hint=(
                        "Deleted the mismatched simulator. Ensure preset matches the declared "
                        "platform or specify an explicit runtime in simbox.toml."
                    ),
                )

            dev_type = created_dev.get("deviceTypeIdentifier")
            if not isinstance(dev_type, str) or not _device_type_matches_preset(dev_type, preset):
                _delete_mismatched_simulator(created_udid)
                raise FabricError(
                    f"Created simulator {spec.name!r} ({created_udid}) has device type "
                    f"{dev_type!r}, which does not match requested preset {preset!r}",
                    hint=(
                        "Deleted the mismatched simulator. Verify the device preset name or "
                        "CoreSimulator deviceTypeIdentifier in simbox.toml."
                    ),
                )
            created_runtime = dev_runtime

        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="ensure-device",
            device=spec.name,
            detail=f"Created simulator {spec.name!r} ({created_udid})",
            duration_ms=round(max(0.0, (time.monotonic() - started) * 1000.0), 2),
            data={
                "created": True,
                "lifecycle_transition": "created",
                "prior_state": "absent",
                "state": "Shutdown",
                "udid": created_udid,
                "preset": preset,
                "runtime": created_runtime,
            },
        )

    def boot_device(
        self,
        device_name: str,
        *,
        preset: str | None = None,
        dry_run: bool = False,
    ) -> DriverActionResult:
        """Boot a macOS simulator and unconditionally verify readiness via ``bootstatus -b``."""
        boot_transition: dict[str, Any] = {
            "udid": None,
            "device": device_name,
            "prior_state": "unknown",
            "attempted": False,
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }
        self.last_boot_transition = boot_transition
        validated_name = _validate_device_identifier(device_name)
        boot_transition["device"] = validated_name
        validated_preset = None if preset is None else _validate_preset_or_runtime(preset, "preset")
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")

        started = time.monotonic()
        if dry_run:
            self.last_boot_transition = None
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=_to_result_device_slug(validated_name),
                detail=(
                    f"[dry-run] Would boot macOS simulator {validated_name!r} "
                    "and wait for 'xcrun simctl bootstatus <udid> -b'"
                ),
                duration_ms=round(max(0.0, (time.monotonic() - started) * 1000.0), 2),
                data={
                    "dry_run": True,
                    "lifecycle_transition": "noop",
                    "prior_state": "unknown",
                    "device_name": validated_name,
                    "preset": validated_preset,
                },
            )

        xcrun_bin = self._require_binary(
            "xcrun",
            hint="Run on macOS with Xcode or Xcode Command Line Tools installed.",
        )
        device = self._resolve_device(validated_name, allow_missing=True)
        if device is None:
            if validated_preset is not None and not _UUID_RE.match(validated_name):
                create_proc = self._run_tool(
                    [xcrun_bin, "simctl", "create", validated_name, validated_preset],
                    timeout=self._simctl_timeout,
                    max_bytes=_MAX_TOOL_OUTPUT_BYTES,
                )
                if create_proc.returncode != 0:
                    detail = _sanitize_single_line(create_proc.stderr or create_proc.stdout)
                    raise FabricError(
                        f"Failed to create simulator {validated_name!r} "
                        f"(exit {create_proc.returncode}): {detail}"
                    )
                if _is_stdout_truncated(create_proc):
                    raise FabricError(
                        f"simctl create output was truncated while creating simulator "
                        f"{validated_name!r}",
                        hint="Inspect 'xcrun simctl list devices' to check simulator state.",
                    )
                udid = _validate_udid(create_proc.stdout.strip(), "created simulator udid")
                already_booted = False
                prior_state = "absent"
            else:
                raise FabricError(
                    f"macOS simulator {validated_name!r} not found",
                    hint="Create the device with ensure_device() or provide a valid preset.",
                )
        else:
            udid = _validate_udid(device["udid"])
            if device.get("isAvailable") is not True:
                raise FabricError(
                    f"macOS simulator {validated_name!r} ({udid}) is not available",
                    hint="Inspect simulator availability with 'xcrun simctl list devices'.",
                )
            already_booted = str(device.get("state", "")).lower() == "booted"
            prior_state = _normalize_simctl_prior_state(device.get("state"))

        boot_transition["udid"] = udid
        boot_transition["prior_state"] = prior_state

        def _cleanup_interrupted_boot() -> None:
            boot_transition["cleanup_attempted"] = True
            try:
                shutdown_proc = run_bounded(
                    [xcrun_bin, "simctl", "shutdown", udid],
                    env=c_locale_env(),
                    cwd=None,
                    timeout=min(self._simctl_timeout, 30.0),
                    max_bytes=_MAX_TOOL_OUTPUT_BYTES,
                )
                boot_transition["cleanup_succeeded"] = shutdown_proc.returncode == 0
            except Exception:
                boot_transition["cleanup_succeeded"] = False

        did_transition = False
        if not already_booted:
            boot_transition["attempted"] = True
            try:
                boot_proc = self._run_tool(
                    [xcrun_bin, "simctl", "boot", udid],
                    timeout=self._simctl_timeout,
                    max_bytes=_MAX_TOOL_OUTPUT_BYTES,
                )
            except BaseException:
                if prior_state == "absent":
                    # This boot_device() call just created this simulator; no external owner
                    # existed, so an uncertain/interrupted boot retains ownership for cleanup.
                    boot_transition["did_transition"] = True
                raise
            if boot_proc.returncode == 0:
                did_transition = True
                boot_transition["did_transition"] = True
            else:
                stderr_lower = (boot_proc.stderr or "").lower()
                if "current state: booted" in stderr_lower:
                    already_booted = True
                    prior_state = "running"
                    boot_transition["prior_state"] = "running"
                else:
                    detail = _sanitize_single_line(boot_proc.stderr or boot_proc.stdout)
                    raise FabricError(
                        f"Failed to boot simulator {validated_name!r} ({udid}) "
                        f"(exit {boot_proc.returncode}): {detail}"
                    )

        # Unconditionally wait on bootstatus -b even when already Booted so
        # BackBoard, DataMigration, and SpringBoard finish initializing (COMMON_ISSUES §8).
        bootstatus_timeout = max(self._simctl_timeout, _MIN_BOOTSTATUS_TIMEOUT)
        bootstatus_argv = [xcrun_bin, "simctl", "bootstatus", udid, "-b"]
        try:
            status_proc = run_bounded(
                bootstatus_argv,
                env=c_locale_env(),
                cwd=None,
                timeout=bootstatus_timeout,
                max_bytes=_MAX_TOOL_OUTPUT_BYTES,
            )
        except subprocess.TimeoutExpired as exc:
            if did_transition:
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=_to_result_device_slug(validated_name, udid),
                    detail=(
                        f"Simulator {validated_name!r} ({udid}) booted but bootstatus -b "
                        f"timed out after {bootstatus_timeout:g}s"
                    ),
                    duration_ms=round(max(0.0, (time.monotonic() - started) * 1000.0), 2),
                    data={
                        "udid": udid,
                        "device_name": validated_name,
                        "already_booted": False,
                        "prior_state": prior_state,
                        "bootstatus_verified": False,
                        "lifecycle_transition": "partial_boot",
                        "partial_boot": True,
                        "timed_out": True,
                        "exit_code": None,
                    },
                )
            raise FabricError(
                f"Command timed out after {bootstatus_timeout:g}s: {' '.join(bootstatus_argv)}",
                hint="Inspect simulator logs or retry after CoreSimulator finishes dyld_sim cache.",
            ) from exc
        except (OSError, ValueError) as exc:
            if did_transition:
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=_to_result_device_slug(validated_name, udid),
                    detail=_sanitize_single_line(
                        f"Simulator {validated_name!r} ({udid}) booted but bootstatus -b "
                        f"failed to execute: {exc}"
                    ),
                    duration_ms=round(max(0.0, (time.monotonic() - started) * 1000.0), 2),
                    data={
                        "udid": udid,
                        "device_name": validated_name,
                        "already_booted": False,
                        "prior_state": prior_state,
                        "bootstatus_verified": False,
                        "lifecycle_transition": "partial_boot",
                        "partial_boot": True,
                        "timed_out": False,
                        "exit_code": None,
                    },
                )
            raise FabricError(
                f"Failed to execute {bootstatus_argv[0]!r}: {exc}",
                hint="Inspect command arguments and simulator/Xcode health, or increase timeout.",
            ) from exc
        except BaseException:
            if did_transition:
                _cleanup_interrupted_boot()
            raise

        if status_proc.returncode != 0:
            detail = _sanitize_single_line(status_proc.stderr or status_proc.stdout)
            if did_transition:
                msg = (
                    f"Simulator {validated_name!r} ({udid}) failed bootstatus check "
                    f"(exit {status_proc.returncode})"
                )
                if detail:
                    msg = f"{msg}: {detail}"
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=_to_result_device_slug(validated_name, udid),
                    detail=msg,
                    duration_ms=round(max(0.0, (time.monotonic() - started) * 1000.0), 2),
                    data={
                        "udid": udid,
                        "device_name": validated_name,
                        "already_booted": False,
                        "prior_state": prior_state,
                        "bootstatus_verified": False,
                        "lifecycle_transition": "partial_boot",
                        "partial_boot": True,
                        "timed_out": False,
                        "exit_code": status_proc.returncode,
                    },
                )
            raise FabricError(
                f"Simulator {validated_name!r} ({udid}) failed bootstatus check "
                f"(exit {status_proc.returncode}): {detail}",
                hint="Inspect simulator logs or retry after CoreSimulator finishes dyld_sim cache.",
            )

        lifecycle_transition = "already_running" if already_booted else "started"
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="boot-device",
            device=_to_result_device_slug(validated_name, udid),
            detail=f"Simulator {validated_name!r} ({udid}) booted and verified via bootstatus -b",
            duration_ms=round(max(0.0, (time.monotonic() - started) * 1000.0), 2),
            data={
                "udid": udid,
                "device_name": validated_name,
                "already_booted": already_booted,
                "prior_state": prior_state,
                "bootstatus_verified": True,
                "lifecycle_transition": lifecycle_transition,
                "partial_boot": False,
            },
        )

    def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
        """Shut down a macOS simulator device cleanly."""
        validated_name = _validate_device_identifier(device_name)
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")

        started = time.monotonic()
        if dry_run:
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="stop-device",
                device=_to_result_device_slug(validated_name),
                detail=f"[dry-run] Would shut down macOS simulator {validated_name!r}",
                duration_ms=round(max(0.0, (time.monotonic() - started) * 1000.0), 2),
                data={
                    "dry_run": True,
                    "lifecycle_transition": "noop",
                    "device_name": validated_name,
                },
            )

        xcrun_bin = self._require_binary(
            "xcrun",
            hint="Run on macOS with Xcode or Xcode Command Line Tools installed.",
        )
        device = self._resolve_device(validated_name, allow_missing=False)
        if device is None:
            raise FabricError(
                f"macOS simulator {validated_name!r} not found",
                hint="List available simulators with 'xcrun simctl list devices'.",
            )
        udid = _validate_udid(device["udid"])
        if str(device.get("state", "")).lower() == "shutdown":
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="stop-device",
                device=_to_result_device_slug(validated_name, udid),
                detail=f"Simulator {validated_name!r} ({udid}) is already shut down",
                duration_ms=round(max(0.0, (time.monotonic() - started) * 1000.0), 2),
                data={
                    "udid": udid,
                    "device_name": validated_name,
                    "already_stopped": True,
                    "lifecycle_transition": "already_stopped",
                },
            )

        proc = self._run_tool(
            [xcrun_bin, "simctl", "shutdown", udid],
            timeout=self._simctl_timeout,
            max_bytes=_MAX_TOOL_OUTPUT_BYTES,
        )
        already_stopped = False
        if proc.returncode != 0:
            stderr_lower = (proc.stderr or "").lower()
            if "current state: shutdown" in stderr_lower:
                already_stopped = True
            else:
                detail = _sanitize_single_line(proc.stderr or proc.stdout)
                raise FabricError(
                    f"Failed to shut down simulator {validated_name!r} ({udid}) "
                    f"(exit {proc.returncode}): {detail}"
                )

        lifecycle_transition = "already_stopped" if already_stopped else "stopped"
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="stop-device",
            device=_to_result_device_slug(validated_name, udid),
            detail=f"Shut down simulator {validated_name!r} ({udid})",
            duration_ms=round(max(0.0, (time.monotonic() - started) * 1000.0), 2),
            data={
                "udid": udid,
                "device_name": validated_name,
                "already_stopped": already_stopped,
                "lifecycle_transition": lifecycle_transition,
            },
        )

    def install_app(
        self,
        device_name: str,
        app_path: Path,
        *,
        timeout: float = 120.0,
    ) -> DriverActionResult:
        """Install an unpacked ``.app`` bundle onto a macOS simulator."""
        validated_name = _validate_device_identifier(device_name)
        validated_timeout = validate_positive_timeout(
            timeout,
            "timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )
        expanded_app = _validate_raw_path(app_path, "app_path")

        # Validate suffix before resolving top-level symlinks (COMMON_ISSUES §8 & §9).
        suffix = expanded_app.suffix.lower()
        if suffix == ".ipa":
            raise FabricError(
                f"Cannot install raw .ipa archive directly with simctl: {app_path}",
                hint=(
                    "xcrun simctl install requires an unpacked .app bundle directory. "
                    "Unzip the .ipa and pass Payload/<App>.app instead."
                ),
            )
        if suffix != ".app":
            raise FabricError(
                f"Expected a .app bundle directory, got: {app_path}",
                hint="Build for an Apple simulator SDK and pass the resulting .app directory.",
            )

        resolved_app = _resolve_path_safe(expanded_app, "app_path")
        if not resolved_app.exists() or not resolved_app.is_dir():
            raise FabricError(
                f"App bundle directory does not exist: {app_path}",
                hint="Verify the .app bundle was built and exists as a directory.",
            )

        started = time.monotonic()
        xcrun_bin = self._require_binary(
            "xcrun",
            hint="Run on macOS with Xcode or Xcode Command Line Tools installed.",
        )
        udid = self._resolve_device_udid(validated_name)
        proc = self._run_tool(
            [xcrun_bin, "simctl", "install", udid, str(resolved_app)],
            timeout=validated_timeout,
            max_bytes=_MAX_TOOL_OUTPUT_BYTES,
        )
        if proc.returncode != 0:
            detail = _sanitize_single_line(proc.stderr or proc.stdout)
            raise FabricError(
                f"Failed to install {resolved_app.name} on {validated_name!r} ({udid}) "
                f"(exit {proc.returncode}): {detail}"
            )

        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="install-app",
            device=_to_result_device_slug(validated_name, udid),
            detail=f"Installed {resolved_app.name} on simulator {validated_name!r} ({udid})",
            duration_ms=round((time.monotonic() - started) * 1000.0, 2),
            artifacts=(str(resolved_app),),
            data={
                "udid": udid,
                "device_name": validated_name,
                "app_path": str(resolved_app),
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
        """Launch an installed app bundle by bundle identifier on a macOS simulator."""
        validated_name = _validate_device_identifier(device_name)
        validated_bundle = _validate_bundle_id(bundle_id)
        validated_args = _validate_launch_args(args)
        validated_timeout = validate_positive_timeout(
            timeout,
            "timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )

        started = time.monotonic()
        xcrun_bin = self._require_binary(
            "xcrun",
            hint="Run on macOS with Xcode or Xcode Command Line Tools installed.",
        )
        udid = self._resolve_device_udid(validated_name)
        cmd = [xcrun_bin, "simctl", "launch", udid, validated_bundle, *validated_args]
        proc = self._run_tool(
            cmd,
            timeout=validated_timeout,
            max_bytes=_MAX_TOOL_OUTPUT_BYTES,
        )
        if proc.returncode != 0:
            detail = _sanitize_single_line(proc.stderr or proc.stdout)
            raise FabricError(
                f"Failed to launch {validated_bundle!r} on {validated_name!r} ({udid}) "
                f"(exit {proc.returncode}): {detail}"
            )

        launched_pid: int | None = None
        if not _is_stdout_truncated(proc):
            for line in proc.stdout.splitlines():
                match = _LAUNCH_PID_RE.search(line.strip())
                if match is not None:
                    launched_pid = int(match.group(1))
                    break

        detail_msg = f"Launched {validated_bundle} on simulator {validated_name!r} ({udid})"
        if launched_pid is not None:
            detail_msg = f"{detail_msg} (pid={launched_pid})"

        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="launch-app",
            device=_to_result_device_slug(validated_name, udid),
            detail=detail_msg,
            duration_ms=round((time.monotonic() - started) * 1000.0, 2),
            data={
                "udid": udid,
                "device_name": validated_name,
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
        """Capture, RFC 2083-validate, and atomically publish a simulator PNG screenshot."""
        validated_name = _validate_device_identifier(device_name)
        validated_timeout = validate_positive_timeout(
            timeout,
            "timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )
        # Validate raw path for NUL/CR/LF BEFORE calling resolve() (COMMON_ISSUES §9).
        expanded_out = _validate_raw_path(output_path, "output_path")
        if expanded_out.is_symlink():
            raise FabricError(
                f"Refusing to overwrite symlink screenshot destination: {output_path}",
                hint="Pass a regular file path inside a writable directory.",
            )
        resolved_out = _resolve_path_safe(expanded_out, "output_path")
        if resolved_out.is_dir():
            raise FabricError(
                f"Screenshot output_path must be a file path, not a directory: {output_path}"
            )

        started = time.monotonic()
        xcrun_bin = self._require_binary(
            "xcrun",
            hint="Run on macOS with Xcode or Xcode Command Line Tools installed.",
        )
        udid = self._resolve_device_udid(validated_name)

        try:
            resolved_out.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise FabricError(
                f"Failed to create screenshot output directory {resolved_out.parent}: {exc}"
            ) from exc

        # Never pass '-' to simctl io screenshot (Xcode 27.2 writes a literal '-' file).
        # Stage to a short independent sibling temp file and atomically os.replace().
        tmp_path: Path | None = None
        try:
            try:
                fd, raw_tmp = tempfile.mkstemp(
                    prefix=".simbox-shot-",
                    suffix=".png",
                    dir=resolved_out.parent,
                )
            except OSError as exc:
                raise FabricError(
                    f"Failed to create temporary screenshot file in {resolved_out.parent}: {exc}"
                ) from exc
            os.close(fd)
            tmp_path = Path(raw_tmp)

            proc = self._run_tool(
                [xcrun_bin, "simctl", "io", udid, "screenshot", "--type=png", str(tmp_path)],
                timeout=validated_timeout,
                max_bytes=_MAX_TOOL_OUTPUT_BYTES,
            )
            if proc.returncode != 0:
                detail = _sanitize_single_line(proc.stderr or proc.stdout)
                raise FabricError(
                    f"Failed to capture screenshot from {validated_name!r} ({udid}) "
                    f"(exit {proc.returncode}): {detail}"
                )

            try:
                raw_bytes = read_bounded_regular_bytes(
                    tmp_path,
                    MAX_PNG_FILE_BYTES,
                    follow_symlinks=False,
                )
            except OSError as exc:
                raise FabricError(f"Failed to read captured screenshot file: {exc}") from exc

            parsed, err = parse_and_validate_png_bytes(raw_bytes)
            if parsed is None:
                reason = err.get("reason", "invalid_png")
                raise FabricError(
                    f"Captured screenshot failed RFC 2083 PNG validation ({reason})",
                    hint="Ensure the simulator is booted and rendering before capturing.",
                )

            try:
                os.replace(tmp_path, resolved_out)
                tmp_path = None
                fsync_dir(resolved_out.parent)
            except OSError as exc:
                raise FabricError(
                    f"Failed to atomically publish screenshot to {resolved_out}: {exc}"
                ) from exc
        finally:
            if tmp_path is not None:
                with contextlib.suppress(OSError):
                    tmp_path.unlink(missing_ok=True)

        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="screenshot",
            device=_to_result_device_slug(validated_name, udid),
            detail=f"Captured {parsed.width}x{parsed.height} PNG screenshot to {resolved_out}",
            duration_ms=round((time.monotonic() - started) * 1000.0, 2),
            artifacts=(str(resolved_out),),
            data={
                "udid": udid,
                "device_name": validated_name,
                "output_path": str(resolved_out),
                "width": parsed.width,
                "height": parsed.height,
                "file_size": parsed.file_size,
            },
        )

    def run_xctest(
        self,
        device_name: str,
        xctestrun_path: Path,
        *,
        only_testing: tuple[str, ...] = (),
        timeout: float = 600.0,
    ) -> DriverActionResult:
        """Execute ``xcodebuild test-without-building`` on a macOS simulator."""
        validated_name = _validate_device_identifier(device_name)
        validated_targets = _validate_only_testing(only_testing)
        validated_timeout = validate_positive_timeout(
            timeout,
            "timeout",
            max_value=_MAX_TIMEOUT_SECONDS,
            error_cls=FabricError,
        )
        expanded_xctestrun = _validate_raw_path(xctestrun_path, "xctestrun_path")
        if expanded_xctestrun.suffix.lower() != ".xctestrun":
            raise FabricError(
                f"Expected a .xctestrun file, got: {xctestrun_path}",
                hint="Build tests with 'xcodebuild build-for-testing' to produce a .xctestrun.",
            )
        resolved_xctestrun = _resolve_path_safe(expanded_xctestrun, "xctestrun_path")
        if not resolved_xctestrun.is_file():
            raise FabricError(
                f"xctestrun file does not exist: {xctestrun_path}",
                hint="Verify the .xctestrun artifact path before running xctest.",
            )

        started = time.monotonic()
        xcodebuild_bin = self._require_binary(
            "xcodebuild",
            hint=(
                "Install full Xcode and select it with "
                "'sudo xcode-select -s /Applications/Xcode.app'."
            ),
        )
        udid = self._resolve_device_udid(validated_name)

        argv = [
            xcodebuild_bin,
            "test-without-building",
            "-xctestrun",
            str(resolved_xctestrun),
            "-destination",
            f"id={udid}",
        ]
        for target in validated_targets:
            argv.append(f"-only-testing:{target}")

        try:
            proc = run_bounded(
                argv,
                env=c_locale_env(),
                cwd=None,
                timeout=validated_timeout,
                max_bytes=_MAX_XCTEST_CAPTURE_BYTES,
            )
        except subprocess.TimeoutExpired:
            elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="run-xctest",
                device=_to_result_device_slug(validated_name, udid),
                detail=f"xcodebuild test-without-building timed out after {validated_timeout:g}s",
                duration_ms=elapsed_ms,
                artifacts=(str(resolved_xctestrun),),
                data={
                    "udid": udid,
                    "device_name": validated_name,
                    "xctestrun": str(resolved_xctestrun),
                    "only_testing": list(validated_targets),
                    "exit_code": None,
                    "timed_out": True,
                    "stdout": "",
                    "stderr": "",
                },
            )
        except OSError as exc:
            raise FabricError(
                f"Failed to execute xcodebuild: {exc}",
                hint="Verify Xcode is installed and xcodebuild is executable.",
            ) from exc

        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        stdout_summary = _sanitize_multiline_text(proc.stdout, max_chars=_MAX_SUMMARY_CHARS)
        stderr_summary = _sanitize_multiline_text(proc.stderr, max_chars=_MAX_SUMMARY_CHARS)
        ok = proc.returncode == 0
        detail = (
            f"xcodebuild test-without-building passed on {validated_name!r} ({udid})"
            if ok
            else (
                f"xcodebuild test-without-building failed on {validated_name!r} ({udid}) "
                f"(exit {proc.returncode})"
            )
        )

        return DriverActionResult(
            ok=ok,
            backend=self.backend,
            node_id=self._node_id,
            action="run-xctest",
            device=_to_result_device_slug(validated_name, udid),
            detail=detail,
            duration_ms=elapsed_ms,
            artifacts=(str(resolved_xctestrun),),
            data={
                "udid": udid,
                "device_name": validated_name,
                "xctestrun": str(resolved_xctestrun),
                "only_testing": list(validated_targets),
                "exit_code": proc.returncode,
                "timed_out": False,
                "stdout": stdout_summary,
                "stderr": stderr_summary,
            },
        )

    def configure_ui(
        self,
        device_name: str,
        *,
        appearance: str | None = None,
        dynamic_type: str | None = None,
        locale: str | None = None,
        posture: str | None = None,
        timeout: float = 30.0,
    ) -> DriverActionResult:
        """Configure macOS Simulator UI appearance, Dynamic Type, and locale via ``simctl``."""
        validated_name = _validate_device_identifier(device_name)
        clean_app = validate_ui_appearance(appearance) if appearance is not None else None
        clean_dt = validate_dynamic_type(dynamic_type) if dynamic_type is not None else None
        clean_loc = validate_ui_locale(locale) if locale is not None else None
        clean_posture = validate_ui_posture(posture) if posture is not None else None
        validated_timeout = validate_positive_timeout(
            timeout, "timeout", max_value=_MAX_TIMEOUT_SECONDS, error_cls=FabricError
        )
        started = time.monotonic()
        xcrun_bin = self._require_binary(
            "xcrun",
            hint="Run on macOS with Xcode or Xcode Command Line Tools installed.",
        )
        udid = self._resolve_device_udid(validated_name)

        applied: dict[str, str] = {}
        unsupported_axes: dict[str, str] = {}

        if clean_app is not None:
            if clean_app in {"light", "dark"}:
                proc = self._run_tool(
                    [xcrun_bin, "simctl", "ui", udid, "appearance", clean_app],
                    timeout=validated_timeout,
                    max_bytes=_MAX_TOOL_OUTPUT_BYTES,
                )
                if proc.returncode != 0:
                    detail = _sanitize_single_line(proc.stderr or proc.stdout)
                    raise FabricError(
                        f"simctl ui appearance {clean_app!r} failed (exit {proc.returncode}): "
                        f"{detail}"
                    )
                applied["appearance"] = clean_app
            else:
                unsupported_axes["appearance"] = (
                    f"{clean_app!r} has no standalone 'simctl ui appearance' toggle"
                )

        if clean_dt is not None:
            simctl_cat = DYNAMIC_TYPE_TO_SIMCTL[clean_dt]
            proc = self._run_tool(
                [xcrun_bin, "simctl", "ui", udid, "content_size", simctl_cat],
                timeout=validated_timeout,
                max_bytes=_MAX_TOOL_OUTPUT_BYTES,
            )
            if proc.returncode != 0:
                detail = _sanitize_single_line(proc.stderr or proc.stdout)
                raise FabricError(
                    f"simctl ui content_size {simctl_cat!r} failed (exit {proc.returncode}): "
                    f"{detail}"
                )
            applied["dynamic_type"] = clean_dt

        if clean_loc is not None:
            lang_tag = clean_loc.replace("_", "-")
            prior_locale: str | None = None
            try:
                read_proc = self._run_tool(
                    [
                        xcrun_bin,
                        "simctl",
                        "spawn",
                        udid,
                        "defaults",
                        "read",
                        ".GlobalPreferences",
                        "AppleLocale",
                    ],
                    timeout=validated_timeout,
                    max_bytes=_MAX_TOOL_OUTPUT_BYTES,
                )
            except (FabricError, SimboxError, OSError) as exc:
                msg = (
                    exc.message
                    if isinstance(exc, SimboxError)
                    else (str(exc) or type(exc).__name__)
                )
                raise FabricError(
                    f"Failed to read prior AppleLocale before changing locale: "
                    f"{_sanitize_single_line(msg)}",
                    hint=(
                        "Refused to overwrite AppleLocale because the existing value could not "
                        "be determined safely."
                    ),
                ) from exc
            if read_proc.returncode == 0:
                if _is_stdout_truncated(read_proc):
                    raise FabricError(
                        "Failed to read prior AppleLocale before changing locale: "
                        "defaults read output was truncated",
                        hint=(
                            "Refused to overwrite AppleLocale because the existing value could "
                            "not be determined safely."
                        ),
                    )
                prior_locale = read_proc.stdout.strip()
            else:
                read_stderr_lower = (read_proc.stderr or "").lower()
                if "does not exist" in read_stderr_lower:
                    prior_locale = None
                else:
                    detail = _sanitize_single_line(read_proc.stderr or read_proc.stdout)
                    raise FabricError(
                        f"Failed to read prior AppleLocale before changing locale "
                        f"(exit {read_proc.returncode}): {detail}",
                        hint=(
                            "Refused to overwrite AppleLocale because the existing value could "
                            "not be determined safely."
                        ),
                    )

            proc = self._run_tool(
                [
                    xcrun_bin,
                    "simctl",
                    "spawn",
                    udid,
                    "defaults",
                    "write",
                    ".GlobalPreferences",
                    "AppleLocale",
                    "-string",
                    clean_loc,
                ],
                timeout=validated_timeout,
                max_bytes=_MAX_TOOL_OUTPUT_BYTES,
            )
            if proc.returncode != 0:
                detail = _sanitize_single_line(proc.stderr or proc.stdout)
                raise FabricError(
                    f"simctl spawn defaults AppleLocale failed (exit {proc.returncode}): {detail}"
                )

            def _rollback_locale() -> str | None:
                rollback_cmd = (
                    [
                        xcrun_bin,
                        "simctl",
                        "spawn",
                        udid,
                        "defaults",
                        "write",
                        ".GlobalPreferences",
                        "AppleLocale",
                        "-string",
                        prior_locale,
                    ]
                    if prior_locale is not None
                    else [
                        xcrun_bin,
                        "simctl",
                        "spawn",
                        udid,
                        "defaults",
                        "delete",
                        ".GlobalPreferences",
                        "AppleLocale",
                    ]
                )
                try:
                    rb_proc = self._run_tool(
                        rollback_cmd,
                        timeout=validated_timeout,
                        max_bytes=_MAX_TOOL_OUTPUT_BYTES,
                    )
                except (FabricError, SimboxError, OSError) as rb_exc:
                    rb_msg = (
                        rb_exc.message
                        if isinstance(rb_exc, SimboxError)
                        else (str(rb_exc) or type(rb_exc).__name__)
                    )
                    return _sanitize_single_line(rb_msg) or type(rb_exc).__name__
                if rb_proc.returncode != 0:
                    rb_detail = _sanitize_single_line(rb_proc.stderr or rb_proc.stdout)
                    return (
                        f"exit {rb_proc.returncode}: {rb_detail}"
                        if rb_detail
                        else f"exit {rb_proc.returncode}"
                    )
                return None

            try:
                lang_proc = self._run_tool(
                    [
                        xcrun_bin,
                        "simctl",
                        "spawn",
                        udid,
                        "defaults",
                        "write",
                        ".GlobalPreferences",
                        "AppleLanguages",
                        "-array",
                        lang_tag,
                    ],
                    timeout=validated_timeout,
                    max_bytes=_MAX_TOOL_OUTPUT_BYTES,
                )
            except BaseException as lang_exc:
                rb_err = _rollback_locale()
                if rb_err is not None and isinstance(lang_exc, Exception):
                    orig_msg = (
                        lang_exc.message
                        if isinstance(lang_exc, SimboxError)
                        else (str(lang_exc) or type(lang_exc).__name__)
                    )
                    raise FabricError(
                        f"{_sanitize_single_line(orig_msg)}; "
                        f"AppleLocale rollback also failed ({rb_err})"
                    ) from lang_exc
                raise
            if lang_proc.returncode != 0:
                rb_err = _rollback_locale()
                detail = _sanitize_single_line(lang_proc.stderr or lang_proc.stdout)
                msg = (
                    f"simctl spawn defaults AppleLanguages failed (exit {lang_proc.returncode}): "
                    f"{detail}"
                )
                if rb_err is not None:
                    msg += f"; AppleLocale rollback also failed ({rb_err})"
                raise FabricError(msg)
            applied["locale"] = clean_loc

        if clean_posture is not None:
            if clean_posture == "default":
                applied["posture"] = "default"
            else:
                unsupported_axes["posture"] = (
                    f"posture {clean_posture!r} is not supported directly by local mac-native "
                    "simctl without foldable screenConfig hardware"
                )

        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="configure-ui",
            device=_to_result_device_slug(validated_name, udid),
            detail=(
                f"Configured UI axes on {validated_name!r} ({udid}): "
                + (", ".join(f"{k}={v}" for k, v in sorted(applied.items())) or "none")
            ),
            duration_ms=round((time.monotonic() - started) * 1000.0, 2),
            data={
                "udid": udid,
                "device_name": validated_name,
                "applied": applied,
                "unsupported_axes": unsupported_axes,
            },
        )

    def capture_accessibility_tree(
        self,
        device_name: str,
        *,
        timeout: float = 30.0,
    ) -> DriverActionResult:
        """Report honest a11y capture capability on local macOS ``simctl``."""
        validated_name = _validate_device_identifier(device_name)
        validate_positive_timeout(
            timeout, "timeout", max_value=_MAX_TIMEOUT_SECONDS, error_cls=FabricError
        )
        started = time.monotonic()
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="capture-a11y",
            device=_to_result_device_slug(validated_name),
            detail=(
                "xcrun simctl does not provide a native accessibility tree dump CLI; use "
                "'simbox interop agent-device' or linux-x86sim snapshot for a11y tree capture."
            ),
            duration_ms=round((time.monotonic() - started) * 1000.0, 2),
            data={"supported": False, "unsupported": True, "elements": []},
        )

    def capture_app_state(
        self,
        device_name: str,
        bundle_id: str,
        staging_dir: Path,
        *,
        timeout: float = 60.0,
    ) -> DriverActionResult:
        """Capture app container files and ``UserDefaults`` from a macOS simulator."""
        validated_name = _validate_device_identifier(device_name)
        validated_bundle = _validate_bundle_id(bundle_id)
        validated_timeout = validate_positive_timeout(
            timeout, "timeout", max_value=_MAX_TIMEOUT_SECONDS, error_cls=FabricError
        )
        stage_root = _resolve_path_safe(
            _validate_raw_path(staging_dir, "staging_dir"), "staging_dir"
        )
        started = time.monotonic()
        xcrun_bin = self._require_binary(
            "xcrun",
            hint="Run on macOS with Xcode or Xcode Command Line Tools installed.",
        )
        udid = self._resolve_device_udid(validated_name)

        cont_proc = self._run_tool(
            [xcrun_bin, "simctl", "get_app_container", udid, validated_bundle, "data"],
            timeout=validated_timeout,
            max_bytes=_MAX_TOOL_OUTPUT_BYTES,
        )
        if cont_proc.returncode != 0:
            detail = _sanitize_single_line(cont_proc.stderr or cont_proc.stdout)
            raise FabricError(
                f"simctl get_app_container failed for {validated_bundle!r} on {udid} "
                f"(exit {cont_proc.returncode}): {detail}",
                hint="Ensure the app is installed on the simulator before capturing state.",
            )
        container_raw = cont_proc.stdout.strip()
        container_path = _resolve_path_safe(
            _validate_raw_path(container_raw, "app container"), "app container"
        )
        defaults_map, exclude_paths = capture_app_preferences_defaults(
            container_path,
            validated_bundle,
            max_bytes=_MAX_SIMCTL_JSON_BYTES,
        )
        copied_files, copied_bytes = copy_contained_regular_files(
            container_path,
            stage_root / "files",
            exclude_rel_paths=exclude_paths,
        )

        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="capture-app-state",
            device=_to_result_device_slug(validated_name, udid),
            detail=(
                f"Captured {len(copied_files)} file(s) ({copied_bytes} bytes) and "
                f"{len(defaults_map)} default key(s) for {validated_bundle!r}"
            ),
            duration_ms=round((time.monotonic() - started) * 1000.0, 2),
            data={
                "udid": udid,
                "bundle_id": validated_bundle,
                "files": copied_files,
                "total_bytes": copied_bytes,
                "defaults": defaults_map,
                "permissions": {},
                "permissions_observed": False,
            },
        )

    def terminate_app(
        self,
        device_name: str,
        bundle_id: str,
        *,
        timeout: float = 30.0,
    ) -> DriverActionResult:
        """Terminate an app cleanly via ``xcrun simctl terminate`` without stopping the sim."""
        validated_name = _validate_device_identifier(device_name)
        validated_bundle = _validate_bundle_id(bundle_id)
        validated_timeout = validate_positive_timeout(
            timeout, "timeout", max_value=_MAX_TIMEOUT_SECONDS, error_cls=FabricError
        )
        started = time.monotonic()
        xcrun_bin = self._require_binary(
            "xcrun",
            hint="Run on macOS with Xcode or Xcode Command Line Tools installed.",
        )
        udid = self._resolve_device_udid(validated_name)
        proc = self._run_tool(
            [xcrun_bin, "simctl", "terminate", udid, validated_bundle],
            timeout=validated_timeout,
            max_bytes=_MAX_TOOL_OUTPUT_BYTES,
        )
        stderr_lower = (proc.stderr or "").lower()
        already_stopped = proc.returncode != 0 and (
            "found nothing to terminate" in stderr_lower or "not running" in stderr_lower
        )
        ok = proc.returncode == 0 or already_stopped
        detail = (
            f"App {validated_bundle!r} was not running on {validated_name!r} ({udid})"
            if already_stopped
            else (
                f"Terminated {validated_bundle!r} on {validated_name!r} ({udid})"
                if ok
                else _sanitize_single_line(proc.stderr or proc.stdout)
                or f"simctl terminate failed (exit {proc.returncode})"
            )
        )
        return DriverActionResult(
            ok=ok,
            backend=self.backend,
            node_id=self._node_id,
            action="terminate-app",
            device=_to_result_device_slug(validated_name, udid),
            detail=detail,
            duration_ms=round((time.monotonic() - started) * 1000.0, 2),
            data={
                "udid": udid,
                "bundle_id": validated_bundle,
                "already_stopped": already_stopped,
            },
        )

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
    ) -> DriverActionResult:
        """Restore app container files transactionally and apply TCC permissions best-effort.

        App-container files and lossless binary preference plists are staged and swapped
        transactionally with rollback on interruption. Subsequent TCC privacy updates via
        ``xcrun simctl privacy`` are non-transactional and reported per service in
        ``permissions_applied`` / ``permissions_failed``.
        """
        validated_name = _validate_device_identifier(device_name)
        validated_bundle = _validate_bundle_id(bundle_id)
        validated_timeout = validate_positive_timeout(
            timeout, "timeout", max_value=_MAX_TIMEOUT_SECONDS, error_cls=FabricError
        )
        if not isinstance(strict_permissions, bool):
            raise FabricError("strict_permissions must be a bool")
        clean_perms = validate_tcc_permissions(permissions) if permissions is not None else {}
        stage_root = _resolve_path_safe(
            _validate_raw_path(staging_dir, "staging_dir"), "staging_dir"
        )
        started = time.monotonic()

        staged_files = stage_root / "files"
        if not os.path.lexists(staged_files):
            src_files_root: Path | None = None
        elif staged_files.is_symlink() or not staged_files.is_dir():
            raise FabricError(f"Staged files path must be a real directory: {staged_files}")
        else:
            src_files_root = staged_files

        # Pre-serialize and validate defaults BEFORE touching the simulator or live container.
        extra_writes: dict[str, bytes] = {}
        defaults_written = False
        if defaults:
            extra_writes[f"Library/Preferences/{validated_bundle}.plist"] = (
                serialize_plist_defaults(defaults)
            )
            defaults_written = True

        xcrun_bin = self._require_binary(
            "xcrun",
            hint="Run on macOS with Xcode or Xcode Command Line Tools installed.",
        )
        udid = self._resolve_device_udid(validated_name)

        cont_proc = self._run_tool(
            [xcrun_bin, "simctl", "get_app_container", udid, validated_bundle, "data"],
            timeout=validated_timeout,
            max_bytes=_MAX_TOOL_OUTPUT_BYTES,
        )
        if cont_proc.returncode != 0:
            detail = _sanitize_single_line(cont_proc.stderr or cont_proc.stdout)
            raise FabricError(
                f"simctl get_app_container failed for {validated_bundle!r} on {udid} "
                f"(exit {cont_proc.returncode}): {detail}",
                hint="Install the app on the simulator before restoring state.",
            )
        container_path = _resolve_path_safe(
            _validate_raw_path(cont_proc.stdout.strip(), "app container"), "app container"
        )

        copied_files, copied_bytes = restore_contained_regular_files(
            src_files_root,
            container_path,
            extra_writes=extra_writes or None,
            replace_subdirs=True,
        )

        applied_perms: dict[str, str] = {}
        failed_perms: dict[str, str] = {}
        for svc, act in sorted(clean_perms.items()):
            try:
                perm_proc = self._run_tool(
                    [xcrun_bin, "simctl", "privacy", udid, act, svc, validated_bundle],
                    timeout=validated_timeout,
                    max_bytes=_MAX_TOOL_OUTPUT_BYTES,
                )
            except (FabricError, SimboxError, OSError) as exc:
                msg = (
                    exc.message
                    if isinstance(exc, SimboxError)
                    else (str(exc) or type(exc).__name__)
                )
                failed_perms[svc] = sanitize_detail(msg)
                continue
            if perm_proc.returncode != 0:
                detail = _sanitize_single_line(perm_proc.stderr or perm_proc.stdout)
                failed_perms[svc] = detail or f"exit {perm_proc.returncode}"
            else:
                applied_perms[svc] = act

        ok = not failed_perms
        return DriverActionResult(
            ok=ok,
            backend=self.backend,
            node_id=self._node_id,
            action="restore-app-state",
            device=_to_result_device_slug(validated_name, udid),
            detail=(
                f"Restored {len(copied_files)} file(s), defaults={defaults_written}, "
                f"and {len(applied_perms)}/{len(clean_perms)} permission(s) "
                f"for {validated_bundle!r}"
                + (
                    f"; failed permissions: {', '.join(sorted(failed_perms))}"
                    if failed_perms
                    else ""
                )
            ),
            duration_ms=round((time.monotonic() - started) * 1000.0, 2),
            data={
                "udid": udid,
                "bundle_id": validated_bundle,
                "files": copied_files,
                "total_bytes": copied_bytes,
                "defaults_written": defaults_written,
                "permissions_requested": dict(clean_perms),
                "permissions_applied": applied_perms,
                "permissions_unsupported": {},
                "permissions_failed": failed_perms,
            },
        )


__all__ = [
    "ALL_MAC_NATIVE_STEPS",
    "MacNativeDriver",
    "parse_simctl_devices_json",
    "parse_simctl_runtimes_json",
    "parse_xcode_version",
]

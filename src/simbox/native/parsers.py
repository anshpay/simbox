"""Parsers and read-only host probes for x86sim CLI output."""

from __future__ import annotations

import json
import logging
import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from simbox.core.validate import strict_json_loads
from simbox.errors import HostCheckError, SubprocessError
from simbox.native.models import (
    ASCII_FLOAT_RE,
    ASCII_UINT_RE,
    BUILD_ID_RE,
    DEFAULT_X86SIM_TIMEOUT,
    DEVICE_ID_RE,
    RESOLUTION_RE,
    RUNTIME_PLATFORM_CLI_MAP,
    SCALE_RE,
    VALID_CHECK_LEVELS,
    VALID_GPU_TYPES,
    VALID_RUNTIME_PLATFORMS,
    VALID_SIZE_UNITS,
    DarlingCliSummary,
    X86SimCheckItem,
    X86SimDevice,
    X86SimDeviceModel,
    X86SimGpu,
    X86SimGpuReport,
    X86SimPair,
    X86SimReadiness,
    X86SimRuntime,
    X86SimRuntimeDeleteResult,
    build_x86sim_argv,
    coerce_finite_float,
    coerce_non_neg_int,
    resolve_x86sim_binary,
    run_x86sim,
    validate_device_name,
    validate_timeout,
    validate_x86sim_device_path,
)
from simbox.native.presets import infer_runtime_platform
from simbox.native.xcode import x86sim_data_dir
from simbox.paths import SimboxPaths

logger = logging.getLogger("simbox.native")

_BUILD_ID_RE = BUILD_ID_RE
_x86sim_data_dir = x86sim_data_dir
_validate_device_name = validate_device_name
_strict_json_loads = strict_json_loads
_coerce_non_neg_int = coerce_non_neg_int
_coerce_finite_float = coerce_finite_float
_validate_timeout = validate_timeout
_run_x86sim = run_x86sim
_VALID_CHECK_LEVELS = VALID_CHECK_LEVELS
_VALID_GPU_TYPES = VALID_GPU_TYPES
_VALID_SIZE_UNITS = VALID_SIZE_UNITS
_VALID_RUNTIME_PLATFORMS = VALID_RUNTIME_PLATFORMS
_RUNTIME_PLATFORM_CLI_MAP = RUNTIME_PLATFORM_CLI_MAP
_ASCII_UINT_RE = ASCII_UINT_RE
_ASCII_FLOAT_RE = ASCII_FLOAT_RE
_DEVICE_ID_RE = DEVICE_ID_RE
_RESOLUTION_RE = RESOLUTION_RE
_SCALE_RE = SCALE_RE


def parse_x86sim_check_json(
    raw_json: str,
    *,
    binary_path: Path | None = None,
) -> X86SimReadiness:
    """Parse `x86sim check --json` into a validated `X86SimReadiness` summary."""
    try:
        doc = _strict_json_loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim check JSON: {exc}") from exc

    if not isinstance(doc, dict):
        raise HostCheckError("x86sim check JSON root must be an object")

    schema = _coerce_non_neg_int(doc.get("schema"))
    if schema != 1:
        raise HostCheckError(f"Unsupported x86sim check JSON schema: {doc.get('schema')!r}")

    raw_ready = doc.get("ready")
    if not isinstance(raw_ready, bool):
        raise HostCheckError(f"Invalid 'ready' field in x86sim check JSON: {raw_ready!r}")

    raw_checks = doc.get("checks")
    if not isinstance(raw_checks, list):
        raise HostCheckError("x86sim check JSON is missing 'checks' list")

    items: list[X86SimCheckItem] = []
    for entry in raw_checks:
        if not isinstance(entry, dict):
            raise HostCheckError("Invalid non-object check entry in x86sim check JSON")
        name = entry.get("name")
        level = entry.get("level")
        detail = entry.get("detail")
        fix = entry.get("fix", "")
        if not isinstance(name, str) or not name.strip():
            raise HostCheckError(f"Missing check name in x86sim check JSON: {entry!r}")
        if not isinstance(level, str) or level not in _VALID_CHECK_LEVELS:
            raise HostCheckError(f"Invalid check level {level!r} for {name!r}")
        if not isinstance(detail, str):
            raise HostCheckError(f"Invalid detail for check {name!r}")
        if not isinstance(fix, str):
            fix = ""
        items.append(X86SimCheckItem(name=name, level=level, detail=detail, fix=fix))

    asset_check_names = {"Apple's simulator parts", "Runtimes"}
    missing_assets = tuple(
        item.name for item in items if item.level == "fail" and item.name in asset_check_names
    )
    host_failures = [
        item for item in items if item.level == "fail" and item.name not in asset_check_names
    ]
    host_capable = bool(items) and not host_failures

    udmabuf_shared = any(item.level == "ok" and "udmabuf" in item.detail.lower() for item in items)
    darling_item = next((item for item in items if item.name == "Darling"), None)
    rootless_darling = bool(
        darling_item is not None
        and darling_item.level == "ok"
        and "without root" in darling_item.detail.lower()
    )
    darling_mode = "unknown"
    if darling_item is not None:
        d_low = darling_item.detail.lower()
        if darling_item.level == "fail":
            darling_mode = "unavailable"
        elif "user namespace" in d_low:
            darling_mode = "userns"
        elif "without root" in d_low or "nonroot" in d_low:
            darling_mode = "nonroot"
        elif darling_item.level == "ok":
            darling_mode = "setuid"
        else:
            darling_mode = "unavailable"

    aot_available = any(
        item.name == "Translator" and item.level == "ok" and "aot" in item.detail.lower()
        for item in items
    )
    gpu_item = next((item for item in items if item.name == "GPU for phones"), None)
    gpu_summary = gpu_item.detail if gpu_item is not None else ""

    limits_doc = doc.get("limits")
    can_boot_now = False
    mem_available_mb: int | None = None
    boot_blockers: list[str] = []
    if isinstance(limits_doc, dict):
        raw_can_boot = limits_doc.get("can_boot")
        if isinstance(raw_can_boot, bool):
            can_boot_now = raw_can_boot
        usage = limits_doc.get("usage")
        if isinstance(usage, dict):
            mem_available_mb = _coerce_non_neg_int(usage.get("mem_available_mb"))
        reasons = limits_doc.get("reasons")
        if isinstance(reasons, list):
            boot_blockers = [r for r in reasons if isinstance(r, str) and r.strip()]

    return X86SimReadiness(
        binary_path=binary_path,
        ready=raw_ready,
        host_capable=host_capable,
        udmabuf_shared=udmabuf_shared,
        rootless_darling=rootless_darling,
        aot_available=aot_available,
        can_boot_now=can_boot_now,
        mem_available_mb=mem_available_mb,
        checks=tuple(items),
        missing_assets=missing_assets,
        boot_blockers=tuple(boot_blockers),
        gpu_summary=gpu_summary,
        darling_mode=darling_mode,
    )


def parse_x86sim_gpu_json(raw_json: str) -> X86SimGpuReport:
    """Parse `x86sim gpu --json` (schema v1) into a validated `X86SimGpuReport`."""
    try:
        doc = _strict_json_loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim gpu JSON: {exc}") from exc

    if not isinstance(doc, dict):
        raise HostCheckError("x86sim gpu JSON root must be an object")
    if _coerce_non_neg_int(doc.get("schema")) != 1:
        raise HostCheckError(f"Unsupported x86sim gpu JSON schema: {doc.get('schema')!r}")

    raw_gpus = doc.get("gpus")
    if not isinstance(raw_gpus, list):
        raise HostCheckError("x86sim gpu JSON is missing 'gpus' list")

    gpus: list[X86SimGpu] = []
    for entry in raw_gpus:
        if not isinstance(entry, dict):
            raise HostCheckError("Invalid non-object entry in x86sim gpu JSON")
        idx = _coerce_non_neg_int(entry.get("index"))
        gpu_type = entry.get("type")
        name = entry.get("name")
        if idx is None or not isinstance(gpu_type, str) or not isinstance(name, str) or not name:
            raise HostCheckError(f"Malformed GPU entry in x86sim gpu JSON: {entry!r}")
        if gpu_type not in _VALID_GPU_TYPES:
            gpu_type = "other"
        gpus.append(
            X86SimGpu(
                index=idx,
                gpu_type=gpu_type,
                name=name,
                is_auto=bool(entry.get("auto")) if isinstance(entry.get("auto"), bool) else False,
                device_id=str(entry.get("id") or ""),
                uuid=str(entry.get("uuid") or ""),
                pci=str(entry.get("pci") or ""),
                driver=str(entry.get("driver") or ""),
                usable=(
                    bool(entry.get("usable")) if isinstance(entry.get("usable"), bool) else True
                ),
            )
        )

    return X86SimGpuReport(
        gpus=tuple(gpus),
        phone=str(doc["phone"]) if isinstance(doc.get("phone"), str) else None,
        configured_gpu=str(doc["gpu"]) if isinstance(doc.get("gpu"), str) else None,
        configured_label=str(doc["gpu_label"]) if isinstance(doc.get("gpu_label"), str) else None,
        renders_on=str(doc["renders_on"]) if isinstance(doc.get("renders_on"), str) else None,
        running=bool(doc["running"]) if isinstance(doc.get("running"), bool) else False,
        changed=bool(doc["changed"]) if isinstance(doc.get("changed"), bool) else False,
        needs_restart=(
            bool(doc["needs_restart"]) if isinstance(doc.get("needs_restart"), bool) else False
        ),
        cpu_missing=str(doc["cpu_missing"]) if isinstance(doc.get("cpu_missing"), str) else None,
    )


def parse_x86sim_gpus(text: str) -> list[X86SimGpu]:
    """Parse `x86sim gpu list` text output in strict O(N) time."""
    gpus: list[X86SimGpu] = []
    pending: dict[str, Any] | None = None

    def _flush() -> None:
        nonlocal pending
        if pending is not None:
            dev_id = pending["device_id"]
            uuid_part, pci_part = ("", "")
            if "," in dev_id:
                uuid_part, pci_part = dev_id.split(",", 1)
            gpus.append(
                X86SimGpu(
                    index=pending["index"],
                    gpu_type=pending["gpu_type"],
                    name=pending["name"],
                    is_auto=pending["is_auto"],
                    device_id=dev_id,
                    uuid=uuid_part,
                    pci=pci_part,
                    driver=pending["driver"],
                )
            )
            pending = None

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 2)
        if len(parts) == 3 and _ASCII_UINT_RE.match(parts[0]) and parts[1] in _VALID_GPU_TYPES:
            _flush()
            raw_name = parts[2].strip()
            is_auto = False
            if raw_name.endswith("[auto]"):
                prefix = raw_name[: -len("[auto]")]
                if prefix and prefix[-1].isspace():
                    raw_name = prefix.strip()
                    is_auto = True
            if raw_name:
                pending = {
                    "index": int(parts[0]),
                    "gpu_type": parts[1],
                    "name": raw_name,
                    "is_auto": is_auto,
                    "device_id": "",
                    "driver": "",
                }
            continue
        if pending is not None and stripped.endswith(")"):
            lparen = stripped.find("(")
            if lparen > 0:
                dev_id = stripped[:lparen].strip()
                driver = stripped[lparen + 1 : -1].strip()
                if dev_id and " " not in dev_id and driver:
                    pending["device_id"] = dev_id
                    pending["driver"] = driver
                    _flush()
    _flush()
    return gpus


def parse_x86sim_device_models(text: str) -> list[X86SimDeviceModel]:
    """Parse `x86sim device models` tabular output in strict O(N) time."""
    models: list[X86SimDeviceModel] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or "@" not in line or "," not in line:
            continue
        tokens = line.split()
        scale_idx = -1
        scale_val = 0
        for idx in range(len(tokens) - 1, 1, -1):
            m_scale = _SCALE_RE.match(tokens[idx])
            if m_scale:
                scale_idx = idx
                scale_val = int(m_scale.group(1))
                break
        if scale_idx < 3:
            continue
        resolution = tokens[scale_idx - 1]
        identifier = tokens[scale_idx - 2]
        if not _RESOLUTION_RE.match(resolution) or not _DEVICE_ID_RE.match(identifier):
            continue
        name = " ".join(tokens[: scale_idx - 2]).strip()
        if not name:
            continue
        platform_name = tokens[scale_idx + 1] if scale_idx + 1 < len(tokens) else "iOS"
        models.append(
            X86SimDeviceModel(
                name=name,
                identifier=identifier,
                resolution=resolution,
                scale=scale_val,
                platform=platform_name,
            )
        )
    return models


def parse_x86sim_runtimes_json(raw_json: str) -> list[X86SimRuntime]:
    """Parse `x86sim runtime list [platform] --json` (schema v1)."""
    try:
        doc = _strict_json_loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim runtime list JSON: {exc}") from exc
    if not isinstance(doc, dict) or _coerce_non_neg_int(doc.get("schema")) != 1:
        raise HostCheckError("Unsupported x86sim runtime list JSON schema")
    rows = doc.get("runtimes")
    if not isinstance(rows, list):
        raise HostCheckError("x86sim runtime list JSON is missing 'runtimes' array")
    runtimes: list[X86SimRuntime] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        build = row.get("build")
        name = row.get("name")
        size_gb = _coerce_finite_float(row.get("gb"))
        if (
            not isinstance(build, str)
            or not _BUILD_ID_RE.match(build)
            or not isinstance(name, str)
            or not name.strip()
            or size_gb is None
            or size_gb <= 0.0
        ):
            continue
        raw_platform = row.get("platform")
        platform_str = raw_platform.strip() if isinstance(raw_platform, str) else ""
        if not platform_str:
            platform_str = infer_runtime_platform(build) or ""
        runtimes.append(
            X86SimRuntime(
                build=build,
                name=name.strip(),
                size_gb=size_gb,
                version=str(row.get("version") or ""),
                platform=platform_str,
                beta=bool(row.get("beta")) if isinstance(row.get("beta"), bool) else False,
                alt_of=str(row.get("alt_of") or ""),
                downloaded=(
                    bool(row.get("downloaded"))
                    if isinstance(row.get("downloaded"), bool)
                    else False
                ),
            )
        )
    return runtimes


def parse_x86sim_runtimes(text: str) -> list[X86SimRuntime]:
    """Parse `x86sim runtime list [platform]` tabular output in strict O(N) time."""
    runtimes: list[X86SimRuntime] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        tokens = line.split()
        if len(tokens) < 4:
            continue
        build = tokens[0]
        unit = tokens[-1]
        size_tok = tokens[-2]
        if (
            not _BUILD_ID_RE.match(build)
            or unit not in _VALID_SIZE_UNITS
            or not _ASCII_FLOAT_RE.match(size_tok)
        ):
            continue
        val = _coerce_finite_float(float(size_tok))
        if val is None or val <= 0.0:
            continue
        name = " ".join(tokens[1:-2]).strip()
        if not name:
            continue
        size_gb = round(val / 1024.0, 3) if unit in ("MB", "MiB") else val
        runtimes.append(
            X86SimRuntime(
                build=build,
                name=name,
                size_gb=size_gb,
            )
        )
    return runtimes


def parse_x86sim_devices_json(raw_json: str) -> list[X86SimDevice]:
    """Parse `x86sim device list --json` (schema v1) into structured `X86SimDevice` items."""
    try:
        doc = _strict_json_loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim device list JSON: {exc}") from exc
    if not isinstance(doc, dict) or _coerce_non_neg_int(doc.get("schema")) != 1:
        raise HostCheckError("Unsupported x86sim device list JSON schema")
    phones = doc.get("phones")
    if not isinstance(phones, list):
        raise HostCheckError("x86sim device list JSON is missing 'phones' array")

    devices: list[X86SimDevice] = []
    for entry in phones:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        dev_id = entry.get("id")
        if not isinstance(name, str) or not name or not isinstance(dev_id, str):
            continue
        raw_resp = entry.get("responsive")
        responsive = raw_resp if isinstance(raw_resp, bool) else None
        devices.append(
            X86SimDevice(
                id=dev_id,
                udid=entry.get("udid") if isinstance(entry.get("udid"), str) else None,
                uuid=entry.get("uuid") if isinstance(entry.get("uuid"), str) else None,
                device_uuid=entry.get("device_uuid")
                if isinstance(entry.get("device_uuid"), str)
                else None,
                device_id=entry.get("device_id")
                if isinstance(entry.get("device_id"), str)
                else None,
                name=name,
                model=str(entry.get("model") or ""),
                os_version=str(entry.get("os") or ""),
                installed=bool(entry.get("installed"))
                if isinstance(entry.get("installed"), bool)
                else False,
                state=str(entry.get("state") or "unknown"),
                home=bool(entry.get("home")) if isinstance(entry.get("home"), bool) else False,
                responsive=responsive,
                hung=bool(entry.get("hung")) if isinstance(entry.get("hung"), bool) else False,
                memory_mb=_coerce_finite_float(entry.get("memory_mb"), default=0.0) or 0.0,
                gpu_memory_mb=_coerce_finite_float(entry.get("gpu_memory_mb"), default=0.0) or 0.0,
                cpu_pct=_coerce_finite_float(entry.get("cpu_pct"), default=0.0) or 0.0,
                processes=_coerce_non_neg_int(entry.get("processes"), default=0) or 0,
                uptime_ms=_coerce_non_neg_int(entry.get("uptime_ms"), default=0) or 0,
                path=str(entry.get("path") or ""),
                gpu_name=str(entry["gpu_name"]) if isinstance(entry.get("gpu_name"), str) else None,
                gpu_buffers=(
                    str(entry["gpu_buffers"]) if isinstance(entry.get("gpu_buffers"), str) else None
                ),
                hung_reason=(
                    str(entry["hung_reason"])
                    if isinstance(entry.get("hung_reason"), str) and entry["hung_reason"]
                    else None
                ),
                unavailable=(
                    str(entry["unavailable"])
                    if isinstance(entry.get("unavailable"), str) and entry["unavailable"]
                    else None
                ),
            )
        )
    return devices


def parse_x86sim_pairs_json(raw_json: str) -> list[X86SimPair]:
    """Parse `x86sim list pairs --json` (schema v1) into structured `X86SimPair` entries."""
    try:
        doc = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim pairs JSON: {exc}") from exc
    if not isinstance(doc, dict) or _coerce_non_neg_int(doc.get("schema")) != 1:
        raise HostCheckError("Unsupported x86sim pairs JSON schema")
    rows = doc.get("pairs")
    if not isinstance(rows, list):
        raise HostCheckError("x86sim pairs JSON is missing 'pairs' array")

    pairs: list[X86SimPair] = []
    for entry in rows:
        if not isinstance(entry, dict):
            continue
        pair_id = str(entry.get("id") or entry.get("uuid") or entry.get("pair") or "").strip()
        if not pair_id:
            continue
        watch_obj = entry.get("watch")
        phone_obj = entry.get("phone")
        watch_name = (
            str(watch_obj.get("name") or "")
            if isinstance(watch_obj, dict)
            else str(entry.get("watch_name") or watch_obj or "")
        )
        watch_udid = (
            str(watch_obj.get("udid") or watch_obj.get("id") or "")
            if isinstance(watch_obj, dict)
            else str(entry.get("watch_udid") or "")
        )
        watch_state = str(watch_obj.get("state") or "") if isinstance(watch_obj, dict) else ""
        phone_name = (
            str(phone_obj.get("name") or "")
            if isinstance(phone_obj, dict)
            else str(entry.get("phone_name") or phone_obj or "")
        )
        phone_udid = (
            str(phone_obj.get("udid") or phone_obj.get("id") or "")
            if isinstance(phone_obj, dict)
            else str(entry.get("phone_udid") or "")
        )
        phone_state = str(phone_obj.get("state") or "") if isinstance(phone_obj, dict) else ""
        active = bool(entry.get("active")) if isinstance(entry.get("active"), bool) else False
        together = bool(entry.get("together")) if isinstance(entry.get("together"), bool) else True
        pairs.append(
            X86SimPair(
                pair_id=pair_id,
                watch_name=watch_name,
                watch_udid=watch_udid,
                phone_name=phone_name,
                phone_udid=phone_udid,
                active=active,
                together=together,
                watch_state=watch_state,
                phone_state=phone_state,
            )
        )
    return pairs


def parse_x86sim_runtime_delete_json(
    raw_json: str,
    *,
    build_fallback: str = "",
    dry_run: bool = False,
) -> X86SimRuntimeDeleteResult:
    """Parse `x86sim runtime delete <BUILD> --json` output into a structured result."""
    try:
        doc = json.loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim runtime delete JSON: {exc}") from exc
    if not isinstance(doc, dict) or _coerce_non_neg_int(doc.get("schema")) != 1:
        raise HostCheckError("Unsupported x86sim runtime delete JSON schema")

    raw_devices = doc.get("devices")
    devices = (
        tuple(d for d in raw_devices if isinstance(d, dict))
        if isinstance(raw_devices, list)
        else ()
    )
    blocker_raw = doc.get("blocker")
    blocker = str(blocker_raw) if isinstance(blocker_raw, str) and blocker_raw.strip() else None
    freed_bytes = _coerce_non_neg_int(doc.get("freed_bytes"))
    deleted_raw = doc.get("deleted")
    deleted = deleted_raw if isinstance(deleted_raw, bool) else (not dry_run and blocker is None)

    return X86SimRuntimeDeleteResult(
        build=str(doc.get("build") or build_fallback),
        label=str(doc.get("label") or ""),
        dir_name=str(doc.get("dir") or ""),
        dry_run=dry_run,
        deleted=deleted,
        runtime_bytes=_coerce_non_neg_int(doc.get("runtime_bytes"), default=0) or 0,
        caches_bytes=_coerce_non_neg_int(doc.get("caches_bytes"), default=0) or 0,
        freed_bytes=freed_bytes,
        devices=devices,
        blocker=blocker,
    )


_DEV_STATUS_PATTERNS: dict[str, re.Pattern[str]] = {
    "swift": re.compile(r"^ok\s+Swift(?:\s{2,}|\s+[0-9]|\Z)"),
    "xtool": re.compile(r"^ok\s+xtool(?:\s{2,}|\s+[0-9]|\Z)", re.IGNORECASE),
    "sdk": re.compile(r"^ok\s+iOS\s+SDK(?:\s{2,}|\s+|\Z)", re.IGNORECASE),
    "xcresulttool": re.compile(
        r"^ok\s+(?:Apple's\s+)?xcresulttool(?:\s{2,}|\s+|\Z)", re.IGNORECASE
    ),
}


def probe_darling_cli_tools(
    *,
    env_overrides: Mapping[str, str] | None = None,
    dev_status_output: str = "",
) -> DarlingCliSummary:
    """Inspect x86sim's rootless Darling macOS userland and dev toolchain readiness."""
    data_dir = _x86sim_data_dir(env_overrides)
    darling_prefix = data_dir / "darling-prefix"
    darling_bin = darling_prefix / "bin" / "darling"
    darling_usr_bin = darling_prefix / "libexec" / "darling" / "usr" / "bin"

    has_bin = False
    try:
        st = darling_bin.stat()
        has_bin = stat.S_ISREG(st.st_mode) and os.access(darling_bin, os.X_OK)
    except OSError:
        has_bin = False

    notable_tools = (
        "afconvert",
        "agvtool",
        "bsdtar",
        "clang",
        "plutil",
        "otool",
        "codesign",
        "xcodebuild",
        "xcrun",
        "swift",
    )
    found_tools: list[str] = []
    has_usr_bin = False
    try:
        if darling_usr_bin.is_dir():
            has_usr_bin = True
            for tool in notable_tools:
                if (darling_usr_bin / tool).exists():
                    found_tools.append(tool)
    except OSError:
        has_usr_bin = False

    def _status_line_ok(key: str) -> bool:
        pat = _DEV_STATUS_PATTERNS[key]
        return any(pat.match(line.strip()) is not None for line in dev_status_output.splitlines())

    return DarlingCliSummary(
        available=has_bin,
        darling_bin=darling_bin if has_bin else None,
        darling_usr_bin=darling_usr_bin if has_usr_bin else None,
        sample_tools=tuple(found_tools),
        swift_ready=_status_line_ok("swift"),
        xtool_ready=_status_line_ok("xtool"),
        sdk_ready=_status_line_ok("sdk"),
        xcresulttool_ready=_status_line_ok("xcresulttool"),
        dev_status_output=dev_status_output.strip(),
    )


def probe_x86sim_readiness(
    *,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    no_aot: bool = False,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> X86SimReadiness:
    """Run read-only `x86sim check --json [--no-aot]` and return structured host readiness."""
    resolved = resolve_x86sim_binary(binary_path, paths=paths)
    args = ["check", "--json"]
    if no_aot:
        args.append("--no-aot")
    proc = _run_x86sim(
        resolved,
        args,
        timeout=timeout,
        env_overrides=env_overrides,
        allowed_returncodes=frozenset({0, 1}),
    )
    if not proc.stdout.strip():
        raise SubprocessError(
            f"x86sim check --json returned empty output (exit code {proc.returncode})",
            cmd=build_x86sim_argv(resolved, args),
            returncode=proc.returncode,
            stderr=proc.stderr,
        )
    return parse_x86sim_check_json(proc.stdout, binary_path=resolved)


def probe_x86sim_gpu_report(
    *,
    device: str | None = None,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> X86SimGpuReport:
    """Run read-only `x86sim [--phone device] gpu --json` and return structured GPU inventory."""
    resolved = resolve_x86sim_binary(binary_path, paths=paths)
    args: list[str] = []
    if device is not None:
        validated_device_path = (
            validate_x86sim_device_path(device)
            if isinstance(device, str) and device.startswith("/")
            else None
        )
        phone_selector = (
            str(validated_device_path)
            if validated_device_path is not None
            else _validate_device_name(device)
        )
        args.extend(["--phone", phone_selector])
    args.extend(["gpu", "--json"])
    proc = _run_x86sim(
        resolved,
        args,
        timeout=timeout,
        env_overrides=env_overrides,
    )
    return parse_x86sim_gpu_json(proc.stdout)


def probe_x86sim_gpus(
    *,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> list[X86SimGpu]:
    """Run read-only `x86sim gpu list` (or `--json`) and return discovered Vulkan GPUs."""
    resolved = resolve_x86sim_binary(binary_path, paths=paths)
    proc = _run_x86sim(
        resolved,
        ["gpu", "list"],
        timeout=timeout,
        env_overrides=env_overrides,
    )
    return parse_x86sim_gpus(proc.stdout)


def probe_x86sim_device_models(
    *,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> list[X86SimDeviceModel]:
    """Run read-only `x86sim device models` and return supported models."""
    resolved = resolve_x86sim_binary(binary_path, paths=paths)
    proc = _run_x86sim(
        resolved,
        ["device", "models"],
        timeout=timeout,
        env_overrides=env_overrides,
    )
    return parse_x86sim_device_models(proc.stdout)


def probe_x86sim_runtimes(
    platform_filter: str = "all",
    *,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> list[X86SimRuntime]:
    """Run read-only `x86sim runtime list <platform>` and return Apple catalog runtimes."""
    if not isinstance(platform_filter, str) or platform_filter not in _VALID_RUNTIME_PLATFORMS:
        valid = ", ".join(sorted(_VALID_RUNTIME_PLATFORMS))
        raise HostCheckError(
            f"Invalid x86sim runtime platform filter {platform_filter!r}; expected one of: {valid}"
        )
    cli_platform = _RUNTIME_PLATFORM_CLI_MAP[platform_filter]
    resolved = resolve_x86sim_binary(binary_path, paths=paths)
    proc = _run_x86sim(
        resolved,
        ["runtime", "list", cli_platform],
        timeout=timeout,
        env_overrides=env_overrides,
    )
    return parse_x86sim_runtimes(proc.stdout)

"""Parsers and read-only host probes for x86sim CLI output."""

from __future__ import annotations

import json
import logging
import os
import re
import stat
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import simbox.native.models as m
from simbox.core.validate import strict_json_loads
from simbox.errors import HostCheckError, SubprocessError
from simbox.native.presets import infer_runtime_platform
from simbox.native.xcode import x86sim_data_dir
from simbox.paths import SimboxPaths

logger = logging.getLogger("simbox.native")

# Kept as module attributes for tests and probe stubs that monkeypatch or import them.
_run_x86sim = m.run_x86sim
_x86sim_data_dir = x86sim_data_dir

_ASSET_CHECKS = frozenset({"Apple's simulator parts", "Runtimes"})
_DARLING_TOOLS = (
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
_DEV_STATUS_PATTERNS: dict[str, re.Pattern[str]] = {
    "swift": re.compile(r"^ok\s+Swift(?:\s{2,}|\s+[0-9]|\Z)"),
    "xtool": re.compile(r"^ok\s+xtool(?:\s{2,}|\s+[0-9]|\Z)", re.IGNORECASE),
    "sdk": re.compile(r"^ok\s+iOS\s+SDK(?:\s{2,}|\s+|\Z)", re.IGNORECASE),
    "xcresulttool": re.compile(
        r"^ok\s+(?:Apple's\s+)?xcresulttool(?:\s{2,}|\s+|\Z)", re.IGNORECASE
    ),
}


def _bool(doc: Mapping[str, Any], key: str, default: bool = False) -> bool:
    val = doc.get(key)
    return val if isinstance(val, bool) else default


def _opt_str(doc: Mapping[str, Any], key: str, *, non_empty: bool = False) -> str | None:
    val = doc.get(key)
    return val if isinstance(val, str) and (not non_empty or val) else None


def _f0(doc: Mapping[str, Any], key: str) -> float:
    return m.coerce_finite_float(doc.get(key), default=0.0) or 0.0


def _i0(doc: Mapping[str, Any], key: str) -> int:
    return m.coerce_non_neg_int(doc.get(key), default=0) or 0


def _load_schema1_json(
    raw_json: str,
    label: str,
    *,
    list_key: str | None = None,
    list_kind: str = "array",
    strict: bool = True,
    separate_root_err: bool = False,
) -> tuple[dict[str, Any], list[Any]]:
    try:
        doc = strict_json_loads(raw_json) if strict else json.loads(raw_json)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise HostCheckError(f"Failed to parse x86sim {label} JSON: {exc}") from exc
    if separate_root_err:
        if not isinstance(doc, dict):
            raise HostCheckError(f"x86sim {label} JSON root must be an object")
        if m.coerce_non_neg_int(doc.get("schema")) != 1:
            raise HostCheckError(f"Unsupported x86sim {label} JSON schema: {doc.get('schema')!r}")
    elif not isinstance(doc, dict) or m.coerce_non_neg_int(doc.get("schema")) != 1:
        raise HostCheckError(f"Unsupported x86sim {label} JSON schema")
    if list_key is None:
        return doc, []
    rows = doc.get(list_key)
    if not isinstance(rows, list):
        raise HostCheckError(f"x86sim {label} JSON is missing {list_key!r} {list_kind}")
    return doc, rows


def _darling_mode(item: m.X86SimCheckItem | None) -> str:
    if item is None:
        return "unknown"
    if item.level == "fail":
        return "unavailable"
    low = item.detail.lower()
    if "user namespace" in low:
        return "userns"
    if "without root" in low or "nonroot" in low:
        return "nonroot"
    return "setuid" if item.level == "ok" else "unavailable"


def parse_x86sim_check_json(raw_json: str, *, binary_path: Path | None = None) -> m.X86SimReadiness:
    doc, _ = _load_schema1_json(raw_json, "check", separate_root_err=True)
    raw_ready = doc.get("ready")
    if not isinstance(raw_ready, bool):
        raise HostCheckError(f"Invalid 'ready' field in x86sim check JSON: {raw_ready!r}")
    raw_checks = doc.get("checks")
    if not isinstance(raw_checks, list):
        raise HostCheckError("x86sim check JSON is missing 'checks' list")

    items: list[m.X86SimCheckItem] = []
    for entry in raw_checks:
        if not isinstance(entry, dict):
            raise HostCheckError("Invalid non-object check entry in x86sim check JSON")
        name, level, detail, fix = (
            entry.get("name"),
            entry.get("level"),
            entry.get("detail"),
            entry.get("fix", ""),
        )
        if not isinstance(name, str) or not name.strip():
            raise HostCheckError(f"Missing check name in x86sim check JSON: {entry!r}")
        if not isinstance(level, str) or level not in m.VALID_CHECK_LEVELS:
            raise HostCheckError(f"Invalid check level {level!r} for {name!r}")
        if not isinstance(detail, str):
            raise HostCheckError(f"Invalid detail for check {name!r}")
        items.append(m.X86SimCheckItem(name, level, detail, fix if isinstance(fix, str) else ""))

    darling = next((i for i in items if i.name == "Darling"), None)
    gpu_item = next((i for i in items if i.name == "GPU for phones"), None)
    raw_limits = doc.get("limits")
    limits: Mapping[str, Any] = raw_limits if isinstance(raw_limits, dict) else {}
    raw_usage = limits.get("usage")
    usage: Mapping[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
    reasons = limits.get("reasons")
    return m.X86SimReadiness(
        binary_path=binary_path,
        ready=raw_ready,
        host_capable=bool(items)
        and not any(i.level == "fail" and i.name not in _ASSET_CHECKS for i in items),
        udmabuf_shared=any(i.level == "ok" and "udmabuf" in i.detail.lower() for i in items),
        rootless_darling=bool(
            darling and darling.level == "ok" and "without root" in darling.detail.lower()
        ),
        aot_available=any(
            i.name == "Translator" and i.level == "ok" and "aot" in i.detail.lower() for i in items
        ),
        can_boot_now=_bool(limits, "can_boot"),
        mem_available_mb=m.coerce_non_neg_int(usage.get("mem_available_mb")),
        checks=tuple(items),
        missing_assets=tuple(
            i.name for i in items if i.level == "fail" and i.name in _ASSET_CHECKS
        ),
        boot_blockers=tuple(r for r in reasons if isinstance(r, str) and r.strip())
        if isinstance(reasons, list)
        else (),
        gpu_summary=gpu_item.detail if gpu_item is not None else "",
        darling_mode=_darling_mode(darling),
    )


def parse_x86sim_gpu_json(raw_json: str) -> m.X86SimGpuReport:
    doc, raw_gpus = _load_schema1_json(
        raw_json, "gpu", list_key="gpus", list_kind="list", separate_root_err=True
    )
    gpus: list[m.X86SimGpu] = []
    for entry in raw_gpus:
        if not isinstance(entry, dict):
            raise HostCheckError("Invalid non-object entry in x86sim gpu JSON")
        idx, gpu_type, name = (
            m.coerce_non_neg_int(entry.get("index")),
            entry.get("type"),
            entry.get("name"),
        )
        if idx is None or not isinstance(gpu_type, str) or not isinstance(name, str) or not name:
            raise HostCheckError(f"Malformed GPU entry in x86sim gpu JSON: {entry!r}")
        gpus.append(
            m.X86SimGpu(
                index=idx,
                gpu_type=gpu_type if gpu_type in m.VALID_GPU_TYPES else "other",
                name=name,
                is_auto=_bool(entry, "auto"),
                device_id=str(entry.get("id") or ""),
                uuid=str(entry.get("uuid") or ""),
                pci=str(entry.get("pci") or ""),
                driver=str(entry.get("driver") or ""),
                usable=_bool(entry, "usable", True),
            )
        )
    return m.X86SimGpuReport(
        gpus=tuple(gpus),
        phone=_opt_str(doc, "phone"),
        configured_gpu=_opt_str(doc, "gpu"),
        configured_label=_opt_str(doc, "gpu_label"),
        renders_on=_opt_str(doc, "renders_on"),
        running=_bool(doc, "running"),
        changed=_bool(doc, "changed"),
        needs_restart=_bool(doc, "needs_restart"),
        cpu_missing=_opt_str(doc, "cpu_missing"),
    )


def parse_x86sim_gpus(text: str) -> list[m.X86SimGpu]:
    gpus: list[m.X86SimGpu] = []
    pending: dict[str, Any] | None = None

    def _flush() -> None:
        nonlocal pending
        if pending is None:
            return
        dev_id = pending["device_id"]
        uid, pci = dev_id.split(",", 1) if "," in dev_id else ("", "")
        gpus.append(m.X86SimGpu(**pending, uuid=uid, pci=pci))
        pending = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) == 3 and m.ASCII_UINT_RE.match(parts[0]) and parts[1] in m.VALID_GPU_TYPES:
            _flush()
            name, is_auto = parts[2].strip(), False
            if name.endswith("[auto]") and len(name) > 6 and name[-7].isspace():
                name, is_auto = name[:-6].strip(), True
            if name:
                pending = {
                    "index": int(parts[0]),
                    "gpu_type": parts[1],
                    "name": name,
                    "is_auto": is_auto,
                    "device_id": "",
                    "driver": "",
                }
        elif pending is not None and line.endswith(")") and (lp := line.find("(")) > 0:
            dev_id, driver = line[:lp].strip(), line[lp + 1 : -1].strip()
            if dev_id and " " not in dev_id and driver:
                pending["device_id"], pending["driver"] = dev_id, driver
                _flush()
    _flush()
    return gpus


def parse_x86sim_device_models(text: str) -> list[m.X86SimDeviceModel]:
    models: list[m.X86SimDeviceModel] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or "@" not in line or "," not in line:
            continue
        tokens = line.split()
        found = next(
            (
                (i, int(mt.group(1)))
                for i in range(len(tokens) - 1, 1, -1)
                if (mt := m.SCALE_RE.match(tokens[i]))
            ),
            None,
        )
        if found is None or found[0] < 3:
            continue
        idx, scale = found
        res, ident, name = tokens[idx - 1], tokens[idx - 2], " ".join(tokens[: idx - 2]).strip()
        if name and m.RESOLUTION_RE.match(res) and m.DEVICE_ID_RE.match(ident):
            plat = tokens[idx + 1] if idx + 1 < len(tokens) else "iOS"
            models.append(m.X86SimDeviceModel(name, ident, res, scale, plat))
    return models


def parse_x86sim_runtimes_json(raw_json: str) -> list[m.X86SimRuntime]:
    _, rows = _load_schema1_json(raw_json, "runtime list", list_key="runtimes")
    runtimes: list[m.X86SimRuntime] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        build, name, size_gb = (
            row.get("build"),
            row.get("name"),
            m.coerce_finite_float(row.get("gb")),
        )
        if (
            not isinstance(build, str)
            or not m.BUILD_ID_RE.match(build)
            or not isinstance(name, str)
            or not name.strip()
            or size_gb is None
            or size_gb <= 0.0
        ):
            continue
        raw_plat = row.get("platform")
        plat = (raw_plat.strip() if isinstance(raw_plat, str) and raw_plat.strip() else "") or (
            infer_runtime_platform(build) or ""
        )
        runtimes.append(
            m.X86SimRuntime(
                build=build,
                name=name.strip(),
                size_gb=size_gb,
                version=str(row.get("version") or ""),
                platform=plat,
                beta=_bool(row, "beta"),
                alt_of=str(row.get("alt_of") or ""),
                downloaded=_bool(row, "downloaded"),
            )
        )
    return runtimes


def parse_x86sim_runtimes(text: str) -> list[m.X86SimRuntime]:
    runtimes: list[m.X86SimRuntime] = []
    for raw_line in text.splitlines():
        tokens = raw_line.strip().split()
        if len(tokens) < 4:
            continue
        build, size_tok, unit = tokens[0], tokens[-2], tokens[-1]
        if (
            not m.BUILD_ID_RE.match(build)
            or unit not in m.VALID_SIZE_UNITS
            or not m.ASCII_FLOAT_RE.match(size_tok)
        ):
            continue
        val = m.coerce_finite_float(float(size_tok))
        name = " ".join(tokens[1:-2]).strip()
        if val is not None and val > 0.0 and name:
            size_gb = round(val / 1024.0, 3) if unit in ("MB", "MiB") else val
            runtimes.append(m.X86SimRuntime(build=build, name=name, size_gb=size_gb))
    return runtimes


def parse_x86sim_devices_json(raw_json: str) -> list[m.X86SimDevice]:
    _, phones = _load_schema1_json(raw_json, "device list", list_key="phones")
    devices: list[m.X86SimDevice] = []
    for e in phones:
        if not isinstance(e, dict):
            continue
        name, dev_id = e.get("name"), e.get("id")
        if not isinstance(name, str) or not name or not isinstance(dev_id, str):
            continue
        resp = e.get("responsive")
        devices.append(
            m.X86SimDevice(
                id=dev_id,
                name=name,
                model=str(e.get("model") or ""),
                os_version=str(e.get("os") or ""),
                installed=_bool(e, "installed"),
                state=str(e.get("state") or "unknown"),
                home=_bool(e, "home"),
                responsive=resp if isinstance(resp, bool) else None,
                hung=_bool(e, "hung"),
                memory_mb=_f0(e, "memory_mb"),
                gpu_memory_mb=_f0(e, "gpu_memory_mb"),
                cpu_pct=_f0(e, "cpu_pct"),
                processes=_i0(e, "processes"),
                uptime_ms=_i0(e, "uptime_ms"),
                path=str(e.get("path") or ""),
                gpu_name=_opt_str(e, "gpu_name"),
                gpu_buffers=_opt_str(e, "gpu_buffers"),
                hung_reason=_opt_str(e, "hung_reason", non_empty=True),
                unavailable=_opt_str(e, "unavailable", non_empty=True),
                udid=_opt_str(e, "udid"),
                uuid=_opt_str(e, "uuid"),
                device_uuid=_opt_str(e, "device_uuid"),
                device_id=_opt_str(e, "device_id"),
            )
        )
    return devices


def _pair_side(entry: Mapping[str, Any], side: str) -> tuple[str, str, str]:
    obj = entry.get(side)
    if isinstance(obj, dict):
        return (
            str(obj.get("name") or ""),
            str(obj.get("udid") or obj.get("id") or ""),
            str(obj.get("state") or ""),
        )
    return str(entry.get(f"{side}_name") or obj or ""), str(entry.get(f"{side}_udid") or ""), ""


def parse_x86sim_pairs_json(raw_json: str) -> list[m.X86SimPair]:
    _, rows = _load_schema1_json(raw_json, "pairs", list_key="pairs", strict=False)
    pairs: list[m.X86SimPair] = []
    for entry in rows:
        if not isinstance(entry, dict):
            continue
        pair_id = str(entry.get("id") or entry.get("uuid") or entry.get("pair") or "").strip()
        if not pair_id:
            continue
        w_name, w_udid, w_state = _pair_side(entry, "watch")
        p_name, p_udid, p_state = _pair_side(entry, "phone")
        pairs.append(
            m.X86SimPair(
                pair_id,
                w_name,
                w_udid,
                p_name,
                p_udid,
                _bool(entry, "active"),
                _bool(entry, "together", True),
                w_state,
                p_state,
            )
        )
    return pairs


def parse_x86sim_runtime_delete_json(
    raw_json: str, *, build_fallback: str = "", dry_run: bool = False
) -> m.X86SimRuntimeDeleteResult:
    doc, _ = _load_schema1_json(raw_json, "runtime delete", strict=False)
    raw_devs = doc.get("devices")
    blocker_raw, deleted_raw = doc.get("blocker"), doc.get("deleted")
    blocker = blocker_raw if isinstance(blocker_raw, str) and blocker_raw.strip() else None
    return m.X86SimRuntimeDeleteResult(
        build=str(doc.get("build") or build_fallback),
        label=str(doc.get("label") or ""),
        dir_name=str(doc.get("dir") or ""),
        dry_run=dry_run,
        deleted=deleted_raw if isinstance(deleted_raw, bool) else (not dry_run and blocker is None),
        runtime_bytes=_i0(doc, "runtime_bytes"),
        caches_bytes=_i0(doc, "caches_bytes"),
        freed_bytes=m.coerce_non_neg_int(doc.get("freed_bytes")),
        devices=tuple(d for d in raw_devs if isinstance(d, dict))
        if isinstance(raw_devs, list)
        else (),
        blocker=blocker,
    )


def probe_darling_cli_tools(
    *, env_overrides: Mapping[str, str] | None = None, dev_status_output: str = ""
) -> m.DarlingCliSummary:
    prefix = _x86sim_data_dir(env_overrides) / "darling-prefix"
    darling_bin, darling_usr = (
        prefix / "bin" / "darling",
        prefix / "libexec" / "darling" / "usr" / "bin",
    )
    try:
        has_bin = stat.S_ISREG(darling_bin.stat().st_mode) and os.access(darling_bin, os.X_OK)
    except OSError:
        has_bin = False
    found_tools: list[str] = []
    has_usr = False
    try:
        if darling_usr.is_dir():
            has_usr = True
            for tool in _DARLING_TOOLS:
                if (darling_usr / tool).exists():
                    found_tools.append(tool)
    except OSError:
        has_usr = False
    lines = [line.strip() for line in dev_status_output.splitlines()]
    ok = {
        k: any(pat.match(line) is not None for line in lines)
        for k, pat in _DEV_STATUS_PATTERNS.items()
    }
    return m.DarlingCliSummary(
        available=has_bin,
        darling_bin=darling_bin if has_bin else None,
        darling_usr_bin=darling_usr if has_usr else None,
        sample_tools=tuple(found_tools),
        swift_ready=ok["swift"],
        xtool_ready=ok["xtool"],
        sdk_ready=ok["sdk"],
        xcresulttool_ready=ok["xcresulttool"],
        dev_status_output=dev_status_output.strip(),
    )


def _probe_x86sim(
    args: list[str],
    binary_path: Path | str | None,
    paths: SimboxPaths | None,
    timeout: float,
    env_overrides: Mapping[str, str] | None,
    allowed_returncodes: frozenset[int] = frozenset({0}),
) -> tuple[Path, subprocess.CompletedProcess[str]]:
    resolved = m.resolve_x86sim_binary(binary_path, paths=paths)
    proc = _run_x86sim(
        resolved,
        args,
        timeout=timeout,
        env_overrides=env_overrides,
        allowed_returncodes=allowed_returncodes,
    )
    return resolved, proc


def probe_x86sim_readiness(
    *,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    no_aot: bool = False,
    timeout: float = m.DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> m.X86SimReadiness:
    args = ["check", "--json", *(("--no-aot",) if no_aot else ())]
    resolved, proc = _probe_x86sim(
        args, binary_path, paths, timeout, env_overrides, frozenset({0, 1})
    )
    if not proc.stdout.strip():
        raise SubprocessError(
            f"x86sim check --json returned empty output (exit code {proc.returncode})",
            cmd=m.build_x86sim_argv(resolved, args),
            returncode=proc.returncode,
            stderr=proc.stderr,
        )
    return parse_x86sim_check_json(proc.stdout, binary_path=resolved)


def probe_x86sim_gpu_report(
    *,
    device: str | None = None,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = m.DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> m.X86SimGpuReport:
    resolved = m.resolve_x86sim_binary(binary_path, paths=paths)
    args: list[str] = []
    if device is not None:
        dev_path = (
            m.validate_x86sim_device_path(device)
            if isinstance(device, str) and device.startswith("/")
            else None
        )
        sel = str(dev_path) if dev_path is not None else m.validate_device_name(device)
        args.extend(["--phone", sel])
    args.extend(["gpu", "--json"])
    return parse_x86sim_gpu_json(
        _run_x86sim(resolved, args, timeout=timeout, env_overrides=env_overrides).stdout
    )


def probe_x86sim_gpus(
    *,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = m.DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> list[m.X86SimGpu]:
    return parse_x86sim_gpus(
        _probe_x86sim(["gpu", "list"], binary_path, paths, timeout, env_overrides)[1].stdout
    )


def probe_x86sim_device_models(
    *,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = m.DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> list[m.X86SimDeviceModel]:
    return parse_x86sim_device_models(
        _probe_x86sim(["device", "models"], binary_path, paths, timeout, env_overrides)[1].stdout
    )


def probe_x86sim_runtimes(
    platform_filter: str = "all",
    *,
    binary_path: Path | str | None = None,
    paths: SimboxPaths | None = None,
    timeout: float = m.DEFAULT_X86SIM_TIMEOUT,
    env_overrides: Mapping[str, str] | None = None,
) -> list[m.X86SimRuntime]:
    clean = m.validate_choice(
        platform_filter,
        m.VALID_RUNTIME_PLATFORMS,
        "x86sim runtime platform filter",
        normalize="none",
        error_cls=HostCheckError,
    )
    args = ["runtime", "list", m.RUNTIME_PLATFORM_CLI_MAP[clean]]
    return parse_x86sim_runtimes(
        _probe_x86sim(args, binary_path, paths, timeout, env_overrides)[1].stdout
    )

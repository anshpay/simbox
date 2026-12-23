"""High-level zero-VM Apple 27.2 Simulator client wrapping x86sim."""

from __future__ import annotations

import codecs
import contextlib
import errno
import inspect
import json
import logging
import math
import os
import secrets
import shutil
import signal
import stat
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from simbox._png import validate_png_file_with_identity
from simbox.core.fs import (
    backup_regular_file_in_dir,
    open_dir_anchored,
    private_staging_dir,
    rollback_screenshot_commits,
    screenshot_dir_lock,
    verify_published_paths,
    verify_staged_identity,
)
from simbox.core.validate import has_control_chars, safe_int_repr, strict_json_loads
from simbox.errors import (
    DiskSpaceError,
    HostCheckError,
    IphoneBridgeError,
    SimboxError,
    SubprocessError,
)
from simbox.native.models import (
    DEFAULT_X86SIM_BOOT_TIMEOUT,
    DEFAULT_X86SIM_FETCH_TIMEOUT,
    DEFAULT_X86SIM_TIMEOUT,
    DUO_RUNTIME_BUILD,
    FPS_NUMBER_RE,
    LISTEN_ADDR_RE,
    MAX_BENCHMARK_SAMPLES,
    MAX_MIN_FREE_GB,
    MAX_TIMEOUT_SECONDS,
    POSTURE_TO_DEGREES,
    RUNTIME_PLATFORM_CLI_MAP,
    TTL_RE,
    VALID_BIOMETRIC_ACTIONS,
    VALID_BIOMETRIC_KINDS,
    VALID_BUTTONS,
    VALID_FIDELITY_MODES,
    VALID_GESTURES,
    VALID_OPEN_PAGES,
    VALID_ORIENTATIONS,
    VALID_POINTER_ACTIONS,
    VALID_ROTATE_DIRECTIONS,
    VALID_RUNTIME_PLATFORMS,
    VALID_SERVE_ACTIONS,
    VALID_SERVE_TUNNELS,
    VALID_SWIPE_DIRECTIONS,
    DarlingCliSummary,
    NativeBenchmarkResult,
    NativeBootResult,
    NativeDuoReadiness,
    X86SimDevice,
    X86SimDeviceModel,
    X86SimGpuReport,
    X86SimPair,
    X86SimReadiness,
    X86SimRuntime,
    X86SimRuntimeDeleteResult,
    build_x86sim_argv,
    build_x86sim_env,
    classify_gpu_vendor,
    coerce_finite_float,
    extract_x86sim_uuid,
    inspect_x86sim_device_identity,
    inspect_x86sim_device_udid_from_path,
    resolve_x86sim_binary,
    resolve_x86sim_device_uuid,
    run_x86sim,
    run_x86sim_interactive,
    validate_build_id,
    validate_bundle_id,
    validate_device_name,
    validate_finite_float_native,
    validate_gpu_selector,
    validate_input_text,
    validate_int_range_native,
    validate_model_name,
    validate_non_neg_int,
    validate_pair_id,
    validate_path,
    validate_target_selector,
    validate_timeout,
    validate_url,
    validate_x86sim_device_path,
    x86sim_device_claims_uuid,
)
from simbox.native.parsers import (
    parse_x86sim_devices_json,
    parse_x86sim_gpu_json,
    parse_x86sim_pairs_json,
    parse_x86sim_runtime_delete_json,
    parse_x86sim_runtimes_json,
    probe_darling_cli_tools,
    probe_x86sim_device_models,
    probe_x86sim_gpu_report,
    probe_x86sim_readiness,
)
from simbox.native.presets import (
    NATIVE_DEVICE_PRESETS,
    estimate_runtime_min_free_gb,
    resolve_model_or_preset,
    resolve_native_device_preset,
)
from simbox.native.xcode import (
    merged_x86sim_env,
    nearest_existing_ancestor,
    open_dir_fd_no_follow,
    x86sim_data_dir,
    x86sim_devicemodels_dir,
)
from simbox.paths import SimboxPaths

logger = logging.getLogger("simbox.native")

_has_control_chars = has_control_chars
_safe_int_repr = safe_int_repr
_strict_json_loads = strict_json_loads
_coerce_finite_float = coerce_finite_float
_build_x86sim_env = build_x86sim_env
_open_dir_fd_no_follow = open_dir_fd_no_follow
_POST_WAIT_HOME_SETTLE_CAP_SECONDS = 60.0
_POST_WAIT_HOME_READY_STATES = frozenset({"running", "booted"})
_POST_WAIT_HOME_SETTLING_STATES = frozenset(
    {"starting", "booting", "booting...", "running", "booted"}
)
_MAX_TIMEOUT_SECONDS = MAX_TIMEOUT_SECONDS
_VALID_RUNTIME_PLATFORMS = VALID_RUNTIME_PLATFORMS
_RUNTIME_PLATFORM_CLI_MAP = RUNTIME_PLATFORM_CLI_MAP
_validate_timeout = validate_timeout
_validate_non_neg_int = validate_non_neg_int
_validate_int_range = validate_int_range_native
_validate_finite_float = validate_finite_float_native
_validate_pair_id = validate_pair_id
_validate_target_selector = validate_target_selector
_validate_input_text = validate_input_text
_validate_path = validate_path
_validate_device_name = validate_device_name
_validate_model_name = validate_model_name
_validate_build_id = validate_build_id
_validate_bundle_id = validate_bundle_id
_validate_url = validate_url
_validate_gpu_selector = validate_gpu_selector
_run_x86sim = run_x86sim
_run_x86sim_interactive = run_x86sim_interactive
_merged_x86sim_env = merged_x86sim_env
_nearest_existing_ancestor = nearest_existing_ancestor
_x86sim_data_dir = x86sim_data_dir
_x86sim_devicemodels_dir = x86sim_devicemodels_dir
_POSTURE_TO_DEGREES = POSTURE_TO_DEGREES
_LISTEN_ADDR_RE = LISTEN_ADDR_RE
_TTL_RE = TTL_RE
_FPS_NUMBER_RE = FPS_NUMBER_RE
_MAX_MIN_FREE_GB = MAX_MIN_FREE_GB
_backup_regular_file_in_dir = backup_regular_file_in_dir
_open_dir_anchored = open_dir_anchored
_private_staging_dir = private_staging_dir
_rollback_screenshot_commits = rollback_screenshot_commits
_screenshot_dir_lock = screenshot_dir_lock
_verify_published_paths = verify_published_paths
_verify_staged_identity = verify_staged_identity


# x86sim's viewers for a device's screen: its native window, or the hub's page
# (x86sim open --native / --web)
VALID_VIEWERS: frozenset[str] = frozenset({"native", "web"})


class NativeSimulatorClient:
    """High-level Linux-native iOS 27.2+ Simulator client backed by external `x86sim`."""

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

    def _run(
        self,
        args: Sequence[str],
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
        allowed_returncodes: frozenset[int] = frozenset({0}),
        on_stderr_chunk: Callable[[bytes], None] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        if on_stderr_chunk is not None:
            return _run_x86sim(
                self.binary,
                args,
                timeout=timeout,
                env_overrides=self._env_overrides,
                allowed_returncodes=allowed_returncodes,
                on_stderr_chunk=on_stderr_chunk,
            )
        return _run_x86sim(
            self.binary,
            args,
            timeout=timeout,
            env_overrides=self._env_overrides,
            allowed_returncodes=allowed_returncodes,
        )

    def status(self, *, no_aot: bool = False, timeout: float = 45.0) -> X86SimReadiness:
        return probe_x86sim_readiness(
            binary_path=self.binary,
            no_aot=no_aot,
            timeout=timeout,
            env_overrides=self._env_overrides,
        )

    def list_gpus(
        self,
        *,
        device: str | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> X86SimGpuReport:
        return probe_x86sim_gpu_report(
            device=device,
            binary_path=self.binary,
            timeout=timeout,
            env_overrides=self._env_overrides,
        )

    def _set_gpu_for_selector(
        self,
        selector: str,
        gpu_selector: str,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> X86SimGpuReport:
        clean_gpu = _validate_gpu_selector(gpu_selector)
        set_proc = self._run(
            ["--phone", selector, "gpu", "set", clean_gpu],
            timeout=timeout,
        )
        # Future x86sim builds may emit structured JSON directly; otherwise preserve
        # setter mutation/restart cues alongside the read-only inventory report.
        stripped = set_proc.stdout.strip()
        if stripped.startswith("{"):
            with contextlib.suppress(HostCheckError):
                return parse_x86sim_gpu_json(stripped)
        report = self.list_gpus(device=selector, timeout=timeout)
        combined = f"{set_proc.stdout}\n{set_proc.stderr}".lower()
        needs_restart = report.needs_restart or ("restart" in combined)
        unchanged_cue = ("already" in combined) or ("unchanged" in combined)
        changed = report.changed or needs_restart or (not unchanged_cue)
        if changed != report.changed or needs_restart != report.needs_restart:
            return replace(report, changed=changed, needs_restart=needs_restart)
        return report

    def set_gpu(
        self,
        device: str,
        gpu_selector: str,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> X86SimGpuReport:
        clean_dev = _validate_device_name(device)
        return self._set_gpu_for_selector(clean_dev, gpu_selector, timeout=timeout)

    def list_models(
        self,
        *,
        platform_filter: str | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> list[X86SimDeviceModel]:
        models = probe_x86sim_device_models(
            binary_path=self.binary,
            timeout=timeout,
            env_overrides=self._env_overrides,
        )
        if platform_filter is None:
            return models
        if not isinstance(platform_filter, str):
            raise HostCheckError(f"Invalid platform filter {platform_filter!r}; expected a string")
        wanted = platform_filter.strip().lower()
        if not wanted or wanted == "all":
            return models
        if wanted in {"ipados", "ipad"}:
            return [m for m in models if m.identifier.lower().startswith("ipad")]
        if wanted == "iphone":
            return [m for m in models if m.identifier.lower().startswith("iphone")]
        aliases = {"xros": "visionos"}
        wanted = aliases.get(wanted, wanted)
        return [m for m in models if m.platform.lower() == wanted]

    def list_runtimes(
        self,
        platform_filter: str = "ios",
        *,
        timeout: float = 60.0,
    ) -> list[X86SimRuntime]:
        if not isinstance(platform_filter, str) or platform_filter not in _VALID_RUNTIME_PLATFORMS:
            valid = ", ".join(sorted(_VALID_RUNTIME_PLATFORMS))
            raise HostCheckError(
                f"Invalid platform filter {platform_filter!r}; expected one of: {valid}"
            )
        cli_platform = _RUNTIME_PLATFORM_CLI_MAP[platform_filter]
        proc = self._run(
            ["runtime", "list", cli_platform, "--json"],
            timeout=timeout,
        )
        return parse_x86sim_runtimes_json(proc.stdout)

    def runtime_url(
        self,
        build: str,
        *,
        timeout: float = 60.0,
    ) -> str:
        """Resolve Apple's direct CDN download URL for a simulator runtime build."""
        clean_build = _validate_build_id(build)
        proc = self._run(["runtime", "url", clean_build], timeout=timeout)
        url = next(
            (
                line.strip()
                for line in proc.stdout.splitlines()
                if line.strip().startswith(("https://", "http://"))
            ),
            "",
        )
        if not url:
            raise IphoneBridgeError(
                f"x86sim did not return a download URL for runtime build {clean_build!r}"
            )
        return url

    def fetch_runtime(
        self,
        build: str,
        *,
        min_free_gb: float | None = None,
        platform_hint: str | None = None,
        timeout: float = DEFAULT_X86SIM_FETCH_TIMEOUT,
        stream_progress: bool = False,
    ) -> Path:
        clean_build = _validate_build_id(build)
        clean_timeout = _validate_timeout(timeout)
        if min_free_gb is not None:
            clean_min_gb = _validate_timeout(
                min_free_gb, label="min_free_gb", max_value=_MAX_MIN_FREE_GB
            )
        else:
            inferred_platform = platform_hint
            catalog_size_gb: float | None = None
            try:
                catalog = self.list_runtimes("all", timeout=min(clean_timeout, 30.0))
                matched = next((rt for rt in catalog if rt.build == clean_build), None)
                if matched is not None:
                    inferred_platform = inferred_platform or matched.platform
                    catalog_size_gb = matched.size_gb
            except (HostCheckError, SubprocessError, IphoneBridgeError):
                pass
            clean_min_gb = estimate_runtime_min_free_gb(
                clean_build,
                platform_name=inferred_platform,
                size_gb=catalog_size_gb,
                conservative=(catalog_size_gb is None),
            )

        data_dir = _x86sim_data_dir(self._env_overrides)
        probe_dir = _nearest_existing_ancestor(data_dir)
        try:
            usage = shutil.disk_usage(probe_dir)
        except OSError as exc:
            raise IphoneBridgeError(f"Failed to check disk space in {probe_dir}: {exc}") from exc
        required_bytes = int(clean_min_gb * (1024**3))
        if usage.free < required_bytes:
            raise DiskSpaceError(
                f"Insufficient free disk space in {data_dir} to fetch runtime {clean_build} "
                f"({usage.free / (1024**3):.1f} GiB free, need >= {clean_min_gb:.1f} GiB peak)",
                path=data_dir,
                required_bytes=required_bytes,
                available_bytes=usage.free,
                hint=(
                    "Free space in XDG_DATA_HOME/x86sim or remove an unused runtime with "
                    "'simbox native runtime delete <BUILD> --all --yes'."
                ),
            )
        try:
            data_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise IphoneBridgeError(
                f"Failed to prepare x86sim data directory {data_dir}: {exc}"
            ) from exc
        if stream_progress:
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

            def _mirror_stderr(chunk: bytes) -> None:
                text = decoder.decode(chunk, final=False)
                if text:
                    with contextlib.suppress(OSError):
                        sys.stderr.write(text)
                        sys.stderr.flush()

            try:
                proc = self._run(
                    ["runtime", "fetch", clean_build],
                    timeout=clean_timeout,
                    on_stderr_chunk=_mirror_stderr,
                )
            finally:
                tail = decoder.decode(b"", final=True)
                if tail:
                    with contextlib.suppress(OSError):
                        sys.stderr.write(tail)
                        sys.stderr.flush()
        else:
            proc = self._run(["runtime", "fetch", clean_build], timeout=clean_timeout)
        last_line = next(
            (line.strip() for line in reversed(proc.stdout.splitlines()) if line.strip()),
            "",
        )
        if last_line and not _has_control_chars(last_line):
            candidate = Path(last_line)
            if candidate.is_absolute():
                return candidate
        return data_dir / "runtimes"

    def delete_runtime(
        self,
        build: str,
        *,
        delete_all: bool = False,
        stop: bool = False,
        yes: bool = False,
        dry_run: bool = False,
        timeout: float = 300.0,
    ) -> X86SimRuntimeDeleteResult:
        """Delete an installed Apple simulator runtime (and optionally its AOT/JIT caches)."""
        clean_build = _validate_build_id(build)
        if dry_run and yes:
            raise IphoneBridgeError(
                "Cannot combine --dry-run with --yes",
                hint="Use either --dry-run to preview or --yes to delete.",
            )
        if not dry_run and not yes:
            raise IphoneBridgeError(
                f"Refusing non-interactive deletion of runtime {clean_build!r} without --yes",
                hint=(
                    f"Preview with 'simbox native runtime delete {clean_build} --dry-run' or "
                    f"confirm with '--yes'."
                ),
            )
        args = ["runtime", "delete", clean_build]
        if delete_all:
            args.append("--all")
        if stop:
            args.append("--stop")
        if dry_run:
            args.append("--dry-run")
        elif yes:
            args.append("--yes")
        args.append("--json")
        proc = self._run(
            args,
            timeout=timeout,
            allowed_returncodes=frozenset({0, 1}),
        )
        if proc.returncode == 0:
            return parse_x86sim_runtime_delete_json(
                proc.stdout,
                build_fallback=clean_build,
                dry_run=dry_run,
            )
        # Exit code 1 is structured only when x86sim emits valid schema-1 JSON with a blocker.
        if proc.stdout.strip():
            try:
                parsed = parse_x86sim_runtime_delete_json(
                    proc.stdout,
                    build_fallback=clean_build,
                    dry_run=dry_run,
                )
            except HostCheckError:
                parsed = None
            if parsed is not None and parsed.blocker:
                return parsed
        detail = (proc.stderr or proc.stdout).strip()
        raise SubprocessError(
            f"x86sim {' '.join(args)} failed with exit code {proc.returncode}"
            + (f": {detail[:400]}" if detail else ""),
            cmd=build_x86sim_argv(self.binary, args),
            returncode=proc.returncode,
            stderr=proc.stderr,
        )

    def duo_readiness(
        self,
        *,
        resolve_url: bool = True,
        timeout: float = 30.0,
    ) -> NativeDuoReadiness:
        """Inspect host readiness for dual-display iPhone Duo (`iPhone19,4` / `24B91016s`)."""
        dm_dir = _x86sim_devicemodels_dir(self._env_overrides)
        v68_path = dm_dir / "V68.usdz"
        v68_present = False
        try:
            st = v68_path.stat()
            v68_present = stat.S_ISREG(st.st_mode) and st.st_size > 0
        except OSError:
            v68_present = False

        data_dir = _x86sim_data_dir(self._env_overrides)
        free_gb: float | None = None
        try:
            probe_dir = data_dir if data_dir.exists() else data_dir.parent
            while not probe_dir.exists() and probe_dir != probe_dir.parent:
                probe_dir = probe_dir.parent
            free_gb = shutil.disk_usage(probe_dir).free / (1024**3)
        except OSError:
            free_gb = None

        runtime_installed = False
        runtime_size_gb: float | None = None
        notes: list[str] = []
        try:
            ios_runtimes = self.list_runtimes("ios", timeout=timeout)
            duo_rt = next((rt for rt in ios_runtimes if rt.build == DUO_RUNTIME_BUILD), None)
            if duo_rt is not None:
                runtime_installed = duo_rt.downloaded
                runtime_size_gb = duo_rt.size_gb
        except (HostCheckError, SubprocessError, IphoneBridgeError) as exc:
            notes.append(f"Catalog lookup skipped: {exc}")

        required_peak_gb = estimate_runtime_min_free_gb(
            DUO_RUNTIME_BUILD,
            platform_name="ios",
            size_gb=runtime_size_gb,
        )

        cdn_url: str | None = None
        if resolve_url:
            try:
                cdn_url = self.runtime_url(DUO_RUNTIME_BUILD, timeout=timeout)
            except (HostCheckError, SubprocessError, IphoneBridgeError) as exc:
                notes.append(f"Runtime URL check unavailable: {exc}")

        has_disk_headroom = runtime_installed or (
            free_gb is not None and free_gb >= required_peak_gb
        )
        if not v68_present:
            notes.append(
                "3D hinge model V68.usdz not staged yet; run "
                "'simbox native setup-xcode --xip <Xcode_27.2.xip>' or '--from-vm <vm>'."
            )
        if not runtime_installed:
            if free_gb is not None and free_gb < required_peak_gb:
                deficit = required_peak_gb - free_gb
                notes.append(
                    f"Runtime {DUO_RUNTIME_BUILD} (~8.3 GB download, ~26 GB unpacked) needs "
                    f">= {required_peak_gb:.1f} GiB peak free space ({free_gb:.1f} GiB free; "
                    f"free ~{deficit:.1f} GiB before running "
                    f"'simbox native runtime fetch {DUO_RUNTIME_BUILD}')."
                )
            else:
                notes.append(
                    f"Fetch the iPhone Duo runtime with "
                    f"'simbox native runtime fetch {DUO_RUNTIME_BUILD}'."
                )

        return NativeDuoReadiness(
            v68_usdz_present=v68_present,
            v68_usdz_path=v68_path,
            runtime_build=DUO_RUNTIME_BUILD,
            runtime_installed=runtime_installed,
            runtime_url=cdn_url,
            free_disk_gb=free_gb,
            required_peak_gb=required_peak_gb,
            has_disk_headroom=has_disk_headroom,
            ready_to_create=runtime_installed,
            notes=tuple(notes),
        )

    def list_devices(self, *, timeout: float = DEFAULT_X86SIM_TIMEOUT) -> list[X86SimDevice]:
        proc = self._run(["device", "list", "--json"], timeout=timeout)
        return parse_x86sim_devices_json(proc.stdout)

    def create_device(
        self,
        name: str,
        model: str,
        *,
        gpu: str | None = None,
        strict_preset: bool = False,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        clean_name = _validate_device_name(name)
        if strict_preset:
            matched_preset = resolve_native_device_preset(model)
            if matched_preset is None:
                valid = ", ".join(p.alias for p in NATIVE_DEVICE_PRESETS)
                raise IphoneBridgeError(
                    f"Unknown native simulator preset {model!r}",
                    hint=(f"Use one of: {valid} (or pass --model for any raw x86sim model name)."),
                )
            clean_model = matched_preset.model
        else:
            clean_model, matched_preset = resolve_model_or_preset(model)
        clean_gpu = _validate_gpu_selector(gpu) if gpu is not None else None
        proc = self._run(
            ["device", "create", "--model", clean_model, clean_name],
            timeout=timeout,
        )
        gpu_report: X86SimGpuReport | None = None
        if clean_gpu is not None:
            gpu_report = self.set_gpu(clean_name, clean_gpu, timeout=DEFAULT_X86SIM_TIMEOUT)
        out: dict[str, Any] = {
            "name": clean_name,
            "model": clean_model,
            "path": proc.stdout.strip(),
            "gpu": gpu_report.to_dict() if gpu_report is not None else None,
        }
        if matched_preset is not None:
            out["preset"] = matched_preset.alias
            out["platform"] = matched_preset.platform
            out["recommended_runtime"] = matched_preset.recommended_runtime
        return out

    def delete_device(
        self,
        name: str,
        *,
        stop: bool = False,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        clean_name = _validate_device_name(name)
        args = ["device", "delete", clean_name, "--json"]
        if stop:
            args.insert(3, "--stop")
        proc = self._run(args, timeout=timeout)
        try:
            doc = _strict_json_loads(proc.stdout)
            if isinstance(doc, dict):
                return doc
        except (json.JSONDecodeError, ValueError):
            pass
        return {"name": clean_name, "deleted": True}

    def start_device(
        self,
        name: str,
        *,
        wait_home: bool = True,
        wait_slot_seconds: int = 0,
        home_timeout: float = DEFAULT_X86SIM_BOOT_TIMEOUT,
        gpu: str | None = None,
        expected_uuid: str | None = None,
        device_path: Path | str | None = None,
    ) -> NativeBootResult:
        clean_name = _validate_device_name(name)
        clean_expected_uuid: str | None = None
        if expected_uuid is not None:
            clean_expected_uuid = extract_x86sim_uuid(expected_uuid)
            if clean_expected_uuid is None:
                raise IphoneBridgeError(
                    f"Invalid expected simulator UUID for {clean_name!r}: {expected_uuid!r}"
                )
        clean_wait_slot = _validate_non_neg_int(
            wait_slot_seconds, label="wait_slot_seconds", max_value=3600
        )
        clean_home_timeout = _validate_timeout(home_timeout, label="home_timeout")

        validated_path: Path | None = None
        if device_path is not None:
            validated_path = validate_x86sim_device_path(device_path)
            if validated_path is None:
                raise IphoneBridgeError(
                    f"Invalid or unreadable x86sim device path for {clean_name!r}: {device_path!r}"
                )
            env_status, _env_udid = inspect_x86sim_device_udid_from_path(validated_path)
            if env_status == "invalid":
                raise IphoneBridgeError(
                    f"Refusing to start x86sim device {clean_name!r}: invalid or conflicting "
                    f"sim.env under {validated_path}."
                )
        elif clean_expected_uuid is not None:
            pre_devices = self.list_devices()
            pre_name_matches = [d for d in pre_devices if d.name == clean_name]
            if len(pre_name_matches) == 1:
                cand = pre_name_matches[0]
                if resolve_x86sim_device_uuid(cand) == clean_expected_uuid:
                    validated_path = validate_x86sim_device_path(cand.path, expected_id=cand.id)
        if clean_expected_uuid is not None:
            if validated_path is None:
                raise IphoneBridgeError(
                    f"Cannot verify x86sim device {clean_name!r} at a validated path "
                    f"for UUID {clean_expected_uuid}."
                )
            env_status, env_udid = inspect_x86sim_device_udid_from_path(validated_path)
            if env_status != "ok" or env_udid != clean_expected_uuid:
                raise IphoneBridgeError(
                    f"Cannot verify x86sim device {clean_name!r} at {validated_path} "
                    f"for UUID {clean_expected_uuid}."
                )

        # Upstream x86sim v0.12.6 routes `--phone` and `start` through `instance::pick`,
        # which accepts an absolute device directory path (preventing ordinary display-name
        # swaps from targeting a different existing simulator folder). Paths alone do not
        # guarantee UUID exclusivity across delete/recreate, so callers still verify UUIDs.
        target_selector = str(validated_path) if validated_path is not None else clean_name
        if gpu is not None:
            if validated_path is not None:
                self._set_gpu_for_selector(target_selector, gpu)
            else:
                self.set_gpu(clean_name, gpu)

        t0 = time.monotonic()
        start_args = ["start", target_selector]
        if clean_wait_slot > 0:
            start_args.extend(["--wait", str(clean_wait_slot)])
        start_timeout = min(_MAX_TIMEOUT_SECONDS, clean_wait_slot + max(60.0, clean_home_timeout))
        start_proc = self._run(start_args, timeout=start_timeout)

        if not wait_home:
            elapsed = time.monotonic() - t0
            return NativeBootResult(
                device=clean_name,
                elapsed_seconds=elapsed,
                reached_home=False,
                state="running",
                memory_mb=None,
                gpu_name=None,
                output=start_proc.stdout.strip(),
                device_path=str(validated_path) if validated_path is not None else None,
            )
        # x86sim may report success before the home screen is actually ready.
        wait_started = time.monotonic()
        wait_secs = max(1, math.ceil(clean_home_timeout))
        try:
            self._run(
                ["--phone", target_selector, "wait", "home", str(wait_secs)],
                timeout=min(_MAX_TIMEOUT_SECONDS, clean_home_timeout + 30.0),
            )
        except SubprocessError as exc:
            if exc.returncode == 1 and any(
                line.strip() == "no frame"
                for stream in (exc.stderr, exc.stdout)
                for line in stream.splitlines()
            ):
                exc.hint = (
                    "Check 'simbox native devices --json' before retrying. "
                    "If the device is still starting, give it time to finish. "
                    "If it stopped or hung, check the x86sim boot log "
                    "(AppImage default: ~/.cache/x86sim/launcher-boot-<device-id>.log)."
                )
            raise
        reached_home = False
        dev_info: X86SimDevice | None = None
        accepted_uuid: str | None = None
        wait_elapsed = max(0.0, time.monotonic() - wait_started)
        remaining_home_budget = max(0.0, clean_home_timeout - wait_elapsed)
        min_settle = min(clean_home_timeout, 5.0)
        settle_budget = min(
            _POST_WAIT_HOME_SETTLE_CAP_SECONDS,
            max(0.5, min_settle, remaining_home_budget),
        )
        settle_deadline = time.monotonic() + settle_budget
        try:
            list_sig = inspect.signature(self.list_devices)
            list_accepts_timeout = any(
                p.kind == inspect.Parameter.VAR_KEYWORD or p.name == "timeout"
                for p in list_sig.parameters.values()
            )
        except (TypeError, ValueError):
            list_accepts_timeout = False

        first_attempt = True
        while True:
            rem_query = settle_deadline - time.monotonic()
            if not first_attempt and rem_query <= 0.0:
                break
            first_attempt = False
            query_timeout = max(0.05, min(DEFAULT_X86SIM_TIMEOUT, max(rem_query, 0.05)))
            try:
                devices = (
                    self.list_devices(timeout=query_timeout)
                    if list_accepts_timeout
                    else self.list_devices()
                )
            except SimboxError:
                # Preserve the last successful observation instead of clearing dev_info.
                break
            name_matches = [d for d in devices if d.name == clean_name]
            if len(name_matches) != 1:
                # Preserve any prior observation; never fabricate "running" on absence/ambiguity.
                break
            found = name_matches[0]
            if validated_path is not None:
                found_path = validate_x86sim_device_path(found.path, expected_id=found.id)
                if found_path is None or found_path != validated_path:
                    break
                path_matches = [
                    d
                    for d in devices
                    if validate_x86sim_device_path(d.path, expected_id=d.id) == validated_path
                ]
                if len(path_matches) != 1:
                    break
            found_identity_status, found_uuid = inspect_x86sim_device_identity(found)
            if found_identity_status == "invalid" and (
                validated_path is not None or clean_expected_uuid is not None
            ):
                break
            if clean_expected_uuid is not None and (
                found_identity_status != "ok" or found_uuid != clean_expected_uuid
            ):
                break
            target_unique_uuid: str | None = None
            if clean_expected_uuid is not None:
                target_unique_uuid = clean_expected_uuid
            elif (
                validated_path is not None
                and found_identity_status == "ok"
                and found_uuid is not None
            ):
                target_unique_uuid = found_uuid
            if target_unique_uuid is not None and any(
                x86sim_device_claims_uuid(d, target_unique_uuid) for d in devices if d is not found
            ):
                break
            dev_info = found
            accepted_uuid = found_uuid
            state_norm = dev_info.state.strip().lower()
            if state_norm in _POST_WAIT_HOME_READY_STATES and dev_info.home and not dev_info.hung:
                reached_home = True
                break
            if state_norm not in _POST_WAIT_HOME_SETTLING_STATES:
                break
            rem_sleep = settle_deadline - time.monotonic()
            if rem_sleep <= 0.0:
                break
            time.sleep(min(0.25, rem_sleep))
        elapsed = time.monotonic() - t0
        observed_uuid = accepted_uuid if dev_info is not None else None
        observed_path = (
            str(validated_path) if (dev_info is not None and validated_path is not None) else None
        )
        return NativeBootResult(
            device=clean_name,
            elapsed_seconds=elapsed,
            reached_home=reached_home,
            state=dev_info.state if dev_info is not None else "unknown",
            memory_mb=dev_info.memory_mb if dev_info is not None else None,
            gpu_name=dev_info.gpu_name if dev_info is not None else None,
            output=start_proc.stdout.strip(),
            device_uuid=observed_uuid,
            device_path=observed_path,
        )

    def stop_device(self, name: str, *, timeout: float = 60.0) -> str:
        clean_name = _validate_device_name(name)
        proc = self._run(["stop", clean_name], timeout=timeout)
        return proc.stdout.strip()

    def install_app(
        self,
        name: str,
        app_path: Path | str,
        *,
        timeout: float = 300.0,
    ) -> str:
        clean_name = _validate_device_name(name)
        local_path = _validate_path(app_path, "app bundle/archive")
        try:
            resolved_app = local_path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(
                f"App path does not exist: {local_path}",
                hint="Pass a valid .app bundle, .ipa, .xcarchive, or archive path.",
            ) from exc
        proc = self._run(["--phone", clean_name, "install", str(resolved_app)], timeout=timeout)
        return proc.stdout.strip()

    def launch_app(
        self,
        name: str,
        bundle_id: str,
        *,
        terminate_existing: bool = False,
        timeout: float = 60.0,
    ) -> str:
        clean_name = _validate_device_name(name)
        clean_bid = _validate_bundle_id(bundle_id)
        args = ["--phone", clean_name, "launch"]
        if terminate_existing:
            args.append("--terminate-running-process")
        args.append(clean_bid)
        proc = self._run(args, timeout=timeout)
        return proc.stdout.strip()

    def open_url(self, name: str, url: str, *, timeout: float = 60.0) -> str:
        clean_name = _validate_device_name(name)
        clean_url = _validate_url(url)
        proc = self._run(["--phone", clean_name, "openurl", clean_url], timeout=timeout)
        return proc.stdout.strip()

    def screenshot(
        self,
        name: str,
        out_path: Path | str,
        *,
        scale: int | None = None,
        timeout: float = 30.0,
    ) -> Path:
        """Capture PNG in a private 0o700 staging dir, validate RFC 2083, and publish atomically."""

        clean_name = _validate_device_name(name)
        clean_timeout = _validate_timeout(timeout)
        target = _validate_path(out_path, "screenshot output")
        if scale is not None:
            clean_scale = _validate_non_neg_int(scale, label="scale", max_value=8)
            if clean_scale < 1:
                raise IphoneBridgeError("Screenshot --scale must be between 1 and 8")
        else:
            clean_scale = None

        if os.path.islink(target):
            raise IphoneBridgeError(f"Refusing symlinked screenshot output path: {target}")
        dest_name = target.name
        if (
            not dest_name
            or dest_name in {".", ".."}
            or "/" in dest_name
            or "\\" in dest_name
            or len(dest_name.encode("utf-8")) > 255
        ):
            raise IphoneBridgeError(f"Invalid screenshot filename: {target!r}")

        try:
            resolved_parent = target.parent.resolve()
            dir_fd = _open_dir_anchored(resolved_parent, create=True, resolve=False)
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(
                f"Failed to prepare screenshot output directory for {target}: {exc}"
            ) from exc

        dest = resolved_parent / dest_name
        created_backups: list[str] = []
        preserved_backup_names: set[str] = set()
        try:
            try:
                existing = os.lstat(dest_name, dir_fd=dir_fd)
            except FileNotFoundError:
                existing = None
            except OSError as exc:
                raise IphoneBridgeError(
                    f"Failed to inspect screenshot output path {dest}: {exc}"
                ) from exc
            if existing is not None:
                if stat.S_ISLNK(existing.st_mode):
                    raise IphoneBridgeError(f"Refusing symlinked screenshot output path: {dest}")
                if stat.S_ISDIR(existing.st_mode):
                    raise IphoneBridgeError(
                        f"Screenshot output path must be a file path, not a directory: {dest}"
                    )
                if not stat.S_ISREG(existing.st_mode):
                    raise IphoneBridgeError(
                        f"Screenshot output path must be a regular file: {dest}"
                    )

            with _private_staging_dir(dir_fd, resolved_parent) as (
                stage_dir,
                stage_fd,
                allocated_temps,
            ):
                tmp_name = f".simbox-shot-{os.getpid()}-{secrets.token_hex(6)}.png"
                allocated_temps.append(tmp_name)
                tmp_path = stage_dir / tmp_name

                args = ["--phone", clean_name, "screenshot", str(tmp_path)]
                if clean_scale is not None:
                    args.extend(["--scale", str(clean_scale)])
                self._run(args, timeout=clean_timeout)

                is_valid, png_meta, validated_sig = validate_png_file_with_identity(
                    tmp_name, dir_fd=stage_fd
                )
                if not is_valid or validated_sig is None:
                    reason = (
                        png_meta.get("reason") or png_meta.get("error") or "invalid PNG"
                        if isinstance(png_meta, dict)
                        else "invalid PNG"
                    )
                    raise IphoneBridgeError(
                        f"Captured native screenshot failed RFC 2083 PNG validation: {reason}"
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
                            if exc.errno == errno.EISDIR:
                                raise IphoneBridgeError(
                                    f"Screenshot destination is a directory: {dest}"
                                ) from exc
                            raise IphoneBridgeError(
                                f"Failed to save native screenshot to {dest}: {exc}"
                            ) from exc
                        _verify_published_paths(
                            dir_fd, resolved_parent, [(dest_name, dest, tmp_id)]
                        )
                        preserved_backup_names.clear()
                    except BaseException as commit_exc:
                        _rollback_screenshot_commits(
                            dir_fd,
                            resolved_parent,
                            commit_log,
                            preserved_backup_names,
                            commit_exc,
                        )
                        raise
            return dest
        finally:
            try:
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
            finally:
                with contextlib.suppress(OSError):
                    os.close(dir_fd)

    def fold(
        self,
        name: str,
        *,
        posture: str | None = None,
        angle: float | None = None,
        ms: int = 600,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Set hinge angle or posture on a dual-display device (iPhone Duo)."""
        clean_name = _validate_device_name(name)
        if (posture is None) == (angle is None):
            raise IphoneBridgeError(
                "Specify exactly one of posture or angle",
                hint=(
                    "Use --posture <folded|unfolded|half-portrait|half-landscape> "
                    "OR --angle <0..180>."
                ),
            )
        clean_ms = _validate_non_neg_int(ms, label="ms", max_value=10_000)

        if posture is not None:
            if not isinstance(posture, str):
                valid = ", ".join(sorted(_POSTURE_TO_DEGREES))
                raise IphoneBridgeError(
                    f"Unsupported foldable posture {posture!r}; expected one of: {valid}"
                )
            key = posture.strip().lower()
            if key not in _POSTURE_TO_DEGREES:
                valid = ", ".join(sorted(_POSTURE_TO_DEGREES))
                raise IphoneBridgeError(
                    f"Unsupported foldable posture {posture!r}; expected one of: {valid}"
                )
            target_deg = _POSTURE_TO_DEGREES[key]
        else:
            if angle is None:
                raise IphoneBridgeError("Either posture or angle is required")
            if isinstance(angle, bool) or not isinstance(angle, (int, float)):
                raise IphoneBridgeError(
                    f"angle must be a number between 0 and 180, got {_safe_int_repr(angle)}"
                )
            try:
                target_deg = float(angle)
            except OverflowError as exc:
                raise IphoneBridgeError(
                    "angle is too large to represent as a finite float"
                ) from exc
            if not math.isfinite(target_deg) or not (0.0 <= target_deg <= 180.0):
                raise IphoneBridgeError(f"angle must be between 0 and 180, got {target_deg!r}")
            if target_deg == 0.0:
                target_deg = 0.0

        raw_cmd = f"hinge {target_deg:g} {clean_ms}"
        proc = self._run(["--phone", clean_name, "raw", raw_cmd], timeout=timeout)
        return {
            "device": clean_name,
            "angle": target_deg,
            "posture": posture,
            "ms": clean_ms,
            "output": proc.stdout.strip(),
        }

    def screenshot_dual(  # noqa: C901
        self,
        name: str,
        out_path: Path | str,
        *,
        settle_seconds: float = 2.5,
        ms: int = 600,
        scale: int | None = None,
        wake_inner: bool = True,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        """Capture both folded (cover) and unfolded (inner) screenshots atomically on iPhone Duo."""
        clean_name = _validate_device_name(name)
        clean_settle = _validate_finite_float(
            settle_seconds, label="settle_seconds", minimum=0.0, maximum=30.0
        )
        clean_ms = _validate_non_neg_int(ms, label="ms", max_value=10_000)
        clean_timeout = _validate_timeout(timeout)
        if scale is not None:
            clean_scale = _validate_non_neg_int(scale, label="scale", max_value=8)
            if clean_scale < 1:
                raise IphoneBridgeError("Screenshot --scale must be between 1 and 8")
        else:
            clean_scale = None

        base = _validate_path(out_path, "screenshot output")
        suffix = base.suffix or ".png"
        stem = base.stem if base.suffix else base.name
        if not stem or stem in {".", ".."}:
            raise IphoneBridgeError(f"Invalid dual screenshot base path: {out_path!r}")

        folded_name = f"{stem}-folded{suffix}"
        unfolded_name = f"{stem}-unfolded{suffix}"
        for dest_name in (folded_name, unfolded_name):
            try:
                encoded_name = os.fsencode(dest_name)
            except (UnicodeEncodeError, ValueError) as exc:
                raise IphoneBridgeError(
                    f"Invalid dual screenshot filename {dest_name!r}: {exc}"
                ) from exc
            if (
                not dest_name
                or dest_name in {".", ".."}
                or "/" in dest_name
                or len(encoded_name) > 255
            ):
                raise IphoneBridgeError(f"Invalid dual screenshot filename: {dest_name!r}")

        tmp_folded = f".simbox-dual-{secrets.token_hex(6)}.png"
        tmp_unfolded = f".simbox-dual-{secrets.token_hex(6)}.png"
        dir_fd = -1
        private_capture_dir: Path | None = None
        staged_names: list[str] = []
        created_backups: list[str] = []
        preserved_backups: set[str] = set()
        commit_log: list[tuple[str, str | None, tuple[int, int] | None, tuple[int, int]]] = []
        all_published = False

        def _capture_stage(
            capture_dir: Path, posture: str, tmp_name: str, *, wake: bool = False
        ) -> tuple[int, int, int, int, int]:
            self.fold(clean_name, posture=posture, ms=clean_ms, timeout=clean_timeout)
            if clean_settle > 0.0:
                time.sleep(clean_settle)
            if wake:
                with contextlib.suppress(SubprocessError):
                    self.button(clean_name, "home", timeout=clean_timeout)
                if clean_settle > 0.0:
                    time.sleep(min(1.5, clean_settle))
            capture_path = capture_dir / tmp_name
            args = ["--phone", clean_name, "screenshot", str(capture_path)]
            if clean_scale is not None:
                args.extend(["--scale", str(clean_scale)])
            self._run(args, timeout=clean_timeout)
            # Copy from private capture dir into a sibling file anchored to dir_fd
            # so staging, validation, publication, rollback, and cleanup stay bound to dir_fd.
            read_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC
            try:
                cap_fd = os.open(capture_path, read_flags)
            except OSError as exc:
                raise IphoneBridgeError(
                    f"Captured {posture} screenshot missing or unreadable: {exc}"
                ) from exc
            try:
                cap_st = os.fstat(cap_fd)
                if not stat.S_ISREG(cap_st.st_mode):
                    raise IphoneBridgeError(f"Captured {posture} screenshot is not a regular file")
                staged_names.append(tmp_name)
                write_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
                stage_fd = os.open(tmp_name, write_flags, 0o600, dir_fd=dir_fd)
                try:
                    with os.fdopen(stage_fd, "wb") as stage_f:
                        stage_fd = -1
                        while True:
                            chunk = os.read(cap_fd, 65536)
                            if not chunk:
                                break
                            stage_f.write(chunk)
                        stage_f.flush()
                except BaseException:
                    if stage_fd != -1:
                        os.close(stage_fd)
                    raise
            finally:
                os.close(cap_fd)
            is_valid, png_meta, identity = validate_png_file_with_identity(tmp_name, dir_fd=dir_fd)
            if not is_valid or identity is None:
                reason = (
                    png_meta.get("reason") or png_meta.get("error") or "invalid PNG"
                    if isinstance(png_meta, dict)
                    else "invalid PNG"
                )
                raise IphoneBridgeError(
                    f"Captured {posture} screenshot failed RFC 2083 PNG validation: {reason}"
                )
            return identity

        def _backup_regular_target(
            dest_name: str,
        ) -> tuple[str | None, tuple[int, int] | None]:
            open_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC
            try:
                src_fd = os.open(dest_name, open_flags, dir_fd=dir_fd)
            except FileNotFoundError:
                return None, None
            except OSError as exc:
                if exc.errno in {errno.ELOOP, errno.EISDIR}:
                    raise IphoneBridgeError(
                        f"Refusing to overwrite symlink or directory at screenshot target: "
                        f"{resolved_parent / dest_name}"
                    ) from exc
                raise IphoneBridgeError(
                    f"Failed to inspect existing screenshot target {dest_name!r}: {exc}"
                ) from exc
            try:
                st = os.fstat(src_fd)
                if not stat.S_ISREG(st.st_mode):
                    raise IphoneBridgeError(
                        f"Refusing to overwrite non-regular screenshot target: "
                        f"{resolved_parent / dest_name}"
                    )
                orig_id = (int(st.st_dev), int(st.st_ino))
                orig_mode = stat.S_IMODE(st.st_mode)
                bak_name = f".simbox-bak-{secrets.token_hex(6)}.png"
                dst_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
                dst_fd = os.open(bak_name, dst_flags, orig_mode, dir_fd=dir_fd)
                try:
                    with os.fdopen(dst_fd, "wb") as dst_f:
                        dst_fd = -1
                        while True:
                            chunk = os.read(src_fd, 65536)
                            if not chunk:
                                break
                            dst_f.write(chunk)
                        dst_f.flush()
                        os.fchmod(dst_f.fileno(), orig_mode)
                except BaseException:
                    if dst_fd != -1:
                        os.close(dst_fd)
                    with contextlib.suppress(OSError):
                        os.unlink(bak_name, dir_fd=dir_fd)
                    raise
                return bak_name, orig_id
            finally:
                os.close(src_fd)

        try:
            try:
                base.parent.mkdir(parents=True, exist_ok=True)
                resolved_parent = base.parent.resolve(strict=True)
                dir_fd = _open_dir_fd_no_follow(resolved_parent)
                private_capture_dir = Path(tempfile.mkdtemp(prefix="simbox-dual-cap-"))
            except (OSError, RuntimeError) as exc:
                raise IphoneBridgeError(f"Failed to prepare screenshot directory: {exc}") from exc
            # Upfront check both target slots before mutating device posture.
            for dest_name in (folded_name, unfolded_name):
                try:
                    existing = os.lstat(dest_name, dir_fd=dir_fd)
                except FileNotFoundError:
                    existing = None
                if existing is not None:
                    if stat.S_ISLNK(existing.st_mode) or stat.S_ISDIR(existing.st_mode):
                        raise IphoneBridgeError(
                            f"Refusing to overwrite symlink or directory at screenshot target: "
                            f"{resolved_parent / dest_name}"
                        )
                    if not stat.S_ISREG(existing.st_mode):
                        raise IphoneBridgeError(
                            f"Refusing to overwrite non-regular screenshot target: "
                            f"{resolved_parent / dest_name}"
                        )

            folded_sig = _capture_stage(private_capture_dir, "folded", tmp_folded, wake=False)
            unfolded_sig = _capture_stage(
                private_capture_dir, "unfolded", tmp_unfolded, wake=wake_inner
            )

            with _screenshot_dir_lock(dir_fd):
                # Back up existing regular targets without moving targets out of place.
                plan = [
                    (folded_name, tmp_folded, folded_sig),
                    (unfolded_name, tmp_unfolded, unfolded_sig),
                ]
                target_backups: list[tuple[str | None, tuple[int, int] | None]] = []
                for dest_name, _tmp_name, _sig in plan:
                    bak_name, orig_id = _backup_regular_target(dest_name)
                    if bak_name is not None:
                        created_backups.append(bak_name)
                    target_backups.append((bak_name, orig_id))

                # Commit atomically with pre-rename intent tracking and fail-closed backups.
                rollback_failures: list[str] = []
                try:
                    published_checks: list[tuple[str, Path, tuple[int, int]]] = []
                    for (dest_name, tmp_name, validated_sig), (bak_name, orig_id) in zip(
                        plan, target_backups, strict=True
                    ):
                        st_staged = os.lstat(tmp_name, dir_fd=dir_fd)
                        staged_sig = (
                            int(st_staged.st_dev),
                            int(st_staged.st_ino),
                            int(st_staged.st_size),
                            int(st_staged.st_mtime_ns),
                            int(st_staged.st_ctime_ns),
                        )
                        if not stat.S_ISREG(st_staged.st_mode) or staged_sig != validated_sig:
                            raise IphoneBridgeError(
                                f"Staged screenshot {tmp_name!r} changed before publication"
                            )
                        tmp_id = (int(st_staged.st_dev), int(st_staged.st_ino))
                        if bak_name is not None:
                            preserved_backups.add(bak_name)
                        commit_log.append((dest_name, bak_name, orig_id, tmp_id))
                        os.replace(tmp_name, dest_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                        published_checks.append((dest_name, resolved_parent / dest_name, tmp_id))
                    _verify_published_paths(dir_fd, resolved_parent, published_checks)
                    all_published = True
                    preserved_backups.clear()
                except BaseException as commit_exc:
                    for dest_name, bak_name, orig_id, tmp_id in reversed(commit_log):
                        try:
                            cur_st = os.lstat(dest_name, dir_fd=dir_fd)
                        except FileNotFoundError:
                            cur_st = None
                        except OSError as stat_exc:
                            if bak_name is not None:
                                rollback_failures.append(
                                    f"cannot inspect {resolved_parent / dest_name} ({stat_exc}); "
                                    f"backup preserved at {resolved_parent / bak_name}"
                                )
                            else:
                                rollback_failures.append(
                                    f"could not inspect newly created "
                                    f"{resolved_parent / dest_name} ({stat_exc})"
                                )
                            continue

                        cur_id = (
                            (int(cur_st.st_dev), int(cur_st.st_ino))
                            if cur_st is not None and stat.S_ISREG(cur_st.st_mode)
                            else None
                        )
                        if orig_id is not None and cur_id == orig_id:
                            if bak_name is not None:
                                preserved_backups.discard(bak_name)
                            continue
                        if cur_id == tmp_id:
                            if bak_name is not None:
                                try:
                                    os.replace(
                                        bak_name, dest_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd
                                    )
                                except OSError as restore_exc:
                                    rollback_failures.append(
                                        f"failed to restore {resolved_parent / dest_name} "
                                        f"({restore_exc}); backup preserved at "
                                        f"{resolved_parent / bak_name}"
                                    )
                                else:
                                    preserved_backups.discard(bak_name)
                            else:
                                try:
                                    os.unlink(dest_name, dir_fd=dir_fd)
                                except FileNotFoundError:
                                    pass
                                except OSError as unlink_exc:
                                    rollback_failures.append(
                                        f"failed to remove newly created "
                                        f"{resolved_parent / dest_name} ({unlink_exc})"
                                    )
                        elif bak_name is not None:
                            rollback_failures.append(
                                f"destination {resolved_parent / dest_name} in unexpected state; "
                                f"backup preserved at {resolved_parent / bak_name}"
                            )
                    if rollback_failures:
                        detail = "; ".join(rollback_failures)
                        logger.error("Dual screenshot rollback incomplete: %s", detail)
                        if isinstance(commit_exc, Exception):
                            raise IphoneBridgeError(
                                f"Failed to save dual screenshots ({commit_exc}); {detail}"
                            ) from commit_exc
                    raise

                with contextlib.suppress(OSError):
                    os.fsync(dir_fd)

            return {
                "device": clean_name,
                "captures": [
                    {
                        "posture": "folded",
                        "angle": 0.0,
                        "path": str(resolved_parent / folded_name),
                    },
                    {
                        "posture": "unfolded",
                        "angle": 180.0,
                        "path": str(resolved_parent / unfolded_name),
                    },
                ],
            }
        except OSError as exc:
            if exc.errno == errno.EISDIR:
                raise IphoneBridgeError(
                    f"Screenshot destination is a directory under {base.parent}"
                ) from exc
            raise IphoneBridgeError(f"Failed to save dual screenshots: {exc}") from exc
        finally:
            if not all_published:
                for tmp_name in staged_names:
                    with contextlib.suppress(OSError):
                        os.unlink(tmp_name, dir_fd=dir_fd)
            for bak_name in created_backups:
                if bak_name in preserved_backups:
                    continue
                with contextlib.suppress(OSError):
                    os.unlink(bak_name, dir_fd=dir_fd)
            if dir_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(dir_fd)
            if private_capture_dir is not None:
                shutil.rmtree(private_capture_dir, ignore_errors=True)

    def pointer(
        self,
        name: str,
        action: str,
        *,
        dx: float | None = None,
        dy: float | None = None,
        nx: float | None = None,
        ny: float | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Drive iPadOS / visionOS pointer (`move`, `at`, `click`, `scroll`, `remove`)."""
        clean_name = _validate_device_name(name)
        act = action.strip().lower() if isinstance(action, str) else ""
        if act not in VALID_POINTER_ACTIONS:
            valid = ", ".join(sorted(VALID_POINTER_ACTIONS))
            raise IphoneBridgeError(f"Invalid pointer action {action!r}; expected one of: {valid}")

        args = ["--phone", clean_name, "pointer"]
        payload: dict[str, Any] = {"device": clean_name, "action": act}
        if act in {"move", "scroll"}:
            if nx is not None or ny is not None:
                raise IphoneBridgeError(f"pointer {act!r} does not accept --nx/--ny coordinates")
            if dx is None or dy is None:
                raise IphoneBridgeError(f"pointer {act!r} requires both dx and dy")
            clean_dx = _validate_finite_float(dx, label="dx", minimum=-10_000.0, maximum=10_000.0)
            clean_dy = _validate_finite_float(dy, label="dy", minimum=-10_000.0, maximum=10_000.0)
            args.extend([act, f"{clean_dx:g}", f"{clean_dy:g}"])
            payload["dx"] = clean_dx
            payload["dy"] = clean_dy
        elif act == "at":
            if dx is not None or dy is not None:
                raise IphoneBridgeError("pointer 'at' does not accept --dx/--dy deltas")
            if nx is None or ny is None:
                raise IphoneBridgeError("pointer 'at' requires normalized nx and ny in 0..1")
            clean_nx = _validate_finite_float(nx, label="nx", minimum=0.0, maximum=1.0)
            clean_ny = _validate_finite_float(ny, label="ny", minimum=0.0, maximum=1.0)
            args.extend(["at", f"{clean_nx:g}", f"{clean_ny:g}"])
            payload["nx"] = clean_nx
            payload["ny"] = clean_ny
        else:
            if any(v is not None for v in (dx, dy, nx, ny)):
                raise IphoneBridgeError(
                    f"pointer {act!r} does not accept --dx/--dy/--nx/--ny coordinates"
                )
            if act in {"down", "up"}:
                args.extend(["button", act])
            else:
                args.append(act)

        proc = self._run(args, timeout=timeout)
        payload["output"] = proc.stdout.strip()
        return payload

    def trackpad(
        self,
        name: str,
        enabled: bool,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Enable or disable simulated iPadOS trackpad (`x86sim trackpad on|off`)."""
        clean_name = _validate_device_name(name)
        if not isinstance(enabled, bool):
            raise IphoneBridgeError(f"enabled must be a bool, got {type(enabled).__name__}")
        state = "on" if enabled else "off"
        proc = self._run(["--phone", clean_name, "trackpad", state], timeout=timeout)
        return {
            "device": clean_name,
            "trackpad": state,
            "output": proc.stdout.strip(),
        }

    def rotate(
        self,
        name: str,
        direction: str,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Rotate an iOS/iPadOS simulator left or right (`x86sim rotate left|right`)."""
        clean_name = _validate_device_name(name)
        clean_dir = direction.strip().lower() if isinstance(direction, str) else ""
        if clean_dir not in VALID_ROTATE_DIRECTIONS:
            valid = ", ".join(sorted(VALID_ROTATE_DIRECTIONS))
            raise IphoneBridgeError(
                f"Invalid rotate direction {direction!r}; expected one of: {valid}"
            )
        proc = self._run(["--phone", clean_name, "rotate", clean_dir], timeout=timeout)
        return {
            "device": clean_name,
            "direction": clean_dir,
            "output": proc.stdout.strip(),
        }

    def orientation(
        self,
        name: str,
        value: str | None = None,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Query or set device orientation (`portrait`, `landscapeLeft`, `landscapeRight`, ...)."""
        clean_name = _validate_device_name(name)
        args = ["--phone", clean_name, "orientation"]
        if value is not None:
            if not isinstance(value, str) or value.strip() not in VALID_ORIENTATIONS:
                valid = ", ".join(sorted(VALID_ORIENTATIONS))
                raise IphoneBridgeError(f"Invalid orientation {value!r}; expected one of: {valid}")
            args.append(value.strip())
        proc = self._run(args, timeout=timeout)
        out_str = proc.stdout.strip()
        return {
            "device": clean_name,
            "orientation": value.strip() if value is not None else out_str,
            "output": out_str,
        }

    def pair_devices(
        self,
        watch: str,
        phone: str,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Pair an Apple Watch simulator with an iPhone simulator (`x86sim pair WATCH PHONE`)."""
        clean_watch = _validate_device_name(watch)
        clean_phone = _validate_device_name(phone)
        proc = self._run(["pair", clean_watch, clean_phone], timeout=timeout)
        lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        pair_id = lines[-1] if lines else ""
        return {
            "watch": clean_watch,
            "phone": clean_phone,
            "pair_id": pair_id,
            "output": proc.stdout.strip(),
        }

    def unpair_devices(
        self,
        pair_id: str,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Remove a watch-phone pair (`x86sim unpair PAIR`)."""
        clean_pair = _validate_pair_id(pair_id)
        proc = self._run(["unpair", clean_pair], timeout=timeout)
        return {"pair_id": clean_pair, "unpaired": True, "output": proc.stdout.strip()}

    def activate_pair(
        self,
        pair_id: str,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Set a watch-phone pair as active (`x86sim pair_activate PAIR`)."""
        clean_pair = _validate_pair_id(pair_id)
        proc = self._run(["pair_activate", clean_pair], timeout=timeout)
        return {"pair_id": clean_pair, "active": True, "output": proc.stdout.strip()}

    def set_pair_together(
        self,
        pair_id: str,
        together: bool,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Configure whether a watch and its paired iPhone start/stop together."""
        clean_pair = _validate_pair_id(pair_id)
        if not isinstance(together, bool):
            raise IphoneBridgeError(f"together must be a bool, got {type(together).__name__}")
        mode = "on" if together else "off"
        proc = self._run(["pair_set", clean_pair, "--together", mode], timeout=timeout)
        return {
            "pair_id": clean_pair,
            "together": together,
            "output": proc.stdout.strip(),
        }

    def list_pairs(self, *, timeout: float = DEFAULT_X86SIM_TIMEOUT) -> list[X86SimPair]:
        """List configured watch-to-iPhone pairs (`x86sim list pairs --json`)."""
        proc = self._run(["list", "pairs", "--json"], timeout=timeout)
        return parse_x86sim_pairs_json(proc.stdout)

    def crown(
        self,
        name: str,
        delta: float,
        *,
        steps: int | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Turn the Digital Crown on Apple Watch or Apple Vision Pro."""
        clean_name = _validate_device_name(name)
        clean_delta = _validate_finite_float(delta, label="delta", minimum=-1000.0, maximum=1000.0)
        args = ["--phone", clean_name, "crown", f"{clean_delta:g}"]
        clean_steps: int | None = None
        if steps is not None:
            clean_steps = _validate_int_range(steps, label="steps", minimum=1, maximum=1000)
            args.append(str(clean_steps))
        proc = self._run(args, timeout=timeout)
        return {
            "device": clean_name,
            "delta": clean_delta,
            "steps": clean_steps,
            "output": proc.stdout.strip(),
        }

    def gesture(
        self,
        name: str,
        gesture_name: str,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Trigger an Apple Watch hand gesture (`doubletap` or `wristflick`)."""
        clean_name = _validate_device_name(name)
        clean_gesture = gesture_name.strip().lower() if isinstance(gesture_name, str) else ""
        if clean_gesture not in VALID_GESTURES:
            valid = ", ".join(sorted(VALID_GESTURES))
            raise IphoneBridgeError(
                f"Invalid watch gesture {gesture_name!r}; expected one of: {valid}"
            )
        proc = self._run(["--phone", clean_name, "gesture", clean_gesture], timeout=timeout)
        return {
            "device": clean_name,
            "gesture": clean_gesture,
            "output": proc.stdout.strip(),
        }

    def button(
        self,
        name: str,
        button_name: str,
        *,
        ms: int | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Press a hardware or Siri Remote button (`select`, `menu`, `tv`, `playpause`, ...)."""
        clean_name = _validate_device_name(name)
        clean_btn = button_name.strip().lower() if isinstance(button_name, str) else ""
        if clean_btn not in VALID_BUTTONS:
            valid = ", ".join(sorted(VALID_BUTTONS))
            raise IphoneBridgeError(
                f"Invalid hardware button {button_name!r}; expected one of: {valid}"
            )
        args = ["--phone", clean_name, "button", clean_btn]
        clean_ms: int | None = None
        if ms is not None:
            clean_ms = _validate_int_range(ms, label="ms", minimum=1, maximum=10_000)
            args.append(str(clean_ms))
        proc = self._run(args, timeout=timeout)
        return {
            "device": clean_name,
            "button": clean_btn,
            "ms": clean_ms,
            "output": proc.stdout.strip(),
        }

    def snapshot(
        self,
        name: str,
        *,
        diff: bool = False,
        all_elements: bool = False,
        as_json: bool = True,
        compact: bool = False,
        ocr: bool = False,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Capture fast (10-35 ms) accessibility snapshot of the front screen."""
        clean_name = _validate_device_name(name)
        if compact and not as_json:
            raise IphoneBridgeError(
                "Cannot combine --compact with --text",
                hint="--compact emits compact JSON; omit --text or omit --compact.",
            )
        args = ["--phone", clean_name, "snapshot"]
        if diff:
            args.append("--diff")
        if all_elements:
            args.append("--all")
        if compact:
            args.append("--compact")
        elif as_json:
            args.append("--json")
        if ocr:
            args.append("--ocr")
        t0 = time.monotonic()
        proc = self._run(args, timeout=timeout)
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        raw = proc.stdout.strip()
        if as_json or compact:
            try:
                parsed = json.loads(raw)
                return {
                    "device": clean_name,
                    "elapsed_ms": elapsed_ms,
                    "snapshot": parsed,
                }
            except (json.JSONDecodeError, ValueError):
                pass
        return {
            "device": clean_name,
            "elapsed_ms": elapsed_ms,
            "text": raw,
        }

    def tap(
        self,
        name: str,
        target: str | None = None,
        *,
        x: int | None = None,
        y: int | None = None,
        long_press_ms: int | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Tap an accessibility element target or device pixel coordinates (x, y)."""
        clean_name = _validate_device_name(name)
        has_target = target is not None
        has_xy = x is not None or y is not None
        if has_target == has_xy:
            raise IphoneBridgeError(
                "Specify either an accessibility target OR pixel coordinates (x and y)",
                hint="Examples: tap(dev, '@e3') or tap(dev, x=200, y=400).",
            )
        if has_xy:
            if x is None or y is None:
                raise IphoneBridgeError("Coordinate tap requires both x and y")
            if long_press_ms is not None:
                raise IphoneBridgeError(
                    "--long-press-ms requires an accessibility target, not raw pixel coordinates"
                )
            clean_x = _validate_int_range(x, label="x", minimum=0, maximum=16_384)
            clean_y = _validate_int_range(y, label="y", minimum=0, maximum=16_384)
            proc = self._run(
                ["--phone", clean_name, "tap", str(clean_x), str(clean_y)],
                timeout=timeout,
            )
            return {
                "device": clean_name,
                "x": clean_x,
                "y": clean_y,
                "output": proc.stdout.strip(),
            }

        if target is None:
            raise IphoneBridgeError("Tap requires either (x, y) coordinates or a target selector")
        clean_target = _validate_target_selector(target)
        if long_press_ms is not None:
            clean_ms = _validate_int_range(
                long_press_ms, label="long_press_ms", minimum=50, maximum=10_000
            )
            args = [
                "--phone",
                clean_name,
                "long-press",
                clean_target,
                "--ms",
                str(clean_ms),
            ]
        else:
            clean_ms = None
            args = ["--phone", clean_name, "tap", clean_target]
        proc = self._run(args, timeout=timeout)
        return {
            "device": clean_name,
            "target": clean_target,
            "long_press_ms": clean_ms,
            "output": proc.stdout.strip(),
        }

    def type_text(
        self,
        name: str,
        text: str,
        *,
        into: str | None = None,
        clear: bool = False,
        submit: bool = False,
        keys: bool = False,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Type text into the focused field or an accessibility target (`--into`)."""
        clean_name = _validate_device_name(name)
        clean_text = _validate_input_text(text)
        args = ["--phone", clean_name, "type", clean_text]
        clean_into: str | None = None
        if into is not None:
            clean_into = _validate_target_selector(into, label="into target")
            args.extend(["--into", clean_into])
        if clear:
            args.append("--clear")
        if submit:
            args.append("--submit")
        if keys:
            args.append("--keys")
        try:
            proc = self._run(args, timeout=timeout)
        except SubprocessError as exc:
            redacted_args = ["--phone", clean_name, "type", "<redacted>", *args[4:]]
            raise SubprocessError(
                f"x86sim type command failed for device {clean_name!r} "
                f"(exit code {exc.returncode}); typed text redacted",
                cmd=build_x86sim_argv(self.binary, redacted_args),
                returncode=exc.returncode,
                stderr="",
            ) from None
        return {
            "device": clean_name,
            "into": clean_into,
            "length": len(clean_text),
            "output": proc.stdout.strip(),
        }

    def swipe(
        self,
        name: str,
        *,
        direction: str | None = None,
        x1: int | None = None,
        y1: int | None = None,
        x2: int | None = None,
        y2: int | None = None,
        ms: int | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Perform a directional swipe (`up|down|left|right|home|back`) or coordinate swipe."""
        clean_name = _validate_device_name(name)
        coords = (x1, y1, x2, y2)
        has_dir = direction is not None
        has_any_coord = any(c is not None for c in coords)
        if has_dir == has_any_coord:
            raise IphoneBridgeError(
                "Specify either direction (up/down/left/right/home/back) OR x1, y1, x2, y2"
            )
        if has_dir:
            if not isinstance(direction, str):
                raise IphoneBridgeError(f"Invalid swipe direction {direction!r}")
            if ms is not None:
                raise IphoneBridgeError(
                    "--ms is only supported for coordinate swipes, not directional swipes"
                )
            clean_dir = direction.strip().lower()
            if clean_dir not in VALID_SWIPE_DIRECTIONS:
                valid = ", ".join(sorted(VALID_SWIPE_DIRECTIONS))
                raise IphoneBridgeError(
                    f"Invalid swipe direction {direction!r}; expected one of: {valid}"
                )
            proc = self._run(["--phone", clean_name, "swipe", clean_dir], timeout=timeout)
            return {
                "device": clean_name,
                "direction": clean_dir,
                "output": proc.stdout.strip(),
            }

        if x1 is None or y1 is None or x2 is None or y2 is None:
            raise IphoneBridgeError("Coordinate swipe requires all four of x1, y1, x2, y2")
        cx1 = _validate_int_range(x1, label="x1", minimum=0, maximum=16_384)
        cy1 = _validate_int_range(y1, label="y1", minimum=0, maximum=16_384)
        cx2 = _validate_int_range(x2, label="x2", minimum=0, maximum=16_384)
        cy2 = _validate_int_range(y2, label="y2", minimum=0, maximum=16_384)
        args = ["--phone", clean_name, "swipe", str(cx1), str(cy1), str(cx2), str(cy2)]
        clean_ms: int | None = None
        if ms is not None:
            clean_ms = _validate_int_range(ms, label="ms", minimum=1, maximum=10_000)
            args.append(str(clean_ms))
        proc = self._run(args, timeout=timeout)
        return {
            "device": clean_name,
            "coords": [cx1, cy1, cx2, cy2],
            "ms": clean_ms,
            "output": proc.stdout.strip(),
        }

    def biometric(
        self,
        name: str,
        action: str,
        *,
        kind: str | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Simulate Face ID, Touch ID, or Optic ID enrollment / match / non-match."""
        clean_name = _validate_device_name(name)
        clean_action = action.strip().lower() if isinstance(action, str) else ""
        if clean_action not in VALID_BIOMETRIC_ACTIONS:
            valid = ", ".join(sorted(VALID_BIOMETRIC_ACTIONS))
            raise IphoneBridgeError(
                f"Invalid biometric action {action!r}; expected one of: {valid}"
            )
        args = ["--phone", clean_name, "biometric", clean_action]
        clean_kind: str | None = None
        if kind is not None:
            if not isinstance(kind, str):
                raise IphoneBridgeError(f"Invalid biometric kind {kind!r}")
            clean_kind = kind.strip().lower()
            if clean_kind not in VALID_BIOMETRIC_KINDS:
                valid_k = ", ".join(sorted(VALID_BIOMETRIC_KINDS))
                raise IphoneBridgeError(
                    f"Invalid biometric kind {kind!r}; expected one of: {valid_k}"
                )
            args.append(clean_kind)
        proc = self._run(args, timeout=timeout)
        return {
            "device": clean_name,
            "action": clean_action,
            "kind": clean_kind,
            "output": proc.stdout.strip(),
        }

    def fidelity(
        self,
        name: str,
        mode: str | None = None,
        *,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Query or set device fidelity (`fast` for 2x + reduced effects, `high` for native)."""
        clean_name = _validate_device_name(name)
        args = ["--phone", clean_name, "fidelity"]
        clean_mode: str | None = None
        if mode is not None:
            if not isinstance(mode, str):
                raise IphoneBridgeError(f"Invalid fidelity mode {mode!r}")
            clean_mode = mode.strip().lower()
            if clean_mode not in VALID_FIDELITY_MODES:
                valid = ", ".join(sorted(VALID_FIDELITY_MODES))
                raise IphoneBridgeError(f"Invalid fidelity mode {mode!r}; expected one of: {valid}")
            args.append(clean_mode)
        proc = self._run(args, timeout=timeout)
        out_str = proc.stdout.strip()
        return {
            "device": clean_name,
            "mode": clean_mode or out_str,
            "output": out_str,
        }

    def open_hub(
        self,
        target: str | None = None,
        *,
        viewer: str | None = None,
        timeout: float = DEFAULT_X86SIM_TIMEOUT,
    ) -> dict[str, Any]:
        """Open the x86sim desktop hub GUI window (optionally focused on a page or device).

        `viewer` shows a device's screen in x86sim's native window (`native`: full size, every
        frame, nothing encoded; detached, `open` returns at once) or the hub's page (`web`);
        None leaves it to x86sim's X86SIM_VIEWER.
        """
        args = ["open"]
        clean_target: str | None = None
        is_page = False
        if target is not None:
            if not isinstance(target, str):
                raise IphoneBridgeError(f"Invalid open target {target!r}")
            raw_t = target.strip()
            if raw_t.lower() in VALID_OPEN_PAGES:
                clean_target = raw_t.lower()
                is_page = True
            else:
                clean_target = _validate_device_name(raw_t)
            args.append(clean_target)
        clean_viewer: str | None = None
        if viewer is not None:
            clean_viewer = viewer.strip().lower() if isinstance(viewer, str) else ""
            if clean_viewer not in VALID_VIEWERS:
                valid = ", ".join(sorted(VALID_VIEWERS))
                raise IphoneBridgeError(f"Invalid viewer {viewer!r}; expected one of: {valid}")
            if clean_viewer == "native" and (clean_target is None or is_page):
                raise IphoneBridgeError(
                    "The native viewer shows a device: name one",
                    hint=(
                        "simbox native open DEVICE --viewer native, or simbox native window DEVICE"
                    ),
                )
            args.append(f"--{clean_viewer}")
        proc = self._run(args, timeout=timeout)
        return {
            "target": clean_target or "hub",
            "viewer": clean_viewer,
            "output": proc.stdout.strip(),
        }

    def serve(
        self,
        action: str = "status",
        *,
        listen: str | None = None,
        phone: str | None = None,
        background: bool = True,
        ttl: str | None = None,
        control: bool = False,
        open_browser: bool = False,
        tunnel: str | None = None,
        timeout: float = 45.0,
    ) -> dict[str, Any]:
        """Control the x86sim live H.264/JPEG browser viewer (`start`, `status`, `stop`, `link`)."""
        clean_action = action.strip().lower() if isinstance(action, str) else ""
        if clean_action not in VALID_SERVE_ACTIONS:
            valid = ", ".join(sorted(VALID_SERVE_ACTIONS))
            raise IphoneBridgeError(f"Invalid serve action {action!r}; expected one of: {valid}")

        args = ["serve"]
        if clean_action == "start":
            if control:
                raise IphoneBridgeError(
                    "--control is only supported with 'serve link', not 'serve start'"
                )
            if background:
                args.append("--bg")
            if listen is not None:
                if not isinstance(listen, str):
                    raise IphoneBridgeError(f"Invalid --listen address: {listen!r}")
                clean_listen = listen.strip()
                if not _LISTEN_ADDR_RE.match(clean_listen) or clean_listen.startswith("-"):
                    raise IphoneBridgeError(f"Invalid --listen address: {listen!r}")
                args.extend(["--listen", clean_listen])
            if phone is not None:
                args.extend(["--phone", _validate_device_name(phone)])
            if ttl is not None:
                if not isinstance(ttl, str):
                    raise IphoneBridgeError(f"Invalid --ttl duration: {ttl!r}")
                clean_ttl = ttl.strip()
                if not _TTL_RE.match(clean_ttl):
                    raise IphoneBridgeError(
                        f"Invalid --ttl duration {ttl!r}; expected e.g. '30m', '2h', '1d'"
                    )
                args.extend(["--ttl", clean_ttl])
            if tunnel is not None:
                if not isinstance(tunnel, str):
                    raise IphoneBridgeError(f"Invalid serve tunnel: {tunnel!r}")
                clean_tunnel = tunnel.strip().lower()
                if clean_tunnel not in VALID_SERVE_TUNNELS:
                    valid_t = ", ".join(sorted(VALID_SERVE_TUNNELS))
                    raise IphoneBridgeError(
                        f"Invalid serve tunnel {tunnel!r}; expected one of: {valid_t}"
                    )
                args.append(f"--{clean_tunnel}")
            if open_browser:
                args.append("--open")
            if not background:
                argv = build_x86sim_argv(self.binary, args)
                env = _build_x86sim_env(self.binary, self._env_overrides)
                try:
                    fg_proc = subprocess.run(argv, env=env, check=False)
                except KeyboardInterrupt:
                    return {
                        "action": clean_action,
                        "foreground": True,
                        "interrupted": True,
                        "output": "",
                    }
                except OSError as exc:
                    raise SubprocessError(
                        f"Failed to execute x86sim ({self.binary}): {exc}",
                        cmd=argv,
                    ) from exc
                sigint_rc = -int(getattr(signal, "SIGINT", 2))
                if fg_proc.returncode not in (0, 130, sigint_rc):
                    raise SubprocessError(
                        f"x86sim {' '.join(args)} failed with exit code {fg_proc.returncode}",
                        cmd=argv,
                        returncode=fg_proc.returncode,
                    )
                return {
                    "action": clean_action,
                    "foreground": True,
                    "interrupted": fg_proc.returncode != 0,
                    "returncode": fg_proc.returncode,
                    "output": "",
                }
        elif clean_action == "status":
            unsupported = [
                flag
                for flag, present in (
                    ("--listen", listen is not None),
                    ("--phone", phone is not None),
                    ("--foreground", not background),
                    ("--ttl", ttl is not None),
                    ("--control", control),
                    ("--open", open_browser),
                    ("--tunnel", tunnel is not None),
                )
                if present
            ]
            if unsupported:
                raise IphoneBridgeError(
                    f"{', '.join(unsupported)} cannot be used with 'serve status'"
                )
            args.append("status")
        elif clean_action == "stop":
            unsupported = [
                flag
                for flag, present in (
                    ("--listen", listen is not None),
                    ("--phone", phone is not None),
                    ("--foreground", not background),
                    ("--ttl", ttl is not None),
                    ("--control", control),
                    ("--open", open_browser),
                )
                if present
            ]
            if unsupported:
                raise IphoneBridgeError(
                    f"{', '.join(unsupported)} cannot be used with 'serve stop'"
                )
            args.append("stop")
            if tunnel is not None:
                if not isinstance(tunnel, str):
                    raise IphoneBridgeError(f"Invalid serve tunnel: {tunnel!r}")
                clean_tunnel = tunnel.strip().lower()
                if clean_tunnel not in VALID_SERVE_TUNNELS:
                    valid_t = ", ".join(sorted(VALID_SERVE_TUNNELS))
                    raise IphoneBridgeError(
                        f"Invalid serve tunnel {tunnel!r}; expected one of: {valid_t}"
                    )
                args.append(clean_tunnel)
        elif clean_action == "link":
            unsupported = [
                flag
                for flag, present in (
                    ("--listen", listen is not None),
                    ("--foreground", not background),
                    ("--open", open_browser),
                    ("--tunnel", tunnel is not None),
                )
                if present
            ]
            if unsupported:
                raise IphoneBridgeError(
                    f"{', '.join(unsupported)} cannot be used with 'serve link'"
                )
            args.append("link")
            if phone is not None:
                args.extend(["--phone", _validate_device_name(phone)])
            if control:
                args.append("--control")
            if ttl is not None:
                if not isinstance(ttl, str):
                    raise IphoneBridgeError(f"Invalid --ttl duration: {ttl!r}")
                clean_ttl = ttl.strip()
                if not _TTL_RE.match(clean_ttl):
                    raise IphoneBridgeError(
                        f"Invalid --ttl duration {ttl!r}; expected e.g. '30m', '2h', '1d'"
                    )
                args.extend(["--ttl", clean_ttl])

        proc = self._run(args, timeout=timeout)
        return {"action": clean_action, "output": proc.stdout.strip()}

    def dev_status(self, *, timeout: float = DEFAULT_X86SIM_TIMEOUT) -> DarlingCliSummary:
        """Inspect Linux-native Darling macOS userland and `x86sim dev` toolchain status."""
        proc = self._run(
            ["dev", "status"],
            timeout=timeout,
            allowed_returncodes=frozenset({0, 1}),
        )
        return probe_darling_cli_tools(
            env_overrides=self._env_overrides,
            dev_status_output=proc.stdout,
        )

    def aot_status(self, *, timeout: float = 60.0) -> dict[str, Any]:
        proc = self._run(["aot", "status", "--json"], timeout=timeout)
        try:
            doc = _strict_json_loads(proc.stdout)
        except (json.JSONDecodeError, ValueError) as exc:
            raise HostCheckError(f"Failed to parse x86sim aot status JSON: {exc}") from exc
        if not isinstance(doc, dict):
            raise HostCheckError("x86sim aot status JSON root must be an object")
        return doc

    def aot_update(self, *, timeout: float = 1800.0) -> str:
        proc = self._run(["aot", "update"], timeout=timeout)
        return proc.stdout.strip()

    def benchmark(
        self,
        name: str,
        *,
        samples: int = 3,
        fps_seconds: int = 3,
        timeout: float = 120.0,
    ) -> NativeBenchmarkResult:
        """Measure screenshot latency, FPS, GPU backend, and RAM footprint on a booted device."""
        clean_name = _validate_device_name(name)
        clean_timeout = _validate_timeout(timeout)
        clean_samples = _validate_non_neg_int(
            samples, label="samples", max_value=MAX_BENCHMARK_SAMPLES
        )
        if clean_samples < 1:
            raise IphoneBridgeError("samples must be >= 1")
        clean_fps_secs = _validate_non_neg_int(fps_seconds, label="fps_seconds", max_value=30)
        if clean_fps_secs < 1:
            raise IphoneBridgeError("fps_seconds must be >= 1")

        devices = self.list_devices(timeout=min(clean_timeout, DEFAULT_X86SIM_TIMEOUT))
        dev = next((d for d in devices if d.name == clean_name), None)
        if dev is None:
            raise IphoneBridgeError(
                f"Native simulator device {clean_name!r} not found",
                hint="Run 'simbox native devices' to list devices.",
            )
        if dev.state != "running":
            raise IphoneBridgeError(
                f"Native simulator device {clean_name!r} is {dev.state!r} (must be running)",
                hint=f"Boot it first with 'simbox native boot {clean_name}'.",
            )

        shot_samples: list[float] = []
        try:
            tmp_dir = Path(tempfile.mkdtemp(prefix="simbox-native-bench-"))
        except OSError as exc:
            raise IphoneBridgeError(
                f"Failed to create temporary directory for benchmark screenshots: {exc}"
            ) from exc
        try:
            for idx in range(clean_samples):
                sample_path = tmp_dir / f"sample-{idx}.png"
                t0 = time.monotonic()
                try:
                    self.screenshot(clean_name, sample_path, timeout=min(clean_timeout, 30.0))
                finally:
                    with contextlib.suppress(OSError):
                        sample_path.unlink(missing_ok=True)
                shot_samples.append((time.monotonic() - t0) * 1000.0)
        finally:
            with contextlib.suppress(OSError):
                shutil.rmtree(tmp_dir)

        fps_val: float | None = None
        try:
            fps_proc = self._run(
                ["--phone", clean_name, "fps", str(clean_fps_secs)],
                timeout=float(clean_fps_secs) + 15.0,
            )
            match = _FPS_NUMBER_RE.search(fps_proc.stdout)
            if match:
                parsed_fps = _coerce_finite_float(float(match.group(1)))
                if parsed_fps is not None and parsed_fps >= 0.0:
                    fps_val = parsed_fps
        except SubprocessError:
            fps_val = None

        vendor = classify_gpu_vendor(name=dev.gpu_name or "")
        return NativeBenchmarkResult(
            device=dev.name,
            model=dev.model,
            os_version=dev.os_version,
            gpu_name=dev.gpu_name,
            gpu_vendor=vendor,
            gpu_buffers=dev.gpu_buffers,
            memory_mb=dev.memory_mb,
            gpu_memory_mb=dev.gpu_memory_mb,
            processes=dev.processes,
            screenshot_samples_ms=tuple(shot_samples),
            screenshot_median_ms=statistics.median(shot_samples),
            fps=fps_val,
        )

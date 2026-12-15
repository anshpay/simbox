"""Linux zero-VM x86sim execution driver implementing SimboxDriver."""

from __future__ import annotations

import contextlib
import errno
import inspect
import os
import platform
import re
import secrets
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from simbox.core.fs import fsync_dir, fsync_dir_strict
from simbox.core.validate import validate_positive_timeout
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
    capture_app_preferences_defaults,
    copy_contained_regular_files,
    host_cpu_cores,
    host_memory_gb,
    merge_labels,
    normalize_host_arch,
    normalize_host_os,
    restore_contained_regular_files,
    sanitize_action_field,
    sanitize_detail,
    sanitize_single_line,
    sanitize_warning,
    serialize_plist_defaults,
    utc_now_iso,
    validate_driver_bundle_id,
    validate_driver_device_name,
    validate_driver_launch_args,
    validate_driver_path,
    validate_driver_preset,
    validate_dynamic_type,
    validate_tcc_permissions,
    validate_ui_appearance,
    validate_ui_locale,
    validate_ui_posture,
)
from simbox.fabric.router import runtime_matches
from simbox.native import (
    NativeSimulatorClient,
    X86SimReadiness,
    X86SimRuntime,
    extract_x86sim_uuid,
    get_x86sim_status,
    has_usable_fuse,
    infer_runtime_platform,
    inspect_x86sim_device_identity,
    inspect_x86sim_device_udid_from_path,
    probe_x86sim_gpu_report,
    probe_x86sim_readiness,
    resolve_model_or_preset,
    resolve_native_device_preset,
    resolve_x86sim_device_uuid,
    validate_x86sim_device_path,
    x86sim_data_dir,
    x86sim_device_claims_uuid,
)
from simbox.paths import SimboxPaths, atomic_write_json
from simbox.turbo.client import NativeTurboClient
from simbox.turbo.freeze import (
    MAX_FREEZE_STATE_BYTES,
    FreezeIdentityMismatchError,
    FrozenDeviceRecord,
    dir_advisory_lock,
    has_unreadable_thaw_intent_dir,
    is_thawed_tombstone,
    is_trusted_repaired_empty_record,
    read_bounded_json_file,
    read_strict_freeze_json_file,
    thaw_intent_paths,
)

LINUX_X86SIM_SUPPORTED_PLATFORMS: tuple[str, ...] = (
    "ios",
    "ipados",
    "watchos",
    "tvos",
    "visionos",
)

LINUX_X86SIM_SUPPORTED_STEPS: tuple[StepKind, ...] = (
    StepKind.BOOT,
    StepKind.DEV_RUN,
    StepKind.BUILD,
    StepKind.TEST,
    StepKind.XCTEST,
    StepKind.VERIFY,
    StepKind.SWEEP,
)

_SUPPORTED_ARCHES: frozenset[str] = frozenset({"x86_64", "amd64"})

_PLATFORM_DISPLAY_NAME: dict[str, str] = {
    "ios": "iOS",
    "ipados": "iPadOS",
    "watchos": "watchOS",
    "tvos": "tvOS",
    "visionos": "visionOS",
    "xros": "visionOS",
}
_RUNTIME_PLATFORM_TO_SUPPORTED_PLATFORMS: dict[str, tuple[str, ...]] = {
    "ios": ("ios", "ipados"),
    "ipados": ("ipados",),
    "watchos": ("watchos",),
    "tvos": ("tvos",),
    "visionos": ("visionos",),
    "xros": ("visionos",),
}
_RUNTIME_BUILD_RE = re.compile(
    r"(?<![A-Za-z0-9])([0-9]{1,3}[A-Za-z][0-9]{1,6}[A-Za-z]{0,2})(?![A-Za-z0-9])",
    re.ASCII,
)
_RUNTIME_VERSION_RE = re.compile(
    r"(?<![0-9.])([0-9]+(?:\.[0-9]+){1,3})(?![0-9.])",
    re.ASCII,
)
_RUNTIME_PLATFORM_RE = re.compile(
    r"\b(ios|ipados|watchos|tvos|visionos|xros)\b",
    re.ASCII | re.IGNORECASE,
)
_COMPACT_SEP_RE = re.compile(r"[\s_-]+")


def _is_safe_runtime_token(token: str) -> bool:
    if not token or token != token.strip() or token.startswith("-"):
        return False
    if ".." in token or "/" in token or "\\" in token or len(token) > 128:
        return False
    return all(0x20 <= ord(ch) < 0x7F for ch in token)


def _normalize_platform_key(raw: str) -> str:
    lower = raw.strip().lower()
    if lower == "xros":
        return "visionos"
    return lower


def _extract_runtime_platform(text: str) -> str | None:
    match = _RUNTIME_PLATFORM_RE.search(text)
    if match is None:
        return None
    return _normalize_platform_key(match.group(1))


def _extract_runtime_version(text: str) -> str | None:
    match = _RUNTIME_VERSION_RE.search(text)
    return match.group(1) if match is not None else None


def _extract_runtime_build(text: str) -> str | None:
    match = _RUNTIME_BUILD_RE.search(text)
    return match.group(1) if match is not None else None


def _resolve_runtime_platform(rt: X86SimRuntime) -> str:
    """Resolve canonical runtime platform from explicit metadata, name, or build ID."""
    field_plat = _normalize_platform_key(rt.platform) if rt.platform.strip() else ""
    name_plat = _extract_runtime_platform(rt.name) or ""
    build_plat = ""
    if rt.build.strip():
        inferred = infer_runtime_platform(rt.build.strip())
        if inferred is not None:
            build_plat = _normalize_platform_key(inferred)

    if not field_plat:
        return name_plat or build_plat
    # X86SimRuntime.platform defaults to "ios"; honor a non-iOS platform stated in
    # the runtime name or build ID rather than misadvertising it as iOS/iPadOS.
    if field_plat == "ios":
        if name_plat and name_plat != "ios":
            return name_plat
        if build_plat and build_plat != "ios":
            return build_plat
    return field_plat


def _canonical_runtime_tokens(rt: X86SimRuntime) -> tuple[str, ...]:
    """Build a complete, self-describing canonical runtime record for ``rt``.

    Emits ``"<Platform> <version> (<build>)"`` when platform, version, and build
    are known, avoiding bare uncontextualized build IDs or redundant bare
    display names alongside it. Only emits a bare build ID when platform,
    version, and name are all genuinely unknown.
    """
    build = rt.build.strip()
    clean_name = rt.name.strip()
    version = rt.version.strip() or (_extract_runtime_version(clean_name) or "")
    plat_key = _resolve_runtime_platform(rt)
    plat_display = _PLATFORM_DISPLAY_NAME.get(plat_key, "")

    candidate = ""
    if plat_display and version:
        candidate = f"{plat_display} {version} ({build})" if build else f"{plat_display} {version}"
    elif plat_display and build:
        candidate = f"{plat_display} ({build})"
    elif clean_name:
        if build and f"({build})" not in clean_name:
            candidate = f"{clean_name} ({build})"
        else:
            candidate = clean_name
    elif version:
        candidate = f"{version} ({build})" if build else version
    elif build:
        candidate = build

    clean = candidate.strip()
    if clean and _is_safe_runtime_token(clean):
        return (clean,)
    return ()


def _normalize_x86sim_state(state: str | None, *, frozen: bool = False) -> str:
    """Normalize an x86sim device state string into canonical prior_state labels."""
    if frozen:
        return "frozen"
    if not isinstance(state, str) or not state.strip():
        return "unknown"
    lower = state.strip().lower()
    if lower in {"running", "booted"}:
        return "running"
    if lower in {"stopped", "shutdown", "off", "created"}:
        return "stopped"
    if lower in {"paused", "suspended", "standby"}:
        return "paused"
    if lower == "frozen":
        return "frozen"
    return sanitize_single_line(lower, max_len=64) or "unknown"


def _compact_model_token(text: str) -> str:
    return _COMPACT_SEP_RE.sub("", text.strip().lower())


def _models_match(spec_preset: str, existing_model: str) -> bool:
    """Compare a requested preset/model against an existing device's reported model."""
    try:
        expected_model, _ = resolve_model_or_preset(spec_preset)
    except SimboxError:
        expected_model = spec_preset.strip()
    try:
        actual_model, _ = resolve_model_or_preset(existing_model)
    except SimboxError:
        actual_model = existing_model.strip()

    if expected_model.strip().lower() == actual_model.strip().lower():
        return True
    return _compact_model_token(expected_model) == _compact_model_token(actual_model)


def _match_installed_runtime(
    requested: str,
    runtimes: Sequence[X86SimRuntime],
    *,
    spec_platform: str,
) -> X86SimRuntime | None:
    """Find a downloaded X86SimRuntime satisfying ``requested`` for ``spec_platform``."""
    for rt in runtimes:
        if not rt.downloaded:
            continue
        tokens = _canonical_runtime_tokens(rt)
        if not tokens:
            continue
        if runtime_matches(requested, tokens, platform=spec_platform):
            return rt
    return None


def _device_runtime_tokens(
    device_os_version: str,
    *,
    spec_platform: str,
    installed_runtimes: Sequence[X86SimRuntime] = (),
) -> tuple[str, ...]:
    """Build verifiable runtime tokens for an existing or newly created x86sim device.

    Returns an empty tuple when ``device_os_version`` is empty/missing so callers
    fail closed whenever an explicit runtime constraint was requested. When the
    device only reports a version (without build ID), enriches the token with
    the installed catalog record ONLY if exactly one downloaded runtime matches
    ``device_os_version`` for ``spec_platform``.
    """
    actual = device_os_version.strip() if isinstance(device_os_version, str) else ""
    if not actual:
        return ()

    if _extract_runtime_build(actual) is None and installed_runtimes:
        matching_downloaded: list[tuple[str, ...]] = []
        for rt in installed_runtimes:
            if not rt.downloaded:
                continue
            rt_tokens = _canonical_runtime_tokens(rt)
            if rt_tokens and runtime_matches(actual, rt_tokens, platform=spec_platform):
                matching_downloaded.append(rt_tokens)
        if len(matching_downloaded) == 1:
            return matching_downloaded[0]

    return (actual,)


def _verified_runtime_build_from_evidence(
    device_os_version: str,
    runtime_tokens: Sequence[str],
) -> str | None:
    """Extract a verified runtime build ID strictly from post-create device evidence."""
    direct = _extract_runtime_build(device_os_version)
    if direct is not None:
        return direct
    for token in runtime_tokens:
        extracted = _extract_runtime_build(token)
        if extracted is not None:
            return extracted
    return None


def _extract_x86sim_uuid(raw: object) -> str | None:
    return extract_x86sim_uuid(raw)


def _device_uuid(dev: Any) -> str | None:
    return resolve_x86sim_device_uuid(dev)


def _row_claims_uuid(dev: Any, target_uuid: str) -> bool:
    return x86sim_device_claims_uuid(dev, target_uuid)


def _device_path(dev: Any) -> Path | None:
    if dev is None:
        return None
    raw_path = dev.get("path") if isinstance(dev, Mapping) else getattr(dev, "path", None)
    raw_id = dev.get("id") if isinstance(dev, Mapping) else getattr(dev, "id", None)
    return validate_x86sim_device_path(
        raw_path, expected_id=raw_id if isinstance(raw_id, str) else None
    )


def _callable_accepts_kwarg(fn: Any, kwarg: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind is inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == kwarg and param.kind in {
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        }:
            return True
    return False


def _callable_accepts_explicit_kwarg(fn: Any, kwarg: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    return any(
        param.name == kwarg
        and param.kind
        in {
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        }
        for param in sig.parameters.values()
    )


def _thaw_result_indicates_live_resume(thaw_res: object) -> bool:
    """Return True only when a ``thaw_device()`` result proves live processes were resumed."""
    if not isinstance(thaw_res, Mapping):
        return False
    if (
        thaw_res.get("stale_record_retired") is True
        or thaw_res.get("stale") is True
        or thaw_res.get("retired") is True
    ):
        return False
    if thaw_res.get("cgroup_unfrozen") is False:
        return False
    if "ok" in thaw_res and thaw_res.get("ok") is not True:
        return False
    if "state" in thaw_res:
        raw_state = thaw_res.get("state")
        if not isinstance(raw_state, str) or raw_state.strip().lower() not in {"running", "booted"}:
            return False
    for key in ("resumed_processes", "resumed_pids", "thawed_pids"):
        if key not in thaw_res:
            continue
        val = thaw_res[key]
        if val is None:
            continue
        if isinstance(val, bool):
            if not val:
                return False
        elif isinstance(val, int):
            if val <= 0:
                return False
        elif isinstance(val, (list, tuple, set)):
            if len(val) == 0:
                return False
        else:
            return False
    if thaw_res.get("method") == "sigstop":
        resumed_val = thaw_res.get("resumed_processes")
        if isinstance(resumed_val, bool) or not isinstance(resumed_val, int) or resumed_val <= 0:
            return False
    return not (
        thaw_res.get("method") == "cgroup_v2" and thaw_res.get("cgroup_unfrozen") is not True
    )


class LinuxX86SimDriver:
    """Built-in SimboxDriver wrapping Linux-native zero-VM ``x86sim`` and ``simbox.turbo``."""

    def __init__(
        self,
        *,
        paths: SimboxPaths | None = None,
        node_id: str | None = None,
        binary_path: Path | str | None = None,
        env_overrides: Mapping[str, str] | None = None,
        client: NativeSimulatorClient | None = None,
        turbo_client: NativeTurboClient | None = None,
    ) -> None:
        self.paths = paths or SimboxPaths()
        self._node_id = (
            validate_fabric_slug(node_id, "node_id")
            if node_id is not None
            else f"local-{BackendKind.LINUX_X86SIM.value}"
        )
        self._binary_path = binary_path
        self._env_overrides = dict(env_overrides) if env_overrides is not None else None
        self._client_override = client
        self._turbo_client_override = turbo_client
        self._freeze_lock_local = threading.local()
        self.last_boot_transition: dict[str, Any] | None = None
        self._boot_transitions_lock = threading.Lock()
        self._boot_transitions: dict[str, dict[str, Any]] = {}

    def get_boot_transition(self, op_id: str) -> dict[str, Any] | None:
        """Return a snapshot of the boot transition record for ``op_id``, if retained."""
        with self._boot_transitions_lock:
            rec = self._boot_transitions.get(op_id)
            return dict(rec) if rec is not None else None

    def _store_boot_transition(self, op_id: str, transition: Mapping[str, Any]) -> dict[str, Any]:
        snapshot = dict(transition)
        snapshot["op_id"] = op_id
        with self._boot_transitions_lock:
            self._boot_transitions[op_id] = snapshot
            while len(self._boot_transitions) > 64:
                oldest = next(iter(self._boot_transitions))
                self._boot_transitions.pop(oldest, None)
        return dict(snapshot)

    def _finalize_boot_result(
        self,
        result: DriverActionResult,
        *,
        boot_op_id: str,
        boot_transition: dict[str, Any],
    ) -> DriverActionResult:
        boot_transition["op_id"] = boot_op_id
        if isinstance(result.data, dict):
            if result.ok and result.data.get("lifecycle_transition") == "already_running":
                boot_transition["prior_state"] = "running"
                boot_transition["did_transition"] = False
                if isinstance(result.data.get("udid"), str):
                    boot_transition["udid"] = result.data["udid"]
            snapshot = self._store_boot_transition(boot_op_id, boot_transition)
            result.data.setdefault("boot_op_id", boot_op_id)
            result.data.setdefault("boot_transition", snapshot)
        else:
            self._store_boot_transition(boot_op_id, boot_transition)
        return result

    @property
    def backend(self) -> BackendKind:
        return BackendKind.LINUX_X86SIM

    @property
    def provenance(self) -> HardwareProvenance:
        return HardwareProvenance.LINUX_EMULATED

    @property
    def node_id(self) -> str:
        return self._node_id

    def _effective_env_overrides(self) -> dict[str, str] | None:
        env: dict[str, str] = dict(self._env_overrides) if self._env_overrides else {}
        if "APPIMAGE_EXTRACT_AND_RUN" not in env and not has_usable_fuse():
            env["APPIMAGE_EXTRACT_AND_RUN"] = "1"
        return env or None

    def _get_client(self) -> NativeSimulatorClient:
        if self._client_override is not None:
            return self._client_override
        return NativeSimulatorClient(
            binary_path=self._binary_path,
            paths=self.paths,
            env_overrides=self._effective_env_overrides(),
        )

    def _get_turbo_client(self) -> NativeTurboClient:
        if self._turbo_client_override is not None:
            return self._turbo_client_override
        if self._client_override is not None:
            return NativeTurboClient(
                binary_path=self._binary_path,
                paths=self.paths,
                env_overrides=self._effective_env_overrides(),
                list_devices_fn=self._client_override.list_devices,
            )
        return NativeTurboClient(
            binary_path=self._binary_path,
            paths=self.paths,
            env_overrides=self._effective_env_overrides(),
        )

    def _duration_ms(self, started: float) -> float:
        return round(max(0.0, (time.monotonic() - started) * 1000.0), 2)

    def probe_capabilities(
        self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
    ) -> NodeCapabilityManifest:
        effective_node_id = (
            validate_fabric_slug(node_id, "node_id") if node_id is not None else self._node_id
        )
        if not isinstance(labels, tuple):
            raise FabricError(f"labels must be a tuple of strings, got {type(labels).__name__}")
        caller_labels = merge_labels(labels)

        host_os = normalize_host_os()
        raw_arch = str(platform.machine()).strip().lower()
        host_arch = normalize_host_arch()
        cpu_cores = host_cpu_cores()
        memory_gb = host_memory_gb()
        probed_at = utc_now_iso()

        if sys.platform != "linux" or raw_arch not in _SUPPORTED_ARCHES:
            reason = (
                f"x86sim requires Linux x86_64; current host is {sys.platform} "
                f"({raw_arch or 'unknown'})"
            )
            base_labels = ("local", "linux") if sys.platform == "linux" else ("local",)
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
                labels=merge_labels(base_labels, caller_labels),
                warnings=(sanitize_warning(reason),),
                probed_at=probed_at,
            )

        try:
            install_status = get_x86sim_status(self.paths)
        except (SimboxError, OSError) as exc:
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
                labels=merge_labels(("local", "linux", "cpu-only"), caller_labels),
                warnings=(sanitize_warning(f"Failed to inspect x86sim installation: {exc}"),),
                probed_at=probed_at,
            )

        if not install_status.installed:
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
                labels=merge_labels(("local", "linux", "cpu-only"), caller_labels),
                warnings=(
                    "x86sim binary is not installed; run 'simbox native setup' to enable it.",
                ),
                probed_at=probed_at,
            )

        binary_path = self._binary_path or install_status.binary_path
        env_overrides = self._effective_env_overrides()
        raw_version = install_status.version or install_status.tag
        engine_version = (
            sanitize_single_line(raw_version, max_len=128) or None
            if isinstance(raw_version, str) and raw_version.strip()
            else None
        )

        warnings: list[str] = []
        degraded = False

        readiness: X86SimReadiness | None = None
        try:
            readiness = probe_x86sim_readiness(
                binary_path=binary_path,
                paths=self.paths,
                no_aot=True,
                env_overrides=env_overrides,
            )
        except (SimboxError, OSError) as exc:
            degraded = True
            warnings.append(sanitize_warning(f"x86sim readiness probe failed: {exc}"))

        if readiness is not None and (
            not readiness.ready or not readiness.can_boot_now or bool(readiness.boot_blockers)
        ):
            degraded = True
            added_reason = False
            if readiness.missing_assets:
                warnings.append(
                    sanitize_warning(
                        f"Missing x86sim assets: {', '.join(readiness.missing_assets)}"
                    )
                )
                added_reason = True
            for blocker in readiness.boot_blockers:
                warnings.append(sanitize_warning(f"x86sim boot blocker: {blocker}"))
                added_reason = True
            if not added_reason:
                if not readiness.can_boot_now:
                    warnings.append(
                        "x86sim readiness check reported host cannot boot simulators now."
                    )
                else:
                    warnings.append("x86sim readiness check reported host is not ready.")

        supported_runtimes: list[str] = []
        seen_platforms: set[str] = set()
        runtime_probe_ok = False
        try:
            runtime_client = (
                self._client_override
                if self._client_override is not None
                else NativeSimulatorClient(
                    binary_path=binary_path,
                    paths=self.paths,
                    env_overrides=env_overrides,
                )
            )
            runtimes = self._list_runtimes_json(runtime_client)
            runtime_probe_ok = True
            downloaded_rts = [rt for rt in runtimes if rt.downloaded]
            seen_rts: set[str] = set()
            for rt in downloaded_rts:
                rt_platform = _resolve_runtime_platform(rt)
                for plat in _RUNTIME_PLATFORM_TO_SUPPORTED_PLATFORMS.get(rt_platform, ()):
                    seen_platforms.add(plat)
                for token in _canonical_runtime_tokens(rt):
                    if token not in seen_rts:
                        seen_rts.add(token)
                        supported_runtimes.append(token)
        except (SimboxError, OSError) as exc:
            degraded = True
            warnings.append(sanitize_warning(f"x86sim runtime probe failed: {exc}"))

        if runtime_probe_ok and not supported_runtimes:
            degraded = True
            if not any("no runtimes" in w.lower() for w in warnings):
                warnings.append(
                    "No x86sim runtimes are downloaded; run 'simbox native runtime fetch <build>' "
                    "or 'simbox native setup'."
                )

        gpu_available = False
        gpu_name: str | None = None
        try:
            gpu_report = probe_x86sim_gpu_report(
                binary_path=binary_path,
                paths=self.paths,
                env_overrides=env_overrides,
            )
            hw_gpus = [
                gpu
                for gpu in gpu_report.gpus
                if gpu.usable and gpu.gpu_type != "cpu" and gpu.vendor != "cpu"
            ]
            if hw_gpus:
                preferred_gpu = next((g for g in hw_gpus if g.is_auto), hw_gpus[0])
                gpu_available = True
                gpu_name = sanitize_single_line(preferred_gpu.name, max_len=256) or None
            elif gpu_report.gpus:
                fallback_gpu = gpu_report.auto_gpu or gpu_report.gpus[0]
                gpu_available = False
                gpu_name = sanitize_single_line(fallback_gpu.name, max_len=256) or None
        except (SimboxError, OSError) as exc:
            degraded = True
            warnings.append(sanitize_warning(f"x86sim GPU probe failed: {exc}"))

        can_boot = (
            readiness is not None
            and readiness.ready
            and readiness.can_boot_now
            and not readiness.boot_blockers
            and bool(supported_runtimes)
        )
        if not can_boot:
            degraded = True

        supported_platforms: tuple[str, ...] = tuple(
            plat for plat in LINUX_X86SIM_SUPPORTED_PLATFORMS if plat in seen_platforms
        )
        supported_steps: tuple[StepKind, ...] = LINUX_X86SIM_SUPPORTED_STEPS if can_boot else ()
        status = NodeStatus.DEGRADED if degraded else NodeStatus.READY
        gpu_label = "gpu" if gpu_available else "cpu-only"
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
            kvm_available=False,
            engine_version=engine_version,
            supported_platforms=supported_platforms,
            supported_runtimes=tuple(supported_runtimes),
            supported_steps=supported_steps,
            labels=merge_labels(("local", "linux", gpu_label), caller_labels),
            warnings=tuple(warnings),
            probed_at=probed_at,
        )

    def list_devices(self) -> list[dict[str, Any]]:
        try:
            devices = self._get_client().list_devices()
        except (SimboxError, OSError) as exc:
            raise FabricError(
                f"Failed to list x86sim devices: {exc}",
                hint=getattr(exc, "hint", None),
            ) from exc
        result: list[dict[str, Any]] = []
        for dev in devices:
            if hasattr(dev, "to_dict"):
                row = dict(dev.to_dict())
            elif isinstance(dev, dict):
                row = dict(dev)
            else:
                continue
            resolved_uid = _device_uuid(dev)
            if resolved_uid is not None:
                if not row.get("udid"):
                    row["udid"] = resolved_uid
                if not row.get("device_uuid"):
                    row["device_uuid"] = resolved_uid
            result.append(row)
        return result

    def _list_runtimes_json(self, client: NativeSimulatorClient) -> list[X86SimRuntime]:
        """List x86sim runtimes via JSON-backed ``NativeSimulatorClient.list_runtimes('all')``.

        Propagates ``SimboxError`` / ``OSError`` instead of silently falling back to a
        tabular parser that omits the ``downloaded`` flag.
        """
        raw = client.list_runtimes("all")
        if (
            not isinstance(raw, Sequence)
            or isinstance(raw, (str, bytes))
            or not all(isinstance(rt, X86SimRuntime) for rt in raw)
        ):
            raise FabricError(
                f"x86sim client.list_runtimes('all') returned invalid runtime catalog: "
                f"{type(raw).__name__}"
            )
        return list(raw)

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        if not isinstance(spec, DeviceSpec):
            raise FabricError(f"spec must be a DeviceSpec, got {type(spec).__name__}")
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        if spec.platform not in LINUX_X86SIM_SUPPORTED_PLATFORMS:
            supported = ", ".join(LINUX_X86SIM_SUPPORTED_PLATFORMS)
            raise FabricError(
                f"Linux x86sim driver does not support platform {spec.platform!r}",
                hint=f"Use one of: {supported} (or route 'macos' to linux-kvm-vm / mac-native).",
            )
        matched_preset = resolve_native_device_preset(spec.preset)
        if matched_preset is not None and matched_preset.platform != spec.platform:
            raise FabricError(
                f"Preset {spec.preset!r} targets platform {matched_preset.platform!r}, "
                f"which conflicts with DeviceSpec.platform={spec.platform!r}",
                hint="Align DeviceSpec.platform and DeviceSpec.preset in simbox.toml.",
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
                    f"Dry-run: would ensure x86sim device {spec.name!r} "
                    f"(preset={spec.preset!r}, platform={spec.platform!r})"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "dry_run": True,
                    "preset": spec.preset,
                    "platform": spec.platform,
                    "runtime": spec.runtime,
                    "lifecycle_transition": "noop",
                    "prior_state": "unknown",
                    "state": "unknown",
                },
            )

        prior_state = "unknown"
        created_here = False
        created_result: Any = None
        try:
            client = self._get_client()
            inventory = list(client.list_devices())
            existing = next((d for d in inventory if d.name == spec.name), None)
            if existing is not None:
                prior_state = _normalize_x86sim_state(
                    existing.state,
                    frozen=self._is_device_frozen(spec.name, expected_uuid=_device_uuid(existing)),
                )
                if existing.model.strip() and not _models_match(spec.preset, existing.model):
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="ensure-device",
                        device=spec.name,
                        detail=(
                            f"Existing x86sim device {spec.name!r} has model {existing.model!r}, "
                            f"which conflicts with requested preset {spec.preset!r}. "
                            "Delete or rename the existing device before re-applying."
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "created": False,
                            "conflict": True,
                            "conflict_field": "preset",
                            "expected_preset": spec.preset,
                            "actual_model": existing.model,
                            "lifecycle_transition": "noop",
                            "prior_state": prior_state,
                            "state": prior_state,
                            "device": sanitize_action_field(existing.to_dict()),
                        },
                    )

                if spec.runtime is not None:
                    actual_os = existing.os_version.strip()
                    installed_rts: list[X86SimRuntime] = []
                    if (
                        actual_os
                        and _extract_runtime_build(spec.runtime) is not None
                        and _extract_runtime_build(actual_os) is None
                    ):
                        try:
                            installed_rts = self._list_runtimes_json(client)
                        except (SimboxError, OSError) as exc:
                            return DriverActionResult(
                                ok=False,
                                backend=self.backend,
                                node_id=self._node_id,
                                action="ensure-device",
                                device=spec.name,
                                detail=sanitize_detail(
                                    f"Failed to probe x86sim runtimes while verifying existing "
                                    f"device {spec.name!r} against runtime {spec.runtime!r}: {exc}"
                                ),
                                duration_ms=self._duration_ms(started),
                                data={
                                    "created": False,
                                    "runtime": spec.runtime,
                                    "error_type": type(exc).__name__,
                                    "lifecycle_transition": "noop",
                                    "prior_state": prior_state,
                                    "state": prior_state,
                                    "device": sanitize_action_field(existing.to_dict()),
                                },
                            )
                    existing_runtime_tokens = _device_runtime_tokens(
                        actual_os,
                        spec_platform=spec.platform,
                        installed_runtimes=installed_rts,
                    )
                    if not existing_runtime_tokens:
                        return DriverActionResult(
                            ok=False,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="ensure-device",
                            device=spec.name,
                            detail=(
                                f"Existing x86sim device {spec.name!r} has no verifiable "
                                f"runtime/OS metadata to satisfy requested runtime "
                                f"{spec.runtime!r}. Recreate the device with the required runtime."
                            ),
                            duration_ms=self._duration_ms(started),
                            data={
                                "created": False,
                                "conflict": True,
                                "conflict_field": "runtime",
                                "expected_runtime": spec.runtime,
                                "actual_os_version": existing.os_version,
                                "lifecycle_transition": "noop",
                                "prior_state": prior_state,
                                "state": prior_state,
                                "device": sanitize_action_field(existing.to_dict()),
                            },
                        )
                    if not runtime_matches(
                        spec.runtime,
                        existing_runtime_tokens,
                        platform=spec.platform,
                    ):
                        return DriverActionResult(
                            ok=False,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="ensure-device",
                            device=spec.name,
                            detail=(
                                f"Existing x86sim device {spec.name!r} uses runtime/OS "
                                f"{existing.os_version!r}, which conflicts with requested "
                                f"runtime {spec.runtime!r}. Delete or recreate the device "
                                "with the required runtime."
                            ),
                            duration_ms=self._duration_ms(started),
                            data={
                                "created": False,
                                "conflict": True,
                                "conflict_field": "runtime",
                                "expected_runtime": spec.runtime,
                                "actual_os_version": existing.os_version,
                                "lifecycle_transition": "noop",
                                "prior_state": prior_state,
                                "state": prior_state,
                                "device": sanitize_action_field(existing.to_dict()),
                            },
                        )

                existing_uuid = _device_uuid(existing)
                if existing_uuid is not None and any(
                    _row_claims_uuid(d, existing_uuid) for d in inventory if d is not existing
                ):
                    existing_uuid = None
                existing_path = _device_path(existing)
                if (
                    existing_path is not None
                    and sum(1 for d in inventory if _device_path(d) == existing_path) != 1
                ):
                    existing_path = None
                existing_data: dict[str, Any] = {
                    "created": False,
                    "lifecycle_transition": "noop",
                    "prior_state": prior_state,
                    "state": prior_state,
                    "device": sanitize_action_field(existing.to_dict()),
                }
                if existing_uuid is not None:
                    existing_data["udid"] = existing_uuid
                    existing_data["device_uuid"] = existing_uuid
                if existing_path is not None:
                    existing_data["device_path"] = str(existing_path)
                return DriverActionResult(
                    ok=True,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="ensure-device",
                    device=spec.name,
                    detail=f"Device {spec.name!r} already exists (state={existing.state})",
                    duration_ms=self._duration_ms(started),
                    data=existing_data,
                )

            prior_state = "absent"
            installed_rts_for_create: list[X86SimRuntime] = []
            if spec.runtime is not None:
                # NativeSimulatorClient.create_device does not accept a runtime selector;
                # verify the requested runtime is installed upfront and verify the created
                # device's actual runtime post-creation so mismatched or unverifiable
                # constraints fail closed.
                try:
                    installed_rts_for_create = self._list_runtimes_json(client)
                except (SimboxError, OSError) as exc:
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="ensure-device",
                        device=spec.name,
                        detail=sanitize_detail(
                            f"Failed to probe x86sim runtimes before creating device "
                            f"{spec.name!r} for runtime {spec.runtime!r}: {exc}"
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "created": False,
                            "runtime": spec.runtime,
                            "error_type": type(exc).__name__,
                            "lifecycle_transition": "noop",
                            "prior_state": "absent",
                            "state": "absent",
                        },
                    )
                matched_rt = _match_installed_runtime(
                    spec.runtime, installed_rts_for_create, spec_platform=spec.platform
                )
                if matched_rt is None:
                    downloaded_tokens = [
                        tok
                        for rt in installed_rts_for_create
                        if rt.downloaded
                        for tok in _canonical_runtime_tokens(rt)
                    ]
                    installed_desc = (
                        ", ".join(downloaded_tokens) if downloaded_tokens else "none detected"
                    )
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="ensure-device",
                        device=spec.name,
                        detail=(
                            f"Requested x86sim runtime {spec.runtime!r} for platform "
                            f"{spec.platform!r} is not installed (installed: {installed_desc}). "
                            "Fetch the runtime with 'simbox native runtime fetch <build>' first."
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "created": False,
                            "runtime": spec.runtime,
                            "installed_runtimes": downloaded_tokens,
                            "lifecycle_transition": "noop",
                            "prior_state": "absent",
                            "state": "absent",
                        },
                    )

            created, collision_res = self._create_device_locked(
                client=client,
                device_name=spec.name,
                preset=spec.preset,
                action="ensure-device",
                prior_state="absent",
                started=started,
                boot_transition=None,
            )
            if collision_res is not None:
                return collision_res
            created_here = True
            created_result = sanitize_action_field(created)
            created_uuid = _device_uuid(created)
            created_path = _device_path(created)
            created_data: dict[str, Any] = {
                "created": True,
                "lifecycle_transition": "noop",
                "prior_state": "absent",
                "state": "stopped",
                "result": created_result,
            }
            if created_uuid is not None:
                created_data["udid"] = created_uuid
                created_data["device_uuid"] = created_uuid
            if created_path is not None:
                created_data["device_path"] = str(created_path)
            if spec.runtime is not None:
                created_dev = next(
                    (d for d in client.list_devices() if d.name == spec.name),
                    None,
                )
                if created_dev is None:
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="ensure-device",
                        device=spec.name,
                        detail=(
                            f"Created x86sim device {spec.name!r}, but post-creation inspection "
                            f"could not locate it to verify requested runtime {spec.runtime!r}. "
                            "Inspect the device before retrying."
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            **created_data,
                            "manual_recovery_required": True,
                            "conflict": True,
                            "conflict_field": "runtime",
                            "expected_runtime": spec.runtime,
                            "actual_os_version": "",
                        },
                    )
                created_data["state"] = _normalize_x86sim_state(created_dev.state)
                created_runtime_tokens = _device_runtime_tokens(
                    created_dev.os_version,
                    spec_platform=spec.platform,
                    installed_runtimes=self._list_runtimes_json(client),
                )
                if not created_runtime_tokens or not runtime_matches(
                    spec.runtime,
                    created_runtime_tokens,
                    platform=spec.platform,
                ):
                    reason = (
                        "reports no verifiable runtime/OS metadata"
                        if not created_runtime_tokens
                        else f"resolved to runtime/OS {created_dev.os_version!r}, which does not "
                        f"match requested runtime {spec.runtime!r}"
                    )
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="ensure-device",
                        device=spec.name,
                        detail=(
                            f"Created x86sim device {spec.name!r} {reason} "
                            f"(requested runtime {spec.runtime!r}). Inspect and remove the "
                            "new device if still present before retrying."
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            **created_data,
                            "manual_recovery_required": True,
                            "conflict": True,
                            "conflict_field": "runtime",
                            "expected_runtime": spec.runtime,
                            "actual_os_version": created_dev.os_version,
                            "device": sanitize_action_field(created_dev.to_dict()),
                        },
                    )
                verified_runtime_build = _verified_runtime_build_from_evidence(
                    created_dev.os_version,
                    created_runtime_tokens,
                )
                created_data["requested_runtime"] = spec.runtime
                created_data["verified_runtime_build"] = verified_runtime_build
                created_data["device"] = sanitize_action_field(created_dev.to_dict())
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="ensure-device",
                device=spec.name,
                detail=f"Created x86sim device {spec.name!r} with preset {spec.preset!r}",
                duration_ms=self._duration_ms(started),
                data=created_data,
            )
        except (SimboxError, OSError) as exc:
            err_data: dict[str, Any] = {
                "error_type": type(exc).__name__,
                "lifecycle_transition": "noop",
                "prior_state": prior_state,
                "state": "unknown" if created_here else prior_state,
            }
            if created_here:
                err_data["created"] = True
                err_data["manual_recovery_required"] = True
                if created_result is not None:
                    err_data["result"] = created_result
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="ensure-device",
                device=spec.name,
                detail=sanitize_detail(str(exc)),
                duration_ms=self._duration_ms(started),
                data=err_data,
            )

    @contextlib.contextmanager
    def _device_mutation_lock(self) -> Iterator[None]:
        """Serialize simbox-managed x86sim create/stop mutations under a per-home lock."""
        lock_dir = self.paths.native_freeze_dir.parent
        with dir_advisory_lock(lock_dir, ".x86sim-devices.lock"):
            yield

    def _create_device_locked(
        self,
        *,
        client: Any,
        device_name: str,
        preset: str,
        action: str,
        prior_state: str,
        started: float,
        boot_transition: dict[str, Any] | None,
    ) -> tuple[Any, DriverActionResult | None]:
        """Create a simulator under the device lock, rejecting UUID-shadowing display names."""
        target_uuid = _extract_x86sim_uuid(device_name)
        with self._device_mutation_lock():
            if target_uuid is not None:
                locked_inventory = list(client.list_devices())
                uuid_collision = next(
                    (
                        d
                        for d in locked_inventory
                        if _row_claims_uuid(d, target_uuid) and d.name != device_name
                    ),
                    None,
                )
                if uuid_collision is not None:
                    if boot_transition is not None:
                        boot_transition["did_transition"] = False
                    collision_data: dict[str, Any] = {
                        "conflict": True,
                        "conflict_field": "device_name",
                        "colliding_uuid": target_uuid,
                        "lifecycle_transition": "noop",
                        "prior_state": prior_state,
                    }
                    if action == "ensure-device":
                        collision_data["created"] = False
                        collision_data["state"] = prior_state
                    else:
                        collision_data["action"] = "booted"
                        collision_data["partial_boot"] = False
                    return (
                        None,
                        DriverActionResult(
                            ok=False,
                            backend=self.backend,
                            node_id=self._node_id,
                            action=action,
                            device=device_name,
                            detail=(
                                f"Refusing to create x86sim device {device_name!r}: another "
                                f"simulator ({uuid_collision.name!r}) already has UUID "
                                f"{target_uuid}."
                            ),
                            duration_ms=self._duration_ms(started),
                            data=collision_data,
                        ),
                    )
            return client.create_device(device_name, preset), None

    def _is_completed_thaw_clearance(self, clean_name: str, freeze_file: Path) -> bool:
        """Return True iff ``freeze_file`` is a verified completed thaw tombstone or repair."""
        freeze_dir = self.paths.native_freeze_dir
        for intent_path in thaw_intent_paths(freeze_dir, clean_name):
            if os.path.lexists(intent_path):
                return False
        if is_trusted_repaired_empty_record(freeze_dir, freeze_file):
            return True
        try:
            doc = read_strict_freeze_json_file(freeze_file, max_bytes=MAX_FREEZE_STATE_BYTES)
        except (SimboxError, OSError):
            return False
        if doc is None:
            return True
        return is_thawed_tombstone(doc, expected_filename=freeze_file.name)

    def _is_device_frozen(self, device_name: str, *, expected_uuid: str | None = None) -> bool:
        if self._turbo_client_override is not None:
            try:
                frozen = self._turbo_client_override.list_frozen_devices()
                for rec in frozen:
                    if rec.device != device_name:
                        continue
                    rec_uuid = _extract_x86sim_uuid(rec.device_uuid)
                    if (
                        expected_uuid is not None
                        and rec_uuid is not None
                        and rec_uuid != expected_uuid
                    ):
                        continue
                    return True
                return False
            except (SimboxError, OSError):
                return False
        freeze_file = self.paths.native_freeze_dir / f"{device_name}.json"
        if not os.path.lexists(freeze_file):
            return False
        if self._is_completed_thaw_clearance(device_name, freeze_file):
            return False
        try:
            doc = read_strict_freeze_json_file(freeze_file, max_bytes=MAX_FREEZE_STATE_BYTES)
        except (SimboxError, OSError):
            return True
        if doc is None:
            return False
        parsed_rec = FrozenDeviceRecord.from_dict(doc)
        if parsed_rec is None:
            return True
        rec_uuid = _extract_x86sim_uuid(parsed_rec.device_uuid)
        return not (
            expected_uuid is not None and rec_uuid is not None and rec_uuid != expected_uuid
        )

    @contextlib.contextmanager
    def _turbo_freeze_lock(self) -> Iterator[None]:
        """Acquire Turbo's exclusive `.freeze.lock` re-entrantly per thread."""
        if self._turbo_client_override is not None and not isinstance(
            self._turbo_client_override, NativeTurboClient
        ):
            yield
            return
        depth = int(getattr(self._freeze_lock_local, "depth", 0))
        if depth > 0:
            self._freeze_lock_local.depth = depth + 1
            try:
                yield
            finally:
                self._freeze_lock_local.depth = depth
            return
        freeze_dir = self.paths.native_freeze_dir
        if not freeze_dir.is_dir():
            yield
            return
        with dir_advisory_lock(freeze_dir, ".freeze.lock"):
            self._freeze_lock_local.depth = 1
            try:
                yield
            finally:
                self._freeze_lock_local.depth = 0

    def _fallback_refusal_guard_path(self, clean_name: str) -> Path:
        return self.paths.native_freeze_dir / f".{clean_name}.fallback-refused"

    def _freeze_record_matches_on_disk(
        self, clean_name: str, expected_record: FrozenDeviceRecord
    ) -> bool:
        """Verify ``<clean_name>.json`` on disk still parses as ``expected_record``."""
        freeze_file = self.paths.native_freeze_dir / f"{clean_name}.json"
        doc = read_bounded_json_file(freeze_file, max_bytes=MAX_FREEZE_STATE_BYTES)
        actual = FrozenDeviceRecord.from_dict(doc)
        if actual is None or actual.device != clean_name:
            return False
        norm_expected = replace(
            expected_record,
            device_uuid=(
                expected_record.device_uuid.strip().lower()
                if isinstance(expected_record.device_uuid, str)
                and expected_record.device_uuid.strip()
                else None
            ),
            thaw_recovery_needed=False,
        )
        norm_actual = replace(
            actual,
            device_uuid=(
                actual.device_uuid.strip().lower()
                if isinstance(actual.device_uuid, str) and actual.device_uuid.strip()
                else None
            ),
            thaw_recovery_needed=False,
        )
        return norm_actual == norm_expected

    def _inspect_fallback_refusal_guard(
        self, clean_name: str
    ) -> tuple[bool, bool, str | None, bool, str | None]:
        """Return ``(active, damaged, expected_uuid, start_authorized, guard_token)``."""
        if self._turbo_client_override is not None and not isinstance(
            self._turbo_client_override, NativeTurboClient
        ):
            return False, False, None, False, None
        with self._turbo_freeze_lock():
            guard_path = self._fallback_refusal_guard_path(clean_name)
            try:
                st = os.lstat(guard_path)
            except OSError as exc:
                if exc.errno in {errno.ENOENT, errno.ENOTDIR}:
                    return False, False, None, False, None
                return True, True, None, False, None
            if not stat.S_ISREG(st.st_mode):
                return True, True, None, False, None
            doc = read_bounded_json_file(guard_path, max_bytes=4096)
            if not isinstance(doc, Mapping) or doc.get("device") != clean_name:
                return True, True, None, False, None
            raw_expected = doc.get("expected_uuid")
            expected_uuid: str | None = None
            if raw_expected is not None:
                expected_uuid = _extract_x86sim_uuid(raw_expected)
                if expected_uuid is None:
                    return True, True, None, False, None
            # Legacy retries stored a comparison pin separately from start authority.
            # Never promote it to an exclusive start, even after rewriting the guard.
            if "comparison_uuid" in doc:
                comparison = _extract_x86sim_uuid(doc["comparison_uuid"])
                if comparison is None or expected_uuid not in (None, comparison):
                    return True, True, None, False, None
                if expected_uuid is None:
                    if doc.get("start_authorized", False) is not False:
                        return True, True, None, False, None
                    expected_uuid = comparison
            if "start_authorized" in doc:
                raw_start_auth = doc["start_authorized"]
                if not isinstance(raw_start_auth, bool):
                    return True, True, None, False, None
                start_authorized = raw_start_auth and expected_uuid is not None
            else:
                start_authorized = raw_expected is not None and expected_uuid is not None
            raw_guard_id = doc.get("guard_id")
            if isinstance(raw_guard_id, str) and raw_guard_id.strip():
                guard_token = f"id:{raw_guard_id.strip()}"
            else:
                guard_token = f"stat:{st.st_dev}:{st.st_ino}:{st.st_mtime_ns}:{st.st_size}"
            return True, False, expected_uuid, start_authorized, guard_token

    def _read_fallback_refusal_guard(self, clean_name: str) -> tuple[bool, str | None, str | None]:
        """Return ``(active, expected_uuid, guard_token)`` for a refused post-thaw fallback."""
        active, _damaged, expected_uuid, _start_auth, guard_token = (
            self._inspect_fallback_refusal_guard(clean_name)
        )
        return active, expected_uuid, guard_token

    def _record_fallback_refusal_guard(
        self,
        clean_name: str,
        expected_uuid: str | None,
        *,
        strict: bool = False,
        allow_exclusive_start: bool | None = None,
        require_freeze_record: FrozenDeviceRecord | None = None,
    ) -> str | None:
        if self._turbo_client_override is not None and not isinstance(
            self._turbo_client_override, NativeTurboClient
        ):
            return None
        guard_id = secrets.token_hex(16)
        guard_token = f"id:{guard_id}"
        guard_path = self._fallback_refusal_guard_path(clean_name)
        start_authorized = (
            expected_uuid is not None
            if allow_exclusive_start is None
            else (bool(allow_exclusive_start) and expected_uuid is not None)
        )
        try:
            self.paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            with self._turbo_freeze_lock():
                if require_freeze_record is not None and not self._freeze_record_matches_on_disk(
                    clean_name, require_freeze_record
                ):
                    raise FabricError(
                        f"Freeze record for x86sim device {clean_name!r} changed or was retired "
                        "before fallback guard publication; refusing to overwrite current guard."
                    )
                (
                    existing_active,
                    existing_damaged,
                    existing_expected_uuid,
                    existing_start_authorized,
                    _existing_token,
                ) = self._inspect_fallback_refusal_guard(clean_name)
                if require_freeze_record is not None and existing_active:
                    if existing_damaged:
                        raise FabricError(
                            f"Existing fallback refusal guard for x86sim device {clean_name!r} "
                            "is damaged; refusing to overwrite it."
                        )
                    if existing_expected_uuid != expected_uuid or (
                        not existing_start_authorized and start_authorized
                    ):
                        raise FabricError(
                            f"Existing fallback refusal guard for x86sim device {clean_name!r} "
                            f"restricts expected UUID {existing_expected_uuid!r}; refusing to "
                            f"replace it with {expected_uuid!r}."
                        )
                atomic_write_json(
                    guard_path,
                    {
                        "device": clean_name,
                        "expected_uuid": expected_uuid,
                        "start_authorized": start_authorized,
                        "guard_id": guard_id,
                    },
                )
                fsync_dir_strict(guard_path.parent)
        except (SimboxError, OSError):
            if strict:
                raise
            return None
        return guard_token

    def _clear_fallback_refusal_guard(
        self,
        clean_name: str,
        *,
        observed_guard_token: str | None = None,
        require_freeze_record: FrozenDeviceRecord | None = None,
    ) -> None:
        if observed_guard_token is None or (
            self._turbo_client_override is not None
            and not isinstance(self._turbo_client_override, NativeTurboClient)
        ):
            return
        with self._turbo_freeze_lock():
            if require_freeze_record is not None and not self._freeze_record_matches_on_disk(
                clean_name, require_freeze_record
            ):
                return
            active, damaged, _expected_uuid, _start_auth, current_token = (
                self._inspect_fallback_refusal_guard(clean_name)
            )
            if not active or damaged or current_token != observed_guard_token:
                return
            guard_path = self._fallback_refusal_guard_path(clean_name)
            with contextlib.suppress(OSError):
                guard_path.unlink(missing_ok=True)
                fsync_dir(guard_path.parent)

    @staticmethod
    def _validate_native_folder_before_start(
        dev: Any,
        clean_name: str,
        *,
        context: str,
    ) -> tuple[Path, str | None]:
        """Validate a stock ``NativeSimulatorClient`` folder and ``sim.env`` before dispatch."""
        validated_path = _device_path(dev)
        if validated_path is None:
            raise FabricError(
                f"Cannot verify {context} x86sim device {clean_name!r}: "
                "invalid, missing, or mismatched device folder path."
            )
        raw_id = getattr(dev, "id", None)
        expected_id = raw_id if isinstance(raw_id, str) else None
        env_status, env_uid = inspect_x86sim_device_udid_from_path(
            validated_path, expected_id=expected_id
        )
        if env_status == "invalid":
            raise FabricError(
                f"Cannot verify {context} x86sim device {clean_name!r}: "
                "sim.env is unreadable, empty, malformed, or conflicting."
            )
        explicit_uuids: set[str] = set()
        for attr in ("udid", "uuid", "device_uuid", "id", "device_id"):
            uid = _extract_x86sim_uuid(getattr(dev, attr, None))
            if uid is not None:
                explicit_uuids.add(uid)
        if len(explicit_uuids) > 1:
            raise FabricError(
                f"Refusing to start {context} x86sim device {clean_name!r}: "
                "conflicting explicit simulator UUID fields."
            )
        if explicit_uuids:
            explicit_uid = next(iter(explicit_uuids))
            if env_status != "ok" or env_uid != explicit_uid:
                raise FabricError(
                    f"Refusing to start {context} x86sim device {clean_name!r}: "
                    f"explicit UUID {explicit_uid} is not confirmed by sim.env at {validated_path}."
                )
            return validated_path, explicit_uid
        if env_status == "ok":
            return validated_path, env_uid
        return validated_path, None

    @staticmethod
    def _record_start_attempt(
        transition: dict[str, Any], expected_uuid: str | None, *, thaw_fallback: bool
    ) -> bool:
        """Publish rollback authority before the call so interrupts see the same decision."""
        if transition.get("rollback_unauthorized") is True and expected_uuid is None:
            transition["did_transition"] = False
            transition.pop("udid", None)
            return False
        authorized = expected_uuid is not None or not thaw_fallback
        transition["did_transition"] = authorized
        if not authorized:
            transition["rollback_unauthorized"] = True
        elif expected_uuid is not None:
            transition["udid"] = expected_uuid
        return authorized

    @staticmethod
    def _bind_start(
        client: Any,
        name: str,
        expected_uuid: str | None,
        *,
        expected_device_path: Path | None = None,
        thaw_fallback: bool,
    ) -> tuple[Callable[[], Any], bool] | None:
        """Bind the actual start primitive once before recording an attempted transition.

        Returns ``(start_callable, used_exclusive_uuid)`` or ``None`` when dispatch must be
        refused before any create/start side effect.
        """
        if thaw_fallback:
            if expected_uuid is None:
                return None
            if getattr(client, "supports_exclusive_uuid_start", False) is True:
                exclusive = getattr(client, "start_device_by_uuid", None)
                if callable(exclusive):
                    if expected_device_path is not None:
                        if _callable_accepts_explicit_kwarg(exclusive, "device_path"):
                            return (
                                lambda: exclusive(expected_uuid, device_path=expected_device_path)
                            ), True
                        return None
                    return (lambda: exclusive(expected_uuid)), True
            return None
        if expected_uuid is not None and (
            getattr(client, "supports_exclusive_uuid_start", False) is True
        ):
            exclusive = getattr(client, "start_device_by_uuid", None)
            if callable(exclusive):
                if expected_device_path is not None:
                    if _callable_accepts_explicit_kwarg(exclusive, "device_path"):
                        return (
                            lambda: exclusive(expected_uuid, device_path=expected_device_path)
                        ), True
                    # Do not discard a folder pin on exclusive UUID start; fall through so
                    # start_device enforces both expected_uuid and device_path or fails closed.
                else:
                    return (lambda: exclusive(expected_uuid)), True
        # Inspect and call the same method. A name-only adapter cannot pin a known target.
        start = client.start_device
        native = isinstance(client, NativeSimulatorClient)
        accepts = _callable_accepts_kwarg if native else _callable_accepts_explicit_kwarg
        kwargs: dict[str, Any] = {}
        if expected_uuid is not None:
            if not accepts(start, "expected_uuid"):
                raise FabricError("The simulator client cannot bind a start to the selected UUID.")
            kwargs["expected_uuid"] = expected_uuid
        if expected_device_path is not None:
            if not accepts(start, "device_path"):
                raise FabricError("The simulator client cannot bind a start to the device path.")
            kwargs["device_path"] = expected_device_path
        if native and expected_device_path is None:
            raise FabricError("Cannot verify the x86sim device folder before starting.")
        return (lambda: start(name, **kwargs)), False

    def _refuse_non_exclusive_fallback_start(
        self,
        *,
        clean_name: str,
        expected_uuid: str | None,
        comparison_uuid: str | None = None,
        prior_state: str,
        existing: Any,
        thaw_fallback_payload: Any,
        started: float,
        boot_transition: dict[str, Any],
        observed_guard_token: str | None = None,
    ) -> DriverActionResult:
        """Refuse an unsafe post-thaw start before dispatch."""
        if observed_guard_token is None:
            self._record_fallback_refusal_guard(
                clean_name,
                comparison_uuid if comparison_uuid is not None else expected_uuid,
                allow_exclusive_start=(expected_uuid is not None),
            )
        boot_transition["did_transition"] = False
        boot_transition["rollback_unauthorized"] = True
        boot_transition.pop("udid", None)
        refuse_data: dict[str, Any] = {
            "action": "thawed",
            "lifecycle_transition": "noop",
            "prior_state": prior_state,
            "partial_boot": False,
            "rollback_unauthorized": True,
            "ambiguous_cli_selector": True,
            "dispatched": False,
            "manual_recovery_required": True,
            "expected_uuid": expected_uuid,
            "thaw_fallback": True,
        }
        if thaw_fallback_payload is not None:
            refuse_data["thaw"] = thaw_fallback_payload
        if existing is not None:
            refuse_data["device"] = sanitize_action_field(existing.to_dict())
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="boot-device",
            device=clean_name,
            detail=(
                f"Refusing post-thaw fallback start for x86sim device {clean_name!r} "
                f"(UUID {expected_uuid}): upstream x86sim CLI resolves display names before "
                "UDIDs and cannot guarantee an identity-exclusive start under concurrent external "
                "renames; inspect 'simbox native list' and start explicitly."
            ),
            duration_ms=self._duration_ms(started),
            data=refuse_data,
        )

    def _list_frozen_records_for_boot(self) -> tuple[FrozenDeviceRecord, ...]:
        turbo_client = (
            self._turbo_client_override
            if self._turbo_client_override is not None
            else self._get_turbo_client()
        )
        if _callable_accepts_kwarg(turbo_client.list_frozen_devices, "strict"):
            return tuple(turbo_client.list_frozen_devices(strict=True))
        return tuple(turbo_client.list_frozen_devices())

    def _resolve_expected_post_thaw_uuid(
        self,
        cached_devices: Sequence[Any] | None,
        clean_name: str,
        expected_thaw_uuid: str | None,
    ) -> str | None:
        """Resolve the unique UUID expected after thawing ``clean_name``."""
        if expected_thaw_uuid is not None:
            return expected_thaw_uuid
        clean_uuid = _extract_x86sim_uuid(clean_name)
        if cached_devices is None:
            return clean_uuid
        name_matches = [d for d in cached_devices if d.name == clean_name]
        if len(name_matches) == 1:
            return _device_uuid(name_matches[0])
        if not name_matches and clean_uuid is not None:
            uuid_matches = [d for d in cached_devices if _device_uuid(d) == clean_uuid]
            return _device_uuid(uuid_matches[0]) if len(uuid_matches) == 1 else clean_uuid
        return None

    def _check_freeze_before_boot_thaw(
        self,
        *,
        clean_name: str,
        by_name_rec: FrozenDeviceRecord,
        frozen_records: tuple[FrozenDeviceRecord, ...],
        client: Any,
        started: float,
        boot_transition: dict[str, Any],
    ) -> tuple[list[Any] | None, str | None, DriverActionResult | None]:
        """Verify freeze-record UUID agreement before calling ``thaw_device()``."""
        rec_uuid = _extract_x86sim_uuid(by_name_rec.device_uuid)
        cached_devices = list(client.list_devices())
        clean_uuid = _extract_x86sim_uuid(clean_name)
        name_matches = [d for d in cached_devices if d.name == clean_name]
        live_target = name_matches[0] if len(name_matches) == 1 else None
        if live_target is None and not name_matches and clean_uuid is not None:
            uuid_matches = [d for d in cached_devices if _device_uuid(d) == clean_uuid]
            live_target = uuid_matches[0] if len(uuid_matches) == 1 else None
        target_uuid = (
            _device_uuid(live_target)
            if live_target is not None
            else (clean_uuid if not name_matches else None)
        )
        if target_uuid is None:
            return cached_devices, rec_uuid, None
        other_target_rec = next(
            (
                rec
                for rec in frozen_records
                if rec is not by_name_rec and _extract_x86sim_uuid(rec.device_uuid) == target_uuid
            ),
            None,
        )
        if rec_uuid is not None and rec_uuid != target_uuid:
            prior = (
                "frozen"
                if other_target_rec is not None
                else (
                    _normalize_x86sim_state(live_target.state)
                    if live_target is not None
                    else "unknown"
                )
            )
            boot_transition["prior_state"] = prior
            boot_transition["did_transition"] = False
            return (
                cached_devices,
                None,
                DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=clean_name,
                    detail=(
                        f"Refusing to thaw x86sim device {clean_name!r}: freeze record "
                        f"{clean_name!r} belongs to UUID {rec_uuid}, not target UUID "
                        f"{target_uuid}."
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "action": "freeze_conflict",
                        "lifecycle_transition": "noop",
                        "prior_state": prior,
                        "partial_boot": False,
                        "blocking_freeze_uuid": rec_uuid,
                        "device_uuid": target_uuid,
                        **(
                            {"freeze_record": other_target_rec.device}
                            if other_target_rec is not None
                            else {}
                        ),
                    },
                ),
            )
        if other_target_rec is not None:
            boot_transition["prior_state"] = "frozen"
            boot_transition["did_transition"] = False
            detail_msg = (
                f"Refusing to thaw unbound freeze record {clean_name!r}: target UUID "
                f"{target_uuid} is recorded as frozen under {other_target_rec.device!r}."
                if rec_uuid is None
                else (
                    f"Refusing to thaw x86sim device {clean_name!r}: target UUID {target_uuid} "
                    f"also has another freeze record {other_target_rec.device!r}; resolve "
                    "duplicate freeze records first."
                )
            )
            return (
                cached_devices,
                None,
                DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=clean_name,
                    detail=detail_msg,
                    duration_ms=self._duration_ms(started),
                    data={
                        "action": "frozen_under_other_name",
                        "lifecycle_transition": "noop",
                        "prior_state": "frozen",
                        "partial_boot": False,
                        "freeze_record": other_target_rec.device,
                        "device_uuid": target_uuid,
                    },
                ),
            )
        return cached_devices, rec_uuid, None

    def _remaining_freezes_after_thaw(
        self,
        frozen_records: tuple[FrozenDeviceRecord, ...],
        thawed: FrozenDeviceRecord,
    ) -> tuple[FrozenDeviceRecord, ...]:
        """Read current Turbo storage after thaw, including a re-freeze under another name."""
        if self._turbo_client_override is None or isinstance(
            self._turbo_client_override, NativeTurboClient
        ):
            return self._list_frozen_records_for_boot()
        return tuple(rec for rec in frozen_records if rec is not thawed)

    def _check_remaining_freezes(
        self,
        *,
        clean_name: str,
        existing: Any,
        remaining_frozen: tuple[FrozenDeviceRecord, ...],
        expected_uuid: str | None,
        started: float,
        boot_transition: dict[str, Any],
    ) -> DriverActionResult | None:
        """Refuse fallback if a freeze still claims the name or either known target UUID."""
        existing_uuid = (
            _device_uuid(existing) if existing is not None else _extract_x86sim_uuid(clean_name)
        )
        target_uuids = {uid for uid in (existing_uuid, expected_uuid) if uid is not None}
        other_rec = next(
            (
                rec
                for rec in remaining_frozen
                if rec.device == clean_name or _extract_x86sim_uuid(rec.device_uuid) in target_uuids
            ),
            None,
        )
        if other_rec is None:
            return None
        target_uuid = _extract_x86sim_uuid(other_rec.device_uuid)
        boot_transition["prior_state"] = "frozen"
        boot_transition["did_transition"] = False
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="boot-device",
            device=clean_name,
            detail=(
                f"Refusing to boot x86sim device {clean_name!r} while freeze record "
                f"{other_rec.device!r} still claims its name or UUID. Verify the record first."
            ),
            duration_ms=self._duration_ms(started),
            data={
                "action": "freeze_conflict"
                if other_rec.device == clean_name
                else "frozen_under_other_name",
                "lifecycle_transition": "noop",
                "prior_state": "frozen",
                "partial_boot": False,
                "freeze_record": other_rec.device,
                "device_uuid": target_uuid,
            },
        )

    def _build_boot_thaw_kwargs(
        self,
        turbo_client: Any,
        *,
        expected_thaw_uuid: str | None,
        expected_post_thaw_uuid: str | None = None,
        by_name_rec: FrozenDeviceRecord | None,
    ) -> dict[str, Any]:
        thaw_kwargs: dict[str, Any] = {}
        if expected_thaw_uuid is not None and _callable_accepts_kwarg(
            turbo_client.thaw_device, "expected_uuid"
        ):
            thaw_kwargs["expected_uuid"] = expected_thaw_uuid
        if by_name_rec is not None and (
            (
                isinstance(turbo_client, NativeTurboClient)
                and _callable_accepts_kwarg(turbo_client.thaw_device, "expected_record")
            )
            or _callable_accepts_explicit_kwarg(turbo_client.thaw_device, "expected_record")
        ):
            thaw_kwargs["expected_record"] = by_name_rec
        if expected_post_thaw_uuid is not None and (
            (
                isinstance(turbo_client, NativeTurboClient)
                and _callable_accepts_kwarg(turbo_client.thaw_device, "reject_duplicate_for_uuid")
            )
            or _callable_accepts_explicit_kwarg(
                turbo_client.thaw_device, "reject_duplicate_for_uuid"
            )
        ):
            thaw_kwargs["reject_duplicate_for_uuid"] = expected_post_thaw_uuid
        return thaw_kwargs

    def _select_name_freeze_for_boot(
        self,
        *,
        clean_name: str,
        frozen_records: tuple[FrozenDeviceRecord, ...],
        started: float,
        boot_transition: dict[str, Any],
    ) -> tuple[FrozenDeviceRecord | None, DriverActionResult | None]:
        """Select a unique freeze record for ``clean_name`` or refuse ambiguous/corrupt metadata."""
        by_name_matches = [rec for rec in frozen_records if rec.device == clean_name]
        if len(by_name_matches) > 1:
            boot_transition["prior_state"] = "frozen"
            boot_transition["did_transition"] = False
            return (
                None,
                DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=clean_name,
                    detail=(
                        f"Refusing to thaw x86sim device {clean_name!r}: multiple freeze "
                        "records claim this device; resolve duplicate freeze records first."
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "action": "freeze_conflict",
                        "lifecycle_transition": "noop",
                        "prior_state": "frozen",
                        "partial_boot": False,
                    },
                ),
            )
        if by_name_matches:
            return by_name_matches[0], None
        if self._turbo_client_override is None or isinstance(
            self._turbo_client_override, NativeTurboClient
        ):
            freeze_file = self.paths.native_freeze_dir / f"{clean_name}.json"
            if os.path.lexists(freeze_file) and not self._is_completed_thaw_clearance(
                clean_name, freeze_file
            ):
                boot_transition["prior_state"] = "unknown"
                boot_transition["did_transition"] = False
                return (
                    None,
                    DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=clean_name,
                        detail=(
                            f"Refusing to thaw x86sim device {clean_name!r}: freeze record "
                            "is unreadable or changed concurrently; inspect 'simbox turbo "
                            "frozen' first."
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "action": "freeze_conflict",
                            "lifecycle_transition": "noop",
                            "prior_state": "unknown",
                            "partial_boot": False,
                        },
                    ),
                )
        return None, None

    def _recheck_already_running_ready_locked(
        self,
        *,
        client: Any,
        clean_name: str,
        expected_ready_uuid: str | None,
        expected_device_path: Path | None,
        frozen_records: Sequence[FrozenDeviceRecord] = (),
        started: float,
        boot_transition: dict[str, Any],
    ) -> tuple[Any | None, str | None, DriverActionResult | None]:
        """Confirm fresh unique identity and readiness under `.freeze.lock` before guard clear."""
        recheck_devices = list(client.list_devices())
        recheck_match_indices = [i for i, d in enumerate(recheck_devices) if d.name == clean_name]
        if len(recheck_match_indices) != 1:
            boot_transition["did_transition"] = False
            boot_transition["rollback_unauthorized"] = True
            boot_transition.pop("udid", None)
            return (
                None,
                None,
                DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=clean_name,
                    detail=(
                        f"Refusing to report guarded x86sim device {clean_name!r} as ready: "
                        "fresh live inventory did not confirm a unique device."
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "action": "already_running",
                        "lifecycle_transition": "identity_mismatch",
                        "prior_state": "absent" if not recheck_match_indices else "unknown",
                        "partial_boot": False,
                        "identity_mismatch": True,
                        "rollback_unauthorized": True,
                        "expected_uuid": expected_ready_uuid,
                    },
                ),
            )
        cand_idx = recheck_match_indices[0]
        cand_dev = recheck_devices[cand_idx]
        cand_state = _normalize_x86sim_state(cand_dev.state)
        cand_path = _device_path(cand_dev)
        if isinstance(client, NativeSimulatorClient):
            cand_id_status, cand_uuid = inspect_x86sim_device_identity(cand_dev)
            identity_bad = cand_id_status == "invalid"
        else:
            cand_uuid = _device_uuid(cand_dev)
            identity_bad = False
        uuid_mismatch = expected_ready_uuid is not None and cand_uuid != expected_ready_uuid
        uuid_dup = cand_uuid is not None and (
            1
            + sum(
                1
                for i, d in enumerate(recheck_devices)
                if i != cand_idx and _row_claims_uuid(d, cand_uuid)
            )
            != 1
        )
        path_bad = expected_device_path is not None and (
            cand_path != expected_device_path
            or (
                (1 if cand_path == expected_device_path else 0)
                + sum(
                    1
                    for i, d in enumerate(recheck_devices)
                    if i != cand_idx and _device_path(d) == expected_device_path
                )
            )
            != 1
        )
        if identity_bad or uuid_mismatch or uuid_dup or path_bad:
            boot_transition["did_transition"] = False
            boot_transition["rollback_unauthorized"] = True
            boot_transition.pop("udid", None)
            return (
                None,
                None,
                DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=clean_name,
                    detail=(
                        f"Refusing to report guarded x86sim device {clean_name!r} as ready: "
                        f"fresh live inventory resolved to unexpected identity {cand_uuid!r}."
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "action": "already_running",
                        "lifecycle_transition": "identity_mismatch",
                        "prior_state": cand_state,
                        "partial_boot": False,
                        "identity_mismatch": True,
                        "rollback_unauthorized": True,
                        "expected_uuid": expected_ready_uuid,
                        "actual_uuid": cand_uuid,
                        "device": sanitize_action_field(cand_dev.to_dict()),
                    },
                ),
            )
        if cand_uuid is not None and any(
            _extract_x86sim_uuid(r.device_uuid) == cand_uuid for r in frozen_records
        ):
            boot_transition["did_transition"] = False
            boot_transition["rollback_unauthorized"] = True
            boot_transition.pop("udid", None)
            return (
                None,
                None,
                DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=clean_name,
                    detail=(
                        f"Refusing to report x86sim device {clean_name!r} as ready: a freeze "
                        f"record claims confirmed UUID {cand_uuid!r}; inspect 'simbox turbo "
                        "frozen' first."
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "action": "freeze_conflict",
                        "lifecycle_transition": "noop",
                        "prior_state": "frozen",
                        "partial_boot": False,
                        "udid": cand_uuid,
                    },
                ),
            )
        unready_reasons: list[str] = []
        if cand_state != "running":
            unready_reasons.append(f"state={cand_dev.state}")
        if cand_dev.hung:
            unready_reasons.append("hung=True")
        if not cand_dev.home:
            unready_reasons.append("home=False")
        if unready_reasons:
            boot_transition["did_transition"] = False
            boot_transition["rollback_unauthorized"] = True
            boot_transition.pop("udid", None)
            return (
                None,
                None,
                DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=clean_name,
                    detail=(
                        f"Refusing to report guarded x86sim device {clean_name!r} as ready: "
                        f"fresh live readiness check failed ({', '.join(unready_reasons)})."
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "action": "already_running",
                        "lifecycle_transition": "unready",
                        "prior_state": cand_state,
                        "partial_boot": False,
                        "rollback_unauthorized": True,
                        "device": sanitize_action_field(cand_dev.to_dict()),
                    },
                ),
            )
        return cand_dev, cand_uuid, None

    def _settle_running_device(
        self,
        *,
        client: Any,
        clean_name: str,
        existing: Any,
        thaw_fallback: bool,
        expected_post_thaw_uuid: str | None,
        authorized_fallback_uuid: str | None = None,
        expected_device_path_guard: Path | None = None,
        observed_guard_token: str | None = None,
        thaw_fallback_payload: Any,
        started: float,
        boot_transition: dict[str, Any],
    ) -> DriverActionResult:
        """Handle a pre-existing running simulator (already home or settling to home)."""
        boot_transition["did_transition"] = False
        validated_native_path: Path | None = None
        validated_native_uuid: str | None = None
        if isinstance(client, NativeSimulatorClient):
            validated_native_path, validated_native_uuid = (
                self._validate_native_folder_before_start(
                    existing,
                    clean_name,
                    context="running" if existing.home else "settling",
                )
            )
            existing_uuid = validated_native_uuid
            expected_device_path: Path | None = validated_native_path
        else:
            existing_uuid = _device_uuid(existing)
            expected_device_path = _device_path(existing)
        if (expected_post_thaw_uuid is not None and existing_uuid != expected_post_thaw_uuid) or (
            expected_device_path_guard is not None
            and expected_device_path != expected_device_path_guard
        ):
            boot_transition["did_transition"] = False
            boot_transition["rollback_unauthorized"] = True
            boot_transition.pop("udid", None)
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=(
                    f"Refusing to settle x86sim device {clean_name!r}: live target identity "
                    f"({existing_uuid!r}) disagreed with expected target before dispatch."
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "action": "already_running",
                    "lifecycle_transition": "identity_mismatch",
                    "prior_state": "running",
                    "partial_boot": False,
                    "identity_mismatch": True,
                    "rollback_unauthorized": True,
                    "expected_uuid": expected_post_thaw_uuid,
                    "actual_uuid": existing_uuid,
                    "device": sanitize_action_field(existing.to_dict()),
                },
            )
        if existing.home:
            if thaw_fallback and expected_post_thaw_uuid is None:
                boot_transition["did_transition"] = False
                boot_transition["rollback_unauthorized"] = True
                boot_transition.pop("udid", None)
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=clean_name,
                    detail=(
                        f"Refusing to adopt running x86sim device {clean_name!r} after "
                        "zero-resume thaw without a verified expected UUID; inspect freeze "
                        "recovery state first."
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "action": "already_running",
                        "lifecycle_transition": "identity_mismatch",
                        "prior_state": "running",
                        "partial_boot": False,
                        "identity_mismatch": True,
                        "rollback_unauthorized": True,
                        "manual_recovery_required": True,
                        "device": sanitize_action_field(existing.to_dict()),
                    },
                )
            confirmed_existing = existing
            confirmed_uuid = existing_uuid
            with self._turbo_freeze_lock():
                recheck_frozen = self._list_frozen_records_for_boot()
                recheck_rec, recheck_conflict = self._select_name_freeze_for_boot(
                    clean_name=clean_name,
                    frozen_records=recheck_frozen,
                    started=started,
                    boot_transition=boot_transition,
                )
                if recheck_conflict is not None:
                    return recheck_conflict
                if recheck_rec is not None or (
                    existing_uuid is not None
                    and any(
                        _extract_x86sim_uuid(r.device_uuid) == existing_uuid for r in recheck_frozen
                    )
                ):
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=clean_name,
                        detail=(
                            f"Refusing to report x86sim device {clean_name!r} as ready: a freeze "
                            "record appeared concurrently; inspect 'simbox turbo frozen' first."
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "action": "freeze_conflict",
                            "lifecycle_transition": "noop",
                            "prior_state": "frozen",
                            "partial_boot": False,
                        },
                    )
                if (
                    observed_guard_token is not None
                    or thaw_fallback
                    or expected_post_thaw_uuid is not None
                    or expected_device_path_guard is not None
                ):
                    fresh_dev, fresh_uuid, fresh_fail = self._recheck_already_running_ready_locked(
                        client=client,
                        clean_name=clean_name,
                        expected_ready_uuid=expected_post_thaw_uuid or existing_uuid,
                        expected_device_path=expected_device_path_guard or expected_device_path,
                        frozen_records=recheck_frozen,
                        started=started,
                        boot_transition=boot_transition,
                    )
                    if fresh_fail is not None:
                        return fresh_fail
                    if fresh_dev is not None:
                        confirmed_existing = fresh_dev
                        if fresh_uuid is not None:
                            confirmed_uuid = fresh_uuid
                self._clear_fallback_refusal_guard(
                    clean_name, observed_guard_token=observed_guard_token
                )
            already_data: dict[str, Any] = {
                "action": "already_running",
                "lifecycle_transition": "already_running",
                "prior_state": "running",
                "partial_boot": False,
                "device": sanitize_action_field(confirmed_existing.to_dict()),
            }
            if confirmed_uuid is not None:
                already_data["udid"] = confirmed_uuid
                already_data["device_uuid"] = confirmed_uuid
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=f"x86sim device {clean_name!r} is already running",
                duration_ms=self._duration_ms(started),
                data=already_data,
            )
        expected_settle_uuid = (
            authorized_fallback_uuid
            if thaw_fallback
            else (expected_post_thaw_uuid or existing_uuid)
        )
        bound_start = self._bind_start(
            client,
            clean_name,
            expected_settle_uuid,
            expected_device_path=expected_device_path,
            thaw_fallback=thaw_fallback,
        )
        if bound_start is None:
            return self._refuse_non_exclusive_fallback_start(
                clean_name=clean_name,
                expected_uuid=expected_settle_uuid,
                comparison_uuid=expected_post_thaw_uuid,
                prior_state="running",
                existing=existing,
                thaw_fallback_payload=thaw_fallback_payload,
                started=started,
                boot_transition=boot_transition,
                observed_guard_token=observed_guard_token,
            )
        start_device, used_exclusive_start = bound_start
        boot_res = start_device()
        ready = _normalize_x86sim_state(boot_res.state) == "running" and bool(boot_res.reached_home)
        if ready and (expected_settle_uuid is not None or expected_device_path is not None):
            _post_settle_uuid, mismatch_res = self._verify_post_start_identity(
                client=client,
                clean_name=clean_name,
                expected_start_uuid=expected_settle_uuid,
                expected_device_path=expected_device_path,
                used_exclusive_start=used_exclusive_start,
                prior_state="running",
                boot_res=boot_res,
                thaw_fallback_payload=thaw_fallback_payload,
                started=started,
                boot_transition=boot_transition,
            )
            if mismatch_res is not None:
                return mismatch_res
        if ready:
            self._clear_fallback_refusal_guard(
                clean_name, observed_guard_token=observed_guard_token
            )
        settle_data: dict[str, Any] = {
            "action": "already_running",
            "lifecycle_transition": "already_running",
            "prior_state": "running",
            "partial_boot": False,
            "boot": sanitize_action_field(boot_res.to_dict()),
        }
        if ready and expected_settle_uuid is not None:
            settle_data["udid"] = expected_settle_uuid
            settle_data["device_uuid"] = expected_settle_uuid
        if thaw_fallback_payload is not None:
            settle_data["thaw_fallback"] = True
            settle_data["thaw"] = thaw_fallback_payload
        return DriverActionResult(
            ok=ready,
            backend=self.backend,
            node_id=self._node_id,
            action="boot-device",
            device=clean_name,
            detail=(
                f"x86sim device {clean_name!r} settled (state={boot_res.state})"
                if ready
                else (
                    f"Pre-existing running x86sim device {clean_name!r} did not reach "
                    f"ready home state (state={boot_res.state}, "
                    f"reached_home={boot_res.reached_home})"
                )
            ),
            duration_ms=self._duration_ms(started),
            data=settle_data,
        )

    def _finalize_post_thaw_ready_boot(
        self,
        *,
        client: Any,
        clean_name: str,
        post_dev: Any,
        frozen_records: tuple[FrozenDeviceRecord, ...],
        by_name_rec: FrozenDeviceRecord,
        expected_post_thaw_uuid: str | None,
        expected_device_path: Path | None = None,
        verified_boot_uuid: str | None,
        active_guard_token: str | None,
        thaw_res: Any,
        started: float,
        boot_transition: dict[str, Any],
    ) -> DriverActionResult:
        """Confirm final post-thaw clearance, ownership, and readiness under `.freeze.lock`."""
        post_uuid = verified_boot_uuid or expected_post_thaw_uuid
        post_path = _device_path(post_dev)
        required_path = expected_device_path if expected_device_path is not None else post_path
        final_dev: Any = None
        recheck_identity_failed = (
            expected_device_path is not None and post_path != expected_device_path
        )
        recheck_unready_reasons: list[str] = []
        recheck_final_state = "absent"
        with self._turbo_freeze_lock():
            post_remaining = self._remaining_freezes_after_thaw(frozen_records, by_name_rec)
            still_frozen = next(
                (
                    rec
                    for rec in post_remaining
                    if rec.device == clean_name
                    or (
                        post_uuid is not None and _extract_x86sim_uuid(rec.device_uuid) == post_uuid
                    )
                ),
                None,
            )
            if still_frozen is None and not recheck_identity_failed:
                recheck_devices = list(client.list_devices())
                recheck_match_indices = [
                    i for i, d in enumerate(recheck_devices) if d.name == clean_name
                ]
                if len(recheck_match_indices) != 1:
                    recheck_identity_failed = True
                else:
                    cand_idx = recheck_match_indices[0]
                    cand_dev = recheck_devices[cand_idx]
                    cand_path = _device_path(cand_dev)
                    if isinstance(client, NativeSimulatorClient):
                        cand_id_status, cand_uuid = inspect_x86sim_device_identity(cand_dev)
                        native_env_bad = cand_id_status == "invalid"
                    else:
                        cand_uuid = _device_uuid(cand_dev)
                        native_env_bad = False
                    cand_state = _normalize_x86sim_state(cand_dev.state)
                    uuid_mismatch = (
                        expected_post_thaw_uuid is not None and cand_uuid != expected_post_thaw_uuid
                    )
                    uuid_dup = cand_uuid is not None and (
                        1
                        + sum(
                            1
                            for i, d in enumerate(recheck_devices)
                            if i != cand_idx and _row_claims_uuid(d, cand_uuid)
                        )
                        != 1
                    )
                    path_bad = required_path is not None and (
                        cand_path != required_path
                        or (
                            (1 if cand_path == required_path else 0)
                            + sum(
                                1
                                for i, d in enumerate(recheck_devices)
                                if i != cand_idx and _device_path(d) == required_path
                            )
                        )
                        != 1
                    )
                    if uuid_mismatch or uuid_dup or path_bad or native_env_bad:
                        recheck_identity_failed = True
                    else:
                        final_dev = cand_dev
                        recheck_final_state = cand_state
                        if cand_state != "running":
                            recheck_unready_reasons.append(f"state={cand_dev.state}")
                        if cand_dev.hung:
                            recheck_unready_reasons.append("hung=True")
                        if not cand_dev.home:
                            recheck_unready_reasons.append("home=False")
                        if not recheck_unready_reasons:
                            self._clear_fallback_refusal_guard(
                                clean_name,
                                observed_guard_token=active_guard_token,
                            )
        if still_frozen is None and recheck_identity_failed:
            boot_transition["did_transition"] = False
            boot_transition["rollback_unauthorized"] = True
            boot_transition.pop("udid", None)
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=(
                    f"Thawed x86sim device {clean_name!r}, but final live "
                    "inventory did not confirm unique consistent ownership."
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "action": "thawed",
                    "lifecycle_transition": "identity_mismatch",
                    "prior_state": "frozen",
                    "partial_boot": False,
                    "identity_mismatch": True,
                    "rollback_unauthorized": True,
                    "expected_uuid": expected_post_thaw_uuid,
                    "thaw": sanitize_action_field(thaw_res),
                },
            )
        if still_frozen is None and recheck_unready_reasons:
            reason_desc = ", ".join(recheck_unready_reasons)
            has_verified_rollback = (
                recheck_final_state == "running" and verified_boot_uuid is not None
            )
            if not has_verified_rollback:
                boot_transition["did_transition"] = False
                boot_transition.pop("udid", None)
            recheck_unready_data: dict[str, Any] = {
                "action": "thawed",
                "lifecycle_transition": (
                    "partial_boot" if has_verified_rollback else "identity_unverified"
                ),
                "prior_state": "frozen",
                "partial_boot": has_verified_rollback,
                "thaw": sanitize_action_field(thaw_res),
                "device": sanitize_action_field(final_dev.to_dict()),
            }
            if has_verified_rollback and verified_boot_uuid is not None:
                recheck_unready_data["udid"] = verified_boot_uuid
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=(
                    f"Thawed x86sim device {clean_name!r} failed final post-thaw "
                    f"readiness verification ({reason_desc})"
                ),
                duration_ms=self._duration_ms(started),
                data=recheck_unready_data,
            )
        if still_frozen is not None:
            has_verified_rollback = verified_boot_uuid is not None
            if not has_verified_rollback:
                boot_transition["did_transition"] = False
                boot_transition.pop("udid", None)
            still_data: dict[str, Any] = {
                "action": "thawed",
                "lifecycle_transition": (
                    "partial_boot" if has_verified_rollback else "identity_unverified"
                ),
                "prior_state": "frozen",
                "partial_boot": has_verified_rollback,
                "freeze_record": still_frozen.device,
                "device_uuid": verified_boot_uuid,
                "thaw": sanitize_action_field(thaw_res),
                "device": sanitize_action_field(post_dev.to_dict()),
            }
            if verified_boot_uuid is not None:
                still_data["udid"] = verified_boot_uuid
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=(
                    f"Thawed x86sim device {clean_name!r}, but freeze record "
                    f"{still_frozen.device!r} still claims UUID {post_uuid}; "
                    "resolve remaining freeze records first."
                ),
                duration_ms=self._duration_ms(started),
                data=still_data,
            )
        confirmed_dev = final_dev if final_dev is not None else post_dev
        thawed_data: dict[str, Any] = {
            "action": "thawed",
            "lifecycle_transition": "thawed",
            "prior_state": "frozen",
            "partial_boot": False,
            "thaw": sanitize_action_field(thaw_res),
            "device": sanitize_action_field(confirmed_dev.to_dict()),
        }
        if verified_boot_uuid is not None:
            thawed_data["udid"] = verified_boot_uuid
        else:
            # F2: Unbound legacy thaw cannot prove which simulator resumed;
            # keep transition metadata and return payload aligned so topology
            # rollback will never stop an unrelated simulator holding clean_name.
            boot_transition["did_transition"] = False
            boot_transition["rollback_unauthorized"] = True
            boot_transition.pop("udid", None)
            thawed_data["rollback_unauthorized"] = True
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="boot-device",
            device=clean_name,
            detail=f"Thawed frozen x86sim device {clean_name!r}",
            duration_ms=self._duration_ms(started),
            data=thawed_data,
        )

    def _check_caller_expected_target(
        self,
        *,
        client: Any,
        clean_name: str,
        clean_expected_uuid: str | None,
        clean_expected_path: Path | None,
        has_expected_path: bool,
        existing: Any,
        devices: Sequence[Any],
        prior_state: str,
        started: float,
        boot_transition: dict[str, Any],
    ) -> DriverActionResult | None:
        """Require live target ownership to match caller UUID and/or folder before start."""
        if has_expected_path and clean_expected_path is None:
            boot_transition["did_transition"] = False
            boot_transition["rollback_unauthorized"] = True
            boot_transition.pop("udid", None)
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=(
                    f"Refusing to boot x86sim device {clean_name!r}: expected device folder "
                    "is missing or invalid."
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "action": "identity_mismatch",
                    "lifecycle_transition": "identity_mismatch",
                    "prior_state": prior_state,
                    "partial_boot": False,
                    "identity_mismatch": True,
                    "rollback_unauthorized": True,
                    "expected_uuid": clean_expected_uuid,
                },
            )
        if existing is None:
            boot_transition["did_transition"] = False
            boot_transition["rollback_unauthorized"] = True
            boot_transition.pop("udid", None)
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=(
                    f"Refusing to boot x86sim device {clean_name!r}: expected target "
                    f"({clean_expected_uuid or clean_expected_path}), but no matching live "
                    "simulator was found."
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "action": "identity_mismatch",
                    "lifecycle_transition": "identity_mismatch",
                    "prior_state": prior_state,
                    "partial_boot": False,
                    "identity_mismatch": True,
                    "rollback_unauthorized": True,
                    "expected_uuid": clean_expected_uuid,
                    "actual_uuid": None,
                },
            )
        actual_path: Path | None
        if isinstance(client, NativeSimulatorClient):
            actual_path, actual_uuid = self._validate_native_folder_before_start(
                existing, clean_name, context="bound"
            )
        else:
            actual_path = _device_path(existing)
            actual_uuid = _device_uuid(existing)
        existing_indices = [i for i, d in enumerate(devices) if d.name == clean_name]
        existing_idx = existing_indices[0] if len(existing_indices) == 1 else None
        uuid_mismatch = clean_expected_uuid is not None and (
            actual_uuid != clean_expected_uuid
            or (
                (1 if actual_uuid == clean_expected_uuid else 0)
                + sum(
                    1
                    for i, d in enumerate(devices)
                    if i != existing_idx and _row_claims_uuid(d, clean_expected_uuid)
                )
            )
            != 1
        )
        path_mismatch = clean_expected_path is not None and (
            actual_path != clean_expected_path
            or (
                (1 if actual_path == clean_expected_path else 0)
                + sum(
                    1
                    for i, d in enumerate(devices)
                    if i != existing_idx and _device_path(d) == clean_expected_path
                )
            )
            != 1
        )
        if uuid_mismatch or path_mismatch:
            boot_transition["did_transition"] = False
            boot_transition["rollback_unauthorized"] = True
            boot_transition.pop("udid", None)
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=(
                    f"Refusing to boot x86sim device {clean_name!r}: live inventory resolved "
                    f"to UUID {actual_uuid!r} / path {str(actual_path) if actual_path else None!r} "
                    f"(expected UUID {clean_expected_uuid!r} / path "
                    f"{str(clean_expected_path) if clean_expected_path else None!r})."
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "action": "identity_mismatch",
                    "lifecycle_transition": "identity_mismatch",
                    "prior_state": prior_state,
                    "partial_boot": False,
                    "identity_mismatch": True,
                    "rollback_unauthorized": True,
                    "expected_uuid": clean_expected_uuid,
                    "actual_uuid": actual_uuid,
                    "device": sanitize_action_field(existing.to_dict()),
                },
            )
        return None

    def _validate_boot_inputs(
        self,
        device_name: str,
        *,
        preset: str | None,
        dry_run: bool,
        expected_uuid: str | None,
        expected_device_path: Path | str | None,
    ) -> tuple[str, str | None, str | None, bool, Path | None]:
        """Validate ``boot_device`` arguments and return normalized targets."""
        clean_name = validate_driver_device_name(device_name)
        clean_preset = validate_driver_preset(preset) if preset is not None else None
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        clean_expected_uuid: str | None = None
        if expected_uuid is not None:
            clean_expected_uuid = _extract_x86sim_uuid(expected_uuid)
            if clean_expected_uuid is None:
                raise FabricError(
                    f"Invalid expected_uuid for x86sim device {clean_name!r}: {expected_uuid!r}"
                )
        has_expected_path = expected_device_path is not None
        clean_expected_path: Path | None = None
        if expected_device_path is not None:
            if not isinstance(expected_device_path, (str, Path)):
                raise FabricError(
                    f"Invalid expected_device_path for x86sim device {clean_name!r}: "
                    f"{type(expected_device_path).__name__}"
                )
            clean_expected_path = validate_x86sim_device_path(expected_device_path)
        return (
            clean_name,
            clean_preset,
            clean_expected_uuid,
            has_expected_path,
            clean_expected_path,
        )

    def _inspect_live_boot_candidates(
        self,
        *,
        devices: Sequence[Any],
        clean_name: str,
        expected_post_thaw_uuid: str | None,
        started: float,
        boot_transition: dict[str, Any],
    ) -> tuple[Any, DriverActionResult | None]:
        """Select a unique candidate device for ``clean_name`` or refuse ambiguous inventory."""
        name_match_indices = [i for i, d in enumerate(devices) if d.name == clean_name]
        candidate_idx = name_match_indices[0] if len(name_match_indices) == 1 else None
        candidate_dev = devices[candidate_idx] if candidate_idx is not None else None
        row_uuids = [_device_uuid(d) for d in devices]
        row_paths = [_device_path(d) for d in devices]
        candidate_uuid = row_uuids[candidate_idx] if candidate_idx is not None else None
        candidate_path = row_paths[candidate_idx] if candidate_idx is not None else None
        expected_uuid_matches = (
            [
                d
                for i, d in enumerate(devices)
                if row_uuids[i] == expected_post_thaw_uuid
                or (i != candidate_idx and _row_claims_uuid(d, expected_post_thaw_uuid))
            ]
            if expected_post_thaw_uuid is not None
            else []
        )
        candidate_uuid_dup = candidate_uuid is not None and any(
            i != candidate_idx
            and (row_uuids[i] == candidate_uuid or _row_claims_uuid(d, candidate_uuid))
            for i, d in enumerate(devices)
        )
        candidate_path_dup = candidate_path is not None and (
            1
            + sum(1 for i, p in enumerate(row_paths) if i != candidate_idx and p == candidate_path)
            > 1
        )
        if (
            len(name_match_indices) > 1
            or len(expected_uuid_matches) > 1
            or candidate_uuid_dup
            or candidate_path_dup
        ):
            boot_transition["did_transition"] = False
            boot_transition["rollback_unauthorized"] = True
            boot_transition.pop("udid", None)
            return (
                None,
                DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=clean_name,
                    detail=(
                        f"Refusing to boot x86sim device {clean_name!r}: ambiguous live "
                        "inventory (duplicate display-name, UUID, or device-path entries)."
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "action": "ambiguous_inventory",
                        "lifecycle_transition": "identity_mismatch",
                        "prior_state": "unknown",
                        "partial_boot": False,
                        "identity_mismatch": True,
                        "ambiguous_inventory": True,
                        "rollback_unauthorized": True,
                    },
                ),
            )
        return candidate_dev, None

    def _preflight_freeze_and_guard_for_boot(
        self,
        *,
        clean_name: str,
        started: float,
        boot_transition: dict[str, Any],
    ) -> tuple[
        tuple[FrozenDeviceRecord, ...],
        FrozenDeviceRecord | None,
        bool,
        str | None,
        str | None,
        str | None,
        DriverActionResult | None,
    ]:
        """Inspect Turbo freeze metadata and refusal guard atomically under ``.freeze.lock``."""
        with self._turbo_freeze_lock():
            if (
                self._turbo_client_override is None
                or isinstance(self._turbo_client_override, NativeTurboClient)
            ) and has_unreadable_thaw_intent_dir(self.paths.native_freeze_dir):
                boot_transition["prior_state"] = "unknown"
                boot_transition["did_transition"] = False
                return (
                    (),
                    None,
                    False,
                    None,
                    None,
                    None,
                    DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=clean_name,
                        detail=(
                            f"Refusing to boot x86sim device {clean_name!r}: fallback thaw-intent "
                            "directory is unreadable; inspect freeze recovery state first."
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "action": "freeze_conflict",
                            "lifecycle_transition": "noop",
                            "prior_state": "unknown",
                            "partial_boot": False,
                            "manual_recovery_required": True,
                        },
                    ),
                )
            frozen_records = self._list_frozen_records_for_boot()
            by_name_rec, select_conflict_res = self._select_name_freeze_for_boot(
                clean_name=clean_name,
                frozen_records=frozen_records,
                started=started,
                boot_transition=boot_transition,
            )
            if select_conflict_res is not None:
                return frozen_records, None, False, None, None, None, select_conflict_res
            if by_name_rec is not None:
                return frozen_records, by_name_rec, False, None, None, None, None
            (
                prior_fallback_refused,
                guard_damaged,
                expected_post_thaw_uuid,
                guard_start_auth,
                active_guard_token,
            ) = self._inspect_fallback_refusal_guard(clean_name)
            if guard_damaged or (prior_fallback_refused and expected_post_thaw_uuid is None):
                boot_transition["prior_state"] = "unknown"
                boot_transition["did_transition"] = False
                boot_transition["rollback_unauthorized"] = True
                return (
                    frozen_records,
                    None,
                    prior_fallback_refused,
                    None,
                    None,
                    None,
                    DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=clean_name,
                        detail=(
                            f"Refusing to boot x86sim device {clean_name!r}: fallback refusal "
                            "guard is unreadable, corrupt, or lacks verified UUID identity; "
                            "inspect freeze recovery state first."
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "action": "freeze_conflict",
                            "lifecycle_transition": "noop",
                            "prior_state": "unknown",
                            "partial_boot": False,
                            "manual_recovery_required": True,
                            "rollback_unauthorized": True,
                        },
                    ),
                )
            authorized_fallback_uuid = expected_post_thaw_uuid if guard_start_auth else None
            return (
                frozen_records,
                None,
                prior_fallback_refused,
                expected_post_thaw_uuid,
                authorized_fallback_uuid,
                active_guard_token,
                None,
            )

    def _validate_frozen_boot_target(
        self,
        *,
        clean_name: str,
        cached_devices: list[Any] | None,
        expected_thaw_uuid: str | None,
        expected_post_thaw_uuid: str | None,
        clean_expected_uuid: str | None,
        has_expected_path: bool,
        clean_expected_path: Path | None,
        started: float,
        boot_transition: dict[str, Any],
    ) -> tuple[str | None, DriverActionResult | None]:
        """Validate caller path/UUID pins against the freeze record itself and live inventory."""
        if (clean_expected_uuid is not None or has_expected_path) and expected_thaw_uuid is None:
            boot_transition["did_transition"] = False
            boot_transition["rollback_unauthorized"] = True
            return (
                expected_post_thaw_uuid,
                DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=clean_name,
                    detail=(
                        f"Refusing pinned thaw of x86sim device {clean_name!r}: freeze record "
                        "lacks verified device_uuid binding; inspect 'simbox turbo frozen' and "
                        "recover manually."
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "action": "identity_mismatch",
                        "lifecycle_transition": "identity_mismatch",
                        "prior_state": "frozen",
                        "partial_boot": False,
                        "identity_mismatch": True,
                        "rollback_unauthorized": True,
                        "manual_recovery_required": True,
                        "expected_uuid": clean_expected_uuid,
                        "expected_device_path": (
                            str(clean_expected_path) if clean_expected_path else None
                        ),
                    },
                ),
            )
        if has_expected_path:
            frozen_devices = cached_devices or ()
            frozen_name_indices = [i for i, d in enumerate(frozen_devices) if d.name == clean_name]
            frozen_live_dev = (
                frozen_devices[frozen_name_indices[0]] if len(frozen_name_indices) == 1 else None
            )
            frozen_live_path = (
                _device_path(frozen_live_dev) if frozen_live_dev is not None else None
            )
            frozen_live_uuid = (
                _device_uuid(frozen_live_dev) if frozen_live_dev is not None else None
            )
            frozen_path_ok = (
                clean_expected_path is not None
                and frozen_live_dev is not None
                and frozen_live_path == clean_expected_path
                and (expected_thaw_uuid is None or frozen_live_uuid == expected_thaw_uuid)
                and (
                    1
                    + sum(
                        1
                        for i, d in enumerate(frozen_devices)
                        if i != frozen_name_indices[0] and _device_path(d) == clean_expected_path
                    )
                )
                == 1
            )
            if not frozen_path_ok:
                boot_transition["did_transition"] = False
                boot_transition["rollback_unauthorized"] = True
                actual_path_str = str(frozen_live_path) if frozen_live_path else None
                expected_path_str = str(clean_expected_path) if clean_expected_path else None
                return (
                    expected_post_thaw_uuid,
                    DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=clean_name,
                        detail=(
                            f"Refusing to thaw x86sim device {clean_name!r}: live device path "
                            f"{actual_path_str!r} disagrees with requested path "
                            f"{expected_path_str!r}."
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "action": "identity_mismatch",
                            "lifecycle_transition": "identity_mismatch",
                            "prior_state": "frozen",
                            "partial_boot": False,
                            "identity_mismatch": True,
                            "rollback_unauthorized": True,
                            "expected_device_path": expected_path_str,
                            "actual_device_path": actual_path_str,
                        },
                    ),
                )
        if clean_expected_uuid is not None:
            if (
                expected_post_thaw_uuid is not None
                and expected_post_thaw_uuid != clean_expected_uuid
            ):
                boot_transition["did_transition"] = False
                boot_transition["rollback_unauthorized"] = True
                return (
                    expected_post_thaw_uuid,
                    DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=clean_name,
                        detail=(
                            f"Refusing to thaw x86sim device {clean_name!r}: freeze target "
                            f"UUID {expected_post_thaw_uuid!r} disagrees with requested "
                            f"UUID {clean_expected_uuid!r}."
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "action": "identity_mismatch",
                            "lifecycle_transition": "identity_mismatch",
                            "prior_state": "frozen",
                            "partial_boot": False,
                            "identity_mismatch": True,
                            "rollback_unauthorized": True,
                            "expected_uuid": clean_expected_uuid,
                            "actual_uuid": expected_post_thaw_uuid,
                        },
                    ),
                )
            if expected_post_thaw_uuid is None:
                expected_post_thaw_uuid = clean_expected_uuid
        return expected_post_thaw_uuid, None

    def boot_device(
        self,
        device_name: str,
        *,
        preset: str | None = None,
        dry_run: bool = False,
        expected_uuid: str | None = None,
        expected_device_path: Path | str | None = None,
    ) -> DriverActionResult:
        boot_op_id = f"x86sim-boot-{secrets.token_hex(12)}"
        boot_transition: dict[str, Any] = {
            "op_id": boot_op_id,
            "device": device_name,
            "prior_state": "unknown",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }
        self.last_boot_transition = boot_transition
        try:
            (
                clean_name,
                clean_preset,
                clean_expected_uuid,
                has_expected_path,
                clean_expected_path,
            ) = self._validate_boot_inputs(
                device_name,
                preset=preset,
                dry_run=dry_run,
                expected_uuid=expected_uuid,
                expected_device_path=expected_device_path,
            )
            boot_transition["device"] = clean_name
            started = time.monotonic()
            if dry_run:
                self.last_boot_transition = None
                return DriverActionResult(
                    ok=True,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=clean_name,
                    detail=f"Dry-run: would boot x86sim device {clean_name!r}",
                    duration_ms=self._duration_ms(started),
                    data={
                        "dry_run": True,
                        "preset": clean_preset,
                        "lifecycle_transition": "noop",
                        "prior_state": "unknown",
                    },
                )
            self._store_boot_transition(boot_op_id, boot_transition)
            res = self._boot_device_impl(
                clean_name=clean_name,
                clean_preset=clean_preset,
                clean_expected_uuid=clean_expected_uuid,
                has_expected_path=has_expected_path,
                clean_expected_path=clean_expected_path,
                started=started,
                boot_transition=boot_transition,
            )
            return self._finalize_boot_result(
                res, boot_op_id=boot_op_id, boot_transition=boot_transition
            )
        except BaseException as exc:
            snapshot = self._store_boot_transition(boot_op_id, boot_transition)
            with contextlib.suppress(AttributeError, TypeError):
                exc.boot_op_id = boot_op_id  # type: ignore[attr-defined]
                exc.boot_transition = snapshot  # type: ignore[attr-defined]
            raise

    def _boot_device_impl(
        self,
        *,
        clean_name: str,
        clean_preset: str | None,
        clean_expected_uuid: str | None,
        has_expected_path: bool,
        clean_expected_path: Path | None,
        started: float,
        boot_transition: dict[str, Any],
    ) -> DriverActionResult:

        prior_state = "unknown"
        created_here = False
        did_transition = False
        by_name_rec: FrozenDeviceRecord | None = None
        verified_boot_uuid: str | None = None
        thaw_fallback_payload: Any = None
        try:
            client = self._get_client()
            cached_devices: list[Any] | None = None
            (
                frozen_records,
                by_name_rec,
                prior_fallback_refused,
                expected_post_thaw_uuid,
                authorized_fallback_uuid,
                active_guard_token,
                preflight_res,
            ) = self._preflight_freeze_and_guard_for_boot(
                clean_name=clean_name,
                started=started,
                boot_transition=boot_transition,
            )
            if preflight_res is not None:
                return preflight_res

            if by_name_rec is not None:
                cached_devices, expected_thaw_uuid, conflict_res = (
                    self._check_freeze_before_boot_thaw(
                        clean_name=clean_name,
                        by_name_rec=by_name_rec,
                        frozen_records=frozen_records,
                        client=client,
                        started=started,
                        boot_transition=boot_transition,
                    )
                )
                if conflict_res is not None:
                    return conflict_res
                expected_post_thaw_uuid = self._resolve_expected_post_thaw_uuid(
                    cached_devices, clean_name, expected_thaw_uuid
                )
                expected_post_thaw_uuid, frozen_pin_mismatch = self._validate_frozen_boot_target(
                    clean_name=clean_name,
                    cached_devices=cached_devices,
                    expected_thaw_uuid=expected_thaw_uuid,
                    expected_post_thaw_uuid=expected_post_thaw_uuid,
                    clean_expected_uuid=clean_expected_uuid,
                    has_expected_path=has_expected_path,
                    clean_expected_path=clean_expected_path,
                    started=started,
                    boot_transition=boot_transition,
                )
                if frozen_pin_mismatch is not None:
                    return frozen_pin_mismatch
                authorized_fallback_uuid = expected_thaw_uuid
                prior_state = "frozen"
                boot_transition["prior_state"] = "frozen"
                turbo_client = self._get_turbo_client()
                thaw_kwargs = self._build_boot_thaw_kwargs(
                    turbo_client,
                    expected_thaw_uuid=expected_thaw_uuid,
                    expected_post_thaw_uuid=expected_post_thaw_uuid,
                    by_name_rec=by_name_rec,
                )
                # Establish durable fallback protection BEFORE thaw_device can retire the last
                # freeze record, revalidating the selected record under .freeze.lock so stale
                # publications never overwrite a newer guard and comparison constraints stay
                # separate from start authorization.
                active_guard_token = self._record_fallback_refusal_guard(
                    clean_name,
                    expected_post_thaw_uuid,
                    strict=True,
                    allow_exclusive_start=(authorized_fallback_uuid is not None),
                    require_freeze_record=by_name_rec,
                )
                try:
                    thaw_res = turbo_client.thaw_device(clean_name, **thaw_kwargs)
                    resumed = _thaw_result_indicates_live_resume(thaw_res)
                    if resumed and expected_thaw_uuid is not None:
                        verified_boot_uuid = expected_thaw_uuid
                        did_transition = True
                        boot_transition.update(did_transition=True, udid=verified_boot_uuid)
                except BaseException as thaw_exc:
                    if hasattr(thaw_exc, "thaw_left_running"):
                        raw_left_running = getattr(thaw_exc, "thaw_left_running", None)
                    else:
                        raw_left_running = getattr(turbo_client, "last_thaw_left_running", None)
                    left_running = raw_left_running if isinstance(raw_left_running, bool) else None
                    if left_running is False and active_guard_token is not None:
                        self._clear_fallback_refusal_guard(
                            clean_name,
                            observed_guard_token=active_guard_token,
                            require_freeze_record=by_name_rec,
                        )
                    if left_running is not False and expected_thaw_uuid is not None:
                        did_transition = True
                        boot_transition["did_transition"] = True
                        verified_boot_uuid = expected_thaw_uuid
                        boot_transition["udid"] = verified_boot_uuid
                    else:
                        did_transition = False
                        boot_transition["did_transition"] = False
                        verified_boot_uuid = None
                        boot_transition.pop("udid", None)
                    raise
                if resumed:
                    cached_devices = list(client.list_devices())
                    post_dev = next((d for d in cached_devices if d.name == clean_name), None)
                    post_state = (
                        _normalize_x86sim_state(post_dev.state)
                        if post_dev is not None
                        else "absent"
                    )
                    if expected_post_thaw_uuid is not None and post_dev is not None:
                        post_uuid = _device_uuid(post_dev)
                        if post_uuid != expected_post_thaw_uuid:
                            # Do not record name-based rollback ownership when the name now maps
                            # to a different UUID; otherwise rollback could stop the wrong device.
                            did_transition = False
                            boot_transition["did_transition"] = False
                            verified_boot_uuid = None
                            boot_transition.pop("udid", None)
                            return DriverActionResult(
                                ok=False,
                                backend=self.backend,
                                node_id=self._node_id,
                                action="boot-device",
                                device=clean_name,
                                detail=(
                                    f"Thawed x86sim device {clean_name!r} resolved to unexpected "
                                    f"UUID {post_uuid!r} (expected {expected_post_thaw_uuid!r})"
                                ),
                                duration_ms=self._duration_ms(started),
                                data={
                                    "action": "thawed",
                                    "lifecycle_transition": "identity_mismatch",
                                    "prior_state": "frozen",
                                    "partial_boot": False,
                                    "identity_mismatch": True,
                                    "expected_uuid": expected_post_thaw_uuid,
                                    "actual_uuid": post_uuid,
                                    "thaw": sanitize_action_field(thaw_res),
                                    "device": sanitize_action_field(post_dev.to_dict()),
                                },
                            )
                    if (
                        post_dev is not None
                        and post_state == "running"
                        and not post_dev.hung
                        and post_dev.home
                    ):
                        return self._finalize_post_thaw_ready_boot(
                            client=client,
                            clean_name=clean_name,
                            post_dev=post_dev,
                            frozen_records=frozen_records,
                            by_name_rec=by_name_rec,
                            expected_post_thaw_uuid=expected_post_thaw_uuid,
                            expected_device_path=clean_expected_path,
                            verified_boot_uuid=verified_boot_uuid,
                            active_guard_token=active_guard_token,
                            thaw_res=thaw_res,
                            started=started,
                            boot_transition=boot_transition,
                        )
                    if post_dev is not None and post_state == "running":
                        reasons: list[str] = []
                        if post_dev.hung:
                            reasons.append("hung=True")
                        if not post_dev.home:
                            reasons.append("home=False")
                        reason_desc = ", ".join(reasons) or "unready"
                        has_verified_rollback = verified_boot_uuid is not None
                        if not has_verified_rollback:
                            did_transition = False
                            boot_transition["did_transition"] = False
                            boot_transition.pop("udid", None)
                        unready_data: dict[str, Any] = {
                            "action": "thawed",
                            "lifecycle_transition": (
                                "partial_boot" if has_verified_rollback else "identity_unverified"
                            ),
                            "prior_state": "frozen",
                            "partial_boot": has_verified_rollback,
                            "thaw": sanitize_action_field(thaw_res),
                            "device": sanitize_action_field(post_dev.to_dict()),
                        }
                        if verified_boot_uuid is not None:
                            unready_data["udid"] = verified_boot_uuid
                        return DriverActionResult(
                            ok=False,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="boot-device",
                            device=clean_name,
                            detail=(
                                f"Thawed x86sim device {clean_name!r} failed post-thaw "
                                f"readiness verification ({reason_desc})"
                            ),
                            duration_ms=self._duration_ms(started),
                            data=unready_data,
                        )
                    did_transition = False
                    boot_transition["did_transition"] = False
                    verified_boot_uuid = None
                    boot_transition.pop("udid", None)
                else:
                    # CR R62 Inline #1: Discard pre-thaw inventory when thaw resumed no processes
                    # so fallback reads fresh live state instead of stale pre-thaw Running/home.
                    cached_devices = None
                # Freeze record was stale/retired, resumed zero processes, or device did not
                # come back running; fall back cleanly to a normal cold boot.
                thaw_fallback_payload = sanitize_action_field(thaw_res)

            devices = cached_devices if cached_devices is not None else list(client.list_devices())
            existing, ambig_res = self._inspect_live_boot_candidates(
                devices=devices,
                clean_name=clean_name,
                expected_post_thaw_uuid=expected_post_thaw_uuid,
                started=started,
                boot_transition=boot_transition,
            )
            if ambig_res is not None:
                did_transition = False
                verified_boot_uuid = None
                return ambig_res
            is_thaw_fallback = by_name_rec is not None or prior_fallback_refused
            remaining_frozen = (
                self._remaining_freezes_after_thaw(frozen_records, by_name_rec)
                if by_name_rec is not None
                else frozen_records
            )
            other_frozen_res = self._check_remaining_freezes(
                clean_name=clean_name,
                existing=existing,
                remaining_frozen=remaining_frozen,
                expected_uuid=expected_post_thaw_uuid,
                started=started,
                boot_transition=boot_transition,
            )
            if other_frozen_res is not None:
                return other_frozen_res
            prior_state = (
                _normalize_x86sim_state(existing.state) if existing is not None else "absent"
            )
            boot_transition["prior_state"] = prior_state
            if is_thaw_fallback and expected_post_thaw_uuid is not None:
                fallback_mismatch = self._check_post_thaw_fallback_identity(
                    clean_name=clean_name,
                    existing=existing,
                    expected_post_thaw_uuid=expected_post_thaw_uuid,
                    prior_state=prior_state,
                    thaw_fallback_payload=thaw_fallback_payload,
                    started=started,
                    boot_transition=boot_transition,
                )
                if fallback_mismatch is not None:
                    did_transition = False
                    verified_boot_uuid = None
                    return fallback_mismatch
            if clean_expected_uuid is not None or has_expected_path:
                caller_mismatch = self._check_caller_expected_target(
                    client=client,
                    clean_name=clean_name,
                    clean_expected_uuid=clean_expected_uuid,
                    clean_expected_path=clean_expected_path,
                    has_expected_path=has_expected_path,
                    existing=existing,
                    devices=devices,
                    prior_state=prior_state,
                    started=started,
                    boot_transition=boot_transition,
                )
                if caller_mismatch is not None:
                    did_transition = False
                    verified_boot_uuid = None
                    return caller_mismatch

            if existing is not None and prior_state == "running" and not existing.hung:
                return self._settle_running_device(
                    client=client,
                    clean_name=clean_name,
                    existing=existing,
                    thaw_fallback=is_thaw_fallback,
                    expected_post_thaw_uuid=expected_post_thaw_uuid or clean_expected_uuid,
                    authorized_fallback_uuid=authorized_fallback_uuid,
                    expected_device_path_guard=clean_expected_path,
                    observed_guard_token=active_guard_token,
                    thaw_fallback_payload=thaw_fallback_payload,
                    started=started,
                    boot_transition=boot_transition,
                )

            expected_start_uuid: str | None = None
            target_device_path: Path | None = None
            if existing is not None:
                if isinstance(client, NativeSimulatorClient):
                    target_device_path, validated_native_uuid = (
                        self._validate_native_folder_before_start(
                            existing, clean_name, context="existing"
                        )
                    )
                    if (
                        clean_expected_uuid is not None
                        and validated_native_uuid != clean_expected_uuid
                    ) or (
                        clean_expected_path is not None
                        and target_device_path != clean_expected_path
                    ):
                        did_transition = False
                        verified_boot_uuid = None
                        boot_transition["did_transition"] = False
                        boot_transition["rollback_unauthorized"] = True
                        boot_transition.pop("udid", None)
                        return DriverActionResult(
                            ok=False,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="boot-device",
                            device=clean_name,
                            detail=(
                                f"Refusing to start x86sim device {clean_name!r}: pre-start "
                                f"folder verification resolved UUID {validated_native_uuid!r} / "
                                f"path {str(target_device_path) if target_device_path else None!r} "
                                f"(expected UUID {clean_expected_uuid!r} / path "
                                f"{str(clean_expected_path) if clean_expected_path else None!r})."
                            ),
                            duration_ms=self._duration_ms(started),
                            data={
                                "action": "identity_mismatch",
                                "lifecycle_transition": "identity_mismatch",
                                "prior_state": prior_state,
                                "partial_boot": False,
                                "identity_mismatch": True,
                                "rollback_unauthorized": True,
                                "expected_uuid": clean_expected_uuid,
                                "actual_uuid": validated_native_uuid,
                                "device": sanitize_action_field(existing.to_dict()),
                            },
                        )
                    expected_start_uuid = (
                        authorized_fallback_uuid
                        if is_thaw_fallback
                        else (clean_expected_uuid or validated_native_uuid)
                    )
                    if expected_start_uuid is None:
                        boot_transition["rollback_unauthorized"] = True
                else:
                    observed_existing_uuid = _device_uuid(existing)
                    target_device_path = _device_path(existing)
                    if (
                        clean_expected_uuid is not None
                        and observed_existing_uuid != clean_expected_uuid
                    ) or (
                        clean_expected_path is not None
                        and target_device_path != clean_expected_path
                    ):
                        did_transition = False
                        verified_boot_uuid = None
                        boot_transition["did_transition"] = False
                        boot_transition["rollback_unauthorized"] = True
                        boot_transition.pop("udid", None)
                        return DriverActionResult(
                            ok=False,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="boot-device",
                            device=clean_name,
                            detail=(
                                f"Refusing to start x86sim device {clean_name!r}: pre-start "
                                f"target resolved UUID {observed_existing_uuid!r} / path "
                                f"{str(target_device_path) if target_device_path else None!r} "
                                f"(expected UUID {clean_expected_uuid!r} / path "
                                f"{str(clean_expected_path) if clean_expected_path else None!r})."
                            ),
                            duration_ms=self._duration_ms(started),
                            data={
                                "action": "identity_mismatch",
                                "lifecycle_transition": "identity_mismatch",
                                "prior_state": prior_state,
                                "partial_boot": False,
                                "identity_mismatch": True,
                                "rollback_unauthorized": True,
                                "expected_uuid": clean_expected_uuid,
                                "actual_uuid": observed_existing_uuid,
                                "device": sanitize_action_field(existing.to_dict()),
                            },
                        )
                    expected_start_uuid = (
                        authorized_fallback_uuid
                        if is_thaw_fallback
                        else (clean_expected_uuid or observed_existing_uuid)
                    )
                    if expected_start_uuid is None and target_device_path is not None:
                        boot_transition["rollback_unauthorized"] = True
            elif clean_preset is not None and not is_thaw_fallback:
                created, collision_res = self._create_device_locked(
                    client=client,
                    device_name=clean_name,
                    preset=clean_preset,
                    action="boot-device",
                    prior_state=prior_state,
                    started=started,
                    boot_transition=boot_transition,
                )
                if collision_res is not None:
                    return collision_res
                # x86sim device create prints the new folder path; bind directly instead of
                # reacquiring the newly created simulator by mutable display name.
                boot_transition["rollback_unauthorized"] = True
                if isinstance(client, NativeSimulatorClient):
                    target_device_path, expected_start_uuid = (
                        self._validate_native_folder_before_start(
                            created, clean_name, context="newly created"
                        )
                    )
                    if expected_start_uuid is not None:
                        verified_boot_uuid = expected_start_uuid
                        boot_transition["udid"] = verified_boot_uuid
                        boot_transition.pop("rollback_unauthorized", None)
                created_here = True
                if (
                    boot_transition.get("rollback_unauthorized") is not True
                    or verified_boot_uuid is not None
                ):
                    did_transition = True
                    boot_transition["did_transition"] = True
            else:
                expected_start_uuid = authorized_fallback_uuid if is_thaw_fallback else None
                target_device_path = None

            bound_start = self._bind_start(
                client,
                clean_name,
                expected_start_uuid,
                expected_device_path=target_device_path,
                thaw_fallback=is_thaw_fallback,
            )
            if bound_start is None:
                did_transition = False
                verified_boot_uuid = None
                return self._refuse_non_exclusive_fallback_start(
                    clean_name=clean_name,
                    expected_uuid=expected_start_uuid,
                    comparison_uuid=expected_post_thaw_uuid,
                    prior_state=prior_state,
                    existing=existing,
                    thaw_fallback_payload=thaw_fallback_payload,
                    started=started,
                    boot_transition=boot_transition,
                    observed_guard_token=active_guard_token,
                )
            start_device, used_exclusive_start = bound_start

            if prior_state in {"stopped", "absent", "frozen", "paused"}:
                did_transition = self._record_start_attempt(
                    boot_transition, expected_start_uuid, thaw_fallback=is_thaw_fallback
                )
                verified_boot_uuid = expected_start_uuid
            boot_res = start_device()
            ready = _normalize_x86sim_state(boot_res.state) == "running" and bool(
                boot_res.reached_home
            )
            if ready and (
                expected_start_uuid is not None or target_device_path is not None or created_here
            ):
                post_start_uuid, mismatch_res = self._verify_post_start_identity(
                    client=client,
                    clean_name=clean_name,
                    expected_start_uuid=expected_start_uuid,
                    expected_device_path=target_device_path,
                    used_exclusive_start=used_exclusive_start,
                    prior_state=prior_state,
                    boot_res=boot_res,
                    thaw_fallback_payload=thaw_fallback_payload,
                    started=started,
                    boot_transition=boot_transition,
                )
                if mismatch_res is not None:
                    did_transition = False
                    verified_boot_uuid = None
                    return mismatch_res
                if post_start_uuid is not None:
                    verified_boot_uuid = post_start_uuid
                    boot_transition["udid"] = verified_boot_uuid
                    boot_transition.pop("rollback_unauthorized", None)
                    did_transition = True
                    boot_transition["did_transition"] = True
            elif not ready and expected_start_uuid is None and target_device_path is not None:
                post_devices = list(client.list_devices())
                post_name_matches = [d for d in post_devices if d.name == clean_name]
                if (
                    len(post_name_matches) != 1
                    or _device_path(post_name_matches[0]) != target_device_path
                ):
                    did_transition = False
                    verified_boot_uuid = None
                    boot_transition["did_transition"] = False
                    boot_transition["rollback_unauthorized"] = True
                    boot_transition.pop("udid", None)
            if ready:
                self._clear_fallback_refusal_guard(
                    clean_name, observed_guard_token=active_guard_token
                )
            return self._build_boot_start_result(
                clean_name=clean_name,
                prior_state=prior_state,
                ready=ready,
                created_here=created_here,
                did_transition=did_transition,
                verified_boot_uuid=verified_boot_uuid,
                boot_res=boot_res,
                thaw_fallback_payload=thaw_fallback_payload,
                started=started,
                boot_transition=boot_transition,
            )
        except (SimboxError, OSError) as exc:
            return self._build_boot_error_result(
                exc=exc,
                clean_name=clean_name,
                prior_state=prior_state,
                did_transition=did_transition,
                created_here=created_here,
                by_name_rec=by_name_rec,
                verified_boot_uuid=verified_boot_uuid,
                started=started,
                boot_transition=boot_transition,
            )
        except BaseException:
            boot_transition["prior_state"] = prior_state
            if boot_transition.get("rollback_unauthorized") is True and verified_boot_uuid is None:
                boot_transition["did_transition"] = False
                boot_transition.pop("udid", None)
            else:
                boot_transition["did_transition"] = (
                    False if prior_state == "running" else bool(did_transition or created_here)
                )
                if verified_boot_uuid is not None and boot_transition["did_transition"]:
                    boot_transition["udid"] = verified_boot_uuid
                else:
                    boot_transition.pop("udid", None)
            raise

    def _check_post_thaw_fallback_identity(
        self,
        *,
        clean_name: str,
        existing: Any,
        expected_post_thaw_uuid: str,
        prior_state: str,
        thaw_fallback_payload: Any,
        started: float,
        boot_transition: dict[str, Any],
    ) -> DriverActionResult | None:
        """Refuse zero-resume fallback when the expected UUID is absent or replaced."""
        refreshed_uuid = _device_uuid(existing) if existing is not None else None
        if existing is not None and refreshed_uuid == expected_post_thaw_uuid:
            return None
        boot_transition["did_transition"] = False
        boot_transition["rollback_unauthorized"] = True
        boot_transition.pop("udid", None)
        mismatch_data: dict[str, Any] = {
            "action": "thawed",
            "lifecycle_transition": "identity_mismatch",
            "prior_state": prior_state,
            "partial_boot": False,
            "identity_mismatch": True,
            "rollback_unauthorized": True,
            "expected_uuid": expected_post_thaw_uuid,
            "actual_uuid": refreshed_uuid,
            "thaw_fallback": True,
        }
        if thaw_fallback_payload is not None:
            mismatch_data["thaw"] = thaw_fallback_payload
        if existing is not None:
            mismatch_data["device"] = sanitize_action_field(existing.to_dict())
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="boot-device",
            device=clean_name,
            detail=(
                f"Refusing post-thaw fallback boot for x86sim device {clean_name!r}: "
                f"refreshed inventory resolved to UUID {refreshed_uuid!r} "
                f"(expected {expected_post_thaw_uuid!r})"
            ),
            duration_ms=self._duration_ms(started),
            data=mismatch_data,
        )

    def _build_boot_start_result(
        self,
        *,
        clean_name: str,
        prior_state: str,
        ready: bool,
        created_here: bool,
        did_transition: bool,
        verified_boot_uuid: str | None,
        boot_res: Any,
        thaw_fallback_payload: Any,
        started: float,
        boot_transition: dict[str, Any],
    ) -> DriverActionResult:
        """Assemble the ``DriverActionResult`` and transition metadata after cold start."""
        if prior_state == "running":
            transition = "already_running"
            partial_boot = False
            ok = ready
            boot_transition["did_transition"] = False
        elif ready:
            transition = "created_and_started" if created_here else "started"
            partial_boot = False
            ok = True
            if boot_transition.get("rollback_unauthorized") is True and verified_boot_uuid is None:
                boot_transition["did_transition"] = False
                boot_transition.pop("udid", None)
            else:
                boot_transition["did_transition"] = True
                if verified_boot_uuid is not None:
                    boot_transition["udid"] = verified_boot_uuid
        elif did_transition or created_here:
            if boot_transition.get("rollback_unauthorized") is True and verified_boot_uuid is None:
                transition = "identity_unverified"
                partial_boot = False
                ok = False
                boot_transition["did_transition"] = False
                boot_transition.pop("udid", None)
            else:
                transition = "partial_boot"
                partial_boot = True
                ok = False
                boot_transition["did_transition"] = True
                if verified_boot_uuid is not None:
                    boot_transition["udid"] = verified_boot_uuid
        else:
            transition = "noop"
            partial_boot = False
            ok = False
            boot_transition["did_transition"] = False

        boot_data: dict[str, Any] = {
            "action": "already_running" if prior_state == "running" else "booted",
            "lifecycle_transition": transition,
            "prior_state": prior_state,
            "partial_boot": partial_boot,
            "boot": sanitize_action_field(boot_res.to_dict()),
        }
        if verified_boot_uuid is not None and (ok or partial_boot):
            boot_data["udid"] = verified_boot_uuid
            boot_data["device_uuid"] = verified_boot_uuid
        if boot_transition.get("rollback_unauthorized") is True and not verified_boot_uuid:
            boot_data["rollback_unauthorized"] = True
        if thaw_fallback_payload is not None:
            boot_data["thaw_fallback"] = True
            boot_data["thaw"] = thaw_fallback_payload

        if ok:
            detail = f"Booted x86sim device {clean_name!r} (state={boot_res.state})"
        elif partial_boot:
            detail = (
                f"x86sim device {clean_name!r} did not complete boot to home screen "
                f"(state={boot_res.state}, reached_home={boot_res.reached_home})"
            )
        else:
            detail = (
                f"x86sim device {clean_name!r} did not reach ready home state "
                f"(state={boot_res.state}, reached_home={boot_res.reached_home})"
            )

        return DriverActionResult(
            ok=ok,
            backend=self.backend,
            node_id=self._node_id,
            action="boot-device",
            device=clean_name,
            detail=detail,
            duration_ms=self._duration_ms(started),
            data=boot_data,
        )

    def _build_boot_error_result(
        self,
        *,
        exc: Exception,
        clean_name: str,
        prior_state: str,
        did_transition: bool,
        created_here: bool,
        by_name_rec: FrozenDeviceRecord | None,
        verified_boot_uuid: str | None,
        started: float,
        boot_transition: dict[str, Any],
    ) -> DriverActionResult:
        """Build a consistent error result and transition record for a failed ``boot_device``."""
        del by_name_rec
        if prior_state == "running":
            err_transition = "already_running"
            partial_boot = False
            boot_transition["did_transition"] = False
        elif did_transition or created_here:
            if boot_transition.get("rollback_unauthorized") is True and verified_boot_uuid is None:
                err_transition = "identity_unverified"
                partial_boot = False
                boot_transition["did_transition"] = False
            else:
                err_transition = "partial_boot"
                partial_boot = True
                boot_transition["did_transition"] = True
        else:
            err_transition = "noop"
            partial_boot = False
            boot_transition["did_transition"] = False
        boot_transition["prior_state"] = prior_state
        err_data: dict[str, Any] = {
            "error_type": type(exc).__name__,
            "lifecycle_transition": err_transition,
            "prior_state": prior_state,
            "partial_boot": partial_boot,
        }
        if partial_boot and verified_boot_uuid is not None:
            boot_transition["udid"] = verified_boot_uuid
            err_data["udid"] = verified_boot_uuid
            err_data["device_uuid"] = verified_boot_uuid
        else:
            boot_transition.pop("udid", None)
            if boot_transition.get("rollback_unauthorized") is True:
                err_data["rollback_unauthorized"] = True
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="boot-device",
            device=clean_name,
            detail=sanitize_detail(str(exc)),
            duration_ms=self._duration_ms(started),
            data=err_data,
        )

    def _verify_post_start_identity(
        self,
        *,
        client: Any,
        clean_name: str,
        expected_start_uuid: str | None,
        expected_device_path: Path | None = None,
        used_exclusive_start: bool,
        prior_state: str,
        boot_res: Any,
        thaw_fallback_payload: Any,
        started: float,
        boot_transition: dict[str, Any],
    ) -> tuple[str | None, DriverActionResult | None]:
        """Confirm post-start inventory matches expected identity, device path, and readiness."""
        post_devices = list(client.list_devices())
        name_matches = [d for d in post_devices if d.name == clean_name]
        post_by_name = name_matches[0] if len(name_matches) == 1 else None
        post_name_uuid = _device_uuid(post_by_name) if post_by_name is not None else None
        post_name_path = _device_path(post_by_name) if post_by_name is not None else None

        def _is_ready(dev: Any) -> bool:
            return (
                _normalize_x86sim_state(dev.state) == "running"
                and bool(dev.home)
                and not bool(dev.hung)
            )

        boot_res_uuid = _extract_x86sim_uuid(
            getattr(boot_res, "device_uuid", None) or getattr(boot_res, "udid", None)
        )
        boot_res_path_raw = getattr(boot_res, "device_path", None)
        boot_res_path_ok = (
            expected_device_path is None
            or not isinstance(boot_res_path_raw, str)
            or not boot_res_path_raw
            or boot_res_path_raw == str(expected_device_path)
        )
        expected_path_unique = expected_device_path is None or (
            sum(1 for d in post_devices if _device_path(d) == expected_device_path) == 1
        )

        if expected_start_uuid is None:
            path_matches = expected_device_path is None or (
                post_name_path == expected_device_path and expected_path_unique and boot_res_path_ok
            )
            boot_uuid_consistent = boot_res_uuid is None or post_name_uuid == boot_res_uuid
            post_env_valid = not (
                isinstance(client, NativeSimulatorClient)
                and post_by_name is not None
                and inspect_x86sim_device_udid_from_path(
                    post_by_name.path,
                    expected_id=(post_by_name.id if isinstance(post_by_name.id, str) else None),
                )[0]
                == "invalid"
            )
            if (
                post_by_name is not None
                and _is_ready(post_by_name)
                and path_matches
                and boot_uuid_consistent
                and post_env_valid
                and (
                    post_name_uuid is None
                    or not any(
                        _row_claims_uuid(d, post_name_uuid)
                        for d in post_devices
                        if d is not post_by_name
                    )
                )
            ):
                if boot_res_uuid is None:
                    # Path-only readiness succeeds without adopting a later inventory UUID or
                    # granting rollback ownership when no UUID was confirmed at readiness.
                    boot_transition["rollback_unauthorized"] = True
                    boot_transition["did_transition"] = False
                    boot_transition.pop("udid", None)
                    return None, None
                return post_name_uuid, None
        else:
            boot_evidence_ok = (
                boot_res_uuid is None or boot_res_uuid == expected_start_uuid
            ) and boot_res_path_ok
            expected_matches = [d for d in post_devices if _device_uuid(d) == expected_start_uuid]
            selected = expected_matches[0] if len(expected_matches) == 1 else None
            sibling_claims_expected = selected is not None and any(
                _row_claims_uuid(d, expected_start_uuid) for d in post_devices if d is not selected
            )
            expected_unique_ready = (
                selected is not None
                and not sibling_claims_expected
                and _is_ready(selected)
                and (
                    expected_device_path is None
                    or (_device_path(selected) == expected_device_path and expected_path_unique)
                )
            )
            name_taken_by_other = any(
                _device_uuid(d) != expected_start_uuid
                or (expected_device_path is not None and _device_path(d) != expected_device_path)
                for d in name_matches
            )
            # Only a true exclusive UUID start authorizes losing the display-name binding;
            # path-bound or name-bound native starts must preserve the live name binding too.
            rename_authorized = bool(used_exclusive_start)
            name_binding_ok = (not name_taken_by_other) and (
                rename_authorized or len(name_matches) == 1
            )
            if boot_evidence_ok and expected_unique_ready and name_binding_ok:
                return expected_start_uuid, None
        boot_transition["did_transition"] = False
        boot_transition["rollback_unauthorized"] = True
        boot_transition.pop("udid", None)
        mismatch_data: dict[str, Any] = {
            "action": "booted",
            "lifecycle_transition": "identity_mismatch",
            "prior_state": prior_state,
            "partial_boot": False,
            "identity_mismatch": True,
            "rollback_unauthorized": True,
            "expected_uuid": expected_start_uuid,
            "actual_uuid": post_name_uuid,
            "boot": sanitize_action_field(boot_res.to_dict()),
        }
        if thaw_fallback_payload is not None:
            mismatch_data["thaw_fallback"] = True
            mismatch_data["thaw"] = thaw_fallback_payload
        if post_by_name is not None:
            mismatch_data["device"] = sanitize_action_field(post_by_name.to_dict())
        return (
            None,
            DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=(
                    f"Started x86sim device {clean_name!r}, but post-start inventory resolved "
                    f"to UUID {post_name_uuid!r} (expected {expected_start_uuid!r})"
                ),
                duration_ms=self._duration_ms(started),
                data=mismatch_data,
            ),
        )

    def stop_device(
        self,
        device_name: str,
        *,
        dry_run: bool = False,
        by_uuid: bool | None = None,
        allow_ambiguous_cli: bool = True,
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        if by_uuid is not None and not isinstance(by_uuid, bool):
            raise FabricError(f"by_uuid must be a bool or None, got {type(by_uuid).__name__}")
        if not isinstance(allow_ambiguous_cli, bool):
            raise FabricError(
                f"allow_ambiguous_cli must be a bool, got {type(allow_ambiguous_cli).__name__}"
            )

        parsed_uuid = _extract_x86sim_uuid(clean_name)
        if by_uuid is True and parsed_uuid is None:
            raise FabricError(
                f"stop_device(..., by_uuid=True) requires a canonical UUID, got {clean_name!r}"
            )
        use_uuid = parsed_uuid is not None if by_uuid is None else by_uuid
        target_uuid = parsed_uuid if use_uuid else None

        started = time.monotonic()
        if dry_run:
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="stop-device",
                device=clean_name,
                detail=f"Dry-run: would stop x86sim device {clean_name!r}",
                duration_ms=self._duration_ms(started),
                data={
                    "dry_run": True,
                    "lifecycle_transition": "noop",
                    "prior_state": "unknown",
                    "selector_mode": "uuid" if use_uuid else "name",
                },
            )

        was_frozen = False if use_uuid else self._is_device_frozen(clean_name)
        prior_state = "frozen" if was_frozen else "unknown"
        try:
            client = self._get_client()
            stop_target = clean_name
            resolved_device_name: str | None = None
            resolved_uuid: str | None = target_uuid
            existing: Any = None
            with self._device_mutation_lock():
                exclusive_stop_fn = (
                    getattr(client, "stop_device_by_uuid", None)
                    if getattr(client, "supports_exclusive_uuid_stop", False) is True
                    else None
                )
                has_exclusive_uuid_stop = callable(exclusive_stop_fn)
                if target_uuid is not None:
                    inventory = list(client.list_devices())
                    matches = [d for d in inventory if _device_uuid(d) == target_uuid]
                    sibling_claims = (
                        [
                            d
                            for d in inventory
                            if d is not matches[0] and _row_claims_uuid(d, target_uuid)
                        ]
                        if len(matches) == 1
                        else []
                    )
                    if len(matches) > 1 or sibling_claims:
                        claim_count = len(matches) + len(sibling_claims)
                        return DriverActionResult(
                            ok=False,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="stop-device",
                            device=clean_name,
                            detail=(
                                f"Refusing to stop x86sim device UUID {target_uuid}: "
                                f"multiple devices matched ({claim_count})."
                            ),
                            duration_ms=self._duration_ms(started),
                            data={
                                "lifecycle_transition": "noop",
                                "prior_state": "unknown",
                                "udid": target_uuid,
                                "device_uuid": target_uuid,
                                "selector_mode": "uuid",
                            },
                        )
                    if not matches:
                        unresolved_claims = [
                            d for d in inventory if _row_claims_uuid(d, target_uuid)
                        ]
                        if unresolved_claims:
                            return DriverActionResult(
                                ok=False,
                                backend=self.backend,
                                node_id=self._node_id,
                                action="stop-device",
                                device=clean_name,
                                detail=(
                                    f"Refusing to stop x86sim device UUID {target_uuid}: "
                                    "an inventory row claims that UUID with unresolved or "
                                    "conflicting identity."
                                ),
                                duration_ms=self._duration_ms(started),
                                data={
                                    "lifecycle_transition": "noop",
                                    "prior_state": "unknown",
                                    "udid": target_uuid,
                                    "device_uuid": target_uuid,
                                    "selector_mode": "uuid",
                                    "identity_conflict": True,
                                    "dispatched": False,
                                },
                            )
                        return DriverActionResult(
                            ok=True,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="stop-device",
                            device=clean_name,
                            detail=(
                                f"x86sim device UUID {target_uuid} is not present in live inventory"
                            ),
                            duration_ms=self._duration_ms(started),
                            data={
                                "output": "",
                                "lifecycle_transition": "already_stopped",
                                "prior_state": "absent",
                                "udid": target_uuid,
                                "device_uuid": target_uuid,
                                "selector_mode": "uuid",
                            },
                        )
                    if not has_exclusive_uuid_stop:
                        name_collisions = [
                            d
                            for d in inventory
                            if _extract_x86sim_uuid(d.name) == target_uuid
                            and _device_uuid(d) != target_uuid
                        ]
                        if name_collisions:
                            return DriverActionResult(
                                ok=False,
                                backend=self.backend,
                                node_id=self._node_id,
                                action="stop-device",
                                device=clean_name,
                                detail=(
                                    f"Refusing to stop x86sim device UUID {target_uuid}: another "
                                    "simulator uses that UUID as its display name."
                                ),
                                duration_ms=self._duration_ms(started),
                                data={
                                    "lifecycle_transition": "noop",
                                    "prior_state": "unknown",
                                    "udid": target_uuid,
                                    "device_uuid": target_uuid,
                                    "selector_mode": "uuid",
                                },
                            )
                    existing = matches[0]
                    resolved_device_name = validate_driver_device_name(existing.name)
                    was_frozen = self._is_device_frozen(
                        resolved_device_name, expected_uuid=target_uuid
                    )
                    # Note: Upstream x86sim 0.12.6 CLI (`x86sim stop <arg>`) has no
                    # identity-exclusive --udid flag and resolves display names before UDIDs.
                    # Holding _device_mutation_lock() serializes simbox-managed create/stop
                    # operations against collisions; out-of-band external renames remain an
                    # upstream CLI boundary.
                    stop_target = target_uuid
                elif parsed_uuid is not None:
                    # F3b/F3d: Explicit display-name stop (`by_uuid=False`) for a UUID-shaped name.
                    # Unattended stops without verified UUID provenance must fail closed because
                    # a mutable UUID-shaped display name cannot distinguish a renamed holder from
                    # an unrelated simulator bearing that UUID.
                    if not allow_ambiguous_cli:
                        return DriverActionResult(
                            ok=False,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="stop-device",
                            device=clean_name,
                            detail=(
                                f"Refusing unattended automatic stop for UUID-shaped display "
                                f"name {clean_name!r} without verified UUID provenance; inspect "
                                "'simbox native list' and stop explicitly."
                            ),
                            duration_ms=self._duration_ms(started),
                            data={
                                "output": "",
                                "lifecycle_transition": "noop",
                                "prior_state": prior_state,
                                "selector_mode": "name",
                                "ambiguous_cli_selector": True,
                                "dispatched": False,
                                "manual_recovery_required": True,
                            },
                        )
                    inventory = list(client.list_devices())
                    name_matches = [d for d in inventory if d.name == clean_name]
                    if len(name_matches) > 1:
                        return DriverActionResult(
                            ok=False,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="stop-device",
                            device=clean_name,
                            detail=(
                                f"Refusing to stop x86sim device name {clean_name!r}: "
                                f"multiple devices matched ({len(name_matches)})."
                            ),
                            duration_ms=self._duration_ms(started),
                            data={
                                "lifecycle_transition": "noop",
                                "prior_state": "unknown",
                                "selector_mode": "name",
                            },
                        )
                    if not name_matches:
                        return DriverActionResult(
                            ok=True,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="stop-device",
                            device=clean_name,
                            detail=(
                                f"x86sim device name {clean_name!r} is not present in live "
                                "inventory"
                            ),
                            duration_ms=self._duration_ms(started),
                            data={
                                "output": "",
                                "lifecycle_transition": "already_stopped",
                                "prior_state": "absent",
                                "selector_mode": "name",
                            },
                        )
                    existing = name_matches[0]
                    resolved_device_name = clean_name
                    resolved_uuid = _device_uuid(existing)
                    if resolved_uuid is not None and any(
                        _row_claims_uuid(d, resolved_uuid) for d in inventory if d is not existing
                    ):
                        return DriverActionResult(
                            ok=False,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="stop-device",
                            device=clean_name,
                            detail=(
                                f"Refusing to stop x86sim device name {clean_name!r}: "
                                f"resolved UUID {resolved_uuid} matched multiple devices."
                            ),
                            duration_ms=self._duration_ms(started),
                            data={
                                "lifecycle_transition": "noop",
                                "prior_state": "unknown",
                                "selector_mode": "name",
                                "udid": resolved_uuid,
                                "device_uuid": resolved_uuid,
                                "dispatched": False,
                            },
                        )
                    was_frozen = self._is_device_frozen(
                        resolved_device_name, expected_uuid=resolved_uuid
                    )
                else:
                    try:
                        plain_inventory = list(client.list_devices())
                        plain_matches = [d for d in plain_inventory if d.name == clean_name]
                    except (SimboxError, OSError):
                        plain_inventory = None
                        plain_matches = []
                    if (
                        plain_inventory is not None
                        and len(plain_matches) > 1
                        and (not allow_ambiguous_cli or has_exclusive_uuid_stop)
                    ):
                        return DriverActionResult(
                            ok=False,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="stop-device",
                            device=clean_name,
                            detail=(
                                f"Refusing to stop x86sim device name {clean_name!r}: "
                                f"multiple devices matched ({len(plain_matches)})."
                            ),
                            duration_ms=self._duration_ms(started),
                            data={
                                "lifecycle_transition": "noop",
                                "prior_state": "unknown",
                                "selector_mode": "name",
                                "dispatched": False,
                            },
                        )
                    existing = plain_matches[0] if len(plain_matches) == 1 else None
                    if existing is not None:
                        resolved_device_name = clean_name
                        resolved_uuid = _device_uuid(existing)
                        if (
                            plain_inventory is not None
                            and resolved_uuid is not None
                            and (not allow_ambiguous_cli or has_exclusive_uuid_stop)
                            and any(
                                _row_claims_uuid(d, resolved_uuid)
                                for d in plain_inventory
                                if d is not existing
                            )
                        ):
                            return DriverActionResult(
                                ok=False,
                                backend=self.backend,
                                node_id=self._node_id,
                                action="stop-device",
                                device=clean_name,
                                detail=(
                                    f"Refusing to stop x86sim device name {clean_name!r}: "
                                    f"resolved UUID {resolved_uuid} matched multiple devices."
                                ),
                                duration_ms=self._duration_ms(started),
                                data={
                                    "lifecycle_transition": "noop",
                                    "prior_state": "unknown",
                                    "selector_mode": "name",
                                    "udid": resolved_uuid,
                                    "device_uuid": resolved_uuid,
                                    "dispatched": False,
                                },
                            )
                        was_frozen = self._is_device_frozen(
                            resolved_device_name, expected_uuid=resolved_uuid
                        )
                    if not allow_ambiguous_cli and plain_inventory is not None and existing is None:
                        return DriverActionResult(
                            ok=True,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="stop-device",
                            device=clean_name,
                            detail=(
                                f"x86sim device {clean_name!r} is not present in live inventory"
                            ),
                            duration_ms=self._duration_ms(started),
                            data={
                                "output": "",
                                "lifecycle_transition": "already_stopped",
                                "prior_state": "absent",
                                "selector_mode": "name",
                                "dispatched": False,
                            },
                        )
                if existing is not None:
                    prior_state = _normalize_x86sim_state(existing.state, frozen=was_frozen)
                    if prior_state == "stopped":
                        stopped_data: dict[str, Any] = {
                            "output": "",
                            "lifecycle_transition": "already_stopped",
                            "prior_state": "stopped",
                            "selector_mode": "uuid" if use_uuid else "name",
                        }
                        if resolved_uuid is not None:
                            stopped_data["udid"] = resolved_uuid
                            stopped_data["device_uuid"] = resolved_uuid
                            if resolved_device_name is not None:
                                stopped_data["resolved_device"] = resolved_device_name
                        return DriverActionResult(
                            ok=True,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="stop-device",
                            device=clean_name,
                            detail=f"x86sim device {clean_name!r} is already stopped",
                            duration_ms=self._duration_ms(started),
                            data=stopped_data,
                        )

                if (
                    has_exclusive_uuid_stop
                    and resolved_uuid is not None
                    and callable(exclusive_stop_fn)
                ):
                    output = exclusive_stop_fn(resolved_uuid)
                elif not allow_ambiguous_cli:
                    refuse_data: dict[str, Any] = {
                        "output": "",
                        "lifecycle_transition": "noop",
                        "prior_state": prior_state,
                        "selector_mode": "uuid" if use_uuid else "name",
                        "ambiguous_cli_selector": True,
                        "dispatched": False,
                        "manual_recovery_required": True,
                    }
                    if resolved_uuid is not None:
                        refuse_data["udid"] = resolved_uuid
                        refuse_data["device_uuid"] = resolved_uuid
                        if resolved_device_name is not None:
                            refuse_data["resolved_device"] = resolved_device_name
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="stop-device",
                        device=clean_name,
                        detail=(
                            f"Refusing unattended automatic stop for x86sim device {clean_name!r}: "
                            "upstream x86sim CLI resolves display names before UDIDs and cannot "
                            "guarantee identity-exclusive stop under concurrent external renames; "
                            "inspect 'simbox native list' and stop explicitly if still running."
                        ),
                        duration_ms=self._duration_ms(started),
                        data=refuse_data,
                    )
                else:
                    output = client.stop_device(stop_target)
            clean_out = sanitize_detail(output)
            res_data: dict[str, Any] = {
                "output": clean_out,
                "lifecycle_transition": "stopped",
                "prior_state": prior_state,
                "selector_mode": "uuid" if use_uuid else "name",
            }
            if resolved_uuid is not None:
                res_data["udid"] = resolved_uuid
                res_data["device_uuid"] = resolved_uuid
                if resolved_device_name is not None:
                    res_data["resolved_device"] = resolved_device_name
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="stop-device",
                device=clean_name,
                detail=clean_out or f"Stopped x86sim device {clean_name!r}",
                duration_ms=self._duration_ms(started),
                data=res_data,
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
                    "error_type": type(exc).__name__,
                    "lifecycle_transition": "noop",
                    "prior_state": prior_state,
                    "state": prior_state,
                },
            )

    def pair_devices(
        self,
        watch_device: str,
        phone_device: str,
        *,
        dry_run: bool = False,
    ) -> DriverActionResult:
        """Pair an Apple Watch x86sim device with an iPhone x86sim device."""
        clean_watch = validate_driver_device_name(watch_device)
        clean_phone = validate_driver_device_name(phone_device)
        if clean_watch == clean_phone:
            raise FabricError(
                f"Cannot pair device {clean_watch!r} with itself",
                hint="Specify distinct watch and phone simulator device names.",
            )
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")

        started = time.monotonic()
        if dry_run:
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="pair-devices",
                device=clean_watch,
                detail=(
                    f"Dry-run: would pair x86sim watch {clean_watch!r} with phone {clean_phone!r}"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "dry_run": True,
                    "watch": clean_watch,
                    "phone": clean_phone,
                },
            )

        try:
            pair_res = self._get_client().pair_devices(clean_watch, clean_phone)
            raw_pair_id = pair_res.get("pair_id", "") if isinstance(pair_res, Mapping) else ""
            pair_id = sanitize_single_line(str(raw_pair_id), max_len=128) if raw_pair_id else ""
            detail = f"Paired x86sim watch {clean_watch!r} with phone {clean_phone!r}"
            if pair_id:
                detail = f"{detail} (pair_id={pair_id})"
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="pair-devices",
                device=clean_watch,
                detail=detail,
                duration_ms=self._duration_ms(started),
                data={
                    "watch": clean_watch,
                    "phone": clean_phone,
                    "pair_id": pair_id,
                    "result": sanitize_action_field(pair_res),
                },
            )
        except (SimboxError, OSError) as exc:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="pair-devices",
                device=clean_watch,
                detail=sanitize_detail(str(exc)),
                duration_ms=self._duration_ms(started),
                data={
                    "watch": clean_watch,
                    "phone": clean_phone,
                    "error_type": type(exc).__name__,
                },
            )

    def freeze_device(
        self,
        device_name: str,
        *,
        dry_run: bool = False,
        expected_uuid: str | None = None,
    ) -> DriverActionResult:
        """Freeze a running x86sim device at 0% CPU via ``NativeTurboClient``."""
        clean_name = validate_driver_device_name(device_name)
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        clean_expected_uuid: str | None = None
        if expected_uuid is not None:
            clean_expected_uuid = _extract_x86sim_uuid(expected_uuid)
            if clean_expected_uuid is None:
                raise FabricError(
                    f"Invalid expected_uuid for x86sim freeze {clean_name!r}: {expected_uuid!r}"
                )

        started = time.monotonic()
        if dry_run:
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="freeze-device",
                device=clean_name,
                detail=f"Dry-run: would freeze x86sim device {clean_name!r}",
                duration_ms=self._duration_ms(started),
                data={"dry_run": True},
            )

        try:
            turbo_client = self._get_turbo_client()
            freeze_fn = turbo_client.freeze_device
            if clean_expected_uuid is not None:
                if not _callable_accepts_kwarg(freeze_fn, "expected_uuid"):
                    raise FabricError(
                        f"Refusing unbound x86sim freeze for {clean_name!r}: turbo client "
                        "cannot enforce expected_uuid."
                    )
                record = freeze_fn(clean_name, expected_uuid=clean_expected_uuid)
            else:
                record = freeze_fn(clean_name)
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="freeze-device",
                device=clean_name,
                detail=f"Frozen x86sim device {clean_name!r} via {record.method}",
                duration_ms=self._duration_ms(started),
                data={"record": sanitize_action_field(record.to_dict())},
            )
        except FreezeIdentityMismatchError as exc:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="freeze-device",
                device=clean_name,
                detail=sanitize_detail(str(exc)),
                duration_ms=self._duration_ms(started),
                data={
                    "error_type": type(exc).__name__,
                    "identity_mismatch": True,
                    "expected_uuid": clean_expected_uuid,
                },
            )
        except (SimboxError, OSError) as exc:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="freeze-device",
                device=clean_name,
                detail=sanitize_detail(str(exc)),
                duration_ms=self._duration_ms(started),
                data={"error_type": type(exc).__name__},
            )

    def install_app(
        self, device_name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        clean_path = validate_driver_path(app_path, "app_path")
        clean_timeout = validate_positive_timeout(timeout, "timeout", error_cls=FabricError)

        started = time.monotonic()
        try:
            output = self._get_client().install_app(clean_name, clean_path, timeout=clean_timeout)
            clean_out = sanitize_detail(output)
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="install-app",
                device=clean_name,
                detail=clean_out or f"Installed {clean_path.name} on {clean_name!r}",
                duration_ms=self._duration_ms(started),
                artifacts=(str(clean_path),),
                data={"app_path": str(clean_path), "output": clean_out},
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
                data={"app_path": str(clean_path), "error_type": type(exc).__name__},
            )

    def launch_app(
        self,
        device_name: str,
        bundle_id: str,
        *,
        args: tuple[str, ...] = (),
        timeout: float = 60.0,
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        clean_bundle = validate_driver_bundle_id(bundle_id)
        clean_args = validate_driver_launch_args(args)
        clean_timeout = validate_positive_timeout(timeout, "timeout", error_cls=FabricError)
        if clean_args:
            raise FabricError(
                "Linux x86sim driver does not support forwarding launch arguments yet",
                hint="Omit args or run on a mac-native node.",
            )

        started = time.monotonic()
        try:
            output = self._get_client().launch_app(clean_name, clean_bundle, timeout=clean_timeout)
            clean_out = sanitize_detail(output)
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="launch-app",
                device=clean_name,
                detail=clean_out or f"Launched {clean_bundle} on {clean_name!r}",
                duration_ms=self._duration_ms(started),
                data={
                    "bundle_id": clean_bundle,
                    "args": list(clean_args),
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
                data={"bundle_id": clean_bundle, "error_type": type(exc).__name__},
            )

    def screenshot(
        self, device_name: str, output_path: Path, *, timeout: float = 30.0
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        clean_out = validate_driver_path(output_path, "output_path")
        clean_timeout = validate_positive_timeout(timeout, "timeout", error_cls=FabricError)

        started = time.monotonic()
        try:
            saved_path = self._get_client().screenshot(clean_name, clean_out, timeout=clean_timeout)
            saved_str = str(saved_path)
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="screenshot",
                device=clean_name,
                detail=f"Captured screenshot to {saved_str}",
                duration_ms=self._duration_ms(started),
                artifacts=(saved_str,),
                data={"output_path": saved_str},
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
                data={"output_path": str(clean_out), "error_type": type(exc).__name__},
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
        """Apply foldable hinge postures via ``x86sim`` and report unsupported UI axes honestly."""
        clean_name = validate_driver_device_name(device_name)
        clean_app = validate_ui_appearance(appearance) if appearance is not None else None
        clean_dt = validate_dynamic_type(dynamic_type) if dynamic_type is not None else None
        clean_loc = validate_ui_locale(locale) if locale is not None else None
        clean_posture = validate_ui_posture(posture) if posture is not None else None
        clean_timeout = validate_positive_timeout(timeout, "timeout", error_cls=FabricError)

        started = time.monotonic()
        applied: dict[str, str] = {}
        unsupported_axes: dict[str, str] = {}

        if clean_posture is not None:
            if clean_posture in {"folded", "unfolded", "half-portrait", "half-landscape"}:
                try:
                    self._get_client().fold(
                        clean_name, posture=clean_posture, timeout=clean_timeout
                    )
                except (SimboxError, OSError) as exc:
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="configure-ui",
                        device=clean_name,
                        detail=sanitize_detail(str(exc)),
                        duration_ms=self._duration_ms(started),
                        data={
                            "applied": applied,
                            "unsupported_axes": unsupported_axes,
                            "error_type": type(exc).__name__,
                        },
                    )
                applied["posture"] = clean_posture
            elif clean_posture == "default":
                unsupported_axes["posture"] = (
                    "x86sim does not expose a CLI command to reset posture to 'default'"
                )
            else:
                unsupported_axes["posture"] = (
                    f"posture {clean_posture!r} must be expanded into folded/unfolded cells"
                )

        if clean_app is not None:
            unsupported_axes["appearance"] = (
                f"x86sim does not expose a CLI appearance toggle for {clean_app!r}"
            )
        if clean_dt is not None:
            unsupported_axes["dynamic_type"] = (
                f"x86sim does not expose a CLI Dynamic Type toggle for {clean_dt!r}"
            )
        if clean_loc is not None:
            unsupported_axes["locale"] = (
                f"x86sim does not expose a CLI locale toggle for {clean_loc!r}"
            )

        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="configure-ui",
            device=clean_name,
            detail=(
                f"Configured x86sim UI axes on {clean_name!r}: "
                + (", ".join(f"{k}={v}" for k, v in sorted(applied.items())) or "none")
            ),
            duration_ms=self._duration_ms(started),
            data={"applied": applied, "unsupported_axes": unsupported_axes},
        )

    def capture_accessibility_tree(
        self,
        device_name: str,
        *,
        timeout: float = 30.0,
    ) -> DriverActionResult:
        """Capture the live accessibility tree from ``x86sim snapshot --json --all``."""
        clean_name = validate_driver_device_name(device_name)
        clean_timeout = validate_positive_timeout(timeout, "timeout", error_cls=FabricError)
        started = time.monotonic()
        try:
            snap = self._get_client().snapshot(
                clean_name, as_json=True, all_elements=True, timeout=clean_timeout
            )
        except (SimboxError, TimeoutError, OSError) as exc:
            timed_out = isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)) or isinstance(
                exc.__cause__, (TimeoutError, subprocess.TimeoutExpired)
            )
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="capture-a11y",
                device=clean_name,
                detail=sanitize_detail(str(exc)),
                duration_ms=self._duration_ms(started),
                data={
                    "elements": [],
                    "error_type": type(exc).__name__,
                    "timed_out": timed_out,
                },
            )
        raw_snap = snap.get("snapshot") if isinstance(snap, Mapping) else None
        if not isinstance(raw_snap, (list, Mapping)):
            fallback_text = (
                sanitize_detail(str(snap.get("text", ""))) if isinstance(snap, Mapping) else ""
            )
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="capture-a11y",
                device=clean_name,
                detail=(
                    f"x86sim snapshot on {clean_name!r} did not return structured JSON"
                    + (f": {fallback_text[:200]}" if fallback_text else "")
                ),
                duration_ms=self._duration_ms(started),
                data={"elements": [], "parse_failed": True},
            )

        def _normalize_a11y_frames(obj: Any, *, depth: int = 0) -> Any:
            if depth > 64:
                return obj
            if isinstance(obj, Mapping):
                out: dict[str, Any] = {}
                for k, v in obj.items():
                    if k == "frame" and isinstance(v, list) and len(v) == 4:
                        out[k] = {
                            "x": v[0],
                            "y": v[1],
                            "width": v[2],
                            "height": v[3],
                        }
                    elif k in ("children", "elements", "subviews") and isinstance(v, list):
                        out[k] = [_normalize_a11y_frames(child, depth=depth + 1) for child in v]
                    else:
                        out[k] = v
                return out
            if isinstance(obj, list):
                return [_normalize_a11y_frames(item, depth=depth + 1) for item in obj]
            return obj

        elements: list[dict[str, Any]] = []
        if isinstance(raw_snap, list):
            elements = [
                _normalize_a11y_frames(sanitize_action_field(item))
                for item in raw_snap
                if isinstance(item, Mapping)
            ]
        else:
            raw_els = raw_snap.get("elements")
            if isinstance(raw_els, list):
                elements = [
                    _normalize_a11y_frames(sanitize_action_field(item))
                    for item in raw_els
                    if isinstance(item, Mapping)
                ]
            else:
                elements = [_normalize_a11y_frames(sanitize_action_field(dict(raw_snap)))]
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="capture-a11y",
            device=clean_name,
            detail=f"Captured {len(elements)} accessibility element(s) on {clean_name!r}",
            duration_ms=self._duration_ms(started),
            data={
                "supported": True,
                "frame_units": "points",
                "elements": elements,
                "raw_snapshot": sanitize_action_field(raw_snap),
            },
        )

    def _resolve_x86sim_app_container(self, device_name: str, bundle_id: str) -> Path:
        data_root = x86sim_data_dir(self._effective_env_overrides())
        devices_root = data_root / "devices"
        if os.path.lexists(devices_root) and (
            devices_root.is_symlink() or not devices_root.is_dir()
        ):
            raise FabricError(
                f"Refusing symlinked or non-directory x86sim devices path: {devices_root}"
            )
        dev_root = devices_root / device_name
        if not dev_root.exists() or dev_root.is_symlink() or not dev_root.is_dir():
            raise FabricError(
                f"x86sim device data directory not found for {device_name!r}: {dev_root}",
                hint="Ensure the x86sim device exists and has been initialized before state ops.",
            )
        resolved_dev = dev_root.resolve(strict=True)
        if not resolved_dev.is_relative_to(data_root.resolve(strict=True)):
            raise FabricError(f"x86sim device root escapes data dir: {dev_root}")
        app_state_root = resolved_dev / "app-state"
        if os.path.lexists(app_state_root) and (
            app_state_root.is_symlink() or not app_state_root.is_dir()
        ):
            raise FabricError(
                f"Refusing symlinked or non-directory x86sim app-state parent: {app_state_root}"
            )
        app_root = app_state_root / bundle_id
        if os.path.lexists(app_root) and (app_root.is_symlink() or not app_root.is_dir()):
            raise FabricError(
                f"Refusing symlinked or non-directory x86sim app-state path: {app_root}"
            )
        if not app_root.resolve(strict=False).is_relative_to(resolved_dev):
            raise FabricError(f"x86sim app-state path escapes device root: {app_root}")
        return app_root

    def capture_app_state(
        self,
        device_name: str,
        bundle_id: str,
        staging_dir: Path,
        *,
        timeout: float = 60.0,
    ) -> DriverActionResult:
        """Capture local ``x86sim`` app container files and plist defaults safely."""
        clean_name = validate_driver_device_name(device_name)
        clean_bundle = validate_driver_bundle_id(bundle_id)
        validate_positive_timeout(timeout, "timeout", error_cls=FabricError)
        stage_root = validate_driver_path(staging_dir, "staging_dir")
        started = time.monotonic()

        container = self._resolve_x86sim_app_container(clean_name, clean_bundle)
        if not container.exists() or not container.is_dir():
            raise FabricError(
                f"No x86sim app container found for {clean_bundle!r} on {clean_name!r}",
                hint="Install or seed the app container on the device before capturing state.",
            )
        defaults_map, exclude_paths = capture_app_preferences_defaults(container, clean_bundle)
        copied_files, copied_bytes = copy_contained_regular_files(
            container,
            stage_root / "files",
            exclude_rel_paths=exclude_paths,
        )
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="capture-app-state",
            device=clean_name,
            detail=(
                f"Captured {len(copied_files)} file(s) ({copied_bytes} bytes) and "
                f"{len(defaults_map)} default key(s) for {clean_bundle!r}"
            ),
            duration_ms=self._duration_ms(started),
            data={
                "bundle_id": clean_bundle,
                "files": copied_files,
                "total_bytes": copied_bytes,
                "defaults": defaults_map,
                "permissions": {},
                "permissions_observed": False,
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
        """Transactionally restore local ``x86sim`` app container files and plist defaults."""
        clean_name = validate_driver_device_name(device_name)
        clean_bundle = validate_driver_bundle_id(bundle_id)
        validate_positive_timeout(timeout, "timeout", error_cls=FabricError)
        if not isinstance(strict_permissions, bool):
            raise FabricError("strict_permissions must be a bool")
        clean_perms = validate_tcc_permissions(permissions) if permissions is not None else {}
        stage_root = validate_driver_path(staging_dir, "staging_dir")
        started = time.monotonic()

        if strict_permissions and clean_perms:
            raise FabricError(
                "Backend 'linux-x86sim' could not apply TCC permissions: "
                + ", ".join(f"{k}={v}" for k, v in sorted(clean_perms.items())),
                hint="Target a mac-native node or omit --strict-permissions.",
            )

        staged_files = stage_root / "files"
        if not os.path.lexists(staged_files):
            src_files_root: Path | None = None
        elif staged_files.is_symlink() or not staged_files.is_dir():
            raise FabricError(f"Staged files path must be a real directory: {staged_files}")
        else:
            src_files_root = staged_files

        extra_writes: dict[str, bytes] = {}
        defaults_written = False
        if defaults:
            extra_writes[f"Library/Preferences/{clean_bundle}.plist"] = serialize_plist_defaults(
                defaults
            )
            defaults_written = True

        container = self._resolve_x86sim_app_container(clean_name, clean_bundle)
        container.mkdir(mode=0o700, parents=True, exist_ok=True)
        copied_files, copied_bytes = restore_contained_regular_files(
            src_files_root,
            container,
            extra_writes=extra_writes or None,
            replace_subdirs=True,
        )

        unsupported_perms = dict(clean_perms)
        warnings = (
            [
                sanitize_warning(
                    "linux-x86sim does not apply TCC permissions natively; unsupported: "
                    + ", ".join(f"{k}={v}" for k, v in sorted(unsupported_perms.items()))
                )
            ]
            if unsupported_perms
            else []
        )
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="restore-app-state",
            device=clean_name,
            detail=(
                f"Restored {len(copied_files)} file(s) and defaults={defaults_written} "
                f"for {clean_bundle!r} on x86sim"
                + (
                    f" ({len(unsupported_perms)} unsupported TCC permission(s) skipped)"
                    if unsupported_perms
                    else ""
                )
            ),
            duration_ms=self._duration_ms(started),
            data={
                "bundle_id": clean_bundle,
                "files": copied_files,
                "total_bytes": copied_bytes,
                "defaults_written": defaults_written,
                "permissions_requested": dict(clean_perms),
                "permissions_applied": {},
                "permissions_unsupported": unsupported_perms,
                "permissions_failed": {},
                "warnings": warnings,
            },
        )


__all__ = [
    "LINUX_X86SIM_SUPPORTED_PLATFORMS",
    "LINUX_X86SIM_SUPPORTED_STEPS",
    "LinuxX86SimDriver",
]

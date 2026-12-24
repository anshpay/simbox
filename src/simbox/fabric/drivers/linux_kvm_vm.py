"""Linux KVM / TCG macOS VM execution driver implementing SimboxDriver."""

from __future__ import annotations

import contextlib
import os
import re
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from simbox.core.host import probe_host_vulkan_gpu
from simbox.core.subproc import c_locale_env, run_process_group_bounded
from simbox.core.validate import validate_positive_timeout
from simbox.engine import get_engine_status
from simbox.errors import FabricError, ProfileError, SimboxError, VmError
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
    sanitize_action_field,
    sanitize_detail,
    sanitize_single_line,
    sanitize_warning,
    utc_now_iso,
    validate_driver_bundle_id,
    validate_driver_device_name,
    validate_driver_launch_args,
    validate_driver_path,
    validate_driver_preset,
    validate_dynamic_type,
    validate_ui_appearance,
    validate_ui_locale,
    validate_ui_posture,
)
from simbox.fabric.router import runtime_matches
from simbox.iphone import GuestSshClient, IphoneBridge, SshConfig
from simbox.paths import SimboxPaths
from simbox.profiles import VmProfile, get_profile, list_profiles
from simbox.vm import VmManager, VmRecord, VmWakeResult, get_vm_record

_DEV_KVM = Path("/dev/kvm")
_SAFE_UNQUOTED_CLI_TOKEN_RE = re.compile(r"^[A-Za-z0-9_./:@+=,-]+$", re.ASCII)


def _quote_cli_arg(value: str | Path) -> str:
    """Format a CLI argument safely for shell examples without inner single quotes."""
    raw = str(value)
    if raw and _SAFE_UNQUOTED_CLI_TOKEN_RE.match(raw):
        return raw
    escaped = raw.replace("\\", "\\\\").replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")
    return f'"{escaped}"'


_REIMS_TO_SIMBOX_PROFILE: dict[str, str] = {
    "vmapple-arm64": "macos27-arm64",
    "q35-x86_64": "macos26-x64",
}

LINUX_KVM_VM_SUPPORTED_PLATFORMS: tuple[str, ...] = ("macos",)

LINUX_KVM_VM_SUPPORTED_STEPS: tuple[StepKind, ...] = (
    StepKind.BOOT,
    StepKind.DEV_RUN,
)


def _normalize_vm_state(vm: Mapping[str, Any] | None) -> str:
    """Normalize a ``VmManager.list_vms()`` entry into a canonical ``prior_state`` label."""
    if vm is None:
        return "unknown"
    raw_state = vm.get("state") or vm.get("status")
    if isinstance(raw_state, str) and raw_state.strip():
        lower = raw_state.strip().lower()
        if lower in {"running", "started", "booted"}:
            return "running"
        if lower in {"paused", "standby", "suspended", "prelaunch"}:
            return "paused"
        if lower in {"stopped", "shutdown", "off", "poweroff"}:
            return "stopped"
        return sanitize_single_line(lower, max_len=64) or "unknown"
    raw_running = vm.get("running")
    if isinstance(raw_running, bool):
        return "running" if raw_running else "stopped"
    return "unknown"


@dataclass(slots=True)
class _BootContext:
    mgr: VmManager | None = None
    prior_state: str = "unknown"
    created_vm: bool = False
    wake_attempted: bool = False
    finalized: bool = False


def _resolve_wake_transition_detail(ctx: _BootContext) -> tuple[bool, bool]:
    """Return possible transition and start evidence, treating non-booleans as unknown."""
    if not ctx.wake_attempted:
        return False, False
    resumed = getattr(ctx.mgr, "last_wake_resumed", None)
    started = getattr(ctx.mgr, "last_wake_started", None)
    wake_started = started is True or (
        (ctx.prior_state == "stopped" or ctx.created_vm) and started is not False
    )
    wake_resumed = resumed is True or (
        ctx.prior_state in {"paused", "frozen"} and resumed is not False
    )
    return wake_started or wake_resumed, wake_started


def _validate_kvm_profile_preset(preset: str) -> VmProfile:
    """Validate that a preset names a supported macOS VM profile via ``simbox.profiles``."""
    try:
        return get_profile(preset)
    except ProfileError as exc:
        raise FabricError(
            f"Invalid macOS VM profile preset {preset!r} for linux-kvm-vm driver: {exc}",
            hint=exc.hint
            or "Use a valid macOS VM profile such as 'macos26-x64' or 'macos27-arm64' "
            "('simbox profiles list').",
        ) from exc


def _profile_runtime_tokens(profile: VmProfile) -> tuple[str, ...]:
    """Return canonical runtime tokens satisfied by ``profile``."""
    tokens: list[str] = [profile.name]
    version = profile.macos_version.strip()
    build = profile.macos_build.strip()
    if version:
        if build and build.lower() != "latest":
            tokens.append(f"macOS {version} ({build})")
        else:
            tokens.append(f"macOS {version}")
    return tuple(tokens)


def _qemu_loads(binary: Path | None, warnings: list[str]) -> bool:
    if binary is None:
        return False
    try:
        rc, out, _, cut, _ = run_process_group_bounded(
            [str(binary), "--version"],
            cwd=None,
            env=c_locale_env(),
            timeout_seconds=3,
            max_stream_bytes=4096,
        )
        if rc == 0 and not cut and out.startswith("QEMU emulator version "):
            return True
    except (OSError, SimboxError):
        pass
    warnings.append(
        sanitize_warning(
            f"{binary.name} failed its version check. Check engine dependencies with simbox doctor."
        )
    )
    return False


def _supported_kvm_runtimes(
    *,
    has_qemu_x86_64: bool,
    has_qemu_aarch64: bool,
) -> tuple[str, ...]:
    """Return deterministic, deduplicated runtime tokens for available QEMU architectures."""
    available_profiles: list[VmProfile] = []
    for profile in list_profiles():
        arch = profile.arch.value.lower()
        if (arch in {"x86_64", "amd64"} and has_qemu_x86_64) or (
            arch in {"arm64", "aarch64"} and has_qemu_aarch64
        ):
            available_profiles.append(profile)

    if not available_profiles:
        return ()

    # Keep canonical primary profile names first so existing ordering remains stable.
    by_name = {profile.name: profile for profile in available_profiles}
    ordered_profiles: list[VmProfile] = []
    for preferred in ("macos26-x64", "macos27-arm64"):
        prof = by_name.pop(preferred, None)
        if prof is not None:
            ordered_profiles.append(prof)
    ordered_profiles.extend(by_name.values())

    tokens: list[str] = []
    seen: set[str] = set()

    def _add(token: str) -> None:
        key = token.lower()
        if token and key not in seen:
            seen.add(key)
            tokens.append(token)

    for preferred in ("macos26-x64", "macos27-arm64"):
        if any(profile.name == preferred for profile in ordered_profiles):
            _add(preferred)
    for profile in ordered_profiles:
        for token in _profile_runtime_tokens(profile):
            _add(token)
    return tuple(tokens)


def _validate_kvm_runtime_matches_profile(runtime: str, profile: VmProfile) -> None:
    """Validate that an explicit ``DeviceSpec.runtime`` matches the resolved VM profile."""
    if not runtime_matches(runtime, _profile_runtime_tokens(profile), platform="macos"):
        raise FabricError(
            f"Requested runtime {runtime!r} conflicts with macOS VM profile preset "
            f"{profile.name!r} (macOS {profile.macos_version}, arch={profile.arch.value})",
            hint=(
                f"Align DeviceSpec.runtime with preset {profile.name!r} "
                f"(for example runtime={profile.name!r} or omit runtime to use the preset)."
            ),
        )


def _is_missing_engine_vm(vm: Mapping[str, Any]) -> bool:
    """Return True when a ``list_vms()`` entry is registration-only and absent from reims-ctl."""
    return vm.get("present_in_reims") is False or _normalize_vm_state(vm) == "missing"


def _normalize_existing_vm_profile(raw_profile: str) -> str:
    """Normalize a raw ``reims-ctl`` engine profile name to its Simbox preset name."""
    cleaned = raw_profile.strip()
    return _REIMS_TO_SIMBOX_PROFILE.get(cleaned.lower(), cleaned)


def _validate_guest_simulator_target(guest_simulator: object) -> str:
    """Validate an explicit guest simulator name or UDID, rejecting blind ``booted`` targeting."""
    clean_sim = validate_driver_preset(guest_simulator)
    if clean_sim.lower() == "booted":
        raise FabricError(
            "Blind 'booted' guest simulator targeting is not permitted on linux-kvm-vm",
            hint="Pass an explicit guest simulator name or UDID, or use 'simbox iphone'.",
        )
    return clean_sim


def _probe_kvm_available(kvm_device: Path | None = None) -> tuple[bool, str | None]:
    """Check whether ``/dev/kvm`` exists and is readable/writable by the current user."""
    target = kvm_device if kvm_device is not None else _DEV_KVM
    target_str = str(target)
    try:
        exists = os.path.exists(target_str)
    except OSError:
        return (
            False,
            f"Unable to inspect {target_str}; QEMU will fall back to TCG software emulation.",
        )
    if not exists:
        return (
            False,
            f"{target_str} is not available; QEMU will fall back to TCG software emulation.",
        )
    try:
        rw_ok = os.access(target_str, os.R_OK | os.W_OK)
    except OSError:
        rw_ok = False
    if not rw_ok:
        return (
            False,
            f"{target_str} exists but lacks read/write access; "
            "QEMU will fall back to TCG software emulation.",
        )
    return True, None


class LinuxKvmVmDriver:
    """Built-in SimboxDriver wrapping ``reims-vgpu``, ``VmManager``, QMP standby/wake, and SSH."""

    def __init__(
        self,
        *,
        paths: SimboxPaths | None = None,
        node_id: str | None = None,
        vm_manager: VmManager | None = None,
        kvm_device: Path | None = None,
        use_standby_on_stop: bool = False,
        bridge_factory: Callable[[VmRecord], IphoneBridge] | None = None,
    ) -> None:
        if not isinstance(use_standby_on_stop, bool):
            raise FabricError(
                f"use_standby_on_stop must be a bool, got {type(use_standby_on_stop).__name__}"
            )
        self.paths = paths or SimboxPaths()
        self._node_id = (
            validate_fabric_slug(node_id, "node_id")
            if node_id is not None
            else f"local-{BackendKind.LINUX_KVM_VM.value}"
        )
        self._vm_manager_override = vm_manager
        self._kvm_device = kvm_device
        self._use_standby_on_stop = use_standby_on_stop
        self._bridge_factory = bridge_factory
        self._last_boot_transition: dict[str, Any] | None = None
        self._active_boot_ctx: _BootContext | None = None

    @property
    def last_boot_transition(self) -> dict[str, Any] | None:
        if self._last_boot_transition is None:
            return None
        ctx = self._active_boot_ctx
        if ctx is not None and not ctx.finalized and ctx.wake_attempted:
            live_transition, _ = _resolve_wake_transition_detail(ctx)
            if live_transition:
                self._last_boot_transition["did_transition"] = True
                if (
                    self._last_boot_transition.get("prior_state") == "unknown"
                    and ctx.prior_state != "unknown"
                ):
                    self._last_boot_transition["prior_state"] = ctx.prior_state
        return self._last_boot_transition

    @last_boot_transition.setter
    def last_boot_transition(self, value: dict[str, Any] | None) -> None:
        self._last_boot_transition = value
        self._active_boot_ctx = None

    @property
    def backend(self) -> BackendKind:
        return BackendKind.LINUX_KVM_VM

    @property
    def provenance(self) -> HardwareProvenance:
        return HardwareProvenance.LINUX_KVM

    @property
    def node_id(self) -> str:
        return self._node_id

    def _get_vm_manager(self) -> VmManager:
        if self._vm_manager_override is not None:
            return self._vm_manager_override
        return VmManager(self.paths)

    def _resolve_iphone_bridge(self, vm_name: str) -> IphoneBridge | None:
        try:
            record = get_vm_record(self.paths, vm_name)
        except (VmError, OSError):
            return None
        if record is None:
            return None
        if self._bridge_factory is not None:
            return self._bridge_factory(record)
        cfg = SshConfig(
            host="127.0.0.1",
            port=record.ssh_port,
            user=record.ssh_user,
            identity_file=Path(record.ssh_identity) if record.ssh_identity else None,
        )
        return IphoneBridge(GuestSshClient(cfg))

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
        host_arch = normalize_host_arch()
        cpu_cores = host_cpu_cores()
        memory_gb = host_memory_gb()
        probed_at = utc_now_iso()

        if sys.platform != "linux":
            return NodeCapabilityManifest(
                node_id=effective_node_id,
                backend=self.backend,
                provenance=self.provenance,
                status=NodeStatus.UNSUPPORTED,
                host_os=host_os,
                host_arch=host_arch,
                cpu_cores=cpu_cores,
                memory_gb=memory_gb,
                labels=merge_labels(("local",), caller_labels),
                warnings=(
                    sanitize_warning(
                        f"Linux KVM VM driver requires Linux; current platform is {sys.platform!r}"
                    ),
                ),
                probed_at=probed_at,
            )

        kvm_available, kvm_warning = _probe_kvm_available(self._kvm_device)
        accel_label = "kvm" if kvm_available else "tcg"

        try:
            engine_status = get_engine_status(self.paths)
        except (SimboxError, OSError) as exc:
            err_warnings = [sanitize_warning(f"Failed to inspect reims-vgpu engine status: {exc}")]
            if kvm_warning:
                err_warnings.append(sanitize_warning(kvm_warning))
            return NodeCapabilityManifest(
                node_id=effective_node_id,
                backend=self.backend,
                provenance=self.provenance,
                status=NodeStatus.OFFLINE,
                host_os=host_os,
                host_arch=host_arch,
                cpu_cores=cpu_cores,
                memory_gb=memory_gb,
                kvm_available=kvm_available,
                labels=merge_labels(("local", "linux", accel_label), caller_labels),
                warnings=tuple(err_warnings),
                probed_at=probed_at,
            )

        raw_version = engine_status.version or engine_status.tag
        engine_version = (
            sanitize_single_line(raw_version, max_len=128) or None
            if isinstance(raw_version, str) and raw_version.strip()
            else None
        )

        warnings: list[str] = [sanitize_warning(w) for w in engine_status.warnings if w]
        supported_runtimes = _supported_kvm_runtimes(
            has_qemu_x86_64=engine_status.installed
            and _qemu_loads(engine_status.qemu_x86_64, warnings),
            has_qemu_aarch64=engine_status.installed
            and _qemu_loads(engine_status.qemu_aarch64, warnings),
        )

        gpu_available = False
        gpu_name: str | None = None
        gpu_label: str | None = None

        if not engine_status.installed:
            warnings.insert(
                0,
                "reims-vgpu engine (reims-ctl) is not installed; run 'simbox engine install'.",
            )
            if kvm_warning:
                warnings.append(sanitize_warning(kvm_warning))
            status = NodeStatus.OFFLINE
        else:
            degraded = False
            if not kvm_available:
                degraded = True
                if kvm_warning:
                    warnings.append(sanitize_warning(kvm_warning))
            if not supported_runtimes:
                degraded = True
                warnings.append("No QEMU system binaries available alongside reims-ctl.")

            try:
                gpu_probe = probe_host_vulkan_gpu()
                gpu_available = gpu_probe.gpu_available
                gpu_name = (
                    sanitize_single_line(gpu_probe.gpu_name, max_len=256) or None
                    if isinstance(gpu_probe.gpu_name, str) and gpu_probe.gpu_name.strip()
                    else None
                )
                gpu_label = "gpu" if gpu_available else "cpu-only"
                if not gpu_available and gpu_probe.warning:
                    warnings.append(sanitize_warning(gpu_probe.warning))
            except (SimboxError, OSError) as exc:
                degraded = True
                gpu_label = "cpu-only"
                warnings.append(sanitize_warning(f"Host Vulkan GPU probe failed: {exc}"))

            status = NodeStatus.DEGRADED if degraded else NodeStatus.READY

        can_boot = status not in (NodeStatus.OFFLINE, NodeStatus.UNSUPPORTED) and bool(
            supported_runtimes
        )
        supported_platforms: tuple[str, ...] = LINUX_KVM_VM_SUPPORTED_PLATFORMS if can_boot else ()
        supported_steps: tuple[StepKind, ...] = LINUX_KVM_VM_SUPPORTED_STEPS if can_boot else ()
        base_labels = (
            ("local", "linux", accel_label, gpu_label)
            if gpu_label is not None
            else ("local", "linux", accel_label)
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
            engine_version=engine_version,
            supported_platforms=supported_platforms,
            supported_runtimes=supported_runtimes,
            supported_steps=supported_steps,
            labels=merge_labels(base_labels, caller_labels),
            warnings=tuple(warnings),
            probed_at=probed_at,
        )

    def list_devices(self) -> list[dict[str, Any]]:
        try:
            vms = self._get_vm_manager().list_vms()
        except (SimboxError, OSError) as exc:
            raise FabricError(
                f"Failed to list KVM VMs: {exc}",
                hint=getattr(exc, "hint", None),
            ) from exc
        return [dict(vm) for vm in vms]

    def _result(
        self,
        action: str,
        device: str,
        ok: bool,
        detail: str,
        duration_ms: float,
        *,
        artifacts: tuple[str, ...] = (),
        **data: Any,
    ) -> DriverActionResult:
        return DriverActionResult(
            ok=ok,
            backend=self.backend,
            node_id=self._node_id,
            action=action,
            device=device,
            detail=detail,
            duration_ms=duration_ms,
            artifacts=artifacts,
            data=data,
        )

    def _existing_profile(self, name: str, entry: Mapping[str, Any]) -> str | None:
        raw = entry.get("profile")
        if not isinstance(raw, str) or not raw.strip():
            try:
                record = get_vm_record(self.paths, name)
            except (VmError, OSError):
                return None
            raw = getattr(record, "profile", None)
        return raw.strip() if isinstance(raw, str) and raw.strip() else None

    def _hybrid_mismatch(
        self,
        device_name: str,
        profile: VmProfile,
        entry: Mapping[str, Any] | None,
        *,
        created: bool,
        started: float,
        action: str = "ensure-device",
    ) -> DriverActionResult | None:
        """Verify actual engine metadata independently of the registered profile."""
        engine = entry.get("reims") if entry is not None else None
        build = engine.get("macos_build") if isinstance(engine, Mapping) else None
        version = engine.get("macos_version") if isinstance(engine, Mapping) else None
        if build == profile.macos_build and (version is None or version == profile.macos_version):
            return None
        return self._result(
            action,
            device_name,
            False,
            f"Cannot verify macOS build {profile.macos_build} for VM {device_name!r}. "
            "Inspect the engine metadata before booting.",
            self._duration_ms(started),
            created=created,
            manual_recovery_required=True,
            conflict=True,
            conflict_field="runtime",
            expected_build=profile.macos_build,
            actual_build=build if isinstance(build, str) else None,
        )

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        if not isinstance(spec, DeviceSpec):
            raise FabricError(f"spec must be a DeviceSpec, got {type(spec).__name__}")
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        if spec.platform != "macos":
            raise FabricError(
                f"Linux KVM VM driver only supports platform 'macos', got {spec.platform!r}",
                hint=(
                    "Route iOS/iPadOS/watchOS/tvOS/visionOS simulators to linux-x86sim or "
                    "mac-native, or set platform='macos' with a valid VM profile "
                    "(e.g. 'macos26-x64' or 'macos27-arm64')."
                ),
            )
        profile = _validate_kvm_profile_preset(spec.preset)
        if spec.runtime is not None:
            _validate_kvm_runtime_matches_profile(spec.runtime, profile)

        started = time.monotonic()
        if dry_run:
            return self._result(
                "ensure-device",
                spec.name,
                True,
                f"Dry-run: would ensure KVM VM {spec.name!r} "
                f"(preset={profile.name!r}, platform={spec.platform!r})",
                self._duration_ms(started),
                dry_run=True,
                preset=profile.name,
                platform=spec.platform,
                runtime=spec.runtime,
                lifecycle_transition="noop",
                prior_state="unknown",
                state="unknown",
            )

        prior_state = "unknown"
        try:
            mgr = self._get_vm_manager()
            existing = next((vm for vm in mgr.list_vms() if vm.get("name") == spec.name), None)
            if existing is not None:
                if _is_missing_engine_vm(existing):
                    return self._result(
                        "ensure-device",
                        spec.name,
                        False,
                        f"KVM VM {spec.name!r} is registered in Simbox state but missing from "
                        "reims-ctl. Remove the stale registration or recreate/re-register the "
                        f"VM ('simbox vm delete {spec.name}' / 'simbox vm create {spec.name} "
                        f"--profile {profile.name}' or 'simbox vm register {spec.name}').",
                        self._duration_ms(started),
                        created=False,
                        missing_in_engine=True,
                        present_in_reims=False,
                        lifecycle_transition="noop",
                        prior_state="missing",
                        state="missing",
                        vm=sanitize_action_field(existing),
                    )
                prior_state = _normalize_vm_state(existing)
                raw = self._existing_profile(spec.name, existing)
                if raw is not None:
                    actual = _normalize_existing_vm_profile(raw)
                    if actual.lower() != profile.name.lower():
                        description = f"registered profile {raw!r}"
                        if actual != raw:
                            description = f"engine profile {raw!r} (normalized to {actual!r})"
                        conflict_data: dict[str, Any] = {
                            "created": False,
                            "conflict": True,
                            "conflict_field": "preset",
                            "expected_profile": profile.name,
                            "actual_profile": actual,
                            "lifecycle_transition": "noop",
                            "prior_state": prior_state,
                            "state": prior_state,
                            "vm": sanitize_action_field(existing),
                        }
                        if actual != raw:
                            conflict_data["raw_profile"] = raw
                        return self._result(
                            "ensure-device",
                            spec.name,
                            False,
                            f"Existing KVM VM {spec.name!r} uses {description}, "
                            f"which conflicts with requested profile {profile.name!r}.",
                            self._duration_ms(started),
                            **conflict_data,
                        )
                existing_arch = existing.get("arch")
                if (
                    isinstance(existing_arch, str)
                    and existing_arch.strip()
                    and existing_arch.strip().lower() != profile.arch.value.lower()
                ):
                    return self._result(
                        "ensure-device",
                        spec.name,
                        False,
                        f"Existing KVM VM {spec.name!r} has architecture {existing_arch!r}, "
                        f"which conflicts with profile {profile.name!r} "
                        f"(arch={profile.arch.value!r}).",
                        self._duration_ms(started),
                        created=False,
                        conflict=True,
                        conflict_field="preset",
                        expected_profile=profile.name,
                        expected_arch=profile.arch.value,
                        actual_arch=existing_arch,
                        lifecycle_transition="noop",
                        prior_state=prior_state,
                        state=prior_state,
                        vm=sanitize_action_field(existing),
                    )
                if profile.name == "macos27-x64-hybrid":
                    mismatch = self._hybrid_mismatch(
                        spec.name, profile, existing, created=False, started=started
                    )
                    if mismatch:
                        return mismatch
                return self._result(
                    "ensure-device",
                    spec.name,
                    True,
                    f"VM {spec.name!r} already exists (state={existing.get('state', 'unknown')})",
                    self._duration_ms(started),
                    created=False,
                    lifecycle_transition="noop",
                    prior_state=prior_state,
                    state=prior_state,
                    vm=sanitize_action_field(existing),
                )
            prior_state = "absent"
            if profile.name == "macos27-x64-hybrid":
                record = mgr.create_vm(spec.name, profile.name, macos=profile.macos_version)
                try:
                    matches = [row for row in mgr.list_vms() if row.get("name") == spec.name]
                except (SimboxError, OSError):
                    matches = []
                mismatch = self._hybrid_mismatch(
                    spec.name,
                    profile,
                    matches[0] if len(matches) == 1 else None,
                    created=True,
                    started=started,
                )
                if mismatch:
                    return mismatch
            else:
                record = mgr.create_vm(spec.name, profile.name)
            return self._result(
                "ensure-device",
                spec.name,
                True,
                f"Created KVM VM {spec.name!r} using profile {record.profile!r}",
                self._duration_ms(started),
                created=True,
                lifecycle_transition="noop",
                prior_state="absent",
                state="stopped",
                vm=sanitize_action_field(record.to_dict()),
            )
        except (SimboxError, OSError) as exc:
            return self._result(
                "ensure-device",
                spec.name,
                False,
                sanitize_detail(str(exc)),
                self._duration_ms(started),
                error_type=type(exc).__name__,
                lifecycle_transition="noop",
                prior_state=prior_state,
                state=prior_state,
            )

    @staticmethod
    def _listed_vm(
        mgr: VmManager, name: str
    ) -> tuple[Mapping[str, Any] | None, bool, SimboxError | OSError | None]:
        try:
            rows = mgr.list_vms()
            if isinstance(rows, list):
                for vm in rows:
                    if isinstance(vm, Mapping) and vm.get("name") == name:
                        return vm, True, None
                return None, True, None
        except (SimboxError, OSError) as exc:
            return None, False, exc
        return None, False, None

    def _confirm_vm_remained_paused(self, mgr: VmManager, vm_name: str) -> bool:
        """Return True only when live QMP status positively confirms the VM remained paused."""
        query_fn = getattr(mgr, "query_vm_status_qmp", None)
        if not callable(query_fn):
            return False
        try:
            post_status = query_fn(vm_name)
        except (SimboxError, OSError):
            return False
        if not isinstance(post_status, Mapping):
            return False
        if post_status.get("running") is not False:
            return False
        raw_status = post_status.get("status")
        return isinstance(raw_status, str) and raw_status.strip().lower() == "paused"

    def boot_device(
        self, device_name: str, *, preset: str | None = None, dry_run: bool = False
    ) -> DriverActionResult:
        boot_transition: dict[str, Any] = {
            "device": device_name,
            "prior_state": "unknown",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }
        boot_ctx = _BootContext()
        self._last_boot_transition = boot_transition
        self._active_boot_ctx = None
        clean_name = validate_driver_device_name(device_name)
        boot_transition["device"] = clean_name
        clean_preset = (
            _validate_kvm_profile_preset(validate_driver_preset(preset)).name
            if preset is not None
            else None
        )
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")

        started = time.monotonic()
        if dry_run:
            self._active_boot_ctx = None
            self._last_boot_transition = None
            return self._result(
                "boot-device",
                clean_name,
                True,
                f"Dry-run: would wake or start KVM VM {clean_name!r}",
                self._duration_ms(started),
                dry_run=True,
                preset=clean_preset,
                lifecycle_transition="noop",
                prior_state="unknown",
            )

        did_transition = False
        mgr: VmManager | None = None
        try:
            self._active_boot_ctx = boot_ctx
            mgr = self._get_vm_manager()
            boot_ctx.mgr = mgr
            existing, listed_ok, list_error = self._listed_vm(mgr, clean_name)
            if existing is not None and _is_missing_engine_vm(existing):
                boot_ctx.prior_state = "missing"
                boot_transition["prior_state"] = "missing"
                boot_transition["did_transition"] = False
                boot_ctx.finalized = True
                self._active_boot_ctx = None
                recreate_cmd = (
                    f"simbox vm create {clean_name} --profile {clean_preset}"
                    if clean_preset is not None
                    else f"simbox vm create {clean_name}"
                )
                return self._result(
                    "boot-device",
                    clean_name,
                    False,
                    f"KVM VM {clean_name!r} is registered in Simbox state but missing from "
                    f"reims-ctl. Recreate or re-register the VM before booting "
                    f"('{recreate_cmd}' or 'simbox vm register {clean_name}').",
                    self._duration_ms(started),
                    missing_in_engine=True,
                    present_in_reims=False,
                    lifecycle_transition="noop",
                    prior_state="missing",
                    partial_boot=False,
                    created_vm=False,
                    vm=sanitize_action_field(existing),
                )

            if existing is not None:
                boot_ctx.prior_state = _normalize_vm_state(existing)
            elif listed_ok:
                boot_ctx.prior_state = "absent"
            boot_transition["prior_state"] = boot_ctx.prior_state

            # Probe live QMP whenever list_vms() reports "running" (which can mask a
            # QMP-paused standby QEMU process) or when list_vms() failed/was ambiguous.
            if boot_ctx.prior_state not in {"stopped", "absent", "paused", "frozen"}:
                query = getattr(mgr, "query_vm_status_qmp", None)
                qmp_status = query(clean_name) if callable(query) else None
                if isinstance(qmp_status, Mapping):
                    raw_qmp_state = qmp_status.get("status")
                    qmp_state_str = (
                        raw_qmp_state.strip().lower()
                        if isinstance(raw_qmp_state, str) and raw_qmp_state.strip()
                        else None
                    )
                    qmp_running = qmp_status.get("running")
                    if (
                        qmp_running is True
                        and (qmp_state_str is None or qmp_state_str == "running")
                    ) or (qmp_running is None and qmp_state_str == "running"):
                        boot_ctx.prior_state = "running"
                        boot_transition["prior_state"] = "running"
                        boot_transition["did_transition"] = False
                        boot_ctx.finalized = True
                        self._active_boot_ctx = None
                        elapsed_ms = self._duration_ms(started)
                        return self._result(
                            "boot-device",
                            clean_name,
                            True,
                            f"VM {clean_name!r} already_running in {elapsed_ms:.1f}ms",
                            elapsed_ms,
                            lifecycle_transition="already_running",
                            prior_state="running",
                            partial_boot=False,
                            created_vm=boot_ctx.created_vm,
                            wake=sanitize_action_field(
                                VmWakeResult(
                                    clean_name, "already_running", dict(qmp_status), elapsed_ms
                                ).to_dict()
                            ),
                        )
                    if qmp_state_str in {"paused", "prelaunch", "standby", "suspended"} or (
                        qmp_state_str is None and qmp_running is False
                    ):
                        boot_ctx.prior_state = "paused"
                        boot_transition["prior_state"] = "paused"
                    else:
                        boot_ctx.prior_state = _normalize_vm_state(qmp_status)
                        boot_transition["prior_state"] = boot_ctx.prior_state
                        boot_transition["did_transition"] = False
                        boot_ctx.finalized = True
                        self._active_boot_ctx = None
                        return self._result(
                            "boot-device",
                            clean_name,
                            False,
                            sanitize_detail(
                                f"VM {clean_name!r} is in non-resumable QMP state "
                                f"{qmp_state_str or raw_qmp_state!r} (running={qmp_running!r})"
                            ),
                            self._duration_ms(started),
                            lifecycle_transition="noop",
                            prior_state=boot_ctx.prior_state,
                            partial_boot=False,
                            created_vm=boot_ctx.created_vm,
                            qmp_status=sanitize_action_field(dict(qmp_status)),
                        )
                elif not listed_ok:
                    err_exc = list_error or VmError(
                        f"Unable to determine live state for VM {clean_name!r}"
                    )
                    boot_transition["prior_state"] = "unknown"
                    boot_transition["did_transition"] = False
                    boot_ctx.finalized = True
                    self._active_boot_ctx = None
                    return self._result(
                        "boot-device",
                        clean_name,
                        False,
                        sanitize_detail(str(err_exc)),
                        self._duration_ms(started),
                        error_type=type(err_exc).__name__,
                        lifecycle_transition="noop",
                        prior_state="unknown",
                        partial_boot=False,
                        created_vm=boot_ctx.created_vm,
                    )

            target_profile = clean_preset
            if target_profile is None and existing is not None:
                raw = self._existing_profile(clean_name, existing)
                if raw is not None:
                    target_profile = _normalize_existing_vm_profile(raw)
            hybrid_profile = (
                _validate_kvm_profile_preset("macos27-x64-hybrid")
                if target_profile is not None and target_profile.lower() == "macos27-x64-hybrid"
                else None
            )
            if boot_ctx.prior_state == "absent" and clean_preset is not None:
                if hybrid_profile is not None:
                    mgr.create_vm(clean_name, clean_preset, macos=hybrid_profile.macos_version)
                else:
                    mgr.create_vm(clean_name, clean_preset)
                boot_ctx.created_vm = True
                if hybrid_profile is not None:
                    try:
                        matches = [
                            row
                            for row in mgr.list_vms()
                            if isinstance(row, Mapping) and row.get("name") == clean_name
                        ]
                    except (SimboxError, OSError):
                        matches = []
                    existing = matches[0] if len(matches) == 1 else None
            if hybrid_profile is not None:
                mismatch = self._hybrid_mismatch(
                    clean_name,
                    hybrid_profile,
                    existing,
                    created=boot_ctx.created_vm,
                    started=started,
                    action="boot-device",
                )
                if mismatch is not None:
                    boot_ctx.finalized = True
                    self._active_boot_ctx = None
                    return mismatch

            reset_wake = getattr(mgr, "reset_wake_tracking", None)
            if callable(reset_wake):
                reset_wake()
            else:
                for attr in ("last_wake_started", "last_wake_resumed"):
                    if hasattr(mgr, attr):
                        with contextlib.suppress(AttributeError, TypeError):
                            setattr(mgr, attr, False)

            boot_ctx.wake_attempted = True
            wake_res = mgr.wake_vm(clean_name, headless=True, allow_start=True)
            did_transition, _ = _resolve_wake_transition_detail(boot_ctx)
            is_running = (
                wake_res.status.get("running") is True
                if isinstance(wake_res.status, Mapping)
                else True
            )
            prior_state = boot_ctx.prior_state
            ok = False
            if wake_res.action == "already_running":
                did_transition = False
                transition = "already_running"
                prior_state = "running"
                ok = is_running
            elif wake_res.action in {"started", "resumed"}:
                did_transition = True
                ok = is_running
                if wake_res.action == "resumed":
                    prior_state = "paused"
                    transition = "woken"
                else:
                    if boot_ctx.created_vm:
                        prior_state = "absent"
                    elif is_running:
                        prior_state = "stopped"
                    transition = "created_and_started" if boot_ctx.created_vm else "started"
                if not is_running:
                    transition = "partial_boot"
            elif boot_ctx.prior_state == "running":
                did_transition = False
                transition = "already_running"
            else:
                transition = "partial_boot" if did_transition else "noop"
            partial_boot = transition == "partial_boot"

            boot_transition["prior_state"] = prior_state
            boot_transition["did_transition"] = did_transition
            boot_ctx.finalized = True
            self._active_boot_ctx = None

            detail = (
                f"VM {clean_name!r} {wake_res.action} in {wake_res.elapsed_ms:.1f}ms"
                if ok
                else (
                    f"VM {clean_name!r} did not enter running state after "
                    f"{wake_res.action} (status={wake_res.status})"
                )
            )
            return self._result(
                "boot-device",
                clean_name,
                ok,
                detail,
                self._duration_ms(started),
                lifecycle_transition=transition,
                prior_state=prior_state,
                partial_boot=partial_boot,
                created_vm=boot_ctx.created_vm,
                wake=sanitize_action_field(wake_res.to_dict()),
            )
        except (SimboxError, OSError) as exc:
            resolved_transition, wake_started = _resolve_wake_transition_detail(boot_ctx)
            did_transition = did_transition or resolved_transition
            boot_transition["prior_state"] = boot_ctx.prior_state
            boot_transition["did_transition"] = did_transition
            if (
                did_transition
                and mgr is not None
                and boot_ctx.prior_state == "paused"
                and not wake_started
                and self._confirm_vm_remained_paused(mgr, clean_name)
            ):
                did_transition = False
                boot_transition["did_transition"] = False
            err_transition = "partial_boot" if did_transition else "noop"
            if boot_ctx.prior_state == "running" and not did_transition:
                err_transition = "already_running"
            partial_boot = did_transition
            boot_ctx.finalized = True
            self._active_boot_ctx = None
            return self._result(
                "boot-device",
                clean_name,
                False,
                sanitize_detail(str(exc)),
                self._duration_ms(started),
                error_type=type(exc).__name__,
                lifecycle_transition=err_transition,
                prior_state=boot_ctx.prior_state,
                partial_boot=partial_boot,
                created_vm=boot_ctx.created_vm,
            )
        except BaseException:
            did_transition = did_transition or _resolve_wake_transition_detail(boot_ctx)[0]
            boot_transition["prior_state"] = boot_ctx.prior_state
            boot_transition["did_transition"] = did_transition
            raise
        finally:
            # An interrupt inside an exception handler can bypass its ledger
            # update. Snapshot wake evidence before the manager is reused.
            if self._active_boot_ctx is boot_ctx:
                try:
                    _ = self.last_boot_transition
                finally:
                    boot_ctx.finalized = True
                    self._active_boot_ctx = None

    def stop_device(
        self,
        device_name: str,
        *,
        dry_run: bool = False,
        standby: bool | None = None,
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        if standby is not None and not isinstance(standby, bool):
            raise FabricError(f"standby must be a bool or None, got {type(standby).__name__}")

        effective_standby = self._use_standby_on_stop if standby is None else standby
        started = time.monotonic()
        if dry_run:
            verb = "place into QMP standby" if effective_standby else "stop"
            return self._result(
                "stop-device",
                clean_name,
                True,
                f"Dry-run: would {verb} KVM VM {clean_name!r}",
                self._duration_ms(started),
                dry_run=True,
                standby=effective_standby,
                lifecycle_transition="noop",
                prior_state="unknown",
            )

        prior_state = "unknown"
        try:
            mgr = self._get_vm_manager()
            existing, _, _ = self._listed_vm(mgr, clean_name)
            prior_state = _normalize_vm_state(existing)
            already = prior_state == "stopped" or (effective_standby and prior_state == "paused")
            data: dict[str, Any] = {"standby": effective_standby}
            if already:
                detail = f"KVM VM {clean_name!r} is already {prior_state}"
                if not effective_standby:
                    data["output"] = ""
            elif effective_standby:
                res = mgr.standby_vm(clean_name)
                detail = (
                    f"Placed KVM VM {clean_name!r} into QMP standby "
                    f"(status={res.get('status', 'paused')})"
                )
            else:
                output = sanitize_detail(mgr.stop_vm(clean_name))
                data["output"] = output
                detail = output or f"Stopped KVM VM {clean_name!r}"
            elapsed = self._duration_ms(started)
            data["lifecycle_transition"] = "already_stopped" if already else "stopped"
            data["prior_state"] = prior_state
            if effective_standby and not already:
                data["result"] = sanitize_action_field(res)
            return self._result("stop-device", clean_name, True, detail, elapsed, **data)
        except (SimboxError, OSError) as exc:
            return self._result(
                "stop-device",
                clean_name,
                False,
                sanitize_detail(str(exc)),
                self._duration_ms(started),
                standby=effective_standby,
                error_type=type(exc).__name__,
                lifecycle_transition="noop",
                prior_state=prior_state,
            )

    def install_app(
        self,
        device_name: str,
        app_path: Path,
        *,
        timeout: float = 120.0,
        guest_simulator: str | None = None,
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        clean_path = validate_driver_path(app_path, "app_path")
        return self._guest_command(clean_name, guest_simulator, timeout, "install", clean_path)

    def launch_app(
        self,
        device_name: str,
        bundle_id: str,
        *,
        args: tuple[str, ...] = (),
        timeout: float = 60.0,
        guest_simulator: str | None = None,
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        clean_bundle = validate_driver_bundle_id(bundle_id)
        clean_args = validate_driver_launch_args(args)
        return self._guest_command(
            clean_name, guest_simulator, timeout, "launch", clean_bundle, clean_args
        )

    def screenshot(
        self,
        device_name: str,
        output_path: Path,
        *,
        timeout: float = 30.0,
        guest_simulator: str | None = None,
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        clean_out = validate_driver_path(output_path, "output_path")
        return self._guest_command(clean_name, guest_simulator, timeout, "screenshot", clean_out)

    def _guest_command(
        self,
        name: str,
        guest_simulator: str | None,
        timeout: float,
        verb: Literal["install", "launch", "screenshot"],
        operand: Path | str,
        args: tuple[str, ...] = (),
    ) -> DriverActionResult:
        timeout = validate_positive_timeout(timeout, "timeout", error_cls=FabricError)
        sim = (
            _validate_guest_simulator_target(guest_simulator)
            if guest_simulator is not None
            else None
        )
        started = time.monotonic()
        quoted = _quote_cli_arg(operand)
        action = "screenshot" if verb == "screenshot" else f"{verb}-app"
        field = {"install": "app_path", "launch": "bundle_id", "screenshot": "output_path"}[verb]
        target: dict[str, Any] = {field: str(operand) if isinstance(operand, Path) else operand}
        if sim is None:
            prefix = (
                f"KVM VM {name!r} manages a macOS VM lifecycle, not an individual guest simulator. "
            )
            if verb == "screenshot":
                hint = (
                    "Capture a guest simulator screenshot explicitly via "
                    f"'simbox iphone screenshot {name} <udid-or-name> "
                    f"--out {quoted}', pass guest_simulator=<udid-or-name>, or use "
                    f"'simbox vm screendump {name} --out {quoted}' for a QMP framebuffer."
                )
            else:
                hint = (
                    "Specify an explicit guest simulator target via "
                    f"'simbox iphone {verb} {name} <udid-or-name> "
                    f"{quoted}' or pass guest_simulator=<udid-or-name>."
                )
            return self._result(
                action,
                name,
                False,
                prefix + hint,
                self._duration_ms(started),
                requires_guest_simulator_target=True,
                **target,
            )
        quoted_sim = _quote_cli_arg(sim) if verb != "screenshot" else None
        bridge = self._resolve_iphone_bridge(name)
        if bridge is None:
            prefix = (
                f"VM {name!r} has no registered guest SSH bridge record. "
                f"Register the VM with 'simbox vm register {name}' "
            )
            if verb == "screenshot":
                hint = (
                    "to capture simulator screenshots via guest SSH, or use "
                    f"'simbox vm screendump {name} --out {quoted}' for a QMP framebuffer capture."
                )
            else:
                hint = (
                    f"or {verb} over guest SSH using 'simbox iphone {verb} {name} "
                    f"{quoted_sim} {quoted}'."
                )
            return self._result(
                action,
                name,
                False,
                prefix + hint,
                self._duration_ms(started),
                requires_guest_ssh_bridge=True,
                guest_simulator=sim,
                **target,
            )

        try:
            if isinstance(operand, Path) and verb == "screenshot":
                saved = str(bridge.screenshot(sim, operand, timeout=timeout))
                return self._result(
                    action,
                    name,
                    True,
                    f"Captured guest simulator screenshot to {saved}",
                    self._duration_ms(started),
                    artifacts=(saved,),
                    guest_simulator=sim,
                    output_path=saved,
                )
            if isinstance(operand, Path):
                path = operand
                output = sanitize_detail(bridge.install_app(sim, path, timeout=timeout))
                detail = output or f"Installed {path.name} on guest simulator {sim!r} in {name!r}"
                return self._result(
                    action,
                    name,
                    True,
                    detail,
                    self._duration_ms(started),
                    artifacts=(str(path),),
                    guest_simulator=sim,
                    app_path=str(path),
                    output=output,
                )
            output = sanitize_detail(bridge.launch_app(sim, operand, args=args, timeout=timeout))
            detail = output or f"Launched {operand} on guest simulator {sim!r} in {name!r}"
            return self._result(
                action,
                name,
                True,
                detail,
                self._duration_ms(started),
                guest_simulator=sim,
                bundle_id=operand,
                args=list(args),
                output=output,
            )
        except (SimboxError, OSError) as exc:
            return self._result(
                action,
                name,
                False,
                sanitize_detail(str(exc)),
                self._duration_ms(started),
                guest_simulator=sim,
                **target,
                error_type=type(exc).__name__,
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
        guest_simulator: str | None = None,
    ) -> DriverActionResult:
        """Apply foldable posture over the guest SSH ``IphoneBridge`` when configured."""
        clean_name = validate_driver_device_name(device_name)
        clean_app = validate_ui_appearance(appearance) if appearance is not None else None
        clean_dt = validate_dynamic_type(dynamic_type) if dynamic_type is not None else None
        clean_loc = validate_ui_locale(locale) if locale is not None else None
        clean_posture = validate_ui_posture(posture) if posture is not None else None
        clean_timeout = validate_positive_timeout(timeout, "timeout", error_cls=FabricError)
        clean_sim = (
            _validate_guest_simulator_target(guest_simulator)
            if guest_simulator is not None
            else None
        )
        started = time.monotonic()

        if clean_sim is None:
            return self._result(
                "configure-ui",
                clean_name,
                False,
                f"KVM VM {clean_name!r} requires guest_simulator=<udid-or-name> to configure "
                "guest simulator UI axes.",
                self._duration_ms(started),
                requires_guest_simulator_target=True,
            )
        bridge = self._resolve_iphone_bridge(clean_name)
        if bridge is None:
            return self._result(
                "configure-ui",
                clean_name,
                False,
                f"VM {clean_name!r} has no registered guest SSH bridge record; register it "
                f"with 'simbox vm register {clean_name}' first.",
                self._duration_ms(started),
                requires_guest_ssh_bridge=True,
                guest_simulator=clean_sim,
            )

        applied: dict[str, str] = {}
        unsupported_axes: dict[str, str] = {}
        if clean_posture is not None:
            if clean_posture == "default":
                applied["posture"] = "default"
            elif clean_posture in {"folded", "unfolded", "both"}:
                try:
                    bridge.set_posture(clean_sim, clean_posture, timeout=clean_timeout)
                except (SimboxError, OSError) as exc:
                    return self._result(
                        "configure-ui",
                        clean_name,
                        False,
                        sanitize_detail(str(exc)),
                        self._duration_ms(started),
                        guest_simulator=clean_sim,
                        error_type=type(exc).__name__,
                    )
                applied["posture"] = clean_posture
            else:
                unsupported_axes["posture"] = (
                    f"guest IphoneBridge does not support posture {clean_posture!r}"
                )
        for axis, value in (
            ("appearance", clean_app),
            ("dynamic_type", clean_dt),
            ("locale", clean_loc),
        ):
            if value is not None:
                unsupported_axes[axis] = f"guest IphoneBridge does not toggle {axis} {value!r} yet"
        return self._result(
            "configure-ui",
            clean_name,
            True,
            f"Configured guest simulator {clean_sim!r} in VM {clean_name!r}: "
            + (", ".join(f"{k}={v}" for k, v in sorted(applied.items())) or "none"),
            self._duration_ms(started),
            guest_simulator=clean_sim,
            applied=applied,
            unsupported_axes=unsupported_axes,
        )

    def capture_accessibility_tree(
        self,
        device_name: str,
        *,
        timeout: float = 30.0,
    ) -> DriverActionResult:
        """Report honest a11y capture capability on the Linux KVM macOS VM driver."""
        clean_name = validate_driver_device_name(device_name)
        validate_positive_timeout(timeout, "timeout", error_cls=FabricError)
        started = time.monotonic()
        return self._result(
            "capture-a11y",
            clean_name,
            False,
            "linux-kvm-vm does not expose a native accessibility tree dump CLI; use "
            "linux-x86sim snapshot or 'simbox interop agent-device' for a11y capture.",
            self._duration_ms(started),
            supported=False,
            unsupported=True,
            elements=[],
        )


__all__ = [
    "LINUX_KVM_VM_SUPPORTED_PLATFORMS",
    "LINUX_KVM_VM_SUPPORTED_STEPS",
    "LinuxKvmVmDriver",
]

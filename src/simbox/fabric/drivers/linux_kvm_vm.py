"""Linux KVM / TCG macOS VM execution driver implementing SimboxDriver."""

from __future__ import annotations

import contextlib
import re
import sys
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from simbox.core.host import has_usable_kvm, probe_host_vulkan_gpu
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
from simbox.fabric.router import native_guest_arch, profile_runtime_tokens, runtime_matches
from simbox.iphone import GuestSshClient, IphoneBridge, SshConfig
from simbox.paths import SimboxPaths
from simbox.profiles import VmProfile, get_profile, list_profiles
from simbox.vm import VmManager, VmRecord, get_vm_record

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


def _resolve_wake_transition_detail(
    mgr: VmManager | None,
    *,
    wake_attempted: bool,
    existing_prior_state: str,
    created_vm: bool = False,
) -> tuple[bool, bool, bool]:
    """Return ``(did_transition, wake_started, wake_resumed)`` for a ``wake_vm()`` call."""
    if not wake_attempted:
        return False, False, False
    raw_resumed = getattr(mgr, "last_wake_resumed", None) if mgr is not None else None
    raw_started = getattr(mgr, "last_wake_started", None) if mgr is not None else None
    resumed = raw_resumed if isinstance(raw_resumed, bool) else None
    started = raw_started if isinstance(raw_started, bool) else None

    wake_started = started is True or (
        (existing_prior_state == "stopped" or created_vm) and started is not False
    )
    wake_resumed = resumed is True or (
        existing_prior_state in {"paused", "frozen"} and resumed is not False
    )
    return wake_started or wake_resumed, wake_started, wake_resumed


def _resolve_wake_transition(
    mgr: VmManager | None,
    *,
    wake_attempted: bool,
    existing_prior_state: str,
    created_vm: bool = False,
) -> bool:
    """Return True if wake_vm() may have started or resumed the VM."""
    did_transition, _, _ = _resolve_wake_transition_detail(
        mgr,
        wake_attempted=wake_attempted,
        existing_prior_state=existing_prior_state,
        created_vm=created_vm,
    )
    return did_transition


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


def _qemu_accelerators(binary: Path | None, warnings: list[str]) -> set[str]:
    """Probe the installed target binary without starting a guest."""
    if binary is None:
        return set()
    try:
        rc, out, _, cut, _ = run_process_group_bounded(
            [str(binary), "-accel", "help"],
            cwd=None,
            env=c_locale_env(),
            timeout_seconds=3,
            max_stream_bytes=4096,
        )
        header, _, body = out.partition("\n")
        if rc == 0 and not cut and header.strip() == "Accelerators supported in QEMU binary:":
            supported = {line.strip().removesuffix(" (secure)") for line in body.splitlines()} & {
                "tcg",
                "kvm",
            }
            if supported:
                return supported
    except (OSError, SimboxError):
        pass
    warnings.append(
        sanitize_warning(f"{binary.name} failed its accelerator check. Run simbox doctor.")
    )
    return set()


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
        for token in profile_runtime_tokens(profile):
            _add(token)
    return tuple(tokens)


def _validate_kvm_runtime_matches_profile(runtime: str, profile: VmProfile) -> None:
    """Validate that an explicit ``DeviceSpec.runtime`` matches the resolved VM profile."""
    if not runtime_matches(runtime, profile_runtime_tokens(profile), platform="macos"):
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
        self._active_boot_ctx: dict[str, Any] | None = None

    @property
    def last_boot_transition(self) -> dict[str, Any] | None:
        if self._last_boot_transition is None:
            return None
        ctx = self._active_boot_ctx
        if ctx is not None and not ctx["finalized"] and ctx["wake_attempted"]:
            live_transition = _resolve_wake_transition(
                ctx["mgr"],
                wake_attempted=True,
                existing_prior_state=ctx["existing_prior_state"],
                created_vm=ctx["created_vm"],
            )
            if live_transition:
                self._last_boot_transition["did_transition"] = True
                if (
                    self._last_boot_transition.get("prior_state") == "unknown"
                    and ctx["existing_prior_state"] != "unknown"
                ):
                    self._last_boot_transition["prior_state"] = ctx["existing_prior_state"]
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
        caller_labels = tuple(
            label for label in merge_labels(labels) if label not in {"kvm", "tcg"}
        )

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
                gpu_available=False,
                gpu_name=None,
                kvm_available=False,
                engine_version=None,
                supported_platforms=(),
                supported_runtimes=(),
                supported_steps=(),
                labels=merge_labels(("local",), caller_labels),
                warnings=(
                    sanitize_warning(
                        f"Linux KVM VM driver requires Linux; current platform is {sys.platform!r}"
                    ),
                ),
                probed_at=probed_at,
            )

        kvm_device = self._kvm_device or _DEV_KVM
        kvm_available = has_usable_kvm(kvm_device)
        kvm_warning = (
            None if kvm_available else f"KVM API unavailable at {kvm_device}. Falling back to TCG."
        )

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
                gpu_available=False,
                gpu_name=None,
                kvm_available=kvm_available,
                engine_version=None,
                supported_platforms=(),
                supported_runtimes=(),
                supported_steps=(),
                labels=merge_labels(("local", "linux"), caller_labels),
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
        accelerators: list[str] = []
        if engine_status.installed:
            for arch, binary in (
                ("x86_64", engine_status.qemu_x86_64),
                ("arm64", engine_status.qemu_aarch64),
            ):
                supported = _qemu_accelerators(binary, warnings)
                if "tcg" in supported:
                    accelerators.append(f"tcg-{arch}")
                if "kvm" in supported and kvm_available and native_guest_arch(host_arch) == arch:
                    accelerators.append(f"kvm-{arch}")
        accel_labels = tuple(
            label
            for label in ("kvm", "tcg")
            if any(a.startswith(label + "-") for a in accelerators)
        )
        supported_runtimes = _supported_kvm_runtimes(
            has_qemu_x86_64=any(a.endswith("-x86_64") for a in accelerators),
            has_qemu_aarch64=any(a.endswith("-arm64") for a in accelerators),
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
            if "kvm" not in accel_labels:
                degraded = True
                if kvm_warning:
                    warnings.append(sanitize_warning(kvm_warning))
            if not supported_runtimes:
                degraded = True
                warnings.append(
                    "No QEMU system binaries with usable accelerators alongside reims-ctl."
                )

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
            ("local", "linux", *accel_labels, gpu_label)
            if gpu_label is not None
            else ("local", "linux", *accel_labels)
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
            qemu_accelerators=tuple(accelerators),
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
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action=action,
            device=device_name,
            detail=f"Cannot verify macOS build {profile.macos_build} for VM {device_name!r}. "
            "Inspect the engine metadata before booting.",
            duration_ms=self._duration_ms(started),
            data={
                "created": created,
                "manual_recovery_required": True,
                "conflict": True,
                "conflict_field": "runtime",
                "expected_build": profile.macos_build,
                "actual_build": build if isinstance(build, str) else None,
            },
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
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="ensure-device",
                device=spec.name,
                detail=(
                    f"Dry-run: would ensure KVM VM {spec.name!r} "
                    f"(preset={profile.name!r}, platform={spec.platform!r})"
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "dry_run": True,
                    "preset": profile.name,
                    "platform": spec.platform,
                    "runtime": spec.runtime,
                    "lifecycle_transition": "noop",
                    "prior_state": "unknown",
                    "state": "unknown",
                },
            )

        prior_state = "unknown"
        try:
            mgr = self._get_vm_manager()
            existing = next((vm for vm in mgr.list_vms() if vm.get("name") == spec.name), None)
            if existing is not None:
                if _is_missing_engine_vm(existing):
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="ensure-device",
                        device=spec.name,
                        detail=(
                            f"KVM VM {spec.name!r} is registered in Simbox state but missing from "
                            "reims-ctl. Remove the stale registration or recreate/re-register the "
                            f"VM ('simbox vm delete {spec.name}' / 'simbox vm create {spec.name} "
                            f"--profile {profile.name}' or 'simbox vm register {spec.name}')."
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "created": False,
                            "missing_in_engine": True,
                            "present_in_reims": False,
                            "lifecycle_transition": "noop",
                            "prior_state": "missing",
                            "state": "missing",
                            "vm": sanitize_action_field(existing),
                        },
                    )
                prior_state = _normalize_vm_state(existing)
                existing_profile = existing.get("profile")
                if not (isinstance(existing_profile, str) and existing_profile.strip()):
                    try:
                        record = get_vm_record(self.paths, spec.name)
                    except (VmError, OSError):
                        record = None
                    if record is not None:
                        rec_profile = getattr(record, "profile", None)
                        if isinstance(rec_profile, str) and rec_profile.strip():
                            existing_profile = rec_profile
                if isinstance(existing_profile, str) and existing_profile.strip():
                    clean_existing_profile = existing_profile.strip()
                    normalized_existing_profile = _normalize_existing_vm_profile(
                        clean_existing_profile
                    )
                    if normalized_existing_profile.lower() != profile.name.lower():
                        profile_desc = (
                            f"engine profile {clean_existing_profile!r} "
                            f"(normalized to {normalized_existing_profile!r})"
                            if normalized_existing_profile != clean_existing_profile
                            else f"registered profile {clean_existing_profile!r}"
                        )
                        conflict_data: dict[str, Any] = {
                            "created": False,
                            "conflict": True,
                            "conflict_field": "preset",
                            "expected_profile": profile.name,
                            "actual_profile": normalized_existing_profile,
                            "lifecycle_transition": "noop",
                            "prior_state": prior_state,
                            "state": prior_state,
                            "vm": sanitize_action_field(existing),
                        }
                        if normalized_existing_profile != clean_existing_profile:
                            conflict_data["raw_profile"] = clean_existing_profile
                        return DriverActionResult(
                            ok=False,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="ensure-device",
                            device=spec.name,
                            detail=(
                                f"Existing KVM VM {spec.name!r} uses {profile_desc}, "
                                f"which conflicts with requested profile {profile.name!r}."
                            ),
                            duration_ms=self._duration_ms(started),
                            data=conflict_data,
                        )
                existing_arch = existing.get("arch")
                if (
                    isinstance(existing_arch, str)
                    and existing_arch.strip()
                    and existing_arch.strip().lower() != profile.arch.value.lower()
                ):
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="ensure-device",
                        device=spec.name,
                        detail=(
                            f"Existing KVM VM {spec.name!r} has architecture {existing_arch!r}, "
                            f"which conflicts with profile {profile.name!r} "
                            f"(arch={profile.arch.value!r})."
                        ),
                        duration_ms=self._duration_ms(started),
                        data={
                            "created": False,
                            "conflict": True,
                            "conflict_field": "preset",
                            "expected_profile": profile.name,
                            "expected_arch": profile.arch.value,
                            "actual_arch": existing_arch,
                            "lifecycle_transition": "noop",
                            "prior_state": prior_state,
                            "state": prior_state,
                            "vm": sanitize_action_field(existing),
                        },
                    )
                if profile.name == "macos27-x64-hybrid":
                    mismatch = self._hybrid_mismatch(
                        spec.name, profile, existing, created=False, started=started
                    )
                    if mismatch:
                        return mismatch
                return DriverActionResult(
                    ok=True,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="ensure-device",
                    device=spec.name,
                    detail=(
                        f"VM {spec.name!r} already exists "
                        f"(state={existing.get('state', 'unknown')})"
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "created": False,
                        "lifecycle_transition": "noop",
                        "prior_state": prior_state,
                        "state": prior_state,
                        "vm": sanitize_action_field(existing),
                    },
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
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="ensure-device",
                device=spec.name,
                detail=f"Created KVM VM {spec.name!r} using profile {record.profile!r}",
                duration_ms=self._duration_ms(started),
                data={
                    "created": True,
                    "lifecycle_transition": "noop",
                    "prior_state": "absent",
                    "state": "stopped",
                    "vm": sanitize_action_field(record.to_dict()),
                },
            )
        except (SimboxError, OSError) as exc:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="ensure-device",
                device=spec.name,
                detail=sanitize_detail(str(exc)),
                duration_ms=self._duration_ms(started),
                data={
                    "error_type": type(exc).__name__,
                    "lifecycle_transition": "noop",
                    "prior_state": prior_state,
                    "state": prior_state,
                },
            )

    def _probe_live_qmp_status(
        self, mgr: VmManager, vm_name: str
    ) -> tuple[bool, Mapping[str, Any] | None]:
        """Probe live QMP run status without altering VM state.

        Returns ``(available, status_mapping)`` where ``available`` is ``False`` when
        ``mgr`` does not expose a usable ``query_vm_status_qmp`` mapping response.
        Propagates ``SimboxError`` / ``OSError`` when a live QMP query fails.
        """
        query_fn = getattr(mgr, "query_vm_status_qmp", None)
        if not callable(query_fn):
            return False, None
        raw_status = query_fn(vm_name)
        if not isinstance(raw_status, Mapping):
            return False, None
        return True, raw_status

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
        boot_ctx: dict[str, Any] = {
            "mgr": None,
            "wake_attempted": False,
            "existing_prior_state": "unknown",
            "created_vm": False,
            "finalized": False,
        }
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
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=f"Dry-run: would wake or start KVM VM {clean_name!r}",
                duration_ms=self._duration_ms(started),
                data={
                    "dry_run": True,
                    "preset": clean_preset,
                    "lifecycle_transition": "noop",
                    "prior_state": "unknown",
                },
            )

        existing_prior_state = "unknown"
        created_vm: bool = False
        did_transition = False
        wake_attempted = False
        mgr: VmManager | None = None
        try:
            self._active_boot_ctx = boot_ctx
            mgr = self._get_vm_manager()
            boot_ctx["mgr"] = mgr
            existing: Mapping[str, Any] | None = None
            listed_ok = False
            list_error: SimboxError | OSError | None = None
            try:
                raw_vms = mgr.list_vms()
                if isinstance(raw_vms, list):
                    listed_ok = True
                    existing = next(
                        (
                            vm
                            for vm in raw_vms
                            if isinstance(vm, Mapping) and vm.get("name") == clean_name
                        ),
                        None,
                    )
            except (SimboxError, OSError) as exc:
                listed_ok = False
                list_error = exc

            if existing is not None and _is_missing_engine_vm(existing):
                existing_prior_state = "missing"
                boot_transition["prior_state"] = "missing"
                boot_transition["did_transition"] = False
                boot_ctx["existing_prior_state"] = "missing"
                boot_ctx["finalized"] = True
                self._active_boot_ctx = None
                recreate_cmd = (
                    f"simbox vm create {clean_name} --profile {clean_preset}"
                    if clean_preset is not None
                    else f"simbox vm create {clean_name}"
                )
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=clean_name,
                    detail=(
                        f"KVM VM {clean_name!r} is registered in Simbox state but missing from "
                        f"reims-ctl. Recreate or re-register the VM before booting "
                        f"('{recreate_cmd}' or 'simbox vm register {clean_name}')."
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "missing_in_engine": True,
                        "present_in_reims": False,
                        "lifecycle_transition": "noop",
                        "prior_state": "missing",
                        "partial_boot": False,
                        "created_vm": False,
                        "vm": sanitize_action_field(existing),
                    },
                )

            if existing is not None:
                existing_prior_state = _normalize_vm_state(existing)
            elif listed_ok:
                existing_prior_state = "absent"
            boot_transition["prior_state"] = existing_prior_state
            boot_ctx["existing_prior_state"] = existing_prior_state

            # Probe live QMP whenever list_vms() reports "running" (which can mask a
            # QMP-paused standby QEMU process) or when list_vms() failed/was ambiguous.
            if existing_prior_state not in {"stopped", "absent", "paused", "frozen"}:
                qmp_available, qmp_status = self._probe_live_qmp_status(mgr, clean_name)
                if qmp_available and qmp_status is not None:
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
                        existing_prior_state = "running"
                        boot_transition["prior_state"] = "running"
                        boot_transition["did_transition"] = False
                        boot_ctx["existing_prior_state"] = "running"
                        boot_ctx["finalized"] = True
                        self._active_boot_ctx = None
                        elapsed_ms = self._duration_ms(started)
                        return DriverActionResult(
                            ok=True,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="boot-device",
                            device=clean_name,
                            detail=f"VM {clean_name!r} already_running in {elapsed_ms:.1f}ms",
                            duration_ms=elapsed_ms,
                            data={
                                "lifecycle_transition": "already_running",
                                "prior_state": "running",
                                "partial_boot": False,
                                "created_vm": created_vm,
                                "wake": sanitize_action_field(
                                    {
                                        "vm_name": clean_name,
                                        "action": "already_running",
                                        "status": dict(qmp_status),
                                        "elapsed_ms": elapsed_ms,
                                        "ssh_ready_ms": None,
                                        "pinned": False,
                                        "pin_result": None,
                                    }
                                ),
                            },
                        )
                    if qmp_state_str in {"paused", "prelaunch", "standby", "suspended"} or (
                        qmp_state_str is None and qmp_running is False
                    ):
                        existing_prior_state = "paused"
                        boot_transition["prior_state"] = "paused"
                        boot_ctx["existing_prior_state"] = "paused"
                    else:
                        existing_prior_state = _normalize_vm_state(qmp_status)
                        boot_transition["prior_state"] = existing_prior_state
                        boot_transition["did_transition"] = False
                        boot_ctx["existing_prior_state"] = existing_prior_state
                        boot_ctx["finalized"] = True
                        self._active_boot_ctx = None
                        return DriverActionResult(
                            ok=False,
                            backend=self.backend,
                            node_id=self._node_id,
                            action="boot-device",
                            device=clean_name,
                            detail=sanitize_detail(
                                f"VM {clean_name!r} is in non-resumable QMP state "
                                f"{qmp_state_str or raw_qmp_state!r} (running={qmp_running!r})"
                            ),
                            duration_ms=self._duration_ms(started),
                            data={
                                "lifecycle_transition": "noop",
                                "prior_state": existing_prior_state,
                                "partial_boot": False,
                                "created_vm": created_vm,
                                "qmp_status": sanitize_action_field(dict(qmp_status)),
                            },
                        )
                elif not listed_ok:
                    err_exc = list_error or VmError(
                        f"Unable to determine live state for VM {clean_name!r}"
                    )
                    boot_transition["prior_state"] = "unknown"
                    boot_transition["did_transition"] = False
                    boot_ctx["finalized"] = True
                    self._active_boot_ctx = None
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="boot-device",
                        device=clean_name,
                        detail=sanitize_detail(str(err_exc)),
                        duration_ms=self._duration_ms(started),
                        data={
                            "error_type": type(err_exc).__name__,
                            "lifecycle_transition": "noop",
                            "prior_state": "unknown",
                            "partial_boot": False,
                            "created_vm": created_vm,
                        },
                    )

            hybrid_profile: VmProfile | None = None
            target_profile_name: str | None = clean_preset
            if target_profile_name is None and existing is not None:
                raw_existing_profile = existing.get("profile")
                if isinstance(raw_existing_profile, str) and raw_existing_profile.strip():
                    target_profile_name = _normalize_existing_vm_profile(
                        raw_existing_profile.strip()
                    )
                else:
                    try:
                        vm_rec = get_vm_record(self.paths, clean_name)
                    except (VmError, OSError):
                        vm_rec = None
                    rec_prof = getattr(vm_rec, "profile", None) if vm_rec is not None else None
                    if isinstance(rec_prof, str) and rec_prof.strip():
                        target_profile_name = _normalize_existing_vm_profile(rec_prof.strip())
            if (
                target_profile_name is not None
                and target_profile_name.lower() == "macos27-x64-hybrid"
            ):
                hybrid_profile = _validate_kvm_profile_preset("macos27-x64-hybrid")

            if existing_prior_state == "absent" and clean_preset is not None:
                if hybrid_profile is not None:
                    mgr.create_vm(clean_name, clean_preset, macos=hybrid_profile.macos_version)
                else:
                    mgr.create_vm(clean_name, clean_preset)
                created_vm = True
                boot_ctx["created_vm"] = True
                if hybrid_profile is not None:
                    try:
                        created_matches = [
                            row
                            for row in mgr.list_vms()
                            if isinstance(row, Mapping) and row.get("name") == clean_name
                        ]
                    except (SimboxError, OSError):
                        created_matches = []
                    mismatch = self._hybrid_mismatch(
                        clean_name,
                        hybrid_profile,
                        created_matches[0] if len(created_matches) == 1 else None,
                        created=True,
                        started=started,
                        action="boot-device",
                    )
                    if mismatch is not None:
                        boot_ctx["finalized"] = True
                        self._active_boot_ctx = None
                        return mismatch
            elif hybrid_profile is not None:
                mismatch = self._hybrid_mismatch(
                    clean_name,
                    hybrid_profile,
                    existing,
                    created=False,
                    started=started,
                    action="boot-device",
                )
                if mismatch is not None:
                    boot_ctx["finalized"] = True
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

            wake_attempted = True
            boot_ctx["wake_attempted"] = True
            wake_res = mgr.wake_vm(clean_name, headless=True, allow_start=True)
            did_transition = did_transition or _resolve_wake_transition(
                mgr,
                wake_attempted=wake_attempted,
                existing_prior_state=existing_prior_state,
                created_vm=created_vm,
            )
            is_running = (
                wake_res.status.get("running") is True
                if isinstance(wake_res.status, Mapping)
                else True
            )
            if wake_res.action == "already_running":
                # Pre-existing running VM must never emit partial_boot.
                did_transition = False
                transition = "already_running"
                prior_state = "running"
                partial_boot = False
                ok = is_running
            elif wake_res.action == "resumed" and is_running:
                did_transition = True
                transition = "woken"
                prior_state = "paused"
                partial_boot = False
                ok = True
            elif wake_res.action == "started" and is_running:
                did_transition = True
                transition = "created_and_started" if created_vm else "started"
                prior_state = "absent" if created_vm else "stopped"
                partial_boot = False
                ok = True
            elif wake_res.action in {"started", "resumed"}:
                did_transition = True
                transition = "partial_boot"
                prior_state = (
                    "paused"
                    if wake_res.action == "resumed"
                    else ("absent" if created_vm else existing_prior_state)
                )
                partial_boot = True
                ok = False
            elif existing_prior_state == "running":
                # Pre-existing running VM never transitions to partial_boot.
                did_transition = False
                transition = "already_running"
                prior_state = "running"
                partial_boot = False
                ok = False
            elif did_transition:
                did_transition = True
                transition = "partial_boot"
                prior_state = existing_prior_state
                partial_boot = True
                ok = False
            else:
                transition = "noop"
                prior_state = existing_prior_state
                partial_boot = False
                ok = False

            boot_transition["prior_state"] = prior_state
            boot_transition["did_transition"] = did_transition
            boot_ctx["finalized"] = True
            self._active_boot_ctx = None

            detail = (
                f"VM {clean_name!r} {wake_res.action} in {wake_res.elapsed_ms:.1f}ms"
                if ok
                else (
                    f"VM {clean_name!r} did not enter running state after "
                    f"{wake_res.action} (status={wake_res.status})"
                )
            )
            return DriverActionResult(
                ok=ok,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=detail,
                duration_ms=self._duration_ms(started),
                data={
                    "lifecycle_transition": transition,
                    "prior_state": prior_state,
                    "partial_boot": partial_boot,
                    "created_vm": created_vm,
                    "wake": sanitize_action_field(wake_res.to_dict()),
                },
            )
        except (SimboxError, OSError) as exc:
            resolved_transition, wake_started, _wake_resumed = _resolve_wake_transition_detail(
                mgr,
                wake_attempted=wake_attempted,
                existing_prior_state=existing_prior_state,
                created_vm=created_vm,
            )
            did_transition = did_transition or resolved_transition
            boot_transition["prior_state"] = existing_prior_state
            boot_transition["did_transition"] = did_transition
            if existing_prior_state == "running" and not did_transition:
                err_transition = "already_running"
                partial_boot = False
            elif did_transition:
                confirmed_paused = (
                    mgr is not None
                    and existing_prior_state == "paused"
                    and not wake_started
                    and self._confirm_vm_remained_paused(mgr, clean_name)
                )
                if confirmed_paused:
                    did_transition = False
                    boot_transition["did_transition"] = False
                    boot_ctx["finalized"] = True
                    err_transition = "noop"
                    partial_boot = False
                else:
                    err_transition = "partial_boot"
                    partial_boot = True
            else:
                err_transition = "noop"
                partial_boot = False
            boot_ctx["finalized"] = True
            self._active_boot_ctx = None
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="boot-device",
                device=clean_name,
                detail=sanitize_detail(str(exc)),
                duration_ms=self._duration_ms(started),
                data={
                    "error_type": type(exc).__name__,
                    "lifecycle_transition": err_transition,
                    "prior_state": existing_prior_state,
                    "partial_boot": partial_boot,
                    "created_vm": created_vm,
                },
            )
        except BaseException:
            did_transition = did_transition or _resolve_wake_transition(
                mgr,
                wake_attempted=wake_attempted,
                existing_prior_state=existing_prior_state,
                created_vm=created_vm,
            )
            boot_transition["prior_state"] = existing_prior_state
            boot_transition["did_transition"] = did_transition
            raise
        finally:
            # An interrupt inside an exception handler can bypass its ledger
            # update. Snapshot wake evidence before the manager is reused.
            if self._active_boot_ctx is boot_ctx:
                try:
                    _ = self.last_boot_transition
                finally:
                    boot_ctx["finalized"] = True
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
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="stop-device",
                device=clean_name,
                detail=f"Dry-run: would {verb} KVM VM {clean_name!r}",
                duration_ms=self._duration_ms(started),
                data={
                    "dry_run": True,
                    "standby": effective_standby,
                    "lifecycle_transition": "noop",
                    "prior_state": "unknown",
                },
            )

        prior_state = "unknown"
        try:
            mgr = self._get_vm_manager()
            existing: Mapping[str, Any] | None = None
            try:
                raw_vms = mgr.list_vms()
                if isinstance(raw_vms, list):
                    existing = next(
                        (
                            vm
                            for vm in raw_vms
                            if isinstance(vm, Mapping) and vm.get("name") == clean_name
                        ),
                        None,
                    )
            except (SimboxError, OSError):
                existing = None

            if existing is not None:
                prior_state = _normalize_vm_state(existing)

            if effective_standby:
                if existing is not None and prior_state in {"paused", "stopped"}:
                    return DriverActionResult(
                        ok=True,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="stop-device",
                        device=clean_name,
                        detail=f"KVM VM {clean_name!r} is already {prior_state}",
                        duration_ms=self._duration_ms(started),
                        data={
                            "standby": True,
                            "lifecycle_transition": "already_stopped",
                            "prior_state": prior_state,
                        },
                    )
                res = mgr.standby_vm(clean_name)
                return DriverActionResult(
                    ok=True,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=clean_name,
                    detail=(
                        f"Placed KVM VM {clean_name!r} into QMP standby "
                        f"(status={res.get('status', 'paused')})"
                    ),
                    duration_ms=self._duration_ms(started),
                    data={
                        "standby": True,
                        "lifecycle_transition": "stopped",
                        "prior_state": prior_state,
                        "result": sanitize_action_field(res),
                    },
                )

            if existing is not None and prior_state == "stopped":
                return DriverActionResult(
                    ok=True,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="stop-device",
                    device=clean_name,
                    detail=f"KVM VM {clean_name!r} is already stopped",
                    duration_ms=self._duration_ms(started),
                    data={
                        "standby": False,
                        "output": "",
                        "lifecycle_transition": "already_stopped",
                        "prior_state": "stopped",
                    },
                )

            output = mgr.stop_vm(clean_name)
            clean_out = sanitize_detail(output)
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="stop-device",
                device=clean_name,
                detail=clean_out or f"Stopped KVM VM {clean_name!r}",
                duration_ms=self._duration_ms(started),
                data={
                    "standby": False,
                    "output": clean_out,
                    "lifecycle_transition": "stopped",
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
                    "standby": effective_standby,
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
        guest_simulator: str | None = None,
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        clean_path = validate_driver_path(app_path, "app_path")
        clean_timeout = validate_positive_timeout(timeout, "timeout", error_cls=FabricError)
        clean_sim = (
            _validate_guest_simulator_target(guest_simulator)
            if guest_simulator is not None
            else None
        )

        started = time.monotonic()
        quoted_path = _quote_cli_arg(clean_path)
        if clean_sim is None:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="install-app",
                device=clean_name,
                detail=(
                    f"KVM VM {clean_name!r} manages a macOS VM lifecycle, not an individual "
                    "guest simulator. Specify an explicit guest simulator target via "
                    f"'simbox iphone install {clean_name} <udid-or-name> "
                    f"{quoted_path}' or pass guest_simulator=<udid-or-name>."
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "requires_guest_simulator_target": True,
                    "app_path": str(clean_path),
                },
            )

        quoted_sim = _quote_cli_arg(clean_sim)
        bridge = self._resolve_iphone_bridge(clean_name)
        if bridge is None:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="install-app",
                device=clean_name,
                detail=(
                    f"VM {clean_name!r} has no registered guest SSH bridge record. "
                    f"Register the VM with 'simbox vm register {clean_name}' or install over "
                    f"guest SSH using 'simbox iphone install {clean_name} "
                    f"{quoted_sim} {quoted_path}'."
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "requires_guest_ssh_bridge": True,
                    "guest_simulator": clean_sim,
                    "app_path": str(clean_path),
                },
            )

        try:
            output = bridge.install_app(clean_sim, clean_path, timeout=clean_timeout)
            clean_out = sanitize_detail(output)
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="install-app",
                device=clean_name,
                detail=clean_out
                or (
                    f"Installed {clean_path.name} on guest simulator "
                    f"{clean_sim!r} in {clean_name!r}"
                ),
                duration_ms=self._duration_ms(started),
                artifacts=(str(clean_path),),
                data={
                    "guest_simulator": clean_sim,
                    "app_path": str(clean_path),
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
                    "guest_simulator": clean_sim,
                    "app_path": str(clean_path),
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
        guest_simulator: str | None = None,
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        clean_bundle = validate_driver_bundle_id(bundle_id)
        clean_args = validate_driver_launch_args(args)
        clean_timeout = validate_positive_timeout(timeout, "timeout", error_cls=FabricError)
        clean_sim = (
            _validate_guest_simulator_target(guest_simulator)
            if guest_simulator is not None
            else None
        )

        started = time.monotonic()
        quoted_bundle = _quote_cli_arg(clean_bundle)
        if clean_sim is None:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="launch-app",
                device=clean_name,
                detail=(
                    f"KVM VM {clean_name!r} manages a macOS VM lifecycle, not an individual "
                    "guest simulator. Specify an explicit guest simulator target via "
                    f"'simbox iphone launch {clean_name} <udid-or-name> "
                    f"{quoted_bundle}' or pass guest_simulator=<udid-or-name>."
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "requires_guest_simulator_target": True,
                    "bundle_id": clean_bundle,
                },
            )

        quoted_sim = _quote_cli_arg(clean_sim)
        bridge = self._resolve_iphone_bridge(clean_name)
        if bridge is None:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="launch-app",
                device=clean_name,
                detail=(
                    f"VM {clean_name!r} has no registered guest SSH bridge record. "
                    f"Register the VM with 'simbox vm register {clean_name}' or launch over "
                    f"guest SSH using 'simbox iphone launch {clean_name} "
                    f"{quoted_sim} {quoted_bundle}'."
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "requires_guest_ssh_bridge": True,
                    "guest_simulator": clean_sim,
                    "bundle_id": clean_bundle,
                },
            )

        try:
            output = bridge.launch_app(
                clean_sim, clean_bundle, args=clean_args, timeout=clean_timeout
            )
            clean_out = sanitize_detail(output)
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="launch-app",
                device=clean_name,
                detail=clean_out
                or f"Launched {clean_bundle} on guest simulator {clean_sim!r} in {clean_name!r}",
                duration_ms=self._duration_ms(started),
                data={
                    "guest_simulator": clean_sim,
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
                data={
                    "guest_simulator": clean_sim,
                    "bundle_id": clean_bundle,
                    "error_type": type(exc).__name__,
                },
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
        clean_timeout = validate_positive_timeout(timeout, "timeout", error_cls=FabricError)
        clean_sim = (
            _validate_guest_simulator_target(guest_simulator)
            if guest_simulator is not None
            else None
        )

        started = time.monotonic()
        quoted_out = _quote_cli_arg(clean_out)
        if clean_sim is None:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="screenshot",
                device=clean_name,
                detail=(
                    f"KVM VM {clean_name!r} manages a macOS VM lifecycle, not an individual "
                    "guest simulator. Capture a guest simulator screenshot explicitly via "
                    f"'simbox iphone screenshot {clean_name} <udid-or-name> "
                    f"--out {quoted_out}', pass guest_simulator=<udid-or-name>, or use "
                    f"'simbox vm screendump {clean_name} --out {quoted_out}' for a QMP framebuffer."
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "requires_guest_simulator_target": True,
                    "output_path": str(clean_out),
                },
            )

        bridge = self._resolve_iphone_bridge(clean_name)
        if bridge is None:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="screenshot",
                device=clean_name,
                detail=(
                    f"VM {clean_name!r} has no registered guest SSH bridge record. "
                    f"Register the VM with 'simbox vm register {clean_name}' to capture "
                    f"simulator screenshots via guest SSH, or use 'simbox vm screendump "
                    f"{clean_name} --out {quoted_out}' for a QMP framebuffer capture."
                ),
                duration_ms=self._duration_ms(started),
                data={
                    "requires_guest_ssh_bridge": True,
                    "guest_simulator": clean_sim,
                    "output_path": str(clean_out),
                },
            )

        try:
            saved_path = bridge.screenshot(clean_sim, clean_out, timeout=clean_timeout)
            saved_str = str(saved_path)
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id=self._node_id,
                action="screenshot",
                device=clean_name,
                detail=f"Captured guest simulator screenshot to {saved_str}",
                duration_ms=self._duration_ms(started),
                artifacts=(saved_str,),
                data={"guest_simulator": clean_sim, "output_path": saved_str},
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
                    "guest_simulator": clean_sim,
                    "output_path": str(clean_out),
                    "error_type": type(exc).__name__,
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
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="configure-ui",
                device=clean_name,
                detail=(
                    f"KVM VM {clean_name!r} requires guest_simulator=<udid-or-name> to configure "
                    "guest simulator UI axes."
                ),
                duration_ms=self._duration_ms(started),
                data={"requires_guest_simulator_target": True},
            )
        bridge = self._resolve_iphone_bridge(clean_name)
        if bridge is None:
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self._node_id,
                action="configure-ui",
                device=clean_name,
                detail=(
                    f"VM {clean_name!r} has no registered guest SSH bridge record; register it "
                    f"with 'simbox vm register {clean_name}' first."
                ),
                duration_ms=self._duration_ms(started),
                data={"requires_guest_ssh_bridge": True, "guest_simulator": clean_sim},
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
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self._node_id,
                        action="configure-ui",
                        device=clean_name,
                        detail=sanitize_detail(str(exc)),
                        duration_ms=self._duration_ms(started),
                        data={
                            "guest_simulator": clean_sim,
                            "error_type": type(exc).__name__,
                        },
                    )
                applied["posture"] = clean_posture
            else:
                unsupported_axes["posture"] = (
                    f"guest IphoneBridge does not support posture {clean_posture!r}"
                )
        if clean_app is not None:
            unsupported_axes["appearance"] = (
                f"guest IphoneBridge does not toggle appearance {clean_app!r} yet"
            )
        if clean_dt is not None:
            unsupported_axes["dynamic_type"] = (
                f"guest IphoneBridge does not toggle dynamic_type {clean_dt!r} yet"
            )
        if clean_loc is not None:
            unsupported_axes["locale"] = (
                f"guest IphoneBridge does not toggle locale {clean_loc!r} yet"
            )
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self._node_id,
            action="configure-ui",
            device=clean_name,
            detail=(
                f"Configured guest simulator {clean_sim!r} in VM {clean_name!r}: "
                + (", ".join(f"{k}={v}" for k, v in sorted(applied.items())) or "none")
            ),
            duration_ms=self._duration_ms(started),
            data={
                "guest_simulator": clean_sim,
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
        """Report honest a11y capture capability on the Linux KVM macOS VM driver."""
        clean_name = validate_driver_device_name(device_name)
        validate_positive_timeout(timeout, "timeout", error_cls=FabricError)
        started = time.monotonic()
        return DriverActionResult(
            ok=False,
            backend=self.backend,
            node_id=self._node_id,
            action="capture-a11y",
            device=clean_name,
            detail=(
                "linux-kvm-vm does not expose a native accessibility tree dump CLI; use "
                "linux-x86sim snapshot or 'simbox interop agent-device' for a11y capture."
            ),
            duration_ms=self._duration_ms(started),
            data={"supported": False, "unsupported": True, "elements": []},
        )


__all__ = [
    "LINUX_KVM_VM_SUPPORTED_PLATFORMS",
    "LINUX_KVM_VM_SUPPORTED_STEPS",
    "LinuxKvmVmDriver",
]

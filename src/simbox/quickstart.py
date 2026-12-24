"""Guided simulator setup and friendly device selection behind the everyday CLI commands.

``simbox setup`` is a loop over :func:`inspect_setup`: look at the host, run the first
unfinished step, look again. Every step is judged by the state of the machine rather than by
a saved progress file, so an interrupted setup resumes simply by running it again.
"""

from __future__ import annotations

import os
import re
import shlex
import stat
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager, nullcontext, suppress
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.compat import (
    UPSTREAM_COMPAT_BASELINES,
    assess_upstream_compatibility,
    normalize_version_tag,
)
from simbox.errors import HostCheckError, IphoneBridgeError, SimboxError, SubprocessError
from simbox.native.installer import get_x86sim_status, install_x86sim
from simbox.native.models import DEFAULT_IOS_RUNTIME_BUILD, check_x86sim_host_supported
from simbox.native.presets import (
    estimate_runtime_min_free_gb,
    list_native_device_presets,
    resolve_native_device_preset,
)
from simbox.native.xcode import setup_x86sim_xcode_parts
from simbox.paths import SIMBOX_X86SIM_BIN_ENV

if TYPE_CHECKING:
    from simbox.native.client import NativeSimulatorClient
    from simbox.native.models import (
        NativeDevicePreset,
        X86SimDevice,
        X86SimInstallStatus,
        X86SimReadiness,
    )
    from simbox.paths import SimboxPaths
    from simbox.turbo.client import NativeTurboClient

DEFAULT_DEVICE = "iphone"
XCODE_SOURCE_SUFFIXES: tuple[str, ...] = (".xip", ".app", ".pkg")
APPLE_LICENSING_URL = "https://github.com/anshpay/simbox/blob/main/NOTICE.md#apple-licensing-risks"
APPLE_LICENSING_SUMMARY = (
    "Apple restricts Xcode, SDKs, and simulator runtimes to Apple-branded hardware running "
    "macOS. Running extracted Apple components on Linux falls outside Apple's standard terms."
)

_APPLE_PARTS_CHECK = "Apple's simulator parts"
_DEVICE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")
_RUNTIME_SIZE_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*GB\s+download")
_XCODE_EXTRACT_TIMEOUT = 3600.0
_DEV_TOOLS_TIMEOUT = 7200.0
_XCODE_DOWNLOAD_HINT = (
    "Download Xcode 27 (.xip) from https://developer.apple.com/download/all/ "
    "(a free Apple ID works), then run: simbox setup --xcode /path/to/Xcode.xip"
)


class StepState(StrEnum):
    DONE = "done"
    TODO = "todo"
    BLOCKED = "blocked"  # needs something only the user can provide
    PENDING = "pending"  # cannot be checked until an earlier step is done


@dataclass(frozen=True)
class SetupStep:
    """One setup requirement and whether this machine already meets it."""

    key: str
    title: str
    state: StepState
    detail: str = ""
    fix: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "title": self.title,
            "state": self.state.value,
            "detail": self.detail,
            "fix": self.fix or None,
        }


@dataclass(frozen=True)
class SetupTarget:
    """The simulator that setup is preparing."""

    name: str
    model: str
    preset: NativeDevicePreset | None
    exists: bool

    @property
    def runtime_build(self) -> str:
        return self.preset.recommended_runtime if self.preset else DEFAULT_IOS_RUNTIME_BUILD

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "model": self.model,
            "runtime": self.runtime_build,
            "exists": self.exists,
        }


@dataclass(frozen=True)
class DownloadItem:
    """One component that setup will download or extract before running."""

    step_key: str
    component: str
    size: str
    reason: str
    involves_apple: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_key": self.step_key,
            "component": self.component,
            "size": self.size,
            "reason": self.reason,
            "involves_apple": self.involves_apple,
        }


def plan_downloads(plan: SetupPlan) -> tuple[DownloadItem, ...]:
    """Return unfinished download/extraction items with approximate sizes and reasons."""
    items: list[DownloadItem] = []
    for step in plan.steps:
        if step.state is StepState.DONE:
            continue
        if step.key == "engine":
            if step.state is StepState.BLOCKED:
                continue  # the user has to act first
            items.append(
                DownloadItem(
                    step_key="engine",
                    component="x86sim simulator engine",
                    size="~150-250 MB",
                    reason="Runs Apple simulators natively on Linux without a macOS VM",
                    involves_apple=False,
                )
            )
        elif step.key == "apple-parts":
            if step.state is StepState.TODO:
                size = "~1-2 GB unpacked from local Xcode"
                reason = "Provides CoreSimulator frameworks and simulator system assets"
            elif step.state is StepState.PENDING:
                if step.detail.startswith("will check whether "):
                    size = "checked after engine install (local --xcode provided)"
                    reason = (
                        "Checked after engine install; skips Apple download using local --xcode"
                    )
                else:
                    size = "checked after engine install (only if needed)"
                    reason = (
                        "Checked after engine install; only requires Xcode.xip if assets are "
                        "missing"
                    )
            else:
                size = "~7-12 GB Xcode.xip from Apple"
                reason = "Provides CoreSimulator frameworks and simulator system assets"
            items.append(
                DownloadItem(
                    step_key="apple-parts",
                    component="Apple simulator parts",
                    size=size,
                    reason=reason,
                    involves_apple=True,
                )
            )
        elif step.key == "dev-tools":
            items.append(
                DownloadItem(
                    step_key="dev-tools",
                    component="Swift, xtool, and iOS SDK",
                    size="~1.5-2.5 GB",
                    reason="Compiles Swift/SwiftUI iOS apps on Linux for the simulator",
                    involves_apple=True,
                )
            )
        elif step.key == "runtime":
            match = _RUNTIME_SIZE_RE.search(step.detail)
            size = f"{match.group(1)} GB" if match is not None else "~7-9 GB"
            items.append(
                DownloadItem(
                    step_key="runtime",
                    component=f"Apple runtime ({plan.target.runtime_build})",
                    size=size,
                    reason=f"OS image required to boot {plan.target.model}",
                    involves_apple=True,
                )
            )
    return tuple(items)


@dataclass(frozen=True)
class SetupPlan:
    """Snapshot of every setup step for one target simulator."""

    target: SetupTarget
    steps: tuple[SetupStep, ...]
    devices: tuple[X86SimDevice, ...] = ()

    @property
    def ready(self) -> bool:
        return all(step.state is StepState.DONE for step in self.steps)

    @property
    def next_step(self) -> SetupStep | None:
        actionable = (StepState.TODO, StepState.BLOCKED)
        return next((step for step in self.steps if step.state in actionable), None)

    @property
    def blocker(self) -> SetupStep | None:
        return next((step for step in self.steps if step.state is StepState.BLOCKED), None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ready": self.ready,
            "target": self.target.to_dict(),
            "steps": [step.to_dict() for step in self.steps],
            "downloads": [item.to_dict() for item in plan_downloads(self)],
            "apple_licensing_url": APPLE_LICENSING_URL,
        }


@dataclass(frozen=True)
class SetupOptions:
    """User choices that shape a setup run."""

    device: str | None = None
    xcode_source: Path | None = None
    dev_tools: bool = False
    gpu: str | None = None
    engine_tag: str | None = None


def find_xcode_archive(search_dirs: Sequence[Path] | None = None) -> Path | None:
    """Return the newest ``Xcode*.xip`` in the current directory or ``~/Downloads``."""
    if search_dirs is None:
        dirs = [Path.cwd()]
        with suppress(RuntimeError, OSError):
            dirs.append(Path.home() / "Downloads")
    else:
        dirs = list(search_dirs)
    found: list[tuple[float, Path]] = []
    for directory in dirs:
        try:
            found.extend(
                (path.stat().st_mtime, path)
                for path in directory.glob("Xcode*.xip")
                if path.is_file()
            )
        except OSError:
            continue
    return max(found)[1] if found else None


def validate_xcode_source(path: Path) -> Path:
    """Reject a missing or unsupported ``--xcode`` path before any long-running work starts."""
    if path.suffix.lower() not in XCODE_SOURCE_SUFFIXES:
        raise SimboxError(
            f"Unsupported Xcode source: {path}",
            hint="Pass Xcode.xip, Xcode.app, or XcodeSystemResources.pkg.",
        )
    try:
        mode = path.stat().st_mode
    except FileNotFoundError as exc:
        raise SimboxError(
            f"Xcode source does not exist: {path}", hint=_XCODE_DOWNLOAD_HINT
        ) from exc
    except OSError as exc:
        raise SimboxError(f"Cannot read Xcode source {path}: {exc}") from exc
    if path.suffix.lower() == ".app":
        if not stat.S_ISDIR(mode):
            raise SimboxError(f"Expected an Xcode application directory: {path}")
    elif not stat.S_ISREG(mode):
        raise SimboxError(f"Expected a regular Xcode archive file: {path}")
    return path.absolute()


def _preset_for_model(model: str) -> NativeDevicePreset | None:
    return next((p for p in list_native_device_presets() if p.model == model), None)


def resolve_setup_target(requested: str | None, devices: Sequence[X86SimDevice]) -> SetupTarget:
    """Turn ``ipad`` / ``watch`` / an existing device name into a concrete setup target."""

    def _existing(device: X86SimDevice) -> SetupTarget:
        return SetupTarget(device.name, device.model, _preset_for_model(device.model), exists=True)

    if requested is None:
        if devices:
            return _existing(next((d for d in devices if d.state == "running"), devices[0]))
        requested = DEFAULT_DEVICE

    named = next((d for d in devices if d.name == requested), None)
    if named is not None:
        return _existing(named)

    preset = resolve_native_device_preset(requested)
    if preset is None:
        hint = "Try iphone, ipad, watch, tv, vision, or any name from 'simbox native presets'."
        if requested.strip().lower() == "android":
            hint += (
                " For Android, use 'simbox verify --platform android --backend android "
                "--app ./app.apk' with two eligible nodes."
            )
        raise HostCheckError(f"Unknown device {requested!r}", hint=hint)
    same_model = next((d for d in devices if d.model == preset.model), None)
    if same_model is not None:
        return _existing(same_model)
    slug = requested.strip().lower()
    name = slug if _DEVICE_NAME_RE.match(slug) else preset.alias
    return SetupTarget(name, preset.model, preset, exists=False)


def _runtime_in_readiness(readiness: X86SimReadiness, build: str) -> bool:
    pattern = re.compile(rf"(?<![A-Za-z0-9]){re.escape(build)}(?![A-Za-z0-9])")
    return any(
        item.level != "fail" and item.name.startswith("Runtime") and pattern.search(item.detail)
        for item in readiness.checks
    )


def _engine_step(
    engine: X86SimInstallStatus,
    options: SetupOptions,
    native: NativeSimulatorClient,
    devices: Sequence[X86SimDevice],
) -> SetupStep:
    """Check the installed x86sim against the user's pinned release, or simbox's own."""
    key, title = "engine", "Simulator engine"
    wanted = options.engine_tag or UPSTREAM_COMPAT_BASELINES["x86sim"].verified_tag
    reported = engine.version or native.engine_version()
    version = normalize_version_tag(reported)
    if version is not None and version == normalize_version_tag(wanted):
        return SetupStep(key, title, StepState.DONE, f"x86sim {version}")

    if version:
        found = f"x86sim {version}"
    elif reported is None:
        found = "an x86sim too old to report its version"
    else:
        found = "an x86sim whose version Simbox cannot read"
    detail = f"found {found}, but {'you pinned' if options.engine_tag else 'Simbox needs'} {wanted}"
    fix = ""
    # Any state but "off" has engine processes, for example "starting" or "unresponsive".
    stops = " && ".join(
        f"simbox native stop {shlex.quote(device.name)}"
        for device in devices
        if device.state != "off"
    )
    if os.environ.get(SIMBOX_X86SIM_BIN_ENV, "").strip():
        fix = (
            f"{SIMBOX_X86SIM_BIN_ENV} chooses this copy. Unset it to let Simbox install {wanted}, "
            f"or point it at an x86sim {wanted} binary."
        )
    elif (
        options.engine_tag is None
        and reported is not None
        # A version that cannot be read or ordered may be newer too.
        and assess_upstream_compatibility("x86sim", version).status != "older"
    ):
        switch = "simbox engine install --backend x86sim"
        fix = f"To switch to the version Simbox needs: {f'{stops} && ' if stops else ''}{switch}"
        if version:
            fix += f". To keep yours, untested with Simbox: export SIMBOX_X86SIM_TAG=v{version}"
    elif stops:
        fix = f"Stop your simulators before the engine is replaced: {stops}"
    if fix:
        return SetupStep(key, title, StepState.BLOCKED, detail, fix=fix)
    return SetupStep(key, title, StepState.TODO, detail)


def _apple_parts_step(
    native: NativeSimulatorClient,
    readiness: X86SimReadiness,
    target: SetupTarget,
    xcode_source: Path | None,
) -> SetupStep:
    key, title = "apple-parts", "Apple simulator parts"
    missing = "not extracted yet"
    if _APPLE_PARTS_CHECK not in readiness.missing_assets:
        needs_model = target.preset is not None and target.preset.requires_3d_model is not None
        if not needs_model or native.duo_readiness(resolve_url=False).v68_usdz_present:
            return SetupStep(key, title, StepState.DONE, "no extraction needed")
        missing = f"{target.model} also needs its 3D hinge model"
    if xcode_source is not None:
        return SetupStep(key, title, StepState.TODO, f"{missing}; will use {xcode_source}")
    return SetupStep(
        key, title, StepState.BLOCKED, f"{missing}; they come from Xcode", fix=_XCODE_DOWNLOAD_HINT
    )


def _dev_tools_step(turbo: NativeTurboClient, xcode_source: Path | None) -> SetupStep:
    key, title = "dev-tools", "App build tools"
    doc = turbo.dev_status()
    if doc.get("ready_sim") is True:
        return SetupStep(key, title, StepState.DONE, "Swift, xtool and the iOS SDK are installed")
    pieces = doc.get("pieces")
    sdk_ok = any(
        isinstance(piece, dict) and piece.get("id") == "sdk" and piece.get("state") == "ok"
        for piece in (pieces if isinstance(pieces, list) else [])
    )
    has_xip = xcode_source is not None and xcode_source.suffix.lower() == ".xip"
    if sdk_ok or has_xip:
        return SetupStep(key, title, StepState.TODO, "Swift, xtool and the iOS SDK")
    return SetupStep(
        key,
        title,
        StepState.BLOCKED,
        "the iOS SDK is built from Xcode.xip",
        fix=_XCODE_DOWNLOAD_HINT.replace("simbox setup", "simbox setup --dev"),
    )


def _runtime_step(
    native: NativeSimulatorClient, readiness: X86SimReadiness, target: SetupTarget
) -> SetupStep:
    key, title, build = "runtime", "Apple runtime", target.runtime_build
    if _runtime_in_readiness(readiness, build):
        return SetupStep(key, title, StepState.DONE, f"{build} installed")
    size_gb: float | None = None
    try:
        entry = next((rt for rt in native.list_runtimes("all") if rt.build == build), None)
    except (HostCheckError, SubprocessError, IphoneBridgeError):
        entry = None  # catalog needs the network; the download step reports real failures
    if entry is not None:
        if entry.downloaded:
            return SetupStep(key, title, StepState.DONE, f"{build} installed")
        size_gb = entry.size_gb
    free_gb = estimate_runtime_min_free_gb(build, size_gb=size_gb, conservative=size_gb is None)
    download = f"{size_gb:g} GB download, " if size_gb else "multi-GB download, "
    return SetupStep(
        key, title, StepState.TODO, f"{build}: {download}{free_gb:g} GB free disk while unpacking"
    )


def inspect_setup(
    paths: SimboxPaths,
    options: SetupOptions,
    *,
    native: NativeSimulatorClient,
    turbo: NativeTurboClient | None = None,
) -> SetupPlan:
    """Inspect this machine and report which setup steps remain. Changes nothing."""
    if options.dev_tools and turbo is None:
        raise ValueError("inspect_setup(dev_tools=True) requires a turbo client")

    supported, host_note, host_hint = check_x86sim_host_supported()
    if not supported:
        step = SetupStep("host", "Linux host", StepState.BLOCKED, host_note, fix=host_hint)
        return SetupPlan(resolve_setup_target(options.device, ()), (step,))

    engine = get_x86sim_status(paths)
    if not engine.installed:
        engine_step = SetupStep("engine", "Simulator engine", StepState.TODO, "x86sim from GitHub")
        if chosen := os.environ.get(SIMBOX_X86SIM_BIN_ENV, "").strip():
            engine_step = replace(
                engine_step,
                state=StepState.BLOCKED,
                detail=f"{SIMBOX_X86SIM_BIN_ENV} is {chosen}, which is not a program that can run",
                fix=f"Correct it, or let Simbox install the engine: unset {SIMBOX_X86SIM_BIN_ENV}",
            )
        later = "checked once the engine is installed"
        requested = options.device
        if (
            requested is None
            or requested.strip().lower() == "android"
            or resolve_native_device_preset(requested) is not None
        ):
            target = resolve_setup_target(requested, ())
        else:
            # May name a device left from an earlier install; only the engine can list those.
            target = SetupTarget(requested, requested, None, exists=False)
        free_gb = estimate_runtime_min_free_gb(target.runtime_build, conservative=True)
        if options.xcode_source:
            parts = f"will check whether {options.xcode_source} is needed"
        elif target.preset and target.preset.requires_3d_model:
            parts = "this device needs Xcode.xip (free Apple account)"
        else:
            parts = "older x86sim versions may need Xcode.xip (free Apple account)"
        steps = [
            SetupStep("host", "Linux host", StepState.DONE, host_note),
            engine_step,
            SetupStep("apple-parts", "Apple simulator parts", StepState.PENDING, parts),
            SetupStep(
                "runtime",
                "Apple runtime",
                StepState.PENDING,
                f"multi-GB download, allow {free_gb:g} GB free while unpacking",
            ),
            SetupStep("device", "Simulator", StepState.PENDING, later),
        ]
        if options.dev_tools:
            sdk = "a new iOS SDK needs Xcode.xip from Apple (free Apple account)"
            steps.insert(3, SetupStep("dev-tools", "App build tools", StepState.PENDING, sdk))
        return SetupPlan(target, tuple(steps))

    readiness = native.status(no_aot=True)
    devices = tuple(native.list_devices())
    target = resolve_setup_target(options.device, devices)
    engine_step = _engine_step(engine, options, native, devices)

    if readiness.host_capable:
        host = SetupStep("host", "Linux host", StepState.DONE, readiness.gpu_summary or host_note)
    else:
        failed = [
            item
            for item in readiness.checks
            if item.level == "fail" and item.name not in readiness.missing_assets
        ]
        host = SetupStep(
            "host",
            "Linux host",
            StepState.BLOCKED,
            "; ".join(f"{item.name}: {item.detail}" for item in failed) or "not ready",
            fix="; ".join(item.fix for item in failed if item.fix)
            or "Run 'simbox native status' for details.",
        )

    steps = [
        host,
        engine_step,
        _apple_parts_step(native, readiness, target, options.xcode_source),
    ]
    if options.dev_tools and turbo is not None:
        steps.append(_dev_tools_step(turbo, options.xcode_source))
    steps.append(_runtime_step(native, readiness, target))
    steps.append(
        SetupStep(
            "device",
            "Simulator",
            StepState.DONE if target.exists else StepState.TODO,
            f"{target.name} ({target.model})",
        )
    )
    if engine_step.state is StepState.TODO:
        # The engine about to be replaced may ask for things the new one does not.
        steps = [
            replace(step, state=StepState.PENDING, detail="checked again after the engine", fix="")
            if step.state is StepState.BLOCKED
            else step
            for step in steps
        ]
    return SetupPlan(target, tuple(steps), devices)


def _check_engine_again(
    paths: SimboxPaths, options: SetupOptions, native: NativeSimulatorClient
) -> None:
    """Stop if another terminal started a simulator or changed the engine meanwhile."""
    engine = get_x86sim_status(paths)
    if engine.installed:
        step = _engine_step(engine, options, native, native.list_devices())
        # Anything but "still to replace" means it changed since setup looked.
        if step.state is not StepState.TODO:
            hint = step.fix or "Another terminal installed it. Run the command again."
            raise HostCheckError(f"{step.title}: {step.detail}", hint=hint)


def _execute_step(
    step: SetupStep,
    plan: SetupPlan,
    paths: SimboxPaths,
    options: SetupOptions,
    *,
    native: NativeSimulatorClient,
    turbo: NativeTurboClient | None,
    download_progress: Callable[[int, int | None], None] | None = None,
    stream_runtime_progress: bool = False,
) -> str | None:
    """Carry out one step and return an optional note to show if it did not take effect."""
    if step.key == "engine":
        install_x86sim(
            paths,
            tag=options.engine_tag,
            progress=download_progress,
            before_activate=lambda: _check_engine_again(paths, options, native),
        )
    elif step.key == "apple-parts" and options.xcode_source is not None:
        result = setup_x86sim_xcode_parts(
            options.xcode_source,
            include_3d_models=True,
            paths=paths,
            timeout=_XCODE_EXTRACT_TIMEOUT,
        )
        warning = result.get("models_warning")
        return warning if isinstance(warning, str) else None
    elif step.key == "dev-tools" and turbo is not None:
        source = options.xcode_source
        xip = source if source is not None and source.suffix.lower() == ".xip" else None
        turbo.dev_setup("all", xip_path=xip, timeout=_DEV_TOOLS_TIMEOUT)
    elif step.key == "runtime":
        if stream_runtime_progress:
            native.fetch_runtime(plan.target.runtime_build, stream_progress=True)
        else:
            native.fetch_runtime(plan.target.runtime_build)
    elif step.key == "device":
        native.create_device(plan.target.name, plan.target.model, gpu=options.gpu)
    else:
        raise SimboxError(f"Setup cannot complete step {step.title!r} automatically")
    return None


def raise_if_blocked(plan: SetupPlan) -> None:
    """Stop with instructions when a step needs something only the user can provide."""
    blocker = plan.blocker
    if blocker is not None:
        raise HostCheckError(f"{blocker.title}: {blocker.detail}", hint=blocker.fix or None)


def run_setup(
    paths: SimboxPaths,
    options: SetupOptions,
    *,
    native: NativeSimulatorClient,
    turbo: NativeTurboClient | None = None,
    progress: Callable[[SetupStep], AbstractContextManager[None]] | None = None,
    download_progress: Callable[[int, int | None], None] | None = None,
    stream_runtime_progress: bool = False,
) -> SetupPlan:
    """Run the remaining setup steps in order and return the finished plan."""
    attempted: dict[str, str | None] = {}
    current = inspect_setup(paths, options, native=native, turbo=turbo)
    while (step := current.next_step) is not None:
        raise_if_blocked(current)
        if step.key in attempted:
            note = attempted[step.key]
            raise SimboxError(
                f"{step.title} ran but is still incomplete: {note or step.detail}",
                hint="Run 'simbox native status' for details, then 'simbox setup' to try again.",
            )
        with progress(step) if progress is not None else nullcontext():
            attempted[step.key] = _execute_step(
                step,
                current,
                paths,
                options,
                native=native,
                turbo=turbo,
                download_progress=download_progress,
                stream_runtime_progress=stream_runtime_progress,
            )
        current = inspect_setup(paths, options, native=native, turbo=turbo)
    return current


def require_engine(paths: SimboxPaths) -> None:
    """Point users at ``simbox setup`` when the simulator engine is not installed."""
    if not get_x86sim_status(paths).installed:
        raise HostCheckError("Simulators are not set up yet", hint="Run 'simbox setup' first.")


def require_bootable(native: NativeSimulatorClient) -> None:
    """Fail early, with a next step, when a simulator cannot boot on this machine."""
    readiness = native.status(no_aot=True)
    if readiness.missing_assets:
        raise HostCheckError(
            f"Setup is not finished; missing: {', '.join(readiness.missing_assets)}",
            hint="Run 'simbox setup' to see what is left.",
        )


def select_device(
    devices: Sequence[X86SimDevice],
    requested: str | None,
    *,
    running_only: bool = False,
) -> X86SimDevice:
    """Pick a device by name, by kind (``ipad``), or implicitly when there is only one choice."""
    if requested is not None:
        named = next((d for d in devices if d.name == requested), None)
        if named is not None:
            candidates = [named]
        else:
            preset = resolve_native_device_preset(requested)
            candidates = [d for d in devices if preset is not None and d.model == preset.model]
            if not candidates:
                raise HostCheckError(
                    f"No simulator called {requested!r}",
                    hint=f"Run 'simbox setup {requested}' to create it."
                    if preset is not None
                    else "Run 'simbox status' to see your simulators.",
                )
    else:
        candidates = list(devices)
        if not candidates:
            raise HostCheckError("You have no simulators yet", hint="Run 'simbox setup' first.")

    running = [d for d in candidates if d.state == "running"]
    if running_only:
        if not running:
            label = candidates[0].name if len(candidates) == 1 else None
            raise HostCheckError(
                f"{label} is not running" if label else "No simulator is running",
                hint=f"Start it with 'simbox start{f' {label}' if label else ' <name>'}'.",
            )
        candidates = running
    if len(candidates) > 1:
        names = ", ".join(d.name for d in candidates)
        raise HostCheckError(
            f"Several simulators match: {names}",
            hint="Name one, or set a default with SIMBOX_DEVICE or 'device' in config.toml.",
        )
    return candidates[0]


__all__ = [
    "APPLE_LICENSING_SUMMARY",
    "APPLE_LICENSING_URL",
    "DEFAULT_DEVICE",
    "DownloadItem",
    "SetupOptions",
    "SetupPlan",
    "SetupStep",
    "SetupTarget",
    "StepState",
    "find_xcode_archive",
    "inspect_setup",
    "plan_downloads",
    "raise_if_blocked",
    "require_bootable",
    "require_engine",
    "resolve_setup_target",
    "run_setup",
    "select_device",
    "validate_xcode_source",
]

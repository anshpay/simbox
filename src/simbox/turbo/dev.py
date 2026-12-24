"""Mac-free Apple developer loop: Swift, xtool, XCTest, RN/Expo, Flutter, and device deploy."""

from __future__ import annotations

import os
import re
import shlex
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from simbox.core.fs import ensure_free_disk_space
from simbox.core.validate import has_control_chars
from simbox.errors import HostCheckError
from simbox.native.models import (
    resolve_swift_binary,
    run_x86sim,
    validate_bundle_id,
    validate_device_name,
    validate_model_name,
    validate_non_neg_int,
    validate_path,
    validate_timeout,
    validate_url,
)
from simbox.native.xcode import x86sim_data_dir
from simbox.turbo.freeze import (
    MAX_PASSTHROUGH_ARGS,
    VALID_DEV_MODES,
    VALID_DEV_NOSDK_COMMANDS,
    VALID_DEV_PLATFORMS,
    VALID_DEV_SETUP_STEPS,
    validate_abs_path_arg,
    validate_dart_define,
    validate_device_host,
    validate_filter_text,
    validate_ipsw_build,
    validate_non_flag_text,
    validate_passthrough_args,
    validate_safe_name,
    validate_tcp_port,
    validate_udid,
    validate_value_text,
    validate_xcode_target_name,
)
from simbox.turbo.maui import inspect_maui_project, install_maui_workload, managed_sdk
from simbox.turbo.runtime import TurboRuntimeBase

_MAX_PASSTHROUGH_ARGS = MAX_PASSTHROUGH_ARGS
_run_x86sim = run_x86sim
_validate_abs_path_arg = validate_abs_path_arg
_validate_model_name = validate_model_name

_VALID_DEV_MODES = VALID_DEV_MODES
_VALID_DEV_NOSDK_COMMANDS = VALID_DEV_NOSDK_COMMANDS
_VALID_DEV_PLATFORMS = VALID_DEV_PLATFORMS
_VALID_DEV_SETUP_STEPS = VALID_DEV_SETUP_STEPS
_validate_bundle_id = validate_bundle_id
_validate_dart_define = validate_dart_define
_validate_device_host = validate_device_host
_validate_device_name = validate_device_name
_validate_filter_text = validate_filter_text
_validate_ipsw_build = validate_ipsw_build
_validate_non_flag_text = validate_non_flag_text
_validate_non_neg_int = validate_non_neg_int
_validate_passthrough_args = validate_passthrough_args
_validate_path = validate_path
_validate_safe_name = validate_safe_name
_validate_tcp_port = validate_tcp_port
_validate_timeout = validate_timeout
_validate_udid = validate_udid
_validate_url = validate_url
_validate_value_text = validate_value_text
_validate_xcode_target_name = validate_xcode_target_name

_XCTEST_PLATFORM_PIECE_ID = "xctest-platform"
_XCTEST_PLATFORMS_ENV = "X86SIM_XCTEST_PLATFORMS"
_XCTEST_FRAMEWORK_REL = Path("Developer/Library/Frameworks/XCTest.framework")
_MAX_XTOOL_SDK_SCAN_ENTRIES = 64
_SWIFT_INSTALL_HINT = (
    "Install Swift with 'simbox dev setup swift' (or 'simbox dev setup toolchain'), "
    "then ensure the Swift bin directory is on PATH."
)
_MISSING_SWIFT_RE = re.compile(
    r"(?m)^(?:nice:\s+|env:\s+|(?:/[^\s:]+/)?(?:ba|da|z)?sh:\s+(?:line\s+\d+:\s+|\d+:\s+)?)?"
    r"'?swift'?:\s*(?:No such file or directory|command not found|not found)\b"
)


@dataclass(frozen=True)
class XctestPlatformProbe:
    """Where ``x86sim test`` looks for (and whether it finds) XCTest's platform files."""

    available: bool
    platform_dir: Path | None
    searched: tuple[Path, ...]
    override: Path | None
    suggested_xtool_platforms: Path | None = None


def _merged_child_env(env_overrides: Mapping[str, str] | None) -> dict[str, str]:
    """Return the child process environment (host env plus overrides)."""
    merged = dict(os.environ)
    if env_overrides:
        merged.update(env_overrides)
    return merged


def _resolve_child_home(merged: Mapping[str, str]) -> Path | None:
    """Resolve HOME from the merged child environment without raising on missing passwd entry."""
    raw_home = merged.get("HOME", "")
    if raw_home:
        if has_control_chars(raw_home):
            return None
        home_path = Path(raw_home)
        return home_path if home_path.is_absolute() else None
    try:
        return Path.home()
    except (RuntimeError, OSError):
        return None


def _has_xctest_framework(platform_dir: Path) -> bool:
    try:
        return (platform_dir / _XCTEST_FRAMEWORK_REL).is_dir()
    except (OSError, ValueError):
        return False


def _detect_xtool_platforms_dir(merged: Mapping[str, str]) -> Path | None:
    """Locate an extracted xtool SDK Platforms dir containing iPhoneSimulator XCTest frameworks."""
    raw_cache = merged.get("XDG_CACHE_HOME", "")
    cache_root: Path | None = None
    if raw_cache and not has_control_chars(raw_cache):
        candidate_cache = Path(raw_cache)
        if candidate_cache.is_absolute():
            cache_root = candidate_cache
    if cache_root is None:
        home = _resolve_child_home(merged)
        if home is not None:
            cache_root = home / ".cache"
    if cache_root is None:
        return None

    xtool_cache = cache_root / "xtool"
    try:
        if xtool_cache.is_symlink() or not xtool_cache.is_dir():
            return None
        entries = sorted(
            (
                entry
                for entry in xtool_cache.iterdir()
                if entry.name.startswith("darwin-") and entry.name.endswith(".xtoolsdk")
            ),
            key=lambda p: p.name,
            reverse=True,
        )[:_MAX_XTOOL_SDK_SCAN_ENTRIES]
    except (OSError, ValueError):
        return None

    for entry in entries:
        try:
            if entry.is_symlink() or not entry.is_dir():
                continue
        except (OSError, ValueError):
            continue
        platforms_dir = entry / "Developer" / "Platforms"
        if _has_xctest_framework(platforms_dir / "iPhoneSimulator.platform"):
            return platforms_dir
    return None


def _build_xctest_fetch_hint(suggested_platforms: Path | None) -> str:
    if suggested_platforms is not None:
        quoted = shlex.quote(str(suggested_platforms))
        return (
            f"Run `x86sim test fetch-platform ios --platform {quoted}` "
            f"(or set {_XCTEST_PLATFORMS_ENV}={quoted}): "
            "`simbox dev xctest` needs the iPhoneSimulator XCTest platform files."
        )
    return (
        "Run `x86sim test fetch-platform ios --platform <xtool SDK>/Developer/Platforms` "
        f"(or point {_XCTEST_PLATFORMS_ENV} at a copy of Xcode's Platforms): "
        "`simbox dev xctest` needs the iPhoneSimulator XCTest platform files."
    )


def _xctest_platform_candidates(
    env_overrides: Mapping[str, str] | None,
    *,
    binary_path: Path | None = None,
) -> tuple[tuple[Path, ...], Path | None, dict[str, str]]:
    """Mirror x86sim v0.12.9 find_platform() candidate order and mode semantics."""
    merged = _merged_child_env(env_overrides)
    candidates: list[Path] = []
    seen: set[Path] = set()
    override: Path | None = None

    def _add(path: Path) -> None:
        if path not in seen:
            seen.add(path)
            candidates.append(path)

    # 1. Explicit override (verbatim — upstream does not strip whitespace).
    raw_override = merged.get(_XCTEST_PLATFORMS_ENV, "")
    if raw_override and "\x00" not in raw_override:
        override = Path(raw_override)
        _add(override / "iPhoneSimulator.platform")
        _add(override)

    # 2. Standalone binary X86SIM_ROOT/sdks (AppRun overwrites X86SIM_ROOT with data dir).
    is_appimage = binary_path is not None and binary_path.name.lower().endswith(".appimage")
    if not is_appimage:
        raw_root = merged.get("X86SIM_ROOT", "")
        if raw_root and "\x00" not in raw_root:
            root_sdks = Path(raw_root) / "sdks"
            _add(root_sdks / "iPhoneSimulator.platform")
            _add(root_sdks)

    # 3. Managed x86sim data dir sdks (AppImage default + X86SIM_DATA/XDG_DATA_HOME).
    try:
        sdks = x86sim_data_dir(env_overrides) / "sdks"
    except (HostCheckError, OSError, ValueError):
        sdks = None
    if sdks is not None:
        _add(sdks / "iPhoneSimulator.platform")
        _add(sdks)

    # 4. Upstream xtool SwiftPM SDK fallback under child HOME.
    home = _resolve_child_home(merged)
    if home is not None:
        swiftpm_platform = (
            home
            / ".config"
            / "swiftpm"
            / "swift-sdks"
            / "darwin.artifactbundle"
            / "Developer"
            / "Platforms"
            / "iPhoneSimulator.platform"
        )
        _add(swiftpm_platform)

    return tuple(candidates), override, merged


def probe_xctest_platform(
    env_overrides: Mapping[str, str] | None = None,
    *,
    binary_path: Path | None = None,
) -> XctestPlatformProbe:
    """Check whether ``x86sim test`` can load XCTest for the iOS Simulator."""
    searched, override, merged = _xctest_platform_candidates(
        env_overrides,
        binary_path=binary_path,
    )
    for candidate in searched:
        if _has_xctest_framework(candidate):
            try:
                resolved = candidate.resolve()
            except (OSError, RuntimeError):
                resolved = candidate
            return XctestPlatformProbe(
                available=True,
                platform_dir=resolved,
                searched=searched,
                override=override,
                suggested_xtool_platforms=None,
            )
    suggested = _detect_xtool_platforms_dir(merged)
    return XctestPlatformProbe(
        available=False,
        platform_dir=None,
        searched=searched,
        override=override,
        suggested_xtool_platforms=suggested,
    )


def annotate_dev_status(
    doc: dict[str, Any],
    *,
    env_overrides: Mapping[str, str] | None = None,
    binary_path: Path | None = None,
) -> dict[str, Any]:
    """Augment x86sim's ``dev status`` with XCTest platform readiness (``ready_xctest``).

    Preserves upstream ``ready_sim`` so app build/run workflows remain accurately reported,
    while surfacing ``ready_xctest``, an ``xctest-platform`` piece, and an auto-detected
    ``fetch-platform`` hint when XCTest platform files are missing.
    """
    annotated = dict(doc)
    probe = probe_xctest_platform(env_overrides, binary_path=binary_path)
    if probe.available:
        state, detail, fix = "ok", f"XCTest platform at {probe.platform_dir}", ""
    else:
        state = "missing"
        detail = (
            "no XCTest platform in " + ", ".join(str(p) for p in probe.searched)
            if probe.searched
            else "no XCTest platform: x86sim's data directory could not be resolved"
        )
        fix = _build_xctest_fetch_hint(probe.suggested_xtool_platforms)

    raw_pieces = doc.get("pieces")
    pieces = list(raw_pieces) if isinstance(raw_pieces, list) else []
    pieces = [
        p for p in pieces if not (isinstance(p, dict) and p.get("id") == _XCTEST_PLATFORM_PIECE_ID)
    ]
    pieces.append(
        {
            "id": _XCTEST_PLATFORM_PIECE_ID,
            "title": "XCTest platform",
            "state": state,
            "detail": detail,
            "fix": fix,
        }
    )
    annotated["pieces"] = pieces
    annotated["ready_xctest"] = bool(doc.get("ready_sim") is True and probe.available)
    if not probe.available:
        annotated["xctest_hint"] = fix
    else:
        annotated.pop("xctest_hint", None)
    return annotated


class TurboDevMixin(TurboRuntimeBase):
    """Mac-free Swift, xtool, XCTest, React Native, Flutter, CocoaPods, and device methods."""

    def dev_status(self, *, timeout: float = 30.0) -> dict[str, Any]:
        doc = self._run_json(["dev", "status", "--json"], label="dev status", timeout=timeout)
        return annotate_dev_status(
            doc,
            env_overrides=self._effective_env(),
            binary_path=self.binary,
        )

    def dev_setup(
        self,
        step: str = "all",
        *,
        mode: str | None = None,
        xip_path: Path | str | None = None,
        ipsw: str | None = None,
        device_model: str | None = None,
        background: bool = False,
        timeout: float = 1800.0,
    ) -> str:
        if step not in _VALID_DEV_SETUP_STEPS:
            valid = ", ".join(sorted(_VALID_DEV_SETUP_STEPS))
            raise HostCheckError(f"Invalid dev setup step {step!r}; expected one of: {valid}")
        if mode is not None and mode not in _VALID_DEV_MODES:
            valid = ", ".join(sorted(_VALID_DEV_MODES))
            raise HostCheckError(f"Invalid dev setup mode {mode!r}; expected one of: {valid}")
        if xip_path is not None and mode == "no-xcode":
            raise HostCheckError(
                "Conflicting dev setup options: --xip cannot be used with --mode no-xcode"
            )
        if (ipsw is not None or device_model is not None) and mode == "full":
            raise HostCheckError(
                "Conflicting dev setup options: --ipsw/--device are only valid with --mode no-xcode"
            )
        if xip_path is not None and (ipsw is not None or device_model is not None):
            raise HostCheckError(
                "Conflicting dev setup options: --xip cannot be combined with --ipsw/--device"
            )
        if device_model is not None and ipsw is None:
            raise HostCheckError("--device requires --ipsw in --mode no-xcode")

        args = ["dev", "setup", step]
        if mode is not None:
            args.extend(["--mode", mode])
        if xip_path is not None:
            args.extend(["--xip", _validate_abs_path_arg(xip_path, "Xcode.xip")])
        if ipsw is not None:
            clean_ipsw = _validate_ipsw_build(ipsw)
            args.append(f"--ipsw={clean_ipsw}" if clean_ipsw else "--ipsw")
        if device_model is not None:
            args.extend(["--device", _validate_model_name(device_model)])
        if background:
            args.append("--bg")
        return self._run(args, timeout=timeout).strip()

    def dev_maui_setup(self, *, timeout: float = 1800.0) -> str:
        """Install the MAUI iOS workload into x86Sim's SDK under one deadline."""
        deadline = time.monotonic() + _validate_timeout(timeout)
        env = _merged_child_env(self._effective_env())
        sdk = managed_sdk(env)
        try:
            ensure_free_disk_space(sdk, 2 * 1024**3)
        except OSError as exc:
            raise HostCheckError(f"Cannot check disk space for {sdk}: {exc}") from exc
        setup = self.dev_setup("dotnet", timeout=deadline - time.monotonic())
        workload = install_maui_workload(sdk, env, deadline - time.monotonic())
        return f"{setup}\n{workload}".strip()

    def dev_maui(
        self,
        action: str,
        project: Path | str = ".",
        *,
        device: str | None = None,
        start: bool = False,
        release: bool = False,
        timeout: float = 1800.0,
    ) -> tuple[bool, str]:
        """Build, launch or smoke-test a MAUI app without changing its project file."""
        if action not in ("build", "run", "test"):
            raise HostCheckError(f"Invalid MAUI action: {action!r}")
        if (action == "build" and start) or (action == "test" and release):
            raise HostCheckError(f"Conflicting options for dev maui {action}")
        app = inspect_maui_project(project)
        client = TurboDevMixin(
            binary_path=self.binary,
            paths=self._paths,
            env_overrides=app.build_environment(self._effective_env() or {}),
        )
        directory = app.file.parent
        if action == "build":
            return True, client.dev_build(
                directory,
                device=device,
                platform_name="ios" if device is None else None,
                release=release,
                timeout=timeout,
            )
        if action == "run":
            return True, client.dev_run(
                directory,
                device=device,
                start=start,
                release=release,
                timeout=timeout,
            )
        return client.dev_test(directory, device=device, start=start, timeout=timeout)

    def dev_new(
        self,
        name: str,
        *,
        parent_dir: Path | str | None = None,
        timeout: float = 60.0,
    ) -> str:
        clean_name = _validate_safe_name(name, "project name")
        args = ["dev", "new", clean_name]
        if parent_dir is not None:
            args.append(_validate_abs_path_arg(parent_dir, "parent directory"))
        return self._run(args, timeout=timeout).strip()

    def dev_build(
        self,
        project_dir: Path | str | None = None,
        *,
        device: str | None = None,
        platform_name: str | None = None,
        release: bool = False,
        timeout: float = 1800.0,
    ) -> str:
        if device is not None and platform_name is not None:
            raise HostCheckError(
                "Conflicting dev build options: specify either --device or --platform, not both"
            )
        args = ["dev", "build"]
        if project_dir is not None:
            args.append(_validate_abs_path_arg(project_dir, "project directory"))
        if device is not None:
            args.extend(["--phone", _validate_device_name(device)])
        elif platform_name is not None:
            if platform_name not in _VALID_DEV_PLATFORMS:
                valid = ", ".join(sorted(_VALID_DEV_PLATFORMS))
                raise HostCheckError(
                    f"Invalid platform {platform_name!r}; expected one of: {valid}"
                )
            cli_plat = "xros" if platform_name == "visionos" else platform_name
            args.extend(["--platform", cli_plat])
        if release:
            args.append("--release")
        return self._run(args, timeout=timeout).strip()

    def dev_run(
        self,
        project_dir: Path | str | None = None,
        *,
        device: str | None = None,
        start: bool = False,
        release: bool = False,
        no_build: bool = False,
        timeout: float = 1800.0,
    ) -> str:
        args = ["dev", "run"]
        if project_dir is not None:
            args.append(_validate_abs_path_arg(project_dir, "project directory"))
        if device is not None:
            args.extend(["--phone", _validate_device_name(device)])
        if start:
            args.append("--start")
        if release:
            args.append("--release")
        if no_build:
            args.append("--no-build")
        return self._run(args, timeout=timeout).strip()

    def dev_test(
        self,
        project_dir: Path | str | None = None,
        *,
        device: str | None = None,
        start: bool = False,
        xctest: bool = False,
        timeout: float = 1800.0,
    ) -> tuple[bool, str]:
        args = ["dev", "test"]
        if xctest:
            args.append("--xctest")
        if project_dir is not None:
            args.append(_validate_abs_path_arg(project_dir, "project directory"))
        if device is not None:
            args.extend(["--phone", _validate_device_name(device)])
        if start:
            args.append("--start")
        proc = _run_x86sim(
            self.binary,
            args,
            timeout=timeout,
            env_overrides=self._effective_env(),
            allowed_returncodes=frozenset({0, 1}),
        )
        out = proc.stdout.strip()
        err = proc.stderr.strip()
        combined = (
            f"{out}\n{err}".strip() if (proc.returncode != 0 and out and err) else (out or err)
        )
        return proc.returncode == 0, combined

    def dev_convert(
        self,
        xcodeproj: Path | str,
        *,
        target: str | None = None,
        out_dir: Path | str | None = None,
        bundle_id: str | None = None,
        timeout: float = 120.0,
    ) -> str:
        args = ["dev", "convert", _validate_abs_path_arg(xcodeproj, "xcodeproj")]
        if target is not None:
            args.extend(["--target", _validate_xcode_target_name(target, "target")])
        if out_dir is not None:
            args.extend(["--out", _validate_abs_path_arg(out_dir, "output directory")])
        if bundle_id is not None:
            args.extend(["--bundle-id", _validate_bundle_id(bundle_id)])
        return self._run(args, timeout=timeout).strip()

    def dev_metro(
        self,
        project_dir: Path | str | None = None,
        *,
        stop: bool = False,
        timeout: float = 30.0,
    ) -> str:
        args = ["dev", "metro"]
        if project_dir is not None:
            args.append(_validate_abs_path_arg(project_dir, "project directory"))
        if stop:
            args.append("--stop")
        return self._run(args, timeout=timeout).strip()

    def dev_reload(self, *, timeout: float = 15.0) -> str:
        return self._run(["dev", "reload"], timeout=timeout).strip()

    def dev_ship(
        self,
        project_dir: Path | str | None = None,
        *,
        upload: bool = False,
        simulator: bool = False,
        mac: bool = False,
        notarize: bool = False,
        timeout: float = 1800.0,
    ) -> str:
        if mac and (upload or simulator):
            raise HostCheckError(
                "Conflicting dev ship options: --mac cannot be combined "
                "with --upload or --simulator"
            )
        if notarize and not mac:
            raise HostCheckError("--notarize is only valid with --mac (macOS ship-mac)")
        if upload and simulator:
            raise HostCheckError(
                "Conflicting dev ship options: --upload cannot be combined with --simulator"
            )
        args = ["dev", "ship-mac" if mac else "ship"]
        if project_dir is not None:
            args.append(_validate_abs_path_arg(project_dir, "project directory"))
        if mac:
            if notarize:
                args.append("--notarize")
        else:
            if upload:
                args.append("--upload")
            if simulator:
                args.append("--simulator")
        return self._run(args, timeout=timeout).strip()

    def dev_auth(self, *, interactive: bool = True, timeout: float = 300.0) -> str:
        """Run interactive Apple ID sign-in (`xtool auth`) for real-iPhone signing."""
        if interactive:
            self._run_interactive(["dev", "auth"], timeout=timeout)
            return ""
        return self._run(["dev", "auth"], timeout=timeout).strip()

    def dev_env(self, *, timeout: float = 15.0) -> str:
        """Return POSIX shell exports for using xtool / swift directly."""
        return self._run(["dev", "env"], timeout=timeout).strip()

    def dev_projects(self, *, timeout: float = 15.0) -> dict[str, Any]:
        """List recent x86sim dev projects."""
        return self._run_json(["dev", "projects", "--json"], label="dev projects", timeout=timeout)

    def dev_pod(
        self,
        pod_args: Sequence[str],
        *,
        project_dir: Path | str | None = None,
        timeout: float = 600.0,
    ) -> str:
        """Run CocoaPods passthrough (`x86sim dev pod [DIR] ARGS`)."""
        clean_args = _validate_passthrough_args(
            pod_args, label="pod arguments", require_non_empty=True
        )
        args = ["dev", "pod"]
        if project_dir is not None:
            args.append(_validate_abs_path_arg(project_dir, "CocoaPods directory"))
        args.extend(clean_args)
        return self._run(args, timeout=timeout).strip()

    def dev_nosdk(
        self,
        command: str,
        extra_args: Sequence[str] = (),
        *,
        timeout: float = 600.0,
    ) -> str:
        """Run a no-Xcode iOS toolchain subcommand (`x86sim dev nosdk <cmd> ...`)."""
        if not isinstance(command, str) or command not in _VALID_DEV_NOSDK_COMMANDS:
            valid = ", ".join(sorted(_VALID_DEV_NOSDK_COMMANDS))
            raise HostCheckError(f"Invalid dev nosdk command {command!r}; expected one of: {valid}")
        clean_args = _validate_passthrough_args(extra_args, label=f"dev nosdk {command}")
        return self._run(["dev", "nosdk", command, *clean_args], timeout=timeout).strip()

    def dev_flutter_build(
        self,
        project_dir: Path | str | None = None,
        *,
        install: bool = False,
        simulator: bool = False,
        mode: str | None = None,
        engine_dir: Path | str | None = None,
        dart_defines: Sequence[str] = (),
        timeout: float = 1800.0,
    ) -> str:
        """Build a Flutter iOS app on Linux (`x86sim dev flutter build`)."""
        if install and simulator:
            raise HostCheckError(
                "Conflicting dev flutter build options: "
                "--install cannot be combined with --simulator"
            )
        if mode is not None and (mode not in ("release", "profile") or not simulator):
            raise HostCheckError("Dart AOT modes require --simulator and --release or --profile")
        if engine_dir is not None and mode is None:
            raise HostCheckError("--engine-dir requires --simulator and --release or --profile")
        if isinstance(dart_defines, (str, bytes)) or not isinstance(dart_defines, Sequence):
            raise HostCheckError("dart_defines must be a sequence of KEY=VALUE strings")
        if len(dart_defines) > _MAX_PASSTHROUGH_ARGS:
            raise HostCheckError(f"Too many Flutter dart-defines (max {_MAX_PASSTHROUGH_ARGS})")
        clean_defines = [_validate_dart_define(pair) for pair in dart_defines]
        args = ["dev", "flutter", "build"]
        if install:
            args.append("--install")
        if simulator:
            args.append("--simulator")
        positional: list[str] = []
        if project_dir is not None:
            positional.append(_validate_abs_path_arg(project_dir, "Flutter project directory"))
        if mode is not None:
            from simbox.turbo.flutter_aot import build_flutter_aot

            project = Path(positional[0]) if positional else Path(".")
            return build_flutter_aot(
                self.binary,
                clean_defines,
                project,
                mode=mode,
                engine_dir=engine_dir,
                home=self._paths.home,
                overrides=self._effective_env() or {},
                timeout=timeout,
            )
        positional.extend(clean_defines)
        if positional:
            args.append("--")
            args.extend(positional)
        return self._run(args, timeout=timeout).strip()

    def dev_flutter_ship(
        self,
        project_dir: Path | str | None = None,
        *,
        upload: bool = False,
        timeout: float = 1800.0,
    ) -> str:
        """Sign, validate, and optionally upload a Flutter iOS release."""
        args = ["dev", "flutter", "ship"]
        if upload:
            args.append("--upload")
        if project_dir is not None:
            args.extend(["--", _validate_abs_path_arg(project_dir, "Flutter project directory")])
        return self._run(args, timeout=timeout).strip()

    def dev_device_deploy(
        self,
        project_dir: Path | str | None = None,
        *,
        lldb: bool = False,
        attach: bool = False,
        use_sudo: bool = False,
        network: bool = False,
        udid: str | None = None,
        rsd: tuple[str, int, Path | str] | None = None,
        over_tailnet: tuple[str, Path | str] | None = None,
        console: bool | int | None = None,
        symbolicate: bool | Path | str | None = None,
        interactive: bool = False,
        timeout: float = 1800.0,
    ) -> str:
        """Deploy and optionally debug an app on a real iPhone over USB, RSD, or Tailscale."""
        if lldb and attach:
            raise HostCheckError(
                "Conflicting dev device options: specify either --lldb or --attach, not both"
            )
        if use_sudo and not (lldb or attach):
            raise HostCheckError("--sudo is only valid with --lldb or --attach")
        if rsd is not None and over_tailnet is not None:
            raise HostCheckError(
                "Conflicting dev device options: --rsd and --over-tailnet are mutually exclusive"
            )
        remote_mode = rsd is not None or over_tailnet is not None
        if remote_mode and (lldb or attach or network):
            raise HostCheckError(
                "Conflicting dev device options: --lldb/--attach/--network cannot be combined "
                "with --rsd or --over-tailnet"
            )
        console_active = console is not None and console is not False
        symbolicate_active = symbolicate is not None and symbolicate is not False
        if not remote_mode and (console_active or symbolicate_active):
            raise HostCheckError("--console and --symbolicate require --rsd or --over-tailnet")

        args = ["dev", "device"]
        if lldb:
            args.append("--lldb")
        if attach:
            args.append("--attach")
        if use_sudo:
            args.append("--sudo")
        if network:
            args.append("--network")
        if udid is not None:
            args.extend(["--udid", _validate_udid(udid)])
        if rsd is not None:
            if not isinstance(rsd, tuple) or len(rsd) != 3:
                raise HostCheckError("--rsd requires (host, port, package_path)")
            r_host, r_port, r_pkg = rsd
            args.extend(
                [
                    "--rsd",
                    _validate_device_host(r_host, "RSD host"),
                    str(_validate_tcp_port(r_port, "RSD port")),
                    _validate_abs_path_arg(r_pkg, "RSD package"),
                ]
            )
        if over_tailnet is not None:
            if not isinstance(over_tailnet, tuple) or len(over_tailnet) != 2:
                raise HostCheckError("--over-tailnet requires (host, package_path)")
            t_host, t_pkg = over_tailnet
            args.extend(
                [
                    "--over-tailnet",
                    _validate_device_host(t_host, "tailnet host"),
                    _validate_abs_path_arg(t_pkg, "tailnet package"),
                ]
            )
        if console is not None:
            if isinstance(console, bool):
                if console:
                    args.append("--console")
            else:
                clean_secs = _validate_non_neg_int(
                    console, label="console seconds", max_value=86400
                )
                if clean_secs < 1:
                    raise HostCheckError("console seconds must be between 1 and 86400")
                args.append(f"--console={clean_secs}")
        if symbolicate is not None:
            if isinstance(symbolicate, bool):
                if symbolicate:
                    args.append("--symbolicate")
            else:
                args.append(
                    f"--symbolicate={_validate_abs_path_arg(symbolicate, 'symbolicate directory')}"
                )

        run_cwd = (
            _validate_path(project_dir, "project directory").absolute()
            if project_dir is not None
            else None
        )
        if interactive:
            self._run_interactive(args, timeout=timeout, cwd=run_cwd)
            return ""
        return self._run(args, timeout=timeout, cwd=run_cwd).strip()

    def dev_device_symbolicate(
        self,
        report_path: Path | str,
        *,
        binaries: Sequence[Path | str] = (),
        timeout: float = 60.0,
    ) -> str:
        """Symbolicate an iOS .ips crash report against local Mach-O files."""
        if isinstance(binaries, (str, bytes)) or not isinstance(binaries, Sequence):
            raise HostCheckError("binaries must be a sequence of Mach-O paths")
        if len(binaries) > _MAX_PASSTHROUGH_ARGS:
            raise HostCheckError(f"Too many Mach-O binaries (max {_MAX_PASSTHROUGH_ARGS})")
        clean_report = _validate_abs_path_arg(report_path, "crash report")
        args = ["dev", "device", "symbolicate"]
        for bin_path in binaries:
            args.extend(["--binary", _validate_abs_path_arg(bin_path, "Mach-O binary")])
        args.extend(["--", clean_report])
        return self._run(args, timeout=timeout).strip()

    def dev_device_tailnet_pair(
        self,
        *,
        interactive: bool = True,
        timeout: float = 180.0,
    ) -> str:
        """Create a portable USB RemotePairing record for Tailscale deploys."""
        if interactive:
            self._run_interactive(["dev", "device", "tailnet-pair"], timeout=timeout)
            return ""
        return self._run(["dev", "device", "tailnet-pair"], timeout=timeout).strip()

    def dev_device_tailnet(
        self,
        host: str,
        *,
        port: int | None = None,
        hold: int | None = None,
        udid: str | None = None,
        timeout: float = 3660.0,
    ) -> str:
        """Hold a RemotePairing tunnel to an iPhone at HOST (`x86sim dev device tailnet`)."""
        clean_host = _validate_device_host(host, "tailnet host")
        args = ["dev", "device", "tailnet"]
        if port is not None:
            args.extend(["--port", str(_validate_tcp_port(port, "RemotePairing port"))])
        clean_hold: int | None = None
        if hold is not None:
            clean_hold = _validate_non_neg_int(hold, label="hold seconds", max_value=86400)
            if clean_hold < 1:
                raise HostCheckError("hold seconds must be between 1 and 86400")
            args.extend(["--hold", str(clean_hold)])
        if udid is not None:
            args.extend(["--udid", _validate_udid(udid)])
        args.extend(["--", clean_host])
        clean_timeout = _validate_timeout(timeout)
        effective_timeout = (
            max(clean_timeout, float(clean_hold) + 60.0)
            if clean_hold is not None
            else clean_timeout
        )
        return self._run(args, timeout=effective_timeout).strip()

    def dev_device_lldb_shadow(self, *, timeout: float = 30.0) -> str:
        """Print the Swift-expression lldb and iPhoneOS SDK path for target.sdk-path."""
        return self._run(["dev", "device", "lldb-shadow"], timeout=timeout).strip()

    def run_xctest(
        self,
        device: str,
        *,
        spm_dir: Path | str | None = None,
        xctestrun: Path | str | None = None,
        app_path: Path | str | None = None,
        test_bundle: Path | str | None = None,
        only_testing: str | None = None,
        json_out: Path | str | None = None,
        junit_out: Path | str | None = None,
        timeout: float = 1800.0,
    ) -> tuple[bool, str]:
        clean_dev = _validate_device_name(device)
        if spm_dir is None and xctestrun is None and app_path is None and test_bundle is None:
            raise HostCheckError(
                "Specify at least one test source: --spm, --xctestrun, --app, or --test-bundle"
            )
        args = ["test", clean_dev]
        if spm_dir is not None:
            args.extend(["--spm", _validate_abs_path_arg(spm_dir, "SwiftPM directory")])
        if xctestrun is not None:
            args.extend(["--xctestrun", _validate_abs_path_arg(xctestrun, "xctestrun file")])
        if app_path is not None:
            args.extend(["--app", _validate_abs_path_arg(app_path, "app bundle")])
        if test_bundle is not None:
            args.extend(["--test-bundle", _validate_abs_path_arg(test_bundle, "xctest bundle")])
        if only_testing is not None:
            args.extend(["--only-testing", _validate_non_flag_text(only_testing, "only_testing")])
        if json_out is not None:
            args.extend(["--json", _validate_abs_path_arg(json_out, "results JSON")])
        if junit_out is not None:
            args.extend(["--junit", _validate_abs_path_arg(junit_out, "junit XML")])
        env_overrides = self._effective_env()
        if spm_dir is not None and resolve_swift_binary(env_overrides) is None:
            raise HostCheckError(
                "Swift toolchain not found; cannot build SwiftPM tests",
                hint=_SWIFT_INSTALL_HINT,
            )
        proc = _run_x86sim(
            self.binary,
            args,
            timeout=timeout,
            env_overrides=env_overrides,
            allowed_returncodes=frozenset({0, 1}),
        )
        out = proc.stdout.strip()
        err = proc.stderr.strip()
        combined = (
            f"{out}\n{err}".strip() if (proc.returncode != 0 and out and err) else (out or err)
        )
        if proc.returncode != 0:
            if _MISSING_SWIFT_RE.search(combined):
                raise HostCheckError(
                    "x86sim could not execute the Swift toolchain while running XCTest",
                    hint=_SWIFT_INSTALL_HINT,
                )
            if "no xctest frameworks for iphonesimulator" in combined.lower():
                suggested = _detect_xtool_platforms_dir(_merged_child_env(env_overrides))
                raise HostCheckError(
                    "x86sim test could not find iPhoneSimulator XCTest frameworks",
                    hint=_build_xctest_fetch_hint(suggested),
                )
        return proc.returncode == 0, combined

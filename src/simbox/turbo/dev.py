"""Mac-free Apple developer loop: Swift, xtool, XCTest, RN/Expo, Flutter, and device deploy."""

from __future__ import annotations

import contextlib
import os
import re
import shlex
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import simbox.turbo.freeze as _fz
from simbox.core.fs import ensure_free_disk_space
from simbox.core.validate import has_control_chars
from simbox.errors import HostCheckError
from simbox.native.models import (
    resolve_swift_binary,
    run_x86sim,
    validate_bundle_id,
    validate_device_name,
    validate_model_name,
    validate_path,
    validate_timeout,
)
from simbox.native.xcode import x86sim_data_dir
from simbox.turbo.maui import inspect_maui_project, install_maui_workload, managed_sdk
from simbox.turbo.runtime import TurboRuntimeBase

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


def _abs_env_path(merged: Mapping[str, str], key: str) -> Path | None:
    raw = merged.get(key, "")
    return Path(raw) if raw and not has_control_chars(raw) and Path(raw).is_absolute() else None


def _resolve_child_home(merged: Mapping[str, str]) -> Path | None:
    if merged.get("HOME", ""):
        return _abs_env_path(merged, "HOME")
    with contextlib.suppress(RuntimeError, OSError):
        return Path.home()
    return None


def _has_xctest_framework(platform_dir: Path) -> bool:
    with contextlib.suppress(OSError, ValueError):
        return (platform_dir / _XCTEST_FRAMEWORK_REL).is_dir()
    return False


def _detect_xtool_platforms_dir(merged: Mapping[str, str]) -> Path | None:
    """Locate an extracted xtool SDK Platforms dir containing iPhoneSimulator XCTest frameworks."""
    cache_root = _abs_env_path(merged, "XDG_CACHE_HOME")
    if cache_root is None and (home := _resolve_child_home(merged)) is not None:
        cache_root = home / ".cache"
    if cache_root is None:
        return None
    xtool_cache = cache_root / "xtool"
    try:
        if xtool_cache.is_symlink() or not xtool_cache.is_dir():
            return None
        entries = sorted(
            (
                e
                for e in xtool_cache.iterdir()
                if e.name.startswith("darwin-") and e.name.endswith(".xtoolsdk")
            ),
            key=lambda p: p.name,
            reverse=True,
        )[:_MAX_XTOOL_SDK_SCAN_ENTRIES]
    except (OSError, ValueError):
        return None
    for entry in entries:
        with contextlib.suppress(OSError, ValueError):
            if not entry.is_symlink() and entry.is_dir():
                platforms_dir = entry / "Developer" / "Platforms"
                if _has_xctest_framework(platforms_dir / "iPhoneSimulator.platform"):
                    return platforms_dir
    return None


def _build_xctest_fetch_hint(suggested_platforms: Path | None) -> str:
    if suggested_platforms is not None:
        q = shlex.quote(str(suggested_platforms))
        cmd = f"--platform {q}` (or set {_XCTEST_PLATFORMS_ENV}={q})"
    else:
        cmd = (
            "--platform <xtool SDK>/Developer/Platforms` "
            f"(or point {_XCTEST_PLATFORMS_ENV} at a copy of Xcode's Platforms)"
        )
    return (
        f"Run `x86sim test fetch-platform ios {cmd}: "
        "`simbox dev xctest` needs the iPhoneSimulator XCTest platform files."
    )


def probe_xctest_platform(
    env_overrides: Mapping[str, str] | None = None, *, binary_path: Path | None = None
) -> XctestPlatformProbe:
    """Check whether ``x86sim test`` can load XCTest for the iOS Simulator."""
    merged = {**os.environ, **(env_overrides or {})}
    raw_override = merged.get(_XCTEST_PLATFORMS_ENV, "")
    override = Path(raw_override) if raw_override and "\x00" not in raw_override else None
    is_appimage = binary_path is not None and binary_path.name.lower().endswith(".appimage")
    raw_root = "" if is_appimage else merged.get("X86SIM_ROOT", "")
    root_sdks = Path(raw_root) / "sdks" if raw_root and "\x00" not in raw_root else None
    try:
        data_sdks: Path | None = x86sim_data_dir(env_overrides) / "sdks"
    except (HostCheckError, OSError, ValueError):
        data_sdks = None
    raw_cands = [
        p
        for base in (override, root_sdks, data_sdks)
        if base is not None
        for p in (base / "iPhoneSimulator.platform", base)
    ]
    if (home := _resolve_child_home(merged)) is not None:
        raw_cands.append(
            home
            / ".config/swiftpm/swift-sdks/darwin.artifactbundle/Developer/Platforms"
            / "iPhoneSimulator.platform"
        )
    searched = tuple(dict.fromkeys(raw_cands))
    for cand in searched:
        if _has_xctest_framework(cand):
            try:
                resolved = cand.resolve()
            except (OSError, RuntimeError):
                resolved = cand
            return XctestPlatformProbe(True, resolved, searched, override, None)
    return XctestPlatformProbe(False, None, searched, override, _detect_xtool_platforms_dir(merged))


def annotate_dev_status(
    doc: dict[str, Any],
    *,
    env_overrides: Mapping[str, str] | None = None,
    binary_path: Path | None = None,
) -> dict[str, Any]:
    """Augment x86sim's ``dev status`` with XCTest platform readiness (``ready_xctest``)."""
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
    pieces = [
        p
        for p in (raw_pieces if isinstance(raw_pieces, list) else [])
        if not (isinstance(p, dict) and p.get("id") == _XCTEST_PLATFORM_PIECE_ID)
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
    annotated = {
        **doc,
        "pieces": pieces,
        "ready_xctest": bool(doc.get("ready_sim") is True and probe.available),
    }
    if probe.available:
        annotated.pop("xctest_hint", None)
    else:
        annotated["xctest_hint"] = fix
    return annotated


def _check_seq(items: object, type_err: str, count_label: str) -> Sequence[Any]:
    if isinstance(items, (str, bytes)) or not isinstance(items, Sequence):
        raise HostCheckError(type_err)
    if len(items) > _fz.MAX_PASSTHROUGH_ARGS:
        raise HostCheckError(f"Too many {count_label} (max {_fz.MAX_PASSTHROUGH_ARGS})")
    return items


def _flags(*pairs: tuple[bool, str]) -> list[str]:
    return [flag for active, flag in pairs if active]


def _opt_path(
    value: Path | str | None, label: str = "project directory", flag: str | None = None
) -> list[str]:
    if value is None:
        return []
    clean = _fz.validate_abs_path_arg(value, label)
    return [clean] if flag is None else [flag, clean]


class TurboDevMixin(TurboRuntimeBase):
    """Mac-free Swift, xtool, XCTest, React Native, Flutter, CocoaPods, and device methods."""

    def _run_cmd(
        self,
        args: Sequence[str],
        *,
        interactive: bool = False,
        timeout: float,
        cwd: Path | None = None,
    ) -> str:
        if interactive:
            self._run_interactive(args, timeout=timeout, cwd=cwd)
            return ""
        return self._run(args, timeout=timeout, cwd=cwd).strip()

    def _run_rc01_text(
        self,
        args: Sequence[str],
        *,
        timeout: float,
        env_overrides: dict[str, str] | None = None,
    ) -> tuple[bool, str]:
        env = self._effective_env() if env_overrides is None else env_overrides
        proc = run_x86sim(
            self.binary,
            args,
            timeout=timeout,
            env_overrides=env,
            allowed_returncodes=frozenset({0, 1}),
        )
        out, err = proc.stdout.strip(), proc.stderr.strip()
        combined = (
            f"{out}\n{err}".strip() if (proc.returncode != 0 and out and err) else (out or err)
        )
        return proc.returncode == 0, combined

    def dev_status(self, *, timeout: float = 30.0) -> dict[str, Any]:
        doc = self._run_json(["dev", "status", "--json"], label="dev status", timeout=timeout)
        return annotate_dev_status(
            doc, env_overrides=self._effective_env(), binary_path=self.binary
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
        _fz.validate_choice(step, _fz.VALID_DEV_SETUP_STEPS, "Invalid dev setup step")
        if mode is not None:
            _fz.validate_choice(mode, _fz.VALID_DEV_MODES, "Invalid dev setup mode")
        has_ipsw = ipsw is not None or device_model is not None
        pre = "Conflicting dev setup options: "
        if xip_path is not None and mode == "no-xcode":
            raise HostCheckError(f"{pre}--xip cannot be used with --mode no-xcode")
        if has_ipsw and mode == "full":
            raise HostCheckError(f"{pre}--ipsw/--device are only valid with --mode no-xcode")
        if xip_path is not None and has_ipsw:
            raise HostCheckError(f"{pre}--xip cannot be combined with --ipsw/--device")
        if device_model is not None and ipsw is None:
            raise HostCheckError("--device requires --ipsw in --mode no-xcode")
        args = [
            "dev",
            "setup",
            step,
            *(["--mode", mode] if mode is not None else []),
            *_opt_path(xip_path, "Xcode.xip", "--xip"),
        ]
        if ipsw is not None:
            clean_ipsw = _fz.validate_ipsw_build(ipsw)
            args.append(f"--ipsw={clean_ipsw}" if clean_ipsw else "--ipsw")
        if device_model is not None:
            args += ["--device", validate_model_name(device_model)]
        return self._run([*args, *_flags((background, "--bg"))], timeout=timeout).strip()

    def dev_maui_setup(self, *, timeout: float = 1800.0) -> str:
        """Install the MAUI iOS workload into x86Sim's SDK under one deadline."""
        deadline = time.monotonic() + validate_timeout(timeout)
        env = {**os.environ, **(self._effective_env() or {})}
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
            plat = "ios" if device is None else None
            return True, client.dev_build(
                directory, device=device, platform_name=plat, release=release, timeout=timeout
            )
        if action == "run":
            return True, client.dev_run(
                directory, device=device, start=start, release=release, timeout=timeout
            )
        return client.dev_test(directory, device=device, start=start, timeout=timeout)

    def dev_new(
        self, name: str, *, parent_dir: Path | str | None = None, timeout: float = 60.0
    ) -> str:
        args = [
            "dev",
            "new",
            _fz.validate_safe_name(name, "project name"),
            *_opt_path(parent_dir, "parent directory"),
        ]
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
        args = ["dev", "build", *_opt_path(project_dir)]
        if device is not None:
            args += ["--phone", validate_device_name(device)]
        elif platform_name is not None:
            _fz.validate_choice(platform_name, _fz.VALID_DEV_PLATFORMS, "Invalid platform")
            args += ["--platform", "xros" if platform_name == "visionos" else platform_name]
        return self._run([*args, *_flags((release, "--release"))], timeout=timeout).strip()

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
        args = ["dev", "run", *_opt_path(project_dir)]
        if device is not None:
            args += ["--phone", validate_device_name(device)]
        args += _flags((start, "--start"), (release, "--release"), (no_build, "--no-build"))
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
        args = ["dev", "test", *_flags((xctest, "--xctest")), *_opt_path(project_dir)]
        if device is not None:
            args += ["--phone", validate_device_name(device)]
        return self._run_rc01_text([*args, *_flags((start, "--start"))], timeout=timeout)

    def dev_convert(
        self,
        xcodeproj: Path | str,
        *,
        target: str | None = None,
        out_dir: Path | str | None = None,
        bundle_id: str | None = None,
        timeout: float = 120.0,
    ) -> str:
        args = ["dev", "convert", _fz.validate_abs_path_arg(xcodeproj, "xcodeproj")]
        if target is not None:
            args += ["--target", _fz.validate_xcode_target_name(target, "target")]
        args += _opt_path(out_dir, "output directory", "--out")
        if bundle_id is not None:
            args += ["--bundle-id", validate_bundle_id(bundle_id)]
        return self._run(args, timeout=timeout).strip()

    def dev_metro(
        self, project_dir: Path | str | None = None, *, stop: bool = False, timeout: float = 30.0
    ) -> str:
        args = ["dev", "metro", *_opt_path(project_dir), *_flags((stop, "--stop"))]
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
        pre = "Conflicting dev ship options: "
        if mac and (upload or simulator):
            raise HostCheckError(f"{pre}--mac cannot be combined with --upload or --simulator")
        if notarize and not mac:
            raise HostCheckError("--notarize is only valid with --mac (macOS ship-mac)")
        if upload and simulator:
            raise HostCheckError(f"{pre}--upload cannot be combined with --simulator")
        tail = (
            _flags((notarize, "--notarize"))
            if mac
            else _flags((upload, "--upload"), (simulator, "--simulator"))
        )
        args = ["dev", "ship-mac" if mac else "ship", *_opt_path(project_dir), *tail]
        return self._run(args, timeout=timeout).strip()

    def dev_auth(self, *, interactive: bool = True, timeout: float = 300.0) -> str:
        """Run interactive Apple ID sign-in (`xtool auth`) for real-iPhone signing."""
        return self._run_cmd(["dev", "auth"], interactive=interactive, timeout=timeout)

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
        clean = _fz.validate_passthrough_args(
            pod_args, label="pod arguments", require_non_empty=True
        )
        args = ["dev", "pod", *_opt_path(project_dir, "CocoaPods directory"), *clean]
        return self._run(args, timeout=timeout).strip()

    def dev_nosdk(
        self, command: str, extra_args: Sequence[str] = (), *, timeout: float = 600.0
    ) -> str:
        """Run a no-Xcode iOS toolchain subcommand (`x86sim dev nosdk <cmd> ...`)."""
        _fz.validate_choice(command, _fz.VALID_DEV_NOSDK_COMMANDS, "Invalid dev nosdk command")
        clean_args = _fz.validate_passthrough_args(extra_args, label=f"dev nosdk {command}")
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
                "Conflicting dev flutter build options: --install cannot be combined with "
                "--simulator"
            )
        if mode is not None and (mode not in ("release", "profile") or not simulator):
            raise HostCheckError("Dart AOT modes require --simulator and --release or --profile")
        if engine_dir is not None and mode is None:
            raise HostCheckError("--engine-dir requires --simulator and --release or --profile")
        seq = _check_seq(
            dart_defines,
            "dart_defines must be a sequence of KEY=VALUE strings",
            "Flutter dart-defines",
        )
        clean_defines = [_fz.validate_dart_define(pair) for pair in seq]
        positional = _opt_path(project_dir, "Flutter project directory")
        if mode is not None:
            from simbox.turbo.flutter_aot import build_flutter_aot

            return build_flutter_aot(
                self.binary,
                clean_defines,
                Path(positional[0]) if positional else Path("."),
                mode=mode,
                engine_dir=engine_dir,
                home=self._paths.home,
                overrides=self._effective_env() or {},
                timeout=timeout,
            )
        args = [
            "dev",
            "flutter",
            "build",
            *_flags((install, "--install"), (simulator, "--simulator")),
        ]
        if positional := [*positional, *clean_defines]:
            args += ["--", *positional]
        return self._run(args, timeout=timeout).strip()

    def dev_flutter_ship(
        self,
        project_dir: Path | str | None = None,
        *,
        upload: bool = False,
        timeout: float = 1800.0,
    ) -> str:
        """Sign, validate, and optionally upload a Flutter iOS release."""
        proj = _opt_path(project_dir, "Flutter project directory", "--")
        args = ["dev", "flutter", "ship", *_flags((upload, "--upload")), *proj]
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
        remote = rsd is not None or over_tailnet is not None
        has_post = (console is not None and console is not False) or (
            symbolicate is not None and symbolicate is not False
        )
        pre = "Conflicting dev device options: "
        if lldb and attach:
            raise HostCheckError(f"{pre}specify either --lldb or --attach, not both")
        if use_sudo and not (lldb or attach):
            raise HostCheckError("--sudo is only valid with --lldb or --attach")
        if rsd is not None and over_tailnet is not None:
            raise HostCheckError(f"{pre}--rsd and --over-tailnet are mutually exclusive")
        if remote and (lldb or attach or network):
            raise HostCheckError(
                f"{pre}--lldb/--attach/--network cannot be combined with --rsd or --over-tailnet"
            )
        if not remote and has_post:
            raise HostCheckError("--console and --symbolicate require --rsd or --over-tailnet")
        args = [
            "dev",
            "device",
            *_flags(
                (lldb, "--lldb"),
                (attach, "--attach"),
                (use_sudo, "--sudo"),
                (network, "--network"),
            ),
        ]
        if udid is not None:
            args += ["--udid", _fz.validate_udid(udid)]
        if rsd is not None:
            if not isinstance(rsd, tuple) or len(rsd) != 3:
                raise HostCheckError("--rsd requires (host, port, package_path)")
            args += [
                "--rsd",
                _fz.validate_device_host(rsd[0], "RSD host"),
                str(_fz.validate_tcp_port(rsd[1], "RSD port")),
                _fz.validate_abs_path_arg(rsd[2], "RSD package"),
            ]
        if over_tailnet is not None:
            if not isinstance(over_tailnet, tuple) or len(over_tailnet) != 2:
                raise HostCheckError("--over-tailnet requires (host, package_path)")
            args += [
                "--over-tailnet",
                _fz.validate_device_host(over_tailnet[0], "tailnet host"),
                _fz.validate_abs_path_arg(over_tailnet[1], "tailnet package"),
            ]
        if console is True:
            args.append("--console")
        elif console is not None and console is not False:
            secs = _fz.validate_int_range(console, label="console seconds", max_value=86400)
            args.append(f"--console={secs}")
        if symbolicate is True:
            args.append("--symbolicate")
        elif symbolicate is not None and symbolicate is not False:
            sym_dir = _fz.validate_abs_path_arg(symbolicate, "symbolicate directory")
            args.append(f"--symbolicate={sym_dir}")
        run_cwd = (
            validate_path(project_dir, "project directory").absolute()
            if project_dir is not None
            else None
        )
        return self._run_cmd(args, interactive=interactive, timeout=timeout, cwd=run_cwd)

    def dev_device_symbolicate(
        self,
        report_path: Path | str,
        *,
        binaries: Sequence[Path | str] = (),
        timeout: float = 60.0,
    ) -> str:
        """Symbolicate an iOS .ips crash report against local Mach-O files."""
        seq = _check_seq(binaries, "binaries must be a sequence of Mach-O paths", "Mach-O binaries")
        clean_report = _fz.validate_abs_path_arg(report_path, "crash report")
        bin_args = [
            tok
            for bin_path in seq
            for tok in ("--binary", _fz.validate_abs_path_arg(bin_path, "Mach-O binary"))
        ]
        args = ["dev", "device", "symbolicate", *bin_args, "--", clean_report]
        return self._run(args, timeout=timeout).strip()

    def dev_device_tailnet_pair(self, *, interactive: bool = True, timeout: float = 180.0) -> str:
        """Create a portable USB RemotePairing record for Tailscale deploys."""
        return self._run_cmd(
            ["dev", "device", "tailnet-pair"], interactive=interactive, timeout=timeout
        )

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
        clean_host = _fz.validate_device_host(host, "tailnet host")
        args = ["dev", "device", "tailnet"]
        if port is not None:
            args += ["--port", str(_fz.validate_tcp_port(port, "RemotePairing port"))]
        clean_hold: int | None = None
        if hold is not None:
            clean_hold = _fz.validate_int_range(hold, label="hold seconds", max_value=86400)
            args += ["--hold", str(clean_hold)]
        if udid is not None:
            args += ["--udid", _fz.validate_udid(udid)]
        clean_to = validate_timeout(timeout)
        eff_to = max(clean_to, float(clean_hold) + 60.0) if clean_hold is not None else clean_to
        return self._run([*args, "--", clean_host], timeout=eff_to).strip()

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
        clean_dev = validate_device_name(device)
        if spm_dir is None and xctestrun is None and app_path is None and test_bundle is None:
            raise HostCheckError(
                "Specify at least one test source: --spm, --xctestrun, --app, or --test-bundle"
            )
        args = [
            "test",
            clean_dev,
            *_opt_path(spm_dir, "SwiftPM directory", "--spm"),
            *_opt_path(xctestrun, "xctestrun file", "--xctestrun"),
            *_opt_path(app_path, "app bundle", "--app"),
            *_opt_path(test_bundle, "xctest bundle", "--test-bundle"),
        ]
        if only_testing is not None:
            args += ["--only-testing", _fz.validate_non_flag_text(only_testing, "only_testing")]
        args += [
            *_opt_path(json_out, "results JSON", "--json"),
            *_opt_path(junit_out, "junit XML", "--junit"),
        ]
        env_overrides = self._effective_env()
        if spm_dir is not None and resolve_swift_binary(env_overrides) is None:
            raise HostCheckError(
                "Swift toolchain not found; cannot build SwiftPM tests", hint=_SWIFT_INSTALL_HINT
            )
        ok, combined = self._run_rc01_text(args, timeout=timeout, env_overrides=env_overrides)
        if not ok:
            if _MISSING_SWIFT_RE.search(combined):
                raise HostCheckError(
                    "x86sim could not execute the Swift toolchain while running XCTest",
                    hint=_SWIFT_INSTALL_HINT,
                )
            if "no xctest frameworks for iphonesimulator" in combined.lower():
                suggested = _detect_xtool_platforms_dir({**os.environ, **(env_overrides or {})})
                raise HostCheckError(
                    "x86sim test could not find iPhoneSimulator XCTest frameworks",
                    hint=_build_xctest_fetch_hint(suggested),
                )
        return ok, combined

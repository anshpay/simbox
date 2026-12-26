"""CLI registration and handler for ``simbox dev``."""

from __future__ import annotations

import argparse
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.cli.common import (
    emit_result,
    optional_cli_path,
    parse_int_arg,
    require_cli_path,
    resolve_attr,
    resolve_native_device_arg,
    resolve_timeout_arg,
    strip_leading_double_dash,
)
from simbox.cli.table import add_arguments, build_table
from simbox.errors import SimboxError

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.paths import SimboxPaths

_FLAG_DEFAULT = object()

_SETUP_STEP_CHOICES: tuple[str, ...] = (
    "all",
    "swift",
    "swift-frontend",
    "toolchain",
    "sdk",
    "repair",
    "verify",
    "lldb",
    "cocoapods",
    "swiftbuild",
    "metal",
    "carthage",
    "xcodegen",
    "tuist",
    "rust",
    "dotnet",
    "flutter",
    "xcode",
)
_NOSDK_CMD_CHOICES: tuple[str, ...] = (
    "cc",
    "rncc",
    "swiftc",
    "swiftui-build",
    "flutter-build",
    "ship",
    "rn-build",
    "rn-js",
    "chk-undef",
    "dumpgen",
    "fixplist",
    "setmin",
)
_MAUI_COMMON = """
  --timeout:float | Timeout in seconds (default: 1800).
  project?=. | MAUI app directory or .csproj (default: current directory).
  --device | Target iOS simulator name.
"""

_DEV_TABLE = """
dev >dev_cmd | $top
dev status +json | Inspect Swift, xtool, iOS SDK, CocoaPods, & tools.
dev setup +json apple_notice! | Install or repair Mac-free Apple dev toolchain.
  step?={$setup_steps}=all | Toolchain component to install (default: all). Metal requires
    | x86sim v0.13.3+.
  --mode={full|no-xcode} | full: SDK from Xcode.xip; no-xcode: work without Xcode.
  --xip | Path to user-supplied Xcode.xip.
  --ipsw?@"" | No-Xcode mode: fetch Apple iOS IPSW sysroot (omit value for latest or pass
    | build ID).
  --device | No-Xcode mode: device model for --ipsw (e.g. 'iPhone18,2').
  --bg! | Run setup in the background.
  --timeout:float | Timeout in seconds (default: 1800).
dev new +json | Scaffold a new SwiftUI Apple app project on Linux.
  name | Project name.
  --parent | Parent directory.
dev build +json | Build SwiftUI/Xcode/RN/Expo app on Linux.
  project_dir? | Project directory.
  --device | Target simulator device name.
  --platform={ios|tvos|watchos|xros|visionos} | Target platform.
  --release! | Release build configuration.
  --timeout:float | Build timeout seconds (default: 1800).
dev run +json | Build, install, and launch app on simulator.
  project_dir? | Project directory.
  --device | Target simulator device name.
  --start! | Boot simulator if stopped.
  --release! | Release build configuration.
  --no-build! | Skip rebuild and reuse last .app.
  --timeout:float | Timeout in seconds (default: 1800).
dev test +json | Run app smoke test or XCTest / Swift Testing suite.
  project_dir? | Project directory.
  --device | Target simulator device name.
  --start! | Boot simulator if stopped.
  --xctest! | Run XCTest / Swift Testing tests.
  --timeout:float | Timeout in seconds (default: 1800).
dev xctest +json | Run XCTest / XCUITest bundles on a simulator.
  device | Booted device name.
  --spm | SwiftPM package directory.
  --xctestrun | Path to .xctestrun file.
  --app | Path to target .app bundle.
  --test-bundle | Path to .xctest bundle.
  --only-testing | Filter to specific test identifier.
  --json-out | Write detailed JSON report to file.
  --junit-out | Write JUnit XML report to file.
  --timeout:float | Timeout in seconds (default: 1800).
dev convert +json | Convert an .xcodeproj into a Linux xtool package.
  xcodeproj | Path to App.xcodeproj.
  --target | Xcode target name.
  --out | Output directory.
  --bundle-id | Override bundle identifier.
dev metro +json | Start or stop Metro bundler for RN/Expo Fast Refresh.
  project_dir? | RN/Expo project directory.
  --stop! | Stop running Metro server.
dev reload +json | Trigger instant JS reload on Metro-connected apps.
dev ship +json apple_notice! | Build, sign, validate, and optionally upload iOS/macOS releases
    | on Linux.
  project_dir? | Project directory.
  --upload! | Upload signed IPA to TestFlight.
  --simulator! | Build simulator bundle instead.
  --mac! | Ship macOS .app (ship-mac).
  --notarize! | Notarize & staple macOS .app.
  --timeout:float | Timeout in seconds (default: 1800).
dev device >dev_device_cmd | Deploy, debug (LLDB), pair, or symbolicate crashes on a real iPhone
    | (USB/tailnet).
dev device deploy +json apple_notice! | Build, sign, install, launch, or attach LLDB on a real
    | iPhone.
  project_dir? | Project directory.
  --lldb! | Attach LLDB after USB install & launch.
  --attach! | Attach LLDB to an app already on the iPhone.
  --sudo!->use_sudo | Use kernel tunnel (sudo) with --lldb/--attach.
  --network! | Deploy over local Wi-Fi.
  -u,--udid | Target iPhone UDID.
  --rsd <HOST,PORT,PACKAGE> | Install and launch signed .app/.ipa through an RSD address.
  --over-tailnet <HOST,PACKAGE> | Install and launch signed .app/.ipa over Tailscale (iOS 27).
  --console?@$flag | With --rsd/--over-tailnet: stream console output for SECONDS (default 20).
  --symbolicate?@$flag | With --rsd/--over-tailnet: pull and symbolicate crash reports
    | (optional output DIR).
  --timeout:float | Timeout in seconds (default: 1800).
dev device symbolicate +json | Symbolicate an iOS .ips crash report against local Mach-O files.
  report | Path to .ips crash report.
  --binary[] | Mach-O binary (thin or fat) to resolve frames against (repeatable).
  --timeout:float | Timeout in seconds (default: 60).
dev device tailnet-pair +json | One-time USB RemotePairing setup for Tailscale deploys.
  --timeout:float | Timeout in seconds (default: 180).
dev device tailnet +json | Open and hold a RemotePairing tunnel to an iPhone at HOST.
  host | iPhone Tailscale IP or MagicDNS hostname.
  --port:int | RemotePairing port.
  --hold:int | Seconds to hold tunnel.
  -u,--udid | Target iPhone UDID.
  --timeout:float | Timeout in seconds (default: 3660).
dev device lldb-shadow +json | Print Swift-expression lldb and iPhoneOS SDK path.
  --timeout:float | Timeout in seconds (default: 30).
dev maui >maui_cmd | Build and run .NET MAUI apps on iOS simulators.
dev maui setup +json apple_notice! | Install .NET and the MAUI iOS workload in x86Sim's private
    | SDK.
  --timeout:float | Timeout in seconds (default: 1800).
dev maui build +json | Build a .NET MAUI app for the arm64 iOS simulator.
  +maui
  --release! | Use Release configuration.
dev maui run +json | Build, install and launch a .NET MAUI app.
  +maui
  --start! | Start the simulator if off.
  --release! | Use Release configuration.
dev maui test +json | Launch a .NET MAUI app and check that it stays running.
  +maui
  --start! | Start the simulator if off.
dev flutter >dev_flutter_cmd | Build and ship Flutter iOS apps on Linux.
dev flutter build +json | Build a Flutter release device .ipa or a simulator .app.
  project_dir? | Flutter project directory.
  --install! | Install built app on a connected USB iPhone.
  --simulator! | Build Runner.app for iOS Simulator (debug JIT by default).
  ^mode --release@release->flutter_mode | Compile Dart in release AOT mode
    | (requires --simulator and a custom engine).
  ^mode --profile@profile->flutter_mode | Compile Dart in profile AOT mode
    | (requires --simulator and a custom engine).
  --engine-dir | Flutter simulator engine GN output directory (default: SIMBOX_FLUTTER_ENGINE).
  --define[] <KEY=VALUE> | Dart define passed as KEY=VALUE (repeatable).
  --timeout:float | Timeout in seconds (default: 1800).
dev flutter ship +json apple_notice! | Sign, validate, and optionally upload a Flutter iOS
    | release.
  project_dir? | Flutter project directory.
  --upload! | Upload signed IPA to TestFlight.
  --timeout:float | Timeout in seconds (default: 1800).
dev pod +json | Run CocoaPods commands via managed Ruby/CocoaPods.
  --dir->project_dir | Directory containing Podfile.
  --timeout:float | Timeout in seconds (default: 600).
  pod_args... | Arguments passed to CocoaPods (e.g. install --repo-update).
dev nosdk +json | Run no-Xcode iOS toolchain commands (cc, swiftc, swiftui-build, etc.).
  --timeout:float | Timeout in seconds (default: 600).
  nosdk_cmd={$nosdk_cmds} | No-Xcode build tool subcommand.
  nosdk_args... | Arguments forwarded to `x86sim dev nosdk <cmd>`.
dev auth +json apple_notice! | Sign in with an Apple ID (`xtool auth`) for real-iPhone installs.
  --timeout:float | Timeout in seconds (default: 300).
dev env +json | Print shell exports for xtool/swift (`eval "$(simbox dev env)"`).
dev projects +json | List recent Linux Apple dev projects.
"""


def register_dev_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    build_table(
        subparsers,
        _DEV_TABLE,
        parents={"json": json_parent},
        snippets={"maui": partial(add_arguments, table=_MAUI_COMMON)},
        consts={"flag": _FLAG_DEFAULT},
        choices={"setup_steps": _SETUP_STEP_CHOICES, "nosdk_cmds": _NOSDK_CMD_CHOICES},
    )


def _emit_out(
    use_json: bool,
    msg: str,
    *,
    key: str = "output",
    fallback: str = "",
    ok: bool = True,
    **extra: Any,
) -> int:
    emit_result(use_json, {"ok": ok, **extra, key: msg}, msg or fallback, output=True)
    return 0 if ok else 1


def _handle_device(client: Any, args: argparse.Namespace, config: SimboxConfig | None) -> int:
    sub = args.dev_device_cmd
    extra: dict[str, Any] = {"action": sub}
    if sub == "deploy":
        proj = optional_cli_path(args.project_dir, "project_dir")
        rsd: tuple[str, int, Path] | None = None
        if args.rsd is not None:
            r_host, r_port_raw, r_pkg_raw = args.rsd
            rsd = (
                r_host,
                parse_int_arg(r_port_raw, "--rsd PORT"),
                require_cli_path(r_pkg_raw, "--rsd PACKAGE"),
            )
        tailnet = (
            (args.over_tailnet[0], require_cli_path(args.over_tailnet[1], "--over-tailnet PACKAGE"))
            if args.over_tailnet is not None
            else None
        )
        console_val: bool | int | None = (
            None
            if args.console is None
            else (
                True
                if args.console is _FLAG_DEFAULT
                else parse_int_arg(str(args.console), "--console")
            )
        )
        sym_val: bool | Path | None = (
            None
            if args.symbolicate is None
            else (
                True
                if args.symbolicate is _FLAG_DEFAULT
                else require_cli_path(str(args.symbolicate), "--symbolicate")
            )
        )
        msg = client.dev_device_deploy(
            proj,
            rsd=rsd,
            over_tailnet=tailnet,
            console=console_val,
            symbolicate=sym_val,
            interactive=(args.lldb or args.attach) and not args.json,
            timeout=resolve_timeout_arg(args.timeout, config=config, default=1800.0),
            lldb=args.lldb,
            attach=args.attach,
            use_sudo=args.use_sudo,
            network=args.network,
            udid=args.udid,
        )
    elif sub == "symbolicate":
        binaries = [require_cli_path(b, "--binary") for b in args.binary]
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=60.0)
        msg = client.dev_device_symbolicate(
            require_cli_path(args.report, "report"), binaries=binaries, timeout=eff_timeout
        )
    elif sub == "tailnet-pair":
        msg = client.dev_device_tailnet_pair(
            interactive=not args.json,
            timeout=resolve_timeout_arg(args.timeout, config=config, default=180.0),
        )
    elif sub == "tailnet":
        extra["host"] = args.host
        msg = client.dev_device_tailnet(
            args.host,
            timeout=resolve_timeout_arg(args.timeout, config=config, default=3660.0),
            port=args.port,
            hold=args.hold,
            udid=args.udid,
        )
    elif sub == "lldb-shadow":
        msg = client.dev_device_lldb_shadow(
            timeout=resolve_timeout_arg(args.timeout, config=config, default=30.0)
        )
    else:
        raise SimboxError(f"Unhandled dev device subcommand: {sub!r}")
    return _emit_out(args.json, msg, **extra)


def handle_dev_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    client = resolve_attr("NativeTurboClient")(paths=paths)
    cmd = args.dev_cmd

    if cmd in ("status", "projects"):
        from simbox.cli import formatting

        doc = client.dev_status() if cmd == "status" else client.dev_projects()
        fmt = formatting.format_dev_status if cmd == "status" else formatting.format_dev_projects
        emit_result(args.json, lambda: {**doc, "ok": True}, lambda: fmt(doc))
        return 0

    if cmd == "setup":
        xip_p = optional_cli_path(args.xip, "--xip")
        msg = client.dev_setup(
            args.step,
            xip_path=xip_p,
            timeout=resolve_timeout_arg(args.timeout, config=config, default=1800.0),
            mode=args.mode,
            ipsw=args.ipsw,
            device_model=args.device,
            background=args.bg,
        )
        return _emit_out(
            args.json,
            msg,
            key="message",
            fallback=f"Dev setup '{args.step}' complete.",
            step=args.step,
        )

    if cmd == "new":
        msg = client.dev_new(args.name, parent_dir=optional_cli_path(args.parent, "--parent"))
        return _emit_out(args.json, msg, key="message", name=args.name)

    if cmd in ("build", "run", "test"):
        proj = optional_cli_path(args.project_dir, "project_dir")
        eff_device = (
            args.device
            if cmd == "build" and args.platform is not None
            else resolve_native_device_arg(args.device, config=config)
        )
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=1800.0)
        if cmd == "build":
            msg = client.dev_build(
                proj,
                device=eff_device,
                timeout=eff_timeout,
                platform_name=args.platform,
                release=args.release,
            )
            return _emit_out(args.json, msg)
        if cmd == "run":
            msg = client.dev_run(
                proj,
                device=eff_device,
                timeout=eff_timeout,
                start=args.start,
                release=args.release,
                no_build=args.no_build,
            )
            return _emit_out(args.json, msg)
        passed, msg = client.dev_test(
            proj, device=eff_device, timeout=eff_timeout, start=args.start, xctest=args.xctest
        )
        return _emit_out(args.json, msg, ok=passed, passed=passed)

    if cmd == "xctest":
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=1800.0)
        passed, msg = client.run_xctest(
            args.device,
            spm_dir=optional_cli_path(args.spm, "--spm"),
            xctestrun=optional_cli_path(args.xctestrun, "--xctestrun"),
            app_path=optional_cli_path(args.app, "--app"),
            test_bundle=optional_cli_path(args.test_bundle, "--test-bundle"),
            only_testing=args.only_testing,
            json_out=optional_cli_path(args.json_out, "--json-out"),
            junit_out=optional_cli_path(args.junit_out, "--junit-out"),
            timeout=eff_timeout,
        )
        return _emit_out(args.json, msg, ok=passed, passed=passed, device=args.device)

    if cmd == "convert":
        msg = client.dev_convert(
            require_cli_path(args.xcodeproj, "xcodeproj"),
            out_dir=optional_cli_path(args.out, "--out"),
            target=args.target,
            bundle_id=args.bundle_id,
        )
        return _emit_out(args.json, msg)

    if cmd == "metro":
        msg = client.dev_metro(optional_cli_path(args.project_dir, "project_dir"), stop=args.stop)
        return _emit_out(args.json, msg)

    if cmd == "reload":
        return _emit_out(args.json, client.dev_reload(), fallback="Reloaded Metro JS bundle.")

    if cmd == "ship":
        proj = optional_cli_path(args.project_dir, "project_dir")
        msg = client.dev_ship(
            proj,
            timeout=resolve_timeout_arg(args.timeout, config=config, default=1800.0),
            upload=args.upload,
            simulator=args.simulator,
            mac=args.mac,
            notarize=args.notarize,
        )
        return _emit_out(args.json, msg)

    if cmd == "device":
        return _handle_device(client, args, config)

    if cmd == "maui":
        action = args.maui_cmd
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=1800.0)
        if action == "setup":
            passed, msg = True, client.dev_maui_setup(timeout=eff_timeout)
        else:
            passed, msg = client.dev_maui(
                action,
                require_cli_path(args.project, "project"),
                device=resolve_native_device_arg(args.device, config=config),
                start=getattr(args, "start", False),
                release=getattr(args, "release", False),
                timeout=eff_timeout,
            )
        return _emit_out(args.json, msg, ok=passed, action=action)

    if cmd == "flutter":
        sub = args.dev_flutter_cmd
        proj = optional_cli_path(args.project_dir, "project_dir")
        eff_timeout = resolve_timeout_arg(args.timeout, config=config, default=1800.0)
        if sub == "build":
            msg = client.dev_flutter_build(
                proj,
                engine_dir=optional_cli_path(args.engine_dir, "--engine-dir"),
                timeout=eff_timeout,
                install=args.install,
                simulator=args.simulator,
                mode=args.flutter_mode,
                dart_defines=args.define,
            )
        elif sub == "ship":
            msg = client.dev_flutter_ship(proj, upload=args.upload, timeout=eff_timeout)
        else:
            raise SimboxError(f"Unhandled dev flutter subcommand: {sub!r}")
        return _emit_out(args.json, msg, action=sub)

    if cmd == "pod":
        proj = optional_cli_path(args.project_dir, "--dir")
        msg = client.dev_pod(
            strip_leading_double_dash(args.pod_args),
            project_dir=proj,
            timeout=resolve_timeout_arg(args.timeout, config=config, default=600.0),
        )
        return _emit_out(args.json, msg)

    if cmd == "nosdk":
        msg = client.dev_nosdk(
            args.nosdk_cmd,
            list(args.nosdk_args or ()),
            timeout=resolve_timeout_arg(args.timeout, config=config, default=600.0),
        )
        return _emit_out(args.json, msg, command=args.nosdk_cmd)

    if cmd == "auth":
        msg = client.dev_auth(
            interactive=not args.json,
            timeout=resolve_timeout_arg(args.timeout, config=config, default=300.0),
        )
        return _emit_out(args.json, msg)

    if cmd == "env":
        from simbox.turbo.freeze import parse_dev_env_exports

        raw = client.dev_env()
        emit_result(
            args.json,
            lambda: {"ok": True, "exports": raw, "env": parse_dev_env_exports(raw)},
            raw,
            output=True,
        )
        return 0

    raise SimboxError(f"Unhandled dev subcommand: {cmd!r}")
